//! The director: a device or
//! relay asks it where to connect, and a new device also where to enroll,
//! on the one port, with its own protocol name
//! `<network>-direct-1`.
//!
//! The asker shows a certificate: a working one from the issuer, or a
//! birth certificate from the factory CA, as a new device or relay asks
//! before it is enrolled. After the handshake it opens one bidirectional
//! stream, sends a short request (what it is, or nothing) and finishes
//! it; the director writes one JSON object and finishes the stream:
//!
//! ```json
//! {"version":1,"valid_for":3600,
//!  "first":{"address":"203.0.113.10:17443","address6":"[2001:db8::a]:17443",
//!           "name":"c1.core-relay.relay-net","core":2},
//!  "second":{...},"third":{...},"failover":[{...},{...}],
//!  "enroll":{"address":"198.51.100.50:17443","name":"e1.enroll.relay-net"},
//!  "directors":[{"address":"203.0.113.2:17443","name":"d1.director.relay-net"}],
//!  "time":1764590400123}
//! ```
//!
//! `enroll` only for a birth certificate; `time` only while this host's
//! clock is synchronised; `address` IPv4 and `address6` IPv6,
//! one or both; every address an IP address and port.
//!
//! Core relays and concentrators report themselves: each core connects
//! out to every director and publishes its state over MoQT, on the same
//! port, told apart by protocol name ([`state`]). The director takes a
//! relay's name from its certificate and its region and addresses from its
//! state, and forgets it when its session ends or it has been silent for
//! [`Limits::silent_after`]. It chooses by the region order of its plan
//! file: the first region's relays, in turn, for `first` to `third`, and
//! the first relay of each further region for the failovers; never one
//! that drains. A director that knows no relay answers no asker, so the
//! asker tries the next. Round-trip times and load come later.
//!
//! Directors find one another without a list. A new director starts with
//! an active one's address and joins it ([`Director::join`]): it publishes
//! itself there on the directors track ([`state::Directors`]). Every
//! director publishes the same track to each relay core that reports to it,
//! with every director it knows: itself ([`Director::set_own`]), those that
//! joined it and those its relays report they hold a session with. The
//! relays connect to each director they hear of ([`report`]), so a new
//! director's table fills from their own reports. One that leaves says so
//! on its track ([`Director::leave`]) and its relays drop it at once.

// Output goes through `moqt_quic::say!` and `esay!`, which go on when
// nobody reads it any more.
#![deny(clippy::print_stdout, clippy::print_stderr)]

pub mod ask;
mod refusals;
pub mod report;
pub mod state;
pub mod times;

use moqt_quic::moqt::{Message, Parameters};
use quinn::rustls;
use quinn::rustls::pki_types::CertificateDer;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub type ConfigError = Box<dyn std::error::Error + Send + Sync>;

/// The director's protocol name (ALPN): `<network>-direct-1`.
pub fn alpn() -> Vec<u8> {
    device_auth::alpn("direct-1")
}

/// The longest request read; anything longer is not answered.
pub const MAX_REQUEST: usize = 256;

/// How long an asker may take to send its request.
pub const REQUEST_WAIT: Duration = Duration::from_secs(5);

/// Where a server is: its addresses and the name in its certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// IPv4, with its port.
    pub address: Option<SocketAddr>,
    /// IPv6, with its port.
    pub address6: Option<SocketAddr>,
    /// The name in its certificate, `<name>.<role>.<network>`.
    pub name: String,
    /// For a relay with several cores, the core to name.
    pub core: Option<u64>,
}

/// A relay the director may send askers to: where it is, its region, and
/// the load of the core it would name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownRelay {
    pub place: Place,
    pub region: String,
    /// The core's load in thousandths: the higher of its CPU and its
    /// sessions, with the askers sent there since its last state, against
    /// its `--max-sessions`.
    pub load: u32,
    /// The core as its state track names it, to count the askers sent.
    pub state_core: Option<u8>,
}

/// What the director is told by its plan file. The relays and the other
/// directors are not in it: relays report themselves, and directors are
/// heard of from joins and from the relays.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Plan {
    /// How long an asker keeps an answer, in seconds.
    pub valid_for: u64,
    /// The regions in the order they are tried; the first is home.
    pub regions: Vec<String>,
    /// The enrollment service, for askers with a birth certificate.
    pub enroll: Option<Place>,
}

impl Plan {
    /// Reads a plan file. One item a line, `#` starts a comment:
    ///
    /// ```text
    /// valid-for 3600
    /// regions eu-central eu-west us-east
    /// enroll e1.enroll.relay-net 198.51.100.50:17443 [2001:db8::50]:17443
    /// ```
    ///
    /// Each place has one or two addresses, IPv4 and IPv6.
    pub fn read(text: &str) -> Result<Plan, String> {
        let mut plan = Plan {
            valid_for: 3600,
            ..Plan::default()
        };
        for (number, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or_default().trim();
            let at = |why: String| format!("line {}: {why}", number + 1);
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.as_slice() {
                [] => {}
                ["valid-for", seconds] => {
                    plan.valid_for = seconds
                        .parse()
                        .map_err(|_| at(format!("{seconds:?} is no number of seconds")))?;
                }
                ["regions", regions @ ..] if !regions.is_empty() => {
                    plan.regions = regions.iter().map(|region| region.to_string()).collect();
                }
                ["relay", ..] => {
                    return Err(at(
                        "relays report themselves to the director now: no relay lines".into(),
                    ))
                }
                ["enroll", name, rest @ ..] => plan.enroll = Some(place(name, rest).map_err(at)?),
                ["director", ..] => {
                    return Err(at(
                        "directors are heard of now: no director lines; give each director \
                         --announce, and a new one --join"
                            .into(),
                    ))
                }
                _ => return Err(at(format!("not understood: {line:?}"))),
            }
        }
        if plan.regions.is_empty() {
            return Err("no regions line".into());
        }
        Ok(plan)
    }
}

/// A place from its name and the words after it: one or two addresses and
/// perhaps `core N`.
fn place(name: &str, words: &[&str]) -> Result<Place, String> {
    let mut place = Place {
        address: None,
        address6: None,
        name: name.to_string(),
        core: None,
    };
    let mut words = words.iter();
    while let Some(word) = words.next() {
        if *word == "core" {
            let core = words.next().ok_or("core needs a number")?;
            place.core = Some(core.parse().map_err(|_| format!("{core:?} is no core"))?);
            continue;
        }
        let address: SocketAddr = word
            .parse()
            .map_err(|_| format!("{word:?} is no address with a port"))?;
        let slot = if address.is_ipv4() {
            &mut place.address
        } else {
            &mut place.address6
        };
        if slot.replace(address).is_some() {
            return Err(format!("{name} has two addresses of one kind"));
        }
    }
    if place.address.is_none() && place.address6.is_none() {
        return Err(format!("{name} has no address"));
    }
    Ok(place)
}

/// Who asks, by the certificate it showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asker {
    /// A birth certificate from the factory CA: not enrolled yet.
    Born,
    /// A certificate from the working issuer.
    Enrolled,
}

/// What an answer is made from.
pub struct Asking<'a> {
    pub plan: &'a Plan,
    /// The relays to give, in name order ([`Director::known_relays`]).
    pub relays: &'a [KnownRelay],
    /// Every director known.
    pub directors: &'a [Place],
    /// The round-trip time from the asker's network at each relay, in
    /// the relays' order, or empty when no relay has one
    /// ([`times::Store::each_at`]).
    pub times: &'a [Option<times::Figure>],
    pub limits: &'a Limits,
}

/// An answer: the JSON object, as text, and which of the relays is first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub text: String,
    pub first: usize,
}

/// How far apart two regions are in a score, so that region order comes
/// before any load, for a network no relay has a time for.
const REGION_APART_MS: f32 = 10_000.0;

/// The answer for an asker, or `None` when no relay of the plan's regions
/// is known below the load limit. `turn` takes relays near the best in
/// turn; `time` is left out when `None`.
///
/// A relay's score is the median round-trip time from the asker's network
/// there, plus a penalty for load: none up to `penalty_from`, rising to
/// `penalty_max` at a full core. A relay above `out_above` is not given.
/// `first` and `second` are the best by score, in turn among those within
/// `near` of the best; `third` a relay with no time from the asker's
/// network yet, of `first`'s region first, so that the asker's race
/// measures it. The failovers are the best relay of each of the next two
/// regions other than `first`'s. For a network no relay has a time for,
/// the score is the region's place in the plan and the load.
pub fn answer(asking: &Asking, asker: Asker, turn: usize, time: Option<u64>) -> Option<Answer> {
    let plan = asking.plan;
    let limits = asking.limits;
    let relays = asking.relays;
    let out = limits.out_above.saturating_mul(10);
    let from = limits.penalty_from.saturating_mul(10).min(999);
    let penalty_max = limits.penalty_max.as_secs_f32() * 1000.0;
    // The relays that may be given, in the relays' order, which is by
    // name: each with its region's place in the plan, its penalty for load
    // and its time from the asker's network, in milliseconds.
    #[derive(Clone, Copy)]
    struct Candidate {
        at: usize,
        rank: usize,
        penalty: f32,
        time: Option<f32>,
    }
    let mut pool: Vec<Candidate> = Vec::with_capacity(relays.len());
    let mut timed = false;
    for (at, relay) in relays.iter().enumerate() {
        if relay.load > out {
            continue;
        }
        let Some(rank) = plan
            .regions
            .iter()
            .position(|region| *region == relay.region)
        else {
            continue;
        };
        let penalty = if relay.load <= from {
            0.0
        } else {
            penalty_max * ((relay.load - from) as f32 / (1000 - from) as f32).min(1.0)
        };
        let time = asking
            .times
            .get(at)
            .copied()
            .flatten()
            .map(|figure| figure.median_us as f32 / 1000.0);
        timed |= time.is_some();
        pool.push(Candidate {
            at,
            rank,
            penalty,
            time,
        });
    }
    if pool.is_empty() {
        return None;
    }
    // By time where a relay has one, the others not at all; by region and
    // load where none has.
    let score = |candidate: &Candidate| -> f32 {
        match candidate.time {
            Some(time) => time + candidate.penalty,
            None if timed => f32::INFINITY,
            None => candidate.rank as f32 * REGION_APART_MS + candidate.penalty,
        }
    };
    let near = limits.near.as_secs_f32() * 1000.0;
    // Positions in `pool` taken so far.
    let mut taken: Vec<usize> = Vec::with_capacity(3);
    // Those within `near` of the best not taken: positions in `pool`, how
    // many of them have the best score, and the best score.
    struct Near {
        list: Vec<usize>,
        at_best: usize,
        best: f32,
    }
    let near_ones = |taken: &[usize]| -> Near {
        let best = pool
            .iter()
            .enumerate()
            .filter(|(position, _)| !taken.contains(position))
            .map(|(_, candidate)| score(candidate))
            .fold(f32::INFINITY, f32::min);
        if best == f32::INFINITY {
            return Near {
                list: Vec::new(),
                at_best: 0,
                best,
            };
        }
        let mut at_best = 0;
        let list = pool
            .iter()
            .enumerate()
            .filter(|(position, candidate)| {
                let score = score(candidate);
                at_best += usize::from(score == best && !taken.contains(position));
                score <= best + near && !taken.contains(position)
            })
            .map(|(position, _)| position)
            .collect();
        Near {
            list,
            at_best,
            best,
        }
    };
    // In turn among those near the best; the list is kept while the best
    // stays, as when several share it.
    let mut held = near_ones(&taken);
    let mut take_near = |taken: &mut Vec<usize>| -> bool {
        if held.list.is_empty() {
            return false;
        }
        let position = held.list.remove(turn % held.list.len());
        taken.push(position);
        // The last of the best taken: the best is now another, farther.
        if score(&pool[position]) == held.best {
            held.at_best -= 1;
            if held.at_best == 0 {
                held = near_ones(taken);
            }
        }
        true
    };
    take_near(&mut taken);
    take_near(&mut taken);
    // Third: a relay with no time yet, of the first's region first.
    if timed && taken.len() == 2 {
        let first_rank = pool[taken[0]].rank;
        let untimed = pool
            .iter()
            .enumerate()
            .filter(|(_, candidate)| candidate.time.is_none())
            .min_by(|(_, a), (_, b)| {
                (a.rank != first_rank, a.rank)
                    .cmp(&(b.rank != first_rank, b.rank))
                    .then(a.penalty.total_cmp(&b.penalty))
            });
        if let Some((position, _)) = untimed {
            taken.push(position);
        }
    }
    while taken.len() < 3 && take_near(&mut taken) {}
    // Fewer than three with a score: the others, by region and load.
    while taken.len() < 3 {
        let next = pool
            .iter()
            .enumerate()
            .filter(|(position, _)| !taken.contains(position))
            .min_by(|(_, a), (_, b)| a.rank.cmp(&b.rank).then(a.penalty.total_cmp(&b.penalty)));
        let Some((position, _)) = next else { break };
        taken.push(position);
    }
    // The failovers: the best of each region other than the first's, in
    // the plan's order; by time where it has one. One pass, the first of
    // equals kept.
    let first_rank = pool[taken[0]].rank;
    let key = |candidate: &Candidate| match candidate.time {
        Some(time) => (0, time + candidate.penalty),
        None => (1, candidate.penalty),
    };
    let mut best: Vec<Option<(usize, (u8, f32))>> = vec![None; plan.regions.len()];
    for (position, candidate) in pool.iter().enumerate() {
        if candidate.rank == first_rank || taken.contains(&position) {
            continue;
        }
        let new = key(candidate);
        let held = &mut best[candidate.rank];
        if held.is_none_or(|(_, old)| new.0.cmp(&old.0).then(new.1.total_cmp(&old.1)).is_lt()) {
            *held = Some((position, new));
        }
    }
    let chosen: Vec<usize> = taken.iter().map(|&position| pool[position].at).collect();
    let failover: Vec<usize> = best
        .iter()
        .flatten()
        .map(|(position, _)| pool[*position].at)
        .take(2)
        .collect();
    let enroll = match asker {
        Asker::Born => plan.enroll.as_ref(),
        Asker::Enrolled => None,
    };
    Some(Answer {
        text: write_answer(asking, &chosen, &failover, enroll, time),
        first: chosen[0],
    })
}

/// A relay that drains, as it asks a director where to send its devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Draining<'a> {
    /// Its full name, as its certificate gives it.
    pub name: &'a str,
    /// A core relay; else a relay below, a concentrator.
    pub core_relay: bool,
    /// Its region, where it reports one.
    pub region: Option<&'a str>,
}

/// What a relay that drains asks for.
pub const DRAIN_REQUEST: &[u8] = b"drain";

/// The answer for a relay that drains: where to send its devices, which it
/// does to `first`, `second` and `third` in turn; or `None` when no relay
/// may take them.
///
/// Only relays of the same level or higher are given: core relays to a
/// core relay, concentrators and core relays to a concentrator; never the
/// relay itself, one that drains (not in `asking.relays`), one above
/// `out_above`, or one of a region the plan does not name. `first` to
/// `third` come from the relay's own region if another relay there may be
/// given, else from the first region of the plan that has one: those with
/// room (load up to `penalty_from`) in turn, starting `turn` along, then
/// the others by load. The failovers are the least loaded relay of each of
/// the next two regions, the relay's own region first, then the plan's
/// order.
pub fn drain_answer(
    asking: &Asking,
    draining: &Draining,
    turn: usize,
    time: Option<u64>,
) -> Option<Answer> {
    let limits = asking.limits;
    let out = limits.out_above.saturating_mul(10);
    let from = limits.penalty_from.saturating_mul(10).min(999);
    let regions = &asking.plan.regions;
    // The relay's own region first, then the plan's order.
    let rank = |region: &str| -> Option<usize> {
        let at = regions.iter().position(|named| named == region)?;
        Some(if draining.region == Some(region) {
            0
        } else {
            at + 1
        })
    };
    // The relays that may be given: where each is in `asking.relays`, its
    // region's rank and its load.
    let mut pool: Vec<(usize, usize, u32)> = Vec::new();
    for (at, relay) in asking.relays.iter().enumerate() {
        if relay.place.name == draining.name || relay.load > out {
            continue;
        }
        if draining.core_relay
            && !matches!(
                device_auth::identity_of_name(&relay.place.name),
                Some(device_auth::Identity::Server {
                    role: device_auth::ServerRole::CoreRelay,
                    ..
                })
            )
        {
            continue;
        }
        if let Some(rank) = rank(&relay.region) {
            pool.push((at, rank, relay.load));
        }
    }
    let nearest = pool.iter().map(|&(_, rank, _)| rank).min()?;
    let (mut room, mut full): (Vec<_>, Vec<_>) = pool
        .iter()
        .filter(|&&(_, rank, _)| rank == nearest)
        .partition(|&&(_, _, load)| load <= from);
    if !room.is_empty() {
        let start = turn % room.len();
        room.rotate_left(start);
    }
    full.sort_by_key(|&&(_, _, load)| load);
    let chosen: Vec<usize> = room
        .into_iter()
        .chain(full)
        .map(|&(at, _, _)| at)
        .take(3)
        .collect();
    // The least loaded of each further region, the first of equals.
    let mut best: BTreeMap<usize, (usize, u32)> = BTreeMap::new();
    for &(at, rank, load) in &pool {
        if rank == nearest {
            continue;
        }
        let held = best.entry(rank).or_insert((at, load));
        if load < held.1 {
            *held = (at, load);
        }
    }
    let failover: Vec<usize> = best.values().map(|&(at, _)| at).take(2).collect();
    Some(Answer {
        text: write_answer(asking, &chosen, &failover, None, time),
        first: chosen[0],
    })
}

/// An answer's JSON: the relays `chosen`, at most three, and the
/// `failover`, each by its place in `asking.relays`.
fn write_answer(
    asking: &Asking,
    chosen: &[usize],
    failover: &[usize],
    enroll: Option<&Place>,
    time: Option<u64>,
) -> String {
    let places = |list: &[usize]| -> Vec<&Place> {
        list.iter().map(|&at| &asking.relays[at].place).collect()
    };
    let mut out = String::with_capacity(1024);
    out.push_str("{\"version\":1,\"valid_for\":");
    out.push_str(&asking.plan.valid_for.to_string());
    for (key, place) in ["first", "second", "third"].iter().zip(places(chosen)) {
        out.push_str(&format!(",\"{key}\":"));
        put_place(&mut out, place);
    }
    out.push_str(",\"failover\":[");
    put_places(&mut out, &places(failover));
    out.push(']');
    if let Some(enroll) = enroll {
        out.push_str(",\"enroll\":");
        put_place(&mut out, enroll);
    }
    out.push_str(",\"directors\":[");
    put_places(&mut out, &asking.directors.iter().collect::<Vec<_>>());
    out.push(']');
    if let Some(time) = time {
        out.push_str(",\"time\":");
        out.push_str(&time.to_string());
    }
    out.push('}');
    out
}

/// A list of directors as a director's answer gives it, in an object of its
/// own: `{"directors":[{"address":...,"address6":...,"name":...}]}`, each
/// address only where the director has one. A core relay gives a device this
/// when it asks (`.relay/directors`).
pub fn directors_json(directors: &[state::DirectorPlace]) -> String {
    let places: Vec<Place> = directors
        .iter()
        .map(|director| Place {
            address: director.addresses.iter().copied().find(SocketAddr::is_ipv4),
            address6: director.addresses.iter().copied().find(SocketAddr::is_ipv6),
            name: director.name.clone(),
            core: None,
        })
        .collect();
    let mut out = String::with_capacity(32 + places.len() * 96);
    out.push_str("{\"directors\":[");
    put_places(&mut out, &places.iter().collect::<Vec<_>>());
    out.push_str("]}");
    out
}

fn put_places(out: &mut String, places: &[&Place]) {
    for (at, place) in places.iter().enumerate() {
        if at > 0 {
            out.push(',');
        }
        put_place(out, place);
    }
}

fn put_place(out: &mut String, place: &Place) {
    out.push('{');
    let mut first = true;
    let mut key = |out: &mut String, key: &str| {
        if !first {
            out.push(',');
        }
        first = false;
        out.push('"');
        out.push_str(key);
        out.push_str("\":");
    };
    if let Some(address) = place.address {
        key(out, "address");
        put_string(out, &address.to_string());
    }
    if let Some(address) = place.address6 {
        key(out, "address6");
        put_string(out, &address.to_string());
    }
    key(out, "name");
    put_string(out, &place.name);
    if let Some(core) = place.core {
        key(out, "core");
        out.push_str(&core.to_string());
    }
    out.push('}');
}

/// A JSON string: quotes, backslashes and control characters escaped.
fn put_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// How many new connections the director takes, counted before any
/// handshake work (`moqt_quic::gate`): beyond either limit a connection is
/// refused at once, and its asker tries the next director.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// From one address, a minute. Many devices may share one address
    /// behind a provider's NAT, so above the door's 30.
    pub per_address: u32,
    /// In all, a second.
    pub per_second: u32,
    /// A relay core that has reported nothing for this long is not given.
    pub silent_after: Duration,
    /// A relay core whose load is above this, in percent, is not given.
    pub out_above: u32,
    /// Up to this load, in percent, a relay's score has no penalty.
    pub penalty_from: u32,
    /// The penalty of a full relay core, rising evenly from
    /// `penalty_from`.
    pub penalty_max: Duration,
    /// Relays whose scores are this close to the best are taken in turn.
    pub near: Duration,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            per_address: 60,
            per_second: 1000,
            silent_after: Duration::from_secs(15),
            out_above: 90,
            penalty_from: 70,
            penalty_max: Duration::from_millis(200),
            near: Duration::from_millis(5),
        }
    }
}

/// How long the director answers from one list of the relays it knows
/// before it builds the list again: building it copies every relay, which
/// at a few thousand relays cost more than the rest of an answer.
const KNOWN_FOR: Duration = Duration::from_millis(100);

/// The relays to give, and the relay of each session.
struct Known {
    relays: Vec<KnownRelay>,
    by_session: HashMap<u64, usize>,
}

/// How often the director builds its list of directors again, and sends
/// it where it has changed.
const LIST_EVERY: Duration = Duration::from_millis(500);

/// The tracks followed on a relay core's session: its state, and its
/// round-trip times.
#[derive(Default)]
struct Followed {
    state: Option<(Option<u8>, moqt_quic::Subscription)>,
    times: Option<moqt_quic::Subscription>,
}

/// A track a relay core publishes that the director takes.
enum Wanted {
    State(Option<u8>),
    Times,
}

/// What a relay core last reported, and on which session.
struct Reported {
    state: state::State,
    at: Instant,
    session: u64,
    /// Askers sent to it as `first` since this state.
    sent: Cell<u64>,
}

impl Reported {
    /// The core's load in thousandths ([`KnownRelay::load`]).
    fn load(&self) -> u32 {
        let state = &self.state;
        let cpu = (state.cpu.max(0.0) * 1000.0)
            .round()
            .min(f64::from(u32::MAX)) as u32;
        let sessions = match state.max_sessions {
            Some(max) if max > 0 => {
                let held = state.sessions.saturating_add(self.sent.get());
                u32::try_from(held.saturating_mul(1000) / max).unwrap_or(u32::MAX)
            }
            _ => 0,
        };
        cpu.max(sessions)
    }
}

/// The director: its plan, the relays' states and its clock.
pub struct Director {
    plan: RefCell<Plan>,
    /// Each relay core's last state, by the relay's name and the core.
    relays: RefCell<BTreeMap<(String, Option<u8>), Reported>>,
    /// Numbers the relays' sessions, to forget a core with its session.
    sessions: Cell<u64>,
    /// The relays to give, as built last, and when ([`KNOWN_FOR`]).
    known: RefCell<Option<(Instant, Rc<Known>)>>,
    clock: moqt_quic::Clock,
    /// Spreads askers over the home region's relays.
    turn: Cell<usize>,
    /// The factory CA's name, to tell a birth certificate by its issuer.
    factory_subject: Vec<u8>,
    limits: Limits,
    gate: RefCell<moqt_quic::gate::Gate>,
    /// This director, as askers and relays reach it.
    own: RefCell<Option<state::DirectorPlace>>,
    /// The directors that joined this one, by name: where each is, and on
    /// which session.
    joined: RefCell<BTreeMap<String, (Vec<SocketAddr>, u64)>>,
    /// Every director known, and whether this one leaves: what its
    /// directors track says.
    list: tokio::sync::watch::Sender<Rc<state::Directors>>,
    /// The same directors, as answers give them.
    places: RefCell<Rc<Vec<Place>>>,
    /// The relay cores' round-trip times, by network.
    times: RefCell<times::Store>,
    leaving: Cell<bool>,
    /// The handshakes since the start, askers', relays' and other
    /// directors', by the key exchange they chose.
    pub handshakes: moqt_quic::KeyExchangeCounts,
}

impl Director {
    pub fn new(
        plan: Plan,
        factory: &[u8],
        clock: moqt_quic::Clock,
        limits: Limits,
    ) -> Result<Rc<Director>, String> {
        let (_, certificate) = x509_parser::parse_x509_certificate(factory)
            .map_err(|_| "the factory CA's certificate is unreadable".to_string())?;
        Ok(Rc::new(Director {
            plan: RefCell::new(plan),
            relays: RefCell::new(BTreeMap::new()),
            sessions: Cell::new(0),
            known: RefCell::new(None),
            clock,
            turn: Cell::new(0),
            factory_subject: certificate.subject().as_raw().to_vec(),
            limits,
            gate: RefCell::new(moqt_quic::gate::Gate::new(
                limits.per_address,
                limits.per_second,
            )),
            own: RefCell::new(None),
            joined: RefCell::new(BTreeMap::new()),
            list: tokio::sync::watch::Sender::new(Rc::new(state::Directors::default())),
            places: RefCell::new(Rc::new(Vec::new())),
            times: RefCell::new(times::Store::default()),
            leaving: Cell::new(false),
            handshakes: moqt_quic::KeyExchangeCounts::default(),
        }))
    }

    /// The round-trip times the relays reported for `address`'s network,
    /// by relay ([`times::Store::at`]).
    pub fn times_at(&self, address: IpAddr) -> Vec<(String, times::Figure)> {
        let mut found: Vec<(String, times::Figure)> = self
            .times
            .borrow()
            .at(address)
            .into_iter()
            .map(|(relay, figure)| (relay.to_string(), figure))
            .collect();
        found.sort_by(|a, b| a.0.cmp(&b.0));
        found
    }

    /// How many round-trip figures the director keeps, for every network
    /// and relay core.
    pub fn times_kept(&self) -> usize {
        self.times.borrow().len()
    }

    /// Where this director is: the name in its certificate and the
    /// addresses askers and relays are to use. It is first in its own list.
    pub fn set_own(&self, name: String, addresses: Vec<SocketAddr>) {
        *self.own.borrow_mut() = Some(state::DirectorPlace { name, addresses });
        self.refresh_list();
    }

    /// Every director known: this one first, then by name those that joined
    /// it and those its relays hold a session with.
    pub fn directors(&self) -> Vec<state::DirectorPlace> {
        let own = self.own.borrow().clone();
        let mut others: BTreeMap<String, Vec<SocketAddr>> = BTreeMap::new();
        for (name, (addresses, _)) in self.joined.borrow().iter() {
            others.insert(name.clone(), addresses.clone());
        }
        let silent_after = self.limits.silent_after;
        for reported in self.relays.borrow().values() {
            if reported.at.elapsed() > silent_after {
                continue;
            }
            for place in &reported.state.directors {
                others
                    .entry(place.name.clone())
                    .or_insert_with(|| place.addresses.clone());
            }
        }
        if let Some(own) = &own {
            others.remove(&own.name);
        }
        own.into_iter()
            .chain(
                others
                    .into_iter()
                    .filter(|(_, addresses)| !addresses.is_empty())
                    .map(|(name, addresses)| state::DirectorPlace { name, addresses }),
            )
            .collect()
    }

    /// Builds the list of directors again, and has it sent where it changed.
    fn refresh_list(&self) {
        let new = state::Directors {
            list: self.directors(),
            leaving: self.leaving.get(),
        };
        let places: Vec<Place> = new
            .list
            .iter()
            .map(|director| Place {
                address: director.addresses.iter().copied().find(SocketAddr::is_ipv4),
                address6: director.addresses.iter().copied().find(SocketAddr::is_ipv6),
                name: director.name.clone(),
                core: None,
            })
            .collect();
        self.list.send_if_modified(|old| {
            let changed = **old != new;
            if changed {
                *old = Rc::new(new);
                *self.places.borrow_mut() = Rc::new(places);
            }
            changed
        });
    }

    /// Says on its track, to every relay and the director it joined, that
    /// this director leaves: they drop it at once. It goes on answering
    /// until its endpoint is closed; give the word a moment to arrive
    /// first.
    pub fn leave(&self) {
        self.leaving.set(true);
        self.refresh_list();
    }

    /// Joins the director at `address` for as long as the task runs: any
    /// director of the network, by the certificate it shows (`config` from
    /// `moqt_quic::client_config_for_any`, with this director's own
    /// certificate). It publishes this director on the directors track
    /// there, so that the other tells its relays, and says so when it
    /// leaves. After any end it connects again after a random wait that
    /// doubles, up to a minute.
    pub async fn join(
        self: Rc<Self>,
        endpoint: quinn::Endpoint,
        config: quinn::ClientConfig,
        address: SocketAddr,
    ) {
        let mut window = Duration::from_secs(1);
        while !self.leaving.get() {
            if let Some((session, _)) =
                report::connect(&endpoint, &config, address, "director").await
            {
                window = Duration::from_secs(1);
                self.joined_on(&session).await;
                session.close(moqt_quic::moqt::session_error::NO_ERROR, "joined");
            }
            if self.leaving.get() {
                break;
            }
            tokio::time::sleep(moqt_location::jitter(window)).await;
            window = (window * 2).min(Duration::from_secs(60));
        }
    }

    /// Publishes this director on `session`, and that it leaves when it
    /// does. Returns when it has said so, or the session ends.
    async fn joined_on(&self, session: &moqt_quic::Session) {
        let mut changes = self.list.subscribe();
        let published = session
            .publish(
                state::list_namespace(),
                state::LIST.to_vec(),
                state::LIST_ALIAS,
                Parameters::default(),
                Vec::new(),
            )
            .await;
        let Ok(mut publication) = published else {
            return;
        };
        let mut group = 0;
        loop {
            let own = state::Directors {
                list: self.own.borrow().iter().cloned().collect(),
                leaving: self.leaving.get(),
            };
            if state::send(session, state::LIST_ALIAS, group, &own.encode())
                .await
                .is_err()
                || own.leaving
            {
                return;
            }
            group += 1;
            tokio::select! {
                changed = changes.changed() => if changed.is_err() { return },
                _ = publication.ended() => return,
            }
        }
    }

    /// Takes a new plan, for the answers from now on.
    pub fn set_plan(&self, plan: Plan) {
        *self.plan.borrow_mut() = plan;
    }

    /// The relays to give now, in name order: each relay that has a core
    /// that reported within `silent_after` and does not drain; for one with
    /// several cores, the core with the least load, then the fewest
    /// sessions.
    pub fn known_relays(&self) -> Vec<KnownRelay> {
        let mut relays: Vec<KnownRelay> = Vec::new();
        let mut fewest: Vec<(u32, u64)> = Vec::new();
        let silent_after = self.limits.silent_after;
        for ((name, core), reported) in self.relays.borrow().iter() {
            let state = &reported.state;
            if reported.at.elapsed() > silent_after || state.draining {
                continue;
            }
            let at = match relays.last() {
                Some(last) if &last.place.name == name => relays.len() - 1,
                _ => {
                    relays.push(KnownRelay {
                        place: Place {
                            address: state.addresses.iter().copied().find(SocketAddr::is_ipv4),
                            address6: state.addresses.iter().copied().find(SocketAddr::is_ipv6),
                            name: name.clone(),
                            core: None,
                        },
                        region: state.region.clone(),
                        load: u32::MAX,
                        state_core: *core,
                    });
                    fewest.push((u32::MAX, u64::MAX));
                    relays.len() - 1
                }
            };
            let load = reported.load();
            if (load, state.sessions) < fewest[at] {
                fewest[at] = (load, state.sessions);
                let relay = &mut relays[at];
                relay.load = load;
                relay.state_core = *core;
                relay.place.core = if state.cores > 1 {
                    core.map(u64::from)
                } else {
                    None
                };
            }
        }
        relays
    }

    /// [`Director::known_relays`], with each relay's sessions, built
    /// again at most every [`KNOWN_FOR`] and at once after a relay's
    /// session ended.
    fn relays_to_give(&self) -> Rc<Known> {
        let mut known = self.known.borrow_mut();
        match &*known {
            Some((built, relays)) if built.elapsed() < KNOWN_FOR => relays.clone(),
            _ => {
                let relays = self.known_relays();
                let mut by_session = HashMap::with_capacity(relays.len());
                let reports = self.relays.borrow();
                for ((name, _), reported) in reports.iter() {
                    if let Ok(at) = relays.binary_search_by(|relay| relay.place.name.cmp(name)) {
                        by_session.insert(reported.session, at);
                    }
                }
                let fresh = Rc::new(Known { relays, by_session });
                *known = Some((Instant::now(), fresh.clone()));
                fresh
            }
        }
    }

    /// Takes a relay's state track, or a director's join, on an
    /// established MoQT connection, for as long as it lasts. Only a core
    /// relay, a concentrator or a director with a certificate from the
    /// working issuer is taken, under the name in that certificate.
    async fn follow_peer(self: Rc<Self>, connection: quinn::Connection) {
        let shown = connection
            .peer_identity()
            .and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok())
            .and_then(|chain| chain.first().map(|certificate| certificate.to_vec()));
        let enrolled =
            shown.as_deref().and_then(|shown| self.asker(shown)) == Some(Asker::Enrolled);
        let (name, relay) = match device_auth::peer_identity(&connection) {
            Some(device_auth::Identity::Server {
                role: role @ (device_auth::ServerRole::CoreRelay | device_auth::ServerRole::Relay),
                name,
            }) if enrolled => (device_auth::server_name(role, &name), true),
            Some(device_auth::Identity::Server {
                role: role @ device_auth::ServerRole::Director,
                name,
            }) if enrolled => (device_auth::server_name(role, &name), false),
            _ => {
                connection.close(
                    UNAUTHORIZED.into(),
                    b"only relays and directors report here",
                );
                return;
            }
        };
        let options = vec![moqt_quic::implementation_option()];
        let Ok(session) =
            moqt_quic::Session::start(connection, moqt_quic::moqt::session::Role::Server, options)
                .await
        else {
            return;
        };
        let id = self.sessions.get() + 1;
        self.sessions.set(id);
        if relay {
            tokio::select! {
                () = self.follow_relay(&name, &session, id) => {}
                () = self.tell(&session) => {}
            }
            self.relays
                .borrow_mut()
                .retain(|_, reported| reported.session != id);
            self.times.borrow_mut().forget(id);
            *self.known.borrow_mut() = None;
        } else {
            self.follow_director(&name, &session, id).await;
            self.joined
                .borrow_mut()
                .retain(|_, (_, session)| *session != id);
        }
        self.refresh_list();
    }

    /// Takes a relay core's one state track and one times track on
    /// `session`, and what they carry, until the session ends; anything
    /// else is refused.
    async fn follow_relay(&self, name: &str, session: &moqt_quic::Session, id: u64) {
        let mut followed = Followed::default();
        loop {
            let incoming = tokio::select! {
                incoming = session.accept_request() => incoming,
                () = self.states(name, &mut followed, session, id) => break,
            };
            let Ok(incoming) = incoming else { break };
            let Ok(Some(request)) = incoming.request().await else {
                continue;
            };
            let wanted = match &request.message {
                Message::Publish {
                    namespace,
                    name: track,
                    ..
                } if track == state::TRACK && followed.state.is_none() => {
                    state::core_of(namespace).map(Wanted::State)
                }
                Message::Publish {
                    namespace,
                    name: track,
                    ..
                } if track == times::TRACK
                    && followed.times.is_none()
                    && times::is_namespace(namespace) =>
                {
                    Some(Wanted::Times)
                }
                _ => None,
            };
            let Some(wanted) = wanted else {
                let refused = moqt_quic::refusal(
                    moqt_quic::moqt::request_error::NOT_SUPPORTED,
                    "one state track and one times track a session",
                );
                let _ = request.reject(refused).await;
                continue;
            };
            if let Ok(subscription) = request.accept_publish(Parameters::default()).await {
                match wanted {
                    Wanted::State(core) => followed.state = Some((core, subscription)),
                    Wanted::Times => followed.times = Some(subscription),
                }
            }
        }
    }

    /// Publishes the directors track on a relay core's `session`: the list
    /// now, and again each time it changes. Waits for ever once it cannot,
    /// as with a relay that takes no such track.
    async fn tell(&self, session: &moqt_quic::Session) {
        let mut changes = self.list.subscribe();
        let published = session
            .publish(
                state::list_namespace(),
                state::LIST.to_vec(),
                state::LIST_ALIAS,
                Parameters::default(),
                Vec::new(),
            )
            .await;
        if let Ok(mut publication) = published {
            let mut group = 0;
            loop {
                let list = changes.borrow_and_update().clone();
                if state::send(session, state::LIST_ALIAS, group, &list.encode())
                    .await
                    .is_err()
                {
                    break;
                }
                group += 1;
                tokio::select! {
                    changed = changes.changed() => if changed.is_err() { break },
                    _ = publication.ended() => break,
                }
            }
        }
        std::future::pending().await
    }

    /// Takes a joining director's one directors track on `session`, and
    /// from it the joining director's own place, under the name in its
    /// certificate; others it names are not taken. Returns when the
    /// session ends or the director says it leaves.
    async fn follow_director(&self, name: &str, session: &moqt_quic::Session, id: u64) {
        let mut followed = None;
        loop {
            let next = tokio::select! {
                incoming = session.accept_request() => Err(incoming),
                payload = state::next_payload(session, &mut followed) => Ok(payload),
            };
            let incoming = match next {
                Ok(payload) => {
                    let Some(directors) = state::Directors::decode(&payload) else {
                        continue;
                    };
                    if directors.leaving {
                        return;
                    }
                    if let Some(own) = directors.list.into_iter().find(|place| place.name == name) {
                        self.joined
                            .borrow_mut()
                            .insert(name.to_string(), (own.addresses, id));
                        self.refresh_list();
                    }
                    continue;
                }
                Err(incoming) => incoming,
            };
            let Ok(incoming) = incoming else { return };
            let Ok(Some(request)) = incoming.request().await else {
                continue;
            };
            let wanted = followed.is_none()
                && matches!(
                    &request.message,
                    Message::Publish { namespace, name: track, .. }
                        if *namespace == state::list_namespace() && track == state::LIST
                );
            if !wanted {
                let refused = moqt_quic::refusal(
                    moqt_quic::moqt::request_error::NOT_SUPPORTED,
                    "one directors track a session",
                );
                let _ = request.reject(refused).await;
                continue;
            }
            if let Ok(subscription) = request.accept_publish(Parameters::default()).await {
                followed = Some(subscription);
            }
        }
    }

    /// Reads the states of the track followed on `session`, if any, until
    /// it ends; waits for ever while there is none.
    async fn states(
        &self,
        name: &str,
        followed: &mut Followed,
        session: &moqt_quic::Session,
        id: u64,
    ) {
        let Some((core, subscription)) = &mut followed.state else {
            return std::future::pending().await;
        };
        let times = followed.times.as_ref().map(|times| times.track_alias);
        loop {
            let stream = tokio::select! {
                stream = session.accept_subgroup() => stream,
                _ = subscription.done() => return,
            };
            let Ok(mut stream) = stream else { return };
            let alias = stream.header.track_alias;
            if alias != subscription.track_alias && Some(alias) != times {
                stream.stop(0);
                continue;
            }
            let Ok(Some(received)) = stream.next().await else {
                continue;
            };
            let moqt_quic::moqt::ObjectContent::Payload(payload) = received.object.content else {
                continue;
            };
            if alias != subscription.track_alias {
                if let Some(times) = times::Times::decode(payload) {
                    self.times.borrow_mut().take(name, id, times);
                }
                continue;
            }
            if let Some(state) = state::State::decode(payload) {
                self.relays.borrow_mut().insert(
                    (name.to_string(), *core),
                    Reported {
                        state,
                        at: Instant::now(),
                        session: id,
                        sent: Cell::new(0),
                    },
                );
            }
        }
    }

    /// Who showed `certificate`, which TLS has checked against our roots.
    fn asker(&self, certificate: &[u8]) -> Option<Asker> {
        let (_, certificate) = x509_parser::parse_x509_certificate(certificate).ok()?;
        Some(if certificate.issuer().as_raw() == self.factory_subject {
            Asker::Born
        } else {
            Asker::Enrolled
        })
    }

    /// Serves askers on `endpoint` until it closes.
    pub async fn serve(self: Rc<Self>, endpoint: quinn::Endpoint) {
        let mut tick = tokio::time::interval(LIST_EVERY);
        loop {
            let incoming = tokio::select! {
                incoming = endpoint.accept() => incoming,
                _ = tick.tick() => {
                    self.refresh_list();
                    continue;
                }
            };
            let Some(incoming) = incoming else { break };
            let from = incoming.remote_address().ip();
            let said = self.gate.borrow_mut().admit(from);
            match said {
                moqt_quic::gate::Admit::Yes => {}
                moqt_quic::gate::Admit::AddressFull { first } => {
                    if first {
                        moqt_quic::esay!(
                            "director: {from} is at its limit of {} a minute",
                            self.limits.per_address
                        );
                    }
                    incoming.refuse();
                    continue;
                }
                moqt_quic::gate::Admit::TotalFull { report } => {
                    if report {
                        moqt_quic::esay!(
                            "director: at its limit of {} connections a second",
                            self.limits.per_second
                        );
                    }
                    incoming.refuse();
                    continue;
                }
            }
            let director = self.clone();
            tokio::task::spawn_local(async move {
                let Ok(connection) = incoming.await else {
                    return;
                };
                director.handshakes.count(&connection);
                let protocol = connection
                    .handshake_data()
                    .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                    .and_then(|data| data.protocol);
                if protocol.as_deref() == Some(moqt_quic::moqt::ALPN) {
                    director.follow_peer(connection).await;
                } else {
                    director.answer_one(connection).await;
                }
            });
        }
    }

    async fn answer_one(&self, connection: quinn::Connection) {
        let shown = connection
            .peer_identity()
            .and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok())
            .and_then(|chain| chain.first().map(|certificate| certificate.to_vec()));
        let Some(asker) = shown.as_deref().and_then(|shown| self.asker(shown)) else {
            connection.close(UNAUTHORIZED.into(), b"a certificate is needed");
            return;
        };
        let known = self.relays_to_give();
        let relays = &known.relays;
        if relays.is_empty() {
            connection.close(NO_RELAY.into(), b"no relay known yet");
            return;
        }
        let asked = tokio::time::timeout(REQUEST_WAIT, async {
            let (send, mut recv) = connection.accept_bi().await.ok()?;
            let request = recv.read_to_end(MAX_REQUEST).await.ok()?;
            Some((send, request))
        })
        .await;
        let Ok(Some((mut send, request))) = asked else {
            connection.close(0u32.into(), b"no request");
            return;
        };
        let turn = self.turn.get();
        self.turn.set(turn.wrapping_add(1));
        let time = self.clock.synchronised().then(now_ms);
        let directors = self.places.borrow().clone();
        // A relay that drains, by its certificate, asks where to send its
        // devices. A device's question costs no look at its certificate.
        let draining = if request == DRAIN_REQUEST && asker == Asker::Enrolled {
            match device_auth::peer_identity(&connection) {
                Some(device_auth::Identity::Server {
                    role:
                        role @ (device_auth::ServerRole::CoreRelay | device_auth::ServerRole::Relay),
                    name,
                }) => Some((device_auth::server_name(role, &name), role)),
                _ => None,
            }
        } else {
            None
        };
        if let Some((name, role)) = draining {
            let region = self
                .relays
                .borrow()
                .iter()
                .find(|((reported, _), _)| *reported == name)
                .map(|(_, reported)| reported.state.region.clone());
            let answered = {
                let plan = self.plan.borrow();
                let asking = Asking {
                    plan: &plan,
                    relays,
                    directors: &directors,
                    times: &[],
                    limits: &self.limits,
                };
                let draining = Draining {
                    name: &name,
                    core_relay: role == device_auth::ServerRole::CoreRelay,
                    region: region.as_deref(),
                };
                drain_answer(&asking, &draining, turn, time)
            };
            let Some(answered) = answered else {
                connection.close(NO_RELAY.into(), b"no relay to drain to");
                return;
            };
            if send.write_all(answered.text.as_bytes()).await.is_ok() && send.finish().is_ok() {
                let _ = tokio::time::timeout(REQUEST_WAIT, connection.closed()).await;
            }
            return;
        }
        // The time from the asker's network at each relay: at a relay of
        // several cores, the core with the most connections there.
        let mut from: Vec<Option<times::Figure>> = Vec::new();
        self.times
            .borrow()
            .each_at(connection.remote_address().ip(), |session, figure| {
                let Some(&at) = known.by_session.get(&session) else {
                    return;
                };
                if from.is_empty() {
                    from.resize(relays.len(), None);
                }
                if from[at].is_none_or(|held| figure.connections > held.connections) {
                    from[at] = Some(figure);
                }
            });
        // The plan is borrowed for the answer alone, not while it is sent,
        // so that a new plan can be taken meanwhile.
        let answered = {
            let plan = self.plan.borrow();
            let asking = Asking {
                plan: &plan,
                relays,
                directors: &directors,
                times: &from,
                limits: &self.limits,
            };
            answer(&asking, asker, turn, time)
        };
        let Some(answered) = answered else {
            connection.close(
                NO_RELAY.into(),
                b"no relay of the plan's regions below its limit",
            );
            return;
        };
        // Counted as a session there until the core's next state.
        let first = &relays[answered.first];
        if let Some(reported) = self
            .relays
            .borrow()
            .get(&(first.place.name.clone(), first.state_core))
        {
            reported.sent.set(reported.sent.get() + 1);
        }
        let text = answered.text;
        if send.write_all(text.as_bytes()).await.is_ok() && send.finish().is_ok() {
            // The asker closes once it has read the answer.
            let _ = tokio::time::timeout(REQUEST_WAIT, connection.closed()).await;
        }
    }
}

/// The application close code for an asker that showed no certificate.
pub const UNAUTHORIZED: u32 = 0x1;

/// The application close code when the director knows no relay to give.
pub const NO_RELAY: u32 = 0x2;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since| u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or_default()
}

/// The director's QUIC configuration: its own certificate, whatever
/// `credentials` hold at each handshake, so a renewed one is shown at once,
/// and a certificate required of every asker, from the working
/// issuer or, for a device or relay not yet enrolled, from the factory CA.
/// It speaks its own protocol and MoQT, for the relays' states, and takes
/// the key exchanges in `key_exchange`, as a relay does.
pub fn server_config(
    credentials: &moqt_quic::Credentials,
    issuer: CertificateDer<'static>,
    factory: CertificateDer<'static>,
    key_exchange: moqt_quic::KeyExchange,
) -> Result<quinn::ServerConfig, ConfigError> {
    let provider = moqt_quic::provider(key_exchange);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(issuer)?;
    roots.add(factory)?;
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .allow_unauthenticated()
    .build()?;
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(credentials.server_resolver());
    tls.ticketer = credentials.ticketer();
    tls.alpn_protocols = vec![alpn(), moqt_quic::moqt::ALPN.to_vec()];
    tls.max_early_data_size = 0;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls))?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    // An asker opens one bidirectional stream; a relay its control stream,
    // one request and a unidirectional stream for each state it sends.
    transport
        .max_idle_timeout(Some(quinn::IdleTimeout::try_from(Duration::from_secs(10))?))
        .max_concurrent_uni_streams(4u32.into())
        .max_concurrent_bidi_streams(4u32.into());
    config.transport_config(Arc::new(transport));
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAN: &str = "
        valid-for 600
        regions eu-central eu-west us-east
        enroll e1.enroll.relay-net 198.51.100.50:17443 [2001:db8::50]:17443
    ";

    fn relay(name: &str, region: &str, address: &str) -> KnownRelay {
        let address: SocketAddr = address.parse().unwrap();
        KnownRelay {
            place: Place {
                address: address.is_ipv4().then_some(address),
                address6: address.is_ipv6().then_some(address),
                name: name.to_string(),
                core: None,
            },
            region: region.to_string(),
            load: 0,
            state_core: None,
        }
    }

    /// `relay` at `load` thousandths of a core.
    fn loaded(name: &str, region: &str, address: &str, load: u32) -> KnownRelay {
        KnownRelay {
            load,
            ..relay(name, region, address)
        }
    }

    /// Round-trip times from the asker's network, in milliseconds, by
    /// the relays' short names, in the order of [`relays`].
    fn times(of: &[(&str, u32)]) -> Vec<Option<times::Figure>> {
        relays()
            .iter()
            .map(|relay| {
                let short = relay.place.name.split('.').next().unwrap();
                let (_, ms) = of.iter().find(|(name, _)| *name == short)?;
                Some(times::Figure {
                    connections: 10,
                    min_us: ms * 1000 / 2,
                    median_us: ms * 1000,
                })
            })
            .collect()
    }

    /// The answer, parsed, and the index of its first relay.
    fn chosen(
        relays: &[KnownRelay],
        times: &[Option<times::Figure>],
        limits: &Limits,
        turn: usize,
    ) -> Option<(serde_json::Value, usize)> {
        let plan = Plan::read(PLAN).unwrap();
        let asking = Asking {
            plan: &plan,
            relays,
            directors: &[],
            times,
            limits,
        };
        let answer = answer(&asking, Asker::Enrolled, turn, None)?;
        Some((serde_json::from_str(&answer.text).unwrap(), answer.first))
    }

    /// The short names of `first`, `second` and `third`, and of the
    /// failovers.
    fn short_names(answer: &serde_json::Value) -> (Vec<String>, Vec<String>) {
        let short = |place: &serde_json::Value| {
            place["name"]
                .as_str()
                .unwrap_or_default()
                .split('.')
                .next()
                .unwrap()
                .to_string()
        };
        let three = ["first", "second", "third"]
            .iter()
            .map(|key| short(&answer[key]))
            .collect();
        let failover = answer["failover"]
            .as_array()
            .unwrap()
            .iter()
            .map(short)
            .collect();
        (three, failover)
    }

    fn relays() -> Vec<KnownRelay> {
        vec![
            relay(
                "c1.core-relay.relay-net",
                "eu-central",
                "203.0.113.10:17443",
            ),
            relay(
                "c2.core-relay.relay-net",
                "eu-central",
                "203.0.113.11:17443",
            ),
            relay("k4.relay.relay-net", "eu-central", "[2001:db8::4]:17443"),
            relay("c7.core-relay.relay-net", "eu-west", "192.0.2.20:17443"),
            relay("c9.core-relay.relay-net", "us-east", "192.0.2.40:17443"),
            relay("x1.core-relay.relay-net", "elsewhere", "192.0.2.99:17443"),
        ]
    }

    #[test]
    fn a_plan_is_read_with_both_kinds_of_address() {
        let plan = Plan::read(PLAN).unwrap();
        assert_eq!(plan.valid_for, 600);
        assert_eq!(plan.regions, ["eu-central", "eu-west", "us-east"]);
        let enroll = plan.enroll.unwrap();
        assert_eq!(enroll.address, Some("198.51.100.50:17443".parse().unwrap()));
        assert_eq!(
            enroll.address6,
            Some("[2001:db8::50]:17443".parse().unwrap())
        );
    }

    #[test]
    fn a_wrong_plan_says_where() {
        for (text, said) in [
            (
                "regions a\nrelay x.relay.n a 192.0.2.1:1",
                "relays report themselves",
            ),
            ("regions a\nenroll x.enroll.n", "line 2"),
            (
                "regions a\nenroll x.enroll.n 192.0.2.1:1 192.0.2.2:1",
                "two addresses",
            ),
            ("enroll x.enroll.n 192.0.2.1:1", "no regions"),
            (
                "regions a\ndirector d1.director.n 192.0.2.1:1",
                "no director lines",
            ),
            ("regions a\nwhatever", "line 2"),
        ] {
            let error = Plan::read(text).unwrap_err();
            assert!(error.contains(said), "{text:?}: {error}");
        }
    }

    #[test]
    fn askers_are_spread_over_the_home_region_and_failovers_come_from_others() {
        let plan = Plan::read(PLAN).unwrap();
        let relays = relays();
        let limits = Limits::default();
        let asking = Asking {
            plan: &plan,
            relays: &relays,
            directors: &[],
            times: &[],
            limits: &limits,
        };
        let names = |turn| {
            let text = answer(&asking, Asker::Enrolled, turn, None).unwrap().text;
            ["c1.", "c2.", "k4."]
                .iter()
                .map(|name| text.find(name).unwrap())
                .collect::<Vec<_>>()
        };
        // Each turn starts one further along.
        let first = names(0);
        let second = names(1);
        assert!(first[0] < first[1] && first[1] < first[2], "{first:?}");
        assert!(second[1] < second[2] && second[2] < second[0], "{second:?}");
        let text = answer(&asking, Asker::Enrolled, 0, None).unwrap().text;
        let failover = &text[text.find("\"failover\"").unwrap()..];
        assert!(failover.find("c7.").unwrap() < failover.find("c9.").unwrap());
        // A relay of a region the plan does not name is not given.
        assert!(!text.contains("x1."), "{text}");
    }

    #[test]
    fn without_a_relay_of_the_plans_regions_there_is_no_answer() {
        let limits = Limits::default();
        assert_eq!(chosen(&[], &[], &limits, 0), None);
        let elsewhere = [relay(
            "x1.core-relay.relay-net",
            "elsewhere",
            "192.0.2.99:1",
        )];
        let times = times(&[("x1", 5)]);
        assert_eq!(chosen(&elsewhere, &times, &limits, 0), None);
    }

    #[test]
    fn the_shortest_time_from_the_askers_network_comes_first_in_any_region() {
        // c7 in the second region is nearest; k4 has no figure yet and is
        // third, so the asker's race measures it; the failovers are the
        // best of the regions other than the first's.
        let limits = Limits::default();
        let times = times(&[("c7", 10), ("c1", 40), ("c2", 60), ("c9", 120)]);
        let (answer, first) = chosen(&relays(), &times, &limits, 0).unwrap();
        let (three, failover) = short_names(&answer);
        assert_eq!(three, ["c7", "c1", "k4"]);
        assert_eq!(failover, ["c2", "c9"]);
        assert_eq!(relays()[first].place.name, "c7.core-relay.relay-net");
    }

    #[test]
    fn relays_near_the_best_are_taken_in_turn() {
        // c1 and c2 are within 5 ms of each other; c7 is not.
        let limits = Limits::default();
        let times = times(&[("c1", 40), ("c2", 43), ("c7", 49)]);
        let firsts: Vec<String> = (0..4)
            .map(|turn| {
                short_names(&chosen(&relays(), &times, &limits, turn).unwrap().0).0[0].clone()
            })
            .collect();
        assert_eq!(firsts, ["c1", "c2", "c1", "c2"]);
        let (three, _) = short_names(&chosen(&relays(), &times, &limits, 0).unwrap().0);
        assert_eq!(three, ["c1", "c2", "k4"]);
        // Wider, c7 is in the turn too.
        let wide = Limits {
            near: Duration::from_millis(10),
            ..limits
        };
        let firsts: Vec<String> = (0..3)
            .map(|turn| {
                short_names(&chosen(&relays(), &times, &wide, turn).unwrap().0).0[0].clone()
            })
            .collect();
        assert_eq!(firsts, ["c1", "c2", "c7"]);
    }

    #[test]
    fn load_adds_to_the_time_and_a_relay_above_the_limit_is_left_out() {
        let limits = Limits::default();
        let times = times(&[("c7", 10), ("c1", 40), ("c2", 60)]);
        let mut relays = relays();
        // c7 at 85 %: half the way from 70 % to 100 %, 100 ms more.
        relays[3].load = 850;
        let (answer, _) = chosen(&relays, &times, &limits, 0).unwrap();
        assert_eq!(short_names(&answer).0, ["c1", "c2", "k4"]);
        // At 95 % it is given to no asker, not even as a failover.
        relays[3].load = 950;
        let (answer, _) = chosen(&relays, &times, &limits, 0).unwrap();
        let text = answer.to_string();
        assert!(!text.contains("c7."), "{text}");
        // Up to 70 % the load adds nothing.
        relays[3].load = 700;
        let (answer, _) = chosen(&relays, &times, &limits, 0).unwrap();
        assert_eq!(short_names(&answer).0[0], "c7");
        // With nothing but relays above the limit there is no answer.
        let full: Vec<KnownRelay> = relays
            .iter()
            .map(|relay| KnownRelay {
                load: 950,
                ..relay.clone()
            })
            .collect();
        assert_eq!(chosen(&full, &times, &limits, 0), None);
    }

    #[test]
    fn a_network_no_relay_has_seen_goes_by_region_and_load() {
        let limits = Limits::default();
        let mut relays = relays();
        // c1 at 80 %: after the home region's others, before the next
        // region.
        relays[0] = loaded(
            "c1.core-relay.relay-net",
            "eu-central",
            "203.0.113.10:17443",
            800,
        );
        let (answer, _) = chosen(&relays, &[], &limits, 0).unwrap();
        let (three, failover) = short_names(&answer);
        assert_eq!(three, ["c2", "k4", "c1"]);
        assert_eq!(failover, ["c7", "c9"]);
        let (answer, _) = chosen(&relays, &[], &limits, 1).unwrap();
        assert_eq!(short_names(&answer).0, ["k4", "c2", "c1"]);
    }

    /// The answer for a relay that drains, parsed: the short names of the
    /// relays given, `first` to `third` where there are, and of the
    /// failovers.
    fn drained(
        relays: &[KnownRelay],
        draining: &Draining,
        turn: usize,
    ) -> Option<(Vec<String>, Vec<String>)> {
        let plan = Plan::read(PLAN).unwrap();
        let limits = Limits::default();
        let asking = Asking {
            plan: &plan,
            relays,
            directors: &[],
            times: &[],
            limits: &limits,
        };
        let text = drain_answer(&asking, draining, turn, None)?.text;
        let read = ask::Answered::read(text.as_bytes()).unwrap();
        let short = |place: &Place| place.name.split('.').next().unwrap().to_string();
        let three = [&read.first, &read.second, &read.third]
            .into_iter()
            .flatten()
            .map(short)
            .collect();
        Some((three, read.failover.iter().map(short).collect()))
    }

    fn draining<'a>(name: &'a str, region: Option<&'a str>) -> Draining<'a> {
        Draining {
            name,
            core_relay: name.contains(".core-relay."),
            region,
        }
    }

    #[test]
    fn a_draining_core_relay_is_sent_to_the_core_relays_of_its_region() {
        let relays = vec![
            relay(
                "c1.core-relay.relay-net",
                "eu-central",
                "203.0.113.10:17443",
            ),
            loaded(
                "c2.core-relay.relay-net",
                "eu-central",
                "203.0.113.11:17443",
                800,
            ),
            loaded(
                "c3.core-relay.relay-net",
                "eu-central",
                "203.0.113.12:17443",
                100,
            ),
            relay(
                "c5.core-relay.relay-net",
                "eu-central",
                "203.0.113.13:17443",
            ),
            relay("k4.relay.relay-net", "eu-central", "[2001:db8::4]:17443"),
            relay("c7.core-relay.relay-net", "eu-west", "192.0.2.20:17443"),
            relay("c9.core-relay.relay-net", "us-east", "192.0.2.40:17443"),
        ];
        let c1 = draining("c1.core-relay.relay-net", Some("eu-central"));
        // Never itself, never a concentrator: those with room in turn,
        // then c2, above the load where the penalty starts.
        let (three, failover) = drained(&relays, &c1, 0).unwrap();
        assert_eq!(three, ["c3", "c5", "c2"]);
        assert_eq!(failover, ["c7", "c9"]);
        let (three, _) = drained(&relays, &c1, 1).unwrap();
        assert_eq!(three, ["c5", "c3", "c2"]);
    }

    #[test]
    fn a_draining_concentrator_may_go_to_concentrators_and_core_relays() {
        let relays = vec![
            relay(
                "c1.core-relay.relay-net",
                "eu-central",
                "203.0.113.10:17443",
            ),
            relay("k4.relay.relay-net", "eu-central", "[2001:db8::4]:17443"),
            relay("k5.relay.relay-net", "eu-central", "[2001:db8::5]:17443"),
        ];
        let k4 = draining("k4.relay.relay-net", Some("eu-central"));
        let (three, failover) = drained(&relays, &k4, 0).unwrap();
        assert_eq!(three, ["c1", "k5"]);
        assert!(failover.is_empty());
    }

    #[test]
    fn a_relay_alone_in_its_region_drains_to_the_plans_first_region_with_room() {
        let relays = vec![
            relay(
                "c1.core-relay.relay-net",
                "eu-central",
                "203.0.113.10:17443",
            ),
            relay("c7.core-relay.relay-net", "eu-west", "192.0.2.20:17443"),
            relay("c8.core-relay.relay-net", "eu-west", "192.0.2.21:17443"),
            relay("c9.core-relay.relay-net", "us-east", "192.0.2.40:17443"),
            relay("x1.core-relay.relay-net", "elsewhere", "192.0.2.99:17443"),
            relay("x2.core-relay.relay-net", "elsewhere", "192.0.2.98:17443"),
        ];
        // Its own region has no other: the plan's order, only the first
        // region with one given, the next two as failovers.
        let c9 = draining("c9.core-relay.relay-net", Some("us-east"));
        let (three, failover) = drained(&relays, &c9, 0).unwrap();
        assert_eq!(three, ["c1"]);
        assert_eq!(failover, ["c7"]);
        let c1 = draining("c1.core-relay.relay-net", Some("eu-central"));
        let (three, failover) = drained(&relays, &c1, 0).unwrap();
        assert_eq!(three, ["c7", "c8"]);
        assert_eq!(failover, ["c9"]);
        // A region the plan does not name is no region to drain to, even
        // the relay's own; one that reports none goes by the plan alone.
        let x1 = draining("x1.core-relay.relay-net", Some("elsewhere"));
        assert_eq!(drained(&relays, &x1, 0).unwrap().0, ["c1"]);
        let silent = draining("c7.core-relay.relay-net", None);
        assert_eq!(drained(&relays, &silent, 0).unwrap().0, ["c1"]);
    }

    #[test]
    fn with_nowhere_to_drain_to_there_is_no_answer() {
        let c1 = relay(
            "c1.core-relay.relay-net",
            "eu-central",
            "203.0.113.10:17443",
        );
        let draining_c1 = draining("c1.core-relay.relay-net", Some("eu-central"));
        assert_eq!(drained(std::slice::from_ref(&c1), &draining_c1, 0), None);
        // Above the limit, or below a core relay's level.
        let relays = vec![
            c1,
            loaded(
                "c2.core-relay.relay-net",
                "eu-central",
                "203.0.113.11:17443",
                950,
            ),
            relay("k4.relay.relay-net", "eu-central", "[2001:db8::4]:17443"),
        ];
        assert_eq!(drained(&relays, &draining_c1, 0), None);
    }

    #[test]
    #[ignore = "a measurement: cargo test --release -p director --lib measure_answer -- --ignored --nocapture"]
    fn measure_answer() {
        // 3,000 relays in one region, as in director-load; without times,
        // and with a time at every relay.
        let plan = Plan::read("regions here\n").unwrap();
        let relays: Vec<KnownRelay> = (0..3000u32)
            .map(|i| {
                let [_, a, b, c] = i.to_be_bytes();
                relay(
                    &format!("r{i:05}.core-relay.relay-net"),
                    "here",
                    &format!("10.{a}.{b}.{c}:17443"),
                )
            })
            .collect();
        let timed: Vec<Option<times::Figure>> = (0..3000u32)
            .map(|i| {
                Some(times::Figure {
                    connections: 10,
                    min_us: 5_000,
                    median_us: 8_000 + i % 20_000,
                })
            })
            .collect();
        let limits = Limits::default();
        for (what, times) in [("no times", &[][..]), ("all timed", &timed[..])] {
            let asking = Asking {
                plan: &plan,
                relays: &relays,
                directors: &[],
                times,
                limits: &limits,
            };
            let mut best = Duration::MAX;
            for _ in 0..5 {
                let started = std::time::Instant::now();
                for turn in 0..2000 {
                    std::hint::black_box(answer(&asking, Asker::Enrolled, turn, None));
                }
                best = best.min(started.elapsed() / 2000);
            }
            println!("MEASURE answer, 3000 relays, {what}: {best:?} (best of 5 x 2000)");
        }
    }

    #[test]
    fn a_list_of_directors_is_written_as_an_answer_gives_it() {
        let place = |name: &str, addresses: &[&str]| state::DirectorPlace {
            name: name.to_string(),
            addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(),
        };
        let list = [
            place(
                "d1.director.relay-net",
                &["203.0.113.2:17443", "[2001:db8::2]:17443"],
            ),
            place("d2.director.relay-net", &["[2001:db8::3]:17443"]),
        ];
        assert_eq!(
            directors_json(&list),
            "{\"directors\":[\
             {\"address\":\"203.0.113.2:17443\",\"address6\":\"[2001:db8::2]:17443\",\"name\":\"d1.director.relay-net\"},\
             {\"address6\":\"[2001:db8::3]:17443\",\"name\":\"d2.director.relay-net\"}]}"
        );
        assert_eq!(directors_json(&[]), "{\"directors\":[]}");
    }

    #[test]
    fn strings_are_escaped() {
        let mut out = String::new();
        put_string(&mut out, "a\"b\\c\u{1}");
        assert_eq!(out, "\"a\\\"b\\\\c\\u0001\"");
    }
}
