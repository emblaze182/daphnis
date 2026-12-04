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

pub mod report;
pub mod state;
pub mod times;

use moqt_quic::moqt::{Message, Parameters};
use quinn::rustls;
use quinn::rustls::pki_types::CertificateDer;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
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

/// A relay the director may send askers to: where it is, and its region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownRelay {
    pub place: Place,
    pub region: String,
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

/// The answer for an asker: the JSON object, as text, or `None` when no
/// relay is known. `turn` spreads askers over the home region's relays;
/// `time` is left out when `None`. Relays of a region the plan does not
/// name are not given. `directors` is every director known.
pub fn answer(
    plan: &Plan,
    relays: &[KnownRelay],
    directors: &[Place],
    asker: Asker,
    turn: usize,
    time: Option<u64>,
) -> Option<String> {
    let relays: Vec<&KnownRelay> = relays
        .iter()
        .filter(|relay| plan.regions.contains(&relay.region))
        .collect();
    if relays.is_empty() {
        return None;
    }
    let home = plan.regions.first();
    let in_home: Vec<&KnownRelay> = relays
        .iter()
        .copied()
        .filter(|relay| Some(&relay.region) == home)
        .collect();
    let mut chosen: Vec<&Place> = Vec::new();
    if !in_home.is_empty() {
        for at in 0..in_home.len().min(3) {
            chosen.push(&in_home[(turn + at) % in_home.len()].place);
        }
    }
    // Fewer than three at home: the next regions' relays, in order.
    let elsewhere = plan.regions.iter().skip(1).flat_map(|region| {
        relays
            .iter()
            .copied()
            .filter(move |relay| &relay.region == region)
    });
    for relay in elsewhere.clone() {
        if chosen.len() == 3 {
            break;
        }
        chosen.push(&relay.place);
    }
    // The failovers: the first relay of each further region not chosen.
    let mut failover: Vec<&Place> = Vec::new();
    for region in plan.regions.iter().skip(1) {
        if failover.len() == 2 {
            break;
        }
        if let Some(relay) = relays
            .iter()
            .find(|relay| &relay.region == region && !chosen.contains(&&relay.place))
        {
            failover.push(&relay.place);
        }
    }

    let mut out = String::with_capacity(1024);
    out.push_str("{\"version\":1,\"valid_for\":");
    out.push_str(&plan.valid_for.to_string());
    for (key, place) in ["first", "second", "third"].iter().zip(&chosen) {
        out.push_str(&format!(",\"{key}\":"));
        put_place(&mut out, place);
    }
    out.push_str(",\"failover\":[");
    put_places(&mut out, &failover);
    out.push(']');
    if let (Asker::Born, Some(enroll)) = (asker, &plan.enroll) {
        out.push_str(",\"enroll\":");
        put_place(&mut out, enroll);
    }
    out.push_str(",\"directors\":[");
    put_places(&mut out, &directors.iter().collect::<Vec<_>>());
    out.push(']');
    if let Some(time) = time {
        out.push_str(",\"time\":");
        out.push_str(&time.to_string());
    }
    out.push('}');
    Some(out)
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
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            per_address: 60,
            per_second: 1000,
            silent_after: Duration::from_secs(15),
        }
    }
}

/// How long the director answers from one list of the relays it knows
/// before it builds the list again: building it copies every relay, which
/// at a few thousand relays cost more than the rest of an answer.
const KNOWN_FOR: Duration = Duration::from_millis(100);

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
}

/// The director: its plan, the relays' states and its clock.
pub struct Director {
    plan: RefCell<Plan>,
    /// Each relay core's last state, by the relay's name and the core.
    relays: RefCell<BTreeMap<(String, Option<u8>), Reported>>,
    /// Numbers the relays' sessions, to forget a core with its session.
    sessions: Cell<u64>,
    /// The relays to give, as built last, and when ([`KNOWN_FOR`]).
    known: RefCell<Option<(Instant, Rc<Vec<KnownRelay>>)>>,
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
    /// several cores, the core with the fewest sessions.
    pub fn known_relays(&self) -> Vec<KnownRelay> {
        let mut relays: Vec<KnownRelay> = Vec::new();
        let mut fewest: Vec<u64> = Vec::new();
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
                    });
                    fewest.push(u64::MAX);
                    relays.len() - 1
                }
            };
            if state.cores > 1 && state.sessions < fewest[at] {
                fewest[at] = state.sessions;
                relays[at].place.core = core.map(u64::from);
            }
        }
        relays
    }

    /// [`Director::known_relays`], built again at most every [`KNOWN_FOR`]
    /// and at once after a relay's session ended.
    fn relays_to_give(&self) -> Rc<Vec<KnownRelay>> {
        let mut known = self.known.borrow_mut();
        match &*known {
            Some((built, relays)) if built.elapsed() < KNOWN_FOR => relays.clone(),
            _ => {
                let relays = Rc::new(self.known_relays());
                *known = Some((Instant::now(), relays.clone()));
                relays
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
        let relays = self.relays_to_give();
        if relays.is_empty() {
            connection.close(NO_RELAY.into(), b"no relay known yet");
            return;
        }
        let asked = tokio::time::timeout(REQUEST_WAIT, async {
            let (send, mut recv) = connection.accept_bi().await.ok()?;
            recv.read_to_end(MAX_REQUEST).await.ok()?;
            Some(send)
        })
        .await;
        let Ok(Some(mut send)) = asked else {
            connection.close(0u32.into(), b"no request");
            return;
        };
        let turn = self.turn.get();
        self.turn.set(turn.wrapping_add(1));
        let time = self.clock.synchronised().then(now_ms);
        let directors = self.places.borrow().clone();
        let Some(text) = answer(&self.plan.borrow(), &relays, &directors, asker, turn, time) else {
            connection.close(NO_RELAY.into(), b"no relay of the plan's regions");
            return;
        };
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
/// It speaks its own protocol and MoQT, for the relays' states.
pub fn server_config(
    credentials: &moqt_quic::Credentials,
    issuer: CertificateDer<'static>,
    factory: CertificateDer<'static>,
) -> Result<quinn::ServerConfig, ConfigError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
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
        }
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
        let names = |turn| {
            let text = answer(&plan, &relays, &[], Asker::Enrolled, turn, None).unwrap();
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
        let text = answer(&plan, &relays, &[], Asker::Enrolled, 0, None).unwrap();
        let failover = &text[text.find("\"failover\"").unwrap()..];
        assert!(failover.find("c7.").unwrap() < failover.find("c9.").unwrap());
        // A relay of a region the plan does not name is not given.
        assert!(!text.contains("x1."), "{text}");
    }

    #[test]
    fn without_a_relay_of_the_plans_regions_there_is_no_answer() {
        let plan = Plan::read(PLAN).unwrap();
        assert_eq!(answer(&plan, &[], &[], Asker::Born, 0, None), None);
        let elsewhere = [relay(
            "x1.core-relay.relay-net",
            "elsewhere",
            "192.0.2.99:1",
        )];
        assert_eq!(answer(&plan, &elsewhere, &[], Asker::Born, 0, None), None);
    }

    #[test]
    fn strings_are_escaped() {
        let mut out = String::new();
        put_string(&mut out, "a\"b\\c\u{1}");
        assert_eq!(out, "\"a\\\"b\\\\c\\u0001\"");
    }
}
