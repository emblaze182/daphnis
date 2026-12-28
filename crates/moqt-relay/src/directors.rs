//! The directors: reporting this core's state to them, telling devices which
//! there are, and taking the links up from their answers.

use crate::links::{HopRules, Link};
use crate::uplinks::{follow, judge_links};
use crate::{Hub, Relay};
use moqt::{request_error, Message, Parameters, SubgroupHeader};
use moqt_quic::{refusal, Request, Session};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;
use tokio::task::spawn_local;
use tokio::time::Instant;

/// What a relay tells the directors about itself, and how often.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reporting {
    /// Its region, as the directors' plans name it.
    pub region: String,
    /// The addresses askers are to use, IPv4 and IPv6, with the port.
    pub addresses: Vec<SocketAddr>,
    /// How often it reports.
    pub every: Duration,
    /// How long a director heard of is tried without a session before it
    /// is forgotten.
    pub forget_after: Duration,
    /// How the core's round-trip times are reported ([`director::times`]).
    pub times: TimesReporting,
}

/// How a core reports its connections' round-trip times by network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimesReporting {
    /// How often the networks that changed are sent.
    pub every: Duration,
    /// How often the whole list is sent.
    pub full_every: Duration,
    /// The networks' sizes, and the most networks in a list.
    pub grouping: director::times::Grouping,
}

impl Default for TimesReporting {
    fn default() -> TimesReporting {
        TimesReporting {
            every: Duration::from_secs(30),
            full_every: Duration::from_secs(300),
            grouping: director::times::Grouping::default(),
        }
    }
}

/// The directors found by a DNS name: its A and AAAA records, each with
/// `port`, looked up again every `every`, and the configuration that takes
/// any director of the network (`moqt_quic::client_config_for_any`).
#[derive(Debug, Clone)]
pub struct Lookup {
    pub name: String,
    pub port: u16,
    pub every: Duration,
    pub config: quinn::ClientConfig,
}

/// How a relay below takes its links upward from the directors
/// ([`Relay::take_links_from_directors`]).
#[derive(Clone)]
pub struct Directed {
    /// The directors given, each by the name in its certificate and its
    /// address.
    pub directors: Vec<(String, SocketAddr)>,
    /// A DNS name and port: each address its A and AAAA records give is a
    /// director, any of the network, looked up again at each ask.
    pub lookup: Option<(String, u16)>,
    /// How to ask a director named (`director::ask::client_config`).
    pub asking: quinn::ClientConfig,
    /// How to ask any director of the network, for those found by name.
    pub asking_any: quinn::ClientConfig,
    /// How to link to a relay above: showing this relay's certificate,
    /// trusting the issuer.
    pub linking: quinn::ClientConfig,
    /// For a mobile relay, the same, kept alive seldom: `Link::quiet`.
    pub linking_quiet: Option<quinn::ClientConfig>,
    /// The local address links are sent from, and asks; its kind picks
    /// the relays' addresses. Without it, any, by each relay's address.
    pub local: Option<std::net::IpAddr>,
    /// How often it asks while its path up works.
    pub every: Duration,
    /// How much shorter a relay's round-trip time must be for a move to
    /// it, or for it to stand by in place of the standby.
    pub better_by: Duration,
    /// Links held while no director has answered and no link is up.
    pub fallback: Vec<Link>,
}

/// How long one director is given to answer.
const ASK_WAIT: Duration = Duration::from_secs(2);

/// The share of one CPU the calling thread used between two calls.
struct CpuShare {
    thread: Duration,
    wall: Instant,
}

impl CpuShare {
    fn new() -> CpuShare {
        CpuShare {
            thread: thread_cpu(),
            wall: Instant::now(),
        }
    }

    fn share(&mut self) -> f64 {
        let (thread, wall) = (thread_cpu(), Instant::now());
        let used = thread.saturating_sub(self.thread).as_secs_f64();
        let span = wall.duration_since(self.wall).as_secs_f64();
        (self.thread, self.wall) = (thread, wall);
        if span > 0.0 {
            used / span
        } else {
            0.0
        }
    }
}

/// The track of `.relay` a device subscribes to for the directors.
pub(crate) const DIRECTORS_TRACK: &[u8] = b"directors";

/// What a relay below asks with, and what it heard.
pub(crate) struct Asking {
    pub(crate) directed: Directed,
    v4: Option<quinn::Endpoint>,
    v6: Option<quinn::Endpoint>,
    /// The directors the last answer named.
    heard: Vec<director::Place>,
    /// The director that answered last, asked first next time.
    last: Option<SocketAddr>,
}

impl Asking {
    /// The endpoint for addresses of one kind, bound to the local
    /// address if given: made at first use.
    fn endpoint(&mut self, v6: bool) -> Option<quinn::Endpoint> {
        let local = self.directed.local;
        let held = if v6 { &mut self.v6 } else { &mut self.v4 };
        if held.is_none() {
            let bind: SocketAddr = match (local, v6) {
                (Some(local), _) => (local, 0).into(),
                (None, false) => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
                (None, true) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
            };
            *held = quinn::Endpoint::client(bind).ok();
        }
        held.clone()
    }

    /// Where to reach `place` from here: by the local address's kind, or
    /// IPv4 first when none is given.
    pub(crate) fn reach(
        &mut self,
        place: &director::Place,
    ) -> Option<(SocketAddr, quinn::Endpoint)> {
        let address = match self.directed.local {
            Some(std::net::IpAddr::V4(_)) => place.address?,
            Some(std::net::IpAddr::V6(_)) => place.address6?,
            None => place.address.or(place.address6)?,
        };
        let endpoint = self.endpoint(address.is_ipv6())?;
        Some((address, endpoint))
    }

    /// Asks the directors in turn until one answers: the one that
    /// answered last first, then the others from a place picked at
    /// random: those given, those the last answer named, and those the
    /// DNS name finds.
    async fn ask(&mut self, hub: &Hub) -> Option<director::ask::Answered> {
        let mut tries: Vec<(SocketAddr, String, quinn::ClientConfig)> = Vec::new();
        for (name, address) in &self.directed.directors {
            tries.push((*address, name.clone(), self.directed.asking.clone()));
        }
        for place in self.heard.clone() {
            if let Some((address, _)) = self.reach(&place) {
                tries.push((address, place.name, self.directed.asking.clone()));
            }
        }
        if let Some((name, port)) = self.directed.lookup.clone() {
            if let Ok(found) = tokio::net::lookup_host((name.as_str(), port)).await {
                for address in found {
                    tries.push((address, name.clone(), self.directed.asking_any.clone()));
                }
            }
        }
        let mut seen = HashSet::new();
        tries.retain(|(address, _, _)| seen.insert(*address));
        if !tries.is_empty() {
            let start = hub.random_below(tries.len());
            tries.rotate_left(start);
        }
        if let Some(at) = tries
            .iter()
            .position(|(address, _, _)| Some(*address) == self.last)
        {
            let last = tries.remove(at);
            tries.insert(0, last);
        }
        for (address, name, config) in tries {
            let Some(endpoint) = self.endpoint(address.is_ipv6()) else {
                continue;
            };
            let answered =
                director::ask::ask(&endpoint, config, address, &name, b"relay", ASK_WAIT).await;
            if let Ok(answer) = answered {
                self.last = Some(address);
                return Some(answer);
            }
        }
        None
    }
}

impl Relay {
    /// Reports this core's state to each director, through `endpoint`,
    /// connecting again whenever a report ends
    /// (`director::report::Reports`): to each of `directors`, by its full
    /// name, which its certificate must name, and its address, with
    /// `config`; with `lookup`, to every address its DNS name has,
    /// looked up again every `lookup.every`, taking any director of the
    /// network there; and to every director these tell it of, checked with
    /// `config` by the name they give. Must run inside a
    /// `tokio::task::LocalSet`, on this core's thread: the CPU it reports
    /// is that thread's.
    pub fn push_state(
        &self,
        endpoint: quinn::Endpoint,
        config: quinn::ClientConfig,
        directors: &[(String, SocketAddr)],
        lookup: Option<&Lookup>,
        reporting: &Reporting,
    ) {
        let (core, cores) = match self.hub.register.borrow().as_ref() {
            Some(register) => (
                Some(register.core()),
                u8::try_from(register.cores()).unwrap_or(u8::MAX),
            ),
            None => (None, 1),
        };
        // A weak handle: the tasks are the hub's own, kept until they end.
        let hub = Rc::downgrade(&self.hub);
        let about = reporting.clone();
        let (reports, follow) = director::report::Reports::new(
            core,
            reporting.every,
            endpoint,
            config.clone(),
            reporting.forget_after,
            move || Box::new(reporter(hub.clone(), about.clone(), cores)),
        );
        let hub = Rc::downgrade(&self.hub);
        let grouping = reporting.times.grouping;
        reports.report_times(director::report::TimesSource {
            every: reporting.times.every,
            full_every: reporting.times.full_every,
            take: Box::new(move || match hub.upgrade() {
                Some(hub) => hub.network_times(grouping),
                None => Vec::new(),
            }),
        });
        *self.hub.directors.borrow_mut() = Some(reports.held_changes());
        self.hub.keep(spawn_local(follow));
        for (name, address) in directors {
            self.hub.keep(spawn_local(reports.to(
                *address,
                name.clone(),
                config.clone(),
            )));
        }
        if let Some(lookup) = lookup {
            self.hub
                .keep(spawn_local(look_up_directors(reports, lookup.clone())));
        }
    }

    /// This core's connections from below, devices and relays, grouped by
    /// network with their round-trip times, as the directors are told
    /// ([`director::times::group`]).
    pub fn network_times(
        &self,
        grouping: director::times::Grouping,
    ) -> Vec<director::times::NetworkTime> {
        self.hub.network_times(grouping)
    }

    /// Takes the links upward from the directors ([`Directed`]): asks one
    /// at start, every `every`, and at once when the path up is lost with
    /// no other route; races the relays the answer names, the first up
    /// carrying everything and the next standing by, and moves make before
    /// break to a relay shorter by `better_by` ([`links::choose`](crate::links::choose)). The
    /// links given in `fallback` are held while no director has answered
    /// and no link is up. Holds no session at a director, and reports
    /// nothing to it. Must run inside a `tokio::task::LocalSet`.
    pub fn take_links_from_directors(&self, directed: Directed, rules: HopRules) {
        let hub = &self.hub;
        hub.begin_passing();
        let rules = Rc::new(rules);
        *hub.hop_rules.borrow_mut() = rules.clone();
        hub.keep(spawn_local(judge_links(hub.clone(), rules.clone())));
        hub.keep(spawn_local(take_directed(hub.clone(), directed, rules)));
    }
}

impl Hub {
    /// The connections from below, grouped by network ([`Relay::network_times`]).
    fn network_times(
        &self,
        grouping: director::times::Grouping,
    ) -> Vec<director::times::NetworkTime> {
        let devices = self.devices.borrow();
        let relays = self.relays_below.borrow();
        let connections = devices.values().chain(relays.values()).map(|session| {
            let connection = session.connection();
            (connection.remote_address().ip(), connection.rtt())
        });
        director::times::group(connections, grouping)
    }
}

/// A core's state as it is now, for each report to one director.
fn reporter(
    hub: std::rc::Weak<Hub>,
    reporting: Reporting,
    cores: u8,
) -> impl FnMut() -> director::state::State + 'static {
    let mut cpu = CpuShare::new();
    move || {
        let mut state = director::state::State {
            region: reporting.region.clone(),
            addresses: reporting.addresses.clone(),
            cores,
            sessions: 0,
            in_calls: 0,
            max_sessions: None,
            cpu: cpu.share(),
            draining: true,
            directors: Vec::new(),
        };
        if let Some(hub) = hub.upgrade() {
            state.sessions = hub.sessions.get();
            state.in_calls = hub.sessions_in_calls().len() as u64;
            let max = hub.limits.sessions_max;
            state.max_sessions = (max != u64::MAX).then_some(max);
            state.draining = hub.draining.borrow().is_some();
        }
        state
    }
}

async fn look_up_directors(reports: director::report::Reports, lookup: Lookup) {
    let mut tasks = tokio::task::JoinSet::new();
    let mut by_address: HashMap<SocketAddr, tokio::task::AbortHandle> = HashMap::new();
    loop {
        let found = tokio::net::lookup_host((lookup.name.as_str(), lookup.port)).await;
        if let Ok(found) = found {
            let found: HashSet<SocketAddr> = found.collect();
            by_address.retain(|address, report| {
                let kept = found.contains(address);
                if !kept {
                    report.abort();
                }
                kept
            });
            for address in found {
                if by_address.contains_key(&address) {
                    continue;
                }
                let report = tasks.spawn_local(reports.to(
                    address,
                    lookup.name.clone(),
                    lookup.config.clone(),
                ));
                by_address.insert(address, report);
            }
        }
        while tasks.try_join_next().is_some() {}
        tokio::time::sleep(lookup.every).await;
    }
}

/// The CPU time the calling thread has used.
#[cfg(target_os = "linux")]
fn thread_cpu() -> Duration {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is a valid timespec for the call to fill.
    let result = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) };
    if result != 0 {
        return Duration::ZERO;
    }
    Duration::new(
        u64::try_from(time.tv_sec).unwrap_or(0),
        u32::try_from(time.tv_nsec).unwrap_or(0),
    )
}

#[cfg(not(target_os = "linux"))]
fn thread_cpu() -> Duration {
    Duration::ZERO
}

/// Serves the directors this core holds to a device that subscribed to
/// `.relay/directors`, until it ends the subscription: the whole list at
/// once and again on every change, one object a group, in the form of a
/// director's answer (`director::directors_json`); an empty list when every
/// director has gone. A relay that holds none when asked refuses.
pub(crate) async fn serve_directors(
    hub: Rc<Hub>,
    session_id: u64,
    session: &Session,
    request: Request,
) {
    if !hub.devices.borrow().contains_key(&session_id) {
        let refused = refusal(request_error::UNAUTHORIZED, "for devices");
        let _ = request.reject(refused).await;
        return;
    }
    let held = hub.directors.borrow().clone();
    let Some(mut held) = held.filter(|held| !held.borrow().is_empty()) else {
        let refused = refusal(request_error::DOES_NOT_EXIST, "no directors known");
        let _ = request.reject(refused).await;
        return;
    };
    let track_alias = hub.state.borrow_mut().next_id();
    let accepted = Message::SubscribeOk {
        track_alias,
        parameters: Parameters::default(),
        properties: Vec::new(),
    };
    let Ok(mut responder) = request.accept(accepted).await else {
        return;
    };
    let mut group = 0;
    loop {
        let list = held.borrow_and_update().clone();
        let payload = director::directors_json(&list);
        let header = SubgroupHeader {
            track_alias,
            group,
            subgroup: moqt::SubgroupId::Zero,
            priority: None,
            has_properties: false,
            end_of_group: true,
            first_object: true,
        };
        let Ok(mut writer) = session.open_subgroup(header).await else {
            return;
        };
        let object = moqt::SubgroupObject {
            object: 0,
            properties: None,
            content: moqt::ObjectContent::Payload(payload.as_bytes()),
        };
        if writer.write(&object).await.is_err() {
            return;
        }
        writer.finish();
        group += 1;
        tokio::select! {
            changed = held.changed() => if changed.is_err() { return },
            _ = responder.ended() => return,
        }
    }
}

/// Takes the links upward from the directors for as long as it runs:
/// asks, follows the answer ([`follow`]), and holds the fallback links
/// while no link is up; asks again after `every`, or as soon as the path up
/// is lost with no other route, waiting `rules.retry` and twice that after
/// each ask that found none, up to `rules.retry_max`.
async fn take_directed(hub: Rc<Hub>, directed: Directed, rules: Rc<HopRules>) {
    let mut asking = Asking {
        directed,
        v4: None,
        v6: None,
        heard: Vec::new(),
        last: None,
    };
    let mut window = rules.retry;
    loop {
        let asked_at = Instant::now();
        if let Some(answer) = asking.ask(&hub).await {
            asking.heard = answer.directors.clone();
            follow(&hub, &mut asking, &answer, &rules).await;
        }
        let fallback_held = hub.links.borrow().iter().any(|slot| slot.named.is_none());
        if hub.upstream.borrow().is_none() && !fallback_held {
            for link in asking.directed.fallback.clone() {
                hub.add_link(link, None, None);
            }
        }
        let next = asked_at + asking.directed.every;
        loop {
            if hub.stopped() {
                return;
            }
            let now = Instant::now();
            if now >= next {
                break;
            }
            if !hub.route_lost.get() {
                window = rules.retry;
            } else if now.duration_since(asked_at) >= window {
                window = rules.retry_after(window);
                break;
            }
            tokio::time::sleep(rules.sample.min(next - now)).await;
        }
    }
}

/// A link's name for a relay an answer named: its name, and its core.
pub(crate) fn link_name(place: &director::Place) -> String {
    match place.core {
        Some(core) => format!("{}/{core}", place.name),
        None => place.name.clone(),
    }
}
