//! A drain from one core relay server to another, with calls that move,
//! over a network: two core relays, `c1` (A) and `c2` (B), each on a
//! server of its own under `--part relay-host`, a location server on a
//! third, and the devices on two or more load servers. One load conducts
//! (`--part drain`); the others hold devices only (`--part fleet`) and
//! take its commands on their control port.
//!
//! The devices behave as the fielded devices do:
//!
//! - Each has an order of relays, its director's answer: half have A first
//!   and B second, half the other way. It connects to the first that
//!   answers, holds a waiting SUBSCRIBE for its incoming signal track and,
//!   with `--signal 1`, publishes its outgoing signal track on each new
//!   session with one object `alive <n>`. Then only QUIC keep-alives.
//! - A GOAWAY that names a relay: it connects there, make before break,
//!   and closes its old session once the new one is up. A try that fails
//!   is repeated every 2 s while the old session lives, and no other relay
//!   is tried meanwhile. If the old session ends first, it connects again
//!   at once, from the top of its order.
//! - A session lost without a GOAWAY: a random wait over a window that
//!   starts at `--reconnect-start-ms` and doubles up to
//!   `--reconnect-max-ms`, back to the start after a session that lasted
//!   `--window-reset-after` seconds; then its order from the top, a try
//!   that fails going on to the next at once; when all fail, it waits
//!   again.
//!
//! A call is two legs, each a device at A and the call server, which
//! holds sessions at B (`--servers`, spread over B's cores) and asks for
//! every track under `rs/call` there. A leg's device waits for the
//! server's voice (`audio-in` in its namespace) and offers its own
//! (`audio-out.<connect count in hex>`); each side sends a voice frame
//! every 20 ms, with the leg's number in it. A device sent away in a call
//! moves it make before break: on its new session it waits for the
//! server's voice and offers its own again, speaks there once the server
//! has taken it, and closes the old session a second after the server's
//! voice arrives on the new one. Every frame each side was sent is looked
//! for at the other: lost, heard twice on one session, and the longest
//! gap, by leg and by second.
//!
//! A run: the hosts start the location server, then A and B, each a core
//! relay of `--cores` that finds devices through the location server, knows
//! the other as its peer and drains into it (`--pace`, `--within`). The
//! loads connect `--devices` devices between them, `--rate` a second each.
//! Then each step of `--calls`: its calls start at A, run `--steady`
//! seconds, A drains, and once it has ended they run on at B for
//! `--after` seconds. Before every step but the first, A is started
//! again and the devices whose first relay is A are sent back to it,
//! `--home-pace` a second on each load, as a director would. The relays
//! are sampled every second. Each step prints its STEP and LEG lines, a
//! TIMELINE from 10 s before its drain to its end, and STEP-END.
//!
//! With `--mean`, each step has something go wrong where it drains
//! (`Mean`): A killed during its drain, B killed while A drains into it,
//! the location server killed, or A and B killed at once; a host killed
//! is started again `--mean-down` s later. Such a step is watched until a
//! session that died with its relay has been found out at its idle time
//! and its device has come back, and prints a MEAN line: what was done
//! when, and from which second every device had a session again. The
//! call server does not come back within a step: its calls stay lost
//! once its relay, B, is down, and it connects again for the next.

use crate::network::{endpoint, hex, spread, unhex, Host, Sample, PACKET_INTERVAL, VOICE_PAYLOAD};
use crate::{Failure, NEXT_ALIAS};
use moqt::session::Role;
use moqt::{
    KeyValue, Namespace, ObjectContent, ObjectDatagram, Parameters, SubgroupHeader, SubgroupId,
    SubgroupObject,
};
use moqt_quic::{shared_port, transport, Session};
use quinn::rustls::pki_types::CertificateDer;
use quinn::rustls::RootCertStore;
use quinn::{ClientConfig, Endpoint};
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, Semaphore};

/// The issuer's name on every load, which makes it again from its key.
const ISSUER: &str = "drain-issuer";
/// A device repeats a GOAWAY's relay this often while its old session
/// lives.
const GOAWAY_RETRY: Duration = Duration::from_secs(2);
/// A device in a call closes its old session this long after the server's
/// voice arrived on its new one.
const OLD_KEPT: Duration = Duration::from_secs(1);
/// A device offers its voice again this long after its relay ended it,
/// and each time this long after a refusal, as the device does.
const PUBLISH_AGAIN: Duration = Duration::from_secs(1);
/// How long the loads may take to connect their devices, and to send
/// them back home.
const CONNECTED_WITHIN: Duration = Duration::from_secs(900);
/// How long a step's calls may take to be set up.
const CALLS_READY_WITHIN: Duration = Duration::from_secs(120);
/// The first number of a step's call devices, apart from the others.
const CALL_NUMBERS: usize = 10_000_000;
/// The core a device's first connection ID names. A fielded device's is
/// random, so its core has nothing to do with its first relay; here it is
/// counted out evenly, the same in every run.
/// The first relay is the number modulo the relays, so the core is taken
/// from the quotient.
fn device_core(number: usize, cores: usize) -> usize {
    number / RELAY_NAMES.len() % cores
}

/// A silent handshake's client gives it up after this: past the relay's
/// 10 s for a handshake, before its Initial, sent again after 1, 3 and
/// 7 s, would be sent again after 15 s to a relay that has forgotten it.
const SILENT_GIVEN_UP: Duration = Duration::from_secs(12);
/// The legs a step shows a LEG line for at most: the worst.
const LEGS_SHOWN: usize = 30;
/// The TIMELINE starts this long before each drain.
const BEFORE_DRAIN: u64 = 10;
/// The core relays' names: A and B.
const RELAY_NAMES: [&str; 2] = ["c1", "c2"];
/// The location server's name.
const LOCATION_NAME: &str = "ls1";

/// What goes wrong in each step, beyond the drain (`--mean`): the mean
/// things that need no more than the hosts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mean {
    /// A drains; nothing else.
    Drain,
    /// A drains and is killed `--mean-at` s into it.
    KillA,
    /// A drains; B, where it sends its devices, is killed `--mean-at` s
    /// into it and started again `--mean-down` s later.
    KillB,
    /// A drains; the location server is killed `--mean-at` s into it and
    /// started again `--mean-down` s later.
    KillLocation,
    /// No drain: A and B are killed at once and started again
    /// `--mean-down` s later.
    BothDown,
    /// No drain: `--mean-at` s in, every device's address changes, as when
    /// a carrier's NAT starts again: each device endpoint moves to a new
    /// socket, its sessions on it. The call server stays where it is.
    NatReboot,
    /// A drains; from `--mean-at` s into it B gets `--mean-rate` new
    /// handshakes a second for `--mean-down` s, none ever finished, as a
    /// flood that holds the places for handshakes in progress.
    SilentB,
    /// No drain: `--mean-at` s in, the network between A and B is cut,
    /// every packet between their addresses lost, and joined again
    /// `--mean-down` s later. Each relay's host routes the other's address
    /// nowhere, so each relay needs an address of its own: not on
    /// loopback.
    CutCores,
}

impl Mean {
    const ALL: [Mean; 8] = [
        Mean::Drain,
        Mean::KillA,
        Mean::KillB,
        Mean::KillLocation,
        Mean::BothDown,
        Mean::NatReboot,
        Mean::SilentB,
        Mean::CutCores,
    ];

    pub fn parse(word: &str) -> Result<Mean, Failure> {
        Mean::ALL
            .into_iter()
            .find(|mean| mean.name() == word)
            .ok_or_else(|| format!("unknown mean thing {word}").into())
    }

    fn name(self) -> &'static str {
        match self {
            Mean::Drain => "drain",
            Mean::KillA => "kill-a",
            Mean::KillB => "kill-b",
            Mean::KillLocation => "kill-location",
            Mean::BothDown => "both-down",
            Mean::NatReboot => "nat-reboot",
            Mean::SilentB => "silent-b",
            Mean::CutCores => "cut-cores",
        }
    }
}

/// What the conductor does to a host: 0 A, 1 B, 2 the location server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Act {
    /// SIGTERM to A, which drains into B.
    Drain,
    /// SIGKILL.
    Kill(usize),
    /// Started again, as at the run's start.
    Start(usize),
    /// Every device endpoint on a new socket.
    Rebind,
    /// Silent handshakes at the relay, `--mean-down` s long.
    Silent(usize),
    /// The network between A and B cut.
    Cut,
    /// And joined again.
    Join,
}

/// A step's acts, each with its time from the step's drain.
fn mean_acts(mean: Mean, at: Duration, down: Duration) -> Vec<(Duration, Act)> {
    let now = Duration::ZERO;
    match mean {
        Mean::Drain => vec![(now, Act::Drain)],
        Mean::KillA => vec![(now, Act::Drain), (at, Act::Kill(0))],
        Mean::KillB => vec![
            (now, Act::Drain),
            (at, Act::Kill(1)),
            (at + down, Act::Start(1)),
        ],
        Mean::KillLocation => vec![
            (now, Act::Drain),
            (at, Act::Kill(2)),
            (at + down, Act::Start(2)),
        ],
        Mean::BothDown => vec![
            (now, Act::Kill(0)),
            (now, Act::Kill(1)),
            (down, Act::Start(0)),
            (down, Act::Start(1)),
        ],
        Mean::NatReboot => vec![(at, Act::Rebind)],
        Mean::SilentB => vec![(now, Act::Drain), (at, Act::Silent(1))],
        Mean::CutCores => vec![(at, Act::Cut), (at + down, Act::Join)],
    }
}

/// A socket that sends but never receives: a client on it starts
/// handshakes and finishes none.
#[derive(Debug)]
struct Deaf(Arc<dyn quinn::AsyncUdpSocket>);

impl quinn::AsyncUdpSocket for Deaf {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        self.0.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        self.0.try_send(transmit)
    }

    fn poll_recv(
        &self,
        _: &mut std::task::Context,
        _: &mut [std::io::IoSliceMut<'_>],
        _: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Pending
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

/// Starts `rate` handshakes a second at `relay` for `lasting`, none ever
/// finished: each holds one of the relay's places for handshakes in
/// progress until the relay gives it up. The client gives each up after
/// `config`'s idle time, before its Initial would be sent again to a relay
/// that has forgotten it. The handshakes started.
async fn silent_handshakes(
    relay: SocketAddr,
    server_name: String,
    config: ClientConfig,
    rate: u64,
    lasting: Duration,
) -> Result<u64, Failure> {
    use quinn::Runtime;
    let socket = crate::socket_on(([0, 0, 0, 0], 0).into(), 1 << 20)?;
    let deaf = Arc::new(Deaf(quinn::TokioRuntime.wrap_udp_socket(socket)?));
    let endpoint = Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        deaf,
        Arc::new(quinn::TokioRuntime),
    )?;
    let until = tokio::time::Instant::now() + lasting;
    let mut ticks = tokio::time::interval(Duration::from_secs_f64(1.0 / rate.max(1) as f64));
    let mut started = 0;
    while tokio::time::Instant::now() < until {
        ticks.tick().await;
        if let Ok(connecting) = endpoint.connect_with(config.clone(), relay, &server_name) {
            started += 1;
            // Held, not dropped: a dropped handshake would be closed.
            tokio::spawn(async move {
                let _ = connecting.await;
            });
        }
    }
    Ok(started)
}

/// The second, counted from the drain's, from which every device has a
/// session and none is lost again to the timeline's end: when the step
/// is whole again; `None` if it is not by then. A session that died
/// counts until its device finds out, when it is lost.
fn whole_from(timeline: &BTreeMap<u64, [u64; 7]>, drain: u64, devices: u64) -> Option<i64> {
    let mut last_bad = None;
    let mut cut_before = None;
    for (second, line) in timeline.range(drain.saturating_sub(1)..) {
        let lost = cut_before.is_some_and(|before| line[6] > before);
        cut_before = Some(line[6]);
        if *second >= drain && (lost || line[0] + line[1] < devices) {
            last_bad = Some(*second);
        }
    }
    let last = *timeline.keys().next_back()?;
    match last_bad {
        None => Some(0),
        Some(bad) if bad == last => None,
        Some(bad) => timeline
            .range(bad + 1..)
            .next()
            .map(|(second, _)| *second as i64 - drain as i64),
    }
}

/// The name relay `at` is reached by, as its certificate names it.
fn relay_host(at: usize) -> String {
    device_auth::server_name(device_auth::ServerRole::CoreRelay, RELAY_NAMES[at])
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_millis() as u64)
        .unwrap_or(0)
}

fn idle_name(number: usize) -> String {
    crate::device_name(number)
}

/// A call device's name, under the server session that takes its voice
/// (`number mod servers`), so that only that one takes it.
fn call_name(number: usize, servers: usize) -> String {
    format!("rs/call/s{}/dev{number}", number % servers.max(1))
}

fn namespace_of(name: &str) -> Namespace {
    Namespace::new(name.split('/'))
}

fn waiting() -> Parameters {
    Parameters {
        rendezvous_timeout: Some(1 << 40),
        ..Parameters::default()
    }
}

/// Where a GOAWAY's session URI sends a device: `moqt://<address:port>?…`,
/// or `None` for the same relay (an empty URI) or a URI it cannot read.
fn goaway_address(uri: &[u8]) -> Option<SocketAddr> {
    let text = std::str::from_utf8(uri).ok()?;
    let rest = text.strip_prefix("moqt://")?;
    let authority = rest.split(['?', '/']).next()?;
    authority.parse().ok()
}

/// How the devices connect and come back, for every load.
#[derive(Clone, Copy, Debug)]
pub struct Rule {
    /// What the devices offer for the key exchange.
    pub key_exchange: moqt_quic::KeyExchange,
    pub keepalive: Duration,
    pub idle: Duration,
    pub window_start: Duration,
    pub window_max: Duration,
    pub window_reset_after: Duration,
    pub handshake_limit: Duration,
}

/// One load's devices: numbers `first..first + count`, connected `rate` a
/// second, at most `concurrency` handshakes at once.
#[derive(Clone, Debug)]
pub struct FleetPlan {
    pub first: usize,
    pub count: usize,
    pub relays: [SocketAddr; 2],
    pub rate: u64,
    pub concurrency: usize,
    pub sockets: usize,
    pub cores: usize,
    pub buffer: usize,
    pub signal: bool,
    pub rule: Rule,
}

impl FleetPlan {
    /// The plan as the `fleet` command's words.
    fn words(&self) -> String {
        let rule = &self.rule;
        format!(
            "fleet first={} count={} a={} b={} rate={} concurrency={} sockets={} cores={} \
             buffer={} signal={} key_exchange={} keepalive_ms={} idle_ms={} \
             window_start_ms={} window_max_ms={} reset_ms={} handshake_ms={}",
            self.first,
            self.count,
            self.relays[0],
            self.relays[1],
            self.rate,
            self.concurrency,
            self.sockets,
            self.cores,
            self.buffer,
            u8::from(self.signal),
            rule.key_exchange,
            rule.keepalive.as_millis(),
            rule.idle.as_millis(),
            rule.window_start.as_millis(),
            rule.window_max.as_millis(),
            rule.window_reset_after.as_millis(),
            rule.handshake_limit.as_millis(),
        )
    }

    fn from_words(words: &str) -> Result<FleetPlan, Failure> {
        let values: HashMap<&str, &str> = words
            .split_whitespace()
            .filter_map(|word| word.split_once('='))
            .collect();
        let get = |key: &str| -> Result<&str, Failure> {
            values
                .get(key)
                .copied()
                .ok_or_else(|| format!("fleet without {key}").into())
        };
        let ms = |key: &str| -> Result<Duration, Failure> {
            Ok(Duration::from_millis(get(key)?.parse()?))
        };
        Ok(FleetPlan {
            first: get("first")?.parse()?,
            count: get("count")?.parse()?,
            relays: [get("a")?.parse()?, get("b")?.parse()?],
            rate: get("rate")?.parse()?,
            concurrency: get("concurrency")?.parse()?,
            sockets: get("sockets")?.parse()?,
            cores: get("cores")?.parse()?,
            buffer: get("buffer")?.parse()?,
            signal: get("signal")? == "1",
            rule: Rule {
                key_exchange: get("key_exchange")?.parse()?,
                keepalive: ms("keepalive_ms")?,
                idle: ms("idle_ms")?,
                window_start: ms("window_start_ms")?,
                window_max: ms("window_max_ms")?,
                window_reset_after: ms("reset_ms")?,
                handshake_limit: ms("handshake_ms")?,
            },
        })
    }
}

/// What a load's devices did, counted as they go.
#[derive(Default)]
struct Counts {
    /// Sessions up at A and at B now.
    at: [AtomicI64; 2],
    /// Devices that have had a session at all.
    connected: AtomicU64,
    tries: AtomicU64,
    failed: AtomicU64,
    goaways: AtomicU64,
    /// Moves make before break: by a GOAWAY, or home.
    moved: AtomicU64,
    /// Sessions lost without a move.
    cut: AtomicU64,
}

impl Counts {
    fn line(&self) -> [u64; 7] {
        [
            self.at[0].load(Ordering::Relaxed).max(0) as u64,
            self.at[1].load(Ordering::Relaxed).max(0) as u64,
            self.tries.load(Ordering::Relaxed),
            self.failed.load(Ordering::Relaxed),
            self.goaways.load(Ordering::Relaxed),
            self.moved.load(Ordering::Relaxed),
            self.cut.load(Ordering::Relaxed),
        ]
    }
}

/// A load's idle devices.
pub struct Fleet {
    plan: FleetPlan,
    counts: Counts,
    /// Where each device is: 0 nowhere, 1 A, 2 B.
    place: Vec<AtomicU8>,
    /// Wakes a device to go back to its first relay.
    home: Vec<Notify>,
    /// Every second: unix seconds, then `Counts::line`.
    timeline: Mutex<Vec<[u64; 8]>>,
    endpoints: Vec<Endpoint>,
    roots: RootCertStore,
    issuer: Arc<device_auth::pki::Issuer>,
}

/// How a session ended for a device.
enum Next {
    /// Moved make before break to a new session at relay `at`.
    Moved(Session, usize),
    /// Lost; `wait` unless it should come back at once.
    Lost { wait: bool },
}

impl Fleet {
    /// Starts the devices of `plan`; they connect in the background.
    pub fn start(
        plan: FleetPlan,
        issuer: Arc<device_auth::pki::Issuer>,
    ) -> Result<Arc<Fleet>, Failure> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(issuer.certificate().to_vec()))?;
        let endpoints = (0..plan.sockets.max(1))
            .map(|_| endpoint(plan.buffer))
            .collect::<Result<Vec<_>, _>>()?;
        let fleet = Arc::new(Fleet {
            place: (0..plan.count).map(|_| AtomicU8::new(0)).collect(),
            home: (0..plan.count).map(|_| Notify::new()).collect(),
            counts: Counts::default(),
            timeline: Mutex::new(Vec::new()),
            endpoints,
            roots,
            issuer,
            plan,
        });
        let sampling = fleet.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                let line = sampling.counts.line();
                let mut point = [unix_ms() / 1000, 0, 0, 0, 0, 0, 0, 0];
                point[1..].copy_from_slice(&line);
                if let Ok(mut timeline) = sampling.timeline.lock() {
                    timeline.push(point);
                }
            }
        });
        let starting = fleet.clone();
        tokio::spawn(async move {
            let handshakes = Arc::new(Semaphore::new(starting.plan.concurrency.max(1)));
            let begun = tokio::time::Instant::now();
            for index in 0..starting.plan.count {
                if starting.plan.rate > 0 {
                    let due = Duration::from_secs_f64(index as f64 / starting.plan.rate as f64);
                    tokio::time::sleep_until(begun + due).await;
                }
                let fleet = starting.clone();
                let handshakes = handshakes.clone();
                tokio::spawn(async move { fleet.device(index, handshakes).await });
            }
        });
        Ok(fleet)
    }

    fn number(&self, index: usize) -> usize {
        self.plan.first + index
    }

    /// The device's first relay: A for even numbers, B for odd ones.
    fn first_relay(&self, index: usize) -> usize {
        self.number(index) % RELAY_NAMES.len()
    }

    fn config(&self, index: usize) -> Result<ClientConfig, Failure> {
        let number = self.number(index);
        let leaf = self
            .issuer
            .client(&idle_name(number))
            .map_err(|error| error.to_string())?;
        let rule = &self.plan.rule;
        let mut config = moqt_quic::device_client_config(
            self.roots.clone(),
            transport(8, 8, rule.idle, Some(rule.keepalive))?,
            Some((leaf.certificate.clone(), leaf.private_key())),
            rule.key_exchange,
        )?;
        if self.plan.cores > 1 {
            shared_port::to_core(&mut config, device_core(number, self.plan.cores));
        }
        Ok(config)
    }

    /// Opens a session at relay `at`, within the handshake limit.
    async fn open(
        &self,
        index: usize,
        config: &ClientConfig,
        at: usize,
        count: u64,
    ) -> Option<Session> {
        self.counts.tries.fetch_add(1, Ordering::Relaxed);
        let endpoint = &self.endpoints[self.number(index) % self.endpoints.len()];
        let opened = open(
            endpoint,
            config.clone(),
            &self.plan.relays,
            at,
            count,
            self.plan.rule.handshake_limit,
        )
        .await;
        if opened.is_none() {
            self.counts.failed.fetch_add(1, Ordering::Relaxed);
        }
        opened
    }

    /// Its order from the top, each relay once, the first that answers.
    async fn in_order(
        &self,
        index: usize,
        config: &ClientConfig,
        count: &mut u64,
    ) -> Option<(Session, usize)> {
        let first = self.first_relay(index);
        for at in [first, 1 - first] {
            *count = moqt_location::next_connect_count(*count);
            if let Some(session) = self.open(index, config, at, *count).await {
                return Some((session, at));
            }
        }
        None
    }

    async fn device(self: Arc<Self>, index: usize, handshakes: Arc<Semaphore>) {
        let Ok(config) = self.config(index) else {
            return;
        };
        let rule = self.plan.rule;
        let number = self.number(index);
        let mut count = 0;
        let mut window = rule.window_start;
        // The first connect, one of `concurrency` at a time.
        let (mut session, mut at) = loop {
            let permit = handshakes.acquire().await;
            let first = self.in_order(index, &config, &mut count).await;
            drop(permit);
            if let Some(first) = first {
                break first;
            }
            let salt = unix_ms();
            tokio::time::sleep(spread(number, salt, window)).await;
            window = (window * 2).min(rule.window_max);
        };
        self.counts.connected.fetch_add(1, Ordering::Relaxed);
        let mut alive = 0u64;
        loop {
            self.counts.at[at].fetch_add(1, Ordering::Relaxed);
            self.place[index].store(at as u8 + 1, Ordering::Relaxed);
            alive += 1;
            hold(session.clone(), &idle_name(number), self.plan.signal, alive);
            let began = Instant::now();
            let next = self
                .until_it_ends(index, &config, &session, at, &mut count)
                .await;
            self.counts.at[at].fetch_sub(1, Ordering::Relaxed);
            self.place[index].store(0, Ordering::Relaxed);
            match next {
                Next::Moved(new, to) => {
                    session.close(0, "moved");
                    self.counts.moved.fetch_add(1, Ordering::Relaxed);
                    (session, at) = (new, to);
                }
                Next::Lost { mut wait } => {
                    self.counts.cut.fetch_add(1, Ordering::Relaxed);
                    if began.elapsed() > rule.window_reset_after {
                        window = rule.window_start;
                    }
                    (session, at) = loop {
                        if wait {
                            tokio::time::sleep(spread(number, unix_ms(), window)).await;
                            window = (window * 2).min(rule.window_max);
                        }
                        wait = true;
                        if let Some(back) = self.in_order(index, &config, &mut count).await {
                            break back;
                        }
                    };
                }
            }
        }
    }

    /// Waits for the session to end, or for a move: by a GOAWAY, or home
    /// when told.
    async fn until_it_ends(
        &self,
        index: usize,
        config: &ClientConfig,
        session: &Session,
        at: usize,
        count: &mut u64,
    ) -> Next {
        loop {
            tokio::select! {
                goaway = session.goaway_received() => {
                    let Ok(goaway) = goaway else {
                        return Next::Lost { wait: true };
                    };
                    self.counts.goaways.fetch_add(1, Ordering::Relaxed);
                    let to = goaway_address(&goaway.uri)
                        .and_then(|address| self.plan.relays.iter().position(|relay| *relay == address))
                        .unwrap_or(at);
                    // The named relay every 2 s while the old session lives.
                    loop {
                        *count = moqt_location::next_connect_count(*count);
                        tokio::select! {
                            new = self.open(index, config, to, *count) => {
                                if let Some(new) = new {
                                    return Next::Moved(new, to);
                                }
                            }
                            _ = session.connection().closed() => return Next::Lost { wait: false },
                        }
                        tokio::select! {
                            _ = tokio::time::sleep(GOAWAY_RETRY) => {}
                            _ = session.connection().closed() => return Next::Lost { wait: false },
                        }
                    }
                }
                _ = self.home[index].notified() => {
                    let home = self.first_relay(index);
                    if home != at {
                        *count = moqt_location::next_connect_count(*count);
                        if let Some(new) = self.open(index, config, home, *count).await {
                            return Next::Moved(new, home);
                        }
                    }
                }
            }
        }
    }

    /// Sends the devices that are not at their first relay back there,
    /// `pace` a second, in passes 5 s apart until none is away.
    fn send_home(self: &Arc<Self>, pace: u64) {
        let fleet = self.clone();
        tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + CONNECTED_WITHIN;
            while fleet.away() > 0 && tokio::time::Instant::now() < deadline {
                let begun = tokio::time::Instant::now();
                let mut sent = 0u64;
                for index in 0..fleet.plan.count {
                    let at = fleet.place[index].load(Ordering::Relaxed);
                    if at == 0 || at == fleet.first_relay(index) as u8 + 1 {
                        continue;
                    }
                    if pace > 0 {
                        let due = Duration::from_secs_f64(sent as f64 / pace as f64);
                        tokio::time::sleep_until(begun + due).await;
                    }
                    fleet.home[index].notify_one();
                    sent += 1;
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
    }

    /// Moves every endpoint to a new socket, as a NAT that starts again
    /// gives each device a new address: its sessions go on from there.
    fn rebind(&self) -> Result<(), Failure> {
        for endpoint in &self.endpoints {
            endpoint.rebind(crate::socket_on(
                ([0, 0, 0, 0], 0).into(),
                self.plan.buffer,
            )?)?;
        }
        Ok(())
    }

    /// How many devices are away from their first relay.
    fn away(&self) -> u64 {
        (0..self.plan.count)
            .filter(|index| {
                self.place[*index].load(Ordering::Relaxed) != self.first_relay(*index) as u8 + 1
            })
            .count() as u64
    }

    fn count_line(&self) -> String {
        let line = self.counts.line();
        format!(
            "COUNT {} {} {} {} {} {} {} {} {}",
            line[0],
            line[1],
            line[2],
            line[3],
            line[4],
            line[5],
            line[6],
            self.counts.connected.load(Ordering::Relaxed),
            self.away()
        )
    }
}

/// A connection and its MoQT session at `relay`, as a certified device
/// opens it, within `limit`.
async fn open(
    endpoint: &Endpoint,
    config: ClientConfig,
    relays: &[SocketAddr; 2],
    at: usize,
    count: u64,
    limit: Duration,
) -> Option<Session> {
    let opening = async {
        let connection = endpoint
            .connect_with(config, relays[at], &relay_host(at))
            .ok()?
            .await
            .ok()?;
        let setup = vec![KeyValue::Int(moqt_location::CONNECT_COUNT_OPTION, count)];
        Session::start(connection, Role::Client, setup).await.ok()
    };
    tokio::time::timeout(limit, opening).await.ok().flatten()
}

/// What a device holds on each new session: a waiting SUBSCRIBE for its
/// incoming signal track and, with `signal`, its outgoing one published
/// with one `alive <n>`; both until the session ends.
fn hold(session: Session, name: &str, signal: bool, alive: u64) {
    let namespace = namespace_of(name);
    tokio::spawn(async move {
        let incoming = session.subscribe(namespace.clone(), b"in".to_vec(), waiting());
        let publishing = async {
            if !signal {
                return None;
            }
            let alias = NEXT_ALIAS.fetch_add(1, Ordering::Relaxed);
            let publication = session
                .publish(
                    namespace,
                    b"signal".to_vec(),
                    alias,
                    Parameters::default(),
                    vec![],
                )
                .await
                .ok()?;
            let header = SubgroupHeader {
                track_alias: alias,
                group: alive,
                subgroup: SubgroupId::Zero,
                priority: None,
                has_properties: false,
                end_of_group: true,
                first_object: true,
            };
            let mut writer = session.open_subgroup(header).await.ok()?;
            let text = format!("alive {alive}");
            let object = SubgroupObject {
                object: 0,
                properties: None,
                content: ObjectContent::Payload(text.as_bytes()),
            };
            writer.write(&object).await.ok()?;
            writer.finish();
            Some(publication)
        };
        let (_incoming, _outgoing) = tokio::join!(incoming, publishing);
        session.connection().closed().await;
    });
}

/// The issuer made again on a fleet load, from the conductor's key.
fn issuer_of(key_hex: &str) -> Result<Arc<device_auth::pki::Issuer>, Failure> {
    let key = unhex(key_hex)?;
    Ok(Arc::new(
        device_auth::pki::Issuer::with_key(ISSUER, &key).map_err(|error| error.to_string())?,
    ))
}

/// A load that holds devices only, for the conductor, one control
/// connection after another: `issuer KEY`, then
/// `fleet …` (`FleetPlan::words`) starts the devices; `count` answers
/// `COUNT at_a at_b tries failed goaways moved cut connected away`;
/// `home PACE` sends the devices back to their first relay; `timeline`
/// answers a line a second, then `END`.
pub fn fleet_host(control: SocketAddr, threads: usize) -> Result<(), Failure> {
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    if threads > 0 {
        runtime.worker_threads(threads);
    }
    let runtime = runtime.enable_all().build()?;
    let listener = TcpListener::bind(control)?;
    eprintln!("fleet listening on {control}");
    let mut issuer = None;
    let mut fleet: Option<Arc<Fleet>> = None;
    // One connection after another, as a check that the port is open
    // comes first; the devices stay until `stop`.
    'connections: for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let mut reply = stream.try_clone()?;
        for line in BufReader::new(stream).lines() {
            let Ok(line) = line else { break };
            let (command, rest) = line.split_once(' ').unwrap_or((line.as_str(), ""));
            match command {
                "issuer" => {
                    issuer = Some(issuer_of(rest.trim())?);
                    writeln!(reply, "OK")?;
                }
                "fleet" => {
                    let plan = FleetPlan::from_words(rest)?;
                    let issuer = issuer.clone().ok_or("fleet before issuer")?;
                    let _guard = runtime.enter();
                    fleet = Some(Fleet::start(plan, issuer)?);
                    writeln!(reply, "OK")?;
                }
                "count" => {
                    let fleet = fleet.as_ref().ok_or("count before fleet")?;
                    writeln!(reply, "{}", fleet.count_line())?;
                }
                "rebind" => {
                    let fleet = fleet.as_ref().ok_or("rebind before fleet")?;
                    let _guard = runtime.enter();
                    fleet.rebind()?;
                    writeln!(reply, "OK")?;
                }
                "home" => {
                    let fleet = fleet.as_ref().ok_or("home before fleet")?;
                    let _guard = runtime.enter();
                    fleet.send_home(rest.trim().parse()?);
                    writeln!(reply, "OK")?;
                }
                "timeline" => {
                    let fleet = fleet.as_ref().ok_or("timeline before fleet")?;
                    let points = fleet
                        .timeline
                        .lock()
                        .map(|points| points.clone())
                        .unwrap_or_default();
                    for point in points {
                        let words: Vec<String> = point.iter().map(u64::to_string).collect();
                        writeln!(reply, "T {}", words.join(" "))?;
                    }
                    writeln!(reply, "END")?;
                }
                "stop" => {
                    writeln!(reply, "STOPPED")?;
                    break 'connections;
                }
                _ => writeln!(reply, "UNKNOWN")?,
            }
        }
    }
    runtime.shutdown_timeout(Duration::from_secs(1));
    Ok(())
}

/// Groups heard, as bits.
#[derive(Default)]
struct Bits(Vec<u64>);

impl Bits {
    /// Sets `group`; whether it was set already.
    fn set(&mut self, group: u64) -> bool {
        let (word, bit) = ((group / 64) as usize, group % 64);
        if self.0.len() <= word {
            self.0.resize(word + 1, 0);
        }
        let was = self.0[word] & (1 << bit) != 0;
        self.0[word] |= 1 << bit;
        was
    }

    fn has(&self, group: u64) -> bool {
        let (word, bit) = ((group / 64) as usize, group % 64);
        self.0.get(word).is_some_and(|word| word & (1 << bit) != 0)
    }
}

/// What the groups `0..sent` lost: how many, the longest run, and when, by
/// unix second, from the time `start` (unix ms) of group 0.
fn losses(heard: &Bits, sent: u64, start: u64, by_second: &mut BTreeMap<u64, u64>) -> (u64, u64) {
    let (mut lost, mut run, mut longest) = (0, 0, 0);
    for group in 0..sent {
        if heard.has(group) {
            run = 0;
            continue;
        }
        lost += 1;
        run += 1;
        longest = longest.max(run);
        let second = (start + group * PACKET_INTERVAL.as_millis() as u64) / 1000;
        *by_second.entry(second).or_default() += 1;
    }
    (lost, longest)
}

/// One leg of a call, as both ends count it. Times are unix ms, 0 for not
/// yet.
#[derive(Default)]
struct Leg {
    number: usize,
    /// Groups of the device's voice the server heard, and of the server's
    /// voice the device heard on any of its sessions.
    up: Mutex<Bits>,
    down: Mutex<Bits>,
    up_twice: AtomicU64,
    down_twice: AtomicU64,
    up_sent: AtomicU64,
    down_sent: AtomicU64,
    up_start: AtomicU64,
    down_start: AtomicU64,
    /// The server took the device's voice; the device's waiting SUBSCRIBE
    /// took the server's.
    up_ready: AtomicBool,
    down_ready: AtomicBool,
    /// 1 at A, 2 at B, 0 between sessions.
    at: AtomicU8,
    goaway: AtomicU64,
    switched: AtomicU64,
    heard_new: AtomicU64,
    closed_old: AtomicU64,
    /// The newest session on which the server's voice has arrived.
    heard_session: AtomicU64,
    /// Sessions lost without a move, and tries of a GOAWAY's relay that
    /// failed.
    lost: AtomicU64,
    failed_tries: AtomicU64,
    /// New sessions that ended before the server took the device's voice
    /// on them, each followed by another try.
    ended_early: AtomicU64,
    /// Times the relay ended the device's voice while its session lasted,
    /// as when the link to the server's relay was lost, and the device
    /// had it taken again.
    published_again: AtomicU64,
}

/// A step's calls.
struct Book {
    legs: Vec<Leg>,
    /// The call server's sessions.
    servers: usize,
    by_number: HashMap<usize, usize>,
    go: AtomicBool,
    stop: AtomicBool,
}

impl Book {
    fn new(numbers: impl Iterator<Item = usize>, servers: usize) -> Book {
        let legs: Vec<Leg> = numbers
            .map(|number| Leg {
                number,
                ..Leg::default()
            })
            .collect();
        let by_number = legs
            .iter()
            .enumerate()
            .map(|(at, leg)| (leg.number, at))
            .collect();
        Book {
            legs,
            servers,
            by_number,
            go: AtomicBool::new(false),
            stop: AtomicBool::new(false),
        }
    }

    /// A voice frame of leg `index`.
    fn frame(index: usize, payload: &mut [u8]) {
        payload[..4].copy_from_slice(&(index as u32).to_be_bytes());
        payload[4..12].copy_from_slice(&unix_ms().to_be_bytes());
    }

    /// The leg and group of a voice frame.
    fn heard(datagram: &[u8]) -> Option<(usize, u64)> {
        let object = ObjectDatagram::decode(datagram).ok()?;
        let ObjectContent::Payload(payload) = object.content else {
            return None;
        };
        let index = u32::from_be_bytes(payload.get(..4)?.try_into().ok()?) as usize;
        Some((index, object.group))
    }
}

/// Sends voice on leg `index` every 20 ms from when the calls go until
/// they stop, on whatever session and alias `via` holds at the time.
async fn speak(book: Arc<Book>, index: usize, via: Via, up: bool) {
    while !book.go.load(Ordering::Relaxed) {
        if book.stop.load(Ordering::Relaxed) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let leg = &book.legs[index];
    let (sent, start) = if up {
        (&leg.up_sent, &leg.up_start)
    } else {
        (&leg.down_sent, &leg.down_start)
    };
    let phase = Duration::from_micros((index as u64 * 7_919) % 20_000);
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + phase, PACKET_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut payload = vec![0x55u8; VOICE_PAYLOAD];
    start.store(unix_ms() + phase.as_millis() as u64, Ordering::Relaxed);
    let mut group = 0;
    while !book.stop.load(Ordering::Relaxed) {
        tick.tick().await;
        let current = via.lock().ok().and_then(|via| via.clone());
        let Some((session, alias)) = current else {
            continue;
        };
        // A frame counts as sent once it is handed to a session, whether
        // that session still carries it or not.
        Book::frame(index, &mut payload);
        let _ = session.send_object(&ObjectDatagram {
            track_alias: alias,
            group,
            object: 0,
            priority: None,
            properties: None,
            end_of_group: false,
            content: ObjectContent::Payload(&payload),
        });
        group += 1;
        sent.store(group, Ordering::Relaxed);
    }
}

/// A device's session of a leg: waits for the server's voice, and counts
/// each frame heard, twice on this session counted apart.
fn hear(book: Arc<Book>, index: usize, session: Session, generation: u64) {
    tokio::spawn(async move {
        let leg = &book.legs[index];
        let namespace = namespace_of(&call_name(leg.number, book.servers));
        let Ok(_subscription) = session
            .subscribe(namespace, b"audio-in".to_vec(), waiting())
            .await
        else {
            return;
        };
        leg.down_ready.store(true, Ordering::Relaxed);
        let mut mine = Bits::default();
        while let Ok(datagram) = session.read_datagram().await {
            let Some((heard, group)) = Book::heard(&datagram) else {
                continue;
            };
            if heard != index {
                continue;
            }
            if mine.set(group) {
                leg.down_twice.fetch_add(1, Ordering::Relaxed);
            }
            if let Ok(mut down) = leg.down.lock() {
                down.set(group);
            }
            if leg.heard_session.fetch_max(generation, Ordering::Relaxed) < generation {
                leg.heard_new.store(unix_ms(), Ordering::Relaxed);
            }
        }
    });
}

/// Which session carries a leg's voice now, and on which alias.
type Via = Arc<Mutex<Option<(Session, u64)>>>;

/// Offers the device's voice on `session` until the server takes it: the
/// alias, or `None` if the session ends or the calls stop first. Ended
/// by the relay while the session lasts, it is offered again
/// (`keep_offered`).
async fn offer(
    book: &Arc<Book>,
    index: usize,
    session: &Session,
    count: u64,
    via: &Via,
) -> Option<u64> {
    let (alias, publication) = offered(book, index, session, count).await?;
    tokio::spawn(keep_offered(
        book.clone(),
        index,
        session.clone(),
        count,
        publication,
        via.clone(),
    ));
    Some(alias)
}

/// The device's voice offered on `session`, again `PUBLISH_AGAIN` after
/// each refusal, until taken: its alias and publication.
async fn offered(
    book: &Book,
    index: usize,
    session: &Session,
    count: u64,
) -> Option<(u64, moqt_quic::Publication)> {
    let leg = &book.legs[index];
    let namespace = namespace_of(&call_name(leg.number, book.servers));
    let name = format!("audio-out.{count:x}").into_bytes();
    loop {
        let alias = NEXT_ALIAS.fetch_add(1, Ordering::Relaxed);
        let offered = session
            .publish(
                namespace.clone(),
                name.clone(),
                alias,
                Parameters::default(),
                vec![],
            )
            .await;
        match offered {
            Ok(publication) => return Some((alias, publication)),
            Err(_) if book.stop.load(Ordering::Relaxed) => return None,
            Err(_) if session.connection().close_reason().is_some() => return None,
            Err(_) => tokio::time::sleep(PUBLISH_AGAIN).await,
        }
    }
}

/// Holds the device's voice on `session` while the session lasts. Ended
/// by the relay meanwhile, as when its link to the server's relay was
/// lost, the voice is offered again `PUBLISH_AGAIN` later, as the device
/// does, and goes on the new alias; not on a session told GOAWAY or no
/// longer the one `via` names, as the device offers it only on its
/// current session.
async fn keep_offered(
    book: Arc<Book>,
    index: usize,
    session: Session,
    count: u64,
    mut publication: moqt_quic::Publication,
    via: Via,
) {
    let id = session.connection().stable_id();
    let not_ours = |held: &Option<(Session, u64)>| {
        held.as_ref()
            .is_none_or(|(held, _)| held.connection().stable_id() != id)
    };
    let leaving = || session.goaway().is_some() || not_ours(&via.lock().unwrap());
    loop {
        tokio::select! {
            _ = publication.ended() => {}
            _ = session.connection().closed() => return,
        }
        if leaving() {
            return;
        }
        tokio::time::sleep(PUBLISH_AGAIN).await;
        if leaving() {
            return;
        }
        let Some((alias, again)) = offered(&book, index, &session, count).await else {
            return;
        };
        {
            let mut held = via.lock().unwrap();
            if not_ours(&held) {
                return;
            }
            *held = Some((session.clone(), alias));
        }
        book.legs[index]
            .published_again
            .fetch_add(1, Ordering::Relaxed);
        publication = again;
    }
}

/// What a call device needs to connect.
struct CallWay {
    endpoint: Endpoint,
    config: ClientConfig,
    relays: [SocketAddr; 2],
    handshake_limit: Duration,
}

/// A leg's device: at A, then wherever a GOAWAY sends it, make before
/// break; a session lost without one comes back at once, A first.
async fn call_device(book: Arc<Book>, index: usize, way: CallWay) {
    let leg = &book.legs[index];
    let mut count = moqt_location::next_connect_count(0);
    let mut generation = 1;
    let (mut session, mut at) = loop {
        if book.stop.load(Ordering::Relaxed) {
            return;
        }
        if let Some(session) = open(
            &way.endpoint,
            way.config.clone(),
            &way.relays,
            0,
            count,
            way.handshake_limit,
        )
        .await
        {
            break (session, 0);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        count = moqt_location::next_connect_count(count);
    };
    leg.at.store(at as u8 + 1, Ordering::Relaxed);
    hear(book.clone(), index, session.clone(), generation);
    let via: Via = Arc::new(Mutex::new(None));
    tokio::spawn(speak(book.clone(), index, via.clone(), true));
    let Some(alias) = offer(&book, index, &session, count, &via).await else {
        return;
    };
    *via.lock().unwrap() = Some((session.clone(), alias));
    loop {
        tokio::select! {
            goaway = session.goaway_received() => {
                let to = match goaway {
                    Ok(goaway) => {
                        leg.goaway.store(unix_ms(), Ordering::Relaxed);
                        goaway_address(&goaway.uri)
                            .and_then(|address| way.relays.iter().position(|relay| *relay == address))
                            .unwrap_or(at)
                    }
                    Err(_) => 1 - at,
                };
                // The named relay every 2 s while the old session lives;
                // once it has ended, from the top at once.
                let new = loop {
                    if book.stop.load(Ordering::Relaxed) {
                        return;
                    }
                    count = moqt_location::next_connect_count(count);
                    let old_alive = session.connection().close_reason().is_none();
                    let target = if old_alive { to } else { 0 };
                    if let Some(new) = open(&way.endpoint, way.config.clone(), &way.relays, target, count, way.handshake_limit).await {
                        break (new, target);
                    }
                    leg.failed_tries.fetch_add(1, Ordering::Relaxed);
                    if session.connection().close_reason().is_some() {
                        if let Some(new) = open(&way.endpoint, way.config.clone(), &way.relays, 1, count, way.handshake_limit).await {
                            break (new, 1);
                        }
                    } else {
                        tokio::time::sleep(GOAWAY_RETRY).await;
                    }
                };
                let (new, to) = new;
                if session.connection().close_reason().is_some() {
                    leg.lost.fetch_add(1, Ordering::Relaxed);
                }
                generation += 1;
                leg.at.store(0, Ordering::Relaxed);
                hear(book.clone(), index, new.clone(), generation);
                let Some(alias) = offer(&book, index, &new, count, &via).await else {
                    if book.stop.load(Ordering::Relaxed) {
                        return;
                    }
                    // The new session ended first: as any lost session.
                    leg.ended_early.fetch_add(1, Ordering::Relaxed);
                    (session, at) = (new, to);
                    continue;
                };
                *via.lock().unwrap() = Some((new.clone(), alias));
                leg.switched.store(unix_ms(), Ordering::Relaxed);
                leg.at.store(to as u8 + 1, Ordering::Relaxed);
                // The old session goes a second after the server's voice
                // arrived on the new one, or after 5 s at most.
                let waited = Instant::now();
                while leg.heard_session.load(Ordering::Relaxed) < generation
                    && waited.elapsed() < Duration::from_secs(5)
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                tokio::time::sleep(OLD_KEPT).await;
                session.close(0, "moved");
                leg.closed_old.store(unix_ms(), Ordering::Relaxed);
                (session, at) = (new, to);
            }
            _ = tokio::time::sleep(Duration::from_millis(200)) => {
                if book.stop.load(Ordering::Relaxed) {
                    break;
                }
            }
        }
    }
    session.close(0, "call over");
}

/// The call server: sessions at B that ask for every track under
/// `rs/call`, take each device's voice, send their own into the device's
/// namespace and count what they hear.
struct CallServer {
    sessions: Vec<Session>,
    _endpoints: Vec<Endpoint>,
    _watches: Vec<moqt_quic::TrackWatch>,
    /// The step's calls the servers hear now.
    book: Arc<Mutex<Option<Arc<Book>>>>,
}

impl CallServer {
    async fn up(
        count: usize,
        relay: SocketAddr,
        cores: usize,
        config: &ClientConfig,
        buffer: usize,
    ) -> Result<CallServer, Failure> {
        let book: Arc<Mutex<Option<Arc<Book>>>> = Arc::new(Mutex::new(None));
        let mut sessions = Vec::new();
        let mut endpoints = Vec::new();
        let mut watches = Vec::new();
        for at in 0..count {
            let mut config = config.clone();
            if cores > 1 {
                shared_port::to_core(&mut config, at % cores);
            }
            let endpoint = endpoint(buffer)?;
            let connection = endpoint
                .connect_with(config, relay, &relay_host(1))?
                .await?;
            let session = Session::start(connection, Role::Client, vec![]).await?;
            watches.push(
                session
                    .subscribe_tracks(
                        Namespace::new(["rs".to_string(), "call".to_string(), format!("s{at}")]),
                        Parameters::default(),
                    )
                    .await?,
            );
            // Takes every voice offered and marks its leg.
            let (taking, books) = (session.clone(), book.clone());
            tokio::spawn(async move {
                while let Ok(incoming) = taking.accept_request().await {
                    let books = books.clone();
                    tokio::spawn(async move {
                        let Ok(Some(request)) = incoming.request().await else {
                            return;
                        };
                        let number = match &request.message {
                            moqt::Message::Publish { namespace, .. } => namespace
                                .0
                                .last()
                                .and_then(|field| std::str::from_utf8(field).ok())
                                .and_then(|field| field.strip_prefix("dev"))
                                .and_then(|number| number.parse::<usize>().ok()),
                            _ => None,
                        };
                        let Ok(mut subscription) =
                            request.accept_publish(Parameters::default()).await
                        else {
                            return;
                        };
                        let current = books.lock().ok().and_then(|book| book.clone());
                        if let (Some(book), Some(number)) = (current, number) {
                            if let Some(index) = book.by_number.get(&number) {
                                book.legs[*index].up_ready.store(true, Ordering::Relaxed);
                            }
                        }
                        let _ = subscription.done().await;
                    });
                }
            });
            // Counts the devices' voice.
            let (hearing, books) = (session.clone(), book.clone());
            tokio::spawn(async move {
                while let Ok(datagram) = hearing.read_datagram().await {
                    let Some((index, group)) = Book::heard(&datagram) else {
                        continue;
                    };
                    let current = books.lock().ok().and_then(|book| book.clone());
                    let Some(book) = current else { continue };
                    let Some(leg) = book.legs.get(index) else {
                        continue;
                    };
                    let twice = leg.up.lock().map(|mut up| up.set(group)).unwrap_or(false);
                    if twice {
                        leg.up_twice.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
            sessions.push(session);
            endpoints.push(endpoint);
        }
        Ok(CallServer {
            sessions,
            _endpoints: endpoints,
            _watches: watches,
            book,
        })
    }

    /// Sends the server's voice to leg `index` once its device's voice is
    /// taken, from the session whose calls it is (`number mod sessions`).
    fn send_to(&self, book: Arc<Book>, index: usize) {
        let session = self.sessions[book.legs[index].number % self.sessions.len()].clone();
        tokio::spawn(async move {
            let leg = &book.legs[index];
            while !leg.up_ready.load(Ordering::Relaxed) {
                if book.stop.load(Ordering::Relaxed) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let namespace = namespace_of(&call_name(leg.number, book.servers));
            let publication = loop {
                let alias = NEXT_ALIAS.fetch_add(1, Ordering::Relaxed);
                let publishing = session.publish(
                    namespace.clone(),
                    b"audio-in".to_vec(),
                    alias,
                    Parameters::default(),
                    vec![],
                );
                match publishing.await {
                    Ok(publication) => break (publication, alias),
                    Err(_) if book.stop.load(Ordering::Relaxed) => return,
                    Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
                }
            };
            let (_publication, alias) = publication;
            let via = Arc::new(Mutex::new(Some((session, alias))));
            speak(book, index, via, false).await;
        });
    }
}

/// The relay hosts, each behind a lock so the sampler and the commands
/// take turns.
struct Hosts {
    hosts: Vec<Mutex<Host>>,
    /// Every second, for A and B: unix ms and the sample, `None` while
    /// the relay is down.
    samples: Mutex<Vec<(u64, [Option<Sample>; 2])>>,
}

impl Hosts {
    fn ask(&self, host: usize, command: &str) -> Result<String, Failure> {
        let mut host = self.hosts[host].lock().map_err(|_| "a host's lock")?;
        host.ask(command)
    }

    fn sample(&self, host: usize) -> Option<Sample> {
        let mut host = self.hosts[host].lock().ok()?;
        host.sample_if_running().ok().flatten()
    }
}

/// The conductor's settings beyond the devices' rule.
#[derive(Clone, Debug)]
pub struct DrainPlan {
    /// The control ports of A's, B's and the location server's hosts.
    pub hosts: [SocketAddr; 3],
    /// Where A, B and the location server listen, and its lookups.
    pub relays: [SocketAddr; 2],
    pub location: SocketAddr,
    pub lookup: SocketAddr,
    /// The control ports of the other loads.
    pub fleets: Vec<SocketAddr>,
    pub devices: usize,
    pub calls: Vec<usize>,
    pub steady: u64,
    pub after: u64,
    pub pace: u32,
    pub within: u64,
    pub home_pace: u64,
    pub servers: usize,
    pub signal: bool,
    pub relay_handshakes: u64,
    pub relay_handshakes_per_second: u64,
    pub cores: usize,
    pub rate: u64,
    pub concurrency: usize,
    pub sockets: usize,
    pub buffer: usize,
    /// What goes wrong in each step, and when (`mean_acts`).
    pub mean: Mean,
    pub mean_at: Duration,
    pub mean_down: Duration,
    /// The silent handshakes a second (`Mean::SilentB`).
    pub mean_rate: u64,
}

/// A fleet on another load, over its control port.
struct Remote {
    writer: TcpStream,
    reader: BufReader<TcpStream>,
}

impl Remote {
    fn connect(control: SocketAddr) -> Result<Remote, Failure> {
        let writer = TcpStream::connect(control)?;
        let reader = BufReader::new(writer.try_clone()?);
        Ok(Remote { writer, reader })
    }

    fn ask(&mut self, command: &str) -> Result<String, Failure> {
        writeln!(self.writer, "{command}")?;
        let mut line = String::new();
        self.reader.read_line(&mut line)?;
        Ok(line.trim().to_string())
    }

    fn count(&mut self) -> Result<[u64; 9], Failure> {
        let line = self.ask("count")?;
        let numbers: Vec<u64> = line
            .strip_prefix("COUNT ")
            .ok_or_else(|| format!("a fleet answered {line:?}"))?
            .split_whitespace()
            .map(str::parse)
            .collect::<Result<_, _>>()?;
        numbers
            .try_into()
            .map_err(|_| format!("a fleet's count {line:?}").into())
    }

    fn timeline(&mut self) -> Result<Vec<[u64; 8]>, Failure> {
        writeln!(self.writer, "timeline")?;
        let mut points = Vec::new();
        loop {
            let mut line = String::new();
            if self.reader.read_line(&mut line)? == 0 {
                return Err("a fleet ended in its timeline".into());
            }
            let line = line.trim();
            if line == "END" {
                return Ok(points);
            }
            let numbers: Vec<u64> = line
                .strip_prefix("T ")
                .ok_or("a timeline line")?
                .split_whitespace()
                .map(str::parse)
                .collect::<Result<_, _>>()?;
            points.push(
                numbers
                    .try_into()
                    .map_err(|_| "a timeline line's numbers")?,
            );
        }
    }
}

/// Every load's devices: this one's and the others'.
struct Loads {
    own: Arc<Fleet>,
    remotes: Vec<Mutex<Remote>>,
}

impl Loads {
    /// The counts of all loads, summed.
    fn count(&self) -> Result<[u64; 9], Failure> {
        let mut total = [0u64; 9];
        let own = self.own.count_line();
        let own: Vec<u64> = own
            .strip_prefix("COUNT ")
            .unwrap_or("")
            .split_whitespace()
            .filter_map(|word| word.parse().ok())
            .collect();
        for (at, value) in own.iter().enumerate().take(9) {
            total[at] += value;
        }
        for remote in &self.remotes {
            let counted = remote.lock().map_err(|_| "a fleet's lock")?.count()?;
            for at in 0..9 {
                total[at] += counted[at];
            }
        }
        Ok(total)
    }

    fn rebind(&self) -> Result<(), Failure> {
        self.own.rebind()?;
        for remote in &self.remotes {
            let answer = remote.lock().map_err(|_| "a fleet's lock")?.ask("rebind")?;
            if answer != "OK" {
                return Err(format!("a fleet answered {answer:?} to rebind").into());
            }
        }
        Ok(())
    }

    fn send_home(&self, pace: u64) -> Result<(), Failure> {
        self.own.send_home(pace);
        for remote in &self.remotes {
            let answer = remote
                .lock()
                .map_err(|_| "a fleet's lock")?
                .ask(&format!("home {pace}"))?;
            if answer != "OK" {
                return Err(format!("a fleet answered {answer:?} to home").into());
            }
        }
        Ok(())
    }

    /// Every load's timeline, summed by unix second.
    fn timeline(&self) -> Result<BTreeMap<u64, [u64; 7]>, Failure> {
        let mut loads = vec![self
            .own
            .timeline
            .lock()
            .map(|points| points.clone())
            .unwrap_or_default()];
        for remote in &self.remotes {
            loads.push(remote.lock().map_err(|_| "a fleet's lock")?.timeline()?);
        }
        Ok(merge_timelines(loads))
    }
}

/// The loads' timelines, summed by unix second. Each load samples once a
/// second on its own clock, so a second may hold two of its samples or
/// none: each second takes each load's last sample at or before it, up
/// to the last second that every load has sampled.
fn merge_timelines(loads: Vec<Vec<[u64; 8]>>) -> BTreeMap<u64, [u64; 7]> {
    let loads: Vec<BTreeMap<u64, [u64; 7]>> = loads
        .into_iter()
        .map(|points| {
            points
                .into_iter()
                .map(|point| {
                    let mut line = [0; 7];
                    line.copy_from_slice(&point[1..]);
                    (point[0], line)
                })
                .collect()
        })
        .collect();
    let first = loads.iter().filter_map(|load| load.keys().next()).min();
    let last = loads
        .iter()
        .map(|load| load.keys().next_back())
        .min()
        .flatten();
    let (Some(&first), Some(&last)) = (first, last) else {
        return BTreeMap::new();
    };
    (first..=last)
        .map(|second| {
            let mut sum = [0; 7];
            for load in &loads {
                if let Some((_, line)) = load.range(..=second).next_back() {
                    for at in 0..7 {
                        sum[at] += line[at];
                    }
                }
            }
            (second, sum)
        })
        .collect()
}

/// A step's numbers, for its STEP line.
struct StepTimes {
    go: u64,
    drain: u64,
    ended: u64,
    end: u64,
}

/// Runs the whole measurement as the conductor.
pub async fn conductor(plan: DrainPlan, rule: Rule) -> Result<(), Failure> {
    if plan.mean == Mean::CutCores && plan.relays[0].ip() == plan.relays[1].ip() {
        return Err("cut-cores needs each relay on an address of its own".into());
    }
    let issuer =
        Arc::new(device_auth::pki::Issuer::new(ISSUER).map_err(|error| error.to_string())?);
    let role = |role, name: &str| {
        issuer
            .server_role(role, name, &device_auth::server_name(role, name))
            .map_err(|error| -> Failure { error.to_string().into() })
    };
    let relay_names = RELAY_NAMES;
    let location_name =
        device_auth::server_name(device_auth::ServerRole::LocationServer, LOCATION_NAME);
    let hosts = Arc::new(Hosts {
        hosts: plan
            .hosts
            .iter()
            .map(|control| Host::connect(*control).map(Mutex::new))
            .collect::<Result<_, _>>()?,
        samples: Mutex::new(Vec::new()),
    });
    for (at, name) in relay_names.iter().enumerate() {
        let leaf = role(device_auth::ServerRole::CoreRelay, name)?;
        let mut host = hosts.hosts[at].lock().map_err(|_| "a host's lock")?;
        host.file("issuer.der", &issuer.certificate())?;
        host.file("relay.der", &leaf.certificate)?;
        host.file("relay.key", &leaf.key)?;
    }
    {
        let leaf = role(device_auth::ServerRole::LocationServer, LOCATION_NAME)?;
        let mut host = hosts.hosts[2].lock().map_err(|_| "a host's lock")?;
        host.file("location.der", &leaf.certificate)?;
        host.file("location.key", &leaf.key)?;
    }
    let location_start = format!(
        "start-location --cert {{dir}}/location.der --key {{dir}}/location.key --lookup-listen {}",
        plan.lookup
    );
    let ready = hosts.ask(2, &location_start)?;
    eprintln!("progress: location server {ready}");
    let relay_start = |at: usize| -> String {
        let other = 1 - at;
        let mut words = vec![
            "start".to_string(),
            format!("--cores {}", plan.cores),
            "--cert {dir}/relay.der --key {dir}/relay.key --reset-key {dir}/reset.key".to_string(),
            format!("--name {}", relay_names[at]),
            "--device-issuer {dir}/issuer.der".to_string(),
            format!(
                "--location-server {} --location-trust {{dir}}/issuer.der --location-server-name {}",
                plan.location, location_name
            ),
            format!(
                "--lookup {} --lookup-trust {{dir}}/issuer.der --lookup-name {}",
                plan.lookup, location_name
            ),
            format!(
                "--peer {}={} --peer-trust {{dir}}/issuer.der",
                relay_names[other], plan.relays[other]
            ),
            format!(
                "--drain-to moqt://{}?n={} --drain-pace {} --drain-within {}",
                plan.relays[other],
                relay_host(other),
                plan.pace,
                plan.within
            ),
        ];
        if plan.relay_handshakes > 0 {
            words.push(format!("--handshakes {}", plan.relay_handshakes));
        }
        if plan.relay_handshakes_per_second > 0 {
            words.push(format!(
                "--handshakes-per-second {}",
                plan.relay_handshakes_per_second
            ));
        }
        words.join(" ")
    };
    for (at, name) in relay_names.iter().enumerate() {
        let ready = hosts.ask(at, &relay_start(at))?;
        if !ready.starts_with("READY") {
            return Err(format!("relay {name} answered {ready:?}").into());
        }
        eprintln!("progress: relay {name} {ready}");
    }
    tokio::time::sleep(Duration::from_secs(3)).await;

    // The sampler: A and B every second.
    let sampling = hosts.clone();
    let sampler_stop = Arc::new(AtomicBool::new(false));
    let sampler_stops = sampler_stop.clone();
    let sampler = std::thread::spawn(move || {
        while !sampler_stops.load(Ordering::Relaxed) {
            let started = Instant::now();
            let samples = [sampling.sample(0), sampling.sample(1)];
            if let Ok(mut all) = sampling.samples.lock() {
                all.push((unix_ms(), samples));
            }
            std::thread::sleep(Duration::from_secs(1).saturating_sub(started.elapsed()));
        }
    });

    // The devices, split evenly among the loads, this one first.
    let loads_count = 1 + plan.fleets.len();
    let share = plan.devices / loads_count;
    let fleet_plan = |first: usize, count: usize| FleetPlan {
        first,
        count,
        relays: plan.relays,
        rate: plan.rate,
        concurrency: plan.concurrency,
        sockets: plan.sockets,
        cores: plan.cores,
        buffer: plan.buffer,
        signal: plan.signal,
        rule,
    };
    let mut remotes = Vec::new();
    for (at, control) in plan.fleets.iter().enumerate() {
        let mut remote = Remote::connect(*control)?;
        let answer = remote.ask(&format!("issuer {}", hex(&issuer.key_der())))?;
        if answer != "OK" {
            return Err(format!("fleet {control} answered {answer:?} to issuer").into());
        }
        let first = share * (at + 1);
        let count = if at + 1 == plan.fleets.len() {
            plan.devices - first
        } else {
            share
        };
        let answer = remote.ask(&fleet_plan(first, count).words())?;
        if answer != "OK" {
            return Err(format!("fleet {control} answered {answer:?}").into());
        }
        remotes.push(Mutex::new(remote));
    }
    let own = Fleet::start(fleet_plan(0, share), issuer.clone())?;
    let loads = Loads { own, remotes };
    let connect_started = Instant::now();
    wait_for(&loads, "connected", |count| {
        count[0] + count[1] >= plan.devices as u64
    })
    .await?;
    let connect_seconds = connect_started.elapsed().as_secs_f64();
    eprintln!(
        "progress: {} devices connected in {connect_seconds:.0} s",
        plan.devices
    );
    println!(
        "CONNECTED devices={} seconds={connect_seconds:.1} loads={loads_count}",
        plan.devices
    );

    // The call server at B.
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(issuer.certificate().to_vec()))?;
    let server_leaf = role(device_auth::ServerRole::CallServer, "s1")?;
    let server_config = moqt_quic::server_client_config(
        roots.clone(),
        transport(65_536, 65_536, rule.idle, Some(rule.keepalive))?,
        server_leaf.certificate.clone(),
        server_leaf.private_key(),
    )?;
    let mut server = CallServer::up(
        plan.servers,
        plan.relays[1],
        plan.cores,
        &server_config,
        plan.buffer,
    )
    .await?;
    let call_endpoints = (0..64)
        .map(|_| endpoint(plan.buffer))
        .collect::<Result<Vec<_>, _>>()?;

    let mut first_step = true;
    for (step, calls) in plan.calls.iter().copied().enumerate() {
        if !first_step {
            // A again if it is down, and the devices whose first relay it
            // is back there.
            if hosts.sample(0).is_none() {
                let ready = hosts.ask(0, &relay_start(0))?;
                if !ready.starts_with("READY") {
                    return Err(format!("relay c1 answered {ready:?} on its restart").into());
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
            // The call server again if its relay went down.
            if server
                .sessions
                .iter()
                .any(|session| session.connection().close_reason().is_some())
            {
                server = CallServer::up(
                    plan.servers,
                    plan.relays[1],
                    plan.cores,
                    &server_config,
                    plan.buffer,
                )
                .await?;
                eprintln!("progress: call server connected again");
            }
            let home_started = Instant::now();
            loads.send_home(plan.home_pace)?;
            wait_for(&loads, "back home", |count| count[8] == 0).await?;
            eprintln!(
                "progress: devices back home in {:.0} s",
                home_started.elapsed().as_secs_f64()
            );
            tokio::time::sleep(Duration::from_secs(20)).await;
        }
        first_step = false;
        let first = CALL_NUMBERS + step * 100_000;
        let book = Arc::new(Book::new(first..first + 2 * calls, plan.servers));
        *server.book.lock().map_err(|_| "the book's lock")? = Some(book.clone());
        let device_transport = || transport(64, 64, rule.idle, Some(rule.keepalive));
        for index in 0..book.legs.len() {
            let number = book.legs[index].number;
            let leaf = issuer
                .client(&call_name(number, plan.servers))
                .map_err(|error| error.to_string())?;
            let mut config = moqt_quic::device_client_config(
                roots.clone(),
                device_transport()?,
                Some((leaf.certificate.clone(), leaf.private_key())),
                rule.key_exchange,
            )?;
            if plan.cores > 1 {
                shared_port::to_core(&mut config, device_core(number, plan.cores));
            }
            let way = CallWay {
                endpoint: call_endpoints[index % call_endpoints.len()].clone(),
                config,
                relays: plan.relays,
                handshake_limit: rule.handshake_limit,
            };
            tokio::spawn(call_device(book.clone(), index, way));
            server.send_to(book.clone(), index);
        }
        let set_up = Instant::now();
        while book.legs.iter().any(|leg| {
            !leg.up_ready.load(Ordering::Relaxed) || !leg.down_ready.load(Ordering::Relaxed)
        }) {
            if set_up.elapsed() > CALLS_READY_WITHIN {
                let up = book
                    .legs
                    .iter()
                    .filter(|leg| leg.up_ready.load(Ordering::Relaxed))
                    .count();
                let down = book
                    .legs
                    .iter()
                    .filter(|leg| leg.down_ready.load(Ordering::Relaxed))
                    .count();
                return Err(format!(
                    "{calls} calls not set up in {} s: {up} of {} legs' voice taken by the server, {down} taken by the devices",
                    CALLS_READY_WITHIN.as_secs(),
                    book.legs.len()
                )
                .into());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let go = unix_ms();
        book.go.store(true, Ordering::Relaxed);
        eprintln!("progress: step {calls} calls going");
        let mut calls_where: BTreeMap<u64, [u64; 2]> = BTreeMap::new();
        track_calls(&book, plan.steady, &mut calls_where).await;

        let drain = unix_ms();
        let begun = Instant::now();
        let counted_before = loads.count()?;
        let mut acts = mean_acts(plan.mean, plan.mean_at, plan.mean_down)
            .into_iter()
            .peekable();
        let mut done = Vec::new();
        let mut last_act = Duration::ZERO;
        // A mean thing is watched until a session dead since its last act
        // has been found out and its device has come back.
        let watch = rule.idle + rule.window_max + Duration::from_secs(30);
        let drain_limit =
            Instant::now() + Duration::from_secs(plan.within + 300) + plan.mean_at + plan.mean_down;
        loop {
            while let Some((when, act)) = acts.peek().copied() {
                if begun.elapsed() < when {
                    break;
                }
                acts.next();
                if act == Act::Rebind {
                    loads.rebind()?;
                    for endpoint in &call_endpoints {
                        endpoint
                            .rebind(crate::socket_on(([0, 0, 0, 0], 0).into(), plan.buffer)?)?;
                    }
                    last_act = begun.elapsed();
                    done.push(format!("{:.1}:rebind-devices", last_act.as_secs_f64()));
                    eprintln!(
                        "progress: devices on new sockets at {:.1} s",
                        last_act.as_secs_f64()
                    );
                    continue;
                }
                if let Act::Cut | Act::Join = act {
                    // Each side routes the other's address nowhere, so
                    // neither sends the other anything.
                    let (command, wanted, verb) = match act {
                        Act::Cut => ("cut", "CUT", "cut"),
                        _ => ("join", "JOINED", "join"),
                    };
                    for (host, other) in [(0, 1), (1, 0)] {
                        let line = format!("{command} {}", plan.relays[other].ip());
                        let answer = hosts.ask(host, &line)?;
                        if !answer.starts_with(wanted) {
                            return Err(
                                format!("host {host} answered {answer:?} to {command}").into()
                            );
                        }
                    }
                    last_act = begun.elapsed();
                    done.push(format!("{:.1}:{verb}-cores", last_act.as_secs_f64()));
                    eprintln!(
                        "progress: {verb} between the cores at {:.1} s",
                        last_act.as_secs_f64()
                    );
                    continue;
                }
                if let Act::Silent(at) = act {
                    let leaf = issuer.client("silent").map_err(|error| error.to_string())?;
                    let config = moqt_quic::device_client_config(
                        roots.clone(),
                        transport(4, 4, SILENT_GIVEN_UP, None)?,
                        Some((leaf.certificate.clone(), leaf.private_key())),
                        rule.key_exchange,
                    )?;
                    let (relay, rate, lasting) = (plan.relays[at], plan.mean_rate, plan.mean_down);
                    tokio::spawn(async move {
                        match silent_handshakes(relay, relay_host(at), config, rate, lasting).await
                        {
                            Ok(started) => {
                                eprintln!("progress: {started} silent handshakes started")
                            }
                            Err(error) => eprintln!("progress: silent handshakes: {error}"),
                        }
                    });
                    last_act = begun.elapsed();
                    done.push(format!(
                        "{:.1}:silent-{}",
                        last_act.as_secs_f64(),
                        RELAY_NAMES[at]
                    ));
                    continue;
                }
                let (host, command, wanted, verb) = match act {
                    Act::Drain => (0, "drain".to_string(), "DRAINING", "drain"),
                    Act::Rebind | Act::Silent(_) | Act::Cut | Act::Join => {
                        unreachable!("done above")
                    }
                    Act::Kill(host) => (host, "stop".to_string(), "STOPPED", "kill"),
                    Act::Start(2) => (2, location_start.clone(), "READY", "start"),
                    Act::Start(host) => (host, relay_start(host), "READY", "start"),
                };
                let answer = hosts.ask(host, &command)?;
                if !answer.starts_with(wanted) {
                    return Err(format!("host {host} answered {answer:?} to {verb}").into());
                }
                let name = [RELAY_NAMES[0], RELAY_NAMES[1], LOCATION_NAME][host];
                last_act = begun.elapsed();
                done.push(format!("{:.1}:{verb}-{name}", last_act.as_secs_f64()));
                eprintln!("progress: {verb} {name} at {:.1} s", last_act.as_secs_f64());
            }
            calls_where.insert(unix_ms() / 1000, legs_where(&book));
            let running = hosts
                .samples
                .lock()
                .ok()
                .and_then(|samples| samples.last().map(|(_, sample)| sample[0].is_some()))
                .unwrap_or(true);
            let over = Instant::now() > drain_limit + watch;
            let finished = match plan.mean {
                Mean::Drain => !running,
                _ => acts.peek().is_none() && begun.elapsed() >= last_act + watch,
            };
            if finished || over {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let ended = unix_ms();
        let said = hosts.ask(0, "said")?;
        eprintln!(
            "progress: c1 ended {:.1} s after its drain began",
            (ended - drain) as f64 / 1000.0
        );
        track_calls(&book, plan.after, &mut calls_where).await;
        book.stop.store(true, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let end = unix_ms();
        let times = StepTimes {
            go,
            drain,
            ended,
            end,
        };
        report_step(calls, &book, &times, &said, &calls_where);
        let timeline = loads.timeline()?;
        if plan.mean != Mean::Drain {
            let counted = loads.count()?;
            let more = |at: usize| counted[at] - counted_before[at].min(counted[at]);
            println!(
                "MEAN calls={calls} case={} at_s={} down_s={} acts={} whole_from_s={} \
                 cut={} tries={} failed={} at_a_end={} at_b_end={}",
                plan.mean.name(),
                plan.mean_at.as_secs(),
                plan.mean_down.as_secs(),
                done.join(","),
                whole_from(&timeline, drain / 1000, plan.devices as u64)
                    .map_or("-".to_string(), |second| second.to_string()),
                more(6),
                more(2),
                more(3),
                counted[0],
                counted[1],
            );
        }
        let samples = hosts
            .samples
            .lock()
            .map(|samples| samples.clone())
            .unwrap_or_default();
        report_timeline(
            &times,
            &book,
            &timeline,
            &calls_where,
            &samples,
            plan.devices as u64,
        );
        println!("STEP-END calls={calls}");
        *server.book.lock().map_err(|_| "the book's lock")? = None;
        std::io::stdout().flush()?;
        eprintln!("progress: step {calls} calls done");
    }
    sampler_stop.store(true, Ordering::Relaxed);
    let _ = sampler.join();
    for remote in &loads.remotes {
        let _ = remote.lock().map(|mut remote| remote.ask("stop"));
    }
    Ok(())
}

/// The legs at A and at B.
fn legs_where(book: &Book) -> [u64; 2] {
    let mut at = [0u64; 2];
    for leg in &book.legs {
        match leg.at.load(Ordering::Relaxed) {
            1 => at[0] += 1,
            2 => at[1] += 1,
            _ => {}
        }
    }
    at
}

/// Notes where the legs are, four times a second for `seconds`.
async fn track_calls(book: &Book, seconds: u64, calls_where: &mut BTreeMap<u64, [u64; 2]>) {
    let end = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < end {
        calls_where.insert(unix_ms() / 1000, legs_where(book));
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Waits until the loads' summed counts pass `done`, saying how far they
/// are every 10 s.
async fn wait_for(
    loads: &Loads,
    what: &str,
    done: impl Fn(&[u64; 9]) -> bool,
) -> Result<(), Failure> {
    let begun = Instant::now();
    let mut said = Instant::now();
    loop {
        let count = loads.count()?;
        if done(&count) {
            return Ok(());
        }
        if said.elapsed() >= Duration::from_secs(10) {
            eprintln!(
                "progress: {what}? at A {}, at B {}, tries {}, failed {}, away from their first relay {}",
                count[0], count[1], count[2], count[3], count[8]
            );
            said = Instant::now();
        }
        if begun.elapsed() > CONNECTED_WITHIN {
            return Err(format!(
                "not {what} within {} s: at A {}, at B {}, tries {}, failed {}, away {}",
                CONNECTED_WITHIN.as_secs(),
                count[0],
                count[1],
                count[2],
                count[3],
                count[8]
            )
            .into());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

fn ms_or_dash(value: u64) -> String {
    if value == 0 {
        "-".to_string()
    } else {
        value.to_string()
    }
}

/// The step's STEP line and a LEG line for each of the worst legs, at
/// most `LEGS_SHOWN`: those that did not move first, then those that lost
/// most.
fn report_step(
    calls: usize,
    book: &Book,
    times: &StepTimes,
    said: &str,
    calls_where: &BTreeMap<u64, [u64; 2]>,
) {
    let mut by_second = BTreeMap::new();
    let (mut up_sent, mut up_lost, mut down_sent, mut down_lost) = (0, 0, 0, 0);
    let (mut up_twice, mut down_twice, mut lost_sessions, mut failed_tries) = (0, 0, 0, 0);
    let mut published_again = 0;
    let mut gaps = Vec::new();
    let mut worst: Vec<(u64, String)> = Vec::new();
    let mut moves = Vec::new();
    let mut closes = Vec::new();
    let (mut moved, mut not_moved, mut legs_losing) = (0, 0, 0);
    for (index, leg) in book.legs.iter().enumerate() {
        let sent_up = leg.up_sent.load(Ordering::Relaxed);
        let sent_down = leg.down_sent.load(Ordering::Relaxed);
        let (lost_up, gap_up) = losses(
            &leg.up.lock().unwrap(),
            sent_up,
            leg.up_start.load(Ordering::Relaxed),
            &mut by_second,
        );
        let (lost_down, gap_down) = losses(
            &leg.down.lock().unwrap(),
            sent_down,
            leg.down_start.load(Ordering::Relaxed),
            &mut by_second,
        );
        up_sent += sent_up;
        down_sent += sent_down;
        up_lost += lost_up;
        down_lost += lost_down;
        up_twice += leg.up_twice.load(Ordering::Relaxed);
        down_twice += leg.down_twice.load(Ordering::Relaxed);
        lost_sessions += leg.lost.load(Ordering::Relaxed);
        failed_tries += leg.failed_tries.load(Ordering::Relaxed);
        published_again += leg.published_again.load(Ordering::Relaxed);
        let gap = gap_up.max(gap_down) * PACKET_INTERVAL.as_millis() as u64;
        gaps.push(gap as f64);
        let (goaway, switched, closed) = (
            leg.goaway.load(Ordering::Relaxed),
            leg.switched.load(Ordering::Relaxed),
            leg.closed_old.load(Ordering::Relaxed),
        );
        if goaway > 0 && switched >= goaway {
            moved += 1;
            moves.push((switched - goaway) as f64);
            if closed >= goaway {
                closes.push((closed - goaway) as f64);
            }
        } else {
            not_moved += 1;
        }
        if lost_up + lost_down > 0 {
            legs_losing += 1;
        }
        if lost_up + lost_down > 0 || goaway == 0 || switched < goaway {
            let line = format!(
                "LEG calls={calls} leg={index} up_sent={sent_up} up_lost={lost_up} down_sent={sent_down} \
                 down_lost={lost_down} gap_ms={gap} goaway={} switched={} heard_new={} closed_old={} \
                 lost_sessions={} failed_tries={} ended_early={} published_again={} at={}",
                ms_or_dash(goaway),
                ms_or_dash(switched),
                ms_or_dash(leg.heard_new.load(Ordering::Relaxed)),
                ms_or_dash(closed),
                leg.lost.load(Ordering::Relaxed),
                leg.failed_tries.load(Ordering::Relaxed),
                leg.ended_early.load(Ordering::Relaxed),
                leg.published_again.load(Ordering::Relaxed),
                leg.at.load(Ordering::Relaxed),
            );
            // Unmoved legs first, then by what they lost.
            let weight = if switched < goaway || goaway == 0 {
                u64::MAX
            } else {
                lost_up + lost_down
            };
            worst.push((weight, line));
        }
    }
    worst.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, line) in worst.iter().take(LEGS_SHOWN) {
        println!("{line}");
    }
    let sorted = |mut values: Vec<f64>| {
        values.sort_by(|a, b| a.total_cmp(b));
        values
    };
    let (gaps, moves, closes) = (sorted(gaps), sorted(moves), sorted(closes));
    let stat = |values: &[f64]| {
        if values.is_empty() {
            "-/-/-".to_string()
        } else {
            format!(
                "{:.0}/{:.0}/{:.0}",
                percentile_f(values, 0.5),
                percentile_f(values, 0.99),
                values[values.len() - 1]
            )
        }
    };
    let at_end = calls_where.values().last().copied().unwrap_or([0, 0]);
    let share = |lost: u64, sent: u64| {
        if sent == 0 {
            0.0
        } else {
            100.0 * (sent - lost.min(sent)) as f64 / sent as f64
        }
    };
    println!(
        "STEP calls={calls} legs={} moved={moved} not_moved={not_moved} legs_losing={legs_losing} \
         up_sent={up_sent} up_lost={up_lost} up_delivered_pct={:.3} down_sent={down_sent} \
         down_lost={down_lost} down_delivered_pct={:.3} up_twice={up_twice} down_twice={down_twice} \
         gap_ms_p50/p99/max={} move_ms_p50/p99/max={} old_closed_ms_p50/p99/max={} \
         lost_sessions={lost_sessions} failed_tries={failed_tries} published_again={published_again} \
         legs_at_end_a={} legs_at_end_b={} \
         legs_worth_a_line={} \
         steady_s={:.1} drain_to_end_s={:.1} after_s={:.1} relay_said=\"{}\"",
        book.legs.len(),
        share(up_lost, up_sent),
        share(down_lost, down_sent),
        stat(&gaps),
        stat(&moves),
        stat(&closes),
        at_end[0],
        at_end[1],
        worst.len(),
        (times.drain - times.go) as f64 / 1000.0,
        (times.ended - times.drain) as f64 / 1000.0,
        (times.end - times.ended) as f64 / 1000.0,
        said.strip_prefix("SAID ").unwrap_or(said),
    );
    let lost_seconds: Vec<String> = by_second
        .iter()
        .map(|(second, lost)| format!("{}:{lost}", *second as i64 - (times.drain / 1000) as i64))
        .collect();
    println!(
        "LOST calls={calls} by_second_since_drain={}",
        lost_seconds.join(",")
    );
}

fn percentile_f(sorted: &[f64], wanted: f64) -> f64 {
    match sorted.len() {
        0 => 0.0,
        count => sorted[((count - 1) as f64 * wanted) as usize],
    }
}

/// A line a second from 10 s before the drain to the step's end: the
/// devices where they are and what they did that second, the calls where
/// they are and the voice lost that second, A's and B's CPU and memory.
fn report_timeline(
    times: &StepTimes,
    book: &Book,
    timeline: &BTreeMap<u64, [u64; 7]>,
    calls_where: &BTreeMap<u64, [u64; 2]>,
    samples: &[(u64, [Option<Sample>; 2])],
    devices: u64,
) {
    let mut lost = BTreeMap::new();
    for leg in &book.legs {
        losses(
            &leg.up.lock().unwrap(),
            leg.up_sent.load(Ordering::Relaxed),
            leg.up_start.load(Ordering::Relaxed),
            &mut lost,
        );
        losses(
            &leg.down.lock().unwrap(),
            leg.down_sent.load(Ordering::Relaxed),
            leg.down_start.load(Ordering::Relaxed),
            &mut lost,
        );
    }
    // Each relay's CPU over each second, from the samples around it.
    let cpu = |at: usize, second: u64| -> String {
        let around: Vec<&(u64, [Option<Sample>; 2])> = samples
            .iter()
            .filter(|(ms, _)| *ms / 1000 == second || *ms / 1000 == second + 1)
            .collect();
        match (around.first(), around.last()) {
            (Some((t0, s0)), Some((t1, s1))) if t1 > t0 => match (s0[at], s1[at]) {
                (Some(s0), Some(s1)) => {
                    let seconds = (t1 - t0) as f64 / 1000.0;
                    let busy: Vec<String> = (0..s0.count.min(s1.count))
                        .map(|cpu| format!("{:.2}", (s1.cpus[cpu].0 - s0.cpus[cpu].0) / seconds))
                        .collect();
                    format!(
                        "{:.2} busy={} mem_mb={} drops={} waiting={}",
                        (s1.cpu - s0.cpu) / seconds,
                        busy.join(","),
                        s1.memory / 1_000_000,
                        s1.drops,
                        s1.waiting
                    )
                }
                _ => "- busy=- mem_mb=- drops=- waiting=-".to_string(),
            },
            _ => "- busy=- mem_mb=- drops=- waiting=-".to_string(),
        }
    };
    let first = times.drain / 1000 - BEFORE_DRAIN;
    let mut before: Option<[u64; 7]> = timeline.range(..first).next_back().map(|(_, line)| *line);
    for second in first..=times.end / 1000 {
        let Some(line) = timeline.get(&second).copied() else {
            continue;
        };
        let delta = |at: usize| {
            line[at]
                - before
                    .map(|before| before[at])
                    .unwrap_or(line[at])
                    .min(line[at])
        };
        let calls = calls_where.get(&second).copied().unwrap_or([0, 0]);
        println!(
            "TIMELINE t={} at_a={} at_b={} tries={} failed={} goaways={} moved={} cut={} \
             legs_a={} legs_b={} voice_lost={} a_cpu={} b_cpu={}",
            second as i64 - (times.drain / 1000) as i64,
            line[0],
            line[1],
            delta(2),
            delta(3),
            delta(4),
            delta(5),
            delta(6),
            calls[0],
            calls[1],
            lost.get(&second).copied().unwrap_or(0),
            cpu(0, second),
            cpu(1, second),
        );
        before = Some(line);
    }
    // The idle devices over the step from its drain: told, cut, and when
    // every one had a session at B again.
    let drain_second = times.drain / 1000;
    let at_drain = timeline
        .range(..drain_second)
        .next_back()
        .map(|(_, line)| *line);
    let at_end = timeline
        .range(..=times.end / 1000)
        .next_back()
        .map(|(_, line)| *line);
    if let (Some(start), Some(end)) = (at_drain, at_end) {
        let all_at_b = timeline
            .range(drain_second..=times.end / 1000)
            .find(|(_, line)| line[1] >= devices)
            .map(|(second, _)| (second - drain_second).to_string())
            .unwrap_or_else(|| "-".to_string());
        println!(
            "DEVICES at_a_before={} goaways={} moved={} cut={} tries={} failed={} \
             all_at_b_after_s={all_at_b} at_b_at_end={}",
            start[0],
            end[4] - start[4].min(end[4]),
            end[5] - start[5].min(end[5]),
            end[6] - start[6].min(end[6]),
            end[2] - start[2].min(end[2]),
            end[3] - start[3].min(end[3]),
            end[1],
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_second_counts_every_load_once() {
        // Unix second, then at A, at B, tries, failed, GOAWAYs, moved, cut.
        let point = |second, at_b, tries| [second, 0, at_b, tries, 0, 0, 0, 0];
        // Load one samples every second; load two's tick drifts, so it
        // samples twice in second 101 and not in 102, and it has not
        // sampled second 104 yet when the timelines are fetched.
        let one = vec![
            point(100, 1000, 10),
            point(101, 1100, 20),
            point(102, 1200, 30),
            point(103, 1300, 40),
            point(104, 1400, 50),
        ];
        let two = vec![
            point(100, 2000, 100),
            point(101, 2100, 200),
            point(101, 2150, 250),
            point(103, 2300, 400),
        ];
        let merged = merge_timelines(vec![one, two]);
        let at_b: Vec<(u64, u64)> = merged
            .iter()
            .map(|(second, line)| (*second, line[1]))
            .collect();
        let tries: Vec<u64> = merged.values().map(|line| line[2]).collect();
        assert_eq!(
            at_b,
            vec![(100, 3000), (101, 3250), (102, 3350), (103, 3600)],
            "each load's last sample at or before each second, up to the last second all loads have"
        );
        assert_eq!(tries, vec![110, 270, 280, 440]);
    }

    #[test]
    fn the_devices_of_each_first_relay_spread_over_every_core() {
        for cores in [2, 3, 4] {
            for first in 0..RELAY_NAMES.len() {
                let mut on = vec![0; cores];
                for number in (0..1200).filter(|number| number % RELAY_NAMES.len() == first) {
                    on[device_core(number, cores)] += 1;
                }
                let expected = 1200 / RELAY_NAMES.len() / cores;
                assert_eq!(
                    on,
                    vec![expected; cores],
                    "{cores} cores, first relay {first}"
                );
            }
        }
    }

    #[test]
    fn a_goaway_names_an_address_or_nothing() {
        assert_eq!(
            goaway_address(b"moqt://10.77.0.12:17443?n=c2.core-relay.relay-net"),
            Some("10.77.0.12:17443".parse().unwrap())
        );
        assert_eq!(
            goaway_address(b"moqt://[2001:db8::a]:17443?n=c2&c=1"),
            Some("[2001:db8::a]:17443".parse().unwrap())
        );
        assert_eq!(goaway_address(b""), None);
        assert_eq!(goaway_address(b"moqt://relay.example:17443"), None);
    }

    #[test]
    fn losses_are_counted_with_their_longest_run_and_their_second() {
        let mut heard = Bits::default();
        for group in (0..100).filter(|group| !(40..45).contains(group) && *group != 70) {
            heard.set(group);
        }
        assert!(heard.set(3), "heard twice");
        let mut by_second = BTreeMap::new();
        // Group 0 at 1,000 ms: group 40 at 1,800 ms, 70 at 2,400 ms.
        assert_eq!(losses(&heard, 100, 1_000, &mut by_second), (6, 5));
        assert_eq!(by_second, BTreeMap::from([(1, 5), (2, 1)]));
        // A frame not yet sent is not lost.
        assert_eq!(losses(&heard, 40, 1_000, &mut BTreeMap::new()), (0, 0));
    }

    #[test]
    fn each_mean_thing_kills_and_starts_its_host_in_order() {
        let (at, down) = (Duration::from_secs(2), Duration::from_secs(10));
        let s = Duration::from_secs;
        assert_eq!(mean_acts(Mean::Drain, at, down), vec![(s(0), Act::Drain)]);
        assert_eq!(
            mean_acts(Mean::KillA, at, down),
            vec![(s(0), Act::Drain), (s(2), Act::Kill(0))]
        );
        assert_eq!(
            mean_acts(Mean::KillB, at, down),
            vec![
                (s(0), Act::Drain),
                (s(2), Act::Kill(1)),
                (s(12), Act::Start(1))
            ]
        );
        assert_eq!(
            mean_acts(Mean::KillLocation, at, down),
            vec![
                (s(0), Act::Drain),
                (s(2), Act::Kill(2)),
                (s(12), Act::Start(2))
            ]
        );
        assert_eq!(
            mean_acts(Mean::BothDown, at, down),
            vec![
                (s(0), Act::Kill(0)),
                (s(0), Act::Kill(1)),
                (s(10), Act::Start(0)),
                (s(10), Act::Start(1))
            ],
            "both at the drain's time, whatever `at`"
        );
        assert_eq!(
            mean_acts(Mean::NatReboot, at, down),
            vec![(s(2), Act::Rebind)],
            "no drain"
        );
        assert_eq!(
            mean_acts(Mean::SilentB, at, down),
            vec![(s(0), Act::Drain), (s(2), Act::Silent(1))],
            "the handshakes last `down`"
        );
        assert_eq!(
            mean_acts(Mean::CutCores, at, down),
            vec![(s(2), Act::Cut), (s(12), Act::Join)],
            "no drain"
        );
        for word in [
            "drain",
            "kill-a",
            "kill-b",
            "kill-location",
            "both-down",
            "nat-reboot",
            "silent-b",
            "cut-cores",
        ] {
            assert_eq!(Mean::parse(word).unwrap().name(), word);
        }
        assert!(Mean::parse("kill-c").is_err());
    }

    #[test]
    fn a_step_is_whole_once_every_device_has_a_session_and_none_is_lost_again() {
        // Second, at A, at B, then cut; 10 devices, the drain at 100.
        let timeline = |points: &[(u64, u64, u64, u64)]| -> BTreeMap<u64, [u64; 7]> {
            points
                .iter()
                .map(|(second, a, b, cut)| (*second, [*a, *b, 0, 0, 0, 0, *cut]))
                .collect()
        };
        // Sessions dead since 101 still count until their idle time runs
        // out at 104: lost there, back at 106.
        let crash = timeline(&[
            (99, 10, 0, 0),
            (100, 10, 0, 0),
            (101, 10, 0, 0),
            (104, 4, 0, 6),
            (105, 4, 3, 6),
            (106, 4, 6, 6),
            (107, 4, 6, 6),
        ]);
        assert_eq!(whole_from(&crash, 100, 10), Some(6));
        // Every device there, but one lost in the last second.
        let late = timeline(&[(100, 10, 0, 0), (101, 0, 10, 0), (102, 0, 10, 1)]);
        assert_eq!(whole_from(&late, 100, 10), None);
        // Nothing lost: whole from the drain on.
        let calm = timeline(&[(99, 10, 0, 0), (100, 5, 5, 0), (101, 0, 10, 0)]);
        assert_eq!(whole_from(&calm, 100, 10), Some(0));
    }

    #[test]
    fn a_fleet_plan_goes_over_the_control_port_unchanged() {
        let plan = FleetPlan {
            first: 150_000,
            count: 150_000,
            relays: [
                "10.77.0.11:17443".parse().unwrap(),
                "10.77.0.12:17443".parse().unwrap(),
            ],
            rate: 2_000,
            concurrency: 2_000,
            sockets: 256,
            cores: 2,
            buffer: 8 << 20,
            signal: true,
            rule: Rule {
                key_exchange: moqt_quic::KeyExchange::HybridOrP256,
                keepalive: Duration::from_secs(25),
                idle: Duration::from_secs(75),
                window_start: Duration::from_secs(5),
                window_max: Duration::from_secs(60),
                window_reset_after: Duration::from_secs(60),
                handshake_limit: Duration::from_secs(10),
            },
        };
        let words = plan.words();
        let again = FleetPlan::from_words(words.strip_prefix("fleet ").unwrap()).unwrap();
        assert_eq!(format!("{again:?}"), format!("{plan:?}"));
    }
}
