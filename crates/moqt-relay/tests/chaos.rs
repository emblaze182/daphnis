//! Chaos in one process, over real QUIC on loopback: a whole relay network
//! takes random faults, then must settle into a correct state.
//!
//! The network: two location servers, each filled from the other when it
//! starts, and one of another region that follows either of them; core relays
//! c1, c2 and c3, which find devices and each other through them alone;
//! local relays l1 below c1, l2
//! below c2, and l3 dual-homed below c1 and c3, each link through a path
//! that can be cut or slowed down. Idle devices wait on their incoming
//! track (`.../in`) at any relay and offer one of their own from each
//! session; a call runs from a caller at l3 to a callee at l1, voice as
//! datagrams. A server at each core relay watches every device by prefix,
//! again after every break.
//!
//! The faults, drawn from a seed: paths cut or slowed for a while, a local
//! relay's link closed, the dual-homed relay hopping, devices moving make
//! before break, devices dropping off and coming back elsewhere, devices
//! asking for a local relay, which l1 answers, and moving to it,
//! a relay shutting down (c1, c2, c3 or l2; l1 and l3 hold the call's
//! devices) and starting again at the same address a little later, its
//! devices reconnecting elsewhere at once, and a relay or a location
//! server dying without a word: its host falls silent, and the others
//! notice only when their keep-alives go unanswered, and a relay renewing
//! its certificate: its sessions on the old one are asked to
//! reconnect at once, its devices follow GOAWAY back to it and its relays
//! below link again make before break (c1, c2, c3 or l2, as above). Half
//! the devices move make before break, the others are ended at
//! once when they connect again.
//!
//! Once the faults stop and every path is whole again, the network must
//! settle:
//!
//! - every device is where both location servers say, and the other
//!   region's, under the core relay at the top of its relay's chain, with its
//!   latest connect count;
//! - a server reaches every device, looking it up as telesto would;
//! - the watch at each core relay has heard of every device's latest track,
//!   at whichever relay the device is;
//! - the call carries voice again, never carried a datagram twice, and the
//!   callee's subscription never ended;
//! - once everyone has gone, no relay holds a track or a waiting
//!   subscription, and the location servers hold only the local relays;
//! - no relay looked for tracks anew in a storm, and no session was
//!   refused for its certificate;
//! - every device fetches the whole firmware image, and no fetch,
//!   during the faults or after, ever brought a wrong or missing chunk or
//!   hung.
//!
//! A firmware server at each core relay announces the image's namespace,
//! again after every break, and answers FETCH; every relay keeps the image
//! once fetched. During the faults devices fetch random ranges of it.
//!
//! Every certificate is checked, as in a real network:
//! every server shows one with its role and name from one issuer and is
//! reached by that name, such as `c1.core-relay.relay-net`; every device
//! shows one with its name. Siblings may hear each other by the rules,
//! as the call's two devices must.
//!
//! Each core relay runs a relay per core, 1 to 3 of them by the seed, all
//! on one address and port: devices land on any core, a core
//! relay finds a device on another core of itself or of a peer and links
//! to that core, the cores of one server share the register of verified
//! devices, and the server reaching devices and the firmware servers
//! connect to every core. `CHAOS_RELAY_CORES` fixes the number.
//!
//! A failure prints the seed; `CHAOS_SEED=<seed>` draws the same faults
//! again. The run is not exactly the same, as timing differs, but the
//! faults and their order are. `CHAOS_STEPS` sets the number of faults.
//! `CHAOS_TRACE=1` prints, at each step, which local relays have a relay
//! above, and labels each failed fetch with its relay and step.

use device_auth::pki::{Issuer, Leaf};
use device_auth::ServerRole;
use moqt::session::Role;
use moqt::{
    FetchItem, FetchObject, Filter, KeyValue, Location, Message, Namespace, ObjectContent,
    ObjectDatagram, Parameters, SubgroupHeader, SubgroupId, SubgroupObject,
};
use moqt_location::lookup::{self, LookupClient};
use moqt_location::{device_options, Addresses, LocationServer};
use moqt_quic::{
    device_client_config, implementation_option, server_client_config, server_config_from,
    transport, Credentials, Session,
};
use moqt_relay::discovery::{self, Discovery};
use moqt_relay::links::{HopRules, Link};
use moqt_relay::rules::{Pattern, Rules};
use moqt_relay::{Drain, Limits, Locator, Relay};
use quinn::rustls::RootCertStore;
use quinn::Endpoint;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::task::{spawn_local, JoinHandle, LocalSet};

/// How long the network may take to settle after the faults.
const SETTLE: Duration = Duration::from_secs(20);
/// How long one step may take when nothing is wrong.
const WAIT: Duration = Duration::from_secs(10);

async fn run<F: Future>(test: F) -> F::Output {
    LocalSet::new().run_until(test).await
}

fn loopback() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

/// A UDP socket of a host that can die abruptly: once `silent`, it drops
/// all it would send and all it gets, as a dead machine does, so the
/// others notice only when their keep-alives go unanswered.
#[derive(Debug)]
struct Silenceable {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    silent: Arc<AtomicBool>,
}

impl quinn::AsyncUdpSocket for Silenceable {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        if self.silent.load(Ordering::Relaxed) {
            return Ok(());
        }
        self.inner.try_send(transmit)
    }

    fn try_send_many(&self, transmits: &[quinn::udp::Transmit]) -> std::io::Result<usize> {
        if self.silent.load(Ordering::Relaxed) {
            return Ok(transmits.len());
        }
        self.inner.try_send_many(transmits)
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        loop {
            match self.inner.poll_recv(cx, bufs, meta) {
                std::task::Poll::Ready(Ok(_)) if self.silent.load(Ordering::Relaxed) => continue,
                other => return other,
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// An endpoint of a host that can fall silent.
fn host_endpoint(
    bind: SocketAddr,
    server: Option<quinn::ServerConfig>,
    silent: &Arc<AtomicBool>,
) -> std::io::Result<Endpoint> {
    let runtime = quinn::default_runtime().expect("tokio");
    let socket = runtime.wrap_udp_socket(std::net::UdpSocket::bind(bind)?)?;
    let socket = Arc::new(Silenceable {
        inner: socket,
        silent: silent.clone(),
    });
    Endpoint::new_with_abstract_socket(quinn::EndpointConfig::default(), server, socket, runtime)
}

/// An address for a server here: a free port below the system's range
/// for outgoing sockets, as real servers have, so no client socket of the
/// test takes it while its server is down and starting again.
fn service_address() -> SocketAddr {
    use std::hash::{BuildHasher, Hasher};
    loop {
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u32(std::process::id());
        let port = 20_000 + (hasher.finish() % 12_000) as u16;
        let address = SocketAddr::from(([127, 0, 0, 1], port));
        if std::net::UdpSocket::bind(address).is_ok() {
            return address;
        }
    }
}

/// A client endpoint of a host that can fall silent.
fn client_of(silent: &Arc<AtomicBool>) -> Endpoint {
    host_endpoint(loopback(), None, silent).unwrap()
}

/// Draws the faults: splitmix64, enough for a test and the same for one
/// seed everywhere.
struct Draw {
    state: u64,
}

impl Draw {
    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number in `0..below`.
    fn below(&mut self, below: u64) -> u64 {
        self.next() % below.max(1)
    }

    fn millis(&mut self, from: u64, to: u64) -> Duration {
        Duration::from_millis(from + self.below(to - from + 1))
    }
}

/// One issuer, and a certificate for each server and device, made once.
struct Pki {
    issuer: Issuer,
    leaves: RefCell<HashMap<String, Rc<Leaf>>>,
}

/// A server's name, as its certificate gives it and as it is reached.
fn host(role: ServerRole, name: &str) -> String {
    device_auth::server_name(role, name)
}

/// The location servers' name: relays reach both by the one.
fn ls1() -> String {
    host(ServerRole::LocationServer, "ls1")
}

impl Pki {
    fn new() -> Pki {
        Pki {
            issuer: Issuer::new("issuer").unwrap(),
            leaves: RefCell::default(),
        }
    }

    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.issuer.certificate()).unwrap();
        roots
    }

    /// A server's certificate: its role and name, valid for that name. A
    /// local relay may serve acme's devices, in every country, and the
    /// firmware.
    fn server_leaf(&self, role: ServerRole, name: &str) -> Rc<Leaf> {
        let host = host(role, name);
        self.leaves
            .borrow_mut()
            .entry(host.clone())
            .or_insert_with(|| Rc::new(self.new_server_leaf(role, name)))
            .clone()
    }

    /// A new certificate for a server, valid for `LIFETIME`, as a renewal
    /// gives it.
    fn new_server_leaf(&self, role: ServerRole, name: &str) -> Leaf {
        let host = host(role, name);
        let until = std::time::SystemTime::now() + LIFETIME;
        match role {
            // Firmware names only to listen to.
            ServerRole::Relay => {
                let scope = device_auth::Scope {
                    serves: vec!["*/acme/**".to_string()],
                    hears: vec!["fw/**".to_string()],
                    relays: Vec::new(),
                };
                self.issuer
                    .relay_scoped(name, &host, &scope, Some(until))
                    .unwrap()
            }
            _ => self
                .issuer
                .server_role_until(role, name, &host, until)
                .unwrap(),
        }
    }

    /// A device's certificate, with its name.
    fn device_leaf(&self, name: &str) -> Rc<Leaf> {
        self.leaves
            .borrow_mut()
            .entry(name.to_string())
            .or_insert_with(|| Rc::new(self.issuer.client(name).unwrap()))
            .clone()
    }

    fn limits(&self) -> quinn::TransportConfig {
        transport(64, 64, WAIT, Some(Duration::from_millis(50))).unwrap()
    }

    /// How a server connects out, showing its certificate.
    fn server_client(&self, role: ServerRole, name: &str) -> quinn::ClientConfig {
        let leaf = self.server_leaf(role, name);
        server_client_config(
            self.roots(),
            self.limits(),
            leaf.certificate.clone(),
            leaf.private_key(),
        )
        .unwrap()
    }

    /// How a device connects, showing its certificate.
    fn device(&self, name: &str) -> quinn::ClientConfig {
        let leaf = self.device_leaf(name);
        device_client_config(
            self.roots(),
            self.limits(),
            Some((leaf.certificate.clone(), leaf.private_key())),
            moqt_quic::KeyExchange::P256,
        )
        .unwrap()
    }

    /// What a server shows, swapped when it renews.
    fn credentials(&self, role: ServerRole, name: &str) -> Credentials {
        let leaf = self.server_leaf(role, name);
        Credentials::new(leaf.certificate.clone(), leaf.private_key()).unwrap()
    }

    /// How a server takes connections, checking every certificate.
    fn server(&self, credentials: &Credentials) -> quinn::ServerConfig {
        let limits = transport(8, 8, WAIT, None).unwrap();
        server_config_from(
            credentials,
            limits,
            Some(self.issuer.certificate()),
            moqt_quic::KeyExchange::HybridOrP256,
        )
        .unwrap()
    }
}

/// A path between a link and its relay above: UDP passed through, each
/// way delayed by `delay`, or dropped while `cut`.
struct Path {
    address: SocketAddr,
    delay: Rc<Cell<Duration>>,
    cut: Rc<Cell<bool>>,
}

fn path(to: SocketAddr) -> Path {
    let bind = || {
        let socket = std::net::UdpSocket::bind(loopback()).unwrap();
        socket.set_nonblocking(true).unwrap();
        Rc::new(UdpSocket::from_std(socket).unwrap())
    };
    let (front, back) = (bind(), bind());
    let address = front.local_addr().unwrap();
    let delay = Rc::new(Cell::new(Duration::ZERO));
    let cut = Rc::new(Cell::new(false));
    let client: Rc<Cell<Option<SocketAddr>>> = Rc::new(Cell::new(None));
    let pass = {
        let (delay, cut) = (delay.clone(), cut.clone());
        move |socket: Rc<UdpSocket>, to: SocketAddr, bytes: Vec<u8>| {
            if cut.get() {
                return;
            }
            let wait = delay.get();
            spawn_local(async move {
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
                let _ = socket.send_to(&bytes, to).await;
            });
        }
    };
    {
        let (front, back, client, pass) =
            (front.clone(), back.clone(), client.clone(), pass.clone());
        spawn_local(async move {
            let mut buffer = vec![0; 65536];
            while let Ok((length, from)) = front.recv_from(&mut buffer).await {
                client.set(Some(from));
                pass(back.clone(), to, buffer[..length].to_vec());
            }
        });
    }
    spawn_local(async move {
        let mut buffer = vec![0; 65536];
        while let Ok((length, _)) = back.recv_from(&mut buffer).await {
            if let Some(client) = client.get() {
                pass(front.clone(), client, buffer[..length].to_vec());
            }
        }
    });
    Path {
        address,
        delay,
        cut,
    }
}

/// A relay by its name and address; a restart puts a new one in its
/// place, at the same address.
struct Named {
    name: &'static str,
    role: ServerRole,
    /// A relay per core, behind the one address.
    relays: RefCell<Vec<Relay>>,
    address: SocketAddr,
    /// Shut down, until this time, when it starts again.
    down: Cell<Option<tokio::time::Instant>>,
    /// Its host's switch: on, the host has died without a word.
    silent: RefCell<Arc<AtomicBool>>,
    /// What it shows, swapped when it renews.
    credentials: RefCell<Credentials>,
}

impl Named {
    /// Its first core's relay: a local relay's only one.
    fn relay(&self) -> Relay {
        self.relays.borrow()[0].clone()
    }

    /// Every core's relay.
    fn relays(&self) -> Vec<Relay> {
        self.relays.borrow().clone()
    }

    /// A figure summed over its cores.
    fn total(&self, figure: impl Fn(&moqt_relay::Stats) -> u64) -> u64 {
        self.relays
            .borrow()
            .iter()
            .map(|relay| figure(&relay.stats()))
            .sum()
    }

    /// Shuts every core down.
    fn shutdown(&self) {
        for relay in self.relays() {
            relay.shutdown();
        }
    }

    fn up(&self) -> bool {
        self.down.get().is_none()
    }

    fn silent(&self) -> Arc<AtomicBool> {
        self.silent.borrow().clone()
    }

    /// The name it is reached by.
    fn host(&self) -> String {
        host(self.role, self.name)
    }
}

/// A relay serving at `address`, once its port is free: a relay per core
/// for `cores` above one, all on that address, sharing the register
/// of verified devices.
async fn serving(
    pki: &Pki,
    name: &'static str,
    role: ServerRole,
    address: SocketAddr,
    silent: &Arc<AtomicBool>,
    cores: usize,
    old: &[Relay],
) -> (Vec<Relay>, SocketAddr, Credentials) {
    let started = tokio::time::Instant::now();
    let credentials = pki.credentials(role, name);
    let endpoints = loop {
        match host_endpoints(address, pki.server(&credentials), silent, cores) {
            Ok(endpoints) => break endpoints,
            // The old relay's sockets go once QUIC has drained.
            Err(error) => {
                // What the stopped relay still holds, if its port stays.
                let holding: Vec<String> = old
                    .iter()
                    .map(|relay| {
                        let stats = relay.stats();
                        format!(
                            "sessions={} tracks={} shut_down={}",
                            stats.sessions,
                            stats.tracks,
                            relay.is_shut_down()
                        )
                    })
                    .collect();
                assert!(
                    started.elapsed() < WAIT,
                    "{name} at {address} not free: {error}; the stopped relay's cores: {holding:?}"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    };
    let address = endpoints[0].local_addr().unwrap();
    let mut registers = (cores > 1).then(|| moqt_relay::cores::register(cores).into_iter());
    let mut relays = Vec::new();
    for endpoint in endpoints {
        let relay = Relay::with_device_certificates(limits(), name);
        relay.set_credentials(credentials.clone());
        if let Some(register) = registers.as_mut().and_then(Iterator::next) {
            relay.set_register(register);
        }
        relay.set_rules(Rules::parse("** subscribe {parent}/**\n** subscribe fw/**").unwrap());
        relay.set_cache(vec![Pattern::of("fw/**").unwrap()]);
        let serving = relay.clone();
        spawn_local(async move { serving.serve(endpoint).await });
        relays.push(relay);
    }
    (relays, address, credentials)
}

/// The endpoints of a server's cores on `address`, which can fall silent:
/// one, or one per core on the one port. Bound only once nothing
/// holds the port, so a new group never takes in a dead one's sockets.
fn host_endpoints(
    address: SocketAddr,
    server: quinn::ServerConfig,
    silent: &Arc<AtomicBool>,
    cores: usize,
) -> std::io::Result<Vec<Endpoint>> {
    if cores == 1 {
        return Ok(vec![host_endpoint(address, Some(server), silent)?]);
    }
    drop(std::net::UdpSocket::bind(address)?);
    // The shared port's runtime, as the relay program's cores use.
    let runtime: Arc<dyn quinn::Runtime> = Arc::new(moqt_quic::shared_port::Runtime);
    let mut endpoints = Vec::new();
    for (core, socket) in moqt_quic::shared_port::bind(address, cores)?
        .into_iter()
        .enumerate()
    {
        let socket = Arc::new(Silenceable {
            inner: runtime.wrap_udp_socket(socket)?,
            silent: silent.clone(),
        });
        let mut config = quinn::EndpointConfig::default();
        config.cid_generator(move || Box::new(moqt_quic::shared_port::CoreCids::new(core, cores)));
        endpoints.push(Endpoint::new_with_abstract_socket(
            config,
            Some(server.clone()),
            socket,
            runtime.clone(),
        )?);
    }
    Ok(endpoints)
}

/// How long servers' certificates are valid here.
const LIFETIME: Duration = Duration::from_secs(3600);

/// A relay's limits here: a session on a certificate the relay has
/// renewed is asked to reconnect at once (no later than 3 s after the
/// certificate was made), so renewals take effect within a run; a peer's
/// certificate, valid for an hour or more, never ends within one.
fn limits() -> Limits {
    Limits {
        expiry_margin: LIFETIME - Duration::from_secs(3),
        wind_down: Duration::ZERO,
        ..Limits::default()
    }
}

async fn relay(pki: &Pki, name: &'static str, role: ServerRole, cores: usize) -> Named {
    let silent = Arc::new(AtomicBool::new(false));
    let (relays, address, credentials) =
        serving(pki, name, role, service_address(), &silent, cores, &[]).await;
    Named {
        name,
        role,
        relays: RefCell::new(relays),
        address,
        down: Cell::new(None),
        silent: RefCell::new(silent),
        credentials: RefCell::new(credentials),
    }
}

fn hop_rules() -> HopRules {
    HopRules {
        sample: Duration::from_millis(50),
        drain: Duration::from_millis(200),
        settle: Duration::from_secs(2),
        retry: Duration::from_millis(100),
        ..HopRules::default()
    }
}

/// A link of relay `below` to the core relay `above`, through a path.
fn link(pki: &Pki, below: &str, above: &str, through: &Path, silent: &Arc<AtomicBool>) -> Link {
    Link {
        name: format!("to-{above}"),
        endpoint: client_of(silent),
        config: pki.server_client(ServerRole::Relay, below),
        quiet: None,
        address: through.address,
        server_name: host(ServerRole::CoreRelay, above),
    }
}

/// A device: its name, its connect count, the relay it is at, and its
/// session there with its waiting subscription to its incoming track.
struct Device {
    name: String,
    count: Cell<u64>,
    at: Cell<Option<usize>>,
    session: RefCell<Option<Session>>,
    held: RefCell<Option<Held>>,
    /// Its relay died without a word; it has not noticed yet.
    stranded: Cell<bool>,
}

type Held = JoinHandle<Result<moqt_quic::Subscription, moqt_quic::Error>>;

fn ns(name: &str) -> Namespace {
    Namespace::new(name.split('/'))
}

fn waiting() -> Parameters {
    Parameters {
        rendezvous_timeout: Some(1 << 40),
        ..Parameters::default()
    }
}

fn properties() -> Vec<KeyValue> {
    vec![KeyValue::Int(0x3800, 7)]
}

/// How long a location server waits for the other to fill it.
const FILL: Duration = Duration::from_secs(5);

/// A location server, as a host that can die and start again.
struct Locations {
    server: LocationServer,
    silent: Arc<AtomicBool>,
    endpoints: Vec<Endpoint>,
    tasks: Vec<JoinHandle<()>>,
}

/// Where core relays push and look up, at each location server.
#[derive(Clone, Copy)]
struct At {
    pushed: SocketAddr,
    lookups: SocketAddr,
}

/// A location server at these addresses, once they are free; new and
/// empty, it learns everything again from `other`, if given, and from the
/// core relays' pushes. `filled` counts those the other one filled.
async fn location_server(
    pki: &Pki,
    at: At,
    other: Option<SocketAddr>,
    filled: &Rc<Cell<u64>>,
) -> Locations {
    let silent = Arc::new(AtomicBool::new(false));
    let started = tokio::time::Instant::now();
    let bind = |address: SocketAddr, config: quinn::ServerConfig| {
        let silent = silent.clone();
        async move {
            loop {
                match host_endpoint(address, Some(config.clone()), &silent) {
                    Ok(endpoint) => return endpoint,
                    Err(error) => {
                        assert!(
                            started.elapsed() < WAIT,
                            "location server at {address} not free: {error}"
                        );
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
        }
    };
    let shown = pki.credentials(ServerRole::LocationServer, "ls1");
    let pushing = bind(at.pushed, pki.server(&shown)).await;
    let own = pki.server_leaf(ServerRole::LocationServer, "ls1");
    let asking = bind(
        at.lookups,
        lookup::checking_server_config(
            vec![own.certificate.clone()],
            own.private_key(),
            pki.issuer.certificate(),
        )
        .unwrap(),
    )
    .await;
    let server = LocationServer::checking();
    let mut tasks = Vec::new();
    if let Some(other) = other {
        tasks.push(spawn_local(server.fill_from(
            client_of(&silent),
            pki.server_client(ServerRole::LocationServer, "ls1"),
            // Its own address too, as in a list that all of them share.
            vec![at.pushed, other],
            ls1(),
            FILL,
        )));
        let (server, filled) = (server.clone(), filled.clone());
        tasks.push(spawn_local(async move {
            let started = tokio::time::Instant::now();
            while server.filling() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            if started.elapsed() < FILL {
                filled.set(filled.get() + 1);
            }
        }));
    }
    let (serving, endpoint) = (server.clone(), pushing.clone());
    tasks.push(spawn_local(async move { serving.serve(endpoint).await }));
    let (serving, endpoint) = (server.clone(), asking.clone());
    tasks.push(spawn_local(async move {
        serving.serve_lookups(endpoint, 10_000).await
    }));
    Locations {
        server,
        silent,
        endpoints: vec![pushing, asking],
        tasks,
    }
}

struct Network {
    pki: Pki,
    locations: [RefCell<Locations>; 2],
    /// Down until this time, when the location server starts again.
    locations_down: [Cell<Option<tokio::time::Instant>>; 2],
    /// Location servers that were filled from the other one so far.
    filled: Rc<Cell<u64>>,
    /// Another region's location server, which follows one of the two.
    elsewhere: LocationServer,
    /// c1, c2, c3, l1, l2, l3: devices connect to any of them.
    relays: Vec<Named>,
    /// The paths of l1's link, l2's link, and l3's two links.
    paths: Vec<Path>,
    /// Where devices ask for local relays; l1 answers.
    discovery: Discovery,
    /// The seed the faults were drawn from, for every failure.
    seed: Cell<u64>,
    /// Where the location servers are.
    at: [At; 2],
    /// Relay shutdowns and restarts so far.
    restarts: Cell<u64>,
    /// Relays' certificate renewals so far, and the sessions asked to
    /// reconnect for them.
    renewals: Cell<u64>,
    /// How many cores each core relay runs a relay on.
    cores_each: usize,
}

const CORES: usize = 3;
const L1: usize = 3;
const L3: usize = 5;

async fn network(cores_each: usize) -> Network {
    let pki = Pki::new();
    let at = loop {
        let at = [(); 2].map(|()| At {
            pushed: service_address(),
            lookups: service_address(),
        });
        // None is taken yet, so one may have been drawn twice.
        let drawn = at.map(|at| [at.pushed, at.lookups]).concat();
        if drawn.iter().collect::<HashSet<_>>().len() == drawn.len() {
            break at;
        }
    };
    let filled = Rc::default();
    let first = location_server(&pki, at[0], None, &filled).await;
    let second = location_server(&pki, at[1], Some(at[0].pushed), &filled).await;
    let elsewhere = LocationServer::checking();
    spawn_local(elsewhere.follow_regions(
        client_of(&Arc::new(AtomicBool::new(false))),
        pki.server_client(ServerRole::LocationServer, "ls2"),
        vec![at.map(|at| at.pushed).to_vec()],
        ls1(),
        FILL,
    ));

    let mut relays = Vec::new();
    for name in ["c1", "c2", "c3"] {
        relays.push(relay(&pki, name, ServerRole::CoreRelay, cores_each).await);
    }
    let paths = vec![
        path(relays[0].address),
        path(relays[1].address),
        path(relays[0].address),
        path(relays[2].address),
    ];
    for name in ["l1", "l2", "l3"] {
        relays.push(relay(&pki, name, ServerRole::Relay, 1).await);
    }
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let discovery = Discovery {
        port,
        ..Discovery::on(vec![discovery::Network::V4(std::net::Ipv4Addr::LOCALHOST)])
    };
    let net = Network {
        pki,
        locations: [RefCell::new(first), RefCell::new(second)],
        locations_down: Default::default(),
        filled,
        elsewhere,
        relays,
        paths,
        discovery,
        seed: Cell::new(0),
        at,
        restarts: Cell::new(0),
        renewals: Cell::new(0),
        cores_each,
    };
    for index in 0..net.relays.len() {
        net.set_up(index);
    }
    let addresses: Vec<String> = net
        .relays
        .iter()
        .map(|named| format!("{}={}", named.name, named.address))
        .collect();
    eprintln!(
        "CHAOS addresses: {} pushed={},{} lookups={},{}",
        addresses.join(" "),
        at[0].pushed,
        at[1].pushed,
        at[0].lookups,
        at[1].lookups
    );
    net.settle("the local relays are known", || {
        net.ls().iter().all(|server| server.stats().devices == 3)
    })
    .await;
    net
}

impl Network {
    /// Gives relay `index` its part: a core relay pushes to the location
    /// server and finds devices and the others through it; a local relay
    /// holds its links through its paths; l1 answers devices that ask for a
    /// local relay.
    fn set_up(&self, index: usize) {
        let named = &self.relays[index];
        let relay = named.relay();
        let silent = named.silent();
        if index < CORES {
            let own = self.pki.server_leaf(ServerRole::CoreRelay, named.name);
            for relay in named.relays() {
                relay.push_locations(
                    client_of(&silent),
                    self.pki.server_client(ServerRole::CoreRelay, named.name),
                    &self.at.map(|at| at.pushed),
                    &ls1(),
                    Addresses {
                        internal: vec![named.address],
                        public: Vec::new(),
                    },
                );
                relay.set_locator(Locator {
                    lookups: LookupClient::new(
                        client_of(&silent),
                        lookup::identified_client_config(
                            self.pki.roots(),
                            own.certificate.clone(),
                            own.private_key(),
                        )
                        .unwrap(),
                        self.at.map(|at| at.lookups).to_vec(),
                        &ls1(),
                    ),
                    own: (self.cores_each > 1).then_some(named.address),
                    endpoint: client_of(&silent),
                    config: self.pki.server_client(ServerRole::CoreRelay, named.name),
                    // Unused: peers are reached by their own names.
                    server_name: String::new(),
                    across: Vec::new(),
                });
            }
            return;
        }
        let links = match index {
            L1 => vec![link(&self.pki, "l1", "c1", &self.paths[0], &silent)],
            L3 => vec![
                link(&self.pki, "l3", "c1", &self.paths[2], &silent),
                link(&self.pki, "l3", "c3", &self.paths[3], &silent),
            ],
            _ => vec![link(&self.pki, "l2", "c2", &self.paths[1], &silent)],
        };
        relay.hold_links(links, hop_rules());
        if index == L1 {
            relay
                .answer_discovery(&self.discovery, named.address.port())
                .unwrap();
        }
    }

    /// Shuts relay `index` down, to start again after `lasts`. Its devices
    /// see it go and reconnect elsewhere at once.
    async fn kill(&self, index: usize, lasts: Duration, devices: &[Device], draw: &mut Draw) {
        let named = &self.relays[index];
        named.shutdown();
        named.down.set(Some(tokio::time::Instant::now() + lasts));
        for device in devices {
            if device.at.get() == Some(index) {
                let to = self.any_up(draw);
                self.connect(device, to).await;
            }
        }
    }

    /// Relay `index` dies without a word, to start again after `lasts`:
    /// its host falls silent, then the relay stops. Its devices, its relays
    /// above and below and its peers notice only when their keep-alives go
    /// unanswered.
    fn kill_silently(&self, index: usize, lasts: Duration, devices: &[Device]) {
        let named = &self.relays[index];
        named.silent().store(true, Ordering::Relaxed);
        named.shutdown();
        named.down.set(Some(tokio::time::Instant::now() + lasts));
        for device in devices {
            if device.at.get() == Some(index) {
                device.stranded.set(true);
            }
        }
    }

    /// A location server dies without a word, to start again empty after
    /// `lasts`.
    fn crash_locations(&self, which: usize, lasts: Duration) {
        let mut locations = self.locations[which].borrow_mut();
        locations.silent.store(true, Ordering::Relaxed);
        for task in locations.tasks.drain(..) {
            task.abort();
        }
        // Its sockets go with the endpoints, so it can start again there.
        for endpoint in locations.endpoints.drain(..) {
            endpoint.close(0u32.into(), b"");
        }
        self.locations_down[which].set(Some(tokio::time::Instant::now() + lasts));
    }

    /// The location servers as they are now, the other region's last.
    fn ls(&self) -> [LocationServer; 3] {
        let [first, second] = self
            .locations
            .each_ref()
            .map(|locations| locations.borrow().server.clone());
        [first, second, self.elsewhere.clone()]
    }

    /// Devices whose session has closed, as when their relay fell silent
    /// and their keep-alives went unanswered, reconnect elsewhere, as a
    /// device does.
    async fn revive(&self, devices: &[Device], draw: &mut Draw) {
        for device in devices {
            let (closed, goaway) = {
                let session = device.session.borrow();
                let session = session.as_ref();
                (
                    session.is_some_and(|session| session.connection().close_reason().is_some()),
                    session.and_then(|session| session.goaway()),
                )
            };
            // Told GOAWAY: to the relay it names, if that one is up; with
            // no name, to the same relay again, as after a renewal.
            if let Some(goaway) = goaway {
                let named = if goaway.uri.is_empty() {
                    device.at.get().map(|at| self.relays[at].address)
                } else {
                    String::from_utf8_lossy(&goaway.uri)
                        .parse::<SocketAddr>()
                        .ok()
                };
                let to = named
                    .and_then(|address| {
                        self.relays
                            .iter()
                            .position(|relay| relay.address == address)
                    })
                    .filter(|to| self.relays[*to].up())
                    .unwrap_or_else(|| self.any_up(draw));
                self.connect(device, to).await;
            } else if closed {
                let to = self.any_up(draw);
                self.connect(device, to).await;
            }
        }
    }

    /// Starts again every relay that is down and due, or all with `all`:
    /// a new relay of the same name at the same address, set up as before.
    async fn restart(&self, all: bool) {
        for index in 0..self.relays.len() {
            let named = &self.relays[index];
            let Some(due) = named.down.get() else {
                continue;
            };
            if !all && tokio::time::Instant::now() < due {
                continue;
            }
            // A new host: the dead one's endpoints stay silent.
            let silent = Arc::new(AtomicBool::new(false));
            let cores = if index < CORES { self.cores_each } else { 1 };
            let old = named.relays();
            let (relays, _, credentials) = serving(
                &self.pki,
                named.name,
                named.role,
                named.address,
                &silent,
                cores,
                &old,
            )
            .await;
            *named.relays.borrow_mut() = relays;
            *named.credentials.borrow_mut() = credentials;
            *named.silent.borrow_mut() = silent;
            named.down.set(None);
            self.set_up(index);
            self.restarts.set(self.restarts.get() + 1);
        }
        for (which, down) in self.locations_down.iter().enumerate() {
            if down
                .get()
                .is_some_and(|due| all || tokio::time::Instant::now() >= due)
            {
                let other = Some(self.at[1 - which].pushed);
                let started = location_server(&self.pki, self.at[which], other, &self.filled).await;
                *self.locations[which].borrow_mut() = started;
                down.set(None);
                self.restarts.set(self.restarts.get() + 1);
            }
        }
    }

    /// A relay that is up, drawn.
    fn any_up(&self, draw: &mut Draw) -> usize {
        loop {
            let index = draw.below(self.relays.len() as u64) as usize;
            if self.relays[index].up() {
                return index;
            }
        }
    }

    /// Waits until `check` holds, or fails with what was expected and
    /// what each relay holds.
    async fn settle(&self, what: &str, check: impl Fn() -> bool) {
        let started = tokio::time::Instant::now();
        while !check() {
            if started.elapsed() >= SETTLE {
                self.dump();
                panic!("did not settle: {what} (CHAOS_SEED={})", self.seed.get());
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn dump(&self) {
        for named in &self.relays[CORES..] {
            let entry = moqt_location::relay_entry(named.name.as_bytes());
            eprintln!(
                "CHAOS {}'s entry: {:?}",
                named.name,
                self.ls().map(|server| server
                    .locate(&entry)
                    .map(|located| (located.relay, located.connect_count)))
            );
        }
        for named in &self.relays {
            for (core, relay) in named.relays().iter().enumerate() {
                let stats = relay.stats();
                let links: Vec<String> = relay
                    .links()
                    .into_iter()
                    .map(|link| {
                        format!(
                            "{}{}{}",
                            link.name,
                            if link.up { "+" } else { "-" },
                            if link.active { "*" } else { "" }
                        )
                    })
                    .collect();
                eprintln!(
                "CHAOS {} core {core}: sessions={} tracks={} waiting={} namespaces={} located={} rerouted={} taken_over={} hops={} links={links:?}",
                named.name, stats.sessions, stats.tracks, stats.waiting, stats.namespaces, stats.located, stats.rerouted, stats.taken_over, stats.hops,
            );
            }
        }
    }

    /// The core relay at the top of the chain of relay `at`, as its active
    /// link says now.
    fn top(&self, at: usize) -> Option<&'static str> {
        if at < CORES {
            return Some(self.relays[at].name);
        }
        let active = self.relays[at]
            .relay()
            .links()
            .into_iter()
            .find(|link| link.active)?;
        Some(match active.name.as_str() {
            "to-c1" => "c1",
            "to-c2" => "c2",
            _ => "c3",
        })
    }

    /// A call server's or firmware server's configuration, `name`, to core
    /// `core` of a core relay.
    fn server_config(&self, name: &str, core: usize) -> quinn::ClientConfig {
        let mut config = self.pki.server_client(ServerRole::CallServer, name);
        if self.cores_each > 1 {
            moqt_quic::shared_port::to_core(&mut config, core);
        }
        config
    }

    fn core(&self, name: &str) -> usize {
        self.relays[..CORES]
            .iter()
            .position(|relay| relay.name == name)
            .expect("a core relay")
    }

    /// Connects `device` at relay `to`, waiting on its incoming track
    /// there, then closes its old session: make before break.
    async fn connect(&self, device: &Device, to: usize) {
        let count = moqt_location::next_connect_count(device.count.get());
        let connection = Endpoint::client(loopback())
            .unwrap()
            .connect_with(
                self.pki.device(&device.name),
                self.relays[to].address,
                &self.relays[to].host(),
            )
            .unwrap()
            .await
            .unwrap();
        let mut options = device_options(device.name.as_bytes(), count);
        options.push(implementation_option());
        // Half the devices can move make before break: their
        // new session keeps the old one until they close it; the others'
        // ends it at once.
        if device
            .name
            .bytes()
            .last()
            .is_some_and(|digit| digit % 2 == 0)
        {
            options.push(KeyValue::Int(moqt_location::MOVE_OPTION, 1));
        }
        let session = tokio::time::timeout(WAIT, Session::start(connection, Role::Client, options))
            .await
            .expect("timed out")
            .unwrap();
        spawn_local(offer(session.clone(), ns(&device.name), track_of(count)));
        let holding = session.clone();
        let namespace = ns(&device.name);
        let held = spawn_local(async move {
            holding
                .subscribe(namespace, b"in".to_vec(), waiting())
                .await
        });
        device.count.set(count);
        device.at.set(Some(to));
        device.stranded.set(false);
        let old = device.session.replace(Some(session));
        device.held.replace(Some(held));
        if let Some(old) = old {
            old.close(0, "moved");
        }
    }

    /// The device drops off without a word.
    fn crash(&self, device: &Device) {
        if let Some(session) = device.session.take() {
            session.close(0, "network lost");
        }
        device.held.take();
        device.at.set(None);
    }
}

/// The caller's side of the call: it announces its namespace at l3 and
/// answers every SUBSCRIBE for its track, each with an alias of its own;
/// voice goes to every subscription open.
struct Caller {
    session: Session,
    aliases: Rc<RefCell<Vec<u64>>>,
}

const CALLER: &str = "xx/acme/call/b";
const CALLEE: &str = "xx/acme/call/a";

async fn caller(net: &Network) -> Caller {
    let connection = Endpoint::client(loopback())
        .unwrap()
        .connect_with(
            net.pki.device(CALLER),
            net.relays[L3].address,
            &net.relays[L3].host(),
        )
        .unwrap()
        .await
        .unwrap();
    let mut options = device_options(CALLER.as_bytes(), moqt_location::next_connect_count(0));
    options.push(implementation_option());
    let session = Session::start(connection, Role::Client, options)
        .await
        .unwrap();
    let announcement = session
        .publish_namespace(ns(CALLER), Parameters::default())
        .await
        .unwrap();
    let aliases: Rc<RefCell<Vec<u64>>> = Rc::default();
    let (answering, open) = (session.clone(), aliases.clone());
    spawn_local(async move {
        let _announcement = announcement;
        let mut next_alias = 100;
        while let Ok(incoming) = answering.accept_request().await {
            let Ok(Some(request)) = incoming.request().await else {
                continue;
            };
            if !matches!(request.message, Message::Subscribe { .. }) {
                continue;
            }
            next_alias += 1;
            let alias = next_alias;
            let accepted = Message::SubscribeOk {
                track_alias: alias,
                parameters: Parameters::default(),
                properties: properties(),
            };
            let Ok(mut responder) = request.accept(accepted).await else {
                continue;
            };
            open.borrow_mut().push(alias);
            let open = open.clone();
            spawn_local(async move {
                responder.ended().await;
                open.borrow_mut().retain(|open| *open != alias);
            });
        }
    });
    Caller { session, aliases }
}

/// Sends voice every 5 ms, the sequence number as group, to every open
/// subscription, until told to stop.
fn speak(caller: &Caller, stop: Rc<Cell<bool>>) -> JoinHandle<()> {
    let (session, aliases) = (caller.session.clone(), caller.aliases.clone());
    spawn_local(async move {
        let mut sequence = 0;
        let mut ticks = tokio::time::interval(Duration::from_millis(5));
        while !stop.get() {
            ticks.tick().await;
            for &alias in aliases.borrow().iter() {
                let mut out = Vec::new();
                ObjectDatagram {
                    track_alias: alias,
                    group: sequence,
                    object: 0,
                    priority: None,
                    properties: None,
                    end_of_group: false,
                    content: ObjectContent::Payload(b"voice"),
                }
                .encode(&mut out)
                .unwrap();
                let _ = session.send_datagram(out.into(), None);
            }
            sequence += 1;
        }
    })
}

/// Counts each sequence number the callee hears.
fn listen(session: &Session) -> Rc<RefCell<BTreeMap<u64, u32>>> {
    let heard = Rc::new(RefCell::new(BTreeMap::new()));
    let (session, counting) = (session.clone(), heard.clone());
    spawn_local(async move {
        while let Ok(datagram) = session.read_datagram().await {
            let object = ObjectDatagram::decode(&datagram).unwrap();
            *counting.borrow_mut().entry(object.group).or_insert(0) += 1;
        }
    });
    heard
}

/// Reaches a device as telesto would: looks it up, publishes to its
/// incoming track at the core relay found, asking again while nobody
/// listens there yet, and sends it one signal.
async fn reach(net: &Network, servers: &[Session], aliases: &Cell<u64>, device: &Device) {
    let started = tokio::time::Instant::now();
    let publication = loop {
        if started.elapsed() >= SETTLE {
            net.dump();
        }
        assert!(
            started.elapsed() < SETTLE,
            "{} not reachable, placed at {:?} (CHAOS_SEED={})",
            device.name,
            net.ls()[0]
                .locate(device.name.as_bytes())
                .map(|located| (located.relay, located.local)),
            net.seed.get()
        );
        let Some(located) = net.ls()[0].locate(device.name.as_bytes()) else {
            tokio::time::sleep(Duration::from_millis(10)).await;
            continue;
        };
        aliases.set(aliases.get() + 1);
        // The core the device is on, named when connecting.
        let core = usize::from(located.core.unwrap_or(0));
        let server = &servers[net.core(&located.relay) * net.cores_each + core];
        let publishing = server.publish(
            ns(&device.name),
            b"in".to_vec(),
            aliases.get(),
            Parameters::default(),
            properties(),
        );
        match tokio::time::timeout(WAIT, publishing).await {
            Ok(Ok(publication)) => break (publication, server.clone(), aliases.get()),
            _ => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    };
    let (_publication, server, alias) = publication;
    let held = device.held.take().expect("connected");
    let _subscription = tokio::time::timeout(WAIT, held)
        .await
        .expect("subscription answered")
        .unwrap()
        .expect("subscribed");
    let header = SubgroupHeader {
        track_alias: alias,
        group: 0,
        subgroup: SubgroupId::Zero,
        priority: None,
        has_properties: false,
        end_of_group: true,
        first_object: true,
    };
    let mut writer = server.open_subgroup(header).await.unwrap();
    let object = SubgroupObject {
        object: 0,
        properties: None,
        content: ObjectContent::Payload(device.name.as_bytes()),
    };
    writer.write(&object).await.unwrap();
    writer.finish();
    let session = device.session.borrow().clone().expect("connected");
    let mut stream = tokio::time::timeout(WAIT, session.accept_subgroup())
        .await
        .expect("signal arrives")
        .unwrap();
    let received = stream.next().await.unwrap().unwrap();
    assert!(
        matches!(received.object.content, ObjectContent::Payload(bytes) if bytes == device.name.as_bytes())
    );
}

/// One fault, drawn.
async fn fault(net: &Network, devices: &[Device], draw: &mut Draw) -> String {
    match draw.below(12) {
        0 => {
            let index = draw.below(net.paths.len() as u64) as usize;
            let lasts = draw.millis(50, 800);
            let cut = net.paths[index].cut.clone();
            cut.set(true);
            spawn_local(async move {
                tokio::time::sleep(lasts).await;
                cut.set(false);
            });
            format!("cut path {index} for {lasts:?}")
        }
        1 => {
            let index = draw.below(net.paths.len() as u64) as usize;
            let delay = draw.millis(20, 80);
            let lasts = draw.millis(300, 1000);
            let slowed = net.paths[index].delay.clone();
            slowed.set(delay);
            spawn_local(async move {
                tokio::time::sleep(lasts).await;
                slowed.set(Duration::ZERO);
            });
            format!("slow path {index} by {delay:?} for {lasts:?}")
        }
        2 => {
            let to = if draw.below(2) == 0 { "to-c1" } else { "to-c3" };
            let hopped = net.relays[L3].relay().hop_to(to);
            format!("l3 hops {to}: {hopped}")
        }
        3 => {
            let index = L1 + draw.below(3) as usize;
            if !net.relays[index].up() {
                return format!("{} is down", net.relays[index].name);
            }
            net.relays[index].relay().close_upstream();
            format!("{} closes its link", net.relays[index].name)
        }
        4 | 5 => {
            let device = &devices[draw.below(devices.len() as u64) as usize];
            let to = net.any_up(draw);
            net.connect(device, to).await;
            format!("{} moves to {}", device.name, net.relays[to].name)
        }
        8 => {
            // A relay dies, and starts again a little later at the same
            // address; l1 and l3 hold the call's devices and stay.
            let index = [0, 1, 2, L1 + 1][draw.below(4) as usize];
            let lasts = draw.millis(200, 1500);
            if !net.relays[index].up() {
                return format!("{} is down", net.relays[index].name);
            }
            net.kill(index, lasts, devices, draw).await;
            format!("{} shuts down for {lasts:?}", net.relays[index].name)
        }
        10 => {
            // A relay is drained towards another: its devices follow
            // GOAWAY, its relays below hop if they can; then it shuts down,
            // to start again a little later.
            let index = [0, 1, 2, L1 + 1][draw.below(4) as usize];
            let lasts = draw.millis(200, 1500);
            if !net.relays[index].up() {
                return format!("{} is down", net.relays[index].name);
            }
            let to = loop {
                let to = net.any_up(draw);
                if to != index {
                    break to;
                }
            };
            let relays = net.relays[index].relays();
            let plan = Drain {
                elsewhere: net.relays[to].address.to_string().into_bytes(),
                per_second: 200,
                within: WAIT,
            };
            // Every core drains at once, as the program does.
            let draining = spawn_local(async move {
                let mut drained = moqt_relay::Drained {
                    devices: 0,
                    in_calls: 0,
                    left: 0,
                    relays_below: 0,
                    to: Vec::new(),
                    named: false,
                };
                let drains: Vec<_> = relays
                    .into_iter()
                    .map(|relay| {
                        let plan = plan.clone();
                        spawn_local(async move { relay.drain(plan).await })
                    })
                    .collect();
                for drain in drains {
                    let one = drain.await.unwrap();
                    drained.devices += one.devices;
                    drained.in_calls += one.in_calls;
                    drained.left += one.left;
                    drained.relays_below += one.relays_below;
                }
                drained
            });
            let started = tokio::time::Instant::now();
            while !draining.is_finished() {
                assert!(
                    started.elapsed() < WAIT,
                    "{} did not drain (CHAOS_SEED={})",
                    net.relays[index].name,
                    net.seed.get()
                );
                net.revive(devices, draw).await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let drained = draining.await.unwrap();
            net.kill(index, lasts, devices, draw).await;
            format!(
                "{} drains to {} ({} devices, {} relays below stayed), then shuts down for {lasts:?}",
                net.relays[index].name, net.relays[to].name, drained.devices, drained.relays_below
            )
        }
        9 => {
            // A relay, or a location server, dies without a word.
            let lasts = draw.millis(200, 1500);
            let pick = draw.below(5) as usize;
            if pick == 4 {
                // Without a draw, so a seed's faults stay what they were.
                let which = lasts.as_millis() as usize % 2;
                if net.locations_down[which].get().is_some() {
                    return format!("location server {which} is down");
                }
                net.crash_locations(which, lasts);
                return format!("location server {which} dies for {lasts:?}");
            }
            let index = [0, 1, 2, L1 + 1][pick];
            if !net.relays[index].up() {
                return format!("{} is down", net.relays[index].name);
            }
            net.kill_silently(index, lasts, devices);
            format!("{} dies for {lasts:?}", net.relays[index].name)
        }
        11 => {
            // A relay renews its certificate; l1 and l3 hold
            // the call's devices, which do not follow GOAWAY here, and
            // stay. Asking a device in a call is `renewal.rs`'s.
            let index = [0, 1, 2, L1 + 1][draw.below(4) as usize];
            let named = &net.relays[index];
            if !named.up() {
                return format!("{} is down", named.name);
            }
            let leaf = net.pki.new_server_leaf(named.role, named.name);
            named
                .credentials
                .borrow()
                .replace(leaf.certificate.clone(), leaf.private_key())
                .unwrap();
            net.renewals.set(net.renewals.get() + 1);
            format!("{} renews its certificate", named.name)
        }
        6 => {
            let device = &devices[draw.below(devices.len() as u64) as usize];
            net.crash(device);
            format!("{} drops off", device.name)
        }
        _ => {
            // A device asks for a local relay and moves to the one that
            // answers, unless it is there already; nobody answering, as
            // when the relay's limit holds, leaves it where it is.
            let device = &devices[draw.below(devices.len() as u64) as usize];
            let found = discovery::ask(&net.discovery, Duration::from_millis(300), 1)
                .await
                .unwrap_or_default();
            let to = found.first().and_then(|found| {
                net.relays
                    .iter()
                    .position(|relay| relay.address == found.address)
            });
            match to {
                Some(to) if device.at.get() != Some(to) => {
                    net.connect(device, to).await;
                    format!(
                        "{} finds {} and moves there",
                        device.name, net.relays[to].name
                    )
                }
                _ => format!("{} asks and stays", device.name),
            }
        }
    }
}

/// The firmware image: one group per chunk, each chunk naming its
/// group so a misplaced one is seen.
const IMAGE_CHUNKS: u64 = 200;
const IMAGE_CHUNK: usize = 1000;
/// Longer than anything a fault may hold a fetch up: a silent relay is
/// noticed within the idle timeout, a fill gives up after a minute.
const FETCH_WAIT: Duration = Duration::from_secs(70);

fn image_chunk(group: u64) -> Vec<u8> {
    let mut chunk = vec![(group % 251) as u8; IMAGE_CHUNK];
    chunk[..8].copy_from_slice(&group.to_be_bytes());
    chunk
}

fn image_namespace() -> Namespace {
    Namespace::new(["fw", "model-a"])
}

/// Answers a FETCH from the image.
async fn serve_image(request: moqt_quic::Request) -> Result<(), moqt_quic::Error> {
    let asked = request.message.request().expect("a request").1;
    let Some(Filter::ToGroup(start, end)) = asked.location_filter else {
        return Ok(());
    };
    let last = IMAGE_CHUNKS - 1;
    if start.group > last {
        let past = moqt_quic::refusal(moqt::request_error::INVALID_RANGE, "past the end");
        return request.reject(past).await;
    }
    // The track ends with its last chunk, and the answer says so.
    let largest = (end >= last).then_some(Location {
        group: last,
        object: 0,
    });
    let mut writer = request.accept_fetch(largest, vec![]).await?;
    for group in start.group..=end.min(last) {
        let payload = image_chunk(group);
        let object = FetchItem::Object(FetchObject {
            group,
            subgroup: Some(0),
            object: 0,
            priority: 128,
            properties: None,
            payload: &payload,
        });
        writer.write(&object).await?;
    }
    if largest.is_some() {
        writer.write(&FetchItem::EndOfTrack).await?;
    }
    writer.finish();
    Ok(())
}

/// The track a device offers from its session with this connect count.
fn track_of(count: u64) -> Vec<u8> {
    format!("out{count}").into_bytes()
}

/// A device offers a track for as long as its session lasts, again whenever
/// nobody listens.
async fn offer(session: Session, namespace: Namespace, name: Vec<u8>) {
    for alias in 1_000.. {
        let offered = session.publish(
            namespace.clone(),
            name.clone(),
            alias,
            Parameters::default(),
            properties(),
        );
        if let Ok(mut publication) = offered.await {
            publication.ended().await;
        }
        if session.connection().close_reason().is_some() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The devices' tracks a watcher has been offered, by namespace and name.
type Offered = Rc<RefCell<HashSet<(Namespace, Vec<u8>)>>>;

/// How many sessions of watchers ended as a track was offered again before
/// they had answered its first offer.
type Twice = Rc<Cell<u32>>;

/// A server at one core relay that watches every device by prefix,
/// connecting again after every break.
async fn watch(
    config: quinn::ClientConfig,
    address: SocketAddr,
    host: String,
    offered: Offered,
    twice: Twice,
) {
    let endpoint = Endpoint::client(loopback()).unwrap();
    loop {
        if let Some(session) = connected(&endpoint, &config, address, &host).await {
            let watching = session.subscribe_tracks(ns("xx/acme"), Parameters::default());
            if let Ok(_watch) = watching.await {
                while let Ok(incoming) = session.accept_request().await {
                    spawn_local(take_track(incoming, offered.clone(), twice.clone()));
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Takes a track a device offers, and leaves those servers send to devices.
async fn take_track(incoming: moqt_quic::Incoming, offered: Offered, twice: Twice) {
    let Ok(Some(request)) = incoming.request().await else {
        return;
    };
    let track = match &request.message {
        Message::Publish {
            namespace, name, ..
        } if name.starts_with(b"out") => (namespace.clone(), name.clone()),
        _ => {
            let why = moqt_quic::refusal(moqt::request_error::UNINTERESTED, "not a device's");
            let _ = request.reject(why).await;
            return;
        }
    };
    match request.accept_publish().await {
        Ok(mut subscription) => {
            offered.borrow_mut().insert(track);
            let _ = subscription.done().await;
        }
        // Ended by us, with the reason of `alias_add`.
        Err(moqt_quic::Error::Closed(why)) if why == "track alias already in use" => {
            twice.set(twice.get() + 1);
        }
        Err(_) => {}
    }
}

/// A server's session to a core relay, if it answers.
async fn connected(
    endpoint: &Endpoint,
    config: &quinn::ClientConfig,
    address: SocketAddr,
    host: &str,
) -> Option<Session> {
    let connecting = endpoint.connect_with(config.clone(), address, host).ok()?;
    // A relay that is down answers nothing: try again soon, not after a
    // whole idle timeout.
    let connection = tokio::time::timeout(Duration::from_secs(1), connecting)
        .await
        .ok()?
        .ok()?;
    Session::start(connection, Role::Client, vec![implementation_option()])
        .await
        .ok()
}

/// A firmware server at one core relay, connecting again after every
/// break, until `stop`.
fn firmware_server(
    config: quinn::ClientConfig,
    address: SocketAddr,
    host: String,
    stop: Rc<Cell<bool>>,
) -> JoinHandle<()> {
    spawn_local(async move {
        let endpoint = Endpoint::client(loopback()).unwrap();
        while !stop.get() {
            if let Some(session) = connected(&endpoint, &config, address, &host).await {
                let announced = session
                    .publish_namespace(image_namespace(), Parameters::default())
                    .await;
                if let Ok(_announced) = announced {
                    while let Ok(incoming) = session.accept_request().await {
                        spawn_local(async move {
                            if let Ok(Some(request)) = incoming.request().await {
                                let _ = serve_image(request).await;
                            }
                        });
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
}

/// How one fetch of the image went.
#[derive(Debug)]
enum Fetched {
    Whole,
    /// Refused or cut short, as a fault may do: the device tries again.
    Failed(String),
    /// A wrong, misplaced or missing chunk in an answer that ended
    /// cleanly: never allowed.
    Wrong(String),
    Hung,
}

async fn fetch_image(session: Session, start: u64, end: u64, at: String) -> Fetched {
    let start_of_range = Location {
        group: start,
        object: 0,
    };
    let range = Parameters {
        location_filter: Some(Filter::ToGroup(start_of_range, end - 1)),
        ..Parameters::default()
    };
    let fetched = tokio::time::timeout(FETCH_WAIT, async {
        let fetching = session.fetch(image_namespace(), b"1.0".to_vec(), range);
        let mut fetch = match fetching.await {
            Ok(fetch) => fetch,
            Err(moqt_quic::Error::Refused(error)) => {
                return Fetched::Failed(format!("{at}: refused {:#x} {}", error.code, error.reason))
            }
            Err(error) => return Fetched::Failed(format!("{at}: asking: {error}")),
        };
        let mut next = start;
        loop {
            match fetch.next().await {
                Ok(Some(FetchItem::Object(object))) => {
                    if object.group != next || object.payload != image_chunk(next) {
                        return Fetched::Wrong(format!(
                            "chunk {} where {next} was due",
                            object.group
                        ));
                    }
                    next += 1;
                }
                Ok(Some(FetchItem::EndOfTrack)) if next == IMAGE_CHUNKS => {}
                Ok(Some(other)) => return Fetched::Wrong(format!("{other:?}")),
                Ok(None) if next == end => return Fetched::Whole,
                Ok(None) => return Fetched::Wrong(format!("ended at {next} of {start}..{end}")),
                Err(error) => return Fetched::Failed(format!("{at}: reading: {error}")),
            }
        }
    })
    .await;
    fetched.unwrap_or(Fetched::Hung)
}

async fn chaos(steps: u64) {
    let seed = std::env::var("CHAOS_SEED")
        .ok()
        .and_then(|seed| seed.parse().ok())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64
        });
    eprintln!("CHAOS seed={seed} steps={steps}");
    let mut draw = Draw { state: seed };
    // Cores per core relay: from the seed, without a draw, so a seed's
    // faults stay what they were.
    let cores_each = std::env::var("CHAOS_RELAY_CORES")
        .ok()
        .and_then(|cores| cores.parse().ok())
        .unwrap_or(1 + (seed % 3) as usize);
    eprintln!("CHAOS cores per core relay: {cores_each}");
    let net = network(cores_each).await;
    net.seed.set(seed);

    let devices: Vec<Device> = (0..12)
        .map(|number| Device {
            name: format!("xx/acme/site{}/d{number}", number % 3),
            count: Cell::new(0),
            at: Cell::new(None),
            session: RefCell::new(None),
            held: RefCell::new(None),
            stranded: Cell::new(false),
        })
        .collect();
    for device in &devices {
        let at = draw.below(net.relays.len() as u64) as usize;
        net.connect(device, at).await;
    }

    // The call: the callee at l1 waits for the caller at l3.
    let caller = caller(&net).await;
    let callee_connection = Endpoint::client(loopback())
        .unwrap()
        .connect_with(
            net.pki.device(CALLEE),
            net.relays[L1].address,
            &net.relays[L1].host(),
        )
        .unwrap()
        .await
        .unwrap();
    let mut options = device_options(CALLEE.as_bytes(), moqt_location::next_connect_count(0));
    options.push(implementation_option());
    let callee = Session::start(callee_connection, Role::Client, options)
        .await
        .unwrap();
    let mut subscription = tokio::time::timeout(
        WAIT,
        callee.subscribe(ns(CALLER), b"talk".to_vec(), waiting()),
    )
    .await
    .expect("the call starts")
    .unwrap();
    let heard = listen(&callee);
    let stop = Rc::new(Cell::new(false));
    let speaking = speak(&caller, stop.clone());
    let call_ended = Rc::new(Cell::new(false));
    {
        let ended = call_ended.clone();
        spawn_local(async move {
            let done = subscription.done().await;
            eprintln!("CHAOS the call's subscription ended: {done:?}");
            ended.set(true);
        });
    }

    // Firmware servers at the core relays, and fetches during the faults
    // with draws of their own, so the faults stay those of the seed.
    let firmware_stop = Rc::new(Cell::new(false));
    // On every core of each.
    let mut firmware: Vec<JoinHandle<()>> = Vec::new();
    for named in &net.relays[..CORES] {
        for core in 0..net.cores_each {
            firmware.push(firmware_server(
                net.server_config("fw1", core),
                named.address,
                named.host(),
                firmware_stop.clone(),
            ));
        }
    }
    // And a watch at each, on one of its cores.
    let twice = Twice::default();
    let watches: Vec<(Offered, JoinHandle<()>)> = net.relays[..CORES]
        .iter()
        .map(|named| {
            let offered = Offered::default();
            let core = seed as usize % net.cores_each;
            let config = net.server_config("ws1", core);
            let (address, host) = (named.address, named.host());
            let watching = watch(config, address, host, offered.clone(), twice.clone());
            (offered, spawn_local(watching))
        })
        .collect();
    let mut fetch_draw = Draw {
        state: seed ^ 0x5EED_F00D,
    };
    let mut fetching: Vec<JoinHandle<Fetched>> = Vec::new();

    // The faults.
    for step in 0..steps {
        let fetcher = &devices[fetch_draw.below(devices.len() as u64) as usize];
        if let Some(session) = fetcher.session.borrow().clone() {
            let start = fetch_draw.below(IMAGE_CHUNKS);
            let end = start + 1 + fetch_draw.below(IMAGE_CHUNKS - start);
            let at = fetcher.at.get().map_or("nowhere", |at| net.relays[at].name);
            let at = if std::env::var("CHAOS_TRACE").is_ok() {
                format!("{at}@{step}")
            } else {
                at.to_string()
            };
            fetching.push(spawn_local(fetch_image(session, start, end, at)));
        }
        net.restart(false).await;
        net.revive(&devices, &mut draw).await;
        let what = fault(&net, &devices, &mut draw).await;
        let per: Vec<String> = net
            .relays
            .iter()
            .map(|n| format!("{}={}", n.name, n.total(|s| s.rerouted)))
            .collect();
        eprintln!("CHAOS step {step}: {what} [{}]", per.join(" "));
        if std::env::var("CHAOS_TRACE").is_ok() {
            let above: Vec<String> = net.relays[CORES..]
                .iter()
                .map(|named| format!("{}={}", named.name, named.relay().upstream_connected()))
                .collect();
            eprintln!("CHAOS above at step {step}: {}", above.join(" "));
        }
        tokio::time::sleep(draw.millis(20, 150)).await;
    }

    // Everything whole again: relays that are down start, paths heal,
    // devices that dropped off come back.
    net.restart(true).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    for path in &net.paths {
        path.cut.set(false);
        path.delay.set(Duration::ZERO);
    }
    // Devices on a relay that died without a word would notice within
    // their idle timeout; they reconnect now.
    net.revive(&devices, &mut draw).await;
    for device in &devices {
        if device.at.get().is_none() || device.stranded.get() {
            let at = net.any_up(&mut draw);
            net.connect(device, at).await;
        }
    }

    // Every device is where all location servers say.
    for device in &devices {
        let at = device.at.get().expect("connected");
        let local = (at >= CORES).then(|| net.relays[at].name);
        let placed = || {
            net.ls().map(|server| {
                server
                    .locate(device.name.as_bytes())
                    .map(|located| (located.relay, located.local, located.connect_count))
            })
        };
        let what = format!(
            "{} placed at {} under {:?} with count {}, is {:?}",
            device.name,
            net.relays[at].name,
            net.top(at),
            device.count.get(),
            placed()
        );
        net.settle(&what, || {
            let Some(top) = net.top(at) else {
                return false;
            };
            net.ls().iter().all(|server| {
                server
                    .locate(device.name.as_bytes())
                    .is_some_and(|located| {
                        &*located.relay == top
                            && located.local.as_deref() == local
                            && located.connect_count == device.count.get()
                    })
            })
        })
        .await;
    }

    // A server reaches every device.
    // A session to every core of each, as a call server holds them.
    let mut servers = Vec::new();
    for named in &net.relays[..CORES] {
        for core in 0..net.cores_each {
            let connection = Endpoint::client(loopback())
                .unwrap()
                .connect_with(net.server_config("rs1", core), named.address, &named.host())
                .unwrap()
                .await
                .unwrap();
            servers.push(
                Session::start(connection, Role::Client, vec![implementation_option()])
                    .await
                    .unwrap(),
            );
        }
    }
    let aliases = Cell::new(0);
    for device in &devices {
        reach(&net, &servers, &aliases, device).await;
    }

    // The watch at each core relay hears every device's latest track. A
    // device asked to reconnect even now does, and offers another.
    let started = tokio::time::Instant::now();
    for device in &devices {
        for ((offered, _), named) in watches.iter().zip(&net.relays) {
            let latest = || (ns(&device.name), track_of(device.count.get()));
            while !offered.borrow().contains(&latest()) {
                if started.elapsed() >= SETTLE {
                    net.dump();
                    panic!(
                        "did not settle: the watch at {} hears {} at {:?} (CHAOS_SEED={seed})",
                        named.name,
                        device.name,
                        device.at.get().map(|at| net.relays[at].name),
                    );
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
                net.revive(&devices, &mut draw).await;
            }
        }
    }
    for (_, watching) in watches {
        watching.abort();
    }
    let twice = twice.get();
    assert_eq!(
        twice, 0,
        "sessions of watchers ended by a second offer (CHAOS_SEED={seed})"
    );

    // Every device fetches the whole image, trying again while a firmware
    // server reconnects, and following GOAWAY as everywhere else: a relay
    // that renewed late asks its devices to reconnect even now.
    for device in &devices {
        let started = tokio::time::Instant::now();
        loop {
            net.revive(&devices, &mut draw).await;
            let session = device.session.borrow().clone().expect("connected");
            match fetch_image(session, 0, IMAGE_CHUNKS, "settled".into()).await {
                Fetched::Whole => break,
                Fetched::Wrong(what) => panic!(
                    "{} fetched a wrong image: {what} (CHAOS_SEED={seed})",
                    device.name
                ),
                other if started.elapsed() >= SETTLE => {
                    net.dump();
                    panic!(
                        "did not settle: {} fetches the image, {other:?} (CHAOS_SEED={seed})",
                        device.name
                    )
                }
                _ => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }
    let (mut fetched_whole, mut fetches_failed) = (0, 0);
    let mut why: BTreeMap<String, u32> = BTreeMap::new();
    for handle in fetching {
        match handle.await.expect("the fetch ran") {
            Fetched::Whole => fetched_whole += 1,
            Fetched::Failed(reason) => {
                fetches_failed += 1;
                // The kind of failure, without session numbers.
                let kind: String = reason.chars().take(48).collect();
                *why.entry(kind).or_default() += 1;
            }
            Fetched::Wrong(what) => panic!("a wrong image: {what} (CHAOS_SEED={seed})"),
            Fetched::Hung => panic!("a fetch hung (CHAOS_SEED={seed})"),
        }
    }
    eprintln!("CHAOS fetches failed during the faults: {why:?}");
    firmware_stop.set(true);
    for server in firmware {
        server.abort();
    }
    let fills: u64 = net
        .relays
        .iter()
        .map(|named| named.total(|s| s.fetch_fills))
        .sum();

    // The call carries voice again, never twice, and never ended.
    let last = heard.borrow().keys().next_back().copied().unwrap_or(0);
    net.settle("the call carries voice again", || {
        heard.borrow().range(last + 1..).count() > 20
    })
    .await;
    stop.set(true);
    let _ = speaking.await;
    let twice: Vec<u64> = heard
        .borrow()
        .iter()
        .filter(|(_, count)| **count > 1)
        .map(|(sequence, _)| *sequence)
        .collect();
    assert!(
        twice.is_empty(),
        "voice heard twice: {twice:?} (CHAOS_SEED={seed})"
    );
    assert!(
        !call_ended.get(),
        "the call's subscription ended (CHAOS_SEED={seed})"
    );

    // Everyone goes: nothing is left behind.
    for device in &devices {
        net.crash(device);
    }
    caller.session.close(0, "done");
    callee.close(0, "done");
    for server in &servers {
        server.close(0, "done");
    }
    for named in &net.relays {
        net.settle(&format!("{} holds no tracks", named.name), || {
            named.total(|s| s.tracks + s.waiting) == 0
        })
        .await;
    }
    net.settle("only the local relays are located", || {
        net.ls().iter().all(|server| server.stats().devices == 3)
    })
    .await;
    let rerouted: u64 = net
        .relays
        .iter()
        .map(|named| named.total(|s| s.rerouted))
        .sum();
    let hops = net.relays[L3].relay().stats().hops;
    let heard_total: usize = heard.borrow().len();
    let answers = net.relays[L1].relay().stats().discovery_answers;
    let restarts = net.restarts.get();
    let renewals = net.renewals.get();
    let asked: u64 = net
        .relays
        .iter()
        .map(|named| named.total(|s| s.sent_to_reconnect))
        .sum();
    let moved: u64 = net
        .relays
        .iter()
        .map(|named| named.total(|s| s.devices_moved))
        .sum();
    // Every certificate was checked, and none was refused.
    let verified: u64 = net
        .relays
        .iter()
        .map(|named| named.total(|s| s.devices_verified))
        .sum();
    let refused: u64 = net
        .relays
        .iter()
        .map(|named| named.total(|s| s.devices_refused))
        .sum();
    assert!(verified > 0, "no device was verified (CHAOS_SEED={seed})");
    // Tracks look for their source anew a few times per fault; thousands
    // mean a relay asks again and again without a pause.
    assert!(
        rerouted <= 10 * steps + 100,
        "a storm of {rerouted} reroutes (CHAOS_SEED={seed})"
    );
    assert_eq!(refused, 0, "sessions refused (CHAOS_SEED={seed})");
    // Every local relay serves what its certificate names, and no line of
    // any feed fell outside it.
    let outside: u64 = net
        .relays
        .iter()
        .map(|named| named.total(|s| s.relay_lines_outside))
        .sum();
    assert_eq!(
        outside, 0,
        "feed lines outside a relay's list (CHAOS_SEED={seed})"
    );
    eprintln!(
        "CHAOS settled: seed={seed} steps={steps} rerouted={rerouted} l3_hops={hops} voice_heard={heard_total} discovery_answers={answers} restarts={restarts} servers_filled={} renewals={renewals} asked_to_reconnect={asked} moved={moved} verified={verified} fetched={fetched_whole} fetches_failed={fetches_failed} fills={fills}",
        net.filled.get()
    );
}

#[tokio::test]
async fn the_network_settles_after_random_faults() {
    let steps = std::env::var("CHAOS_STEPS")
        .ok()
        .and_then(|steps| steps.parse().ok())
        .unwrap_or(40);
    run(chaos(steps)).await;
}

/// The long run, not run by default: `CHAOS_STEPS` faults (400 unless
/// set). `cargo test --release -p moqt-relay --test chaos -- --ignored
/// --nocapture`
#[tokio::test]
#[ignore]
async fn the_network_settles_after_many_random_faults() {
    let steps = std::env::var("CHAOS_STEPS")
        .ok()
        .and_then(|steps| steps.parse().ok())
        .unwrap_or(400);
    run(chaos(steps)).await;
}
