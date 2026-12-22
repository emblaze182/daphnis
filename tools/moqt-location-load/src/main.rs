//! Load test of the location service: one relay's
//! location-update track at device scale, pushed by the relay to two
//! location servers over real QUIC on loopback, each on its own thread and
//! core.
//!
//! The devices are synthetic: the relay's feed is filled directly, without
//! device sessions, so the location service itself is measured at
//! 1,000,000 devices on one machine. What a device session costs the relay
//! is measured elsewhere (`moqt-idle-load`).
//!
//! Phases:
//!
//! 1. The relay's feed is filled with N devices: its memory per device.
//! 2. Location server A starts, the relay connects to it and pushes, and A
//!    catches up from the snapshot, as after a restart: time, CPU and
//!    memory, and the longest the relay's thread was away from a 1 ms timer:
//!    while it connected, over 200 ms of nothing after that, and while it
//!    sent the snapshot. Voice on that thread waits as long. Then B, the
//!    second copy of the region.
//! 3. Devices move, at each rate in turn: a departure and an arrival with a
//!    higher connect count per move. CPU per change on every thread, and the
//!    lag from a probe device's arrival at the relay to its lookup answering
//!    at each location server.
//! 4. Lookups at A: time per lookup, in the table.
//! 5. Lookups at A over the network: an asker on another thread
//!    keeps `--lookup-windows` lookups in flight on one connection, for
//!    `--seconds`: lookups per second, A's CPU per lookup, and the time
//!    from asking to answer.
//! 6. The feed is taken by a core relay as that of a relay below it, which
//!    pushes it on to two location servers of its own: over a first link,
//!    then also over a second, as while the relay below changes links; then
//!    the first link closes, then the second. For each, the core relay's
//!    CPU, and the longest its thread was away from a 1 ms timer.
//! 7. A relay below links to that core relay and passes on the waiting
//!    subscriptions of W devices, each a request of its own, for each W of
//!    `--waiting`; then its link closes. The same figures for both.
//! 8. A location server starts and is filled from A, which the relay goes on
//!    pushing to: first while nothing changes, then another one while
//!    20,000 devices a second move. The time until it has the whole table,
//!    the CPU of both, and the longest A's thread was away from a 1 ms
//!    timer: a lookup at A waits as long.
//! 9. The same for a location server of another region, which follows what
//!    the relay pushes to A. Its end of that connection is 127.0.0.2, so
//!    that a distance can be simulated there (`tc ... netem`).
//! 10. Devices move while 0, 1 and 5 servers of other regions follow A: A's
//!     CPU per change, and the bytes on the loopback interface, where the
//!     relay's push is the same each time.
//!
//! In phases 8 and 9 `--told-moves` devices move a second, for
//! `--told-seconds`: longer than it takes over a simulated distance.
//!
//! Usage: moqt-location-load [--devices N] [--rates R,R,...] [--seconds S]
//!                           [--lookup-windows W,W,...] [--waiting W,W,...]
//!                           [--told-moves N] [--told-seconds S]

use moqt::session::Role;
use moqt::{Message, Parameters};
use moqt_location::{Addresses, Feed, LocationServer};
use moqt_quic::{client_config, implementation_option, server_config, transport, Session};
use moqt_relay::{Limits, Relay};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::Endpoint;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::task::spawn_local;

/// How long the relay waits after it connected, and then again idle, before
/// it pushes: its gaps are read after each. Not counted as catching up.
const QUIET: Duration = Duration::from_millis(200);

/// The connections to location servers are kept alive, as the programs do.
const KEEP_ALIVE: Option<Duration> = Some(Duration::from_secs(5));

type Failure = Box<dyn std::error::Error + Send + Sync>;

/// One thread's figures, kept current by the thread itself.
#[derive(Default)]
struct Gauge {
    cpu_ns: AtomicU64,
    devices: AtomicU64,
    changes: AtomicU64,
    snapshots: AtomicU64,
    older_ignored: AtomicU64,
    /// Subscriptions waiting at a core relay.
    waiting: AtomicU64,
    /// How long a location server took until it was filled; 0 until then.
    filled_us: AtomicU64,
    /// The longest time between two turns of a 1 ms timer on the thread:
    /// now, and while it connected last, and was idle after.
    gap_us: AtomicU64,
    /// That timer's turns so far.
    turns: AtomicU64,
    gap_connecting_us: AtomicU64,
    gap_idle_us: AtomicU64,
}

impl Gauge {
    fn cpu(&self) -> Duration {
        Duration::from_nanos(self.cpu_ns.load(Ordering::Relaxed))
    }
}

/// When each probe device arrived at the relay, and when each location
/// server found it.
#[derive(Default)]
struct Probes {
    sent: Mutex<HashMap<u64, Instant>>,
    found: [Mutex<HashMap<u64, Instant>>; 2],
}

enum RelayCommand {
    Fill(u64),
    /// Connect to a location server and push the track to it.
    Push(SocketAddr),
    /// Link to a core relay as a relay below it, and give it the track
    /// after a while of nothing; its gap is measured from then on.
    Link(SocketAddr, Arc<Gauge>),
    /// Link to a core relay as a relay below without a list, and ask it
    /// for the tracks of this many devices, which wait there.
    Wait(SocketAddr, u64),
    /// Close the oldest link.
    Unlink,
    Moves {
        per_second: u64,
        seconds: u64,
        /// The probes sent during the moves, first and past the last.
        done: std_mpsc::Sender<(u64, u64)>,
    },
}

/// Who tells a location server that starts what it does not hear itself.
#[derive(Clone, Copy)]
enum Told {
    /// The other one of its region.
    Neighbour(SocketAddr),
    /// One of another region.
    Region(SocketAddr),
}

enum ServerCommand {
    /// So many lookups in the table, and the time they took.
    Lookups {
        count: u64,
        done: std_mpsc::Sender<Duration>,
    },
    /// Measure the thread's gaps from now on.
    Gaps,
}

/// Bytes sent on the loopback interface so far.
fn loopback_bytes() -> u64 {
    let devices = std::fs::read_to_string("/proc/net/dev").unwrap_or_default();
    let line = devices
        .lines()
        .find_map(|line| line.trim().strip_prefix("lo:"));
    line.and_then(|line| line.split_whitespace().nth(8)?.parse().ok())
        .unwrap_or(0)
}

fn thread_cpu() -> Duration {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is a valid timespec for the call to fill.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) };
    Duration::new(time.tv_sec as u64, time.tv_nsec as u32)
}

/// The process's resident memory, in bytes.
fn rss() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|value| {
            value
                .trim()
                .trim_end_matches(" kB")
                .trim()
                .parse::<u64>()
                .ok()
        })
        .map_or(0, |kib| kib * 1024)
}

fn device(index: u64) -> Vec<u8> {
    format!("xx/acme/{index:07}").into_bytes()
}

fn probe(index: u64) -> Vec<u8> {
    format!("probe/{index}").into_bytes()
}

fn local_runtime() -> (tokio::runtime::Runtime, tokio::task::LocalSet) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    (runtime, tokio::task::LocalSet::new())
}

/// Keeps the longest time between two turns of a 1 ms timer on this thread.
async fn measure_gaps(gauge: Arc<Gauge>) {
    let mut last = Instant::now();
    loop {
        tokio::time::sleep(Duration::from_millis(1)).await;
        let gap = last.elapsed().as_micros() as u64;
        gauge.gap_us.fetch_max(gap, Ordering::Relaxed);
        gauge.turns.fetch_add(1, Ordering::Relaxed);
        last = Instant::now();
    }
}

/// The relay: a feed of synthetic devices, pushed to each location server
/// it is told to connect to.
fn relay_thread(
    certificate: CertificateDer<'static>,
    gauge: Arc<Gauge>,
    probes: Arc<Probes>,
    mut commands: mpsc::UnboundedReceiver<RelayCommand>,
) {
    let (runtime, local) = local_runtime();
    local.block_on(&runtime, async move {
        let mut roots = RootCertStore::empty();
        roots.add(certificate).expect("root");
        let limits = transport(4, 4, Duration::from_secs(60), KEEP_ALIVE).expect("transport");
        let config = client_config(roots, limits).expect("client config");
        let endpoint = Endpoint::client(([127, 0, 0, 1], 0).into()).expect("endpoint");
        let feed = Feed::new();
        {
            let feed = feed.clone();
            let gauge = gauge.clone();
            spawn_local(async move {
                let mut tick = tokio::time::interval(Duration::from_millis(5));
                loop {
                    tick.tick().await;
                    gauge
                        .cpu_ns
                        .store(thread_cpu().as_nanos() as u64, Ordering::Relaxed);
                    gauge
                        .devices
                        .store(feed.devices() as u64, Ordering::Relaxed);
                }
            });
        }
        spawn_local(measure_gaps(gauge.clone()));
        let mut links = std::collections::VecDeque::new();
        // Each device's connect count and current session number.
        let mut devices: Vec<(u64, u64)> = Vec::new();
        let mut next_session = 1u64;
        let mut next_probe = 0u64;
        while let Some(command) = commands.recv().await {
            match command {
                RelayCommand::Push(address) => {
                    gauge.gap_us.store(0, Ordering::Relaxed);
                    let connection = endpoint
                        .connect_with(config.clone(), address, "localhost")
                        .expect("connect")
                        .await
                        .expect("connected");
                    let options = vec![implementation_option()];
                    let session = Session::start(connection, Role::Client, options)
                        .await
                        .expect("session");
                    for gap in [&gauge.gap_connecting_us, &gauge.gap_idle_us] {
                        tokio::time::sleep(QUIET).await;
                        gap.store(gauge.gap_us.swap(0, Ordering::Relaxed), Ordering::Relaxed);
                    }
                    let feed = feed.clone();
                    spawn_local(async move {
                        let ended = feed.push(&session, "load").await;
                        eprintln!("push to {address} ended: {ended:?}");
                    });
                }
                RelayCommand::Link(address, core) => {
                    let connection = endpoint
                        .connect_with(config.clone(), address, "localhost")
                        .expect("connect")
                        .await
                        .expect("connected");
                    let mut options = vec![implementation_option()];
                    options.extend(moqt_location::relay_options(b"load", next_session));
                    next_session += 1;
                    let session = Session::start(connection, Role::Client, options)
                        .await
                        .expect("session");
                    links.push_back(session.clone());
                    let feed = feed.clone();
                    spawn_local(async move {
                        let request = session
                            .accept_request()
                            .await
                            .expect("the core relay asks for the track")
                            .request()
                            .await
                            .expect("a request")
                            .expect("a request");
                        assert!(matches!(
                            &request.message,
                            Message::Subscribe { name, .. } if name == moqt_location::TRACK_NAME
                        ));
                        tokio::time::sleep(QUIET).await;
                        core.gap_us.store(0, Ordering::Relaxed);
                        // Active as it links up and not again, as the next
                        // link takes over from it.
                        let new = std::cell::Cell::new(true);
                        let active = || {
                            let new = new.replace(false);
                            async move {
                                if !new {
                                    std::future::pending().await
                                }
                            }
                        };
                        feed.serve(request, &session, 1, None, active).await;
                    });
                }
                RelayCommand::Wait(address, count) => {
                    let connection = endpoint
                        .connect_with(config.clone(), address, "localhost")
                        .expect("connect")
                        .await
                        .expect("connected");
                    let mut options = vec![implementation_option()];
                    options.extend(moqt_location::relay_options(b"waits", next_session));
                    next_session += 1;
                    let session = Session::start(connection, Role::Client, options)
                        .await
                        .expect("session");
                    links.push_back(session.clone());
                    for index in 0..count {
                        let session = session.clone();
                        spawn_local(async move {
                            let namespace = moqt_location::device_namespace(&device(index))
                                .expect("a device's name");
                            let waiting = Parameters {
                                rendezvous_timeout: Some(u64::from(u32::MAX)),
                                ..Parameters::default()
                            };
                            let _ = session.subscribe(namespace, b"in".to_vec(), waiting).await;
                        });
                        if index % 250 == 0 {
                            tokio::task::yield_now().await;
                        }
                    }
                }
                RelayCommand::Unlink => {
                    let link: Session = links.pop_front().expect("a link");
                    link.close(moqt::session_error::NO_ERROR, "link over");
                }
                RelayCommand::Fill(count) => {
                    for index in 0..count {
                        feed.arrived(&device(index), 1, next_session);
                        devices.push((1, next_session));
                        next_session += 1;
                        if index % 10_000 == 0 {
                            tokio::task::yield_now().await;
                        }
                    }
                }
                RelayCommand::Moves {
                    per_second,
                    seconds,
                    done,
                } => {
                    let first_probe = next_probe;
                    let start = tokio::time::Instant::now();
                    let mut tick = tokio::time::interval(Duration::from_millis(1));
                    let mut moved = 0u64;
                    let mut cursor = 0usize;
                    let mut last_probe = start;
                    while start.elapsed() < Duration::from_secs(seconds) {
                        tick.tick().await;
                        let due = per_second * start.elapsed().as_micros() as u64 / 1_000_000;
                        while moved < due {
                            let (count, session) = devices[cursor];
                            let name = device(cursor as u64);
                            feed.departed(&name, session);
                            feed.arrived(&name, count + 1, next_session);
                            devices[cursor] = (count + 1, next_session);
                            next_session += 1;
                            cursor = (cursor + 1) % devices.len();
                            moved += 1;
                        }
                        if last_probe.elapsed() >= Duration::from_millis(50) {
                            last_probe = tokio::time::Instant::now();
                            probes
                                .sent
                                .lock()
                                .unwrap()
                                .insert(next_probe, Instant::now());
                            feed.arrived(&probe(next_probe), 1, next_session);
                            next_session += 1;
                            next_probe += 1;
                        }
                    }
                    let _ = done.send((first_probe, next_probe));
                }
            }
        }
    });
}

/// A core relay that pushes what it knows to `servers`.
fn core_thread(
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    servers: Vec<SocketAddr>,
    address: std_mpsc::Sender<SocketAddr>,
    gauge: Arc<Gauge>,
) {
    let (runtime, local) = local_runtime();
    local.block_on(&runtime, async move {
        let limits = || transport(64, 64, Duration::from_secs(60), None).expect("transport");
        let config =
            server_config(vec![certificate.clone()], key, limits()).expect("server config");
        let endpoint = Endpoint::server(config, ([127, 0, 0, 1], 0).into()).expect("endpoint");
        let own = endpoint.local_addr().expect("address");
        address.send(own).expect("main waits");
        // As a core relay of several regions, with one of each kind.
        let reached_at = Addresses {
            internal: vec![own],
            public: vec![own],
        };
        let mut roots = RootCertStore::empty();
        roots.add(certificate).expect("root");
        let config = client_config(roots, limits()).expect("client config");
        let pushing = Endpoint::client(([127, 0, 0, 1], 0).into()).expect("endpoint");
        let relay = Relay::with_locations(Limits::default(), "core");
        relay.push_locations(pushing, config, &servers, "localhost", reached_at);
        spawn_local(measure_gaps(gauge.clone()));
        {
            let relay = relay.clone();
            spawn_local(async move {
                let mut tick = tokio::time::interval(Duration::from_millis(5));
                loop {
                    tick.tick().await;
                    gauge
                        .cpu_ns
                        .store(thread_cpu().as_nanos() as u64, Ordering::Relaxed);
                    let stats = relay.stats();
                    gauge.devices.store(stats.located, Ordering::Relaxed);
                    gauge.waiting.store(stats.waiting, Ordering::Relaxed);
                }
            });
        }
        relay.serve(endpoint).await;
    });
}

/// Waits until a thread has next to nothing more to do: in each of three
/// times 50 ms its 1 ms timer had its turns, and it used under 3 ms of CPU.
fn settled(gauge: &Gauge) {
    let mut quiet = 0;
    while quiet < 3 {
        let (cpu, turns) = (gauge.cpu(), gauge.turns.load(Ordering::Relaxed));
        std::thread::sleep(Duration::from_millis(50));
        let turned = gauge.turns.load(Ordering::Relaxed) - turns >= 20;
        let idle = gauge.cpu() - cpu < Duration::from_millis(3);
        quiet = if turned && idle { quiet + 1 } else { 0 };
    }
}

/// A location server the relay pushes to, with a probe task that waits
/// for each probe device in turn; or one that another tells.
#[allow(clippy::too_many_arguments)]
fn location_thread(
    index: usize,
    told: Option<Told>,
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    address: std_mpsc::Sender<(SocketAddr, SocketAddr)>,
    gauge: Arc<Gauge>,
    probes: Arc<Probes>,
    mut commands: mpsc::UnboundedReceiver<ServerCommand>,
    devices: u64,
) {
    let (runtime, local) = local_runtime();
    local.block_on(&runtime, async move {
        let limits = transport(4, 4, Duration::from_secs(60), None).expect("transport");
        let config = server_config(vec![certificate.clone()], key.clone_key(), limits)
            .expect("server config");
        let trusted = certificate.clone();
        let endpoint = Endpoint::server(config, ([127, 0, 0, 1], 0).into()).expect("endpoint");
        let lookup_config =
            moqt_location::lookup::server_config(vec![certificate], key).expect("lookup config");
        let lookup_endpoint =
            Endpoint::server(lookup_config, ([127, 0, 0, 1], 0).into()).expect("endpoint");
        address
            .send((
                endpoint.local_addr().expect("address"),
                lookup_endpoint.local_addr().expect("address"),
            ))
            .expect("main waits");
        let server = LocationServer::new();
        // Closed at the end, or the other server would send on to nobody.
        let mut asking = None;
        if let Some(told) = told {
            let mut roots = RootCertStore::empty();
            roots.add(trusted).expect("root");
            let limits = transport(4, 4, Duration::from_secs(60), KEEP_ALIVE).expect("transport");
            let config = client_config(roots, limits).expect("client config");
            let from = |last| Endpoint::client(([127, 0, 0, last], 0).into()).expect("endpoint");
            let name = "localhost".to_string();
            let within = moqt_location::FILL_TIME;
            match told {
                Told::Neighbour(at) => {
                    let endpoint = asking.insert(from(1)).clone();
                    spawn_local(server.fill_from(endpoint, config, vec![at], name, within));
                }
                Told::Region(at) => {
                    let regions = vec![vec![at]];
                    let endpoint = asking.insert(from(2)).clone();
                    spawn_local(server.follow_regions(endpoint, config, regions, name, within));
                }
            }
            let (server, gauge, started) = (server.clone(), gauge.clone(), Instant::now());
            spawn_local(async move {
                while server.filling() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                let took = started.elapsed().as_micros() as u64;
                gauge.filled_us.store(took, Ordering::Relaxed);
            });
        }
        {
            let server = server.clone();
            spawn_local(async move { server.serve(endpoint).await });
        }
        {
            let server = server.clone();
            spawn_local(async move {
                server
                    .serve_lookups(lookup_endpoint, moqt_location::lookup::MAX_WAITING)
                    .await
            });
        }
        {
            let server = server.clone();
            let gauge = gauge.clone();
            spawn_local(async move {
                let mut tick = tokio::time::interval(Duration::from_millis(5));
                loop {
                    tick.tick().await;
                    let stats = server.stats();
                    gauge
                        .cpu_ns
                        .store(thread_cpu().as_nanos() as u64, Ordering::Relaxed);
                    gauge.devices.store(stats.devices, Ordering::Relaxed);
                    gauge.changes.store(stats.changes, Ordering::Relaxed);
                    gauge.snapshots.store(stats.snapshots, Ordering::Relaxed);
                    gauge
                        .older_ignored
                        .store(stats.older_ignored, Ordering::Relaxed);
                }
            });
        }
        {
            let server = server.clone();
            spawn_local(async move {
                for number in 0.. {
                    if server
                        .wait_for(&probe(number), Duration::from_secs(3600))
                        .await
                        .is_some()
                    {
                        probes.found[index]
                            .lock()
                            .unwrap()
                            .insert(number, Instant::now());
                    }
                }
            });
        }
        while let Some(command) = commands.recv().await {
            let ServerCommand::Lookups { count, done } = command else {
                spawn_local(measure_gaps(gauge.clone()));
                continue;
            };
            let mut x = 0x9E37_79B9_7F4A_7C15u64;
            let names: Vec<Vec<u8>> = (0..count)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    device(x % devices)
                })
                .collect();
            let start = Instant::now();
            let mut found = 0;
            for name in &names {
                found += usize::from(server.lookup(name).is_some());
            }
            let elapsed = start.elapsed();
            assert_eq!(found as u64, count, "every device is found");
            let _ = done.send(elapsed);
        }
        if let Some(endpoint) = asking {
            endpoint.close(0u32.into(), b"over");
            endpoint.wait_idle().await;
        }
    });
}

fn wait_until(what: &str, limit: Duration, check: impl Fn() -> bool) -> Duration {
    let start = Instant::now();
    while !check() {
        assert!(start.elapsed() < limit, "{what} took longer than {limit:?}");
        std::thread::sleep(Duration::from_millis(1));
    }
    start.elapsed()
}

fn percentile(sorted: &[f64], fraction: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    sorted[((sorted.len() - 1) as f64 * fraction).round() as usize]
}

fn main() -> Result<(), Failure> {
    // As the relay's program does.
    moqt_relay::join_free_blocks_at_once();
    let mut devices = 1_000_000u64;
    let mut rates: Vec<u64> = vec![1_000, 5_000, 20_000, 50_000];
    let mut seconds = 10u64;
    let mut lookup_windows: Vec<usize> = vec![1, 64];
    let mut waiting: Vec<u64> = vec![10_000, 50_000];
    let (mut told_moves, mut told_seconds) = (20_000, 2);
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    for pair in arguments.chunks(2) {
        let value = pair.get(1).ok_or("missing value")?;
        match pair[0].as_str() {
            "--devices" => devices = value.parse()?,
            "--rates" => rates = value.split(',').map(str::parse).collect::<Result<_, _>>()?,
            "--seconds" => seconds = value.parse()?,
            "--lookup-windows" => {
                lookup_windows = value.split(',').map(str::parse).collect::<Result<_, _>>()?
            }
            "--told-moves" => told_moves = value.parse()?,
            "--told-seconds" => told_seconds = value.parse()?,
            "--waiting" => waiting = value.split(',').map(str::parse).collect::<Result<_, _>>()?,
            other => return Err(format!("unknown option {other}").into()),
        }
    }

    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let certificate = CertificateDer::from(generated.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
    let probes = Arc::new(Probes::default());

    let relay_gauge = Arc::new(Gauge::default());
    let (relay_commands, relay_receiver) = mpsc::unbounded_channel();
    {
        let (certificate, gauge, probes) =
            (certificate.clone(), relay_gauge.clone(), probes.clone());
        std::thread::Builder::new()
            .name("relay".into())
            .spawn(move || relay_thread(certificate, gauge, probes, relay_receiver))?;
    }

    // 1. The relay's feed.
    let before = rss();
    let relay_cpu = relay_gauge.cpu();
    relay_commands.send(RelayCommand::Fill(devices))?;
    let filled = wait_until("filling the feed", Duration::from_secs(300), || {
        relay_gauge.devices.load(Ordering::Relaxed) == devices
    });
    std::thread::sleep(Duration::from_millis(20));
    let feed_bytes = rss().saturating_sub(before);
    println!(
        "RESULT phase=feed devices={devices} seconds={:.2} relay_cpu_s={:.2} bytes_per_device={:.0}",
        filled.as_secs_f64(),
        (relay_gauge.cpu() - relay_cpu).as_secs_f64(),
        feed_bytes as f64 / devices as f64
    );

    // 2. Two location servers catch up, one after the other.
    let mut gauges = Vec::new();
    let mut lookup_senders = Vec::new();
    let mut lookup_addresses = Vec::new();
    let mut push_addresses = Vec::new();
    for index in 0..2 {
        let gauge = Arc::new(Gauge::default());
        let (lookups, lookups_receiver) = mpsc::unbounded_channel();
        let before = rss();
        let relay_cpu = relay_gauge.cpu();
        let start = Instant::now();
        let (address_tx, address_rx) = std_mpsc::channel();
        {
            let (certificate, key, gauge, probes) = (
                certificate.clone(),
                key.clone_key(),
                gauge.clone(),
                probes.clone(),
            );
            std::thread::Builder::new()
                .name(format!("location-{index}"))
                .spawn(move || {
                    location_thread(
                        index,
                        None,
                        certificate,
                        key,
                        address_tx,
                        gauge,
                        probes,
                        lookups_receiver,
                        devices,
                    )
                })?;
        }
        let (pushed_at, lookups_at) = address_rx.recv()?;
        lookup_addresses.push(lookups_at);
        push_addresses.push(pushed_at);
        relay_commands.send(RelayCommand::Push(pushed_at))?;
        wait_until("catching up", Duration::from_secs(300), || {
            gauge.devices.load(Ordering::Relaxed) == devices
        });
        let caught_up = start.elapsed().saturating_sub(2 * QUIET);
        std::thread::sleep(Duration::from_millis(20));
        println!(
            "RESULT phase=catch-up server={index} devices={devices} seconds={:.2} server_cpu_s={:.2} relay_cpu_s={:.2} relay_gap_ms={:.1} idle_gap_ms={:.1} connecting_gap_ms={:.1} rss_growth_bytes_per_device={:.0}",
            caught_up.as_secs_f64(),
            gauge.cpu().as_secs_f64(),
            (relay_gauge.cpu() - relay_cpu).as_secs_f64(),
            relay_gauge.gap_us.load(Ordering::Relaxed) as f64 / 1e3,
            relay_gauge.gap_idle_us.load(Ordering::Relaxed) as f64 / 1e3,
            relay_gauge.gap_connecting_us.load(Ordering::Relaxed) as f64 / 1e3,
            rss().saturating_sub(before) as f64 / devices as f64
        );
        gauges.push(gauge);
        lookup_senders.push(lookups);
    }

    // 3. Devices move.
    for per_second in rates {
        let relay_cpu = relay_gauge.cpu();
        let server_cpu: Vec<Duration> = gauges.iter().map(|gauge| gauge.cpu()).collect();
        let changes: Vec<u64> = gauges
            .iter()
            .map(|gauge| gauge.changes.load(Ordering::Relaxed))
            .collect();
        let snapshots: Vec<u64> = gauges
            .iter()
            .map(|gauge| gauge.snapshots.load(Ordering::Relaxed))
            .collect();
        let (done, finished) = std_mpsc::channel();
        relay_commands.send(RelayCommand::Moves {
            per_second,
            seconds,
            done,
        })?;
        let (first_probe, end_probe) = finished.recv()?;
        // Let the location servers finish what is on its way.
        std::thread::sleep(Duration::from_secs(1));
        let moves = per_second * seconds;
        let relay_ns = (relay_gauge.cpu() - relay_cpu).as_nanos() as f64;
        let mut line = format!(
            "RESULT phase=moves per_second={per_second} seconds={seconds} moves={moves} relay_ns_per_move={:.0} relay_core_pct={:.1}",
            relay_ns / moves as f64,
            relay_ns / (seconds as f64 * 1e7)
        );
        for (index, gauge) in gauges.iter().enumerate() {
            let applied = gauge.changes.load(Ordering::Relaxed) - changes[index];
            let resyncs = gauge.snapshots.load(Ordering::Relaxed) - snapshots[index];
            let cpu = (gauge.cpu() - server_cpu[index]).as_nanos() as f64;
            let sent = probes.sent.lock().unwrap();
            let found = probes.found[index].lock().unwrap();
            let mut lags: Vec<f64> = (first_probe..end_probe)
                .filter_map(|number| {
                    let at = found.get(&number)?;
                    Some(at.duration_since(*sent.get(&number)?).as_secs_f64() * 1000.0)
                })
                .collect();
            lags.sort_by(f64::total_cmp);
            line.push_str(&format!(
                " s{index}_ns_per_change={:.0} s{index}_core_pct={:.1} s{index}_changes={applied} s{index}_resyncs={resyncs} s{index}_probes={}/{} s{index}_lag_ms_p50={:.2} s{index}_lag_ms_p99={:.2} s{index}_lag_ms_max={:.2}",
                cpu / applied.max(1) as f64,
                cpu / (seconds as f64 * 1e7),
                lags.len(),
                end_probe - first_probe,
                percentile(&lags, 0.5),
                percentile(&lags, 0.99),
                lags.last().copied().unwrap_or(f64::NAN),
            ));
        }
        println!("{line}");
    }

    // 4. Lookups.
    let count = 1_000_000;
    let (done, elapsed) = std_mpsc::channel();
    lookup_senders[0].send(ServerCommand::Lookups { count, done })?;
    let elapsed = elapsed.recv()?;
    println!(
        "RESULT phase=lookups count={count} ns_per_lookup={:.0}",
        elapsed.as_nanos() as f64 / count as f64
    );

    // 5. Lookups over the network, at location server A.
    for window in lookup_windows {
        let cpu_before = gauges[0].cpu();
        let (answered, latencies) =
            net_lookups(lookup_addresses[0], &certificate, window, devices, seconds)?;
        let cpu = (gauges[0].cpu() - cpu_before).as_secs_f64();
        let mut latencies = latencies;
        latencies.sort_by(f64::total_cmp);
        println!(
            "RESULT phase=net-lookups window={window} seconds={seconds} lookups_per_s={:.0} server_us_per_lookup={:.2} server_core_pct={:.1} p50_us={:.0} p99_us={:.0}",
            answered as f64 / seconds as f64,
            cpu / answered.max(1) as f64 * 1e6,
            cpu / seconds as f64 * 100.0,
            percentile(&latencies, 0.5),
            percentile(&latencies, 0.99),
        );
    }

    // 6. A core relay takes the feed as a relay below's.
    let mut servers = Vec::new();
    let mut server_gauges = Vec::new();
    // Dropped, they would end the location servers' threads.
    let mut no_lookups = Vec::new();
    for index in 0..2 {
        let gauge = Arc::new(Gauge::default());
        let (lookups, lookups_receiver) = mpsc::unbounded_channel();
        let (address_tx, address_rx) = std_mpsc::channel();
        let (certificate, key, probes) = (
            certificate.clone(),
            key.clone_key(),
            Arc::new(Probes::default()),
        );
        server_gauges.push(gauge.clone());
        std::thread::Builder::new()
            .name(format!("above-{index}"))
            .spawn(move || {
                location_thread(
                    index,
                    None,
                    certificate,
                    key,
                    address_tx,
                    gauge,
                    probes,
                    lookups_receiver,
                    devices,
                )
            })?;
        servers.push(address_rx.recv()?.0);
        no_lookups.push(lookups);
    }
    let core = Arc::new(Gauge::default());
    let (address_tx, address_rx) = std_mpsc::channel();
    {
        let (certificate, key, gauge) = (certificate.clone(), key.clone_key(), core.clone());
        std::thread::Builder::new()
            .name("core".into())
            .spawn(move || core_thread(certificate, key, servers, address_tx, gauge))?;
    }
    let core_at = address_rx.recv()?;
    std::thread::sleep(QUIET);
    settled(&core);
    core.gap_us.store(0, Ordering::Relaxed);
    std::thread::sleep(QUIET);
    let idle_gap = core.gap_us.load(Ordering::Relaxed);
    // The relay below itself has a line too.
    let all = relay_gauge.devices.load(Ordering::Relaxed) + 1;
    for (step, links, known) in [
        ("first-link", true, all),
        ("second-link", true, all),
        ("first-lost", false, all),
        ("last-lost", false, 0),
    ] {
        let cpu = core.cpu();
        core.gap_us.store(0, Ordering::Relaxed);
        relay_commands.send(if links {
            RelayCommand::Link(core_at, core.clone())
        } else {
            RelayCommand::Unlink
        })?;
        if links {
            // Connected, and the quiet time before the list is over.
            std::thread::sleep(2 * QUIET);
        }
        settled(&core);
        wait_until(step, Duration::from_secs(60), || {
            core.devices.load(Ordering::Relaxed) == known
        });
        settled(&core);
        let gap = core.gap_us.load(Ordering::Relaxed);
        wait_until("the location servers", Duration::from_secs(60), || {
            server_gauges
                .iter()
                .all(|gauge| gauge.devices.load(Ordering::Relaxed) == known)
        });
        println!(
            "RESULT phase=below step={step} devices={known} core_gap_ms={:.1} idle_gap_ms={:.1} core_cpu_s={:.3}",
            gap as f64 / 1e3,
            idle_gap as f64 / 1e3,
            (core.cpu() - cpu).as_secs_f64(),
        );
    }

    // 7. Waiting subscriptions of devices below.
    for count in waiting {
        for (step, command, known) in [
            ("wait", RelayCommand::Wait(core_at, count), count),
            ("wait-lost", RelayCommand::Unlink, 0),
        ] {
            let cpu = core.cpu();
            core.gap_us.store(0, Ordering::Relaxed);
            relay_commands.send(command)?;
            wait_until(step, Duration::from_secs(60), || {
                core.waiting.load(Ordering::Relaxed) == known
            });
            settled(&core);
            println!(
                "RESULT phase=waiting step={step}-{count} core_gap_ms={:.1} idle_gap_ms={:.1} core_cpu_s={:.3}",
                core.gap_us.load(Ordering::Relaxed) as f64 / 1e3,
                idle_gap as f64 / 1e3,
                (core.cpu() - cpu).as_secs_f64(),
            );
        }
    }

    // 8. and 9. A new location server is told by A.
    lookup_senders[0].send(ServerCommand::Gaps)?;
    let start = |told: Told| -> Result<_, Failure> {
        let gauge = Arc::new(Gauge::default());
        // It ends when its commands do.
        let (commands, receiver) = mpsc::unbounded_channel();
        let (address_tx, address_rx) = std_mpsc::channel();
        let (certificate, key, its) = (certificate.clone(), key.clone_key(), gauge.clone());
        let probes = Arc::new(Probes::default());
        std::thread::Builder::new()
            .name("told".into())
            .spawn(move || {
                location_thread(
                    0,
                    Some(told),
                    certificate,
                    key,
                    address_tx,
                    its,
                    probes,
                    receiver,
                    devices,
                )
            })?;
        address_rx.recv()?;
        Ok((gauge, commands))
    };
    let moving = |per_second, seconds| -> Result<_, Failure> {
        let (moved, done) = std_mpsc::channel();
        relay_commands.send(RelayCommand::Moves {
            per_second,
            seconds,
            done: moved,
        })?;
        Ok(done)
    };
    let a = &gauges[0];
    let told_by = push_addresses[0];
    for (phase, told, step, per_second) in [
        ("fill", Told::Neighbour(told_by), "still", 0),
        ("fill", Told::Neighbour(told_by), "moving", told_moves),
        ("region", Told::Region(told_by), "still", 0),
        ("region", Told::Region(told_by), "moving", told_moves),
    ] {
        settled(a);
        let mut done = None;
        if per_second > 0 {
            done = Some(moving(per_second, told_seconds)?);
            std::thread::sleep(QUIET);
        }
        let (before, cpu) = (rss(), a.cpu());
        a.gap_us.store(0, Ordering::Relaxed);
        let (new, _commands) = start(told)?;
        wait_until(phase, moqt_location::FILL_TIME, || {
            new.filled_us.load(Ordering::Relaxed) > 0
        });
        std::thread::sleep(Duration::from_millis(20));
        let gap = a.gap_us.load(Ordering::Relaxed);
        let a_cpu = a.cpu() - cpu;
        let grown = rss().saturating_sub(before);
        let new_cpu = new.cpu();
        if let Some(done) = done {
            done.recv()?;
        }
        wait_until("the same devices", Duration::from_secs(10), || {
            new.devices.load(Ordering::Relaxed) == a.devices.load(Ordering::Relaxed)
        });
        println!(
            "RESULT phase={phase} step={step} devices={} seconds={:.3} a_cpu_s={:.3} a_gap_ms={:.1} new_cpu_s={:.3} rss_growth_bytes_per_device={:.0}",
            new.devices.load(Ordering::Relaxed),
            new.filled_us.load(Ordering::Relaxed) as f64 / 1e6,
            a_cpu.as_secs_f64(),
            gap as f64 / 1e3,
            new_cpu.as_secs_f64(),
            grown as f64 / devices as f64,
        );
    }

    // 10. Servers of other regions follow A while devices move.
    for followers in [0, 1, 5] {
        let mut told = Vec::new();
        for _ in 0..followers {
            let new = start(Told::Region(told_by))?;
            wait_until("a follower", Duration::from_secs(80), || {
                new.0.filled_us.load(Ordering::Relaxed) > 0
            });
            told.push(new);
        }
        settled(a);
        let (cpu, changes, bytes) = (a.cpu(), a.changes.load(Ordering::Relaxed), loopback_bytes());
        moving(2_000, 2)?.recv()?;
        std::thread::sleep(QUIET);
        settled(a);
        let changes = (a.changes.load(Ordering::Relaxed) - changes) as f64;
        println!(
            "RESULT phase=followers count={followers} changes={changes} a_ns_per_change={:.0} loopback_bytes_per_change={:.0}",
            (a.cpu() - cpu).as_nanos() as f64 / changes,
            (loopback_bytes() - bytes) as f64 / changes,
        );
    }
    Ok(())
}

/// Keeps `window` lookups of random devices in flight at a location server
/// for `seconds`, on one connection, from a thread of its own. Returns the
/// lookups answered and each one's time from asking to answer, in µs.
fn net_lookups(
    address: SocketAddr,
    certificate: &CertificateDer<'static>,
    window: usize,
    devices: u64,
    seconds: u64,
) -> Result<(u64, Vec<f64>), Failure> {
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone())?;
    let config = moqt_location::lookup::client_config(roots)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let endpoint = Endpoint::client(([127, 0, 0, 1], 0).into())?;
        let asker =
            moqt_location::lookup::LookupClient::new(endpoint, config, vec![address], "localhost");
        // Connect, and check one answer.
        let first = asker.lookup(&device(0), Duration::ZERO).await;
        if !matches!(first, Ok(moqt_location::lookup::Answer::Found { .. })) {
            return Err(format!("first lookup: {first:?}").into());
        }
        let stop = Instant::now() + Duration::from_secs(seconds);
        let tasks: Vec<_> = (0..window)
            .map(|task| {
                let asker = asker.clone();
                tokio::spawn(async move {
                    let mut x = 0x9E37_79B9_7F4A_7C15u64 ^ task as u64;
                    let mut latencies = Vec::new();
                    while Instant::now() < stop {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        let asked = Instant::now();
                        let answer = asker.lookup(&device(x % devices), Duration::ZERO).await;
                        if !matches!(answer, Ok(moqt_location::lookup::Answer::Found { .. })) {
                            return Err(format!("lookup: {answer:?}"));
                        }
                        latencies.push(asked.elapsed().as_secs_f64() * 1e6);
                    }
                    Ok(latencies)
                })
            })
            .collect();
        let mut all = Vec::new();
        for task in tasks {
            all.extend(task.await??);
        }
        Ok((all.len() as u64, all))
    })
}
