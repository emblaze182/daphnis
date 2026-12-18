//! Load test of the MoQT relay (`crates/moqt-relay`), over real QUIC on
//! loopback.
//!
//! Devices each announce a namespace and publish one voice track: one
//! datagram of `--payload` bytes every 20 ms, with the devices spread over
//! the 20 ms so the load is smooth. Subscribers each subscribe to every
//! device's track, as a telesto core would. The relay runs on one thread
//! of its own, and its CPU time is read from that thread, so the figure is
//! what the relay costs: QUIC, the wire format and its own tables.
//!
//! Usage: moqt-relay-load [--devices N] [--subscribers N] [--seconds S]
//!                        [--payload BYTES] [--buffer BYTES]
//!                        [--ack-every N] [--device-threads N]
//!                        [--relays N] [--shared-port 1] [--pin 1]
//!                        [--below 1]
//!                        [--key-exchange p256|hybrid-or-p256|hybrid]
//!
//! `--relays N` runs N relays, each on a thread and core of its own, on the
//! same port at 127.0.0.1, 127.0.0.2 and so on, sharing nothing. Devices
//! take them in turn, and every subscriber holds a session to each relay,
//! as telesto would. `relay_cpu` is then the sum over all relays, and
//! `relay_cpu_max` the busiest one.
//!
//! `--shared-port 1` puts the N relays on one address and port instead,
//! 127.0.0.1, each core's socket in one `SO_REUSEPORT` group, packets
//! delivered by the core named in their connection ID
//! (`moqt_quic::shared_port`). A device or the subscriber reaches relay `i`
//! by naming core `i` in its first connection ID, so the load is spread as
//! with addresses.
//!
//! `--pin 1` pins each relay's thread to a CPU as `moqt-relay --cores N`
//! places its cores (`moqt_relay::cores::cpus_for`): one CPU each, the first
//! left to the kernel when there are more CPUs than relays. Without it the
//! kernel places the threads.
//!
//! `--below 1` runs two relays in tiers: the second linked below
//! the first with `Relay::connect_upstream`. Devices connect to the lower
//! one, the subscribers to the upper one only, so every datagram passes
//! both. `relay_cpu` is then the sum of the two, and `relay_cpus` gives
//! each, the upper first.
//!
//! `--device-threads N` spreads the devices over N threads, each with its
//! own socket, so the load side can outrun the relay's one core. The CPU
//! of the device threads and of the subscriber thread is reported too
//! (`devices_cpu`, `subscribers_cpu`, in cores), to show which side limits.
//!
//! `--key-exchange` is what the devices offer: P-256 alone, as the device
//! does today (the default), the post-quantum hybrid first, as it will,
//! or the hybrid alone. The subscribers, our own servers, offer the hybrid
//! first.
//!
//! `--ack-every N` makes every side ask its peer to acknowledge once per N
//! packets or 200 ms, with the QUIC acknowledgement frequency extension.
//! Zero, the default, leaves QUIC's usual every second packet.
//!
//! Over a network (measured on servers): `--part relay-host
//! --control ADDRESS --relay-ips IP,IP,...` waits on a TCP control port on
//! the relay's server; `--part load --control ADDRESS` on another server
//! runs the devices and the subscriber against it. For each run the load
//! side asks the relay host to start `--relays N` relays, on one address
//! each from `--relay-ips` or, with `--shared-port 1`, all on the first;
//! the relay host starts them in a process of its own (`--part relay-run`),
//! reports their addresses and certificate, gives their CPU time and
//! figures when asked, and ends the process after the run. The RESULT
//! line is the same.
//!
//! Prints one RESULT line. `valid=false` means the load side, not the
//! relay, limited the run: the devices sent fewer datagrams than asked.

use moqt::session::Role;
use moqt::{Message, Namespace, ObjectContent, ObjectDatagram, Parameters};
use moqt_quic::shared_port::{self, CoreCids};
use moqt_quic::{client_config, device_client_config, server_config, transport, Session};
use moqt_relay::{Limits, Relay, Stats};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::{ClientConfig, Endpoint, EndpointConfig, TokioRuntime};
use socket2::{Domain, Socket, Type};
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type Failure = Box<dyn std::error::Error + Send + Sync>;

const PACKET_INTERVAL: Duration = Duration::from_millis(20);
const WARMUP: Duration = Duration::from_secs(1);
const DEVICE_ALIAS: u64 = 1;

#[derive(Clone, Copy)]
struct Options {
    devices: usize,
    subscribers: usize,
    seconds: u64,
    payload: usize,
    /// UDP buffer size on every socket, in bytes. Zero keeps the default.
    buffer: usize,
    /// Packets per acknowledgement asked of every peer. Zero asks nothing.
    ack_every: u32,
    /// Threads the devices are spread over, each with its own socket.
    device_threads: usize,
    /// Relays, each on a thread of its own and its own address.
    relays: usize,
    /// Two relays in tiers: devices below, subscribers above.
    below: bool,
    /// The relays on one address and port, by connection ID.
    shared_port: bool,
    /// Each relay pinned to a CPU as the relay program places its cores.
    pin: bool,
    /// The address the load side's sockets are bound to.
    client_ip: IpAddr,
    /// What the devices offer for the key exchange.
    key_exchange: moqt_quic::KeyExchange,
}

/// Which part of the test this process runs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    /// Everything in one process, on loopback.
    Whole,
    /// A relay server's control port: starts and ends relay runs.
    RelayHost,
    /// One run's relays, started by the relay host.
    RelayRun,
    /// The devices and the subscriber, against a relay host.
    Load,
}

/// What the threads share.
struct Shared {
    epoch: Instant,
    /// Devices are announced: subscribers may subscribe.
    announced: AtomicU64,
    /// Subscribers that hold all their subscriptions.
    subscribed: AtomicU64,
    go: AtomicBool,
    measuring: AtomicBool,
    stop: AtomicBool,
    /// Datagrams the devices sent while measuring.
    sent: AtomicU64,
    /// Datagrams the devices could not hand to QUIC while measuring.
    send_failed: AtomicU64,
    /// Each relay thread's CPU time and figures, refreshed every few ms.
    relay: Vec<Mutex<(Duration, Stats)>>,
    /// CPU time of each device thread and of the subscriber thread, in
    /// nanoseconds, refreshed every few ms as the relay's is.
    devices_cpu: Vec<AtomicU64>,
    subscribers_cpu: AtomicU64,
}

/// A load thread whose CPU time is kept.
#[derive(Clone, Copy)]
enum LoadThread {
    Devices(usize),
    Subscribers,
}

/// Keeps this thread's CPU time in its slot. Runs as a task on the thread
/// it measures, until the run stops.
async fn sample_thread(shared: Arc<Shared>, thread: LoadThread) {
    let mut tick = tokio::time::interval(Duration::from_millis(5));
    while !shared.stop.load(Ordering::Relaxed) {
        tick.tick().await;
        let slot = match thread {
            LoadThread::Devices(index) => &shared.devices_cpu[index],
            LoadThread::Subscribers => &shared.subscribers_cpu,
        };
        slot.store(thread_cpu().as_nanos() as u64, Ordering::Relaxed);
    }
}

/// CPU time of all load threads so far: the devices', and the subscribers'.
fn load_cpu(shared: &Shared) -> (u64, u64) {
    let devices = shared
        .devices_cpu
        .iter()
        .map(|slot| slot.load(Ordering::Relaxed))
        .sum();
    (devices, shared.subscribers_cpu.load(Ordering::Relaxed))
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

/// A loopback UDP socket with the given buffers. Going above the system
/// limit needs the NET_ADMIN capability, which the build container has.
fn socket(ip: IpAddr, buffer: usize) -> std::io::Result<UdpSocket> {
    socket_at((ip, 0).into(), buffer)
}

/// A UDP socket bound to `address`, with the given buffers.
fn socket_at(address: SocketAddr, buffer: usize) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    socket.bind(&address.into())?;
    let socket: UdpSocket = socket.into();
    set_buffers(&socket, buffer)?;
    Ok(socket)
}

/// A load thread's client endpoint.
fn client_endpoint(options: Options) -> std::io::Result<Endpoint> {
    Endpoint::new(
        EndpointConfig::default(),
        None,
        socket(options.client_ip, options.buffer)?,
        Arc::new(TokioRuntime),
    )
}

/// Sets a socket's buffers; zero keeps the default.
fn set_buffers(socket: &UdpSocket, buffer: usize) -> std::io::Result<()> {
    if buffer > 0 {
        for option in BUFFERS {
            let value = buffer as libc::c_int;
            // SAFETY: the pointer and length describe `value`, which
            // outlives the call.
            let result = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    option,
                    (&value as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if result != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

/// Small limits on every connection: the relay raises its own for the
/// subscribers as they subscribe, and a device is asked for one track.
fn limits(options: Options) -> Result<quinn::TransportConfig, Failure> {
    let mut config = transport(16, 16, Duration::from_secs(30), None)?;
    if options.ack_every > 0 {
        let mut acks = quinn::AckFrequencyConfig::default();
        acks.ack_eliciting_threshold(options.ack_every.into())
            .max_ack_delay(Some(Duration::from_millis(200)));
        config.ack_frequency_config(Some(acks));
    }
    Ok(config)
}

fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

fn device_namespace(number: usize) -> Namespace {
    Namespace::new(["rs", "load", &format!("dev{number}")])
}

/// A session to the relay at `relay` with `config`; with a shared port,
/// to its core `core`.
async fn connect(
    options: Options,
    endpoint: &Endpoint,
    relay: SocketAddr,
    core: usize,
    mut config: ClientConfig,
) -> Result<Session, Failure> {
    if options.shared_port {
        shared_port::to_core(&mut config, core);
    }
    let connection = endpoint.connect_with(config, relay, "localhost")?.await?;
    Ok(Session::start(connection, Role::Client, vec![]).await?)
}

async fn flag(flag: &AtomicBool) {
    while !flag.load(Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// One device: announces, accepts the relay's subscription, sends voice.
async fn device(
    number: usize,
    options: Options,
    shared: Arc<Shared>,
    session: Session,
) -> Result<(), Failure> {
    let _announcement = session
        .publish_namespace(device_namespace(number), Parameters::default())
        .await?;
    shared.announced.fetch_add(1, Ordering::Relaxed);
    let request = session.accept_request().await?.request().await?;
    let request = request.ok_or("no SUBSCRIBE from the relay")?;
    let accepted = Message::SubscribeOk {
        track_alias: DEVICE_ALIAS,
        parameters: Parameters::default(),
        properties: vec![],
    };
    let _subscription = request.accept(accepted).await?;

    flag(&shared.go).await;
    // Spread the devices over the packet interval.
    let phase = PACKET_INTERVAL.mul_f64(number as f64 / options.devices as f64);
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + phase, PACKET_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut payload = vec![0x55u8; options.payload.max(8)];
    let mut group = 0;
    while !shared.stop.load(Ordering::Relaxed) {
        tick.tick().await;
        let now = shared.epoch.elapsed().as_nanos() as u64;
        payload[..8].copy_from_slice(&now.to_be_bytes());
        let sent = session.send_object(&ObjectDatagram {
            track_alias: DEVICE_ALIAS,
            group,
            object: 0,
            priority: None,
            properties: None,
            end_of_group: false,
            content: ObjectContent::Payload(&payload),
        });
        group += 1;
        if shared.measuring.load(Ordering::Relaxed) {
            let counter = if sent.is_ok() {
                &shared.sent
            } else {
                &shared.send_failed
            };
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }
    Ok(())
}

/// One subscriber session to one relay: subscribes to every device on that
/// relay, then counts what arrives and how long it took. Returns the
/// latencies in microseconds.
async fn subscriber(
    options: Options,
    shared: Arc<Shared>,
    session: Session,
    relay: usize,
) -> Result<Vec<u32>, Failure> {
    let mut subscriptions = Vec::with_capacity(options.devices);
    // In tiers, every device is below, and its announcement may reach the
    // upper relay after the subscription does: the subscription waits.
    let (step, parameters) = if options.below {
        let waiting = Parameters {
            rendezvous_timeout: Some(30_000),
            ..Parameters::default()
        };
        (1, waiting)
    } else {
        (options.relays, Parameters::default())
    };
    for number in (relay..options.devices).step_by(step) {
        let subscription = session
            .subscribe(
                device_namespace(number),
                b"audio".to_vec(),
                parameters.clone(),
            )
            .await?;
        subscriptions.push(subscription);
    }
    shared.subscribed.fetch_add(1, Ordering::Relaxed);
    let mut latencies = Vec::new();
    while !shared.stop.load(Ordering::Relaxed) {
        let read = tokio::time::timeout(Duration::from_millis(100), session.read_datagram());
        let Ok(datagram) = read.await else { continue };
        let datagram = datagram?;
        if !shared.measuring.load(Ordering::Relaxed) {
            continue;
        }
        let object = ObjectDatagram::decode(&datagram)?;
        if let ObjectContent::Payload(payload) = object.content {
            let mut sent = [0u8; 8];
            sent.copy_from_slice(&payload[..8]);
            let now = shared.epoch.elapsed().as_nanos() as u64;
            let micros = now.saturating_sub(u64::from_be_bytes(sent)) / 1000;
            latencies.push(micros.min(u64::from(u32::MAX)) as u32);
        }
    }
    Ok(latencies)
}

fn main() -> Result<(), Failure> {
    let mut options = Options {
        devices: 100,
        subscribers: 1,
        seconds: 5,
        payload: 120,
        buffer: 8 * 1024 * 1024,
        ack_every: 0,
        device_threads: 1,
        relays: 1,
        below: false,
        shared_port: false,
        pin: false,
        client_ip: [127, 0, 0, 1].into(),
        key_exchange: moqt_quic::KeyExchange::P256,
    };
    let mut part = Part::Whole;
    let mut control: Option<SocketAddr> = None;
    let mut relay_ips: Vec<IpAddr> = Vec::new();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    for pair in arguments.chunks(2) {
        let value = pair.get(1).ok_or("missing value")?;
        match pair[0].as_str() {
            "--devices" => options.devices = value.parse()?,
            "--subscribers" => options.subscribers = value.parse()?,
            "--seconds" => options.seconds = value.parse()?,
            "--payload" => options.payload = value.parse()?,
            "--buffer" => options.buffer = value.parse()?,
            "--ack-every" => options.ack_every = value.parse()?,
            "--device-threads" => options.device_threads = value.parse::<usize>()?.max(1),
            "--relays" => options.relays = value.parse::<usize>()?.clamp(1, 200),
            "--below" => options.below = value.parse::<u8>()? != 0,
            "--key-exchange" => options.key_exchange = value.parse()?,
            "--shared-port" => options.shared_port = value.parse::<u8>()? != 0,
            "--pin" => options.pin = value.parse::<u8>()? != 0,
            "--part" => {
                part = match value.as_str() {
                    "whole" => Part::Whole,
                    "relay-host" => Part::RelayHost,
                    "relay-run" => Part::RelayRun,
                    "load" => Part::Load,
                    other => return Err(format!("unknown part {other}").into()),
                }
            }
            "--control" => control = Some(value.parse()?),
            "--relay-ips" => {
                relay_ips = value.split(',').map(str::parse).collect::<Result<_, _>>()?
            }
            other => return Err(format!("unknown option {other}").into()),
        }
    }

    if options.below {
        if options.shared_port {
            return Err("--below and --shared-port do not go together".into());
        }
        options.relays = 2;
    }
    match part {
        Part::RelayHost => {
            let control = control.ok_or("--part relay-host needs --control")?;
            if relay_ips.is_empty() {
                return Err("--part relay-host needs --relay-ips".into());
            }
            return relay_host(control, &relay_ips);
        }
        Part::RelayRun => return relay_run(options, &relay_ips),
        Part::Whole | Part::Load => {}
    }
    let shared = new_shared(options);
    let (relays, certificate, mut relay_side) = if part == Part::Load {
        if options.below {
            return Err("--below runs in one process only".into());
        }
        let control = control.ok_or("--part load needs --control")?;
        options.client_ip = IpAddr::from([0, 0, 0, 0]);
        let remote = RemoteRelays::start(control, options)?;
        (
            remote.addresses.clone(),
            remote.certificate.clone(),
            RelaySide::Remote(remote),
        )
    } else {
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
        let certificate = CertificateDer::from(generated.cert.der().to_vec());
        let key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
        let ips: Vec<IpAddr> = (0..options.relays)
            .map(|index| IpAddr::from([127, 0, 0, 1 + index as u8]))
            .collect();
        let relays = start_relays(options, &ips, &certificate, &key, &shared)?;
        (relays, certificate, RelaySide::Local(shared.clone()))
    };
    run_load(options, shared, relays, certificate, &mut relay_side)
}

/// A fresh set of counters for one run.
fn new_shared(options: Options) -> Arc<Shared> {
    Arc::new(Shared {
        epoch: Instant::now(),
        announced: AtomicU64::new(0),
        subscribed: AtomicU64::new(0),
        go: AtomicBool::new(false),
        measuring: AtomicBool::new(false),
        stop: AtomicBool::new(false),
        sent: AtomicU64::new(0),
        send_failed: AtomicU64::new(0),
        relay: (0..options.relays)
            .map(|_| Mutex::new((Duration::ZERO, Stats::default())))
            .collect(),
        devices_cpu: (0..options.device_threads)
            .map(|_| AtomicU64::new(0))
            .collect(),
        subscribers_cpu: AtomicU64::new(0),
    })
}

/// Starts the relays, each alone on its thread: relay `i` on `ips[i]`, all
/// on the port the first one got, or with a shared port all on `ips[0]`'s
/// one port. Returns their addresses.
fn start_relays(
    options: Options,
    ips: &[IpAddr],
    certificate: &CertificateDer<'static>,
    key: &PrivateKeyDer<'static>,
    shared: &Arc<Shared>,
) -> Result<Vec<SocketAddr>, Failure> {
    let wanted = if options.shared_port {
        1
    } else {
        options.relays
    };
    if ips.len() < wanted {
        return Err(format!("{} relays need {wanted} addresses", options.relays).into());
    }
    // With a shared port, every relay's socket is bound here, in order.
    let mut relays: Vec<SocketAddr> = Vec::with_capacity(options.relays);
    let mut shared_sockets: Vec<Option<UdpSocket>> = if options.shared_port {
        shared_port::bind((ips[0], 0).into(), options.relays)?
            .into_iter()
            .map(Some)
            .collect()
    } else {
        Vec::new()
    };
    let cpus = if options.pin {
        moqt_relay::cores::cpus_for(options.relays)
    } else {
        Vec::new()
    };
    for index in 0..options.relays {
        let shared_socket = shared_sockets.get_mut(index).and_then(Option::take);
        let cpu = cpus.get(index).copied();
        let port = relays.first().map_or(0, SocketAddr::port);
        let address: SocketAddr = (ips[index.min(ips.len() - 1)], port).into();
        let (address_tx, address_rx) = std::sync::mpsc::channel();
        let relay_shared = shared.clone();
        let relay_certificate = certificate.clone();
        let relay_certificate_up = certificate.clone();
        let key = key.clone_key();
        let name = format!("relay-{index}");
        // In tiers, the second relay links up to the first.
        let above = (options.below && index == 1).then(|| relays[0]);
        std::thread::Builder::new()
            .name(name)
            .spawn(move || -> Result<(), Failure> {
                if let Some(cpu) = cpu {
                    moqt_relay::cores::pin_to(cpu)?;
                }
                let config = server_config(vec![relay_certificate], key, limits(options)?)?;
                let runtime = runtime()?;
                tokio::task::LocalSet::new().block_on(&runtime, async move {
                    let mut endpoint_config = EndpointConfig::default();
                    // A shared port's sockets take its runtime, as the relay's do.
                    let (socket, sockets): (UdpSocket, Arc<dyn quinn::Runtime>) =
                        match shared_socket {
                            Some(socket) => {
                                set_buffers(&socket, options.buffer)?;
                                let cores = options.relays;
                                endpoint_config
                                    .cid_generator(move || Box::new(CoreCids::new(index, cores)));
                                (socket, Arc::new(shared_port::Runtime))
                            }
                            None => (socket_at(address, options.buffer)?, Arc::new(TokioRuntime)),
                        };
                    let endpoint = Endpoint::new(endpoint_config, Some(config), socket, sockets)?;
                    // Named, the lower one is a relay below to the upper, as
                    // in a network.
                    let relay = if options.below {
                        let name = if above.is_some() { "lower" } else { "upper" };
                        Relay::with_locations(Limits::default(), name)
                    } else {
                        Relay::new()
                    };
                    if let Some(above) = above {
                        let mut roots = RootCertStore::empty();
                        roots.add(relay_certificate_up.clone())?;
                        let config = client_config(roots, limits(options)?)?;
                        let link = Endpoint::new(
                            EndpointConfig::default(),
                            None,
                            socket_at((address.ip(), 0).into(), options.buffer)?,
                            Arc::new(TokioRuntime),
                        )?;
                        let linking = relay.clone();
                        tokio::task::spawn_local(async move {
                            let _ = linking
                                .connect_upstream(&link, config, above, "localhost")
                                .await;
                        });
                        while !relay.upstream_connected() {
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                    }
                    address_tx.send(endpoint.local_addr()?)?;
                    let sampled = relay.clone();
                    tokio::task::spawn_local(async move {
                        let mut tick = tokio::time::interval(Duration::from_millis(5));
                        loop {
                            tick.tick().await;
                            let sample = (thread_cpu(), sampled.stats());
                            *relay_shared.relay[index].lock().expect("no panic holds it") = sample;
                        }
                    });
                    relay.serve(endpoint).await;
                    Ok(())
                })
            })?;
        relays.push(address_rx.recv()?);
    }
    Ok(relays)
}

/// Where the relays' CPU time and figures come from.
enum RelaySide {
    Local(Arc<Shared>),
    Remote(RemoteRelays),
}

impl RelaySide {
    fn sample(&mut self) -> Result<Vec<(Duration, Stats)>, Failure> {
        match self {
            RelaySide::Local(shared) => Ok(shared
                .relay
                .iter()
                .map(|slot| *slot.lock().expect("no panic holds it"))
                .collect()),
            RelaySide::Remote(remote) => remote.sample(),
        }
    }
}

/// The devices and the subscriber against `relays`; prints the RESULT.
fn run_load(
    options: Options,
    shared: Arc<Shared>,
    relays: Vec<SocketAddr>,
    certificate: CertificateDer<'static>,
    relay_side: &mut RelaySide,
) -> Result<(), Failure> {
    // The devices, spread over their threads, each with its own socket.
    let mut device_threads = Vec::with_capacity(options.device_threads);
    for thread in 0..options.device_threads {
        let device_shared = shared.clone();
        let device_certificate = certificate.clone();
        let relays = relays.clone();
        let name = format!("devices-{thread}");
        device_threads.push(std::thread::Builder::new().name(name).spawn(
            move || -> Result<(), Failure> {
                runtime()?.block_on(async move {
                    let endpoint = client_endpoint(options)?;
                    let mut roots = RootCertStore::empty();
                    roots.add(device_certificate)?;
                    tokio::spawn(sample_thread(
                        device_shared.clone(),
                        LoadThread::Devices(thread),
                    ));
                    let mut tasks = Vec::new();
                    for number in (thread..options.devices).step_by(options.device_threads) {
                        let index = if options.below {
                            1
                        } else {
                            number % options.relays
                        };
                        // A configuration, and so a ticket store, of its own,
                        // as each device has: shared, it would resume every
                        // connection after the first.
                        let config = device_client_config(
                            roots.clone(),
                            limits(options)?,
                            None,
                            options.key_exchange,
                        )?;
                        let session =
                            connect(options, &endpoint, relays[index], index, config).await?;
                        tasks.push(tokio::spawn(device(
                            number,
                            options,
                            device_shared.clone(),
                            session,
                        )));
                    }
                    for task in tasks {
                        task.await??;
                    }
                    Ok(())
                })
            },
        )?);
    }
    let join_devices = |threads: Vec<std::thread::JoinHandle<Result<(), Failure>>>| {
        threads
            .into_iter()
            .try_for_each(|thread| thread.join().expect("device thread"))
    };

    // The subscribers, on another thread and socket.
    let subscriber_shared = shared.clone();
    let subscribers = std::thread::spawn(move || -> Result<Vec<u32>, Failure> {
        runtime()?.block_on(async move {
            while subscriber_shared.announced.load(Ordering::Relaxed) < options.devices as u64 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let endpoint = client_endpoint(options)?;
            let mut roots = RootCertStore::empty();
            roots.add(certificate)?;
            tokio::spawn(sample_thread(
                subscriber_shared.clone(),
                LoadThread::Subscribers,
            ));
            let mut tasks = Vec::with_capacity(options.subscribers);
            let above = if options.below { 1 } else { relays.len() };
            for _ in 0..options.subscribers {
                for (index, relay) in relays.iter().take(above).enumerate() {
                    let config = client_config(roots.clone(), limits(options)?)?;
                    let session = connect(options, &endpoint, *relay, index, config).await?;
                    tasks.push(tokio::spawn(subscriber(
                        options,
                        subscriber_shared.clone(),
                        session,
                        index,
                    )));
                }
            }
            let mut latencies = Vec::new();
            for task in tasks {
                latencies.extend(task.await??);
            }
            Ok(latencies)
        })
    });

    let setup_started = Instant::now();
    let subscriber_sessions = if options.below { 1 } else { options.relays };
    while shared.subscribed.load(Ordering::Relaxed)
        < (options.subscribers * subscriber_sessions) as u64
    {
        if device_threads.iter().any(|thread| thread.is_finished()) || subscribers.is_finished() {
            shared.stop.store(true, Ordering::Relaxed);
            join_devices(device_threads)?;
            subscribers.join().expect("subscriber thread")?;
            return Err("setup ended early".into());
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let setup_seconds = setup_started.elapsed().as_secs_f64();

    shared.go.store(true, Ordering::Relaxed);
    std::thread::sleep(WARMUP);
    let before = relay_side.sample()?;
    let load_before = load_cpu(&shared);
    let started = Instant::now();
    shared.measuring.store(true, Ordering::Relaxed);
    std::thread::sleep(Duration::from_secs(options.seconds));
    shared.measuring.store(false, Ordering::Relaxed);
    let elapsed = started.elapsed().as_secs_f64();
    let after = relay_side.sample()?;
    let load_after = load_cpu(&shared);
    shared.stop.store(true, Ordering::Relaxed);
    join_devices(device_threads)?;
    let mut latencies = subscribers.join().expect("subscriber thread")?;

    let per_relay: Vec<(f64, Stats, Stats)> = before
        .iter()
        .zip(&after)
        .map(|((cpu_before, before), (cpu_after, after))| {
            ((*cpu_after - *cpu_before).as_secs_f64(), *before, *after)
        })
        .collect();
    let cpu: f64 = per_relay.iter().map(|relay| relay.0).sum();
    let cpu_max = per_relay.iter().map(|relay| relay.0).fold(0.0, f64::max);
    let total = |field: fn(&Stats) -> u64| -> u64 {
        per_relay
            .iter()
            .map(|(_, before, after)| field(after) - field(before))
            .sum()
    };
    let datagrams_in = total(|stats| stats.datagrams_in);
    let datagrams_out = total(|stats| stats.datagrams_out);
    let dropped = total(|stats| stats.datagrams_dropped);
    let sent = shared.sent.load(Ordering::Relaxed);
    let send_failed = shared.send_failed.load(Ordering::Relaxed);
    let wanted = options.devices as f64 * elapsed / PACKET_INTERVAL.as_secs_f64();
    let expected = sent * options.subscribers as u64;
    latencies.sort_unstable();
    let percentile = |wanted: f64| match latencies.len() {
        0 => 0.0,
        count => f64::from(latencies[((count - 1) as f64 * wanted) as usize]) / 1000.0,
    };
    println!(
        "RESULT devices={} subscribers={} payload={} ack_every={} seconds={elapsed:.1} setup_s={setup_seconds:.2} \
         sent={sent} send_failed={send_failed} relay_in={datagrams_in} relay_out={datagrams_out} \
         relay_dropped={dropped} received={} delivered={:.4} in_per_s={:.0} \
         relay_cpu={:.3} us_per_in={:.2} us_per_out={:.2} p50_ms={:.2} p99_ms={:.2} \
         max_ms={:.2} device_threads={} devices_cpu={:.3} subscribers_cpu={:.3} relays={} \
         relay_cpu_max={:.3} relay_cpus={} below={} shared_port={} valid={} key_exchange={}",
        options.devices,
        options.subscribers,
        options.payload,
        options.ack_every,
        latencies.len(),
        latencies.len() as f64 / expected.max(1) as f64,
        datagrams_in as f64 / elapsed,
        cpu / elapsed,
        cpu / datagrams_in.max(1) as f64 * 1e6,
        cpu / datagrams_out.max(1) as f64 * 1e6,
        percentile(0.50),
        percentile(0.99),
        percentile(1.0),
        options.device_threads,
        (load_after.0 - load_before.0) as f64 / 1e9 / elapsed,
        (load_after.1 - load_before.1) as f64 / 1e9 / elapsed,
        options.relays,
        cpu_max / elapsed,
        per_relay
            .iter()
            .map(|relay| format!("{:.3}", relay.0 / elapsed))
            .collect::<Vec<_>>()
            .join(","),
        u8::from(options.below),
        u8::from(options.shared_port),
        sent as f64 >= wanted * 0.98,
        options.key_exchange,
    );
    Ok(())
}

/// One run's relays, started by the relay host: prints `READY` with their
/// addresses and certificate, then a `SAMPLE` line of each relay's CPU
/// time and figures for every `sample` line on its input, and ends when
/// its input ends.
fn relay_run(options: Options, ips: &[IpAddr]) -> Result<(), Failure> {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let certificate = CertificateDer::from(generated.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
    let shared = new_shared(options);
    let relays = start_relays(options, ips, &certificate, &key, &shared)?;
    let mut side = RelaySide::Local(shared);
    let mut out = std::io::stdout().lock();
    let addresses: Vec<String> = relays.iter().map(ToString::to_string).collect();
    writeln!(out, "READY {} {}", addresses.join(","), hex(&certificate))?;
    out.flush()?;
    for line in std::io::stdin().lock().lines() {
        if line?.trim() == "sample" {
            let samples: Vec<String> = side
                .sample()?
                .iter()
                .map(|(cpu, stats)| {
                    format!(
                        "{}:{}:{}:{}",
                        cpu.as_nanos(),
                        stats.datagrams_in,
                        stats.datagrams_out,
                        stats.datagrams_dropped
                    )
                })
                .collect();
            writeln!(out, "SAMPLE {}", samples.join(","))?;
            out.flush()?;
        }
    }
    // The relay threads never end by themselves.
    std::process::exit(0)
}

/// The relay server's control port: one load side at a time, and for each
/// of its runs a process of relays (`start ARGUMENTS`, `sample`, `stop`).
fn relay_host(control: SocketAddr, ips: &[IpAddr]) -> Result<(), Failure> {
    let listener = TcpListener::bind(control)?;
    println!("relay-host on {}", listener.local_addr()?);
    let program = std::env::current_exe()?;
    let ips: Vec<String> = ips.iter().map(ToString::to_string).collect();
    let ips = ips.join(",");
    for stream in listener.incoming() {
        if let Err(error) = serve_control(&program, &ips, stream?) {
            eprintln!("control: {error}");
        }
    }
    Ok(())
}

type RelayProcess = (
    std::process::Child,
    std::process::ChildStdin,
    BufReader<std::process::ChildStdout>,
);

fn end_run(run: Option<RelayProcess>) {
    if let Some((mut child, input, _)) = run {
        drop(input);
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn serve_control(program: &std::path::Path, ips: &str, stream: TcpStream) -> Result<(), Failure> {
    let mut reply = stream.try_clone()?;
    let mut run: Option<RelayProcess> = None;
    let result = (|| -> Result<(), Failure> {
        for line in BufReader::new(stream).lines() {
            let line = line?;
            let (command, rest) = line.split_once(' ').unwrap_or((line.as_str(), ""));
            match command {
                "start" => {
                    end_run(run.take());
                    let mut child = std::process::Command::new(program)
                        .args(["--part", "relay-run", "--relay-ips", ips])
                        .args(rest.split_whitespace())
                        .stdin(std::process::Stdio::piped())
                        .stdout(std::process::Stdio::piped())
                        .spawn()?;
                    let input = child.stdin.take().ok_or("no input")?;
                    let mut output = BufReader::new(child.stdout.take().ok_or("no output")?);
                    let mut ready = String::new();
                    output.read_line(&mut ready)?;
                    if ready.is_empty() {
                        writeln!(reply, "FAILED")?;
                    } else {
                        reply.write_all(ready.as_bytes())?;
                    }
                    run = Some((child, input, output));
                }
                "sample" => {
                    let (_, input, output) = run.as_mut().ok_or("sample before start")?;
                    writeln!(input, "sample")?;
                    let mut sample = String::new();
                    output.read_line(&mut sample)?;
                    reply.write_all(sample.as_bytes())?;
                }
                "stop" => {
                    end_run(run.take());
                    writeln!(reply, "STOPPED")?;
                }
                _ => writeln!(reply, "UNKNOWN")?,
            }
        }
        Ok(())
    })();
    end_run(run);
    result
}

/// The relays of one run on the relay server, through its control port.
struct RemoteRelays {
    writer: TcpStream,
    reader: BufReader<TcpStream>,
    addresses: Vec<SocketAddr>,
    certificate: CertificateDer<'static>,
}

impl RemoteRelays {
    fn start(control: SocketAddr, options: Options) -> Result<Self, Failure> {
        let mut writer = TcpStream::connect(control)?;
        let mut reader = BufReader::new(writer.try_clone()?);
        writeln!(
            writer,
            "start --relays {} --shared-port {} --pin {} --buffer {} --ack-every {}",
            options.relays,
            u8::from(options.shared_port),
            u8::from(options.pin),
            options.buffer,
            options.ack_every
        )?;
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let mut words = line.split_whitespace();
        if words.next() != Some("READY") {
            return Err(format!("the relay host answered {line:?}").into());
        }
        let addresses = words
            .next()
            .ok_or("no addresses")?
            .split(',')
            .map(str::parse)
            .collect::<Result<_, _>>()?;
        let certificate = CertificateDer::from(unhex(words.next().ok_or("no certificate")?)?);
        Ok(Self {
            writer,
            reader,
            addresses,
            certificate,
        })
    }

    fn sample(&mut self) -> Result<Vec<(Duration, Stats)>, Failure> {
        writeln!(self.writer, "sample")?;
        let mut line = String::new();
        self.reader.read_line(&mut line)?;
        let samples = line
            .strip_prefix("SAMPLE ")
            .ok_or_else(|| format!("the relay host answered {line:?}"))?;
        samples
            .trim()
            .split(',')
            .map(|sample| {
                let numbers: Vec<u64> = sample
                    .split(':')
                    .map(str::parse)
                    .collect::<Result<_, _>>()?;
                let [cpu, datagrams_in, datagrams_out, datagrams_dropped] = numbers[..] else {
                    return Err(format!("a sample of {} numbers", numbers.len()).into());
                };
                let stats = Stats {
                    datagrams_in,
                    datagrams_out,
                    datagrams_dropped,
                    ..Stats::default()
                };
                Ok((Duration::from_nanos(cpu), stats))
            })
            .collect()
    }
}

impl Drop for RemoteRelays {
    fn drop(&mut self) {
        if writeln!(self.writer, "stop").is_ok() {
            let mut line = String::new();
            let _ = self.reader.read_line(&mut line);
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Result<Vec<u8>, Failure> {
    if !text.len().is_multiple_of(2) {
        return Err("odd hex".into());
    }
    (0..text.len())
        .step_by(2)
        .map(|at| Ok(u8::from_str_radix(&text[at..at + 2], 16)?))
        .collect()
}

/// The options that set the receive and send buffers: on Linux above the
/// system's limit (the test container has `CAP_NET_ADMIN`), elsewhere
/// within it.
#[cfg(target_os = "linux")]
const BUFFERS: [libc::c_int; 2] = [libc::SO_RCVBUFFORCE, libc::SO_SNDBUFFORCE];
#[cfg(not(target_os = "linux"))]
const BUFFERS: [libc::c_int; 2] = [libc::SO_RCVBUF, libc::SO_SNDBUF];
