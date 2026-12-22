//! Measures what idle MoQT devices cost the relay (`crates/moqt-relay`),
//! and how long it takes to reach one.
//!
//! Each device keeps one QUIC connection to the relay, sends the
//! keep-alives, and holds one SUBSCRIBE for its incoming signal track,
//! which waits at the relay for a publisher. A server session, standing in
//! for telesto, has nothing open per device. It then reaches devices one
//! after another by publishing their incoming track, and devices reach it
//! by publishing their outgoing track, which the server asked for with one
//! SUBSCRIBE_TRACKS.
//!
//! The relay runs as a process of its own, the `moqt-relay` program next
//! to this one, so its memory and CPU time are measured apart.
//!
//! Usage: moqt-idle-load [--devices N] [--subscribe 0|1] [--window S]
//!                       [--keepalive S] [--concurrency N] [--reach N]
//!                       [--rounds N] [--only down|up] [--buffer BYTES]
//!                       [--relay-requests N] [--relay-streams N]
//!                       [--relay-handshakes N]
//!                       [--relay-handshakes-per-second N]
//!                       [--relay-buffer BYTES] [--sockets N]
//!                       [--located 0|1] [--auth 0|1]
//!                       [--key-exchange p256|hybrid-or-p256|hybrid]
//!                       [--drain PACE [--drain-window S]]
//!
//! `--subscribe 0` leaves the SUBSCRIBE out: a session and nothing else,
//! to see what the waiting subscription adds. `--reach` is how many
//! devices are reached each way, and `--rounds` how many times over, to
//! see whether the relay's memory grows with use. `--located 1` gives the
//! relay a name, and each device names itself in its SETUP, so the relay
//! keeps its location-update track. `--auth 1` gives every device its own
//! certificate from an issuer the relay checks. `--key-exchange` is what
//! the devices offer, here and over a network: P-256 alone, as the device
//! does today, the post-quantum hybrid first, as it will, or the hybrid
//! alone. `--drain PACE`
//! measures a drain instead of reaching devices: after the quiet
//! window the relay is sent SIGTERM and drains at PACE devices a second,
//! and its CPU is measured over `--drain-window` seconds of the drain.
//! `--relay-buffer` is the relay's `--receive-buffer`; zero keeps the
//! kernel's default. `relay_drops` counts the datagrams the kernel
//! dropped at the relay's socket for a full buffer. `--sockets` is how
//! many sockets the devices share: one thread at a time serves a socket,
//! so with a few the load is slower than the relay. A device that loses
//! its session before it has subscribed ends the run with an error that
//! says how many, as does a wait for the subscriptions longer than
//! `SUBSCRIBED_WITHIN`.
//! Prints one RESULT line.
//!
//! Over a network, as on two servers (see `network`):
//!
//!     moqt-idle-load --part relay-host --control ADDRESS --listen ADDRESS
//!     moqt-idle-load --part load --control ADDRESS --relay-ip IP
//!                    [--cores N] [--rate N] [--threads N]
//!                    [--calls N,N,...] [--call-seconds S,S,...]
//!                    [--restart kill|term,...] [--reconnect-start-ms MS]
//!                    [--reconnect-max-ms MS] [--window-reset-after S]
//!                    [--handshake-limit-ms MS] [--idle S] [--back-within S]
//!                    [--after-seconds S] and the options above
//!
//! The relay program then runs on the relay host with `--cores`, and the
//! load connects to it over the network.
//!
//! A drain from one core relay server to another, with calls that move
//! (see `drain`): `--part relay-host` on each relay's server and the
//! location server's, `--part fleet --control ADDRESS` on every load but
//! one, and on that one:
//!
//!     moqt-idle-load --part drain --hosts A,B,LOCATION --relays A,B
//!                    --location ADDRESS --lookup ADDRESS [--fleets ADDRESS,...]
//!                    [--devices N] [--calls N,N,...] [--steady S] [--after S]
//!                    [--pace N] [--within S] [--home-pace N] [--servers N]
//!                    [--signal 0|1]
//!                    [--mean drain|kill-a|kill-b|kill-location|both-down|nat-reboot|silent-b|cut-cores]
//!                    [--mean-at S] [--mean-down S] [--mean-rate N] and the
//!                    options above

mod drain;
mod network;
mod regions;

use moqt::session::Role;
use moqt::{
    publish_done, Namespace, ObjectContent, Parameters, SubgroupHeader, SubgroupId, SubgroupObject,
};
use moqt_quic::{client_config, transport, Session};
use quinn::rustls::pki_types::CertificateDer;
use quinn::rustls::RootCertStore;
use quinn::{Endpoint, EndpointConfig, TokioRuntime};
use socket2::{Domain, Socket, Type};
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Semaphore};

type Failure = Box<dyn std::error::Error + Send + Sync>;

/// How long the devices may take to connect and subscribe, under the
/// sweep's limit of a run, so that a run that cannot finish says why.
const SUBSCRIBED_WITHIN: Duration = Duration::from_secs(240);

/// The next Track Alias for a publisher. A track that is ending still
/// holds its alias, so every track gets a new one.
static NEXT_ALIAS: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy)]
struct Options {
    devices: usize,
    subscribe: bool,
    window: u64,
    keepalive: u64,
    concurrency: usize,
    reach: usize,
    /// How many times the same devices are reached.
    rounds: usize,
    /// Reach devices from the server, and the server from devices.
    down: bool,
    up: bool,
    /// The relay's limits per session: requests it starts with, and
    /// subgroup streams. Zero keeps the relay's own.
    relay_requests: u32,
    /// The relay's handshakes in progress at once (`--handshakes`); zero
    /// leaves the relay's own.
    relay_handshakes: u64,
    /// The relay's new connections a second (`--handshakes-per-second`);
    /// zero leaves the relay's own.
    relay_handshakes_per_second: u64,
    relay_streams: u32,
    /// The relay's receive buffer; `None` keeps the relay's own.
    relay_buffer: Option<usize>,
    buffer: usize,
    located: bool,
    auth: bool,
    /// Devices sent away a second in a drain; zero for no drain.
    drain: u32,
    drain_window: u64,
    /// The sockets the devices share.
    sockets: usize,
    /// Over a network: the relay's cores, devices connected a second (zero:
    /// as fast as `concurrency` allows) and the load's threads (zero: one
    /// per CPU); the calls and restarts are in `network::Plan`.
    cores: usize,
    rate: u64,
    threads: usize,
    /// What the devices offer for the key exchange.
    key_exchange: moqt_quic::KeyExchange,
    /// The idle time of both ends, in seconds; zero for three keep-alives.
    idle: u64,
}

impl Options {
    fn idle_seconds(&self) -> u64 {
        if self.idle > 0 {
            self.idle
        } else {
            self.keepalive * 3
        }
    }
}

/// What this run of the program is.
enum Part {
    /// The relay as a child on loopback, as before.
    Local,
    RelayHost,
    Load,
    /// The conductor of a drain between two relay servers.
    Drain,
    /// A load of devices only, for the conductor.
    Fleet,
}

/// The name a device gives itself.
fn device_name(number: usize) -> String {
    format!("rs/idle/dev{number}")
}

/// The SETUP options a device sends: with a certificate only its connect
/// count, as the certificate names it; without, its name too.
fn device_setup(number: usize, certified: bool) -> Vec<moqt::SetupOption> {
    if certified {
        vec![moqt::KeyValue::Int(moqt_location::CONNECT_COUNT_OPTION, 1)]
    } else {
        moqt_location::device_options(device_name(number).as_bytes(), 1)
    }
}

fn socket(buffer: usize) -> std::io::Result<UdpSocket> {
    socket_on(([127, 0, 0, 1], 0).into(), buffer)
}

fn socket_on(address: SocketAddr, buffer: usize) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    socket.bind(&address.into())?;
    let socket: UdpSocket = socket.into();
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
    Ok(socket)
}

/// Resident memory of a process, in bytes.
fn resident_bytes(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|value| value.split_whitespace().next())
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0)
        * 1024
}

/// Datagrams the kernel dropped at the socket on `port` for a full receive
/// buffer, from `/proc/net/udp` (Linux; zero elsewhere).
fn relay_drops(port: u16) -> u64 {
    let table = std::fs::read_to_string("/proc/net/udp").unwrap_or_default();
    let local = format!(":{port:04X}");
    table
        .lines()
        .skip(1)
        .filter(|line| {
            let address = line.split_whitespace().nth(1).unwrap_or("");
            address.ends_with(&local)
        })
        .filter_map(|line| line.split_whitespace().last()?.parse::<u64>().ok())
        .sum()
}

/// CPU seconds the relay's one thread has run so far.
fn cpu_seconds(pid: u32) -> f64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/schedstat")).unwrap_or_default();
    let nanoseconds = stat.split_whitespace().next();
    nanoseconds
        .and_then(|value| value.parse::<f64>().ok())
        .unwrap_or(0.0)
        / 1e9
}

fn device_namespace(number: usize) -> Namespace {
    Namespace::new(["rs", "idle", &format!("dev{number}")])
}

fn signal_header(track_alias: u64) -> SubgroupHeader {
    SubgroupHeader {
        track_alias,
        group: 0,
        subgroup: SubgroupId::Zero,
        priority: None,
        has_properties: false,
        end_of_group: true,
        first_object: true,
    }
}

/// Publishes a track, sends one signal on it with the time it started in
/// it, and ends the track once the receiver has had time to read it.
async fn send_signal(
    session: &Session,
    namespace: Namespace,
    name: &[u8],
    epoch: Instant,
) -> Result<(), Failure> {
    let parameters = Parameters::default();
    let alias = NEXT_ALIAS.fetch_add(1, Ordering::Relaxed);
    // The time counts from here: reaching the other side includes getting
    // the track accepted.
    let now = (epoch.elapsed().as_nanos() as u64).to_be_bytes();
    let publication = session
        .publish(namespace, name.to_vec(), alias, parameters, vec![])
        .await?;
    let mut writer = session.open_subgroup(signal_header(alias)).await?;
    let object = SubgroupObject {
        object: 0,
        properties: None,
        content: ObjectContent::Payload(&now),
    };
    writer.write(&object).await?;
    writer.finish();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let _ = publication.done(publish_done::TRACK_ENDED, 1, "").await;
    });
    Ok(())
}

/// Reads one signal from the next subgroup stream: microseconds since its
/// sender started to publish the track.
async fn read_signal(session: &Session, epoch: Instant) -> Result<u64, Failure> {
    let mut stream = session.accept_subgroup().await?;
    let received = stream.next().await?.ok_or("stream without an object")?;
    let ObjectContent::Payload(payload) = received.object.content else {
        return Err("object without a payload".into());
    };
    let sent = u64::from_be_bytes(payload.try_into()?);
    Ok((epoch.elapsed().as_nanos() as u64).saturating_sub(sent) / 1000)
}

/// One device: holds the SUBSCRIBE for its incoming signals, reports each
/// signal, and subscribes again when the server ends the track.
async fn device(number: usize, session: Session, epoch: Instant, reached: mpsc::Sender<u64>) {
    let waiting = Parameters {
        rendezvous_timeout: Some(1 << 40),
        ..Parameters::default()
    };
    loop {
        let subscribing =
            session.subscribe(device_namespace(number), b"in".to_vec(), waiting.clone());
        let Ok(mut subscription) = subscribing.await else {
            return;
        };
        let Ok(micros) = read_signal(&session, epoch).await else {
            return;
        };
        let _ = reached.send(micros).await;
        if subscription.done().await.is_err() {
            return;
        }
    }
}

/// The server's side of the devices' outgoing signals: takes every PUBLISH
/// and reports each signal. A device's voice (`audio`) is taken and
/// counted in `voices`; its datagrams are read elsewhere.
async fn server_inbox(
    session: Session,
    epoch: Instant,
    reached: mpsc::Sender<u64>,
    voices: Arc<AtomicU64>,
) {
    loop {
        let Ok(incoming) = session.accept_request().await else {
            return;
        };
        let Ok(Some(request)) = incoming.request().await else {
            continue;
        };
        let voice =
            matches!(&request.message, moqt::Message::Publish { name, .. } if name == b"audio");
        let Ok(mut subscription) = request.accept_publish().await else {
            continue;
        };
        if voice {
            voices.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let _ = subscription.done().await;
            });
            continue;
        }
        let Ok(micros) = read_signal(&session, epoch).await else {
            return;
        };
        let _ = reached.send(micros).await;
        tokio::spawn(async move {
            let _ = subscription.done().await;
        });
    }
}

fn percentile(sorted: &[u64], wanted: f64) -> f64 {
    match sorted.len() {
        0 => 0.0,
        count => sorted[((count - 1) as f64 * wanted) as usize] as f64 / 1000.0,
    }
}

/// The relay's own drain pace.
fn moqt_relay_pace() -> u32 {
    1_000
}

fn main() -> Result<(), Failure> {
    let mut options = Options {
        devices: 1000,
        subscribe: true,
        window: 65,
        keepalive: 25,
        concurrency: 8,
        reach: 1000,
        rounds: 1,
        down: true,
        up: true,
        relay_requests: 0,
        relay_handshakes: 0,
        relay_handshakes_per_second: 0,
        relay_streams: 0,
        relay_buffer: None,
        buffer: 8 * 1024 * 1024,
        located: false,
        auth: false,
        drain: 0,
        drain_window: 20,
        cores: 1,
        sockets: 64,
        rate: 0,
        threads: 0,
        idle: 0,
        key_exchange: moqt_quic::KeyExchange::P256,
    };
    let mut plan = network::Plan::default();
    let (mut calls, mut call_seconds) = ("0".to_string(), "20".to_string());
    let mut part = Part::Local;
    let mut control: Option<SocketAddr> = None;
    let mut listen: SocketAddr = ([0, 0, 0, 0], 17443).into();
    let mut relay_ip: Option<IpAddr> = None;
    let addresses = |value: &str| -> Result<Vec<SocketAddr>, Failure> {
        value
            .split(',')
            .filter(|word| !word.is_empty())
            .map(|word| Ok(word.parse()?))
            .collect()
    };
    let (mut hosts, mut relays, mut fleets) = (Vec::new(), Vec::new(), Vec::new());
    let (mut location, mut lookup): (Option<SocketAddr>, Option<SocketAddr>) = (None, None);
    let (mut steady, mut after, mut pace, mut within) = (30, 30, moqt_relay_pace(), 25);
    let (mut home_pace, mut servers, mut signal) = (1_000, 8, true);
    let (mut mean, mut mean_at, mut mean_down, mut mean_rate) = (drain::Mean::Drain, 5, 30, 400);
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let [part, regions, options @ ..] = arguments.as_slice() {
        if (part.as_str(), regions.as_str()) == ("--part", "regions") {
            return regions::run(options);
        }
    }
    for pair in arguments.chunks(2) {
        let value = pair.get(1).ok_or("missing value")?;
        match pair[0].as_str() {
            "--part" => {
                part = match value.as_str() {
                    "relay-host" => Part::RelayHost,
                    "load" => Part::Load,
                    "drain" => Part::Drain,
                    "fleet" => Part::Fleet,
                    other => return Err(format!("unknown part {other}").into()),
                }
            }
            "--control" => control = Some(value.parse()?),
            "--listen" => listen = value.parse()?,
            "--relay-ip" => relay_ip = Some(value.parse()?),
            "--cores" => options.cores = value.parse::<usize>()?.clamp(1, 255),
            "--sockets" => options.sockets = value.parse::<usize>()?.max(1),
            "--rate" => options.rate = value.parse()?,
            "--threads" => options.threads = value.parse()?,
            "--calls" => calls = value.clone(),
            "--call-seconds" => call_seconds = value.clone(),
            "--restart" => {
                plan.restarts = value
                    .split(',')
                    .map(network::Restart::parse)
                    .collect::<Result<_, _>>()?
            }
            "--reconnect-start-ms" => {
                plan.window_start = Duration::from_millis(value.parse::<u64>()?.max(1))
            }
            "--reconnect-max-ms" => plan.window_max = Duration::from_millis(value.parse()?),
            "--back-within" => plan.back_within = Duration::from_secs(value.parse()?),
            "--after-seconds" => plan.after_seconds = value.parse()?,
            "--devices" => options.devices = value.parse()?,
            "--subscribe" => options.subscribe = value.parse::<u8>()? != 0,
            "--window" => options.window = value.parse()?,
            "--keepalive" => options.keepalive = value.parse()?,
            "--key-exchange" => options.key_exchange = value.parse()?,
            "--idle" => options.idle = value.parse()?,
            "--window-reset-after" => plan.window_reset_after = Duration::from_secs(value.parse()?),
            "--handshake-limit-ms" => {
                plan.handshake_limit = Duration::from_millis(value.parse::<u64>()?.max(1))
            }
            "--concurrency" => options.concurrency = value.parse()?,
            "--reach" => options.reach = value.parse()?,
            "--rounds" => options.rounds = value.parse()?,
            "--relay-requests" => options.relay_requests = value.parse()?,
            "--relay-handshakes" => options.relay_handshakes = value.parse()?,
            "--relay-handshakes-per-second" => {
                options.relay_handshakes_per_second = value.parse()?
            }
            "--relay-streams" => options.relay_streams = value.parse()?,
            "--relay-buffer" => options.relay_buffer = Some(value.parse()?),
            "--only" => {
                options.down = value == "down";
                options.up = value == "up";
            }
            "--buffer" => options.buffer = value.parse()?,
            "--located" => options.located = value.parse::<u8>()? != 0,
            "--auth" => options.auth = value.parse::<u8>()? != 0,
            "--drain" => options.drain = value.parse()?,
            "--drain-window" => options.drain_window = value.parse()?,
            "--hosts" => hosts = addresses(value)?,
            "--relays" => relays = addresses(value)?,
            "--fleets" => fleets = addresses(value)?,
            "--location" => location = Some(value.parse()?),
            "--lookup" => lookup = Some(value.parse()?),
            "--steady" => steady = value.parse()?,
            "--after" => after = value.parse()?,
            "--pace" => pace = value.parse()?,
            "--within" => within = value.parse()?,
            "--home-pace" => home_pace = value.parse()?,
            "--servers" => servers = value.parse::<usize>()?.max(1),
            "--signal" => signal = value.parse::<u8>()? != 0,
            "--mean" => mean = drain::Mean::parse(value)?,
            "--mean-at" => mean_at = value.parse()?,
            "--mean-down" => mean_down = value.parse()?,
            "--mean-rate" => mean_rate = value.parse()?,
            other => return Err(format!("unknown option {other}").into()),
        }
    }
    options.located |= options.auth;
    plan.steps = network::steps_of(&calls, &call_seconds)?;
    plan.window_max = plan.window_max.max(plan.window_start);
    let plan_rule = network::Plan {
        steps: Vec::new(),
        restarts: Vec::new(),
        ..plan
    };
    match part {
        Part::Local => tokio::runtime::Runtime::new()?.block_on(measure(options)),
        Part::RelayHost => {
            let control = control.ok_or("--part relay-host needs --control")?;
            network::relay_host(control, listen)
        }
        Part::Fleet => {
            let control = control.ok_or("--part fleet needs --control")?;
            drain::fleet_host(control, options.threads)
        }
        Part::Drain => {
            let plan = drain::DrainPlan {
                hosts: <[SocketAddr; 3]>::try_from(hosts)
                    .map_err(|_| "--hosts needs A,B,LOCATION")?,
                relays: <[SocketAddr; 2]>::try_from(relays).map_err(|_| "--relays needs A,B")?,
                location: location.ok_or("--part drain needs --location")?,
                lookup: lookup.ok_or("--part drain needs --lookup")?,
                fleets,
                devices: options.devices,
                calls: calls
                    .split(',')
                    .map(str::parse)
                    .collect::<Result<Vec<usize>, _>>()?
                    .into_iter()
                    .filter(|calls| *calls > 0)
                    .collect(),
                steady,
                after,
                pace,
                within,
                home_pace,
                servers,
                signal,
                relay_handshakes: options.relay_handshakes,
                relay_handshakes_per_second: options.relay_handshakes_per_second,
                cores: options.cores,
                rate: options.rate,
                concurrency: options.concurrency,
                sockets: options.sockets,
                buffer: options.buffer,
                mean,
                mean_at: Duration::from_secs(mean_at),
                mean_down: Duration::from_secs(mean_down),
                mean_rate,
            };
            let rule = drain::Rule {
                key_exchange: options.key_exchange,
                keepalive: Duration::from_secs(options.keepalive),
                idle: Duration::from_secs(options.idle_seconds()),
                window_start: plan_rule.window_start,
                window_max: plan_rule.window_max,
                window_reset_after: plan_rule.window_reset_after,
                handshake_limit: plan_rule.handshake_limit,
            };
            let mut runtime = tokio::runtime::Builder::new_multi_thread();
            if options.threads > 0 {
                runtime.worker_threads(options.threads);
            }
            runtime
                .enable_all()
                .build()?
                .block_on(drain::conductor(plan, rule))
        }
        Part::Load => {
            let control = control.ok_or("--part load needs --control")?;
            let relay_ip = relay_ip.ok_or("--part load needs --relay-ip")?;
            let mut runtime = tokio::runtime::Builder::new_multi_thread();
            if options.threads > 0 {
                runtime.worker_threads(options.threads);
            }
            runtime
                .enable_all()
                .build()?
                .block_on(network::load(options, plan, control, relay_ip))
        }
    }
}

async fn measure(options: Options) -> Result<(), Failure> {
    // The relay, as a process of its own, reporting its figures each second.
    let program = std::env::current_exe()?.with_file_name("moqt-relay");
    let certificate_file =
        std::env::temp_dir().join(format!("moqt-idle-{}.der", std::process::id()));
    let mut relay_limits = Vec::new();
    if options.relay_requests > 0 {
        relay_limits.push("--requests-start".to_string());
        relay_limits.push(options.relay_requests.to_string());
    }
    if options.relay_streams > 0 {
        relay_limits.push("--streams-start".to_string());
        relay_limits.push(options.relay_streams.to_string());
    }
    if let Some(bytes) = options.relay_buffer {
        relay_limits.push("--receive-buffer".to_string());
        relay_limits.push(bytes.to_string());
    }
    if options.relay_handshakes > 0 {
        relay_limits.push("--handshakes".to_string());
        relay_limits.push(options.relay_handshakes.to_string());
    }
    if options.relay_handshakes_per_second > 0 {
        relay_limits.push("--handshakes-per-second".to_string());
        relay_limits.push(options.relay_handshakes_per_second.to_string());
    }
    // With device certificates, an issuer the relay checks them against.
    let issuer = if options.auth {
        Some(device_auth::pki::Issuer::new("idle issuer").map_err(|error| error.to_string())?)
    } else {
        None
    };
    let issuer_file =
        std::env::temp_dir().join(format!("moqt-idle-issuer-{}.der", std::process::id()));
    if let Some(issuer) = &issuer {
        std::fs::write(&issuer_file, issuer.certificate())?;
        relay_limits.push("--device-issuer".to_string());
        relay_limits.push(issuer_file.to_string_lossy().into_owned());
    }
    if options.located {
        relay_limits.extend(["--name".to_string(), "idle".to_string()]);
    }
    if options.drain > 0 {
        relay_limits.extend([
            "--drain-to".to_string(),
            "moqt://elsewhere".to_string(),
            "--drain-pace".to_string(),
            options.drain.to_string(),
            "--drain-within".to_string(),
            (options.drain_window + 30).to_string(),
        ]);
    }
    // Where certificates are checked, the relay shows one from the issuer
    // naming it a core relay, and clients trust the issuer, whose
    // certificate goes where the relay's own would otherwise be.
    let key_file = std::env::temp_dir().join(format!("moqt-idle-key-{}.der", std::process::id()));
    let own_certificate = match &issuer {
        Some(issuer) => {
            let leaf = issuer
                .server_role(device_auth::ServerRole::CoreRelay, "idle", "localhost")
                .map_err(|error| error.to_string())?;
            let own =
                std::env::temp_dir().join(format!("moqt-idle-own-{}.der", std::process::id()));
            std::fs::write(&own, &leaf.certificate)?;
            std::fs::write(&key_file, &leaf.key)?;
            std::fs::write(&certificate_file, issuer.certificate())?;
            Some(own)
        }
        None => None,
    };
    let identity: Vec<std::ffi::OsString> = match &own_certificate {
        Some(own) => vec![
            "--cert".into(),
            own.into(),
            "--key".into(),
            key_file.clone().into(),
        ],
        None => vec!["--self-signed".into(), certificate_file.clone().into()],
    };
    let mut child = Command::new(program)
        .args(["--network", device_auth::DEFAULT_NETWORK])
        .args(["--listen", "127.0.0.1:0", "--stats", "1"])
        .args(relay_limits)
        .args(identity)
        .args(["--idle", &options.idle_seconds().to_string()])
        .stdout(Stdio::piped())
        .spawn()?;
    let relay_pid = child.id();
    let mut lines = BufReader::new(child.stdout.take().ok_or("no relay output")?).lines();
    let first = lines.next().ok_or("relay did not start")??;
    let relay: SocketAddr = first
        .rsplit(' ')
        .next()
        .ok_or("no relay address")?
        .parse()?;
    // The number of tracks waiting for a publisher, from the relay's lines.
    let waiting = Arc::new(AtomicU64::new(0));
    let reported = waiting.clone();
    let last_line = Arc::new(std::sync::Mutex::new(String::new()));
    let kept = last_line.clone();
    std::thread::spawn(move || {
        for line in lines.map_while(Result::ok) {
            if let Ok(mut last) = kept.lock() {
                last.clone_from(&line);
            }
            let count = line
                .split("waiting: ")
                .nth(1)
                .and_then(|rest| rest.split(',').next())
                .and_then(|count| count.parse().ok());
            if let Some(count) = count {
                reported.store(count, Ordering::Relaxed);
            }
        }
    });
    let result = run(
        options,
        relay,
        relay_pid,
        &certificate_file,
        waiting,
        issuer.as_ref(),
    )
    .await;
    let _ = std::fs::remove_file(&issuer_file);
    if let Ok(last) = last_line.lock() {
        eprintln!("relay at the end: {last}");
    }
    child.kill()?;
    child.wait()?;
    let _ = std::fs::remove_file(&certificate_file);
    let _ = std::fs::remove_file(&key_file);
    if let Some(own) = &own_certificate {
        let _ = std::fs::remove_file(own);
    }
    result
}

async fn run(
    options: Options,
    relay: SocketAddr,
    relay_pid: u32,
    certificate_file: &std::path::Path,
    waiting: Arc<AtomicU64>,
    issuer: Option<&device_auth::pki::Issuer>,
) -> Result<(), Failure> {
    let certificate = CertificateDer::from(std::fs::read(certificate_file)?);
    let mut roots = RootCertStore::empty();
    roots.add(certificate)?;
    let idle = Duration::from_secs(options.idle_seconds());
    // The device sends the keep-alives: only its packets keep a NAT open.
    let keepalive = Some(Duration::from_secs(options.keepalive));
    let device_config = moqt_quic::device_client_config(
        roots.clone(),
        transport(4, 4, idle, keepalive)?,
        None,
        options.key_exchange,
    )?;
    // With certificates, each device its own configuration, made before
    // the clock starts.
    let mut device_configs = Vec::new();
    if let Some(issuer) = issuer {
        for number in 0..options.devices {
            let leaf = issuer
                .client(&device_name(number))
                .map_err(|error| error.to_string())?;
            device_configs.push(moqt_quic::device_client_config(
                roots.clone(),
                transport(4, 4, idle, keepalive)?,
                Some((leaf.certificate.clone(), leaf.private_key())),
                options.key_exchange,
            )?);
        }
    }
    // Where certificates are checked, the server shows telesto's.
    let server_config = match issuer {
        Some(issuer) => {
            let leaf = issuer
                .server_role(device_auth::ServerRole::CallServer, "s1", "localhost")
                .map_err(|error| error.to_string())?;
            moqt_quic::server_client_config(
                roots,
                transport(1024, 1024, idle, keepalive)?,
                leaf.certificate.clone(),
                leaf.private_key(),
            )?
        }
        None => client_config(roots, transport(1024, 1024, idle, keepalive)?)?,
    };
    // Several, as one thread at a time drives all connections of one.
    let endpoints = (0..options.sockets)
        .map(|_| {
            Ok(Endpoint::new(
                EndpointConfig::default(),
                None,
                socket(options.buffer)?,
                Arc::new(TokioRuntime),
            )?)
        })
        .collect::<Result<Vec<_>, Failure>>()?;
    let epoch = Instant::now();

    let memory_before = resident_bytes(relay_pid);
    let cpu_before = cpu_seconds(relay_pid);
    let started = Instant::now();
    let limit = Arc::new(Semaphore::new(options.concurrency));
    let mut connecting = Vec::with_capacity(options.devices);
    for number in 0..options.devices {
        let permit = limit.clone().acquire_owned().await?;
        let endpoint = endpoints[number % endpoints.len()].clone();
        let certified = !device_configs.is_empty();
        let config = match device_configs.get(number) {
            Some(config) => config.clone(),
            None => device_config.clone(),
        };
        let located = options.located;
        connecting.push(tokio::spawn(async move {
            let connection = endpoint.connect_with(config, relay, "localhost").ok()?;
            let connection = connection.await.ok()?;
            let setup = if located {
                device_setup(number, certified)
            } else {
                Vec::new()
            };
            let session = Session::start(connection, Role::Client, setup).await;
            drop(permit);
            session.ok()
        }));
    }
    let (device_reached, mut reached) = mpsc::channel(1024);
    let mut sessions = Vec::with_capacity(options.devices);
    for (number, task) in connecting.into_iter().enumerate() {
        let session = task.await?.ok_or("a device could not connect")?;
        if options.subscribe {
            let reporting = device_reached.clone();
            tokio::spawn(device(number, session.clone(), epoch, reporting));
        }
        sessions.push(session);
    }
    if options.subscribe {
        // A device whose session is closed before its SUBSCRIBE arrived
        // never subscribes: say so rather than wait for ever.
        let mut polls = 0u32;
        while waiting.load(Ordering::Relaxed) < options.devices as u64 {
            polls += 1;
            let late = started.elapsed() > SUBSCRIBED_WITHIN;
            if late || polls.is_multiple_of(10) {
                let lost = sessions
                    .iter()
                    .filter(|session| session.connection().close_reason().is_some())
                    .count();
                if late || lost > 0 {
                    return Err(format!(
                        "{} of {} devices subscribed after {:.0} s; {lost} lost their \
                         session; relay_drops={}",
                        waiting.load(Ordering::Relaxed),
                        options.devices,
                        started.elapsed().as_secs_f64(),
                        relay_drops(relay.port()),
                    )
                    .into());
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    let connect_seconds = started.elapsed().as_secs_f64();
    let connect_cpu = cpu_seconds(relay_pid) - cpu_before;

    // Let it settle, then measure a quiet period.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let packets = |sessions: &[Session]| -> u64 {
        let both = |session: &Session| {
            let stats = session.connection().stats();
            stats.udp_tx.datagrams + stats.udp_rx.datagrams
        };
        sessions.iter().map(both).sum()
    };
    let memory = resident_bytes(relay_pid).saturating_sub(memory_before);
    let packets_before = packets(&sessions);
    let cpu_before = cpu_seconds(relay_pid);
    tokio::time::sleep(Duration::from_secs(options.window)).await;
    let idle_cpu = (cpu_seconds(relay_pid) - cpu_before) / options.window.max(1) as f64;
    let idle_packets = (packets(&sessions) - packets_before) as f64 / options.window.max(1) as f64;
    let open = sessions
        .iter()
        .filter(|session| session.connection().close_reason().is_none())
        .count();
    if options.drain > 0 {
        return drain(options, relay_pid, &sessions, open, idle_cpu, memory).await;
    }

    // Reach devices from the server, then the server from devices.
    let reach = if options.subscribe {
        options.reach.min(options.devices)
    } else {
        0
    };
    let step = (options.devices / reach.max(1)).max(1);
    let server = endpoints[0].connect_with(server_config, relay, "localhost")?;
    let server = Session::start(server.await?, Role::Client, vec![]).await?;
    let total = reach * options.rounds;
    let mut down = Vec::with_capacity(total);
    let cpu_before = cpu_seconds(relay_pid);
    for index in 0..if options.down { total } else { 0 } {
        // A device reached before must be waiting again.
        if index > 0 && index % reach == 0 {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        let number = (index % reach) * step;
        send_signal(&server, device_namespace(number), b"in", epoch).await?;
        down.push(reached.recv().await.ok_or("devices are gone")?);
    }
    let down_cpu = (cpu_seconds(relay_pid) - cpu_before) / total.max(1) as f64;

    let (server_reached, mut reached) = mpsc::channel(1024);
    let prefix = Namespace::new(["rs", "idle"]);
    let _tracks = server
        .subscribe_tracks(prefix, Parameters::default())
        .await?;
    let voices = Arc::new(AtomicU64::new(0));
    tokio::spawn(server_inbox(server.clone(), epoch, server_reached, voices));
    let mut up = Vec::with_capacity(total);
    let cpu_before = cpu_seconds(relay_pid);
    for index in 0..if options.up { total } else { 0 } {
        if index > 0 && index % reach == 0 {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        let number = (index % reach) * step;
        send_signal(&sessions[number], device_namespace(number), b"out", epoch).await?;
        up.push(reached.recv().await.ok_or("the server is gone")?);
    }
    let up_cpu = (cpu_seconds(relay_pid) - cpu_before) / total.max(1) as f64;

    // Every device should be waiting again, and the memory should not have
    // grown.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let memory_after = resident_bytes(relay_pid).saturating_sub(memory_before);
    down.sort_unstable();
    up.sort_unstable();
    println!(
        "RESULT devices={} subscribe={} keepalive={} window={} open={open} \
         located={} auth={} connect_per_s={:.0} connect_cpu_us={:.0} \
         relay_kb_per_device={:.2} \
         idle_cpu={:.4} idle_packets_per_s={:.0} \
         reached={reach} rounds={} down_p50_ms={:.2} down_p99_ms={:.2} down_cpu_us={:.0} \
         up_p50_ms={:.2} up_p99_ms={:.2} up_cpu_us={:.0} \
         waiting_after={} relay_kb_per_device_after={:.2} relay_requests={} relay_streams={} \
         relay_drops={} key_exchange={}",
        options.devices,
        u8::from(options.subscribe),
        options.keepalive,
        options.window,
        u8::from(options.located),
        u8::from(options.auth),
        options.devices as f64 / connect_seconds,
        connect_cpu / options.devices as f64 * 1e6,
        memory as f64 / options.devices as f64 / 1024.0,
        idle_cpu,
        idle_packets,
        options.rounds,
        percentile(&down, 0.50),
        percentile(&down, 0.99),
        down_cpu * 1e6,
        percentile(&up, 0.50),
        percentile(&up, 0.99),
        up_cpu * 1e6,
        waiting.load(Ordering::Relaxed),
        memory_after as f64 / options.devices as f64 / 1024.0,
        options.relay_requests,
        options.relay_streams,
        relay_drops(relay.port()),
        options.key_exchange,
    );
    Ok(())
}

/// A drain at the relay: SIGTERM, then the relay's CPU over the
/// drain window, against the quiet window before it.
async fn drain(
    options: Options,
    relay_pid: u32,
    sessions: &[Session],
    open: usize,
    idle_cpu: f64,
    memory: u64,
) -> Result<(), Failure> {
    let pid = libc::pid_t::try_from(relay_pid)?;
    let cpu_before = cpu_seconds(relay_pid);
    // SAFETY: sends a signal to the relay this program started.
    if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    tokio::time::sleep(Duration::from_secs(options.drain_window)).await;
    let drain_cpu = (cpu_seconds(relay_pid) - cpu_before) / options.drain_window.max(1) as f64;
    let told = sessions
        .iter()
        .filter(|session| session.goaway().is_some())
        .count();
    // The CPU the drain adds, per tick of 50 ms, and per device sent away.
    let ticks = options.drain_window as f64 * 20.0;
    println!(
        "RESULT drain devices={} open={open} pace={} window={} told={told} \
         relay_kb_per_device={:.2} idle_cpu={:.4} drain_cpu={:.4} \
         added_us_per_tick={:.0}",
        options.devices,
        options.drain,
        options.drain_window,
        memory as f64 / options.devices as f64 / 1024.0,
        idle_cpu,
        drain_cpu,
        (drain_cpu - idle_cpu) * options.drain_window as f64 / ticks * 1e6,
    );
    Ok(())
}

/// The options that set the receive and send buffers: on Linux above the
/// system's limit (the test container has `CAP_NET_ADMIN`), elsewhere
/// within it.
#[cfg(target_os = "linux")]
const BUFFERS: [libc::c_int; 2] = [libc::SO_RCVBUFFORCE, libc::SO_SNDBUFFORCE];
#[cfg(not(target_os = "linux"))]
const BUFFERS: [libc::c_int; 2] = [libc::SO_RCVBUF, libc::SO_SNDBUF];
