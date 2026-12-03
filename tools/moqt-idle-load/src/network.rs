//! The idle test over a network, as on two servers: the relay program on
//! one (`--part relay-host`), the devices, the server and the calls on the
//! other (`--part load`).
//!
//! The relay host takes commands on a TCP control port, one load at a
//! time: `file NAME HEX` writes a file it is sent (the issuer's
//! certificate, the relay's certificate and key); `start ARGUMENTS` runs
//! the `moqt-relay` program next to this one on `--listen`, with
//! `{dir}` in the arguments standing for where the files are, and answers
//! `READY ADDRESS`; `sample` answers `SAMPLE` with the relay's resident
//! memory, the CPU seconds of all its threads, the datagrams the kernel
//! dropped at its port and the subscriptions waiting on all its cores;
//! `stop` ends it, as does the end of the control connection.
//!
//! The load makes an issuer and the relay's certificate, starts the relay
//! with `--cores`, and connects the devices from `--sockets` sockets, at
//! `--rate` a second, device `n` on core `n mod cores` (named in its
//! first connection ID), each with its own certificate from the issuer
//! with `--auth 1`. A server session per core stands in for the call
//! server. After the idle window and the reaching, `--calls N` runs N
//! calls as 2N voice legs on the first 2N devices: each leg sends a
//! datagram every 20 ms to the server and gets one every 20 ms from it,
//! for `--call-seconds`.

use crate::{
    device, device_name, device_namespace, device_setup, percentile, send_signal, server_inbox,
    Failure, Options, NEXT_ALIAS, SUBSCRIBED_WITHIN,
};
use moqt::session::Role;
use moqt::{Namespace, ObjectContent, ObjectDatagram, Parameters};
use moqt_quic::{client_config, shared_port, transport, Session};
use quinn::rustls::pki_types::CertificateDer;
use quinn::rustls::RootCertStore;
use quinn::{ClientConfig, Endpoint, EndpointConfig, TokioRuntime};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Semaphore};

/// A voice frame every 20 ms.
const PACKET_INTERVAL: Duration = Duration::from_millis(20);
/// The bytes of a voice frame, the first 8 the time it was sent.
const VOICE_PAYLOAD: usize = 120;
/// How often the load says how far it is.
const PROGRESS_EVERY: Duration = Duration::from_secs(10);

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

/// CPU seconds all of a process's threads have run so far.
fn all_threads_cpu(pid: u32) -> f64 {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return 0.0;
    };
    let nanoseconds: f64 = tasks
        .filter_map(Result::ok)
        .filter_map(|task| std::fs::read_to_string(task.path().join("schedstat")).ok())
        .filter_map(|stat| stat.split_whitespace().next()?.parse::<f64>().ok())
        .sum();
    nanoseconds / 1e9
}

/// The relay program a load started, and what its lines say.
struct Running {
    child: Child,
    port: u16,
    /// Subscriptions waiting for a publisher, by core ("" with one core).
    waiting: Arc<Mutex<BTreeMap<String, u64>>>,
}

impl Running {
    fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The relay server's side: runs the relay program for one load at a time.
pub fn relay_host(control: SocketAddr, listen: SocketAddr) -> Result<(), Failure> {
    let listener = TcpListener::bind(control)?;
    println!("relay-host on {}", listener.local_addr()?);
    let files = std::env::temp_dir().join(format!("moqt-idle-host-{}", std::process::id()));
    std::fs::create_dir_all(&files)?;
    for stream in listener.incoming() {
        if let Err(error) = serve(stream?, listen, &files) {
            eprintln!("control: {error}");
        }
    }
    Ok(())
}

fn serve(stream: TcpStream, listen: SocketAddr, files: &std::path::Path) -> Result<(), Failure> {
    let mut reply = stream.try_clone()?;
    let mut running: Option<Running> = None;
    let result = (|| -> Result<(), Failure> {
        for line in BufReader::new(stream).lines() {
            let line = line?;
            let mut words = line.split_whitespace();
            match words.next() {
                Some("file") => {
                    let name = words.next().ok_or("file without a name")?;
                    if name.contains('/') || name.starts_with('.') {
                        return Err(format!("not a file name: {name}").into());
                    }
                    std::fs::write(files.join(name), unhex(words.next().unwrap_or(""))?)?;
                    writeln!(reply, "OK")?;
                }
                Some("start") => {
                    if let Some(old) = running.take() {
                        old.stop();
                    }
                    let place = files.to_string_lossy();
                    let arguments: Vec<String> =
                        words.map(|word| word.replace("{dir}", &place)).collect();
                    let started = start_relay(listen, &arguments)?;
                    writeln!(reply, "READY {}", started.1)?;
                    running = Some(started.0);
                }
                Some("sample") => {
                    let relay = running.as_ref().ok_or("sample before start")?;
                    let pid = relay.child.id();
                    let waiting: u64 = relay
                        .waiting
                        .lock()
                        .map(|cores| cores.values().sum())
                        .unwrap_or(0);
                    writeln!(
                        reply,
                        "SAMPLE {} {:.6} {} {waiting}",
                        crate::resident_bytes(pid),
                        all_threads_cpu(pid),
                        crate::relay_drops(relay.port),
                    )?;
                }
                Some("stop") => {
                    if let Some(old) = running.take() {
                        old.stop();
                    }
                    writeln!(reply, "STOPPED")?;
                }
                _ => writeln!(reply, "UNKNOWN")?,
            }
        }
        Ok(())
    })();
    if let Some(old) = running {
        old.stop();
    }
    result
}

/// The core and its count of waiting subscriptions in one of the relay's
/// lines: `core 3: Stats { ... waiting: 120, ... }`, or with one core
/// `Stats { ... }` and the core "".
fn waiting_of(line: &str) -> Option<(String, u64)> {
    let count = line
        .split("waiting: ")
        .nth(1)?
        .split([',', ' '])
        .next()?
        .parse()
        .ok()?;
    let core = line
        .strip_prefix("core ")
        .and_then(|rest| rest.split(':').next())
        .unwrap_or("");
    Some((core.to_string(), count))
}

/// Starts the relay program and reads its first line, the address it
/// listens on; a thread keeps reading its figures.
fn start_relay(listen: SocketAddr, arguments: &[String]) -> Result<(Running, SocketAddr), Failure> {
    let program = std::env::current_exe()?.with_file_name("moqt-relay");
    let mut child = Command::new(program)
        .args(["--network", device_auth::DEFAULT_NETWORK])
        .args(["--listen", &listen.to_string(), "--stats", "1"])
        .args(arguments)
        .stdout(Stdio::piped())
        .spawn()?;
    let mut lines = BufReader::new(child.stdout.take().ok_or("no relay output")?).lines();
    // `moqt-relay on 15 cores listening on ADDRESS`, after the cores' CPUs.
    let listening = loop {
        match lines.next() {
            Some(line) => {
                let line = line?;
                if line.contains(" listening on ") {
                    break line;
                }
            }
            None => {
                let _ = child.wait();
                return Err("the relay ended before it listened".into());
            }
        }
    };
    let address: SocketAddr = listening
        .rsplit(' ')
        .next()
        .ok_or("no relay address")?
        .parse()?;
    let waiting = Arc::new(Mutex::new(BTreeMap::new()));
    let reported = waiting.clone();
    std::thread::spawn(move || {
        for line in lines.map_while(Result::ok) {
            if let (Some((core, count)), Ok(mut cores)) = (waiting_of(&line), reported.lock()) {
                cores.insert(core, count);
            }
        }
    });
    let running = Running {
        child,
        port: address.port(),
        waiting,
    };
    Ok((running, address))
}

/// The load's end of the control port.
struct Host {
    writer: TcpStream,
    reader: BufReader<TcpStream>,
}

/// One sample of the relay.
#[derive(Clone, Copy, Default)]
struct Sample {
    memory: u64,
    cpu: f64,
    drops: u64,
    waiting: u64,
}

impl Host {
    fn connect(control: SocketAddr) -> Result<Self, Failure> {
        let writer = TcpStream::connect(control)?;
        let reader = BufReader::new(writer.try_clone()?);
        Ok(Self { writer, reader })
    }

    fn ask(&mut self, command: &str) -> Result<String, Failure> {
        writeln!(self.writer, "{command}")?;
        let mut line = String::new();
        self.reader.read_line(&mut line)?;
        Ok(line.trim().to_string())
    }

    fn file(&mut self, name: &str, bytes: &[u8]) -> Result<(), Failure> {
        match self.ask(&format!("file {name} {}", hex(bytes)))?.as_str() {
            "OK" => Ok(()),
            other => Err(format!("the relay host answered {other:?}").into()),
        }
    }

    fn sample(&mut self) -> Result<Sample, Failure> {
        let line = self.ask("sample")?;
        let numbers: Vec<&str> = line
            .strip_prefix("SAMPLE ")
            .ok_or_else(|| format!("the relay host answered {line:?}"))?
            .split_whitespace()
            .collect();
        let [memory, cpu, drops, waiting] = numbers[..] else {
            return Err(format!("a sample of {} numbers", numbers.len()).into());
        };
        Ok(Sample {
            memory: memory.parse()?,
            cpu: cpu.parse()?,
            drops: drops.parse()?,
            waiting: waiting.parse()?,
        })
    }
}

/// Latencies in buckets of 10 µs up to a second, filled from any thread.
struct Histogram {
    buckets: Vec<AtomicU64>,
}

impl Histogram {
    const BUCKET_US: u64 = 10;

    fn new() -> Self {
        Self {
            buckets: (0..100_000).map(|_| AtomicU64::new(0)).collect(),
        }
    }

    fn add(&self, micros: u64) {
        let bucket = ((micros / Self::BUCKET_US) as usize).min(self.buckets.len() - 1);
        self.buckets[bucket].fetch_add(1, Ordering::Relaxed);
    }

    /// The latency in milliseconds below which `wanted` of them lie.
    fn percentile(&self, wanted: f64) -> f64 {
        let counts: Vec<u64> = self
            .buckets
            .iter()
            .map(|bucket| bucket.load(Ordering::Relaxed))
            .collect();
        let total: u64 = counts.iter().sum();
        if total == 0 {
            return 0.0;
        }
        let target = (total as f64 * wanted).ceil() as u64;
        let mut seen = 0;
        for (bucket, count) in counts.iter().enumerate() {
            seen += count;
            if seen >= target {
                return ((bucket as u64 + 1) * Self::BUCKET_US) as f64 / 1000.0;
            }
        }
        0.0
    }
}

/// What the calls count, from every thread.
struct Calls {
    epoch: Instant,
    go: AtomicBool,
    measuring: AtomicBool,
    stop: AtomicBool,
    /// Legs whose device's voice the server took, and whose voice to the
    /// device the relay took.
    up_ready: AtomicU64,
    down_ready: AtomicU64,
    up_sent: AtomicU64,
    up_received: AtomicU64,
    down_sent: AtomicU64,
    down_received: AtomicU64,
    up_latency: Histogram,
    down_latency: Histogram,
}

impl Calls {
    fn stamp(&self, payload: &mut [u8]) {
        let now = self.epoch.elapsed().as_nanos() as u64;
        payload[..8].copy_from_slice(&now.to_be_bytes());
    }

    /// Microseconds since the frame in `datagram` was sent.
    fn age(&self, datagram: &[u8]) -> Option<u64> {
        let object = ObjectDatagram::decode(datagram).ok()?;
        let ObjectContent::Payload(payload) = object.content else {
            return None;
        };
        let sent = u64::from_be_bytes(payload.get(..8)?.try_into().ok()?);
        Some((self.epoch.elapsed().as_nanos() as u64).saturating_sub(sent) / 1000)
    }
}

/// Sends a voice frame on `alias` every 20 ms from when the calls go
/// until they stop, starting `phase` into the interval.
async fn send_voice(session: Session, alias: u64, phase: Duration, calls: Arc<Calls>, up: bool) {
    while !calls.go.load(Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let start = tokio::time::Instant::now() + phase;
    let mut tick = tokio::time::interval_at(start, PACKET_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut payload = vec![0x55u8; VOICE_PAYLOAD];
    let mut group = 0;
    while !calls.stop.load(Ordering::Relaxed) {
        tick.tick().await;
        calls.stamp(&mut payload);
        let sent = session.send_object(&ObjectDatagram {
            track_alias: alias,
            group,
            object: 0,
            priority: None,
            properties: None,
            end_of_group: false,
            content: ObjectContent::Payload(&payload),
        });
        group += 1;
        if sent.is_ok() && calls.measuring.load(Ordering::Relaxed) {
            let counter = if up { &calls.up_sent } else { &calls.down_sent };
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Reads the voice arriving on `session` until the calls stop.
async fn hear_voice(session: Session, calls: Arc<Calls>, up: bool) {
    while !calls.stop.load(Ordering::Relaxed) {
        let read = tokio::time::timeout(Duration::from_millis(100), session.read_datagram());
        let Ok(datagram) = read.await else { continue };
        let Ok(datagram) = datagram else { return };
        if !calls.measuring.load(Ordering::Relaxed) {
            continue;
        }
        if let Some(micros) = calls.age(&datagram) {
            let (received, latency) = if up {
                (&calls.up_received, &calls.up_latency)
            } else {
                (&calls.down_received, &calls.down_latency)
            };
            received.fetch_add(1, Ordering::Relaxed);
            latency.add(micros);
        }
    }
}

/// One leg's device: waits for the server's voice, publishes its own, and
/// sends it once the calls go.
async fn device_leg(number: usize, session: Session, calls: Arc<Calls>, phase: Duration) {
    let waiting = Parameters {
        rendezvous_timeout: Some(1 << 40),
        ..Parameters::default()
    };
    let hearing = session.clone();
    let listening = calls.clone();
    tokio::spawn(async move {
        let subscribing = hearing.subscribe(device_namespace(number), b"voice".to_vec(), waiting);
        let Ok(_subscription) = subscribing.await else {
            return;
        };
        hear_voice(hearing, listening, false).await;
    });
    let alias = NEXT_ALIAS.fetch_add(1, Ordering::Relaxed);
    let publishing = session.publish(
        device_namespace(number),
        b"audio".to_vec(),
        alias,
        Parameters::default(),
        vec![],
    );
    let Ok(_publication) = publishing.await else {
        return;
    };
    send_voice(session, alias, phase, calls, true).await;
}

/// The server's side of one leg: publishes the voice to the device, once
/// the device's SUBSCRIBE waits at the relay, and sends it.
async fn server_leg(number: usize, server: Session, calls: Arc<Calls>, phase: Duration) {
    let alias = NEXT_ALIAS.fetch_add(1, Ordering::Relaxed);
    let publishing = server.publish(
        device_namespace(number),
        b"voice".to_vec(),
        alias,
        Parameters::default(),
        vec![],
    );
    let Ok(_publication) = publishing.await else {
        return;
    };
    calls.down_ready.fetch_add(1, Ordering::Relaxed);
    send_voice(server, alias, phase, calls, false).await;
}

/// A client endpoint on a socket of its own, on any address.
fn endpoint(buffer: usize) -> Result<Endpoint, Failure> {
    let socket = crate::socket_on(([0, 0, 0, 0], 0).into(), buffer)?;
    Ok(Endpoint::new(
        EndpointConfig::default(),
        None,
        socket,
        Arc::new(TokioRuntime),
    )?)
}

/// A device's configuration: its own certificate with `--auth 1`, and its
/// core named in its first connection ID.
fn device_config(
    number: usize,
    options: Options,
    shared: &ClientConfig,
    roots: &RootCertStore,
    issuer: &device_auth::pki::Issuer,
) -> Result<ClientConfig, Failure> {
    let idle = Duration::from_secs(options.keepalive * 3);
    let keepalive = Some(Duration::from_secs(options.keepalive));
    let mut config = if options.auth {
        let leaf = issuer
            .client(&device_name(number))
            .map_err(|error| error.to_string())?;
        moqt_quic::device_client_config(
            roots.clone(),
            transport(8, 8, idle, keepalive)?,
            leaf.certificate.clone(),
            leaf.private_key(),
        )?
    } else {
        shared.clone()
    };
    if options.cores > 1 {
        shared_port::to_core(&mut config, number % options.cores);
    }
    Ok(config)
}

pub async fn load(options: Options, control: SocketAddr, relay_ip: IpAddr) -> Result<(), Failure> {
    // The issuer, and the relay's certificate from it, naming it a core
    // relay; the devices trust the issuer.
    let issuer =
        Arc::new(device_auth::pki::Issuer::new("idle issuer").map_err(|error| error.to_string())?);
    let relay_leaf = issuer
        .server_role(device_auth::ServerRole::CoreRelay, "idle", "localhost")
        .map_err(|error| error.to_string())?;
    let mut host = Host::connect(control)?;
    host.file("issuer.der", &issuer.certificate())?;
    host.file("relay.der", &relay_leaf.certificate)?;
    host.file("relay.key", &relay_leaf.key)?;
    let mut arguments = vec![
        "start".to_string(),
        format!("--cores {}", options.cores),
        format!("--idle {}", options.keepalive * 3),
        "--cert {dir}/relay.der --key {dir}/relay.key".to_string(),
    ];
    if options.located {
        arguments.push("--name idle".to_string());
    }
    if options.auth {
        arguments.push("--device-issuer {dir}/issuer.der".to_string());
    }
    if options.relay_requests > 0 {
        arguments.push(format!("--requests-start {}", options.relay_requests));
    }
    if options.relay_streams > 0 {
        arguments.push(format!("--streams-start {}", options.relay_streams));
    }
    if let Some(bytes) = options.relay_buffer {
        arguments.push(format!("--receive-buffer {bytes}"));
    }
    let ready = host.ask(&arguments.join(" "))?;
    let listening: SocketAddr = ready
        .strip_prefix("READY ")
        .ok_or_else(|| format!("the relay host answered {ready:?}"))?
        .parse()?;
    let relay = SocketAddr::new(relay_ip, listening.port());
    let result = measure(options, &mut host, relay, issuer).await;
    let _ = host.ask("stop");
    result
}

async fn measure(
    options: Options,
    host: &mut Host,
    relay: SocketAddr,
    issuer: Arc<device_auth::pki::Issuer>,
) -> Result<(), Failure> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(issuer.certificate().to_vec()))?;
    let idle = Duration::from_secs(options.keepalive * 3);
    let keepalive = Some(Duration::from_secs(options.keepalive));
    let shared = client_config(roots.clone(), transport(8, 8, idle, keepalive)?)?;
    let endpoints = (0..options.sockets.max(1))
        .map(|_| endpoint(options.buffer))
        .collect::<Result<Vec<_>, _>>()?;
    let epoch = Instant::now();
    let before = host.sample()?;
    let load_before = crate::resident_bytes(std::process::id());

    // The devices, paced, at most `--concurrency` connecting at once.
    let connected = Arc::new(AtomicU64::new(0));
    let progress = {
        let connected = connected.clone();
        let devices = options.devices;
        tokio::spawn(async move {
            let started = Instant::now();
            loop {
                tokio::time::sleep(PROGRESS_EVERY).await;
                let count = connected.load(Ordering::Relaxed);
                eprintln!(
                    "progress: {count} of {devices} devices connected after {:.0} s",
                    started.elapsed().as_secs_f64()
                );
                if count as usize >= devices {
                    return;
                }
            }
        })
    };
    let started = Instant::now();
    let limit = Arc::new(Semaphore::new(options.concurrency));
    let mut connecting = Vec::with_capacity(options.devices);
    for number in 0..options.devices {
        if options.rate > 0 {
            let due = Duration::from_secs_f64(number as f64 / options.rate as f64);
            if let Some(wait) = due.checked_sub(started.elapsed()) {
                tokio::time::sleep(wait).await;
            }
        }
        let permit = limit.clone().acquire_owned().await?;
        let endpoint = endpoints[number % endpoints.len()].clone();
        let (shared, roots, issuer) = (shared.clone(), roots.clone(), issuer.clone());
        let connected = connected.clone();
        connecting.push(tokio::spawn(async move {
            let config = device_config(number, options, &shared, &roots, &issuer).ok()?;
            let connection = endpoint.connect_with(config, relay, "localhost").ok()?;
            let connection = connection.await.ok()?;
            let setup = if options.located {
                device_setup(number, options.auth)
            } else {
                Vec::new()
            };
            let session = Session::start(connection, Role::Client, setup).await;
            drop(permit);
            connected.fetch_add(1, Ordering::Relaxed);
            session.ok()
        }));
    }
    let (device_reached, mut reached) = mpsc::channel(1024);
    let mut sessions = Vec::with_capacity(options.devices);
    for (number, task) in connecting.into_iter().enumerate() {
        let session = task
            .await?
            .ok_or_else(|| format!("device {number} could not connect"))?;
        tokio::spawn(device(
            number,
            session.clone(),
            epoch,
            device_reached.clone(),
        ));
        sessions.push(session);
    }
    progress.abort();
    // Every device's SUBSCRIBE waits at the relay.
    let deadline = SUBSCRIBED_WITHIN
        + Duration::from_secs_f64(options.devices as f64 / options.rate.max(1) as f64);
    let mut last_said = Instant::now();
    loop {
        let sample = host.sample()?;
        if sample.waiting >= options.devices as u64 {
            break;
        }
        let lost = sessions
            .iter()
            .filter(|session| session.connection().close_reason().is_some())
            .count();
        if started.elapsed() > deadline || lost > 0 {
            return Err(format!(
                "{} of {} devices subscribed after {:.0} s; {lost} lost their session; \
                 relay_drops={}",
                sample.waiting,
                options.devices,
                started.elapsed().as_secs_f64(),
                sample.drops - before.drops,
            )
            .into());
        }
        if last_said.elapsed() >= PROGRESS_EVERY {
            eprintln!(
                "progress: {} of {} subscriptions waiting after {:.0} s",
                sample.waiting,
                options.devices,
                started.elapsed().as_secs_f64()
            );
            last_said = Instant::now();
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let connect_seconds = started.elapsed().as_secs_f64();
    let after_connect = host.sample()?;
    eprintln!(
        "progress: {} devices connected and subscribed in {connect_seconds:.0} s",
        options.devices
    );

    // Settle, then the memory and a quiet window.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let settled = host.sample()?;
    let load_memory = crate::resident_bytes(std::process::id()).saturating_sub(load_before);
    tokio::time::sleep(Duration::from_secs(options.window)).await;
    let quiet = host.sample()?;
    let idle_cpu = (quiet.cpu - settled.cpu) / options.window.max(1) as f64;
    let open = sessions
        .iter()
        .filter(|session| session.connection().close_reason().is_none())
        .count();
    eprintln!("progress: idle window done, {open} sessions open");

    // A server session on every core, as the call server holds.
    let server_config = {
        let leaf = issuer
            .server_role(device_auth::ServerRole::CallServer, "s1", "localhost")
            .map_err(|error| error.to_string())?;
        moqt_quic::server_client_config(
            roots.clone(),
            transport(4096, 4096, idle, keepalive)?,
            leaf.certificate.clone(),
            leaf.private_key(),
        )?
    };
    let mut servers = Vec::with_capacity(options.cores);
    for core in 0..options.cores {
        let mut config = server_config.clone();
        if options.cores > 1 {
            shared_port::to_core(&mut config, core);
        }
        let endpoint = &endpoints[core % endpoints.len()];
        let connection = endpoint.connect_with(config, relay, "localhost")?.await?;
        servers.push(Session::start(connection, Role::Client, vec![]).await?);
    }

    // Reach devices from the server, then the server from devices.
    let reach = options.reach.min(options.devices);
    let step = (options.devices / reach.max(1)).max(1);
    let total = reach * options.rounds;
    let mut down = Vec::with_capacity(total);
    let cpu_before = host.sample()?.cpu;
    for index in 0..if options.down { total } else { 0 } {
        if index > 0 && index % reach == 0 {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        let number = (index % reach) * step;
        let server = &servers[number % options.cores];
        send_signal(server, device_namespace(number), b"in", epoch).await?;
        down.push(reached.recv().await.ok_or("devices are gone")?);
    }
    let down_cpu = (host.sample()?.cpu - cpu_before) / total.max(1) as f64;
    let (server_reached, mut reached) = mpsc::channel(1024);
    let voices = Arc::new(AtomicU64::new(0));
    let mut tracks = Vec::with_capacity(servers.len());
    for server in &servers {
        let prefix = Namespace::new(["rs", "idle"]);
        tracks.push(
            server
                .subscribe_tracks(prefix, Parameters::default())
                .await?,
        );
        tokio::spawn(server_inbox(
            server.clone(),
            epoch,
            server_reached.clone(),
            voices.clone(),
        ));
    }
    let mut up = Vec::with_capacity(total);
    let cpu_before = host.sample()?.cpu;
    for index in 0..if options.up { total } else { 0 } {
        if index > 0 && index % reach == 0 {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        let number = (index % reach) * step;
        send_signal(&sessions[number], device_namespace(number), b"out", epoch).await?;
        up.push(reached.recv().await.ok_or("the server is gone")?);
    }
    let up_cpu = (host.sample()?.cpu - cpu_before) / total.max(1) as f64;
    down.sort_unstable();
    up.sort_unstable();
    eprintln!("progress: reached {reach} devices each way");

    // The calls: two legs each, on the first devices.
    let legs = (2 * options.calls).min(options.devices);
    let calls = Arc::new(Calls {
        epoch,
        go: AtomicBool::new(false),
        measuring: AtomicBool::new(false),
        stop: AtomicBool::new(false),
        up_ready: AtomicU64::new(0),
        down_ready: AtomicU64::new(0),
        up_sent: AtomicU64::new(0),
        up_received: AtomicU64::new(0),
        down_sent: AtomicU64::new(0),
        down_received: AtomicU64::new(0),
        up_latency: Histogram::new(),
        down_latency: Histogram::new(),
    });
    let mut voice_line = String::new();
    if legs > 0 {
        let waiting_before = host.sample()?.waiting;
        let phase = |number: usize| PACKET_INTERVAL.mul_f64(number as f64 / legs as f64);
        for (number, session) in sessions.iter().enumerate().take(legs) {
            tokio::spawn(device_leg(
                number,
                session.clone(),
                calls.clone(),
                phase(number),
            ));
        }
        for server in &servers {
            tokio::spawn(hear_voice(server.clone(), calls.clone(), true));
        }
        // The devices' SUBSCRIBEs for the voice wait at the relay, and the
        // server has taken their voice.
        let setup_started = Instant::now();
        loop {
            let waiting = host.sample()?.waiting;
            let taken = voices.load(Ordering::Relaxed);
            if waiting >= waiting_before + legs as u64 && taken >= legs as u64 {
                break;
            }
            if setup_started.elapsed() > SUBSCRIBED_WITHIN {
                return Err(format!(
                    "calls not set up: {} of {legs} voice subscriptions waiting, {taken} of \
                     {legs} voices taken",
                    waiting.saturating_sub(waiting_before)
                )
                .into());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        calls.up_ready.store(legs as u64, Ordering::Relaxed);
        for number in 0..legs {
            tokio::spawn(server_leg(
                number,
                servers[number % options.cores].clone(),
                calls.clone(),
                phase(number),
            ));
        }
        while calls.down_ready.load(Ordering::Relaxed) < legs as u64 {
            if setup_started.elapsed() > SUBSCRIBED_WITHIN {
                return Err(format!(
                    "calls not set up: {} of {legs} voices to the devices taken",
                    calls.down_ready.load(Ordering::Relaxed)
                )
                .into());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let setup_seconds = setup_started.elapsed().as_secs_f64();
        eprintln!("progress: {legs} voice legs set up in {setup_seconds:.1} s");
        calls.go.store(true, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(2)).await;
        let voice_before = host.sample()?;
        calls.measuring.store(true, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(options.call_seconds)).await;
        calls.measuring.store(false, Ordering::Relaxed);
        let voice_after = host.sample()?;
        // Let the last frames arrive before counting.
        tokio::time::sleep(Duration::from_millis(300)).await;
        calls.stop.store(true, Ordering::Relaxed);
        let seconds = options.call_seconds.max(1) as f64;
        let voice_cpu = (voice_after.cpu - voice_before.cpu) / seconds;
        let up_sent = calls.up_sent.load(Ordering::Relaxed);
        let down_sent = calls.down_sent.load(Ordering::Relaxed);
        let ratio = |received: &AtomicU64, sent: u64| {
            received.load(Ordering::Relaxed) as f64 / sent.max(1) as f64
        };
        voice_line = format!(
            " calls={} legs={legs} call_seconds={} call_setup_s={setup_seconds:.1} \
             voice_in_per_s={:.0} voice_cpu={voice_cpu:.4} voice_us_per_datagram={:.2} \
             up_delivered={:.4} up_p50_ms={:.2} up_p99_ms={:.2} \
             down_delivered={:.4} down_p50_ms={:.2} down_p99_ms={:.2} voice_drops={}",
            options.calls,
            options.call_seconds,
            (up_sent + down_sent) as f64 / seconds,
            (voice_cpu - idle_cpu) * seconds / (up_sent + down_sent).max(1) as f64 * 1e6,
            ratio(&calls.up_received, up_sent),
            calls.up_latency.percentile(0.50),
            calls.up_latency.percentile(0.99),
            ratio(&calls.down_received, down_sent),
            calls.down_latency.percentile(0.50),
            calls.down_latency.percentile(0.99),
            voice_after.drops - voice_before.drops,
        );
    }

    tokio::time::sleep(Duration::from_secs(3)).await;
    let end = host.sample()?;
    let devices = options.devices as f64;
    println!(
        "RESULT network devices={} cores={} sockets={} rate={} keepalive={} window={} \
         open={open} located={} auth={} connect_per_s={:.0} connect_cpu_us={:.0} \
         connect_drops={} relay_kb_per_device={:.2} load_kb_per_device={:.2} \
         idle_cpu={idle_cpu:.4} idle_us_per_device_s={:.3} \
         reached={reach} rounds={} down_p50_ms={:.2} down_p99_ms={:.2} down_cpu_us={:.0} \
         up_p50_ms={:.2} up_p99_ms={:.2} up_cpu_us={:.0} \
         relay_kb_per_device_after={:.2}{voice_line}",
        options.devices,
        options.cores,
        options.sockets,
        options.rate,
        options.keepalive,
        options.window,
        u8::from(options.located),
        u8::from(options.auth),
        devices / connect_seconds,
        (after_connect.cpu - before.cpu) / devices * 1e6,
        after_connect.drops - before.drops,
        settled.memory.saturating_sub(before.memory) as f64 / devices / 1024.0,
        load_memory as f64 / devices / 1024.0,
        idle_cpu / devices * 1e6,
        options.rounds,
        percentile(&down, 0.50),
        percentile(&down, 0.99),
        down_cpu * 1e6,
        percentile(&up, 0.50),
        percentile(&up, 0.99),
        up_cpu * 1e6,
        end.memory.saturating_sub(before.memory) as f64 / devices / 1024.0,
    );
    drop(tracks);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_waiting_subscriptions_are_read_from_each_cores_line() {
        let line = "core 3: Stats { sessions: 2, tracks: 0, waiting: 120, namespaces: 0 }";
        assert_eq!(waiting_of(line), Some(("3".to_string(), 120)));
        let one_core = "Stats { sessions: 0, tracks: 0, waiting: 7 }";
        assert_eq!(waiting_of(one_core), Some((String::new(), 7)));
        assert_eq!(waiting_of("receive buffer: 8192 KB"), None);
        assert_eq!(waiting_of("cores pinned to CPUs [1, 2, 3]"), None);
    }

    #[test]
    fn files_cross_the_control_port_as_hex() {
        let bytes: Vec<u8> = (0..=255).collect();
        assert_eq!(unhex(&hex(&bytes)).unwrap(), bytes);
        assert!(unhex("abc").is_err());
        assert!(unhex("zz").is_err());
    }

    #[test]
    fn the_histogram_gives_percentiles_to_ten_microseconds() {
        let histogram = Histogram::new();
        for micros in 0..1000 {
            histogram.add(micros);
        }
        assert!((histogram.percentile(0.50) - 0.50).abs() <= 0.011);
        assert!((histogram.percentile(0.99) - 0.99).abs() <= 0.011);
        // Beyond a second, the last bucket.
        histogram.add(5_000_000);
        assert!(histogram.percentile(1.0) >= 1000.0);
        assert_eq!(Histogram::new().percentile(0.5), 0.0);
    }
}
