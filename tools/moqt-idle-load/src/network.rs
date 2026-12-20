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
//! `stop` ends it with SIGKILL, as a crash would, as does the end of the
//! control connection; `term` with SIGTERM, a clean stop that closes every
//! session. For the drain between two servers (`drain`): `start-location
//! ARGUMENTS` runs the `location-server` program instead; `drain` sends
//! SIGTERM and answers at once, so the relay drains while it is sampled;
//! a sample of a program that has ended answers `SAMPLE -`; `said`
//! answers the relay's last `drained:` line. A sample also gives each CPU's busy and interrupt time on the
//! relay's server (`/proc/stat`), so a relay pinned to one CPU shows what
//! the kernel took on the others.
//!
//! The load makes an issuer and the relay's certificate, starts the relay
//! with `--cores`, and connects the devices from `--sockets` sockets, at
//! `--rate` a second, device `n` on core `n mod cores` (named in its
//! first connection ID), each with its own certificate from the issuer
//! with `--auth 1`. A server session per core stands in for the call
//! server. After the idle window and the reaching, `--calls N` runs N
//! calls as 2N voice legs on the first 2N devices: each leg sends a
//! datagram every 20 ms to the server and gets one every 20 ms from it,
//! for `--call-seconds`. `--calls` and `--call-seconds` may be lists
//! (`300,600,900` and `600,60`, the last time kept for the steps after):
//! each step runs on devices of its own and prints its RESULT line, with
//! the relay's memory and CPU every minute meanwhile.
//!
//! Every device connects again when its session ends, by the devices'
//! reconnect rule: after a random wait spread evenly over a window that
//! starts at `--reconnect-start-ms` (5,000) and doubles after every wait
//! up to `--reconnect-max-ms` (60,000); it starts again only after a
//! session that lasted longer than `--window-reset-after` seconds (60),
//! and a try with no session after `--handshake-limit-ms` (10,000) has
//! failed. `--idle` sets the idle time of both ends apart from
//! `--keepalive` (three keep-alives by default). This holds also while
//! the devices first connect: the RESULT says how many held their
//! subscription by the deadline (`subscribed`) and how many lost their
//! session and came back meanwhile (`connect_reconnected`).
//! `--restart kill,term` then stops the
//! relay that many times, by SIGKILL (the devices notice when their idle
//! time runs out) or by SIGTERM (the relay closes every session at once),
//! starts it again at once, and measures how the devices come back: when
//! the first, half, 90 %, 99 % and all of them hold their subscription
//! again, the tries and failed tries, the relay's CPU and the kernel's
//! drops, within `--back-within` seconds (900). Then the server sessions
//! connect again and the first step's calls run for `--after-seconds`
//! (60).

use crate::{
    device, device_name, device_namespace, device_setup, percentile, send_signal, server_inbox,
    Failure, Options, NEXT_ALIAS, SUBSCRIBED_WITHIN,
};
use moqt::session::Role;
use moqt::{Namespace, ObjectContent, ObjectDatagram, Parameters};
use moqt_quic::{shared_port, transport, Session, TrackWatch};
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

/// A step of calls that delivers less than this share of the voice either
/// way is the last one: the relay is past what it carries.
const OVERLOADED: f64 = 0.99;

/// A voice frame every 20 ms.
pub(crate) const PACKET_INTERVAL: Duration = Duration::from_millis(20);
/// The bytes of a voice frame, the first 8 the time it was sent.
pub(crate) const VOICE_PAYLOAD: usize = 120;
/// How often the load says how far it is.
const PROGRESS_EVERY: Duration = Duration::from_secs(10);

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn unhex(text: &str) -> Result<Vec<u8>, Failure> {
    if !text.len().is_multiple_of(2) {
        return Err("odd hex".into());
    }
    (0..text.len())
        .step_by(2)
        .map(|at| Ok(u8::from_str_radix(&text[at..at + 2], 16)?))
        .collect()
}

/// CPU seconds all of a process's threads have run so far.
pub(crate) fn all_threads_cpu(pid: u32) -> f64 {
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
    /// The relay's last `drained:` line.
    drained: Arc<Mutex<Option<String>>>,
}

impl Running {
    fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// SIGTERM, then waits for the relay to end, at most 30 s before
    /// SIGKILL.
    fn terminate(mut self) {
        // SAFETY: a signal to our own child, which has not been waited for.
        unsafe { libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM) };
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        self.stop();
    }
}

/// The most CPUs a sample reports.
const CPUS: usize = 4;

/// Each CPU's busy and interrupt seconds since boot, from `/proc/stat`:
/// busy is everything but idle and I/O wait, interrupt the hard and soft
/// interrupts, where the kernel does its network work.
fn cpu_times() -> Vec<(f64, f64)> {
    let Ok(stat) = std::fs::read_to_string("/proc/stat") else {
        return Vec::new();
    };
    cpu_times_of(&stat)
}

fn cpu_times_of(stat: &str) -> Vec<(f64, f64)> {
    // USER_HZ, 100 on Linux.
    const TICKS: f64 = 100.0;
    stat.lines()
        .filter(|line| {
            line.strip_prefix("cpu")
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        })
        .take(CPUS)
        .map(|line| {
            let ticks: Vec<f64> = line
                .split_whitespace()
                .skip(1)
                .map(|word| word.parse().unwrap_or(0.0))
                .collect();
            let at = |index: usize| ticks.get(index).copied().unwrap_or(0.0);
            // user nice system idle iowait irq softirq steal
            let busy = at(0) + at(1) + at(2) + at(5) + at(6) + at(7);
            (busy / TICKS, (at(5) + at(6)) / TICKS)
        })
        .collect()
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

/// Routes `address` nowhere (`cut`) or takes that route away (`join`):
/// nothing this server sends reaches it.
fn route_nowhere(add: bool, address: std::net::IpAddr) -> Result<(), Failure> {
    let route = match address {
        std::net::IpAddr::V4(_) => format!("{address}/32"),
        std::net::IpAddr::V6(_) => format!("{address}/128"),
    };
    let verb = if add { "add" } else { "del" };
    let status = std::process::Command::new("ip")
        .args(["route", verb, "blackhole", &route])
        .status()?;
    if !status.success() {
        return Err(format!("ip route {verb} blackhole {route}: {status}").into());
    }
    Ok(())
}

fn serve(stream: TcpStream, listen: SocketAddr, files: &std::path::Path) -> Result<(), Failure> {
    let mut reply = stream.try_clone()?;
    let mut running: Option<Running> = None;
    // Addresses routed nowhere: joined again when the conductor goes.
    let mut cut: Vec<std::net::IpAddr> = Vec::new();
    let result = (|| -> Result<(), Failure> {
        for line in BufReader::new(stream).lines() {
            let line = line?;
            let mut words = line.split_whitespace();
            match words.next() {
                Some("cut") => {
                    let address = words.next().ok_or("cut without an address")?.parse()?;
                    route_nowhere(true, address)?;
                    cut.push(address);
                    writeln!(reply, "CUT")?;
                }
                Some("join") => {
                    let address = words.next().ok_or("join without an address")?.parse()?;
                    route_nowhere(false, address)?;
                    cut.retain(|other| *other != address);
                    writeln!(reply, "JOINED")?;
                }
                Some("file") => {
                    let name = words.next().ok_or("file without a name")?;
                    if name.contains('/') || name.starts_with('.') {
                        return Err(format!("not a file name: {name}").into());
                    }
                    std::fs::write(files.join(name), unhex(words.next().unwrap_or(""))?)?;
                    writeln!(reply, "OK")?;
                }
                Some(command @ ("start" | "start-location")) => {
                    if let Some(old) = running.take() {
                        old.stop();
                    }
                    let place = files.to_string_lossy();
                    let arguments: Vec<String> =
                        words.map(|word| word.replace("{dir}", &place)).collect();
                    let program = match command {
                        "start" => "moqt-relay",
                        _ => "location-server",
                    };
                    let started = start_relay(listen, program, &arguments)?;
                    writeln!(reply, "READY {}", started.1)?;
                    running = Some(started.0);
                }
                Some("drain") => {
                    let relay = running.as_ref().ok_or("drain before start")?;
                    // SAFETY: a signal to our own child, not waited for yet.
                    unsafe { libc::kill(relay.child.id() as libc::pid_t, libc::SIGTERM) };
                    writeln!(reply, "DRAINING")?;
                }
                Some("said") => {
                    let line = running
                        .as_ref()
                        .and_then(|relay| relay.drained.lock().ok()?.clone());
                    writeln!(reply, "SAID {}", line.as_deref().unwrap_or("-"))?;
                }
                Some("sample")
                    if running
                        .as_mut()
                        .is_none_or(|relay| !matches!(relay.child.try_wait(), Ok(None))) =>
                {
                    writeln!(reply, "SAMPLE -")?;
                }
                Some("sample") => {
                    let relay = running.as_ref().ok_or("sample before start")?;
                    let pid = relay.child.id();
                    let waiting: u64 = relay
                        .waiting
                        .lock()
                        .map(|cores| cores.values().sum())
                        .unwrap_or(0);
                    let cpus: Vec<String> = cpu_times()
                        .iter()
                        .map(|(busy, interrupts)| format!("{busy:.2}/{interrupts:.2}"))
                        .collect();
                    writeln!(
                        reply,
                        "SAMPLE {} {:.6} {} {waiting} {}",
                        crate::resident_bytes(pid),
                        all_threads_cpu(pid),
                        crate::relay_drops(relay.port),
                        if cpus.is_empty() {
                            "-".to_string()
                        } else {
                            cpus.join(",")
                        },
                    )?;
                }
                Some("stop") => {
                    if let Some(old) = running.take() {
                        old.stop();
                    }
                    writeln!(reply, "STOPPED")?;
                }
                Some("term") => {
                    if let Some(old) = running.take() {
                        old.terminate();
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
    for address in cut {
        if let Err(error) = route_nowhere(false, address) {
            eprintln!("control: {error}");
        }
    }
    result
}

/// A count in one of the relay's `Stats { ... }` lines: `field: N`.
fn field_of(line: &str, field: &str) -> Option<u64> {
    line.split(&format!(" {field}: "))
        .nth(1)?
        .split([',', ' '])
        .next()?
        .parse()
        .ok()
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
fn start_relay(
    listen: SocketAddr,
    program: &str,
    arguments: &[String],
) -> Result<(Running, SocketAddr), Failure> {
    let program = std::env::current_exe()?.with_file_name(program);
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
    let drained = Arc::new(Mutex::new(None));
    let (reported, said) = (waiting.clone(), drained.clone());
    let port = address.port();
    std::thread::spawn(move || {
        let mut handshakes: BTreeMap<String, [u64; 3]> = BTreeMap::new();
        for line in lines.map_while(Result::ok) {
            if let (Some((core, count)), Ok(mut cores)) = (waiting_of(&line), reported.lock()) {
                // Each core's handshakes, once they change.
                let now = ["handshakes", "handshakes_refused", "handshakes_late"]
                    .map(|field| field_of(&line, field).unwrap_or(0));
                if handshakes.get(&core) != Some(&now)
                    && (now != [0; 3] || handshakes.contains_key(&core))
                {
                    eprintln!(
                        "relay {port}: core {core} handshakes={} refused={} late={}",
                        now[0], now[1], now[2]
                    );
                    handshakes.insert(core.clone(), now);
                }
                cores.insert(core, count);
                continue;
            }
            // What else the relay says, each line with its port.
            eprintln!("relay {port}: {line}");
            if line.starts_with("drained: ") {
                if let Ok(mut said) = said.lock() {
                    *said = Some(line);
                }
            }
        }
    });
    let running = Running {
        child,
        port: address.port(),
        waiting,
        drained,
    };
    Ok((running, address))
}

/// The load's end of the control port.
pub(crate) struct Host {
    writer: TcpStream,
    reader: BufReader<TcpStream>,
}

/// One sample of the relay.
#[derive(Clone, Copy, Default)]
pub(crate) struct Sample {
    pub(crate) memory: u64,
    pub(crate) cpu: f64,
    pub(crate) drops: u64,
    /// Subscriptions waiting for a publisher, all cores.
    pub(crate) waiting: u64,
    /// The relay server's first CPUs: busy and interrupt seconds since
    /// boot.
    pub(crate) cpus: [(f64, f64); CPUS],
    pub(crate) count: usize,
}

impl Sample {
    /// Each CPU's busy and interrupt share between `earlier` and this
    /// sample, `seconds` apart, as `busy=0.12,0.97 interrupts=0.10,0.01`.
    fn cpu_split(&self, earlier: &Sample, seconds: f64) -> String {
        let seconds = seconds.max(0.001);
        let share = |pick: fn(&(f64, f64)) -> f64| {
            (0..self.count.min(earlier.count))
                .map(|cpu| {
                    let used = pick(&self.cpus[cpu]) - pick(&earlier.cpus[cpu]);
                    format!("{:.3}", used / seconds)
                })
                .collect::<Vec<_>>()
                .join(",")
        };
        format!(
            "cpus_busy={} cpus_interrupts={}",
            share(|cpu| cpu.0),
            share(|cpu| cpu.1)
        )
    }
}

impl Host {
    pub(crate) fn connect(control: SocketAddr) -> Result<Self, Failure> {
        let writer = TcpStream::connect(control)?;
        let reader = BufReader::new(writer.try_clone()?);
        Ok(Self { writer, reader })
    }

    pub(crate) fn ask(&mut self, command: &str) -> Result<String, Failure> {
        writeln!(self.writer, "{command}")?;
        let mut line = String::new();
        self.reader.read_line(&mut line)?;
        Ok(line.trim().to_string())
    }

    pub(crate) fn file(&mut self, name: &str, bytes: &[u8]) -> Result<(), Failure> {
        match self.ask(&format!("file {name} {}", hex(bytes)))?.as_str() {
            "OK" => Ok(()),
            other => Err(format!("the relay host answered {other:?}").into()),
        }
    }

    pub(crate) fn sample(&mut self) -> Result<Sample, Failure> {
        let line = self.ask("sample")?;
        Self::parse_sample(&line)
    }

    /// A sample, or `None` once the program has ended (`SAMPLE -`).
    pub(crate) fn sample_if_running(&mut self) -> Result<Option<Sample>, Failure> {
        let line = self.ask("sample")?;
        if line == "SAMPLE -" {
            return Ok(None);
        }
        Self::parse_sample(&line).map(Some)
    }

    fn parse_sample(line: &str) -> Result<Sample, Failure> {
        let numbers: Vec<&str> = line
            .strip_prefix("SAMPLE ")
            .ok_or_else(|| format!("the relay host answered {line:?}"))?
            .split_whitespace()
            .collect();
        let [memory, cpu, drops, waiting, cpus] = numbers[..] else {
            return Err(format!("a sample of {} numbers", numbers.len()).into());
        };
        let mut sample = Sample {
            memory: memory.parse()?,
            cpu: cpu.parse()?,
            drops: drops.parse()?,
            waiting: waiting.parse()?,
            ..Sample::default()
        };
        for (at, times) in cpus.split(',').filter(|times| *times != "-").enumerate() {
            let (busy, interrupts) = times.split_once('/').ok_or("a CPU without its times")?;
            if at < CPUS {
                sample.cpus[at] = (busy.parse()?, interrupts.parse()?);
                sample.count = at + 1;
            }
        }
        Ok(sample)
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
pub(crate) fn endpoint(buffer: usize) -> Result<Endpoint, Failure> {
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
    let idle = Duration::from_secs(options.idle_seconds());
    let keepalive = Some(Duration::from_secs(options.keepalive));
    let mut config = if options.auth {
        let leaf = issuer
            .client(&device_name(number))
            .map_err(|error| error.to_string())?;
        moqt_quic::device_client_config(
            roots.clone(),
            transport(8, 8, idle, keepalive)?,
            Some((leaf.certificate.clone(), leaf.private_key())),
            options.key_exchange,
        )?
    } else {
        shared.clone()
    };
    if options.cores > 1 {
        shared_port::to_core(&mut config, number % options.cores);
    }
    Ok(config)
}

/// What a load does after the idle window and the reaching.
pub struct Plan {
    /// The calls in steps: each step's calls and how long they run, in
    /// seconds.
    pub steps: Vec<(usize, u64)>,
    /// How the relay is stopped each time before it starts again.
    pub restarts: Vec<Restart>,
    /// The devices' reconnect rule: a random wait spread
    /// evenly over a window that starts here and doubles after every wait
    /// up to `window_max`.
    pub window_start: Duration,
    pub window_max: Duration,
    /// The window starts again only after a session that lasted longer
    /// than this; otherwise it keeps doubling.
    pub window_reset_after: Duration,
    /// A try that has no session after this has failed.
    pub handshake_limit: Duration,
    /// How long the devices may take to come back after a stop.
    pub back_within: Duration,
    /// How long the first step's calls run after each restart.
    pub after_seconds: u64,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            steps: Vec::new(),
            restarts: Vec::new(),
            window_start: Duration::from_secs(5),
            window_max: Duration::from_secs(60),
            window_reset_after: Duration::from_secs(60),
            handshake_limit: Duration::from_secs(10),
            back_within: Duration::from_secs(900),
            after_seconds: 60,
        }
    }
}

/// How the relay is stopped before it starts again.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Restart {
    /// SIGKILL, as a crash: the devices notice when their idle time runs
    /// out.
    Kill,
    /// SIGTERM: the relay closes every session as it stops.
    Term,
}

impl Restart {
    pub fn parse(word: &str) -> Result<Self, Failure> {
        match word {
            "kill" => Ok(Self::Kill),
            "term" => Ok(Self::Term),
            other => Err(format!("unknown restart {other:?}: kill or term").into()),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Kill => "kill",
            Self::Term => "term",
        }
    }

    /// The relay host's command.
    fn command(self) -> &'static str {
        match self {
            Self::Kill => "stop",
            Self::Term => "term",
        }
    }
}

/// The calls and how long they run, from `--calls` and `--call-seconds`
/// as lists: the last time is kept for the steps after it.
pub fn steps_of(calls: &str, seconds: &str) -> Result<Vec<(usize, u64)>, Failure> {
    let seconds = seconds
        .split(',')
        .map(str::parse)
        .collect::<Result<Vec<u64>, _>>()?;
    calls
        .split(',')
        .enumerate()
        .map(|(at, count)| {
            let time = seconds.get(at).or(seconds.last()).copied().unwrap_or(20);
            Ok((count.parse()?, time))
        })
        .filter(|step: &Result<(usize, u64), Failure>| !matches!(step, Ok((0, _))))
        .collect()
}

/// A wait spread evenly over `window`, different for each device and try.
pub(crate) fn spread(number: usize, salt: u64, window: Duration) -> Duration {
    // splitmix64 over the device and the salt.
    let mut z = ((number as u64) << 32 ^ salt).wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    let micros = window.as_micros().max(1) as u64;
    Duration::from_micros(z % micros)
}

/// The devices as they stand: each one's session now, and how their
/// reconnects went.
struct Fleet {
    sessions: Vec<Mutex<Option<Session>>>,
    attempts: AtomicU64,
    failed: AtomicU64,
    back: AtomicU64,
    /// The widest reconnect window any device reached, in milliseconds.
    widest_ms: AtomicU64,
}

impl Fleet {
    fn session(&self, number: usize) -> Option<Session> {
        self.sessions.get(number)?.lock().ok()?.clone()
    }

    fn open(&self) -> usize {
        (0..self.sessions.len())
            .filter(|number| {
                self.session(*number)
                    .is_some_and(|session| session.connection().close_reason().is_none())
            })
            .count()
    }
}

/// Connects device `number` and opens its MoQT session.
async fn connect_device(
    number: usize,
    endpoint: &Endpoint,
    config: ClientConfig,
    relay: SocketAddr,
    options: Options,
) -> Result<Session, Failure> {
    let connection = endpoint.connect_with(config, relay, "localhost")?.await?;
    let setup = if options.located {
        device_setup(number, options.auth)
    } else {
        Vec::new()
    };
    Ok(Session::start(connection, Role::Client, setup).await?)
}

/// What a device needs to connect again.
struct Way {
    endpoint: Endpoint,
    config: ClientConfig,
    relay: SocketAddr,
    options: Options,
    window_start: Duration,
    window_max: Duration,
    window_reset_after: Duration,
    handshake_limit: Duration,
}

/// One device for the whole run: holds its signal SUBSCRIBE (`device`),
/// and when its session ends connects again by the reconnect rule.
async fn device_life(
    number: usize,
    mut session: Session,
    way: Way,
    fleet: Arc<Fleet>,
    epoch: Instant,
    reached: mpsc::Sender<u64>,
) {
    let mut window = way.window_start;
    loop {
        let connected = Instant::now();
        device(number, session.clone(), epoch, reached.clone()).await;
        session.connection().closed().await;
        let mut lasted = connected.elapsed();
        session = loop {
            // The window starts again only after a session that lasted
            // long enough; a try that fails or a session that ends soon
            // after keeps it, and it doubles after every wait.
            if lasted > way.window_reset_after {
                window = way.window_start;
            }
            let salt = epoch.elapsed().as_nanos() as u64;
            let wait = spread(number, salt, window);
            window = (window * 2).min(way.window_max);
            fleet
                .widest_ms
                .fetch_max(window.as_millis() as u64, Ordering::Relaxed);
            tokio::time::sleep(wait).await;
            fleet.attempts.fetch_add(1, Ordering::Relaxed);
            let config = way.config.clone();
            let connecting = connect_device(number, &way.endpoint, config, way.relay, way.options);
            match tokio::time::timeout(way.handshake_limit, connecting).await {
                Ok(Ok(session)) => break session,
                _ => {
                    fleet.failed.fetch_add(1, Ordering::Relaxed);
                    lasted = Duration::ZERO;
                }
            }
        };
        if let Ok(mut slot) = fleet.sessions[number].lock() {
            *slot = Some(session.clone());
        }
        fleet.back.fetch_add(1, Ordering::Relaxed);
    }
}

/// The server sessions, one on every core, as the call server holds; once
/// they `watch`, each asks for the devices' tracks by prefix, and the
/// requests are kept while the sessions last.
struct Servers {
    sessions: Vec<Session>,
    tracks: Vec<TrackWatch>,
    /// Device voices the servers took.
    voices: Arc<AtomicU64>,
}

impl Servers {
    /// Asks for the devices' tracks on every server session, and takes
    /// what they publish; signals are reported to `reached`.
    async fn watch(&mut self, epoch: Instant, reached: mpsc::Sender<u64>) -> Result<(), Failure> {
        for server in &self.sessions {
            let prefix = Namespace::new(["rs", "idle"]);
            self.tracks.push(
                server
                    .subscribe_tracks(prefix, Parameters::default())
                    .await?,
            );
            tokio::spawn(server_inbox(
                server.clone(),
                epoch,
                reached.clone(),
                self.voices.clone(),
            ));
        }
        Ok(())
    }
}

async fn servers_up(
    options: Options,
    endpoints: &[Endpoint],
    relay: SocketAddr,
    config: &ClientConfig,
) -> Result<Servers, Failure> {
    let mut sessions = Vec::with_capacity(options.cores);
    for core in 0..options.cores {
        let mut config = config.clone();
        if options.cores > 1 {
            shared_port::to_core(&mut config, core);
        }
        let endpoint = &endpoints[core % endpoints.len()];
        let connection = endpoint.connect_with(config, relay, "localhost")?.await?;
        sessions.push(Session::start(connection, Role::Client, vec![]).await?);
    }
    Ok(Servers {
        sessions,
        tracks: Vec::new(),
        voices: Arc::new(AtomicU64::new(0)),
    })
}

/// Where a run is, for the steps of calls and the restarts.
struct Run<'a> {
    options: Options,
    host: &'a mut Host,
    fleet: Arc<Fleet>,
    epoch: Instant,
    idle_cpu: f64,
    /// The next device a step of calls takes.
    next: usize,
}

impl Run<'_> {
    /// `count` calls, two voice legs each, on devices of their own, for
    /// `seconds`: their RESULT line, and the share of the voice delivered
    /// in the direction that lost most.
    async fn calls(
        &mut self,
        label: &str,
        count: usize,
        seconds: u64,
        servers: &Servers,
    ) -> Result<(String, f64), Failure> {
        let options = self.options;
        let back_before = self.fleet.back.load(Ordering::Relaxed);
        let legs = (2 * count).min(options.devices);
        if self.next + legs > options.devices {
            self.next = 0;
        }
        let first = self.next;
        self.next += legs;
        let calls = Arc::new(Calls {
            epoch: self.epoch,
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
        let waiting_before = self.host.sample()?.waiting;
        let voices_before = servers.voices.load(Ordering::Relaxed);
        let phase = |at: usize| PACKET_INTERVAL.mul_f64(at as f64 / legs as f64);
        for at in 0..legs {
            let number = first + at;
            let session = self
                .fleet
                .session(number)
                .ok_or_else(|| format!("device {number} has no session"))?;
            tokio::spawn(device_leg(number, session, calls.clone(), phase(at)));
        }
        for server in &servers.sessions {
            tokio::spawn(hear_voice(server.clone(), calls.clone(), true));
        }
        // The devices' SUBSCRIBEs for the voice wait at the relay, and the
        // server has taken their voice.
        let setup_started = Instant::now();
        loop {
            let waiting = self.host.sample()?.waiting;
            let taken = servers.voices.load(Ordering::Relaxed) - voices_before;
            if waiting >= waiting_before + legs as u64 && taken >= legs as u64 {
                break;
            }
            if setup_started.elapsed() > SUBSCRIBED_WITHIN {
                calls.stop.store(true, Ordering::Relaxed);
                return Err(format!(
                    "{label}: calls not set up: {} of {legs} voice subscriptions waiting, \
                     {taken} of {legs} voices taken",
                    waiting.saturating_sub(waiting_before)
                )
                .into());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        calls.up_ready.store(legs as u64, Ordering::Relaxed);
        for at in 0..legs {
            let number = first + at;
            let server = servers.sessions[number % options.cores].clone();
            tokio::spawn(server_leg(number, server, calls.clone(), phase(at)));
        }
        while calls.down_ready.load(Ordering::Relaxed) < legs as u64 {
            if setup_started.elapsed() > SUBSCRIBED_WITHIN {
                calls.stop.store(true, Ordering::Relaxed);
                return Err(format!(
                    "{label}: calls not set up: {} of {legs} voices to the devices taken",
                    calls.down_ready.load(Ordering::Relaxed)
                )
                .into());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let setup_seconds = setup_started.elapsed().as_secs_f64();
        eprintln!("progress: {label}: {legs} voice legs set up in {setup_seconds:.1} s");
        calls.go.store(true, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(2)).await;
        let voice_before = self.host.sample()?;
        let measured = Instant::now();
        calls.measuring.store(true, Ordering::Relaxed);
        // A line a minute: the relay's memory, CPU and how the voice fares.
        let mut last = voice_before;
        let mut left = seconds;
        while left > 0 {
            let chunk = left.min(60);
            tokio::time::sleep(Duration::from_secs(chunk)).await;
            left -= chunk;
            if left > 0 {
                let now = self.host.sample()?;
                let ratio = |received: &AtomicU64, sent: &AtomicU64| {
                    received.load(Ordering::Relaxed) as f64
                        / sent.load(Ordering::Relaxed).max(1) as f64
                };
                eprintln!(
                    "progress: {label}: {:.0} s, relay {:.0} MiB, cpu {:.3}, {}, \
                     up {:.4} down {:.4}, drops {}",
                    measured.elapsed().as_secs_f64(),
                    now.memory as f64 / 1048576.0,
                    (now.cpu - last.cpu) / chunk as f64,
                    now.cpu_split(&last, chunk as f64),
                    ratio(&calls.up_received, &calls.up_sent),
                    ratio(&calls.down_received, &calls.down_sent),
                    now.drops - voice_before.drops,
                );
                last = now;
            }
        }
        calls.measuring.store(false, Ordering::Relaxed);
        let voice_after = self.host.sample()?;
        let elapsed = measured.elapsed().as_secs_f64();
        // Let the last frames arrive before counting.
        tokio::time::sleep(Duration::from_millis(300)).await;
        calls.stop.store(true, Ordering::Relaxed);
        let seconds = seconds.max(1) as f64;
        let voice_cpu = (voice_after.cpu - voice_before.cpu) / elapsed;
        let up_sent = calls.up_sent.load(Ordering::Relaxed);
        let down_sent = calls.down_sent.load(Ordering::Relaxed);
        let ratio = |received: &AtomicU64, sent: u64| {
            received.load(Ordering::Relaxed) as f64 / sent.max(1) as f64
        };
        // The calls end before the next step: their tracks go.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let delivered =
            ratio(&calls.up_received, up_sent).min(ratio(&calls.down_received, down_sent));
        // Devices that lost their session during the step and came back.
        let reconnected = self.fleet.back.load(Ordering::Relaxed) - back_before;
        let line = format!(
            "RESULT calls step={label} calls={count} legs={legs} call_seconds={seconds:.0} \
             call_setup_s={setup_seconds:.1} voice_in_per_s={:.0} voice_cpu={voice_cpu:.4} \
             voice_us_per_datagram={:.2} \
             up_delivered={:.4} up_p50_ms={:.2} up_p99_ms={:.2} up_max_ms={:.2} \
             down_delivered={:.4} down_p50_ms={:.2} down_p99_ms={:.2} down_max_ms={:.2} \
             voice_drops={} relay_kb_per_device={:.2} reconnected={reconnected} {}",
            (up_sent + down_sent) as f64 / seconds,
            (voice_cpu - self.idle_cpu) * seconds / (up_sent + down_sent).max(1) as f64 * 1e6,
            ratio(&calls.up_received, up_sent),
            calls.up_latency.percentile(0.50),
            calls.up_latency.percentile(0.99),
            calls.up_latency.percentile(1.0),
            ratio(&calls.down_received, down_sent),
            calls.down_latency.percentile(0.50),
            calls.down_latency.percentile(0.99),
            calls.down_latency.percentile(1.0),
            voice_after.drops - voice_before.drops,
            voice_after.memory as f64 / options.devices as f64 / 1024.0,
            voice_after.cpu_split(&voice_before, elapsed),
        );
        Ok((line, delivered))
    }

    /// Stops the relay as `restart` says, starts it again with `start`,
    /// and waits for the devices to come back: its RESULT line.
    async fn restart(
        &mut self,
        restart: Restart,
        start: &str,
        back_within: Duration,
    ) -> Result<String, Failure> {
        let devices = self.options.devices as u64;
        let (attempts, failed, back) = (
            self.fleet.attempts.load(Ordering::Relaxed),
            self.fleet.failed.load(Ordering::Relaxed),
            self.fleet.back.load(Ordering::Relaxed),
        );
        eprintln!("progress: restart {}: stopping the relay", restart.name());
        let asked = Instant::now();
        let stopped = self.host.ask(restart.command())?;
        if stopped != "STOPPED" {
            return Err(format!("the relay host answered {stopped:?}").into());
        }
        let stop_seconds = asked.elapsed().as_secs_f64();
        let stopped_at = Instant::now();
        let ready = self.host.ask(start)?;
        if !ready.starts_with("READY ") {
            return Err(format!("the relay host answered {ready:?}").into());
        }
        let started = self.host.sample()?;
        // When the first device, half, 90 %, 99 % and all were back.
        let shares = [0.0, 0.5, 0.9, 0.99, 1.0];
        let mut marks: [Option<f64>; 5] = [None; 5];
        let mut last = started;
        let mut last_at = Instant::now();
        let mut busiest = 0.0_f64;
        let mut busiest_split = String::new();
        let mut said = Instant::now();
        let end = loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let now = self.host.sample()?;
            let at = stopped_at.elapsed().as_secs_f64();
            for (mark, share) in marks.iter_mut().zip(shares) {
                let needed = ((devices as f64 * share).ceil() as u64).max(1);
                if mark.is_none() && now.waiting >= needed {
                    *mark = Some(at);
                }
            }
            let interval = last_at.elapsed().as_secs_f64();
            let cpu = (now.cpu - last.cpu) / interval;
            if cpu > busiest {
                busiest = cpu;
                busiest_split = now.cpu_split(&last, interval);
            }
            if said.elapsed() >= PROGRESS_EVERY {
                eprintln!(
                    "progress: restart {}: {at:.0} s, {} of {devices} back, {} tries, {} failed, \
                     relay cpu {cpu:.3}, {}, drops {}",
                    restart.name(),
                    now.waiting,
                    self.fleet.attempts.load(Ordering::Relaxed) - attempts,
                    self.fleet.failed.load(Ordering::Relaxed) - failed,
                    now.cpu_split(&last, interval),
                    now.drops - started.drops,
                );
                said = Instant::now();
            }
            last = now;
            last_at = Instant::now();
            if now.waiting >= devices || stopped_at.elapsed() > back_within {
                break now;
            }
        };
        let seconds = |mark: Option<f64>| mark.map_or("never".to_string(), |at| format!("{at:.1}"));
        let first = marks[0].unwrap_or(0.0);
        let all = marks[4].unwrap_or(stopped_at.elapsed().as_secs_f64());
        let storm = (all - first).max(1.0);
        let returned = self.fleet.back.load(Ordering::Relaxed) - back;
        Ok(format!(
            "RESULT restart kind={} stop_s={stop_seconds:.1} first_back_s={} half_back_s={} \
             back_90_s={} back_99_s={} all_back_s={} back={} of={devices} tries={} failed={} \
             widest_window_s={:.0} relay_cpu={:.3} relay_cpu_busiest={busiest:.3} \
             connect_cpu_us={:.0} relay_drops={} relay_kb_per_device={:.2} {} {}",
            restart.name(),
            seconds(marks[0]),
            seconds(marks[1]),
            seconds(marks[2]),
            seconds(marks[3]),
            seconds(marks[4]),
            end.waiting,
            self.fleet.attempts.load(Ordering::Relaxed) - attempts,
            self.fleet.failed.load(Ordering::Relaxed) - failed,
            self.fleet.widest_ms.load(Ordering::Relaxed) as f64 / 1000.0,
            (end.cpu - started.cpu) / storm,
            (end.cpu - started.cpu) / returned.max(1) as f64 * 1e6,
            end.drops - started.drops,
            end.memory as f64 / devices as f64 / 1024.0,
            end.cpu_split(&started, stopped_at.elapsed().as_secs_f64()),
            busiest_split.replace("cpus_", "busiest_cpus_"),
        ))
    }
}

pub async fn load(
    options: Options,
    plan: Plan,
    control: SocketAddr,
    relay_ip: IpAddr,
) -> Result<(), Failure> {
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
        format!("--idle {}", options.idle_seconds()),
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
    if options.relay_handshakes > 0 {
        arguments.push(format!("--handshakes {}", options.relay_handshakes));
    }
    if options.relay_handshakes_per_second > 0 {
        arguments.push(format!(
            "--handshakes-per-second {}",
            options.relay_handshakes_per_second
        ));
    }
    let start = arguments.join(" ");
    let ready = host.ask(&start)?;
    let listening: SocketAddr = ready
        .strip_prefix("READY ")
        .ok_or_else(|| format!("the relay host answered {ready:?}"))?
        .parse()?;
    let relay = SocketAddr::new(relay_ip, listening.port());
    let result = measure(options, &plan, &mut host, &start, relay, issuer).await;
    let _ = host.ask("stop");
    result
}

async fn measure(
    options: Options,
    plan: &Plan,
    host: &mut Host,
    start: &str,
    relay: SocketAddr,
    issuer: Arc<device_auth::pki::Issuer>,
) -> Result<(), Failure> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(issuer.certificate().to_vec()))?;
    let idle = Duration::from_secs(options.idle_seconds());
    let keepalive = Some(Duration::from_secs(options.keepalive));
    let shared = moqt_quic::device_client_config(
        roots.clone(),
        transport(8, 8, idle, keepalive)?,
        None,
        options.key_exchange,
    )?;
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
            let session = connect_device(number, &endpoint, config.clone(), relay, options)
                .await
                .ok()?;
            drop(permit);
            connected.fetch_add(1, Ordering::Relaxed);
            Some((session, config))
        }));
    }
    let fleet = Arc::new(Fleet {
        sessions: (0..options.devices).map(|_| Mutex::new(None)).collect(),
        attempts: AtomicU64::new(0),
        failed: AtomicU64::new(0),
        back: AtomicU64::new(0),
        widest_ms: AtomicU64::new(plan.window_start.as_millis() as u64),
    });
    let (device_reached, mut reached) = mpsc::channel(1024);
    for (number, task) in connecting.into_iter().enumerate() {
        let (session, config) = task
            .await?
            .ok_or_else(|| format!("device {number} could not connect"))?;
        if let Ok(mut slot) = fleet.sessions[number].lock() {
            *slot = Some(session.clone());
        }
        let way = Way {
            endpoint: endpoints[number % endpoints.len()].clone(),
            config,
            relay,
            options,
            window_start: plan.window_start,
            window_max: plan.window_max,
            window_reset_after: plan.window_reset_after,
            handshake_limit: plan.handshake_limit,
        };
        tokio::spawn(device_life(
            number,
            session,
            way,
            fleet.clone(),
            epoch,
            device_reached.clone(),
        ));
    }
    progress.abort();
    // Every device's SUBSCRIBE waits at the relay. A device that loses its
    // session meanwhile connects again by its rule; one that is not back
    // by the deadline is left out, and the RESULT says how many held
    // their subscription.
    let deadline = SUBSCRIBED_WITHIN
        + Duration::from_secs_f64(options.devices as f64 / options.rate.max(1) as f64);
    let mut last_said = Instant::now();
    loop {
        let sample = host.sample()?;
        if sample.waiting >= options.devices as u64 {
            break;
        }
        let progress = format!(
            "{} of {} subscriptions waiting after {:.0} s; {} sessions lost and back; \
             relay_drops={}",
            sample.waiting,
            options.devices,
            started.elapsed().as_secs_f64(),
            fleet.back.load(Ordering::Relaxed),
            sample.drops - before.drops,
        );
        if started.elapsed() > deadline {
            eprintln!("progress: not all subscribed by the deadline: {progress}");
            break;
        }
        if last_said.elapsed() >= PROGRESS_EVERY {
            eprintln!("progress: {progress}");
            last_said = Instant::now();
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let reconnected_connecting = fleet.back.load(Ordering::Relaxed);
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
    let open = fleet.open();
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
    let mut servers = servers_up(options, &endpoints, relay, &server_config).await?;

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
        let server = &servers.sessions[number % options.cores];
        send_signal(server, device_namespace(number), b"in", epoch).await?;
        down.push(reached.recv().await.ok_or("devices are gone")?);
    }
    let down_cpu = (host.sample()?.cpu - cpu_before) / total.max(1) as f64;
    let (server_reached, mut reached_up) = mpsc::channel(1024);
    servers.watch(epoch, server_reached.clone()).await?;
    let mut up = Vec::with_capacity(total);
    let cpu_before = host.sample()?.cpu;
    for index in 0..if options.up { total } else { 0 } {
        if index > 0 && index % reach == 0 {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        let number = (index % reach) * step;
        let session = fleet
            .session(number)
            .ok_or_else(|| format!("device {number} has no session"))?;
        send_signal(&session, device_namespace(number), b"out", epoch).await?;
        up.push(reached_up.recv().await.ok_or("the server is gone")?);
    }
    let up_cpu = (host.sample()?.cpu - cpu_before) / total.max(1) as f64;
    down.sort_unstable();
    up.sort_unstable();
    eprintln!("progress: reached {reach} devices each way");
    let reached_sample = host.sample()?;
    let devices = options.devices as f64;
    println!(
        "RESULT network devices={} cores={} sockets={} rate={} keepalive={} window={} \
         open={open} located={} auth={} connect_per_s={:.0} connect_cpu_us={:.0} \
         connect_drops={} relay_kb_per_device={:.2} load_kb_per_device={:.2} \
         idle_cpu={idle_cpu:.4} idle_us_per_device_s={:.3} \
         reached={reach} rounds={} down_p50_ms={:.2} down_p99_ms={:.2} down_cpu_us={:.0} \
         up_p50_ms={:.2} up_p99_ms={:.2} up_cpu_us={:.0} \
         relay_kb_per_device_after={:.2} subscribed={} connect_reconnected={} \
         connect_{} idle_{}",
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
        reached_sample.memory.saturating_sub(before.memory) as f64 / devices / 1024.0,
        after_connect.waiting,
        reconnected_connecting,
        after_connect.cpu_split(&before, connect_seconds),
        quiet.cpu_split(&settled, options.window.max(1) as f64),
    );

    // The calls in steps, then the restarts.
    let mut run = Run {
        options,
        host,
        fleet,
        epoch,
        idle_cpu,
        next: 0,
    };
    // A step that cannot be set up, or loses more than `OVERLOADED` of the
    // voice, is the last: the relay is past what it carries.
    for (count, seconds) in &plan.steps {
        match run
            .calls(&format!("{count}"), *count, *seconds, &servers)
            .await
        {
            Ok((line, delivered)) => {
                println!("{line}");
                if delivered < OVERLOADED {
                    eprintln!("progress: {count} calls lost voice; no higher step");
                    break;
                }
            }
            Err(error) => {
                println!("RESULT calls step={count} calls={count} failed=\"{error}\"");
                break;
            }
        }
    }
    drop(servers);
    for restart in &plan.restarts {
        println!("{}", run.restart(*restart, start, plan.back_within).await?);
        let Some((count, _)) = plan.steps.first() else {
            continue;
        };
        let mut servers = servers_up(options, &endpoints, relay, &server_config).await?;
        servers.watch(epoch, server_reached.clone()).await?;
        let label = format!("{count}-after-{}", restart.name());
        match run
            .calls(&label, *count, plan.after_seconds, &servers)
            .await
        {
            Ok((line, _)) => println!("{line}"),
            Err(error) => println!("RESULT calls step={label} calls={count} failed=\"{error}\""),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_count_is_read_from_a_stats_line_by_its_whole_name() {
        let line = "core 1: Stats { sessions: 9, handshakes: 1024, handshakes_refused: 77, handshakes_late: 3 }";
        assert_eq!(field_of(line, "handshakes"), Some(1024));
        assert_eq!(field_of(line, "handshakes_refused"), Some(77));
        assert_eq!(field_of(line, "handshakes_late"), Some(3));
        assert_eq!(field_of(line, "handshakes_paced"), None);
    }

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
    fn steps_take_the_last_time_for_the_steps_after_it() {
        assert_eq!(
            steps_of("300,600,900", "600,60").unwrap(),
            vec![(300, 600), (600, 60), (900, 60)]
        );
        assert_eq!(steps_of("100", "30").unwrap(), vec![(100, 30)]);
        assert!(steps_of("0", "20").unwrap().is_empty());
        assert!(steps_of("10,x", "20").is_err());
    }

    #[test]
    fn reconnect_waits_stay_in_the_window_and_spread_over_it() {
        let window = Duration::from_secs(5);
        let waits: Vec<Duration> = (0..10_000)
            .map(|number| spread(number, 77, window))
            .collect();
        assert!(waits.iter().all(|wait| *wait < window));
        let mean = waits.iter().sum::<Duration>().as_secs_f64() / waits.len() as f64;
        assert!((mean - 2.5).abs() < 0.1, "mean {mean}");
        let early = waits.iter().filter(|wait| wait.as_secs_f64() < 0.5).count();
        assert!((800..1200).contains(&early), "{early} in the first tenth");
        assert_ne!(spread(1, 1, window), spread(1, 2, window));
    }

    #[test]
    fn cpu_times_are_read_per_cpu_from_proc_stat() {
        let stat = "cpu  500 0 300 9000 10 20 30 5 0 0\n\
                    cpu0 100 0 50 4000 5 10 20 1 0 0\n\
                    cpu1 400 0 250 5000 5 10 10 4 0 0\n\
                    intr 12345\n";
        let times = cpu_times_of(stat);
        assert_eq!(times.len(), 2);
        // busy: user nice system irq softirq steal; interrupts: irq softirq.
        assert!((times[0].0 - 1.81).abs() < 1e-9 && (times[0].1 - 0.30).abs() < 1e-9);
        assert!((times[1].0 - 6.74).abs() < 1e-9 && (times[1].1 - 0.20).abs() < 1e-9);
        let mut earlier = Sample {
            count: 2,
            ..Sample::default()
        };
        earlier.cpus[0] = (1.0, 0.5);
        earlier.cpus[1] = (2.0, 0.0);
        let mut later = earlier;
        later.cpus[0] = (1.5, 0.6);
        later.cpus[1] = (4.0, 0.1);
        assert_eq!(
            later.cpu_split(&earlier, 2.0),
            "cpus_busy=0.250,1.000 cpus_interrupts=0.050,0.050"
        );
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
