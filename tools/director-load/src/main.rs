//! Measures what the relays' state reports cost the director, and what an
//! answer costs it with that many relays known.
//!
//! Starts the director program (the `director` next to this one, or
//! `--program PATH`) on loopback with a plan of one region. With
//! `--mode report`, the default, `--relays` relay cores report their state
//! every `--every` milliseconds, each with its own certificate, from one
//! client socket, through `director::report::Reports` as a relay does;
//! with `--networks N`, each also reports round-trip times for N networks
//! (the same networks at every relay, the askers' 127.0/16 among them, a
//! fifth of them moving each time),
//! the changes every `--times-every` milliseconds and the whole list ten
//! times as seldom, as a relay does by default. Over
//! `--seconds`, the director's CPU a report and this tool's (the relays'
//! side) are measured, and the director's memory a relay core. Then
//! `--asks` askers ask, `--concurrency` at a time, each on a new
//! connection, and the director's CPU an answer and the time to an answer
//! are measured; the reports that go on meanwhile are taken out of the
//! director's CPU at the cost just measured. With `--mode plan` the relays
//! are lines of the plan file, as a director before relays reported took
//! them, for the answers' before. The askers offer `--key-exchange`:
//! `p256` (the default, as a device does today), `hybrid-or-p256` (as
//! our own ends do and the device will) or `hybrid`; the director takes
//! its default, the hybrid or P-256.
//!
//! Usage: director-load [--program PATH] [--mode report|plan] [--relays N]
//!                      [--every MS] [--seconds S] [--asks N]
//!                      [--concurrency N] [--networks N] [--times-every MS]
//!                      [--key-exchange NAME]
//!
//! Prints one RESULT line.

use device_auth::ServerRole;
use quinn::rustls;
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::cell::Cell;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

type Failure = Box<dyn std::error::Error + Send + Sync>;

const DIRECTOR: &str = "d1.director.relay-net";

struct Options {
    program: Option<String>,
    report: bool,
    relays: u32,
    every: Duration,
    seconds: u64,
    asks: u32,
    concurrency: u32,
    networks: u32,
    times_every: Duration,
    /// What the askers offer.
    key_exchange: moqt_quic::KeyExchange,
}

fn main() -> Result<(), Failure> {
    let mut options = Options {
        program: None,
        report: true,
        relays: 1000,
        every: Duration::from_millis(1000),
        seconds: 10,
        asks: 2000,
        concurrency: 8,
        networks: 0,
        times_every: Duration::from_millis(6000),
        key_exchange: moqt_quic::KeyExchange::P256,
    };
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    for pair in arguments.chunks(2) {
        let value = pair.get(1).ok_or("missing value")?;
        match pair[0].as_str() {
            "--program" => options.program = Some(value.clone()),
            "--mode" => options.report = value == "report",
            "--relays" => options.relays = value.parse()?,
            "--every" => options.every = Duration::from_millis(value.parse()?),
            "--seconds" => options.seconds = value.parse()?,
            "--asks" => options.asks = value.parse()?,
            "--concurrency" => options.concurrency = value.parse()?,
            "--networks" => options.networks = value.parse()?,
            "--times-every" => options.times_every = Duration::from_millis(value.parse()?),
            "--key-exchange" => options.key_exchange = value.parse()?,
            other => return Err(format!("unknown option {other}").into()),
        }
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    tokio::task::LocalSet::new().block_on(&runtime, measure(options))
}

/// The networks relay `relay` reports at its `tick`th report: `count` IPv4
/// networks of 16 bits, the same at every relay, the first of them the
/// askers' own, 127.0/16; a fifth of them move by 2 ms from one report to
/// the next.
fn networks_of(relay: u32, count: u32, tick: u32) -> Vec<director::times::NetworkTime> {
    (0..count)
        .filter_map(|j| {
            let [_, _, a, b] = j.to_be_bytes();
            let address = match j {
                0 => IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)),
                _ => IpAddr::V4(Ipv4Addr::new(a.wrapping_add(1), b, 0, 0)),
            };
            let network = director::times::Network::of(address, 16)?;
            let min_us = 5_000 + 100 * (relay % 100) + j % 1000;
            let moving = if j % 10 == tick % 10 { 2_000 } else { 0 };
            Some(director::times::NetworkTime {
                network,
                figure: director::times::Figure {
                    connections: 1 + j % 50,
                    min_us,
                    median_us: min_us + 3_000 + moving,
                },
            })
        })
        .collect()
}

/// The address relay `i` announces: one of its own, never used.
fn address_of(i: u32) -> SocketAddr {
    let [_, a, b, c] = i.to_be_bytes();
    (Ipv4Addr::new(10, a, b, c), 17443).into()
}

/// CPU time of every thread of process `pid`, in seconds.
fn process_cpu(pid: u32) -> f64 {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return 0.0;
    };
    tasks
        .filter_map(Result::ok)
        .filter_map(|task| std::fs::read_to_string(task.path().join("schedstat")).ok())
        .filter_map(|line| line.split_whitespace().next()?.parse::<f64>().ok())
        .sum::<f64>()
        / 1e9
}

/// Resident memory of process `pid`, in bytes.
fn resident(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|value| value.split_whitespace().next()?.parse::<u64>().ok())
        .unwrap_or(0)
        * 1024
}

/// CPU time of the calling thread, in seconds.
fn thread_cpu() -> f64 {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is a valid timespec for the call to fill.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) };
    time.tv_sec as f64 + time.tv_nsec as f64 / 1e9
}

fn percentile(sorted: &[Duration], wanted: f64) -> f64 {
    match sorted.len() {
        0 => 0.0,
        count => sorted[((count - 1) as f64 * wanted) as usize].as_secs_f64() * 1000.0,
    }
}

async fn measure(options: Options) -> Result<(), Failure> {
    let dir = std::env::temp_dir().join(format!("director-load-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let file = |name: &str, bytes: &[u8]| -> Result<String, Failure> {
        let path = dir.join(name);
        std::fs::write(&path, bytes)?;
        Ok(path.to_string_lossy().into_owned())
    };
    let factory = issuer::Authority::new("load factory CA", 30)?;
    let issuer = issuer::Authority::new("load issuer", 20)?;
    let (certificate, key) = issuer.server_certificate(
        ServerRole::Director,
        "d1",
        &["localhost".to_string(), DIRECTOR.to_string()],
        1,
    )?;
    let PrivateKeyDer::Pkcs8(key) = key else {
        return Err("not PKCS#8".into());
    };
    let mut plan = String::from("valid-for 3600\nregions here\n");
    if !options.report {
        for i in 0..options.relays {
            let line = format!("relay r{i}.core-relay.relay-net here {}\n", address_of(i));
            plan.push_str(&line);
        }
    }
    let program = match &options.program {
        Some(program) => program.into(),
        None => std::env::current_exe()?.with_file_name("director"),
    };
    let mut command = Command::new(program);
    command
        .args(["--network", device_auth::DEFAULT_NETWORK])
        .args(["--listen", "127.0.0.1:0"])
        .args(["--cert", &file("director.der", &certificate)?])
        .args(["--key", &file("director.key", key.secret_pkcs8_der())?])
        .args(["--issuer", &file("issuer.der", issuer.der())?])
        .args(["--factory", &file("factory.der", factory.der())?])
        .args(["--plan", &file("plan.txt", plan.as_bytes())?])
        .args(["--announce", "203.0.113.2:17443"])
        .args(["--per-address", "4000000000", "--per-second", "4000000000"]);
    if options.report {
        command.args(["--silent-after", "3600"]);
    }
    let mut child = command.stdout(Stdio::piped()).spawn()?;
    let pid = child.id();
    let mut lines = BufReader::new(child.stdout.take().ok_or("no output")?).lines();
    let at: SocketAddr = loop {
        let line = lines.next().ok_or("the director ended")??;
        if let Some(address) = line.strip_prefix("director listening on ") {
            break address.parse()?;
        }
    };
    std::thread::spawn(move || lines.for_each(drop));
    let result = run(&options, &issuer, at, pid).await;
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    result
}

async fn run(
    options: &Options,
    issuer: &issuer::Authority,
    at: SocketAddr,
    pid: u32,
) -> Result<(), Failure> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(issuer.der().to_vec()))?;
    let memory_before = resident(pid);
    let reports = Rc::new(Cell::new(0u64));
    let (mut us_per_report, mut tool_us_per_report, mut kb_per_relay) = (0.0, 0.0, 0.0);
    if options.report {
        let endpoint = quinn::Endpoint::client((Ipv4Addr::new(127, 0, 0, 2), 0).into())?;
        for i in 0..options.relays {
            let (certificate, key) =
                issuer.server_certificate(ServerRole::CoreRelay, &format!("r{i}"), &[], 1)?;
            let credentials = moqt_quic::Credentials::new(certificate, key)?;
            let limits =
                moqt_quic::transport(4, 4, Duration::from_secs(30), Some(Duration::from_secs(5)))?;
            let config = moqt_quic::client_config_from(roots.clone(), limits, &credentials)?;
            let counted = reports.clone();
            let state = move || -> Box<dyn FnMut() -> director::state::State> {
                let counted = counted.clone();
                Box::new(move || {
                    counted.set(counted.get() + 1);
                    director::state::State {
                        region: "here".into(),
                        addresses: vec![address_of(i)],
                        cores: 1,
                        sessions: u64::from(i),
                        in_calls: 0,
                        max_sessions: None,
                        cpu: 0.0,
                        draining: false,
                        directors: Vec::new(),
                    }
                })
            };
            let (relay, _not_followed) = director::report::Reports::new(
                None,
                options.every,
                endpoint.clone(),
                config.clone(),
                Duration::MAX,
                state,
            );
            if options.networks > 0 {
                let (count, tick) = (options.networks, Cell::new(0u32));
                relay.report_times(director::report::TimesSource {
                    every: options.times_every,
                    full_every: options.times_every * 10,
                    take: Box::new(move || {
                        tick.set(tick.get() + 1);
                        networks_of(i, count, tick.get())
                    }),
                });
            }
            tokio::task::spawn_local(relay.to(at, DIRECTOR.to_string(), config));
        }
        // Every relay has sent its first state, then a moment to settle.
        let deadline = Instant::now() + Duration::from_secs(300);
        while reports.get() < u64::from(options.relays) {
            if Instant::now() > deadline {
                return Err(format!("only {} relays reported", reports.get()).into());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        kb_per_relay =
            resident(pid).saturating_sub(memory_before) as f64 / 1024.0 / f64::from(options.relays);
        let (cpu, tool, sent) = (process_cpu(pid), thread_cpu(), reports.get());
        tokio::time::sleep(Duration::from_secs(options.seconds)).await;
        let sent = (reports.get() - sent).max(1) as f64;
        us_per_report = (process_cpu(pid) - cpu) / sent * 1e6;
        tool_us_per_report = (thread_cpu() - tool) / sent * 1e6;
    }

    // The askers: an enrolled relay's certificate, a new connection each.
    let (certificate, key) = issuer.server_certificate(ServerRole::Relay, "l3", &[], 1)?;
    let PrivateKeyDer::Pkcs8(key) = key else {
        return Err("not PKCS#8".into());
    };
    let mut tls =
        rustls::ClientConfig::builder_with_provider(moqt_quic::provider(options.key_exchange))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![CertificateDer::from(certificate.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.secret_pkcs8_der().to_vec())),
            )?;
    tls.alpn_protocols = vec![director::alpn()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls))?;
    let config = quinn::ClientConfig::new(Arc::new(crypto));
    let endpoint = quinn::Endpoint::client((IpAddr::from([127, 0, 0, 3]), 0).into())?;
    let (cpu, sent) = (process_cpu(pid), reports.get());
    let each = options.asks / options.concurrency.max(1);
    let mut askers = Vec::new();
    for _ in 0..options.concurrency.max(1) {
        let (endpoint, config) = (endpoint.clone(), config.clone());
        askers.push(tokio::task::spawn_local(async move {
            let mut times = Vec::new();
            let mut failed = 0u32;
            for _ in 0..each {
                let started = Instant::now();
                match ask(&endpoint, &config, at).await {
                    Ok(_) => times.push(started.elapsed()),
                    Err(_) => failed += 1,
                }
            }
            (times, failed)
        }));
    }
    let mut times = Vec::new();
    let mut failed = 0;
    for asker in askers {
        let (more, lost) = asker.await?;
        times.extend(more);
        failed += lost;
    }
    let reported_meanwhile = (reports.get() - sent) as f64;
    let answer_cpu = process_cpu(pid) - cpu - reported_meanwhile * us_per_report / 1e6;
    let answered = times.len().max(1) as f64;
    times.sort_unstable();
    println!(
        "RESULT mode={} relays={} every_ms={} networks={} key_exchange={} director_us_per_report={:.1} \
         relay_side_us_per_report={:.1} director_kb_per_relay={:.2} asks={} failed={} \
         director_us_per_answer={:.1} answer_p50_ms={:.3} answer_p99_ms={:.3}",
        if options.report { "report" } else { "plan" },
        options.relays,
        options.every.as_millis(),
        options.networks,
        options.key_exchange,
        us_per_report,
        tool_us_per_report,
        kb_per_relay,
        times.len(),
        failed,
        answer_cpu / answered * 1e6,
        percentile(&times, 0.50),
        percentile(&times, 0.99),
    );
    Ok(())
}

/// One asker: connects, asks, reads the answer.
async fn ask(
    endpoint: &quinn::Endpoint,
    config: &quinn::ClientConfig,
    at: SocketAddr,
) -> Result<Vec<u8>, Failure> {
    let connection = endpoint
        .connect_with(config.clone(), at, "localhost")?
        .await?;
    let (mut send, mut recv) = connection.open_bi().await?;
    send.write_all(b"device").await?;
    send.finish()?;
    let answer = recv.read_to_end(8192).await?;
    connection.close(0u32.into(), b"");
    if answer.is_empty() {
        return Err("empty answer".into());
    }
    Ok(answer)
}
