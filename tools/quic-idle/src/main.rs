//! Measures what idle QUIC connections cost, as a lower bound for an idle MoQT
//! device session. A MoQT session
//! adds to these figures, and PSK may change the handshake figure.
//!
//! The parent process opens the client side of all connections, and runs the
//! server side as a child process, so that memory and CPU are measured apart.
//!
//! Usage: quic-idle [--count N] [--window SECONDS] [--keepalive SECONDS]
//!                  [--concurrency N] [--buffer BYTES] [--server-cores N]
//!                  [--server-sockets N] [--client-sockets N]
//!
//! `--window 0` measures handshakes only and prints one RESULT line, which is
//! what `scripts/buffer-sweep.sh` uses. `--buffer` sets the UDP receive and send
//! buffers on both sides, and needs the NET_ADMIN capability to go above the
//! system limit.

use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::{
    ClientConfig, Connection, Endpoint, EndpointConfig, IdleTimeout, ServerConfig, TokioRuntime,
    TransportConfig,
};
use socket2::{Domain, Socket, Type};
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const IPV4_UDP_OVERHEAD: u64 = 28;
const CLOCK_TICKS_PER_SECOND: f64 = 100.0;

struct Options {
    count: usize,
    window: u64,
    keepalive: u64,
    /// Handshakes in flight at once. Too many can overflow the UDP socket
    /// buffer, and then retransmit timers decide the measured rate.
    concurrency: usize,
    /// UDP buffer size in bytes, on both sides. Zero keeps the system default.
    buffer: usize,
    /// Pin the server to this many cores, starting at core 0. Zero means no pin.
    server_cores: usize,
    /// Server sockets sharing one port, with the kernel spreading clients among
    /// them. This is the one-socket-per-core design in the specifications.
    server_sockets: usize,
    client_sockets: usize,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let runtime = tokio::runtime::Runtime::new()?;
    if arguments.first().map(String::as_str) == Some("--serve") {
        let certificate = hex_decode(&arguments[1]);
        let key = hex_decode(&arguments[2]);
        let keepalive: u64 = arguments[3].parse()?;
        let buffer: usize = arguments[4].parse()?;
        let sockets: usize = arguments[5].parse()?;
        return runtime.block_on(serve(certificate, key, keepalive, buffer, sockets));
    }

    let mut options = Options {
        count: 10_000,
        window: 90,
        keepalive: 30,
        concurrency: 4,
        buffer: 0,
        server_cores: 0,
        server_sockets: 1,
        client_sockets: 1,
    };
    for pair in arguments.chunks(2) {
        let value = pair.get(1).ok_or("missing value")?;
        match pair[0].as_str() {
            "--count" => options.count = value.parse()?,
            "--window" => options.window = value.parse()?,
            "--keepalive" => options.keepalive = value.parse()?,
            "--concurrency" => options.concurrency = value.parse()?,
            "--buffer" => options.buffer = value.parse()?,
            "--server-cores" => options.server_cores = value.parse()?,
            "--server-sockets" => options.server_sockets = value.parse()?,
            "--client-sockets" => options.client_sockets = value.parse()?,
            other => return Err(format!("unknown option {other}").into()),
        }
    }
    runtime.block_on(measure(options))
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hex_decode(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("valid hex"))
        .collect()
}

fn transport(keepalive: u64, send_keepalives: bool) -> Result<Arc<TransportConfig>, String> {
    let mut config = TransportConfig::default();
    let idle =
        IdleTimeout::try_from(Duration::from_secs(keepalive * 3)).map_err(|e| e.to_string())?;
    config.max_idle_timeout(Some(idle));
    if send_keepalives {
        config.keep_alive_interval(Some(Duration::from_secs(keepalive)));
    }
    Ok(Arc::new(config))
}

fn set_buffer(socket: &UdpSocket, option: libc::c_int, bytes: usize) -> std::io::Result<()> {
    let value = bytes as libc::c_int;
    // SAFETY: the pointer and length describe `value`, which outlives the call.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// The receive buffer the kernel really gave this socket. Linux reports double
/// the requested size, as it counts its own bookkeeping.
fn actual_receive_buffer(socket: &UdpSocket) -> std::io::Result<usize> {
    let mut value: libc::c_int = 0;
    let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: the pointers describe `value` and `length`, which outlive the call.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&mut value as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    if result == 0 {
        Ok(value as usize / 2)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// A loopback UDP socket. With `share_port`, other sockets can bind the same
/// port, and the kernel spreads incoming clients among them.
fn bound_socket(buffer: usize, port: u16, share_port: bool) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    if share_port {
        socket.set_reuse_port(true)?;
    }
    let address: SocketAddr = ([127, 0, 0, 1], port).into();
    socket.bind(&address.into())?;
    let socket: UdpSocket = socket.into();
    if buffer > 0 {
        let (receive, send) = BUFFERS;
        set_buffer(&socket, receive, buffer)?;
        set_buffer(&socket, send, buffer)?;
    }
    Ok(socket)
}

/// The options that set the receive and send buffers: on Linux above the
/// system's limit (the test container has `CAP_NET_ADMIN`), elsewhere
/// within it. The drop counters are Linux's alone.
#[cfg(target_os = "linux")]
const BUFFERS: (libc::c_int, libc::c_int) = (libc::SO_RCVBUFFORCE, libc::SO_SNDBUFFORCE);
#[cfg(not(target_os = "linux"))]
const BUFFERS: (libc::c_int, libc::c_int) = (libc::SO_RCVBUF, libc::SO_SNDBUF);

/// UDP drop counters for this network namespace: receive buffer errors and send
/// buffer errors.
fn udp_drops() -> (u64, u64) {
    let snmp = std::fs::read_to_string("/proc/net/snmp").unwrap_or_default();
    let mut lines = snmp.lines().filter(|line| line.starts_with("Udp:"));
    let (Some(names), Some(values)) = (lines.next(), lines.next()) else {
        return (0, 0);
    };
    let value_of = |wanted: &str| {
        names
            .split_whitespace()
            .position(|name| name == wanted)
            .and_then(|at| values.split_whitespace().nth(at))
            .and_then(|value| value.parse().ok())
            .unwrap_or(0)
    };
    (value_of("RcvbufErrors"), value_of("SndbufErrors"))
}

/// The server side: accepts connections and holds them.
async fn serve(
    certificate: Vec<u8>,
    key: Vec<u8>,
    keepalive: u64,
    buffer: usize,
    sockets: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key));
    let mut config = ServerConfig::with_single_cert(vec![CertificateDer::from(certificate)], key)?;
    config.transport_config(transport(keepalive, false)?);
    let first = bound_socket(buffer, 0, true)?;
    let address = first.local_addr()?;
    println!("{address}");
    std::io::stdout().flush()?;

    let mut accept_loops = Vec::with_capacity(sockets);
    for index in 0..sockets {
        let socket = if index == 0 {
            first.try_clone()?
        } else {
            bound_socket(buffer, address.port(), true)?
        };
        let endpoint = Endpoint::new(
            EndpointConfig::default(),
            Some(config.clone()),
            socket,
            Arc::new(TokioRuntime),
        )?;
        accept_loops.push(tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                tokio::spawn(async move {
                    if let Ok(connection) = incoming.await {
                        connection.closed().await;
                    }
                });
            }
        }));
    }
    for accept_loop in accept_loops {
        accept_loop.await?;
    }
    Ok(())
}

/// Resident memory of a process, in bytes.
fn resident_bytes(pid: &str) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|value| value.split_whitespace().next())
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0)
        * 1024
}

/// CPU seconds a process has used so far.
fn cpu_seconds(pid: &str) -> f64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    // Fields after the process name, which ends with ')'. utime and stime are
    // fields 14 and 15 of the whole line.
    let after_name = stat.rsplit(')').next().unwrap_or("");
    let fields: Vec<&str> = after_name.split_whitespace().collect();
    let ticks = |at: usize| {
        fields
            .get(at)
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or(0.0)
    };
    (ticks(11) + ticks(12)) / CLOCK_TICKS_PER_SECOND
}

fn traffic(connections: &[Connection]) -> (u64, u64) {
    let (mut bytes, mut datagrams) = (0, 0);
    for connection in connections {
        let stats = connection.stats();
        bytes += stats.udp_tx.bytes + stats.udp_rx.bytes;
        datagrams += stats.udp_tx.datagrams + stats.udp_rx.datagrams;
    }
    (bytes, datagrams)
}

async fn measure(options: Options) -> Result<(), Box<dyn std::error::Error>> {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let certificate = generated.cert.der().to_vec();
    let key = generated.key_pair.serialize_der();

    // taskset replaces itself with the server, so the process ID stays valid.
    let executable = std::env::current_exe()?;
    let mut command = if options.server_cores > 0 {
        let mut pinned = Command::new("taskset");
        pinned
            .arg("-c")
            .arg(format!("0-{}", options.server_cores - 1))
            .arg(&executable);
        pinned
    } else {
        Command::new(&executable)
    };
    let mut child = command
        .arg("--serve")
        .arg(hex_encode(&certificate))
        .arg(hex_encode(&key))
        .arg(options.keepalive.to_string())
        .arg(options.buffer.to_string())
        .arg(options.server_sockets.to_string())
        .stdout(Stdio::piped())
        .spawn()?;
    let server_pid = child.id().to_string();
    let mut line = String::new();
    BufReader::new(child.stdout.take().ok_or("no child stdout")?).read_line(&mut line)?;
    let server: SocketAddr = line.trim().parse()?;

    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(certificate))?;
    let mut client_config = ClientConfig::with_root_certificates(Arc::new(roots))?;
    client_config.transport_config(transport(options.keepalive, true)?);
    let mut endpoints = Vec::with_capacity(options.client_sockets);
    let mut actual_buffer = 0;
    for _ in 0..options.client_sockets {
        let socket = bound_socket(options.buffer, 0, false)?;
        actual_buffer = actual_receive_buffer(&socket)?;
        let mut endpoint = Endpoint::new(
            EndpointConfig::default(),
            None,
            socket,
            Arc::new(TokioRuntime),
        )?;
        endpoint.set_default_client_config(client_config.clone());
        endpoints.push(endpoint);
    }

    let client_pid = std::process::id().to_string();
    let server_before = resident_bytes(&server_pid);
    let client_before = resident_bytes(&client_pid);

    let drops_before = udp_drops();
    let server_handshake_cpu_before = cpu_seconds(&server_pid);
    let started = Instant::now();
    let limit = Arc::new(Semaphore::new(options.concurrency));
    let mut tasks = Vec::with_capacity(options.count);
    for index in 0..options.count {
        let endpoint = endpoints[index % endpoints.len()].clone();
        let permit = limit.clone().acquire_owned().await?;
        tasks.push(tokio::spawn(async move {
            let attempt = Instant::now();
            let connection = endpoint.connect(server, "localhost").ok()?.await.ok();
            drop(permit);
            Some((connection?, attempt.elapsed()))
        }));
    }
    let mut connections = Vec::with_capacity(options.count);
    let mut durations = Vec::with_capacity(options.count);
    for task in tasks {
        if let Some((connection, duration)) = task.await? {
            connections.push(connection);
            durations.push(duration);
        }
    }
    let handshake_seconds = started.elapsed().as_secs_f64();
    let server_handshake_cpu = cpu_seconds(&server_pid) - server_handshake_cpu_before;
    let drops_after = udp_drops();
    let open = connections.len();
    let failed = options.count - open;
    if open == 0 {
        child.kill()?;
        return Err("no connection succeeded".into());
    }

    durations.sort_unstable();
    let percentile = |wanted: f64| {
        let at = ((durations.len() - 1) as f64 * wanted) as usize;
        durations[at].as_secs_f64() * 1000.0
    };
    let receive_drops = drops_after.0 - drops_before.0;
    let send_drops = drops_after.1 - drops_before.1;

    if options.window == 0 {
        println!(
            "RESULT server_cores={} server_sockets={} client_sockets={} buffer={actual_buffer} in_flight={} rate={:.0} p50_ms={:.1} p99_ms={:.1} \
             receive_drops={receive_drops} send_drops={send_drops} failed={failed} \
             server_cpu_us={:.0}",
            options.server_cores,
            options.server_sockets,
            options.client_sockets,
            options.concurrency,
            open as f64 / handshake_seconds,
            percentile(0.50),
            percentile(0.99),
            server_handshake_cpu / open as f64 * 1_000_000.0,
        );
        child.kill()?;
        child.wait()?;
        return Ok(());
    }

    // Let the handshakes settle, then measure a quiet period.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let (bytes_before, datagrams_before) = traffic(&connections);
    let server_cpu_before = cpu_seconds(&server_pid);
    tokio::time::sleep(Duration::from_secs(options.window)).await;
    let (bytes_after, datagrams_after) = traffic(&connections);
    let server_cpu = (cpu_seconds(&server_pid) - server_cpu_before) / options.window as f64;

    let still_open = connections
        .iter()
        .filter(|connection| connection.close_reason().is_none())
        .count();
    let per_open = |bytes: u64| bytes as f64 / open as f64;
    let server_memory = per_open(resident_bytes(&server_pid).saturating_sub(server_before));
    let client_memory = per_open(resident_bytes(&client_pid).saturating_sub(client_before));

    let window_bytes = (bytes_after - bytes_before) as f64
        + ((datagrams_after - datagrams_before) * IPV4_UDP_OVERHEAD) as f64;
    let per_device_day = window_bytes / open as f64 / options.window as f64 * 86_400.0;
    let packets_per_second = (datagrams_after - datagrams_before) as f64 / options.window as f64;

    println!("connections requested   {}", options.count);
    println!("connections open        {open} (failed {failed}, still open at end {still_open})");
    println!("keepalive interval      {} s", options.keepalive);
    println!("measured quiet window   {} s", options.window);
    println!(
        "handshakes per second   {:.0}",
        open as f64 / handshake_seconds
    );
    println!(
        "handshake p50 and p99   {:.1} ms, {:.1} ms",
        percentile(0.50),
        percentile(0.99)
    );
    println!("UDP drops during setup  {receive_drops} receive, {send_drops} send");
    println!("server memory per conn  {:.1} KB", server_memory / 1024.0);
    println!("client memory per conn  {:.1} KB", client_memory / 1024.0);
    println!(
        "server CPU while idle   {:.1}% of one core",
        server_cpu * 100.0
    );
    println!("keepalive packets       {packets_per_second:.0} per second, both directions");
    println!(
        "per device, per day     {:.2} MB, including IP and UDP headers",
        per_device_day / 1_000_000.0
    );
    println!(
        "per device, per month   {:.0} MB",
        per_device_day * 30.0 / 1_000_000.0
    );

    child.kill()?;
    child.wait()?;
    Ok(())
}
