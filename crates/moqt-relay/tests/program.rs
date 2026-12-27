//! The relay program as a process, stopped by signals as Kubernetes stops
//! a pod: SIGTERM drains it towards `--drain-to`, then it stops;
//! without `--drain-to` it stops at once; a second SIGTERM cuts a drain
//! short. A renewed certificate file is taken while it runs.

use moqt::session::Role;
use moqt::{Namespace, Parameters};
use moqt_location::device_options;
use moqt_quic::{client_config, implementation_option, transport, Session};
use quinn::rustls::pki_types::CertificateDer;
use quinn::rustls::RootCertStore;
use quinn::Endpoint;
use std::cell::Cell;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::time::Duration;
use tokio::task::{spawn_local, LocalSet};

const WAIT: Duration = Duration::from_secs(10);

async fn within<F: std::future::Future>(future: F) -> F::Output {
    tokio::time::timeout(WAIT, future).await.expect("timed out")
}

async fn run<F: std::future::Future>(test: F) -> F::Output {
    LocalSet::new().run_until(test).await
}

/// A relay program running, its output line by line.
struct Program {
    child: Child,
    lines: mpsc::Receiver<String>,
    address: SocketAddr,
    certificate: Vec<u8>,
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

static STARTED: AtomicU32 = AtomicU32::new(0);

/// Starts the program on loopback, named, with `extra` options.
async fn start(extra: &[&str]) -> Program {
    start_panicking(extra, None).await
}

/// `start`, with the places where SIGUSR1 makes the program panic.
async fn start_panicking(extra: &[&str], places: Option<&str>) -> Program {
    let file = std::env::temp_dir().join(format!(
        "moqt-relay-{}-{}.der",
        std::process::id(),
        STARTED.fetch_add(1, Ordering::Relaxed)
    ));
    let mut command = Command::new(env!("CARGO_BIN_EXE_moqt-relay"));
    command
        .args(["--network", device_auth::DEFAULT_NETWORK])
        .args(["--listen", "127.0.0.1:0", "--name", "r1", "--self-signed"])
        .arg(&file)
        .args(extra);
    if let Some(places) = places {
        // The panic's own report is not part of the test's output.
        command
            .env(moqt_quic::panics::TEST_PANIC, places)
            .stderr(Stdio::null());
    }
    let mut program = launch(command).await;
    program.certificate = std::fs::read(&file).unwrap();
    let _ = std::fs::remove_file(&file);
    program
}

/// Starts the program as `command` says, on loopback, and waits until it
/// listens.
async fn launch(mut command: Command) -> Program {
    let mut child = command.stdout(Stdio::piped()).spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (sender, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                return;
            }
        }
    });
    let mut program = Program {
        child,
        lines,
        address: ([127, 0, 0, 1], 0).into(),
        certificate: Vec::new(),
    };
    let listening = line_with(&mut program, "listening on").await;
    program.address = listening.rsplit(' ').next().unwrap().parse().unwrap();
    program
}

/// Waits for a line of the program's output that contains `needle`.
async fn line_with(program: &mut Program, needle: &str) -> String {
    within(async {
        loop {
            match program.lines.try_recv() {
                Ok(line) if line.contains(needle) => return line,
                Ok(_) => {}
                Err(mpsc::TryRecvError::Empty) => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(mpsc::TryRecvError::Disconnected) => panic!("no line with {needle:?}"),
            }
        }
    })
    .await
}

fn signal(program: &Program, name: &str) {
    let sent = Command::new("sh")
        .arg("-c")
        .arg(format!("kill -{name} {}", program.child.id()))
        .status()
        .unwrap();
    assert!(sent.success());
}

/// Waits for the program to end; it must end well.
async fn ended(program: &mut Program) {
    within(async {
        loop {
            if let Some(status) = program.child.try_wait().unwrap() {
                assert!(status.success(), "{status}");
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
}

/// Waits for the program to end with the error status `code`.
async fn failed(program: &mut Program, code: i32) {
    within(async {
        loop {
            if let Some(status) = program.child.try_wait().unwrap() {
                assert_eq!(status.code(), Some(code), "{status}");
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
}

/// Waits for the program to end as the panic hook ends it: by SIGABRT,
/// and not by the SIGUSR1 that asked for the panic.
async fn aborted(program: &mut Program) {
    use std::os::unix::process::ExitStatusExt;
    within(async {
        loop {
            if let Some(status) = program.child.try_wait().unwrap() {
                assert_eq!(status.signal(), Some(6), "{status}");
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
}

/// A device at the program, waiting on its incoming track.
async fn device(program: &Program, name: &str) -> Session {
    device_on(program, name, None).await
}

/// A device at the program, on core `core` if given, else wherever
/// the kernel puts it.
async fn device_on(program: &Program, name: &str, core: Option<usize>) -> Session {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(program.certificate.clone()))
        .unwrap();
    let mut config = client_config(roots, transport(8, 8, WAIT, None).unwrap()).unwrap();
    if let Some(core) = core {
        moqt_quic::shared_port::to_core(&mut config, core);
    }
    let connection = Endpoint::client(([127, 0, 0, 1], 0).into())
        .unwrap()
        .connect_with(config, program.address, "localhost")
        .unwrap()
        .await
        .unwrap();
    let mut options = device_options(name.as_bytes(), moqt_location::next_connect_count(0));
    options.push(implementation_option());
    let session = within(Session::start(connection, Role::Client, options))
        .await
        .unwrap();
    let (holding, namespace) = (session.clone(), Namespace::new(name.split('/')));
    spawn_local(async move {
        let waiting = Parameters {
            rendezvous_timeout: Some(1 << 40),
            ..Parameters::default()
        };
        let _ = holding.subscribe(namespace, b"in".to_vec(), waiting).await;
    });
    session
}

/// A plain QUIC connection to the program, on core `core` if given; it
/// ends by itself only after 30 s of silence.
async fn quic_to(program: &Program, core: Option<usize>) -> quinn::Connection {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(program.certificate.clone()))
        .unwrap();
    let limits = transport(8, 8, Duration::from_secs(30), None).unwrap();
    let mut config = client_config(roots, limits).unwrap();
    if let Some(core) = core {
        moqt_quic::shared_port::to_core(&mut config, core);
    }
    within(
        Endpoint::client(([127, 0, 0, 1], 0).into())
            .unwrap()
            .connect_with(config, program.address, "localhost")
            .unwrap(),
    )
    .await
    .unwrap()
}

/// A relay killed and started again on its port with the same
/// `--reset-key` ends the connections it had at their next packet: each
/// peer gets a stateless reset at once instead of waiting out its idle
/// time, 30 s here. A hundred of them, whose packets come 2 ms apart, are
/// all reset within 1.5 s: a core sends up to one reset a millisecond (at
/// quinn's one in 20 ms it would take 2 s at least). The first start makes
/// the key file. On one core, and on three with the connections on the
/// last.
#[tokio::test]
async fn a_relay_started_again_with_its_reset_key_resets_its_old_connections() {
    const CONNECTIONS: usize = 100;
    run(async {
        for cores in [3, 1] {
            let key = std::env::temp_dir().join(format!(
                "moqt-relay-reset-{}-{cores}.key",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&key);
            let (key, cores_option) = (key.to_string_lossy().into_owned(), cores.to_string());
            let options = ["--cores", &cores_option, "--reset-key", &key];
            let mut first = start(&options).await;
            let mut connections = Vec::new();
            for _ in 0..CONNECTIONS {
                connections.push(quic_to(&first, (cores > 1).then_some(cores - 1)).await);
            }
            // Killed: its connections are told nothing.
            first.child.kill().unwrap();
            first.child.wait().unwrap();
            let address = first.address.to_string();
            let again = start(&[&options[..], &["--listen", &address]].concat()).await;
            assert_eq!(again.address, first.address);

            let asked = std::time::Instant::now();
            for connection in &connections {
                // A connection whose own retransmission came first may be
                // reset already.
                let _ = connection.send_datagram(b"still there?".to_vec().into());
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let mut reset = 0;
            for connection in &connections {
                if let Ok(quinn::ConnectionError::Reset) =
                    tokio::time::timeout_at(deadline, connection.closed()).await
                {
                    reset += 1;
                }
            }
            let took = asked.elapsed();
            assert_eq!(
                reset, CONNECTIONS,
                "{cores} cores: {reset} of {CONNECTIONS} reset within 5 s"
            );
            assert!(
                took < Duration::from_millis(1500),
                "{cores} cores: all reset in {took:?}"
            );
            let _ = std::fs::remove_file(&key);
        }
    })
    .await;
}

/// A packet for a connection the relay does not know draws a stateless
/// reset only if its connection ID is one the relay gave out: junk, a scan
/// or another service's packet gets no answer, so a reset a millisecond
/// can be neither reflected at a forged address for nothing nor start a
/// loop with another service. On three cores, and on one.
#[tokio::test]
async fn a_relay_resets_no_connection_id_it_did_not_give_out() {
    run(async {
        let mut random = u64::from(std::process::id()) | 1;
        for cores in [3, 1] {
            let key = std::env::temp_dir().join(format!(
                "moqt-relay-junk-{}-{cores}.key",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&key);
            let (key, cores_option) = (key.to_string_lossy().into_owned(), cores.to_string());
            let program = start(&["--cores", &cores_option, "--reset-key", &key]).await;
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket.connect(program.address).await.unwrap();
            // Short-header packets of 100 bytes, 25 ms apart: more than
            // the 20 ms between resets, so each would draw one.
            for _ in 0..20 {
                let mut packet = [0u8; 100];
                for byte in &mut packet {
                    random ^= random << 13;
                    random ^= random >> 7;
                    random ^= random << 17;
                    *byte = random as u8;
                }
                packet[0] = 0x40 | (packet[0] & 0x3f);
                socket.send(&packet).await.unwrap();
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            let mut answer = [0u8; 1500];
            if let Ok(got) =
                tokio::time::timeout(Duration::from_millis(500), socket.recv(&mut answer)).await
            {
                panic!("{cores} cores: an answer: {got:?} bytes");
            }
            let _ = std::fs::remove_file(&key);
        }
    })
    .await;
}

/// The program answers a NAT probe on its own port.
#[tokio::test]
async fn the_program_answers_a_probe_on_its_port() {
    run(async {
        let program = start(&[]).await;
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(program.certificate.clone()))
            .unwrap();
        let config = moqt_quic::probe_client_config(
            roots,
            transport(8, 8, WAIT, None).unwrap(),
            None,
            moqt_quic::KeyExchange::P256,
        )
        .unwrap();
        let probe = within(
            Endpoint::client(([127, 0, 0, 1], 0).into())
                .unwrap()
                .connect_with(config, program.address, "localhost")
                .unwrap(),
        )
        .await
        .unwrap();
        let delay = Duration::from_millis(100);
        probe
            .send_datagram(moqt_quic::probe::encode(3, delay).into())
            .unwrap();
        let pong = within(probe.read_datagram()).await.unwrap();
        assert_eq!(moqt_quic::probe::decode(&pong), Some((3, delay)));
    })
    .await;
}

#[tokio::test]
async fn sigterm_drains_the_relay_then_stops_it() {
    run(async {
        let mut program = start(&["--drain-to", "127.0.0.1:9", "--drain-within", "5"]).await;
        let device = device(&program, "xx/acme/4711").await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        signal(&program, "TERM");
        let goaway = within(device.goaway_received()).await.unwrap();
        assert_eq!(goaway.uri, b"127.0.0.1:9");
        line_with(&mut program, "SIGTERM: draining to 127.0.0.1:9").await;
        // The device moves, as told.
        device.close(0, "moved");
        line_with(&mut program, "drained: 1 devices sent away, 0 left").await;
        line_with(&mut program, "moqt-relay stopped").await;
        ended(&mut program).await;
    })
    .await;
}

#[tokio::test]
async fn sigterm_without_a_drain_stops_the_relay_at_once() {
    run(async {
        let mut program = start(&[]).await;
        let device = device(&program, "xx/acme/4711").await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        signal(&program, "TERM");
        let reason = within(device.closed()).await;
        assert!(reason.contains("relay shutting down"), "{reason}");
        line_with(&mut program, "moqt-relay stopped").await;
        ended(&mut program).await;
    })
    .await;
}

#[tokio::test]
async fn a_second_sigterm_cuts_a_drain_short() {
    run(async {
        let mut program = start(&["--drain-to", "127.0.0.1:9", "--drain-within", "60"]).await;
        // A device that stays though told to go.
        let device = device(&program, "xx/acme/4711").await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        signal(&program, "TERM");
        within(device.goaway_received()).await.unwrap();
        signal(&program, "TERM");
        line_with(&mut program, "SIGTERM again: stopping now").await;
        let reason = within(device.closed()).await;
        assert!(reason.contains("relay shutting down"), "{reason}");
        ended(&mut program).await;
    })
    .await;
}

#[test]
fn the_relay_starts_only_with_a_network_name() {
    // A deployment names its network; the default is for tests.
    let output = Command::new(env!("CARGO_BIN_EXE_moqt-relay"))
        .args(["--listen", "127.0.0.1:0", "--name", "r1"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("--network NAME is needed"), "{said}");
}

/// The location servers say which core relays there are, and where: no
/// start takes a list of them.
#[test]
fn the_relay_takes_no_list_of_core_relays() {
    let output = Command::new(env!("CARGO_BIN_EXE_moqt-relay"))
        .args(["--network", device_auth::DEFAULT_NETWORK])
        .args(["--listen", "127.0.0.1:0", "--name", "c1"])
        .args(["--peer", "c2=127.0.0.1:9"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("unknown option --peer"), "{said}");
}

/// What crosses between regions is a prefix of whole levels, and of no use to
/// a relay that finds nothing elsewhere.
#[test]
fn what_crosses_between_regions_is_checked() {
    for (given, says) in [
        ("pool", "--across-regions needs --lookup"),
        ("pool/", "--across-regions pool/: empty level"),
        ("", "--across-regions : empty level"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_moqt-relay"))
            .args(["--network", device_auth::DEFAULT_NETWORK])
            .args(["--listen", "127.0.0.1:0", "--name", "c1"])
            .args(["--across-regions", given])
            .output()
            .unwrap();
        assert!(!output.status.success());
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.contains(says), "{said}");
    }
}

/// The certificate the relay showed on a connection.
fn shown(connection: &quinn::Connection) -> CertificateDer<'static> {
    let chain = connection.peer_identity().unwrap();
    chain.downcast::<Vec<CertificateDer<'static>>>().unwrap()[0].clone()
}

#[tokio::test]
async fn a_renewed_certificate_file_is_taken_while_the_relay_runs() {
    let issuer = device_auth::pki::Issuer::new("test issuer").unwrap();
    let (old, new) = (
        issuer.server("localhost").unwrap(),
        issuer.server("localhost").unwrap(),
    );
    let dir = std::env::temp_dir().join(format!("moqt-relay-renewed-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (certificate_file, key_file) = (dir.join("relay.der"), dir.join("relay.key.der"));
    std::fs::write(&key_file, &old.key).unwrap();
    std::fs::write(&certificate_file, &old.certificate).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_moqt-relay"))
        .args(["--network", device_auth::DEFAULT_NETWORK])
        .args([
            "--listen",
            "127.0.0.1:0",
            "--name",
            "r1",
            "--rules-reload",
            "1",
        ])
        .arg("--cert")
        .arg(&certificate_file)
        .arg("--key")
        .arg(&key_file)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (sender, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                return;
            }
        }
    });
    let mut program = Program {
        child,
        lines,
        address: ([127, 0, 0, 1], 0).into(),
        certificate: Vec::new(),
    };
    let listening = line_with(&mut program, "listening on").await;
    program.address = listening.rsplit(' ').next().unwrap().parse().unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(issuer.certificate()).unwrap();
    let address = program.address;
    let connect = || async {
        let config = client_config(roots.clone(), transport(8, 8, WAIT, None).unwrap()).unwrap();
        within(
            Endpoint::client(([127, 0, 0, 1], 0).into())
                .unwrap()
                .connect_with(config, address, "localhost")
                .unwrap(),
        )
        .await
        .unwrap()
    };
    let running = connect().await;
    assert_eq!(shown(&running), old.certificate);

    // Renewed: the key first, then the certificate.
    std::fs::write(&key_file, &new.key).unwrap();
    std::fs::write(&certificate_file, &new.certificate).unwrap();
    line_with(&mut program, "certificate renewed").await;
    assert_eq!(shown(&connect().await), new.certificate);
    assert!(running.close_reason().is_none(), "the running one goes on");

    // A certificate that does not match the key changes nothing.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    std::fs::write(&certificate_file, &old.certificate).unwrap();
    line_with(&mut program, "certificate not changed").await;
    assert_eq!(shown(&connect().await), new.certificate);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A core relay `c1` whose certificate a third of its life old, from an
/// issuer whose certificates for relays live 20 minutes, renewing through
/// itself every second, with `extra` options; and the issuer service.
struct Renewing {
    program: Program,
    enrollment: std::sync::Arc<issuer::Enrollment>,
    dir: std::path::PathBuf,
    certificate_file: std::path::PathBuf,
    certificate: Vec<u8>,
}

impl Drop for Renewing {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn renewing(extra: &[&str]) -> Renewing {
    let dir = std::env::temp_dir().join(format!(
        "moqt-relay-renews-{}-{}",
        std::process::id(),
        STARTED.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let rules = issuer::Rules {
        server_lifetime: Duration::from_secs(1200),
        ..issuer::Rules::default()
    };
    let factory = issuer::Authority::new("test factory CA", 30).unwrap();
    let working = issuer::Authority::new("test issuer", 20).unwrap();
    let enrollment = std::sync::Arc::new(issuer::Enrollment::new(
        working,
        factory.der().to_vec(),
        rules,
        dir.clone(),
    ));
    let own_name = device_auth::server_name(device_auth::ServerRole::CoreRelay, "c1");
    let (certificate, key) = enrollment
        .issue_server(
            device_auth::ServerRole::CoreRelay,
            "c1",
            &["localhost".to_string(), own_name.clone()],
            &[],
            &[],
        )
        .unwrap();
    let (certificate_file, key_file, issuer_file) = (
        dir.join("c1.der"),
        dir.join("c1.key.der"),
        dir.join("issuer.der"),
    );
    std::fs::write(&certificate_file, &certificate).unwrap();
    std::fs::write(&key_file, &key).unwrap();
    std::fs::write(&issuer_file, enrollment.issuer().der()).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_moqt-relay"));
    command
        .args(["--network", device_auth::DEFAULT_NETWORK])
        .args(["--listen", "127.0.0.1:0", "--name", "c1", "--renew", "1"])
        .args(["--rules-reload", "1"])
        .arg("--cert")
        .arg(&certificate_file)
        .arg("--key")
        .arg(&key_file)
        .arg("--device-issuer")
        .arg(&issuer_file)
        .args(extra);
    let program = launch(command).await;
    Renewing {
        program,
        enrollment,
        dir,
        certificate_file,
        certificate,
    }
}

impl Renewing {
    /// The issuer service watches `.relay` at the relay, on every core of
    /// it, as the issuer program does.
    fn watch(&self) {
        let watch = vec![Namespace::new([issuer::RELAY_NAMESPACE])];
        spawn_local(issuer::watch_relay(
            self.enrollment.clone(),
            "e1".into(),
            "c1".into(),
            self.program.address,
            watch,
        ));
    }

    /// Waits for the renewal, and checks what was written.
    async fn renewed(&mut self) {
        line_with(&mut self.program, "certificate renewed over MoQT").await;
        let renewed = std::fs::read(&self.certificate_file).unwrap();
        assert_ne!(renewed, self.certificate);
        assert_eq!(
            device_auth::identity(&renewed),
            device_auth::identity(&self.certificate)
        );
    }
}

#[tokio::test]
async fn a_core_relay_renews_its_own_certificate_through_itself() {
    run(async {
        let mut relay = renewing(&[]).await;
        relay.watch();
        relay.renewed().await;
        // The file it wrote is not taken a second time, as it is in.
        tokio::time::sleep(Duration::from_millis(2500)).await;
        while let Ok(line) = relay.program.lines.try_recv() {
            assert!(!line.contains("certificate renewed, valid"), "{line}");
        }
    })
    .await;
}

#[tokio::test]
async fn a_core_relay_on_two_cores_renews_its_own_certificate_through_itself() {
    // The request lands on any core, and the issuer service
    // watches them all.
    run(async {
        let mut relay = renewing(&["--cores", "2"]).await;
        relay.watch();
        relay.renewed().await;
    })
    .await;
}

#[tokio::test]
async fn the_issuer_service_watches_every_core_of_a_relay() {
    run(async {
        let mut relay = renewing(&["--cores", "4", "--stats", "1", "--renew", "3600"]).await;
        relay.watch();
        for core in 0..4 {
            core_holds(&mut relay.program, core, 1).await;
        }
    })
    .await;
}

/// A way to `to` on which each datagram takes `delay` longer, back too.
async fn slow_way(to: SocketAddr, delay: Duration) -> SocketAddr {
    use std::collections::hash_map::{Entry, HashMap};
    let near = Rc::new(tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap());
    let at = near.local_addr().unwrap();
    spawn_local(async move {
        let mut ways: HashMap<SocketAddr, Rc<tokio::net::UdpSocket>> = Default::default();
        let mut buffer = [0; 2048];
        while let Ok((length, from)) = near.recv_from(&mut buffer).await {
            if let Entry::Vacant(way) = ways.entry(from) {
                let far = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
                far.connect(to).await.unwrap();
                let far = Rc::new(far);
                way.insert(far.clone());
                let near = near.clone();
                spawn_local(async move {
                    let mut buffer = [0; 2048];
                    while let Ok(length) = far.recv(&mut buffer).await {
                        let (near, datagram) = (near.clone(), buffer[..length].to_vec());
                        spawn_local(async move {
                            tokio::time::sleep(delay).await;
                            let _ = near.send_to(&datagram, from).await;
                        });
                    }
                });
            }
            let (far, datagram) = (ways[&from].clone(), buffer[..length].to_vec());
            spawn_local(async move {
                tokio::time::sleep(delay).await;
                let _ = far.send(&datagram).await;
            });
        }
    });
    at
}

/// Two core relays of a region with two cores each, which find devices
/// through a location server, and the issuer service watching both, the
/// first one over a slower way.
struct Region {
    relays: Vec<Program>,
    factory: issuer::Authority,
    enrollment: std::sync::Arc<issuer::Enrollment>,
    dir: std::path::PathBuf,
    _locations: Locations,
}

impl Drop for Region {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Region {
    async fn new() -> Region {
        let dir = temporary("region");
        std::fs::create_dir_all(&dir).unwrap();
        let factory = issuer::Authority::new("test factory CA", 30).unwrap();
        let rules = issuer::Rules {
            birth_name: "xx/acme/{serial}".to_string(),
            ..issuer::Rules::default()
        };
        let enrollment = std::sync::Arc::new(issuer::Enrollment::new(
            issuer::Authority::new("test issuer", 20).unwrap(),
            factory.der().to_vec(),
            rules,
            dir.clone(),
        ));
        let file = |name: String, bytes: &[u8]| {
            let path = dir.join(name);
            std::fs::write(&path, bytes).unwrap();
            path.to_string_lossy().into_owned()
        };
        let trust = file("issuer.der".into(), enrollment.issuer().der());
        let issued = |role: device_auth::ServerRole, name: &str| {
            enrollment
                .issue_server(role, name, &["localhost".to_string()], &[], &[])
                .unwrap()
        };
        let role = device_auth::ServerRole::LocationServer;
        let (certificate, key) = issued(role, "ls1");
        let locations = locations_showing(Ipv4Addr::LOCALHOST.into(), &certificate, key);
        let locations_name = device_auth::server_name(role, "ls1");
        let mut relays = Vec::new();
        for name in ["c1", "c2"] {
            let (certificate, key) = issued(device_auth::ServerRole::CoreRelay, name);
            let mut command = Command::new(env!("CARGO_BIN_EXE_moqt-relay"));
            command
                .args(["--network", device_auth::DEFAULT_NETWORK, "--cores", "2"])
                .args(["--listen", "127.0.0.1:0", "--name", name])
                .args(["--cert", &file(format!("{name}.der"), &certificate)])
                .args(["--key", &file(format!("{name}.key"), &key)])
                .args(["--device-issuer", &trust, "--peer-trust", &trust])
                .args(["--location-server", &locations.pushes])
                .args(["--location-trust", &trust, "--location-server-name"])
                .args([&locations_name, "--lookup", &locations.lookups])
                .args(["--lookup-trust", &trust, "--lookup-name", &locations_name]);
            let relay = launch(command).await;
            spawn_local(issuer::watch_relay(
                enrollment.clone(),
                "e1".into(),
                name.into(),
                match name {
                    "c1" => slow_way(relay.address, Duration::from_millis(30)).await,
                    _ => relay.address,
                },
                vec![ns(issuer::RELAY_NAMESPACE), ns("xx")],
            ));
            relays.push(relay);
        }
        Region {
            relays,
            factory,
            enrollment,
            dir,
            _locations: locations,
        }
    }

    /// The device `serial` renews on core `core` of the first relay: what it
    /// gets.
    async fn renewal(&self, serial: &str, core: usize) -> Result<Vec<u8>, String> {
        let (session, name, sealed) = self.device(serial, core).await;
        issuer::renew_over(&session, name, &sealed).await
    }

    /// The device `serial` on core `core` of the first relay: its session,
    /// its namespace and its request for a new certificate.
    async fn device(&self, serial: &str, core: usize) -> (Session, Namespace, Vec<u8>) {
        use quinn::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        let name = format!("xx/acme/{serial}");
        let request = |key: &rcgen::KeyPair| {
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name.clone());
            params.serialize_request(key).unwrap().der().to_vec()
        };
        let (birth, _) = self.factory.birth_certificate(serial, None, 20).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let working = self
            .enrollment
            .birth(&birth, &request(&key), "192.0.2.1")
            .unwrap();
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(
                self.enrollment.issuer().der().to_vec(),
            ))
            .unwrap();
        let mut config = moqt_quic::device_client_config(
            roots,
            transport(64, 64, WAIT, None).unwrap(),
            Some((
                CertificateDer::from(working.certificate.clone()),
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )),
            moqt_quic::KeyExchange::P256,
        )
        .unwrap();
        moqt_quic::shared_port::to_core(&mut config, core);
        let connection = Endpoint::client(([127, 0, 0, 1], 0).into())
            .unwrap()
            .connect_with(config, self.relays[0].address, "localhost")
            .unwrap()
            .await
            .unwrap();
        let options = vec![
            implementation_option(),
            moqt::KeyValue::Int(
                moqt_location::CONNECT_COUNT_OPTION,
                moqt_location::next_connect_count(0),
            ),
        ];
        let session = within(Session::start(connection, Role::Client, options))
            .await
            .unwrap();
        let asks = request(&rcgen::KeyPair::generate().unwrap());
        let sealed = {
            use moqt_location::envelope;
            envelope::build(envelope::now(), &working.certificate, &asks, |message| {
                envelope::sign_pkcs8(&key.serialize_der(), message)
            })
            .unwrap()
        };
        (session, ns(&name), sealed)
    }
}

/// Every core of every core relay passes the request on to the issuer, which
/// so hears it several times, and not first from where the device is. The
/// device gets its certificate, not what a later hearing would be told.
#[tokio::test]
async fn a_renewal_the_issuer_hears_by_several_ways_gets_its_certificate() {
    run(async {
        let region = Region::new().await;
        // By then the relays and their cores have asked each other.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let mut refused = Vec::new();
        for number in 0..30 {
            let got = region.renewal(&format!("{number:012}"), number % 2).await;
            refused.extend(got.err().map(|why| (number, why)));
        }
        assert!(refused.is_empty(), "{refused:?}");
    })
    .await;
}

/// The issuer hears each of them first through the second relay, so the
/// answers go from there to the first, over the one link between the two.
#[tokio::test]
async fn devices_that_renew_at_the_same_moment_get_answers_from_another_relay() {
    run(async {
        let region = Region::new().await;
        let mut devices = Vec::new();
        for number in 0..300 {
            devices.push(region.device(&format!("{number:012}"), number % 2).await);
        }
        let renewing: Vec<_> = devices
            .into_iter()
            .map(|(session, name, sealed)| {
                spawn_local(async move { issuer::renew_over(&session, name, &sealed).await })
            })
            .collect();
        let mut refused = Vec::new();
        for (number, renewal) in renewing.into_iter().enumerate() {
            refused.extend(renewal.await.unwrap().err().map(|why| (number, why)));
        }
        assert!(refused.is_empty(), "{refused:?}");
    })
    .await;
}

#[tokio::test]
async fn a_new_relay_enrolls_with_its_code_once() {
    run(async {
        // The issuer's door, with c1 in its inventory.
        let dir = std::env::temp_dir().join(format!("moqt-relay-enrolls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let own_name = device_auth::server_name(device_auth::ServerRole::CoreRelay, "c1");
        std::fs::write(
            dir.join("inventory.txt"),
            format!("core-relay c1 host localhost host {own_name}\n"),
        )
        .unwrap();
        let factory = issuer::Authority::new("test factory CA", 30).unwrap();
        let working = issuer::Authority::new("test issuer", 20).unwrap();
        let enrollment = std::sync::Arc::new(issuer::Enrollment::new(
            working,
            factory.der().to_vec(),
            issuer::Rules::default(),
            dir.clone(),
        ));
        let config = enrollment
            .server_config("e1", &["localhost".to_string()])
            .unwrap();
        let door = quinn::Endpoint::server(config, ([127, 0, 0, 1], 0).into()).unwrap();
        let door_address = door.local_addr().unwrap();
        tokio::spawn(issuer::serve(door, enrollment.clone()));
        let issuer_file = dir.join("issuer.der");
        std::fs::write(&issuer_file, enrollment.issuer().der()).unwrap();
        let code_file = dir.join("code");
        std::fs::write(
            &code_file,
            enrollment
                .enrollment_code(device_auth::ServerRole::CoreRelay, "c1")
                .unwrap(),
        )
        .unwrap();

        let start = {
            let (dir, issuer_file, code_file) =
                (dir.clone(), issuer_file.clone(), code_file.clone());
            move |stem: &str| {
                Command::new(env!("CARGO_BIN_EXE_moqt-relay"))
                    .args(["--network", device_auth::DEFAULT_NETWORK])
                    .args(["--listen", "127.0.0.1:0", "--name", "c1"])
                    .arg("--cert")
                    .arg(dir.join(format!("{stem}.der")))
                    .arg("--key")
                    .arg(dir.join(format!("{stem}.key.der")))
                    .arg("--device-issuer")
                    .arg(&issuer_file)
                    .arg("--enroll-code")
                    .arg(&code_file)
                    .args(["--enroll-at", &door_address.to_string()])
                    .args(["--enroll-name", "localhost"])
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .unwrap()
            }
        };
        let mut child = start("c1");
        let stdout = child.stdout.take().unwrap();
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    return;
                }
            }
        });
        let mut program = Program {
            child,
            lines,
            address: ([127, 0, 0, 1], 0).into(),
            certificate: Vec::new(),
        };
        line_with(&mut program, "enrolled with a code").await;
        line_with(&mut program, "listening on").await;
        let certificate = std::fs::read(dir.join("c1.der")).unwrap();
        assert_eq!(
            device_auth::identity(&certificate),
            Some(device_auth::Identity::Server {
                role: device_auth::ServerRole::CoreRelay,
                name: "c1".to_string()
            })
        );

        // The same code again, for a relay with no certificate: refused.
        let again = tokio::task::spawn_blocking(move || start("again").wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert!(!again.status.success());
        let said = String::from_utf8_lossy(&again.stderr);
        assert!(said.contains("used already"), "{said}");
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

/// A relay stopped while it wrote its first certificate has used up its
/// code: started again, it takes the pair it had written beside its files.
#[tokio::test]
async fn a_new_relay_stopped_while_it_wrote_its_certificate_starts() {
    let role = device_auth::ServerRole::CoreRelay;
    let issuer = device_auth::pki::Issuer::new("test issuer").unwrap();
    let host = device_auth::server_name(role, "c1");
    let leaf = issuer.server_role(role, "c1", &host).unwrap();
    let files = [
        temporary("c1.der"),
        temporary("c1.key"),
        temporary("issuer"),
    ];
    std::fs::write(files[0].with_extension("der.new"), &leaf.certificate).unwrap();
    std::fs::write(files[1].with_extension("key.new"), &leaf.key).unwrap();
    std::fs::write(&files[2], issuer.certificate()).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_moqt-relay"));
    command
        .args(["--network", device_auth::DEFAULT_NETWORK])
        .args(["--listen", "127.0.0.1:0", "--name", "c1"])
        .args(["--enroll-code", "used-up", "--cert"])
        .arg(&files[0])
        .arg("--key")
        .arg(&files[1])
        .arg("--device-issuer")
        .arg(&files[2]);
    let _program = launch(command).await;
    let certificate = std::fs::read(&files[0]);
    let key = std::fs::read(&files[1]);
    for file in &files {
        let _ = std::fs::remove_file(file);
    }
    assert_eq!(certificate.unwrap(), leaf.certificate.to_vec());
    assert_eq!(key.unwrap(), leaf.key);
}

#[test]
fn the_longest_call_is_an_option() {
    // A value that is no number is refused, so the option is read.
    let output = Command::new(env!("CARGO_BIN_EXE_moqt-relay"))
        .args(["--network", device_auth::DEFAULT_NETWORK])
        .args(["--longest-call", "four hours"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("--longest-call: invalid digit"), "{said}");
}

/// Waits for a figures line of core `core` that shows `sessions` sessions.
async fn core_holds(program: &mut Program, core: usize, sessions: u64) {
    let wanted = format!("sessions: {sessions},");
    let needle = format!("core {core}: Stats");
    within(async {
        loop {
            match program.lines.try_recv() {
                Ok(line) if line.contains(&needle) && line.contains(&wanted) => return,
                Ok(_) => {}
                Err(mpsc::TryRecvError::Empty) => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(mpsc::TryRecvError::Disconnected) => panic!("no line with {needle:?}"),
            }
        }
    })
    .await
}

#[tokio::test]
async fn a_relay_on_two_cores_serves_both_on_one_port() {
    // One relay per core, every core on the one
    // address and port, each session on the core it names.
    run(async {
        let mut program = start(&["--cores", "2", "--stats", "1"]).await;
        let _a = device_on(&program, "xx/acme/1", Some(0)).await;
        let _b = device_on(&program, "xx/acme/2", Some(1)).await;
        let _c = device_on(&program, "xx/acme/3", Some(1)).await;
        core_holds(&mut program, 0, 1).await;
        core_holds(&mut program, 1, 2).await;
    })
    .await;
}

#[tokio::test]
async fn sigterm_drains_every_core_then_stops_the_relay() {
    run(async {
        let mut program = start(&[
            "--cores",
            "2",
            "--drain-to",
            "127.0.0.1:9",
            "--drain-within",
            "5",
        ])
        .await;
        let first = device_on(&program, "xx/acme/1", Some(0)).await;
        let second = device_on(&program, "xx/acme/2", Some(1)).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        signal(&program, "TERM");
        for device in [&first, &second] {
            let goaway = within(device.goaway_received()).await.unwrap();
            assert_eq!(goaway.uri, b"127.0.0.1:9");
            device.close(0, "moved");
        }
        line_with(&mut program, "drained: 2 devices sent away, 0 left").await;
        line_with(&mut program, "moqt-relay stopped").await;
        ended(&mut program).await;
    })
    .await;
}

/// `--drain-pace` is for each core, not shared among them: two cores at
/// 10 a second send their 10 devices each away in about a second, where
/// the pace shared took two. The default is 300 on each core.
#[tokio::test]
async fn the_drain_pace_is_for_each_core() {
    run(async {
        let mut program = start(&["--cores", "2", "--drain-to", "127.0.0.1:9"]).await;
        signal(&program, "TERM");
        line_with(
            &mut program,
            "SIGTERM: draining to 127.0.0.1:9 at 300 a second on each core",
        )
        .await;
        ended(&mut program).await;

        let mut program = start(&[
            "--cores",
            "2",
            "--drain-to",
            "127.0.0.1:9",
            "--drain-pace",
            "10",
        ])
        .await;
        let mut devices = Vec::new();
        for number in 0..20 {
            let name = format!("xx/acme/{number}");
            devices.push(device_on(&program, &name, Some(number % 2)).await);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        signal(&program, "TERM");
        let signalled = tokio::time::Instant::now();
        for device in &devices {
            within(device.goaway_received()).await.unwrap();
        }
        let told = signalled.elapsed();
        assert!(told < Duration::from_millis(1600), "{told:?}");
        for device in &devices {
            device.close(0, "moved");
        }
        line_with(&mut program, "drained: 20 devices sent away, 0 left").await;
        ended(&mut program).await;
    })
    .await;
}

/// A call still running when `--drain-within` is up: its devices are
/// sent away too, then, and the program says so.
#[tokio::test]
async fn sigterm_sends_a_call_still_running_away_when_the_drain_time_is_up() {
    run(async {
        let mut program = start(&[
            "--cores",
            "2",
            "--drain-to",
            "127.0.0.1:9",
            "--drain-within",
            "1",
        ])
        .await;
        let caller = device_on(&program, "xx/acme/1", Some(0)).await;
        let callee = device_on(&program, "xx/acme/2", Some(0)).await;
        let held = wait_for_caller(&callee, "xx/acme/1");
        // Refused while the callee's subscription is still on its way.
        let _publication = within(async {
            loop {
                let published = caller
                    .publish(
                        ns("xx/acme/1"),
                        b"to-a".to_vec(),
                        5,
                        Parameters::default(),
                        vec![moqt::KeyValue::Int(0x3800, 7)],
                    )
                    .await;
                match published {
                    Ok(publication) => return publication,
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
        })
        .await;
        let _subscription = within(held).await.unwrap().unwrap();
        // Voice, a datagram every 20 ms, until the end.
        let speaking = caller.clone();
        let _voice = spawn_local(async move {
            let mut ticks = tokio::time::interval(Duration::from_millis(20));
            for group in 0.. {
                ticks.tick().await;
                let mut out = Vec::new();
                moqt::ObjectDatagram {
                    track_alias: 5,
                    group,
                    object: 0,
                    priority: None,
                    properties: None,
                    end_of_group: false,
                    content: moqt::ObjectContent::Payload(b"voice"),
                }
                .encode(&mut out)
                .unwrap();
                if speaking.send_datagram(out.into(), None).is_err() {
                    return;
                }
            }
        });
        within(callee.read_datagram()).await.unwrap();
        signal(&program, "TERM");
        let signalled = tokio::time::Instant::now();
        for device in [&caller, &callee] {
            let goaway = within(device.goaway_received()).await.unwrap();
            assert_eq!(goaway.uri, b"127.0.0.1:9");
        }
        let told = signalled.elapsed();
        assert!(told >= Duration::from_secs(1), "{told:?}");
        caller.close(0, "moved");
        callee.close(0, "moved");
        line_with(
            &mut program,
            "drained: 2 devices sent away, 0 left, 0 relays below with no other link, \
             2 devices sent away in calls",
        )
        .await;
        line_with(&mut program, "moqt-relay stopped").await;
        ended(&mut program).await;
    })
    .await;
}

#[tokio::test]
async fn sigterm_without_a_drain_stops_every_core_at_once() {
    run(async {
        let mut program = start(&["--cores", "2"]).await;
        let first = device_on(&program, "xx/acme/1", Some(0)).await;
        let second = device_on(&program, "xx/acme/2", Some(1)).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        signal(&program, "TERM");
        for device in [&first, &second] {
            let reason = within(device.closed()).await;
            assert!(reason.contains("relay shutting down"), "{reason}");
        }
        line_with(&mut program, "moqt-relay stopped").await;
        ended(&mut program).await;
    })
    .await;
}

#[test]
fn what_several_cores_do_not_take_yet_is_refused() {
    // Links up and discovery across cores come with the next steps of
    //
    for extra in [
        &["--upstream", "127.0.0.1:9"][..],
        &["--discovery", "127.0.0.1"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_moqt-relay"))
            .args(["--network", device_auth::DEFAULT_NETWORK])
            .args(["--listen", "127.0.0.1:0", "--name", "r1", "--cores", "2"])
            .args(extra)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{extra:?}");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.contains("not yet with --cores"), "{extra:?}: {said}");
    }
    let output = Command::new(env!("CARGO_BIN_EXE_moqt-relay"))
        .args(["--network", device_auth::DEFAULT_NETWORK])
        .args(["--listen", "127.0.0.1:0", "--cores", "0"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("--cores"), "{said}");
}

#[test]
fn more_addresses_than_fit_are_refused() {
    let given = [["--internal", "192.0.2.1:1"]; moqt_location::MAX_ADDRESSES + 1];
    let output = Command::new(env!("CARGO_BIN_EXE_moqt-relay"))
        .args(["--network", device_auth::DEFAULT_NETWORK])
        .args(["--listen", "192.0.2.1:0"])
        .args(given.as_flattened())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("take 8 addresses each"), "{said}");
}

#[test]
fn rules_are_refused_where_no_device_is_checked() {
    // Without --device-issuer a session may do everything, whatever a
    // rules file says. The address is no one's, so the program ends here
    // in any case.
    let (rules, own) = (temporary("rules-alone"), temporary("rules-alone.der"));
    std::fs::write(&rules, "** subscribe fw/**\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_moqt-relay"))
        .args(["--network", device_auth::DEFAULT_NETWORK])
        .args(["--listen", "192.0.2.1:0", "--name", "r1", "--self-signed"])
        .arg(&own)
        .arg("--rules")
        .arg(&rules)
        .output()
        .unwrap();
    let _ = (std::fs::remove_file(&rules), std::fs::remove_file(&own));
    assert!(!output.status.success());
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("--rules needs --device-issuer"), "{said}");
}

#[tokio::test]
async fn a_relay_on_two_cores_checks_devices_and_hands_them_over_between_cores() {
    // One register of verified devices for the server's
    // cores; a device back on the other core ends its older session at
    // once.
    run(async {
        let dir = std::env::temp_dir().join(format!("moqt-relay-cores-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let issuer = device_auth::pki::Issuer::new("device issuer").unwrap();
        let own = issuer
            .server_role(device_auth::ServerRole::CoreRelay, "c1", "localhost")
            .unwrap();
        let files = [
            ("c1.der", own.certificate.to_vec()),
            ("c1.key.der", own.key.clone()),
            ("issuer.der", issuer.certificate().to_vec()),
        ];
        for (name, content) in &files {
            std::fs::write(dir.join(name), content).unwrap();
        }
        let mut command = Command::new(env!("CARGO_BIN_EXE_moqt-relay"));
        command
            .args(["--network", device_auth::DEFAULT_NETWORK])
            .args(["--listen", "127.0.0.1:0", "--name", "c1"])
            .args(["--cores", "2", "--stats", "1"])
            .arg("--cert")
            .arg(dir.join("c1.der"))
            .arg("--key")
            .arg(dir.join("c1.key.der"))
            .arg("--device-issuer")
            .arg(dir.join("issuer.der"));
        let mut program = launch(command).await;
        let leaf = issuer.client("xx/acme/4711").unwrap();
        let address = program.address;
        let device = |core: usize, connect_count: u64| {
            let mut roots = RootCertStore::empty();
            roots.add(issuer.certificate()).unwrap();
            let mut config = moqt_quic::device_client_config(
                roots,
                transport(8, 8, WAIT, None).unwrap(),
                Some((leaf.certificate.clone(), leaf.private_key())),
                moqt_quic::KeyExchange::P256,
            )
            .unwrap();
            moqt_quic::shared_port::to_core(&mut config, core);
            async move {
                let connection = Endpoint::client(([127, 0, 0, 1], 0).into())
                    .unwrap()
                    .connect_with(config, address, "localhost")
                    .unwrap()
                    .await
                    .unwrap();
                let options = vec![
                    moqt::KeyValue::Int(moqt_location::CONNECT_COUNT_OPTION, connect_count),
                    implementation_option(),
                ];
                within(Session::start(connection, Role::Client, options))
                    .await
                    .unwrap()
            }
        };
        let first = device(0, 1).await;
        core_holds(&mut program, 0, 1).await;
        let second = device(1, 2).await;
        let reason = within(first.closed()).await;
        assert!(reason.contains("the device connected again"), "{reason}");
        within(async {
            loop {
                let line = line_with(&mut program, "core 0: Stats").await;
                if line.contains("devices_replaced: 1,") {
                    break;
                }
            }
        })
        .await;
        assert!(second.connection().close_reason().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

#[tokio::test]
async fn each_core_tells_the_location_server_its_own_devices() {
    // Each core pushes its own feed, and the location server
    // knows each device's core.
    run(async {
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let certificate = CertificateDer::from(generated.cert.der().to_vec());
        let key = quinn::rustls::pki_types::PrivateKeyDer::Pkcs8(
            quinn::rustls::pki_types::PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()),
        );
        let server = moqt_location::LocationServer::new();
        let endpoint = Endpoint::server(
            moqt_quic::server_config(
                vec![certificate.clone()],
                key,
                transport(4, 4, WAIT, None).unwrap(),
            )
            .unwrap(),
            ([127, 0, 0, 1], 0).into(),
        )
        .unwrap();
        let at = endpoint.local_addr().unwrap().to_string();
        {
            let server = server.clone();
            spawn_local(async move { server.serve(endpoint).await });
        }
        let trust = std::env::temp_dir().join(format!(
            "moqt-relay-location-trust-{}.der",
            std::process::id()
        ));
        std::fs::write(&trust, &certificate).unwrap();
        let trust_path = trust.to_string_lossy().into_owned();
        let program = start(&[
            "--cores",
            "2",
            "--location-server",
            &at,
            "--location-trust",
            &trust_path,
        ])
        .await;
        let _a = device_on(&program, "xx/acme/1", Some(0)).await;
        let _b = device_on(&program, "xx/acme/2", Some(1)).await;
        let core_of = |device: &[u8]| server.locate(device).and_then(|located| located.core);
        within(async {
            while core_of(b"xx/acme/1") != Some(0) || core_of(b"xx/acme/2") != Some(1) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert_eq!(&*server.locate(b"xx/acme/1").unwrap().relay, "r1");
        let _ = std::fs::remove_file(&trust);
    })
    .await;
}

/// A location server on loopback, with its endpoint for relays' pushes and
/// its endpoint for lookups, and a file with its certificate.
struct Locations {
    server: moqt_location::LocationServer,
    pushes: String,
    lookups: String,
    trust: std::path::PathBuf,
}

impl Drop for Locations {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.trust);
    }
}

/// Must be called inside a `LocalSet`.
fn locations(ip: IpAddr) -> Locations {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let certificate = generated.cert.der().to_vec();
    locations_showing(ip, &certificate, generated.key_pair.serialize_der())
}

/// [`locations`] with this certificate and its key (PKCS#8).
fn locations_showing(ip: IpAddr, certificate: &[u8], key_der: Vec<u8>) -> Locations {
    let certificate = CertificateDer::from(certificate.to_vec());
    let key = || {
        quinn::rustls::pki_types::PrivateKeyDer::Pkcs8(
            quinn::rustls::pki_types::PrivatePkcs8KeyDer::from(key_der.clone()),
        )
    };
    let server = moqt_location::LocationServer::new();
    let pushed = Endpoint::server(
        moqt_quic::server_config(
            vec![certificate.clone()],
            key(),
            transport(4, 4, WAIT, None).unwrap(),
        )
        .unwrap(),
        (ip, 0).into(),
    )
    .unwrap();
    let lookups = Endpoint::server(
        moqt_location::lookup::server_config(vec![certificate.clone()], key()).unwrap(),
        (ip, 0).into(),
    )
    .unwrap();
    let (pushes, lookups_at) = (
        pushed.local_addr().unwrap().to_string(),
        lookups.local_addr().unwrap().to_string(),
    );
    {
        let server = server.clone();
        spawn_local(async move { server.serve(pushed).await });
    }
    {
        let server = server.clone();
        spawn_local(async move { server.serve_lookups(lookups, 100).await });
    }
    let trust = std::env::temp_dir().join(format!(
        "moqt-relay-locations-{}-{}.der",
        std::process::id(),
        STARTED.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&trust, &certificate).unwrap();
    Locations {
        server,
        pushes,
        lookups: lookups_at,
        trust,
    }
}

/// Waits until the location server has `device` on `relay`, core `core`.
async fn located(locations: &Locations, device: &str, relay: &str, core: Option<u8>) {
    within(async {
        loop {
            let found = locations.server.locate(device.as_bytes());
            if found.is_some_and(|found| &*found.relay == relay && found.core == core) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
}

fn ns(name: &str) -> Namespace {
    Namespace::new(name.split('/'))
}

/// The callee waits for the caller's track to it.
fn wait_for_caller(
    callee: &Session,
    caller: &str,
) -> tokio::task::JoinHandle<Result<moqt_quic::Subscription, moqt_quic::Error>> {
    let (callee, namespace) = (callee.clone(), ns(caller));
    spawn_local(async move {
        let waiting = Parameters {
            rendezvous_timeout: Some(1 << 40),
            ..Parameters::default()
        };
        callee.subscribe(namespace, b"to-a".to_vec(), waiting).await
    })
}

/// The caller's track to the callee: published, one object sent, and the
/// callee's first object read.
async fn call(caller: &Session, caller_name: &str, alias: u64, callee: &Session) -> Vec<u8> {
    // Refused while the callee's subscription is still on its way.
    let _publication = within(async {
        loop {
            let published = caller
                .publish(
                    ns(caller_name),
                    b"to-a".to_vec(),
                    alias,
                    Parameters::default(),
                    vec![moqt::KeyValue::Int(0x3800, 7)],
                )
                .await;
            match published {
                Ok(publication) => return publication,
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    })
    .await;
    let header = moqt::SubgroupHeader {
        track_alias: alias,
        group: 0,
        subgroup: moqt::SubgroupId::Zero,
        priority: None,
        has_properties: false,
        end_of_group: true,
        first_object: true,
    };
    let mut writer = within(caller.open_subgroup(header)).await.unwrap();
    let object = moqt::SubgroupObject {
        object: 0,
        properties: None,
        content: moqt::ObjectContent::Payload(caller_name.as_bytes()),
    };
    writer.write(&object).await.unwrap();
    writer.finish();
    let mut stream = within(callee.accept_subgroup()).await.unwrap();
    let object = within(stream.next()).await.unwrap().unwrap();
    match object.object.content {
        moqt::ObjectContent::Payload(bytes) => bytes.to_vec(),
        other => panic!("not a payload: {other:?}"),
    }
}

#[tokio::test]
async fn a_device_reaches_a_device_on_another_core_of_its_relay() {
    // The core of the callee looks the caller up, finds it on
    // another core of its own relay, and links there by naming that core.
    run(async {
        let locations = locations(Ipv4Addr::LOCALHOST.into());
        let trust = locations.trust.to_string_lossy().into_owned();
        let program = start(&[
            "--cores",
            "2",
            "--location-server",
            &locations.pushes,
            "--location-trust",
            &trust,
            "--lookup",
            &locations.lookups,
            "--lookup-trust",
            &trust,
        ])
        .await;
        let callee = device_on(&program, "xx/acme/a", Some(0)).await;
        let caller = device_on(&program, "xx/acme/b", Some(1)).await;
        located(&locations, "xx/acme/b", "r1", Some(1)).await;
        let held = wait_for_caller(&callee, "xx/acme/b");
        assert_eq!(call(&caller, "xx/acme/b", 6, &callee).await, b"xx/acme/b");
        within(held).await.unwrap().unwrap();
    })
    .await;
}

#[tokio::test]
async fn a_core_relay_reaches_devices_on_every_core_of_another() {
    // A peer with two cores: each device is reached on its own core, over
    // a link of its own.
    run(async {
        let locations = locations(Ipv4Addr::LOCALHOST.into());
        let trust = locations.trust.to_string_lossy().into_owned();
        let pushing = [
            "--location-server",
            &locations.pushes,
            "--location-trust",
            &trust,
        ];
        let mut peer_args = vec!["--name", "c2", "--cores", "2"];
        peer_args.extend(pushing);
        let peer = start(&peer_args).await;
        let peer_trust = std::env::temp_dir().join(format!(
            "moqt-relay-peer-{}-{}.der",
            std::process::id(),
            STARTED.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&peer_trust, &peer.certificate).unwrap();
        let peer_trust_path = peer_trust.to_string_lossy().into_owned();
        let mut own_args = vec!["--name", "c1", "--lookup", &locations.lookups];
        // The location server says where c2 is: there is no list here.
        own_args.extend(["--lookup-trust", &trust]);
        own_args.extend(["--peer-trust", &peer_trust_path]);
        own_args.extend(pushing);
        let own = start(&own_args).await;
        let callee = device_on(&own, "xx/acme/a", None).await;
        let callers = [
            device_on(&peer, "xx/acme/b0", Some(0)).await,
            device_on(&peer, "xx/acme/b1", Some(1)).await,
        ];
        for (core, name) in [(0, "xx/acme/b0"), (1, "xx/acme/b1")] {
            located(&locations, name, "c2", Some(core)).await;
        }
        let held = [
            wait_for_caller(&callee, "xx/acme/b0"),
            wait_for_caller(&callee, "xx/acme/b1"),
        ];
        assert_eq!(
            call(&callers[0], "xx/acme/b0", 6, &callee).await,
            b"xx/acme/b0"
        );
        assert_eq!(
            call(&callers[1], "xx/acme/b1", 7, &callee).await,
            b"xx/acme/b1"
        );
        for held in held {
            within(held).await.unwrap().unwrap();
        }
        let _ = std::fs::remove_file(&peer_trust);
    })
    .await;
}

/// Location servers may be given at IPv4 and IPv6 addresses beside each
/// other: the second one here, the only one there is, gets the devices and
/// is asked for them.
#[tokio::test]
async fn location_servers_of_both_kinds_of_address_are_reached() {
    run(async {
        let locations = locations(Ipv6Addr::LOCALHOST.into());
        let trust = locations.trust.to_string_lossy().into_owned();
        let silent = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let nobody = silent.local_addr().unwrap();
        let pushes = format!("{nobody},{}", locations.pushes);
        let lookups = format!("{nobody},{}", locations.lookups);
        let mut held = Vec::new();
        for cores in ["1", "2"] {
            let name = format!("c{cores}");
            let program = start(&[
                "--name",
                &name,
                "--cores",
                cores,
                "--location-server",
                &pushes,
                "--location-trust",
                &trust,
                "--lookup",
                &lookups,
                "--lookup-trust",
                &trust,
            ])
            .await;
            let device = format!("xx/acme/{name}");
            let core = (cores == "2").then_some(1);
            let session = device_on(&program, &device, core.map(usize::from)).await;
            located(&locations, &device, &name, core).await;
            // It asks for a device that is nowhere: the question waits there.
            let asking = wait_for_caller(&session, "xx/acme/nobody");
            held.push((program, session, asking));
            within(async {
                while locations.server.waiting() < held.len() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await;
        }
    })
    .await;
}

/// A server's session on a core of the program: it names no device.
async fn server_on(program: &Program, core: usize) -> Session {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(program.certificate.clone()))
        .unwrap();
    let mut config = client_config(roots, transport(8, 8, WAIT, None).unwrap()).unwrap();
    moqt_quic::shared_port::to_core(&mut config, core);
    let connection = Endpoint::client(([127, 0, 0, 1], 0).into())
        .unwrap()
        .connect_with(config, program.address, "localhost")
        .unwrap()
        .await
        .unwrap();
    within(Session::start(
        connection,
        Role::Client,
        vec![implementation_option()],
    ))
    .await
    .unwrap()
}

/// The device offers its track `out` until the watcher takes it, as a
/// device asks again while nobody listens, and the watcher hears its first
/// object.
async fn heard(device: &Session, name: &str, alias: u64, watcher: &Session) {
    let offering = async {
        loop {
            let offered = device
                .publish(
                    ns(name),
                    b"out".to_vec(),
                    alias,
                    Parameters::default(),
                    vec![moqt::KeyValue::Int(0x3800, 7)],
                )
                .await;
            match offered {
                Ok(publication) => return publication,
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    };
    let taking = async {
        let incoming = watcher.accept_request().await.unwrap();
        let request = incoming.request().await.unwrap().expect("a request");
        let moqt::Message::Publish { namespace, .. } = &request.message else {
            panic!("not a PUBLISH: {:?}", request.message)
        };
        assert_eq!(*namespace, ns(name));
        request.accept_publish().await.unwrap()
    };
    let (_publication, _subscription) = within(async { tokio::join!(offering, taking) }).await;
    let header = moqt::SubgroupHeader {
        track_alias: alias,
        group: 0,
        subgroup: moqt::SubgroupId::Zero,
        priority: None,
        has_properties: false,
        end_of_group: true,
        first_object: true,
    };
    let mut writer = within(device.open_subgroup(header)).await.unwrap();
    let object = moqt::SubgroupObject {
        object: 0,
        properties: None,
        content: moqt::ObjectContent::Payload(name.as_bytes()),
    };
    writer.write(&object).await.unwrap();
    writer.finish();
    let mut stream = within(watcher.accept_subgroup()).await.unwrap();
    let object = within(stream.next()).await.unwrap().unwrap();
    assert_eq!(
        object.object.content,
        moqt::ObjectContent::Payload(name.as_bytes())
    );
}

#[tokio::test]
async fn a_watch_on_one_core_hears_devices_on_the_other_cores_of_its_relay() {
    // The other cores are asked as peers are, but where the relay reaches
    // itself: nobody answers here where others are told to reach it.
    run(async {
        let locations = locations(Ipv4Addr::LOCALHOST.into());
        let trust = locations.trust.to_string_lossy().into_owned();
        let silent = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let nobody = silent.local_addr().unwrap().to_string();
        let program = start(&[
            "--cores",
            "3",
            "--internal",
            &nobody,
            "--location-server",
            &locations.pushes,
            "--location-trust",
            &trust,
            "--lookup",
            &locations.lookups,
            "--lookup-trust",
            &trust,
        ])
        .await;
        let watcher = server_on(&program, 0).await;
        let _watch = within(watcher.subscribe_tracks(ns("xx/acme"), Parameters::default()))
            .await
            .unwrap();
        for core in 0..3 {
            let name = format!("xx/acme/d{core}");
            let device = device_on(&program, &name, Some(core)).await;
            heard(&device, &name, 6, &watcher).await;
        }
    })
    .await;
}

/// Of a core relay in the watcher's own region, and of one in another region,
/// which its location server hears of from the other one's: there only for
/// what crosses.
#[tokio::test]
async fn a_watch_hears_devices_on_every_core_of_another_core_relay() {
    run(async {
        for elsewhere in [false, true] {
            let own_region = locations(Ipv4Addr::LOCALHOST.into());
            let other_region = locations(Ipv4Addr::LOCALHOST.into());
            let trust = own_region.trust.to_string_lossy().into_owned();
            let other_trust = other_region.trust.to_string_lossy().into_owned();
            let mut roots = RootCertStore::empty();
            let certificate = std::fs::read(&other_region.trust).unwrap();
            roots.add(CertificateDer::from(certificate)).unwrap();
            let limits = transport(4, 4, WAIT, None).unwrap();
            spawn_local(own_region.server.follow_regions(
                Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap(),
                client_config(roots, limits).unwrap(),
                vec![vec![other_region.pushes.parse().unwrap()]],
                "localhost".to_string(),
                WAIT,
            ));
            let mut peer_args = vec!["--name", "c2", "--cores", "2"];
            peer_args.extend(match elsewhere {
                false => ["--location-server", &own_region.pushes],
                true => ["--location-server", &other_region.pushes],
            });
            peer_args.extend([
                "--location-trust",
                if elsewhere { &other_trust } else { &trust },
            ]);
            let peer = start(&peer_args).await;
            let peer_trust = temporary("peer");
            std::fs::write(&peer_trust, &peer.certificate).unwrap();
            let peer_trust_path = peer_trust.to_string_lossy().into_owned();
            let mut own_args = vec!["--name", "c1", "--lookup", &own_region.lookups];
            // The location server says which core relays there are.
            own_args.extend(["--lookup-trust", &trust]);
            own_args.extend(["--peer-trust", &peer_trust_path]);
            own_args.extend(["--location-server", &own_region.pushes]);
            own_args.extend(["--location-trust", &trust]);
            if elsewhere {
                own_args.extend(["--across-regions", "pool", "--across-regions", "xx/acme"]);
            }
            let own = start(&own_args).await;
            let watcher = server_on(&own, 0).await;
            let _watch = within(watcher.subscribe_tracks(ns("xx"), Parameters::default()))
                .await
                .unwrap();
            for core in 0..2 {
                let name = format!("xx/acme/b{core}");
                let device = device_on(&peer, &name, Some(core)).await;
                heard(&device, &name, 6, &watcher).await;
                // What does not cross is asked of none of the cores.
                if elsewhere {
                    let (other, none) = (ns("xx/beta/b"), Parameters::default());
                    let offered = device.publish(other, b"out".to_vec(), 7, none, Vec::new());
                    let answer = within(offered).await;
                    assert!(
                        matches!(&answer, Err(moqt_quic::Error::Refused(error))
                            if error.code == moqt::request_error::UNINTERESTED),
                        "core {core}: {:?}",
                        answer.map(|_| "taken")
                    );
                }
            }
            let _ = std::fs::remove_file(&peer_trust);
        }
    })
    .await;
}

/// A core relay that starts again with more cores or with one, and is reached
/// elsewhere now, is heard on each of them.
#[tokio::test]
async fn a_watch_hears_the_cores_a_core_relay_has_after_a_restart() {
    run(async {
        let locations = locations(Ipv4Addr::LOCALHOST.into());
        let trust = locations.trust.to_string_lossy().into_owned();
        let pushing = [
            "--location-server",
            &locations.pushes,
            "--location-trust",
            &trust,
        ];
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let file = |kind: &str, bytes: &[u8]| {
            let path = temporary(&format!("restarted-{kind}"));
            std::fs::write(&path, bytes).unwrap();
            path.to_string_lossy().into_owned()
        };
        let certificate = file("cert", generated.cert.der());
        let key = file("key", &generated.key_pair.serialize_der());
        let peer = |cores: &str| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_moqt-relay"));
            command
                .args(["--network", device_auth::DEFAULT_NETWORK])
                .args(["--listen", "127.0.0.1:0", "--name", "c2"])
                .args(["--cert", &certificate, "--key", &key, "--cores", cores])
                .args(pushing);
            let der = generated.cert.der().to_vec();
            async move {
                let mut program = launch(command).await;
                program.certificate = der;
                program
            }
        };
        let mut own_args = vec!["--name", "c1", "--lookup", &locations.lookups];
        own_args.extend(["--lookup-trust", &trust, "--peer-trust", &certificate]);
        own_args.extend(pushing);
        let own = start(&own_args).await;
        let watcher = server_on(&own, 0).await;
        let _watch = within(watcher.subscribe_tracks(ns("xx/acme"), Parameters::default()))
            .await
            .unwrap();
        for (round, cores) in [2, 3, 1, 2].into_iter().enumerate() {
            let mut peer = peer(&cores.to_string()).await;
            for core in 0..cores {
                let name = format!("xx/acme/{round}-{core}");
                let device = device_on(&peer, &name, Some(core)).await;
                heard(&device, &name, 6, &watcher).await;
            }
            signal(&peer, "TERM");
            ended(&mut peer).await;
        }
        let _ = (
            std::fs::remove_file(&certificate),
            std::fs::remove_file(&key),
        );
    })
    .await;
}

/// A relay that is stopped says so to its location servers: it is off their
/// list of core relays at once, not when its silence is noticed.
#[tokio::test]
async fn a_relay_that_is_stopped_leaves_its_location_servers_at_once() {
    run(async {
        let locations = locations(Ipv4Addr::LOCALHOST.into());
        let trust = locations.trust.to_string_lossy().into_owned();
        let named = Rc::new(Cell::new(0));
        let telling = named.clone();
        let mut roots = RootCertStore::empty();
        let certificate = std::fs::read(&locations.trust).unwrap();
        roots.add(CertificateDer::from(certificate)).unwrap();
        spawn_local(moqt_location::push_to(
            moqt_location::Feed::new(),
            moqt_location::CoreRelay {
                name: "c9".to_string(),
                core: None,
                addresses: Default::default(),
            },
            Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap(),
            client_config(roots, transport(8, 8, WAIT, None).unwrap()).unwrap(),
            locations.pushes.parse().unwrap(),
            "localhost".to_string(),
            move |relays| telling.set(relays.len()),
        ));
        for cores in ["1", "3"] {
            let mut relay = start(&[
                "--cores",
                cores,
                "--location-server",
                &locations.pushes,
                "--location-trust",
                &trust,
            ])
            .await;
            let names = |count: usize| {
                let named = named.clone();
                async move {
                    while named.get() != count {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            };
            within(names(2)).await;
            signal(&relay, "TERM");
            ended(&mut relay).await;
            let stopped = std::time::Instant::now();
            let _ = tokio::time::timeout(Duration::from_secs(20), names(1)).await;
            let after = stopped.elapsed();
            assert!(after < Duration::from_secs(1), "{cores} cores: {after:?}");
        }
    })
    .await;
}

const DRAINING: [&str; 4] = ["--drain-to", "127.0.0.1:9", "--drain-within", "60"];

#[tokio::test]
async fn a_core_that_panics_is_stopped_and_the_others_drain() {
    //
    run(async {
        let mut options = vec!["--cores", "3"];
        options.extend(DRAINING);
        let mut program = start_panicking(&options, Some("core-0")).await;
        let lost = device_on(&program, "xx/acme/0", Some(0)).await;
        let kept = [
            device_on(&program, "xx/acme/1", Some(1)).await,
            device_on(&program, "xx/acme/2", Some(2)).await,
        ];
        tokio::time::sleep(Duration::from_millis(300)).await;
        signal(&program, "USR1");
        // The core that panicked does not drain: its device is cut off.
        let reason = within(lost.closed()).await;
        assert!(reason.contains("relay shutting down"), "{reason}");
        assert!(lost.goaway_received().await.is_err());
        line_with(&mut program, "core 0 panicked and is stopped").await;
        // The others drain as on SIGTERM.
        for device in &kept {
            let goaway = within(device.goaway_received()).await.unwrap();
            assert_eq!(goaway.uri, b"127.0.0.1:9");
            device.close(0, "moved");
        }
        line_with(&mut program, "drained: 2 devices sent away, 0 left").await;
        line_with(&mut program, "moqt-relay stopped").await;
        failed(&mut program, 1).await;
    })
    .await;
}

#[tokio::test]
async fn a_core_that_ended_in_a_panic_leaves_its_socket_to_no_other_core() {
    // The thread of core 0 ends, and its relay's socket with
    // it. Were the socket closed, the kernel would move core 2's socket
    // into its place, and what the devices on core 2 send would reach
    // core 1 or core 2 by their addresses.
    run(async {
        let mut options = vec!["--cores", "3"];
        options.extend(DRAINING);
        let mut program = start_panicking(&options, Some("core-0-thread")).await;
        let mut devices = Vec::new();
        for number in 0..8 {
            devices.push(device_on(&program, &format!("xx/acme/{number}"), Some(2)).await);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        signal(&program, "USR1");
        line_with(&mut program, "core 0 panicked and is stopped").await;
        for device in &devices {
            within(device.goaway_received()).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        // Their core hears every one of them leave, and at once: a device
        // it does not hear is gone for it only when its session times out.
        for device in &devices {
            device.close(0, "moved");
        }
        let drained = line_with(&mut program, "drained: 8 devices sent away, 0 left");
        tokio::time::timeout(Duration::from_secs(3), drained)
            .await
            .expect("a core did not hear its devices leave");
        failed(&mut program, 1).await;
    })
    .await;
}

#[tokio::test]
async fn a_second_panic_ends_the_program_at_once() {
    //
    run(async {
        let mut options = vec!["--cores", "3"];
        options.extend(DRAINING);
        let mut program = start_panicking(&options, Some("core-0 core-1")).await;
        // A device that would hold the drain up for a minute.
        let _staying = device_on(&program, "xx/acme/2", Some(2)).await;
        let _first = device_on(&program, "xx/acme/0", Some(0)).await;
        let _second = device_on(&program, "xx/acme/1", Some(1)).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        signal(&program, "USR1");
        aborted(&mut program).await;
    })
    .await;
}

#[tokio::test]
async fn a_panic_where_nothing_can_drain_ends_the_program_at_once() {
    // Without --drain-to, or with one core; and a panic on the
    // main thread, which is no core.
    run(async {
        let setups: [(&[&str], &str); 4] = [
            (&["--cores", "2"], "core-0"),
            (&DRAINING, "main"),
            (&[], "main"),
            (&["--cores", "2", "--drain-to", "127.0.0.1:9"], "main"),
        ];
        for (options, place) in setups {
            let mut program = start_panicking(options, Some(place)).await;
            let _device = device_on(&program, "xx/acme/0", Some(0)).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            signal(&program, "USR1");
            aborted(&mut program).await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_connect_to_the_core_that_panicked_is_refused_at_once() {
    // The stopped core's socket stays open and refuses
    // new connections, so a device tries again at once; silent, it waited
    // for its idle timeout, 30 s here. Whether the core's task panicked or
    // its thread ended.
    run(async {
        for place in ["core-0", "core-0-thread"] {
            let mut options = vec!["--cores", "3"];
            options.extend(DRAINING);
            let mut program = start_panicking(&options, Some(place)).await;
            let _staying = device_on(&program, "xx/acme/1", Some(1)).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            signal(&program, "USR1");
            line_with(&mut program, "core 0 panicked and is stopped").await;
            line_with(&mut program, "core 0 refuses new connections").await;
            let mut roots = RootCertStore::empty();
            roots
                .add(CertificateDer::from(program.certificate.clone()))
                .unwrap();
            let limits = transport(8, 8, Duration::from_secs(30), None).unwrap();
            let mut config = client_config(roots, limits).unwrap();
            moqt_quic::shared_port::to_core(&mut config, 0);
            let asked = std::time::Instant::now();
            let ended = tokio::time::timeout(
                Duration::from_secs(5),
                Endpoint::client(([127, 0, 0, 1], 0).into())
                    .unwrap()
                    .connect_with(config, program.address, "localhost")
                    .unwrap(),
            )
            .await
            .unwrap_or_else(|_| panic!("{place}: the connect was not answered within 5 s"));
            let Err(error) = ended else {
                panic!("{place}: the stopped core took a connection");
            };
            assert!(
                matches!(error, quinn::ConnectionError::ConnectionClosed(ref close)
                    if close.error_code == quinn::TransportErrorCode::CONNECTION_REFUSED),
                "{place}: {error}"
            );
            assert!(asked.elapsed() < Duration::from_secs(2), "{place}");
        }
    })
    .await;
}

/// How long a device waits that connects to the core that panicked, while
/// the others drain (its socket is open and refuses; it
/// was silent, and the device waited its idle timeout). Run with
/// `--ignored --nocapture`.
#[tokio::test]
#[ignore]
async fn measure_a_connect_to_the_core_that_panicked() {
    run(async {
        let mut options = vec!["--cores", "3"];
        options.extend(DRAINING);
        let mut program = start_panicking(&options, Some("core-0")).await;
        let _staying = device_on(&program, "xx/acme/1", Some(1)).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        signal(&program, "USR1");
        line_with(&mut program, "core 0 panicked and is stopped").await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        for idle in [5, 10, 30] {
            let mut roots = RootCertStore::empty();
            roots
                .add(CertificateDer::from(program.certificate.clone()))
                .unwrap();
            let limits = transport(8, 8, Duration::from_secs(idle), None).unwrap();
            let mut config = client_config(roots, limits).unwrap();
            moqt_quic::shared_port::to_core(&mut config, 0);
            let asked = std::time::Instant::now();
            let ended = Endpoint::client(([127, 0, 0, 1], 0).into())
                .unwrap()
                .connect_with(config, program.address, "localhost")
                .unwrap()
                .await;
            println!(
                "idle timeout {idle} s: the connect ended after {:.1} s: {:?}",
                asked.elapsed().as_secs_f64(),
                ended.err().map(|error| error.to_string())
            );
        }
    })
    .await;
}

/// The KB a `receive buffer: N KB` line names.
fn kilobytes(line: &str) -> usize {
    let figure = line.split("receive buffer: ").nth(1).unwrap_or("");
    let figure = figure.split(' ').next().unwrap_or("");
    figure
        .parse()
        .unwrap_or_else(|_| panic!("no figure in {line:?}"))
}

#[tokio::test]
async fn the_relay_asks_for_a_large_receive_buffer_and_says_what_it_got() {
    // With the kernel's default buffer, 30,000 devices subscribing at once
    // overflowed it, and devices whose every try was dropped were closed
    // at the idle timeout. Above `net.core.rmem_max` the relay needs
    // `CAP_NET_ADMIN`, which the test container has.
    run(async {
        for cores in ["1", "2"] {
            let mut program = start(&["--cores", cores]).await;
            let line = line_with(&mut program, "receive buffer: ").await;
            assert_eq!(kilobytes(&line), 8192, "{cores} cores: {line}");
        }
    })
    .await;
}

#[tokio::test]
async fn a_receive_buffer_of_zero_keeps_the_kernels() {
    run(async {
        let mut program = start(&["--receive-buffer", "0"]).await;
        let line = line_with(&mut program, "receive buffer: ").await;
        assert!(kilobytes(&line) < 8192, "{line}");
    })
    .await;
}

#[tokio::test]
async fn the_relay_goes_on_when_its_output_is_gone() {
    // A log reader that ends closes the relay's stdout, and the relay's
    // next figures find nobody to read them. That must not end the relay.
    run(async {
        let file = std::env::temp_dir().join(format!(
            "moqt-relay-{}-{}.der",
            std::process::id(),
            STARTED.fetch_add(1, Ordering::Relaxed)
        ));
        let mut child = Command::new(env!("CARGO_BIN_EXE_moqt-relay"))
            .args(["--network", device_auth::DEFAULT_NETWORK])
            .args(["--listen", "127.0.0.1:0", "--name", "r1", "--stats", "1"])
            .arg("--self-signed")
            .arg(&file)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut listening = String::new();
        // The reader ends with this statement, and stdout with it.
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut listening)
            .unwrap();
        let (_, lines) = mpsc::channel::<String>();
        let mut program = Program {
            address: listening
                .trim()
                .rsplit(' ')
                .next()
                .unwrap()
                .parse()
                .unwrap(),
            certificate: std::fs::read(&file).unwrap(),
            child,
            lines,
        };
        let _ = std::fs::remove_file(&file);
        // Two periods of figures written to nobody.
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert!(
            program.child.try_wait().unwrap().is_none(),
            "the relay ended"
        );
        let device = device(&program, "xx/acme/1").await;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(device.connection().close_reason().is_none());
        assert!(
            program.child.try_wait().unwrap().is_none(),
            "the relay ended"
        );
    })
    .await;
}

/// A file of its own in the temporary directory.
fn temporary(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "moqt-relay-{}-{}-{name}",
        std::process::id(),
        STARTED.fetch_add(1, Ordering::Relaxed)
    ))
}

#[tokio::test]
async fn the_relay_takes_its_options_from_a_file() {
    // The file gives everything; the command line wins where both give an
    // option.
    run(async {
        let certificate = temporary("relay.der");
        let file = temporary("relay.toml");
        std::fs::write(
            &file,
            format!(
                "# r1, for the test\n\
                 network = \"{}\"\n\
                 listen  = \"127.0.0.1:0\"\n\
                 name    = \"r1\"\n\
                 self-signed = \"{}\"\n\
                 receive-buffer = 0\n",
                device_auth::DEFAULT_NETWORK,
                certificate.display()
            ),
        )
        .unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_moqt-relay"));
        command
            .arg("-f")
            .arg(&file)
            .args(["--receive-buffer", "4194304"])
            .stderr(Stdio::null());
        let mut program = launch(command).await;
        program.certificate = std::fs::read(&certificate).unwrap();
        let line = line_with(&mut program, "receive buffer: ").await;
        assert_eq!(kilobytes(&line), 4096, "{line}");
        let _device = device(&program, "xx/acme/1").await;
        let _ = std::fs::remove_file(&certificate);
        let _ = std::fs::remove_file(&file);
    })
    .await;
}

#[test]
fn the_relay_refuses_a_wrong_option_in_its_file_with_its_line() {
    let file = temporary("wrong.toml");
    std::fs::write(&file, "network = \"relay-net\"\ncores = \"many\"\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_moqt-relay"))
        .arg("-f")
        .arg(&file)
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&file);
    assert!(!output.status.success());
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("line 2"), "{said}");
}

/// Asks the director `d1` at `at` as the server whose certificate and key
/// are given, trusting `issuer`: the answer as text, or why there is none.
async fn ask_director(
    at: SocketAddr,
    issuer: &[u8],
    certificate: Vec<u8>,
    key: Vec<u8>,
) -> Result<String, String> {
    ask_director_named(at, "d1.director.relay-net", issuer, certificate, key).await
}

/// [`ask_director`] for the director `name`.
async fn ask_director_named(
    at: SocketAddr,
    name: &str,
    issuer: &[u8],
    certificate: Vec<u8>,
    key: Vec<u8>,
) -> Result<String, String> {
    use quinn::rustls;
    let provider = moqt_quic::provider(moqt_quic::KeyExchange::HybridOrP256);
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(issuer.to_vec())).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![CertificateDer::from(certificate)],
            quinn::rustls::pki_types::PrivateKeyDer::Pkcs8(key.into()),
        )
        .unwrap();
    tls.alpn_protocols = vec![director::alpn()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(std::sync::Arc::new(tls))
        .map_err(|error| error.to_string())?;
    let endpoint = Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap();
    let config = quinn::ClientConfig::new(std::sync::Arc::new(crypto));
    let connection = endpoint
        .connect_with(config, at, name)
        .map_err(|error| error.to_string())?
        .await
        .map_err(|error| error.to_string())?;
    let (mut send, mut recv) = connection.open_bi().await.map_err(|e| e.to_string())?;
    send.write_all(b"relay").await.map_err(|e| e.to_string())?;
    send.finish().map_err(|e| e.to_string())?;
    let answer = recv.read_to_end(8192).await.map_err(|e| e.to_string())?;
    connection.close(0u32.into(), b"");
    String::from_utf8(answer).map_err(|error| error.to_string())
}

/// The stderr of a program started with it piped, line by line.
fn errors_of(program: &mut Program) -> mpsc::Receiver<String> {
    let stderr = program.child.stderr.take().unwrap();
    let (sender, errors) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                return;
            }
        }
    });
    errors
}

/// The lines of `errors` with `needle` in them that come within `wait`.
async fn errors_with(errors: &mpsc::Receiver<String>, needle: &str, wait: Duration) -> Vec<String> {
    let mut found = Vec::new();
    let until = tokio::time::Instant::now() + wait;
    while tokio::time::Instant::now() < until {
        match errors.try_recv() {
            Ok(line) if line.contains(needle) => found.push(line),
            Ok(_) => {}
            Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
        }
    }
    found
}

/// Director d1 in this process, and the relay program r1 reporting to it,
/// given to the relay as `--director <given>=<d1's address>`.
struct ReportingToD1 {
    _program: Program,
    at: SocketAddr,
    issuer: issuer::Authority,
    dir: std::path::PathBuf,
    /// The relay's stderr, line by line.
    errors: mpsc::Receiver<String>,
}

impl Drop for ReportingToD1 {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn reporting_to_d1(given: &str) -> ReportingToD1 {
    use device_auth::ServerRole;
    use quinn::rustls::pki_types::PrivateKeyDer;
    let dir = temporary("reporting");
    std::fs::create_dir_all(&dir).unwrap();
    let file = |name: &str, bytes: &[u8]| {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    };
    let factory = issuer::Authority::new("test factory CA", 30).unwrap();
    let issuer = issuer::Authority::new("test issuer", 20).unwrap();
    // The director, in this process.
    let director_name = "d1.director.relay-net".to_string();
    let (certificate, key) = issuer
        .server_certificate(ServerRole::Director, "d1", &[director_name], 1)
        .unwrap();
    let credentials = moqt_quic::Credentials::new(certificate, key).unwrap();
    let config = director::server_config(
        &credentials,
        CertificateDer::from(issuer.der().to_vec()),
        CertificateDer::from(factory.der().to_vec()),
        moqt_quic::KeyExchange::HybridOrP256,
    )
    .unwrap();
    let endpoint = Endpoint::server(config, ([127, 0, 0, 1], 0).into()).unwrap();
    let at = endpoint.local_addr().unwrap();
    let director = director::Director::new(
        director::Plan::read("regions here\n").unwrap(),
        factory.der(),
        moqt_quic::Clock::Unsynchronised,
        director::Limits::default(),
    )
    .unwrap();
    spawn_local(director.serve(endpoint));
    // The relay, as a program.
    let (certificate, key) = issuer
        .server_certificate(ServerRole::CoreRelay, "r1", &["localhost".to_string()], 1)
        .unwrap();
    let PrivateKeyDer::Pkcs8(key) = key else {
        panic!("not PKCS#8")
    };
    let issuer_file = file("issuer.der", issuer.der());
    let mut command = Command::new(env!("CARGO_BIN_EXE_moqt-relay"));
    command
        .args(["--network", device_auth::DEFAULT_NETWORK])
        .args(["--listen", "127.0.0.1:0", "--name", "r1"])
        .arg("--cert")
        .arg(file("r1.der", &certificate))
        .arg("--key")
        .arg(file("r1.key", key.secret_pkcs8_der()))
        .arg("--device-issuer")
        .arg(&issuer_file)
        .args(["--director", &format!("{given}={at}")])
        .arg("--director-trust")
        .arg(&issuer_file)
        .args(["--region", "here", "--announce", "203.0.113.9:17443"])
        .args(["--state-every", "1"])
        .stderr(Stdio::piped());
    let mut program = launch(command).await;
    let errors = errors_of(&mut program);
    ReportingToD1 {
        _program: program,
        at,
        issuer,
        dir,
        errors,
    }
}

impl ReportingToD1 {
    /// What d1 answers an enrolled asker, once it names a relay.
    async fn answer(&self) -> String {
        use device_auth::ServerRole;
        use quinn::rustls::pki_types::PrivateKeyDer;
        let (asker, asker_key) = self
            .issuer
            .server_certificate(ServerRole::Relay, "l3", &[], 1)
            .unwrap();
        let PrivateKeyDer::Pkcs8(asker_key) = asker_key else {
            panic!("not PKCS#8")
        };
        within(async {
            loop {
                let asked = ask_director(
                    self.at,
                    self.issuer.der(),
                    asker.to_vec(),
                    asker_key.secret_pkcs8_der().to_vec(),
                )
                .await;
                if let Ok(answer) = asked {
                    return answer;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
    }
}

#[tokio::test]
async fn the_relay_reports_its_state_to_the_directors() {
    // A core relay with --director: the director sends askers to it, by the
    // name in its certificate and at the address it announced.
    run(async {
        let reporting = reporting_to_d1("d1").await;
        let answer = reporting.answer().await;
        assert!(
            answer.contains("\"name\":\"r1.core-relay.relay-net\""),
            "{answer}"
        );
        assert!(
            answer.contains("\"address\":\"203.0.113.9:17443\""),
            "{answer}"
        );
    })
    .await;
}

#[tokio::test]
async fn the_relay_takes_a_directors_full_name_as_it_is() {
    // `--director d1.director.relay-net=ADDRESS`: the name the director's
    // certificate gives, not completed a second time.
    run(async {
        let reporting = reporting_to_d1("d1.director.relay-net").await;
        let answer = reporting.answer().await;
        assert!(
            answer.contains("\"name\":\"r1.core-relay.relay-net\""),
            "{answer}"
        );
    })
    .await;
}

#[tokio::test]
async fn the_relay_says_when_a_directors_certificate_does_not_match() {
    // d2 is asked for at d1's address: the relay refuses d1's certificate
    // and says so on stderr, once while it goes on trying.
    run(async {
        let reporting = reporting_to_d1("d2").await;
        let wait = Duration::from_secs(4);
        let said = errors_with(&reporting.errors, "d2.director.relay-net", wait).await;
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains(&reporting.at.to_string()), "{said:?}");
        assert!(said[0].contains("certificate"), "{said:?}");
    })
    .await;
}

#[tokio::test]
async fn the_relay_says_when_it_cannot_reach_a_location_server_and_when_it_can() {
    // The location server shows ls1's certificate where the relay was told
    // ls2, then ls2's. For its pushes and for its lookups the relay says
    // each once, though both its cores push and go on trying.
    run(async {
        let issuer = issuer::Authority::new("test issuer", 20).unwrap();
        let certificate = |name: &str| {
            let role = device_auth::ServerRole::LocationServer;
            let (certificate, key) = issuer.server_certificate(role, name, &[], 1).unwrap();
            (vec![certificate], key)
        };
        let pushes = |name: &str| {
            let (certificate, key) = certificate(name);
            moqt_quic::server_config(certificate, key, transport(4, 4, WAIT, None).unwrap())
                .unwrap()
        };
        let lookups = |name: &str| {
            let (certificate, key) = certificate(name);
            moqt_location::lookup::server_config(certificate, key).unwrap()
        };
        let loopback = ([127, 0, 0, 1], 0).into();
        let pushed = Endpoint::server(pushes("ls1"), loopback).unwrap();
        let looked_up = Endpoint::server(lookups("ls1"), loopback).unwrap();
        let at = [&pushed, &looked_up].map(|it| it.local_addr().unwrap().to_string());
        let server = moqt_location::LocationServer::new();
        let (serving, answering) = (server.clone(), server);
        let (pushed_to, asked) = (pushed.clone(), looked_up.clone());
        spawn_local(async move { serving.serve(pushed_to).await });
        spawn_local(async move { answering.serve_lookups(asked, 100).await });

        let (own, trust) = (temporary("r1.der"), temporary("locations.der"));
        std::fs::write(&trust, issuer.der()).unwrap();
        let name = "ls2.location-server.relay-net";
        let mut command = Command::new(env!("CARGO_BIN_EXE_moqt-relay"));
        command
            .args(["--network", device_auth::DEFAULT_NETWORK])
            .args(["--listen", "127.0.0.1:0", "--name", "r1", "--cores", "2"])
            .arg("--self-signed")
            .arg(&own)
            .args(["--location-server", &at[0], "--location-server-name", name])
            .args(["--lookup", &at[1], "--lookup-name", name])
            .arg("--location-trust")
            .arg(&trust)
            .arg("--lookup-trust")
            .arg(&trust)
            .stderr(Stdio::piped());
        let mut program = launch(command).await;
        let errors = errors_of(&mut program);
        program.certificate = std::fs::read(&own).unwrap();
        let _ = (std::fs::remove_file(&own), std::fs::remove_file(&trust));
        // Nobody has this device: the relay asks where it is, again and
        // again.
        let device = device_on(&program, "xx/acme/a", Some(0)).await;
        let _asking = wait_for_caller(&device, "xx/acme/b");

        // Once each, while the tries go on for two seconds more.
        let mut said = Vec::new();
        within(async {
            while !at
                .iter()
                .all(|at| said.iter().any(|line: &String| line.contains(at)))
            {
                said.extend(errors_with(&errors, name, Duration::from_millis(50)).await);
            }
        })
        .await;
        said.extend(errors_with(&errors, name, Duration::from_secs(2)).await);
        assert_eq!(said.len(), 2, "{said:?}");
        for line in &said {
            assert!(line.contains(": certificate refused: "), "{said:?}");
        }
        // The next try for a push comes up to a minute later.
        pushed.set_server_config(Some(pushes("ls2")));
        looked_up.set_server_config(Some(lookups("ls2")));
        let reached = at.map(|at| format!("location server {name} at {at}: reached"));
        let mut said = Vec::new();
        tokio::time::timeout(Duration::from_secs(90), async {
            while !reached.iter().all(|line| said.contains(line)) {
                said.extend(errors_with(&errors, name, Duration::from_millis(50)).await);
            }
        })
        .await
        .unwrap_or_else(|_| panic!("not said to be reached: {said:?}"));
    })
    .await;
}

#[test]
fn a_director_is_given_by_a_directors_name() {
    // A name the network gives another role, or none, is no director's.
    for given in ["c1.core-relay.relay-net", "x.relay-net"] {
        let output = Command::new(env!("CARGO_BIN_EXE_moqt-relay"))
            .args(["--network", device_auth::DEFAULT_NETWORK, "--name", "r1"])
            .args(["--director", &format!("{given}=127.0.0.1:9")])
            .args(["--region", "here", "--announce", "203.0.113.9:17443"])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{given}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.contains(&format!("--director {given}: not a director's name")),
            "{given}: {error}"
        );
    }
}

#[tokio::test]
async fn the_relay_finds_the_directors_by_a_dns_name() {
    // A core relay with --directors NAME:PORT reports to every address the
    // name has, taking any director of its network there: here `localhost`,
    // and a director whose certificate names neither.
    use device_auth::ServerRole;
    use quinn::rustls::pki_types::PrivateKeyDer;
    run(async {
        let dir = temporary("dns");
        std::fs::create_dir_all(&dir).unwrap();
        let file = |name: &str, bytes: &[u8]| {
            let path = dir.join(name);
            std::fs::write(&path, bytes).unwrap();
            path
        };
        let factory = issuer::Authority::new("test factory CA", 30).unwrap();
        let issuer = issuer::Authority::new("test issuer", 20).unwrap();
        // The director, in this process.
        let director_name = "d1.director.relay-net".to_string();
        let (certificate, key) = issuer
            .server_certificate(ServerRole::Director, "d1", &[director_name], 1)
            .unwrap();
        let credentials = moqt_quic::Credentials::new(certificate, key).unwrap();
        let config = director::server_config(
            &credentials,
            CertificateDer::from(issuer.der().to_vec()),
            CertificateDer::from(factory.der().to_vec()),
            moqt_quic::KeyExchange::HybridOrP256,
        )
        .unwrap();
        let endpoint = Endpoint::server(config, ([127, 0, 0, 1], 0).into()).unwrap();
        let at = endpoint.local_addr().unwrap();
        let director = director::Director::new(
            director::Plan::read("regions here\n").unwrap(),
            factory.der(),
            moqt_quic::Clock::Unsynchronised,
            director::Limits::default(),
        )
        .unwrap();
        spawn_local(director.serve(endpoint));
        // The relay, as a program.
        let (certificate, key) = issuer
            .server_certificate(ServerRole::CoreRelay, "r1", &["localhost".to_string()], 1)
            .unwrap();
        let PrivateKeyDer::Pkcs8(key) = key else {
            panic!("not PKCS#8")
        };
        let issuer_file = file("issuer.der", issuer.der());
        let mut command = Command::new(env!("CARGO_BIN_EXE_moqt-relay"));
        command
            .args(["--network", device_auth::DEFAULT_NETWORK])
            .args(["--listen", "127.0.0.1:0", "--name", "r1"])
            .arg("--cert")
            .arg(file("r1.der", &certificate))
            .arg("--key")
            .arg(file("r1.key", key.secret_pkcs8_der()))
            .arg("--device-issuer")
            .arg(&issuer_file)
            .args(["--directors", &format!("localhost:{}", at.port())])
            .arg("--director-trust")
            .arg(&issuer_file)
            .args(["--region", "here", "--announce", "203.0.113.9:17443"])
            .args(["--state-every", "1"])
            .stderr(Stdio::null());
        let _program = launch(command).await;
        // An enrolled asker is sent to it.
        let (asker, asker_key) = issuer
            .server_certificate(ServerRole::Relay, "l3", &[], 1)
            .unwrap();
        let PrivateKeyDer::Pkcs8(asker_key) = asker_key else {
            panic!("not PKCS#8")
        };
        let answer = within(async {
            loop {
                let asked = ask_director(
                    at,
                    issuer.der(),
                    asker.to_vec(),
                    asker_key.secret_pkcs8_der().to_vec(),
                )
                .await;
                if let Ok(answer) = asked {
                    return answer;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            answer.contains("\"name\":\"r1.core-relay.relay-net\""),
            "{answer}"
        );
        assert!(
            answer.contains("\"address\":\"203.0.113.9:17443\""),
            "{answer}"
        );
    })
    .await;
}

#[test]
fn a_relay_reports_to_directors_only_with_its_region_and_addresses() {
    // Without them the director could send nobody to it.
    for (leave_out, said) in [("--region", "--region"), ("--announce", "--announce")] {
        let mut arguments = vec![
            "--network",
            device_auth::DEFAULT_NETWORK,
            "--name",
            "r1",
            "--director",
            "d1=127.0.0.1:9",
            "--region",
            "here",
            "--announce",
            "203.0.113.9:17443",
        ];
        let at = arguments
            .iter()
            .position(|word| *word == leave_out)
            .unwrap();
        arguments.drain(at..at + 2);
        let output = Command::new(env!("CARGO_BIN_EXE_moqt-relay"))
            .args(&arguments)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(said), "{leave_out}: {error}");
    }
}

#[tokio::test]
async fn the_relay_reports_to_a_director_that_joined() {
    // A core relay given d1 alone. d2 joins d1, d1 tells the relay, and
    // the relay reports to d2 too: d2 sends askers to it.
    use device_auth::ServerRole;
    use quinn::rustls::pki_types::PrivateKeyDer;
    run(async {
        let dir = temporary("joined");
        std::fs::create_dir_all(&dir).unwrap();
        let file = |name: &str, bytes: &[u8]| {
            let path = dir.join(name);
            std::fs::write(&path, bytes).unwrap();
            path
        };
        let factory = issuer::Authority::new("test factory CA", 30).unwrap();
        let issuer = issuer::Authority::new("test issuer", 20).unwrap();
        // The two directors, in this process.
        let start = |name: &str| {
            let full = device_auth::server_name(ServerRole::Director, name);
            let (certificate, key) = issuer
                .server_certificate(ServerRole::Director, name, std::slice::from_ref(&full), 1)
                .unwrap();
            let credentials = moqt_quic::Credentials::new(certificate, key).unwrap();
            let config = director::server_config(
                &credentials,
                CertificateDer::from(issuer.der().to_vec()),
                CertificateDer::from(factory.der().to_vec()),
                moqt_quic::KeyExchange::HybridOrP256,
            )
            .unwrap();
            let endpoint = Endpoint::server(config, ([127, 0, 0, 1], 0).into()).unwrap();
            let at = endpoint.local_addr().unwrap();
            let director = director::Director::new(
                director::Plan::read("regions here\n").unwrap(),
                factory.der(),
                moqt_quic::Clock::Unsynchronised,
                director::Limits::default(),
            )
            .unwrap();
            director.set_own(full, vec![at]);
            spawn_local(director.clone().serve(endpoint.clone()));
            (director, endpoint, at, credentials)
        };
        let (_d1, _, d1_at, _) = start("d1");
        let (d2, d2_endpoint, d2_at, d2_credentials) = start("d2");
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(issuer.der().to_vec()))
            .unwrap();
        let joining = moqt_quic::client_config_for_any(
            roots,
            moqt_quic::transport(4, 4, Duration::from_secs(30), Some(Duration::from_secs(5)))
                .unwrap(),
            &d2_credentials,
            ServerRole::Director,
        )
        .unwrap();
        spawn_local(d2.clone().join(d2_endpoint, joining, d1_at));
        // The relay, as a program, given d1 alone.
        let (certificate, key) = issuer
            .server_certificate(ServerRole::CoreRelay, "r1", &["localhost".to_string()], 1)
            .unwrap();
        let PrivateKeyDer::Pkcs8(key) = key else {
            panic!("not PKCS#8")
        };
        let issuer_file = file("issuer.der", issuer.der());
        let mut command = Command::new(env!("CARGO_BIN_EXE_moqt-relay"));
        command
            .args(["--network", device_auth::DEFAULT_NETWORK])
            .args(["--listen", "127.0.0.1:0", "--name", "r1"])
            .arg("--cert")
            .arg(file("r1.der", &certificate))
            .arg("--key")
            .arg(file("r1.key", key.secret_pkcs8_der()))
            .arg("--device-issuer")
            .arg(&issuer_file)
            .args(["--director", &format!("d1={d1_at}")])
            .arg("--director-trust")
            .arg(&issuer_file)
            .args(["--region", "here", "--announce", "203.0.113.9:17443"])
            .args(["--state-every", "1", "--forget-director-after", "60"])
            .stderr(Stdio::null());
        let _program = launch(command).await;
        // d2 sends an enrolled asker to it.
        let (asker, asker_key) = issuer
            .server_certificate(ServerRole::Relay, "l3", &[], 1)
            .unwrap();
        let PrivateKeyDer::Pkcs8(asker_key) = asker_key else {
            panic!("not PKCS#8")
        };
        let answer = within(async {
            loop {
                let asked = ask_director_named(
                    d2_at,
                    "d2.director.relay-net",
                    issuer.der(),
                    asker.to_vec(),
                    asker_key.secret_pkcs8_der().to_vec(),
                )
                .await;
                // Once the relay has said it holds d1 too.
                if let Ok(answer) = asked {
                    if answer.contains("d1.director.relay-net") {
                        return answer;
                    }
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            answer.contains("\"name\":\"r1.core-relay.relay-net\""),
            "{answer}"
        );
        // Both directors are given, d2 first.
        let d1_named = answer.find("\"name\":\"d1.director.relay-net\"");
        let d2_named = answer.find("\"name\":\"d2.director.relay-net\"");
        assert!(d2_named.is_some() && d1_named > d2_named, "{answer}");
    })
    .await;
}

#[tokio::test]
async fn the_relay_reports_its_round_trip_times_by_network() {
    // A relay below connects to the core relay program; the director then
    // holds a round-trip time for loopback's network at r1.
    use device_auth::ServerRole;
    use quinn::rustls::pki_types::PrivateKeyDer;
    run(async {
        let dir = temporary("times");
        std::fs::create_dir_all(&dir).unwrap();
        let file = |name: &str, bytes: &[u8]| {
            let path = dir.join(name);
            std::fs::write(&path, bytes).unwrap();
            path
        };
        let factory = issuer::Authority::new("test factory CA", 30).unwrap();
        let issuer = issuer::Authority::new("test issuer", 20).unwrap();
        let (certificate, key) = issuer
            .server_certificate(
                ServerRole::Director,
                "d1",
                &["d1.director.relay-net".to_string()],
                1,
            )
            .unwrap();
        let credentials = moqt_quic::Credentials::new(certificate, key).unwrap();
        let config = director::server_config(
            &credentials,
            CertificateDer::from(issuer.der().to_vec()),
            CertificateDer::from(factory.der().to_vec()),
            moqt_quic::KeyExchange::HybridOrP256,
        )
        .unwrap();
        let endpoint = Endpoint::server(config, ([127, 0, 0, 1], 0).into()).unwrap();
        let at = endpoint.local_addr().unwrap();
        let director = director::Director::new(
            director::Plan::read("regions here\n").unwrap(),
            factory.der(),
            moqt_quic::Clock::Unsynchronised,
            director::Limits::default(),
        )
        .unwrap();
        spawn_local(director.clone().serve(endpoint));
        let (certificate, key) = issuer
            .server_certificate(ServerRole::CoreRelay, "r1", &["localhost".to_string()], 1)
            .unwrap();
        let PrivateKeyDer::Pkcs8(key) = key else {
            panic!("not PKCS#8")
        };
        let issuer_file = file("issuer.der", issuer.der());
        let mut command = Command::new(env!("CARGO_BIN_EXE_moqt-relay"));
        command
            .args(["--network", device_auth::DEFAULT_NETWORK])
            .args(["--listen", "127.0.0.1:0", "--name", "r1"])
            .arg("--cert")
            .arg(file("r1.der", &certificate))
            .arg("--key")
            .arg(file("r1.key", key.secret_pkcs8_der()))
            .arg("--device-issuer")
            .arg(&issuer_file)
            .args(["--director", &format!("d1={at}")])
            .arg("--director-trust")
            .arg(&issuer_file)
            .args(["--region", "here", "--announce", "203.0.113.9:17443"])
            .args(["--state-every", "1", "--times-every", "1"])
            .args(["--times-full-every", "1", "--network-bits-v4", "24"])
            .stderr(Stdio::null());
        let program = launch(command).await;
        // A relay below, l3.
        let (below, below_key) = issuer
            .server_certificate(ServerRole::Relay, "l3", &[], 1)
            .unwrap();
        let below = moqt_quic::Credentials::new(below, below_key).unwrap();
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(issuer.der().to_vec()))
            .unwrap();
        let config =
            moqt_quic::client_config_from(roots, transport(8, 8, WAIT, None).unwrap(), &below)
                .unwrap();
        let connection = Endpoint::client(([127, 0, 0, 1], 0).into())
            .unwrap()
            .connect_with(config, program.address, "localhost")
            .unwrap()
            .await
            .unwrap();
        let mut options = moqt_location::relay_options(b"l3", moqt_location::next_connect_count(0));
        options.push(implementation_option());
        let _l3 = within(Session::start(connection, Role::Client, options))
            .await
            .unwrap();
        let held = within(async {
            loop {
                let held = director.times_at("127.0.0.200".parse().unwrap());
                if !held.is_empty() {
                    return held;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(held.len(), 1, "{held:?}");
        assert_eq!(held[0].0, "r1.core-relay.relay-net");
        assert_eq!(held[0].1.connections, 1);
        assert!(held[0].1.median_us > 0);
        // A /24, as asked: another /16 neighbour is not in it.
        assert!(director.times_at("127.1.0.1".parse().unwrap()).is_empty());
    })
    .await;
}

#[tokio::test]
async fn a_relay_below_takes_its_link_from_a_director() {
    // The relay program with `--upstream directors`: it asks d1, which
    // names c1, and links there; it renews its certificate through the
    // relay it is linked to. d1 and c1 run in this process.
    use device_auth::ServerRole;
    use quinn::rustls::pki_types::PrivateKeyDer;
    run(async {
        let dir = temporary("directed");
        std::fs::create_dir_all(&dir).unwrap();
        let file = |name: &str, bytes: &[u8]| {
            let path = dir.join(name);
            std::fs::write(&path, bytes).unwrap();
            path
        };
        let factory = issuer::Authority::new("test factory CA", 30).unwrap();
        let issuer = issuer::Authority::new("test issuer", 20).unwrap();
        let issuer_der = || CertificateDer::from(issuer.der().to_vec());
        let roots = || {
            let mut roots = RootCertStore::empty();
            roots.add(issuer_der()).unwrap();
            roots
        };
        let credentials = |role: ServerRole, name: &str| {
            let full = device_auth::server_name(role, name);
            let (certificate, key) = issuer
                .server_certificate(role, name, std::slice::from_ref(&full), 1)
                .unwrap();
            (full, moqt_quic::Credentials::new(certificate, key).unwrap())
        };
        // d1.
        let (d1_name, d1_credentials) = credentials(ServerRole::Director, "d1");
        let config = director::server_config(
            &d1_credentials,
            issuer_der(),
            CertificateDer::from(factory.der().to_vec()),
            moqt_quic::KeyExchange::HybridOrP256,
        )
        .unwrap();
        let endpoint = Endpoint::server(config, ([127, 0, 0, 1], 0).into()).unwrap();
        let d1_at = endpoint.local_addr().unwrap();
        let d1 = director::Director::new(
            director::Plan::read("regions here\n").unwrap(),
            factory.der(),
            moqt_quic::Clock::Unsynchronised,
            director::Limits {
                per_address: 100_000,
                ..director::Limits::default()
            },
        )
        .unwrap();
        d1.set_own(d1_name.clone(), vec![d1_at]);
        spawn_local(d1.clone().serve(endpoint));
        // c1, reporting to d1.
        let (_, c1_credentials) = credentials(ServerRole::CoreRelay, "c1");
        let server = moqt_quic::server_config_from(
            &c1_credentials,
            transport(64, 64, WAIT, None).unwrap(),
            Some(issuer_der()),
            moqt_quic::KeyExchange::HybridOrP256,
        )
        .unwrap();
        let c1_endpoint = Endpoint::server(server, ([127, 0, 0, 1], 0).into()).unwrap();
        let c1_at = c1_endpoint.local_addr().unwrap();
        let c1 = moqt_relay::Relay::with_device_certificates(moqt_relay::Limits::default(), "c1");
        let serving = c1.clone();
        spawn_local(async move { serving.serve(c1_endpoint).await });
        c1.push_state(
            Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap(),
            moqt_quic::client_config_from(
                roots(),
                transport(4, 4, WAIT, Some(Duration::from_secs(1))).unwrap(),
                &c1_credentials,
            )
            .unwrap(),
            &[(d1_name.clone(), d1_at)],
            None,
            &moqt_relay::Reporting {
                region: "here".into(),
                addresses: vec![c1_at],
                every: Duration::from_millis(100),
                forget_after: Duration::from_secs(60),
                times: moqt_relay::TimesReporting::default(),
            },
        );
        within(async {
            while d1.known_relays().is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        // l1, the program.
        let (certificate, key) = issuer
            .server_certificate(ServerRole::Relay, "l1", &[], 1)
            .unwrap();
        let PrivateKeyDer::Pkcs8(key) = key else {
            panic!("not PKCS#8")
        };
        let issuer_file = file("issuer.der", issuer.der());
        let mut command = Command::new(env!("CARGO_BIN_EXE_moqt-relay"));
        command
            .args(["--network", device_auth::DEFAULT_NETWORK])
            .args(["--listen", "127.0.0.1:0", "--name", "l1"])
            .arg("--cert")
            .arg(file("l1.der", &certificate))
            .arg("--key")
            .arg(file("l1.key", key.secret_pkcs8_der()))
            .arg("--device-issuer")
            .arg(&issuer_file)
            .args(["--upstream", "directors", "--upstream-trust"])
            .arg(&issuer_file)
            .args(["--director", &format!("d1={d1_at}")])
            .arg("--director-trust")
            .arg(&issuer_file)
            .args(["--stats", "1", "--renew", "3600"])
            .stderr(Stdio::null());
        let mut program = launch(command).await;
        line_with(
            &mut program,
            "renewing the certificate over MoQT through the relay above it is linked to",
        )
        .await;
        line_with(
            &mut program,
            "name: \"c1.core-relay.relay-net\", up: true, active: true",
        )
        .await;
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

#[tokio::test]
async fn a_reporting_relay_drains_to_the_relays_a_director_names() {
    // c1, the program, reports to d1 and has no `--drain-to`; c2 reports
    // to d1 too. On SIGTERM, on one core and on two, c1 asks d1 and sends
    // its device to c2, in the form devices read; and on two cores, when
    // core 0 panics, core 1 does so.
    use device_auth::pki::Issuer;
    use device_auth::ServerRole;
    run(async {
        let dir = temporary("drain-directed");
        std::fs::create_dir_all(&dir).unwrap();
        let file = |name: &str, bytes: &[u8]| {
            let path = dir.join(name);
            std::fs::write(&path, bytes).unwrap();
            path
        };
        let issuer = Issuer::new("test issuer").unwrap();
        let factory = Issuer::new("test factory").unwrap();
        let roots = || {
            let mut roots = RootCertStore::empty();
            roots.add(issuer.certificate()).unwrap();
            roots
        };
        let leaf = |role: ServerRole, name: &str| {
            issuer
                .server_role(role, name, &device_auth::server_name(role, name))
                .unwrap()
        };
        let credentials = |leaf: &device_auth::pki::Leaf| {
            moqt_quic::Credentials::new(leaf.certificate.clone(), leaf.private_key()).unwrap()
        };
        // d1, which forgets a relay silent for two seconds.
        let d1_credentials = credentials(&leaf(ServerRole::Director, "d1"));
        let config = director::server_config(
            &d1_credentials,
            issuer.certificate(),
            factory.certificate(),
            moqt_quic::KeyExchange::HybridOrP256,
        )
        .unwrap();
        let endpoint = Endpoint::server(config, ([127, 0, 0, 1], 0).into()).unwrap();
        let d1_at = endpoint.local_addr().unwrap();
        let d1 = director::Director::new(
            director::Plan::read("regions here\n").unwrap(),
            &factory.certificate(),
            moqt_quic::Clock::Unsynchronised,
            director::Limits {
                per_address: 100_000,
                silent_after: Duration::from_secs(2),
                // c2 shares the test's thread, whose CPU it reports.
                out_above: u32::MAX,
                ..director::Limits::default()
            },
        )
        .unwrap();
        d1.set_own(
            device_auth::server_name(ServerRole::Director, "d1"),
            vec![d1_at],
        );
        spawn_local(d1.clone().serve(endpoint));
        let known = |count: usize| {
            let d1 = d1.clone();
            within(async move {
                while d1.known_relays().len() != count {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
        };
        // c2, in this process.
        let c2_leaf = leaf(ServerRole::CoreRelay, "c2");
        let server = moqt_quic::device_server_config(
            vec![c2_leaf.certificate.clone()],
            c2_leaf.private_key(),
            transport(64, 64, WAIT, None).unwrap(),
            issuer.certificate(),
        )
        .unwrap();
        let c2_endpoint = Endpoint::server(server, ([127, 0, 0, 1], 0).into()).unwrap();
        let c2_at = c2_endpoint.local_addr().unwrap();
        let c2 = moqt_relay::Relay::with_device_certificates(moqt_relay::Limits::default(), "c2");
        let serving = c2.clone();
        spawn_local(async move { serving.serve(c2_endpoint).await });
        c2.push_state(
            Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap(),
            moqt_quic::client_config_from(
                roots(),
                transport(4, 4, WAIT, Some(Duration::from_secs(1))).unwrap(),
                &credentials(&c2_leaf),
            )
            .unwrap(),
            &[(device_auth::server_name(ServerRole::Director, "d1"), d1_at)],
            None,
            &moqt_relay::Reporting {
                region: "here".into(),
                addresses: vec![c2_at],
                every: Duration::from_millis(100),
                forget_after: Duration::from_secs(60),
                times: moqt_relay::TimesReporting::default(),
            },
        );
        known(1).await;
        let to_c2 = format!("moqt://{c2_at}?n=c2.core-relay.relay-net");
        // c1, the program.
        let c1_leaf = leaf(ServerRole::CoreRelay, "c1");
        let issuer_file = file("issuer.der", &issuer.certificate());
        let (certificate_file, key_file) = (
            file("c1.der", &c1_leaf.certificate),
            file("c1.key", &c1_leaf.key),
        );
        for (cores, fault) in [("1", false), ("2", false), ("2", true)] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_moqt-relay"));
            if fault {
                command.env(moqt_quic::panics::TEST_PANIC, "core-0");
            }
            command
                .args(["--network", device_auth::DEFAULT_NETWORK])
                .args(["--listen", "127.0.0.1:0", "--name", "c1", "--cores", cores])
                .arg("--cert")
                .arg(&certificate_file)
                .arg("--key")
                .arg(&key_file)
                .arg("--device-issuer")
                .arg(&issuer_file)
                .args(["--director", &format!("d1={d1_at}")])
                .arg("--director-trust")
                .arg(&issuer_file)
                .args(["--region", "here", "--announce", "127.0.0.1:1"])
                .args(["--state-every", "1", "--drain-within", "5"])
                .stderr(Stdio::null());
            let mut program = launch(command).await;
            known(2).await;
            // A device at c1; with a fault to come, on the core that stays.
            let device_leaf = issuer.client("xx/acme/4711").unwrap();
            let mut config = moqt_quic::device_client_config(
                roots(),
                transport(8, 8, WAIT, None).unwrap(),
                Some((device_leaf.certificate.clone(), device_leaf.private_key())),
                moqt_quic::KeyExchange::P256,
            )
            .unwrap();
            if fault {
                moqt_quic::shared_port::to_core(&mut config, 1);
            }
            let connection = within(
                Endpoint::client(([127, 0, 0, 1], 0).into())
                    .unwrap()
                    .connect_with(config, program.address, "c1.core-relay.relay-net")
                    .unwrap(),
            )
            .await
            .unwrap();
            let mut options = device_options(b"xx/acme/4711", moqt_location::next_connect_count(0));
            options.push(implementation_option());
            let device = within(Session::start(connection, Role::Client, options))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            let cause = if fault {
                signal(&program, "USR1");
                "core 0 panicked and is stopped: the other cores are"
            } else {
                signal(&program, "TERM");
                "SIGTERM:"
            };
            line_with(
                &mut program,
                &format!("{cause} draining to the relays a director names, else nowhere"),
            )
            .await;
            let goaway = within(device.goaway_received()).await.unwrap();
            assert_eq!(
                String::from_utf8(goaway.uri).unwrap(),
                to_c2,
                "cores {cores}, fault {fault}"
            );
            device.close(0, "moved");
            line_with(
                &mut program,
                &format!("sent to {to_c2}, named by a director"),
            )
            .await;
            line_with(&mut program, "drained: 1 devices sent away, 0 left").await;
            line_with(&mut program, "moqt-relay stopped").await;
            if fault {
                failed(&mut program, 1).await;
            } else {
                ended(&mut program).await;
            }
            // d1 forgets c1 before it starts again.
            known(1).await;
        }
        let _ = std::fs::remove_dir_all(&dir);
    })
    .await;
}

#[test]
fn a_relay_takes_its_links_from_the_directors_only_when_given_them_and_reporting_nothing() {
    for (extra, expected) in [
        (
            &["--upstream", "directors"][..],
            "--upstream directors needs",
        ),
        (
            &[
                "--upstream",
                "directors",
                "--director",
                "d1=127.0.0.1:9",
                "--region",
                "here",
                "--announce",
                "127.0.0.1:9",
            ][..],
            "reports nothing",
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_moqt-relay"))
            .args(["--network", device_auth::DEFAULT_NETWORK])
            .args(["--listen", "127.0.0.1:0", "--self-signed", "/dev/null"])
            .args(extra)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{extra:?}");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.contains(expected), "{extra:?}: {said}");
    }
}

/// Seconds with a fraction that are no time are refused as the option
/// they were given for.
#[test]
fn times_that_are_none_are_refused() {
    for option in ["--cut-off-after", "--steady-for"] {
        for value in ["-1", "nan", "1e30"] {
            let output = Command::new(env!("CARGO_BIN_EXE_moqt-relay"))
                .args([option, value])
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(1), "{option} {value}: {said}");
            assert!(said.contains(option), "{option} {value}: {said}");
        }
    }
}
