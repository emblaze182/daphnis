//! The location server program renews its certificate over MoQT as a
//! relay does: through a core relay, on
//! `.relay/location-server/<name>`, where the issuer service answers.

use moqt::session::Role;
use moqt::Namespace;
use moqt_quic::{
    implementation_option, server_client_config, server_config_from, transport, Session,
};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::Endpoint;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;
use tokio::task::{spawn_local, LocalSet};

const WAIT: Duration = Duration::from_secs(15);

async fn within<F: std::future::Future>(future: F) -> F::Output {
    tokio::time::timeout(WAIT, future).await.expect("timed out")
}

async fn line_with(lines: &mpsc::Receiver<String>, needle: &str) -> String {
    within(async {
        loop {
            match lines.try_recv() {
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

#[tokio::test]
async fn the_location_server_renews_its_certificate_through_a_core_relay() {
    LocalSet::new()
        .run_until(async {
            // The issuer, whose servers' certificates live 20 minutes and
            // are made valid from an hour ago: a third of their life has
            // passed when they are made.
            let dir = std::env::temp_dir().join(format!("location-renews-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let rules = issuer::Rules {
                server_lifetime: Duration::from_secs(1200),
                ..issuer::Rules::default()
            };
            let enrollment = std::sync::Arc::new(issuer::Enrollment::new(
                issuer::Authority::new("test issuer", 20).unwrap(),
                issuer::Authority::new("test factory CA", 30)
                    .unwrap()
                    .der()
                    .to_vec(),
                rules,
                dir.clone(),
            ));
            let issuer_der = CertificateDer::from(enrollment.issuer().der().to_vec());
            let mut roots = RootCertStore::empty();
            roots.add(issuer_der.clone()).unwrap();

            // Core relay c1, and the issuer service watching `.relay` there.
            let (core_certificate, core_key) = enrollment
                .issue_server(
                    device_auth::ServerRole::CoreRelay,
                    "c1",
                    &["localhost".to_string()],
                    &[],
                    &[],
                )
                .unwrap();
            let core = moqt_quic::Credentials::new(
                CertificateDer::from(core_certificate),
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(core_key)),
            )
            .unwrap();
            let limits = || transport(64, 64, Duration::from_secs(10), None).unwrap();
            let endpoint = Endpoint::server(
                server_config_from(
                    &core,
                    limits(),
                    Some(issuer_der.clone()),
                    moqt_quic::KeyExchange::HybridOrP256,
                )
                .unwrap(),
                ([127, 0, 0, 1], 0).into(),
            )
            .unwrap();
            let core_at = endpoint.local_addr().unwrap();
            let relay =
                moqt_relay::Relay::with_device_certificates(moqt_relay::Limits::default(), "c1");
            relay.set_credentials(core.clone());
            spawn_local(async move { relay.serve(endpoint).await });
            let (service_certificate, service_key) = enrollment
                .issuer()
                .server_certificate(device_auth::ServerRole::Enroll, "e1", &[], 7)
                .unwrap();
            let connection = within(
                Endpoint::client(([127, 0, 0, 1], 0).into())
                    .unwrap()
                    .connect_with(
                        server_client_config(
                            roots.clone(),
                            limits(),
                            service_certificate,
                            service_key,
                        )
                        .unwrap(),
                        core_at,
                        "localhost",
                    )
                    .unwrap(),
            )
            .await
            .unwrap();
            let session = within(Session::start(
                connection,
                Role::Client,
                vec![implementation_option()],
            ))
            .await
            .unwrap();
            let serving = enrollment.clone();
            spawn_local(async move {
                let watch = vec![Namespace::new([issuer::RELAY_NAMESPACE])];
                let _ = issuer::serve_renewals(session, watch, serving, "c1".into()).await;
            });

            // The location server, its certificate due for renewal.
            let (certificate, key) = enrollment
                .issue_server(
                    device_auth::ServerRole::LocationServer,
                    "ls1",
                    &["localhost".to_string()],
                    &[],
                    &[],
                )
                .unwrap();
            let (certificate_file, key_file, issuer_file) = (
                dir.join("ls1.der"),
                dir.join("ls1.key.der"),
                dir.join("issuer.der"),
            );
            std::fs::write(&certificate_file, &certificate).unwrap();
            std::fs::write(&key_file, &key).unwrap();
            std::fs::write(&issuer_file, enrollment.issuer().der()).unwrap();
            let mut child = Command::new(env!("CARGO_BIN_EXE_location-server"))
                .args(["--network", device_auth::DEFAULT_NETWORK])
                .args(["--listen", "127.0.0.1:0", "--lookup-listen", "127.0.0.1:0"])
                .args(["--renew", "1", "--reload", "1"])
                .args([
                    "--renew-at",
                    &core_at.to_string(),
                    "--renew-name",
                    "localhost",
                ])
                .arg("--cert")
                .arg(&certificate_file)
                .arg("--key")
                .arg(&key_file)
                .arg("--issuer")
                .arg(&issuer_file)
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
            line_with(&lines, "certificate renewed over MoQT").await;
            let renewed = std::fs::read(&certificate_file).unwrap();
            assert_ne!(renewed, certificate);
            assert_eq!(
                device_auth::identity(&renewed),
                device_auth::identity(&certificate)
            );
            // The file it wrote is not taken a second time, as it is in.
            tokio::time::sleep(Duration::from_millis(2500)).await;
            while let Ok(line) = lines.try_recv() {
                assert!(!line.contains("certificate renewed, valid"), "{line}");
            }
            let log = std::fs::read_to_string(dir.join("enrolled.log")).unwrap();
            assert!(
                log.contains("server renewal ls1.location-server.relay-net from c1"),
                "{log}"
            );
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_dir_all(&dir);
        })
        .await;
}

#[tokio::test]
async fn a_panic_ends_the_location_server_at_once() {
    // A panic in a task would else leave the program running.
    use std::os::unix::process::ExitStatusExt;
    let file = std::env::temp_dir().join(format!("location-panics-{}.der", std::process::id()));
    let mut child = Command::new(env!("CARGO_BIN_EXE_location-server"))
        .args(["--network", device_auth::DEFAULT_NETWORK])
        .args(["--listen", "127.0.0.1:0", "--lookup-listen", "127.0.0.1:0"])
        .arg("--self-signed")
        .arg(&file)
        .env(moqt_quic::panics::TEST_PANIC, "main")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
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
    line_with(&lines, "lookups on").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let sent = Command::new("sh")
        .arg("-c")
        .arg(format!("kill -USR1 {}", child.id()))
        .status()
        .unwrap();
    assert!(sent.success());
    let status = within(async {
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    let _ = child.kill();
    let _ = std::fs::remove_file(&file);
    // By the panic hook's SIGABRT, not by the signal that asked.
    assert_eq!(status.signal(), Some(6), "{status}");
}

#[tokio::test]
async fn the_location_server_goes_on_when_its_output_is_gone() {
    // A log reader that ends closes the server's stdout, and its next
    // figures find nobody to read them. That must not end it.
    let file = std::env::temp_dir().join(format!("location-gone-{}.der", std::process::id()));
    let mut child = Command::new(env!("CARGO_BIN_EXE_location-server"))
        .args(["--network", device_auth::DEFAULT_NETWORK])
        .args(["--listen", "127.0.0.1:0", "--lookup-listen", "127.0.0.1:0"])
        .args(["--stats", "1", "--self-signed"])
        .arg(&file)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // The reader ends with this statement, and stdout with it.
    let started = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .any(|line| line.contains("lookups on"));
    assert!(started);
    // Two periods of figures written to nobody.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let alive = child.try_wait().unwrap().is_none();
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&file);
    assert!(alive, "the location server ended");
}

#[tokio::test]
async fn the_location_server_takes_its_options_from_a_file() {
    let base = std::env::temp_dir().join(format!("location-file-{}", std::process::id()));
    let certificate = base.with_extension("der");
    let file = base.with_extension("toml");
    std::fs::write(
        &file,
        format!(
            "network       = \"{}\"\n\
             listen        = \"127.0.0.1:0\"\n\
             lookup-listen = \"127.0.0.1:0\"\n\
             self-signed   = \"{}\"\n",
            device_auth::DEFAULT_NETWORK,
            certificate.display()
        ),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_location-server"))
        .arg("-f")
        .arg(&file)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let started = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .any(|line| line.contains("lookups on"));
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&certificate);
    let _ = std::fs::remove_file(&file);
    assert!(started, "the location server did not start from its file");
}

/// A location server stopped while it wrote its first certificate has used
/// up its code: started again, it takes the pair it had written beside its
/// files.
#[test]
fn a_location_server_stopped_while_it_wrote_its_certificate_starts() {
    let role = device_auth::ServerRole::LocationServer;
    let issuer = device_auth::pki::Issuer::new("test issuer").unwrap();
    let host = device_auth::server_name(role, "ls1");
    let leaf = issuer.server_role(role, "ls1", &host).unwrap();
    let dir = std::env::temp_dir().join(format!("location-cut-off-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("ls1.der.new"), &leaf.certificate).unwrap();
    std::fs::write(dir.join("ls1.key.new"), &leaf.key).unwrap();
    std::fs::write(dir.join("issuer.der"), issuer.certificate()).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_location-server"))
        .current_dir(&dir)
        .args(["--network", device_auth::DEFAULT_NETWORK])
        .args(["--listen", "127.0.0.1:0", "--lookup-listen", "127.0.0.1:0"])
        .args(["--name", "ls1", "--enroll-code", "used-up"])
        .args(["--cert", "ls1.der", "--key", "ls1.key"])
        .args(["--issuer", "issuer.der"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let started = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .any(|line| line.contains("lookups on"));
    let _ = child.kill();
    let _ = child.wait();
    let certificate = std::fs::read(dir.join("ls1.der"));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(started, "the location server did not start");
    assert_eq!(certificate.unwrap(), leaf.certificate.to_vec());
}

/// Location servers as programs, two of them told of the first, as the
/// region's other one and as another region's: each has the devices though
/// the relay pushes to the first alone.
#[tokio::test]
async fn a_location_server_gets_the_devices_from_another_one() {
    LocalSet::new()
        .run_until(async {
            let base = std::env::temp_dir().join(format!("location-fills-{}", std::process::id()));
            let first_file = base.with_extension("1.der");
            let start = |file: &std::path::Path, more: &[&str]| {
                let mut child = Command::new(env!("CARGO_BIN_EXE_location-server"))
                    .args(["--network", device_auth::DEFAULT_NETWORK])
                    .args(["--listen", "127.0.0.1:0", "--lookup-listen", "127.0.0.1:0"])
                    .arg("--self-signed")
                    .arg(file)
                    .args(more)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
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
                (child, lines)
            };
            let address = |line: String| -> std::net::SocketAddr {
                line.rsplit(' ').next().unwrap().parse().unwrap()
            };
            let roots = |file: &std::path::Path| {
                let mut roots = RootCertStore::empty();
                let certificate = CertificateDer::from(std::fs::read(file).unwrap());
                roots.add(certificate).unwrap();
                roots
            };
            let (mut first, first_lines) = start(&first_file, &["--stats", "1"]);
            let pushed = address(line_with(&first_lines, "listening on").await);
            line_with(&first_lines, "lookups on").await;
            let feed = moqt_location::Feed::new();
            for number in 0..100 {
                feed.arrived(format!("xx/acme/{number}").as_bytes(), 1, 1);
            }
            let limits = transport(4, 4, WAIT, None).unwrap();
            let config = moqt_quic::client_config(roots(&first_file), limits).unwrap();
            let relay = Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap();
            spawn_local(moqt_location::push_to(
                feed,
                moqt_location::CoreRelay {
                    name: "c1".to_string(),
                    core: None,
                    addresses: Default::default(),
                },
                relay,
                config,
                pushed,
                "localhost".to_string(),
                |_| {},
            ));
            line_with(&first_lines, "devices: 100,").await;

            let (pushed, trust) = (pushed.to_string(), first_file.to_str().unwrap());
            // Where nobody is: the next one is asked.
            let region = format!("127.0.0.1:9,{pushed}");
            let mut seen = Vec::new();
            for (option, from, said) in [
                ("--fill-from", &pushed, "filled from"),
                ("--other-region", &region, "told by another region"),
            ] {
                let file = base.with_extension("2.der");
                let (mut second, lines) = start(&file, &[option, from, "--location-trust", trust]);
                let lookups = address(line_with(&lines, "lookups on").await);
                let filled = line_with(&lines, said).await;
                let asker = moqt_location::lookup::LookupClient::new(
                    Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap(),
                    moqt_location::lookup::client_config(roots(&file)).unwrap(),
                    vec![lookups],
                    "localhost",
                );
                let answers = [
                    within(asker.lookup(b"xx/acme/7", Duration::ZERO)).await,
                    within(asker.lookup(b"xx/acme/100", Duration::ZERO)).await,
                ];
                let _ = second.kill();
                let _ = second.wait();
                let _ = std::fs::remove_file(&file);
                seen.push((filled, answers));
            }
            let _ = first.kill();
            let _ = first.wait();
            let _ = std::fs::remove_file(&first_file);
            use moqt_location::lookup::Answer;
            for (filled, answers) in seen {
                assert!(filled.contains("100 devices"), "{filled}");
                assert!(
                    matches!(&answers[0], Ok(Answer::Found { relay, .. }) if relay == "c1"),
                    "{answers:?}"
                );
                assert_eq!(answers[1], Ok(Answer::NotFound), "{filled}");
            }
        })
        .await;
}

#[tokio::test]
async fn the_location_server_takes_only_the_key_exchange_it_is_told_to() {
    use moqt_quic::KeyExchange;
    use quinn::rustls;
    let file = std::env::temp_dir().join(format!("location-kx-{}.der", std::process::id()));
    let mut child = Command::new(env!("CARGO_BIN_EXE_location-server"))
        .args(["--network", device_auth::DEFAULT_NETWORK])
        .args(["--listen", "127.0.0.1:0", "--lookup-listen", "127.0.0.1:0"])
        .args(["--key-exchange", "hybrid", "--stats", "1", "--self-signed"])
        .arg(&file)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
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
    let address = |line: String| -> std::net::SocketAddr {
        line.rsplit(' ').next().unwrap().parse().unwrap()
    };
    let pushed = address(line_with(&lines, "listening on").await);
    let lookups = address(line_with(&lines, "lookups on").await);
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(std::fs::read(&file).unwrap()))
        .unwrap();
    let limits = || transport(4, 4, WAIT, None).unwrap();
    // A lookup asker on P-256 alone.
    let mut tls =
        rustls::ClientConfig::builder_with_provider(moqt_quic::provider(KeyExchange::P256))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
    tls.alpn_protocols = vec![moqt_location::lookup::alpn()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(std::sync::Arc::new(tls));
    let p256_asker = quinn::ClientConfig::new(std::sync::Arc::new(crypto.unwrap()));
    let p256_pusher =
        moqt_quic::device_client_config(roots.clone(), limits(), None, KeyExchange::P256);
    let ends = Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap();
    let ends = &ends;
    let connect = |config, at| async move {
        let connecting = ends.connect_with(config, at, "localhost").unwrap();
        within(connecting).await
    };
    let refused_push = connect(p256_pusher.unwrap(), pushed).await.is_err();
    let refused_lookup = connect(p256_asker, lookups).await.is_err();
    let push = connect(
        moqt_quic::client_config(roots.clone(), limits()).unwrap(),
        pushed,
    )
    .await;
    let asks = connect(
        moqt_location::lookup::client_config(roots).unwrap(),
        lookups,
    )
    .await;
    let counted = line_with(&lines, "handshakes_hybrid=2 handshakes_p256=0").await;
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&file);
    assert!(refused_push, "a push on P-256 is not taken");
    assert!(refused_lookup, "a lookup on P-256 is not taken");
    assert!(push.is_ok() && asks.is_ok(), "{push:?} {asks:?}");
    assert!(
        counted.ends_with("handshakes_hybrid=2 handshakes_p256=0"),
        "the figures end with the counts: {counted}"
    );
}
