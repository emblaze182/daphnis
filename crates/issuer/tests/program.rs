//! The issuer program's `relay` command: a relay's first certificate,
//! recorded so its renewals copy it.

use std::process::Command;

#[test]
fn the_relay_command_makes_and_records_a_relays_first_certificate() {
    let dir = std::env::temp_dir().join(format!("issuer-program-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let output = Command::new(env!("CARGO_BIN_EXE_issuer"))
        .args(["relay", "--network", device_auth::DEFAULT_NETWORK])
        .arg("--dir")
        .arg(dir.join("issuer"))
        .arg("--out")
        .arg(dir.join("out"))
        .args([
            "--role",
            "relay",
            "--name",
            "l1",
            "--host",
            "l1.relay.relay-net",
        ])
        .args(["--serves", "*/acme/**", "--hears", "fw/**"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let certificate = std::fs::read(dir.join("out/l1.der")).unwrap();
    assert!(std::fs::read(dir.join("out/l1.key.der")).is_ok());
    assert_eq!(
        std::fs::read(dir.join("issuer/servers/relay/l1.der")).unwrap(),
        certificate
    );
    assert_eq!(
        device_auth::identity(&certificate),
        Some(device_auth::Identity::Server {
            role: device_auth::ServerRole::Relay,
            name: "l1".to_string()
        })
    );
    assert_eq!(
        device_auth::scope(&certificate),
        Some(device_auth::Scope {
            serves: vec!["*/acme/**".to_string()],
            hears: vec!["fw/**".to_string()],
            relays: Vec::new(),
        })
    );
    // The network name is needed, as for every program.
    let refused = Command::new(env!("CARGO_BIN_EXE_issuer"))
        .args([
            "relay", "--dir", "x", "--out", "y", "--role", "relay", "--name", "l1",
        ])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    let _ = std::fs::remove_dir_all(&dir);
}

/// How long a certificate the command made lives, in days.
fn days(certificate: &[u8]) -> i64 {
    let (born, ends) = device_auth::validity(certificate).unwrap();
    (ends - born + 3600) / 86400
}

#[test]
fn relay_lifetimes_are_configured() {
    let dir = std::env::temp_dir().join(format!("issuer-lifetimes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let make = |role: &str, name: &str, extra: &[&str]| -> Vec<u8> {
        let output = Command::new(env!("CARGO_BIN_EXE_issuer"))
            .args(["relay", "--network", device_auth::DEFAULT_NETWORK])
            .arg("--dir")
            .arg(dir.join("issuer"))
            .arg("--out")
            .arg(dir.join("out"))
            .args(["--role", role, "--name", name])
            .args(extra)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::fs::read(dir.join(format!("out/{name}.der"))).unwrap()
    };
    // By default: local relays 30 days, servers 7.
    assert_eq!(days(&make("relay", "l1", &[])), 30);
    assert_eq!(days(&make("core-relay", "c1", &[])), 7);
    assert_eq!(days(&make("relay", "k1", &["--relays", "l1"])), 7);
    // Configured.
    assert_eq!(days(&make("relay", "l2", &["--relay-days", "20"])), 20);
    assert_eq!(days(&make("core-relay", "c2", &["--server-days", "3"])), 3);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A free UDP port on loopback, for a program to listen on.
fn free_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[test]
fn the_automation_gets_a_code_from_the_door_with_its_certificate() {
    let dir = std::env::temp_dir().join(format!("issuer-code-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("issuer")).unwrap();
    std::fs::write(
        dir.join("issuer/inventory.txt"),
        "relay l1 host l1.example.net\n",
    )
    .unwrap();
    let network = ["--network", device_auth::DEFAULT_NETWORK];
    let issuer = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_issuer"))
            .args(args)
            .args(network)
            .output()
            .unwrap()
    };
    let dir_of = |path: &str| dir.join(path).to_string_lossy().into_owned();

    let made = issuer(&[
        "provisioner",
        "--dir",
        &dir_of("issuer"),
        "--name",
        "automation",
        "--out",
        &dir_of("out"),
    ]);
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    // A factory CA for the door, which takes birth certificates too.
    let factory = issuer(&["birth", "--factory-dir", &dir_of("factory")]);
    assert!(
        factory.status.success(),
        "{}",
        String::from_utf8_lossy(&factory.stderr)
    );

    let port = free_port();
    let at = format!("127.0.0.1:{port}");
    let mut serving = Command::new(env!("CARGO_BIN_EXE_issuer"))
        .args([
            "serve",
            "--dir",
            &dir_of("issuer"),
            "--factory",
            &dir_of("factory/factory.der"),
        ])
        .args(["--listen", &at, "--host", "localhost"])
        .args(network)
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let ask = |name: &str| {
        issuer(&[
            "code",
            "--at",
            &at,
            "--door",
            "localhost",
            "--trust",
            &dir_of("issuer/issuer.der"),
            "--cert",
            &dir_of("out/automation.der"),
            "--key",
            &dir_of("out/automation.key.der"),
            "--role",
            "relay",
            "--name",
            name,
        ])
    };
    // The door may take a moment to listen.
    let mut asked = ask("l1");
    for _ in 0..50 {
        if asked.status.success() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        asked = ask("l1");
    }
    // The automation renews its certificate when due, and with --force.
    let (trust, cert, key) = (
        dir_of("issuer/issuer.der"),
        dir_of("out/automation.der"),
        dir_of("out/automation.key.der"),
    );
    let renew = |force: bool| {
        let mut args = vec![
            "renew",
            "--at",
            &at,
            "--door",
            "localhost",
            "--trust",
            &trust,
            "--cert",
            &cert,
            "--key",
            &key,
        ];
        if force {
            args.extend(["--force", "yes"]);
        }
        issuer(&args)
    };
    let before = std::fs::read(dir.join("out/automation.der")).unwrap();
    let early = renew(false);
    let early_said = String::from_utf8_lossy(&early.stdout).into_owned();
    let forced = renew(true);
    let after = std::fs::read(dir.join("out/automation.der")).unwrap();
    let after_key = std::fs::read(dir.join("out/automation.key.der")).unwrap();
    // Stopped after the key took its place and before the certificate did:
    // the next command goes on with the new pair.
    std::fs::rename(&cert, format!("{cert}.new")).unwrap();
    std::fs::write(&cert, &before).unwrap();
    let asked_after = ask("l1");
    let finished = std::fs::read(dir.join("out/automation.der")).unwrap();
    let _ = serving.kill();
    let _ = serving.wait();
    assert!(early.status.success(), "{early:?}");
    assert!(early_said.contains("not due"), "{early_said}");
    assert!(
        forced.status.success(),
        "{}",
        String::from_utf8_lossy(&forced.stderr)
    );
    assert_ne!(before, after);
    assert_eq!(
        device_auth::identity(&before),
        device_auth::identity(&after)
    );
    assert!(
        asked_after.status.success(),
        "{}",
        String::from_utf8_lossy(&asked_after.stderr)
    );
    assert_eq!(finished, after);
    // The key on disk is the new certificate's.
    let key = rcgen::KeyPair::try_from(after_key.as_slice()).unwrap();
    let (_, parsed) = x509_parser::parse_x509_certificate(&after).unwrap();
    assert_eq!(
        parsed.public_key().subject_public_key.data.to_vec(),
        key.public_key_raw()
    );
    assert!(
        asked.status.success(),
        "{}",
        String::from_utf8_lossy(&asked.stderr)
    );
    let code = String::from_utf8_lossy(&asked.stdout);
    assert!(code.starts_with("relay:l1:"), "{code}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_panic_ends_the_issuer_service_at_once() {
    // A panic in a task would else leave the program running.
    use std::io::{BufRead, BufReader};
    use std::os::unix::process::ExitStatusExt;
    let dir = std::env::temp_dir().join(format!("issuer-panics-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("issuer")).unwrap();
    let network = ["--network", device_auth::DEFAULT_NETWORK];
    let dir_of = |path: &str| dir.join(path).to_string_lossy().into_owned();
    let factory = Command::new(env!("CARGO_BIN_EXE_issuer"))
        .args(["birth", "--factory-dir", &dir_of("factory")])
        .args(network)
        .output()
        .unwrap();
    assert!(
        factory.status.success(),
        "{}",
        String::from_utf8_lossy(&factory.stderr)
    );
    let at = format!("127.0.0.1:{}", free_port());
    let mut serving = Command::new(env!("CARGO_BIN_EXE_issuer"))
        .args(["serve", "--dir", &dir_of("issuer")])
        .args(["--factory", &dir_of("factory/factory.der")])
        .args(["--listen", &at, "--host", "localhost"])
        .args(network)
        .env(moqt_quic::panics::TEST_PANIC, "main")
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // It says on stderr that it listens.
    let mut said = BufReader::new(serving.stderr.take().unwrap()).lines();
    let listening = said
        .by_ref()
        .map_while(Result::ok)
        .any(|line| line.contains("enrollment on udp"));
    assert!(listening);
    std::thread::spawn(move || said.for_each(drop));
    std::thread::sleep(std::time::Duration::from_millis(300));
    let sent = Command::new("sh")
        .arg("-c")
        .arg(format!("kill -USR1 {}", serving.id()))
        .status()
        .unwrap();
    assert!(sent.success());
    let mut status = None;
    for _ in 0..100 {
        status = serving.try_wait().unwrap();
        if status.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = serving.kill();
    let _ = std::fs::remove_dir_all(&dir);
    // By the panic hook's SIGABRT, not by the signal that asked.
    let status = status.expect("the issuer service went on after a panic");
    assert_eq!(status.signal(), Some(6), "{status}");
}

#[test]
fn the_door_listens_on_the_one_port_by_default() {
    // A device reaches the director, the enrollment service and the
    // relays on one port, each at its own address.
    use std::io::{BufRead, BufReader};
    let dir = std::env::temp_dir().join(format!("issuer-port-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("issuer")).unwrap();
    let network = ["--network", device_auth::DEFAULT_NETWORK];
    let dir_of = |path: &str| dir.join(path).to_string_lossy().into_owned();
    let factory = Command::new(env!("CARGO_BIN_EXE_issuer"))
        .args(["birth", "--factory-dir", &dir_of("factory")])
        .args(network)
        .output()
        .unwrap();
    assert!(
        factory.status.success(),
        "{}",
        String::from_utf8_lossy(&factory.stderr)
    );
    let mut serving = Command::new(env!("CARGO_BIN_EXE_issuer"))
        .args(["serve", "--dir", &dir_of("issuer")])
        .args(["--factory", &dir_of("factory/factory.der")])
        .args(["--host", "localhost"])
        .args(network)
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let said = BufReader::new(serving.stderr.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .find(|line| line.contains("enrollment on udp"));
    let _ = serving.kill();
    let _ = serving.wait();
    let _ = std::fs::remove_dir_all(&dir);
    let said = said.expect("the issuer service said nothing of where it listens");
    assert!(said.contains(&format!("]:{}", device_auth::PORT)), "{said}");
    assert_eq!(device_auth::PORT, 17443);
}

#[test]
fn the_issuer_service_goes_on_when_its_output_is_gone() {
    // A log reader that ends closes the service's stderr, where it notes
    // every enrollment and every failed handshake; the next note finds
    // nobody to read it. That must not end the service.
    use std::io::{BufRead, BufReader};
    let dir = std::env::temp_dir().join(format!("issuer-gone-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("issuer")).unwrap();
    let network = ["--network", device_auth::DEFAULT_NETWORK];
    let dir_of = |path: &str| dir.join(path).to_string_lossy().into_owned();
    let factory = Command::new(env!("CARGO_BIN_EXE_issuer"))
        .args(["birth", "--factory-dir", &dir_of("factory")])
        .args(network)
        .output()
        .unwrap();
    assert!(
        factory.status.success(),
        "{}",
        String::from_utf8_lossy(&factory.stderr)
    );
    let at: std::net::SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let mut serving = Command::new(env!("CARGO_BIN_EXE_issuer"))
        .args(["serve", "--dir", &dir_of("issuer")])
        .args(["--factory", &dir_of("factory/factory.der")])
        .args(["--listen", &at.to_string(), "--host", "localhost"])
        .args(network)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // The reader ends with this statement, and stderr with it.
    let listening = BufReader::new(serving.stderr.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .any(|line| line.contains("enrollment on udp"));
    assert!(listening);
    // A handshake that fails, which the service notes: this client trusts
    // nothing.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let config = moqt_quic::client_config(
            quinn::rustls::RootCertStore::empty(),
            moqt_quic::transport(4, 4, std::time::Duration::from_secs(5), None).unwrap(),
        )
        .unwrap();
        let endpoint = quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap();
        let connecting = endpoint.connect_with(config, at, "localhost").unwrap();
        assert!(connecting.await.is_err());
        tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
    });
    let alive = serving.try_wait().unwrap().is_none();
    let _ = serving.kill();
    let _ = serving.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(alive, "the issuer service ended");
}

#[test]
fn the_issuer_service_takes_its_options_from_a_file() {
    use std::io::{BufRead, BufReader};
    let dir = std::env::temp_dir().join(format!("issuer-file-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("issuer")).unwrap();
    let dir_of = |path: &str| dir.join(path).to_string_lossy().into_owned();
    let factory = Command::new(env!("CARGO_BIN_EXE_issuer"))
        .args(["birth", "--factory-dir", &dir_of("factory")])
        .args(["--network", device_auth::DEFAULT_NETWORK])
        .output()
        .unwrap();
    assert!(
        factory.status.success(),
        "{}",
        String::from_utf8_lossy(&factory.stderr)
    );
    let options = dir_of("issuer.toml");
    std::fs::write(
        &options,
        format!(
            "network = \"{}\"\n\
             dir     = \"{}\"\n\
             factory = \"{}\"\n\
             listen  = \"127.0.0.1:{}\"\n\
             host    = [\"localhost\"]\n",
            device_auth::DEFAULT_NETWORK,
            dir_of("issuer"),
            dir_of("factory/factory.der"),
            free_port()
        ),
    )
    .unwrap();
    let mut serving = Command::new(env!("CARGO_BIN_EXE_issuer"))
        .args(["serve", "-f", &options])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let listening = BufReader::new(serving.stderr.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .any(|line| line.contains("enrollment on udp"));
    let _ = serving.kill();
    let _ = serving.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(listening, "the issuer service did not start from its file");
}

/// A number that no certificate or calendar can hold is refused as the
/// option it was given for, before the service runs: it neither wraps
/// round to another one nor ends the service at its first certificate.
#[test]
fn times_out_of_range_are_refused() {
    let dir = std::env::temp_dir().join(format!("issuer-range-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // u64's and i64's largest; the first that wraps as days in seconds,
    // and as hours; the year 12978.
    let most = u64::MAX.to_string();
    let hours = (i64::MAX / 3600 + 1).to_string();
    for (command, option, values) in [
        (
            "serve",
            "--days",
            ["0", "4000000", "213503982334602", &most].as_slice(),
        ),
        ("serve", "--relay-days", &["0", "4000000", &most]),
        ("serve", "--server-days", &["0", "4000000", &most]),
        ("status", "--alert-hours", &["-1", &hours, &most]),
        ("status", "--left", &["-1", "101", &most]),
        ("provisioner", "--server-days", &["0", "4000000", &most]),
    ] {
        for value in values {
            let output = Command::new(env!("CARGO_BIN_EXE_issuer"))
                .args([command, "--network", device_auth::DEFAULT_NETWORK])
                .args([option, value, "--name", "p1"])
                .arg("--dir")
                .arg(&dir)
                .arg("--out")
                .arg(&dir)
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(1), "{option} {value}: {said}");
            assert!(said.contains(option), "{option} {value}: {said}");
        }
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
