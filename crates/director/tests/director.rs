//! The director over real QUIC on loopback: what a device
//! with a birth certificate, an enrolled one and one without a
//! certificate are answered.

use director::{Director, Plan};
use issuer::Authority;
use quinn::rustls;
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;
use std::sync::Arc;

const PLAN: &str = "
    valid-for 3600
    regions eu-central eu-west us-east
    relay c1.core-relay.relay-net eu-central 203.0.113.10:17443 [2001:db8::a]:17443 core 2
    relay c2.core-relay.relay-net eu-central 203.0.113.11:17443
    relay k4.relay.relay-net eu-central [2001:db8::4]:17443
    relay c7.core-relay.relay-net eu-west 192.0.2.20:17443
    relay c9.core-relay.relay-net us-east 192.0.2.40:17443 [2001:db8:40::a]:17443
    enroll e1.enroll.relay-net 198.51.100.50:17443 [2001:db8:50::e]:17443
    director d1.director.relay-net 203.0.113.2:17443 [2001:db8::2]:17443
    director d2.director.relay-net 192.0.2.2:17443
";

struct Fixture {
    factory: Authority,
    issuer: Authority,
    address: SocketAddr,
}

/// Must be called inside a `LocalSet`.
fn start(clock: moqt_quic::Clock) -> Fixture {
    start_with(clock, director::Limits::default())
}

/// Must be called inside a `LocalSet`.
fn start_with(clock: moqt_quic::Clock, limits: director::Limits) -> Fixture {
    let factory = Authority::new("test factory CA", 30).unwrap();
    let issuer = Authority::new("test issuer", 20).unwrap();
    let (certificate, key) = issuer
        .server_certificate(
            device_auth::ServerRole::Director,
            "d1",
            &["localhost".to_string()],
            1,
        )
        .unwrap();
    let credentials = moqt_quic::Credentials::new(certificate, key).unwrap();
    let config = director::server_config(
        &credentials,
        CertificateDer::from(issuer.der().to_vec()),
        CertificateDer::from(factory.der().to_vec()),
    )
    .unwrap();
    let endpoint = quinn::Endpoint::server(config, ([127, 0, 0, 1], 0).into()).unwrap();
    let address = endpoint.local_addr().unwrap();
    let director = Director::new(Plan::read(PLAN).unwrap(), factory.der(), clock, limits).unwrap();
    tokio::task::spawn_local(director.serve(endpoint));
    Fixture {
        factory,
        issuer,
        address,
    }
}

/// Asks the director, showing `shown` if given: the answer as JSON, or
/// why there is none.
async fn ask(
    fixture: &Fixture,
    shown: Option<(Vec<u8>, Vec<u8>)>,
) -> Result<serde_json::Value, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(fixture.issuer.der().to_vec()))
        .unwrap();
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots);
    let mut tls = match shown {
        Some((certificate, key)) => builder
            .with_client_auth_cert(
                vec![CertificateDer::from(certificate)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    tls.alpn_protocols = vec![director::alpn()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls)).unwrap();
    let mut endpoint = quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let attempt = async {
        let connection = endpoint
            .connect(fixture.address, "localhost")
            .map_err(|error| error.to_string())?
            .await
            .map_err(|error| format!("handshake: {error}"))?;
        let (mut send, mut recv) = connection
            .open_bi()
            .await
            .map_err(|error| error.to_string())?;
        send.write_all(b"device")
            .await
            .map_err(|error| error.to_string())?;
        send.finish().map_err(|error| error.to_string())?;
        let answer = recv
            .read_to_end(8192)
            .await
            .map_err(|error| error.to_string())?;
        connection.close(0u32.into(), b"");
        serde_json::from_slice(&answer).map_err(|error| format!("not JSON: {error}"))
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), attempt)
        .await
        .map_err(|_| "no answer in time".to_string())?
}

fn run(test: impl std::future::Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    tokio::task::LocalSet::new().block_on(&runtime, test);
}

fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

#[test]
fn a_birth_certificate_gets_the_enrollment_service_the_relays_and_the_time() {
    run(async {
        let fixture = start(moqt_quic::Clock::Synchronised);
        let born = fixture
            .factory
            .birth_certificate("0000000000a1", None, 30)
            .unwrap();
        let answer = ask(&fixture, Some(born)).await.unwrap();
        assert_eq!(answer["version"], 1);
        assert_eq!(answer["valid_for"], 3600);
        assert_eq!(answer["enroll"]["name"], "e1.enroll.relay-net");
        assert_eq!(answer["enroll"]["address"], "198.51.100.50:17443");
        assert_eq!(answer["enroll"]["address6"], "[2001:db8:50::e]:17443");
        // The home region's three, the first with both addresses and its
        // core, the third with IPv6 alone.
        assert_eq!(answer["first"]["name"], "c1.core-relay.relay-net");
        assert_eq!(answer["first"]["address6"], "[2001:db8::a]:17443");
        assert_eq!(answer["first"]["core"], 2);
        assert_eq!(answer["second"]["name"], "c2.core-relay.relay-net");
        assert_eq!(answer["third"]["name"], "k4.relay.relay-net");
        assert!(answer["third"].get("address").is_none());
        // One failover from each further region, in order.
        let failover = answer["failover"].as_array().unwrap();
        assert_eq!(failover.len(), 2);
        assert_eq!(failover[0]["name"], "c7.core-relay.relay-net");
        assert_eq!(failover[1]["name"], "c9.core-relay.relay-net");
        let directors = answer["directors"].as_array().unwrap();
        assert_eq!(directors.len(), 2);
        assert_eq!(directors[0]["name"], "d1.director.relay-net");
        let time = answer["time"].as_u64().unwrap();
        assert!(time.abs_diff(now_ms()) < 5_000, "{time}");
    });
}

#[test]
fn an_enrolled_asker_gets_no_enrollment_service_and_the_next_asker_starts_further_along() {
    run(async {
        let fixture = start(moqt_quic::Clock::Synchronised);
        let enrolled = || {
            let (certificate, key) = fixture
                .issuer
                .server_certificate(device_auth::ServerRole::Relay, "l3", &[], 1)
                .unwrap();
            let PrivateKeyDer::Pkcs8(key) = key else {
                panic!("not PKCS#8")
            };
            (certificate.to_vec(), key.secret_pkcs8_der().to_vec())
        };
        let answer = ask(&fixture, Some(enrolled())).await.unwrap();
        assert!(answer.get("enroll").is_none(), "{answer}");
        assert_eq!(answer["first"]["name"], "c1.core-relay.relay-net");
        let next = ask(&fixture, Some(enrolled())).await.unwrap();
        assert_eq!(next["first"]["name"], "c2.core-relay.relay-net");
        assert_eq!(next["third"]["name"], "c1.core-relay.relay-net");
    });
}

#[test]
fn an_asker_without_a_certificate_is_answered_nothing() {
    run(async {
        let fixture = start(moqt_quic::Clock::Synchronised);
        let refused = ask(&fixture, None).await.unwrap_err();
        assert!(!refused.contains("no answer in time"), "{refused}");
    });
}

#[test]
fn no_time_is_given_while_the_clock_is_not_synchronised() {
    run(async {
        let fixture = start(moqt_quic::Clock::Unsynchronised);
        let born = fixture
            .factory
            .birth_certificate("0000000000a1", None, 30)
            .unwrap();
        let answer = ask(&fixture, Some(born)).await.unwrap();
        assert!(answer.get("time").is_none(), "{answer}");
        assert_eq!(answer["enroll"]["name"], "e1.enroll.relay-net");
    });
}

#[test]
fn the_program_answers_from_its_plan_file() {
    use std::io::{BufRead, BufReader};
    let dir = std::env::temp_dir().join(format!("director-program-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let factory = Authority::new("test factory CA", 30).unwrap();
    let issuer = Authority::new("test issuer", 20).unwrap();
    let (certificate, key) = issuer
        .server_certificate(
            device_auth::ServerRole::Director,
            "d1",
            &["localhost".to_string()],
            1,
        )
        .unwrap();
    let PrivateKeyDer::Pkcs8(key) = key else {
        panic!("not PKCS#8")
    };
    let file = |name: &str, bytes: &[u8]| {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.to_string_lossy().into_owned()
    };
    let mut program = std::process::Command::new(env!("CARGO_BIN_EXE_director"))
        .args(["--network", device_auth::DEFAULT_NETWORK])
        .args(["--listen", "127.0.0.1:0"])
        .args(["--cert", &file("director.der", &certificate)])
        .args(["--key", &file("director.key", key.secret_pkcs8_der())])
        .args(["--issuer", &file("issuer.der", issuer.der())])
        .args(["--factory", &file("factory.der", factory.der())])
        .args(["--plan", &file("plan.txt", PLAN.as_bytes())])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let said = BufReader::new(program.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .find_map(|line| {
            line.strip_prefix("director listening on ")
                .map(str::to_string)
        });
    let address: SocketAddr = said.expect("the director said nothing").parse().unwrap();
    let fixture = Fixture {
        factory,
        issuer,
        address,
    };
    run(async {
        let born = fixture
            .factory
            .birth_certificate("0000000000a1", None, 30)
            .unwrap();
        let answer = ask(&fixture, Some(born)).await;
        let _ = program.kill();
        let _ = program.wait();
        let _ = std::fs::remove_dir_all(&dir);
        let answer = answer.unwrap();
        assert_eq!(answer["enroll"]["name"], "e1.enroll.relay-net");
        assert_eq!(answer["first"]["name"], "c1.core-relay.relay-net");
    });
}

#[test]
fn connections_beyond_the_limits_are_refused_before_the_handshake() {
    run(async {
        let fixture = start_with(
            moqt_quic::Clock::Synchronised,
            director::Limits {
                per_address: 2,
                per_second: 1000,
            },
        );
        let born = || {
            fixture
                .factory
                .birth_certificate("0000000000a1", None, 30)
                .unwrap()
        };
        ask(&fixture, Some(born())).await.unwrap();
        ask(&fixture, Some(born())).await.unwrap();
        let refused = ask(&fixture, Some(born())).await.unwrap_err();
        assert!(refused.contains("refused"), "{refused}");
    });
}

#[test]
fn the_director_goes_on_when_its_output_is_gone() {
    // A log reader that ends closes the director's stdout, and the line it
    // writes for a changed plan finds nobody to read it. That must not end
    // the director.
    use std::io::{BufRead, BufReader};
    let dir = std::env::temp_dir().join(format!("director-gone-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let factory = Authority::new("test factory CA", 30).unwrap();
    let issuer = Authority::new("test issuer", 20).unwrap();
    let (certificate, key) = issuer
        .server_certificate(
            device_auth::ServerRole::Director,
            "d1",
            &["localhost".to_string()],
            1,
        )
        .unwrap();
    let PrivateKeyDer::Pkcs8(key) = key else {
        panic!("not PKCS#8")
    };
    let file = |name: &str, bytes: &[u8]| {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.to_string_lossy().into_owned()
    };
    let plan = file("plan.txt", PLAN.as_bytes());
    let mut program = std::process::Command::new(env!("CARGO_BIN_EXE_director"))
        .args(["--network", device_auth::DEFAULT_NETWORK])
        .args(["--listen", "127.0.0.1:0", "--reload", "1"])
        .args(["--cert", &file("director.der", &certificate)])
        .args(["--key", &file("director.key", key.secret_pkcs8_der())])
        .args(["--issuer", &file("issuer.der", issuer.der())])
        .args(["--factory", &file("factory.der", factory.der())])
        .args(["--plan", &plan])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    // The reader ends with this statement, and stdout with it.
    let said = BufReader::new(program.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .find_map(|line| {
            line.strip_prefix("director listening on ")
                .map(str::to_string)
        });
    let address: SocketAddr = said.expect("the director said nothing").parse().unwrap();
    let more = "    relay c3.core-relay.relay-net eu-central 203.0.113.12:17443\n";
    std::fs::write(&plan, format!("{PLAN}{more}")).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2500));
    let alive = program.try_wait().unwrap().is_none();
    let fixture = Fixture {
        factory,
        issuer,
        address,
    };
    run(async {
        if alive {
            let born = fixture
                .factory
                .birth_certificate("0000000000a1", None, 30)
                .unwrap();
            ask(&fixture, Some(born)).await.unwrap();
        }
    });
    let _ = program.kill();
    let _ = program.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(alive, "the director ended");
}

#[test]
fn the_director_takes_its_options_from_a_file() {
    use std::io::{BufRead, BufReader};
    let dir = std::env::temp_dir().join(format!("director-file-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let factory = Authority::new("test factory CA", 30).unwrap();
    let issuer = Authority::new("test issuer", 20).unwrap();
    let (certificate, key) = issuer
        .server_certificate(
            device_auth::ServerRole::Director,
            "d1",
            &["localhost".to_string()],
            1,
        )
        .unwrap();
    let PrivateKeyDer::Pkcs8(key) = key else {
        panic!("not PKCS#8")
    };
    let file = |name: &str, bytes: &[u8]| {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.to_string_lossy().into_owned()
    };
    let options = format!(
        "network = \"{}\"\n\
         listen  = \"127.0.0.1:0\"\n\
         cert    = \"{}\"\n\
         key     = \"{}\"\n\
         issuer  = \"{}\"\n\
         factory = \"{}\"\n\
         plan    = \"{}\"\n",
        device_auth::DEFAULT_NETWORK,
        file("director.der", &certificate),
        file("director.key", key.secret_pkcs8_der()),
        file("issuer.der", issuer.der()),
        file("factory.der", factory.der()),
        file("plan.txt", PLAN.as_bytes()),
    );
    let options = file("director.toml", options.as_bytes());
    let mut program = std::process::Command::new(env!("CARGO_BIN_EXE_director"))
        .args(["-f", &options])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let listening = BufReader::new(program.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .any(|line| line.starts_with("director listening on "));
    let _ = program.kill();
    let _ = program.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(listening, "the director did not start from its file");
}
