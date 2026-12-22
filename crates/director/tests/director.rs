//! The director over real QUIC on loopback: relays report their state to
//! it, directors join and leave, and what a device with a birth
//! certificate, an enrolled one and one without a certificate are answered.

use device_auth::ServerRole;
use director::report::Reports;
use director::state::State;
use director::{Director, Plan};
use issuer::Authority;
use moqt_quic::KeyExchange;
use quinn::rustls;
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const PLAN: &str = "
    valid-for 3600
    regions eu-central eu-west us-east
    enroll e1.enroll.relay-net 198.51.100.50:17443 [2001:db8:50::e]:17443
";

/// How often the test relays report.
const FAST: Duration = Duration::from_millis(100);

/// What a relay offers when it asks, as our own ends do; [`ask`] offers
/// P-256 alone, as a device does today.
const RELAY_OFFERS: KeyExchange = KeyExchange::HybridOrP256;

/// The director's name, which relays check.
const DIRECTOR: &str = "d1.director.relay-net";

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
    let d1 = director_of(
        &factory,
        &issuer,
        "d1",
        clock,
        limits,
        KeyExchange::HybridOrP256,
    );
    Fixture {
        factory,
        issuer,
        address: d1.address,
    }
}

/// A director that serves on 127.0.0.1, at the address it announces.
struct Started {
    director: Rc<Director>,
    endpoint: quinn::Endpoint,
    address: SocketAddr,
    credentials: moqt_quic::Credentials,
}

/// The director `name` with the issuer and factory given, taking
/// `key_exchange`. Must be called inside a `LocalSet`.
fn director_of(
    factory: &Authority,
    issuer: &Authority,
    name: &str,
    clock: moqt_quic::Clock,
    limits: director::Limits,
    key_exchange: KeyExchange,
) -> Started {
    let full = device_auth::server_name(ServerRole::Director, name);
    let (certificate, key) = issuer
        .server_certificate(
            ServerRole::Director,
            name,
            &["localhost".to_string(), full.clone()],
            1,
        )
        .unwrap();
    let credentials = moqt_quic::Credentials::new(certificate, key).unwrap();
    let config = director::server_config(
        &credentials,
        CertificateDer::from(issuer.der().to_vec()),
        CertificateDer::from(factory.der().to_vec()),
        key_exchange,
    )
    .unwrap();
    let endpoint = quinn::Endpoint::server(config, ([127, 0, 0, 1], 0).into()).unwrap();
    let address = endpoint.local_addr().unwrap();
    let director = Director::new(Plan::read(PLAN).unwrap(), factory.der(), clock, limits).unwrap();
    director.set_own(full, vec![address]);
    tokio::task::spawn_local(director.clone().serve(endpoint.clone()));
    Started {
        director,
        endpoint,
        address,
        credentials,
    }
}

/// Another director of the network of `fixture`, `name`, that joins the
/// director of `fixture` with the certificate of `role`. Must be called
/// inside a `LocalSet`.
fn joining(fixture: &Fixture, name: &str, role: ServerRole) -> Started {
    let other = director_of(
        &fixture.factory,
        &fixture.issuer,
        name,
        moqt_quic::Clock::Synchronised,
        director::Limits::default(),
        KeyExchange::HybridOrP256,
    );
    let credentials = match role {
        ServerRole::Director => other.credentials.clone(),
        role => {
            let (certificate, key) = fixture
                .issuer
                .server_certificate(role, name, &[], 1)
                .unwrap();
            moqt_quic::Credentials::new(certificate, key).unwrap()
        }
    };
    let config = moqt_quic::client_config_for_any(
        roots(fixture),
        moqt_quic::transport(4, 4, Duration::from_secs(30), Some(Duration::from_secs(5))).unwrap(),
        &credentials,
        ServerRole::Director,
    )
    .unwrap();
    tokio::task::spawn_local(other.director.clone().join(
        other.endpoint.clone(),
        config,
        fixture.address,
    ));
    other
}

fn roots(fixture: &Fixture) -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(fixture.issuer.der().to_vec()))
        .unwrap();
    roots
}

/// A relay core that reports to the director of `fixture` and follows the
/// directors it is told of, from 127.0.0.2.
struct Following {
    reports: Reports,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Following {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// The core relay `name` reports `state` to the director of `fixture` and
/// to those it hears of, forgetting one out of reach after
/// `forget_after`. Must be called inside a `LocalSet`.
fn following(fixture: &Fixture, name: &str, state: State, forget_after: Duration) -> Following {
    let from = ([127, 0, 0, 2], 0).into();
    following_from(from, fixture, name, state, forget_after)
}

/// [`following`], from the address `from`.
fn following_from(
    from: SocketAddr,
    fixture: &Fixture,
    name: &str,
    state: State,
    forget_after: Duration,
) -> Following {
    let (certificate, key) = fixture
        .issuer
        .server_certificate(ServerRole::CoreRelay, name, &[], 1)
        .unwrap();
    let credentials = moqt_quic::Credentials::new(certificate, key).unwrap();
    let limits =
        moqt_quic::transport(8, 8, Duration::from_secs(30), Some(Duration::from_secs(5))).unwrap();
    let config = moqt_quic::client_config_from(roots(fixture), limits, &credentials).unwrap();
    let endpoint = quinn::Endpoint::client(from).unwrap();
    let (reports, follow) = Reports::new(
        None,
        FAST,
        endpoint,
        config.clone(),
        forget_after,
        move || {
            let state = state.clone();
            Box::new(move || state.clone())
        },
    );
    let tasks = vec![
        tokio::task::spawn_local(follow),
        tokio::task::spawn_local(reports.to(fixture.address, DIRECTOR.to_string(), config)),
    ];
    Following { reports, tasks }
}

/// The names of an answer's directors, in order.
fn directors(answer: &serde_json::Value) -> Vec<String> {
    answer["directors"]
        .as_array()
        .map(|directors| {
            directors
                .iter()
                .map(|director| director["name"].as_str().unwrap_or_default().to_string())
                .collect()
        })
        .unwrap_or_default()
}

const D2: &str = "d2.director.relay-net";
const C2: &str = "c2.core-relay.relay-net";

/// d2, which joined the director of `fixture`, announces `addresses`;
/// returns once that one gives them. A relay reports there meanwhile, as a
/// director without one answers nobody.
async fn announced(fixture: &Fixture, d2: &Started, addresses: Vec<SocketAddr>) {
    let c1 = state("eu-central", &["203.0.113.10:17443"], 1, 5);
    let _c1 = report(fixture, ServerRole::CoreRelay, "c1", None, c1, FAST);
    let given = addresses[0].to_string();
    d2.director.set_own(D2.to_string(), addresses);
    answer_with(fixture, |answer| {
        let place = &answer["directors"][1];
        place["address"] == given || place["address6"] == given
    })
    .await;
}

/// Waits until `until` holds, for at most 5 s.
async fn until(what: &str, until: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !until() {
        assert!(tokio::time::Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A relay core's state.
fn state(region: &str, addresses: &[&str], cores: u8, sessions: u64) -> State {
    State {
        region: region.to_string(),
        addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(),
        cores,
        sessions,
        in_calls: 0,
        max_sessions: None,
        cpu: 0.1,
        draining: false,
        directors: Vec::new(),
    }
}

/// A relay core that reports to the director, from 127.0.0.2 so that it
/// does not count against the askers' limit.
struct Reporting {
    task: tokio::task::JoinHandle<()>,
    endpoint: quinn::Endpoint,
}

impl Reporting {
    /// Ends the relay's session at once.
    fn stop(self) {
        self.endpoint.close(0u32.into(), b"stopped");
        self.task.abort();
    }
}

/// The server `role` named `name`, as core `core` if it runs several,
/// reports `state` every `every`. Must be called inside a `LocalSet`.
fn report(
    fixture: &Fixture,
    role: ServerRole,
    name: &str,
    core: Option<u8>,
    state: State,
    every: Duration,
) -> Reporting {
    let (certificate, key) = fixture
        .issuer
        .server_certificate(role, name, &[], 1)
        .unwrap();
    let credentials = moqt_quic::Credentials::new(certificate, key).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(fixture.issuer.der().to_vec()))
        .unwrap();
    let limits =
        moqt_quic::transport(8, 8, Duration::from_secs(30), Some(Duration::from_secs(5))).unwrap();
    let config = moqt_quic::client_config_from(roots, limits, &credentials).unwrap();
    let endpoint = quinn::Endpoint::client(([127, 0, 0, 2], 0).into()).unwrap();
    let task = tokio::task::spawn_local(director::state::push_to(
        move || state.clone(),
        core,
        every,
        endpoint.clone(),
        config,
        fixture.address,
        DIRECTOR.to_string(),
    ));
    Reporting { task, endpoint }
}

/// The relays of these tests, each core reporting: c1 on four cores, the
/// third with the fewest sessions; c2 and k4 in the home region, k4 with
/// IPv6 alone; c7 and c9 in the next regions.
fn report_all(fixture: &Fixture) -> Vec<Reporting> {
    let c1 = ["203.0.113.10:17443", "[2001:db8::a]:17443"];
    let mut reporting: Vec<Reporting> = [40, 50, 10, 30]
        .into_iter()
        .enumerate()
        .map(|(core, sessions)| {
            let state = state("eu-central", &c1, 4, sessions);
            report(
                fixture,
                ServerRole::CoreRelay,
                "c1",
                Some(core as u8),
                state,
                FAST,
            )
        })
        .collect();
    for (role, name, region, addresses) in [
        (
            ServerRole::CoreRelay,
            "c2",
            "eu-central",
            &["203.0.113.11:17443"][..],
        ),
        (
            ServerRole::Relay,
            "k4",
            "eu-central",
            &["[2001:db8::4]:17443"],
        ),
        (
            ServerRole::CoreRelay,
            "c7",
            "eu-west",
            &["192.0.2.20:17443"],
        ),
        (
            ServerRole::CoreRelay,
            "c9",
            "us-east",
            &["192.0.2.40:17443", "[2001:db8:40::a]:17443"],
        ),
    ] {
        let state = state(region, addresses, 1, 5);
        reporting.push(report(fixture, role, name, None, state, FAST));
    }
    reporting
}

/// An enrolled server's certificate and key, to ask with.
fn enrolled(fixture: &Fixture) -> (Vec<u8>, Vec<u8>) {
    let (certificate, key) = fixture
        .issuer
        .server_certificate(ServerRole::Relay, "l3", &[], 1)
        .unwrap();
    let PrivateKeyDer::Pkcs8(key) = key else {
        panic!("not PKCS#8")
    };
    (certificate.to_vec(), key.secret_pkcs8_der().to_vec())
}

/// Asks again and again, from 127.0.0.3, until an answer passes `until`;
/// that answer.
async fn answer_with(
    fixture: &Fixture,
    until: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    answer_at(fixture, fixture.address, until).await
}

/// [`answer_with`] from the director at `at`.
async fn answer_at(
    fixture: &Fixture,
    at: SocketAddr,
    until: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let shown = Some(enrolled(fixture));
        let answered = ask_at(fixture, at, shown, [127, 0, 0, 3].into(), RELAY_OFFERS).await;
        if let Ok(answer) = &answered {
            if until(answer) {
                return answer.clone();
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the director never answered so: {answered:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The names of an answer's `first`, `second` and `third`, in order.
fn three(answer: &serde_json::Value) -> Vec<String> {
    ["first", "second", "third"]
        .iter()
        .map(|key| answer[key]["name"].as_str().unwrap_or_default().to_string())
        .collect()
}

/// The one of `first` to `third` named `name`.
fn entry<'a>(answer: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    ["first", "second", "third"]
        .iter()
        .map(|key| &answer[key])
        .find(|place| place["name"] == name)
        .unwrap_or_else(|| panic!("no {name} in {answer}"))
}

/// The home region's relays, in the order the director takes them.
const HOME: [&str; 3] = [
    "c1.core-relay.relay-net",
    "c2.core-relay.relay-net",
    "k4.relay.relay-net",
];

/// The home region's three starting at `at` in [`HOME`].
fn home_from(at: usize) -> Vec<String> {
    (0..3).map(|i| HOME[(at + i) % 3].to_string()).collect()
}

/// Waits until the director gives every relay of `report_all`.
async fn all_known(fixture: &Fixture) {
    answer_with(fixture, |answer| {
        answer["first"]["core"] == 2
            && answer["third"]["name"] == "k4.relay.relay-net"
            && answer["failover"].as_array().is_some_and(|f| f.len() == 2)
    })
    .await;
}

/// Waits until the director answers no one.
async fn none_known(fixture: &Fixture) {
    none_known_at(fixture, fixture.address).await;
}

/// [`none_known`] for the director at `at`.
async fn none_known_at(fixture: &Fixture, at: SocketAddr) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while ask_at(
        fixture,
        at,
        Some(enrolled(fixture)),
        [127, 0, 0, 3].into(),
        RELAY_OFFERS,
    )
    .await
    .is_ok()
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the director still answers"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Asks the director as a device does today, offering P-256 alone and
/// showing `shown` if given: the answer as JSON, or why there is none.
async fn ask(
    fixture: &Fixture,
    shown: Option<(Vec<u8>, Vec<u8>)>,
) -> Result<serde_json::Value, String> {
    ask_from(fixture, shown, [127, 0, 0, 1].into()).await
}

/// [`ask`] from the address `from`.
async fn ask_from(
    fixture: &Fixture,
    shown: Option<(Vec<u8>, Vec<u8>)>,
    from: IpAddr,
) -> Result<serde_json::Value, String> {
    ask_at(fixture, fixture.address, shown, from, KeyExchange::P256).await
}

/// [`ask_from`] the director at `at`, offering `offered`.
async fn ask_at(
    fixture: &Fixture,
    at: SocketAddr,
    shown: Option<(Vec<u8>, Vec<u8>)>,
    from: IpAddr,
    offered: KeyExchange,
) -> Result<serde_json::Value, String> {
    let provider = moqt_quic::provider(offered);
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
    let mut endpoint = quinn::Endpoint::client((from, 0).into()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let attempt = async {
        let connection = endpoint
            .connect(at, "localhost")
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
    tokio::time::timeout(Duration::from_secs(5), attempt)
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
        let _relays = report_all(&fixture);
        all_known(&fixture).await;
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
        // The home region's three, by the names in their certificates and
        // the addresses they announced: c1 with both and the core with the
        // fewest sessions, k4 with IPv6 alone.
        let mut names = three(&answer);
        names.sort();
        assert_eq!(names, home_from(0));
        let c1 = entry(&answer, "c1.core-relay.relay-net");
        assert_eq!(c1["address"], "203.0.113.10:17443");
        assert_eq!(c1["address6"], "[2001:db8::a]:17443");
        assert_eq!(c1["core"], 2);
        let k4 = entry(&answer, "k4.relay.relay-net");
        assert!(k4.get("address").is_none(), "{k4}");
        assert!(k4.get("core").is_none(), "{k4}");
        // One failover from each further region, in order.
        let failover = answer["failover"].as_array().unwrap();
        assert_eq!(failover.len(), 2);
        assert_eq!(failover[0]["name"], "c7.core-relay.relay-net");
        assert_eq!(failover[1]["name"], "c9.core-relay.relay-net");
        // The director itself, where it said, with no other known.
        let directors = answer["directors"].as_array().unwrap();
        assert_eq!(directors.len(), 1);
        assert_eq!(directors[0]["name"], "d1.director.relay-net");
        assert_eq!(directors[0]["address"], fixture.address.to_string());
        let time = answer["time"].as_u64().unwrap();
        assert!(time.abs_diff(now_ms()) < 5_000, "{time}");
    });
}

#[test]
fn an_enrolled_asker_gets_no_enrollment_service_and_the_next_asker_starts_further_along() {
    run(async {
        let fixture = start(moqt_quic::Clock::Synchronised);
        let _relays = report_all(&fixture);
        all_known(&fixture).await;
        let answer = ask(&fixture, Some(enrolled(&fixture))).await.unwrap();
        assert!(answer.get("enroll").is_none(), "{answer}");
        let first = three(&answer);
        let at = HOME.iter().position(|name| *name == first[0]).unwrap();
        assert_eq!(first, home_from(at));
        let next = ask(&fixture, Some(enrolled(&fixture))).await.unwrap();
        assert_eq!(three(&next), home_from(at + 1));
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
        let _relays = report_all(&fixture);
        all_known(&fixture).await;
        let born = fixture
            .factory
            .birth_certificate("0000000000a1", None, 30)
            .unwrap();
        let answer = ask(&fixture, Some(born)).await.unwrap();
        assert!(answer.get("time").is_none(), "{answer}");
        assert_eq!(answer["enroll"]["name"], "e1.enroll.relay-net");
    });
}

/// The director program started on loopback with the test plan and
/// `options`, a fixture for it and its folder, which the caller removes.
fn program(test: &str, options: &[&str]) -> (std::process::Child, Fixture, std::path::PathBuf) {
    use std::io::{BufRead, BufReader};
    let dir = std::env::temp_dir().join(format!("director-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let factory = Authority::new("test factory CA", 30).unwrap();
    let issuer = Authority::new("test issuer", 20).unwrap();
    let (certificate, key) = issuer
        .server_certificate(
            device_auth::ServerRole::Director,
            "d1",
            &["localhost".to_string(), DIRECTOR.to_string()],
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
        .args(["--announce", "203.0.113.2:17443"])
        .args(options)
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
    (program, fixture, dir)
}

#[test]
fn the_program_answers_from_its_plan_file() {
    let (mut program, fixture, dir) = program(
        "plan",
        &[
            "--out-above",
            "85",
            "--penalty-from",
            "60",
            "--penalty-max",
            "300",
            "--near",
            "10",
        ],
    );
    run(async {
        let _relays = report_all(&fixture);
        all_known(&fixture).await;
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
        assert!(three(&answer).contains(&HOME[0].to_string()), "{answer}");
    });
}

#[test]
fn the_program_takes_only_the_key_exchange_it_is_told_to() {
    let (mut program, fixture, dir) = program("key-exchange", &["--key-exchange", "hybrid"]);
    run(async {
        let _relays = report_all(&fixture);
        // The relays, our own ends, ask with the hybrid and are answered.
        all_known(&fixture).await;
        let born = || {
            fixture
                .factory
                .birth_certificate("0000000000a1", None, 30)
                .unwrap()
        };
        let on_p256 = ask(&fixture, Some(born())).await;
        let at = fixture.address;
        let from = [127, 0, 0, 1].into();
        let on_hybrid = ask_at(&fixture, at, Some(born()), from, RELAY_OFFERS).await;
        let _ = program.kill();
        let _ = program.wait();
        let _ = std::fs::remove_dir_all(&dir);
        let refused = on_p256.expect_err("a device on P-256 is not taken");
        assert!(refused.starts_with("handshake"), "{refused}");
        assert_eq!(on_hybrid.unwrap()["enroll"]["name"], "e1.enroll.relay-net");
    });
}

/// A director stopped while it wrote its first certificate has used up its
/// code: started again, it takes the pair it had written beside its files.
#[test]
fn a_director_stopped_while_it_wrote_its_certificate_starts() {
    use std::io::{BufRead, BufReader};
    let (mut first, _, dir) = program("cut-off", &[]);
    let _ = first.kill();
    let _ = first.wait();
    let certificate = std::fs::read(dir.join("director.der")).unwrap();
    for file in ["director.der", "director.key"] {
        std::fs::rename(dir.join(file), dir.join(format!("{file}.new"))).unwrap();
    }
    let mut again = std::process::Command::new(env!("CARGO_BIN_EXE_director"))
        .current_dir(&dir)
        .args(["--network", device_auth::DEFAULT_NETWORK])
        .args(["--listen", "127.0.0.1:0", "--announce", "203.0.113.2:17443"])
        .args(["--cert", "director.der", "--key", "director.key"])
        .args(["--name", "d1", "--enroll-code", "used-up"])
        .args(["--issuer", "issuer.der", "--factory", "factory.der"])
        .args(["--plan", "plan.txt"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let started = BufReader::new(again.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .any(|line| line.contains("director listening on"));
    let _ = again.kill();
    let _ = again.wait();
    let taken = std::fs::read(dir.join("director.der"));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(started, "the director did not start");
    assert_eq!(taken.unwrap(), certificate);
}

#[test]
fn an_asker_gets_the_key_exchange_it_offers_and_each_is_counted() {
    run(async {
        let factory = Authority::new("test factory CA", 30).unwrap();
        let issuer = Authority::new("test issuer", 20).unwrap();
        let d1 = director_of(
            &factory,
            &issuer,
            "d1",
            moqt_quic::Clock::Synchronised,
            director::Limits::default(),
            KeyExchange::HybridOrP256,
        );
        let fixture = Fixture {
            factory,
            issuer,
            address: d1.address,
        };
        let _relays = report_all(&fixture);
        let counted = || {
            let handshakes = &d1.director.handshakes;
            (
                handshakes.hybrid.load(Ordering::Relaxed),
                handshakes.p256.load(Ordering::Relaxed),
            )
        };
        // The eight relays' sessions, the only connections yet, all up
        // before the counts are taken: no later one adds to them.
        until("every relay connected", || counted().0 >= 8).await;
        all_known(&fixture).await;
        let (hybrid, p256) = counted();
        let at = fixture.address;
        let from = [127, 0, 0, 1].into();
        ask_at(
            &fixture,
            at,
            Some(enrolled(&fixture)),
            from,
            KeyExchange::P256,
        )
        .await
        .unwrap();
        assert_eq!(counted(), (hybrid, p256 + 1));
        ask_at(&fixture, at, Some(enrolled(&fixture)), from, RELAY_OFFERS)
            .await
            .unwrap();
        assert_eq!(counted(), (hybrid + 1, p256 + 1));
    });
}

#[test]
fn a_director_that_takes_only_the_hybrid_refuses_an_asker_on_p256() {
    run(async {
        let factory = Authority::new("test factory CA", 30).unwrap();
        let issuer = Authority::new("test issuer", 20).unwrap();
        let d1 = director_of(
            &factory,
            &issuer,
            "d1",
            moqt_quic::Clock::Synchronised,
            director::Limits::default(),
            KeyExchange::Hybrid,
        );
        let fixture = Fixture {
            factory,
            issuer,
            address: d1.address,
        };
        let _relays = report_all(&fixture);
        all_known(&fixture).await;
        let refused = ask(&fixture, Some(enrolled(&fixture)))
            .await
            .expect_err("P-256 alone is not taken");
        assert!(refused.starts_with("handshake"), "{refused}");
        assert_eq!(d1.director.handshakes.p256.load(Ordering::Relaxed), 0);
    });
}

#[test]
fn connections_beyond_the_limits_are_refused_before_the_handshake() {
    run(async {
        let fixture = start_with(
            moqt_quic::Clock::Synchronised,
            director::Limits {
                per_address: 2,
                ..director::Limits::default()
            },
        );
        let born = || {
            fixture
                .factory
                .birth_certificate("0000000000a1", None, 30)
                .unwrap()
        };
        // The first two pass the gate; with no relay known they are then
        // closed without an answer, which is no refusal.
        for _ in 0..2 {
            let closed = ask(&fixture, Some(born())).await.unwrap_err();
            assert!(!closed.contains("refused"), "{closed}");
            assert!(!closed.contains("no answer in time"), "{closed}");
        }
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
            &["localhost".to_string(), DIRECTOR.to_string()],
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
        .args(["--announce", "203.0.113.2:17443"])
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
    let more = "    valid-for 600\n";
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
            let _relays = report_all(&fixture);
            all_known(&fixture).await;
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
            &["localhost".to_string(), DIRECTOR.to_string()],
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
         plan    = \"{}\"\n\
         announce = \"203.0.113.2:17443\"\n",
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

#[test]
fn a_director_that_knows_no_relay_answers_no_one() {
    // The asker tries the next director rather than take an empty answer.
    run(async {
        let fixture = start(moqt_quic::Clock::Synchronised);
        let refused = ask(&fixture, Some(enrolled(&fixture))).await.unwrap_err();
        assert!(!refused.contains("no answer in time"), "{refused}");
    });
}

#[test]
fn a_relay_is_given_by_its_certificate_where_it_said() {
    // The name comes from the relay's certificate, the addresses and the
    // region from its state.
    run(async {
        let fixture = start(moqt_quic::Clock::Synchronised);
        let state = state("eu-west", &["198.51.100.7:17443"], 1, 3);
        let _c5 = report(&fixture, ServerRole::CoreRelay, "c5", None, state, FAST);
        let answer = answer_with(&fixture, |answer| answer["first"].is_object()).await;
        assert_eq!(answer["first"]["name"], "c5.core-relay.relay-net");
        assert_eq!(answer["first"]["address"], "198.51.100.7:17443");
        assert!(answer["first"].get("address6").is_none());
        assert!(answer["first"].get("core").is_none());
    });
}

#[test]
fn a_relay_is_forgotten_when_its_session_ends() {
    run(async {
        let fixture = start(moqt_quic::Clock::Synchronised);
        let state = state("eu-central", &["203.0.113.11:17443"], 1, 5);
        let c2 = report(&fixture, ServerRole::CoreRelay, "c2", None, state, FAST);
        answer_with(&fixture, |answer| answer["first"].is_object()).await;
        c2.stop();
        none_known(&fixture).await;
    });
}

#[test]
fn a_relay_that_falls_silent_is_forgotten() {
    // Its session is still open, but it has said nothing for longer than
    // the director waits.
    run(async {
        let limits = director::Limits {
            silent_after: Duration::from_millis(500),
            ..director::Limits::default()
        };
        let fixture = start_with(moqt_quic::Clock::Synchronised, limits);
        let state = state("eu-central", &["203.0.113.11:17443"], 1, 5);
        let slow = Duration::from_secs(60);
        let _c2 = report(&fixture, ServerRole::CoreRelay, "c2", None, state, slow);
        answer_with(&fixture, |answer| answer["first"].is_object()).await;
        none_known(&fixture).await;
    });
}

#[test]
fn a_draining_relay_is_given_to_no_asker() {
    run(async {
        let fixture = start(moqt_quic::Clock::Synchronised);
        let mut draining = state("eu-central", &["203.0.113.10:17443"], 1, 5);
        draining.draining = true;
        let _c1 = report(&fixture, ServerRole::CoreRelay, "c1", None, draining, FAST);
        let state = state("eu-central", &["203.0.113.11:17443"], 1, 5);
        let _c2 = report(&fixture, ServerRole::CoreRelay, "c2", None, state, FAST);
        let answer = answer_with(&fixture, |answer| answer["first"].is_object()).await;
        // Both have reported by now: the director sends nobody to c1.
        tokio::time::sleep(FAST * 3).await;
        let answer = ask(&fixture, Some(enrolled(&fixture)))
            .await
            .unwrap_or(answer);
        assert_eq!(answer["first"]["name"], "c2.core-relay.relay-net");
        assert!(!answer.to_string().contains("c1."), "{answer}");
    });
}

#[test]
fn only_a_relay_may_report() {
    // A location server's certificate is from the issuer too, but it holds
    // no devices: the director takes no state from it.
    run(async {
        let fixture = start(moqt_quic::Clock::Synchronised);
        let state = state("eu-central", &["203.0.113.20:17443"], 1, 5);
        let _ls = report(
            &fixture,
            ServerRole::LocationServer,
            "ls1",
            None,
            state,
            FAST,
        );
        tokio::time::sleep(FAST * 5).await;
        let refused = ask(&fixture, Some(enrolled(&fixture))).await.unwrap_err();
        assert!(!refused.contains("no answer in time"), "{refused}");
    });
}

#[test]
fn a_director_that_joins_gets_the_relays_and_each_gives_both() {
    // d2 starts with d1's address alone. d1 tells its relay of d2, the
    // relay reports to d2 as well, and each director gives both, itself
    // first.
    run(async {
        let fixture = start(moqt_quic::Clock::Synchronised);
        let state = state("eu-central", &["203.0.113.11:17443"], 1, 5);
        let c2 = following(&fixture, "c2", state, Duration::from_secs(60));
        answer_with(&fixture, |answer| answer["first"]["name"] == C2).await;
        let d2 = joining(&fixture, "d2", ServerRole::Director);
        // Nobody told the relay of d2 but d1.
        answer_at(&fixture, d2.address, |answer| answer["first"]["name"] == C2).await;
        assert_eq!(c2.reports.heard_of(), [D2]);
        let answer = answer_with(&fixture, |answer| directors(answer) == [DIRECTOR, D2]).await;
        assert_eq!(answer["directors"][1]["address"], d2.address.to_string());
        answer_at(&fixture, d2.address, |answer| {
            directors(answer) == [D2, DIRECTOR]
        })
        .await;
        // The relay says which directors it holds, where they said they are.
        let held = c2.reports.held();
        assert_eq!(held.len(), 2, "{held:?}");
        assert_eq!(held[1].addresses, [d2.address]);
    });
}

#[test]
fn a_director_that_leaves_is_dropped_at_once() {
    run(async {
        let fixture = start(moqt_quic::Clock::Synchronised);
        let state = state("eu-central", &["203.0.113.11:17443"], 1, 5);
        let c2 = following(&fixture, "c2", state, Duration::from_secs(60));
        let d2 = joining(&fixture, "d2", ServerRole::Director);
        answer_at(&fixture, d2.address, |answer| answer["first"]["name"] == C2).await;
        answer_with(&fixture, |answer| directors(answer) == [DIRECTOR, D2]).await;
        // d2 says it leaves and goes on answering: the relay drops it at
        // once all the same, and d1 no longer gives it.
        d2.director.leave();
        none_known_at(&fixture, d2.address).await;
        until("the relay forgets d2", || c2.reports.heard_of().is_empty()).await;
        answer_with(&fixture, |answer| directors(answer) == [DIRECTOR]).await;
        // Nor does the relay go back to it while d1 still knew of it.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(c2.reports.heard_of().is_empty());
        assert_eq!(c2.reports.held().len(), 1);
    });
}

#[test]
fn a_director_heard_of_and_out_of_reach_is_forgotten() {
    // d2 ends without a word: the relay tries it again until
    // --forget-director-after has passed without a session.
    run(async {
        let fixture = start(moqt_quic::Clock::Synchronised);
        let state = state("eu-central", &["203.0.113.11:17443"], 1, 5);
        let forget_after = Duration::from_millis(1500);
        let c2 = following(&fixture, "c2", state, forget_after);
        let d2 = joining(&fixture, "d2", ServerRole::Director);
        answer_at(&fixture, d2.address, |answer| answer["first"]["name"] == C2).await;
        d2.endpoint.close(0u32.into(), b"gone");
        let gone = tokio::time::Instant::now();
        until("the relay loses d2", || c2.reports.held().len() == 1).await;
        assert_eq!(c2.reports.heard_of(), [D2]);
        until("the relay forgets d2", || c2.reports.heard_of().is_empty()).await;
        assert!(gone.elapsed() >= forget_after, "{:?}", gone.elapsed());
        answer_with(&fixture, |answer| directors(answer) == [DIRECTOR]).await;
    });
}

#[test]
fn a_director_moved_to_another_address_is_reported_to_there() {
    // d2 starts again elsewhere under its name, and only then its old
    // place ends without a word.
    run(async {
        let fixture = start(moqt_quic::Clock::Synchronised);
        let state = state("eu-central", &["203.0.113.11:17443"], 1, 5);
        let c2 = following(&fixture, "c2", state, Duration::from_secs(60));
        let old = joining(&fixture, "d2", ServerRole::Director);
        answer_at(&fixture, old.address, |answer| {
            answer["first"]["name"] == C2
        })
        .await;
        let new = joining(&fixture, "d2", ServerRole::Director);
        let at = new.address.to_string();
        answer_with(&fixture, |answer| answer["directors"][1]["address"] == at).await;
        old.endpoint.close(0u32.into(), b"gone");
        answer_at(&fixture, new.address, |answer| {
            answer["first"]["name"] == C2
        })
        .await;
        assert_eq!(c2.reports.held()[1].addresses, [new.address]);
    });
}

#[test]
fn a_director_that_left_is_reported_to_when_it_is_back() {
    // d2 is stopped in order and starts again at another address.
    run(async {
        let fixture = start(moqt_quic::Clock::Synchronised);
        let state = state("eu-central", &["203.0.113.11:17443"], 1, 5);
        let c2 = following(&fixture, "c2", state, Duration::from_secs(60));
        let old = joining(&fixture, "d2", ServerRole::Director);
        answer_at(&fixture, old.address, |answer| {
            answer["first"]["name"] == C2
        })
        .await;
        old.director.leave();
        until("the relay drops d2", || c2.reports.held().len() == 1).await;
        answer_with(&fixture, |answer| directors(answer) == [DIRECTOR]).await;
        let new = joining(&fixture, "d2", ServerRole::Director);
        answer_at(&fixture, new.address, |answer| {
            answer["first"]["name"] == C2
        })
        .await;
    });
}

#[test]
fn a_director_forgotten_while_others_name_it_is_tried_again() {
    // d1 names d2 at an address where nobody answers at first: the relay
    // forgets d2 after a second, and still reaches it once it is there.
    run(async {
        let fixture = start(moqt_quic::Clock::Synchronised);
        let d2 = joining(&fixture, "d2", ServerRole::Director);
        let place = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = place.local_addr().unwrap();
        announced(&fixture, &d2, vec![at]).await;
        let state = state("eu-central", &["203.0.113.11:17443"], 1, 5);
        let c2 = following(&fixture, "c2", state, Duration::from_secs(1));
        until("the relay hears of d2", || c2.reports.heard_of() == [D2]).await;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        d2.endpoint.rebind(place).unwrap();
        answer_at(&fixture, at, |answer| answer["first"]["name"] == C2).await;
    });
}

#[test]
fn a_director_is_tried_at_each_of_its_addresses() {
    // d2 announces an IPv6 address where nobody answers beside its own.
    run(async {
        let fixture = start(moqt_quic::Clock::Synchronised);
        let d2 = joining(&fixture, "d2", ServerRole::Director);
        let silent = std::net::UdpSocket::bind("[::1]:0").unwrap();
        let both = vec![silent.local_addr().unwrap(), d2.address];
        announced(&fixture, &d2, both).await;
        let state = state("eu-central", &["203.0.113.11:17443"], 1, 5);
        let from = "[::]:0".parse().unwrap();
        let _c2 = following_from(from, &fixture, "c2", state, Duration::from_secs(60));
        answer_at(&fixture, d2.address, |answer| answer["first"]["name"] == C2).await;
    });
}

#[test]
fn only_a_director_may_join() {
    // A relay's certificate is from the issuer too, but it cannot bring a
    // director in.
    run(async {
        let fixture = start(moqt_quic::Clock::Synchronised);
        let state = state("eu-central", &["203.0.113.11:17443"], 1, 5);
        let c2 = following(&fixture, "c2", state, Duration::from_secs(60));
        answer_with(&fixture, |answer| answer["first"]["name"] == C2).await;
        let _x9 = joining(&fixture, "x9", ServerRole::CoreRelay);
        tokio::time::sleep(Duration::from_secs(2)).await;
        let answer = answer_with(&fixture, |_| true).await;
        assert_eq!(directors(&answer), [DIRECTOR]);
        assert!(c2.reports.heard_of().is_empty());
    });
}

#[test]
fn the_programs_join_and_leave() {
    // Two director programs: d2 with --join d1's address. A relay told of
    // d1 alone reports to both; when d2 is stopped, it says it leaves and
    // the relay drops it at once.
    use std::io::{BufRead, BufReader};
    let dir = std::env::temp_dir().join(format!("director-join-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let factory = Authority::new("test factory CA", 30).unwrap();
    let issuer = Authority::new("test issuer", 20).unwrap();
    let file = |name: &str, bytes: &[u8]| {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.to_string_lossy().into_owned()
    };
    let free = || {
        std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    };
    let program = |name: &str, at: SocketAddr, join: Option<SocketAddr>| {
        let full = device_auth::server_name(ServerRole::Director, name);
        let (certificate, key) = issuer
            .server_certificate(
                ServerRole::Director,
                name,
                &["localhost".to_string(), full],
                1,
            )
            .unwrap();
        let PrivateKeyDer::Pkcs8(key) = key else {
            panic!("not PKCS#8")
        };
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_director"));
        command
            .args(["--network", device_auth::DEFAULT_NETWORK])
            .args(["--listen", &at.to_string(), "--announce", &at.to_string()])
            .args(["--cert", &file(&format!("{name}.der"), &certificate)])
            .args([
                "--key",
                &file(&format!("{name}.key"), key.secret_pkcs8_der()),
            ])
            .args(["--issuer", &file("issuer.der", issuer.der())])
            .args(["--factory", &file("factory.der", factory.der())])
            .args(["--plan", &file("plan.txt", PLAN.as_bytes())])
            .args(["--per-address", "100000"]);
        if let Some(join) = join {
            command.args(["--join", &join.to_string()]);
        }
        let mut child = command
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        assert!(lines
            .by_ref()
            .map_while(Result::ok)
            .any(|line| line.starts_with("director listening on ")));
        // Its output is read to the end, so that it can write on.
        std::thread::spawn(move || lines.for_each(drop));
        child
    };
    let d1_at = free();
    let d2_at = free();
    let mut d1 = program("d1", d1_at, None);
    let mut d2 = program("d2", d2_at, Some(d1_at));
    let fixture = Fixture {
        factory,
        issuer,
        address: d1_at,
    };
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run(async {
            let state = state("eu-central", &["203.0.113.11:17443"], 1, 5);
            let c2 = following(&fixture, "c2", state, Duration::from_secs(60));
            answer_with(&fixture, |answer| answer["first"]["name"] == C2).await;
            answer_with(&fixture, |answer| directors(answer) == [DIRECTOR, D2]).await;
            answer_at(&fixture, d2_at, |answer| answer["first"]["name"] == C2).await;
            // SIGTERM: d2 says it leaves, then stops.
            let stopped = std::process::Command::new("kill")
                .args(["-TERM", &d2.id().to_string()])
                .status()
                .unwrap();
            assert!(stopped.success());
            until("the relay drops d2", || c2.reports.heard_of().is_empty()).await;
            answer_with(&fixture, |answer| directors(answer) == [DIRECTOR]).await;
        });
    }));
    for child in [&mut d1, &mut d2] {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

#[test]
fn a_relay_cores_round_trip_times_are_kept_by_network() {
    // The core sends its whole list first, then what changed, then the
    // whole list again; the director keeps what the core holds, and
    // forgets it with the session.
    use director::times::{group, Grouping};
    use std::cell::RefCell;
    run(async {
        let factory = Authority::new("test factory CA", 30).unwrap();
        let issuer = Authority::new("test issuer", 20).unwrap();
        let d1 = director_of(
            &factory,
            &issuer,
            "d1",
            moqt_quic::Clock::Synchronised,
            director::Limits::default(),
            KeyExchange::HybridOrP256,
        );
        let fixture = Fixture {
            factory,
            issuer,
            address: d1.address,
        };
        let connections = Rc::new(RefCell::new(vec![
            (
                "203.0.113.7".parse::<IpAddr>().unwrap(),
                Duration::from_millis(30),
            ),
            ("203.0.9.1".parse().unwrap(), Duration::from_millis(10)),
            ("2001:db8::1".parse().unwrap(), Duration::from_millis(50)),
        ]));
        let reported = state("eu-central", &["203.0.113.11:17443"], 1, 5);
        let c2 = following(&fixture, "c2", reported, Duration::from_secs(60));
        // Given before the report's task first runs, so its session carries
        // them.
        let now = connections.clone();
        c2.reports.report_times(director::report::TimesSource {
            every: Duration::from_millis(100),
            full_every: Duration::from_millis(600),
            take: Box::new(move || group(now.borrow().iter().copied(), Grouping::default())),
        });
        let director = d1.director.clone();
        let at = move |address: &str| director.times_at(address.parse().unwrap());
        until("the whole list", || at("203.0.200.1").len() == 1).await;
        let figure = at("203.0.200.1")[0].1;
        assert_eq!(at("203.0.200.1")[0].0, C2);
        assert_eq!(
            (figure.connections, figure.min_us, figure.median_us),
            (2, 10_000, 10_000)
        );
        assert_eq!(at("2001:db8:7::9")[0].1.median_us, 50_000);
        assert!(at("198.51.100.1").is_empty());
        // A change: 2001:db8::/32 moves, 198.51/16 comes.
        *connections.borrow_mut() = vec![
            ("203.0.113.7".parse().unwrap(), Duration::from_millis(30)),
            ("203.0.9.1".parse().unwrap(), Duration::from_millis(10)),
            ("2001:db8::1".parse().unwrap(), Duration::from_millis(80)),
            ("198.51.100.1".parse().unwrap(), Duration::from_millis(5)),
        ];
        until("the change", || {
            at("2001:db8::9").first().map(|(_, f)| f.median_us) == Some(80_000)
                && at("198.51.0.1").len() == 1
        })
        .await;
        // 203.0/16 goes: dropped at the next change or whole list.
        connections
            .borrow_mut()
            .retain(|(address, _)| !address.to_string().starts_with("203.0."));
        until("203.0/16 gone", || at("203.0.200.1").is_empty()).await;
        assert_eq!(at("198.51.0.1").len(), 1);
        // The session's end takes all of it.
        assert!(d1.director.times_kept() > 0);
        drop(c2);
        until("all forgotten", || d1.director.times_kept() == 0).await;
    });
}

/// Has `relay` report a round-trip time of `ms` from loopback's network
/// (127.0/16, where the askers of these tests are).
fn from_loopback(relay: &Following, ms: u64) {
    use director::times::{group, Grouping};
    relay.reports.report_times(director::report::TimesSource {
        every: FAST,
        full_every: FAST * 10,
        take: Box::new(move || {
            group(
                [("127.0.0.9".parse().unwrap(), Duration::from_millis(ms))],
                Grouping::default(),
            )
        }),
    });
}

#[test]
fn an_asker_is_sent_where_its_network_is_nearest() {
    // c7, in the second region, is 10 ms from the asker's network, c1 at
    // home 60 ms: c7 comes first. k4 has no figure and is third.
    run(async {
        let fixture = start(moqt_quic::Clock::Synchronised);
        let c1 = following(
            &fixture,
            "c1",
            state("eu-central", &["203.0.113.10:17443"], 1, 5),
            Duration::from_secs(60),
        );
        from_loopback(&c1, 60);
        let c7 = following(
            &fixture,
            "c7",
            state("eu-west", &["192.0.2.20:17443"], 1, 5),
            Duration::from_secs(60),
        );
        from_loopback(&c7, 10);
        let _k4 = report(
            &fixture,
            ServerRole::Relay,
            "k4",
            None,
            state("eu-central", &["[2001:db8::4]:17443"], 1, 5),
            FAST,
        );
        let answer = answer_with(&fixture, |answer| answer["third"].is_object()).await;
        assert_eq!(
            three(&answer),
            [
                "c7.core-relay.relay-net",
                "c1.core-relay.relay-net",
                "k4.relay.relay-net"
            ]
        );
    });
}

#[test]
fn askers_sent_count_as_sessions_until_the_next_state() {
    // c1 holds 89 of its 100 sessions and reports once a minute. The third
    // asker would take it above 90 %: it is not given then.
    run(async {
        let fixture = start(moqt_quic::Clock::Synchronised);
        let mut almost = state("eu-central", &["203.0.113.10:17443"], 1, 89);
        almost.max_sessions = Some(100);
        let _c1 = report(
            &fixture,
            ServerRole::CoreRelay,
            "c1",
            None,
            almost,
            Duration::from_secs(60),
        );
        answer_with(&fixture, |answer| answer["first"].is_object()).await;
        // That was the first; one more fits, at 90 %.
        tokio::time::sleep(Duration::from_millis(150)).await;
        let second = ask_from(&fixture, Some(enrolled(&fixture)), [127, 0, 0, 3].into()).await;
        assert!(second.is_ok(), "{second:?}");
        tokio::time::sleep(Duration::from_millis(150)).await;
        let third = ask_from(&fixture, Some(enrolled(&fixture)), [127, 0, 0, 3].into()).await;
        assert!(third.is_err(), "{third:?}");
    });
}
