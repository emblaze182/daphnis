//! Renewal over MoQT through a relay: a device with a valid
//! certificate asks on its own `cert-request` and gets its new certificate
//! on `cert`, from the issuer service watching at the core relay. Over
//! real QUIC on loopback, with every certificate checked.

use issuer::{renew_over, watch_relay, Authority, Enrollment, Rules};
use moqt::session::Role;
use moqt::{KeyValue, Namespace};
use moqt_quic::{
    device_client_config, device_server_config, implementation_option, transport, Session,
};
use moqt_relay::{Limits, Relay};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::Endpoint;
use rcgen::{CertificateParams, DnType, KeyPair};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::{spawn_local, LocalSet};

const A: &str = "0000000000a1";

async fn run<F: Future>(test: F) -> F::Output {
    LocalSet::new().run_until(test).await
}

async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(10), future)
        .await
        .expect("timed out")
}

fn loopback() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

fn request(name: &str, key: &KeyPair) -> Vec<u8> {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, name);
    params.serialize_request(key).unwrap().der().to_vec()
}

fn pkcs8(key: &KeyPair) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()))
}

fn common_name_and_key(der: &[u8]) -> (String, Vec<u8>) {
    let (_, certificate) = x509_parser::parse_x509_certificate(der).unwrap();
    let name = certificate
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attribute| attribute.as_str().ok())
        .unwrap_or("")
        .to_string();
    let key = certificate.public_key().subject_public_key.data.to_vec();
    (name, key)
}

struct Net {
    roots: RootCertStore,
    relay: SocketAddr,
    enrollment: Arc<Enrollment>,
    factory: Authority,
    _dir: std::path::PathBuf,
}

/// A core relay checking every certificate against the working issuer,
/// and the issuer service watching `xx` there.
async fn start(test: &str) -> Net {
    let dir = std::env::temp_dir().join(format!("issuer-renew-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let factory = Authority::new("test factory CA", 30).unwrap();
    let issuer = Authority::new("test issuer", 20).unwrap();
    let issuer_der = CertificateDer::from(issuer.der().to_vec());
    let mut roots = RootCertStore::empty();
    roots.add(issuer_der.clone()).unwrap();

    let (relay_certificate, relay_key) = issuer
        .server_certificate(
            device_auth::ServerRole::CoreRelay,
            "c1",
            &["localhost".to_string()],
            7,
        )
        .unwrap();
    let limits = transport(64, 64, Duration::from_secs(10), None).unwrap();
    let config =
        device_server_config(vec![relay_certificate], relay_key, limits, issuer_der).unwrap();
    let endpoint = Endpoint::server(config, loopback()).unwrap();
    let relay_address = endpoint.local_addr().unwrap();
    let relay = Relay::with_device_certificates(Limits::default(), "c1");
    let serving = relay.clone();
    spawn_local(async move { serving.serve(endpoint).await });

    let rules = Rules {
        birth_name: "xx/acme/{serial}".to_string(),
        ..Rules::default()
    };
    let enrollment = Arc::new(Enrollment::new(
        issuer,
        factory.der().to_vec(),
        rules,
        dir.clone(),
    ));
    spawn_local(watch_relay(
        enrollment.clone(),
        "e1".into(),
        "c1".into(),
        relay_address,
        vec![Namespace::new(["xx"])],
    ));
    within(async {
        while relay.stats().sessions == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    // Its watch reaches the relay before the first request.
    tokio::time::sleep(Duration::from_millis(100)).await;
    Net {
        roots,
        relay: relay_address,
        enrollment,
        factory,
        _dir: dir,
    }
}

/// A device with a working certificate from its birth enrollment, its
/// session at the relay, the key of that certificate, and the certificate.
async fn device(net: &Net, serial: &str) -> (Session, KeyPair, Vec<u8>) {
    let (birth, _birth_key) = net.factory.birth_certificate(serial, None, 20).unwrap();
    let key = KeyPair::generate().unwrap();
    let name = format!("xx/acme/{serial}");
    let working = net
        .enrollment
        .birth(&birth, &request(&name, &key), "192.0.2.1")
        .unwrap();
    let config = device_client_config(
        net.roots.clone(),
        transport(64, 64, Duration::from_secs(10), None).unwrap(),
        Some((
            CertificateDer::from(working.certificate.clone()),
            pkcs8(&key),
        )),
        moqt_quic::KeyExchange::P256,
    )
    .unwrap();
    let connection = Endpoint::client(loopback())
        .unwrap()
        .connect_with(config, net.relay, "localhost")
        .unwrap()
        .await
        .unwrap();
    let options = vec![
        implementation_option(),
        KeyValue::Int(moqt_location::CONNECT_COUNT_OPTION, 1),
    ];
    let session = within(Session::start(connection, Role::Client, options))
        .await
        .unwrap();
    (session, key, working.certificate)
}

fn own(serial: &str) -> Namespace {
    Namespace::new(["xx", "acme", serial])
}

#[tokio::test]
async fn a_device_renews_through_the_relay() {
    run(async {
        let net = start("renew").await;
        let (session, key, certificate) = device(&net, A).await;
        let new_key = KeyPair::generate().unwrap();
        let asks = request("xx/acme/0000000000a1", &new_key);
        let sealed = sealed(now(), &certificate, &key.serialize_der(), &asks);
        let renewed = renew_over(&session, own(A), &sealed).await.unwrap();
        let (name, key) = common_name_and_key(&renewed);
        assert_eq!(name, "xx/acme/0000000000a1");
        assert_eq!(
            key,
            new_key.public_key_raw(),
            "the new certificate is for the new key"
        );
        let log = std::fs::read_to_string(net._dir.join("enrolled.log")).unwrap();
        assert!(
            log.contains("renewal xx/acme/0000000000a1 from c1"),
            "{log}"
        );
    })
    .await;
}

/// A relay drops an object that finds no free stream at the issuer, and
/// tells nobody.
#[tokio::test]
async fn devices_that_renew_at_the_same_moment_all_get_their_certificate() {
    run(async {
        let net = start("at-once").await;
        let mut devices = Vec::new();
        for number in 0..100 {
            let serial = format!("{number:012}");
            let (session, key, certificate) = device(&net, &serial).await;
            let new_key = KeyPair::generate().unwrap();
            let asks = request(&format!("xx/acme/{serial}"), &new_key);
            let sealed = sealed(now(), &certificate, &key.serialize_der(), &asks);
            devices.push((session, own(&serial), sealed));
        }
        let renewing: Vec<_> = devices
            .into_iter()
            .map(|(session, name, sealed)| {
                spawn_local(async move { renew_over(&session, name, &sealed).await })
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
async fn a_renewal_gets_its_own_name_once_a_minute_with_a_new_key() {
    run(async {
        let net = start("refusals").await;
        let (session, current_key, certificate) = device(&net, A).await;
        let ask = |name: &str, key: &KeyPair| {
            sealed(
                now(),
                &certificate,
                &current_key.serialize_der(),
                &request(name, key),
            )
        };

        // Another name, through its own namespace: refused.
        let other = renew_over(
            &session,
            own(A),
            &ask("xx/acme/0000000000b2", &KeyPair::generate().unwrap()),
        )
        .await;
        assert_eq!(other.unwrap_err(), "name");

        // A name below its own: no name this issuer renews.
        let below = Namespace::new(["xx", "acme", A, "x"]);
        let deeper = renew_over(
            &session,
            below,
            &ask("xx/acme/0000000000a1/x", &KeyPair::generate().unwrap()),
        )
        .await;
        assert!(deeper.unwrap_err().contains("no name this issuer renews"));

        // Renewed once; the same key again, or another renewal within the
        // minute, refused.
        let key = KeyPair::generate().unwrap();
        renew_over(&session, own(A), &ask("xx/acme/0000000000a1", &key))
            .await
            .unwrap();
        let same_key = renew_over(&session, own(A), &ask("xx/acme/0000000000a1", &key)).await;
        assert!(same_key.unwrap_err().contains("new key"));
        let soon = renew_over(
            &session,
            own(A),
            &ask("xx/acme/0000000000a1", &KeyPair::generate().unwrap()),
        )
        .await;
        assert!(soon.unwrap_err().contains("a moment ago"));
    })
    .await;
}

#[test]
fn one_name_renewed_through_two_relays_at_once_is_a_clone() {
    let (enrollment, factory, dir) = offline("clone");
    let (certificate, key) = working(&enrollment, &factory, "0000000000a1");
    let ask = || {
        let asks = request("xx/acme/0000000000a1", &KeyPair::generate().unwrap());
        sealed(now(), &certificate, &key.serialize_der(), &asks)
    };
    assert!(enrollment
        .renew("xx/acme/0000000000a1", &ask(), "c1")
        .is_ok());
    let clone = enrollment.renew("xx/acme/0000000000a1", &ask(), "c2");
    assert!(clone.unwrap_err().contains("another place"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// What a certificate says: its common name, DNS names and URIs, its key,
/// and how many days it lives.
fn what(der: &[u8]) -> (String, Vec<String>, Vec<u8>, i64) {
    let (_, certificate) = x509_parser::parse_x509_certificate(der).unwrap();
    let (name, key) = common_name_and_key(der);
    let mut names = Vec::new();
    if let Ok(Some(alternative)) = certificate.subject_alternative_name() {
        for general in &alternative.value.general_names {
            names.push(format!("{general}"));
        }
    }
    let validity = certificate.validity();
    let days = (validity.not_after.timestamp() - validity.not_before.timestamp() + 3600) / 86400;
    (name, names, key, days)
}

#[test]
fn a_relay_is_renewed_with_what_its_last_certificate_said() {
    let dir = std::env::temp_dir().join(format!("issuer-renew-relay-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let factory = Authority::new("test factory CA", 30).unwrap();
    let issuer = Authority::new("test issuer", 20).unwrap();
    let enrollment = Enrollment::new(
        issuer,
        factory.der().to_vec(),
        Rules::default(),
        dir.clone(),
    );
    let relay_name = device_auth::server_name(device_auth::ServerRole::Relay, "l1");

    // Its first certificate, from the PKI tool: a local relay, 30 days.
    let (first, first_key) = enrollment
        .issue_server(
            device_auth::ServerRole::Relay,
            "l1",
            &["l1.example.net".to_string()],
            &["*/acme/**".to_string()],
            &[],
        )
        .unwrap();
    let (name, names, _, days) = what(&first);
    assert_eq!(name, relay_name);
    assert_eq!(days, 30);
    // Each request proven with the first certificate's key.
    let seal = |asks: &[u8]| sealed(now(), &first, &first_key, asks);
    let ask = |key: &KeyPair| seal(&request(&relay_name, key));

    // Renewed: the same name, names and lists, for the new key.
    let new_key = KeyPair::generate().unwrap();
    let renewed = enrollment
        .renew_server(device_auth::ServerRole::Relay, "l1", &ask(&new_key), "c1")
        .unwrap();
    let (name_again, names_again, key, days) = what(&renewed.certificate);
    assert_eq!((name_again, names_again), (name, names.clone()));
    assert!(
        names
            .iter()
            .any(|n| n.contains("relay-net-serves:*/acme/**")),
        "{names:?}"
    );
    assert_eq!(key, new_key.public_key_raw());
    assert_eq!(days, 30);
    // Signed by the working issuer, and what the relay checks reads it.
    let (_, parsed) = x509_parser::parse_x509_certificate(&renewed.certificate).unwrap();
    let (_, working) = x509_parser::parse_x509_certificate(enrollment.issuer().der()).unwrap();
    assert!(parsed.verify_signature(Some(working.public_key())).is_ok());
    assert_eq!(
        device_auth::scope(&renewed.certificate).unwrap().serves,
        vec!["*/acme/**".to_string()]
    );

    // The key it has: refused, as is another relay's name, one never
    // issued here, a name that is no relay's, and a renewal within the
    // minute.
    let same = enrollment.renew_server(device_auth::ServerRole::Relay, "l1", &ask(&new_key), "c2");
    assert!(same.unwrap_err().contains("new key"));
    let other_name = device_auth::server_name(device_auth::ServerRole::Relay, "l2");
    let other = enrollment.renew_server(
        device_auth::ServerRole::Relay,
        "l1",
        &seal(&request(&other_name, &KeyPair::generate().unwrap())),
        "c1",
    );
    assert_eq!(other.unwrap_err(), "name");
    let unknown = enrollment.renew_server(
        device_auth::ServerRole::Relay,
        "l9",
        &ask(&KeyPair::generate().unwrap()),
        "c1",
    );
    assert!(unknown.unwrap_err().contains("no relay"));
    let bad = enrollment.renew_server(
        device_auth::ServerRole::Relay,
        "../l1",
        &ask(&KeyPair::generate().unwrap()),
        "c1",
    );
    assert!(bad.unwrap_err().contains("no server name"));
    let soon = enrollment.renew_server(
        device_auth::ServerRole::Relay,
        "l1",
        &ask(&KeyPair::generate().unwrap()),
        "c1",
    );
    assert!(soon.unwrap_err().contains("a moment ago"));

    // A core relay, and a relay that carries relays below: short lived.
    let (core, _) = enrollment
        .issue_server(device_auth::ServerRole::CoreRelay, "c1", &[], &[], &[])
        .unwrap();
    assert_eq!(what(&core).3, 7);
    let (concentrator, _) = enrollment
        .issue_server(
            device_auth::ServerRole::Relay,
            "k1",
            &[],
            &["*/acme/**".to_string()],
            &["l*".to_string()],
        )
        .unwrap();
    assert_eq!(what(&concentrator).3, 7);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The clock as the envelope carries it.
fn now() -> u64 {
    moqt_location::envelope::now()
}

/// A renewal envelope: `certificate` and its `key` (PKCS#8) prove
/// `request`, made at `time`.
fn sealed(time: u64, certificate: &[u8], key: &[u8], request: &[u8]) -> Vec<u8> {
    use moqt_location::envelope;
    envelope::build(time, certificate, request, |message| {
        envelope::sign_pkcs8(key, message)
    })
    .unwrap()
}

/// An issuer with no relay, its directory, and its factory CA.
fn offline(test: &str) -> (Enrollment, Authority, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("issuer-renew-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let factory = Authority::new("test factory CA", 30).unwrap();
    let issuer = Authority::new("test issuer", 20).unwrap();
    let rules = Rules {
        birth_name: "xx/acme/{serial}".to_string(),
        ..Rules::default()
    };
    let enrollment = Enrollment::new(issuer, factory.der().to_vec(), rules, dir.clone());
    (enrollment, factory, dir)
}

/// A device's working certificate from its birth enrollment, and its key.
fn working(enrollment: &Enrollment, factory: &Authority, serial: &str) -> (Vec<u8>, KeyPair) {
    let (birth, _) = factory.birth_certificate(serial, None, 20).unwrap();
    let key = KeyPair::generate().unwrap();
    let name = format!("xx/acme/{serial}");
    let issued = enrollment
        .birth(&birth, &request(&name, &key), "192.0.2.1")
        .unwrap();
    (issued.certificate, key)
}

/// A renewal is taken only with the current certificate and
/// a signature with its key over the request. Whoever carries it, such as
/// a relay below that may publish in the device's namespace, cannot make
/// one for a key of its own.
#[test]
fn a_renewal_proves_the_current_key_itself() {
    let (enrollment, factory, dir) = offline("proof");
    let name = "xx/acme/0000000000a1";
    let (certificate, key) = working(&enrollment, &factory, "0000000000a1");
    let (other, other_key) = working(&enrollment, &factory, "0000000000b2");
    let now = moqt_location::envelope::now();
    let new_key = KeyPair::generate().unwrap();
    let asks = request(name, &new_key);
    let renew = |envelope: &[u8]| enrollment.renew(name, envelope, "c1").unwrap_err();

    // The old format, a bare request, as a relay could send for a key of
    // its own.
    assert_eq!(renew(&asks), "format");
    // The device's certificate, signed with a key that is not its own.
    let relay_key = KeyPair::generate().unwrap();
    let forged = sealed(now, &certificate, &relay_key.serialize_der(), &asks);
    assert_eq!(renew(&forged), "signature");
    // Another device's certificate and key, in this device's namespace.
    let elsewhere = sealed(now, &other, &other_key.serialize_der(), &asks);
    assert_eq!(renew(&elsewhere), "name");
    // Its own certificate, asking for another device's name.
    let for_other = request("xx/acme/0000000000b2", &new_key);
    let other_name = sealed(now, &certificate, &key.serialize_der(), &for_other);
    assert_eq!(renew(&other_name), "name");
    // A clock more than 10 minutes off, either way.
    for time in [now - 11 * 60, now + 11 * 60] {
        let late = sealed(time, &certificate, &key.serialize_der(), &asks);
        assert_eq!(renew(&late), "time");
    }
    // A certificate of the same name from an issuer that is not ours.
    let (rogue, _rogue_factory, rogue_dir) = offline("proof-rogue");
    let (foreign, foreign_key) = working(&rogue, &factory, "0000000000a1");
    let foreign = sealed(now, &foreign, &foreign_key.serialize_der(), &asks);
    assert_eq!(renew(&foreign), "certificate");
    // The current key again.
    let again = request(name, &key);
    let same = sealed(now, &certificate, &key.serialize_der(), &again);
    assert_eq!(renew(&same), "same key");

    // Proven: renewed, for the new key, within the 10 minutes.
    let proven = sealed(now - 9 * 60, &certificate, &key.serialize_der(), &asks);
    let renewed = enrollment.renew(name, &proven, "c1").unwrap();
    let (renewed_name, renewed_key) = common_name_and_key(&renewed.certificate);
    assert_eq!(renewed_name, name);
    assert_eq!(renewed_key, new_key.public_key_raw());
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&rogue_dir);
}

/// A server proves its current key the same way, under
/// `.relay/<role>/<name>`.
#[test]
fn a_server_renewal_proves_the_current_key_itself() {
    let (enrollment, factory, dir) = offline("proof-server");
    let relay_name = device_auth::server_name(device_auth::ServerRole::Relay, "l1");
    let (first, first_key) = enrollment
        .issue_server(device_auth::ServerRole::Relay, "l1", &[], &[], &[])
        .unwrap();
    let (device, device_key) = working(&enrollment, &factory, "0000000000a1");
    let now = moqt_location::envelope::now();
    let new_key = KeyPair::generate().unwrap();
    let asks = request(&relay_name, &new_key);
    let renew = |envelope: &[u8]| {
        enrollment.renew_server(device_auth::ServerRole::Relay, "l1", envelope, "c1")
    };

    assert_eq!(renew(&asks).unwrap_err(), "format");
    let other_key = KeyPair::generate().unwrap();
    let forged = sealed(now, &first, &other_key.serialize_der(), &asks);
    assert_eq!(renew(&forged).unwrap_err(), "signature");
    let a_device = sealed(now, &device, &device_key.serialize_der(), &asks);
    assert_eq!(renew(&a_device).unwrap_err(), "name");

    let proven = sealed(now, &first, &first_key, &asks);
    let renewed = renew(&proven).unwrap();
    let (name, key) = common_name_and_key(&renewed.certificate);
    assert_eq!(name, relay_name);
    assert_eq!(key, new_key.public_key_raw());
    let _ = std::fs::remove_dir_all(&dir);
}

/// The issuer service watching at the core relay `c1`, expected at
/// `address`: that relay's configuration.
fn watched_at(test: &str, address: SocketAddr) -> quinn::ServerConfig {
    let (enrollment, _, _) = offline(test);
    let (certificate, key) = enrollment
        .issuer()
        .server_certificate(device_auth::ServerRole::CoreRelay, "c1", &[], 7)
        .unwrap();
    let issuer = CertificateDer::from(enrollment.issuer().der().to_vec());
    let limits = transport(64, 64, Duration::from_secs(10), None).unwrap();
    spawn_local(watch_relay(
        Arc::new(enrollment),
        "e1".into(),
        "c1".into(),
        address,
        vec![Namespace::new(["xx"])],
    ));
    device_server_config(vec![certificate], key, limits, issuer).unwrap()
}

/// An address on loopback where nobody is.
fn free_address() -> SocketAddr {
    let socket = std::net::UdpSocket::bind(loopback()).unwrap();
    socket.local_addr().unwrap()
}

/// The next session at `endpoint`, as a relay takes it that says it runs
/// `cores`, and the core it asks for.
async fn next_watch(endpoint: &Endpoint, cores: u64) -> (u8, Session) {
    loop {
        let incoming = endpoint.accept().await.unwrap();
        let core = incoming.orig_dst_cid()[0];
        let options = vec![
            implementation_option(),
            KeyValue::Int(moqt_location::CORES_OPTION, cores),
        ];
        let Ok(connection) = incoming.await else {
            continue;
        };
        if let Ok(session) = Session::start(connection, Role::Server, options).await {
            return (core, session);
        }
    }
}

/// Waits until the relay, which says it runs `cores`, is watched once on
/// each of them and nowhere else.
async fn watched_on_each(endpoint: &Endpoint, cores: u8) -> Vec<(u8, Session)> {
    let mut held: Vec<(u8, Session)> = Vec::new();
    within(async {
        loop {
            let next = next_watch(endpoint, u64::from(cores));
            if let Ok(watch) = tokio::time::timeout(Duration::from_millis(500), next).await {
                held.push(watch);
                continue;
            }
            // No other came for a while.
            held.retain(|(_, session)| session.connection().close_reason().is_none());
            held.sort_by_key(|(core, _)| *core);
            if held.iter().map(|(core, _)| *core).eq(0..cores) {
                return;
            }
        }
    })
    .await;
    held
}

/// The relay starts again on `after` cores where it ran on `before`.
async fn back_on_other_cores(test: &str, before: u8, after: u8) {
    run(async {
        let address = free_address();
        let endpoint = Endpoint::server(watched_at(test, address), address).unwrap();
        for cores in [before, after] {
            for (_, session) in watched_on_each(&endpoint, cores).await {
                session.close(moqt::session_error::NO_ERROR, "starting again");
            }
        }
    })
    .await;
}

#[tokio::test]
async fn a_relay_back_with_more_cores_is_watched_on_each() {
    back_on_other_cores("more-cores", 2, 4).await;
}

#[tokio::test]
async fn a_relay_back_with_fewer_cores_is_watched_once_on_each() {
    back_on_other_cores("fewer-cores", 4, 2).await;
}

#[tokio::test]
async fn a_relay_that_was_away_is_watched_soon_after_it_is_back() {
    run(async {
        let address = free_address();
        let config = watched_at("away", address);
        tokio::time::sleep(Duration::from_millis(3500)).await;
        let endpoint = Endpoint::server(config, address).unwrap();
        let back = std::time::Instant::now();
        let _watch = within(next_watch(&endpoint, 1)).await;
        assert!(
            back.elapsed() < Duration::from_secs(3),
            "{:?}",
            back.elapsed()
        );
    })
    .await;
}

#[tokio::test]
async fn a_relay_that_closes_each_watch_at_once_is_asked_ever_more_rarely() {
    run(async {
        let address = free_address();
        let endpoint = Endpoint::server(watched_at("closes", address), address).unwrap();
        let mut watches = 0;
        let _ = tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                let (_, session) = next_watch(&endpoint, 1).await;
                session.close(moqt::session_error::NO_ERROR, "not now");
                watches += 1;
            }
        })
        .await;
        // At once, after 1 s and after 2 s more; the next 4 s later.
        assert!((2..=3).contains(&watches), "{watches}");
    })
    .await;
}
