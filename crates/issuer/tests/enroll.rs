//! The init method, over real QUIC on loopback: what must be given, and what must be refused.

use issuer::{Authority, Enrollment, Rules};
use moqt_quic::KeyExchange;
use quinn::rustls;
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rcgen::{CertificateParams, DnType, KeyPair};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const NAME: &str = "xx/acme/{serial}";
const A: &str = "0000000000a1";
const B: &str = "0000000000b2";

struct Fixture {
    factory: Authority,
    issuer_der: Vec<u8>,
    address: SocketAddr,
    enrollment: Arc<Enrollment>,
    _dir: TempDir,
}

/// A directory removed when the test ends.
struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(test: &str) -> TempDir {
    let dir = std::env::temp_dir().join(format!("issuer-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    TempDir(dir)
}

fn start(test: &str) -> Fixture {
    let rules = Rules {
        birth_name: NAME.to_string(),
        ..Rules::default()
    };
    start_with(test, rules)
}

fn start_with(test: &str, rules: Rules) -> Fixture {
    let dir = temp_dir(test);
    let factory = Authority::new("test factory CA", 30).unwrap();
    let issuer = Authority::load_or_make(&dir.0, "issuer", "test issuer", 20).unwrap();
    let issuer_der = issuer.der().to_vec();
    let enrollment = Arc::new(Enrollment::new(
        issuer,
        factory.der().to_vec(),
        rules,
        dir.0.clone(),
    ));
    let config = enrollment
        .server_config("test", &["localhost".to_string()])
        .unwrap();
    let endpoint = quinn::Endpoint::server(config, ([127, 0, 0, 1], 0).into()).unwrap();
    let address = endpoint.local_addr().unwrap();
    tokio::spawn(issuer::keep_door(
        endpoint.clone(),
        enrollment.clone(),
        "test".to_string(),
        vec!["localhost".to_string()],
    ));
    tokio::spawn(issuer::serve(endpoint, enrollment.clone()));
    Fixture {
        factory,
        issuer_der,
        address,
        enrollment,
        _dir: dir,
    }
}

fn request(name: &str, key: &KeyPair) -> Vec<u8> {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, name);
    params.serialize_request(key).unwrap().der().to_vec()
}

fn key_pair(pkcs8: &[u8]) -> KeyPair {
    KeyPair::try_from(&PrivatePkcs8KeyDer::from(pkcs8.to_vec())).unwrap()
}

/// One enrollment over QUIC, offering P-256 alone as a device does
/// today: the certificate, or why not.
async fn enroll(
    fixture: &Fixture,
    shown: &[u8],
    shown_key: &[u8],
    request: Vec<u8>,
) -> Result<Vec<u8>, String> {
    enroll_offering(fixture, shown, shown_key, request, KeyExchange::P256).await
}

/// [`enroll`] offering `offered`.
async fn enroll_offering(
    fixture: &Fixture,
    shown: &[u8],
    shown_key: &[u8],
    request: Vec<u8>,
    offered: KeyExchange,
) -> Result<Vec<u8>, String> {
    let provider = moqt_quic::provider(offered);
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(fixture.issuer_der.clone()))
        .unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![CertificateDer::from(shown.to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(shown_key.to_vec())),
        )
        .unwrap();
    tls.alpn_protocols = vec![issuer::alpn()];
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
            .map_err(|error| format!("handshake: {error}"))?;
        send.write_all(&request)
            .await
            .map_err(|error| format!("handshake: {error}"))?;
        send.finish().map_err(|error| error.to_string())?;
        let answer = recv
            .read_to_end(8192)
            .await
            .map_err(|error| format!("handshake: {error}"))?;
        connection.close(0u32.into(), b"");
        match answer.split_first() {
            Some((0, certificate)) => Ok(certificate.to_vec()),
            Some((_, why)) => Err(String::from_utf8_lossy(why).to_string()),
            None => Err("empty answer".to_string()),
        }
    };
    tokio::time::timeout(Duration::from_secs(10), attempt)
        .await
        .map_err(|_| "no answer".to_string())?
}

fn common_name(der: &[u8]) -> String {
    let (_, certificate) = x509_parser::parse_x509_certificate(der).unwrap();
    let name = certificate
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attribute| attribute.as_str().ok())
        .unwrap_or("")
        .to_string();
    name
}

#[tokio::test]
async fn a_birth_certificate_gets_the_name_of_its_serial_and_no_other() {
    let fixture = start("birth");
    let (birth, birth_key) = fixture.factory.birth_certificate(A, None, 20).unwrap();
    let new_key = KeyPair::generate().unwrap();
    let given = enroll(
        &fixture,
        &birth,
        &birth_key,
        request("xx/acme/0000000000a1", &new_key),
    )
    .await
    .unwrap();
    assert_eq!(common_name(&given), "xx/acme/0000000000a1");
    // Signed by the working issuer.
    let (_, certificate) = x509_parser::parse_x509_certificate(&given).unwrap();
    let (_, issuer) = x509_parser::parse_x509_certificate(&fixture.issuer_der).unwrap();
    assert!(certificate
        .verify_signature(Some(issuer.public_key()))
        .is_ok());

    let other = enroll(
        &fixture,
        &birth,
        &birth_key,
        request("xx/acme/0000000000b2", &KeyPair::generate().unwrap()),
    )
    .await;
    assert!(other.unwrap_err().contains("may only have"));
    let elsewhere = enroll(
        &fixture,
        &birth,
        &birth_key,
        request("xx/acme/desk", &KeyPair::generate().unwrap()),
    )
    .await;
    assert!(elsewhere.unwrap_err().contains("may only have"));
    let same_key = enroll(
        &fixture,
        &birth,
        &birth_key,
        request("xx/acme/0000000000a1", &key_pair(&birth_key)),
    )
    .await;
    assert!(same_key.unwrap_err().contains("new key"));
}

#[tokio::test]
async fn a_device_gets_the_key_exchange_it_offers_and_each_is_counted() {
    let fixture = start("key-exchange");
    let handshakes = &fixture.enrollment.handshakes;
    let counted = || {
        (
            handshakes.hybrid.load(Ordering::Relaxed),
            handshakes.p256.load(Ordering::Relaxed),
        )
    };
    let (birth, birth_key) = fixture.factory.birth_certificate(A, None, 20).unwrap();
    let name = "xx/acme/0000000000a1";
    let new_key = || KeyPair::generate().unwrap();
    enroll(&fixture, &birth, &birth_key, request(name, &new_key()))
        .await
        .unwrap();
    assert_eq!(counted(), (0, 1));
    let (birth, birth_key) = fixture.factory.birth_certificate(B, None, 20).unwrap();
    let name = "xx/acme/0000000000b2";
    let offered = KeyExchange::HybridOrP256;
    enroll_offering(
        &fixture,
        &birth,
        &birth_key,
        request(name, &new_key()),
        offered,
    )
    .await
    .unwrap();
    assert_eq!(counted(), (1, 1));
}

#[tokio::test]
async fn a_door_that_takes_only_the_hybrid_refuses_a_device_on_p256() {
    let rules = Rules {
        birth_name: NAME.to_string(),
        door_key_exchange: KeyExchange::Hybrid,
        ..Rules::default()
    };
    let fixture = start_with("hybrid-only", rules);
    let (birth, birth_key) = fixture.factory.birth_certificate(A, None, 20).unwrap();
    let asks = || request("xx/acme/0000000000a1", &KeyPair::generate().unwrap());
    let refused = enroll(&fixture, &birth, &birth_key, asks())
        .await
        .unwrap_err();
    assert!(refused.starts_with("handshake"), "{refused}");
    let offered = KeyExchange::HybridOrP256;
    enroll_offering(&fixture, &birth, &birth_key, asks(), offered)
        .await
        .unwrap();
    let handshakes = &fixture.enrollment.handshakes;
    assert_eq!(handshakes.hybrid.load(Ordering::Relaxed), 1);
    assert_eq!(handshakes.p256.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn only_birth_certificates_from_our_factory_come_in() {
    let fixture = start("strangers");
    // A foreign factory CA: refused in the handshake.
    let foreign = Authority::new("another factory CA", 30).unwrap();
    let (birth, birth_key) = foreign.birth_certificate(A, None, 20).unwrap();
    let refused = enroll(
        &fixture,
        &birth,
        &birth_key,
        request("xx/acme/0000000000a1", &KeyPair::generate().unwrap()),
    )
    .await;
    assert!(refused.unwrap_err().contains("handshake"));

    // A certificate from an issuer the door does not know: refused in the
    // handshake. One from the working issuer is `codes.rs`'s.
    let working = Authority::new("test issuer", 20).unwrap();
    let (certificate, key) = working
        .server_certificate(
            device_auth::ServerRole::Relay,
            "l1",
            &["localhost".to_string()],
            7,
        )
        .unwrap();
    let key = match key {
        PrivateKeyDer::Pkcs8(key) => key.secret_pkcs8_der().to_vec(),
        _ => unreachable!("made as PKCS#8"),
    };
    let refused = enroll(
        &fixture,
        &certificate,
        &key,
        request("xx/acme/0000000000a1", &KeyPair::generate().unwrap()),
    )
    .await;
    assert!(refused.unwrap_err().contains("handshake"));
}

#[test]
fn a_birth_certificate_must_name_a_serial() {
    let dir = temp_dir("serial");
    // A factory CA made here, as ours would never sign such a name: a
    // birth certificate whose common name is a name, not a serial.
    let factory_key = KeyPair::generate().unwrap();
    let mut factory = CertificateParams::new(Vec::<String>::new()).unwrap();
    factory.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    factory
        .distinguished_name
        .push(DnType::CommonName, "test factory CA");
    let factory = factory.self_signed(&factory_key).unwrap();
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(DnType::CommonName, "xx/acme/0000000000a1");
    let birth = params.signed_by(&key, &factory, &factory_key).unwrap();

    let rules = Rules {
        birth_name: NAME.to_string(),
        ..Rules::default()
    };
    let issuer = Authority::new("test issuer", 20).unwrap();
    let enrollment = Enrollment::new(issuer, factory.der().to_vec(), rules, dir.0.clone());
    let refused = enrollment.birth(
        birth.der(),
        &request("xx/acme/0000000000a1", &KeyPair::generate().unwrap()),
        "192.0.2.1",
    );
    assert!(refused.unwrap_err().contains("bad serial"));
    // Nor does the factory tool make one.
    let ours = Authority::new("test factory CA", 30).unwrap();
    assert!(ours.birth_certificate("xx/acme/x", None, 20).is_err());
}

#[test]
fn a_blocked_serial_and_a_clone_are_refused() {
    let dir = temp_dir("blocked");
    let factory = Authority::new("test factory CA", 30).unwrap();
    let issuer = Authority::new("test issuer", 20).unwrap();
    let rules = Rules {
        birth_name: NAME.to_string(),
        ..Rules::default()
    };
    let enrollment = Enrollment::new(issuer, factory.der().to_vec(), rules, dir.0.clone());
    std::fs::write(dir.0.join("blocked.txt"), format!("# stolen\n{B}\n")).unwrap();

    let (birth, _) = factory.birth_certificate(B, None, 20).unwrap();
    let refused = enrollment.birth(
        &birth,
        &request("xx/acme/0000000000b2", &KeyPair::generate().unwrap()),
        "192.0.2.1",
    );
    assert!(refused.unwrap_err().contains("blocked"));

    let (birth, _) = factory.birth_certificate(A, None, 20).unwrap();
    let ask = || request("xx/acme/0000000000a1", &KeyPair::generate().unwrap());
    assert!(enrollment.birth(&birth, &ask(), "192.0.2.1").is_ok());
    // Again from the same place is fine; from another, a clone.
    assert!(enrollment.birth(&birth, &ask(), "192.0.2.1").is_ok());
    let clone = enrollment.birth(&birth, &ask(), "198.51.100.7");
    assert!(clone.unwrap_err().contains("another place"));
    let log = std::fs::read_to_string(dir.0.join("enrolled.log")).unwrap();
    assert_eq!(log.lines().count(), 2);
}

/// A device never gets a name that reads as a server's, whatever
/// the birth pattern says.
#[test]
fn a_device_gets_no_name_that_reads_as_a_servers() {
    let dir = temp_dir("server-name");
    let factory = Authority::new("test factory CA", 30).unwrap();
    for pattern in ["{serial}.relay.relay-net", "{serial}.relay-net"] {
        let rules = Rules {
            birth_name: pattern.to_string(),
            ..Rules::default()
        };
        let issuer = Authority::new("test issuer", 20).unwrap();
        let enrollment = Enrollment::new(issuer, factory.der().to_vec(), rules, dir.0.clone());
        let (birth, _) = factory.birth_certificate(A, None, 20).unwrap();
        let name = pattern.replace("{serial}", A);
        let asked = request(&name, &KeyPair::generate().unwrap());
        let refused = enrollment.birth(&birth, &asked, "192.0.2.1");
        assert!(
            refused.as_ref().is_err_and(|why| why.contains("server")),
            "{pattern}: {:?}",
            refused.map(|issued| issued.name)
        );
    }
}

/// The certificate the door shows now, and when it ends (Unix seconds).
async fn door_certificate(fixture: &Fixture) -> (Vec<u8>, i64) {
    let provider = moqt_quic::provider(KeyExchange::HybridOrP256);
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(fixture.issuer_der.clone()))
        .unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![issuer::alpn()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls)).unwrap();
    let mut endpoint = quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let connecting = endpoint.connect(fixture.address, "localhost").unwrap();
    let connection = tokio::time::timeout(Duration::from_secs(10), connecting)
        .await
        .unwrap()
        .unwrap();
    let shown = connection
        .peer_identity()
        .unwrap()
        .downcast::<Vec<CertificateDer<'static>>>()
        .unwrap();
    connection.close(0u32.into(), b"");
    let certificate = shown[0].to_vec();
    let (_, not_after) = device_auth::validity(&certificate).unwrap();
    (certificate, not_after)
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// The door's own certificate lives 30 days, as other servers',
/// and the door makes itself a new one while it runs.
#[tokio::test]
async fn the_doors_certificate_is_short_lived_and_made_anew() {
    let fixture = start("door");
    let (_, not_after) = door_certificate(&fixture).await;
    let days = (not_after - now()) / 86_400;
    assert!((29..=30).contains(&days), "the door's lives {days} days");

    // A door whose certificate lives seconds: a new one after half.
    let short = start_with(
        "door-short",
        Rules {
            birth_name: NAME.to_string(),
            door_lifetime: Duration::from_secs(4),
            ..Rules::default()
        },
    );
    let (first, first_end) = door_certificate(&short).await;
    tokio::time::sleep(Duration::from_millis(2_600)).await;
    let (second, second_end) = door_certificate(&short).await;
    assert_ne!(second, first, "the same certificate still");
    assert!(second_end > first_end);
    // And past the first one's end it still answers.
    tokio::time::sleep(Duration::from_millis(2_600)).await;
    let (_, third_end) = door_certificate(&short).await;
    assert!(third_end > now());
}
