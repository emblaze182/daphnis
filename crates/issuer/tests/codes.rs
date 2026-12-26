//! Enrollment codes, over real QUIC on loopback: the provisioner
//! asks for a new server's code, the server enrolls once with it, showing
//! no certificate, and gets what its inventory entry says for the key it
//! made itself.

use device_auth::ServerRole;
use issuer::{Authority, Enrollment, Rules};
use moqt_location::enroll;
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use quinn::rustls::RootCertStore;
use rcgen::{CertificateParams, DnType, KeyPair};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const INVENTORY: &str = "\
# the relays of site 7
relay l1 host l1.example.net serves */acme/** hears fw/**   # a local relay
core-relay c1 host c1.example.net
call-server cs1 host cs1.example.net
";

struct Door {
    enrollment: Arc<Enrollment>,
    address: SocketAddr,
    roots: RootCertStore,
    provisioner: (CertificateDer<'static>, PrivateKeyDer<'static>),
    dir: PathBuf,
}

impl Drop for Door {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn open(test: &str, rules: Rules) -> Door {
    let dir = std::env::temp_dir().join(format!("issuer-codes-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("inventory.txt"), INVENTORY).unwrap();
    let factory = Authority::new("test factory CA", 30).unwrap();
    let issuer = Authority::new("test issuer", 20).unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(issuer.der().to_vec()))
        .unwrap();
    let provisioner = issuer
        .server_certificate(ServerRole::Provisioner, "automation", &[], 7)
        .unwrap();
    let enrollment = Arc::new(Enrollment::new(
        issuer,
        factory.der().to_vec(),
        rules,
        dir.clone(),
    ));
    let config = enrollment
        .server_config("e1", &["localhost".to_string()])
        .unwrap();
    let endpoint = quinn::Endpoint::server(config, ([127, 0, 0, 1], 0).into()).unwrap();
    let address = endpoint.local_addr().unwrap();
    tokio::spawn(issuer::serve(endpoint, enrollment.clone()));
    Door {
        enrollment,
        address,
        roots,
        provisioner,
        dir,
    }
}

impl Door {
    async fn code(&self, role: ServerRole, name: &str) -> Result<String, String> {
        let provisioner = (self.provisioner.0.clone(), self.provisioner.1.clone_key());
        enroll::code_for(
            self.address,
            "localhost",
            self.roots.clone(),
            provisioner,
            role,
            name,
        )
        .await
    }

    async fn enroll(&self, code: &str, name: &str, key: &KeyPair) -> Result<Vec<u8>, String> {
        enroll::with_code(
            self.address,
            "localhost",
            self.roots.clone(),
            code,
            &request(name, key),
        )
        .await
    }
}

fn request(name: &str, key: &KeyPair) -> Vec<u8> {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, name);
    params.serialize_request(key).unwrap().der().to_vec()
}

fn l1() -> String {
    device_auth::server_name(ServerRole::Relay, "l1")
}

#[tokio::test]
async fn a_new_server_enrolls_once_with_a_code_from_the_provisioner() {
    let door = open("once", Rules::default());
    let code = door.code(ServerRole::Relay, "l1").await.unwrap();
    let key = KeyPair::generate().unwrap();
    let certificate = door.enroll(&code, &l1(), &key).await.unwrap();
    // What the inventory says, for the key the server made.
    assert_eq!(
        device_auth::identity(&certificate),
        Some(device_auth::Identity::Server {
            role: ServerRole::Relay,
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
    let (_, parsed) = x509_parser::parse_x509_certificate(&certificate).unwrap();
    assert_eq!(
        parsed.public_key().subject_public_key.data.to_vec(),
        key.public_key_raw()
    );
    let (born, ends) = device_auth::validity(&certificate).unwrap();
    assert_eq!((ends - born + 3600) / 86400, 30, "a local relay's 30 days");
    // Once only.
    let again = door
        .enroll(&code, &l1(), &KeyPair::generate().unwrap())
        .await;
    assert!(again.unwrap_err().contains("used already"));
    // Recorded: it renews itself from here on, proving the key it has.
    use moqt_location::envelope;
    let asks = request(&l1(), &KeyPair::generate().unwrap());
    let sealed = envelope::build(envelope::now(), &certificate, &asks, |message| {
        envelope::sign_pkcs8(&key.serialize_der(), message)
    })
    .unwrap();
    let renewed = door
        .enrollment
        .renew_server(device_auth::ServerRole::Relay, "l1", &sealed, "c1");
    assert!(renewed.is_ok(), "{renewed:?}");
    // Our own ends ask the door with the hybrid: the provisioner once,
    // the new server twice.
    let handshakes = &door.enrollment.handshakes;
    assert_eq!(handshakes.hybrid.load(Ordering::Relaxed), 3);
    assert_eq!(handshakes.p256.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn codes_are_for_servers_in_the_inventory_and_for_their_name_alone() {
    let door = open("refused", Rules::default());
    // Not in the inventory: no code.
    let unknown = door.code(ServerRole::Relay, "l9").await;
    assert!(unknown.unwrap_err().contains("not in the inventory"));
    // A code asks for its own server's name only.
    let code = door.code(ServerRole::Relay, "l1").await.unwrap();
    let c1 = device_auth::server_name(ServerRole::CoreRelay, "c1");
    let other = door.enroll(&code, &c1, &KeyPair::generate().unwrap()).await;
    assert!(other.unwrap_err().contains("may only have"));
    // Changed by a letter: not this issuer's.
    let mut forged = code.clone();
    forged.replace_range(0..5, "core-");
    let forged = forged.replacen("core-:", "core-relay:", 1);
    let tampered = door
        .enroll(&forged, &c1, &KeyPair::generate().unwrap())
        .await;
    assert!(tampered.unwrap_err().contains("not a"), "{forged}");
    let renamed = code.replacen(":l1:", ":l2:", 1);
    let refused = door
        .enroll(
            &renamed,
            &device_auth::server_name(ServerRole::Relay, "l2"),
            &KeyPair::generate().unwrap(),
        )
        .await;
    assert!(refused.unwrap_err().contains("not a code of this issuer"));
    // The code still works for its own server, as nothing used it.
    assert!(door
        .enroll(&code, &l1(), &KeyPair::generate().unwrap())
        .await
        .is_ok());
}

#[tokio::test]
async fn a_code_expires() {
    let door = open(
        "expired",
        Rules {
            code_validity: Duration::ZERO,
            ..Rules::default()
        },
    );
    let code = door.code(ServerRole::Relay, "l1").await.unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let late = door
        .enroll(&code, &l1(), &KeyPair::generate().unwrap())
        .await;
    assert!(late.unwrap_err().contains("expired"));
}

#[tokio::test]
async fn only_the_provisioner_gets_codes() {
    let door = open("provisioner", Rules::default());
    // A relay's working certificate: not for this door.
    let (relay_certificate, relay_key) = door
        .enrollment
        .issue_server(ServerRole::Relay, "l1", &[], &[], &[])
        .unwrap();
    let relay = (
        CertificateDer::from(relay_certificate),
        PrivateKeyDer::Pkcs8(relay_key.into()),
    );
    let asked = enroll::code_for(
        door.address,
        "localhost",
        door.roots.clone(),
        relay,
        ServerRole::Relay,
        "l1",
    )
    .await;
    assert!(asked.unwrap_err().contains("not for this door"));
    // Without a certificate, a code request is no enrollment.
    let bare = enroll::ask(
        door.address,
        "localhost",
        door.roots.clone(),
        None,
        b"code relay l1",
    )
    .await;
    assert!(bare.is_err());
}

#[test]
fn the_inventory_says_what_is_wrong_and_where() {
    assert_eq!(issuer::read_inventory(INVENTORY).unwrap().len(), 3);
    let bad = issuer::read_inventory("relay l1\nrelay l2 serves\n");
    assert!(bad.unwrap_err().contains("line 2"));
    let role = issuer::read_inventory("router r1\n");
    assert!(role.unwrap_err().contains("unknown role"));
}

/// The door takes only so many connections from one address a minute,
/// and so many in all a second: the rest are refused before any
/// handshake work, and a door refusing for its total limit raises an
/// alert for `issuer status`.
#[tokio::test]
async fn the_door_refuses_more_connections_than_its_limits() {
    let door = open(
        "limits",
        Rules {
            door_per_address: 3,
            ..Rules::default()
        },
    );
    for _ in 0..3 {
        door.code(ServerRole::Relay, "l1").await.unwrap();
    }
    let refused = door.code(ServerRole::Relay, "l1").await.unwrap_err();
    assert!(refused.contains("refused"), "{refused}");
    // The total limit, apart from any one address.
    let busy = open(
        "busy",
        Rules {
            door_per_second: 2,
            ..Rules::default()
        },
    );
    let mut answered = 0;
    for _ in 0..5 {
        if busy.code(ServerRole::Relay, "l1").await.is_ok() {
            answered += 1;
        }
    }
    assert!(answered < 5, "all {answered} answered");
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let report = issuer::status::report(&busy.dir, now, &Default::default()).unwrap();
    assert_eq!(report.alerts.len(), 1, "{:?}", report.alerts);
}

/// The provisioner renews its own certificate at the door: what its certificate says, for a new key it made, valid the
/// servers' lifetime; only the provisioner, only for its own name, never
/// with the same key, and not when blocked.
#[tokio::test]
async fn the_provisioner_renews_its_own_certificate_at_the_door() {
    let door = open("provisioner-renews", Rules::default());
    let shown = (door.provisioner.0.clone(), door.provisioner.1.clone_key());
    let name = device_auth::server_name(ServerRole::Provisioner, "automation");
    let key = KeyPair::generate().unwrap();
    let renewed = enroll::renew_at_door(
        door.address,
        "localhost",
        door.roots.clone(),
        (shown.0.clone(), shown.1.clone_key()),
        &request(&name, &key),
    )
    .await
    .unwrap();
    assert_eq!(
        device_auth::identity(&renewed),
        Some(device_auth::Identity::Server {
            role: ServerRole::Provisioner,
            name: "automation".to_string()
        })
    );
    let (_, parsed) = x509_parser::parse_x509_certificate(&renewed).unwrap();
    assert_eq!(
        parsed.public_key().subject_public_key.data.to_vec(),
        key.public_key_raw()
    );
    let (born, ends) = device_auth::validity(&renewed).unwrap();
    assert_eq!((ends - born + 3600) / 86400, 7, "a server's 7 days");
    // It gets codes with the new one.
    let new_key = quinn::rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let code = enroll::code_for(
        door.address,
        "localhost",
        door.roots.clone(),
        (CertificateDer::from(renewed.clone()), new_key),
        ServerRole::Relay,
        "l1",
    )
    .await;
    assert!(code.is_ok(), "{code:?}");
    // Recorded for `issuer status`.
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let report = issuer::status::report(&door.dir, now, &Default::default()).unwrap();
    assert!(report.certificates.iter().any(|c| c.name == name));
    let ask = |name: String, key: &KeyPair| {
        let (asked, roots, shown) = (
            request(&name, key),
            door.roots.clone(),
            (shown.0.clone(), shown.1.clone_key()),
        );
        let address = door.address;
        async move { enroll::renew_at_door(address, "localhost", roots, shown, &asked).await }
    };
    // Its own name only.
    let other = device_auth::server_name(ServerRole::Provisioner, "someone");
    let refused = ask(other, &KeyPair::generate().unwrap()).await.unwrap_err();
    assert!(refused.contains("may only have"), "{refused}");
    // Blocked: no more.
    issuer::status::block(&door.dir, &name, "retired").unwrap();
    let refused = ask(name.clone(), &KeyPair::generate().unwrap())
        .await
        .unwrap_err();
    assert!(refused.contains("blocked"), "{refused}");
}

/// A blocked provisioner gets no code, by its name or its full name, and
/// none is given while the block list cannot be read.
#[tokio::test]
async fn a_blocked_provisioner_gets_no_code() {
    let door = open("provisioner-blocked", Rules::default());
    let list = door.dir.join("blocked.txt");
    let full = device_auth::server_name(ServerRole::Provisioner, "automation");
    for name in ["automation", &full] {
        issuer::status::block(&door.dir, name, "key stolen").unwrap();
        let refused = door.code(ServerRole::CoreRelay, "c1").await;
        assert_eq!(refused, Err(format!("{full} is blocked")), "by {name}");
        std::fs::remove_file(&list).unwrap();
    }
    std::fs::write(&list, b"\xff\n").unwrap();
    let refused = door.code(ServerRole::CoreRelay, "c1").await;
    assert_eq!(refused, Err("the block list cannot be read".to_string()));
    // Another's name on the list is none of its business.
    std::fs::write(&list, "c1  # lost\n").unwrap();
    assert!(door.code(ServerRole::CoreRelay, "c1").await.is_ok());
}

/// One request at the door on a connection of `config`, which keeps the
/// tickets of the connections before.
async fn ask_with(
    config: &quinn::ClientConfig,
    door: SocketAddr,
    request: &[u8],
) -> Result<Vec<u8>, String> {
    let endpoint = quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap();
    let asking = async {
        let connection = endpoint
            .connect_with(config.clone(), door, "localhost")
            .unwrap()
            .await
            .map_err(|error| format!("handshake: {error}"))?;
        let failed = |error: String| format!("handshake: {error}");
        let (mut send, mut recv) = connection
            .open_bi()
            .await
            .map_err(|error| failed(error.to_string()))?;
        send.write_all(request)
            .await
            .map_err(|error| failed(error.to_string()))?;
        send.finish().unwrap();
        let answer = recv
            .read_to_end(16 * 1024)
            .await
            .map_err(|error| failed(error.to_string()))?;
        connection.close(0u32.into(), b"");
        match answer.split_first() {
            Some((0, answer)) => Ok(answer.to_vec()),
            Some((_, why)) => Err(String::from_utf8_lossy(why).to_string()),
            None => Err("empty answer".to_string()),
        }
    };
    tokio::time::timeout(Duration::from_secs(10), asking)
        .await
        .unwrap()
}

/// A connection resumed with a ticket skips TLS's check of the
/// certificate: once it has ended, the provisioner gets nothing with it
/// all the same.
#[tokio::test]
async fn an_expired_provisioner_gets_nothing_on_a_resumed_connection() {
    let door = open(
        "provisioner-expired",
        Rules {
            server_lifetime: Duration::from_secs(4),
            ..Rules::default()
        },
    );
    let name = device_auth::server_name(ServerRole::Provisioner, "automation");
    let key = KeyPair::generate().unwrap();
    let short = enroll::renew_at_door(
        door.address,
        "localhost",
        door.roots.clone(),
        (door.provisioner.0.clone(), door.provisioner.1.clone_key()),
        &request(&name, &key),
    )
    .await
    .unwrap();
    let (_, ends) = device_auth::validity(&short).unwrap();
    let config = || {
        let provider = moqt_quic::provider(moqt_quic::KeyExchange::HybridOrP256);
        let mut tls = quinn::rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&quinn::rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(door.roots.clone())
            .with_client_auth_cert(
                vec![CertificateDer::from(short.clone())],
                PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
        tls.alpn_protocols = vec![issuer::alpn()];
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls)).unwrap();
        quinn::ClientConfig::new(Arc::new(crypto))
    };
    let with_ticket = config();
    let code = ask_with(&with_ticket, door.address, b"code core-relay c1").await;
    assert!(code.is_ok(), "valid: {code:?}");

    while time::OffsetDateTime::now_utc().unix_timestamp() <= ends {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // With no ticket, TLS refuses it.
    let fresh = ask_with(&config(), door.address, b"code core-relay c1").await;
    assert!(fresh.unwrap_err().starts_with("handshake: "));
    // With one, the door does.
    let code = ask_with(&with_ticket, door.address, b"code core-relay c1").await;
    let why = code.unwrap_err();
    assert!(!why.starts_with("handshake: "), "not resumed: {why}");
    let mut renew = b"renew\n".to_vec();
    renew.extend(request(&name, &KeyPair::generate().unwrap()));
    let renewed = ask_with(&with_ticket, door.address, &renew).await;
    let why = renewed.unwrap_err();
    assert!(!why.starts_with("handshake: "), "not resumed: {why}");
}

/// Codes for every server role that renews itself: a call server
/// enrolls as a relay does, for the servers' lifetime.
#[tokio::test]
async fn a_call_server_enrolls_with_a_code() {
    let door = open("call-server", Rules::default());
    let code = door.code(ServerRole::CallServer, "cs1").await.unwrap();
    let name = device_auth::server_name(ServerRole::CallServer, "cs1");
    let certificate = door
        .enroll(&code, &name, &KeyPair::generate().unwrap())
        .await
        .unwrap();
    assert_eq!(
        device_auth::identity(&certificate),
        Some(device_auth::Identity::Server {
            role: ServerRole::CallServer,
            name: "cs1".to_string()
        })
    );
    let (born, ends) = device_auth::validity(&certificate).unwrap();
    assert_eq!((ends - born + 3600) / 86400, 7);
    // Not for roles that do not renew this way.
    assert!(door.code(ServerRole::Provisioner, "cs1").await.is_err());
}

/// The DNS names a certificate carries, in their order.
fn dns_names(certificate: &[u8]) -> Vec<String> {
    let (_, parsed) = x509_parser::parse_x509_certificate(certificate).unwrap();
    let Ok(Some(names)) = parsed.subject_alternative_name() else {
        return Vec::new();
    };
    let names = names.value.general_names.iter();
    names
        .filter_map(|name| match name {
            x509_parser::extensions::GeneralName::DNSName(name) => Some(name.to_string()),
            _ => None,
        })
        .collect()
}

/// `name`'s renewal, proven with the certificate and key it has.
fn sealed(name: &str, certificate: &[u8], key: &[u8]) -> Vec<u8> {
    use moqt_location::envelope;
    let asks = request(name, &KeyPair::generate().unwrap());
    envelope::build(envelope::now(), certificate, &asks, |message| {
        envelope::sign_pkcs8(key, message)
    })
    .unwrap()
}

/// Servers are reached by their full name, so every server's certificate
/// carries it, whatever hosts were given: the door's own, checked here by a
/// real handshake, a new server's and a renewed one's.
#[tokio::test]
async fn a_servers_certificate_carries_its_full_name() {
    let door = open("full-name", Rules::default());
    let config = door.enrollment.server_config("e2", &[]).unwrap();
    let endpoint = quinn::Endpoint::server(config, ([127, 0, 0, 1], 0).into()).unwrap();
    let address = endpoint.local_addr().unwrap();
    tokio::spawn(issuer::serve(endpoint, door.enrollment.clone()));
    let provisioner = (door.provisioner.0.clone(), door.provisioner.1.clone_key());
    let code = enroll::code_for(
        address,
        &device_auth::server_name(ServerRole::Enroll, "e2"),
        door.roots.clone(),
        provisioner,
        ServerRole::Relay,
        "l1",
    )
    .await
    .unwrap();

    let key = KeyPair::generate().unwrap();
    let certificate = door.enroll(&code, &l1(), &key).await.unwrap();
    let both = [l1(), "l1.example.net".to_string()];
    assert_eq!(dns_names(&certificate), both);
    let renewal = sealed(&l1(), &certificate, &key.serialize_der());
    let renewed = door
        .enrollment
        .renew_server(ServerRole::Relay, "l1", &renewal, "c1")
        .unwrap();
    assert_eq!(dns_names(&renewed.certificate), both);

    // Given as a host too, it is there once.
    let full = device_auth::server_name(ServerRole::Relay, "l8");
    let (certificate, _) = door
        .enrollment
        .issue_server(
            ServerRole::Relay,
            "l8",
            std::slice::from_ref(&full),
            &[],
            &[],
        )
        .unwrap();
    assert_eq!(dns_names(&certificate), [full]);

    // A host that is no DNS name is refused by its name, the others not
    // blamed.
    let hosts = ["l7.example.net".to_string(), "l7.bücher.net".to_string()];
    let refused = door
        .enrollment
        .issue_server(ServerRole::Relay, "l7", &hosts, &[], &[])
        .unwrap_err();
    assert!(refused.contains("'l7.bücher.net'"), "{refused}");
    assert!(!refused.contains("l7.example.net"), "{refused}");
}

/// A server with no line in the inventory is renewed as its last
/// certificate says. One from before the issuer added the full name gets it
/// at its next renewal.
#[tokio::test]
async fn a_server_without_a_line_gets_its_full_name_at_its_next_renewal() {
    let door = open("full-name-later", Rules::default());
    let full = device_auth::server_name(ServerRole::Relay, "l9");
    let host = "l9.example.net".to_string();
    let (certificate, key) = door
        .enrollment
        .issue_server(
            ServerRole::Relay,
            "l9",
            std::slice::from_ref(&host),
            &[],
            &[],
        )
        .unwrap();
    // Its record as an earlier issuer wrote it: the host alone.
    let mut old = CertificateParams::new(vec![host.clone()]).unwrap();
    old.distinguished_name = rcgen::DistinguishedName::new();
    old.distinguished_name
        .push(DnType::CommonName, full.as_str());
    let old = old.self_signed(&KeyPair::generate().unwrap()).unwrap();
    assert_eq!(dns_names(old.der()), std::slice::from_ref(&host));
    std::fs::write(door.dir.join("servers/relay/l9.der"), old.der()).unwrap();

    let renewed = door
        .enrollment
        .renew_server(
            ServerRole::Relay,
            "l9",
            &sealed(&full, &certificate, &key),
            "c1",
        )
        .unwrap();
    let mut names = dns_names(&renewed.certificate);
    names.sort();
    assert_eq!(names, [host, full]);
}
