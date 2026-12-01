//! A relay renews its own certificate over MoQT,
//! over real QUIC on loopback with every certificate checked: a local
//! relay through its core relay, and a core relay through itself, each
//! held to `.relay/<role>/<name>`, getting what its last certificate said
//! for a new key, written to its files and swapped in at once; and every
//! other server role the same way.

use issuer::{serve_renewals, Authority, Enrollment, Rules};
use moqt::session::Role;
use moqt::{request_error, KeyValue, Namespace, Parameters};
use moqt_location::renewal::{keep_renewed, renew_once, Renewal};
use moqt_quic::{
    client_config_from, implementation_option, server_client_config, server_config_from, transport,
    Credentials, Session,
};
use moqt_relay::{Limits, Relay};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::Endpoint;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::{spawn_local, LocalSet};

async fn run<F: Future>(test: F) -> F::Output {
    LocalSet::new().run_until(test).await
}

async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(15), future)
        .await
        .expect("timed out")
}

fn loopback() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

fn limits() -> quinn::TransportConfig {
    transport(64, 64, Duration::from_secs(10), None).unwrap()
}

fn credentials((certificate, key): (Vec<u8>, Vec<u8>)) -> Credentials {
    Credentials::new(
        CertificateDer::from(certificate),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
    )
    .unwrap()
}

struct Net {
    enrollment: Arc<Enrollment>,
    roots: RootCertStore,
    issuer: CertificateDer<'static>,
    core: Credentials,
    address: SocketAddr,
    dir: PathBuf,
}

/// Core relay c1, its certificate from the issuer, and the issuer service
/// watching `.relay` there.
async fn start(test: &str) -> Net {
    start_with(test, Rules::default()).await
}

async fn start_with(test: &str, rules: Rules) -> Net {
    let dir = std::env::temp_dir().join(format!("issuer-relays-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let factory = Authority::new("test factory CA", 30).unwrap();
    let issuer = Authority::new("test issuer", 20).unwrap();
    let issuer_der = CertificateDer::from(issuer.der().to_vec());
    let mut roots = RootCertStore::empty();
    roots.add(issuer_der.clone()).unwrap();
    let enrollment = Arc::new(Enrollment::new(
        issuer,
        factory.der().to_vec(),
        rules,
        dir.clone(),
    ));
    let core = credentials(
        enrollment
            .issue_server(
                device_auth::ServerRole::CoreRelay,
                "c1",
                &[
                    "localhost".to_string(),
                    device_auth::server_name(device_auth::ServerRole::CoreRelay, "c1"),
                ],
                &[],
                &[],
            )
            .unwrap(),
    );
    let config = server_config_from(&core, limits(), Some(issuer_der.clone())).unwrap();
    let endpoint = Endpoint::server(config, loopback()).unwrap();
    let address = endpoint.local_addr().unwrap();
    let relay = Relay::with_device_certificates(Limits::default(), "c1");
    relay.set_credentials(core.clone());
    spawn_local(async move { relay.serve(endpoint).await });

    let (service_certificate, service_key) = enrollment
        .issuer()
        .server_certificate(device_auth::ServerRole::Enroll, "e1", &[], 7)
        .unwrap();
    let config =
        server_client_config(roots.clone(), limits(), service_certificate, service_key).unwrap();
    let connection = Endpoint::client(loopback())
        .unwrap()
        .connect_with(config, address, "localhost")
        .unwrap()
        .await
        .unwrap();
    let session = Session::start(connection, Role::Client, vec![implementation_option()])
        .await
        .unwrap();
    let serving = enrollment.clone();
    spawn_local(async move {
        let watch = vec![Namespace::new([issuer::RELAY_NAMESPACE])];
        let _ = serve_renewals(session, watch, serving, "c1".into()).await;
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    Net {
        enrollment,
        roots,
        issuer: issuer_der,
        core,
        address,
        dir,
    }
}

impl Net {
    /// How `shows` renews through c1, with its files in the test's
    /// directory.
    fn renewal(&self, name: &str, shows: &Credentials) -> Renewal {
        Renewal {
            credentials: shows.clone(),
            to: self.address,
            server_name: "localhost".to_string(),
            config: client_config_from(self.roots.clone(), limits(), shows).unwrap(),
            files: Some((
                self.dir.join(format!("{name}.der")),
                self.dir.join(format!("{name}.key.der")),
            )),
            retry: Duration::from_secs(1),
            issuer: self.issuer.clone(),
        }
    }
}

#[tokio::test]
async fn a_local_relay_renews_through_its_core_relay() {
    run(async {
        let net = start("local").await;
        let shows = credentials(
            net.enrollment
                .issue_entry(&issuer::Entry {
                    role: device_auth::ServerRole::Relay,
                    name: "l1".to_string(),
                    hosts: vec!["l1.example.net".to_string()],
                    serves: vec!["*/acme/**".to_string()],
                    hears: vec!["fw/**".to_string()],
                    relays: Vec::new(),
                })
                .unwrap(),
        );
        let old = shows.certificate();
        let renewal = net.renewal("l1", &shows);
        within(renew_once(&renewal)).await.unwrap();
        let new = shows.certificate();
        assert_ne!(new, old, "swapped in");
        assert_eq!(device_auth::identity(&new), device_auth::identity(&old));
        // No line in the inventory: what its last certificate said, with
        // what it only hears.
        assert_eq!(
            device_auth::scope(&new),
            Some(device_auth::Scope {
                serves: vec!["*/acme/**".to_string()],
                hears: vec!["fw/**".to_string()],
                relays: Vec::new(),
            })
        );
        // Written to its files, the key that goes with it.
        let (certificate_file, key_file) = renewal.files.clone().unwrap();
        assert_eq!(std::fs::read(certificate_file).unwrap(), new.to_vec());
        let key = std::fs::read(key_file).unwrap();
        assert!(Credentials::new(new.clone(), PrivateKeyDer::Pkcs8(key.into())).is_ok());
        let log = std::fs::read_to_string(net.dir.join("enrolled.log")).unwrap();
        assert!(
            log.contains("server renewal l1.relay.relay-net from c1"),
            "{log}"
        );
    })
    .await;
}

/// A server with a line in the inventory is renewed with what the
/// line says now, not with what its last certificate said, so a changed
/// line reaches a running server.
#[tokio::test]
async fn a_renewal_takes_what_the_inventory_says_now() {
    run(async {
        let net = start("inventory").await;
        let shows = credentials(
            net.enrollment
                .issue_server(
                    device_auth::ServerRole::Relay,
                    "l1",
                    &["l1.example.net".to_string()],
                    &["*/acme/**".to_string(), "fw/**".to_string()],
                    &[],
                )
                .unwrap(),
        );
        // The line narrowed since: firmware names only to listen to.
        // Another server's line changes nothing for this one.
        std::fs::write(
            net.dir.join("inventory.txt"),
            "relay l2 serves */other/**\n\
             relay l1 host l1.example.net serves */acme/** hears fw/**\n",
        )
        .unwrap();
        let old = shows.certificate();
        within(renew_once(&net.renewal("l1", &shows)))
            .await
            .unwrap();
        let new = shows.certificate();
        assert_ne!(new, old, "swapped in");
        assert_eq!(device_auth::identity(&new), device_auth::identity(&old));
        assert_eq!(
            device_auth::scope(&new),
            Some(device_auth::Scope {
                serves: vec!["*/acme/**".to_string()],
                hears: vec!["fw/**".to_string()],
                relays: Vec::new(),
            })
        );
    })
    .await;
}

/// An inventory that cannot be read gives no renewal, and says so,
/// as what the server's certificate is to say is then not known.
#[tokio::test]
async fn an_unreadable_inventory_gives_no_renewal() {
    run(async {
        let net = start("inventory-bad").await;
        let shows = credentials(
            net.enrollment
                .issue_server(
                    device_auth::ServerRole::Relay,
                    "l1",
                    &["l1.example.net".to_string()],
                    &["*/acme/**".to_string()],
                    &[],
                )
                .unwrap(),
        );
        std::fs::write(net.dir.join("inventory.txt"), "relay l1 serves\n").unwrap();
        let old = shows.certificate();
        let renewed = within(renew_once(&net.renewal("l1", &shows))).await;
        assert!(renewed.is_err(), "renewed from an unreadable inventory");
        assert_eq!(shows.certificate(), old);
        let alerts = std::fs::read_to_string(net.dir.join("alerts.log")).unwrap_or_default();
        assert!(alerts.contains("inventory"), "{alerts}");
    })
    .await;
}

#[tokio::test]
async fn a_core_relay_renews_through_itself() {
    run(async {
        let net = start("core").await;
        let old = net.core.certificate();
        within(renew_once(&net.renewal("c1", &net.core)))
            .await
            .unwrap();
        let new = net.core.certificate();
        assert_ne!(new, old);
        assert_eq!(device_auth::identity(&new), device_auth::identity(&old));
        // 7 days, as a core relay's.
        let (born, ends) = device_auth::validity(&new).unwrap();
        assert_eq!((ends - born + 3600) / 86400, 7);
    })
    .await;
}

#[tokio::test]
async fn a_relay_renews_once_a_third_of_its_certificate_has_passed() {
    run(async {
        // Certificates made valid from an hour ago for 20 minutes: a third
        // of their life has passed when they are made.
        let rules = Rules {
            relay_lifetime: Duration::from_secs(1200),
            ..Rules::default()
        };
        let net = start_with("loop", rules).await;
        let shows = credentials(
            net.enrollment
                .issue_server(
                    device_auth::ServerRole::Relay,
                    "l1",
                    &["localhost".to_string()],
                    &[],
                    &[],
                )
                .unwrap(),
        );
        let old = shows.certificate();
        spawn_local(keep_renewed(net.renewal("l1", &shows)));
        within(async {
            while shows.certificate() == old {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert_eq!(
            device_auth::identity(&shows.certificate()),
            device_auth::identity(&old)
        );
    })
    .await;
}

#[tokio::test]
async fn a_renewing_relay_is_held_to_its_own_namespace() {
    run(async {
        let net = start("held").await;
        let shows = credentials(
            net.enrollment
                .issue_server(
                    device_auth::ServerRole::Relay,
                    "l1",
                    &["localhost".to_string()],
                    &[],
                    &[],
                )
                .unwrap(),
        );
        let config = client_config_from(net.roots.clone(), limits(), &shows).unwrap();
        let connection = Endpoint::client(loopback())
            .unwrap()
            .connect_with(config, net.address, "localhost")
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
        // Another relay's: refused.
        let other = moqt_location::renewal::server_namespace(device_auth::ServerRole::Relay, "l2");
        let refused = within(session.publish(
            other,
            b"cert-request".to_vec(),
            1,
            Parameters::default(),
            Vec::new(),
        ))
        .await;
        match refused {
            Err(moqt_quic::Error::Refused(error)) => {
                assert_eq!(error.code, request_error::UNAUTHORIZED)
            }
            other => panic!("not refused: {:?}", other.err()),
        }
        // Its own: taken (nobody listens yet: refused as uninterested, not
        // as unauthorized).
        let own = moqt_location::renewal::server_namespace(device_auth::ServerRole::Relay, "l1");
        let taken =
            within(session.publish(own, b"x".to_vec(), 2, Parameters::default(), Vec::new())).await;
        if let Err(moqt_quic::Error::Refused(error)) = &taken {
            assert_ne!(error.code, request_error::UNAUTHORIZED);
        }
    })
    .await;
}

#[tokio::test]
async fn a_relay_renews_through_a_concentrator_that_carries_it() {
    run(async {
        let net = start("concentrator").await;
        // Concentrator k1 below c1, carrying l1, linked up to c1 by its
        // server name.
        let c1_name = device_auth::server_name(device_auth::ServerRole::CoreRelay, "c1");
        let k1_name = device_auth::server_name(device_auth::ServerRole::Relay, "k1");
        let k1 = credentials(
            net.enrollment
                .issue_server(
                    device_auth::ServerRole::Relay,
                    "k1",
                    std::slice::from_ref(&k1_name),
                    &["*/acme/**".to_string()],
                    &["l1".to_string()],
                )
                .unwrap(),
        );
        let mut issuer_roots = RootCertStore::empty();
        issuer_roots
            .add(CertificateDer::from(net.enrollment.issuer().der().to_vec()))
            .unwrap();
        let config = server_config_from(
            &k1,
            limits(),
            Some(CertificateDer::from(net.enrollment.issuer().der().to_vec())),
        )
        .unwrap();
        let endpoint = Endpoint::server(config, loopback()).unwrap();
        let k1_address = endpoint.local_addr().unwrap();
        let concentrator = Relay::with_device_certificates(Limits::default(), "k1");
        concentrator.set_credentials(k1.clone());
        {
            let serving = concentrator.clone();
            spawn_local(async move { serving.serve(endpoint).await });
        }
        concentrator.hold_links(
            vec![moqt_relay::links::Link {
                name: "to-c1".to_string(),
                endpoint: Endpoint::client(loopback()).unwrap(),
                config: client_config_from(issuer_roots.clone(), limits(), &k1).unwrap(),
                address: net.address,
                server_name: c1_name.clone(),
            }],
            moqt_relay::links::HopRules::default(),
        );
        within(async {
            while !concentrator.links().iter().any(|link| link.active) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;

        let l1 = credentials(
            net.enrollment
                .issue_server(
                    device_auth::ServerRole::Relay,
                    "l1",
                    &["localhost".to_string()],
                    &["*/acme/**".to_string()],
                    &[],
                )
                .unwrap(),
        );
        let old = l1.certificate();
        let renewal = Renewal {
            to: k1_address,
            server_name: k1_name.clone(),
            ..net.renewal("l1", &l1)
        };
        within(renew_once(&renewal)).await.unwrap();
        assert_ne!(l1.certificate(), old);
        assert_eq!(
            device_auth::identity(&l1.certificate()),
            device_auth::identity(&old)
        );
    })
    .await;
}

/// A session as `shows`, claiming nothing, to c1.
async fn session_as(net: &Net, shows: &Credentials) -> Session {
    let config = client_config_from(net.roots.clone(), limits(), shows).unwrap();
    let connection = Endpoint::client(loopback())
        .unwrap()
        .connect_with(config, net.address, "localhost")
        .unwrap()
        .await
        .unwrap();
    let options = vec![
        implementation_option(),
        KeyValue::Int(moqt_location::CONNECT_COUNT_OPTION, 1),
    ];
    within(Session::start(connection, Role::Client, options))
        .await
        .unwrap()
}

fn unauthorized<T>(result: Result<T, moqt_quic::Error>) {
    match result {
        Err(moqt_quic::Error::Refused(error)) => {
            assert_eq!(error.code, request_error::UNAUTHORIZED)
        }
        Err(other) => panic!("refused otherwise: {other:?}"),
        Ok(_) => panic!("not refused"),
    }
}

/// Every server role renews over MoQT: a location server
/// as a relay does, over a session of its own that claims nothing.
#[tokio::test]
async fn a_location_server_renews_through_a_core_relay() {
    run(async {
        let net = start("location").await;
        let shows = credentials(
            net.enrollment
                .issue_server(
                    device_auth::ServerRole::LocationServer,
                    "ls1",
                    &["localhost".to_string()],
                    &[],
                    &[],
                )
                .unwrap(),
        );
        let old = shows.certificate();
        within(renew_once(&net.renewal("ls1", &shows)))
            .await
            .unwrap();
        let new = shows.certificate();
        assert_ne!(new, old);
        assert_eq!(device_auth::identity(&new), device_auth::identity(&old));
        let (born, ends) = device_auth::validity(&new).unwrap();
        assert_eq!((ends - born + 3600) / 86400, 7, "a server's 7 days");
    })
    .await;
}

/// A call server renews on its own path, `.relay/call-server/<name>`, and
/// may not touch any other there: before, any server's session could ask
/// for a relay's certificate on `.relay/<name>` and get one for its key.
#[tokio::test]
async fn a_call_server_renews_on_its_own_path_and_no_other() {
    run(async {
        let net = start("call-server").await;
        let shows = credentials(
            net.enrollment
                .issue_server(
                    device_auth::ServerRole::CallServer,
                    "cs1",
                    &["localhost".to_string()],
                    &[],
                    &[],
                )
                .unwrap(),
        );
        let old = shows.certificate();
        within(renew_once(&net.renewal("cs1", &shows)))
            .await
            .unwrap();
        assert_ne!(shows.certificate(), old);
        assert_eq!(
            device_auth::identity(&shows.certificate()),
            device_auth::identity(&old)
        );
        let session = session_as(&net, &shows).await;
        let relay_l1 =
            moqt_location::renewal::server_namespace(device_auth::ServerRole::Relay, "l1");
        unauthorized(
            within(session.publish(
                relay_l1.clone(),
                b"cert-request".to_vec(),
                1,
                Parameters::default(),
                Vec::new(),
            ))
            .await,
        );
        unauthorized(
            within(session.subscribe(relay_l1, b"cert".to_vec(), Parameters::default())).await,
        );
        unauthorized(
            within(session.subscribe_tracks(
                Namespace::new([issuer::RELAY_NAMESPACE]),
                Parameters::default(),
            ))
            .await,
        );
        // Devices' namespaces stay as they were for it.
        let device = Namespace::new(["xx", "acme", "d1"]);
        let asked =
            within(session.publish(device, b"x".to_vec(), 2, Parameters::default(), Vec::new()))
                .await;
        if let Err(moqt_quic::Error::Refused(error)) = &asked {
            assert_ne!(error.code, request_error::UNAUTHORIZED);
        }
    })
    .await;
}

/// Names are per role: a relay and a call server both named x each get
/// their own certificate back, never the other's.
#[tokio::test]
async fn servers_of_two_roles_with_one_name_renew_apart() {
    run(async {
        let net = start("two-roles").await;
        let relay = credentials(
            net.enrollment
                .issue_server(
                    device_auth::ServerRole::Relay,
                    "x",
                    &["localhost".to_string()],
                    &["*/acme/**".to_string()],
                    &[],
                )
                .unwrap(),
        );
        let call = credentials(
            net.enrollment
                .issue_server(
                    device_auth::ServerRole::CallServer,
                    "x",
                    &["localhost".to_string()],
                    &[],
                    &[],
                )
                .unwrap(),
        );
        let (relay_was, call_was) = (relay.certificate(), call.certificate());
        let mut relay_renewal = net.renewal("x", &relay);
        relay_renewal.files = None;
        let mut call_renewal = net.renewal("x", &call);
        call_renewal.files = None;
        within(renew_once(&relay_renewal)).await.unwrap();
        within(renew_once(&call_renewal)).await.unwrap();
        assert_eq!(
            device_auth::identity(&relay.certificate()),
            device_auth::identity(&relay_was)
        );
        assert_eq!(
            device_auth::identity(&call.certificate()),
            device_auth::identity(&call_was)
        );
        assert_eq!(
            device_auth::scope(&relay.certificate()).unwrap().serves,
            vec!["*/acme/**".to_string()]
        );
    })
    .await;
}
