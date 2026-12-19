//! Device certificates, the namespace limit and the rules on the
//! name tree: a relay that checks devices, over real QUIC on
//! loopback.

use device_auth::pki::{Issuer, Leaf};
use device_auth::ServerRole;
use moqt::session::Role;
use moqt::{request_error, session_error, Namespace, Parameters};
use moqt_location::{device_options, LocationServer};
use moqt_quic::{
    client_config, device_client_config, implementation_option, server_client_config,
    server_config, transport, Session,
};
use moqt_relay::{Limits, Relay};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::{ClientConfig, ConnectionError, Endpoint};
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::task::{spawn_local, LocalSet};

const WAIT: Duration = Duration::from_secs(10);

async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(WAIT, future).await.expect("timed out")
}

async fn run<F: Future>(test: F) -> F::Output {
    LocalSet::new().run_until(test).await
}

fn loopback() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

/// A location server's endpoint on loopback, and its certificate.
fn location_endpoint() -> (Endpoint, CertificateDer<'static>) {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let certificate = CertificateDer::from(generated.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
    let limits = transport(4, 4, Duration::from_secs(10), None).unwrap();
    let config = server_config(vec![certificate.clone()], key, limits).unwrap();
    (Endpoint::server(config, loopback()).unwrap(), certificate)
}

/// A relay that checks device certificates from its issuer.
struct CheckingRelay {
    relay: Relay,
    issuer: Issuer,
    address: SocketAddr,
    certificate: CertificateDer<'static>,
    endpoint: Endpoint,
}

impl CheckingRelay {
    /// Must be called inside a `LocalSet`.
    fn start() -> CheckingRelay {
        let issuer = Issuer::new("device issuer").unwrap();
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let certificate = CertificateDer::from(generated.cert.der().to_vec());
        let key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
        let limits = transport(8, 8, Duration::from_secs(10), None).unwrap();
        let config = moqt_quic::relay_server_config(
            vec![certificate.clone()],
            key,
            limits,
            Some(issuer.certificate()),
            moqt_quic::KeyExchange::HybridOrP256,
        )
        .unwrap();
        let server = Endpoint::server(config, loopback()).unwrap();
        let address = server.local_addr().unwrap();
        let relay = Relay::with_device_certificates(Limits::default(), "r1");
        let serving = relay.clone();
        spawn_local(async move { serving.serve(server).await });
        CheckingRelay {
            relay,
            issuer,
            address,
            certificate,
            endpoint: Endpoint::client(loopback()).unwrap(),
        }
    }

    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.certificate.clone()).unwrap();
        roots
    }

    /// A device's own configuration, with its certificate and ticket store.
    fn device_config(&self, leaf: &Leaf) -> ClientConfig {
        let limits = transport(8, 8, Duration::from_secs(10), None).unwrap();
        device_client_config(
            self.roots(),
            limits,
            Some((leaf.certificate.clone(), leaf.private_key())),
            moqt_quic::KeyExchange::P256,
        )
        .unwrap()
    }

    /// A session with this configuration and these SETUP options.
    async fn session_with(
        &self,
        config: ClientConfig,
        mut options: Vec<moqt::SetupOption>,
    ) -> Result<Session, String> {
        let connection = self
            .endpoint
            .connect_with(config, self.address, "localhost")
            .unwrap()
            .await
            .map_err(|error| error.to_string())?;
        options.push(implementation_option());
        // In TLS 1.3 the client finishes first; a certificate the relay
        // refuses shows when the session starts.
        within(Session::start(connection, Role::Client, options))
            .await
            .map_err(|error| error.to_string())
    }

    /// The code the relay closes a session with that it refuses. The
    /// relay answers SETUP and closes right after, so the close can come
    /// before the answer is read and the session never starts here: that
    /// is a race, the code is not.
    async fn refusal(&self, config: ClientConfig, mut options: Vec<moqt::SetupOption>) -> u64 {
        let connection = self
            .endpoint
            .connect_with(config, self.address, "localhost")
            .unwrap()
            .await
            .unwrap();
        options.push(implementation_option());
        // Kept until the relay has closed the connection.
        let _started = within(Session::start(connection.clone(), Role::Client, options)).await;
        match within(connection.closed()).await {
            ConnectionError::ApplicationClosed(close) => close.error_code.into_inner(),
            other => panic!("closed otherwise: {other}"),
        }
    }

    /// A certificate of `role` named `name` from the relay's issuer.
    fn server_identity(&self, role: ServerRole, name: &str) -> ClientConfig {
        let leaf = self.issuer.server_role(role, name, "localhost").unwrap();
        let limits = transport(8, 8, Duration::from_secs(10), None).unwrap();
        server_client_config(
            self.roots(),
            limits,
            leaf.certificate.clone(),
            leaf.private_key(),
        )
        .unwrap()
    }

    /// No certificate.
    fn no_identity(&self) -> ClientConfig {
        let limits = transport(8, 8, Duration::from_secs(10), None).unwrap();
        client_config(self.roots(), limits).unwrap()
    }

    /// A device's certificate for `device` from the relay's issuer.
    fn device_identity(&self, device: &str) -> ClientConfig {
        self.device_config(&self.issuer.client(device).unwrap())
    }

    /// A server's session, with a certificate of `role` named `name` from
    /// the relay's issuer, and these SETUP options.
    async fn server(
        &self,
        role: ServerRole,
        name: &str,
        options: Vec<moqt::SetupOption>,
    ) -> Session {
        let config = self.server_identity(role, name);
        self.session_with(config, options).await.unwrap()
    }

    /// A device with a certificate for `device` from the relay's issuer,
    /// sending only its connect count in SETUP.
    async fn device(&self, device: &str, connect_count: u64) -> Session {
        self.session_with(self.device_identity(device), counted(connect_count))
            .await
            .unwrap()
    }
}

/// SETUP options with only a connect count.
fn counted(connect_count: u64) -> Vec<moqt::SetupOption> {
    vec![moqt::KeyValue::Int(
        moqt_location::CONNECT_COUNT_OPTION,
        connect_count,
    )]
}

fn checking_relay() -> CheckingRelay {
    CheckingRelay::start()
}

async fn until(check: impl Fn() -> bool) {
    within(async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
}

/// Where the relay checks certificates, a NAT probe shows a device's or
/// is refused; a server's is no device's.
#[tokio::test]
async fn a_probe_needs_a_device_certificate_where_the_relay_checks_them() {
    run(async {
        let relay = checking_relay();
        let limits = || transport(8, 8, Duration::from_secs(10), None).unwrap();
        let probe = |identity| async {
            let config = moqt_quic::probe_client_config(
                relay.roots(),
                limits(),
                identity,
                moqt_quic::KeyExchange::P256,
            )
            .unwrap();
            relay
                .endpoint
                .connect_with(config, relay.address, "localhost")
                .unwrap()
                .await
                .unwrap()
        };
        let refused = |error: ConnectionError| {
            matches!(&error, ConnectionError::ApplicationClosed(close)
                if close.error_code == quinn::VarInt::from_u32(moqt_quic::probe::REFUSED))
        };
        let delay = Duration::from_millis(50);
        let ping = moqt_quic::probe::encode(1, delay);

        let stranger = within(probe(None)).await;
        assert!(refused(within(stranger.closed()).await), "no certificate");

        let server = relay
            .issuer
            .server_role(ServerRole::CoreRelay, "c1", "localhost")
            .unwrap();
        let server = within(probe(Some((
            server.certificate.clone(),
            server.private_key(),
        ))))
        .await;
        assert!(refused(within(server.closed()).await), "a server's");

        let leaf = relay.issuer.client("xx/acme/4711").unwrap();
        let device = within(probe(Some((leaf.certificate.clone(), leaf.private_key())))).await;
        device.send_datagram(ping.clone().into()).unwrap();
        let pong = within(device.read_datagram()).await.unwrap();
        assert_eq!(moqt_quic::probe::decode(&pong), Some((1, delay)));
        let stats = relay.relay.stats();
        assert_eq!(
            (stats.probes_refused, stats.pongs, stats.devices),
            (2, 1, 0)
        );
    })
    .await;
}

#[tokio::test]
async fn a_device_with_a_certificate_is_admitted_and_located_by_its_name() {
    run(async {
        let relay = checking_relay();
        let server = LocationServer::new();
        let (endpoint, certificate) = location_endpoint();
        let address = endpoint.local_addr().unwrap();
        {
            let server = server.clone();
            spawn_local(async move { server.serve(endpoint).await });
        }
        let mut roots = RootCertStore::empty();
        roots.add(certificate).unwrap();
        let config = client_config(roots, transport(4, 4, WAIT, None).unwrap()).unwrap();
        relay.relay.push_locations(
            Endpoint::client(loopback()).unwrap(),
            config,
            &[address],
            "localhost",
            Default::default(),
        );
        let device = relay.device("xx/acme/4711", 3).await;
        let found = within(server.wait_for(b"xx/acme/4711", WAIT))
            .await
            .unwrap();
        assert_eq!((&*found.relay, found.connect_count), ("r1", 3));
        let stats = relay.relay.stats();
        assert_eq!((stats.devices_verified, stats.devices_refused), (1, 0));
        assert!(device.connection().close_reason().is_none());
    })
    .await;
}

#[tokio::test]
async fn a_certificate_from_another_issuer_fails_the_handshake() {
    run(async {
        let relay = checking_relay();
        let stranger = Issuer::new("another issuer").unwrap();
        let leaf = stranger.client("xx/acme/4711").unwrap();
        let session = relay
            .session_with(relay.device_config(&leaf), Vec::new())
            .await;
        assert!(session.is_err(), "the handshake must fail");
        assert_eq!(relay.relay.stats().sessions, 0);
    })
    .await;
}

#[tokio::test]
async fn a_session_without_a_certificate_is_refused() {
    run(async {
        let relay = checking_relay();
        let pretending = device_options(b"xx/acme/4711", 1);
        assert_eq!(
            relay.refusal(relay.no_identity(), pretending).await,
            session_error::UNAUTHORIZED
        );
        let stats = relay.relay.stats();
        assert_eq!((stats.devices_refused, stats.located), (1, 0));
        // Servers carry certificates too: none, no session.
        assert_eq!(
            relay.refusal(relay.no_identity(), Vec::new()).await,
            session_error::UNAUTHORIZED
        );
        let pretending = moqt_location::relay_options(b"l3", 1);
        assert_eq!(
            relay.refusal(relay.no_identity(), pretending).await,
            session_error::UNAUTHORIZED
        );
        assert_eq!(relay.relay.stats().devices_refused, 3);
    })
    .await;
}

/// Whether a session is still open a moment after it started.
async fn stays(session: &Session) -> bool {
    tokio::time::sleep(Duration::from_millis(20)).await;
    session.connection().close_reason().is_none()
}

#[tokio::test]
async fn servers_are_let_in_by_the_role_in_their_certificate() {
    run(async {
        let relay = checking_relay();
        let switch = relay.server(ServerRole::CallServer, "s1", Vec::new()).await;
        assert!(stays(&switch).await);
        let director = relay.server(ServerRole::Director, "d1", Vec::new()).await;
        assert!(stays(&director).await);
        // The issuer service, which hears certificate requests and answers
        // them.
        let issuer = relay.server(ServerRole::Enroll, "e1", Vec::new()).await;
        assert!(stays(&issuer).await);
        // A location server has nothing to do at a relay.
        let location = relay.server_identity(ServerRole::LocationServer, "ls1");
        assert_eq!(
            relay.refusal(location, Vec::new()).await,
            session_error::UNAUTHORIZED
        );
        // A server is no device.
        let server = relay.server_identity(ServerRole::CallServer, "s2");
        let pretending = device_options(b"xx/acme/4711", 1);
        assert_eq!(
            relay.refusal(server, pretending).await,
            session_error::UNAUTHORIZED
        );
    })
    .await;
}

#[tokio::test]
async fn a_relay_links_up_only_with_a_relay_certificate_of_its_name() {
    run(async {
        let relay = checking_relay();
        let below = |name: &[u8]| moqt_location::relay_options(name, 1);
        let linked = relay.server(ServerRole::Relay, "l3", below(b"l3")).await;
        assert!(stays(&linked).await);
        // Its relay entry comes with its feed, which it would serve.
        let l3 = relay.server_identity(ServerRole::Relay, "l3");
        assert_eq!(
            relay.refusal(l3, below(b"l4")).await,
            session_error::UNAUTHORIZED
        );
        let wrong_role = relay.server_identity(ServerRole::CoreRelay, "l4");
        assert_eq!(
            relay.refusal(wrong_role, below(b"l4")).await,
            session_error::UNAUTHORIZED
        );
        // A device with a valid certificate is no relay, and no peer.
        let mut options = below(b"l5");
        options.extend(device_options(b"xx/acme/4711", 1));
        let device = relay.device_identity("xx/acme/4711");
        assert_eq!(
            relay.refusal(device, options).await,
            session_error::UNAUTHORIZED
        );
        let peer = vec![moqt::KeyValue::Bytes(
            moqt_location::PEER_OPTION,
            b"c9".to_vec(),
        )];
        let device = relay.device_identity("xx/acme/4711");
        assert_eq!(
            relay.refusal(device, peer).await,
            session_error::UNAUTHORIZED
        );
    })
    .await;
}

#[tokio::test]
async fn only_a_core_relay_of_that_name_is_a_peer() {
    run(async {
        let relay = checking_relay();
        let peer = |name: &[u8]| {
            vec![moqt::KeyValue::Bytes(
                moqt_location::PEER_OPTION,
                name.to_vec(),
            )]
        };
        let core = relay.server(ServerRole::CoreRelay, "c2", peer(b"c2")).await;
        assert!(stays(&core).await);
        let c2 = relay.server_identity(ServerRole::CoreRelay, "c2");
        assert_eq!(
            relay.refusal(c2, peer(b"c3")).await,
            session_error::UNAUTHORIZED
        );
        let local = relay.server_identity(ServerRole::Relay, "l3");
        assert_eq!(
            relay.refusal(local, peer(b"l3")).await,
            session_error::UNAUTHORIZED
        );
        // A core relay connecting without saying it is a peer is refused.
        let c4 = relay.server_identity(ServerRole::CoreRelay, "c4");
        assert_eq!(
            relay.refusal(c4, Vec::new()).await,
            session_error::UNAUTHORIZED
        );
    })
    .await;
}

#[tokio::test]
async fn a_name_other_than_the_certificates_is_refused() {
    run(async {
        let relay = checking_relay();
        let leaf = relay.issuer.client("xx/acme/4711").unwrap();
        let options = device_options(b"xx/acme/4712", 1);
        let refused = relay.refusal(relay.device_config(&leaf), options).await;
        assert_eq!(refused, session_error::UNAUTHORIZED);
        // The same name as the certificate is fine.
        let options = device_options(b"xx/acme/4711", 2);
        let session = relay
            .session_with(relay.device_config(&leaf), options)
            .await
            .unwrap();
        until(|| relay.relay.stats().devices_verified == 1).await;
        assert!(session.connection().close_reason().is_none());
    })
    .await;
}

#[tokio::test]
async fn a_device_without_a_connect_count_is_refused() {
    run(async {
        let relay = checking_relay();
        let device = relay.device_identity("xx/acme/4711");
        assert_eq!(
            relay.refusal(device, Vec::new()).await,
            session_error::UNAUTHORIZED
        );
    })
    .await;
}

#[tokio::test]
async fn a_reconnect_is_resumed_and_still_knows_the_device() {
    run(async {
        let relay = checking_relay();
        let leaf = relay.issuer.client("xx/acme/4711").unwrap();
        // One configuration, so one ticket store, as one device has.
        let config = relay.device_config(&leaf);
        let count = |n| vec![moqt::KeyValue::Int(moqt_location::CONNECT_COUNT_OPTION, n)];
        let first = relay.session_with(config.clone(), count(1)).await.unwrap();
        until(|| relay.relay.stats().devices_verified == 1).await;
        // Give the ticket time to arrive, then reconnect.
        tokio::time::sleep(Duration::from_millis(50)).await;
        first.close(0, "reconnect");
        let second = relay.session_with(config, count(2)).await.unwrap();
        until(|| relay.relay.stats().devices_verified == 2).await;
        assert!(second.connection().close_reason().is_none());
        assert_eq!(relay.relay.stats().devices_refused, 0);
    })
    .await;
}

fn refused<T>(result: Result<T, moqt_quic::Error>) -> u64 {
    match result {
        Err(moqt_quic::Error::Refused(error)) => error.code,
        Err(other) => panic!("failed otherwise: {other}"),
        Ok(_) => panic!("not refused"),
    }
}

#[tokio::test]
async fn a_verified_device_may_use_its_own_namespace() {
    run(async {
        let relay = checking_relay();
        let device = relay.device("xx/acme/4711", 1).await;
        let own = Namespace::new(["xx", "acme", "4711"]);
        let _announced = within(device.publish_namespace(own.clone(), Parameters::default()))
            .await
            .unwrap();
        let below = Namespace::new(["xx", "acme", "4711", "voice"]);
        let _watching = within(device.subscribe_namespace(below, Parameters::default()))
            .await
            .unwrap();
        let _tracks = within(device.subscribe_tracks(own, Parameters::default()))
            .await
            .unwrap();
        assert_eq!(relay.relay.stats().requests_outside, 0);
    })
    .await;
}

#[tokio::test]
async fn a_verified_device_is_refused_outside_its_namespace() {
    run(async {
        let relay = checking_relay();
        let device = relay.device("xx/acme/4711", 1).await;
        let waiting = Parameters {
            rendezvous_timeout: Some(1 << 40),
            ..Parameters::default()
        };
        // Another device's incoming signals.
        let other = Namespace::new(["xx", "acme", "4712"]);
        let answer = within(device.subscribe(other, b"in".to_vec(), waiting)).await;
        assert_eq!(refused(answer), request_error::UNAUTHORIZED);
        // A namespace above its own, which would cover its neighbours.
        let above = Namespace::new(["xx", "acme"]);
        let answer = within(device.publish_namespace(above.clone(), Parameters::default())).await;
        assert_eq!(refused(answer), request_error::UNAUTHORIZED);
        // Which devices exist.
        let answer = within(device.subscribe_namespace(above, Parameters::default())).await;
        assert_eq!(refused(answer), request_error::UNAUTHORIZED);
        // The relay's location-update track.
        let track = moqt_location::track_namespace("r1");
        let answer = within(device.subscribe(
            track,
            moqt_location::TRACK_NAME.to_vec(),
            Parameters::default(),
        ))
        .await;
        assert_eq!(refused(answer), request_error::UNAUTHORIZED);
        assert_eq!(relay.relay.stats().requests_outside, 4);
        // The device stays connected.
        assert!(device.connection().close_reason().is_none());
    })
    .await;
}

#[tokio::test]
async fn a_device_whose_name_is_no_namespace_is_refused() {
    run(async {
        let relay = checking_relay();
        let device = relay.device_identity("xx//4711");
        assert_eq!(
            relay.refusal(device, counted(1)).await,
            session_error::UNAUTHORIZED
        );
        assert_eq!(relay.relay.stats().located, 0);
    })
    .await;
}

fn waiting() -> Parameters {
    Parameters {
        rendezvous_timeout: Some(1 << 40),
        ..Parameters::default()
    }
}

fn ns(text: &str) -> Namespace {
    Namespace::new(text.split('/'))
}

#[tokio::test]
async fn siblings_hear_each_other_only_when_the_rules_say_so() {
    run(async {
        let relay = checking_relay();
        let one = relay.device("xx/acme/site7/4711", 1).await;
        let _two = relay.device("xx/acme/site7/4712", 1).await;

        // By default: own name only.
        let answer =
            within(one.subscribe_namespace(ns("xx/acme/site7"), Parameters::default())).await;
        assert_eq!(refused(answer), request_error::UNAUTHORIZED);

        // The parent rule opens the siblings, for this and later requests.
        let rules = moqt_relay::rules::Rules::parse("** subscribe {parent}/**").unwrap();
        assert_eq!(relay.relay.set_rules(rules), 2);
        let _watching = within(one.subscribe_namespace(ns("xx/acme/site7"), Parameters::default()))
            .await
            .unwrap();
        let _tracks = within(one.subscribe_tracks(ns("xx/acme/site7"), Parameters::default()))
            .await
            .unwrap();
        // Still no further than the parent, and never writing there.
        let answer = within(one.subscribe_namespace(ns("xx/acme"), Parameters::default())).await;
        assert_eq!(refused(answer), request_error::UNAUTHORIZED);
        let answer =
            within(one.publish_namespace(ns("xx/acme/site7/4712"), Parameters::default())).await;
        assert_eq!(refused(answer), request_error::UNAUTHORIZED);
        assert_eq!(relay.relay.stats().devices_ruled, 2);
    })
    .await;
}

#[tokio::test]
async fn a_reload_ends_running_requests_the_new_rules_no_longer_allow() {
    run(async {
        let relay = checking_relay();
        let rules = moqt_relay::rules::Rules::parse("** subscribe {parent}/**").unwrap();
        relay.relay.set_rules(rules);
        let one = relay.device("xx/acme/site7/4711", 1).await;

        // A waiting subscription to a sibling, and one in its own name.
        let sibling = {
            let one = one.clone();
            spawn_local(async move {
                one.subscribe(ns("xx/acme/site7/4712"), b"to/4711".to_vec(), waiting())
                    .await
            })
        };
        let own = {
            let one = one.clone();
            spawn_local(async move {
                one.subscribe(ns("xx/acme/site7/4711"), b"in".to_vec(), waiting())
                    .await
            })
        };
        let watching = within(one.subscribe_namespace(ns("xx/acme/site7"), Parameters::default()))
            .await
            .unwrap();
        until(|| relay.relay.stats().waiting == 2).await;

        // The rules go back to the defaults.
        relay.relay.set_rules(moqt_relay::rules::Rules::default());
        let answer = within(sibling).await.unwrap();
        assert_eq!(refused(answer), request_error::UNAUTHORIZED);
        until(|| relay.relay.stats().requests_revoked == 2).await;
        drop(watching);
        // The subscription in its own name still waits, and the device
        // stays connected.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!own.is_finished());
        assert_eq!(relay.relay.stats().waiting, 1);
        assert!(one.connection().close_reason().is_none());
    })
    .await;
}

/// How a session ended within `time`, or `None` while it is still open.
/// Only its publisher ends a track. A publisher that loses
/// its permission is gone, and a subscriber that asked to wait waits on
/// for another; before, it was told TRACK_ENDED.
#[tokio::test]
async fn a_publisher_that_loses_its_permission_does_not_end_the_track() {
    run(async {
        let relay = checking_relay();
        let rules = moqt_relay::rules::Rules::parse("** publish {parent}/**").unwrap();
        relay.relay.set_rules(rules);
        let (listener, speaker) = ("xx/acme/site7/4711", "xx/acme/site7/4712");
        let one = relay.device(listener, 1).await;
        let two = relay.device(speaker, 1).await;

        // The listener waits in its own name; its sibling publishes there.
        let heard = {
            let one = one.clone();
            spawn_local(async move { one.subscribe(ns(listener), b"in".to_vec(), waiting()).await })
        };
        until(|| relay.relay.stats().waiting == 1).await;
        let _publication = within(two.publish(
            ns(listener),
            b"in".to_vec(),
            1,
            Parameters::default(),
            Vec::new(),
        ))
        .await
        .unwrap();
        let mut heard = within(heard).await.unwrap().unwrap();
        until(|| relay.relay.stats().waiting == 0).await;

        // The rules go back to the defaults: the sibling may not publish
        // there any more.
        relay.relay.set_rules(moqt_relay::rules::Rules::default());
        until(|| relay.relay.stats().requests_revoked == 1).await;
        // The listener's subscription stands and waits again.
        until(|| relay.relay.stats().waiting == 1).await;
        let ended = tokio::time::timeout(Duration::from_millis(300), heard.done()).await;
        assert!(ended.is_err(), "the subscription ended: {ended:?}");
        assert!(one.connection().close_reason().is_none());
    })
    .await;
}

async fn closed_within(session: &Session, time: Duration) -> Option<ConnectionError> {
    tokio::time::timeout(time, session.connection().closed())
        .await
        .ok()
}

#[tokio::test]
async fn a_device_that_connects_again_ends_its_older_session() {
    run(async {
        let relay = checking_relay();
        // The first session holds the device's waiting subscription, as a
        // device registers, and then goes silent, as after a crash.
        let first = relay.device("xx/acme/4711", 1).await;
        let held = {
            let first = first.clone();
            spawn_local(async move {
                first
                    .subscribe(ns("xx/acme/4711"), b"in".to_vec(), waiting())
                    .await
            })
        };
        until(|| relay.relay.stats().waiting == 1).await;
        let second = relay.device("xx/acme/4711", 2).await;
        // The relay ends the older session at once, not after its idle
        // timeout (10 s here, 30 s in the program).
        match closed_within(&first, Duration::from_secs(1)).await {
            Some(ConnectionError::ApplicationClosed(close)) => {
                assert_eq!(close.error_code.into_inner(), session_error::NO_ERROR)
            }
            other => panic!("the older session was not ended: {other:?}"),
        }
        drop(held);
        // The new session registers in its place.
        let _registered = {
            let second = second.clone();
            spawn_local(async move {
                second
                    .subscribe(ns("xx/acme/4711"), b"in".to_vec(), waiting())
                    .await
            })
        };
        until(|| relay.relay.stats().waiting == 1).await;
        let stats = relay.relay.stats();
        assert_eq!((stats.devices_replaced, stats.devices_refused), (1, 0));
        assert!(second.connection().close_reason().is_none());
    })
    .await;
}

#[tokio::test]
async fn an_older_connect_of_a_connected_device_is_refused() {
    run(async {
        let relay = checking_relay();
        let newer = relay.device("xx/acme/4711", 5).await;
        until(|| relay.relay.stats().devices_verified == 1).await;
        let older = relay.device_identity("xx/acme/4711");
        assert_eq!(
            relay.refusal(older, counted(4)).await,
            session_error::UNAUTHORIZED
        );
        assert!(closed_within(&newer, Duration::from_millis(100))
            .await
            .is_none());
        assert_eq!(relay.relay.stats().devices_replaced, 0);
    })
    .await;
}

#[tokio::test]
async fn a_core_groups_its_connections_by_network_for_the_directors() {
    // Every connection from below counts, devices and servers alike, by the
    // network its address is in, with QUIC's own round-trip time.
    run(async {
        let relay = checking_relay();
        let _one = relay.device("xx/acme/1", 1).await;
        let _two = relay.device("xx/acme/2", 1).await;
        let grouping = director::times::Grouping::default();
        // The relay takes a session a moment after the device has it.
        until(|| {
            relay
                .relay
                .network_times(grouping)
                .first()
                .is_some_and(|network| network.figure.connections == 2)
        })
        .await;
        let networks = relay.relay.network_times(grouping);
        assert_eq!(networks.len(), 1, "{networks:?}");
        let network = networks[0];
        assert_eq!(
            network.network,
            director::times::Network::of("127.0.0.0".parse().unwrap(), 16).unwrap()
        );
        assert_eq!(network.figure.connections, 2);
        assert!(network.figure.min_us > 0);
        assert!(network.figure.min_us <= network.figure.median_us);
        // Narrower networks, and at most one.
        let narrow = director::times::Grouping {
            bits_v4: 32,
            limit: 1,
            ..grouping
        };
        assert_eq!(relay.relay.network_times(narrow)[0].network.bits, 32);
    })
    .await;
}

/// The payload of the next object a subscription brings on `session`.
async fn next_object(session: &Session) -> Vec<u8> {
    within(async {
        loop {
            let mut stream = session.accept_subgroup().await.unwrap();
            if let Ok(Some(received)) = stream.next().await {
                if let moqt::ObjectContent::Payload(payload) = received.object.content {
                    return payload.to_vec();
                }
            }
        }
    })
    .await
}

#[tokio::test]
async fn a_device_gets_the_directors_its_core_relay_holds() {
    // The relay serves `.relay/directors` itself, to any verified device,
    // without a rule: every director it holds, as a director's answer
    // gives them, and again when one leaves.
    run(async {
        let relay = checking_relay();
        let device = relay.device("xx/acme/1", 1).await;
        let list = || (Namespace::new([".relay"]), b"directors".to_vec());
        // A relay that reports to no director has no list.
        let (namespace, name) = list();
        let none = within(device.subscribe(namespace, name, Parameters::default())).await;
        assert_eq!(refused(none), request_error::DOES_NOT_EXIST);

        // The director d1, which the relay then reports to.
        let factory = Issuer::new("factory").unwrap();
        let d1_name = "d1.director.relay-net";
        let leaf = relay
            .issuer
            .server_role(ServerRole::Director, "d1", d1_name)
            .unwrap();
        let credentials =
            moqt_quic::Credentials::new(leaf.certificate.clone(), leaf.private_key()).unwrap();
        let config = director::server_config(
            &credentials,
            relay.issuer.certificate(),
            factory.certificate(),
            moqt_quic::KeyExchange::HybridOrP256,
        )
        .unwrap();
        let endpoint = Endpoint::server(config, loopback()).unwrap();
        let d1_at = endpoint.local_addr().unwrap();
        let d1 = director::Director::new(
            director::Plan::read("regions here\n").unwrap(),
            &factory.certificate(),
            moqt_quic::Clock::Unsynchronised,
            director::Limits::default(),
        )
        .unwrap();
        d1.set_own(d1_name.to_string(), vec![d1_at]);
        spawn_local(d1.clone().serve(endpoint));
        let r1 = relay
            .issuer
            .server_role(ServerRole::CoreRelay, "r1", "localhost")
            .unwrap();
        let r1 = moqt_quic::Credentials::new(r1.certificate.clone(), r1.private_key()).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(relay.issuer.certificate()).unwrap();
        let to_directors = moqt_quic::client_config_from(
            roots,
            transport(4, 4, Duration::from_secs(10), None).unwrap(),
            &r1,
        )
        .unwrap();
        relay.relay.push_state(
            Endpoint::client(loopback()).unwrap(),
            to_directors,
            &[(d1_name.to_string(), d1_at)],
            None,
            &moqt_relay::Reporting {
                region: "here".into(),
                addresses: vec!["203.0.113.9:17443".parse().unwrap()],
                every: Duration::from_millis(100),
                forget_after: Duration::from_secs(60),
                times: moqt_relay::TimesReporting::default(),
            },
        );
        // Once the relay holds d1, a device gets it, where d1 said it is.
        let subscribed = within(async {
            loop {
                let (namespace, name) = list();
                if let Ok(subscription) = device
                    .subscribe(namespace, name, Parameters::default())
                    .await
                {
                    return subscription;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        let first = String::from_utf8(next_object(&device).await).unwrap();
        assert_eq!(
            first,
            format!("{{\"directors\":[{{\"address\":\"{d1_at}\",\"name\":\"{d1_name}\"}}]}}")
        );
        // d1 leaves: the list goes empty, and the subscription stays.
        d1.leave();
        let emptied = String::from_utf8(next_object(&device).await).unwrap();
        assert_eq!(emptied, "{\"directors\":[]}");
        drop(subscribed);
    })
    .await;
}
