//! One relay per core, step 2: the cores of one server share
//! the register of verified devices, so a device that comes back on
//! another core is handed over between them. Here each core is a relay on its own port, on one thread;
//! the program runs them on their own threads behind one port.

use device_auth::pki::{Issuer, Leaf};
use moqt::session::Role;
use moqt::{session_error, Namespace, Parameters};
use moqt_quic::{
    device_client_config, device_server_config, implementation_option, transport, Session,
};
use moqt_relay::{cores, Limits, Relay};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::{ConnectionError, Endpoint};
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

/// The cores of one server that checks device certificates.
struct Server {
    issuer: Issuer,
    certificate: CertificateDer<'static>,
    cores: Vec<(Relay, SocketAddr)>,
    endpoint: Endpoint,
}

impl Server {
    /// Must be called inside a `LocalSet`.
    fn start(count: usize) -> Server {
        let issuer = Issuer::new("device issuer").unwrap();
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let certificate = CertificateDer::from(generated.cert.der().to_vec());
        let key = generated.key_pair.serialize_der();
        let mut relays = Vec::new();
        for register in cores::register(count) {
            let config = device_server_config(
                vec![certificate.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.clone())),
                transport(8, 8, Duration::from_secs(10), None).unwrap(),
                issuer.certificate(),
            )
            .unwrap();
            let endpoint = Endpoint::server(config, loopback()).unwrap();
            let address = endpoint.local_addr().unwrap();
            let relay = Relay::with_device_certificates(Limits::default(), "r1");
            relay.set_register(register);
            let serving = relay.clone();
            spawn_local(async move { serving.serve(endpoint).await });
            relays.push((relay, address));
        }
        Server {
            issuer,
            certificate,
            cores: relays,
            endpoint: Endpoint::client(loopback()).unwrap(),
        }
    }

    fn relay(&self, core: usize) -> &Relay {
        &self.cores[core].0
    }

    /// A session of `leaf` at core `core`, with these SETUP options.
    async fn session(
        &self,
        core: usize,
        leaf: &Leaf,
        mut options: Vec<moqt::SetupOption>,
    ) -> Session {
        let mut roots = RootCertStore::empty();
        roots.add(self.certificate.clone()).unwrap();
        let config = device_client_config(
            roots,
            transport(8, 8, Duration::from_secs(10), None).unwrap(),
            Some((leaf.certificate.clone(), leaf.private_key())),
            moqt_quic::KeyExchange::P256,
        )
        .unwrap();
        let connection = within(
            self.endpoint
                .connect_with(config, self.cores[core].1, "localhost")
                .unwrap(),
        )
        .await
        .unwrap();
        options.push(implementation_option());
        within(Session::start(connection, Role::Client, options))
            .await
            .unwrap()
    }

    /// Device `name` at core `core` with this connect count.
    async fn device(&self, core: usize, name: &str, connect_count: u64) -> Session {
        let leaf = self.issuer.client(name).unwrap();
        self.session(core, &leaf, vec![count(connect_count)]).await
    }
}

fn count(connect_count: u64) -> moqt::SetupOption {
    moqt::KeyValue::Int(moqt_location::CONNECT_COUNT_OPTION, connect_count)
}

fn ns(text: &str) -> Namespace {
    Namespace::new(text.split('/'))
}

/// Holds `session`'s waiting subscription to its own incoming track, as a
/// device registers.
fn register(session: &Session, name: &str) -> tokio::task::JoinHandle<()> {
    let (session, namespace) = (session.clone(), ns(name));
    spawn_local(async move {
        let waiting = Parameters {
            rendezvous_timeout: Some(1 << 40),
            ..Parameters::default()
        };
        let _ = session.subscribe(namespace, b"in".to_vec(), waiting).await;
    })
}

async fn until(check: impl Fn() -> bool) {
    within(async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
}

/// How a session ended within `time`, or `None` while it is still open.
async fn closed_within(session: &Session, time: Duration) -> Option<ConnectionError> {
    tokio::time::timeout(time, session.connection().closed())
        .await
        .ok()
}

fn closed_with(ended: Option<ConnectionError>) -> u64 {
    match ended {
        Some(ConnectionError::ApplicationClosed(close)) => close.error_code.into_inner(),
        other => panic!("not closed by the relay: {other:?}"),
    }
}

#[tokio::test]
async fn a_device_back_on_another_core_ends_its_older_session() {
    run(async {
        let server = Server::start(2);
        // The first session registers, then goes silent, as after a crash.
        let first = server.device(0, "xx/acme/4711", 1).await;
        let _held = register(&first, "xx/acme/4711");
        until(|| server.relay(0).stats().waiting == 1).await;
        // The device comes back on the other core.
        let second = server.device(1, "xx/acme/4711", 2).await;
        let ended = closed_within(&first, Duration::from_secs(1)).await;
        assert_eq!(closed_with(ended), session_error::NO_ERROR);
        until(|| server.relay(0).stats().sessions == 0).await;
        assert_eq!(server.relay(0).stats().devices_replaced, 1);
        let _registered = register(&second, "xx/acme/4711");
        until(|| server.relay(1).stats().waiting == 1).await;
        assert!(second.connection().close_reason().is_none());
    })
    .await;
}

#[tokio::test]
async fn an_older_connect_on_another_core_is_refused() {
    run(async {
        let server = Server::start(2);
        let newer = server.device(0, "xx/acme/4711", 5).await;
        until(|| server.relay(0).stats().devices_verified == 1).await;
        let older = server.device(1, "xx/acme/4711", 4).await;
        let ended = closed_within(&older, WAIT).await;
        assert_eq!(closed_with(ended), session_error::UNAUTHORIZED);
        assert!(closed_within(&newer, Duration::from_millis(100))
            .await
            .is_none());
    })
    .await;
}

#[tokio::test]
async fn a_device_that_left_is_taken_again_on_any_core() {
    run(async {
        let server = Server::start(2);
        let first = server.device(0, "xx/acme/4711", 3).await;
        until(|| server.relay(0).stats().devices_verified == 1).await;
        first.close(session_error::NO_ERROR, "bye");
        until(|| server.relay(0).stats().sessions == 0).await;
        // Its register entry went with it: even the same connect count
        // is no older session now.
        let again = server.device(1, "xx/acme/4711", 3).await;
        until(|| server.relay(1).stats().devices_verified == 1).await;
        assert!(closed_within(&again, Duration::from_millis(200))
            .await
            .is_none());
    })
    .await;
}

#[tokio::test]
async fn a_device_that_moves_to_another_core_is_let_go_once_it_carries_no_call() {
    // A device that asks to move make before break and lands on
    // another core keeps its older session there until its call is over;
    // with no call, it is ended at once.
    run(async {
        let server = Server::start(2);
        let first = server.device(0, "xx/acme/4711", 1).await;
        until(|| server.relay(0).stats().devices_verified == 1).await;
        let leaf = server.issuer.client("xx/acme/4711").unwrap();
        let moving = vec![count(2), moqt::KeyValue::Int(moqt_location::MOVE_OPTION, 1)];
        let second = server.session(1, &leaf, moving).await;
        let ended = closed_within(&first, Duration::from_secs(2)).await;
        assert_eq!(closed_with(ended), session_error::NO_ERROR);
        assert_eq!(server.relay(0).stats().devices_moved, 1);
        assert!(second.connection().close_reason().is_none());
    })
    .await;
}

#[tokio::test]
async fn devices_of_different_names_on_different_cores_stay() {
    run(async {
        let server = Server::start(2);
        let a = server.device(0, "xx/acme/1", 1).await;
        let b = server.device(1, "xx/acme/2", 1).await;
        until(|| server.relay(1).stats().devices_verified == 1).await;
        for session in [&a, &b] {
            assert!(closed_within(session, Duration::from_millis(100))
                .await
                .is_none());
        }
    })
    .await;
}

/// The register is asked before an older session on this core is
/// touched. A connect it refuses, as a newer session is on another core,
/// ends nothing here; before, it had already closed the older one here.
#[tokio::test]
async fn a_connect_the_register_refuses_ends_nothing_here() {
    run(async {
        let server = Server::start(2);
        let name = "xx/acme/4711";
        let leaf = server.issuer.client(name).unwrap();
        let oldest = server.device(0, name, 5).await;
        until(|| server.relay(0).stats().devices_verified == 1).await;
        // The device moves to the other core, make before break: its
        // session here is let go once it carries no call, not at once.
        let moving = moqt::KeyValue::Int(moqt_location::MOVE_OPTION, 1);
        let _newest = server.session(1, &leaf, vec![count(9), moving]).await;
        until(|| server.relay(1).stats().devices_verified == 1).await;
        // A connect between the two comes here: refused by the register.
        let between = server.device(0, name, 7).await;
        let ended = closed_within(&between, WAIT).await;
        assert_eq!(closed_with(ended), session_error::UNAUTHORIZED);
        let stats = server.relay(0).stats();
        assert_eq!(stats.devices_replaced, 0, "the older session was ended");
        assert_eq!(stats.devices_older, 1);
        assert!(oldest.connection().close_reason().is_none());
    })
    .await;
}
