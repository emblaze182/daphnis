//! Shutting a relay down, as for maintenance or a restart, over real QUIC
//! on loopback: a location server, core relays c1 and c2 that find
//! devices through it and link to each other, l2 and l4 below c1, l3
//! below c2. Whoever was at the relay sees it go at once, the location
//! service forgets what was behind it, nothing reconnects, and its port
//! is free again.

use moqt::session::Role;
use moqt::{Namespace, Parameters};
use moqt_location::lookup::{self, LookupClient};
use moqt_location::{device_options, LocationServer};
use moqt_quic::{client_config, implementation_option, server_config, transport, Session};
use moqt_relay::{Limits, Locator, Relay};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::Endpoint;
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::task::{spawn_local, LocalSet};

const WAIT: Duration = Duration::from_secs(10);

async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(WAIT, future).await.expect("timed out")
}

async fn until(check: impl Fn() -> bool) {
    within(async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
}

async fn run<F: Future>(test: F) -> F::Output {
    LocalSet::new().run_until(test).await
}

fn loopback() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

/// One certificate for every server here, so trust is simple.
struct Pki {
    certificate: CertificateDer<'static>,
    key: Vec<u8>,
}

impl Pki {
    fn new() -> Pki {
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        Pki {
            certificate: CertificateDer::from(generated.cert.der().to_vec()),
            key: generated.key_pair.serialize_der(),
        }
    }

    fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.clone()))
    }

    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.certificate.clone()).unwrap();
        roots
    }

    fn client(&self) -> quinn::ClientConfig {
        client_config(
            self.roots(),
            transport(64, 64, WAIT, Some(WAIT / 5)).unwrap(),
        )
        .unwrap()
    }

    fn server(&self) -> quinn::ServerConfig {
        let limits = transport(8, 8, WAIT, None).unwrap();
        server_config(vec![self.certificate.clone()], self.key(), limits).unwrap()
    }
}

/// A location server: where relays push, and where lookups are asked.
struct Locations {
    server: LocationServer,
    pushed: SocketAddr,
    lookups: SocketAddr,
}

fn location_server(pki: &Pki) -> Locations {
    let server = LocationServer::new();
    let pushed = Endpoint::server(pki.server(), loopback()).unwrap();
    let pushed_at = pushed.local_addr().unwrap();
    let lookups = Endpoint::server(
        lookup::server_config(vec![pki.certificate.clone()], pki.key()).unwrap(),
        loopback(),
    )
    .unwrap();
    let lookups_at = lookups.local_addr().unwrap();
    let serving = server.clone();
    spawn_local(async move { serving.serve(pushed).await });
    let serving = server.clone();
    spawn_local(async move { serving.serve_lookups(lookups, 100).await });
    Locations {
        server,
        pushed: pushed_at,
        lookups: lookups_at,
    }
}

/// A named relay on loopback. A core relay pushes its feed, with its
/// whole subtree, to the location server; a relay below reports through
/// its link.
struct Named {
    relay: Relay,
    address: SocketAddr,
}

fn relay(pki: &Pki, locations: Option<&Locations>, name: &str) -> Named {
    let endpoint = Endpoint::server(pki.server(), loopback()).unwrap();
    let address = endpoint.local_addr().unwrap();
    let relay = Relay::with_locations(Limits::default(), name);
    let serving = relay.clone();
    spawn_local(async move { serving.serve(endpoint).await });
    if let Some(locations) = locations {
        relay.push_locations(
            Endpoint::client(loopback()).unwrap(),
            pki.client(),
            &[locations.pushed],
            "localhost",
            Default::default(),
        );
    }
    Named { relay, address }
}

/// Links `below` under `above`.
async fn link(pki: &Pki, below: &Named, above: &Named) {
    let relay = below.relay.clone();
    let (config, address) = (pki.client(), above.address);
    spawn_local(async move {
        let endpoint = Endpoint::client(loopback()).unwrap();
        let _ = relay
            .connect_upstream(&endpoint, config, address, "localhost")
            .await;
    });
    until(|| below.relay.upstream_connected()).await;
}

/// Lets a core relay find devices elsewhere, with the others as peers.
fn locator(pki: &Pki, locations: &Locations, core: &Named, peers: &[(&str, &Named)]) {
    let lookups = LookupClient::new(
        Endpoint::client(loopback()).unwrap(),
        lookup::client_config(pki.roots()).unwrap(),
        vec![locations.lookups],
        "localhost",
    );
    let peers: HashMap<String, SocketAddr> = peers
        .iter()
        .map(|(name, relay)| (name.to_string(), relay.address))
        .collect();
    core.relay.set_locator(Locator {
        lookups,
        peers,
        endpoint: Endpoint::client(loopback()).unwrap(),
        config: pki.client(),
        server_name: "localhost".to_string(),
    });
}

/// A device at a relay, named in its SETUP (the relays here check no
/// certificates).
async fn device(pki: &Pki, at: &Named, name: &str) -> Session {
    let connection = Endpoint::client(loopback())
        .unwrap()
        .connect_with(pki.client(), at.address, "localhost")
        .unwrap()
        .await
        .unwrap();
    let mut options = device_options(name.as_bytes(), moqt_location::next_connect_count(0));
    options.push(implementation_option());
    within(Session::start(connection, Role::Client, options))
        .await
        .unwrap()
}

fn ns(name: &str) -> Namespace {
    Namespace::new(name.split('/'))
}

fn waiting() -> Parameters {
    Parameters {
        rendezvous_timeout: Some(1 << 40),
        ..Parameters::default()
    }
}

/// The network: a location server; core relays c1 and c2, each finding
/// devices and knowing the other; l2 and l4 below c1, l3 below c2.
struct Network {
    pki: Pki,
    locations: Locations,
    c1: Named,
    c2: Named,
    l2: Named,
    l3: Named,
    l4: Named,
}

async fn network() -> Network {
    let pki = Pki::new();
    let locations = location_server(&pki);
    // Only the core relays connect to the location server.
    let c1 = relay(&pki, Some(&locations), "c1");
    let c2 = relay(&pki, Some(&locations), "c2");
    locator(&pki, &locations, &c1, &[("c2", &c2)]);
    locator(&pki, &locations, &c2, &[("c1", &c1)]);
    let l2 = relay(&pki, None, "l2");
    let l3 = relay(&pki, None, "l3");
    let l4 = relay(&pki, None, "l4");
    link(&pki, &l2, &c1).await;
    link(&pki, &l3, &c2).await;
    link(&pki, &l4, &c1).await;
    // The location service knows the relays below.
    until(|| locations.server.stats().devices == 3).await;
    Network {
        pki,
        locations,
        c1,
        c2,
        l2,
        l3,
        l4,
    }
}

/// The callee at l2 waits for a caller's track.
fn wait_for(callee: &Session, caller: &str) {
    let (callee, namespace) = (callee.clone(), ns(caller));
    spawn_local(async move {
        let _ = callee
            .subscribe(namespace, b"to-a".to_vec(), waiting())
            .await;
    });
}

/// Whether a UDP socket can take the address again.
fn port_free(address: SocketAddr) -> bool {
    std::net::UdpSocket::bind(address).is_ok()
}

#[tokio::test]
async fn a_local_relay_that_shuts_down_lets_everyone_go_at_once() {
    run(async {
        let net = network().await;
        let device_at_l3 = device(&net.pki, &net.l3, "xx/acme/site7/b").await;
        until(|| net.locations.server.locate(b"xx/acme/site7/b").is_some()).await;
        let callee = device(&net.pki, &net.l2, "xx/acme/site7/a").await;
        wait_for(&callee, "xx/acme/site7/b");
        until(|| net.c2.relay.stats().waiting == 1).await;

        let started = std::time::Instant::now();
        net.l3.relay.shutdown();
        assert!(net.l3.relay.is_shut_down());
        // The device hears at once why its session closed.
        let reason = within(device_at_l3.closed()).await;
        assert!(reason.contains("relay shutting down"), "{reason}");
        let closed = started.elapsed();
        assert!(closed < Duration::from_millis(500), "{closed:?}");
        // c2 loses l3 and everything behind it; the location service
        // forgets the device and l3.
        until(|| net.locations.server.lookup(b"xx/acme/site7/b").is_none()).await;
        until(|| {
            net.locations
                .server
                .lookup(&moqt_location::relay_entry(b"l3"))
                .is_none()
        })
        .await;
        // c2 stops waiting for a device that is gone: the callee's core
        // relay was sent away and waits at home.
        until(|| net.c2.relay.stats().waiting == 0).await;
        // Nothing comes back, and the port is free.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!net.l3.relay.upstream_connected());
        assert_eq!(net.c2.relay.stats().sessions, 1, "only c1 as a peer");
        until(|| port_free(net.l3.address)).await;
        let _ = (&net.c1, &net.l4);
    })
    .await;
}

#[tokio::test]
async fn a_core_relay_that_shuts_down_takes_its_subtree_off_the_map() {
    run(async {
        let net = network().await;
        let below = device(&net.pki, &net.l3, "xx/acme/site7/b").await;
        let direct = device(&net.pki, &net.c2, "xx/acme/site7/c").await;
        until(|| net.locations.server.locate(b"xx/acme/site7/c").is_some()).await;
        until(|| net.locations.server.locate(b"xx/acme/site7/b").is_some()).await;
        // c1 links to c2 as a peer for a callee that waits for b.
        let callee = device(&net.pki, &net.l2, "xx/acme/site7/a").await;
        wait_for(&callee, "xx/acme/site7/b");
        until(|| net.c2.relay.stats().waiting == 1).await;

        net.c2.relay.shutdown();
        let reason = within(direct.closed()).await;
        assert!(reason.contains("relay shutting down"), "{reason}");
        // l3 loses its link; its own device stays connected to it.
        until(|| !net.l3.relay.upstream_connected()).await;
        assert!(below.connection().close_reason().is_none());
        // The location service drops c2's whole subtree.
        until(|| net.locations.server.lookup(b"xx/acme/site7/c").is_none()).await;
        until(|| net.locations.server.locate(b"xx/acme/site7/b").is_none()).await;
        // c1's callee keeps waiting, at home.
        until(|| net.c1.relay.stats().waiting == 1).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(net.c2.relay.stats().sessions, 0);
        until(|| port_free(net.c2.address)).await;
    })
    .await;
}

/// Measurement, not run by default: `DEVICES` devices (200 unless set) at
/// l3, which shuts down. Prints how long until every device has heard it
/// go, and until the location service has forgotten all of them, over 3
/// rounds. `cargo test --release -p moqt-relay --test shutdown --
/// --ignored --nocapture`
#[tokio::test]
#[ignore]
async fn measure_a_shutdown() {
    run(async {
        let devices: usize = std::env::var("DEVICES")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(200);
        for round in 0..3 {
            let net = network().await;
            let mut sessions = Vec::new();
            for number in 0..devices {
                sessions.push(device(&net.pki, &net.l3, &format!("xx/acme/r{round}/d{number}")).await);
            }
            until(|| net.locations.server.stats().devices as usize == 3 + devices).await;
            let started = std::time::Instant::now();
            net.l3.relay.shutdown();
            for session in &sessions {
                within(session.closed()).await;
            }
            let closed = started.elapsed();
            within(async {
                while net.locations.server.stats().devices as usize > 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await;
            let forgotten = started.elapsed();
            println!(
                "RESULT round={round} devices={devices} all_closed_ms={:.1} location_forgotten_ms={:.1}",
                closed.as_secs_f64() * 1e3,
                forgotten.as_secs_f64() * 1e3,
            );
            let _ = (&net.c1, &net.c2, &net.l2, &net.l4);
        }
    })
    .await;
}
