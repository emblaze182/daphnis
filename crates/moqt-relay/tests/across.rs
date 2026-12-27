//! Device to device across the relay network, over real QUIC
//! on loopback: a location server, two core relays that find devices
//! through it and link to each other, and local relays below them.

use moqt::session::Role;
use moqt::{
    KeyValue, Message, Namespace, ObjectContent, Parameters, SubgroupHeader, SubgroupId,
    SubgroupObject,
};
use moqt_location::lookup::{self, LookupClient};
use moqt_location::{device_options, Addresses, Feed, LocationServer};
use moqt_quic::{
    client_config, implementation_option, server_config, transport, Request, Responder, Session,
    SubgroupWriter,
};
use moqt_relay::links::{HopRules, Link};
use moqt_relay::{Limits, Locator, Relay};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::Endpoint;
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
    relay_at(pki, locations, name, |address| Addresses {
        internal: vec![address],
        public: Vec::new(),
    })
}

/// One that says it is reached at what `says` makes of its address.
fn relay_at(
    pki: &Pki,
    locations: Option<&Locations>,
    name: &str,
    says: impl Fn(SocketAddr) -> Addresses,
) -> Named {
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
            says(address),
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

/// Lets a core relay find devices elsewhere.
fn locator(pki: &Pki, locations: &Locations, core: &Named) {
    let lookups = LookupClient::new(
        Endpoint::client(loopback()).unwrap(),
        lookup::client_config(pki.roots()).unwrap(),
        vec![locations.lookups],
        "localhost",
    );
    core.relay.set_locator(Locator {
        lookups,
        own: None,
        endpoint: Endpoint::client(loopback()).unwrap(),
        config: pki.client(),
        server_name: "localhost".to_string(),
        across: Vec::new(),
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

async fn signal(session: &Session, track_alias: u64, bytes: &[u8]) {
    let header = SubgroupHeader {
        track_alias,
        group: 0,
        subgroup: SubgroupId::Zero,
        priority: None,
        has_properties: false,
        end_of_group: true,
        first_object: true,
    };
    let mut writer = within(session.open_subgroup(header)).await.unwrap();
    let object = SubgroupObject {
        object: 0,
        properties: None,
        content: ObjectContent::Payload(bytes),
    };
    writer.write(&object).await.unwrap();
    writer.finish();
}

async fn received(session: &Session) -> Vec<u8> {
    let mut stream = within(session.accept_subgroup()).await.unwrap();
    let object = within(stream.next()).await.unwrap().unwrap();
    match object.object.content {
        ObjectContent::Payload(bytes) => bytes.to_vec(),
        other => panic!("not a payload: {other:?}"),
    }
}

/// The network: a location server; core relays c1 and c2, each finding
/// devices; l2 and l4 below c1, l3 below c2.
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
    locator(&pki, &locations, &c1);
    locator(&pki, &locations, &c2);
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

/// The callee waits for the caller's track to it; returns the waiting
/// subscription.
fn wait_for_caller(
    callee: &Session,
    caller: &str,
) -> tokio::task::JoinHandle<Result<moqt_quic::Subscription, moqt_quic::Error>> {
    let callee = callee.clone();
    let namespace = ns(caller);
    spawn_local(async move {
        callee
            .subscribe(namespace, b"to-a".to_vec(), waiting())
            .await
    })
}

async fn publish_to_callee(caller: &Session, name: &str) -> moqt_quic::Publication {
    within(caller.publish(
        ns(name),
        b"to-a".to_vec(),
        6,
        Parameters::default(),
        vec![KeyValue::Int(0x3800, 7)],
    ))
    .await
    .unwrap()
}

#[tokio::test]
async fn a_device_under_another_core_relay_is_found_and_reached() {
    run(async {
        let net = network().await;
        let caller_name = "xx/acme/site7/b";
        let caller = device(&net.pki, &net.l3, caller_name).await;
        until(|| {
            net.locations
                .server
                .locate(caller_name.as_bytes())
                .is_some_and(|located| &*located.relay == "c2")
        })
        .await;
        let local = net.locations.server.locate(caller_name.as_bytes()).unwrap();
        assert_eq!(local.local.as_deref(), Some("l3"));

        let callee = device(&net.pki, &net.l2, "xx/acme/site7/a").await;
        let held = wait_for_caller(&callee, caller_name);
        // c1 finds the caller at c2, links there, and waits there.
        until(|| net.c2.relay.stats().waiting == 1).await;

        let _publication = publish_to_callee(&caller, caller_name).await;
        let _subscription = within(held).await.unwrap().unwrap();
        signal(&caller, 6, b"hello from afar").await;
        assert_eq!(received(&callee).await, b"hello from afar");
        let _ = &net.c1;
    })
    .await;
}

/// The location service says where the device is and how its core relay is
/// reached. `says` is what the caller's relay tells it of its address.
async fn reached_where_it_says(says: impl Fn(SocketAddr) -> Addresses) {
    run(async {
        let pki = Pki::new();
        let locations = location_server(&pki);
        let c1 = relay(&pki, Some(&locations), "c1");
        let c2 = relay_at(&pki, Some(&locations), "c2", says);
        locator(&pki, &locations, &c1);
        locator(&pki, &locations, &c2);
        let caller_name = "xx/acme/site7/b";
        let caller = device(&pki, &c2, caller_name).await;
        let callee = device(&pki, &c1, "xx/acme/site7/a").await;
        until(|| locations.server.stats().devices == 2).await;
        let held = wait_for_caller(&callee, caller_name);
        // c1 finds the caller at c2, links there, and waits there.
        until(|| c2.relay.stats().waiting == 1).await;
        let _publication = publish_to_callee(&caller, caller_name).await;
        let _subscription = within(held).await.unwrap().unwrap();
        signal(&caller, 6, b"hello from afar").await;
        assert_eq!(received(&callee).await, b"hello from afar");
    })
    .await;
}

#[tokio::test]
async fn a_core_relay_is_reached_at_its_address() {
    reached_where_it_says(|address| Addresses {
        internal: vec![address],
        public: Vec::new(),
    })
    .await;
}

/// The relay listens on all it has and names no address: the location server
/// sees where it is.
#[tokio::test]
async fn a_core_relay_that_names_no_address_is_reached_where_it_is_seen() {
    reached_where_it_says(|address| Addresses {
        internal: vec![([0, 0, 0, 0], address.port()).into()],
        public: Vec::new(),
    })
    .await;
}

/// Behind the first address nobody answers, as behind an internal one asked
/// from outside: the next is tried.
#[tokio::test]
async fn a_core_relay_is_reached_at_the_address_that_answers() {
    let silent = std::net::UdpSocket::bind(loopback()).unwrap();
    let nobody = silent.local_addr().unwrap();
    reached_where_it_says(|address| Addresses {
        internal: vec![nobody],
        public: vec![address],
    })
    .await;
}

/// The last of as many addresses as a relay may give has its try too.
#[tokio::test]
async fn a_core_relay_is_reached_at_the_last_of_many_addresses() {
    let silent = [(); 2 * moqt_location::MAX_ADDRESSES - 1]
        .map(|()| std::net::UdpSocket::bind(loopback()).unwrap());
    let nobody = silent.each_ref().map(|socket| socket.local_addr().unwrap());
    let (internal, public) = nobody.split_at(moqt_location::MAX_ADDRESSES);
    reached_where_it_says(|address| Addresses {
        internal: internal.to_vec(),
        public: [public, &[address]].concat(),
    })
    .await;
}

/// Many tracks wait for devices at a core relay that does not answer. Once
/// the devices are at another one each is found there soon: the waits for
/// the silent one do not add up.
#[tokio::test]
async fn devices_that_left_a_silent_core_relay_are_all_found_soon() {
    run(async {
        let pki = Pki::new();
        let locations = location_server(&pki);
        let silent = std::net::UdpSocket::bind(loopback()).unwrap();
        let nobody = silent.local_addr().unwrap();
        let c1 = relay(&pki, Some(&locations), "c1");
        let c2 = relay_at(&pki, Some(&locations), "c2", |_| Addresses {
            internal: vec![nobody],
            public: Vec::new(),
        });
        let c3 = relay(&pki, Some(&locations), "c3");
        locator(&pki, &locations, &c1);
        let callee = device(&pki, &c1, "xx/acme/site7/a").await;
        let names: Vec<String> = (0..12).map(|n| format!("xx/acme/site7/b{n}")).collect();
        let mut callers = Vec::new();
        for name in &names {
            callers.push(device(&pki, &c2, name).await);
        }
        until(|| locations.server.stats().devices == 1 + names.len() as u64).await;
        let _held: Vec<_> = names
            .iter()
            .map(|name| wait_for_caller(&callee, name))
            .collect();
        until(|| c1.relay.stats().waiting == names.len() as u64).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        for (caller, name) in callers.iter_mut().zip(&names) {
            *caller = device(&pki, &c3, name).await;
        }
        until(|| c3.relay.stats().waiting == names.len() as u64).await;
    })
    .await;
}

#[tokio::test]
async fn a_device_that_appears_later_is_found_when_it_does() {
    run(async {
        let net = network().await;
        let caller_name = "xx/acme/site7/b";
        let callee = device(&net.pki, &net.l2, "xx/acme/site7/a").await;
        let held = wait_for_caller(&callee, caller_name);
        until(|| net.c1.relay.stats().waiting == 1).await;

        // The caller connects only now; the waiting lookup answers.
        let caller = device(&net.pki, &net.l3, caller_name).await;
        until(|| net.c2.relay.stats().waiting == 1).await;
        let _publication = publish_to_callee(&caller, caller_name).await;
        let _subscription = within(held).await.unwrap().unwrap();
        signal(&caller, 6, b"just arrived").await;
        assert_eq!(received(&callee).await, b"just arrived");
    })
    .await;
}

#[tokio::test]
async fn a_device_under_the_same_core_relay_is_reached_from_below() {
    run(async {
        let net = network().await;
        let caller_name = "xx/acme/site7/b";
        let caller = device(&net.pki, &net.l4, caller_name).await;
        until(|| {
            net.locations
                .server
                .locate(caller_name.as_bytes())
                .is_some_and(|located| &*located.relay == "c1")
        })
        .await;
        let callee = device(&net.pki, &net.l2, "xx/acme/site7/a").await;
        let held = wait_for_caller(&callee, caller_name);
        until(|| net.c1.relay.stats().waiting == 1).await;
        // c1 found the caller here: no link to c2, the track comes from
        // below.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(net.c2.relay.stats().sessions, 1, "only l3 at c2");

        let _publication = publish_to_callee(&caller, caller_name).await;
        let _subscription = within(held).await.unwrap().unwrap();
        signal(&caller, 6, b"same building").await;
        assert_eq!(received(&callee).await, b"same building");
    })
    .await;
}

#[tokio::test]
async fn devices_below_reach_the_location_service_only_through_the_links() {
    run(async {
        let net = network().await;
        // l3 holds one session: its link up; nothing to the location server.
        let b = device(&net.pki, &net.l3, "xx/acme/site7/b").await;
        until(|| {
            net.locations
                .server
                .locate(b"xx/acme/site7/b")
                .is_some_and(|located| &*located.relay == "c2")
        })
        .await;
        // The device leaves: the line goes, through l3 and c2.
        drop(b);
        until(|| net.locations.server.lookup(b"xx/acme/site7/b").is_none()).await;

        // A local relay that disconnects takes its devices with it.
        let _d = device(&net.pki, &net.l4, "xx/acme/site7/d").await;
        until(|| net.locations.server.lookup(b"xx/acme/site7/d").is_some()).await;
        net.l4.relay.close_upstream();
        until(|| net.locations.server.lookup(b"xx/acme/site7/d").is_none()).await;
        until(|| {
            net.locations
                .server
                .lookup(&moqt_location::relay_entry(b"l4"))
                .is_none()
        })
        .await;
    })
    .await;
}

/// A chain of relays hung below `top`, each linked to the one before;
/// the last is where devices connect. Waits until the location server
/// knows every relay of the chain.
async fn chain(net: &Network, top: &Named, names: &[&str]) -> Vec<Named> {
    let mut chain: Vec<Named> = Vec::new();
    for name in names {
        let below = relay(&net.pki, None, name);
        link(&net.pki, &below, chain.last().unwrap_or(top)).await;
        chain.push(below);
    }
    for name in names {
        let entry = moqt_location::relay_entry(name.as_bytes());
        until(|| net.locations.server.lookup(&entry).is_some()).await;
    }
    chain
}

/// Whether the location server places `device` at core relay `top`,
/// connected to relay `local`.
fn placed(net: &Network, device: &str, top: &str, local: &str) -> bool {
    net.locations
        .server
        .locate(device.as_bytes())
        .is_some_and(|located| &*located.relay == top && located.local.as_deref() == Some(local))
}

#[tokio::test]
async fn a_device_at_the_bottom_of_a_long_chain_is_found_at_its_top() {
    run(async {
        let net = network().await;
        // On-premises relay p1, below access relay x1, below aggregation
        // relay a1, below core relay c1.
        let chain = chain(&net, &net.c1, &["a1", "x1", "p1"]).await;
        let device_name = "xx/acme/site9/e";
        let e = device(&net.pki, &chain[2], device_name).await;
        until(|| placed(&net, device_name, "c1", "p1")).await;
        // Each relay is known at the one above it.
        for (relay, above) in [("p1", "x1"), ("x1", "a1"), ("a1", "c1")] {
            let entry = moqt_location::relay_entry(relay.as_bytes());
            let found = net.locations.server.lookup(&entry).unwrap();
            assert_eq!(&*found.relay, above, "{relay}");
        }
        // Its departure travels the whole chain up.
        drop(e);
        until(|| {
            net.locations
                .server
                .lookup(device_name.as_bytes())
                .is_none()
        })
        .await;
    })
    .await;
}

#[tokio::test]
async fn a_call_runs_between_the_bottoms_of_two_long_chains() {
    run(async {
        let net = network().await;
        let left = chain(&net, &net.c1, &["a1", "x1", "p1"]).await;
        let right = chain(&net, &net.c2, &["a2", "p2"]).await;
        let caller_name = "xx/acme/site9/b";
        let caller = device(&net.pki, &right[1], caller_name).await;
        until(|| placed(&net, caller_name, "c2", "p2")).await;

        let callee = device(&net.pki, &left[2], "xx/acme/site9/a").await;
        let held = wait_for_caller(&callee, caller_name);
        // The subscription climbs p1, x1, a1 to c1, which finds the caller
        // at c2 and waits there.
        until(|| net.c2.relay.stats().waiting == 1).await;
        let _publication = publish_to_callee(&caller, caller_name).await;
        let _subscription = within(held).await.unwrap().unwrap();
        signal(&caller, 6, b"seven relays apart").await;
        assert_eq!(received(&callee).await, b"seven relays apart");
    })
    .await;
}

#[tokio::test]
async fn a_middle_relay_moving_to_another_core_relay_takes_its_subtree_along() {
    run(async {
        let net = network().await;
        let chain = chain(&net, &net.c1, &["a1", "x1", "p1"]).await;
        let device_name = "xx/acme/site9/e";
        let _e = device(&net.pki, &chain[2], device_name).await;
        until(|| placed(&net, device_name, "c1", "p1")).await;

        // a1 loses c1: everything below it goes from the location server.
        chain[0].relay.close_upstream();
        until(|| {
            net.locations
                .server
                .lookup(device_name.as_bytes())
                .is_none()
        })
        .await;
        for relay in ["a1", "x1", "p1"] {
            let entry = moqt_location::relay_entry(relay.as_bytes());
            until(|| net.locations.server.lookup(&entry).is_none()).await;
        }
        // a1 fails over to c2: its whole subtree is back, now under c2.
        link(&net.pki, &chain[0], &net.c2).await;
        until(|| placed(&net, device_name, "c2", "p1")).await;
    })
    .await;
}

#[tokio::test]
async fn a_lower_link_that_breaks_and_returns_loses_and_restores_only_its_part() {
    run(async {
        let net = network().await;
        let chain = chain(&net, &net.c1, &["a1", "x1", "p1"]).await;
        let deep = "xx/acme/site9/e";
        let middle = "xx/acme/site9/f";
        let _e = device(&net.pki, &chain[2], deep).await;
        let _f = device(&net.pki, &chain[1], middle).await;
        until(|| placed(&net, deep, "c1", "p1")).await;
        until(|| placed(&net, middle, "c1", "x1")).await;

        // p1 loses x1: only p1's part goes.
        chain[2].relay.close_upstream();
        until(|| net.locations.server.lookup(deep.as_bytes()).is_none()).await;
        assert!(placed(&net, middle, "c1", "x1"));
        link(&net.pki, &chain[2], &chain[1]).await;
        until(|| placed(&net, deep, "c1", "p1")).await;
        assert!(placed(&net, middle, "c1", "x1"));
    })
    .await;
}

/// Measurement, not run by default: `CALLS` calls one after another
/// between devices under different core relays. Prints the time from the
/// callee's subscription to its arrival, waiting, at the caller's core
/// relay (lookup, the link between core relays on the first call, the
/// subscription), and from the caller's publish to the callee's
/// subscription being confirmed. `cargo test --release -p moqt-relay
/// --test across -- --ignored --nocapture`
#[tokio::test]
#[ignore]
async fn measure_calls_across_core_relays() {
    run(async {
        let calls: u32 = std::env::var("CALLS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(200);
        let net = network().await;
        let mut setups = Vec::new();
        let mut completions = Vec::new();
        for call in 0..calls {
            let caller_name = format!("xx/acme/site7/b{call}");
            let caller = device(&net.pki, &net.l3, &caller_name).await;
            until(|| net.locations.server.locate(caller_name.as_bytes()).is_some()).await;
            let callee = device(&net.pki, &net.l2, &format!("xx/acme/site7/a{call}")).await;
            let before = net.c2.relay.stats().waiting;
            let started = std::time::Instant::now();
            let held = wait_for_caller(&callee, &caller_name);
            within(async {
                while net.c2.relay.stats().waiting == before {
                    tokio::task::yield_now().await;
                }
            })
            .await;
            setups.push(started.elapsed().as_secs_f64() * 1e6);
            let started = std::time::Instant::now();
            let _publication = publish_to_callee(&caller, &caller_name).await;
            let _subscription = within(held).await.unwrap().unwrap();
            completions.push(started.elapsed().as_secs_f64() * 1e6);
        }
        let first = setups[0];
        let mut later = setups[1..].to_vec();
        later.sort_by(f64::total_cmp);
        completions.sort_by(f64::total_cmp);
        let at = |sorted: &[f64], fraction: f64| sorted[((sorted.len() - 1) as f64 * fraction) as usize];
        println!(
            "RESULT calls={calls} first_setup_us={first:.0} setup_p50_us={:.0} setup_p99_us={:.0} complete_p50_us={:.0} complete_p99_us={:.0} peers_at_c2={}",
            at(&later, 0.5),
            at(&later, 0.99),
            at(&completions, 0.5),
            at(&completions, 0.99),
            net.c2.relay.stats().sessions,
        );
    })
    .await;
}

/// Measurement, not run by default: what reporting through a core relay
/// costs. Prints the time from a device's session to its line at
/// the location server, once the session is up, for a device at a core relay and one behind a
/// local relay, and how long the location server takes to have all
/// `DEVICES` devices of a local relay again after its link comes back.
/// `cargo test --release -p moqt-relay --test across -- --ignored
/// --nocapture measure_reporting`
#[tokio::test]
#[ignore]
async fn measure_reporting_through_a_core_relay() {
    run(async {
        let devices: usize = std::env::var("DEVICES")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(2000);
        let net = network().await;
        let at = |sorted: &[f64], fraction: f64| sorted[((sorted.len() - 1) as f64 * fraction) as usize];
        let times = |relay: &'static str| {
            let net = &net;
            async move {
                let named = if relay == "c2" { &net.c2 } else { &net.l3 };
                let mut taken = Vec::new();
                for number in 0..200 {
                    let name = format!("xx/acme/{relay}/t{number}");
                    let session = device(&net.pki, named, &name).await;
                    let started = std::time::Instant::now();
                    within(async {
                        while net.locations.server.lookup(name.as_bytes()).is_none() {
                            tokio::task::yield_now().await;
                        }
                    })
                    .await;
                    taken.push(started.elapsed().as_secs_f64() * 1e6);
                    drop(session);
                }
                taken.sort_by(f64::total_cmp);
                taken
            }
        };
        let direct = times("c2").await;
        let below = times("l3").await;
        println!(
            "RESULT arrival_at_core_p50_us={:.0} p99_us={:.0} arrival_below_p50_us={:.0} p99_us={:.0}",
            at(&direct, 0.5),
            at(&direct, 0.99),
            at(&below, 0.5),
            at(&below, 0.99),
        );

        let mut sessions = Vec::new();
        for number in 0..devices {
            sessions.push(device(&net.pki, &net.l3, &format!("xx/acme/many/d{number}")).await);
        }
        let here = || net.locations.server.stats().devices as usize;
        // The three relays below and their devices.
        let all = 3 + devices;
        until(|| here() == all).await;
        net.l3.relay.close_upstream();
        until(|| here() + devices < all).await;
        let gone = here();
        let started = std::time::Instant::now();
        link(&net.pki, &net.l3, &net.c2).await;
        within(async {
            while here() < all {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let taken = started.elapsed();
        println!(
            "RESULT devices={devices} lines_gone={} catch_up_ms={:.1} per_line_us={:.2}",
            all - gone,
            taken.as_secs_f64() * 1e3,
            taken.as_secs_f64() * 1e6 / devices as f64,
        );
        drop(sessions);
    })
    .await;
}

/// A peer that does not answer holds up only what is looked for there: a
/// device at a live peer is found at once meanwhile.
#[tokio::test]
async fn a_silent_peer_holds_up_nothing_else() {
    run(async {
        let pki = Pki::new();
        let locations = location_server(&pki);
        let c1 = relay(&pki, Some(&locations), "c1");
        let c2 = relay(&pki, Some(&locations), "c2");
        // Nobody answers where c9 is said to be, as at a core relay that
        // died without a word.
        let silent = std::net::UdpSocket::bind(loopback()).unwrap();
        let nobody = silent.local_addr().unwrap();
        let c9 = relay_at(&pki, Some(&locations), "c9", |_| Addresses {
            internal: vec![nobody],
            public: Vec::new(),
        });
        locator(&pki, &locations, &c1);
        let (far, near) = ("xx/acme/site9/x", "xx/acme/site2/y");
        let _far = device(&pki, &c9, far).await;
        let _near = device(&pki, &c2, near).await;
        until(|| {
            locations.server.locate(far.as_bytes()).is_some()
                && locations.server.locate(near.as_bytes()).is_some()
        })
        .await;

        let asker = device(&pki, &c1, "xx/acme/site1/a").await;
        let _stuck = wait_for_caller(&asker, far);
        // c1 is linking to the silent peer now.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let started = tokio::time::Instant::now();
        let _found = wait_for_caller(&asker, near);
        until(|| c2.relay.stats().waiting == 1).await;
        let took = started.elapsed();
        assert!(took < Duration::from_secs(1), "found after {took:?}");
    })
    .await;
}

/// A relay with a link to each core relay hops to c2, loses that link while
/// the old one still drains, and goes on over the old one. The location
/// service knew it at c2 last: it hears that it is at c1 again.
#[tokio::test]
async fn a_relay_that_returns_to_the_link_it_left_is_placed_there_again() {
    run(async {
        let net = network().await;
        let l5 = relay(&net.pki, None, "l5");
        let link = |name: &str, above: &Named| Link {
            name: name.to_string(),
            endpoint: Endpoint::client(loopback()).unwrap(),
            config: net.pki.client(),
            address: above.address,
            server_name: "localhost".to_string(),
            quiet: None,
        };
        let rules = HopRules {
            // The old link is still there when the new one breaks.
            drain: Duration::from_secs(5),
            ..HopRules::default()
        };
        let links = vec![link("to-c1", &net.c1), link("to-c2", &net.c2)];
        l5.relay.hold_links(links, rules);
        let up = || l5.relay.links().iter().all(|link| link.up);
        until(up).await;
        let name = "xx/acme/site7/e";
        let _device = device(&net.pki, &l5, name).await;
        let first = l5.relay.links().iter().position(|link| link.active);
        let (at, to, other) = match first {
            Some(0) => ("c1", "to-c2", "c2"),
            _ => ("c2", "to-c1", "c1"),
        };
        until(|| placed(&net, name, at, "l5")).await;
        assert!(l5.relay.hop_to(to));
        until(|| placed(&net, name, other, "l5")).await;
        assert!(l5.relay.close_link(to));
        until(|| placed(&net, name, at, "l5")).await;
        // Nor does it go again once all that the other knew is gone.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(placed(&net, name, at, "l5"));
    })
    .await;
}

/// Two core relays are each told that a device is at the other, by location
/// servers that have not heard yet where it went. Neither waits for the
/// other's answer, which would wait for its own: both find the device where
/// it appears. Many tracks, as only one that both ask for at once is at stake.
#[tokio::test]
async fn two_core_relays_that_send_each_other_for_a_device_find_it() {
    run(async {
        let pki = Pki::new();
        let name = "xx/acme/site7/d";
        let (c1, c2) = (relay(&pki, None, "c1"), relay(&pki, None, "c2"));
        let (mut known, mut old) = (Vec::new(), Vec::new());
        for (asks, other, called) in [(&c1, &c2, "c2"), (&c2, &c1, "c1")] {
            let locations = location_server(&pki);
            // What is left of the time when the device was there.
            let before = relay_at(&pki, Some(&locations), called, |_| Addresses {
                internal: vec![other.address],
                public: Vec::new(),
            });
            let was = device(&pki, &before, name).await;
            until(|| locations.server.lookup(name.as_bytes()).is_some()).await;
            locator(&pki, &locations, asks);
            known.push(locations);
            old.push((before, was));
        }
        const TRACKS: u8 = 20;
        let (mut sessions, mut held) = (Vec::new(), Vec::new());
        for at in [&c1, &c2] {
            let session = device(&pki, at, "xx/acme/site7/a").await;
            for track in 0..TRACKS {
                let session = session.clone();
                held.push(spawn_local(async move {
                    session.subscribe(ns(name), vec![track], waiting()).await
                }));
            }
            sessions.push(session);
        }
        // Time enough for each to have asked the other.
        tokio::time::sleep(Duration::from_millis(700)).await;
        let c3 = relay(&pki, None, "c3");
        let addresses = Addresses {
            internal: vec![c3.address],
            public: Vec::new(),
        };
        let pushed: Vec<SocketAddr> = known.iter().map(|locations| locations.pushed).collect();
        let endpoint = Endpoint::client(loopback()).unwrap();
        c3.relay
            .push_locations(endpoint, pki.client(), &pushed, "localhost", addresses);
        let now = device(&pki, &c3, name).await;
        until(|| c3.relay.stats().waiting == u64::from(TRACKS)).await;
        let mut published = Vec::new();
        for track in 0..TRACKS {
            let alias = 6 + u64::from(track);
            let publishing =
                now.publish(ns(name), vec![track], alias, Parameters::default(), vec![]);
            published.push(within(publishing).await.unwrap());
        }
        let mut subscriptions = Vec::new();
        for subscribing in held {
            subscriptions.push(within(subscribing).await.unwrap().unwrap());
        }
    })
    .await;
}

/// The right time, 100 s ahead of this machine's clock. That one stands for
/// the clock of the relay `l`, which is behind since it started again.
fn right_time() -> u64 {
    moqt_location::now_ms() + 100_000
}

/// The device at the relay `l` since it started again.
const AT_L: &str = "xx/acme/site7/e";

/// The relay `l`, played by hand, links to `above`, which asks it for its
/// location feed.
async fn link_of_l(pki: &Pki, above: &Named) -> (Session, Request) {
    let connection = Endpoint::client(loopback())
        .unwrap()
        .connect_with(pki.client(), above.address, "localhost")
        .unwrap()
        .await
        .unwrap();
    let mut options = moqt_location::relay_options(b"l", moqt_location::now_ms());
    options.push(implementation_option());
    let session = within(Session::start(connection, Role::Client, options))
        .await
        .unwrap();
    let asked = within(session.accept_request()).await.unwrap();
    let request = within(asked.request()).await.unwrap().unwrap();
    (session, request)
}

/// `l` as it was before it started again, its feed numbered by the right
/// time. It stands as long as what is returned.
async fn l_before(pki: &Pki, above: &Named) -> (Session, Responder, SubgroupWriter) {
    let (session, request) = link_of_l(pki, above).await;
    let accepted = Message::SubscribeOk {
        track_alias: 1,
        parameters: Parameters::default(),
        properties: Vec::new(),
    };
    let responder = request.accept(accepted).await.unwrap();
    let header = SubgroupHeader {
        track_alias: 1,
        group: right_time(),
        subgroup: SubgroupId::Zero,
        priority: None,
        has_properties: false,
        end_of_group: false,
        first_object: true,
    };
    let mut writer = within(session.open_subgroup(header)).await.unwrap();
    // A snapshot with no device in it so far.
    let snapshot = [moqt_location::Kind::Snapshot as u8];
    let object = SubgroupObject {
        object: 0,
        properties: None,
        content: ObjectContent::Payload(&snapshot),
    };
    writer.write(&object).await.unwrap();
    (session, responder, writer)
}

/// `l` started again, with a new feed that holds [`AT_L`]. The relay above
/// gave it the right time.
async fn l_again(pki: &Pki, above: &Named) -> Session {
    let (session, request) = link_of_l(pki, above).await;
    let serving = session.clone();
    spawn_local(async move {
        let feed = Feed::new();
        feed.arrived(AT_L.as_bytes(), moqt_location::now_ms(), 1);
        let active = || std::future::ready(());
        feed.serve(request, &serving, 1, Some(right_time()), active)
            .await;
    });
    session
}

/// The relay the location server has `l` at.
fn l_at(locations: &Locations) -> Option<String> {
    let found = locations.server.lookup(&moqt_location::relay_entry(b"l"));
    found.map(|found| found.relay.to_string())
}

/// A relay below starts again, its clock behind, and links to another core
/// relay before the first has noticed that it is gone. Once that one has,
/// the location service has the relay at the second.
#[tokio::test]
async fn a_relay_back_with_its_clock_behind_is_found_at_another_core_relay() {
    run(async {
        let pki = Pki::new();
        let locations = location_server(&pki);
        let c1 = relay(&pki, Some(&locations), "c1");
        let c2 = relay(&pki, Some(&locations), "c2");
        let before = l_before(&pki, &c1).await;
        until(|| l_at(&locations).as_deref() == Some("c1")).await;
        let _again = l_again(&pki, &c2).await;
        until(|| locations.server.lookup(AT_L.as_bytes()).is_some()).await;

        before.0.close(0, "gone");
        until(|| c1.relay.stats().located == 0).await;
        // Time enough for the location server to hear of it.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(l_at(&locations).as_deref(), Some("c2"));
    })
    .await;
}

/// The same where it was below a relay in between, and is now at the core
/// relay itself.
#[tokio::test]
async fn a_relay_back_with_its_clock_behind_is_found_above_the_relay_it_was_at() {
    run(async {
        let pki = Pki::new();
        let locations = location_server(&pki);
        let core = relay(&pki, Some(&locations), "c1");
        let between = relay(&pki, None, "m");
        link(&pki, &between, &core).await;
        let before = l_before(&pki, &between).await;
        until(|| l_at(&locations).as_deref() == Some("m")).await;
        let _again = l_again(&pki, &core).await;
        until(|| locations.server.lookup(AT_L.as_bytes()).is_some()).await;

        before.0.close(0, "gone");
        until(|| between.relay.stats().located == 0).await;
        // Time enough for the location server to hear of it.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(l_at(&locations).as_deref(), Some("c1"));
    })
    .await;
}

/// A core relay pushes to its region's location server, until the session
/// returned is closed.
async fn pushes(pki: &Pki, core: &Named, to: &Locations) -> Session {
    let connection = Endpoint::client(loopback())
        .unwrap()
        .connect_with(pki.client(), to.pushed, "localhost")
        .unwrap()
        .await
        .unwrap();
    let options = vec![implementation_option()];
    let session = within(Session::start(connection, Role::Client, options))
        .await
        .unwrap();
    let (relay, pushing) = (core.relay.clone(), session.clone());
    spawn_local(async move { relay.push_locations_on(&pushing).await });
    session
}

/// The relay below starts again while its core relay is cut off from the
/// location servers. Another region, which has it as last known meanwhile,
/// is told all lines of the core relay anew, and has it still.
#[tokio::test]
async fn a_relay_back_with_its_clock_behind_is_known_in_another_region() {
    run(async {
        let pki = Pki::new();
        let (west, east) = (location_server(&pki), location_server(&pki));
        spawn_local(east.server.follow_regions(
            Endpoint::client(loopback()).unwrap(),
            pki.client(),
            vec![vec![west.pushed]],
            "localhost".to_string(),
            WAIT,
        ));
        let core = relay(&pki, None, "c1");
        let push = pushes(&pki, &core, &west).await;
        let before = l_before(&pki, &core).await;
        until(|| l_at(&east).as_deref() == Some("c1")).await;

        push.close(0, "cut off");
        until(|| l_at(&west).is_none()).await;
        assert_eq!(l_at(&east).as_deref(), Some("c1"), "as last known");
        let _again = l_again(&pki, &core).await;
        // Its device and itself.
        until(|| core.relay.stats().located == 2).await;
        before.0.close(0, "gone");
        until(|| core.relay.stats().sessions == 1).await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let _push = pushes(&pki, &core, &west).await;
        until(|| east.server.lookup(AT_L.as_bytes()).is_some()).await;
        // Time enough for the end of what is told anew.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(l_at(&west).as_deref(), Some("c1"));
        assert_eq!(l_at(&east).as_deref(), Some("c1"));
    })
    .await;
}
