//! Following a device that moves, over real QUIC on
//! loopback: a location server; core relays c1, c2 and c3, each finding
//! devices through it and knowing the others; l2 and l4 below c1, l3
//! below c2. A callee at l2 waits for, or hears, a caller that moves:
//! between core relays, below the callee's own, or with its relay.

use moqt::session::Role;
use moqt::{
    KeyValue, Message, Namespace, ObjectContent, ObjectDatagram, Parameters, SubgroupHeader,
    SubgroupId, SubgroupObject,
};
use moqt_location::lookup::{self, LookupClient};
use moqt_location::{device_options, LocationServer};
use moqt_quic::{client_config, implementation_option, server_config, transport, Session};
use moqt_relay::links::{HopRules, Link};
use moqt_relay::{Drain, Limits, Locator, Relay};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::Endpoint;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::SocketAddr;
use std::rc::Rc;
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
            transport(64, 64, WAIT, Some(Duration::from_millis(50))).unwrap(),
        )
        .unwrap()
    }

    fn server(&self) -> quinn::ServerConfig {
        let limits = transport(8, 8, WAIT, None).unwrap();
        server_config(vec![self.certificate.clone()], self.key(), limits).unwrap()
    }
}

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
    spawn_local(async move { serving.serve_lookups(lookups, 10_000).await });
    Locations {
        server,
        pushed: pushed_at,
        lookups: lookups_at,
    }
}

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
        );
    }
    Named { relay, address }
}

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

/// A device's session at a relay, with its connect count.
async fn device(pki: &Pki, at: &Named, name: &str, count: u64) -> Session {
    let connection = Endpoint::client(loopback())
        .unwrap()
        .connect_with(pki.client(), at.address, "localhost")
        .unwrap()
        .await
        .unwrap();
    let mut options = device_options(name.as_bytes(), count);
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

fn properties() -> Vec<KeyValue> {
    vec![KeyValue::Int(0x3800, 7)]
}

async fn signal(session: &Session, track_alias: u64, group: u64, bytes: &[u8]) {
    let header = SubgroupHeader {
        track_alias,
        group,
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

const CALLER: &str = "xx/acme/site7/b";

struct Network {
    pki: Pki,
    locations: Locations,
    c1: Named,
    c2: Named,
    c3: Named,
    l2: Named,
    l3: Named,
    l4: Named,
}

async fn network() -> Network {
    let pki = Pki::new();
    let locations = location_server(&pki);
    let c1 = relay(&pki, Some(&locations), "c1");
    let c2 = relay(&pki, Some(&locations), "c2");
    let c3 = relay(&pki, Some(&locations), "c3");
    locator(&pki, &locations, &c1, &[("c2", &c2), ("c3", &c3)]);
    locator(&pki, &locations, &c2, &[("c1", &c1), ("c3", &c3)]);
    locator(&pki, &locations, &c3, &[("c1", &c1), ("c2", &c2)]);
    let l2 = relay(&pki, None, "l2");
    let l3 = relay(&pki, None, "l3");
    let l4 = relay(&pki, None, "l4");
    link(&pki, &l2, &c1).await;
    link(&pki, &l3, &c2).await;
    link(&pki, &l4, &c1).await;
    until(|| locations.server.stats().devices == 3).await;
    Network {
        pki,
        locations,
        c1,
        c2,
        c3,
        l2,
        l3,
        l4,
    }
}

impl Network {
    /// Whether the location server places the caller at core relay `top`.
    fn caller_at(&self, top: &str) -> bool {
        self.locations
            .server
            .locate(CALLER.as_bytes())
            .is_some_and(|located| &*located.relay == top)
    }
}

/// The callee at l2 waits for the caller's track to it.
async fn callee_waiting(
    net: &Network,
) -> (
    Session,
    tokio::task::JoinHandle<Result<moqt_quic::Subscription, moqt_quic::Error>>,
) {
    let callee = device(&net.pki, &net.l2, "xx/acme/site7/a", 1).await;
    let holding = callee.clone();
    let held = spawn_local(async move {
        holding
            .subscribe(ns(CALLER), b"to-a".to_vec(), waiting())
            .await
    });
    (callee, held)
}

async fn publish(caller: &Session) -> moqt_quic::Publication {
    within(caller.publish(
        ns(CALLER),
        b"to-a".to_vec(),
        6,
        Parameters::default(),
        properties(),
    ))
    .await
    .unwrap()
}

#[tokio::test]
async fn an_idle_device_that_moves_to_another_core_relay_is_found_there() {
    run(async {
        let net = network().await;
        let count = moqt_location::next_connect_count(0);
        let old = device(&net.pki, &net.l3, CALLER, count).await;
        until(|| net.caller_at("c2")).await;
        let (callee, held) = callee_waiting(&net).await;
        // c1 found the caller at c2 and waits there.
        until(|| net.c2.relay.stats().waiting == 1).await;

        // The caller moves to c3, make before break.
        let new = device(&net.pki, &net.c3, CALLER, count + 1).await;
        until(|| net.caller_at("c3")).await;
        old.close(0, "moved");
        // c2 sends c1 away, and c1 waits at c3 instead.
        until(|| net.c2.relay.stats().waiting == 0).await;
        until(|| net.c3.relay.stats().waiting == 1).await;
        assert!(!held.is_finished());

        let _publication = publish(&new).await;
        let _subscription = within(held).await.unwrap().unwrap();
        signal(&new, 6, 0, b"found you at c3").await;
        assert_eq!(received(&callee).await, b"found you at c3");
        assert_eq!(net.c1.relay.stats().rerouted, 1);
        let _ = &net.l4;
    })
    .await;
}

#[tokio::test]
async fn an_idle_device_that_moves_below_the_callees_core_relay_is_served_from_below() {
    run(async {
        let net = network().await;
        let count = moqt_location::next_connect_count(0);
        let old = device(&net.pki, &net.l3, CALLER, count).await;
        until(|| net.caller_at("c2")).await;
        let (callee, held) = callee_waiting(&net).await;
        until(|| net.c2.relay.stats().waiting == 1).await;

        // The caller moves to l4, below c1, and publishes there at once:
        // c1 takes the track from below, whatever c2 says meanwhile.
        let new = device(&net.pki, &net.l4, CALLER, count + 1).await;
        until(|| net.caller_at("c1")).await;
        old.close(0, "moved");
        let _publication = publish(&new).await;
        let _subscription = within(held).await.unwrap().unwrap();
        signal(&new, 6, 0, b"now next door").await;
        assert_eq!(received(&callee).await, b"now next door");
        until(|| net.c2.relay.stats().waiting == 0).await;
        // Nothing goes over c2 any more.
        until(|| net.c2.relay.stats().tracks == 0).await;
    })
    .await;
}

#[tokio::test]
async fn a_device_that_leaves_the_callees_core_relay_is_followed() {
    run(async {
        let net = network().await;
        let count = moqt_location::next_connect_count(0);
        let old = device(&net.pki, &net.l4, CALLER, count).await;
        until(|| net.caller_at("c1")).await;
        let (callee, held) = callee_waiting(&net).await;
        // c1 found the caller below itself: it waits here.
        until(|| net.c1.relay.stats().waiting == 1).await;

        // The caller moves under c2: c1 sees it leave and finds it there.
        let new = device(&net.pki, &net.l3, CALLER, count + 1).await;
        until(|| net.caller_at("c2")).await;
        old.close(0, "moved");
        until(|| net.c2.relay.stats().waiting == 1).await;
        let _publication = publish(&new).await;
        let _subscription = within(held).await.unwrap().unwrap();
        signal(&new, 6, 0, b"followed to c2").await;
        assert_eq!(received(&callee).await, b"followed to c2");
    })
    .await;
}

/// Answers one SUBSCRIBE at a publisher with the given alias.
async fn answer_subscribe(publisher: &Session, track_alias: u64) -> moqt_quic::Responder {
    let incoming = within(publisher.accept_request()).await.unwrap();
    let request = within(incoming.request())
        .await
        .unwrap()
        .expect("a request");
    assert!(
        matches!(request.message, Message::Subscribe { .. }),
        "{:?}",
        request.message
    );
    let accepted = Message::SubscribeOk {
        track_alias,
        parameters: Parameters::default(),
        properties: properties(),
    };
    within(request.accept(accepted)).await.unwrap()
}

#[tokio::test]
async fn a_call_follows_a_device_that_reconnects_under_another_core_relay() {
    run(async {
        let net = network().await;
        let count = moqt_location::next_connect_count(0);
        let old = device(&net.pki, &net.l3, CALLER, count).await;
        until(|| net.caller_at("c2")).await;
        let (callee, held) = callee_waiting(&net).await;
        until(|| net.c2.relay.stats().waiting == 1).await;
        let _publication = publish(&old).await;
        let mut subscription = within(held).await.unwrap().unwrap();
        signal(&old, 6, 0, b"before").await;
        assert_eq!(received(&callee).await, b"before");

        // The caller's network fails: its session is gone. It reconnects
        // under c3 and announces its namespace there.
        old.close(0, "network lost");
        let new = device(&net.pki, &net.c3, CALLER, count + 1).await;
        let _announced = within(new.publish_namespace(ns(CALLER), Parameters::default()))
            .await
            .unwrap();
        // c1 kept the callee's subscription, looked again, and asks c3,
        // which asks the caller.
        let _serving = answer_subscribe(&new, 16).await;
        signal(&new, 16, 1, b"after").await;
        assert_eq!(received(&callee).await, b"after");
        // The callee never heard the track end.
        let done = tokio::time::timeout(Duration::from_millis(100), subscription.done()).await;
        assert!(done.is_err(), "{done:?}");
        assert_eq!(net.c1.relay.stats().rerouted, 1);
    })
    .await;
}

/// Sends voice: one datagram every 5 ms, the sequence number as group,
/// until told to stop. Returns how many it sent.
fn speak(
    session: &Session,
    track_alias: u64,
    stop: Rc<Cell<bool>>,
) -> tokio::task::JoinHandle<u64> {
    let session = session.clone();
    spawn_local(async move {
        let mut sent = 0;
        let mut ticks = tokio::time::interval(Duration::from_millis(5));
        while !stop.get() {
            ticks.tick().await;
            let mut out = Vec::new();
            ObjectDatagram {
                track_alias,
                group: sent,
                object: 0,
                priority: None,
                properties: None,
                end_of_group: false,
                content: ObjectContent::Payload(b"voice"),
            }
            .encode(&mut out)
            .unwrap();
            if session.send_datagram(out.into()).is_ok() {
                sent += 1;
            }
        }
        sent
    })
}

/// Counts each sequence number received.
fn listen(session: &Session) -> Rc<RefCell<BTreeMap<u64, u32>>> {
    let heard = Rc::new(RefCell::new(BTreeMap::new()));
    let (session, counting) = (session.clone(), heard.clone());
    spawn_local(async move {
        while let Ok(datagram) = session.read_datagram().await {
            let object = ObjectDatagram::decode(&datagram).unwrap();
            *counting.borrow_mut().entry(object.group).or_insert(0) += 1;
        }
    });
    heard
}

fn heard_all(heard: &RefCell<BTreeMap<u64, u32>>, sent: u64) -> Result<(), String> {
    let heard = heard.borrow();
    let missing: Vec<u64> = (0..sent).filter(|seq| !heard.contains_key(seq)).collect();
    let twice: Vec<u64> = heard
        .iter()
        .filter(|(_, count)| **count > 1)
        .map(|(seq, _)| *seq)
        .collect();
    if missing.is_empty() && twice.is_empty() {
        Ok(())
    } else {
        Err(format!("of {sent}: missing {missing:?}, twice {twice:?}"))
    }
}

fn hop_rules() -> HopRules {
    HopRules {
        sample: Duration::from_millis(50),
        drain: Duration::from_millis(200),
        settle: Duration::from_secs(2),
        retry: Duration::from_millis(100),
        ..HopRules::default()
    }
}

fn uplink(pki: &Pki, name: &str, to: &Named) -> Link {
    Link {
        name: name.to_string(),
        endpoint: Endpoint::client(loopback()).unwrap(),
        config: pki.client(),
        address: to.address,
        server_name: "localhost".to_string(),
    }
}

/// Relay l5, holding a link to c2, active, and one to c1, standby. The
/// first link up becomes active; if that was the one to c1, l5 hops to c2
/// before anything runs. Returns l5 and the hops it made so far.
async fn dual_homed(net: &Network) -> (Named, u64) {
    let l5 = relay(&net.pki, None, "l5");
    l5.relay.hold_links(
        vec![
            uplink(&net.pki, "to-c2", &net.c2),
            uplink(&net.pki, "to-c1", &net.c1),
        ],
        hop_rules(),
    );
    until(|| l5.relay.links().iter().all(|link| link.up)).await;
    if !l5.relay.links()[0].active {
        assert!(l5.relay.hop_to("to-c2"));
        until(|| l5.relay.stats().hops == 1).await;
        until(|| l5.relay.links().iter().all(|link| link.up)).await;
    }
    let hops = l5.relay.stats().hops;
    (l5, hops)
}

#[tokio::test]
async fn a_dual_homed_relay_that_hops_to_another_core_relay_keeps_its_calls() {
    run(async {
        let net = network().await;
        let (l5, hops) = dual_homed(&net).await;
        let caller = device(&net.pki, &l5, CALLER, moqt_location::next_connect_count(0)).await;
        until(|| net.caller_at("c2")).await;

        // A call: c1 found the caller at c2, so the voice goes l5, c2, c1,
        // l2.
        let (callee, held) = callee_waiting(&net).await;
        until(|| net.c2.relay.stats().waiting == 1).await;
        let _publication = publish(&caller).await;
        let _subscription = within(held).await.unwrap().unwrap();
        let heard = listen(&callee);
        let stop = Rc::new(Cell::new(false));
        let speaking = speak(&caller, 6, stop.clone());
        tokio::time::sleep(Duration::from_millis(300)).await;

        // l5 hops to c1, which takes the track from below, make before
        // break; c2 lets go.
        assert!(l5.relay.hop_to("to-c1"));
        until(|| l5.relay.stats().hops == hops + 1).await;
        until(|| net.caller_at("c1")).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        stop.set(true);
        let sent = within(speaking).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        heard_all(&heard, sent).expect("the call");
        assert_eq!(l5.relay.stats().hops_unsettled, 0);
        assert_eq!(net.c1.relay.stats().taken_over, 1);
        until(|| net.c2.relay.stats().tracks == 0).await;
        let _ = &net.l3;
    })
    .await;
}

#[tokio::test]
async fn draining_a_core_relay_moves_a_relay_below_with_its_call_and_loses_nothing() {
    run(async {
        let net = network().await;
        let (l5, hops) = dual_homed(&net).await;
        let caller = device(&net.pki, &l5, CALLER, moqt_location::next_connect_count(0)).await;
        until(|| net.caller_at("c2")).await;
        let (callee, held) = callee_waiting(&net).await;
        until(|| net.c2.relay.stats().waiting == 1).await;
        let _publication = publish(&caller).await;
        let _subscription = within(held).await.unwrap().unwrap();
        let heard = listen(&callee);
        let stop = Rc::new(Cell::new(false));
        let speaking = speak(&caller, 6, stop.clone());
        tokio::time::sleep(Duration::from_millis(300)).await;

        // c2 drains: l5, told GOAWAY on its active link, hops to c1, which
        // takes the call from below, make before break.
        let draining = {
            let relay = net.c2.relay.clone();
            let plan = Drain {
                elsewhere: net.c1.address.to_string().into_bytes(),
                per_second: 100,
                within: WAIT,
            };
            spawn_local(async move { relay.drain(plan).await })
        };
        until(|| l5.relay.stats().hops == hops + 1).await;
        until(|| net.caller_at("c1")).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        stop.set(true);
        let sent = within(speaking).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        heard_all(&heard, sent).expect("the call");
        let _ = within(draining).await.unwrap();
        // Nothing is left at c2 but its peer link.
        until(|| net.c2.relay.stats().tracks == 0).await;
        assert!(l5
            .relay
            .links()
            .iter()
            .any(|link| link.active && link.name == "to-c1"));
        let _ = &net.l3;
    })
    .await;
}

fn percentile(sorted: &[f64], fraction: f64) -> f64 {
    sorted[((sorted.len() - 1) as f64 * fraction) as usize]
}

/// Measurement, not run by default: `MOVES` devices move one after
/// another. Prints, for an idle device that moves from c2 to c3, the time
/// from its old session closing to the callee's subscription waiting at
/// c3; for a device in a call that reconnects under c3, the time from its
/// announcement there to the callee hearing it again; and, for a
/// dual-homed relay hopping from c2 to c1 during a call, the voice lost
/// and doubled. `cargo test --release -p moqt-relay --test moves --
/// --ignored --nocapture`
#[tokio::test]
#[ignore]
async fn measure_moves() {
    run(async {
        let moves: u64 = std::env::var("MOVES")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(100);
        let net = network().await;
        let placed = |name: &str, top: &str| {
            net.locations
                .server
                .locate(name.as_bytes())
                .is_some_and(|located| &*located.relay == top)
        };
        let mut idle = Vec::new();
        let mut live = Vec::new();
        let mut sessions = Vec::new();
        for number in 0..moves {
            // Idle: the callee waits at c2 for a caller that moves to c3.
            let caller = format!("xx/acme/idle/b{number}");
            let count = moqt_location::next_connect_count(0);
            let old = device(&net.pki, &net.l3, &caller, count).await;
            until(|| placed(&caller, "c2")).await;
            let callee = device(&net.pki, &net.l2, &format!("xx/acme/idle/a{number}"), 1).await;
            let waiting_before = net.c2.relay.stats().waiting;
            let holding = callee.clone();
            let namespace = ns(&caller);
            let held = spawn_local(async move {
                holding
                    .subscribe(namespace, b"to-a".to_vec(), waiting())
                    .await
            });
            until(|| net.c2.relay.stats().waiting > waiting_before).await;
            let new = device(&net.pki, &net.c3, &caller, count + 1).await;
            until(|| placed(&caller, "c3")).await;
            let at_c3 = net.c3.relay.stats().waiting;
            let started = std::time::Instant::now();
            old.close(0, "moved");
            within(async {
                while net.c3.relay.stats().waiting == at_c3 {
                    tokio::task::yield_now().await;
                }
            })
            .await;
            idle.push(started.elapsed().as_secs_f64() * 1e6);
            sessions.push((callee, new, held));

            // Live: the caller's network fails during a call; it comes back
            // under c3 and announces itself.
            let caller = format!("xx/acme/live/b{number}");
            let count = moqt_location::next_connect_count(0);
            let old = device(&net.pki, &net.l3, &caller, count).await;
            until(|| placed(&caller, "c2")).await;
            let callee = device(&net.pki, &net.l2, &format!("xx/acme/live/a{number}"), 1).await;
            let waiting_before = net.c2.relay.stats().waiting;
            let holding = callee.clone();
            let namespace = ns(&caller);
            let held = spawn_local(async move {
                holding
                    .subscribe(namespace, b"to-a".to_vec(), waiting())
                    .await
            });
            until(|| net.c2.relay.stats().waiting > waiting_before).await;
            let _publication = within(old.publish(
                ns(&caller),
                b"to-a".to_vec(),
                6,
                Parameters::default(),
                properties(),
            ))
            .await
            .unwrap();
            let subscription = within(held).await.unwrap().unwrap();
            signal(&old, 6, 0, b"before").await;
            assert_eq!(received(&callee).await, b"before");
            old.close(0, "network lost");
            let new = device(&net.pki, &net.c3, &caller, count + 1).await;
            let started = std::time::Instant::now();
            let _announced = within(new.publish_namespace(ns(&caller), Parameters::default()))
                .await
                .unwrap();
            let serving = answer_subscribe(&new, 16).await;
            signal(&new, 16, 1, b"after").await;
            assert_eq!(received(&callee).await, b"after");
            live.push(started.elapsed().as_secs_f64() * 1e6);
            sessions.push((callee, new, spawn_local(async { Err(moqt_quic::Error::Cancelled) })));
            drop((subscription, serving));
        }
        idle.sort_by(f64::total_cmp);
        live.sort_by(f64::total_cmp);
        println!(
            "RESULT moves={moves} idle_rewait_p50_us={:.0} p99_us={:.0} live_resume_p50_us={:.0} p99_us={:.0} rerouted_at_c1={}",
            percentile(&idle, 0.5),
            percentile(&idle, 0.99),
            percentile(&live, 0.5),
            percentile(&live, 0.99),
            net.c1.relay.stats().rerouted,
        );
        drop(sessions);

        // A dual-homed relay hops from c2 to c1 during a call.
        let (l5, hops) = dual_homed(&net).await;
        let caller = device(&net.pki, &l5, CALLER, moqt_location::next_connect_count(0)).await;
        until(|| net.caller_at("c2")).await;
        let waiting_before = net.c2.relay.stats().waiting;
        let (callee, held) = callee_waiting(&net).await;
        until(|| net.c2.relay.stats().waiting > waiting_before).await;
        let _publication = publish(&caller).await;
        let _subscription = within(held).await.unwrap().unwrap();
        let heard = listen(&callee);
        let stop = Rc::new(Cell::new(false));
        let speaking = speak(&caller, 6, stop.clone());
        tokio::time::sleep(Duration::from_millis(300)).await;
        let started = std::time::Instant::now();
        assert!(l5.relay.hop_to("to-c1"));
        until(|| l5.relay.stats().hops == hops + 1).await;
        let hop = started.elapsed();
        tokio::time::sleep(Duration::from_millis(300)).await;
        stop.set(true);
        let sent = within(speaking).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let heard = heard.borrow();
        let lost = (0..sent).filter(|seq| !heard.contains_key(seq)).count();
        let doubled = heard.values().filter(|count| **count > 1).count();
        println!(
            "RESULT hop_to_other_core sent={sent} lost={lost} doubled={doubled} old_link_closed_ms={:.0} duplicates_dropped_at_c1={}",
            hop.as_secs_f64() * 1e3,
            net.c1.relay.stats().duplicates_dropped,
        );
    })
    .await;
}

/// A server's session at a relay: it names no device, and takes a
/// stream for each of many tracks.
async fn server(pki: &Pki, at: &Named) -> Session {
    let config = client_config(
        pki.roots(),
        transport(4096, 4096, WAIT, Some(Duration::from_millis(50))).unwrap(),
    )
    .unwrap();
    let connection = Endpoint::client(loopback())
        .unwrap()
        .connect_with(config, at.address, "localhost")
        .unwrap()
        .await
        .unwrap();
    within(Session::start(
        connection,
        Role::Client,
        vec![implementation_option()],
    ))
    .await
    .unwrap()
}

/// The device offers its track `out` until somebody listens: refused
/// as nobody listens, it asks again, as a device does.
async fn offer_out(device: &Session, namespace: &str) -> moqt_quic::Publication {
    within(async {
        loop {
            let offered = device
                .publish(
                    ns(namespace),
                    b"out".to_vec(),
                    6,
                    Parameters::default(),
                    properties(),
                )
                .await;
            match offered {
                Ok(publication) => return publication,
                Err(moqt_quic::Error::Refused(error))
                    if error.code == moqt::request_error::UNINTERESTED =>
                {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(error) => panic!("refused: {error:?}"),
            }
        }
    })
    .await
}

/// The next track offered to a session that asked for tracks, taken: its
/// namespace, and the subscription.
async fn taken(watcher: &Session) -> (Namespace, moqt_quic::Subscription) {
    let incoming = within(watcher.accept_request()).await.unwrap();
    let request = within(incoming.request())
        .await
        .unwrap()
        .expect("a request");
    let Message::Publish {
        namespace, name, ..
    } = &request.message
    else {
        panic!("not a PUBLISH: {:?}", request.message)
    };
    assert_eq!(name, b"out");
    let namespace = namespace.clone();
    let subscription = within(request.accept_publish(Parameters::default()))
        .await
        .unwrap();
    (namespace, subscription)
}

/// A device at `at` offers its track, the watcher takes it and hears its
/// first signal.
async fn heard_from(
    pki: &Pki,
    at: &Named,
    name: &str,
    watcher: &Session,
) -> (Session, moqt_quic::Publication, moqt_quic::Subscription) {
    let device = device(pki, at, name, moqt_location::next_connect_count(0)).await;
    let (publication, (namespace, subscription)) =
        tokio::join!(offer_out(&device, name), taken(watcher));
    assert_eq!(namespace, ns(name));
    signal(&device, 6, 0, name.as_bytes()).await;
    assert_eq!(received(watcher).await, name.as_bytes());
    (device, publication, subscription)
}

#[tokio::test]
async fn a_watch_at_one_core_relay_hears_devices_at_every_other() {
    run(async {
        let net = network().await;
        let watcher = server(&net.pki, &net.c1).await;
        let _watch = within(watcher.subscribe_tracks(ns("xx/acme"), Parameters::default()))
            .await
            .unwrap();
        // At another core relay, and below one.
        let _at_c2 = heard_from(&net.pki, &net.c2, "xx/acme/d2", &watcher).await;
        let _at_l3 = heard_from(&net.pki, &net.l3, "xx/acme/d3", &watcher).await;
        let _at_c3 = heard_from(&net.pki, &net.c3, "xx/acme/d4", &watcher).await;
        // Its own relay and below it, as before.
        let _at_l4 = heard_from(&net.pki, &net.l4, "xx/acme/d5", &watcher).await;

        // A server below a core relay hears a device below another.
        let below = server(&net.pki, &net.l2).await;
        let _watch = within(below.subscribe_tracks(ns("xx/beta"), Parameters::default()))
            .await
            .unwrap();
        let _at_l3 = heard_from(&net.pki, &net.l3, "xx/beta/d6", &below).await;
    })
    .await;
}

#[tokio::test]
async fn a_track_from_a_peer_is_offered_once_and_not_to_other_peers() {
    run(async {
        let net = network().await;
        let first = server(&net.pki, &net.c1).await;
        let _first = within(first.subscribe_tracks(ns("xx/acme"), Parameters::default()))
            .await
            .unwrap();
        let third = server(&net.pki, &net.c3).await;
        let _third = within(third.subscribe_tracks(ns("xx/acme"), Parameters::default()))
            .await
            .unwrap();
        let device = device(
            &net.pki,
            &net.c2,
            "xx/acme/d2",
            moqt_location::next_connect_count(0),
        )
        .await;
        let (_publication, (_, _at_first), (_, _at_third)) = tokio::join!(
            offer_out(&device, "xx/acme/d2"),
            taken(&first),
            taken(&third)
        );
        signal(&device, 6, 0, b"once").await;
        assert_eq!(received(&first).await, b"once");
        assert_eq!(received(&third).await, b"once");
        // Each heard it from c2 itself: c3 offered c1 nothing, nor c1 c3.
        let again = tokio::time::timeout(Duration::from_millis(300), first.accept_request()).await;
        assert!(again.is_err(), "offered twice");
        assert_eq!(net.c3.relay.stats().streams_out, 1);
        assert_eq!(net.c1.relay.stats().streams_out, 1);
        let _ = (&net.l2, &net.l3, &net.l4);
    })
    .await;
}

#[tokio::test]
async fn a_watch_is_still_heard_at_peers_after_a_wider_one_ends() {
    run(async {
        let net = network().await;
        // Two servers under one prefix at c1: the wider watch goes on to
        // the peers; it ends, the narrower one is still heard there.
        let wide = server(&net.pki, &net.c1).await;
        let wide_watch = within(wide.subscribe_tracks(ns("xx/acme"), Parameters::default()))
            .await
            .unwrap();
        let narrow = server(&net.pki, &net.c1).await;
        let _narrow = within(narrow.subscribe_tracks(ns("xx/acme/site7"), Parameters::default()))
            .await
            .unwrap();
        let _ = heard_from(&net.pki, &net.c2, "xx/acme/d1", &wide).await;
        drop(wide_watch);
        let _at_c2 = heard_from(&net.pki, &net.c2, "xx/acme/site7/d2", &narrow).await;
        let _ = (&net.l2, &net.l3, &net.l4);
    })
    .await;
}

#[tokio::test]
async fn a_watch_is_still_heard_above_after_an_equal_one_ends() {
    run(async {
        let net = network().await;
        // Two servers under one prefix at l2: one watch goes up; it ends,
        // the other is still heard from above.
        let first = server(&net.pki, &net.l2).await;
        let first_watch = within(first.subscribe_tracks(ns("xx/beta"), Parameters::default()))
            .await
            .unwrap();
        let second = server(&net.pki, &net.l2).await;
        let _second = within(second.subscribe_tracks(ns("xx/beta"), Parameters::default()))
            .await
            .unwrap();
        drop(first_watch);
        let _at_c1 = heard_from(&net.pki, &net.c1, "xx/beta/d3", &second).await;
        let _ = (&net.l3, &net.l4);
    })
    .await;
}

#[tokio::test]
async fn a_peer_that_is_down_when_a_watch_starts_is_asked_once_it_is_up() {
    run(async {
        let net = network().await;
        // c1 knows c4's address before c4 serves there.
        let free = std::net::UdpSocket::bind(loopback()).unwrap();
        let address = free.local_addr().unwrap();
        drop(free);
        let c4 = Named {
            relay: Relay::with_locations(Limits::default(), "c4"),
            address,
        };
        let peers = [("c2", &net.c2), ("c3", &net.c3), ("c4", &c4)];
        locator(&net.pki, &net.locations, &net.c1, &peers);
        let watcher = server(&net.pki, &net.c1).await;
        let _watch = within(watcher.subscribe_tracks(ns("xx/acme"), Parameters::default()))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;

        let endpoint = Endpoint::server(net.pki.server(), address).unwrap();
        let serving = c4.relay.clone();
        spawn_local(async move { serving.serve(endpoint).await });
        let _at_c4 = heard_from(&net.pki, &c4, "xx/acme/d4", &watcher).await;
        let _ = (&net.l2, &net.l3, &net.l4);
    })
    .await;
}

/// How long a device's PUBLISH takes to be answered when the only
/// session that listens is a server that asked for the tracks of its
/// prefix: the server at the device's own core relay, then at another. One
/// device at a time, each on its own connection, its track held to the
/// end.
/// `DEVICES=300 cargo test --release -p moqt-relay --test moves
/// measure_watches_across_core_relays -- --ignored --nocapture`
#[tokio::test]
#[ignore]
async fn measure_watches_across_core_relays() {
    run(async {
        let devices: usize = std::env::var("DEVICES")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(300);
        let net = network().await;
        for (place, at) in [("same", &net.c2), ("across", &net.c1)] {
            let watcher = server(&net.pki, at).await;
            let prefix = format!("xx/{place}");
            let watch = within(watcher.subscribe_tracks(ns(&prefix), Parameters::default()))
                .await
                .unwrap();
            let taking = {
                let watcher = watcher.clone();
                spawn_local(async move {
                    let mut held = Vec::new();
                    while let Ok(incoming) = watcher.accept_request().await {
                        let Ok(Some(request)) = incoming.request().await else {
                            continue;
                        };
                        if let Ok(subscription) =
                            request.accept_publish(Parameters::default()).await
                        {
                            held.push(subscription);
                        }
                    }
                })
            };
            // Once the watch is in place where the devices are.
            let warm = format!("{prefix}/warm");
            let first = device(
                &net.pki,
                &net.c2,
                &warm,
                moqt_location::next_connect_count(0),
            )
            .await;
            let _first = offer_out(&first, &warm).await;
            let mut times = Vec::new();
            let mut held = Vec::new();
            for number in 0..devices {
                let name = format!("{prefix}/d{number}");
                let device = device(
                    &net.pki,
                    &net.c2,
                    &name,
                    moqt_location::next_connect_count(0),
                )
                .await;
                let started = std::time::Instant::now();
                let publication = within(device.publish(
                    ns(&name),
                    b"out".to_vec(),
                    6,
                    Parameters::default(),
                    properties(),
                ))
                .await
                .unwrap();
                times.push(started.elapsed());
                held.push((device, publication));
            }
            times.sort();
            let us = |at: usize| times[at].as_secs_f64() * 1e6;
            println!(
                "RESULT server={place} devices={devices} answered_p50_us={:.0} answered_p99_us={:.0} answered_max_us={:.0}",
                us(devices / 2),
                us(devices * 99 / 100),
                us(devices - 1)
            );
            drop(watch);
            taking.abort();
        }
        let _ = (&net.c3, &net.l2, &net.l3, &net.l4);
    })
    .await;
}

impl Network {
    /// Whether the location server places `device` at core relay `top`.
    fn at(&self, device: &str, top: &str) -> bool {
        self.locations
            .server
            .locate(device.as_bytes())
            .is_some_and(|located| &*located.relay == top)
    }
}

/// A device's waiting subscription to a track in its own namespace, as
/// one waits for what others send it.
fn waiting_for(
    device: &Session,
    namespace: &str,
    name: &[u8],
) -> tokio::task::JoinHandle<Result<moqt_quic::Subscription, moqt_quic::Error>> {
    let (device, namespace, name) = (device.clone(), ns(namespace), name.to_vec());
    spawn_local(async move { device.subscribe(namespace, name, waiting()).await })
}

/// Groups heard by none of the sessions' listeners.
fn missing(heard: &[&Rc<RefCell<BTreeMap<u64, u32>>>], sent: u64) -> Vec<u64> {
    (0..sent)
        .filter(|group| !heard.iter().any(|one| one.borrow().contains_key(group)))
        .collect()
}

const TARGET: &str = "xx/acme/site9/d";

#[tokio::test]
async fn a_publish_into_a_device_reaches_it_at_another_core_relay() {
    run(async {
        let net = network().await;
        let target = device(
            &net.pki,
            &net.c2,
            TARGET,
            moqt_location::next_connect_count(0),
        )
        .await;
        until(|| net.at(TARGET, "c2")).await;
        let held = waiting_for(&target, TARGET, b"in");
        until(|| net.c2.relay.stats().waiting == 1).await;

        let sender = server(&net.pki, &net.c1).await;
        let _publication = within(sender.publish(
            ns(TARGET),
            b"in".to_vec(),
            9,
            Parameters::default(),
            properties(),
        ))
        .await
        .unwrap();
        let _subscription = within(held).await.unwrap().unwrap();
        signal(&sender, 9, 0, b"to you at c2").await;
        assert_eq!(received(&target).await, b"to you at c2");

        // From below one core relay to a device below another.
        let below = device(
            &net.pki,
            &net.l3,
            "xx/acme/site9/e",
            moqt_location::next_connect_count(0),
        )
        .await;
        until(|| net.at("xx/acme/site9/e", "c2")).await;
        let held = waiting_for(&below, "xx/acme/site9/e", b"in");
        until(|| net.c2.relay.stats().waiting == 1).await;
        let sender = server(&net.pki, &net.l2).await;
        let _publication = within(sender.publish(
            ns("xx/acme/site9/e"),
            b"in".to_vec(),
            9,
            Parameters::default(),
            properties(),
        ))
        .await
        .unwrap();
        let _subscription = within(held).await.unwrap().unwrap();
        signal(&sender, 9, 0, b"to you below c2").await;
        assert_eq!(received(&below).await, b"to you below c2");
        // c1 follows each device: a lookup waits for it to move.
        until(|| net.locations.server.waiting() == 2).await;
        let _ = (&net.c3, &net.l4);
    })
    .await;
}

#[tokio::test]
async fn a_device_publishing_its_own_track_is_followed_by_nobody() {
    run(async {
        let net = network().await;
        let watcher = server(&net.pki, &net.c2).await;
        let _watch = within(watcher.subscribe_tracks(ns("xx/acme"), Parameters::default()))
            .await
            .unwrap();
        // At c2 itself, and below it at l3.
        let _at = heard_from(&net.pki, &net.c2, "xx/acme/site9/f", &watcher).await;
        let _below = heard_from(&net.pki, &net.l3, "xx/acme/site9/g", &watcher).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(net.locations.server.waiting(), 0);
        let _ = (&net.c1, &net.c3, &net.l2, &net.l4);
    })
    .await;
}

#[tokio::test]
async fn a_publish_into_a_device_follows_it_to_another_core_relay_and_loses_nothing() {
    run(async {
        let net = network().await;
        let count = moqt_location::next_connect_count(0);
        let old = device(&net.pki, &net.c2, TARGET, count).await;
        until(|| net.at(TARGET, "c2")).await;
        let held = waiting_for(&old, TARGET, b"audio-in");
        until(|| net.c2.relay.stats().waiting == 1).await;
        let sender = server(&net.pki, &net.c1).await;
        let mut publication = within(sender.publish(
            ns(TARGET),
            b"audio-in".to_vec(),
            9,
            Parameters::default(),
            properties(),
        ))
        .await
        .unwrap();
        let _old_subscription = within(held).await.unwrap().unwrap();
        let heard_old = listen(&old);
        let stop = Rc::new(Cell::new(false));
        let speaking = speak(&sender, 9, stop.clone());
        tokio::time::sleep(Duration::from_millis(200)).await;

        // The device moves to c3 make before break: a second session
        // waits there, hears the voice too, then the first goes.
        let new = device(&net.pki, &net.c3, TARGET, count + 1).await;
        let held = waiting_for(&new, TARGET, b"audio-in");
        let heard_new = listen(&new);
        let _new_subscription = within(held).await.unwrap().unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        old.close(0, "moved");
        tokio::time::sleep(Duration::from_millis(300)).await;
        stop.set(true);
        let sent = within(speaking).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(missing(&[&heard_old, &heard_new], sent), Vec::<u64>::new());
        // The sender's track never ended, and c2 let it go.
        let ended = tokio::time::timeout(Duration::from_millis(10), publication.ended()).await;
        assert!(ended.is_err(), "the sender's track ended");
        until(|| net.c2.relay.stats().tracks == 0).await;
        let _ = (&net.l2, &net.l3, &net.l4);
    })
    .await;
}

#[tokio::test]
async fn a_publish_into_a_device_below_a_relay_that_hops_follows_it_and_loses_nothing() {
    run(async {
        let net = network().await;
        let (l5, hops) = dual_homed(&net).await;
        let target = device(&net.pki, &l5, TARGET, moqt_location::next_connect_count(0)).await;
        until(|| net.at(TARGET, "c2")).await;
        let held = waiting_for(&target, TARGET, b"audio-in");
        until(|| net.c2.relay.stats().waiting == 1).await;
        let sender = server(&net.pki, &net.c3).await;
        let mut publication = within(sender.publish(
            ns(TARGET),
            b"audio-in".to_vec(),
            9,
            Parameters::default(),
            properties(),
        ))
        .await
        .unwrap();
        let _subscription = within(held).await.unwrap().unwrap();
        let heard = listen(&target);
        let stop = Rc::new(Cell::new(false));
        let speaking = speak(&sender, 9, stop.clone());
        tokio::time::sleep(Duration::from_millis(300)).await;

        // l5 hops to c1, make before break; c2 lets go.
        assert!(l5.relay.hop_to("to-c1"));
        until(|| l5.relay.stats().hops == hops + 1).await;
        until(|| net.at(TARGET, "c1")).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        stop.set(true);
        let sent = within(speaking).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        heard_all(&heard, sent).expect("the voice");
        let ended = tokio::time::timeout(Duration::from_millis(10), publication.ended()).await;
        assert!(ended.is_err(), "the sender's track ended");
        until(|| net.c2.relay.stats().tracks == 0).await;
        let _ = (&net.l2, &net.l3, &net.l4);
    })
    .await;
}

/// The next track offered to a session that asked for tracks, taken.
async fn take_any(watcher: &Session) -> moqt_quic::Subscription {
    let incoming = within(watcher.accept_request()).await.unwrap();
    let request = within(incoming.request())
        .await
        .unwrap()
        .expect("a request");
    within(request.accept_publish(Parameters::default()))
        .await
        .unwrap()
}

#[tokio::test]
async fn a_track_sent_after_a_device_reaches_it_when_it_asks_later() {
    run(async {
        let net = network().await;
        // A watcher at c1 takes the track, so it runs before the device
        // asks for it, as a track of text may.
        let watcher = server(&net.pki, &net.c1).await;
        let _watch = within(watcher.subscribe_tracks(ns("xx/acme"), Parameters::default()))
            .await
            .unwrap();
        let target = device(
            &net.pki,
            &net.c2,
            TARGET,
            moqt_location::next_connect_count(0),
        )
        .await;
        until(|| net.at(TARGET, "c2")).await;
        let sender = server(&net.pki, &net.c1).await;
        let publishing = sender.publish(
            ns(TARGET),
            b"text".to_vec(),
            9,
            Parameters::default(),
            properties(),
        );
        let (publication, _watched) = tokio::join!(within(publishing), take_any(&watcher));
        let _publication = publication.unwrap();

        tokio::time::sleep(Duration::from_millis(100)).await;
        let _subscription = within(waiting_for(&target, TARGET, b"text"))
            .await
            .unwrap()
            .unwrap();
        signal(&sender, 9, 0, b"a line").await;
        assert_eq!(received(&target).await, b"a line");
        // Taken: offered no more.
        let offered = net.c1.relay.stats().offered_after;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(net.c1.relay.stats().offered_after, offered);
        let _ = (&net.c3, &net.l2, &net.l3, &net.l4);
    })
    .await;
}

#[tokio::test]
async fn a_track_sent_after_a_device_at_a_peer_that_watches_too_is_settled_at_once() {
    run(async {
        let net = network().await;
        // c2 has the device and a watcher, so c1 offers the track there
        // over both links between them, and c2 takes one. Which one wins
        // is a race: offered again when it is the watch's link without
        // the rule that a refusal but "nobody listens" settles.
        let watcher = server(&net.pki, &net.c2).await;
        let _watch = within(watcher.subscribe_tracks(ns("xx/acme"), Parameters::default()))
            .await
            .unwrap();
        let watching = {
            let watcher = watcher.clone();
            spawn_local(async move { take_any(&watcher).await })
        };
        let target = device(
            &net.pki,
            &net.c2,
            TARGET,
            moqt_location::next_connect_count(0),
        )
        .await;
        until(|| net.at(TARGET, "c2")).await;
        let held = waiting_for(&target, TARGET, b"in");
        until(|| net.c2.relay.stats().waiting == 1).await;
        // Until c2's watch is asked at c1.
        tokio::time::sleep(Duration::from_millis(200)).await;

        let sender = server(&net.pki, &net.c1).await;
        let _publication = within(sender.publish(
            ns(TARGET),
            b"in".to_vec(),
            9,
            Parameters::default(),
            properties(),
        ))
        .await
        .unwrap();
        let _subscription = within(held).await.unwrap().unwrap();
        let _watched = within(watching).await.unwrap();
        signal(&sender, 9, 0, b"to you").await;
        assert_eq!(received(&target).await, b"to you");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(net.c1.relay.stats().offered_after, 0);
        let _ = (&net.c3, &net.l2, &net.l3, &net.l4);
    })
    .await;
}

#[tokio::test]
async fn a_track_sent_after_a_device_that_has_it_from_another_sender_is_not_offered_again() {
    run(async {
        let net = network().await;
        // A watcher at c1 refuses the first track it is offered and takes
        // the second.
        let watcher = server(&net.pki, &net.c1).await;
        let _watch = within(watcher.subscribe_tracks(ns("xx/acme"), Parameters::default()))
            .await
            .unwrap();
        let watching = {
            let watcher = watcher.clone();
            spawn_local(async move {
                let incoming = watcher.accept_request().await.unwrap();
                let request = incoming.request().await.unwrap().expect("a request");
                let refused = moqt::RequestError {
                    code: moqt::request_error::UNINTERESTED,
                    retry_interval: 0,
                    reason: "not this one".to_string(),
                    redirect: Vec::new(),
                };
                request.reject(refused).await.unwrap();
                take_any(&watcher).await
            })
        };
        let target = device(
            &net.pki,
            &net.c2,
            TARGET,
            moqt_location::next_connect_count(0),
        )
        .await;
        until(|| net.at(TARGET, "c2")).await;
        let held = waiting_for(&target, TARGET, b"in");
        until(|| net.c2.relay.stats().waiting == 1).await;
        // Until c1's watch is asked at c2.
        tokio::time::sleep(Duration::from_millis(200)).await;

        // A sender at c2 has the device's track; c1's watcher refuses it.
        let first = server(&net.pki, &net.c2).await;
        let _first = within(first.publish(
            ns(TARGET),
            b"in".to_vec(),
            9,
            Parameters::default(),
            properties(),
        ))
        .await
        .unwrap();
        let _subscription = within(held).await.unwrap().unwrap();
        until(|| net.c1.relay.stats().tracks == 0).await;

        // A second sender at c1: the watcher takes it, c2 refuses it as it
        // has the track, and c1 leaves it at that.
        let second = server(&net.pki, &net.c1).await;
        let _second = within(second.publish(
            ns(TARGET),
            b"in".to_vec(),
            9,
            Parameters::default(),
            properties(),
        ))
        .await
        .unwrap();
        let _watched = within(watching).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(net.c1.relay.stats().offered_after, 0);
        let _ = (&net.c3, &net.l2, &net.l3, &net.l4);
    })
    .await;
}

/// A server sends a track into each of `DEVICES` devices at c2, from c2
/// itself and from c1: how long its PUBLISH takes to be answered, then,
/// as each device moves to c3, from the device's subscription there to
/// the track reaching it. Run with `cargo test --release -p moqt-relay
/// --all-features --test moves measure_sending_after_devices --
/// --ignored --nocapture`
#[tokio::test]
#[ignore]
async fn measure_sending_after_devices() {
    run(async {
        let devices: usize = std::env::var("DEVICES")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(300);
        let net = network().await;
        let us = |times: &mut Vec<Duration>, at: usize| {
            times.sort();
            times[at].as_secs_f64() * 1e6
        };
        for (place, at) in [("same", &net.c2), ("across", &net.c1)] {
            let mut held = Vec::new();
            for number in 0..devices {
                let name = format!("xx/{place}/d{number}");
                let count = moqt_location::next_connect_count(0);
                let device = device(&net.pki, &net.c2, &name, count).await;
                let waiting = waiting_for(&device, &name, b"in");
                held.push((name, count, device, waiting));
            }
            until(|| {
                held.iter()
                    .all(|(name, ..)| net.at(name, "c2"))
            })
            .await;
            let sender = server(&net.pki, at).await;
            let mut answered = Vec::new();
            let mut kept = Vec::new();
            for (alias, (name, _, _, waiting)) in (9..).zip(&mut held) {
                let started = std::time::Instant::now();
                let publication = within(sender.publish(
                    ns(name),
                    b"in".to_vec(),
                    alias,
                    Parameters::default(),
                    properties(),
                ))
                .await
                .unwrap();
                answered.push(started.elapsed());
                let subscription = within(waiting).await.unwrap().unwrap();
                kept.push((publication, subscription));
            }
            let mut followed = Vec::new();
            let mut moved = Vec::new();
            for (name, count, old, _) in &held {
                let new = device(&net.pki, &net.c3, name, *count + 1).await;
                let started = std::time::Instant::now();
                let subscription = within(waiting_for(&new, name, b"in"))
                    .await
                    .unwrap()
                    .unwrap();
                followed.push(started.elapsed());
                old.close(0, "moved");
                moved.push((new, subscription));
            }
            println!(
                "RESULT sender={place} devices={devices} answered_p50_us={:.0} answered_p99_us={:.0} answered_max_us={:.0} followed_p50_us={:.0} followed_p99_us={:.0} followed_max_us={:.0}",
                us(&mut answered, devices / 2),
                us(&mut answered, devices * 99 / 100),
                us(&mut answered, devices - 1),
                us(&mut followed, devices / 2),
                us(&mut followed, devices * 99 / 100),
                us(&mut followed, devices - 1),
            );
        }
        let _ = (&net.l2, &net.l3, &net.l4);
    })
    .await;
}
