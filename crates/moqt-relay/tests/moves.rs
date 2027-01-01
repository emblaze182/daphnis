//! Following a device that moves, over real QUIC on
//! loopback: a location server; core relays c1, c2 and c3, each finding
//! devices and the others through it; l2 and l4 below c1, l3 below c2. A
//! callee at l2 waits for, or hears, a caller that moves: between core
//! relays, below the callee's own, or with its relay.

use moqt::session::Role;
use moqt::{
    KeyValue, Message, Namespace, ObjectContent, ObjectDatagram, Parameters, SubgroupHeader,
    SubgroupId, SubgroupObject,
};
use moqt_location::lookup::{self, LookupClient};
use moqt_location::{device_options, Addresses, LocationServer};
use moqt_quic::{client_config, implementation_option, server_config, transport, Session};
use moqt_relay::links::{HopRules, Link};
use moqt_relay::{Drain, Limits, Locator, Relay};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::Endpoint;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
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
    /// Where relays push: closed, it is gone for them.
    endpoint: Endpoint,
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
    let (serving, endpoint) = (server.clone(), pushed.clone());
    spawn_local(async move { serving.serve(pushed).await });
    let serving = server.clone();
    spawn_local(async move { serving.serve_lookups(lookups, 10_000).await });
    Locations {
        server,
        endpoint,
        pushed: pushed_at,
        lookups: lookups_at,
    }
}

struct Named {
    relay: Relay,
    address: SocketAddr,
}

fn relay(pki: &Pki, locations: Option<&Locations>, name: &str) -> Named {
    relay_with(pki, locations, name, Limits::default())
}

/// `relay`, with its own limits.
fn relay_with(pki: &Pki, locations: Option<&Locations>, name: &str, limits: Limits) -> Named {
    let endpoint = Endpoint::server(pki.server(), loopback()).unwrap();
    let address = endpoint.local_addr().unwrap();
    let relay = Relay::with_locations(limits, name);
    let serving = relay.clone();
    spawn_local(async move { serving.serve(endpoint).await });
    let named = Named { relay, address };
    if let Some(locations) = locations {
        push(pki, locations, &named);
    }
    named
}

/// The relay pushes its devices' locations to the location server.
fn push(pki: &Pki, locations: &Locations, named: &Named) {
    named.relay.push_locations(
        Endpoint::client(loopback()).unwrap(),
        pki.client(),
        &[locations.pushed],
        "localhost",
        Addresses {
            internal: vec![named.address],
            public: Vec::new(),
        },
    );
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

/// The core relay finds devices elsewhere, and asks the other regions for
/// what is watched under the prefixes `across`.
fn locator(pki: &Pki, locations: &Locations, core: &Named, across: &[&str]) {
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
        across: across.iter().copied().map(ns).collect(),
    });
}

/// A device's session at a relay, with its connect count.
async fn device(pki: &Pki, at: &Named, name: &str, count: u64) -> Session {
    device_with(pki.client(), at.address, name, count).await
}

/// `device`, from what a task can own.
async fn device_with(
    config: quinn::ClientConfig,
    address: SocketAddr,
    name: &str,
    count: u64,
) -> Session {
    let connection = Endpoint::client(loopback())
        .unwrap()
        .connect_with(config, address, "localhost")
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
    network_where_c3_pushes(true).await
}

/// `network`, c3 pushing its devices' locations only if `pushes`; else
/// the test starts it with `push`.
async fn network_where_c3_pushes(pushes: bool) -> Network {
    let pki = Pki::new();
    let locations = location_server(&pki);
    let c1 = relay(&pki, Some(&locations), "c1");
    let c2 = relay(&pki, Some(&locations), "c2");
    let c3 = relay(&pki, pushes.then_some(&locations), "c3");
    locator(&pki, &locations, &c1, &[]);
    locator(&pki, &locations, &c2, &[]);
    locator(&pki, &locations, &c3, &[]);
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
            if session.send_datagram(out.into(), None).is_ok() {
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
        quiet: None,
        address: to.address,
        server_name: "localhost".to_string(),
    }
}

/// Relay l5, holding a link to c2, active, and one to c1, standby. The
/// first link up becomes active; if that was the one to c1, l5 hops to c2
/// before anything runs. Returns l5 and the hops it made so far.
async fn dual_homed(net: &Network) -> (Named, u64) {
    dual_homed_with(net, hop_rules()).await
}

async fn dual_homed_with(net: &Network, rules: HopRules) -> (Named, u64) {
    let l5 = relay(&net.pki, None, "l5");
    l5.relay.hold_links(
        vec![
            uplink(&net.pki, "to-c2", &net.c2),
            uplink(&net.pki, "to-c1", &net.c1),
        ],
        rules,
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

/// A track that moved to another link is served from it at once, also
/// while the old link is drained: a call put on hold just after a hop
/// pauses the caller then, not when the old link is let go.
#[tokio::test]
async fn a_call_put_on_hold_just_after_a_hop_pauses_the_caller_at_once() {
    run(async {
        let net = network().await;
        let rules = HopRules {
            drain: Duration::from_secs(3),
            ..hop_rules()
        };
        let (l5, hops) = dual_homed_with(&net, rules).await;
        let caller = device(
            &net.pki,
            &net.l2,
            CALLER,
            moqt_location::next_connect_count(0),
        )
        .await;
        until(|| net.caller_at("c1")).await;

        // The desk below l5 takes the caller's voice: l2, c1, c2, l5.
        let desk = device(&net.pki, &l5, "xx/acme/site7/a", 1).await;
        let holding = desk.clone();
        let held = spawn_local(async move {
            holding
                .subscribe(ns(CALLER), b"to-a".to_vec(), waiting())
                .await
        });
        until(|| net.c1.relay.stats().waiting == 1).await;
        let mut publication = publish(&caller).await;
        let mut subscription = within(held).await.unwrap().unwrap();
        let (told, mut heard) = tokio::sync::mpsc::unbounded_channel();
        spawn_local(async move {
            publication
                .serve(|update| {
                    let _ = told.send(update.paused);
                    Ok(())
                })
                .await
        });
        let stop = Rc::new(Cell::new(false));
        let _speaking = speak(&caller, 6, stop.clone());
        within(desk.read_datagram()).await.unwrap();

        // l5 hops to c1: the track switches at its first object there,
        // and the link to c2 is drained for 3 s; the hop counts once it
        // is let go.
        assert!(l5.relay.hop_to("to-c1"));
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(l5.relay.stats().hops, hops);

        subscription
            .update(Parameters {
                paused: Some(true),
                ..Parameters::default()
            })
            .unwrap();
        within(subscription.next()).await.unwrap();
        let told = tokio::time::timeout(Duration::from_secs(1), heard.recv()).await;
        assert_eq!(
            told.ok().flatten(),
            Some(Some(true)),
            "the caller was not paused in time"
        );
        stop.set(true);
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
    let subscription = within(request.accept_publish()).await.unwrap();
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
        // c1 is told of c4 before c4 serves there.
        let free = std::net::UdpSocket::bind(loopback()).unwrap();
        let address = free.local_addr().unwrap();
        drop(free);
        let c4 = Named {
            relay: Relay::with_locations(Limits::default(), "c4"),
            address,
        };
        push(&net.pki, &net.locations, &c4);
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

/// The location server says which core relays there are in the region, also
/// of one that starts once the watch is there.
#[tokio::test]
async fn a_watch_hears_every_core_relay_of_the_region() {
    run(async {
        let pki = Pki::new();
        let locations = location_server(&pki);
        let c1 = relay(&pki, Some(&locations), "c1");
        let c2 = relay(&pki, Some(&locations), "c2");
        locator(&pki, &locations, &c1, &[]);
        let watcher = server(&pki, &c1).await;
        let _watch = within(watcher.subscribe_tracks(ns("xx/acme"), Parameters::default()))
            .await
            .unwrap();
        let _at_c2 = heard_from(&pki, &c2, "xx/acme/d2", &watcher).await;
        let c3 = relay(&pki, Some(&locations), "c3");
        let _at_c3 = heard_from(&pki, &c3, "xx/acme/d3", &watcher).await;
    })
    .await;
}

/// A call's own words on itself, in the properties of its track in a pool:
/// the device's name, and the track of its voice under that name.
const CALL_DEVICE: u64 = 0x3801;
const CALL_VOICE: u64 = 0x3803;

/// A device puts its call into a pool: a track there that says whose call
/// it is, offered again and again while nobody watches the pool.
async fn call_into(
    pool: &str,
    device: &Session,
    name: &str,
    voice: &[u8],
) -> moqt_quic::Publication {
    let words = vec![
        KeyValue::Bytes(CALL_DEVICE, name.as_bytes().to_vec()),
        KeyValue::Bytes(CALL_VOICE, voice.to_vec()),
    ];
    within(async {
        loop {
            let (track, none) = (b"call".to_vec(), Parameters::default());
            let offered = device.publish(ns(pool), track, 5, none, words.clone());
            match offered.await {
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

/// The next call a watcher of a pool sees: its place in the pool, its
/// device and the track of its voice, and the subscription that ends with
/// the call.
async fn next_call(watcher: &Session) -> (Namespace, String, Vec<u8>, moqt_quic::Subscription) {
    let incoming = within(watcher.accept_request()).await.unwrap();
    let request = within(incoming.request()).await.unwrap().unwrap();
    let Message::Publish {
        namespace,
        properties,
        ..
    } = &request.message
    else {
        panic!("not a PUBLISH: {:?}", request.message)
    };
    let place = namespace.clone();
    let [KeyValue::Bytes(CALL_DEVICE, device), KeyValue::Bytes(CALL_VOICE, voice)] =
        &properties[..]
    else {
        panic!("not a call's words: {properties:?}")
    };
    let (device, voice) = (String::from_utf8(device.clone()).unwrap(), voice.clone());
    let subscription = within(request.accept_publish()).await.unwrap();
    (place, device, voice, subscription)
}

async fn watch(watcher: &Session, prefix: &str) -> moqt_quic::TrackWatch {
    within(watcher.subscribe_tracks(ns(prefix), Parameters::default()))
        .await
        .unwrap()
}

/// Waits until these location servers know where the device is: one of
/// another region hears of a device that connects a moment later.
async fn known_at(locations: &[&Locations], device: &str) {
    let knows = |at: &&Locations| at.server.lookup(device.as_bytes()).is_some();
    until(|| locations.iter().all(knows)).await;
}

/// A device at `at` puts its call into a pool at `place`, where `server`
/// watches: the server sees it, reaches the caller under the device's own
/// name, and the two hear each other. `core` is the core relay the device is
/// at or below, and `locations` the location servers there are.
async fn called_and_answered(
    pki: &Pki,
    locations: &[&Locations],
    server: &Session,
    at_server: &RefCell<HashMap<(u64, u64), u32>>,
    [at, core]: [&Named; 2],
    [name, place]: [&str; 2],
) {
    let count = moqt_location::next_connect_count(0);
    let voice_name = format!("audio-out.{count:x}");
    let device = device(pki, at, name, count).await;
    // It waits for who speaks to it, as a device does all the time.
    let waiting_before = core.relay.stats().waiting;
    let incoming = waiting_for(&device, name, b"audio-in");
    until(|| core.relay.stats().waiting > waiting_before).await;
    known_at(locations, name).await;
    let (call, (seen_at, caller, voice, mut in_pool)) = tokio::join!(
        call_into(place, &device, name, voice_name.as_bytes()),
        next_call(server)
    );
    assert_eq!((seen_at, &*caller), (ns(place), name));

    // It asks for the caller's voice and speaks into its name; the
    // caller, hearing that it is answered, offers its voice.
    let from_caller = waiting_for(server, &caller, &voice);
    let _speaking = speak_into(server, &caller).await.unwrap();
    let _incoming = within(incoming).await.unwrap().unwrap();
    let _out = offer_voice(&device, name, count, 6).await;
    let from_caller = within(from_caller).await.unwrap().unwrap();
    let at_device = listen(&device);
    let stop = Rc::new(Cell::new(false));
    let device_sent = speak(&device, 6, stop.clone());
    let server_sent = speak(server, 9, stop.clone());
    tokio::time::sleep(Duration::from_millis(200)).await;
    stop.set(true);
    let (device_sent, server_sent) = (device_sent.await.unwrap(), server_sent.await.unwrap());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let alias = from_caller.track_alias;
    let once = |group| at_server.borrow().get(&(alias, group)) == Some(&1);
    assert!(
        device_sent > 0 && (0..device_sent).all(once),
        "the device's voice"
    );
    heard_all(&at_device, server_sent).expect("the server's voice");

    within(call.done(moqt::publish_done::TRACK_ENDED, 0, "over"))
        .await
        .unwrap();
    let done = within(in_pool.done()).await.unwrap();
    assert_eq!(done.status, moqt::publish_done::TRACK_ENDED);
}

/// Devices of two trees call into one pool, by a track in the pool that
/// says whose call it is. A server that watches the pool at another core
/// relay sees both, reaches the caller under the device's own name, and
/// the two hear each other.
#[tokio::test]
async fn a_call_put_into_a_pool_is_answered_from_another_core_relay() {
    run(async {
        let net = network().await;
        let server = server(&net.pki, &net.c1).await;
        let _watch = watch(&server, "pool").await;
        let at_server = listen_tracks(&server);
        for (at, core, name, place) in [
            (&net.c2, &net.c2, "xx/acme/site7/d1", "pool/xx/41"),
            (&net.l3, &net.c2, "yy/globex/site1/d2", "pool/yy/42"),
            (&net.c3, &net.c3, "xx/acme/site7/d3", "pool/xx/43"),
            (&net.l2, &net.c1, "yy/globex/site1/d4", "pool/yy/44"),
        ] {
            let (locations, called) = ([&net.locations], [name, place]);
            called_and_answered(
                &net.pki,
                &locations,
                &server,
                &at_server,
                [at, core],
                called,
            )
            .await;
        }
        let _ = &net.l4;
    })
    .await;
}

/// Two regions, `c1` and `c2` with `l1` below c1 in one, `e1` with `m1`
/// below it in the other, each with a location server that follows the
/// other's.
struct Regions {
    pki: Pki,
    west: Locations,
    east: Locations,
    c1: Named,
    c2: Named,
    l1: Named,
    e1: Named,
    m1: Named,
}

/// The regions, where what lies under the prefixes `across` crosses.
async fn regions(across: &[&str]) -> Regions {
    let pki = Pki::new();
    let (west, east) = (location_server(&pki), location_server(&pki));
    for (server, other) in [(&west, &east), (&east, &west)] {
        spawn_local(server.server.follow_regions(
            Endpoint::client(loopback()).unwrap(),
            pki.client(),
            vec![vec![other.pushed]],
            "localhost".to_string(),
            WAIT,
        ));
    }
    let [c1, c2] = ["c1", "c2"].map(|name| relay(&pki, Some(&west), name));
    let e1 = relay(&pki, Some(&east), "e1");
    for (core, locations) in [(&c1, &west), (&c2, &west), (&e1, &east)] {
        locator(&pki, locations, core, across);
    }
    let [l1, m1] = ["l1", "m1"].map(|name| relay(&pki, None, name));
    link(&pki, &l1, &c1).await;
    link(&pki, &m1, &e1).await;
    until(|| [&west, &east].map(|at| at.server.stats().devices) == [2; 2]).await;
    Regions {
        pki,
        west,
        east,
        c1,
        c2,
        l1,
        e1,
        m1,
    }
}

/// A call in a pool is seen and answered in every region, from wherever
/// there the pool is watched.
#[tokio::test]
async fn a_call_put_into_a_pool_is_answered_from_another_region() {
    run(async {
        let net = regions(&["pool"]).await;
        let mut number = 0;
        for (watched_at, places) in [
            (&net.c1, [[&net.e1; 2], [&net.m1, &net.e1]]),
            (&net.l1, [[&net.e1; 2], [&net.m1, &net.e1]]),
            (&net.m1, [[&net.c2; 2], [&net.l1, &net.c1]]),
        ] {
            let server = server(&net.pki, watched_at).await;
            let _watch = watch(&server, "pool").await;
            let at_server = listen_tracks(&server);
            for place in places {
                number += 1;
                let name = format!("xx/acme/site7/d{number}");
                let called = [&*name, &format!("pool/xx/{number}")];
                let locations = [&net.west, &net.east];
                called_and_answered(&net.pki, &locations, &server, &at_server, place, called).await;
            }
        }
    })
    .await;
}

/// A call is watched in its own region and in another one, and both answer
/// it at the same moment: one has it, the other is told so. When the one that
/// has it is gone, the other region can take the call over.
#[tokio::test]
async fn a_call_is_taken_over_by_another_region_once_nobody_has_it() {
    run(async {
        let net = regions(&["pool"]).await;
        for (number, at) in [&net.e1, &net.m1].into_iter().enumerate() {
            let servers = [
                server(&net.pki, &net.e1).await,
                server(&net.pki, &net.c1).await,
            ];
            let mut watches = Vec::new();
            for server in &servers {
                watches.push(watch(server, "pool").await);
            }
            let name = format!("xx/acme/site7/d{number}");
            let caller = device(&net.pki, at, &name, moqt_location::next_connect_count(0)).await;
            let incoming = waiting_for(&caller, &name, b"audio-in");
            until(|| net.e1.relay.stats().waiting == 1).await;
            known_at(&[&net.west, &net.east], &name).await;
            let place = format!("pool/xx/{number}");
            let (_call, here, elsewhere) = tokio::join!(
                call_into(&place, &caller, &name, b"audio-out"),
                next_call(&servers[0]),
                next_call(&servers[1])
            );
            assert_eq!([&here.1, &elsewhere.1], [&name; 2]);

            let answers = tokio::join!(
                speak_into(&servers[0], &name),
                speak_into(&servers[1], &name)
            );
            let mut incoming = within(incoming).await.unwrap().unwrap();
            let has_it = usize::from(answers.0.is_err());
            let (taken, refused) = match has_it {
                0 => (&answers.0, &answers.1),
                _ => (&answers.1, &answers.0),
            };
            assert!(taken.is_ok() && told_taken(refused), "{number}");
            let other = &servers[1 - has_it];
            assert!(told_taken(&speak_into(other, &name).await), "{number}");

            // It is gone without a word on the call, and the caller, who has
            // not asked again, hears the other one.
            servers[has_it].close(0, "gone");
            let taking_over = async {
                loop {
                    if let Ok(speaking) = speak_into(other, &name).await {
                        return speaking;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            };
            let speaking = within(taking_over).await;
            signal(other, 9, 0, b"I have you now").await;
            assert_eq!(received(&caller).await, b"I have you now");
            within(speaking.done(moqt::publish_done::TRACK_ENDED, 1, "over"))
                .await
                .unwrap();
            let done = within(incoming.done()).await.unwrap();
            assert_eq!(done.status, moqt::publish_done::TRACK_ENDED);
        }
    })
    .await;
}

/// Only what lies under the prefixes given is asked of another region, also
/// for a watch that is wider than they are; and no link goes there before
/// something is.
#[tokio::test]
async fn only_what_crosses_is_watched_in_another_region() {
    run(async {
        let net = regions(&["pool/xx", "pool/zz"]).await;
        let server = server(&net.pki, &net.c1).await;
        let _devices = watch(&server, "xx/acme").await;
        let _at_c2 = heard_from(&net.pki, &net.c2, "xx/acme/d1", &server).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(net.e1.relay.stats().sessions, 1, "m1 alone");

        let _pool = watch(&server, "pool").await;
        let count = moqt_location::next_connect_count(0);
        let caller = device(&net.pki, &net.e1, "xx/acme/d2", count).await;
        let calling = call_into("pool/xx/1", &caller, "xx/acme/d2", b"audio-out");
        let (_call, seen) = tokio::join!(calling, next_call(&server));
        assert_eq!(seen.0, ns("pool/xx/1"));
        // Its own track, and a call in another part of the pool.
        for (place, track) in [("xx/acme/d2", "out"), ("pool/yy/2", "call")] {
            let none = Parameters::default();
            let offered = caller.publish(ns(place), track.into(), 7, none, properties());
            let answer = within(offered).await;
            assert!(
                matches!(&answer, Err(moqt_quic::Error::Refused(error))
                    if error.code == moqt::request_error::UNINTERESTED),
                "{place}: {:?}",
                answer.map(|_| "taken")
            );
        }
        // In the server's own region that part is seen.
        let near = device(&net.pki, &net.c2, "xx/acme/d3", count).await;
        let calling = call_into("pool/yy/3", &near, "xx/acme/d3", b"audio-out");
        let (_near, seen) = tokio::join!(calling, next_call(&server));
        assert_eq!(seen.0, ns("pool/yy/3"));
        let _ = (&net.l1, &net.west, &net.east);
    })
    .await;
}

/// A core relay of another region that is gone and comes back elsewhere is
/// asked again for what is watched, as soon as the location servers name it.
#[tokio::test]
async fn a_region_that_comes_back_is_watched_again() {
    run(async {
        let net = regions(&["pool"]).await;
        let server = server(&net.pki, &net.c1).await;
        let _watch = watch(&server, "pool").await;
        let count = moqt_location::next_connect_count(0);
        let first = device(&net.pki, &net.e1, "xx/acme/d1", count).await;
        let calling = call_into("pool/1", &first, "xx/acme/d1", b"audio-out");
        let (_first, mut seen) = tokio::join!(calling, next_call(&server));
        net.e1.relay.shutdown();
        let done = within(seen.3.done()).await.unwrap();
        assert_eq!(done.status, moqt::publish_done::GOING_AWAY);

        let back = relay(&net.pki, Some(&net.east), "e1");
        let second = device(&net.pki, &back, "xx/acme/d1", count + 1).await;
        let calling = call_into("pool/2", &second, "xx/acme/d1", b"audio-out");
        let (_second, seen) = tokio::join!(calling, next_call(&server));
        assert_eq!(seen.0, ns("pool/2"));
        let _ = (&net.c2, &net.l1, &net.m1);
    })
    .await;
}

/// Every watcher of a pool sees a call in it, wherever it watches: one that
/// watches only a part of the pool, and one that comes when the call is
/// already there. When the device takes the call out, because one of them
/// answered it, all of them see that.
#[tokio::test]
async fn a_call_in_a_pool_is_seen_by_every_watcher_and_its_end_too() {
    run(async {
        let net = network().await;
        let count = moqt_location::next_connect_count(0);
        let caller = device(&net.pki, &net.c2, "xx/acme/site7/d1", count).await;
        let (first, part) = (
            server(&net.pki, &net.c1).await,
            server(&net.pki, &net.c3).await,
        );
        let _first = watch(&first, "pool").await;
        let _part = watch(&part, "pool/xx").await;
        let other = server(&net.pki, &net.c3).await;
        let _other = watch(&other, "pool/yy").await;
        let (call, at_first, at_part) = tokio::join!(
            call_into("pool/xx/41", &caller, "xx/acme/site7/d1", b"audio-out"),
            next_call(&first),
            next_call(&part)
        );
        let mut seen = vec![at_first, at_part];
        let mut watchers = Vec::new();
        for at in [&net.c1, &net.c2, &net.c3, &net.l2, &net.l3] {
            let late = server(&net.pki, at).await;
            let watching = watch(&late, "pool").await;
            seen.push(next_call(&late).await);
            watchers.push((late, watching));
        }
        for (place, device, ..) in &seen {
            assert_eq!((place, &**device), (&ns("pool/xx/41"), "xx/acme/site7/d1"));
        }
        // What the device says on the call's track reaches each of them.
        let everyone = [&first, &part].into_iter();
        let everyone = everyone.chain(watchers.iter().map(|(late, _)| late));
        let mut group = 0;
        for watcher in everyone {
            // Not heard by one whose answer is still on its way.
            let hears = async {
                loop {
                    signal(&caller, 5, group, b"rings").await;
                    group += 1;
                    let said = tokio::time::timeout(Duration::from_millis(50), received(watcher));
                    if let Ok(said) = said.await {
                        return said;
                    }
                }
            };
            assert_eq!(within(hears).await, b"rings");
        }
        within(call.done(moqt::publish_done::TRACK_ENDED, group, "answered"))
            .await
            .unwrap();
        for (_, _, _, in_pool) in &mut seen {
            let done = within(in_pool.done()).await.unwrap();
            assert_eq!(done.status, moqt::publish_done::TRACK_ENDED);
        }
        let more = tokio::time::timeout(Duration::from_millis(200), other.accept_request()).await;
        assert!(more.is_err(), "another part of the pool saw the call");
        let _ = &net.l4;
    })
    .await;
}

/// What crosses between two regions for a pool that one of them watches in
/// the other: for the watch itself, for each call, one at a time, and for an
/// hour in which nothing happens, in bytes of UDP there (from the relay that
/// watches) and back.
/// `CALLS=300 cargo test --release -p moqt-relay --test moves
/// measure_a_pool_across_regions -- --ignored --nocapture`
#[tokio::test]
#[ignore]
async fn measure_a_pool_across_regions() {
    run(async {
        let calls: usize = std::env::var("CALLS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(300);
        let net = regions(&["pool"]).await;
        let e2 = relay(&net.pki, None, "e2");
        let way = path(e2.address);
        let seen_there = Named {
            relay: e2.relay.clone(),
            address: way.address,
        };
        push(&net.pki, &net.east, &seen_there);
        // As the program links to its peers.
        let idle = Duration::from_secs(30);
        let limits = transport(1024, 1024, idle, Some(Duration::from_secs(5))).unwrap();
        net.c1.relay.set_locator(Locator {
            lookups: LookupClient::new(
                Endpoint::client(loopback()).unwrap(),
                lookup::client_config(net.pki.roots()).unwrap(),
                vec![net.west.lookups],
                "localhost",
            ),
            own: None,
            endpoint: Endpoint::client(loopback()).unwrap(),
            config: client_config(net.pki.roots(), limits).unwrap(),
            server_name: "localhost".to_string(),
            across: vec![ns("pool")],
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(way.passed.get(), [[0; 2]; 2], "nobody watches yet");
        let since = |before: [[u64; 2]; 2]| {
            let now = way.passed.get();
            [0, 1].map(|way| [0, 1].map(|what| (now[way][what] - before[way][what]) as f64))
        };

        let server = server(&net.pki, &net.c1).await;
        let _watch = watch(&server, "pool").await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let link = since([[0; 2]; 2]);
        let name = "xx/acme/site7/d1";
        let count = moqt_location::next_connect_count(0);
        let caller = device(&net.pki, &e2, name, count).await;
        let voice = format!("audio-out.{count:x}");
        let (before, mut times) = (way.passed.get(), Vec::new());
        for number in 0..calls {
            let place = format!("pool/xx/{number}");
            let began = std::time::Instant::now();
            let (call, mut seen) =
                tokio::join!(call_into(&place, &caller, name, voice.as_bytes()), async {
                    let seen = next_call(&server).await;
                    times.push(began.elapsed());
                    seen
                });
            tokio::time::sleep(Duration::from_millis(50)).await;
            within(call.done(moqt::publish_done::TRACK_ENDED, 0, "over"))
                .await
                .unwrap();
            within(seen.3.done()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let each = since(before).map(|way| way.map(|all| all / calls as f64));
        let before = way.passed.get();
        tokio::time::sleep(Duration::from_secs(20)).await;
        let quiet = since(before).map(|way| way.map(|all| all * 180.0));
        times.sort();
        println!(
            "RESULT calls={calls} watch_bytes={:.0},{:.0} call_bytes={:.0},{:.0} \
             call_datagrams={:.1},{:.1} quiet_hour_bytes={:.0},{:.0} seen_p50_us={} seen_p99_us={}",
            link[0][1],
            link[1][1],
            each[0][1],
            each[1][1],
            each[0][0],
            each[1][0],
            quiet[0][1],
            quiet[1][1],
            times[calls / 2].as_micros(),
            times[calls * 99 / 100].as_micros()
        );
    })
    .await;
}

/// A call stays in its pool while its device moves to another core relay,
/// also one of another region, make before break: who watches sees one call,
/// not an end and a new one.
#[tokio::test]
async fn a_call_stays_in_its_pool_while_its_device_moves() {
    run(async {
        let net = regions(&["pool"]).await;
        let c3 = relay(&net.pki, Some(&net.west), "c3");
        locator(&net.pki, &net.west, &c3, &["pool"]);
        let server = server(&net.pki, &net.c1).await;
        let _watch = watch(&server, "pool").await;
        let moves = [[&net.c2, &c3], [&net.e1, &net.c2], [&net.c2, &net.m1]];
        for (number, [from, to]) in moves.into_iter().enumerate() {
            let (name, place) = (format!("xx/acme/d{number}"), format!("pool/{number}"));
            let count = moqt_location::next_connect_count(0);
            let old = device(&net.pki, from, &name, count).await;
            let (_call, (.., mut in_pool)) = tokio::join!(
                call_into(&place, &old, &name, b"audio-out"),
                next_call(&server)
            );
            let new = device(&net.pki, to, &name, count + 1).await;
            let call = call_into(&place, &new, &name, b"audio-out").await;
            old.close(0, "moved");
            tokio::select! {
                ended = in_pool.done() => panic!("{number}: the call ended: {ended:?}"),
                again = server.accept_request() => panic!("{number}: seen again: {}", again.is_ok()),
                () = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
            within(call.done(moqt::publish_done::TRACK_ENDED, 0, "over"))
                .await
                .unwrap();
            let done = within(in_pool.done()).await.unwrap();
            assert_eq!(done.status, moqt::publish_done::TRACK_ENDED);
        }
        let _ = (&net.l1, &net.east);
    })
    .await;
}

/// A call leaves the pool with its device's session, though the device did
/// not take it out, and is not shown to who comes later.
#[tokio::test]
async fn a_call_whose_device_is_gone_leaves_the_pool() {
    run(async {
        let net = network().await;
        let server = server(&net.pki, &net.c1).await;
        let _watch = watch(&server, "pool").await;
        let (name, count) = ("xx/acme/site7/d1", moqt_location::next_connect_count(0));
        let device = device(&net.pki, &net.c2, name, count).await;
        let (_call, (.., mut in_pool)) = tokio::join!(
            call_into("pool/41", &device, name, b"audio-out"),
            next_call(&server)
        );
        device.close(0, "gone");
        let done = within(in_pool.done()).await.unwrap();
        assert_eq!(done.status, moqt::publish_done::GOING_AWAY);
        let late = self::server(&net.pki, &net.c1).await;
        let _late = watch(&late, "pool").await;
        let ghost = tokio::time::timeout(Duration::from_millis(300), late.accept_request()).await;
        assert!(ghost.is_err(), "a call that is over is shown");
        let _ = (&net.l2, &net.l3, &net.l4);
    })
    .await;
}

/// Speaks into a device: its `audio-in`, published once.
async fn speak_into(
    speaker: &Session,
    device: &str,
) -> Result<moqt_quic::Publication, moqt_quic::Error> {
    let (track, none) = (b"audio-in".to_vec(), Parameters::default());
    within(speaker.publish(ns(device), track, 9, none, properties())).await
}

/// Whether a speaker was refused because another one has the device, in
/// words, and without what is between relays.
fn told_taken(answer: &Result<moqt_quic::Publication, moqt_quic::Error>) -> bool {
    matches!(answer, Err(moqt_quic::Error::Refused(error))
        if error.code == moqt::request_error::NOT_SUPPORTED
            && error.reason == "track already has a publisher"
            && error.details.is_empty())
}

/// Where a device is, and where two are that speak into it: every kind of
/// place, seen from the device's relay.
const PLACES: [[&str; 3]; 16] = [
    ["c2", "c1", "c1"],
    ["c2", "c1", "c3"],
    ["c2", "c2", "c1"],
    ["c2", "c1", "c2"],
    ["c2", "c2", "c2"],
    ["c2", "c1", "l3"],
    ["c2", "l3", "c1"],
    ["c2", "l2", "c2"],
    ["c2", "c2", "l2"],
    ["l3", "l3", "l3"],
    ["l3", "l3", "c2"],
    ["l3", "c2", "l3"],
    ["l3", "l3", "c1"],
    ["l3", "c1", "l3"],
    ["l3", "l3", "l2"],
    ["l3", "l2", "l3"],
];

impl Network {
    fn named(&self, name: &str) -> &Named {
        match name {
            "c1" => &self.c1,
            "c2" => &self.c2,
            "c3" => &self.c3,
            "l2" => &self.l2,
            "l3" => &self.l3,
            _ => &self.l4,
        }
    }

    /// A device at c2, or below it at l3, that waits for who speaks to it.
    async fn listening(
        &self,
        at: &str,
        name: &str,
    ) -> (
        Session,
        tokio::task::JoinHandle<Result<moqt_quic::Subscription, moqt_quic::Error>>,
    ) {
        let count = moqt_location::next_connect_count(0);
        let device = device(&self.pki, self.named(at), name, count).await;
        until(|| self.at(name, "c2")).await;
        let waiting = self.c2.relay.stats().waiting;
        let incoming = waiting_for(&device, name, b"audio-in");
        until(|| self.c2.relay.stats().waiting > waiting).await;
        (device, incoming)
    }
}

/// Who speaks to a device has it until it ends: whoever comes second is
/// refused and told so, wherever the three are, and the first one loses
/// nothing. Then the second one may.
#[tokio::test]
async fn a_second_speaker_is_refused_until_the_first_one_ends() {
    run(async {
        let net = Rc::new(network().await);
        let mut waiting = Vec::new();
        for (number, places) in PLACES.into_iter().enumerate() {
            let name = format!("xx/acme/site{number}/d");
            let (device, incoming) = net.listening(places[0], &name).await;
            waiting.push((places, name, device, incoming));
        }
        let mut cases = tokio::task::JoinSet::new();
        for (places, name, device, incoming) in waiting {
            let net = net.clone();
            cases.spawn_local(async move {
                let first = server(&net.pki, net.named(places[1])).await;
                let second = server(&net.pki, net.named(places[2])).await;
                let publication = speak_into(&first, &name).await.unwrap();
                let mut incoming = within(incoming).await.unwrap().unwrap();
                let heard = listen(&device);
                let stop = Rc::new(Cell::new(false));
                let speaking = speak(&first, 9, stop.clone());
                for _ in 0..3 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let answer = speak_into(&second, &name).await;
                    assert!(
                        told_taken(&answer),
                        "{places:?}: {:?}",
                        answer.map(|_| "taken")
                    );
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
                stop.set(true);
                let sent = within(speaking).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
                heard_all(&heard, sent).unwrap_or_else(|lost| panic!("{places:?}: {lost}"));

                within(publication.done(moqt::publish_done::TRACK_ENDED, 0, "over"))
                    .await
                    .unwrap();
                let done = within(incoming.done()).await.unwrap();
                assert_eq!(done.status, moqt::publish_done::TRACK_ENDED, "{places:?}");
                let incoming = waiting_for(&device, &name, b"audio-in");
                let taken = async {
                    loop {
                        if let Ok(publication) = speak_into(&second, &name).await {
                            return publication;
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                };
                let _publication = within(taken).await;
                let _incoming = within(incoming).await.unwrap().unwrap();
                signal(&second, 9, 0, name.as_bytes()).await;
                assert_eq!(received(&device).await, name.as_bytes());
            });
        }
        while let Some(case) = cases.join_next().await {
            case.unwrap();
        }
    })
    .await;
}

/// Two that speak to a device at the same moment: one has it and is heard,
/// the other is told so.
#[tokio::test]
async fn of_two_that_speak_at_once_one_is_heard_and_the_other_told() {
    run(async {
        let net = network().await;
        for (number, places) in PLACES.into_iter().enumerate() {
            let name = format!("xx/acme/site{number}/d");
            let (device, incoming) = net.listening(places[0], &name).await;
            let speakers = [
                server(&net.pki, net.named(places[1])).await,
                server(&net.pki, net.named(places[2])).await,
            ];
            let (first, second) = tokio::join!(
                speak_into(&speakers[0], &name),
                speak_into(&speakers[1], &name)
            );
            let _incoming = within(incoming).await.unwrap().unwrap();
            let has_it = usize::from(first.is_err());
            assert!(
                [&first, &second][has_it].is_ok() && told_taken([&first, &second][1 - has_it]),
                "{places:?}: {:?}, {:?}",
                first.as_ref().map(|_| "taken"),
                second.as_ref().map(|_| "taken")
            );
            signal(&speakers[has_it], 9, 0, name.as_bytes()).await;
            assert_eq!(received(&device).await, name.as_bytes(), "{places:?}");
        }
    })
    .await;
}

/// A speaker that moves to another relay in the call is no second one: it
/// is taken there under its name, and nothing is lost.
#[tokio::test]
async fn a_speaker_that_moves_keeps_the_device_it_speaks_to() {
    run(async {
        let net = network().await;
        let moves = [
            ["c2", "c1", "c2"],
            ["c2", "c2", "c1"],
            ["c2", "c1", "c3"],
            ["l3", "c2", "l3"],
            ["l3", "l3", "c2"],
            ["l3", "l3", "c1"],
        ];
        for (number, places) in moves.into_iter().enumerate() {
            let name = format!("xx/acme/site{number}/d");
            let (listener, incoming) = net.listening(places[0], &name).await;
            let speaker = format!("yy/speaker/s{number}");
            let count = moqt_location::next_connect_count(0);
            let old = device(&net.pki, net.named(places[1]), &speaker, count).await;
            let _old = speak_into(&old, &name).await.unwrap();
            let _incoming = within(incoming).await.unwrap().unwrap();
            let heard = listen(&listener);
            let stop = Rc::new(Cell::new(false));
            let via = Rc::new(RefCell::new((old.clone(), 9)));
            let speaking = speak_via(via.clone(), Duration::from_millis(5), stop.clone());
            tokio::time::sleep(Duration::from_millis(200)).await;

            let new = device(&net.pki, net.named(places[2]), &speaker, count + 1).await;
            let _new = speak_into(&new, &name).await.expect("no second speaker");
            *via.borrow_mut() = (new.clone(), 9);
            old.close(0, "moved");
            tokio::time::sleep(Duration::from_millis(500)).await;
            stop.set(true);
            let sent = within(speaking).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            heard_all(&heard, sent).unwrap_or_else(|lost| panic!("{places:?}: {lost}"));
        }
    })
    .await;
}

/// What a server that asked for tracks by prefix hears, taking each track
/// it is offered.
fn hears(server: &Session) -> Rc<RefCell<HashSet<Vec<u8>>>> {
    let heard: Rc<RefCell<HashSet<Vec<u8>>>> = Rc::default();
    let (taking, listening, all) = (server.clone(), server.clone(), heard.clone());
    spawn_local(async move {
        let mut tracks = Vec::new();
        while let Ok(incoming) = taking.accept_request().await {
            if let Ok(Some(request)) = incoming.request().await {
                tracks.push(request.accept_publish().await);
            }
        }
    });
    spawn_local(async move {
        while let Ok(mut stream) = listening.accept_subgroup().await {
            while let Ok(Some(received)) = stream.next().await {
                if let ObjectContent::Payload(bytes) = received.object.content {
                    all.borrow_mut().insert(bytes.to_vec());
                }
            }
        }
    });
    heard
}

/// Signals from a device, again and again as each is heard where its track
/// is by then, until every one of `watches` has heard it.
async fn heard_by_all(device: &Session, said: &str, watches: &[Rc<RefCell<HashSet<Vec<u8>>>>]) {
    let started = tokio::time::Instant::now();
    for group in 0.. {
        let heard: Vec<bool> = watches
            .iter()
            .map(|heard| heard.borrow().contains(said.as_bytes()))
            .collect();
        if heard.iter().all(|heard| *heard) {
            return;
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{said}: {heard:?}"
        );
        signal(device, 6, group, said.as_bytes()).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A device that moves from one core relay to another is still heard where
/// a third one is watched: the relay it moves to had its track from a peer,
/// which it passes to no other, and has it itself now.
#[tokio::test]
async fn a_watch_hears_a_device_that_moves_between_two_other_core_relays() {
    run(async {
        let net = network().await;
        let (mut servers, mut watches) = (Vec::new(), Vec::new());
        for at in [&net.c1, &net.c2] {
            let server = server(&net.pki, at).await;
            let asked = server.subscribe_tracks(ns("xx/acme"), Parameters::default());
            let watch = within(asked).await.unwrap();
            watches.push(hears(&server));
            servers.push((server, watch));
        }
        let mut places: Vec<(Session, _)> = Vec::new();
        for (round, at) in [&net.c3, &net.c1, &net.c3, &net.c2].into_iter().enumerate() {
            let count = moqt_location::next_connect_count(0);
            let device = device(&net.pki, at, "xx/acme/d1", count).await;
            let publication = offer_out(&device, "xx/acme/d1").await;
            // The old session goes once the new one is there.
            if let Some((old, _)) = places.last() {
                old.close(0, "moved");
            }
            heard_by_all(&device, &format!("from place {round}"), &watches).await;
            places.push((device, publication));
        }
        // It leaves for good: no relay keeps the track, as two would that
        // took it from each other.
        places[3].0.close(0, "gone");
        for relay in [&net.c1, &net.c2, &net.c3] {
            until(|| relay.relay.stats().tracks == 0).await;
        }
    })
    .await;
}

/// A device below a relay that hops from one core relay to another is heard
/// at every core relay all along: where the relay was, where it goes and
/// elsewhere. So is a device at a core relay where the one that hops is
/// watched.
#[tokio::test]
async fn a_watch_loses_nothing_while_a_relay_below_hops() {
    run(async {
        let net = network().await;
        let (l5, hops) = dual_homed(&net).await;
        let count = moqt_location::next_connect_count(0);
        let below = device(&net.pki, &l5, "xx/acme/d1", count).await;
        let there = device(&net.pki, &net.c3, "xx/acme/d2", count).await;
        until(|| net.at("xx/acme/d1", "c2")).await;
        let (mut servers, mut watches) = (Vec::new(), Vec::new());
        for at in [&net.c1, &net.c2, &net.c3, &l5] {
            let server = server(&net.pki, at).await;
            let asked = server.subscribe_tracks(ns("xx/acme"), Parameters::default());
            let watch = within(asked).await.unwrap();
            watches.push(hears(&server));
            servers.push((server, watch));
        }
        let _below = offer_out(&below, "xx/acme/d1").await;
        let _there = offer_out(&there, "xx/acme/d2").await;
        heard_by_all(&below, "below", &watches).await;
        heard_by_all(&there, "there", &watches).await;

        assert!(l5.relay.hop_to("to-c1"));
        let hopped = || l5.relay.stats().hops == hops + 1;
        let (mut said, mut after) = (Vec::new(), 0);
        while after < 20 {
            after += u32::from(hopped());
            let group = 1_000 + said.len() as u64;
            for (device, name) in [(&below, "below"), (&there, "there")] {
                let words = format!("{name} {group}");
                signal(device, 6, group, words.as_bytes()).await;
                said.push(words);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        for (heard, at) in watches.iter().zip(["c1", "c2", "c3", "l5"]) {
            let heard = heard.borrow();
            let lost: Vec<_> = said
                .iter()
                .filter(|words| !heard.contains(words.as_bytes()))
                .collect();
            assert!(lost.is_empty(), "at {at} of {}: lost {lost:?}", said.len());
        }
    })
    .await;
}

/// A watch that took a device's track from the place the device is leaving,
/// as that one offered it last, has it from the device's new place again
/// once the old one lets go.
#[tokio::test]
async fn a_watch_goes_back_to_where_a_device_is_after_a_late_offer() {
    run(async {
        let net = network().await;
        let server = server(&net.pki, &net.c2).await;
        let asked = server.subscribe_tracks(ns("xx/acme"), Parameters::default());
        let _watch = within(asked).await.unwrap();
        let watches = [hears(&server)];
        let count = moqt_location::next_connect_count(0);
        let new = device(&net.pki, &net.c1, "xx/acme/d1", count + 1).await;
        let _there = offer_out(&new, "xx/acme/d1").await;
        heard_by_all(&new, "from the new place", &watches).await;
        let old = device(&net.pki, &net.c3, "xx/acme/d1", count).await;
        let _late = offer_out(&old, "xx/acme/d1").await;
        heard_by_all(&old, "from the old place", &watches).await;
        old.close(0, "moved");
        heard_by_all(&new, "from the new place again", &watches).await;
    })
    .await;
}

/// A watch that begins while a device's track still goes over from the core
/// relay it left to the one it came to has it from there as well: for a
/// moment neither says it is its own.
#[tokio::test]
async fn a_watch_that_begins_while_a_track_goes_over_is_offered_it() {
    run(async {
        let net = network().await;
        let (first, second) = (
            server(&net.pki, &net.c1).await,
            server(&net.pki, &net.c2).await,
        );
        let asked = first.subscribe_tracks(ns("xx/acme"), Parameters::default());
        let _first_watch = within(asked).await.unwrap();
        let at_c1 = hears(&first);
        let count = moqt_location::next_connect_count(0);
        let old = device(&net.pki, &net.c3, "xx/acme/d1", count).await;
        let _there = offer_out(&old, "xx/acme/d1").await;
        heard_by_all(&old, "from c3", std::slice::from_ref(&at_c1)).await;
        // It comes to c1 and says nothing yet, so c1 waits before it lets
        // c3 go. Its old session is still there.
        let new = device(&net.pki, &net.c1, "xx/acme/d1", count + 1).await;
        let _here = offer_out(&new, "xx/acme/d1").await;
        let asked = second.subscribe_tracks(ns("xx/acme"), Parameters::default());
        let _second_watch = within(asked).await.unwrap();
        let at_c2 = hears(&second);
        heard_by_all(&old, "still from c3", std::slice::from_ref(&at_c2)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        old.close(0, "moved");
        heard_by_all(&new, "from c1", &[at_c1, at_c2]).await;
    })
    .await;
}

/// A device that comes to a second core relay and at once to a third, silent
/// all the while, is heard at the second: that one refuses the third's offer
/// while its own track still goes over, and is offered it again.
#[tokio::test]
async fn a_watch_hears_a_device_that_moves_twice_at_once() {
    run(async {
        let net = network().await;
        let (mut servers, mut watches) = (Vec::new(), Vec::new());
        for at in [&net.c1, &net.c2] {
            let server = server(&net.pki, at).await;
            let asked = server.subscribe_tracks(ns("xx/acme"), Parameters::default());
            let watch = within(asked).await.unwrap();
            watches.push(hears(&server));
            servers.push((server, watch));
        }
        let count = moqt_location::next_connect_count(0);
        let first = device(&net.pki, &net.c3, "xx/acme/d1", count).await;
        let _first = offer_out(&first, "xx/acme/d1").await;
        heard_by_all(&first, "from c3", &watches).await;
        let (second, third) = (
            device(&net.pki, &net.c2, "xx/acme/d1", count + 1).await,
            device(&net.pki, &net.c1, "xx/acme/d1", count + 2).await,
        );
        let _second = offer_out(&second, "xx/acme/d1").await;
        let _third = offer_out(&third, "xx/acme/d1").await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        first.close(0, "moved");
        second.close(0, "moved");
        heard_by_all(&third, "from c1", &watches).await;
    })
    .await;
}

/// A track that two core relays have while its device moves from one to the
/// other is offered once to a server that watches at a third: a second offer
/// before the first is answered would name the same alias again, and end the
/// server's session (3.1.3).
#[tokio::test]
async fn a_track_from_two_core_relays_is_offered_once_before_the_answer() {
    run(async {
        let net = network().await;
        let count = moqt_location::next_connect_count(0);
        let mut there = Vec::new();
        for (at, count) in [(&net.c3, count), (&net.c1, count + 1)] {
            let server = server(&net.pki, at).await;
            let asked = server.subscribe_tracks(ns("xx/acme"), Parameters::default());
            let watch = within(asked).await.unwrap();
            let heard = hears(&server);
            let device = device(&net.pki, at, "xx/acme/d1", count).await;
            let publication = offer_out(&device, "xx/acme/d1").await;
            heard_by_all(&device, "here", &[heard]).await;
            there.push((server, watch, device, publication));
        }
        let watcher = server(&net.pki, &net.c2).await;
        let asked = watcher.subscribe_tracks(ns("xx/acme"), Parameters::default());
        let _watch = within(asked).await.unwrap();
        let offers = Rc::new(Cell::new(0));
        let (counted, taking) = (offers.clone(), watcher.clone());
        spawn_local(async move {
            while let Ok(incoming) = taking.accept_request().await {
                let counted = counted.clone();
                spawn_local(async move {
                    let request = incoming.request().await.unwrap().expect("a request");
                    counted.set(counted.get() + 1);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    if let Ok(mut subscription) = request.accept_publish().await {
                        let _ = subscription.done().await;
                    }
                });
            }
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        let closed = watcher.connection().close_reason();
        assert!(closed.is_none(), "the server's session: {closed:?}");
        assert_eq!(offers.get(), 1, "offers");
    })
    .await;
}

/// A server that ends its watch and begins another while it has yet to
/// answer an offer, and refuses that one then, is offered the track under
/// the new watch.
#[tokio::test]
async fn a_server_that_refuses_an_offer_and_watches_again_is_offered_it_again() {
    run(async {
        let pki = Pki::new();
        let c1 = relay(&pki, None, "c1");
        // Another server takes the track, so the device offers it once.
        let other = server(&pki, &c1).await;
        let asked = other.subscribe_tracks(ns("xx/acme"), Parameters::default());
        let _other_watch = within(asked).await.unwrap();
        let _heard = hears(&other);
        let watcher = server(&pki, &c1).await;
        let asked = watcher.subscribe_tracks(ns("xx/acme"), Parameters::default());
        let first = within(asked).await.unwrap();
        let count = moqt_location::next_connect_count(0);
        let device = device(&pki, &c1, "xx/acme/d1", count).await;
        let _publication = offer_out(&device, "xx/acme/d1").await;
        let incoming = within(watcher.accept_request()).await.unwrap();
        let unanswered = within(incoming.request()).await.unwrap().unwrap();
        drop(first);
        let asked = watcher.subscribe_tracks(ns("xx/acme"), Parameters::default());
        let _second = within(asked).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let refused = moqt::RequestError {
            code: moqt::request_error::UNINTERESTED,
            retry_interval: 0,
            reason: "of the watch before".to_string(),
            details: Vec::new(),
        };
        unanswered.reject(refused).await.unwrap();
        let (namespace, _subscription) = taken(&watcher).await;
        assert_eq!(namespace, ns("xx/acme/d1"));
        assert!(watcher.connection().close_reason().is_none());
    })
    .await;
}

/// A publisher that lets go of a track without a word has not ended it: not
/// when it takes an offer back that nobody had answered, nor when it drops
/// one that was taken. Who waits for the track has it once it is offered
/// again.
#[tokio::test]
async fn a_track_whose_publisher_lets_go_of_it_has_not_ended() {
    run(async {
        let pki = Pki::new();
        let c1 = relay(&pki, None, "c1");
        // It watches and never answers an offer.
        let silent = server(&pki, &c1).await;
        let asked = silent.subscribe_tracks(ns("xx/acme"), Parameters::default());
        let _watch = within(asked).await.unwrap();
        let count = moqt_location::next_connect_count(0);
        let device = device(&pki, &c1, "xx/acme/d1", count).await;
        let offer = || {
            let name = b"out".to_vec();
            device.publish(
                ns("xx/acme/d1"),
                name,
                6,
                Parameters::default(),
                properties(),
            )
        };
        let unanswered = tokio::time::timeout(Duration::from_millis(200), offer()).await;
        assert!(unanswered.is_err(), "answered");

        let listener = server(&pki, &c1).await;
        let held = waiting_for(&listener, "xx/acme/d1", b"out");
        until(|| c1.relay.stats().waiting == 1).await;
        let mut offered = Some(within(offer()).await.expect("first"));
        let mut subscription = within(held).await.unwrap().unwrap();
        for said in ["first", "second"] {
            let publication = match offered.take() {
                Some(publication) => publication,
                None => within(offer()).await.expect(said),
            };
            signal(&device, 6, 1, said.as_bytes()).await;
            assert_eq!(received(&listener).await, said.as_bytes());
            drop(publication);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let ended = tokio::time::timeout(Duration::from_millis(50), subscription.done()).await;
        assert!(ended.is_err(), "ended: {ended:?}");
        // The one that waits leaves: the relay looks for the track no more,
        // though one that did not ask to wait was given it.
        let watcher = server(&pki, &c1).await;
        let asked = watcher.subscribe_tracks(ns("xx/acme"), Parameters::default());
        let _second_watch = within(asked).await.unwrap();
        let heard = hears(&watcher);
        let publication = within(offer()).await.unwrap();
        heard_by_all(&device, "third", &[heard]).await;
        drop(publication);
        until(|| c1.relay.stats().waiting == 1).await;
        drop(subscription);
        until(|| c1.relay.stats().waiting == 0 && c1.relay.stats().tracks == 0).await;
    })
    .await;
}

/// Two ask for a track that a device here has not answered for yet, only
/// the first says it waits. It leaves: the other has the track all the same.
#[tokio::test]
async fn a_track_about_to_be_answered_stays_for_one_that_does_not_wait() {
    run(async {
        let pki = Pki::new();
        let c1 = relay(&pki, None, "c1");
        let count = moqt_location::next_connect_count(0);
        let device = device(&pki, &c1, "xx/acme/d1", count).await;
        let announcing = device.publish_namespace(ns("xx/acme/d1"), Parameters::default());
        let _announced = within(announcing).await.unwrap();
        let (first, second) = (server(&pki, &c1).await, server(&pki, &c1).await);
        let waits = waiting_for(&first, "xx/acme/d1", b"out");
        let asked = within(device.accept_request()).await.unwrap();
        let request = within(asked.request()).await.unwrap().unwrap();
        let asking = second.clone();
        let other = spawn_local(async move {
            let name = b"out".to_vec();
            asking
                .subscribe(ns("xx/acme/d1"), name, Parameters::default())
                .await
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        waits.abort();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let accepted = Message::SubscribeOk {
            track_alias: 6,
            parameters: Parameters::default(),
            properties: properties(),
        };
        let _responder = within(request.accept(accepted)).await;
        assert!(
            within(other).await.unwrap().is_ok(),
            "the other was sent away"
        );
    })
    .await;
}

/// With no location server left the watch goes on at the core relays known
/// so far, also at one that was away for longer than a try to reach it.
#[tokio::test]
async fn a_watch_goes_on_without_a_location_server() {
    run(async {
        let pki = Pki::new();
        let locations = location_server(&pki);
        let c1 = relay(&pki, Some(&locations), "c1");
        let c2 = relay(&pki, Some(&locations), "c2");
        locator(&pki, &locations, &c1, &[]);
        let watcher = server(&pki, &c1).await;
        let _watch = within(watcher.subscribe_tracks(ns("xx/acme"), Parameters::default()))
            .await
            .unwrap();
        let _first = heard_from(&pki, &c2, "xx/acme/d1", &watcher).await;
        locations.endpoint.close(0u32.into(), b"gone");
        until(|| locations.server.lookup(b"xx/acme/d1").is_none()).await;
        let _second = heard_from(&pki, &c2, "xx/acme/d2", &watcher).await;
        c2.relay.shutdown();
        tokio::time::sleep(Duration::from_millis(2_500)).await;
        let endpoint = within(async {
            loop {
                match Endpoint::server(pki.server(), c2.address) {
                    Ok(endpoint) => return endpoint,
                    Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                }
            }
        })
        .await;
        let back = Named {
            relay: Relay::with_locations(Limits::default(), "c2"),
            address: c2.address,
        };
        let serving = back.relay.clone();
        spawn_local(async move { serving.serve(endpoint).await });
        let _third = heard_from(&pki, &back, "xx/acme/d3", &watcher).await;
    })
    .await;
}

/// A core relay that no location server names any more, and that does not
/// answer, is not asked for ever.
#[tokio::test]
async fn a_core_relay_that_is_gone_is_asked_no_more() {
    run(async {
        let pki = Pki::new();
        let locations = location_server(&pki);
        let silent = tokio::net::UdpSocket::bind(loopback()).await.unwrap();
        let c1 = relay(&pki, Some(&locations), "c1");
        locator(&pki, &locations, &c1, &[]);
        let watcher = server(&pki, &c1).await;
        let _watch = within(watcher.subscribe_tracks(ns("xx/acme"), Parameters::default()))
            .await
            .unwrap();
        // It pushes to the location server, and nobody answers where it says.
        let pushing = Endpoint::client(loopback()).unwrap();
        spawn_local(moqt_location::push_to(
            moqt_location::Feed::new(),
            moqt_location::CoreRelay {
                name: "c2".to_string(),
                core: None,
                addresses: Addresses {
                    internal: vec![silent.local_addr().unwrap()],
                    public: Vec::new(),
                },
            },
            pushing.clone(),
            pki.client(),
            locations.pushed,
            "localhost".to_string(),
            |_| {},
        ));
        let mut packet = [0; 2048];
        within(silent.recv_from(&mut packet)).await.unwrap();
        pushing.close(0u32.into(), b"gone");
        // One try takes 2 s and the next begins within 1 s: after 3.5 s of
        // nothing there is none.
        let quiet = async {
            let pause = Duration::from_millis(3_500);
            while let Ok(read) = tokio::time::timeout(pause, silent.recv_from(&mut packet)).await {
                read.unwrap();
            }
        };
        within(quiet).await;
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
                            request.accept_publish().await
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

/// A device at c2 hears a track sent after it from c1. Its session ends
/// without a move, as when its relay or its network fails, and c2's
/// subscription to the track with it. The device comes back a while
/// later at c3: the track c1 kept reaches it there, and its sender never
/// had to send it anew.
#[tokio::test]
async fn a_track_sent_after_a_device_that_was_gone_reaches_it_when_it_comes_back() {
    run(async {
        let net = network().await;
        let count = moqt_location::next_connect_count(0);
        let target = device(&net.pki, &net.c2, TARGET, count).await;
        until(|| net.at(TARGET, "c2")).await;
        let held = waiting_for(&target, TARGET, b"in");
        until(|| net.c2.relay.stats().waiting == 1).await;
        let sender = server(&net.pki, &net.c1).await;
        let mut publication = within(sender.publish(
            ns(TARGET),
            b"in".to_vec(),
            9,
            Parameters::default(),
            properties(),
        ))
        .await
        .unwrap();
        let _subscription = within(held).await.unwrap().unwrap();
        signal(&sender, 9, 0, b"before").await;
        assert_eq!(received(&target).await, b"before");

        // Gone without a move, and away longer than anything answered at
        // once takes.
        target.close(0, "gone");
        tokio::time::sleep(Duration::from_millis(500)).await;

        let back = device(
            &net.pki,
            &net.c3,
            TARGET,
            moqt_location::next_connect_count(count),
        )
        .await;
        until(|| net.at(TARGET, "c3")).await;
        let held = waiting_for(&back, TARGET, b"in");
        let _subscription = within(held).await.unwrap().unwrap();
        signal(&sender, 9, 1, b"after").await;
        assert_eq!(received(&back).await, b"after");
        let ended = tokio::time::timeout(Duration::from_millis(100), publication.ended()).await;
        assert!(
            ended.is_err(),
            "the sender's publication goes on: {ended:?}"
        );
        let _ = (&net.l2, &net.l3, &net.l4);
    })
    .await;
}

/// As above, but the device does not come back: the track is kept for
/// `Limits::follow_hold` and no longer, then it goes and its sender is
/// told.
#[tokio::test]
async fn a_track_kept_for_a_device_that_does_not_come_back_goes_after_the_hold() {
    run(async {
        let pki = Pki::new();
        let locations = location_server(&pki);
        let hold = Duration::from_millis(600);
        let limits = Limits {
            follow_hold: hold,
            ..Limits::default()
        };
        let c1 = relay_with(&pki, Some(&locations), "c1", limits);
        let c2 = relay(&pki, Some(&locations), "c2");
        locator(&pki, &locations, &c1, &[]);
        locator(&pki, &locations, &c2, &[]);
        let target = device(&pki, &c2, TARGET, moqt_location::next_connect_count(0)).await;
        until(|| locations.server.locate(TARGET.as_bytes()).is_some()).await;
        let held = waiting_for(&target, TARGET, b"in");
        until(|| c2.relay.stats().waiting == 1).await;
        let sender = server(&pki, &c1).await;
        let mut publication = within(sender.publish(
            ns(TARGET),
            b"in".to_vec(),
            9,
            Parameters::default(),
            properties(),
        ))
        .await
        .unwrap();
        let _subscription = within(held).await.unwrap().unwrap();

        target.close(0, "gone");
        let left = tokio::time::Instant::now();
        within(publication.ended()).await;
        let kept = left.elapsed();
        assert!(kept >= hold, "kept {kept:?}, not the {hold:?} held");
        assert!(kept < hold + Duration::from_secs(2), "kept {kept:?}");
        until(|| c1.relay.stats().tracks == 0).await;
    })
    .await;
}

/// A track sent after a device is kept for the device only while somebody
/// sends it. Its sender gone, the relay asks no more where the device is,
/// and once the device wants the track no more either, it goes at once.
#[tokio::test]
async fn a_track_whose_sender_left_is_not_kept_for_its_device() {
    run(async {
        let pki = Pki::new();
        let locations = location_server(&pki);
        let c1 = relay(&pki, Some(&locations), "c1");
        locator(&pki, &locations, &c1, &[]);
        let target = device(&pki, &c1, TARGET, moqt_location::next_connect_count(0)).await;
        until(|| locations.server.locate(TARGET.as_bytes()).is_some()).await;
        let held = waiting_for(&target, TARGET, b"in");
        until(|| c1.relay.stats().waiting == 1).await;
        // The sender comes back once: what follows its first track is gone.
        for _ in 0..2 {
            let sender = server(&pki, &c1).await;
            let _publication = within(sender.publish(
                ns(TARGET),
                b"in".to_vec(),
                9,
                Parameters::default(),
                properties(),
            ))
            .await
            .unwrap();
            until(|| locations.server.waiting() == 1).await;
            sender.close(0, "gone");
            until(|| c1.relay.stats().waiting == 1).await;
            until(|| locations.server.waiting() == 0).await;
        }
        drop(within(held).await.unwrap().unwrap());
        until(|| c1.relay.stats().tracks == 0).await;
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
    within(request.accept_publish()).await.unwrap()
}

/// A device's voice offered as a device does it: `audio-out.<connect
/// count in hex>` in its own namespace, asked again a second after a
/// refusal, until somebody takes it.
async fn offer_voice(
    device: &Session,
    namespace: &str,
    count: u64,
    track_alias: u64,
) -> moqt_quic::Publication {
    let name = format!("audio-out.{count:x}").into_bytes();
    within(async {
        loop {
            let offered = device
                .publish(
                    ns(namespace),
                    name.clone(),
                    track_alias,
                    Parameters::default(),
                    properties(),
                )
                .await;
            match offered {
                Ok(publication) => return publication,
                Err(moqt_quic::Error::Refused(error))
                    if error.code == moqt::request_error::UNINTERESTED =>
                {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                Err(error) => panic!("refused: {error:?}"),
            }
        }
    })
    .await
}

/// Sends voice as `speak` does, one datagram `every`, each on the session
/// and alias `via` holds at the time.
fn speak_via(
    via: Rc<RefCell<(Session, u64)>>,
    every: Duration,
    stop: Rc<Cell<bool>>,
) -> tokio::task::JoinHandle<u64> {
    spawn_local(async move {
        let mut sent = 0;
        let mut ticks = tokio::time::interval(every);
        while !stop.get() {
            ticks.tick().await;
            let (session, track_alias) = via.borrow().clone();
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
            if session.send_datagram(out.into(), None).is_ok() {
                sent += 1;
            }
        }
        sent
    })
}

/// Groups heard more than once by one listener.
fn twice(heard: &RefCell<BTreeMap<u64, u32>>) -> Vec<u64> {
    heard
        .borrow()
        .iter()
        .filter(|(_, count)| **count > 1)
        .map(|(group, _)| *group)
        .collect()
}

/// A call while the device moves, voice both ways, as the device and a
/// server hold one. The server, at `server_at`, asks for every track under
/// `xx/acme` and takes the device's voice; it sends its own into the
/// device's namespace. The device, at `from`, moves to c3 make before
/// break: a second session waits for the server's voice there and offers
/// its own; once that is taken the device speaks there, and its first
/// session closes a second later. Nothing may be lost either way, nor
/// heard twice on one session.
async fn a_call_moves(net: &Network, server_at: &Named, from: &Named) {
    a_call_moves_once(net, server_at, from, |_| async {}).await;
}

/// `a_call_moves`, the device moving once `told` is done, given its first
/// session while the call runs on it.
async fn a_call_moves_once<F: Future<Output = ()>>(
    net: &Network,
    server_at: &Named,
    from: &Named,
    told: impl FnOnce(Session) -> F,
) {
    let server = server(&net.pki, server_at).await;
    let _watch = within(server.subscribe_tracks(ns("xx/acme"), Parameters::default()))
        .await
        .unwrap();
    let count = moqt_location::next_connect_count(0);
    let old = device(&net.pki, from, TARGET, count).await;
    until(|| net.at(TARGET, "c2")).await;
    let held = waiting_for(&old, TARGET, b"audio-in");
    let (_old_voice, _from_old) =
        tokio::join!(offer_voice(&old, TARGET, count, 6), take_any(&server));
    let mut publication = within(server.publish(
        ns(TARGET),
        b"audio-in".to_vec(),
        9,
        Parameters::default(),
        properties(),
    ))
    .await
    .unwrap();
    let _old_in = within(held).await.unwrap().unwrap();
    let heard_by_server = listen(&server);
    let heard_old = listen(&old);
    let stop = Rc::new(Cell::new(false));
    let via = Rc::new(RefCell::new((old.clone(), 6)));
    let device_speaking = speak_via(via.clone(), Duration::from_millis(5), stop.clone());
    let server_speaking = speak(&server, 9, stop.clone());
    tokio::time::sleep(Duration::from_millis(200)).await;
    told(old.clone()).await;

    let new = device(&net.pki, &net.c3, TARGET, count + 1).await;
    let held = waiting_for(&new, TARGET, b"audio-in");
    let heard_new = listen(&new);
    let (_new_voice, _from_new) =
        tokio::join!(offer_voice(&new, TARGET, count + 1, 6), take_any(&server));
    *via.borrow_mut() = (new.clone(), 6);
    let _new_in = within(held).await.unwrap().unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    old.close(0, "moved");
    tokio::time::sleep(Duration::from_millis(300)).await;
    stop.set(true);
    let device_sent = within(device_speaking).await.unwrap();
    let server_sent = within(server_speaking).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    heard_all(&heard_by_server, device_sent).expect("the device's voice");
    assert_eq!(
        missing(&[&heard_old, &heard_new], server_sent),
        Vec::<u64>::new(),
        "the server's voice, of {server_sent}"
    );
    assert_eq!((twice(&heard_old), twice(&heard_new)), (vec![], vec![]));
    let ended = tokio::time::timeout(Duration::from_millis(10), publication.ended()).await;
    assert!(ended.is_err(), "the server's track ended");
}

/// A draining relay sends a device away when the drain's time is up, in a
/// call: it moves its call make before break, as `a_call_moves`, and loses
/// no voice either way. An idle device there is sent away at once.
#[tokio::test]
async fn a_call_at_a_draining_relay_moves_when_the_drain_time_is_up_and_loses_no_voice() {
    run(async {
        let net = network().await;
        let idle = device(
            &net.pki,
            &net.c2,
            "xx/acme/site9/e",
            moqt_location::next_connect_count(0),
        )
        .await;
        let idle_told = {
            let idle = idle.clone();
            spawn_local(async move {
                let _ = idle.goaway_received().await;
                let told = tokio::time::Instant::now();
                idle.close(0, "moved");
                told
            })
        };
        let to = net.c3.address.to_string().into_bytes();
        let draining = Rc::new(RefCell::new(None));
        let started = Rc::new(Cell::new(None));
        let (relay, holding, starting) = (net.c2.relay.clone(), draining.clone(), started.clone());
        a_call_moves_once(&net, &net.c1, &net.c2, move |old| async move {
            let plan = Drain {
                elsewhere: to.clone(),
                per_second: 1_000,
                within: Duration::from_secs(1),
            };
            starting.set(Some(tokio::time::Instant::now()));
            *holding.borrow_mut() = Some(spawn_local(async move { relay.drain(plan).await }));
            let goaway = within(old.goaway_received()).await.unwrap();
            let told = starting.get().unwrap().elapsed();
            assert!(
                told >= Duration::from_secs(1) && told < Duration::from_millis(1500),
                "{told:?}"
            );
            assert_eq!(goaway.uri, to);
        })
        .await;
        let started = started.get().unwrap();
        let idle_told = within(idle_told).await.unwrap() - started;
        assert!(idle_told < Duration::from_millis(200), "{idle_told:?}");
        let draining = draining.borrow_mut().take().unwrap();
        let drained = within(draining).await.unwrap();
        assert_eq!(
            (drained.devices, drained.in_calls, drained.left),
            (2, 1, 0),
            "{drained:?}"
        );
        // It ended when the device's first session closed, a second or so
        // after it was told, not at its GOAWAY time.
        let took = started.elapsed();
        assert!(took < Duration::from_secs(4), "{took:?}");
        let _ = (&net.l2, &net.l3, &net.l4);
    })
    .await;
}

#[tokio::test]
async fn a_call_moves_to_another_core_relay_and_loses_no_voice_either_way() {
    run(async {
        let net = network().await;
        a_call_moves(&net, &net.c1, &net.c2).await;
        // c2 lets everything go.
        until(|| net.c2.relay.stats().tracks == 0).await;
        let _ = (&net.l2, &net.l3, &net.l4);
    })
    .await;
}

#[tokio::test]
async fn a_call_moves_away_from_its_servers_core_relay_and_loses_no_voice() {
    run(async {
        let net = network().await;
        a_call_moves(&net, &net.c2, &net.c2).await;
        let _ = (&net.c1, &net.l2, &net.l3, &net.l4);
    })
    .await;
}

#[tokio::test]
async fn a_call_moves_to_its_servers_core_relay_and_loses_no_voice() {
    run(async {
        let net = network().await;
        a_call_moves(&net, &net.c3, &net.c2).await;
        until(|| net.c2.relay.stats().tracks == 0).await;
        let _ = (&net.c1, &net.l2, &net.l3, &net.l4);
    })
    .await;
}

#[tokio::test]
async fn a_call_moves_from_below_a_core_relay_and_loses_no_voice() {
    run(async {
        let net = network().await;
        a_call_moves(&net, &net.c1, &net.l3).await;
        until(|| net.l3.relay.stats().tracks == 0).await;
        let _ = (&net.l2, &net.l4);
    })
    .await;
}

/// A device that moves make before break while the location service
/// still places it at its old core relay: its new one, c3, looks the
/// server's voice up there and gets it from the old one, c2. Once the
/// location service learns of the move, the server's core relay c1 offers
/// the voice at c3, which has it already. The device's old session then
/// closes, c2 ends a second later, and the voice must go on at c3.
#[tokio::test]
async fn a_call_heard_through_the_old_core_relay_goes_on_after_that_relay_ends() {
    run(async {
        let net = network_where_c3_pushes(false).await;
        let server = server(&net.pki, &net.c1).await;
        let _watch = within(server.subscribe_tracks(ns("xx/acme"), Parameters::default()))
            .await
            .unwrap();
        let count = moqt_location::next_connect_count(0);
        let old = device(&net.pki, &net.c2, TARGET, count).await;
        until(|| net.at(TARGET, "c2")).await;
        let held = waiting_for(&old, TARGET, b"audio-in");
        let (_old_voice, _from_old) =
            tokio::join!(offer_voice(&old, TARGET, count, 6), take_any(&server));
        let mut publication = within(server.publish(
            ns(TARGET),
            b"audio-in".to_vec(),
            9,
            Parameters::default(),
            properties(),
        ))
        .await
        .unwrap();
        let _old_in = within(held).await.unwrap().unwrap();
        let heard_old = listen(&old);
        let stop = Rc::new(Cell::new(false));
        let server_speaking = speak(&server, 9, stop.clone());
        tokio::time::sleep(Duration::from_millis(200)).await;

        // At c3, unknown to the location service: the voice comes from c2.
        let new = device(&net.pki, &net.c3, TARGET, count + 1).await;
        let held = waiting_for(&new, TARGET, b"audio-in");
        let heard_new = listen(&new);
        let _new_in = within(held).await.unwrap().unwrap();
        until(|| !heard_new.borrow().is_empty()).await;
        // Now the location service learns of it, and c1 offers at c3.
        push(&net.pki, &net.locations, &net.c3);
        until(|| net.at(TARGET, "c3")).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        old.close(0, "moved");
        let closed = within(async {
            loop {
                if let Some(&last) = heard_old.borrow().keys().last() {
                    return last;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await;
        // c2 ends a second later, as a drained relay does.
        tokio::time::sleep(Duration::from_secs(1)).await;
        net.c2.relay.shutdown();
        tokio::time::sleep(Duration::from_secs(2)).await;
        stop.set(true);
        let server_sent = within(server_speaking).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;

        let lost = missing(&[&heard_old, &heard_new], server_sent);
        assert_eq!(
            lost,
            Vec::<u64>::new(),
            "the server's voice, of {server_sent}, the old session's last {closed}"
        );
        assert_eq!((twice(&heard_old), twice(&heard_new)), (vec![], vec![]));
        let ended = tokio::time::timeout(Duration::from_millis(10), publication.ended()).await;
        assert!(ended.is_err(), "the server's track ended");
        // c3 took the voice from c1 in place of c2's.
        assert_eq!(net.c3.relay.stats().taken_over, 1);
        let _ = (&net.l2, &net.l3, &net.l4);
    })
    .await;
}

/// As above, but the server starts sending once the device has moved. c3's
/// subscription at c2 may still wait there when c1 offers the track at c3,
/// which takes it, and c2's answer is no longer wanted. Or c2 has asked c3 by
/// then, for the device's old session, and neither waits for the other.
#[tokio::test]
async fn a_track_sent_after_a_device_whose_new_relay_waits_for_it_at_the_old_one_is_taken() {
    run(async {
        let net = network_where_c3_pushes(false).await;
        let server = server(&net.pki, &net.c1).await;
        let count = moqt_location::next_connect_count(0);
        let old = device(&net.pki, &net.c2, TARGET, count).await;
        until(|| net.at(TARGET, "c2")).await;
        let _old_held = waiting_for(&old, TARGET, b"audio-in");
        until(|| net.c2.relay.stats().waiting == 1).await;
        let new = device(&net.pki, &net.c3, TARGET, count + 1).await;
        let held = waiting_for(&new, TARGET, b"audio-in");
        // c3 asks c2, where the location service still has the device.
        until(|| net.c2.relay.stats().sessions >= 2).await;
        push(&net.pki, &net.locations, &net.c3);
        until(|| net.at(TARGET, "c3")).await;

        let mut publication = within(server.publish(
            ns(TARGET),
            b"audio-in".to_vec(),
            9,
            Parameters::default(),
            properties(),
        ))
        .await
        .unwrap();
        let _new_in = within(held).await.unwrap().unwrap();
        let heard_new = listen(&new);
        let stop = Rc::new(Cell::new(false));
        let server_speaking = speak(&server, 9, stop.clone());
        until(|| !heard_new.borrow().is_empty()).await;
        old.close(0, "moved");
        tokio::time::sleep(Duration::from_millis(300)).await;
        net.c2.relay.shutdown();
        tokio::time::sleep(Duration::from_secs(1)).await;
        stop.set(true);
        let server_sent = within(server_speaking).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;

        heard_all(&heard_new, server_sent).expect("the server's voice at c3");
        let ended = tokio::time::timeout(Duration::from_millis(10), publication.ended()).await;
        assert!(ended.is_err(), "the server's track ended");
        assert!(net.c3.relay.stats().taken_over <= 1);
        let _ = (&net.l2, &net.l3, &net.l4);
    })
    .await;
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
                    details: Vec::new(),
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
        // has the track, so the sender is refused, and c1 leaves it at that.
        let second = server(&net.pki, &net.c1).await;
        let none = Parameters::default();
        let publishing = second.publish(ns(TARGET), b"in".to_vec(), 9, none, properties());
        let answer = within(publishing).await;
        assert!(told_taken(&answer), "{:?}", answer.map(|_| "taken"));
        let _watched = within(watching).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(net.c1.relay.stats().offered_after, 0);
        let _ = (&net.c3, &net.l2, &net.l3, &net.l4);
    })
    .await;
}

/// A device stays where it is and drops its subscription, while the sender
/// goes on: the track is offered there again after waits that grow from
/// 50 ms to 1 s. It used to be offered again as soon as it was refused, for
/// as long as it is kept for the device.
#[tokio::test]
async fn a_track_its_device_dropped_is_offered_again_after_waits_that_grow() {
    run(async {
        let net = network().await;
        let count = moqt_location::next_connect_count(0);
        let target = device(&net.pki, &net.c2, TARGET, count).await;
        until(|| net.at(TARGET, "c2")).await;
        let held = waiting_for(&target, TARGET, b"in");
        until(|| net.c2.relay.stats().waiting == 1).await;
        let sender = server(&net.pki, &net.c1).await;
        let none = Parameters::default();
        let publishing = sender.publish(ns(TARGET), b"in".to_vec(), 9, none, properties());
        let _sent = within(publishing).await.unwrap();

        drop(within(held).await.unwrap().unwrap());
        until(|| net.c2.relay.stats().tracks == 0).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let offered = net.c1.relay.stats().offered_after;
        assert!((2..10).contains(&offered), "offered {offered} times");
        let _ = (&net.c3, &net.l2, &net.l3, &net.l4);
    })
    .await;
}

/// A speaker that says it is the one who has the device, by the property
/// that relays pass on between them, is refused like any other.
#[tokio::test]
async fn a_speaker_that_gives_anothers_name_is_refused() {
    run(async {
        let net = network().await;
        let count = moqt_location::next_connect_count(0);
        let places = [(&net.c1, &net.c2), (&net.c2, &net.c1), (&net.c1, &net.l3)];
        for (number, (one, two)) in places.into_iter().enumerate() {
            let name = format!("xx/acme/site{number}/d");
            let (listener, incoming) = net.listening("c2", &name).await;
            let first_name = format!("yy/speaker/s{number}");
            let first = device(&net.pki, one, &first_name, count).await;
            let _first = speak_into(&first, &name).await.unwrap();
            let _incoming = within(incoming).await.unwrap().unwrap();

            let second = device(&net.pki, two, &format!("yy/other/s{number}"), count).await;
            let says = moqt::message::PUBLISHER_PROPERTY;
            let lie = vec![KeyValue::Bytes(says, first_name.into_bytes())];
            let (track, none) = (b"audio-in".to_vec(), Parameters::default());
            let answer = within(second.publish(ns(&name), track, 9, none, lie)).await;
            assert!(
                told_taken(&answer),
                "{number}: {:?}",
                answer.map(|_| "taken")
            );
            signal(&first, 9, 0, b"still heard").await;
            assert_eq!(received(&listener).await, b"still heard");
        }
        let _ = (&net.c3, &net.l2, &net.l4);
    })
    .await;
}

/// A second speaker at a relay below, where somebody listens to it: it is
/// refused and told so, not taken there and cut off without a word.
#[tokio::test]
async fn a_second_speaker_that_is_listened_to_is_refused_all_the_same() {
    run(async {
        let net = network().await;
        for (number, (place, relay)) in [("beside", &net.c3), ("below another", &net.l2)]
            .into_iter()
            .enumerate()
        {
            let name = format!("xx/acme/site{number}/d");
            let (device, incoming) = net.listening("c2", &name).await;
            let first = server(&net.pki, &net.c2).await;
            let _first = speak_into(&first, &name).await.unwrap();
            let _incoming = within(incoming).await.unwrap().unwrap();
            // The listener takes the second one's track, not the first one's.
            let listener = server(&net.pki, relay).await;
            let _watch = watch(&listener, &name).await;
            let (second_speaks, taken) = (Rc::new(Cell::new(false)), Rc::new(Cell::new(0)));
            let listening = {
                let (second_speaks, taken) = (second_speaks.clone(), taken.clone());
                spawn_local(async move {
                    let mut subscriptions = Vec::new();
                    while let Ok(incoming) = listener.accept_request().await {
                        let Ok(Some(request)) = incoming.request().await else {
                            continue;
                        };
                        if second_speaks.get() {
                            subscriptions.push(request.accept_publish().await);
                            taken.set(taken.get() + 1);
                        } else {
                            let refused = moqt::RequestError {
                                code: moqt::request_error::UNINTERESTED,
                                retry_interval: 0,
                                reason: "not this one".to_string(),
                                details: Vec::new(),
                            };
                            let _ = request.reject(refused).await;
                        }
                    }
                })
            };
            tokio::time::sleep(Duration::from_millis(200)).await;
            until(|| relay.relay.stats().tracks == 0).await;
            second_speaks.set(true);
            let second = server(&net.pki, relay).await;
            let answer = speak_into(&second, &name).await;
            assert!(
                told_taken(&answer),
                "{place}: {:?}",
                answer.map(|_| "taken")
            );
            until(|| taken.get() == 1).await;
            listening.abort();
            signal(&first, 9, 0, b"still heard").await;
            assert_eq!(received(&device).await, b"still heard");
        }
        let _ = (&net.c1, &net.l3, &net.l4);
    })
    .await;
}

/// A device takes a track late, when the wait between two offers has grown
/// to a second, has it for longer than that, and loses it: it is offered
/// again at once, not after the wait that had grown.
#[tokio::test]
async fn a_track_lost_after_it_was_taken_for_long_is_offered_again_at_once() {
    run(async {
        let net = network().await;
        let watcher = server(&net.pki, &net.c1).await;
        let watching = watcher.subscribe_tracks(ns("xx/acme"), Parameters::default());
        let _watch = within(watching).await.unwrap();
        let count = moqt_location::next_connect_count(0);
        let target = device(&net.pki, &net.c2, TARGET, count).await;
        until(|| net.at(TARGET, "c2")).await;
        let sender = server(&net.pki, &net.c1).await;
        let none = Parameters::default();
        let publishing = sender.publish(ns(TARGET), b"in".to_vec(), 9, none, properties());
        let (sent, _watched) = tokio::join!(within(publishing), take_any(&watcher));
        let _sent = sent.unwrap();

        // Offered at 50, 150, 350, 750 and 1,550 ms, then every second.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let subscription = within(waiting_for(&target, TARGET, b"in")).await;
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        drop(subscription.unwrap().unwrap());
        until(|| net.c2.relay.stats().tracks == 0).await;
        let lost = tokio::time::Instant::now();
        let _again = within(waiting_for(&target, TARGET, b"in"))
            .await
            .unwrap()
            .unwrap();
        let after = lost.elapsed();
        assert!(after < Duration::from_millis(400), "after {after:?}");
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

/// Counts each group received, by track alias.
fn listen_tracks(session: &Session) -> Rc<RefCell<HashMap<(u64, u64), u32>>> {
    let heard = Rc::new(RefCell::new(HashMap::new()));
    let (session, counting) = (session.clone(), heard.clone());
    spawn_local(async move {
        while let Ok(datagram) = session.read_datagram().await {
            let object = ObjectDatagram::decode(&datagram).unwrap();
            *counting
                .borrow_mut()
                .entry((object.track_alias, object.group))
                .or_insert(0) += 1;
        }
    });
    heard
}

/// One call of `measure_call_moves`, as it stands before the move.
struct Call {
    name: String,
    count: u64,
    old: Session,
    heard_old: Rc<RefCell<BTreeMap<u64, u32>>>,
    via: Rc<RefCell<(Session, u64)>>,
    device_speaking: tokio::task::JoinHandle<u64>,
    server_speaking: tokio::task::JoinHandle<u64>,
    kept: (
        moqt_quic::Publication,
        moqt_quic::Publication,
        moqt_quic::Subscription,
    ),
}

/// Measurement, not run by default: `CALLS` calls (200 unless set), each
/// a device at c2 with one server at c1, voice both ways every 20 ms. The
/// devices move to c3 make before break as in `a_call_moves`, `PACE` a
/// second (1,000, a drain's pace). Everything runs on one thread, so the
/// times include the other moves' handshakes. Prints, from each new session's start,
/// the time until the server took its voice and until the server's voice
/// reached it there; and the voice lost and heard twice each way. With
/// `DRAIN` set, c2 drains towards c3 instead, at `PACE`, and the calls run
/// on past its `--drain-within` (`WITHIN` seconds, 1): each device moves
/// when told; it prints too when they were told and when the drain ended,
/// both from when `WITHIN` was up. Without it, `BURST` moves (1) start at
/// once, then the next after the time the pace gives them, as a drain
/// sends each tick's devices at once.
/// `cargo test --release -p moqt-relay --all-features --test moves
/// measure_call_moves -- --ignored --nocapture`
#[tokio::test]
#[ignore]
async fn measure_call_moves() {
    run(async {
        let calls: usize = std::env::var("CALLS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(200);
        let pace: u32 = std::env::var("PACE")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(1_000);
        let drain = std::env::var("DRAIN").is_ok();
        let burst: u32 = std::env::var("BURST")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(1);
        let drain_within = Duration::from_secs(
            std::env::var("WITHIN")
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(1),
        );
        const EVERY: Duration = Duration::from_millis(20);
        let net = network().await;
        let server = server(&net.pki, &net.c1).await;
        let _watch = within(server.subscribe_tracks(ns("xx/acme"), Parameters::default()))
            .await
            .unwrap();
        // The server takes every voice offered: its aliases by namespace.
        let aliases: Rc<RefCell<HashMap<Namespace, Vec<u64>>>> = Rc::default();
        {
            let (server, aliases) = (server.clone(), aliases.clone());
            spawn_local(async move {
                let mut kept = Vec::new();
                while let Ok(incoming) = server.accept_request().await {
                    let Ok(Some(request)) = incoming.request().await else {
                        continue;
                    };
                    let Message::Publish { namespace, .. } = &request.message else {
                        continue;
                    };
                    let namespace = namespace.clone();
                    if let Ok(subscription) = request.accept_publish().await {
                        aliases
                            .borrow_mut()
                            .entry(namespace)
                            .or_default()
                            .push(subscription.track_alias);
                        kept.push(subscription);
                    }
                }
            });
        }
        let heard_by_server = listen_tracks(&server);
        let stop = Rc::new(Cell::new(false));
        let mut set_up = Vec::new();
        for number in 0..calls {
            let name = format!("xx/acme/m{number}");
            let count = moqt_location::next_connect_count(0);
            let old = device(&net.pki, &net.c2, &name, count).await;
            until(|| net.at(&name, "c2")).await;
            let held = waiting_for(&old, &name, b"audio-in");
            until(|| net.c2.relay.stats().waiting == 1).await;
            let voice = offer_voice(&old, &name, count, 6).await;
            let alias = 100 + number as u64;
            let publication = within(server.publish(
                ns(&name),
                b"audio-in".to_vec(),
                alias,
                Parameters::default(),
                properties(),
            ))
            .await
            .unwrap();
            let subscription = within(held).await.unwrap().unwrap();
            let via = Rc::new(RefCell::new((old.clone(), 6)));
            set_up.push(Call {
                heard_old: listen(&old),
                device_speaking: speak_via(via.clone(), EVERY, stop.clone()),
                server_speaking: speak_via(
                    Rc::new(RefCell::new((server.clone(), alias))),
                    EVERY,
                    stop.clone(),
                ),
                name,
                count,
                old,
                via,
                kept: (voice, publication, subscription),
            });
        }
        tokio::time::sleep(Duration::from_millis(500)).await;

        let started = std::time::Instant::now();
        let draining = drain.then(|| {
            let relay = net.c2.relay.clone();
            let plan = Drain {
                elsewhere: net.c3.address.to_string().into_bytes(),
                per_second: pace,
                within: drain_within,
            };
            spawn_local(async move {
                let drained = relay.drain(plan).await;
                (drained, started.elapsed())
            })
        });
        let mut moving = Vec::new();
        let mut told = Vec::new();
        for call in &set_up {
            let (config, address) = (net.pki.client(), net.c3.address);
            let (name, count) = (call.name.clone(), call.count + 1);
            let (old, via) = (call.old.clone(), call.via.clone());
            let telling = Rc::new(Cell::new(None));
            told.push(telling.clone());
            moving.push(spawn_local(async move {
                if drain {
                    let goaway = tokio::time::timeout(Duration::from_secs(120), old.goaway_received());
                    goaway.await.expect("told").unwrap();
                    telling.set(Some(started.elapsed()));
                }
                let new = device_with(config, address, &name, count).await;
                let up = std::time::Instant::now();
                let held = waiting_for(&new, &name, b"audio-in");
                let reaching = spawn_local(async move {
                    let subscription = held.await;
                    (subscription, up.elapsed())
                });
                let heard_new = listen(&new);
                let voice = offer_voice(&new, &name, count, 6).await;
                let taken = up.elapsed();
                *via.borrow_mut() = (new.clone(), 6);
                let (subscription, reached) = within(reaching).await.unwrap();
                let subscription = subscription.unwrap().unwrap();
                tokio::time::sleep(Duration::from_secs(1)).await;
                old.close(0, "moved");
                (taken, reached, heard_new, (new, voice, subscription))
            }));
            if !drain && (moving.len() as u32).is_multiple_of(burst.max(1)) {
                tokio::time::sleep(Duration::from_secs(1) * burst.max(1) / pace).await;
            }
        }
        let mut moved = Vec::new();
        for task in moving {
            let task = tokio::time::timeout(drain_within + WAIT, task);
            moved.push(task.await.expect("moved").unwrap());
        }
        if let Some(draining) = draining {
            let (drained, ended) = within(draining).await.unwrap();
            let after = |at: Duration| at.saturating_sub(drain_within).as_secs_f64() * 1e3;
            let mut told: Vec<f64> = told.iter().map(|one| after(one.get().unwrap())).collect();
            told.sort_by(f64::total_cmp);
            println!(
                "DRAIN within_s={} told_first_ms={:.0} told_p50_ms={:.0} told_last_ms={:.0} \
                 ended_ms={:.0} devices={} in_calls={} left={}",
                drain_within.as_secs(),
                told[0],
                told[told.len() / 2],
                told[told.len() - 1],
                after(ended),
                drained.devices,
                drained.in_calls,
                drained.left,
            );
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        stop.set(true);
        let (mut lost_up, mut twice_up, mut lost_down, mut twice_down) = (0, 0, 0, 0);
        let (mut sent_up, mut sent_down) = (0, 0);
        let mut ends = Vec::new();
        for call in set_up {
            let device_sent = within(call.device_speaking).await.unwrap();
            let server_sent = within(call.server_speaking).await.unwrap();
            ends.push((
                call.name,
                call.heard_old,
                device_sent,
                server_sent,
                call.kept,
            ));
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let heard_by_server = heard_by_server.borrow();
        let aliases = aliases.borrow();
        for ((name, heard_old, device_sent, server_sent, _), (_, _, heard_new, _)) in
            ends.iter().zip(&moved)
        {
            let tracks = &aliases[&ns(name)];
            for group in 0..*device_sent {
                let heard: u32 = tracks
                    .iter()
                    .map(|alias| heard_by_server.get(&(*alias, group)).copied().unwrap_or(0))
                    .sum();
                lost_up += u64::from(heard == 0);
                twice_up += u64::from(heard > 1);
            }
            lost_down += missing(&[heard_old, heard_new], *server_sent).len() as u64;
            twice_down += (twice(heard_old).len() + twice(heard_new).len()) as u64;
            sent_up += device_sent;
            sent_down += server_sent;
        }
        let us = |mut times: Vec<Duration>, at: usize| {
            times.sort();
            times[at].as_secs_f64() * 1e6
        };
        let taken: Vec<Duration> = moved.iter().map(|one| one.0).collect();
        let reached: Vec<Duration> = moved.iter().map(|one| one.1).collect();
        println!(
            "RESULT calls={calls} pace={pace} taken_p50_us={:.0} taken_p99_us={:.0} taken_max_us={:.0} \
             reached_p50_us={:.0} reached_p99_us={:.0} reached_max_us={:.0} \
             sent_up={sent_up} lost_up={lost_up} twice_up={twice_up} \
             sent_down={sent_down} lost_down={lost_down} twice_down={twice_down}",
            us(taken.clone(), calls / 2),
            us(taken.clone(), calls * 99 / 100),
            us(taken, calls - 1),
            us(reached.clone(), calls / 2),
            us(reached.clone(), calls * 99 / 100),
            us(reached, calls - 1),
        );
        let _ = (&net.l2, &net.l3, &net.l4);
    })
    .await;
}

/// A server's PUBLISH of `audio-in` into the target device.
async fn send_in(server: &Session) -> Result<moqt_quic::Publication, moqt_quic::Error> {
    server
        .publish(
            ns(TARGET),
            b"audio-in".to_vec(),
            9,
            Parameters::default(),
            properties(),
        )
        .await
}

#[tokio::test]
async fn a_server_that_moves_during_a_call_is_taken_once_its_old_track_ends() {
    // The server in a call moves from c1 to c3: its track from c3 is
    // refused while the one from c1 lasts, and taken at once after; the
    // device's subscription stays, and hears the new one.
    run(async {
        let net = network().await;
        let count = moqt_location::next_connect_count(0);
        let target = device(&net.pki, &net.c2, TARGET, count).await;
        until(|| net.at(TARGET, "c2")).await;
        let held = waiting_for(&target, TARGET, b"audio-in");
        until(|| net.c2.relay.stats().waiting == 1).await;
        let old = server(&net.pki, &net.c1).await;
        let _old_publication = within(send_in(&old)).await.unwrap();
        let mut subscription = within(held).await.unwrap().unwrap();
        signal(&old, 9, 0, b"from c1").await;
        assert_eq!(received(&target).await, b"from c1");

        let new = server(&net.pki, &net.c3).await;
        match within(send_in(&new)).await {
            Err(moqt_quic::Error::Refused(error)) => {
                assert_eq!(error.code, moqt::request_error::NOT_SUPPORTED)
            }
            other => panic!("not refused: {:?}", other.map(|_| ())),
        }
        old.close(0, "moved");
        let closed = tokio::time::Instant::now();
        let _new_publication = within(async {
            loop {
                match send_in(&new).await {
                    Ok(publication) => return publication,
                    Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                }
            }
        })
        .await;
        assert!(
            closed.elapsed() < Duration::from_millis(500),
            "{:?}",
            closed.elapsed()
        );
        signal(&new, 9, 1, b"from c3").await;
        assert_eq!(received(&target).await, b"from c3");
        let ended = tokio::time::timeout(Duration::from_millis(10), subscription.done()).await;
        assert!(ended.is_err(), "the device's subscription ended");
        let _ = (&net.l2, &net.l3, &net.l4);
    })
    .await;
}

/// A path between two core relays: UDP passed through, or dropped while
/// `cut`.
struct Path {
    address: SocketAddr,
    cut: Rc<Cell<bool>>,
    /// Datagrams and their bytes that came, there and back, also while cut.
    passed: Rc<Cell<[[u64; 2]; 2]>>,
}

fn path(to: SocketAddr) -> Path {
    let bind = || {
        let socket = std::net::UdpSocket::bind(loopback()).unwrap();
        socket.set_nonblocking(true).unwrap();
        Rc::new(tokio::net::UdpSocket::from_std(socket).unwrap())
    };
    let (front, back) = (bind(), bind());
    let address = front.local_addr().unwrap();
    let cut = Rc::new(Cell::new(false));
    let passed = Rc::new(Cell::new([[0; 2]; 2]));
    let counting = passed.clone();
    let count = move |way: usize, length: usize| {
        let mut passed = counting.get();
        passed[way][0] += 1;
        passed[way][1] += length as u64;
        counting.set(passed);
    };
    let client: Rc<Cell<Option<SocketAddr>>> = Rc::new(Cell::new(None));
    {
        let (front, back, client, cut) = (front.clone(), back.clone(), client.clone(), cut.clone());
        let count = count.clone();
        spawn_local(async move {
            let mut buffer = vec![0; 65536];
            while let Ok((length, from)) = front.recv_from(&mut buffer).await {
                count(0, length);
                client.set(Some(from));
                if !cut.get() {
                    let _ = back.send_to(&buffer[..length], to).await;
                }
            }
        });
    }
    {
        let cut = cut.clone();
        spawn_local(async move {
            let mut buffer = vec![0; 65536];
            while let Ok((length, _)) = back.recv_from(&mut buffer).await {
                count(1, length);
                if let Some(client) = client.get().filter(|_| !cut.get()) {
                    let _ = front.send_to(&buffer[..length], client).await;
                }
            }
        });
    }
    Path {
        address,
        cut,
        passed,
    }
}

/// How long a link between the core relays here may be silent: short, so
/// a cut outlasts it in a test.
const LINK_IDLE: Duration = Duration::from_secs(1);

/// A call across two core relays whose links to each other cross paths
/// that can be cut: a device at c1 offers its own track, which a server
/// at c2 watching the devices takes, and holds a waiting subscription to
/// the track the server sends after it. Voice has gone each way once.
/// With `listener`, a second session at c2 takes the server's track too.
struct CallAcross {
    to_c1: Path,
    to_c2: Path,
    device: Session,
    device_publication: moqt_quic::Publication,
    server: Session,
    _kept: Vec<Box<dyn std::any::Any>>,
}

/// A device below a relay that holds a link to c2, active, and one to c1.
/// Its voice goes by c2 to a server at c3, until the line to c2 falls
/// silent, and with `whole` that between c3 and c2 too: no link ends, as
/// after a few seconds each could be back. The relay below hops to c1, the
/// location service says so, and the voice is taken from there.
async fn voice_goes_on_when_its_device_moved(whole: bool) {
    let pki = Pki::new();
    let locations = location_server(&pki);
    let (c1, c2, c3) = (
        relay(&pki, Some(&locations), "c1"),
        relay(&pki, None, "c2"),
        relay(&pki, Some(&locations), "c3"),
    );
    let (below, across) = (path(c2.address), path(c2.address));
    let through = |path: &Path| Named {
        relay: c2.relay.clone(),
        address: path.address,
    };
    push(&pki, &locations, &through(&across));
    for core in [&c1, &c2, &c3] {
        locator(&pki, &locations, core, &[]);
    }
    let l = relay(&pki, None, "l");
    l.relay.hold_links(
        vec![
            uplink(&pki, "to-c2", &through(&below)),
            uplink(&pki, "to-c1", &c1),
        ],
        hop_rules(),
    );
    until(|| l.relay.links().iter().all(|link| link.up)).await;
    if !l.relay.links()[0].active {
        assert!(l.relay.hop_to("to-c2"));
        until(|| l.relay.stats().hops == 1).await;
        until(|| l.relay.links().iter().all(|link| link.up)).await;
    }
    let hops = l.relay.stats().hops;
    let caller = device(&pki, &l, CALLER, moqt_location::next_connect_count(0)).await;
    let placed = |top: &str| {
        let located = locations.server.locate(CALLER.as_bytes());
        located.is_some_and(|located| &*located.relay == top)
    };
    until(|| placed("c2")).await;
    let server = server(&pki, &c3).await;
    let held = waiting_for(&server, CALLER, b"to-a");
    until(|| c2.relay.stats().waiting == 1).await;
    offer_again(&caller, publish(&caller).await, CALLER, b"to-a");
    let _subscription = within(held).await.unwrap().unwrap();
    let heard = listen(&server);
    let stop = Rc::new(Cell::new(false));
    let speaking = speak(&caller, 6, stop.clone());
    until(|| heard.borrow().len() > 20).await;

    below.cut.set(true);
    across.cut.set(whole);
    let cut = tokio::time::Instant::now();
    until(|| l.relay.stats().hops == hops + 1 || active_link_is(&l, "to-c1")).await;
    until(|| placed("c1")).await;
    let before = heard.borrow().len();
    // Both links' idle time is 10 s.
    until(|| heard.borrow().len() > before + 100).await;
    assert!(
        cut.elapsed() < Duration::from_secs(6),
        "the voice was back {:?} after the cut",
        cut.elapsed()
    );
    stop.set(true);
    let _ = within(speaking).await;
    let twice = twice(&heard);
    assert!(twice.is_empty(), "heard twice: {twice:?}");
}

/// When its track, number 6, ends, a device offers it again a second later,
/// and each second while it is refused.
fn offer_again(
    device: &Session,
    mut publication: moqt_quic::Publication,
    namespace: &str,
    name: &[u8],
) {
    let (device, namespace, name) = (device.clone(), ns(namespace), name.to_vec());
    spawn_local(async move {
        loop {
            publication.ended().await;
            publication = loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let (namespace, name) = (namespace.clone(), name.clone());
                let asked = Parameters::default();
                let again = device.publish(namespace, name, 6, asked, properties());
                if let Ok(again) = again.await {
                    break again;
                }
            };
        }
    });
}

/// Whether the link `name` carries everything.
fn active_link_is(relay: &Named, name: &str) -> bool {
    let links = relay.relay.links();
    links.iter().any(|link| link.active && link.name == name)
}

#[tokio::test]
async fn voice_goes_on_when_its_device_moved_away_from_a_link_that_fell_silent() {
    run(voice_goes_on_when_its_device_moved(false)).await;
}

#[tokio::test]
async fn voice_goes_on_when_its_device_moved_away_from_a_relay_that_fell_silent() {
    run(voice_goes_on_when_its_device_moved(true)).await;
}

/// A ring taken back before it is answered, as its caller gave up while the
/// line to the device's relay was silent, makes way for the next one at
/// once, not when the relay's own wait for the device ends.
#[tokio::test]
async fn a_ring_taken_back_makes_way_for_the_next() {
    run(async {
        let call = call_across(false).await;
        // Longer than the link's idle time: kept, as nothing ends here.
        call.to_c1.cut.set(true);
        call.to_c2.cut.set(true);
        let ring = |alias: u64| {
            call.server.publish(
                ns(TARGET),
                b"ring".to_vec(),
                alias,
                Parameters::default(),
                properties(),
            )
        };
        let first = tokio::time::timeout(Duration::from_millis(300), ring(20)).await;
        assert!(first.is_err(), "unanswered, as the device is not reached");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let next = tokio::time::timeout(Duration::from_millis(300), ring(21)).await;
        assert!(
            !matches!(next, Ok(Err(_))),
            "the next ring was refused, as the first was still held: {next:?}",
            next = next.map(|next| next.map(|_| ()).map_err(|error| error.to_string()))
        );
    })
    .await;
}

/// Takes every track offered to `session`, and keeps it.
fn take_every_track(session: &Session) {
    let session = session.clone();
    spawn_local(async move {
        let mut taken = Vec::new();
        while let Ok(incoming) = session.accept_request().await {
            let Ok(Some(request)) = incoming.request().await else {
                continue;
            };
            if let Message::Publish { .. } = request.message {
                if let Ok(subscription) = request.accept_publish().await {
                    taken.push(subscription);
                }
            }
        }
    });
}

async fn call_across(listener: bool) -> CallAcross {
    let pki = Pki::new();
    let locations = location_server(&pki);
    let c1 = relay(&pki, None, "c1");
    let c2 = relay(&pki, None, "c2");
    let (to_c1, to_c2) = (path(c1.address), path(c2.address));
    let config = client_config(
        pki.roots(),
        transport(64, 64, LINK_IDLE, Some(Duration::from_millis(50))).unwrap(),
    )
    .unwrap();
    for (core, through) in [(&c1, &to_c1), (&c2, &to_c2)] {
        // Each is reached through its path.
        let (relay, address) = (core.relay.clone(), through.address);
        push(&pki, &locations, &Named { relay, address });
        core.relay.set_locator(Locator {
            lookups: LookupClient::new(
                Endpoint::client(loopback()).unwrap(),
                lookup::client_config(pki.roots()).unwrap(),
                vec![locations.lookups],
                "localhost",
            ),
            own: None,
            endpoint: Endpoint::client(loopback()).unwrap(),
            config: config.clone(),
            server_name: "localhost".to_string(),
            across: Vec::new(),
        });
    }
    let call_server = server(&pki, &c2).await;
    let watch = within(call_server.subscribe_tracks(ns("xx/acme"), Parameters::default()))
        .await
        .unwrap();
    take_every_track(&call_server);
    let device = device(&pki, &c1, TARGET, moqt_location::next_connect_count(0)).await;
    until(|| {
        locations
            .server
            .locate(TARGET.as_bytes())
            .is_some_and(|located| &*located.relay == "c1")
    })
    .await;
    let device_publication = offer_out(&device, TARGET).await;
    signal(&device, 6, 0, b"up before").await;
    assert_eq!(received(&call_server).await, b"up before");

    let mut kept: Vec<Box<dyn std::any::Any>> = Vec::new();
    if listener {
        let listener = server(&pki, &c2).await;
        let watch = within(listener.subscribe_tracks(ns(TARGET), Parameters::default()))
            .await
            .unwrap();
        take_every_track(&listener);
        kept.push(Box::new(listener));
        kept.push(Box::new(watch));
    }
    let held = waiting_for(&device, TARGET, b"in");
    until(|| c1.relay.stats().waiting == 1).await;
    let publication = within(call_server.publish(
        ns(TARGET),
        b"in".to_vec(),
        9,
        Parameters::default(),
        properties(),
    ))
    .await
    .unwrap();
    let subscription = within(held).await.unwrap().unwrap();
    signal(&call_server, 9, 0, b"down before").await;
    assert_eq!(received(&device).await, b"down before");
    kept.extend([
        Box::new(pki) as Box<dyn std::any::Any>,
        Box::new(locations),
        Box::new(c1),
        Box::new(c2),
        Box::new(watch),
        Box::new(publication),
        Box::new(subscription),
    ]);
    CallAcross {
        to_c1,
        to_c2,
        device,
        device_publication,
        server: call_server,
        _kept: kept,
    }
}

/// The network between c1 and c2 cut for three times their links' idle
/// time, so each finds its links to the other dead, then joined.
async fn cut_and_join(paths: [&Path; 2]) {
    for path in paths {
        path.cut.set(true);
    }
    tokio::time::sleep(LINK_IDLE * 3).await;
    for path in paths {
        path.cut.set(false);
    }
}

/// Whether `payload` reaches `session` within `wait`, past anything
/// else that does.
async fn hears_within(session: &Session, payload: &[u8], wait: Duration) -> bool {
    tokio::time::timeout(wait, async { while received(session).await != payload {} })
        .await
        .is_ok()
}

/// Sends `payload` from `from` on `alias` every 100 ms, a group each,
/// until `to` hears it: how long that took, if within 10 s.
async fn heard_again(from: &Session, alias: u64, to: &Session, payload: &[u8]) -> Option<Duration> {
    let started = tokio::time::Instant::now();
    for group in 1..=100 {
        signal(from, alias, group, payload).await;
        if hears_within(to, payload, Duration::from_millis(100)).await {
            return Some(started.elapsed());
        }
    }
    None
}

/// A device's voice toward a server at another core relay comes back
/// after a cut between the two longer than their links' idle time. Its
/// relay ends the device's PUBLISH when the link, the track's only
/// subscriber, goes; the device offers its track again a second later,
/// and each second while it is refused, as the device does, and is heard
/// soon after the join.
#[tokio::test]
async fn a_devices_voice_to_a_peer_core_relay_comes_back_after_a_cut_between_them() {
    run(async {
        let call = call_across(false).await;
        offer_again(&call.device, call.device_publication, TARGET, b"out");
        cut_and_join([&call.to_c1, &call.to_c2]).await;
        let heard = heard_again(&call.device, 6, &call.server, b"up after").await;
        assert!(
            heard.is_some_and(|after| after < Duration::from_secs(4)),
            "the server heard the device after the join: {heard:?}"
        );
    })
    .await;
}

/// The other way: the server's voice toward the device, a track sent
/// after it, comes back too: kept while the device cannot be reached.
#[tokio::test]
async fn a_servers_voice_to_a_device_at_a_peer_core_relay_comes_back_after_a_cut_between_them() {
    run(server_voice_comes_back(false)).await;
}

/// As above, with a second session at the server's core relay taking
/// the server's track too: the track keeps a subscriber there, and its
/// device is followed all the same.
#[tokio::test]
async fn a_servers_voice_also_taken_where_it_is_sent_comes_back_after_a_cut_between_them() {
    run(server_voice_comes_back(true)).await;
}

async fn server_voice_comes_back(listener: bool) {
    let call = call_across(listener).await;
    cut_and_join([&call.to_c1, &call.to_c2]).await;
    let heard = heard_again(&call.server, 9, &call.device, b"down after").await;
    assert!(
        heard.is_some_and(|after| after < Duration::from_secs(4)),
        "the device heard the server after the join: {heard:?}"
    );
}

/// A subscription that waits `ms` milliseconds for a publisher.
fn waiting_for_ms(ms: u64) -> Parameters {
    Parameters {
        rendezvous_timeout: Some(ms),
        ..Parameters::default()
    }
}

/// Two servers at c1 wait for one device, the first for 1 s, the second for
/// 30 s, and the device comes at c2 after 2 s. The second is served: the
/// search used to end with the wait of the one that began it. The first is
/// told in its own time.
#[tokio::test]
async fn a_later_subscriber_waits_as_long_as_it_asked() {
    run(async {
        let net = network().await;
        let name = "xx/acme/site7/late";
        let one = server(&net.pki, &net.c1).await;
        let two = server(&net.pki, &net.c1).await;
        let started = tokio::time::Instant::now();
        let first = spawn_local(async move {
            let asked = one.subscribe(ns(name), b"out".to_vec(), waiting_for_ms(1_000));
            (asked.await.is_ok(), started.elapsed())
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let second = spawn_local(async move {
            let asked = two.subscribe(ns(name), b"out".to_vec(), waiting_for_ms(30_000));
            (asked.await.is_ok(), two)
        });
        tokio::time::sleep_until(started + Duration::from_secs(2)).await;
        let (served, after) = within(first).await.unwrap();
        assert!(!served && after < Duration::from_millis(1_500), "{after:?}");
        let late = device(
            &net.pki,
            &net.c2,
            name,
            moqt_location::next_connect_count(0),
        )
        .await;
        let _publication = offer_out(&late, name).await;
        let (served, _two) = within(second).await.unwrap();
        assert!(served);
    })
    .await;
}

/// A device that is away longer than a server's running subscription asked
/// to wait: the server is told that the publisher went away. It used to
/// hear nothing, neither the device nor an end. Back within the wait, the
/// device is heard again.
#[tokio::test]
async fn a_running_subscription_is_served_again_or_told() {
    let back_after = |away: Duration| async move {
        let net = network().await;
        let name = "xx/acme/site7/gone";
        let asking = server(&net.pki, &net.c1).await;
        let count = moqt_location::next_connect_count(0);
        let old = device(&net.pki, &net.c2, name, count).await;
        let holding = asking.clone();
        let held = spawn_local(async move {
            let asked = holding.subscribe(ns(name), b"out".to_vec(), waiting_for_ms(1_000));
            asked.await
        });
        let _first = offer_out(&old, name).await;
        let mut subscription = within(held).await.unwrap().unwrap();
        old.close(0, "network lost");
        let offering = spawn_local(async move {
            tokio::time::sleep(away).await;
            let new = device(&net.pki, &net.c3, name, count + 1).await;
            (offer_out(&new, name).await, new)
        });
        tokio::select! {
            taken = offering => taken.map(|_| None).unwrap(),
            done = within(subscription.done()) => Some(done.unwrap().status),
        }
    };
    let (short, long) = tokio::join!(
        async { run(back_after(Duration::from_millis(200))).await },
        async { run(back_after(Duration::from_secs(4))).await }
    );
    assert_eq!(short, None, "told that it ended");
    assert_eq!(long, Some(moqt::publish_done::GOING_AWAY));
}

/// A server's track for a device, taken by somebody else at the server's
/// core relay, so accepted, while the device's place cannot be found: with
/// no location server reachable, or with the device away. It is sent after
/// the device once that is found. It never was.
#[tokio::test]
async fn a_track_accepted_while_its_device_is_not_found_reaches_it() {
    let sent_after = |device_away: bool| async move {
        let net = network().await;
        let watcher = server(&net.pki, &net.c1).await;
        let site = ns("xx/acme/site9");
        let watching = watcher.subscribe_tracks(site, Parameters::default());
        let _watch = within(watching).await.unwrap();
        let taking = watcher.clone();
        spawn_local(async move {
            let mut taken = Vec::new();
            while let Ok(incoming) = taking.accept_request().await {
                if let Ok(Some(request)) = incoming.request().await {
                    taken.push(request.accept_publish().await);
                }
            }
        });
        let arrive = || async {
            let count = moqt_location::next_connect_count(0);
            let target = device(&net.pki, &net.c2, TARGET, count).await;
            until(|| net.at(TARGET, "c2")).await;
            let held = waiting_for(&target, TARGET, b"in");
            until(|| net.c2.relay.stats().waiting == 1).await;
            (target, held)
        };
        let mut arrived = None;
        if !device_away {
            arrived = Some(arrive().await);
            let lookups = LookupClient::new(
                Endpoint::client(loopback()).unwrap(),
                lookup::client_config(net.pki.roots()).unwrap(),
                vec!["127.0.0.1:9".parse().unwrap()],
                "localhost",
            );
            net.c1.relay.set_locator(Locator {
                lookups,
                own: None,
                endpoint: Endpoint::client(loopback()).unwrap(),
                config: net.pki.client(),
                server_name: "localhost".to_string(),
                across: Vec::new(),
            });
        }
        let sender = server(&net.pki, &net.c1).await;
        let publishing = spawn_local(async move {
            let parameters = Parameters::default();
            let offered = sender.publish(ns(TARGET), b"in".to_vec(), 9, parameters, properties());
            (offered.await.unwrap(), sender)
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        if device_away {
            arrived = Some(arrive().await);
        } else {
            locator(&net.pki, &net.locations, &net.c1, &[]);
        }
        let _sent = within(publishing).await.unwrap();
        let (_target, held) = arrived.unwrap();
        tokio::time::timeout(Duration::from_secs(10), held)
            .await
            .is_ok_and(|served| served.unwrap().is_ok())
    };
    let (unreachable, away) = tokio::join!(async { run(sent_after(false)).await }, async {
        run(sent_after(true)).await
    });
    assert!(unreachable, "no location server at the PUBLISH");
    assert!(away, "no device at the PUBLISH");
}

/// Subscriptions for devices that are nowhere, given up: their lookups end
/// at the location server too, which used to keep each for as long as the
/// subscription would have waited.
#[tokio::test]
async fn a_lookup_ends_with_its_subscription() {
    run(async {
        let net = network().await;
        let asking = server(&net.pki, &net.c1).await;
        let before = net.locations.server.waiting();
        for number in 0..5 {
            let name = format!("xx/acme/site7/absent{number}");
            let subscribing = asking.subscribe(ns(&name), b"out".to_vec(), waiting());
            let asked = async { until(|| net.locations.server.waiting() > before).await };
            tokio::select! {
                _ = subscribing => panic!("nobody publishes it"),
                () = asked => {}
            }
            until(|| net.locations.server.waiting() == before).await;
        }
    })
    .await;
}

/// A core relay of the region that takes every link and closes it at once,
/// as one that stops: it is linked to again after a pause that grows, not
/// as fast as the links come up.
#[tokio::test]
async fn a_peer_that_closes_every_link_is_not_linked_to_without_a_pause() {
    run(async {
        let pki = Pki::new();
        let locations = location_server(&pki);
        let c1 = relay(&pki, Some(&locations), "c1");
        locator(&pki, &locations, &c1, &[]);
        let endpoint = Endpoint::server(pki.server(), loopback()).unwrap();
        let c2 = Named {
            relay: Relay::with_locations(Limits::default(), "c2"),
            address: endpoint.local_addr().unwrap(),
        };
        push(&pki, &locations, &c2);
        let links = Rc::new(Cell::new(0));
        let taken = links.clone();
        spawn_local(async move {
            while let Some(incoming) = endpoint.accept().await {
                let connection = incoming.await.unwrap();
                let options = vec![implementation_option()];
                if let Ok(session) = Session::start(connection, Role::Server, options).await {
                    taken.set(taken.get() + 1);
                    session.close(0, "stopping");
                }
            }
        });
        let watcher = server(&pki, &c1).await;
        let watching = watcher.subscribe_tracks(ns("xx/acme"), Parameters::default());
        let _watch = within(watching).await.unwrap();
        until(|| links.get() > 0).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(links.get() <= 6, "{} links in a second", links.get());
    })
    .await;
}
