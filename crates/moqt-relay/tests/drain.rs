//! Draining a relay, over real QUIC on loopback: relay r1 is
//! drained towards r2. Devices act as the device's software does: told
//! GOAWAY, a device connects to the relay it names, waits on its incoming
//! track there, and closes its old session.

use moqt::session::Role;
use moqt::{KeyValue, Namespace, ObjectContent, ObjectDatagram, Parameters};
use moqt_location::device_options;
use moqt_quic::{
    client_config, implementation_option, server_config, transport, Publication, Session,
    Subscription,
};
use moqt_relay::{Drain, Limits, Relay};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::Endpoint;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;
use tokio::task::{spawn_local, JoinHandle, LocalSet};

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

    fn client(&self) -> quinn::ClientConfig {
        let mut roots = RootCertStore::empty();
        roots.add(self.certificate.clone()).unwrap();
        client_config(roots, transport(64, 64, WAIT, Some(WAIT / 5)).unwrap()).unwrap()
    }

    fn server(&self) -> quinn::ServerConfig {
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.clone()));
        let limits = transport(8, 8, WAIT, None).unwrap();
        server_config(vec![self.certificate.clone()], key, limits).unwrap()
    }
}

struct Named {
    relay: Relay,
    address: SocketAddr,
}

fn relay(pki: &Pki, name: &str) -> Named {
    relay_with(pki, name, Limits::default())
}

fn relay_with(pki: &Pki, name: &str, limits: Limits) -> Named {
    let endpoint = Endpoint::server(pki.server(), loopback()).unwrap();
    let address = endpoint.local_addr().unwrap();
    let relay = Relay::with_locations(limits, name);
    let serving = relay.clone();
    spawn_local(async move { serving.serve(endpoint).await });
    Named { relay, address }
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

fn elsewhere(to: &Named) -> Vec<u8> {
    to.address.to_string().into_bytes()
}

async fn session(pki: &Pki, at: SocketAddr, name: &str, count: u64) -> Session {
    let connection = Endpoint::client(loopback())
        .unwrap()
        .connect_with(pki.client(), at, "localhost")
        .unwrap()
        .await
        .unwrap();
    let mut options = device_options(name.as_bytes(), count);
    options.push(implementation_option());
    within(Session::start(connection, Role::Client, options))
        .await
        .unwrap()
}

/// A device that waits on its incoming track and follows GOAWAY. Returns
/// the relay it is at, and when it was told to go.
struct Device {
    at: Rc<Cell<SocketAddr>>,
    told: Rc<Cell<Option<tokio::time::Instant>>>,
}

async fn device(pki: &Rc<Pki>, at: SocketAddr, name: &str) -> Device {
    let (here, told) = (Rc::new(Cell::new(at)), Rc::new(Cell::new(None)));
    let (pki, name) = (pki.clone(), name.to_string());
    let (moving, telling) = (here.clone(), told.clone());
    let mut count = moqt_location::next_connect_count(0);
    let mut current = session(&pki, at, &name, count).await;
    spawn_local(async move {
        loop {
            let holding = current.clone();
            let namespace = ns(&name);
            let _held = spawn_local(async move {
                holding
                    .subscribe(namespace, b"in".to_vec(), waiting())
                    .await
            });
            let Ok(goaway) = current.goaway_received().await else {
                return;
            };
            telling.set(Some(tokio::time::Instant::now()));
            let to: SocketAddr = String::from_utf8_lossy(&goaway.uri).parse().unwrap();
            count = moqt_location::next_connect_count(count);
            let next = session(&pki, to, &name, count).await;
            moving.set(to);
            current.close(0, "moved");
            current = next;
        }
    });
    Device { at: here, told }
}

/// Sends voice every 5 ms, the sequence number as group, until stopped.
fn speak(session: &Session, track_alias: u64, stop: Rc<Cell<bool>>) -> JoinHandle<u64> {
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

#[tokio::test]
async fn a_drained_relay_sends_idle_devices_away_and_lets_calls_finish() {
    run(async {
        let pki = Rc::new(Pki::new());
        let (r1, r2) = (relay(&pki, "r1"), relay(&pki, "r2"));
        let mut devices = Vec::new();
        for number in 0..10 {
            devices.push(device(&pki, r1.address, &format!("xx/acme/idle/d{number}")).await);
        }
        until(|| r1.relay.stats().devices == 10).await;

        // A call at r1: the caller publishes, the callee listens.
        let caller = session(&pki, r1.address, "xx/acme/call/b", 1).await;
        let callee = session(&pki, r1.address, "xx/acme/call/a", 1).await;
        let held = {
            let callee = callee.clone();
            spawn_local(async move {
                callee
                    .subscribe(ns("xx/acme/call/b"), b"talk".to_vec(), waiting())
                    .await
            })
        };
        // The ten idle devices wait on their incoming tracks too.
        until(|| r1.relay.stats().waiting == 11).await;
        let publication = within(caller.publish(
            ns("xx/acme/call/b"),
            b"talk".to_vec(),
            5,
            Parameters::default(),
            vec![KeyValue::Int(0x3800, 7)],
        ))
        .await
        .unwrap();
        let mut subscription = within(held).await.unwrap().unwrap();
        let heard = listen(&callee);
        let stop = Rc::new(Cell::new(false));
        let speaking = speak(&caller, 5, stop.clone());
        // In a call once voice has passed: drained before, the first tick
        // could send the caller or the callee away.
        until(|| !heard.borrow().is_empty()).await;
        let callers_goaway = {
            let caller = caller.clone();
            spawn_local(async move {
                let _ = caller.goaway_received().await;
                tokio::time::Instant::now()
            })
        };

        // Drain r1 at 20 devices a second; the call ends a second in.
        let draining = {
            let (relay, plan) = (
                r1.relay.clone(),
                Drain {
                    elsewhere: elsewhere(&r2),
                    per_second: 20,
                    within: WAIT,
                },
            );
            spawn_local(async move { relay.drain(plan).await })
        };
        let started = tokio::time::Instant::now();
        tokio::time::sleep(Duration::from_millis(1000)).await;
        // A device that arrives now is sent away at once.
        let late = session(&pki, r1.address, "xx/acme/late/e", 1).await;
        within(late.goaway_received()).await.unwrap();
        // The call ends; only then are its devices told to go.
        stop.set(true);
        let sent = within(speaking).await.unwrap();
        let ended = tokio::time::Instant::now();
        within(publication.done(moqt::publish_done::TRACK_ENDED, 0, "call over"))
            .await
            .unwrap();
        let done = within(subscription.done()).await.unwrap();
        assert_eq!(done.status, moqt::publish_done::TRACK_ENDED);
        assert!(!callers_goaway.is_finished(), "told to go during the call");
        let told_at = within(callers_goaway).await.unwrap();
        assert!(told_at >= ended);
        caller.close(0, "moved");
        callee.close(0, "moved");
        late.close(0, "moved");

        let drained = within(draining).await.unwrap();
        // Nobody is left; every idle device is at r2, and none was told
        // to go before the pace allowed.
        assert_eq!(r1.relay.stats().devices, 0);
        assert_eq!(drained.devices, 12, "{drained:?}");
        until(|| devices.iter().all(|device| device.at.get() == r2.address)).await;
        let mut told: Vec<Duration> = devices
            .iter()
            .map(|device| device.told.get().unwrap() - started)
            .collect();
        told.sort();
        assert!(told[9] >= Duration::from_millis(400), "{told:?}");
        // The call lost nothing.
        let heard = heard.borrow();
        let missing = (0..sent).filter(|seq| !heard.contains_key(seq)).count();
        assert_eq!(missing, 0, "of {sent}");
        assert_eq!(r1.relay.stats().drained, 13);
    })
    .await;
}

/// A call: `caller` publishes `talk`, which `callee` waits for.
async fn call(
    caller: &Session,
    callee: &Session,
    at: &Named,
    name: &str,
) -> (Publication, Subscription) {
    let held = {
        let (callee, name) = (callee.clone(), name.to_string());
        spawn_local(async move {
            callee
                .subscribe(ns(&name), b"talk".to_vec(), waiting())
                .await
        })
    };
    let waiting_before = at.relay.stats().waiting;
    until(|| at.relay.stats().waiting > waiting_before).await;
    let publication = within(caller.publish(
        ns(name),
        b"talk".to_vec(),
        5,
        Parameters::default(),
        vec![KeyValue::Int(0x3800, 7)],
    ))
    .await
    .unwrap();
    (publication, within(held).await.unwrap().unwrap())
}

#[tokio::test]
async fn a_watched_device_is_sent_away_and_a_call_is_its_voice() {
    // A session is in a call while voice passes on one of its tracks,
    // not while a track of it merely has a subscriber: a device whose
    // signal track another session watches is idle, and so is that
    // session.
    run(async {
        let pki = Rc::new(Pki::new());
        let (r1, r2) = (relay(&pki, "r1"), relay(&pki, "r2"));
        let watched = session(&pki, r1.address, "xx/acme/watched/b", 1).await;
        let watcher = session(&pki, r1.address, "xx/acme/watcher/a", 1).await;
        let _signals = call(&watched, &watcher, &r1, "xx/acme/watched/b").await;
        let caller = session(&pki, r1.address, "xx/acme/call/b", 1).await;
        let callee = session(&pki, r1.address, "xx/acme/call/a", 1).await;
        let _voice = call(&caller, &callee, &r1, "xx/acme/call/b").await;
        let stop = Rc::new(Cell::new(false));
        let speaking = speak(&caller, 5, stop.clone());
        let heard = listen(&callee);
        until(|| !heard.borrow().is_empty()).await;

        let draining = {
            let (relay, plan) = (
                r1.relay.clone(),
                Drain {
                    elsewhere: elsewhere(&r2),
                    per_second: 1_000,
                    within: WAIT,
                },
            );
            spawn_local(async move { relay.drain(plan).await })
        };
        // The watched device and its watcher are told to go at once.
        within(watched.goaway_received()).await.unwrap();
        within(watcher.goaway_received()).await.unwrap();
        watched.close(0, "moved");
        watcher.close(0, "moved");
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(caller.goaway().is_none() && callee.goaway().is_none());

        // The voice stops and the track stays: the call is over once no
        // voice has passed for the quiet time.
        stop.set(true);
        within(speaking).await.unwrap();
        let stopped = tokio::time::Instant::now();
        within(caller.goaway_received()).await.unwrap();
        let quiet = stopped.elapsed();
        assert!(quiet >= Duration::from_millis(2_900), "{quiet:?}");
        within(callee.goaway_received()).await.unwrap();
        caller.close(0, "moved");
        callee.close(0, "moved");
        let drained = within(draining).await.unwrap();
        assert_eq!((drained.devices, drained.left), (4, 0), "{drained:?}");
    })
    .await;
}

/// Measurement, not run by default: `DEVICES` idle devices (2,000 unless
/// set) and `CALLS` calls (20) at r1, which is drained towards r2 at
/// `PER_SECOND` (1,000). Calls end at random within 3 s. Prints how long
/// r1 takes to empty, and the voice the calls lost. `cargo test --release
/// -p moqt-relay --test drain -- --ignored --nocapture`
#[tokio::test]
#[ignore]
async fn measure_a_drain() {
    run(async {
        let number = |name: &str, default: u64| {
            std::env::var(name)
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(default)
        };
        let (count, calls, per_second) = (
            number("DEVICES", 2000),
            number("CALLS", 20),
            number("PER_SECOND", 1000) as u32,
        );
        let pki = Rc::new(Pki::new());
        let (r1, r2) = (relay(&pki, "r1"), relay(&pki, "r2"));
        let mut devices = Vec::new();
        for number in 0..count {
            devices.push(device(&pki, r1.address, &format!("xx/acme/idle/d{number}")).await);
        }
        // Thousands of handshakes on one thread take a while.
        tokio::time::timeout(Duration::from_secs(120), async {
            while r1.relay.stats().devices < count {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("devices connected");
        let mut running = Vec::new();
        for call in 0..calls {
            let caller_name = format!("xx/acme/call/b{call}");
            let caller = session(&pki, r1.address, &caller_name, 1).await;
            let callee = session(&pki, r1.address, &format!("xx/acme/call/a{call}"), 1).await;
            let held = {
                let (callee, namespace) = (callee.clone(), ns(&caller_name));
                spawn_local(async move { callee.subscribe(namespace, b"talk".to_vec(), waiting()).await })
            };
            let publication = loop {
                let published = caller
                    .publish(
                        ns(&caller_name),
                        b"talk".to_vec(),
                        5,
                        Parameters::default(),
                        vec![KeyValue::Int(0x3800, 7)],
                    )
                    .await;
                match published {
                    Ok(publication) => break publication,
                    Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                }
            };
            let subscription = within(held).await.unwrap().unwrap();
            let heard = listen(&callee);
            let stop = Rc::new(Cell::new(false));
            let speaking = speak(&caller, 5, stop.clone());
            running.push((caller, callee, (publication, subscription), heard, stop, speaking));
        }
        let started = std::time::Instant::now();
        let draining = {
            let (relay, plan) = (
                r1.relay.clone(),
                Drain {
                    elsewhere: elsewhere(&r2),
                    per_second,
                    within: Duration::from_secs(60),
                },
            );
            spawn_local(async move { relay.drain(plan).await })
        };
        // Calls end at random within 3 s, then their devices leave too.
        let mut lost = 0;
        let mut voice = 0;
        let mut order: Vec<usize> = (0..running.len()).collect();
        order.sort_by_key(|index| (index * 7919) % 97);
        for index in order {
            tokio::time::sleep(Duration::from_millis(3000 / calls.max(1))).await;
            let (caller, callee, publication, heard, stop, speaking) = &mut running[index];
            stop.set(true);
            let sent = within(&mut *speaking).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            let heard = heard.borrow();
            lost += (0..sent).filter(|seq| !heard.contains_key(seq)).count();
            voice += sent as usize;
            drop(heard);
            let _ = publication;
            caller.close(0, "call over");
            callee.close(0, "call over");
        }
        let drained = tokio::time::timeout(Duration::from_secs(120), draining)
            .await
            .expect("drained")
            .unwrap();
        let emptied = started.elapsed();
        tokio::time::timeout(Duration::from_secs(60), async {
            while !devices.iter().all(|device| device.at.get() == r2.address) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("all at r2");
        println!(
            "RESULT devices={count} calls={calls} per_second={per_second} emptied_s={:.2} sent_away={} voice={voice} lost={lost} r2_devices={}",
            emptied.as_secs_f64(),
            drained.devices,
            r2.relay.stats().devices,
        );
    })
    .await;
}

/// A relay below whose only link is told GOAWAY does not ask the draining
/// relay again and again, which refuses every new request: a track whose
/// publisher left there waits below until another link takes over. The
/// chaos test found it asking about 22,000 times in a second.
#[tokio::test]
async fn a_relay_below_does_not_ask_a_draining_relay_again_and_again() {
    run(async {
        let pki = Rc::new(Pki::new());
        let above = relay(&pki, "c1");
        let below = relay(&pki, "l1");
        let (linking, config, address) = (below.relay.clone(), pki.client(), above.address);
        spawn_local(async move {
            let endpoint = Endpoint::client(loopback()).unwrap();
            let _ = linking
                .connect_upstream(&endpoint, config, address, "localhost")
                .await;
        });
        until(|| below.relay.upstream_connected()).await;

        // The relay above drains, which tells the relay below GOAWAY at
        // once; a device below then waits on its incoming track.
        let draining = above.relay.clone();
        let plan = Drain {
            elsewhere: elsewhere(&below),
            per_second: 1_000,
            within: WAIT,
        };
        let _drain = spawn_local(async move { draining.drain(plan).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let count = moqt_location::next_connect_count(0);
        let waiter = session(&pki, below.address, "xx/acme/a", count).await;
        let subscribing = waiter.clone();
        let _held = spawn_local(async move {
            subscribing
                .subscribe(ns("xx/acme/a"), b"in".to_vec(), waiting())
                .await
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        let rerouted = below.relay.stats().rerouted;
        assert!(rerouted <= 2, "asked above {rerouted} times");
        assert_eq!(below.relay.stats().waiting, 1, "the track waits below");
    })
    .await;
}

/// When the drain's time is up, the devices still in calls are sent away
/// too, as a device moves its call make before break. The drain ends once
/// they have gone, or once their GOAWAY time is up: these two stay, as a
/// device that cannot move does, and are closed then. The relay can then
/// shut down, as a pod must before its grace period ends.
#[tokio::test]
async fn a_call_still_running_when_the_drain_time_is_up_is_sent_away() {
    run(async {
        let pki = Rc::new(Pki::new());
        let limits = Limits {
            goaway_timeout: Duration::from_secs(1),
            ..Limits::default()
        };
        let (r1, r2) = (relay_with(&pki, "r1", limits), relay(&pki, "r2"));
        // A call at r1 that never ends: its voice goes on.
        let caller = session(&pki, r1.address, "xx/acme/call/b", 1).await;
        let callee = session(&pki, r1.address, "xx/acme/call/a", 1).await;
        let _call = call(&caller, &callee, &r1, "xx/acme/call/b").await;
        let _speaking = speak(&caller, 5, Rc::new(Cell::new(false)));
        let heard = listen(&callee);
        until(|| !heard.borrow().is_empty()).await;

        let started = tokio::time::Instant::now();
        let draining = {
            let (relay, plan) = (
                r1.relay.clone(),
                Drain {
                    elsewhere: elsewhere(&r2),
                    per_second: 1_000,
                    within: Duration::from_secs(1),
                },
            );
            spawn_local(async move { relay.drain(plan).await })
        };
        // Told when the time is up, not before.
        let goaway = within(caller.goaway_received()).await.unwrap();
        let told = started.elapsed();
        assert!(
            told >= Duration::from_secs(1) && told < Duration::from_millis(1500),
            "{told:?}"
        );
        assert_eq!(goaway.uri, elsewhere(&r2));
        within(callee.goaway_received()).await.unwrap();
        let drained = within(draining).await.unwrap();
        let took = started.elapsed();
        assert!(
            took >= Duration::from_secs(2) && took < Duration::from_millis(2600),
            "{took:?}"
        );
        assert_eq!((drained.devices, drained.in_calls), (2, 2), "{drained:?}");
        within(caller.closed()).await;
        within(callee.closed()).await;
    })
    .await;
}

/// Idle devices still here when `within` is up are told all the same, at
/// the pace, not left for the shutdown to cut: a device cut comes back
/// with all the others at once, one told comes as the pace sends it.
#[tokio::test]
async fn idle_devices_not_yet_told_when_the_drain_time_is_up_are_told_still() {
    run(async {
        let pki = Rc::new(Pki::new());
        let (r1, r2) = (relay(&pki, "r1"), relay(&pki, "r2"));
        let mut devices = Vec::new();
        for number in 0..30 {
            devices.push(device(&pki, r1.address, &format!("xx/acme/idle/d{number}")).await);
        }
        until(|| r1.relay.stats().devices == 30).await;
        let plan = Drain {
            elsewhere: elsewhere(&r2),
            per_second: 20,
            within: Duration::from_millis(500),
        };
        let drained = within(r1.relay.drain(plan)).await;
        assert_eq!((drained.devices, drained.left), (30, 0), "{drained:?}");
        until(|| devices.iter().all(|device| device.at.get() == r2.address)).await;
    })
    .await;
}

/// Once every idle device has been told, and not before `within` is up,
/// the devices still in calls go, at half the pace: each moves its call
/// make before break, more work for the relay it goes to than an idle
/// device's arrival.
#[tokio::test]
async fn devices_in_calls_go_after_the_idle_ones_at_half_the_pace() {
    run(async {
        let pki = Rc::new(Pki::new());
        let (r1, r2) = (relay(&pki, "r1"), relay(&pki, "r2"));
        let mut idle = Vec::new();
        for number in 0..10 {
            idle.push(device(&pki, r1.address, &format!("xx/acme/idle/d{number}")).await);
        }
        // Four calls that go on: a caller speaking, a callee listening.
        let mut calls = Vec::new();
        for number in 0..4 {
            let caller_name = format!("xx/acme/call/b{number}");
            let caller = session(&pki, r1.address, &caller_name, 1).await;
            let callee = session(&pki, r1.address, &format!("xx/acme/call/a{number}"), 1).await;
            let held = call(&caller, &callee, &r1, &caller_name).await;
            let speaking = speak(&caller, 5, Rc::new(Cell::new(false)));
            let heard = listen(&callee);
            until(|| !heard.borrow().is_empty()).await;
            calls.push((caller, callee, held, speaking));
        }
        until(|| r1.relay.stats().devices == 18).await;
        let told_in_calls: Vec<JoinHandle<tokio::time::Instant>> = calls
            .iter()
            .flat_map(|(caller, callee, _, _)| [caller.clone(), callee.clone()])
            .map(|device| {
                spawn_local(async move {
                    let _ = device.goaway_received().await;
                    tokio::time::Instant::now()
                })
            })
            .collect();
        let draining = {
            let (relay, plan) = (
                r1.relay.clone(),
                Drain {
                    elsewhere: elsewhere(&r2),
                    per_second: 20,
                    within: Duration::from_millis(200),
                },
            );
            spawn_local(async move { relay.drain(plan).await })
        };
        let mut times = Vec::new();
        for told in told_in_calls {
            times.push(within(told).await.unwrap());
        }
        times.sort();
        let idle_told: Vec<_> = idle.iter().filter_map(|device| device.told.get()).collect();
        assert_eq!(idle_told.len(), 10, "idle devices told");
        let last_idle = idle_told.into_iter().max().unwrap();
        assert!(times[0] > last_idle, "a call told before an idle device");
        // Eight devices at 10 a second: about 0.7 s from the first to the
        // last; at the full pace about 0.35 s.
        let spread = times[7] - times[0];
        assert!(spread >= Duration::from_millis(600), "{spread:?}");
        for (caller, callee, _, _) in &calls {
            caller.close(0, "moved");
            callee.close(0, "moved");
        }
        let drained = within(draining).await.unwrap();
        assert_eq!(
            (drained.devices, drained.in_calls, drained.left),
            (18, 8, 0),
            "{drained:?}"
        );
    })
    .await;
}
