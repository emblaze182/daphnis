//! Several links upward, over real QUIC on loopback: a
//! local relay holding two links, each through a path that can be slowed
//! down or cut, to one core relay or to two.

use moqt::session::Role;
use moqt::{KeyValue, Message, Namespace, ObjectContent, ObjectDatagram, Parameters};
use moqt_quic::{client_config, implementation_option, server_config, transport, Session};
use moqt_relay::links::{HopRules, Link};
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
use tokio::net::UdpSocket;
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

/// One certificate for every server here.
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

    fn client(&self, keep_alive: Duration) -> quinn::ClientConfig {
        self.client_idle(WAIT, keep_alive)
    }

    fn client_idle(&self, idle: Duration, keep_alive: Duration) -> quinn::ClientConfig {
        let mut roots = RootCertStore::empty();
        roots.add(self.certificate.clone()).unwrap();
        client_config(roots, transport(64, 64, idle, Some(keep_alive)).unwrap()).unwrap()
    }

    fn server(&self) -> quinn::ServerConfig {
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key.clone()));
        let limits = transport(8, 8, WAIT, None).unwrap();
        server_config(vec![self.certificate.clone()], key, limits).unwrap()
    }
}

/// A named relay on loopback.
struct Named {
    relay: Relay,
    address: SocketAddr,
}

fn relay(pki: &Pki, name: &str) -> Named {
    let endpoint = Endpoint::server(pki.server(), loopback()).unwrap();
    let address = endpoint.local_addr().unwrap();
    let relay = Relay::with_locations(Limits::default(), name);
    let serving = relay.clone();
    spawn_local(async move { serving.serve(endpoint).await });
    Named { relay, address }
}

async fn client(pki: &Pki, at: &Named) -> Session {
    let connection = Endpoint::client(loopback())
        .unwrap()
        .connect_with(pki.client(WAIT / 5), at.address, "localhost")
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

/// A path between a link and its relay above: UDP passed through, each
/// way delayed by `delay`, or dropped while `cut`.
struct Path {
    address: SocketAddr,
    delay: Rc<Cell<Duration>>,
    cut: Rc<Cell<bool>>,
}

fn path(to: SocketAddr) -> Path {
    let bind = || {
        let socket = std::net::UdpSocket::bind(loopback()).unwrap();
        socket.set_nonblocking(true).unwrap();
        Rc::new(UdpSocket::from_std(socket).unwrap())
    };
    let (front, back) = (bind(), bind());
    let address = front.local_addr().unwrap();
    let delay = Rc::new(Cell::new(Duration::ZERO));
    let cut = Rc::new(Cell::new(false));
    let client: Rc<Cell<Option<SocketAddr>>> = Rc::new(Cell::new(None));
    let pass = {
        let (delay, cut) = (delay.clone(), cut.clone());
        move |socket: Rc<UdpSocket>, to: SocketAddr, bytes: Vec<u8>| {
            if cut.get() {
                return;
            }
            let wait = delay.get();
            spawn_local(async move {
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
                let _ = socket.send_to(&bytes, to).await;
            });
        }
    };
    {
        let (front, back, client, pass) =
            (front.clone(), back.clone(), client.clone(), pass.clone());
        spawn_local(async move {
            let mut buffer = vec![0; 65536];
            while let Ok((length, from)) = front.recv_from(&mut buffer).await {
                client.set(Some(from));
                pass(back.clone(), to, buffer[..length].to_vec());
            }
        });
    }
    spawn_local(async move {
        let mut buffer = vec![0; 65536];
        while let Ok((length, _)) = back.recv_from(&mut buffer).await {
            if let Some(client) = client.get() {
                pass(front.clone(), client, buffer[..length].to_vec());
            }
        }
    });
    Path {
        address,
        delay,
        cut,
    }
}

fn rules() -> HopRules {
    HopRules {
        sample: Duration::from_millis(50),
        drain: Duration::from_millis(200),
        settle: Duration::from_secs(2),
        retry: Duration::from_millis(100),
        ..HopRules::default()
    }
}

fn link(pki: &Pki, name: &str, path: &Path) -> Link {
    Link {
        name: name.to_string(),
        endpoint: Endpoint::client(loopback()).unwrap(),
        config: pki.client(Duration::from_millis(50)),
        quiet: None,
        address: path.address,
        server_name: "localhost".to_string(),
    }
}

/// Which link carries everything now.
fn active(relay: &Relay) -> Option<String> {
    relay
        .links()
        .into_iter()
        .find(|link| link.active)
        .map(|link| link.name)
}

fn both_up(relay: &Relay) -> bool {
    relay.links().iter().all(|link| link.up)
}

/// A local relay `l` holding links `a` and `b`, each through its own path,
/// to core relay `c`, or `a` to `c` and `b` to `c2`. Link `b` is cut until
/// `a` is active, so `a` starts as the active one.
struct Setup {
    pki: Pki,
    core: Named,
    other: Option<Named>,
    local: Named,
    a: Path,
    b: Path,
}

async fn setup(dual_homed: bool, a_delay: Duration) -> Setup {
    setup_with(dual_homed, a_delay, rules()).await
}

async fn setup_with(dual_homed: bool, a_delay: Duration, rules: HopRules) -> Setup {
    setup_links(dual_homed, a_delay, rules, link).await
}

/// A link for a mobile relay: opened while nothing runs, it keeps alive
/// every 25 s, as on a mobile line; opened for a call, every 50 ms.
fn quiet_link(pki: &Pki, name: &str, path: &Path) -> Link {
    Link {
        quiet: Some(pki.client(Duration::from_secs(25))),
        ..link(pki, name, path)
    }
}

async fn setup_links(
    dual_homed: bool,
    a_delay: Duration,
    rules: HopRules,
    link: fn(&Pki, &str, &Path) -> Link,
) -> Setup {
    let rules_on_demand = rules.on_demand.is_some();
    let pki = Pki::new();
    let core = relay(&pki, "c");
    let other = dual_homed.then(|| relay(&pki, "c2"));
    let local = relay(&pki, "l");
    let a = path(core.address);
    let b = path(other.as_ref().unwrap_or(&core).address);
    a.delay.set(a_delay);
    b.cut.set(true);
    local
        .relay
        .hold_links(vec![link(&pki, "a", &a), link(&pki, "b", &b)], rules);
    until(|| active(&local.relay).as_deref() == Some("a")).await;
    b.cut.set(false);
    if rules_on_demand {
        // A mobile relay closes the standby it opened while it had no link:
        // b's handshake, held up by the cut, completes, then b goes idle.
        until(|| local.relay.links()[1].up).await;
        until(|| !local.relay.links()[1].up).await;
    } else {
        until(|| both_up(&local.relay)).await;
    }
    Setup {
        pki,
        core,
        other,
        local,
        a,
        b,
    }
}

fn device(number: u32) -> Namespace {
    Namespace::new(["rs", "site1", &format!("dev{number}")])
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

/// Every sequence number below `sent` heard exactly once.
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

#[tokio::test]
async fn one_link_carries_everything_and_the_other_stands_by() {
    run(async {
        let net = setup(false, Duration::ZERO).await;
        let announcing = client(&net.pki, &net.local).await;
        let _announced = within(announcing.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        until(|| net.core.relay.stats().namespaces == 1).await;
        // Both links are sessions at the core relay; the announcement went
        // over the active one only.
        assert_eq!(net.core.relay.stats().sessions, 2);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(net.core.relay.stats().namespaces, 1);
        assert_eq!(net.local.relay.stats().hops, 0);
        let _ = (&net.a, &net.b, &net.other);
    })
    .await;
}

#[tokio::test]
async fn a_closed_active_link_fails_over_to_the_standby_at_once() {
    run(async {
        let net = setup(false, Duration::ZERO).await;
        let device_session = client(&net.pki, &net.local).await;
        let server = client(&net.pki, &net.core).await;
        let holding = device_session.clone();
        let held = spawn_local(async move {
            holding
                .subscribe(device(1), b"in".to_vec(), waiting())
                .await
        });
        until(|| net.core.relay.stats().waiting == 1).await;

        net.local.relay.close_upstream();
        until(|| active(&net.local.relay).as_deref() == Some("b")).await;
        // The waiting subscription waits above again, over link b.
        until(|| net.core.relay.stats().waiting == 1).await;
        assert!(!held.is_finished());

        let _publication = within(server.publish(
            device(1),
            b"in".to_vec(),
            9,
            Parameters::default(),
            properties(),
        ))
        .await
        .unwrap();
        let _subscription = within(held).await.unwrap().unwrap();
        // Link a comes back, as standby.
        until(|| both_up(&net.local.relay)).await;
        assert_eq!(active(&net.local.relay).as_deref(), Some("b"));
    })
    .await;
}

#[tokio::test]
async fn a_degraded_link_hops_make_before_break_and_calls_lose_nothing() {
    run(async {
        let net = setup(false, Duration::ZERO).await;
        let server = client(&net.pki, &net.core).await;
        let site = Namespace::new(["rs", "site1"]);
        let _tracks = within(server.subscribe_tracks(site, Parameters::default()))
            .await
            .unwrap();

        // Down: the server speaks to device 1, whose subscription went up.
        let listener = client(&net.pki, &net.local).await;
        let holding = listener.clone();
        let held = spawn_local(async move {
            holding
                .subscribe(device(1), b"in".to_vec(), waiting())
                .await
        });
        until(|| net.core.relay.stats().waiting == 1).await;
        let _down = within(server.publish(
            device(1),
            b"in".to_vec(),
            1,
            Parameters::default(),
            properties(),
        ))
        .await
        .unwrap();
        let _held = within(held).await.unwrap().unwrap();
        let heard_down = listen(&listener);

        // Up, offered: device 2 publishes; the server asked for the
        // site's tracks.
        let speaker = client(&net.pki, &net.local).await;
        let publishing = speaker.publish(
            device(2),
            b"out".to_vec(),
            2,
            Parameters::default(),
            properties(),
        );
        let taking = async {
            let incoming = within(server.accept_request()).await.unwrap();
            let request = within(incoming.request()).await.unwrap().unwrap();
            assert!(matches!(request.message, Message::Publish { .. }));
            request.accept_publish().await.unwrap()
        };
        let (up, _up_taken) = within(async { tokio::join!(publishing, taking) }).await;
        let _up = up.unwrap();

        // Up, asked for: device 3 announces; another server session
        // subscribes to its track at the core relay.
        let announcer = client(&net.pki, &net.local).await;
        let _announced = within(announcer.publish_namespace(device(3), Parameters::default()))
            .await
            .unwrap();
        until(|| net.core.relay.stats().namespaces == 1).await;
        let asker = client(&net.pki, &net.core).await;
        let subscribing = asker.subscribe(device(3), b"status".to_vec(), Parameters::default());
        let answering = async {
            let incoming = within(announcer.accept_request()).await.unwrap();
            let request = within(incoming.request()).await.unwrap().unwrap();
            let accepted = Message::SubscribeOk {
                track_alias: 3,
                parameters: Parameters::default(),
                properties: properties(),
            };
            request.accept(accepted).await.unwrap()
        };
        let (asked, _answered) = within(async { tokio::join!(subscribing, answering) }).await;
        let _asked = asked.unwrap();
        let heard_asked = listen(&asker);
        // The server hears device 2 on its datagrams too.
        let heard_up = listen(&server);

        let stop = Rc::new(Cell::new(false));
        let speaking = [
            speak(&server, 1, stop.clone()),
            speak(&speaker, 2, stop.clone()),
            speak(&announcer, 3, stop.clone()),
        ];
        tokio::time::sleep(Duration::from_millis(300)).await;

        // Link a slows down: 60 ms each way. The relay hops to b.
        net.a.delay.set(Duration::from_millis(60));
        until(|| active(&net.local.relay).as_deref() == Some("b")).await;
        // The old link closes once nothing is left on it, well within the
        // settle time, then comes back as standby.
        let hopped = tokio::time::Instant::now();
        until(|| net.local.relay.stats().hops == 1).await;
        let closed = hopped.elapsed();
        assert!(closed < Duration::from_secs(1), "{closed:?}");
        tokio::time::sleep(Duration::from_millis(500)).await;
        stop.set(true);
        let mut sent = Vec::new();
        for speaking in speaking {
            sent.push(within(speaking).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(300)).await;

        heard_all(&heard_down, sent[0]).expect("down");
        // The server hears device 2 (alias chosen by the core relay) and
        // the asker device 3.
        heard_all(&heard_up, sent[1]).expect("up, offered");
        heard_all(&heard_asked, sent[2]).expect("up, asked for");
        // Everything moved over before the old link closed, and what came
        // both ways while it moved was dropped once.
        assert_eq!(net.local.relay.stats().hops_unsettled, 0);
        assert!(net.local.relay.stats().duplicates_dropped > 0);
        assert!(net.core.relay.stats().duplicates_dropped > 0);
        until(|| both_up(&net.local.relay)).await;
        assert_eq!(active(&net.local.relay).as_deref(), Some("b"));

        // Held down: b degrades, a is fine again, but the relay does not
        // hop back to the link it just left.
        net.a.delay.set(Duration::ZERO);
        net.b.delay.set(Duration::from_millis(60));
        tokio::time::sleep(Duration::from_millis(1000)).await;
        assert_eq!(net.local.relay.stats().hops, 1);
    })
    .await;
}

#[tokio::test]
async fn no_hop_while_the_active_link_does_the_job() {
    run(async {
        // Link a is slower than b, but steady: it does the job.
        let net = setup(false, Duration::from_millis(15)).await;
        let device_session = client(&net.pki, &net.local).await;
        let _announced = within(device_session.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let links = net.local.relay.links();
        assert_eq!(net.local.relay.stats().hops, 0, "{links:?}");
        assert_eq!(active(&net.local.relay).as_deref(), Some("a"));
        let a = &net.local.relay.links()[0];
        let b = &net.local.relay.links()[1];
        assert!(a.rtt > b.rtt * 5, "{a:?} {b:?}");
    })
    .await;
}

#[tokio::test]
async fn a_silent_path_is_left_before_the_link_times_out() {
    run(async {
        let net = setup(false, Duration::ZERO).await;
        let device_session = client(&net.pki, &net.local).await;
        let server = client(&net.pki, &net.core).await;
        let holding = device_session.clone();
        let held = spawn_local(async move {
            holding
                .subscribe(device(1), b"in".to_vec(), waiting())
                .await
        });
        until(|| net.core.relay.stats().waiting == 1).await;

        // Link a goes silent. Its idle timeout is 10 s; the relay leaves it
        // long before.
        let started = tokio::time::Instant::now();
        net.a.cut.set(true);
        until(|| net.local.relay.stats().hops == 1).await;
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        until(|| active(&net.local.relay).as_deref() == Some("b")).await;

        let _publication = within(server.publish(
            device(1),
            b"in".to_vec(),
            9,
            Parameters::default(),
            properties(),
        ))
        .await
        .unwrap();
        let _subscription = within(held).await.unwrap().unwrap();
    })
    .await;
}

/// How old what is heard may be, and when each was heard: voice of one
/// datagram every 5 ms, so large that a silent line is soon full, each with
/// the time it was sent.
struct Ages {
    begun: tokio::time::Instant,
    /// When each was heard, and how old it was then.
    heard: Rc<RefCell<Vec<(Duration, Duration)>>>,
    stop: Rc<Cell<bool>>,
}

/// Voice from `from`, published there as `track_alias`, heard at `to`.
fn aged_voice(from: &Session, track_alias: u64, to: &Session) -> Ages {
    let begun = tokio::time::Instant::now();
    let (heard, stop) = (Rc::new(RefCell::new(Vec::new())), Rc::new(Cell::new(false)));
    let (from, stopped) = (from.clone(), stop.clone());
    spawn_local(async move {
        let mut ticks = tokio::time::interval(Duration::from_millis(5));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let voice = [0; 400];
        while !stopped.get() {
            ticks.tick().await;
            let group = u64::try_from(begun.elapsed().as_micros()).unwrap();
            let mut out = Vec::new();
            ObjectDatagram {
                track_alias,
                group,
                object: 0,
                priority: None,
                properties: None,
                end_of_group: false,
                content: ObjectContent::Payload(&voice),
            }
            .encode(&mut out)
            .unwrap();
            let _ = from.send_datagram(out.into(), None);
        }
    });
    let (to, hearing) = (to.clone(), heard.clone());
    spawn_local(async move {
        while let Ok(datagram) = to.read_datagram().await {
            let sent = ObjectDatagram::decode(&datagram).unwrap().group;
            let now = begun.elapsed();
            let age = now.saturating_sub(Duration::from_micros(sent));
            hearing.borrow_mut().push((now, age));
        }
    });
    Ages { begun, heard, stop }
}

impl Ages {
    /// The oldest heard since `since`, and how long after it the first was.
    fn since(&self, since: tokio::time::Instant) -> (Duration, Option<Duration>) {
        let since = since - self.begun;
        let heard = self.heard.borrow();
        let after = || heard.iter().filter(|(at, _)| *at >= since);
        let oldest = after().map(|(_, age)| *age).max().unwrap_or_default();
        (oldest, after().next().map(|(at, _)| *at - since))
    }
}

/// A call through a local relay: a device there publishes, a server at the
/// core relay subscribes, asking for `parameters`; the track has `more`
/// properties.
async fn voice_up(net: &Setup, parameters: Parameters, more: Vec<KeyValue>) -> (Ages, Session) {
    let device_session = client(&net.pki, &net.local).await;
    let server = client(&net.pki, &net.core).await;
    let listening = server.clone();
    let held = spawn_local(async move {
        listening
            .subscribe(device(1), b"out".to_vec(), parameters)
            .await
    });
    until(|| net.core.relay.stats().waiting == 1).await;
    let published =
        within(device_session.publish(device(1), b"out".to_vec(), 9, Parameters::default(), more))
            .await
            .unwrap();
    let subscribed = within(held).await.unwrap().unwrap();
    let ages = aged_voice(&device_session, 9, &server);
    // Kept for as long as the test runs.
    spawn_local(async move {
        let _kept = (published, subscribed, device_session);
        std::future::pending::<()>().await;
    });
    until(|| ages.heard.borrow().len() > 50).await;
    (ages, server)
}

/// Both links of a local relay cross one line, as at a site. The line
/// breaks for a few seconds, again and again. No link is better than the
/// other, so nothing moves; each time the line is back the voice is, at
/// once, and none of it is old.
#[tokio::test]
async fn a_line_that_breaks_again_and_again_moves_nothing_and_brings_no_old_voice() {
    run(async {
        // A standby is heard from once a second, so its silence shows late.
        let seldom = |pki: &Pki, name: &str, path: &Path| Link {
            config: pki.client(Duration::from_secs(1)),
            ..link(pki, name, path)
        };
        let net = setup_links(false, Duration::ZERO, rules(), seldom).await;
        let (ages, _server) = voice_up(&net, waiting(), properties()).await;
        let handshakes = || {
            let stats = net.core.relay.stats();
            stats.handshakes_hybrid + stats.handshakes_p256
        };
        let connected = handshakes();
        for broken in [3_400, 2_100, 3_400] {
            for path in [&net.a, &net.b] {
                path.cut.set(true);
            }
            tokio::time::sleep(Duration::from_millis(broken)).await;
            for path in [&net.a, &net.b] {
                path.cut.set(false);
            }
            let back = tokio::time::Instant::now();
            tokio::time::sleep(Duration::from_millis(1_500)).await;
            let (oldest, after) = ages.since(back);
            assert!(
                after.is_some_and(|after| after < Duration::from_millis(800)),
                "after {broken} ms the voice was back {after:?} after the line"
            );
            assert!(
                oldest < Duration::from_millis(700),
                "after {broken} ms voice {oldest:?} old was heard"
            );
            let carrying = &net.local.relay.links()[0];
            assert!(
                carrying.rtt < Duration::from_millis(300),
                "the break was taken for the line's round trip: {carrying:?}"
            );
        }
        // The time a hop it decided on would take.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(net.local.relay.stats().hops, 0);
        assert_eq!(active(&net.local.relay).as_deref(), Some("a"));
        assert_eq!(handshakes(), connected, "a link was opened anew");
        ages.stop.set(true);
    })
    .await;
}

/// A subscriber says how old voice may be (OBJECT_DELIVERY_TIMEOUT), and so
/// does a track; the relay sends nothing older, whoever of them asked for
/// less.
#[tokio::test]
async fn voice_older_than_its_subscriber_or_its_track_allows_is_not_sent() {
    run(async {
        let asked = Parameters {
            object_delivery_timeout: Some(100),
            ..waiting()
        };
        let in_track = vec![KeyValue::Int(0x02, 100)];
        for (parameters, properties) in [(asked, properties()), (waiting(), in_track)] {
            let net = setup(false, Duration::ZERO).await;
            // Between the core relay and the server, where nothing hops.
            let line = path(net.core.address);
            let through = Named {
                relay: net.core.relay.clone(),
                address: line.address,
            };
            let net = Setup {
                core: through,
                ..net
            };
            let (ages, _server) = voice_up(&net, parameters, properties).await;
            line.cut.set(true);
            tokio::time::sleep(Duration::from_millis(1_000)).await;
            line.cut.set(false);
            let back = tokio::time::Instant::now();
            tokio::time::sleep(Duration::from_millis(1_500)).await;
            let (oldest, after) = ages.since(back);
            assert!(after.is_some(), "the voice came back");
            assert!(
                oldest < Duration::from_millis(250),
                "voice {oldest:?} old was heard"
            );
            ages.stop.set(true);
        }
    })
    .await;
}

#[tokio::test]
async fn a_dual_homed_relay_moves_to_the_other_core_relay() {
    run(async {
        let net = setup(true, Duration::ZERO).await;
        let other = net.other.as_ref().unwrap();
        let device_session = client(&net.pki, &net.local).await;
        let holding = device_session.clone();
        let held = spawn_local(async move {
            holding
                .subscribe(device(1), b"in".to_vec(), waiting())
                .await
        });
        until(|| net.core.relay.stats().waiting == 1).await;
        // The standby link reports nothing: c2 does not know l.
        until(|| net.core.relay.stats().located == 1).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(other.relay.stats().located, 0);
        assert_eq!(other.relay.stats().waiting, 0);

        assert!(net.local.relay.hop_to("b"));
        until(|| other.relay.stats().waiting == 1).await;
        until(|| other.relay.stats().located == 1).await;
        // c lets go of l once the old link closes.
        until(|| net.core.relay.stats().waiting == 0).await;
        until(|| net.core.relay.stats().located == 0).await;

        let server = client(&net.pki, other).await;
        let _publication = within(server.publish(
            device(1),
            b"in".to_vec(),
            9,
            Parameters::default(),
            properties(),
        ))
        .await
        .unwrap();
        let _subscription = within(held).await.unwrap().unwrap();
    })
    .await;
}

#[tokio::test]
async fn a_hop_to_a_link_that_just_closed_leaves_the_relay_with_a_link() {
    // A closed session stays in its slot until its link loop
    // notices. A hop to it in that moment made the closed session the
    // relay above for good: its loss was handled before the hop began,
    // and no link that came up later was taken.
    run(async {
        let net = setup(true, Duration::ZERO).await;
        assert!(net.local.relay.close_link("b"));
        let hopped = net.local.relay.hop_to("b");
        // The time a hop takes, and the links to come up again.
        tokio::time::sleep(Duration::from_secs(3)).await;
        until(|| active(&net.local.relay).is_some()).await;
        until(|| both_up(&net.local.relay)).await;
        assert!(!hopped, "a hop to a closed link began");
    })
    .await;
}

/// Voice from the server to the listener for as long as `during` runs; how
/// many packets were lost, and how many sent.
async fn lost_while<F: Future>(server: &Session, listener: &Session, during: F) -> (usize, u64) {
    let heard = listen(listener);
    let stop = Rc::new(Cell::new(false));
    let speaking = speak(server, 1, stop.clone());
    tokio::time::sleep(Duration::from_millis(200)).await;
    during.await;
    stop.set(true);
    let sent = within(speaking).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let heard = heard.borrow();
    ((0..sent).filter(|at| !heard.contains_key(at)).count(), sent)
}

/// The link hopped to is lost while the hop still waits: the relay falls
/// back to the link it had, and that one stays. The hop closed it.
#[tokio::test]
async fn a_hop_whose_new_link_is_lost_keeps_the_old_one() {
    run(async {
        let net = setup(false, Duration::ZERO).await;
        let (server, listener, _publication, _subscription) = call(&net, 1).await;
        let relay = net.local.relay.clone();
        let hop = async {
            assert!(relay.hop_to("b"));
            until(|| active(&relay).as_deref() == Some("b")).await;
            assert!(relay.close_link("b"));
            net.b.cut.set(true);
            until(|| active(&relay).as_deref() == Some("a")).await;
            // Past the settle and the drain time.
            let until = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < until {
                assert_eq!(active(&relay).as_deref(), Some("a"));
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        };
        let (lost, sent) = lost_while(&server, &listener, hop).await;
        // What was on its way over the lost link at most.
        assert!(lost <= 40, "lost {lost} of {sent}");
    })
    .await;
}

/// A call, and the relay that all links of the local one go to drains: the
/// hop to a link told to go as well moves nothing, so the call stays where
/// it is until the drain ends. The hop closed that link too.
#[tokio::test]
async fn a_drain_of_the_relay_all_links_go_to_leaves_the_calls() {
    run(async {
        let net = setup(false, Duration::ZERO).await;
        let (server, listener, _publication, _subscription) = call(&net, 1).await;
        let core = net.core.relay.clone();
        let drain = async {
            let plan = Drain {
                elsewhere: b"moqt://127.0.0.1:9".to_vec(),
                per_second: 100,
                within: Duration::from_secs(20),
            };
            let draining = spawn_local(async move { core.drain(plan).await });
            tokio::time::sleep(Duration::from_secs(4)).await;
            draining.abort();
        };
        let (lost, sent) = lost_while(&server, &listener, drain).await;
        assert_eq!(lost, 0, "of {sent}");
    })
    .await;
}

/// A relay that drains tells a relay below that links to it only then as
/// well: it is not to move back to it.
#[tokio::test]
async fn a_link_to_a_relay_that_drains_already_is_not_taken() {
    run(async {
        let net = setup(true, Duration::ZERO).await;
        let other = net.other.as_ref().unwrap().relay.clone();
        // A session of a device that stays keeps the drain going.
        let _device = client(&net.pki, net.other.as_ref().unwrap()).await;
        let plan = Drain {
            elsewhere: b"moqt://127.0.0.1:9".to_vec(),
            per_second: 100,
            within: Duration::from_secs(20),
        };
        let draining = spawn_local(async move { other.drain(plan).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(net.local.relay.close_link("b"));
        until(|| !net.local.relay.links()[1].up).await;
        until(|| both_up(&net.local.relay)).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!net.local.relay.hop_to("b"), "a hop to a relay that drains");
        draining.abort();
    })
    .await;
}

fn mobile() -> HopRules {
    HopRules {
        on_demand: Some(Duration::from_millis(300)),
        ..rules()
    }
}

/// A call over the active link: the server at the core relay speaks to a
/// listener at the local relay. It lasts as long as what is returned.
async fn call(
    net: &Setup,
    number: u32,
) -> (
    Session,
    Session,
    moqt_quic::Publication,
    moqt_quic::Subscription,
) {
    let server = client(&net.pki, &net.core).await;
    let listener = client(&net.pki, &net.local).await;
    let holding = listener.clone();
    let held = spawn_local(async move {
        holding
            .subscribe(device(number), b"in".to_vec(), waiting())
            .await
    });
    let publication = loop {
        let published = within(server.publish(
            device(number),
            b"in".to_vec(),
            1,
            Parameters::default(),
            properties(),
        ))
        .await;
        // Until the subscription has gone up, nobody listens.
        match published {
            Ok(publication) => break publication,
            Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
        }
    };
    let subscription = within(held).await.unwrap().unwrap();
    (server, listener, publication, subscription)
}

#[tokio::test]
async fn a_mobile_relay_keeps_no_standby_while_idle_and_opens_one_for_a_call() {
    run(async {
        let net = setup_with(false, Duration::ZERO, mobile()).await;
        let standby_up = || net.local.relay.links()[1].up;
        // Idle: a device waiting is no call.
        let device_session = client(&net.pki, &net.local).await;
        let holding = device_session.clone();
        let _held = spawn_local(async move {
            holding
                .subscribe(device(9), b"in".to_vec(), waiting())
                .await
        });
        until(|| net.core.relay.stats().waiting == 1).await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(!standby_up());

        // A track with a subscriber is no call yet; voice on it is: the
        // standby opens within a handshake.
        let ongoing = call(&net, 1).await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(!standby_up());
        let started = tokio::time::Instant::now();
        let stop = Rc::new(Cell::new(false));
        let speaking = speak(&ongoing.0, 1, stop.clone());
        until(standby_up).await;
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );

        // The call ends: the standby goes after the linger.
        stop.set(true);
        within(speaking).await.unwrap();
        drop(ongoing);
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(standby_up(), "still within the linger");
        until(|| !standby_up()).await;
        assert_eq!(active(&net.local.relay).as_deref(), Some("a"));
        let _ = (&net.a, &net.b);
    })
    .await;
}

/// A mobile line pays for every packet: the link a mobile relay opens
/// while nothing runs keeps alive seldom; the standby it opens for a call
/// keeps alive often, so a hop never goes to a link gone dark unseen.
#[tokio::test]
async fn a_mobile_relay_keeps_its_idle_link_alive_seldom_and_its_standby_often() {
    run(async {
        let net = setup_links(false, Duration::ZERO, mobile(), quiet_link).await;
        let sent = |at: usize| net.local.relay.links()[at].sent;
        let before = sent(0);
        tokio::time::sleep(Duration::from_secs(1)).await;
        let idle = sent(0) - before;
        assert!(idle <= 2, "{idle} datagrams in an idle second");

        let ongoing = call(&net, 1).await;
        let stop = Rc::new(Cell::new(false));
        let speaking = speak(&ongoing.0, 1, stop.clone());
        until(|| net.local.relay.links()[1].up).await;
        let before = sent(1);
        tokio::time::sleep(Duration::from_secs(1)).await;
        let standby = sent(1) - before;
        assert!(
            standby >= 10,
            "{standby} datagrams in a second on the standby"
        );
        stop.set(true);
        within(speaking).await.unwrap();
        let _ = (&net.a, &net.b);
    })
    .await;
}

#[tokio::test]
async fn a_mobile_relay_opens_its_standby_when_its_link_degrades_and_hops() {
    run(async {
        let net = setup_with(false, Duration::ZERO, mobile()).await;
        let device_session = client(&net.pki, &net.local).await;
        let server = client(&net.pki, &net.core).await;
        let holding = device_session.clone();
        let held = spawn_local(async move {
            holding
                .subscribe(device(1), b"in".to_vec(), waiting())
                .await
        });
        until(|| net.core.relay.stats().waiting == 1).await;
        assert!(!net.local.relay.links()[1].up);

        net.a.delay.set(Duration::from_millis(60));
        until(|| net.local.relay.stats().hops == 1).await;
        assert_eq!(active(&net.local.relay).as_deref(), Some("b"));
        // The link left behind stays down: b does the job, no call runs.
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(!net.local.relay.links()[0].up);

        let _publication = within(server.publish(
            device(1),
            b"in".to_vec(),
            9,
            Parameters::default(),
            properties(),
        ))
        .await
        .unwrap();
        let _subscription = within(held).await.unwrap().unwrap();
    })
    .await;
}

#[tokio::test]
async fn a_mobile_relay_without_standby_connects_again_when_its_link_closes() {
    run(async {
        let net = setup_with(false, Duration::ZERO, mobile()).await;
        let device_session = client(&net.pki, &net.local).await;
        let holding = device_session.clone();
        let held = spawn_local(async move {
            holding
                .subscribe(device(1), b"in".to_vec(), waiting())
                .await
        });
        until(|| net.core.relay.stats().waiting == 1).await;
        net.local.relay.close_upstream();
        until(|| active(&net.local.relay).is_some() && net.core.relay.stats().waiting == 1).await;
        assert!(!held.is_finished());
    })
    .await;
}

/// Measurement, not run by default: `TRACKS` live voice tracks (one
/// datagram every 20 ms each) from the core relay down to a listener at
/// the local relay, and `WAITING` subscriptions waiting above, when the
/// local relay hops from link a to link b (make before break), then when
/// link b is closed and a takes over (failover). Prints how long the hop
/// took until the old link closed, voice lost or doubled, the time until
/// every waiting subscription was back above after the failover, and the
/// cost of reading one link's figures. `cargo test --release -p
/// moqt-relay --test links -- --ignored --nocapture measure`
#[tokio::test]
#[ignore]
async fn measure_hops_and_failover() {
    run(async {
        let number = |name: &str, default: u64| {
            std::env::var(name)
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(default)
        };
        let (tracks, waiting_count) = (number("TRACKS", 500), number("WAITING", 5000));
        // Everything runs on one thread here: under this load the relay's
        // own delays raise the round-trip times it measures, and it would
        // hop by itself. Only the hop asked for is measured.
        let manual = HopRules {
            degraded_for: u32::MAX,
            ..rules()
        };
        let net = setup_with(false, Duration::ZERO, manual).await;
        let server = client(&net.pki, &net.core).await;
        let listener = client(&net.pki, &net.local).await;
        let waiter = client(&net.pki, &net.local).await;

        // Waiting subscriptions, each for its own device.
        for number in 0..waiting_count {
            let session = waiter.clone();
            spawn_local(async move {
                let name = Namespace::new(["rs", "wait", &format!("dev{number}")]);
                session.subscribe(name, b"in".to_vec(), waiting()).await
            });
        }
        until(|| net.core.relay.stats().waiting == waiting_count).await;

        // Live voice tracks down.
        let mut held = Vec::new();
        for number in 0..tracks {
            let session = listener.clone();
            held.push(spawn_local(async move {
                let name = Namespace::new(["rs", "talk", &format!("dev{number}")]);
                session.subscribe(name, b"in".to_vec(), waiting()).await
            }));
        }
        until(|| net.core.relay.stats().waiting == waiting_count + tracks).await;
        let mut publications = Vec::new();
        for number in 0..tracks {
            let name = Namespace::new(["rs", "talk", &format!("dev{number}")]);
            publications.push(
                within(server.publish(name, b"in".to_vec(), number + 1, Parameters::default(), properties()))
                    .await
                    .unwrap(),
            );
        }
        let mut subscriptions = Vec::new();
        for holding in held {
            subscriptions.push(within(holding).await.unwrap().unwrap());
        }
        // Received per track alias at the listener: sequence numbers.
        let heard: Rc<RefCell<std::collections::HashMap<u64, BTreeMap<u64, u32>>>> = Rc::default();
        {
            let (session, heard) = (listener.clone(), heard.clone());
            spawn_local(async move {
                while let Ok(datagram) = session.read_datagram().await {
                    let object = ObjectDatagram::decode(&datagram).unwrap();
                    *heard
                        .borrow_mut()
                        .entry(object.track_alias)
                        .or_default()
                        .entry(object.group)
                        .or_insert(0) += 1;
                }
            });
        }
        let stop = Rc::new(Cell::new(false));
        let sent = Rc::new(Cell::new(0u64));
        {
            let (session, stop, sent) = (server.clone(), stop.clone(), sent.clone());
            spawn_local(async move {
                let mut ticks = tokio::time::interval(Duration::from_millis(20));
                let mut round = 0;
                while !stop.get() {
                    ticks.tick().await;
                    for alias in 1..=tracks {
                        let mut out = Vec::new();
                        ObjectDatagram {
                            track_alias: alias,
                            group: round,
                            object: 0,
                            priority: None,
                            properties: None,
                            end_of_group: false,
                            content: ObjectContent::Payload(&[0; 80]),
                        }
                        .encode(&mut out)
                        .unwrap();
                        let _ = session.send_datagram(out.into(), None);
                    }
                    round += 1;
                    sent.set(round);
                }
            });
        }
        tokio::time::sleep(Duration::from_millis(500)).await;

        let started = std::time::Instant::now();
        assert!(net.local.relay.hop_to("b"));
        within(async {
            while net.local.relay.stats().hops == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let hop = started.elapsed();
        tokio::time::sleep(Duration::from_millis(500)).await;
        stop.set(true);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let rounds = sent.get();
        let (mut lost, mut doubled) = (0u64, 0u64);
        for (_, seen) in heard.borrow().iter() {
            lost += (0..rounds).filter(|round| !seen.contains_key(round)).count() as u64;
            doubled += seen.values().filter(|count| **count > 1).count() as u64;
        }
        let tracks_heard = heard.borrow().len();
        let unsettled = net.local.relay.stats().hops_unsettled;
        println!(
            "RESULT tracks={tracks} waiting={waiting_count} hop_ms={:.1} rounds={rounds} tracks_heard={tracks_heard} lost={lost} doubled={doubled} unsettled={unsettled} dropped_at_switch={}",
            hop.as_secs_f64() * 1e3,
            net.local.relay.stats().duplicates_dropped,
        );

        // Failover: link b closes; a, up as standby again, takes over at
        // once and every waiting subscription goes back above.
        until(|| both_up(&net.local.relay)).await;
        let sessions = net.core.relay.stats().sessions;
        let started = std::time::Instant::now();
        net.local.relay.close_upstream();
        until(|| active(&net.local.relay).as_deref() == Some("a")).await;
        let switched = started.elapsed();
        // The core relay has dropped link b and what waited over it.
        until(|| net.core.relay.stats().sessions < sessions).await;
        within(async {
            while net.core.relay.stats().waiting < waiting_count {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let back = started.elapsed();
        println!(
            "RESULT failover_switch_us={:.0} waiting_back_ms={:.1}",
            switched.as_secs_f64() * 1e6,
            back.as_secs_f64() * 1e3
        );

        // Reading one link's figures.
        let connection = listener.connection().clone();
        let rounds = 100_000u32;
        let started = std::time::Instant::now();
        for _ in 0..rounds {
            std::hint::black_box(moqt_relay::links::Sample::of(&connection));
        }
        println!(
            "RESULT sample_ns={:.0}",
            started.elapsed().as_secs_f64() * 1e9 / f64::from(rounds)
        );
        drop((publications, subscriptions));
    })
    .await;
}

/// Measurement, not run by default: a mobile relay with the default hop
/// rules (a sample every 250 ms) and a linger of 300 ms; `CALLS` calls one
/// after another, each waiting for the standby to close before the next.
/// Prints the time from a call being up to its standby link being up.
/// `cargo test --release -p moqt-relay --test links -- --ignored
/// --nocapture measure_mobile`
#[tokio::test]
#[ignore]
async fn measure_mobile_standby() {
    run(async {
        let calls: u32 = std::env::var("CALLS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(20);
        let rules = HopRules {
            on_demand: Some(Duration::from_millis(300)),
            retry: Duration::from_millis(100),
            ..HopRules::default()
        };
        let net = setup_with(false, Duration::ZERO, rules).await;
        let standby_up = || net.local.relay.links()[1].up;
        let mut taken = Vec::new();
        for number in 0..calls {
            // Calls start at any time, not in step with the samples.
            tokio::time::sleep(moqt_location::jitter(Duration::from_millis(250))).await;
            let ongoing = call(&net, number).await;
            let started = std::time::Instant::now();
            within(async {
                while !standby_up() {
                    tokio::task::yield_now().await;
                }
            })
            .await;
            taken.push(started.elapsed().as_secs_f64() * 1e3);
            drop(ongoing);
            until(|| !standby_up()).await;
        }
        taken.sort_by(f64::total_cmp);
        let at = |fraction: f64| taken[((taken.len() - 1) as f64 * fraction) as usize];
        println!(
            "RESULT calls={calls} standby_ready_p50_ms={:.1} p90_ms={:.1} max_ms={:.1}",
            at(0.5),
            at(0.9),
            at(1.0)
        );
    })
    .await;
}

/// A relay serving at `address` once its port is free, as a core relay
/// that starts again where it was.
async fn relay_at(pki: &Pki, name: &str, address: SocketAddr) -> Named {
    let endpoint = within(async {
        loop {
            match Endpoint::server(pki.server(), address) {
                Ok(endpoint) => break endpoint,
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await;
    let relay = Relay::with_locations(Limits::default(), name);
    let serving = relay.clone();
    spawn_local(async move { serving.serve(endpoint).await });
    Named { relay, address }
}

/// A relay below with one link, whose core relay shuts down and
/// starts again at the same address 8 s later, has it above again soon
/// after it is back, whether the core relay drained first, telling it
/// GOAWAY, or not. The wait between tries must not have grown meanwhile
/// to many seconds, and a try while it is down must not wait for an
/// answer as long as the link's idle timeout, 30 s in the program: once
/// the old socket is gone, a try gets no refusal, only silence.
#[tokio::test]
async fn a_relay_below_links_again_soon_after_its_core_relay_restarts() {
    for drained in [false, true] {
        restart_below(drained).await;
    }
}

async fn restart_below(drained: bool) {
    run(async {
        let pki = Pki::new();
        let core = relay(&pki, "c");
        let local = relay(&pki, "l");
        let direct = Link {
            name: "a".to_string(),
            endpoint: Endpoint::client(loopback()).unwrap(),
            config: pki.client_idle(Duration::from_secs(30), Duration::from_millis(50)),
            quiet: None,
            address: core.address,
            server_name: "localhost".to_string(),
        };
        local.relay.hold_links(vec![direct], rules());
        until(|| local.relay.upstream_connected()).await;

        if drained {
            let plan = Drain {
                elsewhere: b"moqt://elsewhere".to_vec(),
                per_second: 1000,
                within: Duration::from_millis(500),
            };
            within(core.relay.drain(plan)).await;
        }
        core.relay.shutdown();
        until(|| !local.relay.upstream_connected()).await;
        // Down long enough for the relay below to try many times.
        tokio::time::sleep(Duration::from_secs(8)).await;
        let address = core.address;
        let _core = relay_at(&pki, "c", address).await;
        let back = tokio::time::Instant::now();
        until(|| local.relay.upstream_connected()).await;
        let took = back.elapsed();
        eprintln!("linked again {took:?} after the core relay was back (drained first: {drained})");
        // A try lasts at most 2 s and the wait after it at most 2 s.
        assert!(
            took < Duration::from_secs(4),
            "linked again {took:?} after the core relay was back (drained first: {drained})"
        );
    })
    .await;
}

/// A concentrator `k` below core relay `c1` loses its path
/// up; local relay `l` below it has a standby link straight to core relay
/// `c2`. Prints how long the device behind `l` is out of reach of every
/// core relay, though its own link to `l` and `l`'s to `k` are healthy.
/// Run with `--ignored --nocapture`.
#[tokio::test]
#[ignore]
async fn measure_cut_off_below_a_concentrator() {
    run(async {
        let pki = Pki::new();
        let c1 = relay(&pki, "c1");
        let c2 = relay(&pki, "c2");
        let k = relay(&pki, "k");
        let local = relay(&pki, "l");
        let up = path(c1.address);
        // The program's defaults: told after 5 s.
        let rules = HopRules {
            silence: Duration::from_millis(200),
            ..rules()
        };
        k.relay
            .hold_links(vec![link(&pki, "up", &up)], rules.clone());
        until(|| active(&k.relay).as_deref() == Some("up")).await;
        let (to_k, to_c2) = (path(k.address), path(c2.address));
        to_c2.cut.set(true);
        local.relay.hold_links(
            vec![link(&pki, "k", &to_k), link(&pki, "c2", &to_c2)],
            rules,
        );
        until(|| active(&local.relay).as_deref() == Some("k")).await;
        to_c2.cut.set(false);
        until(|| both_up(&local.relay)).await;

        let device_session = client(&pki, &local).await;
        let holding = device_session.clone();
        let _held = spawn_local(async move {
            holding
                .subscribe(device(1), b"in".to_vec(), waiting())
                .await
        });
        until(|| c1.relay.stats().waiting == 1).await;

        // The concentrator's path to its core relay goes dark.
        let cut = tokio::time::Instant::now();
        up.cut.set(true);
        let reached = |relay: &Relay| relay.stats().waiting == 1;
        let mut left_c1 = None;
        let mut at_c2 = None;
        while cut.elapsed() < Duration::from_secs(30) {
            if left_c1.is_none() && !reached(&c1.relay) {
                left_c1 = Some(cut.elapsed());
            }
            if at_c2.is_none() && reached(&c2.relay) {
                at_c2 = Some(cut.elapsed());
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        println!(
            "CUT OFF k's path up cut: c1 let go of the device after {left_c1:?}; \
             l active on {:?}; the device reached at c2 after {at_c2:?} (None: not within 30 s)",
            active(&local.relay),
        );
    })
    .await;
}

/// Rules for the tests of a lost path: told after half a second without a route,
/// connected again after a second steady.
fn reach_rules() -> HopRules {
    HopRules {
        cut_off_after: Duration::from_millis(500),
        steady_for: Duration::from_secs(1),
        silence: Duration::from_millis(200),
        ..rules()
    }
}

/// A device that asks the relay to tell it when it is cut off.
async fn listening_device(pki: &Pki, at: &Named) -> Session {
    let connection = Endpoint::client(loopback())
        .unwrap()
        .connect_with(pki.client(WAIT / 5), at.address, "localhost")
        .unwrap()
        .await
        .unwrap();
    let options = vec![
        implementation_option(),
        KeyValue::Int(moqt::message::REACH_OPTION, 1),
    ];
    within(Session::start(connection, Role::Client, options))
        .await
        .unwrap()
}

/// The REACH messages a device hears, in order.
fn heard_reach(device: &Session) -> Rc<RefCell<Vec<moqt::session::Reach>>> {
    let heard = Rc::new(RefCell::new(Vec::new()));
    let mut reach = device.reach();
    let keeping = heard.clone();
    spawn_local(async move {
        // What came before we listened counts too.
        loop {
            if let Some(news) = *reach.borrow_and_update() {
                keeping.borrow_mut().push(news);
            }
            if reach.changed().await.is_err() {
                break;
            }
        }
    });
    heard
}

#[tokio::test]
async fn a_relay_below_a_cut_off_concentrator_finds_its_way_and_its_devices_hear_nothing() {
    run(async {
        let pki = Pki::new();
        let c1 = relay(&pki, "c1");
        let c2 = relay(&pki, "c2");
        let k = relay(&pki, "k");
        let local = relay(&pki, "l");
        let up = path(c1.address);
        k.relay
            .hold_links(vec![link(&pki, "up", &up)], reach_rules());
        until(|| active(&k.relay).as_deref() == Some("up")).await;
        let (to_k, to_c2) = (path(k.address), path(c2.address));
        to_c2.cut.set(true);
        local.relay.hold_links(
            vec![link(&pki, "k", &to_k), link(&pki, "c2", &to_c2)],
            reach_rules(),
        );
        until(|| active(&local.relay).as_deref() == Some("k")).await;
        to_c2.cut.set(false);
        until(|| both_up(&local.relay)).await;
        let device_session = listening_device(&pki, &local).await;
        let heard = heard_reach(&device_session);
        let holding = device_session.clone();
        let _held = spawn_local(async move {
            holding
                .subscribe(device(1), b"in".to_vec(), waiting())
                .await
        });
        until(|| c1.relay.stats().waiting == 1).await;

        up.cut.set(true);
        // k finds no route and says so; l hops to c2, which reaches the
        // core, and the device is reached there.
        until(|| c2.relay.stats().waiting == 1).await;
        assert_eq!(active(&local.relay).as_deref(), Some("c2"));
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            *heard.borrow(),
            vec![],
            "l found a route: its device hears nothing"
        );
    })
    .await;
}

#[tokio::test]
async fn a_relay_without_a_route_tells_its_devices_and_tells_them_again_when_back() {
    run(async {
        let pki = Pki::new();
        let c1 = relay(&pki, "c1");
        let k = relay(&pki, "k");
        let up = path(c1.address);
        k.relay
            .hold_links(vec![link(&pki, "up", &up)], reach_rules());
        until(|| active(&k.relay).as_deref() == Some("up")).await;
        let device_session = listening_device(&pki, &k).await;
        let heard = heard_reach(&device_session);

        let cut = tokio::time::Instant::now();
        up.cut.set(true);
        until(|| !heard.borrow().is_empty()).await;
        let told = cut.elapsed();
        let first = heard.borrow()[0];
        assert!(!first.core);
        // Counted from the break: at least the time allowed, and the
        // message says how long ago it was.
        assert!(told >= Duration::from_millis(500), "told after {told:?}");
        assert!(first.cut_off_ms >= 500, "{first:?}");
        assert!(device_session.connection().close_reason().is_none());
        // A device that comes while the relay is cut off is told at once.
        let latecomer = listening_device(&pki, &k).await;
        let late = heard_reach(&latecomer);
        until(|| !late.borrow().is_empty()).await;
        assert!(!late.borrow()[0].core);
        assert!(late.borrow()[0].cut_off_ms >= first.cut_off_ms);

        let back = tokio::time::Instant::now();
        up.cut.set(false);
        until(|| heard.borrow().len() == 2).await;
        assert!(heard.borrow()[1].core);
        assert!(
            back.elapsed() >= Duration::from_secs(1),
            "steady for a second first"
        );
        println!(
            "REACH told cut off after {told:?}, connected again after {:?}",
            back.elapsed()
        );
    })
    .await;
}

#[tokio::test]
async fn a_relay_whose_link_up_closes_tells_its_devices_it_is_cut_off() {
    // The relay above stops: the link is closed, not silent, and every
    // try to link again fails. With no link up, a link that is down is no
    // path that works.
    run(async {
        let pki = Pki::new();
        let c1 = relay(&pki, "c1");
        let k = relay(&pki, "k");
        let up = path(c1.address);
        k.relay
            .hold_links(vec![link(&pki, "up", &up)], reach_rules());
        until(|| active(&k.relay).as_deref() == Some("up")).await;
        let device_session = listening_device(&pki, &k).await;
        let heard = heard_reach(&device_session);
        c1.relay.shutdown();
        until(|| !heard.borrow().is_empty()).await;
        assert!(!heard.borrow()[0].core);
    })
    .await;
}

#[tokio::test]
async fn a_path_that_flips_fast_is_not_told_each_time() {
    run(async {
        let pki = Pki::new();
        let c1 = relay(&pki, "c1");
        let k = relay(&pki, "k");
        let up = path(c1.address);
        k.relay
            .hold_links(vec![link(&pki, "up", &up)], reach_rules());
        until(|| active(&k.relay).as_deref() == Some("up")).await;
        let device_session = listening_device(&pki, &k).await;
        let heard = heard_reach(&device_session);

        up.cut.set(true);
        until(|| heard.borrow().len() == 1).await;
        // Back for 400 ms and away for 400 ms, for 4 s: each cut longer
        // than the silence that marks a path dark (200 ms here; a shorter
        // gap is no break to the relay), and never steady for a second.
        for _ in 0..5 {
            up.cut.set(false);
            tokio::time::sleep(Duration::from_millis(400)).await;
            up.cut.set(true);
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
        assert_eq!(heard.borrow().len(), 1, "{:?}", heard.borrow());
        up.cut.set(false);
        until(|| heard.borrow().len() == 2).await;
        assert!(heard.borrow()[1].core);
    })
    .await;
}

/// The core relay's thread also carries voice: a relay below's whole list,
/// in one object here, and its loss change the table by a portion at a time,
/// with everything else on the thread between.
#[tokio::test]
async fn a_long_list_from_below_comes_and_goes_in_portions() {
    run(async {
        const DEVICES: u64 = 20_000;
        let pki = Pki::new();
        let core = relay(&pki, "c");
        let connection = Endpoint::client(loopback())
            .unwrap()
            .connect_with(pki.client(WAIT / 5), core.address, "localhost")
            .unwrap()
            .await
            .unwrap();
        let mut options = vec![implementation_option()];
        options.extend(moqt_location::relay_options(b"l", 1));
        let link = within(Session::start(connection, Role::Client, options))
            .await
            .unwrap();
        let asked = within(link.accept_request()).await.unwrap();
        let request = within(asked.request()).await.unwrap().unwrap();
        let accepted = Message::SubscribeOk {
            track_alias: 1,
            parameters: Parameters::default(),
            properties: Vec::new(),
        };
        let _responder = request.accept(accepted).await.unwrap();

        let located = {
            let relay = core.relay.clone();
            move || relay.stats().located
        };
        // The largest change of the table between two turns of this task.
        let largest = Rc::new(Cell::new(0));
        spawn_local({
            let (located, largest) = (located.clone(), largest.clone());
            async move {
                let mut last = located();
                loop {
                    tokio::task::yield_now().await;
                    let now = located();
                    largest.set(largest.get().max(now.abs_diff(last)));
                    last = now;
                }
            }
        });

        let mut list = vec![moqt_location::Kind::Snapshot as u8];
        for number in 0..DEVICES {
            let device = format!("xx/acme/{number:07}");
            moqt_location::put_change(&mut list, device.as_bytes(), 1, true, None);
        }
        let header = moqt::SubgroupHeader {
            track_alias: 1,
            group: 0,
            subgroup: moqt::SubgroupId::Zero,
            priority: None,
            has_properties: false,
            end_of_group: false,
            first_object: true,
        };
        let mut writer = link.open_subgroup(header).await.unwrap();
        let end = [moqt_location::Kind::SnapshotEnd as u8];
        for (object, payload) in [&list[..], &end].into_iter().enumerate() {
            let object = moqt::SubgroupObject {
                object: object as u64,
                properties: None,
                content: ObjectContent::Payload(payload),
            };
            writer.write(&object).await.unwrap();
        }
        // The relay below has a line of its own.
        until(|| located() == DEVICES + 1).await;
        let came = largest.replace(0);
        link.close(moqt::session_error::NO_ERROR, "over");
        until(|| located() == 0).await;
        let went = largest.get();
        // Two portions, if the two tasks change places in a round, and one
        // more as the link ends and what is left of it goes on in a task of
        // its own. A portion ends with a part of the table, so it may be
        // some lines longer.
        let most = 4 * moqt_location::PORTION as u64;
        assert!(
            came <= most && went <= most,
            "{came} devices came at once, {went} went at once"
        );
    })
    .await
}

/// A relay below passes on a waiting subscription of every device it has.
/// When its link closes they all end, and the core relay's thread, which
/// also carries voice, does everything else between a few of them.
#[tokio::test]
async fn the_many_subscriptions_of_a_relay_below_end_a_few_at_a_time() {
    run(async {
        // Not more: a debug build counts all tracks again at every change.
        const DEVICES: u64 = 1_000;
        let pki = Pki::new();
        let core = relay(&pki, "c");
        let connection = Endpoint::client(loopback())
            .unwrap()
            .connect_with(pki.client(WAIT / 5), core.address, "localhost")
            .unwrap()
            .await
            .unwrap();
        let mut options = vec![implementation_option()];
        options.extend(moqt_location::relay_options(b"l", 1));
        let link = within(Session::start(connection, Role::Client, options))
            .await
            .unwrap();
        let waiting = {
            let relay = core.relay.clone();
            move || relay.stats().waiting
        };
        for number in 0..DEVICES {
            let link = link.clone();
            spawn_local(async move {
                let device = Namespace::new(["xx", "acme", &format!("{number:07}")]);
                let waiting = Parameters {
                    rendezvous_timeout: Some(1 << 40),
                    ..Parameters::default()
                };
                let _ = link.subscribe(device, b"in".to_vec(), waiting).await;
            });
        }
        until(|| waiting() == DEVICES).await;

        // The most that end between two turns of this task.
        let largest = Rc::new(Cell::new(0));
        spawn_local({
            let (waiting, largest) = (waiting.clone(), largest.clone());
            async move {
                let mut last = waiting();
                loop {
                    tokio::task::yield_now().await;
                    let now = waiting();
                    largest.set(largest.get().max(last.saturating_sub(now)));
                    last = now;
                }
            }
        });
        link.close(moqt::session_error::NO_ERROR, "over");
        until(|| waiting() == 0).await;
        let went = largest.get();
        assert!(went <= 250, "{went} subscriptions ended at once");
    })
    .await
}

/// QUIC keeps no order between streams: when the packet with the answer to
/// the core relay's SUBSCRIBE is lost, the list comes before the answer. It
/// is taken all the same.
#[tokio::test]
async fn a_list_from_below_that_overtakes_the_answer_is_taken() {
    run(async {
        let pki = Pki::new();
        let core = relay(&pki, "c");
        let connection = Endpoint::client(loopback())
            .unwrap()
            .connect_with(pki.client(WAIT / 5), core.address, "localhost")
            .unwrap()
            .await
            .unwrap();
        let mut options = vec![implementation_option()];
        options.extend(moqt_location::relay_options(b"l", 1));
        let link = within(Session::start(connection, Role::Client, options))
            .await
            .unwrap();
        let asked = within(link.accept_request()).await.unwrap();
        let request = within(asked.request()).await.unwrap().unwrap();

        let mut list = vec![moqt_location::Kind::Snapshot as u8];
        moqt_location::put_change(&mut list, b"xx/acme/a", 1, true, None);
        let header = moqt::SubgroupHeader {
            track_alias: 1,
            group: 0,
            subgroup: moqt::SubgroupId::Zero,
            priority: None,
            has_properties: false,
            end_of_group: false,
            first_object: true,
        };
        let mut writer = link.open_subgroup(header).await.unwrap();
        let object = moqt::SubgroupObject {
            object: 0,
            properties: None,
            content: ObjectContent::Payload(&list),
        };
        writer.write(&object).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let accepted = Message::SubscribeOk {
            track_alias: 1,
            parameters: Parameters::default(),
            properties: Vec::new(),
        };
        let _responder = request.accept(accepted).await.unwrap();
        // The device, and the relay below itself.
        until(|| core.relay.stats().located == 2).await;

        // With no answer to come, a stream nobody knows is cancelled at once.
        let unknown = moqt::SubgroupHeader {
            track_alias: 9,
            ..header
        };
        let mut writer = link.open_subgroup(unknown).await.unwrap();
        let cancelled = async {
            let mut number = 0;
            loop {
                let object = moqt::SubgroupObject {
                    object: number,
                    ..object
                };
                if let Err(error) = writer.write(&object).await {
                    return error;
                }
                number += 1;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let error = tokio::time::timeout(Duration::from_secs(2), cancelled)
            .await
            .expect("cancelled at once");
        let cancel = u64::from(moqt::reset::CANCELLED);
        assert!(
            matches!(error, moqt_quic::Error::Reset(code) if code == cancel),
            "{error:?}"
        );
    })
    .await
}

/// A relay below hops to a link that came up before the one it leaves. The
/// location server must find it where it is now: the link it took last
/// counts, not the one it opened last.
#[tokio::test]
async fn a_relay_that_hops_to_an_older_link_is_found_there() {
    run(async {
        let pki = Pki::new();
        let server = moqt_location::LocationServer::new();
        let pushed = Endpoint::server(pki.server(), loopback()).unwrap();
        let at = pushed.local_addr().unwrap();
        let serving = server.clone();
        spawn_local(async move { serving.serve(pushed).await });
        let cores = ["c1", "c2", "c3"].map(|name| {
            let core = relay(&pki, name);
            core.relay.push_locations(
                Endpoint::client(loopback()).unwrap(),
                pki.client(WAIT / 5),
                &[at],
                "localhost",
                Default::default(),
            );
            core
        });
        // The links come up one after the other.
        let paths = cores.each_ref().map(|core| path(core.address));
        paths[1].cut.set(true);
        paths[2].cut.set(true);
        let local = relay(&pki, "l");
        let links = ["c1", "c2", "c3"].iter().zip(&paths);
        let links = links.map(|(name, path)| link(&pki, name, path)).collect();
        local.relay.hold_links(links, rules());
        let up = |at: usize| local.relay.links()[at].up;
        for (at, path) in paths.iter().enumerate() {
            path.cut.set(false);
            until(|| up(at)).await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let entry = moqt_location::relay_entry(b"l");
        let found = || server.locate(&entry).map(|found| found.relay.to_string());
        until(|| found().as_deref() == Some("c1")).await;
        for to in ["c3", "c2", "c1"] {
            until(|| local.relay.links().iter().all(|link| link.up)).await;
            until(|| local.relay.hop_to(to)).await;
            until(|| active(&local.relay).as_deref() == Some(to)).await;
            // Once the old link is closed, and what it reported is gone.
            let hops = local.relay.stats().hops;
            until(|| local.relay.stats().hops > hops).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(found().as_deref(), Some(to));
        }
    })
    .await;
}

/// A relay below starts again, its clock behind what it was, before the core
/// relay has noticed that its link before is gone. Once it has, the relay is
/// found over the link that stands.
#[tokio::test]
async fn a_relay_below_back_with_its_clock_behind_is_found_over_its_new_link() {
    run(async {
        let pki = Pki::new();
        let core = relay(&pki, "c");
        let linked = |group: u64| {
            let connecting = Endpoint::client(loopback())
                .unwrap()
                .connect_with(pki.client(WAIT / 5), core.address, "localhost")
                .unwrap();
            async move {
                let mut options = vec![implementation_option()];
                options.extend(moqt_location::relay_options(b"l", group));
                let connection = connecting.await.unwrap();
                let link = within(Session::start(connection, Role::Client, options))
                    .await
                    .unwrap();
                let asked = within(link.accept_request()).await.unwrap();
                let request = within(asked.request()).await.unwrap().unwrap();
                let accepted = Message::SubscribeOk {
                    track_alias: 1,
                    parameters: Parameters::default(),
                    properties: Vec::new(),
                };
                let responder = request.accept(accepted).await.unwrap();
                let header = moqt::SubgroupHeader {
                    track_alias: 1,
                    group,
                    subgroup: moqt::SubgroupId::Zero,
                    priority: None,
                    has_properties: false,
                    end_of_group: false,
                    first_object: true,
                };
                let mut writer = link.open_subgroup(header).await.unwrap();
                let mut list = vec![moqt_location::Kind::Snapshot as u8];
                let device = format!("xx/acme/{group}");
                moqt_location::put_change(&mut list, device.as_bytes(), 1, true, None);
                let object = moqt::SubgroupObject {
                    object: 0,
                    properties: None,
                    content: ObjectContent::Payload(&list),
                };
                writer.write(&object).await.unwrap();
                (link, responder, writer)
            }
        };
        let located = || core.relay.stats().located;
        let before = linked(1_000).await;
        until(|| located() == 2).await;
        let _now = linked(10).await;
        until(|| located() == 3).await;
        before.0.close(0, "gone");
        tokio::time::sleep(Duration::from_millis(500)).await;
        // The device it reported over the new link, and the relay itself.
        assert_eq!(located(), 2);
    })
    .await;
}

/// A relay below offers a track over a third link while the core relay
/// still takes what the move from the first to the second one left, and the
/// second one ends meanwhile. It is taken, as nobody else has the track: the
/// relay below would not offer it again.
#[tokio::test]
async fn an_offer_whose_track_lost_its_source_meanwhile_is_taken() {
    run(async {
        let pki = Pki::new();
        let core = relay(&pki, "c");
        let link = |count: u64| {
            let connecting = Endpoint::client(loopback())
                .unwrap()
                .connect_with(pki.client(WAIT / 5), core.address, "localhost")
                .unwrap();
            async move {
                let mut options = vec![implementation_option()];
                options.extend(moqt_location::relay_options(b"l", count));
                let connection = connecting.await.unwrap();
                within(Session::start(connection, Role::Client, options))
                    .await
                    .unwrap()
            }
        };
        let publish = |link: &Session, alias: u64| {
            let link = link.clone();
            async move {
                let name = (device(1), b"talk".to_vec());
                let none = Parameters::default();
                within(link.publish(name.0, name.1, alias, none, properties())).await
            }
        };
        let (first, second, third) = (link(1).await, link(2).await, link(3).await);
        let listener = client(&pki, &core).await;
        let asking = listener.clone();
        spawn_local(async move {
            let _held = asking
                .subscribe(device(1), b"talk".to_vec(), waiting())
                .await;
            std::future::pending::<()>().await
        });
        until(|| core.relay.stats().waiting == 1).await;
        let _first = publish(&first, 1).await.unwrap();
        let _second = publish(&second, 2).await.unwrap();
        // Voice over the second link: the track is there now, and what the
        // first one still brings is taken for the drain time.
        let heard = listen(&listener);
        let stop = Rc::new(Cell::new(false));
        let speaking = speak(&second, 2, stop.clone());
        until(|| !heard.borrow().is_empty()).await;
        let offered = spawn_local(publish(&third, 3));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!offered.is_finished(), "it waits its turn");
        stop.set(true);
        speaking.await.unwrap();
        second.close(0, "gone");
        let _third = within(offered).await.unwrap().unwrap();
        let before = heard.borrow().len();
        let speaking = speak(&third, 3, Rc::new(Cell::new(false)));
        until(|| heard.borrow().len() > before).await;
        speaking.abort();
    })
    .await;
}

/// A relay below hops to its second link, which breaks while the core relay
/// still takes what the first one brings, and goes on to the third. The core
/// relay hears of the break only after the offer over the third. The call
/// goes on there: the offer used to be refused, and the relay below makes it
/// once.
#[tokio::test]
async fn a_hop_that_goes_on_to_a_third_link_keeps_its_calls() {
    run(async {
        let pki = Pki::new();
        let core = relay(&pki, "c");
        // Longer than the core relay takes to notice the break.
        let slow = HopRules {
            drain: Duration::from_secs(1),
            cut_off_after: WAIT,
            ..rules()
        };
        core.relay.hold_links(Vec::new(), slow);
        let local = relay(&pki, "l");
        let (one, two, three) = (path(core.address), path(core.address), path(core.address));
        // The slowest, so not the one gone back to.
        one.delay.set(Duration::from_millis(20));
        two.cut.set(true);
        three.cut.set(true);
        let brief = pki.client_idle(Duration::from_millis(400), Duration::from_millis(50));
        let second = Link {
            config: brief,
            ..link(&pki, "two", &two)
        };
        let links = vec![link(&pki, "one", &one), second, link(&pki, "three", &three)];
        local.relay.hold_links(links, rules());
        until(|| active(&local.relay).as_deref() == Some("one")).await;
        two.cut.set(false);
        three.cut.set(false);
        until(|| both_up(&local.relay)).await;

        let listener = client(&pki, &core).await;
        let asking = listener.clone();
        spawn_local(async move {
            let _held = asking
                .subscribe(device(1), b"talk".to_vec(), waiting())
                .await;
            std::future::pending::<()>().await
        });
        until(|| core.relay.stats().waiting == 1).await;
        let speaker = client(&pki, &local).await;
        let none = Parameters::default();
        let publishing = speaker.publish(device(1), b"talk".to_vec(), 5, none, properties());
        let mut publication = within(publishing).await.unwrap();
        let heard = listen(&listener);
        let speaking = speak(&speaker, 5, Rc::new(Cell::new(false)));
        until(|| !heard.borrow().is_empty()).await;

        assert!(local.relay.hop_to("two"));
        until(|| active(&local.relay).as_deref() == Some("two")).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        two.cut.set(true);
        assert!(local.relay.close_link("two"));
        until(|| active(&local.relay).as_deref() == Some("three")).await;

        // Past the core relay's drain time, and well after it.
        let ended = tokio::time::timeout(Duration::from_secs(3), publication.ended()).await;
        assert!(ended.is_err(), "the relay below let the call go");
        let before = heard.borrow().len();
        until(|| heard.borrow().len() > before + 10).await;
        speaking.abort();
    })
    .await;
}
