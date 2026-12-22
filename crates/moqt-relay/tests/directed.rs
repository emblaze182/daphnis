//! Relays that ask the directors, over real QUIC on loopback: a relay
//! below for its links upward, a draining core relay for where to send its
//! devices. Directors and core relays in this process, the core relays
//! reporting to the directors, a path that slows one down.

use device_auth::pki::Issuer;
use device_auth::ServerRole;
use moqt::session::Role;
use moqt::KeyValue;
use moqt_quic::{
    client_config_from, device_client_config, device_server_config, implementation_option,
    transport, Credentials, Session,
};
use moqt_relay::links::{HopRules, Link};
use moqt_relay::{Directed, Drain, Limits, Relay, Reporting, TimesReporting};
use quinn::rustls::RootCertStore;
use quinn::Endpoint;
use std::cell::{Cell, RefCell};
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
            tokio::time::sleep(Duration::from_millis(5)).await;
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

/// The working issuer of every server here, and the factory CA the
/// directors know.
struct World {
    issuer: Issuer,
    factory: Issuer,
}

impl World {
    fn new() -> World {
        World {
            issuer: Issuer::new("test issuer").unwrap(),
            factory: Issuer::new("test factory").unwrap(),
        }
    }

    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.issuer.certificate()).unwrap();
        roots
    }

    /// A server's credentials, its certificate naming it as a host too.
    fn credentials(&self, role: ServerRole, name: &str) -> Credentials {
        let full = device_auth::server_name(role, name);
        let leaf = self.issuer.server_role(role, name, &full).unwrap();
        Credentials::new(leaf.certificate.clone(), leaf.private_key()).unwrap()
    }
}

struct Director {
    director: Rc<director::Director>,
    endpoint: Endpoint,
    at: SocketAddr,
    name: String,
    credentials: Credentials,
}

fn director(world: &World, name: &str) -> Director {
    let credentials = world.credentials(ServerRole::Director, name);
    let config = director::server_config(
        &credentials,
        world.issuer.certificate(),
        world.factory.certificate(),
        moqt_quic::KeyExchange::HybridOrP256,
    )
    .unwrap();
    let endpoint = Endpoint::server(config, loopback()).unwrap();
    let at = endpoint.local_addr().unwrap();
    let director = director::Director::new(
        director::Plan::read("regions here\n").unwrap(),
        &world.factory.certificate(),
        moqt_quic::Clock::Unsynchronised,
        director::Limits {
            per_address: 100_000,
            silent_after: Duration::from_secs(1),
            // Every relay here shares the test's one thread, whose CPU
            // each reports as its own: none is left out for it.
            out_above: u32::MAX,
            ..director::Limits::default()
        },
    )
    .unwrap();
    let name = device_auth::server_name(ServerRole::Director, name);
    director.set_own(name.clone(), vec![at]);
    spawn_local(director.clone().serve(endpoint.clone()));
    Director {
        director,
        endpoint,
        at,
        name,
        credentials,
    }
}

/// A core relay, reached at `announced`: where it listens, or the front
/// of a path to it that delays each way.
struct Core {
    relay: Relay,
    announced: SocketAddr,
    name: String,
    credentials: Credentials,
}

fn core(world: &World, name: &str, delay: Option<Duration>) -> Core {
    core_over(world, name, delay, &Rc::new(Cell::new(false)))
}

/// `core`, reached over a path that carries nothing while `cut`.
fn core_over(world: &World, name: &str, delay: Option<Duration>, cut: &Rc<Cell<bool>>) -> Core {
    let full = device_auth::server_name(ServerRole::CoreRelay, name);
    let leaf = world
        .issuer
        .server_role(ServerRole::CoreRelay, name, &full)
        .unwrap();
    let config = device_server_config(
        vec![leaf.certificate.clone()],
        leaf.private_key(),
        transport(64, 64, WAIT, None).unwrap(),
        world.issuer.certificate(),
    )
    .unwrap();
    let endpoint = Endpoint::server(config, loopback()).unwrap();
    let at = endpoint.local_addr().unwrap();
    let relay = Relay::with_device_certificates(Limits::default(), name);
    let serving = relay.clone();
    spawn_local(async move { serving.serve(endpoint).await });
    let announced = match delay {
        Some(delay) => path(at, delay, cut.clone()),
        None => at,
    };
    Core {
        relay,
        announced,
        name: full,
        credentials: Credentials::new(leaf.certificate.clone(), leaf.private_key()).unwrap(),
    }
}

impl Core {
    fn report_to(&self, world: &World, directors: &[&Director]) {
        let config = client_config_from(
            world.roots(),
            transport(4, 4, WAIT, Some(Duration::from_secs(1))).unwrap(),
            &self.credentials,
        )
        .unwrap();
        let directors: Vec<(String, SocketAddr)> = directors
            .iter()
            .map(|director| (director.name.clone(), director.at))
            .collect();
        self.relay.push_state(
            Endpoint::client(loopback()).unwrap(),
            config,
            &directors,
            None,
            &Reporting {
                region: "here".into(),
                addresses: vec![self.announced],
                every: Duration::from_millis(100),
                forget_after: Duration::from_secs(60),
                times: TimesReporting::default(),
            },
        );
    }
}

/// UDP passed through to `to`, each way delayed by `delay`, or dropped
/// while `cut`. Gives where to send.
fn path(to: SocketAddr, delay: Duration, cut: Rc<Cell<bool>>) -> SocketAddr {
    let bind = || {
        let socket = std::net::UdpSocket::bind(loopback()).unwrap();
        socket.set_nonblocking(true).unwrap();
        Rc::new(UdpSocket::from_std(socket).unwrap())
    };
    let (front, back) = (bind(), bind());
    let address = front.local_addr().unwrap();
    let client: Rc<Cell<Option<SocketAddr>>> = Rc::new(Cell::new(None));
    let pass = move |socket: Rc<UdpSocket>, to: SocketAddr, bytes: Vec<u8>| {
        if cut.get() {
            return;
        }
        spawn_local(async move {
            tokio::time::sleep(delay).await;
            let _ = socket.send_to(&bytes, to).await;
        });
    };
    {
        let (front, back, client) = (front.clone(), back.clone(), client.clone());
        let pass = pass.clone();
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
    address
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

/// `rules` for a relay that leaves a link for its silence only, not for a
/// round trip a busy machine makes longer.
fn by_silence() -> HopRules {
    HopRules {
        rtt_margin: Duration::from_secs(5),
        ..rules()
    }
}

/// How a relay below named `name` links up: showing its certificate,
/// trusting the issuer.
fn linking(world: &World, credentials: &Credentials) -> quinn::ClientConfig {
    client_config_from(
        world.roots(),
        transport(1024, 1024, WAIT, Some(Duration::from_millis(50))).unwrap(),
        credentials,
    )
    .unwrap()
}

/// A relay below, `l1`, asking `directors` every `every`, with
/// `fallback` for when none answers.
fn below(world: &World, directors: &[&Director], every: Duration, fallback: Vec<Link>) -> Relay {
    below_by(world, directors, every, fallback, rules())
}

/// `below`, hopping by `rules`; a director's relay is nearer by their margin.
fn below_by(
    world: &World,
    directors: &[&Director],
    every: Duration,
    fallback: Vec<Link>,
    rules: HopRules,
) -> Relay {
    let credentials = world.credentials(ServerRole::Relay, "l1");
    let relay = Relay::with_device_certificates(Limits::default(), "l1");
    relay.set_credentials(credentials.clone());
    relay.take_links_from_directors(
        Directed {
            directors: directors
                .iter()
                .map(|director| (director.name.clone(), director.at))
                .collect(),
            lookup: None,
            asking: director::ask::client_config(world.roots(), &credentials, false).unwrap(),
            asking_any: director::ask::client_config(world.roots(), &credentials, true).unwrap(),
            linking: linking(world, &credentials),
            linking_quiet: None,
            local: None,
            every,
            better_by: rules.rtt_margin,
            fallback,
        },
        rules,
    );
    relay
}

/// Which link carries everything now.
fn active(relay: &Relay) -> Option<String> {
    relay
        .links()
        .into_iter()
        .find(|link| link.active)
        .map(|link| link.name)
}

/// The links up, by name.
fn up(relay: &Relay) -> Vec<String> {
    let mut up: Vec<String> = relay
        .links()
        .into_iter()
        .filter(|link| link.up)
        .map(|link| link.name)
        .collect();
    up.sort();
    up
}

#[tokio::test]
async fn a_relay_below_links_to_the_relays_a_director_names() {
    // Two core relays report to d1. The relay below asks d1 and races
    // what it names: one link carries everything, the other stands by.
    run(async {
        let world = World::new();
        let d1 = director(&world, "d1");
        let c1 = core(&world, "c1", None);
        let c2 = core(&world, "c2", None);
        c1.report_to(&world, &[&d1]);
        c2.report_to(&world, &[&d1]);
        until(|| d1.director.known_relays().len() == 2).await;
        let l1 = below(&world, &[&d1], Duration::from_secs(300), Vec::new());
        until(|| up(&l1).len() == 2 && active(&l1).is_some()).await;
        assert_eq!(up(&l1), [c1.name.clone(), c2.name.clone()]);
        assert_eq!(l1.links().len(), 2);
    })
    .await;
}

#[tokio::test]
async fn a_relay_below_moves_to_a_relay_shorter_by_the_margin() {
    // c1 is 80 ms away, and the only relay d1 knows: the relay below links
    // there. c2, 0 ms away, reports later; at the next ask the race
    // measures it, and the relay below moves there make before break.
    // c1 stands by now.
    run(async {
        let world = World::new();
        let d1 = director(&world, "d1");
        let c1 = core(&world, "c1", Some(Duration::from_millis(40)));
        c1.report_to(&world, &[&d1]);
        until(|| d1.director.known_relays().len() == 1).await;
        let l1 = below(&world, &[&d1], Duration::from_millis(500), Vec::new());
        until(|| active(&l1) == Some(c1.name.clone())).await;
        let c2 = core(&world, "c2", None);
        c2.report_to(&world, &[&d1]);
        until(|| active(&l1) == Some(c2.name.clone())).await;
        until(|| up(&l1) == [c1.name.clone(), c2.name.clone()]).await;
    })
    .await;
}

/// The line of a site breaks for some seconds, and with it every way up.
/// Once it is back, so are the links the relay holds; a third relay, which
/// the director names too and which is tried meanwhile, is up in the same
/// moment, sooner perhaps than they are heard again. Nothing moves there.
#[tokio::test]
async fn a_relay_below_whose_line_breaks_keeps_its_links() {
    run(async {
        let world = World::new();
        let d1 = director(&world, "d1");
        let line = Rc::new(Cell::new(false));
        let near = Some(Duration::from_millis(5));
        let cores = ["c1", "c2", "c3"].map(|name| core_over(&world, name, near, &line));
        for (n, core) in (1..).zip(&cores[..2]) {
            core.report_to(&world, &[&d1]);
            until(|| d1.director.known_relays().len() == n).await;
        }
        let l1 = below(&world, &[&d1], Duration::from_secs(300), Vec::new());
        until(|| up(&l1).len() == 2 && active(&l1).is_some()).await;
        let (active_before, up_before) = (active(&l1), up(&l1));
        cores[2].report_to(&world, &[&d1]);
        until(|| d1.director.known_relays().len() == 3).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        for broken in [2_500, 3_400] {
            line.set(true);
            tokio::time::sleep(Duration::from_millis(broken)).await;
            line.set(false);
            tokio::time::sleep(Duration::from_millis(2_500)).await;
            assert_eq!(active(&l1), active_before, "after {broken} ms");
            assert_eq!(l1.stats().hops, 0, "after {broken} ms");
        }
        assert_eq!(up(&l1), up_before);
    })
    .await;
}

/// The active link falls silent, and while the relay hops to its standby
/// a director's answer names a third relay, nearer than the standby. That
/// waits for the next ask: one hop is over before another.
#[tokio::test]
async fn an_answer_that_comes_while_a_silent_link_is_left_starts_no_second_hop() {
    run(async {
        let world = World::new();
        let d1 = director(&world, "d1");
        let (line, whole) = (Rc::new(Cell::new(false)), Rc::new(Cell::new(false)));
        let ms = |ms| Some(Duration::from_millis(ms));
        let c1 = core_over(&world, "c1", ms(5), &line);
        let c2 = core_over(&world, "c2", ms(60), &whole);
        let c3 = core_over(&world, "c3", ms(20), &whole);
        for (n, core) in [(1, &c1), (2, &c2)] {
            core.report_to(&world, &[&d1]);
            until(|| d1.director.known_relays().len() == n).await;
        }
        let begun = tokio::time::Instant::now();
        // Silent after 1 s, left after 12 samples of it, and then for as
        // long as the drain.
        let slowly = HopRules {
            degraded_for: 12,
            drain: Duration::from_millis(1_500),
            ..rules()
        };
        let every = Duration::from_secs(4);
        let l1 = below_by(&world, &[&d1], every, Vec::new(), slowly);
        until(|| up(&l1).len() == 2 && active(&l1).as_ref() == Some(&c1.name)).await;
        c3.report_to(&world, &[&d1]);
        tokio::time::sleep_until(begun + Duration::from_millis(2_800)).await;
        line.set(true);
        let to_standby = Cell::new(false);
        until(|| {
            let now = active(&l1);
            to_standby.set(to_standby.get() || now.as_ref() == Some(&c2.name));
            let to_third = now.as_ref() == Some(&c3.name);
            let one_over = !to_standby.get() || l1.stats().hops > 0;
            assert!(!to_third || one_over, "two hops at once");
            to_third
        })
        .await;
    })
    .await;
}

/// The director is asked all the time, also while the line is broken and
/// while a link left a moment ago is not to carry again: it goes on standing
/// by, as it is the only other one.
#[tokio::test]
async fn a_relay_below_keeps_its_standby_through_silence_and_after_a_move() {
    run(async {
        let world = World::new();
        let d1 = director(&world, "d1");
        let lines = [(); 2].map(|()| Rc::new(Cell::new(false)));
        let near = Some(Duration::from_millis(5));
        let c1 = core_over(&world, "c1", near, &lines[0]);
        let c2 = core_over(&world, "c2", near, &lines[1]);
        for (n, core) in [(1, &c1), (2, &c2)] {
            core.report_to(&world, &[&d1]);
            until(|| d1.director.known_relays().len() == n).await;
        }
        let every = Duration::from_millis(300);
        let l1 = below_by(&world, &[&d1], every, Vec::new(), by_silence());
        until(|| up(&l1).len() == 2 && active(&l1).is_some()).await;
        let holds_both_for = |ms: u32| {
            let l1 = l1.clone();
            async move {
                for at in 0..ms / 20 {
                    assert_eq!(up(&l1).len(), 2, "{} ms", at * 20);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        };
        lines.iter().for_each(|line| line.set(true));
        holds_both_for(2_500).await;
        lines.iter().for_each(|line| line.set(false));
        holds_both_for(2_500).await;
        // Now the active one alone, until the other carries.
        let before = active(&l1);
        let broken = usize::from(before.as_ref() == Some(&c2.name));
        lines[broken].set(true);
        until(|| active(&l1) != before && l1.stats().hops == 1).await;
        lines[broken].set(false);
        until(|| up(&l1).len() == 2).await;
        holds_both_for(2_000).await;
        assert_eq!(l1.stats().hops, 1);
    })
    .await;
}

/// One line carries both links. It breaks, and is back for the standby a
/// little before it is for the active link, while a director answers. The
/// relay stays where it is: only a link that goes on being heard takes over
/// from a silent one.
#[tokio::test]
async fn a_standby_that_is_back_first_does_not_take_over() {
    run(async {
        let world = World::new();
        let d1 = director(&world, "d1");
        let lines = [(); 2].map(|()| Rc::new(Cell::new(false)));
        let near = Some(Duration::from_millis(5));
        let c1 = core_over(&world, "c1", near, &lines[0]);
        let c2 = core_over(&world, "c2", near, &lines[1]);
        for (n, core) in [(1, &c1), (2, &c2)] {
            core.report_to(&world, &[&d1]);
            until(|| d1.director.known_relays().len() == n).await;
        }
        let every = Duration::from_millis(200);
        let l1 = below_by(&world, &[&d1], every, Vec::new(), by_silence());
        until(|| up(&l1).len() == 2 && active(&l1).is_some()).await;
        let before = active(&l1);
        let carries = usize::from(before.as_ref() == Some(&c2.name));
        lines.iter().for_each(|line| line.set(true));
        tokio::time::sleep(Duration::from_millis(2_000)).await;
        lines[1 - carries].set(false);
        tokio::time::sleep(Duration::from_millis(600)).await;
        lines[carries].set(false);
        tokio::time::sleep(Duration::from_millis(1_000)).await;
        assert_eq!(active(&l1), before);
        assert_eq!(l1.stats().hops, 0);
    })
    .await;
}

#[tokio::test]
async fn a_relay_below_that_loses_its_way_up_asks_again_at_once() {
    // Asking every 300 s, linked to c1 alone. c1 stops; c2 reports now.
    // The relay below asks at once and links to c2.
    run(async {
        let world = World::new();
        let d1 = director(&world, "d1");
        let c1 = core(&world, "c1", None);
        c1.report_to(&world, &[&d1]);
        until(|| d1.director.known_relays().len() == 1).await;
        let l1 = below(&world, &[&d1], Duration::from_secs(300), Vec::new());
        until(|| active(&l1) == Some(c1.name.clone())).await;
        let c2 = core(&world, "c2", None);
        c2.report_to(&world, &[&d1]);
        c1.relay.shutdown();
        until(|| active(&l1) == Some(c2.name.clone())).await;
    })
    .await;
}

/// The only link falls silent, and while a new one, up already, gives it
/// the time to be heard again, it closes. There is no link to wait for then:
/// the new one carries at once, not after the rest of that time.
#[tokio::test]
async fn a_silent_link_that_closes_is_waited_for_no_longer() {
    run(async {
        let world = World::new();
        let d1 = director(&world, "d1");
        let line = Rc::new(Cell::new(false));
        let near = Some(Duration::from_millis(5));
        let c1 = core_over(&world, "c1", near, &line);
        c1.report_to(&world, &[&d1]);
        until(|| d1.director.known_relays().len() == 1).await;
        let slowly = HopRules {
            silence: Duration::from_secs(3),
            ..by_silence()
        };
        let every = Duration::from_millis(100);
        let l1 = below_by(&world, &[&d1], every, Vec::new(), slowly);
        until(|| active(&l1) == Some(c1.name.clone())).await;
        line.set(true);
        tokio::time::sleep(Duration::from_millis(3_500)).await;

        // Named only now that the link is silent, so the new one waits.
        let c2 = core(&world, "c2", None);
        c2.report_to(&world, &[&d1]);
        until(|| c2.relay.stats().sessions == 1).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(active(&l1), Some(c1.name.clone()));
        assert!(l1.close_link(&c1.name));
        let closed = tokio::time::Instant::now();
        until(|| active(&l1) == Some(c2.name.clone())).await;
        let waited = closed.elapsed();
        assert!(waited < Duration::from_secs(1), "{waited:?}");
    })
    .await;
}

#[tokio::test]
async fn with_no_answer_a_relay_below_holds_its_fixed_link_until_a_director_answers() {
    // d1 knows no relay yet and answers no one: the relay below holds its
    // fixed link to c0. Once c1 reports to d1, the relay below moves to c1
    // and lets c0 go.
    run(async {
        let world = World::new();
        let d1 = director(&world, "d1");
        let c0 = core(&world, "c0", None);
        let credentials = world.credentials(ServerRole::Relay, "l1");
        let fixed = Link {
            name: "c0".to_string(),
            endpoint: Endpoint::client(loopback()).unwrap(),
            config: linking(&world, &credentials),
            quiet: None,
            address: c0.announced,
            server_name: c0.name.clone(),
        };
        let l1 = below(&world, &[&d1], Duration::from_millis(500), vec![fixed]);
        until(|| active(&l1).as_deref() == Some("c0")).await;
        let c1 = core(&world, "c1", None);
        c1.report_to(&world, &[&d1]);
        until(|| active(&l1) == Some(c1.name.clone())).await;
        until(|| l1.links().iter().all(|link| link.name != "c0")).await;
    })
    .await;
}

#[tokio::test]
async fn a_relay_below_asks_the_directors_an_answer_named() {
    // The relay below is given d1 alone; d2 joined d1, so d1's answer
    // names d2. d1 goes away and c1 stops: the relay below asks d2, and
    // links to c2, which reports there.
    run(async {
        let world = World::new();
        let d1 = director(&world, "d1");
        let d2 = director(&world, "d2");
        let joining = moqt_quic::client_config_for_any(
            world.roots(),
            transport(4, 4, WAIT, Some(Duration::from_secs(1))).unwrap(),
            &d2.credentials,
            ServerRole::Director,
        )
        .unwrap();
        spawn_local(
            d2.director
                .clone()
                .join(d2.endpoint.clone(), joining, d1.at),
        );
        until(|| d1.director.directors().len() == 2).await;
        let c1 = core(&world, "c1", None);
        c1.report_to(&world, &[&d1]);
        until(|| d1.director.known_relays().len() == 1).await;
        let l1 = below(&world, &[&d1], Duration::from_secs(300), Vec::new());
        until(|| active(&l1) == Some(c1.name.clone())).await;
        d1.endpoint.close(0u32.into(), b"gone");
        let c2 = core(&world, "c2", None);
        c2.report_to(&world, &[&d2]);
        until(|| {
            d2.director
                .known_relays()
                .iter()
                .any(|relay| relay.place.name == c2.name)
        })
        .await;
        c1.relay.shutdown();
        until(|| active(&l1) == Some(c2.name.clone())).await;
    })
    .await;
}

/// Device `name` at `core`, with a certificate of its own.
async fn device(world: &World, core: &Core, name: &str) -> Session {
    let leaf = world.issuer.client(name).unwrap();
    let config = device_client_config(
        world.roots(),
        transport(8, 8, WAIT, None).unwrap(),
        Some((leaf.certificate.clone(), leaf.private_key())),
        moqt_quic::KeyExchange::P256,
    )
    .unwrap();
    let connection = within(
        Endpoint::client(loopback())
            .unwrap()
            .connect_with(config, core.announced, &core.name)
            .unwrap(),
    )
    .await
    .unwrap();
    let options = vec![
        KeyValue::Int(
            moqt_location::CONNECT_COUNT_OPTION,
            moqt_location::next_connect_count(0),
        ),
        implementation_option(),
    ];
    within(Session::start(connection, Role::Client, options))
        .await
        .unwrap()
}

/// Each GOAWAY's URI as the session hears it, and the session closed
/// then, as a device that goes.
fn told(sessions: &[Session]) -> Rc<RefCell<Vec<String>>> {
    let told: Rc<RefCell<Vec<String>>> = Rc::default();
    for session in sessions {
        let (session, told) = (session.clone(), told.clone());
        spawn_local(async move {
            if let Ok(goaway) = session.goaway_received().await {
                told.borrow_mut()
                    .push(String::from_utf8(goaway.uri).unwrap());
                session.close(0, "going");
            }
        });
    }
    told
}

/// A core relay that asks the directors it reports to when it drains.
fn asking(world: &World, core: &Core) {
    core.relay.ask_directors_when_draining(
        director::ask::client_config(world.roots(), &core.credentials, false).unwrap(),
    );
}

/// A drain: `elsewhere` as `--drain-to` gives it.
fn plan(elsewhere: &str) -> Drain {
    Drain {
        elsewhere: elsewhere.as_bytes().to_vec(),
        per_second: 1_000,
        within: WAIT,
    }
}

#[tokio::test]
async fn a_draining_core_relay_sends_its_devices_to_the_relays_a_director_names_in_turn() {
    // c1, c2 and c3 report to d1. c1 drains: it asks d1, and its GOAWAYs
    // name c2 and c3 in turn, in the form devices read, not the
    // `--drain-to` given at its start; a device that comes later too.
    run(async {
        let world = World::new();
        let d1 = director(&world, "d1");
        let (c1, c2, c3) = (
            core(&world, "c1", None),
            core(&world, "c2", None),
            core(&world, "c3", None),
        );
        for core in [&c1, &c2, &c3] {
            core.report_to(&world, &[&d1]);
        }
        asking(&world, &c1);
        until(|| d1.director.known_relays().len() == 3).await;
        let mut devices = Vec::new();
        for number in 0..4 {
            devices.push(device(&world, &c1, &format!("xx/acme/site1/d{number}")).await);
        }
        until(|| c1.relay.stats().devices == 4).await;
        let told = told(&devices);
        let stale = "moqt://192.0.2.9:17443?n=c9.core-relay.relay-net";
        let drained = within(c1.relay.drain(plan(stale))).await;
        assert_eq!((drained.devices, drained.left), (4, 0));
        assert!(drained.named);
        let uri = |core: &Core| format!("moqt://{}?n={}", core.announced, core.name);
        let mut to = drained.to.clone();
        to.sort();
        let mut expected = [uri(&c2).into_bytes(), uri(&c3).into_bytes()];
        expected.sort();
        assert_eq!(to, expected);
        until(|| told.borrow().len() == 4).await;
        let count = |core: &Core| {
            told.borrow()
                .iter()
                .filter(|told| **told == uri(core))
                .count()
        };
        assert_eq!((count(&c2), count(&c3)), (2, 2), "{:?}", told.borrow());
        let late = device(&world, &c1, "xx/acme/site1/d9").await;
        let goaway = within(late.goaway_received()).await.unwrap();
        let goaway = String::from_utf8(goaway.uri).unwrap();
        assert!(goaway == uri(&c2) || goaway == uri(&c3), "{goaway}");
    })
    .await;
}

#[tokio::test]
async fn a_draining_relay_no_director_answers_sends_its_devices_to_drain_to() {
    // d1 knows no relay but c1, so it has nowhere to send c1's devices: c1
    // sends them to its `--drain-to`. Without one either, it sends none.
    run(async {
        let world = World::new();
        let d1 = director(&world, "d1");
        let c1 = core(&world, "c1", None);
        c1.report_to(&world, &[&d1]);
        asking(&world, &c1);
        until(|| d1.director.known_relays().len() == 1).await;
        let devices = vec![device(&world, &c1, "xx/acme/site1/d1").await];
        until(|| c1.relay.stats().devices == 1).await;
        let told = told(&devices);
        let given = "moqt://192.0.2.9:17443?n=c9.core-relay.relay-net";
        let drained = within(c1.relay.drain(plan(given))).await;
        assert_eq!((drained.devices, drained.left), (1, 0));
        assert!(!drained.named);
        assert_eq!(drained.to, [given.as_bytes().to_vec()]);
        until(|| told.borrow().len() == 1).await;
        assert_eq!(told.borrow()[0], given);

        let c2 = core(&world, "c2", None);
        let _staying = device(&world, &c2, "xx/acme/site1/d2").await;
        until(|| c2.relay.stats().devices == 1).await;
        let drained = within(c2.relay.drain(plan(""))).await;
        assert_eq!((drained.devices, drained.left), (0, 1));
        assert!(drained.to.is_empty());
    })
    .await;
}

/// Measurement, not run by default: `ROUNDS` rounds (10) of a core relay
/// with one device draining, through d1's answer and, for comparison, to
/// its `--drain-to` with no director asked. Prints the medians and ranges
/// of the time from the drain's start to the device's GOAWAY.
/// `cargo test --release -p moqt-relay --test directed -- --ignored
/// --nocapture measure_draining`
#[tokio::test]
#[ignore]
async fn measure_draining_through_a_director() {
    let rounds: usize = std::env::var("ROUNDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(10);
    run(async {
        let world = World::new();
        let d1 = director(&world, "d1");
        let (c2, c3) = (core(&world, "c2", None), core(&world, "c3", None));
        c2.report_to(&world, &[&d1]);
        c3.report_to(&world, &[&d1]);
        until(|| d1.director.known_relays().len() == 2).await;
        let mut through = Vec::new();
        let mut given = Vec::new();
        for round in 0..rounds {
            for asks in [true, false] {
                let name = format!("r{round}{}", if asks { "a" } else { "g" });
                let c1 = core(&world, &name, None);
                if asks {
                    c1.report_to(&world, &[&d1]);
                    asking(&world, &c1);
                    until(|| d1.director.known_relays().len() == 3).await;
                }
                let device = device(&world, &c1, &format!("xx/acme/site1/{name}")).await;
                until(|| c1.relay.stats().devices == 1).await;
                let started = std::time::Instant::now();
                let draining = {
                    let relay = c1.relay.clone();
                    spawn_local(async move {
                        relay
                            .drain(plan("moqt://127.0.0.1:1?n=c2.core-relay.relay-net"))
                            .await
                    })
                };
                let goaway = within(device.goaway_received()).await.unwrap();
                let took = started.elapsed().as_secs_f64() * 1000.0;
                device.close(0, "going");
                let drained = within(draining).await.unwrap();
                assert_eq!(drained.named, asks, "{:?}", String::from_utf8_lossy(&goaway.uri));
                println!("ROUND {round} asks={asks} goaway_ms={took:.2}");
                if asks {
                    through.push(took);
                } else {
                    given.push(took);
                }
                c1.relay.shutdown();
                until(|| d1.director.known_relays().len() == 2).await;
            }
        }
        let summary = |mut times: Vec<f64>| {
            times.sort_by(f64::total_cmp);
            (times[times.len() / 2], times[0], times[times.len() - 1])
        };
        let (through, given) = (summary(through), summary(given));
        println!(
            "RESULT rounds={rounds} through_ms={:.2} ({:.2} to {:.2}) given_ms={:.2} ({:.2} to {:.2})",
            through.0, through.1, through.2, given.0, given.1, given.2
        );
    })
    .await;
}

/// Measurement, not run by default: `ROUNDS` rounds (10) of a relay below
/// linking up, through d1's answer and, for comparison, by a fixed link to
/// the same core relay; then, with only c1 named and asking every 300 s,
/// c1 stopping and the relay below linking to c2 by asking at once.
/// Prints the medians and ranges of the time to the first link and of the
/// time without a link. `cargo test --release -p moqt-relay --test directed
/// -- --ignored --nocapture measure`
#[tokio::test]
#[ignore]
async fn measure_linking_through_a_director() {
    let rounds: usize = std::env::var("ROUNDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(10);
    let mut directed = Vec::new();
    let mut fixed = Vec::new();
    let mut relinked = Vec::new();
    for _ in 0..rounds {
        run(async {
            let world = World::new();
            let d1 = director(&world, "d1");
            let c1 = core(&world, "c1", None);
            c1.report_to(&world, &[&d1]);
            until(|| d1.director.known_relays().len() == 1).await;
            // The director's list is built again at most every 100 ms.
            tokio::time::sleep(Duration::from_millis(200)).await;

            let started = tokio::time::Instant::now();
            let l1 = below(&world, &[&d1], Duration::from_secs(300), Vec::new());
            until(|| active(&l1).is_some()).await;
            directed.push(started.elapsed());

            let credentials = world.credentials(ServerRole::Relay, "l2");
            let l2 = Relay::with_device_certificates(Limits::default(), "l2");
            let started = tokio::time::Instant::now();
            l2.hold_links(
                vec![Link {
                    name: "c1".to_string(),
                    endpoint: Endpoint::client(loopback()).unwrap(),
                    config: linking(&world, &credentials),
                    quiet: None,
                    address: c1.announced,
                    server_name: c1.name.clone(),
                }],
                rules(),
            );
            until(|| active(&l2).is_some()).await;
            fixed.push(started.elapsed());

            let c2 = core(&world, "c2", None);
            c2.report_to(&world, &[&d1]);
            until(|| d1.director.known_relays().len() == 2).await;
            let stopped = tokio::time::Instant::now();
            c1.relay.shutdown();
            until(|| active(&l1) == Some(c2.name.clone())).await;
            relinked.push(stopped.elapsed());
            l1.shutdown();
            l2.shutdown();
        })
        .await;
    }
    let say = |what: &str, times: &mut Vec<Duration>| {
        times.sort();
        println!(
            "MEASURE {what}: median {:.1} ms, {:.1} to {:.1} ms, {} rounds",
            times[times.len() / 2].as_secs_f64() * 1e3,
            times[0].as_secs_f64() * 1e3,
            times[times.len() - 1].as_secs_f64() * 1e3,
            times.len()
        );
    };
    say("first link through d1", &mut directed);
    say("first link given", &mut fixed);
    say("c1 stopped, linked to c2", &mut relinked);
}
