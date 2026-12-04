//! A relay below that takes its links upward from the directors, over
//! real QUIC on loopback: directors and core relays in this process, the
//! core relays reporting to the directors, a path that slows one down.

use device_auth::pki::Issuer;
use device_auth::ServerRole;
use moqt_quic::{client_config_from, device_server_config, transport, Credentials};
use moqt_relay::links::{HopRules, Link};
use moqt_relay::{Directed, Limits, Relay, Reporting, TimesReporting};
use quinn::rustls::RootCertStore;
use quinn::Endpoint;
use std::cell::Cell;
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
        Some(delay) => path(at, delay),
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

/// UDP passed through to `to`, each way delayed by `delay`. Gives where
/// to send.
fn path(to: SocketAddr, delay: Duration) -> SocketAddr {
    let bind = || {
        let socket = std::net::UdpSocket::bind(loopback()).unwrap();
        socket.set_nonblocking(true).unwrap();
        Rc::new(UdpSocket::from_std(socket).unwrap())
    };
    let (front, back) = (bind(), bind());
    let address = front.local_addr().unwrap();
    let client: Rc<Cell<Option<SocketAddr>>> = Rc::new(Cell::new(None));
    let pass = move |socket: Rc<UdpSocket>, to: SocketAddr, bytes: Vec<u8>| {
        spawn_local(async move {
            tokio::time::sleep(delay).await;
            let _ = socket.send_to(&bytes, to).await;
        });
    };
    {
        let (front, back, client) = (front.clone(), back.clone(), client.clone());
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
            local: None,
            every,
            better_by: Duration::from_millis(20),
            fallback,
        },
        rules(),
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
