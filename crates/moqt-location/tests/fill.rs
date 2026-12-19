//! A location server that starts is filled from another one of its region,
//! and answers "busy" for a device it does not know until it has the whole
//! table. Over real QUIC on loopback, with certificates checked.

use device_auth::pki::{Issuer, Leaf};
use device_auth::ServerRole;
use moqt::session::Role;
use moqt_location::lookup::{self, Answer, LookupClient};
use moqt_location::{Feed, LocationServer};
use moqt_quic::{
    device_server_config, implementation_option, server_client_config, transport, Session,
};
use quinn::rustls::RootCertStore;
use quinn::{ClientConfig, Endpoint};
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::task::{spawn_local, JoinHandle, LocalSet};

const WAIT: Duration = Duration::from_secs(10);
/// How long a server is filled at most, in tests that do not wait for it.
const LONG: Duration = Duration::from_secs(60);

async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(WAIT, future).await.expect("timed out")
}

async fn run<F: Future>(test: F) -> F::Output {
    LocalSet::new().run_until(test).await
}

async fn until(check: impl Fn() -> bool) {
    within(async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
}

fn loopback() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

fn device(number: u32) -> Vec<u8> {
    format!("xx/acme/{number}").into_bytes()
}

/// A network's issuer, and what its servers show.
struct Network(Issuer);

impl Network {
    fn new() -> Network {
        Network(Issuer::new("issuer").unwrap())
    }

    fn leaf(&self, role: ServerRole, name: &str) -> Leaf {
        self.0.server_role(role, name, "localhost").unwrap()
    }

    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.0.certificate()).unwrap();
        roots
    }

    /// How a server with this role and name connects to another.
    fn shows(&self, role: ServerRole, name: &str) -> ClientConfig {
        let leaf = self.leaf(role, name);
        let limits = transport(4, 4, WAIT, Some(Duration::from_secs(1))).unwrap();
        server_client_config(
            self.roots(),
            limits,
            leaf.certificate.clone(),
            leaf.private_key(),
        )
        .unwrap()
    }
}

/// A checking location server, alive as long as its tasks.
struct Server {
    server: LocationServer,
    pushed: SocketAddr,
    lookups: SocketAddr,
    endpoints: Vec<Endpoint>,
    tasks: Vec<JoinHandle<()>>,
}

impl Server {
    /// Started, and filled from `others` unless that is empty.
    fn start(network: &Network, name: &str, others: &[SocketAddr], fill: Duration) -> Server {
        let own = network.leaf(ServerRole::LocationServer, name);
        let server = LocationServer::checking();
        let mut tasks = Vec::new();
        if !others.is_empty() {
            let filling = server.fill_from(
                Endpoint::client(loopback()).unwrap(),
                network.shows(ServerRole::LocationServer, name),
                others.to_vec(),
                "localhost".to_string(),
                fill,
            );
            tasks.push(spawn_local(filling));
        }
        let certificate = || vec![own.certificate.clone()];
        let issuer = network.0.certificate();
        let limits = transport(4, 4, WAIT, None).unwrap();
        let config =
            device_server_config(certificate(), own.private_key(), limits, issuer.clone()).unwrap();
        let endpoint = Endpoint::server(config, loopback()).unwrap();
        let config =
            lookup::checking_server_config(certificate(), own.private_key(), issuer).unwrap();
        let asked = Endpoint::server(config, loopback()).unwrap();
        let (pushed, lookups) = (endpoint.local_addr().unwrap(), asked.local_addr().unwrap());
        let endpoints = vec![endpoint.clone(), asked.clone()];
        let serving = server.clone();
        tasks.push(spawn_local(async move { serving.serve(endpoint).await }));
        let serving = server.clone();
        tasks.push(spawn_local(async move {
            serving.serve_lookups(asked, 100).await
        }));
        Server {
            server,
            pushed,
            lookups,
            endpoints,
            tasks,
        }
    }

    fn end(&self) {
        for task in &self.tasks {
            task.abort();
        }
        for endpoint in &self.endpoints {
            endpoint.close(0u32.into(), b"over");
        }
    }

    /// The connect count of a device here, and where it is reached.
    fn knows(&self, number: u32) -> Option<(String, u64)> {
        let located = self.server.locate(&device(number))?;
        Some((located.relay.to_string(), located.connect_count))
    }
}

/// A core relay that pushes its feed to location servers.
struct Relay {
    name: &'static str,
    feed: Feed,
    config: ClientConfig,
}

impl Relay {
    fn new(network: &Network, name: &'static str) -> Relay {
        Relay {
            name,
            feed: Feed::new(),
            config: network.shows(ServerRole::CoreRelay, name),
        }
    }

    /// Pushes to one server until the session given back is closed.
    async fn push(&self, to: &Server) -> Session {
        let endpoint = Endpoint::client(loopback()).unwrap();
        let connecting = endpoint
            .connect_with(self.config.clone(), to.pushed, "localhost")
            .unwrap();
        let options = vec![implementation_option()];
        let session = Session::start(within(connecting).await.unwrap(), Role::Client, options);
        let session = within(session).await.unwrap();
        let (feed, name, pushing) = (self.feed.clone(), self.name, session.clone());
        spawn_local(async move {
            let _keep = endpoint;
            let _ = feed.push(&pushing, name).await;
        });
        session
    }
}

fn close(session: &Session) {
    session.close(moqt::session_error::NO_ERROR, "over");
}

fn asker(network: &Network, endpoint: &Endpoint, servers: &[&Server]) -> LookupClient {
    let leaf = network.leaf(ServerRole::CallServer, "t1");
    let config = lookup::identified_client_config(
        network.roots(),
        leaf.certificate.clone(),
        leaf.private_key(),
    );
    LookupClient::new(
        endpoint.clone(),
        config.unwrap(),
        servers.iter().map(|server| server.lookups).collect(),
        "localhost",
    )
}

/// The new server has every device of both relays, though neither has
/// connected to it, follows what changes, and ends the copy once both push
/// to it themselves.
#[tokio::test]
async fn a_new_server_is_filled_by_its_neighbour_before_any_relay_connects() {
    run(async {
        let network = Network::new();
        let old = Server::start(&network, "ls1", &[], LONG);
        let (c1, c2) = (Relay::new(&network, "c1"), Relay::new(&network, "c2"));
        for number in 0..5_000 {
            c1.feed.arrived(&device(number), 10, 1);
            c2.feed.arrived(&device(10_000 + number), 10, 1);
        }
        c1.push(&old).await;
        c2.push(&old).await;
        until(|| old.server.stats().devices == 10_000).await;

        let new = Server::start(&network, "ls2", &[old.pushed], LONG);
        assert!(new.server.filling());
        until(|| !new.server.filling()).await;
        assert_eq!(new.server.stats().devices, 10_000);
        assert_eq!(new.knows(7), Some(("c1".to_string(), 10)));
        assert_eq!(new.knows(10_007), Some(("c2".to_string(), 10)));

        // What changes at the old one comes too, while no relay is here.
        c1.feed.departed(&device(7), 1);
        c2.feed.arrived(&device(8), 11, 2);
        c1.feed.arrived(&device(20_000), 10, 1);
        until(|| new.knows(20_000).is_some()).await;
        assert_eq!(new.knows(7), None);
        assert_eq!(new.knows(8), Some(("c2".to_string(), 11)));

        // The relays come: the copy is over, and their own word counts.
        assert!(!new.tasks[0].is_finished());
        c1.push(&new).await;
        c2.push(&new).await;
        until(|| new.tasks[0].is_finished()).await;
        assert_eq!(new.server.stats().devices, 10_000);
        c2.feed.departed(&device(8), 2);
        until(|| new.knows(8).is_none()).await;
    })
    .await;
}

/// Until it is full, a server says "busy" for a device it does not know, at
/// once, and what it knows for the others; an asker told so goes to the next
/// server, for a device that is there and for one that is not.
#[tokio::test]
async fn a_server_being_filled_is_busy_and_the_asker_goes_on() {
    run(async {
        let network = Network::new();
        let old = Server::start(&network, "ls1", &[], LONG);
        // Nobody answers there: this one stays as it is.
        let nobody = std::net::UdpSocket::bind(loopback()).unwrap();
        let silent = nobody.local_addr().unwrap();
        let new = Server::start(&network, "ls2", &[silent], LONG);
        let (c1, c2) = (Relay::new(&network, "c1"), Relay::new(&network, "c2"));
        c1.feed.arrived(&device(1), 10, 1);
        c2.feed.arrived(&device(2), 10, 1);
        c1.push(&old).await;
        c2.push(&old).await;
        c2.push(&new).await;
        until(|| old.server.stats().devices == 2 && new.knows(2).is_some()).await;

        let found = |relay: &str| {
            Ok(Answer::Found {
                relay: relay.into(),
                local: None,
                connect_count: 10,
                core: None,
            })
        };
        let endpoint = Endpoint::client(loopback()).unwrap();
        let alone = asker(&network, &endpoint, &[&new]);
        for wait in [Duration::ZERO, WAIT] {
            let answer = tokio::time::timeout(WAIT / 2, alone.lookup(&device(1), wait)).await;
            assert_eq!(answer.expect("at once"), Ok(Answer::Busy));
        }
        let answer = within(alone.lookup_away(&device(1), WAIT, ("c9", None))).await;
        assert_eq!(answer, Ok(Answer::Busy));
        let answer = within(alone.lookup(&device(2), Duration::ZERO)).await;
        assert_eq!(answer, found("c2"));

        let endpoint = Endpoint::client(loopback()).unwrap();
        let both = asker(&network, &endpoint, &[&new, &old]);
        let answer = within(both.lookup(&device(2), Duration::ZERO)).await;
        assert_eq!(answer, found("c2"));
        let answer = within(both.lookup(&device(1), Duration::ZERO)).await;
        assert_eq!(answer, found("c1"));
        let answer = within(both.lookup(&device(3), Duration::ZERO)).await;
        assert_eq!(answer, Ok(Answer::NotFound));
        // The one that knew is asked first from now on, and the link to the
        // other one closed; once it is gone, the other is asked again.
        until(|| endpoint.open_connections() == 1).await;
        old.end();
        let answer = within(async {
            loop {
                match both.lookup(&device(2), Duration::ZERO).await {
                    Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                    answer => return answer,
                }
            }
        });
        assert_eq!(answer.await, found("c2"));
    })
    .await;
}

/// A device below another relay is answered only once that relay's own line
/// is there too, not as if it were at the top.
#[tokio::test]
async fn a_chain_without_its_top_is_busy_while_the_server_is_filled() {
    run(async {
        let network = Network::new();
        let nobody = std::net::UdpSocket::bind(loopback()).unwrap();
        let silent = nobody.local_addr().unwrap();
        let new = Server::start(&network, "ls2", &[silent], LONG);
        let c1 = Relay::new(&network, "c1");
        let below = |line: Vec<u8>, at: &str| moqt_location::Change {
            device: line,
            connect_count: 10,
            here: true,
            at: Some(at.as_bytes().to_vec()),
        };
        c1.feed.below(1, b"l1", &below(device(1), "l1"));
        c1.push(&new).await;
        until(|| new.server.lookup(&device(1)).is_some()).await;
        let endpoint = Endpoint::client(loopback()).unwrap();
        let asker = asker(&network, &endpoint, &[&new]);
        let answer = within(asker.lookup(&device(1), Duration::ZERO)).await;
        assert_eq!(answer, Ok(Answer::Busy));
        let line = below(moqt_location::relay_entry(b"l1"), "c1");
        c1.feed.below(1, b"l1", &line);
        until(|| new.knows(1) == Some(("c1".to_string(), 10))).await;
    })
    .await;
}

/// With no other server to fill it, a server is busy for the given time and
/// no longer, and what the relays pushed meanwhile counts.
#[tokio::test]
async fn a_server_nobody_fills_is_busy_no_longer_than_given() {
    run(async {
        let network = Network::new();
        let fill = Duration::from_millis(1_500);
        // Two that start at once: neither can fill the other.
        let addresses: Vec<SocketAddr> = (0..2)
            .map(|_| {
                let socket = std::net::UdpSocket::bind(loopback()).unwrap();
                socket.local_addr().unwrap()
            })
            .collect();
        let first = Server::start(&network, "ls1", &addresses[..1], fill);
        let second = Server::start(&network, "ls2", &[first.pushed], fill);
        let c1 = Relay::new(&network, "c1");
        c1.feed.arrived(&device(1), 10, 1);
        c1.push(&second).await;
        until(|| second.knows(1).is_some()).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(first.server.filling() && second.server.filling());
        let started = tokio::time::Instant::now();
        until(|| !first.server.filling() && !second.server.filling()).await;
        assert!(started.elapsed() < fill);
        until(|| second.tasks[0].is_finished()).await;
        assert_eq!(second.knows(1), Some(("c1".to_string(), 10)));
        assert_eq!(second.server.stats().devices, 1);
    })
    .await;
}

/// A relay that loses its way to the new server only is followed through
/// the other one again: the copy starts anew.
#[tokio::test]
async fn a_relay_lost_at_the_new_server_alone_is_copied_again() {
    run(async {
        let network = Network::new();
        let old = Server::start(&network, "ls1", &[], LONG);
        let (c1, c2) = (Relay::new(&network, "c1"), Relay::new(&network, "c2"));
        for number in 0..1_000 {
            c1.feed.arrived(&device(number), 10, 1);
        }
        c2.feed.arrived(&device(5_000), 10, 1);
        c1.push(&old).await;
        let c2_at_old = c2.push(&old).await;
        until(|| old.server.stats().devices == 1_001).await;
        let new = Server::start(&network, "ls2", &[old.pushed], LONG);
        let c1_at_new = c1.push(&new).await;
        until(|| !new.server.filling()).await;
        until(|| new.server.stats().devices == 1_001).await;
        // c2 is still to come, so the copy goes on.
        close(&c1_at_new);
        until(|| new.server.stats().devices < 1_000).await;
        until(|| new.server.stats().devices == 1_001).await;
        assert!(!new.tasks[0].is_finished());
        // A relay lost at the other server as well is lost here.
        close(&c2_at_old);
        until(|| new.knows(5_000).is_none()).await;
        assert_eq!(new.server.stats().devices, 1_000);
        c1.push(&new).await;
        until(|| new.tasks[0].is_finished()).await;
        assert_eq!(new.server.stats().devices, 1_000);
    })
    .await;
}

/// When the server that fills it is gone, what it brought stays for a while,
/// then goes unless a relay confirmed it.
#[tokio::test]
async fn what_a_lost_neighbour_brought_goes_after_a_while() {
    run(async {
        let network = Network::new();
        let old = Server::start(&network, "ls1", &[], LONG);
        let (c1, c2) = (Relay::new(&network, "c1"), Relay::new(&network, "c2"));
        c1.feed.arrived(&device(1), 10, 1);
        c2.feed.arrived(&device(2), 10, 1);
        c1.push(&old).await;
        c2.push(&old).await;
        until(|| old.server.stats().devices == 2).await;
        let new = Server::start(&network, "ls2", &[old.pushed], Duration::from_secs(3));
        until(|| !new.server.filling()).await;
        old.end();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(new.server.stats().devices, 2);
        c1.push(&new).await;
        until(|| new.tasks[0].is_finished()).await;
        assert!(new.knows(1).is_some());
        assert_eq!(new.knows(2), None);
    })
    .await;
}

/// The whole table goes to location servers alone.
#[tokio::test]
async fn only_a_location_server_is_given_the_table() {
    run(async {
        let network = Network::new();
        let old = Server::start(&network, "ls1", &[], LONG);
        for (role, allowed) in [
            (ServerRole::LocationServer, true),
            (ServerRole::CoreRelay, false),
            (ServerRole::CallServer, false),
            (ServerRole::Relay, false),
        ] {
            let endpoint = Endpoint::client(loopback()).unwrap();
            let connecting = endpoint
                .connect_with(network.shows(role, "x1"), old.pushed, "localhost")
                .unwrap();
            let options = vec![implementation_option()];
            let session = Session::start(within(connecting).await.unwrap(), Role::Client, options);
            let session = within(session).await.unwrap();
            let asked = session.subscribe(
                moqt::Namespace::new(["location-server"]),
                moqt_location::TRACK_NAME.to_vec(),
                moqt::Parameters::default(),
            );
            let given = within(asked).await;
            match given {
                Ok(_) => assert!(allowed, "{role:?}"),
                Err(moqt_quic::Error::Refused(refused)) => {
                    assert!(!allowed, "{role:?}: {refused:?}");
                    assert_eq!(refused.code, moqt::request_error::UNAUTHORIZED);
                }
                Err(error) => panic!("{role:?}: {error}"),
            }
        }
    })
    .await;
}

/// Another server whose copy never becomes complete, as one that speaks
/// another version: the new one gives it up in time.
#[tokio::test]
async fn a_neighbour_whose_copy_always_breaks_off_is_given_up() {
    run(async {
        let network = Network::new();
        let own = network.leaf(ServerRole::LocationServer, "ls1");
        let config = device_server_config(
            vec![own.certificate.clone()],
            own.private_key(),
            transport(4, 4, WAIT, None).unwrap(),
            network.0.certificate(),
        );
        let endpoint = Endpoint::server(config.unwrap(), loopback()).unwrap();
        let address = endpoint.local_addr().unwrap();
        let asked = std::rc::Rc::new(std::cell::Cell::new(0));
        let counting = asked.clone();
        spawn_local(async move {
            while let Some(incoming) = endpoint.accept().await {
                let options = vec![implementation_option()];
                let session = Session::start(incoming.await.unwrap(), Role::Server, options);
                let session = session.await.unwrap();
                let request = session.accept_request().await.unwrap().request().await;
                let accepted = moqt::Message::SubscribeOk {
                    track_alias: 1,
                    parameters: moqt::Parameters::default(),
                    properties: Vec::new(),
                };
                let taken = request.unwrap().unwrap().accept(accepted).await.unwrap();
                counting.set(counting.get() + 1);
                let header = moqt::SubgroupHeader {
                    track_alias: 1,
                    group: 0,
                    subgroup: moqt::SubgroupId::Zero,
                    priority: None,
                    has_properties: false,
                    end_of_group: false,
                    first_object: true,
                };
                let mut writer = session.open_subgroup(header).await.unwrap();
                let object = moqt::SubgroupObject {
                    object: 0,
                    properties: None,
                    content: moqt::ObjectContent::Payload(b"\xffnothing it knows"),
                };
                let _ = writer.write(&object).await;
                session.closed().await;
                drop(taken);
            }
        });
        let fill = Duration::from_millis(2_500);
        let new = Server::start(&network, "ls2", &[address], fill);
        until(|| !new.server.filling()).await;
        until(|| new.tasks[0].is_finished()).await;
        assert!(
            (2..=4).contains(&asked.get()),
            "asked {} times",
            asked.get()
        );
    })
    .await;
}
