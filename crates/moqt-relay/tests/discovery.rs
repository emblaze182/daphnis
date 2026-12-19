//! Devices finding a local relay, over real QUIC and real
//! multicast, with every certificate checked: a location server, core
//! relay c1, and l3 below it, which answers devices on the local network.
//! A device connected straight to c1 asks, finds l3, checks it, and moves
//! there make before break.
//!
//! IPv4 multicast on loopback works in any container; these tests use it,
//! each on a port of its own. IPv6 needs an interface that carries
//! multicast: `scripts/discovery-check.sh` (`./run discovery-test`) makes
//! a dummy one and runs the tests marked ignored.

use device_auth::pki::{Issuer, Leaf};
use device_auth::ServerRole;
use moqt::session::Role;
use moqt::{
    KeyValue, Namespace, ObjectContent, Parameters, SubgroupHeader, SubgroupId, SubgroupObject,
};
use moqt_location::lookup;
use moqt_location::LocationServer;
use moqt_quic::{
    device_client_config, device_server_config, implementation_option, server_client_config,
    transport, Session,
};
use moqt_relay::discovery::{self, Discovery, Found, Network};
use moqt_relay::{Limits, Relay};
use quinn::rustls::RootCertStore;
use quinn::{ClientConfig, Endpoint};
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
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

/// Discovery on loopback, on a port of its own, so tests running at once
/// do not hear each other.
fn on_loopback() -> Discovery {
    let free = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    Discovery {
        port: free.local_addr().unwrap().port(),
        ..Discovery::on(vec![Network::V4(Ipv4Addr::LOCALHOST)])
    }
}

struct Pki {
    issuer: Issuer,
}

impl Pki {
    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.issuer.certificate()).unwrap();
        roots
    }

    fn client(&self, leaf: &Leaf) -> ClientConfig {
        let limits = transport(64, 64, WAIT, Some(WAIT / 5)).unwrap();
        server_client_config(
            self.roots(),
            limits,
            leaf.certificate.clone(),
            leaf.private_key(),
        )
        .unwrap()
    }

    fn server(&self, leaf: &Leaf) -> quinn::ServerConfig {
        let limits = transport(8, 8, WAIT, None).unwrap();
        device_server_config(
            vec![leaf.certificate.clone()],
            leaf.private_key(),
            limits,
            self.issuer.certificate(),
        )
        .unwrap()
    }
}

struct Named {
    relay: Relay,
    address: SocketAddr,
    leaf: Leaf,
}

/// A relay that checks certificates. Its certificate names its server
/// name as a host, so it is reached by that name, and a device that found
/// a local relay can check it.
fn relay(pki: &Pki, role: ServerRole, name: &str, bind: SocketAddr) -> Named {
    let host = device_auth::server_name(role, name);
    // A local relay serves the devices of its customer.
    let leaf = match role {
        ServerRole::Relay => pki
            .issuer
            .relay_serving(name, &host, &["xx/acme/**"], &[])
            .unwrap(),
        _ => pki.issuer.server_role(role, name, &host).unwrap(),
    };
    let endpoint = Endpoint::server(pki.server(&leaf), bind).unwrap();
    let address = endpoint.local_addr().unwrap();
    let relay = Relay::with_device_certificates(Limits::default(), name);
    let serving = relay.clone();
    spawn_local(async move { serving.serve(endpoint).await });
    Named {
        relay,
        address,
        leaf,
    }
}

/// The core relay's and the location server's names.
fn c1_name() -> String {
    device_auth::server_name(ServerRole::CoreRelay, "c1")
}

fn ls1() -> String {
    device_auth::server_name(ServerRole::LocationServer, "ls1")
}

struct Network3 {
    pki: Pki,
    locations: LocationServer,
    c1: Named,
    l3: Named,
}

async fn network(bind: SocketAddr) -> Network3 {
    let pki = Pki {
        issuer: Issuer::new("issuer").unwrap(),
    };
    let own = pki
        .issuer
        .server_role(ServerRole::LocationServer, "ls1", &ls1())
        .unwrap();
    let locations = LocationServer::checking();
    let pushed = Endpoint::server(pki.server(&own), "127.0.0.1:0".parse().unwrap()).unwrap();
    let pushed_at = pushed.local_addr().unwrap();
    let serving = locations.clone();
    spawn_local(async move { serving.serve(pushed).await });
    let _ = lookup::alpn();

    let c1 = relay(
        &pki,
        ServerRole::CoreRelay,
        "c1",
        "127.0.0.1:0".parse().unwrap(),
    );
    c1.relay.push_locations(
        Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap(),
        pki.client(&c1.leaf),
        &[pushed_at],
        &ls1(),
        Default::default(),
    );
    let l3 = relay(&pki, ServerRole::Relay, "l3", bind);
    {
        let relay = l3.relay.clone();
        let config = pki.client(&l3.leaf);
        let above = c1.address;
        spawn_local(async move {
            let endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            let _ = relay
                .connect_upstream(&endpoint, config, above, &c1_name())
                .await;
        });
    }
    until(|| l3.relay.upstream_connected()).await;
    Network3 {
        pki,
        locations,
        c1,
        l3,
    }
}

fn ns(name: &str) -> Namespace {
    Namespace::new(name.split('/'))
}

const DEVICE: &str = "xx/acme/site7/d";

/// A device's session at `address`, checking the server by `server_name`,
/// waiting on its incoming track.
async fn device_session(
    pki: &Pki,
    leaf: &Leaf,
    address: SocketAddr,
    server_name: &str,
    count: u64,
) -> Result<
    (
        Session,
        tokio::task::JoinHandle<Result<moqt_quic::Subscription, moqt_quic::Error>>,
    ),
    String,
> {
    let limits = transport(8, 8, WAIT, None).unwrap();
    let config = device_client_config(
        pki.roots(),
        limits,
        Some((leaf.certificate.clone(), leaf.private_key())),
        moqt_quic::KeyExchange::P256,
    )
    .unwrap();
    let any: SocketAddr = match address {
        SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
        SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
    };
    let connection = Endpoint::client(any)
        .unwrap()
        .connect_with(config, address, server_name)
        .map_err(|error| error.to_string())?
        .await
        .map_err(|error| error.to_string())?;
    let options = vec![
        KeyValue::Int(moqt_location::CONNECT_COUNT_OPTION, count),
        implementation_option(),
    ];
    let session = within(Session::start(connection, Role::Client, options))
        .await
        .map_err(|error| error.to_string())?;
    let holding = session.clone();
    let held = spawn_local(async move {
        let waiting = Parameters {
            rendezvous_timeout: Some(1 << 40),
            ..Parameters::default()
        };
        holding.subscribe(ns(DEVICE), b"in".to_vec(), waiting).await
    });
    Ok((session, held))
}

/// What the device's software does with the relays it found: tries them
/// in order, connecting by the name each gave and checking its
/// certificate, and keeps the first that holds. Returns it, with the
/// number of answers that failed.
async fn move_to_local(
    net: &Network3,
    leaf: &Leaf,
    found: &[Found],
    count: u64,
) -> Option<(
    Found,
    Session,
    tokio::task::JoinHandle<Result<moqt_quic::Subscription, moqt_quic::Error>>,
    usize,
)> {
    let mut failed = 0;
    for candidate in found {
        match device_session(
            &net.pki,
            leaf,
            candidate.address,
            &candidate.server_name(),
            count,
        )
        .await
        {
            Ok((session, held)) if discovery::is_relay(session.connection(), &candidate.name) => {
                return Some((candidate.clone(), session, held, failed));
            }
            _ => failed += 1,
        }
    }
    None
}

/// The location server places the device at c1, at relay `local`.
fn placed(net: &Network3, local: Option<&str>) -> bool {
    net.locations
        .locate(DEVICE.as_bytes())
        .is_some_and(|located| &*located.relay == "c1" && located.local.as_deref() == local)
}

/// A server at c1 publishes to the device's incoming track; the device
/// gets the signal.
async fn reach(
    net: &Network3,
    device: &Session,
    held: tokio::task::JoinHandle<Result<moqt_quic::Subscription, moqt_quic::Error>>,
) {
    let leaf = net
        .pki
        .issuer
        .server_role(
            ServerRole::CallServer,
            "s1",
            &device_auth::server_name(ServerRole::CallServer, "s1"),
        )
        .unwrap();
    let connection = Endpoint::client("127.0.0.1:0".parse().unwrap())
        .unwrap()
        .connect_with(net.pki.client(&leaf), net.c1.address, &c1_name())
        .unwrap()
        .await
        .unwrap();
    let server = within(Session::start(
        connection,
        Role::Client,
        vec![implementation_option()],
    ))
    .await
    .unwrap();
    let _publication = within(server.publish(
        ns(DEVICE),
        b"in".to_vec(),
        1,
        Parameters::default(),
        vec![KeyValue::Int(0x3800, 7)],
    ))
    .await
    .unwrap();
    let _subscription = within(held).await.unwrap().unwrap();
    let header = SubgroupHeader {
        track_alias: 1,
        group: 0,
        subgroup: SubgroupId::Zero,
        priority: None,
        has_properties: false,
        end_of_group: true,
        first_object: true,
    };
    let mut writer = within(server.open_subgroup(header)).await.unwrap();
    writer
        .write(&SubgroupObject {
            object: 0,
            properties: None,
            content: ObjectContent::Payload(b"found you"),
        })
        .await
        .unwrap();
    writer.finish();
    let mut stream = within(device.accept_subgroup()).await.unwrap();
    let object = within(stream.next()).await.unwrap().unwrap();
    assert!(matches!(
        object.object.content,
        ObjectContent::Payload(b"found you")
    ));
}

#[tokio::test]
async fn a_device_finds_the_local_relay_and_moves_to_it() {
    run(async {
        let net = network("127.0.0.1:0".parse().unwrap()).await;
        let discovery = on_loopback();
        net.l3
            .relay
            .answer_discovery(&discovery, net.l3.address.port())
            .unwrap();
        let leaf = net.pki.issuer.client(DEVICE).unwrap();
        let count = moqt_location::next_connect_count(0);
        let (old, _old_held) = device_session(&net.pki, &leaf, net.c1.address, &c1_name(), count)
            .await
            .unwrap();
        until(|| placed(&net, None)).await;

        // The device asks, finds l3, checks it, and moves there.
        let found = within(discovery::ask(&discovery, Duration::from_millis(500), 1))
            .await
            .unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].name, "l3");
        assert_eq!(found[0].address, net.l3.address);
        assert!(discovery::should_move(&found[0], Some("c1"), false));
        let (_, new, held, failed) = move_to_local(&net, &leaf, &found, count + 1).await.unwrap();
        assert_eq!(failed, 0);
        old.close(0, "moved to a local relay");
        until(|| placed(&net, Some("l3"))).await;
        reach(&net, &new, held).await;
        let stats = net.l3.relay.stats();
        assert_eq!((stats.discovery_questions, stats.discovery_answers), (1, 1));
    })
    .await;
}

/// Answers every question on the group falsely: a relay named `name` at
/// `port`, from this host.
fn rogue(discovery: &Discovery, name: &str, port: u16) {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .unwrap();
    socket.set_reuse_address(true).unwrap();
    socket.set_reuse_port(true).unwrap();
    socket
        .join_multicast_v4(&discovery.group_v4, &Ipv4Addr::LOCALHOST)
        .unwrap();
    socket
        .bind(&SocketAddr::from(SocketAddrV4::new(discovery.group_v4, discovery.port)).into())
        .unwrap();
    socket.set_nonblocking(true).unwrap();
    let listen = tokio::net::UdpSocket::from_std(socket.into()).unwrap();
    let answering = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    answering.set_nonblocking(true).unwrap();
    let answering = tokio::net::UdpSocket::from_std(answering).unwrap();
    let name = name.to_string();
    spawn_local(async move {
        let mut buffer = [0u8; 1500];
        while let Ok((length, from)) = listen.recv_from(&mut buffer).await {
            if length < 13 || buffer[4] != 1 {
                continue;
            }
            let mut out = b"RSD1".to_vec();
            out.push(2);
            out.extend_from_slice(&buffer[5..13]);
            out.extend_from_slice(&port.to_be_bytes());
            out.push(name.len() as u8);
            out.extend_from_slice(name.as_bytes());
            let _ = answering.send_to(&out, from).await;
        }
    });
}

#[tokio::test]
async fn a_false_answer_costs_one_failed_connect() {
    run(async {
        let net = network("127.0.0.1:0".parse().unwrap()).await;
        let discovery = on_loopback();
        net.l3
            .relay
            .answer_discovery(&discovery, net.l3.address.port())
            .unwrap();
        // Someone on the network claims to be l3, at another relay's
        // address (one with a certificate of its own, l9).
        let l9 = relay(
            &net.pki,
            ServerRole::Relay,
            "l9",
            "127.0.0.1:0".parse().unwrap(),
        );
        rogue(&discovery, "l3", l9.address.port());
        let leaf = net.pki.issuer.client(DEVICE).unwrap();
        let count = moqt_location::next_connect_count(0);
        let (old, _old_held) = device_session(&net.pki, &leaf, net.c1.address, &c1_name(), count)
            .await
            .unwrap();
        let mut found = within(discovery::ask(&discovery, Duration::from_millis(500), 2))
            .await
            .unwrap();
        assert_eq!(found.len(), 2, "{found:?}");
        // The false answer first, as if it had been quicker.
        found.sort_by_key(|answer| answer.address != l9.address);
        let (chosen, new, held, failed) =
            move_to_local(&net, &leaf, &found, count + 1).await.unwrap();
        assert_eq!(failed, 1, "the false answer failed its check");
        assert_eq!(chosen.address, net.l3.address);
        old.close(0, "moved to a local relay");
        until(|| placed(&net, Some("l3"))).await;
        reach(&net, &new, held).await;
        assert_eq!(l9.relay.stats().sessions, 0, "nobody stayed at l9");
    })
    .await;
}

#[tokio::test]
async fn short_questions_direct_questions_and_floods_get_nothing() {
    run(async {
        let net = network("127.0.0.1:0".parse().unwrap()).await;
        let discovery = on_loopback();
        net.l3
            .relay
            .answer_discovery(&discovery, net.l3.address.port())
            .unwrap();
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let group = SocketAddr::from(SocketAddrV4::new(discovery.group_v4, discovery.port));
        // The relay's own announcement reaches nobody here; questions do.
        let full = discovery::question(42);
        // A short question to the group: no answer.
        socket.send_to(&full[..40], group).await.unwrap();
        // A full one sent to the relay's own address: never seen.
        socket
            .send_to(&full, SocketAddr::from(([127, 0, 0, 1], discovery.port)))
            .await
            .unwrap();
        // A flood from one sender: a few answered.
        for _ in 0..50 {
            socket.send_to(&full, group).await.unwrap();
        }
        let mut answers = 0;
        let mut buffer = [0u8; 1500];
        while let Ok(Ok((length, _))) =
            tokio::time::timeout(Duration::from_millis(300), socket.recv_from(&mut buffer)).await
        {
            assert!(
                length <= discovery::QUESTION_LEN,
                "answer of {length} bytes"
            );
            answers += 1;
        }
        assert_eq!(answers, discovery::ANSWERS_PER_SECOND as u64);
        let stats = net.l3.relay.stats();
        assert_eq!(
            stats.discovery_answers,
            discovery::ANSWERS_PER_SECOND as u64
        );
        assert_eq!(
            stats.discovery_questions, 51,
            "the direct question never arrived"
        );
        assert_eq!(
            stats.discovery_refused,
            51 - discovery::ANSWERS_PER_SECOND as u64
        );
    })
    .await;
}

#[tokio::test]
async fn a_relay_that_starts_is_announced_and_nobody_answering_changes_nothing() {
    run(async {
        let net = network("127.0.0.1:0".parse().unwrap()).await;
        let discovery = on_loopback();
        // No relay answers yet: the device keeps its path.
        let found = within(discovery::ask(&discovery, Duration::from_millis(200), 1))
            .await
            .unwrap();
        assert!(found.is_empty());
        let mut announced = discovery::announcements(&discovery).unwrap();
        net.l3
            .relay
            .answer_discovery(&discovery, net.l3.address.port())
            .unwrap();
        let heard = within(announced.recv()).await.unwrap();
        assert_eq!(heard.name, "l3");
        assert_eq!(heard.address, net.l3.address);
        assert!(heard.announced);
    })
    .await;
}

/// IPv6 on a network that carries multicast; `DISCOVERY_V6_INDEX` names
/// its interface. Run by `scripts/discovery-check.sh`.
#[tokio::test]
#[ignore]
async fn a_device_finds_the_local_relay_over_ipv6() {
    run(async {
        let index: u32 = std::env::var("DISCOVERY_V6_INDEX")
            .expect("DISCOVERY_V6_INDEX")
            .parse()
            .unwrap();
        let net = network("[::]:0".parse().unwrap()).await;
        let port = std::net::UdpSocket::bind("[::]:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let discovery = Discovery {
            port,
            ..Discovery::on(vec![Network::V6(index)])
        };
        net.l3
            .relay
            .answer_discovery(&discovery, net.l3.address.port())
            .unwrap();
        let leaf = net.pki.issuer.client(DEVICE).unwrap();
        let count = moqt_location::next_connect_count(0);
        let (old, _old_held) = device_session(&net.pki, &leaf, net.c1.address, &c1_name(), count)
            .await
            .unwrap();
        let found = within(discovery::ask(&discovery, Duration::from_millis(500), 1))
            .await
            .unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].address.is_ipv6(), "{found:?}");
        let (_, new, held, failed) = move_to_local(&net, &leaf, &found, count + 1).await.unwrap();
        assert_eq!(failed, 0);
        old.close(0, "moved to a local relay");
        until(|| placed(&net, Some("l3"))).await;
        reach(&net, &new, held).await;
        eprintln!("IPv6 discovery: found l3 at {}", found[0].address);
    })
    .await;
}

fn percentile(sorted: &[f64], fraction: f64) -> f64 {
    sorted[((sorted.len() - 1) as f64 * fraction) as usize]
}

/// Measurement, not run by default: `ASKS` devices (40 unless set), one
/// after another, each connected straight to c1, ask for a local relay,
/// check l3 and move there. Prints the time from the question to the
/// answer, and from the question to the location service placing the
/// device at l3. Paced under the relay's limit per sender, as every device
/// here asks from the same address. With `DISCOVERY_V6_INDEX` set, over
/// IPv6 on that interface; else IPv4 on loopback.
#[tokio::test]
#[ignore]
async fn measure_finding_a_local_relay() {
    run(async {
        let asks: usize = std::env::var("ASKS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(40);
        let (bind, discovery, family) = match std::env::var("DISCOVERY_V6_INDEX") {
            Ok(index) => {
                let free = std::net::UdpSocket::bind("[::]:0").unwrap();
                let discovery = Discovery {
                    port: free.local_addr().unwrap().port(),
                    ..Discovery::on(vec![Network::V6(index.parse().unwrap())])
                };
                ("[::]:0".parse().unwrap(), discovery, "ipv6")
            }
            Err(_) => ("127.0.0.1:0".parse().unwrap(), on_loopback(), "ipv4"),
        };
        let net = network(bind).await;
        net.l3
            .relay
            .answer_discovery(&discovery, net.l3.address.port())
            .unwrap();
        let mut answered = Vec::new();
        let mut moved = Vec::new();
        let mut kept = Vec::new();
        for number in 0..asks {
            let name = format!("xx/acme/many/d{number}");
            let leaf = net.pki.issuer.client(&name).unwrap();
            let count = moqt_location::next_connect_count(0);
            let limits = transport(8, 8, WAIT, None).unwrap();
            let identity = Some((leaf.certificate.clone(), leaf.private_key()));
            let offered = moqt_quic::KeyExchange::P256;
            let config = device_client_config(net.pki.roots(), limits, identity, offered).unwrap();
            let connect = |address: SocketAddr, server_name: String, count: u64| {
                let config = config.clone();
                async move {
                    let any: SocketAddr = match address {
                        SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
                        SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
                    };
                    let connection = Endpoint::client(any)
                        .unwrap()
                        .connect_with(config, address, &server_name)
                        .unwrap()
                        .await
                        .unwrap();
                    let options = vec![
                        KeyValue::Int(moqt_location::CONNECT_COUNT_OPTION, count),
                        implementation_option(),
                    ];
                    within(Session::start(connection, Role::Client, options))
                        .await
                        .unwrap()
                }
            };
            let old = connect(net.c1.address, c1_name(), count).await;
            let placed_at = |local: Option<&str>| {
                net.locations
                    .locate(name.as_bytes())
                    .is_some_and(|located| located.local.as_deref() == local)
            };
            until(|| placed_at(None)).await;
            tokio::time::sleep(Duration::from_millis(250)).await;
            let started = std::time::Instant::now();
            let found = discovery::ask(&discovery, Duration::from_secs(1), 1)
                .await
                .unwrap();
            answered.push(started.elapsed().as_secs_f64() * 1e6);
            let found = found.first().expect("an answer");
            let new = connect(found.address, found.server_name(), count + 1).await;
            assert!(discovery::is_relay(new.connection(), &found.name));
            old.close(0, "moved to a local relay");
            within(async {
                while !placed_at(Some("l3")) {
                    tokio::task::yield_now().await;
                }
            })
            .await;
            moved.push(started.elapsed().as_secs_f64() * 1e6);
            kept.push(new);
        }
        answered.sort_by(f64::total_cmp);
        moved.sort_by(f64::total_cmp);
        let stats = net.l3.relay.stats();
        println!(
            "RESULT family={family} asks={asks} answer_p50_us={:.0} answer_p99_us={:.0} placed_at_l3_p50_us={:.0} placed_at_l3_p99_us={:.0} questions={} answers={} refused={}",
            percentile(&answered, 0.5),
            percentile(&answered, 0.99),
            percentile(&moved, 0.5),
            percentile(&moved, 0.99),
            stats.discovery_questions,
            stats.discovery_answers,
            stats.discovery_refused,
        );
    })
    .await;
}
