//! Location servers of different regions tell each other which devices their
//! own relays have, so every region knows every device, also while another
//! one is cut off. Over real QUIC on loopback, with certificates checked.

mod servers;

use device_auth::ServerRole;
use moqt::session::Role;
use moqt_location::lookup::Answer;
use moqt_location::{push_to, Addresses, CoreRelay, NamedRelay};
use quinn::Endpoint;
use servers::{asker, close, device, loopback, run, until, within, Network, Relay, Server, LONG};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;
use tokio::task::{spawn_local, JoinHandle};

fn at(relay: &str, connect_count: u64) -> Option<(String, u64)> {
    Some((relay.to_string(), connect_count))
}

/// The server follows other regions, each given by its location servers.
fn follow(server: &mut Server, network: &Network, regions: &[&[SocketAddr]], within: Duration) {
    let following = server.server.follow_regions(
        Endpoint::client(loopback()).unwrap(),
        network.shows(ServerRole::LocationServer, "follower"),
        regions.iter().map(|servers| servers.to_vec()).collect(),
        "localhost".to_string(),
        within,
    );
    server.tasks.push(spawn_local(following));
}

/// Two regions with a location server and a relay each, the relays with
/// 1,000 devices each: `w1` with 0 to 999, `e1` with 1,000 to 1,999.
struct Two {
    network: Network,
    west: Server,
    east: Server,
    w1: Relay,
    e1: Relay,
    w1_pushes: moqt_quic::Session,
}

impl Two {
    /// Both follow each other, and know every device.
    async fn new() -> Two {
        let network = Network::new();
        let mut west = Server::start(&network, "west", &[], LONG);
        let mut east = Server::start(&network, "east", &[], LONG);
        let (w1, e1) = (Relay::new(&network, "w1"), Relay::new(&network, "e1"));
        for number in 0..1_000 {
            w1.feed.arrived(&device(number), 10, 1);
            e1.feed.arrived(&device(1_000 + number), 10, 1);
        }
        let w1_pushes = w1.push(&west).await;
        e1.push(&east).await;
        follow(&mut west, &network, &[&[east.pushed]], LONG);
        follow(&mut east, &network, &[&[west.pushed]], LONG);
        for server in [&west, &east] {
            until(|| server.server.stats().devices == 2_000).await;
            until(|| !server.server.filling()).await;
        }
        Two {
            network,
            west,
            east,
            w1,
            e1,
            w1_pushes,
        }
    }
}

/// Each region knows every device of both, and follows those that come,
/// leave, and move from one region to the other.
#[tokio::test]
async fn every_region_knows_every_device() {
    run(async {
        let two = Two::new().await;
        for server in [&two.west, &two.east] {
            assert_eq!(server.knows(5), at("w1", 10));
            assert_eq!(server.knows(1_005), at("e1", 10));
        }
        // One asks for a device before it comes: its coming answers.
        let endpoint = Endpoint::client(loopback()).unwrap();
        let asker = asker(&two.network, &endpoint, &[&two.east]);
        let waited_for = device(5_000);
        let waiting = asker.lookup(&waited_for, LONG);
        let coming = async {
            until(|| two.east.server.waiting() == 1).await;
            two.w1.feed.arrived(&device(5_000), 20, 1);
        };
        let (answer, ()) = within(async { tokio::join!(waiting, coming) }).await;
        assert!(
            matches!(&answer, Ok(Answer::Found { relay, .. }) if relay == "w1"),
            "{answer:?}"
        );
        two.w1.feed.departed(&device(6), 1);
        until(|| two.east.knows(6).is_none()).await;
        // It moves: the new region's relay has it before the old one's
        // notices.
        two.e1.feed.arrived(&device(5_000), 30, 1);
        until(|| two.west.knows(5_000) == at("e1", 30)).await;
        two.w1.feed.departed(&device(5_000), 1);
        two.w1.feed.arrived(&device(5_001), 20, 1);
        until(|| two.east.knows(5_001).is_some()).await;
        for server in [&two.west, &two.east] {
            assert_eq!(server.knows(5_000), at("e1", 30));
            assert_eq!(server.server.stats().devices, 2_001);
        }
    })
    .await;
}

/// Many devices that come at once are known in the other region as soon as
/// the path takes them: only what fills no payload waits for more.
#[tokio::test]
async fn devices_that_come_at_once_are_not_held_up_on_the_way_to_another_region() {
    run(async {
        let two = Two::new().await;
        // About 1 MB, 33 full payloads.
        for number in 10_000..70_000 {
            two.w1.feed.arrived(&device(number), 10, 1);
        }
        let came = std::time::Instant::now();
        until(|| two.east.server.stats().devices == 62_000).await;
        let took = came.elapsed();
        assert!(took < Duration::from_secs(2), "{took:?}");
    })
    .await;
}

/// A relay that pushes, and the core relays it was told of last, by name:
/// those of its region, and those of others.
struct Pushing {
    endpoint: Endpoint,
    _task: JoinHandle<()>,
    told: Rc<RefCell<[BTreeMap<String, Addresses>; 2]>>,
}

impl Pushing {
    /// Ends as a relay does that goes.
    fn end(&self) {
        self.endpoint.close(0u32.into(), b"gone");
    }

    /// Whether it was told of these of its region.
    fn knows(&self, relays: &[(&str, &Addresses)]) -> bool {
        self.told_of(false, relays)
    }

    /// Whether it was told of these of its region, or of others.
    fn told_of(&self, elsewhere: bool, relays: &[(&str, &Addresses)]) -> bool {
        let told = &self.told.borrow()[usize::from(elsewhere)];
        let told = told.iter().map(|(name, addresses)| (&**name, addresses));
        told.eq(relays.iter().copied())
    }
}

/// The relay, or one core of it, pushes, and says where it is reached.
fn push_from(relay: &Relay, core: Option<u8>, to: &Server, reached: Addresses) -> Pushing {
    let relay_there = CoreRelay {
        name: relay.name.to_string(),
        core,
        addresses: reached,
    };
    let told = Rc::new(RefCell::new([BTreeMap::new(), BTreeMap::new()]));
    let telling = told.clone();
    let endpoint = Endpoint::client(loopback()).unwrap();
    let task = spawn_local(push_to(
        relay.feed.clone(),
        relay_there,
        endpoint.clone(),
        relay.config.clone(),
        to.pushed,
        "localhost".to_string(),
        move |relays: Vec<NamedRelay>| {
            let mut told = [BTreeMap::new(), BTreeMap::new()];
            for relay in relays {
                let told = &mut told[usize::from(relay.elsewhere)];
                let before = told.insert(relay.name, (*relay.addresses).clone());
                assert!(before.is_none(), "each once");
            }
            *telling.borrow_mut() = told;
        },
    ));
    Pushing {
        endpoint,
        _task: task,
        told,
    }
}

fn addresses(internal: &[&str], public: &[&str]) -> Addresses {
    let parse = |texts: &[&str]| texts.iter().map(|text| text.parse().unwrap()).collect();
    Addresses {
        internal: parse(internal),
        public: parse(public),
    }
}

/// With a device comes where its core relay is reached: in its own region
/// internally too, in another one only publicly. Every server hears when
/// that changes, also while the relay's older push still runs.
#[tokio::test]
async fn every_region_knows_where_a_core_relay_is_reached() {
    run(async {
        let two = Two::new().await;
        let w2 = Relay::new(&two.network, "w2");
        w2.feed.arrived(&device(9_000), 10, 1);
        let reached = |server: &Server| {
            let located = server.server.locate(&device(9_000))?;
            Some((*located.addresses).clone())
        };
        let first = push_from(
            &w2,
            None,
            &two.west,
            addresses(&["0.0.0.0:17443"], &["203.0.113.10:17443"]),
        );
        until(|| reached(&two.east).is_some()).await;
        let here = addresses(&["127.0.0.1:17443"], &["203.0.113.10:17443"]);
        assert_eq!(reached(&two.west), Some(here.clone()));
        let public = addresses(&[], &["203.0.113.10:17443"]);
        assert_eq!(reached(&two.east), Some(public));
        let filled = Server::start(&two.network, "west2", &[two.west.pushed], LONG);
        until(|| reached(&filled) == Some(here.clone())).await;

        let again = push_from(
            &w2,
            None,
            &two.west,
            addresses(&["10.0.1.10:17443"], &["[2001:db8::a]:17443"]),
        );
        let public = addresses(&[], &["[2001:db8::a]:17443"]);
        until(|| reached(&two.east) == Some(public.clone())).await;
        let here = addresses(&["10.0.1.10:17443"], &["[2001:db8::a]:17443"]);
        assert_eq!(reached(&two.west), Some(here.clone()));
        until(|| reached(&filled) == Some(here.clone())).await;
        first.end();
        again.end();

        // What was last known of the relay is so with its addresses.
        two.west.end();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(reached(&two.east), Some(public));
    })
    .await;
}

/// A core relay is told which others its own region has, and where each is
/// reached, each once however many cores it has: those that push to the same
/// server, and those a neighbour filled it with. It hears of each that comes,
/// goes, or is reached elsewhere.
#[tokio::test]
async fn a_core_relay_is_told_of_the_others_of_its_region() {
    run(async {
        let two = Two::new().await;
        let nowhere = Addresses::default();
        let w2_at = addresses(&["10.0.1.2:17443"], &["203.0.113.2:17443"]);
        let w3_at = addresses(&["10.0.1.3:17443"], &[]);
        let (w2, w3) = (
            Relay::new(&two.network, "w2"),
            Relay::new(&two.network, "w3"),
        );
        let cores = [0, 1].map(|core| push_from(&w2, Some(core), &two.west, w2_at.clone()));
        for core in &cores {
            until(|| core.knows(&[("w1", &nowhere), ("w2", &w2_at)])).await;
        }
        // West's neighbour has w1 and w2 from west only.
        let filled = Server::start(&two.network, "west2", &[two.west.pushed], LONG);
        let there = push_from(&w3, None, &filled, w3_at.clone());
        let all = [("w1", &nowhere), ("w2", &w2_at), ("w3", &w3_at)];
        until(|| there.knows(&all)).await;

        let here = push_from(&w3, None, &two.west, w3_at.clone());
        for pushing in [&cores[0], &cores[1], &here] {
            until(|| pushing.knows(&all)).await;
        }
        let moved = addresses(&["10.0.1.33:17443"], &[]);
        let again = push_from(&w3, None, &two.west, moved.clone());
        until(|| cores[0].knows(&[("w1", &nowhere), ("w2", &w2_at), ("w3", &moved)])).await;

        // One core gone is not the relay gone.
        cores[1].end();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let both = [("w1", &nowhere), ("w2", &w2_at), ("w3", &moved)];
        assert!(again.knows(&both), "{:?}", again.told.borrow());
        cores[0].end();
        until(|| again.knows(&[("w1", &nowhere), ("w3", &moved)])).await;
        until(|| there.knows(&[("w1", &nowhere), ("w3", &w3_at)])).await;
    })
    .await;
}

/// A core relay is told of those of the other regions too, as such, and
/// where each is reached from there; of each that comes, goes, or is reached
/// elsewhere, and of none any more that is only last known.
#[tokio::test]
async fn a_core_relay_is_told_of_those_of_other_regions() {
    run(async {
        let two = Two::new().await;
        let nowhere = Addresses::default();
        let here = push_from(
            &Relay::new(&two.network, "w2"),
            None,
            &two.west,
            nowhere.clone(),
        );
        until(|| here.told_of(true, &[("e1", &nowhere)])).await;
        until(|| here.knows(&[("w1", &nowhere), ("w2", &nowhere)])).await;

        let e2 = Relay::new(&two.network, "e2");
        let placed = |port: u16| {
            let public = format!("203.0.113.2:{port}");
            [
                addresses(&["10.0.2.2:17443"], &[&public]),
                addresses(&[], &[&public]),
            ]
        };
        let [reached, from_here] = placed(1);
        let first = push_from(&e2, None, &two.east, reached);
        until(|| here.told_of(true, &[("e1", &nowhere), ("e2", &from_here)])).await;
        let [reached, from_here] = placed(2);
        let again = push_from(&e2, None, &two.east, reached);
        until(|| here.told_of(true, &[("e1", &nowhere), ("e2", &from_here)])).await;
        again.end();
        first.end();
        until(|| here.told_of(true, &[("e1", &nowhere)])).await;

        // The way to the region is lost: its devices are last known.
        two.east.end();
        until(|| here.told_of(true, &[])).await;
        assert_eq!(two.west.knows(1_500), at("e1", 10));
        assert!(here.knows(&[("w1", &nowhere), ("w2", &nowhere)]));
    })
    .await;
}

/// A core relay that died and is back at once, elsewhere and with another
/// number of cores, is named where it is now, though the server has not
/// noticed the death yet.
#[tokio::test]
async fn a_core_relay_back_with_other_cores_is_named_where_it_is_now() {
    run(async {
        let network = Network::new();
        let west = Server::start(&network, "west", &[], LONG);
        let (w1, w2) = (Relay::new(&network, "w1"), Relay::new(&network, "w2"));
        let nowhere = Addresses::default();
        let ports = [1, 2, 3].map(|port| addresses(&[&format!("10.0.1.2:{port}")], &[]));
        let told = push_from(&w1, None, &west, nowhere.clone());
        let mut silent = Vec::new();
        for (port, cores) in ports
            .iter()
            .zip([vec![Some(0), Some(1)], vec![None], vec![Some(1)]])
        {
            for core in cores {
                silent.push(push_from(&w2, core, &west, port.clone()));
            }
            until(|| told.knows(&[("w1", &nowhere), ("w2", port)])).await;
        }
    })
    .await;
}

/// A core relay known from a neighbour only is named no more once the
/// neighbour has been gone for as long as it may fill.
#[tokio::test]
async fn a_core_relay_only_a_lost_neighbour_had_is_named_no_more() {
    run(async {
        let network = Network::new();
        let west = Server::start(&network, "west", &[], LONG);
        let (w1, w2) = (Relay::new(&network, "w1"), Relay::new(&network, "w2"));
        let nowhere = Addresses::default();
        let first = push_from(&w1, None, &west, nowhere.clone());
        until(|| first.knows(&[("w1", &nowhere)])).await;
        let mut filled = Server::start(&network, "west2", &[], LONG);
        // Notices within a second that nobody is there.
        let second = Duration::from_secs(1);
        let limits = moqt_quic::transport(4, 4, second, Some(second / 4)).unwrap();
        let leaf = network.leaf(ServerRole::LocationServer, "west2");
        let config = moqt_quic::server_client_config(
            network.roots(),
            limits,
            leaf.certificate.clone(),
            leaf.private_key(),
        );
        let filling = filled.server.fill_from(
            Endpoint::client(loopback()).unwrap(),
            config.unwrap(),
            vec![west.pushed],
            "localhost".to_string(),
            second,
        );
        filled.tasks.push(spawn_local(filling));
        let there = push_from(&w2, None, &filled, nowhere.clone());
        until(|| there.knows(&[("w1", &nowhere), ("w2", &nowhere)])).await;
        west.end();
        until(|| there.knows(&[("w2", &nowhere)])).await;
    })
    .await;
}

/// The list is for core relays only.
#[tokio::test]
async fn no_other_server_is_told_of_the_core_relays() {
    run(async {
        let network = Network::new();
        let west = Server::start(&network, "west", &[], LONG);
        for role in [ServerRole::CallServer, ServerRole::LocationServer] {
            let connection = Endpoint::client(loopback())
                .unwrap()
                .connect_with(network.shows(role, "x"), west.pushed, "localhost")
                .unwrap()
                .await
                .unwrap();
            let options = vec![moqt_quic::implementation_option()];
            let session = moqt_quic::Session::start(connection, Role::Client, options);
            let session = within(session).await.unwrap();
            let asked = session.subscribe(
                moqt::Namespace::new(["location-server", "every-core-relay"]),
                b"locations".to_vec(),
                moqt::Parameters::default(),
            );
            let refused = within(asked).await;
            assert!(
                matches!(&refused, Err(moqt_quic::Error::Refused(why))
                    if why.code == moqt::request_error::UNAUTHORIZED),
                "{role:?}: {:?}",
                refused.err()
            );
        }
    })
    .await;
}

/// A device behind a relay below in another region is reached through that
/// relay's core relay there.
#[tokio::test]
async fn a_chain_in_another_region_is_followed_to_its_top() {
    run(async {
        let two = Two::new().await;
        let entry = moqt_location::relay_entry(b"l1");
        let change = |device: &[u8], at: Option<&[u8]>| moqt_location::Change {
            device: device.to_vec(),
            connect_count: 10,
            here: true,
            at: at.map(<[u8]>::to_vec),
        };
        two.w1.feed.below_started(7);
        two.w1.feed.arrived(&entry, 10, 7);
        two.w1.feed.below(7, b"l1", &change(&device(8_000), None));
        until(|| two.east.knows(8_000) == at("w1", 10)).await;
        let located = two.east.server.locate(&device(8_000)).unwrap();
        assert_eq!(located.local.as_deref(), Some("l1"));
    })
    .await;
}

/// What a region was told it keeps when the other region's server is gone,
/// and the next one there has not heard of the relay yet: as last known,
/// until the device connects elsewhere, or its relay is told of again and
/// does not have it.
#[tokio::test]
async fn a_region_cut_off_is_last_known() {
    run(async {
        let network = Network::new();
        let west = ["west1", "west2"].map(|name| Server::start(&network, name, &[], LONG));
        let (w1, e1) = (Relay::new(&network, "w1"), Relay::new(&network, "e1"));
        for number in 0..1_000 {
            w1.feed.arrived(&device(number), 10, 1);
        }
        w1.push(&west[0]).await;
        let second = w1.push(&west[1]).await;
        for server in &west {
            until(|| server.server.stats().devices == 1_000).await;
        }
        let mut east = Server::start(&network, "east", &[], LONG);
        e1.push(&east).await;
        follow(
            &mut east,
            &network,
            &[&[west[0].pushed, west[1].pushed]],
            LONG,
        );
        until(|| !east.server.filling()).await;
        assert_eq!(east.server.stats().devices, 1_000);

        close(&second);
        until(|| west[1].server.stats().devices == 0).await;
        west[0].end();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(east.server.stats().devices, 1_000);
        e1.feed.arrived(&device(5), 20, 1);
        until(|| east.knows(5) == at("e1", 20)).await;
        w1.feed.departed(&device(5), 1);
        w1.feed.departed(&device(6), 1);
        assert_eq!(east.knows(6), at("w1", 10));

        w1.push(&west[1]).await;
        until(|| east.knows(6).is_none()).await;
        assert_eq!(east.server.stats().devices, 999);
        assert_eq!(east.knows(5), at("e1", 20));
        assert_eq!(east.knows(7), at("w1", 10));
    })
    .await;
}

/// A relay of another region that loses its location server there stays as
/// last known, without a gap. Once it is back, what left it meanwhile goes.
#[tokio::test]
async fn a_relay_lost_in_another_region_is_last_known_until_it_is_back() {
    run(async {
        let two = Two::new().await;
        close(&two.w1_pushes);
        until(|| two.west.knows(5).is_none()).await;
        two.w1.feed.departed(&device(6), 1);
        two.w1.feed.arrived(&device(5_000), 20, 1);
        // Only news of it could take them away; some other goes through.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(two.east.knows(5), at("w1", 10));
        assert_eq!(two.east.knows(6), at("w1", 10));
        assert_eq!(two.east.knows(5_000), None);

        two.w1.push(&two.west).await;
        within(async {
            while two.east.knows(6).is_some() {
                assert_eq!(two.east.knows(5), at("w1", 10));
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert_eq!(two.east.knows(5_000), at("w1", 20));
        assert_eq!(two.east.server.stats().devices, 2_000);
    })
    .await;
}

/// A server tells another region only what its own relays have: not what a
/// third region told it, so nothing goes round in circles.
#[tokio::test]
async fn what_another_region_told_is_not_passed_on() {
    run(async {
        let two = Two::new().await;
        let mut third = Server::start(&two.network, "south", &[], LONG);
        follow(&mut third, &two.network, &[&[two.east.pushed]], LONG);
        until(|| third.server.stats().devices == 1_000).await;
        two.w1.feed.arrived(&device(5_000), 20, 1);
        until(|| two.east.knows(5_000).is_some()).await;
        two.e1.feed.arrived(&device(5_001), 20, 1);
        until(|| third.knows(5_001).is_some()).await;
        assert_eq!(third.knows(5_000), None);
        assert_eq!(third.knows(5), None);
        assert_eq!(third.server.stats().devices, 1_001);
    })
    .await;
}

/// When all location servers of a region start again, none can fill the
/// other: another region tells them what it last knew of theirs, before
/// any relay is back. What a relay then says itself counts.
#[tokio::test]
async fn a_region_that_starts_again_is_told_what_another_knew_of_it() {
    run(async {
        let two = Two::new().await;
        two.east.end();
        // The others hold it as last known from now on.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut again = Server::start(&two.network, "east", &[], LONG);
        follow(&mut again, &two.network, &[&[two.west.pushed]], LONG);
        until(|| !again.server.filling()).await;
        assert_eq!(again.server.stats().devices, 2_000);
        assert_eq!(again.knows(5), at("w1", 10));
        assert_eq!(again.knows(1_005), at("e1", 10));

        two.e1.feed.departed(&device(1_006), 1);
        two.e1.feed.arrived(&device(5_000), 20, 1);
        two.e1.push(&again).await;
        until(|| again.knows(1_006).is_none()).await;
        assert_eq!(again.knows(1_005), at("e1", 10));
        assert_eq!(again.knows(5_000), at("e1", 20));
        assert_eq!(again.server.stats().devices, 2_000);

        // The other region follows it again, and is told the same.
        let mut west = two.west;
        follow(&mut west, &two.network, &[&[again.pushed]], LONG);
        until(|| west.knows(5_000).is_some()).await;
        until(|| west.knows(1_006).is_none()).await;
        assert_eq!(west.knows(1_005), at("e1", 10));
        assert_eq!(west.server.stats().devices, 2_000);
    })
    .await;
}

/// Until every region has told it its devices, a server answers "busy" for
/// one it does not know, but no longer than it is given.
#[tokio::test]
async fn a_server_is_busy_until_every_region_has_told_it() {
    run(async {
        let network = Network::new();
        let west = Server::start(&network, "west", &[], LONG);
        let w1 = Relay::new(&network, "w1");
        w1.feed.arrived(&device(5), 10, 1);
        w1.push(&west).await;
        until(|| west.knows(5).is_some()).await;
        let away = Endpoint::client(loopback()).unwrap();
        let nobody = away.local_addr().unwrap();

        let mut told = Server::start(&network, "east1", &[], LONG);
        follow(&mut told, &network, &[&[nobody, west.pushed]], LONG);
        assert!(told.server.filling());
        until(|| !told.server.filling()).await;
        let mut cut_off = Server::start(&network, "east2", &[], LONG);
        let regions: [&[_]; 2] = [&[west.pushed], &[nobody]];
        follow(&mut cut_off, &network, &regions, Duration::from_secs(2));
        until(|| cut_off.knows(5).is_some()).await;
        assert!(cut_off.server.filling());

        let endpoint = Endpoint::client(loopback()).unwrap();
        for (server, answer) in [(&told, Answer::NotFound), (&cut_off, Answer::Busy)] {
            let asker = asker(&network, &endpoint, &[server]);
            let device = device(6);
            let asked = asker.lookup(&device, Duration::ZERO);
            assert_eq!(within(asked).await, Ok(answer));
        }
        until(|| !cut_off.server.filling()).await;
    })
    .await;
}

/// A region counts once, also when its next server tells it all again: the
/// server stays busy for the devices of one that has not told it anything.
#[tokio::test]
async fn a_region_that_tells_again_does_not_count_for_another() {
    run(async {
        let network = Network::new();
        let west = ["west1", "west2"].map(|name| Server::start(&network, name, &[], LONG));
        let w1 = Relay::new(&network, "w1");
        w1.feed.arrived(&device(5), 10, 1);
        for server in &west {
            w1.push(server).await;
            until(|| server.knows(5).is_some()).await;
        }
        let away = Endpoint::client(loopback()).unwrap();
        let nobody = away.local_addr().unwrap();
        let mut east = Server::start(&network, "east", &[], LONG);
        let regions: [&[_]; 2] = [&[west[0].pushed, west[1].pushed], &[nobody]];
        follow(&mut east, &network, &regions, LONG);
        until(|| east.knows(5).is_some()).await;
        // What comes once the list is known comes behind its end.
        w1.feed.arrived(&device(6), 10, 1);
        until(|| east.knows(6).is_some()).await;

        // The relay is connected to both, the follower to one of them.
        let followed = |server: &Server| server.endpoints[0].open_connections() == 2;
        let first = usize::from(followed(&west[1]));
        assert!(followed(&west[first]));
        west[first].end();
        until(|| followed(&west[1 - first])).await;
        for number in [7, 8] {
            w1.feed.arrived(&device(number), 10, 1);
            until(|| east.knows(number).is_some()).await;
        }
        assert!(east.server.filling());
    })
    .await;
}

/// A new server that its neighbour fills has the other regions' devices
/// too, at once, and follows those regions itself from then on.
#[tokio::test]
async fn a_new_server_gets_the_other_regions_from_its_neighbour() {
    run(async {
        let two = Two::new().await;
        let away = Endpoint::client(loopback()).unwrap();
        let nobody = away.local_addr().unwrap();
        // It reaches no other region itself.
        let mut new = Server::start(&two.network, "east2", &[two.east.pushed], LONG);
        follow(&mut new, &two.network, &[&[nobody]], LONG);
        until(|| !new.server.filling()).await;
        assert_eq!(new.server.stats().devices, 2_000);
        assert_eq!(new.knows(5), at("w1", 10));
        // The relay of its own region pushes to it: the neighbour is done.
        two.e1.push(&new).await;
        until(|| new.tasks[0].is_finished()).await;
        assert_eq!(new.knows(5), at("w1", 10));

        // This one does.
        let mut new = Server::start(&two.network, "east3", &[two.east.pushed], LONG);
        follow(&mut new, &two.network, &[&[two.west.pushed]], LONG);
        until(|| !new.server.filling()).await;
        two.w1.feed.arrived(&device(5_000), 20, 1);
        two.w1.feed.departed(&device(5), 1);
        until(|| new.knows(5_000) == at("w1", 20)).await;
        until(|| new.knows(5).is_none()).await;
        assert_eq!(new.server.stats().devices, 2_000);
    })
    .await;
}

/// A relay that pushes here is believed itself, whatever another region
/// says of a relay of that name.
#[tokio::test]
async fn a_relay_that_pushes_here_is_believed_over_another_region() {
    run(async {
        let two = Two::new().await;
        let same = Relay::new(&two.network, "e1");
        same.feed.arrived(&device(7_000), 10, 1);
        same.push(&two.west).await;
        until(|| two.west.knows(7_000).is_some()).await;
        two.w1.feed.arrived(&device(7_001), 10, 1);
        until(|| two.east.knows(7_001).is_some()).await;
        assert_eq!(two.east.knows(7_000), None);
        assert_eq!(two.east.knows(1_005), at("e1", 10));
    })
    .await;
}

/// A server that its neighbour is still filling does not tell another region
/// of the few relays it has: the asker turns to the neighbour. Once every
/// relay pushes to it itself, it does.
#[tokio::test]
async fn a_server_being_filled_leaves_the_other_regions_to_its_neighbour() {
    run(async {
        let network = Network::new();
        let old = Server::start(&network, "west1", &[], LONG);
        let w1 = Relay::new(&network, "w1");
        w1.feed.arrived(&device(5), 10, 1);
        w1.push(&old).await;
        until(|| old.knows(5).is_some()).await;
        let new = Server::start(&network, "west2", &[old.pushed], LONG);
        until(|| !new.server.filling()).await;

        let mut east = Server::start(&network, "east", &[], LONG);
        follow(&mut east, &network, &[&[new.pushed]], LONG);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(east.server.filling());
        assert_eq!(east.knows(5), None);
        w1.push(&new).await;
        until(|| !east.server.filling()).await;
        assert_eq!(east.knows(5), at("w1", 10));
    })
    .await;
}

/// What it costs a location server to tell every core relay of a large
/// region of one more: until all know, its thread's CPU, and the longest that
/// thread was away from a 1 ms timer.
/// `RELAYS=1000 cargo test --release -p moqt-location --test regions
/// measure_one_more_core_relay -- --ignored --nocapture`
#[test]
#[ignore]
fn measure_one_more_core_relay() {
    let count: usize = std::env::var("RELAYS").map_or(1_000, |count| count.parse().unwrap());
    let network = Network::new();
    let (address, pushed) = std::sync::mpsc::channel();
    let longest = std::sync::atomic::AtomicU64::new(0);
    let over = std::sync::atomic::AtomicBool::new(false);
    let order = std::sync::atomic::Ordering::Relaxed;
    let on_a_thread = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    std::thread::scope(|threads| {
        threads.spawn(|| {
            on_a_thread().block_on(run(async {
                let server = Server::start(&network, "ls", &[], LONG);
                let thread = std::fs::read_link("/proc/thread-self").unwrap();
                let usage = std::path::Path::new("/proc").join(thread).join("schedstat");
                address.send((server.pushed, usage)).unwrap();
                while !over.load(order) {
                    let before = std::time::Instant::now();
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    longest.fetch_max(before.elapsed().as_micros() as u64, order);
                }
            }));
        });
        on_a_thread().block_on(run(async {
            let (to, usage) = pushed.recv().unwrap();
            let cpu = || -> f64 {
                let usage = std::fs::read_to_string(&usage).unwrap();
                usage.split(' ').next().unwrap().parse::<f64>().unwrap() / 1e6
            };
            let endpoint = Endpoint::client(loopback()).unwrap();
            let told = Rc::new(RefCell::new(vec![0; count + 5]));
            let come = |number: usize| {
                let name = format!("relay-{number:04}");
                let telling = told.clone();
                spawn_local(push_to(
                    moqt_location::Feed::new(),
                    CoreRelay {
                        name: name.clone(),
                        core: None,
                        addresses: addresses(&["10.0.1.10:17443"], &["203.0.113.10:17443"]),
                    },
                    endpoint.clone(),
                    network.shows(ServerRole::CoreRelay, &name),
                    to,
                    "localhost".to_string(),
                    move |relays: Vec<NamedRelay>| telling.borrow_mut()[number] = relays.len(),
                ))
            };
            let all_know = |relays: usize| {
                let told = told.clone();
                async move {
                    while told.borrow()[..relays].iter().any(|told| *told != relays) {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                }
            };
            let one_more = (count..count + 5).map(|number| ("one more", number..number + 1));
            for (what, range) in std::iter::once(("all come", 0..count)).chain(one_more) {
                let end = range.end;
                longest.store(0, order);
                let (started, used) = (std::time::Instant::now(), cpu());
                for number in range {
                    come(number);
                }
                all_know(end).await;
                println!(
                    "RESULT {what}: {end} relays, all know after {:.0} ms, server {:.1} ms CPU, \
                     longest pause {:.1} ms",
                    started.elapsed().as_secs_f64() * 1e3,
                    cpu() - used,
                    longest.load(order) as f64 / 1e3,
                );
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            over.store(true, order);
        }));
    });
}

/// A device moves from one region to a second, which a third is cut off
/// from, and leaves. The third hears from the first that the device is not
/// there any more: the first kept that to itself, as it had the device in
/// the second by then.
#[tokio::test]
async fn a_region_that_missed_a_move_hears_that_the_device_left() {
    run(async {
        let two = Two::new().await;
        let mut south = Server::start(&two.network, "south", &[], LONG);
        let s1 = Relay::new(&two.network, "s1");
        s1.push(&south).await;
        follow(&mut south, &two.network, &[&[two.west.pushed]], LONG);
        until(|| south.knows(5) == at("w1", 10)).await;
        two.e1.feed.arrived(&device(5), 20, 1);
        until(|| two.west.knows(5) == at("e1", 20)).await;
        two.w1.feed.departed(&device(5), 1);
        until(|| south.knows(5).is_none()).await;
        assert_eq!(two.west.knows(5), at("e1", 20));
        assert_eq!(two.east.knows(5), at("e1", 20));
    })
    .await;
}
