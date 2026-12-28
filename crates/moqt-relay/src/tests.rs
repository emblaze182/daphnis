use crate::below::RELAY_ENTRY;
use crate::drain::{session_uri, DrainTo, SESSION_URI_MAX};
use crate::peers::Locator;
use crate::sessions::{request, run_session, session, Pace};
use crate::subscribe::subscribe;
use crate::tracks::{cover_of, crossing, Cover, Downstream, State, Status, TrackName, Waiting};
use crate::{Hub, Limits, Names, Relay};
use moqt::session::Role;
use moqt::{Location, Namespace, ObjectDatagram, Parameters};
use moqt_location::Addresses;
use moqt_quic::{Error, Session};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tokio::task::spawn_local;
use tokio::time::Instant;

/// The size of what an async function of five arguments returns.
fn returned_size5<A, B, C, D, E, R>(_: fn(A, B, C, D, E) -> R) -> usize {
    std::mem::size_of::<R>()
}

/// The same, of six.
fn returned_size6<A, B, C, D, E, F, R>(_: fn(A, B, C, D, E, F) -> R) -> usize {
    std::mem::size_of::<R>()
}

/// The same, of three.
fn returned_size3<A, B, C, R>(_: fn(A, B, C) -> R) -> usize {
    std::mem::size_of::<R>()
}

/// The system's allocator, counting the allocations of each thread,
/// so a test, which runs on a thread of its own, sees only its own.
struct Counting;

thread_local! {
    static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
}

fn allocations() -> u64 {
    ALLOCATIONS.with(Cell::get)
}

fn counted() {
    // A thread that ends may still allocate after its count is gone.
    let _ = ALLOCATIONS.try_with(|count| count.set(count.get() + 1));
}

// SAFETY: every call goes on to the system allocator unchanged; only
// a count is kept, in a thread-local that never allocates.
unsafe impl std::alloc::GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        counted();
        // SAFETY: the caller's promises for `layout` hold for System.
        unsafe { std::alloc::System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        // SAFETY: `ptr` came from System with `layout`, as all go there.
        unsafe { std::alloc::System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: std::alloc::Layout, new_size: usize) -> *mut u8 {
        counted();
        // SAFETY: as in `dealloc`, and the caller's promises for
        // `new_size` hold for System.
        unsafe { std::alloc::System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// A datagram is passed on through the core's buffer: once that has
/// grown, it takes one allocation, the bytes its subscribers are sent.
#[test]
fn a_datagram_is_passed_on_with_one_allocation() {
    let hub = Hub::default();
    let uplink = (1, 5);
    {
        let mut state = hub.state.borrow_mut();
        let name = (
            Namespace::new(["xx", "acme", "call", "b"]),
            b"talk".to_vec(),
        );
        let id = state.add_track(name, Status::Pending);
        state.tracks.get_mut(&id).unwrap().uplink = Some(uplink);
        state.uplinks.insert(uplink, id);
    }
    let payload = [7; 160];
    let datagrams: Vec<Vec<u8>> = (0..2)
        .map(|group| {
            let mut datagram = Vec::new();
            ObjectDatagram {
                track_alias: uplink.1,
                group,
                object: 0,
                priority: Some(128),
                properties: None,
                end_of_group: false,
                content: moqt::ObjectContent::Payload(&payload),
            }
            .encode(&mut datagram)
            .unwrap();
            datagram
        })
        .collect();
    // The first begins the track's voice, and the buffer grows.
    hub.datagram(uplink.0, &datagrams[0]).unwrap();
    let before = allocations();
    hub.datagram(uplink.0, &datagrams[1]).unwrap();
    assert_eq!(allocations() - before, 1);
    assert_eq!(hub.datagrams_in.get(), 2);
}

/// A request is served in a task of its own for as long as it lasts, a
/// device's SUBSCRIBE for the device's whole session: the task holds
/// what a SUBSCRIBE needs and the request's own few hundred bytes, never
/// what a larger kind of request would need.
#[test]
fn a_request_holds_no_more_than_a_subscribe_needs() {
    let request = returned_size6(request);
    let subscribe = returned_size5(subscribe);
    assert!(
        request <= subscribe + 1024,
        "a request holds {request} B, a SUBSCRIBE needs {subscribe} B"
    );
}

/// A session's task lasts as long as the device stays: it holds what a
/// running session needs and the session's own few hundred bytes, never
/// what a rare path, as a redirect, would need.
#[test]
fn a_session_holds_little_more_than_its_run() {
    let session = returned_size3(session);
    let run = returned_size5(run_session);
    assert!(
        session <= run + 1024,
        "a session holds {session} B, its run needs {run} B"
    );
}

/// At 1,000 new connections a second: 100 at once at most, then one a
/// millisecond; idle seconds give back no more than the 100. At 5 a
/// second, one at once, then one each 200 ms.
#[test]
fn the_handshakes_a_second_come_evenly() {
    let mut pace = Pace::default();
    let start = Instant::now();
    let taken = |pace: &mut Pace, rate: u64, at: Instant, tries: usize| {
        (0..tries).filter(|_| pace.admit(rate, at)).count()
    };
    assert_eq!(taken(&mut pace, 1_000, start, 150), 100);
    let later = start + Duration::from_millis(10);
    assert_eq!(taken(&mut pace, 1_000, later, 50), 10);
    let idle = start + Duration::from_secs(2);
    assert_eq!(taken(&mut pace, 1_000, idle, 500), 100);
    // Under one a tenth of a second, one at once.
    let mut slow = Pace::default();
    assert_eq!(taken(&mut slow, 5, start, 3), 1);
    assert!(!slow.admit(5, start + Duration::from_millis(100)));
    assert!(slow.admit(5, start + Duration::from_millis(200)));
}

fn place(name: &str, v4: Option<&str>, v6: Option<&str>, core: Option<u64>) -> director::Place {
    director::Place {
        address: v4.map(|address| address.parse().unwrap()),
        address6: v6.map(|address| address.parse().unwrap()),
        name: name.to_string(),
        core,
    }
}

/// A GOAWAY names a relay as MoQT draft 23 has a URI: its address and
/// port in the authority, brackets only around an IPv6 host, the
/// certificate's name and the core in the query; never longer than
/// devices take.
#[test]
fn a_goaway_names_a_relay_as_the_draft_has_it() {
    let both = place(
        "c2.core-relay.relay-net",
        Some("203.0.113.2:17443"),
        Some("[2001:db8::2]:17443"),
        Some(3),
    );
    assert_eq!(
        session_uri(&both, both.address6.unwrap()).unwrap(),
        b"moqt://[2001:db8::2]:17443?n=c2.core-relay.relay-net&c=3"
    );
    assert_eq!(
        session_uri(&both, both.address.unwrap()).unwrap(),
        b"moqt://203.0.113.2:17443?n=c2.core-relay.relay-net&c=3"
    );
    let one = place("k4.relay.relay-net", Some("203.0.113.4:17443"), None, None);
    assert_eq!(
        session_uri(&one, one.address.unwrap()).unwrap(),
        b"moqt://203.0.113.4:17443?n=k4.relay.relay-net"
    );
    // The longest name a certificate label takes, with the longest
    // address and a core, fits; a network name long enough does not.
    let v6: SocketAddr = "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535"
        .parse()
        .unwrap();
    let longest = place(
        &format!("{}.core-relay.relay-net", "n".repeat(63)),
        None,
        Some(&v6.to_string()),
        Some(255),
    );
    assert!(session_uri(&longest, v6).unwrap().len() <= SESSION_URI_MAX);
    let too_long = place(
        &format!("c1.core-relay.{}", "n".repeat(200)),
        None,
        Some(&v6.to_string()),
        Some(255),
    );
    assert_eq!(session_uri(&too_long, v6), None);
}

/// IPv6 first: a session from a global IPv6 address is sent to each
/// relay's IPv6 address where it has one; any other session to its
/// IPv4 address; a family no relay has, to the other.
#[test]
fn a_session_from_a_global_ipv6_address_is_sent_to_ipv6_any_other_to_ipv4() {
    let c2 = place(
        "c2.core-relay.relay-net",
        Some("203.0.113.2:17443"),
        Some("[2001:db8::2]:17443"),
        None,
    );
    let c3 = place(
        "c3.core-relay.relay-net",
        Some("203.0.113.3:17443"),
        None,
        None,
    );
    let c4 = place(
        "c4.core-relay.relay-net",
        None,
        Some("[2001:db8::4]:17443"),
        None,
    );
    let at = |place: &director::Place, v6: bool| {
        let address = if v6 { place.address6 } else { place.address };
        session_uri(place, address.unwrap()).unwrap()
    };
    let to = DrainTo::from_places(&[&c2, &c3, &c4]);
    let from = |address: &str| to.for_peer(address.parse().unwrap()).to_vec();
    assert_eq!(from("2a01:4f8::1"), [at(&c2, true), at(&c4, true)]);
    let v4 = [at(&c2, false), at(&c3, false)];
    // IPv4, IPv4 through a dual-stack socket, link-local, unique local.
    for address in ["198.51.100.9", "::ffff:198.51.100.9", "fe80::1", "fd00::1"] {
        assert_eq!(from(address), v4, "{address}");
    }
    let only_v6 = DrainTo::from_places(&[&c4]);
    assert_eq!(
        only_v6.for_peer("198.51.100.9".parse().unwrap()),
        [at(&c4, true)]
    );
    let only_v4 = DrainTo::from_places(&[&c3]);
    assert_eq!(
        only_v4.for_peer("2a01:4f8::1".parse().unwrap()),
        [at(&c3, false)]
    );
    // `--drain-to` as given, for every session.
    let given = DrainTo::given(b"moqt://192.0.2.9:17443".to_vec());
    assert_eq!(
        given.for_peer("2a01:4f8::1".parse().unwrap()),
        [b"moqt://192.0.2.9:17443".to_vec()]
    );
    assert_eq!(
        given.for_peer("198.51.100.9".parse().unwrap()),
        [b"moqt://192.0.2.9:17443".to_vec()]
    );
    assert!(DrainTo::default().is_empty());
}

/// Sessions that gave one name are siblings; each finds the others in
/// one lookup, whatever the number of other names.
#[test]
fn sessions_by_name_find_their_siblings() {
    let mut names = Names::default();
    for session in 0..10_000u64 {
        names.insert(session, format!("dev{session}").into_bytes());
    }
    assert_eq!(names.siblings(7), Some(HashSet::new()));
    // A device that moves make before break: a second session.
    names.insert(20_000, b"dev7".to_vec());
    assert_eq!(names.siblings(7), Some(HashSet::from([20_000])));
    assert_eq!(names.siblings(20_000), Some(HashSet::from([7])));
    // The old one ends.
    names.remove(7);
    assert_eq!(names.siblings(20_000), Some(HashSet::new()));
    assert_eq!(names.siblings(7), None);
    // A session that gave no name has none.
    assert_eq!(names.siblings(30_000), None);
    // A session named anew leaves its old name's siblings.
    names.insert(20_001, b"dev8".to_vec());
    names.insert(20_001, b"dev9".to_vec());
    assert_eq!(names.siblings(8), Some(HashSet::new()));
    assert_eq!(names.siblings(9), Some(HashSet::from([20_001])));
    assert_eq!(names.get(20_001), Some(&b"dev9".to_vec()));
    names.remove(20_001);
    names.remove(9);
    assert!(!names.by_name.contains_key(b"dev9".as_slice()));
}

/// A moving track switches to its new uplink without waiting
/// for its first object there (`QUIET_SWITCH`), and objects then keep
/// coming on the old one while the new one, slow to start, brings the
/// same ones again: each must still be passed on once.
#[test]
fn a_track_that_switched_before_its_new_uplink_spoke_passes_each_object_once() {
    let mut state = State::default();
    let name = (
        Namespace::new(["xx", "acme", "call", "b"]),
        b"talk".to_vec(),
    );
    let id = state.add_track(name, Status::Pending);
    let (old, new) = ((1, 7), (2, 9));
    {
        let mut track = state.tracks.get_mut(&id).unwrap();
        track.uplink = Some(old);
        track.source = Some(old.0);
        track.incoming = Some(new);
        track.moving = Some(Rc::new(Notify::new()));
    }
    let mut passed: BTreeMap<u64, u32> = BTreeMap::new();
    let mut bring = |state: &mut State, uplink: (u64, u64), group: u64| {
        let at = Location { group, object: 0 };
        let (taken, track) = state.tracks.take(id, uplink, at).unwrap();
        if taken {
            if track.largest < Some(at) {
                track.largest = Some(at);
            }
            *passed.entry(group).or_insert(0) += 1;
        }
    };
    for group in 0..10 {
        bring(&mut state, old, group);
    }
    // Nothing on the new uplink in time: the track switches anyway.
    state.tracks.get_mut(&id).unwrap().switch(None);
    // The old uplink goes on; the new one starts late, behind it.
    for group in 10..20 {
        bring(&mut state, old, group);
    }
    for group in 15..30 {
        bring(&mut state, new, group);
        bring(&mut state, old, group + 5);
    }
    for group in 30..35 {
        bring(&mut state, new, group);
    }
    let twice: Vec<u64> = passed
        .iter()
        .filter(|(_, n)| **n > 1)
        .map(|(g, _)| *g)
        .collect();
    assert!(twice.is_empty(), "passed twice: {twice:?}");
    assert_eq!(passed.len(), 35, "lost: {passed:?}");
}

/// What a track passes on, in order, of what its uplinks bring: groups
/// 0 to 18 on the old one, then `brought`, the first on the new one
/// switching the track over. An uplink that brings none ends.
fn passed_on_a_move(brought: &[((u64, u64), Option<u64>)]) -> Vec<u64> {
    let relay = Relay::new();
    let hub = &relay.hub;
    let name = (
        Namespace::new(["xx", "acme", "call", "b"]),
        b"talk".to_vec(),
    );
    let id = {
        let mut state = hub.state.borrow_mut();
        let id = state.add_track(name, Status::Pending);
        let mut track = state.tracks.get_mut(&id).unwrap();
        track.uplink = Some(OLD);
        track.source = Some(OLD.0);
        track.incoming = Some(NEW);
        track.moving = Some(Rc::new(Notify::new()));
        id
    };
    let mut passed = Vec::new();
    let before = (0..=18).map(|group| (OLD, Some(group)));
    for (uplink, group) in before.chain(brought.iter().copied()) {
        let Some(group) = group else {
            hub.source_ended(id, uplink, true);
            continue;
        };
        let at = Location { group, object: 0 };
        let mut state = hub.state.borrow_mut();
        let (taken, track) = state.tracks.take(id, uplink, at).unwrap();
        if taken {
            track.largest = track.largest.max(Some(at));
            passed.push(group);
        }
    }
    passed
}

const OLD: (u64, u64) = (1, 7);
const NEW: (u64, u64) = (2, 9);

/// On a path that has just become faster, packets overtake each other:
/// the new uplink brings objects from before its first one after it.
/// The old one brings them too, and each is passed on once.
#[test]
fn a_new_uplink_out_of_order_passes_each_object_once() {
    let brought = [
        (NEW, 26),
        (NEW, 27),
        (OLD, 19),
        (OLD, 20),
        (OLD, 21),
        (OLD, 22),
        (OLD, 23),
        (NEW, 24),
        (OLD, 24),
        (OLD, 25),
        (NEW, 25),
        (OLD, 26),
        (NEW, 28),
        (OLD, 27),
        (NEW, 29),
    ];
    let mut passed = passed_on_a_move(&brought.map(|(uplink, group)| (uplink, Some(group))));
    passed.sort_unstable();
    assert_eq!(passed, (0..30).collect::<Vec<u64>>());
}

/// The same when the old uplink ends, before the new one brings anything
/// or after: from then on nobody else brings those objects, and they are
/// passed on.
#[test]
fn a_new_uplink_out_of_order_loses_nothing_once_the_old_one_ended() {
    let new = |group| (NEW, Some(group));
    let before = [(OLD, None), new(26), new(24), new(18), new(25), new(27)];
    assert_eq!(passed_on_a_move(&before)[19..], [26, 24, 25, 27]);
    let after = [new(26), (OLD, None), new(24), new(18), new(25), new(27)];
    assert_eq!(passed_on_a_move(&after)[19..], [26, 24, 25, 27]);
}

/// What the old uplink had brought before it ended is not passed on
/// again when the new one brings it late.
#[test]
fn a_new_uplink_out_of_order_repeats_nothing_once_the_old_one_ended() {
    let new = |group| (NEW, Some(group));
    let old = |group| (OLD, Some(group));
    let brought = [new(26), old(19), old(24), (OLD, None), new(24), new(25)];
    assert_eq!(passed_on_a_move(&brought)[19..], [26, 19, 24, 25]);
}

/// A track that carried nothing switched before its new uplink brought
/// anything. A group the old one began since, of which no object came
/// yet, is not begun again by the new one.
#[test]
fn after_a_quiet_switch_a_group_begun_on_the_old_uplink_is_not_begun_again() {
    let relay = Relay::new();
    let mut state = relay.hub.state.borrow_mut();
    let name = (Namespace::new(["xx", "acme"]), b"talk".to_vec());
    let id = state.add_track(name, Status::Pending);
    let mut track = state.tracks.get_mut(&id).unwrap();
    track.uplink = Some(OLD);
    track.incoming = Some(NEW);
    track.switch(None);
    drop(track);
    let mut taken = |uplink, group| {
        let at = Location { group, object: 0 };
        state.tracks.take(id, uplink, at).unwrap().0
    };
    assert!(taken(OLD, 24));
    assert!(!taken(NEW, 24));
    assert!(taken(NEW, 25));
}

/// A track knows one retired uplink, so it must not move again
/// while the uplink it left first is still taken (`HopRules::drain`):
/// what that one brings late would pass unchecked. The second move
/// starts once the first uplink is dropped, and each object is passed
/// on once. Objects are found by their uplink as `Hub::datagram` finds
/// them.
#[test]
fn a_track_moved_twice_within_the_drain_passes_each_object_once() {
    let relay = Relay::new();
    let hub = &relay.hub;
    let name = (
        Namespace::new(["xx", "acme", "call", "b"]),
        b"talk".to_vec(),
    );
    let (first, second, third) = ((1, 7), (2, 9), (3, 4));
    let id = {
        let mut state = hub.state.borrow_mut();
        let id = state.add_track(name, Status::Pending);
        let mut track = state.tracks.get_mut(&id).unwrap();
        track.uplink = Some(first);
        track.source = Some(first.0);
        drop(track);
        state.uplinks.insert(first, id);
        id
    };
    let passed: RefCell<BTreeMap<u64, u32>> = RefCell::default();
    let bring = |uplink: (u64, u64), group: u64| {
        let mut state = hub.state.borrow_mut();
        let Some(&id) = state.uplinks.get(&uplink) else {
            return;
        };
        let at = Location { group, object: 0 };
        let (taken, track) = state.tracks.take(id, uplink, at).unwrap();
        if taken {
            if track.largest < Some(at) {
                track.largest = Some(at);
            }
            *passed.borrow_mut().entry(group).or_insert(0) += 1;
        }
    };
    for group in 0..10 {
        bring(first, group);
    }
    // The first move: the track switches at the second uplink's first
    // object, and the first uplink is taken on for the drain time.
    let moving = hub.begin_move(id).expect("the first move starts");
    assert!(moving.expect(hub, second));
    bring(second, 10);
    bring(first, 10);
    bring(second, 11);
    // A second move asked for before the drain time is over.
    let early = hub.begin_move(id);
    if let Some(early) = &early {
        early.expect(hub, third);
        bring(third, 12);
        bring(second, 12);
    }
    // Objects still on their way over the first uplink arrive now.
    bring(first, 11);
    bring(first, 12);
    let twice = || -> Vec<u64> {
        passed
            .borrow()
            .iter()
            .filter(|(_, n)| **n > 1)
            .map(|(g, _)| *g)
            .collect()
    };
    assert!(twice().is_empty(), "passed twice: {:?}", twice());
    assert!(early.is_none(), "no second move within the drain");
    // The drain time is over: the first uplink is dropped, as
    // `Move::finish` does, and the second move starts.
    {
        let mut state = hub.state.borrow_mut();
        let retired = state
            .tracks
            .get_mut(&id)
            .and_then(|mut track| track.retired.take());
        state.uplinks.remove(&retired.expect("retired").uplink);
    }
    let moving = hub.begin_move(id).expect("the second move starts");
    assert!(moving.expect(hub, third));
    bring(third, 12);
    bring(second, 12);
    bring(first, 12);
    bring(third, 13);
    assert!(twice().is_empty(), "passed twice: {:?}", twice());
    assert_eq!(passed.borrow().len(), 14, "lost: {passed:?}");
}

/// While a track moves, the end of its old uplink is left to
/// the move. A move that is then undone must not leave the track live
/// on that uplink, which is gone and which nothing watches any more.
#[test]
fn a_move_undone_after_its_old_uplink_ended_leaves_no_dead_track() {
    let relay = Relay::new();
    let hub = &relay.hub;
    let name = (
        Namespace::new(["xx", "acme", "call", "b"]),
        b"talk".to_vec(),
    );
    let (old, new) = ((1, 7), (2, 9));
    let id = {
        let mut state = hub.state.borrow_mut();
        let id = state.add_track(name, Status::Pending);
        let mut track = state.tracks.get_mut(&id).unwrap();
        track.uplink = Some(old);
        track.source = Some(old.0);
        drop(track);
        state.uplinks.insert(old, id);
        id
    };
    let moving = hub.begin_move(id).expect("the move starts");
    assert!(moving.expect(hub, new));
    // The old uplink's session goes away: left to the move.
    hub.source_ended(id, old, true);
    assert!(hub.state.borrow().tracks.get(&id).is_some());
    // The new subscription ends before its first object.
    moving.undo(hub);
    let state = hub.state.borrow();
    let left = state.tracks.get(&id).map(|track| track.uplink);
    // Nobody subscribed, so the track goes; with subscribers that
    // wait it would wait here again, as `source_gone` has it.
    assert_eq!(left, None, "the track is still on its old uplink");
    assert!(!state.uplinks.contains_key(&old));
    assert!(!state.uplinks.contains_key(&new));
}

/// A server's endpoint on loopback, a client's, and how the client
/// connects.
fn endpoints() -> (quinn::Endpoint, quinn::Endpoint, quinn::ClientConfig) {
    let issuer = device_auth::pki::Issuer::new("test").expect("issuer");
    let leaf = issuer
        .server_role(device_auth::ServerRole::CoreRelay, "c1", "localhost")
        .expect("leaf");
    let idle = Duration::from_secs(60);
    let server = quinn::Endpoint::server(
        moqt_quic::server_config(
            vec![leaf.certificate.clone()],
            leaf.private_key(),
            moqt_quic::transport(8, 8, idle, None).expect("transport"),
        )
        .expect("server config"),
        ([127, 0, 0, 1], 0).into(),
    )
    .expect("server");
    let mut roots = quinn::rustls::RootCertStore::empty();
    roots.add(issuer.certificate()).expect("root");
    let client = quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).expect("client");
    let config = moqt_quic::client_config(
        roots,
        moqt_quic::transport(8, 8, idle, None).expect("transport"),
    )
    .expect("client config");
    (server, client, config)
}

/// A peer is linked to from wherever it is first needed, as from a
/// request of a relay below, and those share one turn on the thread. Its
/// session has a place of its own: the calls to the peer waited behind
/// all those requests.
#[tokio::test]
async fn a_peer_is_served_apart_from_the_request_that_linked_to_it() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (server, client, config) = endpoints();
            let address = server.local_addr().expect("address");
            let relay = Relay::with_locations(Limits::default(), "c1");
            let roots = quinn::rustls::RootCertStore::empty();
            relay.set_locator(Locator {
                lookups: moqt_location::lookup::LookupClient::new(
                    client.clone(),
                    moqt_location::lookup::client_config(roots).expect("lookups"),
                    vec![address],
                    "localhost",
                ),
                own: None,
                endpoint: client,
                config,
                server_name: "localhost".to_string(),
                across: Vec::new(),
            });
            let addresses = Addresses {
                internal: vec![address],
                public: Vec::new(),
            };
            relay.hub.reached_at("c2", Arc::new(addresses));
            let accepting = spawn_local(async move {
                let connection = server.accept().await.expect("incoming").await;
                Session::start(connection.expect("accepted"), Role::Server, vec![]).await
            });
            let locator = relay.hub.locator.borrow().clone().expect("just set");
            let requests = tokio::task::LocalSet::new();
            let linking = relay.hub.peer(&locator, "c2", None, None);
            assert!(requests.run_until(linking).await.is_some());
            drop(requests);
            let peer = accepting.await.expect("runs").expect("setup");
            let asking =
                peer.subscribe(Namespace::new(["xx"]), b"t".to_vec(), Parameters::default());
            let answer = tokio::time::timeout(Duration::from_secs(5), asking).await;
            assert!(matches!(answer, Ok(Err(Error::Refused(_)))));
        })
        .await;
}

/// One session over loopback QUIC: the relay's end, and the other.
async fn session_pair() -> (Session, Session) {
    let (server, mut client, config) = endpoints();
    client.set_default_client_config(config);
    let address = server.local_addr().expect("address");
    let accepting = spawn_local(async move {
        let connection = server
            .accept()
            .await
            .expect("incoming")
            .await
            .expect("accepted");
        Session::start(connection, Role::Server, vec![])
            .await
            .expect("setup")
    });
    let connection = client
        .connect(address, "localhost")
        .expect("connect")
        .await
        .expect("connected");
    let other = Session::start(connection, Role::Client, vec![])
        .await
        .expect("setup");
    (accepting.await.expect("accepted"), other)
}

/// A call's track on `uplink`, which a subscriber on `session` waits
/// for: it waits here again when its source goes away.
fn waiting_call(hub: &Hub, uplink: (u64, u64), session: Session) -> u64 {
    let mut state = hub.state.borrow_mut();
    let name = (
        Namespace::new(["xx", "acme", "call", "b"]),
        b"talk".to_vec(),
    );
    let id = state.add_track(name, Status::Pending);
    let mut track = state.tracks.get_mut(&id).expect("added");
    track.uplink = Some(uplink);
    track.source = Some(uplink.0);
    track.subscribers.push(Downstream {
        session_id: 3,
        session,
        live: true,
        paused: false,
        waits: true,
        datagram_wait: 500,
        streams: Rc::new(Cell::new(0)),
        evicted: Rc::new(Notify::new()),
    });
    drop(track);
    state.uplinks.insert(uplink, id);
    id
}

/// An object at `group` on `uplink`, found and taken as
/// `Hub::datagram` does: counted in `passed` if passed on.
fn bring(hub: &Hub, passed: &RefCell<BTreeMap<u64, u32>>, uplink: (u64, u64), group: u64) {
    let mut state = hub.state.borrow_mut();
    let Some(&id) = state.uplinks.get(&uplink) else {
        return;
    };
    let at = Location { group, object: 0 };
    let (taken, track) = state.tracks.take(id, uplink, at).expect("the track");
    if taken {
        if track.largest < Some(at) {
            track.largest = Some(at);
        }
        *passed.borrow_mut().entry(group).or_insert(0) += 1;
    }
}

/// The answer of a track's new source, a relay that has it up to
/// `largest`, taken as `Upstream::run` does.
fn answered(hub: &Hub, id: u64, uplink: (u64, u64), largest: Option<u64>) {
    let mut state = hub.state.borrow_mut();
    let state = &mut *state;
    let mut track = state.tracks.get_mut(&id).expect("the track waits");
    track.source = Some(uplink.0);
    let largest = largest.map(|group| Location { group, object: 0 });
    track.answered(uplink, largest, true);
    drop(track);
    state.uplinks.insert(uplink, id);
}

/// A relay offers a track again on the session it just took it back on,
/// under the same alias, within the drain time: it is heard. Its first
/// object was taken for the point where the old source stops, and as
/// that was the same one, it and all after it were dropped.
#[tokio::test]
async fn a_track_offered_again_by_the_same_session_is_heard() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (session, _other) = session_pair().await;
            let relay = Relay::new();
            let hub = &relay.hub;
            let source = (1, 7);
            let id = waiting_call(hub, source, session);
            let passed: RefCell<BTreeMap<u64, u32>> = RefCell::default();
            for group in 0..5 {
                bring(hub, &passed, source, group);
            }
            hub.source_ended(id, source, true);
            answered(hub, id, source, Some(4));
            for group in 5..10 {
                bring(hub, &passed, source, group);
            }
            let passed = passed.borrow();
            let once: BTreeMap<u64, u32> = (0..10).map(|group| (group, 1)).collect();
            assert_eq!(*passed, once);
        })
        .await;
}

/// A track whose source went away is looked for anew, and the source
/// found may be behind the one it left: another core of this relay,
/// or a peer, that has it over a slower path. What passed on already
/// does not pass again when the new source brings it, nor when the
/// track moves on before the new source has caught up.
#[tokio::test]
async fn a_track_looked_for_anew_passes_nothing_twice_from_a_source_behind_the_old() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (session, _other) = session_pair().await;
            let relay = Relay::new();
            let hub = &relay.hub;
            let (old, new, next) = ((1, 7), (2, 9), (4, 5));
            let id = waiting_call(hub, old, session);
            let passed: RefCell<BTreeMap<u64, u32>> = RefCell::default();
            for group in 0..20 {
                bring(hub, &passed, old, group);
            }
            hub.source_ended(id, old, true);
            // Found where it has come up to group 14 only.
            answered(hub, id, new, Some(14));
            for group in 15..18 {
                bring(hub, &passed, new, group);
            }
            // It moves on at once, before the new source has caught up.
            let moving = hub.begin_move(id).expect("the move starts");
            assert!(moving.expect(hub, next));
            for group in 16..22 {
                bring(hub, &passed, next, group);
            }
            bring(hub, &passed, new, 18);
            bring(hub, &passed, new, 20);
            let twice: Vec<u64> = passed
                .borrow()
                .iter()
                .filter(|(_, count)| **count > 1)
                .map(|(group, _)| *group)
                .collect();
            assert!(twice.is_empty(), "passed twice: {twice:?}");
            assert_eq!(passed.borrow().len(), 22, "lost: {passed:?}");
        })
        .await;
}

/// What a source that went away brought is remembered for the drain
/// time only (`HopRules::drain`): a source found later that starts
/// its groups anew, as a device does after a restart, is taken.
#[tokio::test]
async fn a_track_looked_for_anew_takes_a_source_that_starts_anew_after_the_drain() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (session, _other) = session_pair().await;
            let relay = Relay::new();
            let hub = &relay.hub;
            let (old, new) = ((1, 7), (2, 9));
            let id = waiting_call(hub, old, session);
            let passed: RefCell<BTreeMap<u64, u32>> = RefCell::default();
            for group in 0..20 {
                bring(hub, &passed, old, group);
            }
            hub.source_ended(id, old, true);
            tokio::time::sleep(hub.drain() + Duration::from_millis(50)).await;
            answered(hub, id, new, None);
            for group in 0..5 {
                bring(hub, &passed, new, group);
            }
            let again = passed
                .borrow()
                .values()
                .filter(|count| **count == 2)
                .count();
            assert_eq!(again, 5, "taken: {passed:?}");
        })
        .await;
}

#[test]
fn a_relay_line_is_told_apart_as_the_location_service_writes_it() {
    assert_eq!(moqt_location::relay_entry(b""), RELAY_ENTRY);
}

/// Measurement, not run by default: what following departures costs a
/// relay per device leaving. Times `DEVICES` arrivals and
/// departures on a feed alone, as before, and on a relay's feed, which
/// looks among `WAITING` tracks waiting for other devices for those of
/// each device that left. `cargo test --release -p moqt-relay --lib --
/// --ignored --nocapture`
#[test]
#[ignore]
fn measure_departures() {
    let number = |name: &str, default: usize| {
        std::env::var(name)
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(default)
    };
    let devices = number("DEVICES", 200_000);
    let waiting = number("WAITING", 10_000);
    let names: Vec<Vec<u8>> = (0..devices)
        .map(|device| format!("xx/acme/site{}/d{device}", device % 100).into_bytes())
        .collect();
    let time = |feed: &moqt_location::Feed| {
        let started = std::time::Instant::now();
        for (session, name) in names.iter().enumerate() {
            feed.arrived(name, 1, session as u64);
        }
        for (session, name) in names.iter().enumerate() {
            feed.departed(name, session as u64);
        }
        started.elapsed().as_secs_f64() * 1e9 / devices as f64
    };
    // The waiting set alone: its index by device against the ordered
    // set, in time per track and memory.
    let rss = || {
        let statm = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
        let pages: u64 = statm
            .split_whitespace()
            .nth(1)
            .and_then(|pages| pages.parse().ok())
            .unwrap_or(0);
        pages * 4096
    };
    let tracks: Vec<TrackName> = (0..waiting)
        .map(|track| {
            (
                Namespace::new(["xx", "acme", "site", &format!("d{track}")]),
                b"in".to_vec(),
            )
        })
        .collect();
    let before = rss();
    let started = std::time::Instant::now();
    let mut ordered = BTreeSet::new();
    for name in &tracks {
        ordered.insert(name.clone());
    }
    let ordered_ns = started.elapsed().as_secs_f64() * 1e9 / waiting as f64;
    let ordered_bytes = rss().saturating_sub(before) / waiting as u64;
    // The index alone, built while the ordered set is kept, so it
    // reuses no memory the set freed.
    let before = rss();
    let mut index: HashMap<u64, u32> = HashMap::new();
    for name in &tracks {
        *index.entry(Waiting::of(&name.0)).or_default() += 1;
    }
    let index_bytes = rss().saturating_sub(before) / waiting as u64;
    drop((ordered, index));
    let mut indexed = Waiting::default();
    let started = std::time::Instant::now();
    for name in &tracks {
        indexed.insert(name.clone());
    }
    let indexed_ns = started.elapsed().as_secs_f64() * 1e9 / waiting as f64;
    let started = std::time::Instant::now();
    for name in &tracks {
        indexed.remove(name);
    }
    let removed_ns = started.elapsed().as_secs_f64() * 1e9 / waiting as f64;
    println!(
        "RESULT waiting={waiting} insert_ordered_ns={ordered_ns:.0} insert_indexed_ns={indexed_ns:.0} remove_indexed_ns={removed_ns:.0} bytes_ordered={ordered_bytes} bytes_index={index_bytes}"
    );
    drop(indexed);

    let relay = Relay::with_locations(Limits::default(), "c1");
    {
        let mut state = relay.hub.state.borrow_mut();
        for track in 0..waiting {
            let name = (
                Namespace::new(["xx", "acme", "other", &format!("w{track}")]),
                b"to-a".to_vec(),
            );
            state.add_track(name.clone(), Status::Waiting);
            state.waiting.insert(name);
        }
    }
    let following = relay.hub.locations.as_ref().expect("named").feed.clone();
    for round in 0..3 {
        let plain = time(&moqt_location::Feed::new());
        let hooked = moqt_location::Feed::new();
        hooked.on_departure(|_| {});
        let hook_only = time(&hooked);
        let followed = time(&following);
        println!(
            "RESULT round={round} devices={devices} waiting={waiting} plain_ns={plain:.0} hook_only_ns={hook_only:.0} following_ns={followed:.0}"
        );
    }
}

/// A core relay named again is asked as a whole, though one of its cores
/// is asked still: the search for another core may have ended while no
/// location server named the relay.
#[tokio::test]
async fn a_core_relay_named_again_is_asked_on_every_core() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let relay = Relay::with_locations(Limits::default(), "c1");
            let issuer = device_auth::pki::Issuer::new("test").expect("issuer");
            let mut roots = quinn::rustls::RootCertStore::empty();
            roots.add(issuer.certificate()).expect("root");
            let transport = moqt_quic::transport(8, 8, Duration::from_secs(60), None);
            let config = moqt_quic::client_config(roots, transport.expect("transport"))
                .expect("client config");
            let endpoint = quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).expect("client");
            let lookups = moqt_location::lookup::LookupClient::new(
                endpoint.clone(),
                config.clone(),
                Vec::new(),
                "localhost",
            );
            relay.set_locator(Locator {
                lookups,
                own: None,
                endpoint,
                config,
                server_name: "localhost".to_string(),
                across: Vec::new(),
            });
            let hub = &relay.hub;
            hub.repeating.set(true);
            hub.repeat_to("c2", false, Some(0));
            let c2 = moqt_location::NamedRelay {
                name: "c2".to_string(),
                addresses: Arc::default(),
                elsewhere: false,
            };
            let here = SocketAddr::from(([127, 0, 0, 1], 9));
            hub.named.borrow_mut().insert(here, vec![c2]);
            hub.repeat_to_peers();
            let asked = hub.asked.borrow()["c2"].clone();
            assert_eq!(asked, HashSet::from([None, Some(0)]));
        })
        .await;
}

#[test]
fn the_cover_holds_every_watch_in_the_fewest_prefixes() {
    let ns = |text: &str| Namespace::new(text.split('/'));
    let named = |name: &str| Some(name.as_bytes().to_vec());
    let watches = [
        (ns("xx/acme/site7"), None),
        (ns("xx/acme"), None),
        (ns("xx/beta"), named("out")),
        (ns("xx/beta"), named("out")),
        (ns("xx/gamma"), named("out")),
        (ns("xx/gamma"), named("in")),
        (ns("xx/delta"), named("out")),
        (ns("xx/delta/d1"), named("out")),
        (ns("xx/acmeish"), None),
    ];
    let cover = cover_of(
        watches
            .iter()
            .map(|(prefix, name)| (prefix, name))
            .collect(),
    );
    assert_eq!(
        cover,
        vec![
            (ns("xx/acme"), None),
            (ns("xx/acmeish"), None),
            (ns("xx/beta"), named("out")),
            (ns("xx/delta"), None),
            (ns("xx/gamma"), None),
        ]
    );
    assert!(cover_of(Vec::new()).is_empty());
}

#[test]
fn what_crosses_is_what_lies_under_the_prefixes_given() {
    let ns = |text: &str| Namespace::new(text.split('/'));
    let named = |name: &str| Some(name.as_bytes().to_vec());
    let across = [ns("pool/xx"), ns("pool/zz"), ns("news")];
    for (watched, crosses) in [
        (vec![(ns("pool/xx/1"), None)], vec![(ns("pool/xx/1"), None)]),
        (vec![(ns("pool/xx"), None)], vec![(ns("pool/xx"), None)]),
        (
            vec![(ns("pool"), named("call"))],
            vec![
                (ns("pool/xx"), named("call")),
                (ns("pool/zz"), named("call")),
            ],
        ),
        (vec![(ns("pool/yy"), None), (ns("xx/acme"), None)], vec![]),
        (vec![(ns("newspaper"), None)], vec![]),
        (
            vec![(ns("news/a"), None), (ns("news/b"), named("x"))],
            vec![(ns("news/a"), None), (ns("news/b"), named("x"))],
        ),
    ] {
        assert_eq!(crossing(&watched, &across), crosses, "{watched:?}");
        assert_eq!(crossing(&watched, &[]), Cover::new());
    }
    // Prefixes given one under the other ask for nothing twice.
    let nested = [ns("pool"), ns("pool/xx")];
    let watched = vec![(ns("pool"), None)];
    assert_eq!(crossing(&watched, &nested), watched);
}

/// What the cover of the watches here costs to work out, as on every
/// watch that starts or ends: `WATCHES` servers, each with a
/// prefix of its own, three in four under a wider one held too.
/// `WATCHES=10000 cargo test --release -p moqt-relay --lib
/// measure_the_cover -- --ignored --nocapture`
#[test]
#[ignore]
fn measure_the_cover() {
    let watches: usize = std::env::var("WATCHES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1_000);
    let asked: Vec<(Namespace, Option<Vec<u8>>)> = (0..watches)
        .map(|number| {
            let group = number / 4;
            let prefix = if number % 4 == 0 {
                format!("xx/g{group}")
            } else {
                format!("xx/g{group}/d{number}")
            };
            (Namespace::new(prefix.split('/')), None)
        })
        .collect();
    let rounds = 200;
    let mut times = Vec::new();
    for _ in 0..rounds {
        let started = Instant::now();
        let cover = cover_of(asked.iter().map(|(prefix, name)| (prefix, name)).collect());
        times.push(started.elapsed());
        assert_eq!(cover.len(), watches.div_ceil(4));
    }
    times.sort();
    let us = |at: usize| times[at].as_secs_f64() * 1e6;
    println!(
        "RESULT watches={watches} cover_p50_us={:.1} cover_p99_us={:.1}",
        us(rounds / 2),
        us(rounds * 99 / 100)
    );
}

/// Measurement, not run by default: the scans a drain and a hop make on
/// timers, at a core relay where every idle device is a waiting
/// track. `TRACKS` tracks, each with one device subscribed and waiting,
/// `IN_CALLS` of them live with voice; every subscriber shares one real session, as
/// the scans look only at session numbers. Times one drain tick (the
/// sessions in calls, then the pick of devices to send away, early in
/// the drain and late), and one `carries` and `calls_over` of a session
/// that carries nothing, the full scan.
/// `TRACKS=1000000 cargo test --release -p moqt-relay --lib
/// measure_drain_scans -- --ignored --nocapture`
#[test]
#[ignore]
fn measure_drain_scans() {
    let number = |name: &str, default: usize| {
        std::env::var(name)
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(default)
    };
    let tracks = number("TRACKS", 100_000);
    let in_calls = number("IN_CALLS", tracks / 100);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let local = tokio::task::LocalSet::new();
    local.block_on(&runtime, async move {
        let (session, _device) = session_pair().await;
        let relay = Relay::with_locations(Limits::default(), "c1");
        let hub = &relay.hub;
        {
            let mut state = hub.state.borrow_mut();
            let mut devices = hub.devices.borrow_mut();
            for track in 0..tracks {
                let device = track as u64 + 1_000;
                let name = (
                    Namespace::new(["xx", "acme", "site", &format!("d{track}")]),
                    b"in".to_vec(),
                );
                let id = state.add_track(name.clone(), Status::Waiting);
                let live = track < in_calls;
                if live {
                    let mut entry = state.tracks.get_mut(&id).expect("added");
                    entry.uplink = Some((device + 1, 1));
                    entry.source = Some(device + 1);
                } else {
                    state.waiting.insert(name);
                }
                let mut entry = state.tracks.get_mut(&id).expect("added");
                entry.subscribers.push(Downstream {
                    session_id: device,
                    session: session.clone(),
                    live,
                    paused: false,
                    waits: !live,
                    datagram_wait: 500,
                    streams: Rc::new(Cell::new(0)),
                    evicted: Rc::new(Notify::new()),
                });
                drop(entry);
                // A call: voice passes on its track.
                if live {
                    state.tracks.voice_began(id);
                }
                devices.insert(device, session.clone());
            }
        }
        let time = |rounds: u32, mut work: Box<dyn FnMut() -> usize + '_>| {
            let mut kept = 0;
            let started = std::time::Instant::now();
            for _ in 0..rounds {
                kept += work();
            }
            std::hint::black_box(kept);
            started.elapsed().as_secs_f64() * 1e6 / f64::from(rounds)
        };
        // The drain's pick, as `Relay::drain` makes it each tick: the
        // next devices from its queue, those in calls set aside.
        let order: Vec<u64> = hub.devices.borrow().keys().copied().collect();
        let pick = |from: usize, in_calls: &HashSet<u64>, credit: usize| {
            let mut queue: std::collections::VecDeque<u64> =
                order[from..].iter().copied().take(credit * 2).collect();
            let mut picked = 0;
            while picked < credit {
                let Some(id) = queue.pop_front() else {
                    break;
                };
                let session = hub.devices.borrow().get(&id).cloned();
                if session.is_some() && !in_calls.contains(&id) {
                    picked += 1;
                }
            }
            picked
        };
        for round in 0..3 {
            let calls_us = time(20, Box::new(|| hub.sessions_in_calls().len()));
            let found = hub.sessions_in_calls();
            let early_us = time(20, Box::new(|| pick(0, &found, 50)));
            let late_us = time(20, Box::new(|| pick(order.len() * 9 / 10, &found, 50)));
            let carries_us = time(20, Box::new(|| usize::from(hub.carries(1))));
            let calls_over_us = time(20, Box::new(|| usize::from(hub.calls_over(1))));
            println!(
                "RESULT round={round} tracks={tracks} in_calls={in_calls} \
                 sessions_in_calls_us={calls_us:.0} pick_early_us={early_us:.0} \
                 pick_late_us={late_us:.0} drain_tick_late_us={:.0} \
                 carries_us={carries_us:.0} calls_over_us={calls_over_us:.0}",
                calls_us + late_us
            );
        }
    });
}
