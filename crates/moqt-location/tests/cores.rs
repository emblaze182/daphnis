//! A relay server with one relay per core, step 3: each core
//! pushes its own feed, under the server's name and the core's number, and
//! a location server answers lookups with the device's core, so an asker
//! connects to that core.

use moqt::session::Role;
use moqt_location::lookup::{self, Answer, LookupClient};
use moqt_location::{relay_entry, Change, Feed, LocationServer};
use moqt_quic::{client_config, implementation_option, server_config, transport, Session};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::Endpoint;
use std::cell::Cell;
use std::future::Future;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;
use tokio::task::{spawn_local, LocalSet};

const WAIT: Duration = Duration::from_secs(5);

async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(WAIT, future).await.expect("timed out")
}

async fn run<F: Future>(test: F) -> F::Output {
    LocalSet::new().run_until(test).await
}

fn loopback() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

/// Counts in `turns` how often the future gets its turn on the thread:
/// between two of them everything else there can run.
async fn counted<F: Future>(future: F, turns: Rc<Cell<usize>>) -> F::Output {
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(|context| {
        turns.set(turns.get() + 1);
        future.as_mut().poll(context)
    })
    .await
}

/// A location server, the feeds of relay `c1`'s cores pushed to it, how
/// many turns the pushes took, and an asker.
struct Setup {
    server: LocationServer,
    feeds: Vec<Feed>,
    turns: Rc<Cell<usize>>,
    pushes: Vec<Session>,
    asker: LookupClient,
}

/// Each core's feed holds `devices` devices before it is pushed. Must be
/// called inside a `LocalSet`.
async fn setup(cores: u8, devices: u64) -> Setup {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let certificate = CertificateDer::from(generated.cert.der().to_vec());
    let key_der = generated.key_pair.serialize_der();
    let key = || PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.clone()));
    let server = LocationServer::new();
    let limits = transport(4, 4, Duration::from_secs(10), None).unwrap();
    let pushed = Endpoint::server(
        server_config(vec![certificate.clone()], key(), limits).unwrap(),
        loopback(),
    )
    .unwrap();
    let pushed_at = pushed.local_addr().unwrap();
    {
        let server = server.clone();
        spawn_local(async move { server.serve(pushed).await });
    }
    let lookups = Endpoint::server(
        lookup::server_config(vec![certificate.clone()], key()).unwrap(),
        loopback(),
    )
    .unwrap();
    let lookups_at = lookups.local_addr().unwrap();
    {
        let server = server.clone();
        spawn_local(async move { server.serve_lookups(lookups, 100).await });
    }
    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    let relay_end = Endpoint::client(loopback()).unwrap();
    let (mut feeds, mut pushes) = (Vec::new(), Vec::new());
    let turns = Rc::new(Cell::new(0));
    for core in 0..cores {
        let connection = relay_end
            .connect_with(
                client_config(roots.clone(), transport(4, 4, WAIT, None).unwrap()).unwrap(),
                pushed_at,
                "localhost",
            )
            .unwrap()
            .await
            .unwrap();
        let session = Session::start(connection, Role::Client, vec![implementation_option()])
            .await
            .unwrap();
        let feed = Feed::new();
        for device in 0..devices {
            feed.arrived(format!("xx/acme/{core}/{device}").as_bytes(), 1, device);
        }
        {
            let (feed, session, turns) = (feed.clone(), session.clone(), turns.clone());
            spawn_local(async move {
                let _ = counted(feed.push_as(&session, "c1", Some(core)), turns).await;
            });
        }
        feeds.push(feed);
        pushes.push(session);
    }
    let asker = LookupClient::new(
        relay_end,
        lookup::client_config(roots).unwrap(),
        vec![lookups_at],
        "localhost",
    );
    Setup {
        server,
        feeds,
        turns,
        pushes,
        asker,
    }
}

async fn until(check: impl Fn() -> bool) {
    within(async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
}

fn found(local: Option<&str>, connect_count: u64, core: u8) -> Answer {
    Answer::Found {
        relay: "c1".into(),
        local: local.map(Into::into),
        connect_count,
        core: Some(core),
        addresses: Default::default(),
    }
}

#[test]
fn the_lookup_protocol_is_the_fourth_version() {
    assert!(lookup::alpn().ends_with(b"-lookup-4"));
}

#[tokio::test]
async fn a_device_is_found_on_the_core_that_reported_it() {
    run(async {
        let setup = setup(2, 0).await;
        setup.feeds[0].arrived(b"xx/acme/1", 3, 1);
        setup.feeds[1].arrived(b"xx/acme/2", 4, 1);
        until(|| setup.server.stats().devices == 2).await;
        let ask = |device: &'static [u8]| setup.asker.lookup(device, Duration::ZERO);
        assert_eq!(within(ask(b"xx/acme/1")).await, Ok(found(None, 3, 0)));
        assert_eq!(within(ask(b"xx/acme/2")).await, Ok(found(None, 4, 1)));
    })
    .await;
}

#[tokio::test]
async fn a_device_below_a_relay_is_reached_on_the_core_that_relay_links_to() {
    run(async {
        let setup = setup(2, 0).await;
        // Relay l3 links up to core 1, and reports its device there.
        let feed = &setup.feeds[1];
        feed.arrived(&relay_entry(b"l3"), 9, 7);
        feed.below_started(8);
        let line = Change {
            device: b"xx/acme/3".to_vec(),
            connect_count: 5,
            here: true,
            at: None,
        };
        feed.below(8, b"l3", &line);
        until(|| setup.server.stats().devices == 2).await;
        let answer = within(setup.asker.lookup(b"xx/acme/3", Duration::ZERO)).await;
        assert_eq!(answer, Ok(found(Some("l3"), 5, 1)));
    })
    .await;
}

#[tokio::test]
async fn a_core_whose_push_ends_loses_only_its_own_devices() {
    run(async {
        let setup = setup(2, 0).await;
        setup.feeds[0].arrived(b"xx/acme/1", 3, 1);
        setup.feeds[1].arrived(b"xx/acme/2", 4, 1);
        until(|| setup.server.stats().devices == 2).await;
        setup.pushes[1].close(0, "core gone");
        until(|| setup.server.stats().devices == 1).await;
        assert!(setup.server.lookup(b"xx/acme/1").is_some());
        assert!(setup.server.lookup(b"xx/acme/2").is_none());
    })
    .await;
}

#[tokio::test]
async fn a_device_that_moves_to_another_core_is_found_there() {
    run(async {
        let setup = setup(2, 0).await;
        setup.feeds[0].arrived(b"xx/acme/1", 3, 1);
        until(|| setup.server.lookup(b"xx/acme/1").is_some()).await;
        setup.feeds[1].arrived(b"xx/acme/1", 4, 2);
        setup.feeds[0].departed(b"xx/acme/1", 1);
        until(|| {
            setup
                .server
                .lookup(b"xx/acme/1")
                .is_some_and(|found| found.core == Some(1))
        })
        .await;
        let answer = within(setup.asker.lookup(b"xx/acme/1", Duration::ZERO)).await;
        assert_eq!(answer, Ok(found(None, 4, 1)));
    })
    .await;
}

/// A relay's thread also carries voice. However many devices it has, it
/// sends its whole list in portions, and everything else on the thread has
/// its turn after each.
#[tokio::test]
async fn a_whole_list_leaves_the_threads_other_work_its_turn() {
    const DEVICES: u64 = 50_000;
    run(async {
        let setup = setup(1, DEVICES).await;
        until(|| setup.server.stats().devices == DEVICES).await;
        let turns = setup.turns.get() as u64;
        assert!(
            turns >= DEVICES / 1_000,
            "{DEVICES} devices sent in {turns} turns"
        );
    })
    .await;
}

/// Devices leave and arrive while the whole list is on its way, in what
/// has been sent already and in what has not: the location server ends
/// with the devices the relay has.
#[tokio::test]
async fn what_changes_while_a_whole_list_is_sent_arrives_too() {
    const DEVICES: u64 = 50_000;
    run(async {
        let setup = setup(1, DEVICES).await;
        let feed = &setup.feeds[0];
        let name = |device: u64| format!("xx/acme/0/{device}").into_bytes();
        let mut changed = 0;
        within(async {
            while setup.server.stats().snapshots == 0 || changed < 1_000 {
                feed.departed(&name(changed), changed);
                feed.arrived(&name(DEVICES + changed), 1, DEVICES + changed);
                changed += 1;
                tokio::task::yield_now().await;
            }
        })
        .await;
        let before_the_end = setup.server.stats().devices;
        until(|| {
            let last = setup.server.lookup(&name(DEVICES + changed - 1));
            last.is_some() && setup.server.lookup(&name(changed - 1)).is_none()
        })
        .await;
        for device in 0..DEVICES + changed {
            assert_eq!(
                setup.server.lookup(&name(device)).is_some(),
                feed.holds(&name(device)),
                "device {device} of {DEVICES}, {changed} changed, {before_the_end} there at first"
            );
        }
    })
    .await;
}

/// More changes come while the whole list is sent than are kept for one
/// subscriber. They go out between its portions, so the list is complete
/// all the same, and is not begun again and again.
#[tokio::test]
async fn a_list_goes_out_once_however_many_changes_come_meanwhile() {
    const DEVICES: u64 = 100_000;
    /// At each turn of the thread: a portion of the list goes out at one.
    const CHANGES: u64 = 700;
    run(async {
        let setup = setup(1, DEVICES).await;
        let (server, feed) = (&setup.server, &setup.feeds[0]);
        let mut changes = 0;
        within(async {
            while server.stats().devices < DEVICES {
                for _ in 0..CHANGES {
                    changes += 1;
                    feed.arrived(b"xx/acme/0/0", 1 + changes, 0);
                }
                tokio::task::yield_now().await;
            }
        })
        .await;
        until(|| server.lookup(b"xx/acme/0/0").unwrap().connect_count == 1 + changes).await;
        assert!(changes > 2 << 16, "only {changes} changes came meanwhile");
        assert_eq!(server.stats().snapshots, 1, "{changes} changes meanwhile");
        assert_eq!(server.stats().devices, DEVICES);
    })
    .await;
}
