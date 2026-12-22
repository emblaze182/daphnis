//! Location updates: relays push where
//! their devices are to location servers, which keep it, over real QUIC on
//! loopback.

use moqt::session::Role;
use moqt_location::{device_options, Followed, LocationServer};
use moqt_quic::{client_config, implementation_option, server_config, transport, Session};
use moqt_relay::{Clock, Limits, Relay};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::Endpoint;
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::task::{spawn_local, LocalSet};

const WAIT: Duration = Duration::from_secs(5);

async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(WAIT, future).await.expect("timed out")
}

/// Waits until `check` holds. Updates travel through tasks and streams, so
/// the table lags the event that changes it.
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

/// A relay with a name, on loopback.
struct NamedRelay {
    relay: Relay,
    address: SocketAddr,
    certificate: CertificateDer<'static>,
    endpoint: Endpoint,
}

impl NamedRelay {
    /// Must be called inside a `LocalSet`.
    fn start(name: &str) -> NamedRelay {
        NamedRelay::start_named(
            name,
            Limits {
                clock: Clock::Synchronised,
                ..Limits::default()
            },
        )
    }

    /// Must be called inside a `LocalSet`.
    fn start_with(limits: Limits) -> NamedRelay {
        NamedRelay::start_named("r1", limits)
    }

    /// Must be called inside a `LocalSet`.
    fn start_named(name: &str, limits: Limits) -> NamedRelay {
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let certificate = CertificateDer::from(generated.cert.der().to_vec());
        let key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
        let start = transport(8, 8, Duration::from_secs(10), None).unwrap();
        let config = server_config(vec![certificate.clone()], key, start).unwrap();
        let loopback: SocketAddr = ([127, 0, 0, 1], 0).into();
        let server = Endpoint::server(config, loopback).unwrap();
        let address = server.local_addr().unwrap();
        let relay = Relay::with_locations(limits, name);
        let serving = relay.clone();
        spawn_local(async move { serving.serve(server).await });
        NamedRelay {
            relay,
            address,
            certificate,
            endpoint: Endpoint::client(loopback).unwrap(),
        }
    }

    async fn session(&self, mut options: Vec<moqt::SetupOption>) -> Session {
        let mut roots = RootCertStore::empty();
        roots.add(self.certificate.clone()).unwrap();
        let limits = transport(8, 8, Duration::from_secs(10), None).unwrap();
        let config = client_config(roots, limits).unwrap();
        let connection = self
            .endpoint
            .connect_with(config, self.address, "localhost")
            .unwrap()
            .await
            .unwrap();
        options.push(implementation_option());
        within(Session::start(connection, Role::Client, options))
            .await
            .unwrap()
    }

    /// A device that says who it is and how often it has connected.
    async fn device(&self, device: &str, connect_count: u64) -> Session {
        self.session(device_options(device.as_bytes(), connect_count))
            .await
    }

    /// The relay pushing its location-update track to a location server,
    /// over loopback. Closing the returned session, the relay's
    /// side, ends the push as a lost relay would.
    async fn follow(
        &self,
        server: &LocationServer,
    ) -> (Session, tokio::task::JoinHandle<Followed>) {
        let (endpoint, certificate) = location_endpoint();
        let address = endpoint.local_addr().unwrap();
        let receiving = {
            let server = server.clone();
            spawn_local(async move {
                let incoming = endpoint.accept().await.expect("the relay connects");
                let connection = incoming.await.unwrap();
                let session =
                    Session::start(connection, Role::Server, vec![implementation_option()])
                        .await
                        .unwrap();
                server.receive(&session).await
            })
        };
        let mut roots = RootCertStore::empty();
        roots.add(certificate).unwrap();
        let limits = transport(4, 4, Duration::from_secs(10), None).unwrap();
        let config = client_config(roots, limits).unwrap();
        let connection = self
            .endpoint
            .connect_with(config, address, "localhost")
            .unwrap()
            .await
            .unwrap();
        let session = within(Session::start(
            connection,
            Role::Client,
            vec![implementation_option()],
        ))
        .await
        .unwrap();
        {
            let relay = self.relay.clone();
            let session = session.clone();
            spawn_local(async move { relay.push_locations_on(&session).await });
        }
        (session, receiving)
    }
}

/// A location server's endpoint on loopback, and its certificate.
fn location_endpoint() -> (Endpoint, CertificateDer<'static>) {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let certificate = CertificateDer::from(generated.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
    let limits = transport(4, 4, Duration::from_secs(10), None).unwrap();
    let config = server_config(vec![certificate.clone()], key, limits).unwrap();
    let loopback: SocketAddr = ([127, 0, 0, 1], 0).into();
    (Endpoint::server(config, loopback).unwrap(), certificate)
}

fn relay_of(server: &LocationServer, device: &str) -> Option<String> {
    server
        .lookup(device.as_bytes())
        .map(|found| found.relay.to_string())
}

#[tokio::test]
async fn a_device_is_found_at_its_relay_and_dropped_when_it_leaves() {
    run(async {
        let relay = NamedRelay::start("r1");
        let server = LocationServer::new();
        let _following = relay.follow(&server).await;
        let device = relay.device("xx/acme/4711", 1).await;
        let found = within(server.wait_for(b"xx/acme/4711", WAIT))
            .await
            .unwrap();
        assert_eq!(&*found.relay, "r1");
        assert_eq!(found.connect_count, 1);
        assert_eq!(relay.relay.stats().located, 1);

        drop(device);
        until(|| relay_of(&server, "xx/acme/4711").is_none()).await;
        assert_eq!(relay.relay.stats().located, 0);
    })
    .await;
}

#[tokio::test]
async fn a_device_that_moves_is_found_at_its_new_relay_despite_the_late_departure() {
    run(async {
        let first = NamedRelay::start("r1");
        let second = NamedRelay::start("r2");
        let server = LocationServer::new();
        let _following_first = first.follow(&server).await;
        let _following_second = second.follow(&server).await;

        let old = first.device("xx/acme/4711", 1).await;
        until(|| relay_of(&server, "xx/acme/4711").as_deref() == Some("r1")).await;
        // The device reconnects elsewhere before its old session has ended.
        let _new = second.device("xx/acme/4711", 2).await;
        until(|| relay_of(&server, "xx/acme/4711").as_deref() == Some("r2")).await;

        // The old relay's departure comes late and must not undo the move.
        drop(old);
        until(|| server.stats().departures_ignored == 1).await;
        assert_eq!(relay_of(&server, "xx/acme/4711").as_deref(), Some("r2"));
    })
    .await;
}

#[tokio::test]
async fn a_newer_session_on_the_same_relay_survives_the_end_of_the_older() {
    run(async {
        let relay = NamedRelay::start("r1");
        let server = LocationServer::new();
        let _following = relay.follow(&server).await;
        let old = relay.device("xx/acme/4711", 1).await;
        let _new = relay.device("xx/acme/4711", 2).await;
        until(|| {
            server
                .lookup(b"xx/acme/4711")
                .map(|found| found.connect_count)
                == Some(2)
        })
        .await;
        drop(old);
        // The relay itself ignores the old session's end, so nothing is sent.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(relay.relay.stats().located, 1);
        assert_eq!(
            server
                .lookup(b"xx/acme/4711")
                .map(|found| found.connect_count),
            Some(2)
        );
    })
    .await;
}

#[tokio::test]
async fn location_servers_that_start_late_get_the_snapshot_and_agree() {
    run(async {
        let relay = NamedRelay::start("r1");
        let mut devices = Vec::new();
        for number in 0..50 {
            devices.push(relay.device(&format!("xx/acme/{number}"), 1).await);
        }
        until(|| relay.relay.stats().located == 50).await;

        let one = LocationServer::new();
        let two = LocationServer::new();
        let _following_one = relay.follow(&one).await;
        let _following_two = relay.follow(&two).await;
        until(|| one.stats().devices == 50 && two.stats().devices == 50).await;
        for number in 0..50 {
            let device = format!("xx/acme/{number}");
            assert_eq!(relay_of(&one, &device).as_deref(), Some("r1"));
            assert_eq!(one.lookup(device.as_bytes()), two.lookup(device.as_bytes()));
        }
        // Both follow changes after the snapshot too.
        devices.truncate(40);
        until(|| one.stats().devices == 40 && two.stats().devices == 40).await;
    })
    .await;
}

#[tokio::test]
async fn a_lost_relay_takes_its_devices_with_it() {
    run(async {
        let relay = NamedRelay::start("r1");
        let server = LocationServer::new();
        let (session, following) = relay.follow(&server).await;
        let _device = relay.device("xx/acme/4711", 1).await;
        until(|| server.stats().devices == 1).await;

        session.close(0, "relay unreachable");
        assert_eq!(within(following).await.unwrap(), Followed::Lost);
        assert_eq!(server.stats().devices, 0);
        assert_eq!(server.stats().dropped, 1);
    })
    .await;
}

#[tokio::test]
async fn a_waiting_lookup_is_answered_when_the_device_connects() {
    run(async {
        let relay = NamedRelay::start("r1");
        let server = LocationServer::new();
        let _following = relay.follow(&server).await;
        let waiting = {
            let server = server.clone();
            spawn_local(async move { server.wait_for(b"xx/acme/4711", WAIT).await })
        };
        until(|| server.waiting() == 1).await;
        let _device = relay.device("xx/acme/4711", 3).await;
        let found = within(waiting).await.unwrap().expect("found");
        assert_eq!(&*found.relay, "r1");
        assert_eq!(found.connect_count, 3);
        assert_eq!(server.waiting(), 0);

        // A lookup for a device that never comes gives up and is forgotten.
        let nobody = server
            .wait_for(b"xx/acme/0000", Duration::from_millis(20))
            .await;
        assert_eq!(nobody, None);
        assert_eq!(server.waiting(), 0);
    })
    .await;
}

#[tokio::test]
async fn sessions_without_a_device_identity_are_not_located() {
    run(async {
        let relay = NamedRelay::start("r1");
        let server = LocationServer::new();
        let _following = relay.follow(&server).await;
        let _plain = relay.session(Vec::new()).await;
        let _device = relay.device("xx/acme/4711", 1).await;
        until(|| server.stats().devices == 1).await;
        assert_eq!(relay.relay.stats().located, 1);
    })
    .await;
}

#[tokio::test]
async fn a_connect_count_ahead_of_the_clock_is_refused_and_a_clock_count_is_located() {
    run(async {
        let relay = NamedRelay::start("r1");
        let server = LocationServer::new();
        let _following = relay.follow(&server).await;

        // An hour ahead: such a count would win against every later connect.
        let ahead = moqt_location::now_ms() + 3_600_000;
        let cheat = relay.device("xx/acme/4711", ahead).await;
        let closed = within(cheat.connection().closed()).await;
        match closed {
            quinn::ConnectionError::ApplicationClosed(close) => {
                assert_eq!(
                    close.error_code.into_inner(),
                    moqt::session_error::UNAUTHORIZED
                )
            }
            other => panic!("closed otherwise: {other}"),
        }
        let stats = relay.relay.stats();
        assert_eq!((stats.devices_ahead, stats.located), (1, 0));
        // The relay said its time in its SETUP before it
        // refused, so the device can start its count again from it.
        let told = moqt_location::time_of(cheat.peer_setup()).expect("no time in the SETUP");
        assert!(told.abs_diff(moqt_location::now_ms()) < 5_000, "{told}");

        // The device's own clock count is taken.
        let count = moqt_location::next_connect_count(0);
        let _device = relay.device("xx/acme/4711", count).await;
        let found = within(server.wait_for(b"xx/acme/4711", WAIT))
            .await
            .unwrap();
        assert_eq!(found.connect_count, count);
    })
    .await;
}

#[tokio::test]
async fn a_relay_that_reconnects_keeps_its_devices_when_its_old_session_ends() {
    run(async {
        let relay = NamedRelay::start("r1");
        let server = LocationServer::new();
        let (old, _old_receiving) = relay.follow(&server).await;
        let _device = relay.device("xx/acme/4711", 1).await;
        until(|| server.stats().devices == 1).await;

        // The relay connects again before its old session is seen to end.
        let _new = relay.follow(&server).await;
        until(|| server.stats().snapshots >= 2).await;
        old.close(0, "replaced");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(relay_of(&server, "xx/acme/4711").as_deref(), Some("r1"));
        assert_eq!(server.stats().dropped, 0);
    })
    .await;
}

#[tokio::test]
async fn nobody_can_subscribe_to_a_relays_location_track() {
    run(async {
        let relay = NamedRelay::start("r1");
        let _device = relay.device("xx/acme/4711", 1).await;
        let stranger = relay.session(Vec::new()).await;
        let answer = within(stranger.subscribe(
            moqt_location::track_namespace("r1"),
            moqt_location::TRACK_NAME.to_vec(),
            moqt::Parameters::default(),
        ))
        .await;
        assert!(matches!(answer, Err(moqt_quic::Error::Refused(_))));
    })
    .await;
}

#[tokio::test]
async fn a_location_server_refuses_anything_but_a_location_track() {
    run(async {
        let server = LocationServer::new();
        let (endpoint, certificate) = location_endpoint();
        let address = endpoint.local_addr().unwrap();
        {
            let server = server.clone();
            spawn_local(async move { server.serve(endpoint).await });
        }
        let mut roots = RootCertStore::empty();
        roots.add(certificate).unwrap();
        let config = client_config(roots, transport(4, 4, WAIT, None).unwrap()).unwrap();
        let client = Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap();
        let connection = client
            .connect_with(config, address, "localhost")
            .unwrap()
            .await
            .unwrap();
        let session = within(Session::start(
            connection,
            Role::Client,
            vec![implementation_option()],
        ))
        .await
        .unwrap();
        let other = moqt::Namespace::new(["xx", "acme", "4711"]);
        let answer = within(session.publish(
            other,
            b"locations".to_vec(),
            1,
            moqt::Parameters::default(),
            Vec::new(),
        ))
        .await;
        assert!(matches!(answer, Err(moqt_quic::Error::Refused(_))));
        assert_eq!(server.stats().devices, 0);
    })
    .await;
}

#[tokio::test]
async fn a_relay_says_its_time_only_while_its_clock_is_synchronised() {
    // The time in the relay's SETUP, our option 0x3F0E.
    run(async {
        let synchronised = NamedRelay::start_with(Limits {
            clock: Clock::Synchronised,
            ..Limits::default()
        });
        let device = synchronised.device("xx/acme/4711", 1).await;
        let told = moqt_location::time_of(device.peer_setup()).expect("no time in the SETUP");
        assert!(told.abs_diff(moqt_location::now_ms()) < 5_000, "{told}");

        let unsynchronised = NamedRelay::start_with(Limits {
            clock: Clock::Unsynchronised,
            ..Limits::default()
        });
        let device = unsynchronised.device("xx/acme/4711", 1).await;
        assert_eq!(moqt_location::time_of(device.peer_setup()), None);
    })
    .await;
}

/// A relay above, played by hand, which gives `time` in its SETUP. `connect`
/// is the relay below it: it gets the address and what to connect with.
async fn above_with<Below: Future<Output = ()> + 'static>(
    time: u64,
    connect: impl FnOnce(quinn::ClientConfig, SocketAddr) -> Below,
) -> Session {
    let (endpoint, certificate) = location_endpoint();
    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    let limits = transport(8, 8, Duration::from_secs(10), None).unwrap();
    let config = client_config(roots, limits).unwrap();
    spawn_local(connect(config, endpoint.local_addr().unwrap()));
    let connection = within(endpoint.accept()).await.unwrap().await.unwrap();
    let options = vec![
        implementation_option(),
        moqt::KeyValue::Int(moqt_location::TIME_OPTION, time),
    ];
    within(Session::start(connection, Role::Server, options))
        .await
        .unwrap()
}

/// Asks the relay `r1` below for its location feed: the number of its first
/// group.
async fn first_group(above: &Session) -> u64 {
    let asking = above.subscribe(
        moqt_location::track_namespace("r1"),
        moqt_location::TRACK_NAME.to_vec(),
        moqt::Parameters::default(),
    );
    let _subscription = within(asking).await.unwrap();
    let stream = within(above.accept_subgroup()).await.unwrap();
    stream.header.group
}

/// A relay below numbers its feed by its own clock while that is
/// synchronised, or one relay above with a wrong clock could push its count
/// ahead for good. While it is not, the time from above counts.
#[tokio::test]
async fn a_relay_below_numbers_its_feed_by_the_time_from_above_if_its_own_is_unsure() {
    run(async {
        for (clock, by_above) in [(Clock::Unsynchronised, true), (Clock::Synchronised, false)] {
            let below = NamedRelay::start_with(Limits {
                clock,
                ..Limits::default()
            });
            let time = moqt_location::now_ms() + 100_000;
            let (relay, endpoint) = (below.relay.clone(), below.endpoint.clone());
            let above = above_with(time, |config, address| async move {
                let _ = relay
                    .connect_upstream(&endpoint, config, address, "localhost")
                    .await;
            })
            .await;
            let group = first_group(&above).await;
            assert_eq!(group >= time, by_above, "{clock:?}: {group}, told {time}");
        }
    })
    .await;
}

/// The feed of a link that becomes active later starts under what the time
/// told has become by then.
#[tokio::test]
async fn the_time_from_above_goes_on_until_the_link_is_active() {
    run(async {
        const STANDBY: Duration = Duration::from_millis(300);
        let time = moqt_location::now_ms() + 100_000;
        let above = above_with(time, |config, address| async move {
            let endpoint = Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap();
            let connecting = endpoint.connect_with(config, address, "localhost");
            let connection = connecting.unwrap().await.unwrap();
            let options = vec![implementation_option()];
            let session = Session::start(connection, Role::Client, options);
            let session = session.await.unwrap();
            let asked = session.accept_request().await.unwrap();
            let request = asked.request().await.unwrap().unwrap();
            let told = moqt_location::time_of(session.peer_setup());
            assert_eq!(told, Some(time));
            let active = || tokio::time::sleep(STANDBY);
            moqt_location::Feed::new()
                .serve(request, &session, 1, told, active)
                .await;
        })
        .await;
        let group = first_group(&above).await;
        assert!(group >= time + 300, "{group}, told {time}");
    })
    .await;
}
