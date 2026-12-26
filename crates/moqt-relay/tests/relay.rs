//! The relay over real QUIC on loopback, with our own sessions as devices
//! and subscribers.

use moqt::session::Role;
use moqt::{
    publish_done, request_error, session_error, Filter, KeyValue, Location, Message, Namespace,
    ObjectContent, ObjectDatagram, Parameters, SubgroupHeader, SubgroupId, SubgroupObject,
};
use moqt_quic::{
    client_config, implementation_option, probe, probe_client_config, refusal, relay_server_config,
    transport, Error, Event, KeyExchange, NamespaceEvent, Request, RequestEnd, Responder, Session,
};
use moqt_relay::{Limits, Relay};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::{Endpoint, TransportConfig, VarInt};
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};
use tokio::task::{spawn_local, LocalSet};

const WAIT: Duration = Duration::from_secs(5);

async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(WAIT, future).await.expect("timed out")
}

/// Waits until the relay's figures satisfy `check`. Its work is done by
/// tasks, so a figure can lag the event that changes it.
async fn until(relay: &Relay, check: impl Fn(moqt_relay::Stats) -> bool) {
    within(async {
        while !check(relay.stats()) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
}

fn limits() -> TransportConfig {
    transport(64, 64, Duration::from_secs(10), None).unwrap()
}

/// A relay running on loopback, and what a client needs to reach it.
struct Fixture {
    relay: Relay,
    address: SocketAddr,
    certificate: CertificateDer<'static>,
    endpoint: Endpoint,
}

impl Fixture {
    /// Must be called inside a `LocalSet`.
    fn start() -> Fixture {
        Fixture::start_with(Limits::default())
    }

    /// A relay with the given limits. Must be called inside a `LocalSet`.
    fn start_with(limits: Limits) -> Fixture {
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let certificate = CertificateDer::from(generated.cert.der().to_vec());
        let key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
        // The relay starts every session at 8 requests and 8 subgroup
        // streams, as its program does, and raises them with use.
        let relay_start = transport(8, 8, Duration::from_secs(10), None).unwrap();
        let config = relay_server_config(
            vec![certificate.clone()],
            key,
            relay_start,
            None,
            KeyExchange::HybridOrP256,
        )
        .unwrap();
        let loopback: SocketAddr = ([127, 0, 0, 1], 0).into();
        let server = Endpoint::server(config, loopback).unwrap();
        let address = server.local_addr().unwrap();
        let relay = Relay::with_limits(limits);
        let serving = relay.clone();
        tokio::task::spawn_local(async move { serving.serve(server).await });
        Fixture {
            relay,
            address,
            certificate,
            endpoint: Endpoint::client(loopback).unwrap(),
        }
    }

    async fn client(&self) -> Session {
        self.client_with(limits()).await
    }

    /// A NAT probe's connection to the relay.
    async fn probe(&self) -> quinn::Connection {
        let mut roots = RootCertStore::empty();
        roots.add(self.certificate.clone()).unwrap();
        let config = probe_client_config(roots, limits(), None, KeyExchange::P256).unwrap();
        self.endpoint
            .connect_with(config, self.address, "localhost")
            .unwrap()
            .await
            .unwrap()
    }

    /// A QUIC connection to the relay that has sent no SETUP yet.
    async fn quic(&self) -> Result<quinn::Connection, quinn::ConnectionError> {
        let mut roots = RootCertStore::empty();
        roots.add(self.certificate.clone()).unwrap();
        let config = client_config(roots, limits()).unwrap();
        self.endpoint
            .connect_with(config, self.address, "localhost")
            .unwrap()
            .await
    }

    async fn client_with(&self, transport: TransportConfig) -> Session {
        let mut roots = RootCertStore::empty();
        roots.add(self.certificate.clone()).unwrap();
        let config = client_config(roots, transport).unwrap();
        let connection = self
            .endpoint
            .connect_with(config, self.address, "localhost")
            .unwrap()
            .await
            .unwrap();
        Session::start(connection, Role::Client, vec![implementation_option()])
            .await
            .unwrap()
    }
}

fn device(number: u32) -> Namespace {
    Namespace::new(["rs", "site1", &format!("dev{number}")])
}

async fn next_request(session: &Session) -> Request {
    let incoming = within(session.accept_request()).await.unwrap();
    within(incoming.request())
        .await
        .unwrap()
        .expect("a request")
}

/// Accepts the relay's SUBSCRIBE at a publisher, with the given alias.
async fn accept_subscribe(publisher: &Session, name: &[u8], track_alias: u64) -> Responder {
    let request = next_request(publisher).await;
    let Message::Subscribe {
        name: asked,
        parameters,
        ..
    } = &request.message
    else {
        panic!("not a SUBSCRIBE: {:?}", request.message)
    };
    assert_eq!(asked, name);
    // The relay asks for objects whatever its subscribers said (7.2).
    assert_ne!(parameters.paused, Some(true));
    let accepted = Message::SubscribeOk {
        track_alias,
        parameters: Parameters::default(),
        properties: vec![KeyValue::Int(0x3800, 7)],
    };
    request.accept(accepted).await.unwrap()
}

fn voice(track_alias: u64, group: u64, payload: &[u8]) -> ObjectDatagram<'_> {
    ObjectDatagram {
        track_alias,
        group,
        object: 0,
        priority: None,
        properties: None,
        end_of_group: false,
        content: ObjectContent::Payload(payload),
    }
}

fn signal_header(track_alias: u64, group: u64) -> SubgroupHeader {
    SubgroupHeader {
        track_alias,
        group,
        subgroup: SubgroupId::Zero,
        priority: None,
        has_properties: false,
        end_of_group: true,
        first_object: true,
    }
}

fn payload(object: u64, bytes: &[u8]) -> SubgroupObject<'_> {
    SubgroupObject {
        object,
        properties: None,
        content: ObjectContent::Payload(bytes),
    }
}

async fn run<F: Future>(test: F) -> F::Output {
    LocalSet::new().run_until(test).await
}

/// A connection beyond the handshakes in progress is refused before any
/// handshake work, and its device tries again by its own rule; once a
/// handshake is done, its place is free for the next.
#[tokio::test]
async fn a_connection_beyond_the_handshakes_in_progress_is_refused_at_once() {
    run(async {
        let fixture = Fixture::start_with(Limits {
            handshakes_max: 1,
            ..Limits::default()
        });
        // A connection that sends no SETUP keeps its handshake in progress.
        let waiting = within(fixture.quic()).await.expect("the first is taken");
        until(&fixture.relay, |stats| stats.handshakes == 1).await;
        let refused = within(fixture.quic())
            .await
            .expect_err("the second is refused");
        assert!(
            matches!(&refused, quinn::ConnectionError::ConnectionClosed(close)
                if close.error_code == quinn::TransportErrorCode::CONNECTION_REFUSED),
            "{refused:?}"
        );
        until(&fixture.relay, |stats| stats.handshakes_refused == 1).await;

        let _first = within(Session::start(
            waiting,
            Role::Client,
            vec![implementation_option()],
        ))
        .await
        .unwrap();
        until(&fixture.relay, |stats| stats.handshakes == 0).await;
        let _second = within(fixture.client()).await;
        until(&fixture.relay, |stats| stats.sessions == 2).await;
        assert_eq!(fixture.relay.stats().handshakes_refused, 1);
    })
    .await
}

/// The relay counts the handshakes of each key exchange, so it shows when
/// no device uses P-256 any more: our own client takes the post-quantum
/// hybrid, a device that offers only P-256 gets P-256. A device's NAT
/// probe offers what the device does, and is counted too: P-256 turned
/// off would close it as well.
#[tokio::test]
async fn the_handshakes_are_counted_by_key_exchange() {
    run(async {
        let fixture = Fixture::start();
        let _ours = within(fixture.quic()).await.unwrap();

        let generated = rcgen::generate_simple_self_signed(vec!["device".to_string()]).unwrap();
        let certificate = CertificateDer::from(generated.cert.der().to_vec());
        let key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
        let mut roots = RootCertStore::empty();
        roots.add(fixture.certificate.clone()).unwrap();
        let offered = KeyExchange::P256;
        let config =
            moqt_quic::device_client_config(roots, limits(), Some((certificate, key)), offered)
                .unwrap();
        let connecting = fixture
            .endpoint
            .connect_with(config, fixture.address, "localhost");
        let _device = within(connecting.unwrap()).await.unwrap();

        until(&fixture.relay, |stats| {
            stats.handshakes_hybrid == 1 && stats.handshakes_p256 == 1
        })
        .await;
        let _probe = within(fixture.probe()).await;
        until(&fixture.relay, |stats| {
            stats.handshakes_hybrid == 1 && stats.handshakes_p256 == 2
        })
        .await;
    })
    .await
}

/// Past `handshakes_per_second`, a new connection is refused at once,
/// before any handshake work, so the calls a relay carries keep its time
/// in a storm. The rate is taken evenly: a tenth of a second's worth at
/// once at most, here two of 20 a second, then one every 50 ms.
#[tokio::test]
async fn a_connection_beyond_the_handshakes_a_second_is_refused_at_once() {
    run(async {
        let fixture = Fixture::start_with(Limits {
            handshakes_per_second: 20,
            ..Limits::default()
        });
        let (first, second, third) = tokio::join!(fixture.quic(), fixture.quic(), fixture.quic());
        let refused: Vec<quinn::ConnectionError> = [first, second, third]
            .into_iter()
            .filter_map(Result::err)
            .collect();
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(
            matches!(&refused[0], quinn::ConnectionError::ConnectionClosed(close)
                if close.error_code == quinn::TransportErrorCode::CONNECTION_REFUSED),
            "{refused:?}"
        );
        assert_eq!(fixture.relay.stats().handshakes_paced, 1);
        assert_eq!(fixture.relay.stats().handshakes_refused, 0);

        tokio::time::sleep(Duration::from_millis(150)).await;
        let _next = within(fixture.client()).await;
        until(&fixture.relay, |stats| stats.sessions == 1).await;
        assert_eq!(fixture.relay.stats().handshakes_paced, 1);
    })
    .await
}

/// A NAT probe asks for a pong after a delay and hears it then, on its
/// connection; it is no session and no device.
#[tokio::test]
async fn a_probe_hears_its_pong_after_the_delay_it_asked() {
    run(async {
        let fixture = Fixture::start();
        let prober = within(fixture.probe()).await;
        let delay = Duration::from_millis(300);
        let started = tokio::time::Instant::now();
        prober
            .send_datagram(probe::encode(7, delay).into())
            .unwrap();
        let pong = within(prober.read_datagram()).await.unwrap();
        assert!(started.elapsed() >= delay, "{:?}", started.elapsed());
        assert_eq!(probe::decode(&pong), Some((7, delay)));
        until(&fixture.relay, |stats| stats.pongs == 1).await;
        let stats = fixture.relay.stats();
        assert_eq!((stats.probes, stats.sessions, stats.devices), (1, 0, 0));
        drop(prober);
        until(&fixture.relay, |stats| stats.probes == 0).await;
    })
    .await
}

/// A probe that asks a delay over the longest, keeps more pongs pending
/// than the relay holds, or sends anything but pings is closed.
#[tokio::test]
async fn a_probe_that_asks_too_much_or_sends_anything_else_is_closed() {
    run(async {
        let fixture = Fixture::start_with(Limits {
            probe_delay_max: Duration::from_secs(1),
            probe_pending_max: 2,
            ..Limits::default()
        });
        let broken = |error: quinn::ConnectionError| {
            matches!(&error, quinn::ConnectionError::ApplicationClosed(close)
                if close.error_code == VarInt::from_u32(probe::BROKEN))
        };
        let prober = within(fixture.probe()).await;
        prober
            .send_datagram(probe::encode(1, Duration::from_secs(2)).into())
            .unwrap();
        assert!(broken(within(prober.closed()).await), "delay");

        let prober = within(fixture.probe()).await;
        for sequence in 0..3 {
            prober
                .send_datagram(probe::encode(sequence, Duration::from_millis(900)).into())
                .unwrap();
        }
        assert!(broken(within(prober.closed()).await), "pending");

        let prober = within(fixture.probe()).await;
        prober.send_datagram(vec![0x40].into()).unwrap();
        assert!(broken(within(prober.closed()).await), "no ping");

        let prober = within(fixture.probe()).await;
        let mut stream = prober.open_uni().await.unwrap();
        stream.write_all(b"x").await.unwrap();
        assert!(broken(within(prober.closed()).await), "a stream");
        until(&fixture.relay, |stats| stats.probes == 0).await;
        assert_eq!(fixture.relay.stats().pongs, 0);
    })
    .await
}

/// A handshake not done within `handshake_within` is closed and gives
/// its place back: a device that gave up holds nothing.
#[tokio::test]
async fn a_handshake_not_done_in_time_is_closed_and_gives_its_place_back() {
    run(async {
        let fixture = Fixture::start_with(Limits {
            handshakes_max: 1,
            handshake_within: Duration::from_millis(300),
            ..Limits::default()
        });
        let waiting = within(fixture.quic()).await.expect("taken");
        let closed = within(waiting.closed()).await;
        assert!(
            matches!(&closed, quinn::ConnectionError::ApplicationClosed(close)
                if close.error_code == VarInt::from_u64(session_error::CONTROL_MESSAGE_TIMEOUT).unwrap()),
            "{closed:?}"
        );
        until(&fixture.relay, |stats| {
            stats.handshakes == 0 && stats.handshakes_late == 1
        })
        .await;
        let _next = within(fixture.client()).await;
        until(&fixture.relay, |stats| stats.sessions == 1).await;
    })
    .await
}

#[tokio::test]
async fn voice_and_signals_reach_every_subscriber_through_one_upstream_subscription() {
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();

        // The first subscriber makes the relay subscribe to the publisher.
        let first = fixture.client().await;
        let subscribing = first.subscribe(device(1), b"audio".to_vec(), Parameters::default());
        let accepting = accept_subscribe(&publisher, b"audio", 9);
        let (first_subscription, _upstream) =
            within(async { tokio::join!(subscribing, accepting) }).await;
        let first_subscription = first_subscription.unwrap();
        // The track's properties pass through unchanged (7.8).
        assert_eq!(first_subscription.properties, [KeyValue::Int(0x3800, 7)]);

        // The second joins the same upstream subscription: the publisher
        // sees no new request.
        let second = fixture.client().await;
        let second_subscription =
            within(second.subscribe(device(1), b"audio".to_vec(), Parameters::default()))
                .await
                .unwrap();
        assert_eq!(
            second_subscription.track_alias,
            first_subscription.track_alias
        );
        assert_eq!(fixture.relay.stats().tracks, 1);

        // Voice: the publisher's alias is replaced by the relay's.
        let packet = [0x5A; 120];
        publisher.send_object(&voice(9, 41, &packet)).unwrap();
        for subscriber in [&first, &second] {
            let datagram = within(subscriber.read_datagram()).await.unwrap();
            let object = ObjectDatagram::decode(&datagram).unwrap();
            assert_eq!(object.track_alias, first_subscription.track_alias);
            assert_eq!((object.group, object.object), (41, 0));
            assert_eq!(object.content, ObjectContent::Payload(&packet));
        }

        // A signal stream with two objects.
        let mut writer = within(publisher.open_subgroup(signal_header(9, 42)))
            .await
            .unwrap();
        writer.write(&payload(0, b"call request")).await.unwrap();
        writer.write(&payload(1, b"end")).await.unwrap();
        writer.finish();
        for subscriber in [&first, &second] {
            let mut stream = within(subscriber.accept_subgroup()).await.unwrap();
            assert_eq!(
                stream.header,
                signal_header(first_subscription.track_alias, 42)
            );
            let object = within(stream.next()).await.unwrap().unwrap().object;
            assert_eq!(object, payload(0, b"call request"));
            let object = within(stream.next()).await.unwrap().unwrap().object;
            assert_eq!(object, payload(1, b"end"));
            assert!(within(stream.next()).await.unwrap().is_none());
        }

        let stats = fixture.relay.stats();
        assert_eq!((stats.datagrams_in, stats.datagrams_out), (1, 2));
        assert_eq!((stats.streams_in, stats.streams_out), (1, 2));
        assert_eq!((stats.datagrams_dropped, stats.streams_dropped), (0, 0));

        // A subscriber that joins later is told the largest object so far
        // (3.1.4).
        let third = fixture.client().await;
        let third_subscription =
            within(third.subscribe(device(1), b"audio".to_vec(), Parameters::default()))
                .await
                .unwrap();
        assert_eq!(
            third_subscription.parameters.largest_object,
            Some(Location {
                group: 42,
                object: 1
            })
        );
    })
    .await
}

/// What a publisher says of its largest object while the subscription
/// stands counts for those who join later (7.5).
#[tokio::test]
async fn a_largest_object_told_later_is_passed_on() {
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let first = fixture.client().await;
        let subscribing = first.subscribe(device(1), b"audio".to_vec(), Parameters::default());
        let accepting = accept_subscribe(&publisher, b"audio", 9);
        let (subscription, mut upstream) =
            within(async { tokio::join!(subscribing, accepting) }).await;
        let subscription = subscription.unwrap();
        assert_eq!(subscription.parameters.largest_object, None);

        // The second is behind the first: it takes nothing back.
        for (told, largest) in [((7, 3), (7, 3)), ((6, 9), (7, 3)), ((8, 0), (8, 0))] {
            let at = |(group, object)| Some(Location { group, object });
            let notify = Message::PublishStateNotify {
                parameters: Parameters {
                    largest_object: at(told),
                    ..Parameters::default()
                },
            };
            within(upstream.send(&notify)).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            let later = fixture.client().await;
            let joined = later.subscribe(device(1), b"audio".to_vec(), Parameters::default());
            let joined = within(joined).await.unwrap();
            assert_eq!(joined.parameters.largest_object, at(largest), "{told:?}");
        }
    })
    .await
}

#[tokio::test]
async fn a_subscription_without_a_publisher_is_refused() {
    run(async {
        let fixture = Fixture::start();
        let subscriber = fixture.client().await;
        for namespace in [device(1), Namespace::new([".session", "x"])] {
            let refused =
                within(subscriber.subscribe(namespace, b"audio".to_vec(), Parameters::default()))
                    .await;
            let Err(Error::Refused(error)) = refused else {
                panic!("not refused")
            };
            assert_eq!(error.code, request_error::DOES_NOT_EXIST);
        }

        // A range of a track needs somebody to count its objects, and older
        // ones a cache: this relay has neither.
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let start = Location::default();
        for filter in [Filter::ToGroup(start, 3), Filter::To(start, start)] {
            let range = || Parameters {
                location_filter: Some(filter),
                ..Parameters::default()
            };
            let track = within(subscriber.subscribe(device(1), b"audio".to_vec(), range())).await;
            let tracks = within(subscriber.subscribe_tracks(device(1), range())).await;
            for refused in [track.err(), tracks.err()] {
                let Some(Error::Refused(error)) = refused else {
                    panic!("not refused: {refused:?}")
                };
                assert_eq!(error.code, request_error::NOT_SUPPORTED);
            }
        }
        assert_eq!(fixture.relay.stats().tracks, 0);
    })
    .await
}

#[tokio::test]
async fn a_publisher_that_refuses_is_reported_to_the_subscriber() {
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let subscriber = fixture.client().await;
        let subscribing = subscriber.subscribe(device(1), b"video".to_vec(), Parameters::default());
        let refusing = async {
            let request = next_request(&publisher).await;
            let mut error = refusal(request_error::UNAUTHORIZED, "not for you");
            error.retry_interval = 3001;
            request.reject(error).await.unwrap();
        };
        let (refused, ()) = within(async { tokio::join!(subscribing, refusing) }).await;
        let Err(Error::Refused(error)) = refused else {
            panic!("not refused")
        };
        assert_eq!(error.code, request_error::UNAUTHORIZED);
        assert_eq!(error.retry_interval, 3001);
        assert_eq!(error.reason, "not for you");
        until(&fixture.relay, |stats| stats.tracks == 0).await;
    })
    .await
}

#[tokio::test]
async fn a_track_is_subscribed_once_per_session() {
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let subscriber = fixture.client().await;
        let subscribing = subscriber.subscribe(device(1), b"audio".to_vec(), Parameters::default());
        let accepting = accept_subscribe(&publisher, b"audio", 1);
        let (subscription, _upstream) =
            within(async { tokio::join!(subscribing, accepting) }).await;
        let _subscription = subscription.unwrap();
        let again =
            within(subscriber.subscribe(device(1), b"audio".to_vec(), Parameters::default())).await;
        let Err(Error::Refused(error)) = again else {
            panic!("not refused")
        };
        // It may ask again: the first one may have ended by then.
        assert_eq!(error.code, request_error::UNAVAILABLE);
        assert!(error.retry_interval > 0);
    })
    .await
}

#[tokio::test]
async fn the_upstream_subscription_ends_with_its_last_subscriber() {
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let first = fixture.client().await;
        let subscribing = first.subscribe(device(1), b"audio".to_vec(), Parameters::default());
        let accepting = accept_subscribe(&publisher, b"audio", 4);
        let (first_subscription, mut upstream) =
            within(async { tokio::join!(subscribing, accepting) }).await;
        let first_subscription = first_subscription.unwrap();
        let second = fixture.client().await;
        let second_subscription =
            within(second.subscribe(device(1), b"audio".to_vec(), Parameters::default()))
                .await
                .unwrap();

        // One leaves: the other still gets voice.
        drop(first_subscription);
        publisher.send_object(&voice(4, 1, b"one")).unwrap();
        let datagram = within(second.read_datagram()).await.unwrap();
        let object = ObjectDatagram::decode(&datagram).unwrap();
        assert_eq!(object.content, ObjectContent::Payload(b"one"));

        // The last leaves: the relay cancels at the publisher.
        drop(second_subscription);
        assert_eq!(within(upstream.ended()).await, RequestEnd::Cancelled);
        until(&fixture.relay, |stats| stats.tracks == 0).await;

        // Voice for a track nobody wants is dropped, and counted.
        publisher.send_object(&voice(4, 2, b"two")).unwrap();
        until(&fixture.relay, |stats| stats.datagrams_dropped == 1).await;

        // A new subscriber starts a new upstream subscription.
        let subscribing = first.subscribe(device(1), b"audio".to_vec(), Parameters::default());
        let accepting = accept_subscribe(&publisher, b"audio", 5);
        let (subscription, _upstream) =
            within(async { tokio::join!(subscribing, accepting) }).await;
        assert!(subscription.is_ok());
    })
    .await
}

#[tokio::test]
async fn a_track_the_publisher_ends_is_ended_for_its_subscribers() {
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let subscriber = fixture.client().await;
        let subscribing =
            subscriber.subscribe(device(1), b"signal".to_vec(), Parameters::default());
        let accepting = accept_subscribe(&publisher, b"signal", 2);
        let (subscription, upstream) = within(async { tokio::join!(subscribing, accepting) }).await;
        let mut subscription = subscription.unwrap();

        let mut writer = within(publisher.open_subgroup(signal_header(2, 0)))
            .await
            .unwrap();
        writer.write(&payload(0, b"event")).await.unwrap();
        writer.finish();
        let mut stream = within(subscriber.accept_subgroup()).await.unwrap();
        assert!(within(stream.next()).await.unwrap().is_some());

        upstream
            .done(publish_done::TRACK_ENDED, 1, "device going down")
            .await
            .unwrap();
        let done = within(subscription.done()).await.unwrap();
        assert_eq!(done.status, publish_done::TRACK_ENDED);
        // The streams the relay opened for this subscriber.
        assert_eq!(done.stream_count, 1);
        until(&fixture.relay, |stats| stats.tracks == 0).await;
    })
    .await
}

/// Voice sent just before the publisher ends its track is still passed on,
/// also when both reach the relay in one packet.
#[tokio::test]
async fn the_last_voice_before_the_publisher_ends_a_track_is_passed_on() {
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let subscriber = fixture.client().await;
        for call in 0..20 {
            let subscribing =
                subscriber.subscribe(device(1), b"voice".to_vec(), Parameters::default());
            let accepting = accept_subscribe(&publisher, b"voice", call);
            let (subscription, upstream) =
                within(async { tokio::join!(subscribing, accepting) }).await;
            let mut subscription = subscription.unwrap();
            for group in 0..3 {
                publisher
                    .send_object(&voice(call, group, b"20 ms"))
                    .unwrap();
            }
            upstream
                .done(publish_done::TRACK_ENDED, 0, "call over")
                .await
                .unwrap();
            for group in 0..3 {
                let datagram = within(subscriber.read_datagram()).await.unwrap();
                let object = ObjectDatagram::decode(&datagram).unwrap();
                assert_eq!(object.group, group, "call {call}");
            }
            within(subscription.done()).await.unwrap();
        }
    })
    .await
}

/// PUBLISH_DONE counts the publisher's subgroup streams (9.9) and may
/// overtake the last of them on its way: the relay waits for them, so the
/// subscriber gets every object and the count of what it got.
#[tokio::test]
async fn the_last_stream_of_a_subscribed_track_arrives_after_publish_done() {
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let subscriber = fixture.client().await;
        let subscribing =
            subscriber.subscribe(device(1), b"signal".to_vec(), Parameters::default());
        let accepting = accept_subscribe(&publisher, b"signal", 2);
        let (subscription, upstream) = within(async { tokio::join!(subscribing, accepting) }).await;
        let mut subscription = subscription.unwrap();

        let mut first = within(publisher.open_subgroup(signal_header(2, 0)))
            .await
            .unwrap();
        first.write(&payload(0, b"first")).await.unwrap();
        first.finish();
        let mut stream = within(subscriber.accept_subgroup()).await.unwrap();
        assert!(within(stream.next()).await.unwrap().is_some());

        // The end, counting two streams, overtakes the second.
        upstream
            .done(publish_done::TRACK_ENDED, 2, "")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut last = within(publisher.open_subgroup(signal_header(2, 1)))
            .await
            .unwrap();
        last.write(&payload(0, b"last")).await.unwrap();
        last.finish();

        let mut stream = within(subscriber.accept_subgroup()).await.unwrap();
        let received = within(stream.next()).await.unwrap().unwrap();
        assert_eq!(received.object.content, ObjectContent::Payload(b"last"));
        let done = within(subscription.done()).await.unwrap();
        assert_eq!(done.status, publish_done::TRACK_ENDED);
        assert_eq!(done.stream_count, 2);
        until(&fixture.relay, |stats| stats.tracks == 0).await;
    })
    .await
}

/// The stream count of PUBLISH_DONE is not always met: a stream reset
/// before its header, or a publisher that cannot count (2^62-1). The
/// track ends all the same, a short while later.
#[tokio::test]
async fn a_track_ends_when_publish_done_counts_streams_that_never_come() {
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let subscriber = fixture.client().await;
        let subscribing =
            subscriber.subscribe(device(1), b"signal".to_vec(), Parameters::default());
        let accepting = accept_subscribe(&publisher, b"signal", 2);
        let (subscription, upstream) = within(async { tokio::join!(subscribing, accepting) }).await;
        let mut subscription = subscription.unwrap();

        upstream
            .done(publish_done::TRACK_ENDED, (1 << 62) - 1, "")
            .await
            .unwrap();
        let done = within(subscription.done()).await.unwrap();
        assert_eq!(done.status, publish_done::TRACK_ENDED);
        assert_eq!(done.stream_count, 0);
        until(&fixture.relay, |stats| stats.tracks == 0).await;
    })
    .await
}

#[tokio::test]
async fn a_publisher_that_disconnects_ends_its_tracks_and_namespaces() {
    run(async {
        let fixture = Fixture::start();
        let watcher = fixture.client().await;
        let mut watch =
            within(watcher.subscribe_namespace(Namespace::new(["rs"]), Parameters::default()))
                .await
                .unwrap();

        let publisher = fixture.client().await;
        let announcement = within(publisher.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        assert_eq!(
            within(watch.next()).await,
            Ok(NamespaceEvent::Published(device(1)))
        );
        let subscriber = fixture.client().await;
        let subscribing = subscriber.subscribe(device(1), b"audio".to_vec(), Parameters::default());
        let accepting = accept_subscribe(&publisher, b"audio", 1);
        let (subscription, upstream) = within(async { tokio::join!(subscribing, accepting) }).await;
        let mut subscription = subscription.unwrap();

        // The device vanishes without a word.
        drop((announcement, upstream));
        publisher.close(session_error::NO_ERROR, "");
        // It did not end the track, so the subscriber hears that it went
        // away: a relay told so looks for it elsewhere.
        let done = within(subscription.done()).await.unwrap();
        assert_eq!(done.status, publish_done::GOING_AWAY);
        assert_eq!(
            within(watch.next()).await,
            Ok(NamespaceEvent::Withdrawn(device(1)))
        );
        until(&fixture.relay, |stats| {
            (stats.tracks, stats.namespaces, stats.sessions) == (0, 0, 2)
        })
        .await;
    })
    .await
}

#[tokio::test]
async fn namespaces_are_reported_under_a_prefix_as_they_come_and_go() {
    run(async {
        let fixture = Fixture::start();
        let first = fixture.client().await;
        let _one = within(first.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let _other_site = within(first.publish_namespace(
            Namespace::new(["rs", "site2", "dev9"]),
            Parameters::default(),
        ))
        .await
        .unwrap();

        // What exists under the prefix is reported first.
        let watcher = fixture.client().await;
        let prefix = Namespace::new(["rs", "site1"]);
        let mut watch = within(watcher.subscribe_namespace(prefix.clone(), Parameters::default()))
            .await
            .unwrap();
        assert_eq!(
            within(watch.next()).await,
            Ok(NamespaceEvent::Published(device(1)))
        );

        // Then changes: a second device, and a second announcer of the
        // first, which is no change.
        let second = fixture.client().await;
        let two = within(second.publish_namespace(device(2), Parameters::default()))
            .await
            .unwrap();
        let again = within(second.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        assert_eq!(
            within(watch.next()).await,
            Ok(NamespaceEvent::Published(device(2)))
        );
        drop(again);
        drop(two);
        assert_eq!(
            within(watch.next()).await,
            Ok(NamespaceEvent::Withdrawn(device(2)))
        );

        // A second watch on the same session may overlap the first, in
        // either direction, and hears everything under its own prefix.
        for (overlapping, here) in [(Namespace::new(["rs"]), Some(device(1))), (device(3), None)] {
            let mut second = within(watcher.subscribe_namespace(overlapping, none()))
                .await
                .unwrap();
            if let Some(here) = here {
                assert_eq!(
                    within(second.next()).await,
                    Ok(NamespaceEvent::Published(here))
                );
            }
        }

        // Reserved and empty namespaces cannot be announced.
        for (namespace, code) in [
            (Namespace::new([".x"]), request_error::DOES_NOT_EXIST),
            (Namespace::default(), request_error::UNAUTHORIZED),
        ] {
            let refused = within(first.publish_namespace(namespace, Parameters::default())).await;
            let Err(Error::Refused(error)) = refused else {
                panic!("not refused")
            };
            assert_eq!(error.code, code);
        }
    })
    .await
}

#[tokio::test]
async fn the_longest_announced_namespace_gets_the_subscription() {
    run(async {
        let fixture = Fixture::start();
        let site = fixture.client().await;
        let _site =
            within(site.publish_namespace(Namespace::new(["rs", "site1"]), Parameters::default()))
                .await
                .unwrap();
        let device_session = fixture.client().await;
        let _device = within(device_session.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();

        let subscriber = fixture.client().await;
        // The device's own announcement wins for its tracks.
        let subscribing = subscriber.subscribe(device(1), b"audio".to_vec(), Parameters::default());
        let accepting = accept_subscribe(&device_session, b"audio", 1);
        let (subscription, _device_upstream) =
            within(async { tokio::join!(subscribing, accepting) }).await;
        assert!(subscription.is_ok());
        // Another device of the site falls to the site's announcement.
        let subscribing = subscriber.subscribe(device(2), b"audio".to_vec(), Parameters::default());
        let accepting = accept_subscribe(&site, b"audio", 1);
        let (subscription, _site_upstream) =
            within(async { tokio::join!(subscribing, accepting) }).await;
        assert!(subscription.is_ok());
    })
    .await
}

#[tokio::test]
async fn a_broken_object_closes_its_publisher_and_nobody_else() {
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let subscriber = fixture.client().await;
        let subscribing = subscriber.subscribe(device(1), b"audio".to_vec(), Parameters::default());
        let accepting = accept_subscribe(&publisher, b"audio", 1);
        let (subscription, _upstream) =
            within(async { tokio::join!(subscribing, accepting) }).await;
        let mut subscription = subscription.unwrap();

        // Datagram type 0x10 is not one the draft defines.
        publisher
            .send_datagram(vec![0x10, 0x01, 0x00].into(), None)
            .unwrap();
        let reason = within(publisher.closed()).await;
        assert!(reason.contains("invalid datagram type"), "{reason}");

        // The subscriber is told the publisher went away, and its session
        // is up.
        let done = within(subscription.done()).await.unwrap();
        assert_eq!(done.status, publish_done::GOING_AWAY);
        assert!(subscriber.connection().close_reason().is_none());
        assert_eq!(fixture.relay.stats().datagrams_out, 0);
    })
    .await
}

#[tokio::test]
async fn an_empty_object_that_ends_its_group_is_passed_on() {
    // The draft lets a datagram end its group with no payload (11.2),
    // where a status datagram cannot end one. The relay passes it on, and
    // the publisher's session stays.
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let subscriber = fixture.client().await;
        let subscribing = subscriber.subscribe(device(1), b"audio".to_vec(), Parameters::default());
        let accepting = accept_subscribe(&publisher, b"audio", 1);
        let (subscription, _upstream) =
            within(async { tokio::join!(subscribing, accepting) }).await;
        let _subscription = subscription.unwrap();

        // END_OF_GROUP with the default priority (0x0A), alias 1, group 7,
        // object 3, and nothing after.
        publisher
            .send_datagram(vec![0x0A, 0x01, 0x07, 0x03].into(), None)
            .unwrap();
        let datagram = within(subscriber.read_datagram()).await.unwrap();
        let object = ObjectDatagram::decode(&datagram).unwrap();
        assert_eq!(
            (object.group, object.object, object.end_of_group),
            (7, 3, true)
        );
        assert_eq!(object.content, ObjectContent::Payload(b""));
        assert!(publisher.connection().close_reason().is_none());
    })
    .await
}

#[tokio::test]
async fn a_subscriber_that_cannot_keep_up_loses_its_stream_and_delays_nobody() {
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();

        // One subscriber takes no stream beyond the relay's control
        // stream, one takes a stream but only 2,000 bytes of it and never
        // reads, and one is healthy.
        let mut none = limits();
        none.max_concurrent_uni_streams(VarInt::from_u32(1));
        let closed = fixture.client_with(none).await;
        let mut narrow = limits();
        narrow.stream_receive_window(VarInt::from_u32(2000));
        let stuck = fixture.client_with(narrow).await;
        let healthy = fixture.client().await;

        let subscribing = closed.subscribe(device(1), b"signal".to_vec(), Parameters::default());
        let accepting = accept_subscribe(&publisher, b"signal", 1);
        let (closed_subscription, mut upstream) =
            within(async { tokio::join!(subscribing, accepting) }).await;
        let _closed_subscription = closed_subscription.unwrap();
        let _stuck_subscription =
            within(stuck.subscribe(device(1), b"signal".to_vec(), Parameters::default()))
                .await
                .unwrap();
        let _healthy_subscription =
            within(healthy.subscribe(device(1), b"signal".to_vec(), Parameters::default()))
                .await
                .unwrap();

        // 200 objects of 100 bytes on one stream: ten times what the stuck
        // subscriber's window holds.
        let sending = async {
            let mut writer = publisher.open_subgroup(signal_header(1, 0)).await.unwrap();
            for object in 0..200 {
                writer.write(&payload(object, &[7; 100])).await.unwrap();
            }
            writer.finish();
        };
        let receiving = async {
            let mut stream = healthy.accept_subgroup().await.unwrap();
            let mut objects = 0;
            while let Some(received) = stream.next().await.unwrap() {
                assert_eq!(received.object.object, objects);
                objects += 1;
            }
            objects
        };
        let ((), objects) = within(async { tokio::join!(sending, receiving) }).await;
        assert_eq!(objects, 200);

        // Opened for the stuck and the healthy subscriber; lost by the stuck
        // one, and later by the closed one, which had none free in time.
        until(&fixture.relay, |stats| stats.streams_dropped == 2).await;
        let stats = fixture.relay.stats();
        assert_eq!((stats.streams_in, stats.streams_out), (1, 2));
        // The stuck subscriber's stream was reset, its session is still up.
        assert!(stuck.connection().close_reason().is_none());
        assert!(
            tokio::time::timeout(Duration::from_millis(50), upstream.ended())
                .await
                .is_err()
        );
    })
    .await
}

#[tokio::test]
async fn a_session_may_hold_more_requests_as_it_uses_them() {
    run(async {
        let fixture = Fixture::start();
        // The publisher lets the relay open 400 requests toward it; the
        // subscriber starts with the relay's 8 toward the relay.
        let publisher = fixture
            .client_with(transport(400, 64, Duration::from_secs(10), None).unwrap())
            .await;
        let _announcement = within(publisher.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let accepting = publisher.clone();
        tokio::task::spawn_local(async move {
            let mut upstream = Vec::new();
            let mut alias = 0;
            while let Ok(incoming) = accepting.accept_request().await {
                let Ok(Some(request)) = incoming.request().await else {
                    continue;
                };
                alias += 1;
                let accepted = Message::SubscribeOk {
                    track_alias: alias,
                    parameters: Parameters::default(),
                    properties: vec![],
                };
                upstream.extend(request.accept(accepted).await);
            }
        });

        let subscriber = fixture.client().await;
        let mut subscriptions = Vec::new();
        for track in 0..300 {
            let name = format!("track{track}").into_bytes();
            let subscription =
                within(subscriber.subscribe(device(1), name, Parameters::default())).await;
            subscriptions.push(subscription.unwrap());
        }
        assert_eq!(fixture.relay.stats().tracks, 300);
    })
    .await
}

/// A device may hold only a few requests open, however many it opens:
/// each costs the relay about 10 KB. A server may hold many.
#[tokio::test]
async fn a_device_holds_only_a_few_requests_open() {
    run(async {
        let fixture = Fixture::start();
        let mut roots = RootCertStore::empty();
        roots.add(fixture.certificate.clone()).unwrap();
        let config = client_config(roots, limits()).unwrap();
        let connection = fixture
            .endpoint
            .connect_with(config, fixture.address, "localhost")
            .unwrap()
            .await
            .unwrap();
        let name = "xx/acme/4711";
        let mut options =
            moqt_location::device_options(name.as_bytes(), moqt_location::next_connect_count(0));
        options.push(implementation_option());
        let device = within(Session::start(connection, Role::Client, options))
            .await
            .unwrap();
        // Waiting subscriptions in its own namespace, far more than it needs.
        let mut held = Vec::new();
        for track in 0..100 {
            let session = device.clone();
            held.push(tokio::task::spawn_local(async move {
                session
                    .subscribe(
                        Namespace::new(name.split('/')),
                        format!("t{track}").into_bytes(),
                        waiting(),
                    )
                    .await
            }));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let limit = u64::from(Limits::default().device_requests_max);
        assert_eq!(fixture.relay.stats().tracks, limit);
    })
    .await
}

#[tokio::test]
async fn a_session_may_hold_more_subgroup_streams_as_it_uses_them() {
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let subscriber = fixture.client().await;
        let subscribing =
            subscriber.subscribe(device(1), b"signal".to_vec(), Parameters::default());
        let accepting = accept_subscribe(&publisher, b"signal", 9);
        let (subscription, _upstream) =
            within(async { tokio::join!(subscribing, accepting) }).await;
        // Kept to the end: dropping it would cancel the subscription.
        let subscription = subscription.unwrap();
        let alias = subscription.track_alias;

        // 50 streams open at once, none finished: the relay starts each
        // session at 8 and must raise the limit as the publisher uses it.
        let mut writers = Vec::new();
        for group in 0..50 {
            let mut writer = within(publisher.open_subgroup(signal_header(9, group)))
                .await
                .unwrap();
            writer.write(&payload(0, b"open")).await.unwrap();
            writers.push(writer);
        }
        let mut groups = Vec::new();
        for _ in 0..50 {
            let mut stream = within(subscriber.accept_subgroup()).await.unwrap();
            assert_eq!(stream.header.track_alias, alias);
            let object = within(stream.next()).await.unwrap().unwrap().object;
            assert_eq!(object, payload(0, b"open"));
            groups.push(stream.header.group);
        }
        groups.sort_unstable();
        assert_eq!(groups, (0..50).collect::<Vec<_>>());
        assert_eq!(fixture.relay.stats().streams_dropped, 0);
    })
    .await
}

/// A burst of signals, each a track of its own with one stream, to one
/// subscriber that takes 8 at a time beside the relay's control stream: the
/// relay sends each as soon as a stream is free, and drops none.
#[tokio::test]
async fn a_burst_of_streams_waits_for_free_ones() {
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let few = transport(8, 9, Duration::from_secs(10), None).unwrap();
        let subscriber = fixture.client_with(few).await;
        let subscribing =
            subscriber.subscribe(device(1), b"signal".to_vec(), Parameters::default());
        let accepting = accept_subscribe(&publisher, b"signal", 9);
        let (subscription, _upstream) =
            within(async { tokio::join!(subscribing, accepting) }).await;
        let _subscription = subscription.unwrap();
        // One object each, and one of two objects that comes in parts.
        let mut parts = within(publisher.open_subgroup(signal_header(9, 0)))
            .await
            .unwrap();
        for group in 1..200 {
            let mut writer = within(publisher.open_subgroup(signal_header(9, group)))
                .await
                .unwrap();
            writer.write(&payload(0, b"signal")).await.unwrap();
            writer.finish();
        }
        parts.write(&payload(0, b"signal")).await.unwrap();
        parts.write(&payload(1, b"signal")).await.unwrap();
        parts.finish();
        let mut groups = Vec::new();
        for _ in 0..200 {
            let mut stream = within(subscriber.accept_subgroup()).await.unwrap();
            let mut objects = 0;
            while let Some(received) = within(stream.next()).await.unwrap() {
                assert_eq!(received.object, payload(objects, b"signal"));
                objects += 1;
            }
            let group = stream.header.group;
            assert_eq!(objects, if group == 0 { 2 } else { 1 });
            groups.push(group);
        }
        groups.sort_unstable();
        assert_eq!(groups, (0..200).collect::<Vec<_>>());
        let stats = fixture.relay.stats();
        assert_eq!((stats.streams_out, stats.streams_dropped), (200, 0));
    })
    .await
}

/// A subgroup of many objects that waits for a stream arrives whole.
#[tokio::test]
async fn a_late_stream_of_many_objects_arrives_whole() {
    a_late_stream(100, 6, true).await;
}

/// One of more bytes than are kept while it waits for a stream is not passed
/// off as whole: its stream is reset.
#[tokio::test]
async fn a_late_stream_that_lost_objects_is_reset() {
    a_late_stream(20, 60_000, false).await;
}

/// A subgroup of so many objects of so many bytes comes while the subscriber
/// has no stream free, and then has one: it arrives whole, or is reset.
async fn a_late_stream(objects: u64, bytes: usize, whole: bool) {
    let object = vec![7; bytes];
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let few = transport(8, 2, Duration::from_secs(10), None).unwrap();
        let subscriber = fixture.client_with(few).await;
        let subscribing =
            subscriber.subscribe(device(1), b"signal".to_vec(), Parameters::default());
        let accepting = accept_subscribe(&publisher, b"signal", 9);
        let (subscription, _upstream) =
            within(async { tokio::join!(subscribing, accepting) }).await;
        let _subscription = subscription.unwrap();
        let mut first = within(publisher.open_subgroup(signal_header(9, 0)))
            .await
            .unwrap();
        first.write(&payload(0, b"signal")).await.unwrap();
        until(&fixture.relay, |stats| stats.streams_out == 1).await;
        let mut long = within(publisher.open_subgroup(signal_header(9, 1)))
            .await
            .unwrap();
        for at in 0..objects {
            within(long.write(&payload(at, &object))).await.unwrap();
        }
        long.finish();
        until(&fixture.relay, |stats| stats.streams_in == 2).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        first.finish();
        let mut stream = within(subscriber.accept_subgroup()).await.unwrap();
        while within(stream.next()).await.unwrap().is_some() {}
        drop(stream);
        // Reset before anything of it was read, it may not show at all.
        let late = tokio::time::timeout(Duration::from_millis(500), async {
            let mut stream = subscriber.accept_subgroup().await.unwrap();
            let mut came = 0;
            loop {
                match stream.next().await {
                    Ok(Some(_)) => came += 1,
                    Ok(None) => return Some(came),
                    Err(_) => return None,
                }
            }
        });
        let came = late.await.unwrap_or(None);
        assert_eq!(came, whole.then_some(objects));
        let dropped = fixture.relay.stats().streams_dropped;
        assert_eq!(dropped, u64::from(!whole));
    })
    .await
}

/// A subscriber that opens no stream again within the time one waits loses
/// it; its session and the others' streams go on.
#[tokio::test]
async fn a_stream_waits_for_a_free_one_only_so_long() {
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let few = transport(8, 9, Duration::from_secs(10), None).unwrap();
        let subscriber = fixture.client_with(few).await;
        let subscribing =
            subscriber.subscribe(device(1), b"signal".to_vec(), Parameters::default());
        let accepting = accept_subscribe(&publisher, b"signal", 9);
        let (subscription, upstream) = within(async { tokio::join!(subscribing, accepting) }).await;
        let mut subscription = subscription.unwrap();
        // Eight stay open and take all there are; the ninth finds none.
        let mut open = Vec::new();
        for group in 0..9 {
            let mut writer = within(publisher.open_subgroup(signal_header(9, group)))
                .await
                .unwrap();
            writer.write(&payload(0, b"signal")).await.unwrap();
            open.push(writer);
        }
        until(&fixture.relay, |stats| stats.streams_dropped == 1).await;
        assert_eq!(fixture.relay.stats().streams_out, 8);
        for writer in open {
            writer.finish();
        }
        let mut writer = within(publisher.open_subgroup(signal_header(9, 9)))
            .await
            .unwrap();
        writer.write(&payload(0, b"signal")).await.unwrap();
        writer.finish();
        let mut last = 0;
        while last < 9 {
            let mut stream = within(subscriber.accept_subgroup()).await.unwrap();
            last = stream.header.group;
            while within(stream.next()).await.unwrap().is_some() {}
        }
        // The subscriber waits for as many streams as the end names: not for
        // the one that was never opened.
        let ending = upstream.done(publish_done::TRACK_ENDED, 10, "over");
        within(ending).await.unwrap();
        let done = within(subscription.done()).await.unwrap();
        assert_eq!(done.stream_count, 9);
    })
    .await
}

#[tokio::test]
async fn a_subscriber_can_ask_not_to_be_sent_objects() {
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let quiet = fixture.client().await;
        let paused = Parameters {
            paused: Some(true),
            ..Parameters::default()
        };
        let subscribing = quiet.subscribe(device(1), b"audio".to_vec(), paused);
        let accepting = accept_subscribe(&publisher, b"audio", 1);
        let (quiet_subscription, _upstream) =
            within(async { tokio::join!(subscribing, accepting) }).await;
        let _quiet_subscription = quiet_subscription.unwrap();
        let listener = fixture.client().await;
        let _listener_subscription =
            within(listener.subscribe(device(1), b"audio".to_vec(), Parameters::default()))
                .await
                .unwrap();

        publisher.send_object(&voice(1, 0, b"hello")).unwrap();
        assert!(within(listener.read_datagram()).await.is_ok());
        let nothing = tokio::time::timeout(Duration::from_millis(50), quiet.read_datagram()).await;
        assert!(nothing.is_err());
        assert_eq!(fixture.relay.stats().datagrams_out, 1);
    })
    .await
}

/// Serves the relay's subscription at its publisher, which takes every
/// update and tells the PAUSED of each.
fn serve_updates(mut upstream: Responder) -> tokio::sync::mpsc::UnboundedReceiver<Option<bool>> {
    let (told, heard) = tokio::sync::mpsc::unbounded_channel();
    tokio::task::spawn_local(async move {
        upstream
            .serve(|update| {
                let _ = told.send(update.paused);
                Ok(())
            })
            .await
    });
    heard
}

fn paused(paused: bool) -> Parameters {
    Parameters {
        paused: Some(paused),
        ..Parameters::default()
    }
}

/// Pauses or resumes a subscription, and waits for the answer.
async fn pause(subscription: &mut moqt_quic::Subscription, pause: bool) {
    subscription.update(paused(pause)).unwrap();
    assert_eq!(within(subscription.next()).await.unwrap(), Event::Updated);
}

/// Whether a datagram comes within 100 ms.
async fn hears(session: &Session) -> bool {
    tokio::time::timeout(Duration::from_millis(100), session.read_datagram())
        .await
        .is_ok()
}

/// Whether the publisher is asked to pause or resume within 100 ms.
async fn told(heard: &mut tokio::sync::mpsc::UnboundedReceiver<Option<bool>>) -> Option<bool> {
    tokio::time::timeout(Duration::from_millis(100), heard.recv())
        .await
        .ok()
        .flatten()
        .flatten()
}

#[tokio::test]
async fn a_paused_subscriber_hears_nothing_until_it_resumes_and_keeps_its_subscription() {
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), none()))
            .await
            .unwrap();
        let listener = fixture.client().await;
        let subscribing = listener.subscribe(device(1), b"audio".to_vec(), none());
        let accepting = accept_subscribe(&publisher, b"audio", 1);
        let (subscription, upstream) = within(async { tokio::join!(subscribing, accepting) }).await;
        let mut subscription = subscription.unwrap();
        let mut heard = serve_updates(upstream);

        publisher.send_object(&voice(1, 0, b"before")).unwrap();
        assert!(hears(&listener).await);

        pause(&mut subscription, true).await;
        // Nobody listens now: the publisher is paused too (7.2).
        assert_eq!(within(heard.recv()).await, Some(Some(true)));
        publisher.send_object(&voice(1, 1, b"on hold")).unwrap();
        assert!(!hears(&listener).await);

        pause(&mut subscription, false).await;
        assert_eq!(within(heard.recv()).await, Some(Some(false)));
        publisher.send_object(&voice(1, 2, b"back")).unwrap();
        let datagram = within(listener.read_datagram()).await.unwrap();
        assert_eq!(ObjectDatagram::decode(&datagram).unwrap().group, 2);
        assert_eq!(fixture.relay.stats().tracks, 1);
    })
    .await
}

#[tokio::test]
async fn the_publisher_is_paused_once_every_subscriber_is_and_resumed_for_any() {
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), none()))
            .await
            .unwrap();
        let one = fixture.client().await;
        let subscribing = one.subscribe(device(1), b"audio".to_vec(), none());
        let accepting = accept_subscribe(&publisher, b"audio", 1);
        let (first, upstream) = within(async { tokio::join!(subscribing, accepting) }).await;
        let mut first = first.unwrap();
        let mut heard = serve_updates(upstream);
        let two = fixture.client().await;
        let mut second = within(two.subscribe(device(1), b"audio".to_vec(), none()))
            .await
            .unwrap();

        // One of two paused: the other still hears, the publisher sends on.
        pause(&mut first, true).await;
        assert_eq!(told(&mut heard).await, None);
        publisher.send_object(&voice(1, 0, b"to two")).unwrap();
        assert!(hears(&two).await);
        assert!(!hears(&one).await);

        // Both paused: so is the publisher.
        pause(&mut second, true).await;
        assert_eq!(within(heard.recv()).await, Some(Some(true)));

        // One that subscribes unpaused wants objects at once (7.5).
        let three = fixture.client().await;
        let third = within(three.subscribe(device(1), b"audio".to_vec(), none()))
            .await
            .unwrap();
        assert_eq!(within(heard.recv()).await, Some(Some(false)));
        publisher.send_object(&voice(1, 1, b"to three")).unwrap();
        assert!(hears(&three).await);
        assert!(!hears(&one).await);
        assert!(!hears(&two).await);

        // It leaves, and all who are left are paused again.
        drop(third);
        assert_eq!(within(heard.recv()).await, Some(Some(true)));
        pause(&mut first, false).await;
        assert_eq!(within(heard.recv()).await, Some(Some(false)));
        publisher.send_object(&voice(1, 2, b"to one")).unwrap();
        assert!(hears(&one).await);
        assert!(!hears(&two).await);
    })
    .await
}

#[tokio::test]
async fn an_update_the_relay_cannot_take_ends_only_that_subscription() {
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), none()))
            .await
            .unwrap();
        let one = fixture.client().await;
        let subscribing = one.subscribe(device(1), b"audio".to_vec(), none());
        let accepting = accept_subscribe(&publisher, b"audio", 1);
        let (first, upstream) = within(async { tokio::join!(subscribing, accepting) }).await;
        let mut first = first.unwrap();
        let mut heard = serve_updates(upstream);
        let two = fixture.client().await;
        let _second = within(two.subscribe(device(1), b"audio".to_vec(), none()))
            .await
            .unwrap();

        // Older objects, which only a FETCH brings here.
        let fill = Parameters {
            fill: Some(Box::new(Parameters {
                location_filter: Some(Filter::Groups(2)),
                ..Parameters::default()
            })),
            ..Parameters::default()
        };
        first.update(fill).unwrap();
        assert_eq!(within(first.next()).await.unwrap(), Event::Updated);
        let Event::Done(done) = within(first.next()).await.unwrap() else {
            panic!("not ended")
        };
        assert_eq!(done.status, publish_done::UPDATE_FAILED);

        publisher.send_object(&voice(1, 0, b"to two")).unwrap();
        assert!(hears(&two).await);
        assert_eq!(told(&mut heard).await, None);
    })
    .await
}

fn none() -> Parameters {
    Parameters::default()
}

/// A SUBSCRIBE that waits for a publisher for as long as it takes.
fn waiting() -> Parameters {
    Parameters {
        rendezvous_timeout: Some(1 << 40),
        ..Parameters::default()
    }
}

async fn publish(
    session: &Session,
    namespace: Namespace,
    name: &[u8],
    track_alias: u64,
) -> Result<moqt_quic::Publication, Error> {
    let properties = vec![KeyValue::Int(0x3800, 7)];
    let parameters = Parameters::default();
    session
        .publish(
            namespace,
            name.to_vec(),
            track_alias,
            parameters,
            properties,
        )
        .await
}

#[tokio::test]
async fn an_idle_device_waits_for_a_publish_and_then_gets_its_signal() {
    run(async {
        let fixture = Fixture::start();
        let device_session = fixture.client().await;
        let server = fixture.client().await;

        // The device holds one SUBSCRIBE for its incoming signals. Nothing
        // of it reaches the server's session.
        let holding = device_session.clone();
        let held = tokio::task::spawn_local(async move {
            holding
                .subscribe(device(1), b"in".to_vec(), waiting())
                .await
        });
        until(&fixture.relay, |stats| stats.waiting == 1).await;
        assert!(!held.is_finished());

        // The server has a signal for the device: it publishes the track.
        let publication = within(publish(&server, device(1), b"in", 9)).await.unwrap();
        let mut subscription = within(held).await.unwrap().unwrap();
        assert_eq!(subscription.properties, vec![KeyValue::Int(0x3800, 7)]);
        assert_eq!(fixture.relay.stats().waiting, 0);

        let mut writer = within(server.open_subgroup(signal_header(9, 0)))
            .await
            .unwrap();
        writer.write(&payload(0, b"call request")).await.unwrap();
        writer.finish();
        let mut stream = within(device_session.accept_subgroup()).await.unwrap();
        assert_eq!(stream.header.track_alias, subscription.track_alias);
        let received = within(stream.next()).await.unwrap().unwrap();
        assert_eq!(
            received.object.content,
            ObjectContent::Payload(b"call request")
        );

        // The server ends the track, and the device is told.
        publication
            .done(publish_done::TRACK_ENDED, 1, "")
            .await
            .unwrap();
        let done = within(subscription.done()).await.unwrap();
        assert_eq!(done.status, publish_done::TRACK_ENDED);
        until(&fixture.relay, |stats| stats.tracks == 0).await;
    })
    .await
}

/// As for a subscribed track: PUBLISH_DONE overtakes the last stream of a
/// track the publisher offered with PUBLISH, and the relay waits for it.
#[tokio::test]
async fn the_last_stream_of_a_published_track_arrives_after_publish_done() {
    run(async {
        let fixture = Fixture::start();
        let device_session = fixture.client().await;
        let server = fixture.client().await;
        let holding = device_session.clone();
        let held = tokio::task::spawn_local(async move {
            holding
                .subscribe(device(1), b"in".to_vec(), waiting())
                .await
        });
        until(&fixture.relay, |stats| stats.waiting == 1).await;
        let publication = within(publish(&server, device(1), b"in", 9)).await.unwrap();
        let mut subscription = within(held).await.unwrap().unwrap();

        let mut first = within(server.open_subgroup(signal_header(9, 0)))
            .await
            .unwrap();
        first.write(&payload(0, b"first")).await.unwrap();
        first.finish();
        let mut stream = within(device_session.accept_subgroup()).await.unwrap();
        assert!(within(stream.next()).await.unwrap().is_some());

        // The end, counting two streams, overtakes the second.
        publication
            .done(publish_done::TRACK_ENDED, 2, "")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut last = within(server.open_subgroup(signal_header(9, 1)))
            .await
            .unwrap();
        last.write(&payload(0, b"last")).await.unwrap();
        last.finish();

        let mut stream = within(device_session.accept_subgroup()).await.unwrap();
        let received = within(stream.next()).await.unwrap().unwrap();
        assert_eq!(received.object.content, ObjectContent::Payload(b"last"));
        let done = within(subscription.done()).await.unwrap();
        assert_eq!(done.status, publish_done::TRACK_ENDED);
        assert_eq!(done.stream_count, 2);
        until(&fixture.relay, |stats| stats.tracks == 0).await;
    })
    .await
}

#[tokio::test]
async fn a_publish_nobody_listens_to_is_refused() {
    run(async {
        let fixture = Fixture::start();
        let server = fixture.client().await;
        // A tracks subscription of the publisher itself does not count.
        let _own = within(server.subscribe_tracks(device(1), Parameters::default()))
            .await
            .unwrap();
        let refused = within(publish(&server, device(1), b"in", 9)).await;
        let Err(Error::Refused(error)) = refused else {
            panic!("not refused")
        };
        assert_eq!(error.code, request_error::UNINTERESTED);
        assert_eq!(fixture.relay.stats().tracks, 0);

        let reserved = Namespace::new([".session", "x"]);
        let refused = within(publish(&server, reserved, b"in", 9)).await;
        let Err(Error::Refused(error)) = refused else {
            panic!("not refused")
        };
        assert_eq!(error.code, request_error::DOES_NOT_EXIST);
    })
    .await
}

#[tokio::test]
async fn a_device_signal_reaches_the_session_that_asked_for_tracks() {
    run(async {
        let fixture = Fixture::start();
        let device_session = fixture.client().await;
        let server = fixture.client().await;
        let site = Namespace::new(["rs", "site1"]);
        let _tracks = within(server.subscribe_tracks(site.clone(), Parameters::default()))
            .await
            .unwrap();
        // The device has something to say: it publishes its signal track,
        // and the server is offered it.
        let publishing = publish(&device_session, device(1), b"out", 3);
        let taking = async {
            let request = next_request(&server).await;
            let Message::Publish {
                namespace, name, ..
            } = &request.message
            else {
                panic!("not a PUBLISH: {:?}", request.message)
            };
            assert_eq!((namespace, name.as_slice()), (&device(1), &b"out"[..]));
            request.accept_publish().await.unwrap()
        };
        let (publication, subscription) = within(async { tokio::join!(publishing, taking) }).await;
        let mut publication = publication.unwrap();
        assert_eq!(subscription.properties, vec![KeyValue::Int(0x3800, 7)]);

        let mut writer = within(device_session.open_subgroup(signal_header(3, 0)))
            .await
            .unwrap();
        writer.write(&payload(0, b"call request")).await.unwrap();
        writer.finish();
        let mut stream = within(server.accept_subgroup()).await.unwrap();
        assert_eq!(stream.header.track_alias, subscription.track_alias);
        let received = within(stream.next()).await.unwrap().unwrap();
        assert_eq!(
            received.object.content,
            ObjectContent::Payload(b"call request")
        );
        device_session.send_object(&voice(3, 1, b"voice")).unwrap();
        let datagram = within(server.read_datagram()).await.unwrap();
        let object = ObjectDatagram::decode(&datagram).unwrap();
        assert_eq!(object.track_alias, subscription.track_alias);

        // A track has one publisher here.
        let other = fixture.client().await;
        let second = within(publish(&other, device(1), b"out", 1)).await;
        let Err(Error::Refused(error)) = second else {
            panic!("not refused")
        };
        assert_eq!(error.code, request_error::NOT_SUPPORTED);

        // The server lets go, and the device learns that nobody listens.
        drop(subscription);
        assert_eq!(within(publication.ended()).await, RequestEnd::Cancelled);
        until(&fixture.relay, |stats| stats.tracks == 0).await;
    })
    .await
}

/// A call as it runs: the device publishes its voice, a desk that watches
/// the site takes it from the relay's PUBLISH, puts the call on hold and
/// takes it back. The device is told both, and keeps its track.
#[tokio::test]
async fn a_call_on_hold_pauses_the_device_and_is_taken_back() {
    run(async {
        let fixture = Fixture::start();
        let device_session = fixture.client().await;
        let desk = fixture.client().await;
        let site = Namespace::new(["rs", "site1"]);
        let _tracks = within(desk.subscribe_tracks(site, none())).await.unwrap();
        let publishing = publish(&device_session, device(1), b"audio", 3);
        let (publication, (_, _, subscription)) =
            within(async { tokio::join!(publishing, take_offer(&desk)) }).await;
        let mut publication = publication.unwrap();
        let mut subscription = subscription;
        let (told, mut heard) = tokio::sync::mpsc::unbounded_channel();
        tokio::task::spawn_local(async move {
            publication
                .serve(|update| {
                    let _ = told.send(update.paused);
                    Ok(())
                })
                .await
        });
        device_session.send_object(&voice(3, 0, b"hello")).unwrap();
        assert!(hears(&desk).await);

        pause(&mut subscription, true).await;
        assert_eq!(within(heard.recv()).await, Some(Some(true)));
        device_session
            .send_object(&voice(3, 1, b"on hold"))
            .unwrap();
        assert!(!hears(&desk).await);

        pause(&mut subscription, false).await;
        assert_eq!(within(heard.recv()).await, Some(Some(false)));
        device_session.send_object(&voice(3, 2, b"back")).unwrap();
        let datagram = within(desk.read_datagram()).await.unwrap();
        assert_eq!(ObjectDatagram::decode(&datagram).unwrap().group, 2);
        assert_eq!(fixture.relay.stats().tracks, 1);
    })
    .await
}

/// A device may publish a track paused. The relay resumes it for a
/// listener that is not, and leaves it paused for one that is.
#[tokio::test]
async fn a_track_published_paused_is_resumed_only_for_a_listener_that_is_not() {
    run(async {
        let fixture = Fixture::start();
        let device_session = fixture.client().await;
        let quiet = fixture.client().await;
        let _quiet_tracks = within(quiet.subscribe_tracks(device(1), paused(true)))
            .await
            .unwrap();
        let publishing = device_session.publish(
            device(1),
            b"audio".to_vec(),
            3,
            paused(true),
            vec![KeyValue::Int(0x3800, 7)],
        );
        let (publication, (_, _, _quiet_subscription)) =
            within(async { tokio::join!(publishing, take_offer(&quiet)) }).await;
        let mut publication = publication.unwrap();
        let (tell, mut heard) = tokio::sync::mpsc::unbounded_channel();
        tokio::task::spawn_local(async move {
            publication
                .serve(|update| {
                    let _ = tell.send(update.paused);
                    Ok(())
                })
                .await
        });
        // Its only listener wants it paused too: it stays as it came.
        assert_eq!(told(&mut heard).await, None);

        let listener = fixture.client().await;
        let _listening = within(listener.subscribe(device(1), b"audio".to_vec(), none()))
            .await
            .unwrap();
        assert_eq!(within(heard.recv()).await, Some(Some(false)));
        device_session.send_object(&voice(3, 0, b"hello")).unwrap();
        assert!(hears(&listener).await);
        assert!(!hears(&quiet).await);
    })
    .await
}

/// The name of the track offered next, and the Request ID of the watch it
/// is offered for. The offer is accepted and kept.
async fn take_offer(session: &Session) -> (Vec<u8>, Option<u64>, moqt_quic::Subscription) {
    let request = next_request(session).await;
    let Message::Publish {
        name, parameters, ..
    } = &request.message
    else {
        panic!("not a PUBLISH: {:?}", request.message)
    };
    let (name, watch) = (name.clone(), parameters.subscribe_tracks_id);
    (name, watch, request.accept_publish().await.unwrap())
}

/// A session may watch a prefix and one under it. A track under both is
/// offered for the one that was first, and the other hears its name, also
/// when the track was there before it.
#[tokio::test]
async fn a_track_under_two_watches_of_a_session_is_offered_once() {
    run(async {
        let fixture = Fixture::start();
        let device_session = fixture.client().await;
        let server = fixture.client().await;
        // Request IDs 0 and 2.
        let wide = within(server.subscribe_tracks(Namespace::new(["rs"]), none()))
            .await
            .unwrap();
        let publishing = publish(&device_session, device(1), b"one", 1);
        let (one, taken) = within(async { tokio::join!(publishing, take_offer(&server)) }).await;
        assert_eq!((&taken.0[..], taken.1), (&b"one"[..], Some(0)));

        let mut narrow = within(server.subscribe_tracks(device(1), none()))
            .await
            .unwrap();
        assert_eq!(
            within(narrow.skipped()).await,
            Ok((device(1), b"one".to_vec()))
        );
        let publishing = publish(&device_session, device(1), b"two", 2);
        let (two, taken) = within(async { tokio::join!(publishing, take_offer(&server)) }).await;
        assert_eq!((&taken.0[..], taken.1), (&b"two"[..], Some(0)));
        assert_eq!(
            within(narrow.skipped()).await,
            Ok((device(1), b"two".to_vec()))
        );

        // Without the first, the second is offered what comes.
        drop(wide);
        within(async {
            for number in 3.. {
                let publishing = publish(&device_session, device(1), b"more", number);
                let (more, taken) = tokio::join!(publishing, take_offer(&server));
                if taken.1 == Some(2) {
                    break;
                }
                assert_eq!(taken.1, Some(0));
                let ended = publish_done::TRACK_ENDED;
                more.unwrap().done(ended, 0, "").await.unwrap();
                until(&fixture.relay, |stats| stats.tracks == 2).await;
            }
        })
        .await;
        drop((one, two));
        assert!(server.connection().close_reason().is_none());
    })
    .await
}

/// Many tracks that appear at one moment are all named to the watch that
/// is not offered them.
#[tokio::test]
async fn every_track_of_a_burst_is_named_to_the_second_watch() {
    run(async {
        let fixture = Fixture::start();
        let server = fixture.client().await;
        let _wide = within(server.subscribe_tracks(Namespace::new(["rs"]), none()))
            .await
            .unwrap();
        let mut narrow = within(server.subscribe_tracks(device(1), none()))
            .await
            .unwrap();
        let offers = tokio::task::spawn_local(async move {
            let mut taken = Vec::new();
            while let Ok(incoming) = server.accept_request().await {
                let request = incoming.request().await.unwrap().unwrap();
                taken.push(request.accept_publish().await.unwrap());
            }
        });
        let mut publishers = Vec::new();
        for _ in 0..16 {
            publishers.push(fixture.client().await);
        }
        let mut publishing = tokio::task::JoinSet::new();
        for (session, publisher) in publishers.iter().enumerate() {
            for track in 0..8 {
                let publisher = publisher.clone();
                publishing.spawn_local(async move {
                    let name = format!("{session}-{track}");
                    publish(&publisher, device(1), name.as_bytes(), track).await
                });
            }
        }
        let mut named = std::collections::HashSet::new();
        for count in 0..16 * 8 {
            let Ok(told) = tokio::time::timeout(WAIT, narrow.skipped()).await else {
                panic!("only {count} named");
            };
            named.insert(told.unwrap().1);
        }
        assert_eq!(named.len(), 16 * 8);
        offers.abort();
    })
    .await
}

/// A publisher that cannot take a subscription now says when to ask again
/// (9.4.1). One that says never, or not for long, leaves that to the
/// subscriber.
#[tokio::test]
async fn a_busy_publisher_is_asked_again_when_it_said() {
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), none()))
            .await
            .unwrap();
        let subscriber = fixture.client().await;
        let busy = |retry_interval| moqt::RequestError {
            retry_interval,
            ..refusal(request_error::UNAVAILABLE, "busy")
        };

        let answering = async {
            let first = next_request(&publisher).await;
            first.reject(busy(401)).await.unwrap();
            let refused = tokio::time::Instant::now();
            let second = accept_subscribe(&publisher, b"soon", 1).await;
            (refused.elapsed(), second)
        };
        let subscribing = subscriber.subscribe(device(1), b"soon".to_vec(), waiting());
        let (subscription, (after, _upstream)) =
            within(async { tokio::join!(subscribing, answering) }).await;
        let _subscription = subscription.unwrap();
        assert!(after >= Duration::from_millis(400), "{after:?}");

        for never in [0, 60_001] {
            let answering = async {
                let request = next_request(&publisher).await;
                request.reject(busy(never)).await.unwrap();
            };
            let subscribing = subscriber.subscribe(device(1), b"late".to_vec(), waiting());
            let (refused, ()) = within(async { tokio::join!(subscribing, answering) }).await;
            let Err(Error::Refused(error)) = refused else {
                panic!("not refused");
            };
            assert_eq!(error, busy(never));
        }
    })
    .await
}

/// What a watch asks for its subscriptions stands in each PUBLISH made for
/// it, and nothing else of it does (3.6.2).
#[tokio::test]
async fn an_offer_carries_what_the_watch_asked() {
    run(async {
        let fixture = Fixture::start();
        let device_session = fixture.client().await;
        let server = fixture.client().await;
        let asked = Parameters {
            object_delivery_timeout: Some(120),
            authorization_tokens: vec![vec![3, 0x10, 1]],
            subscriber_priority: Some(3),
            location_filter: Some(Filter::NextObject),
            include_properties: Some(false),
            track_name: Some(b"out".to_vec()),
            ..none()
        };
        let _watch = within(server.subscribe_tracks(device(1), asked))
            .await
            .unwrap();
        let publishing = publish(&device_session, device(1), b"out", 1);
        let taking = async {
            let request = next_request(&server).await;
            let Message::Publish {
                parameters,
                properties,
                ..
            } = request.message.clone()
            else {
                panic!("not a PUBLISH: {:?}", request.message)
            };
            let _taken = request.accept_publish().await.unwrap();
            (parameters, properties)
        };
        let (_, (parameters, properties)) =
            within(async { tokio::join!(publishing, taking) }).await;
        assert_eq!(
            parameters,
            Parameters {
                object_delivery_timeout: Some(120),
                subscriber_priority: Some(3),
                location_filter: Some(Filter::NextObject),
                subscribe_tracks_id: Some(0),
                ..none()
            }
        );
        assert_eq!(properties, []);
    })
    .await
}

/// A track with properties a relay must understand is refused, and every
/// one it does not know is named (3.7, 9.4.2.2).
#[tokio::test]
async fn a_track_the_relay_does_not_understand_is_refused() {
    run(async {
        let fixture = Fixture::start();
        let publisher = fixture.client().await;
        let subscriber = fixture.client().await;
        let _watch = within(subscriber.subscribe_tracks(device(1), none()))
            .await
            .unwrap();
        let properties = vec![
            KeyValue::Int(0x3800, 7),
            KeyValue::Int(0x4000, 1),
            KeyValue::Bytes(0x7FFF, vec![2]),
        ];
        let detail = moqt::message::UNSUPPORTED_PROPERTY_DETAIL;
        let named = [KeyValue::Int(detail, 0x4000), KeyValue::Int(detail, 0x7FFF)];
        let check = |refused: Option<Error>| {
            let Some(Error::Refused(error)) = refused else {
                panic!("not refused: {refused:?}")
            };
            assert_eq!(error.code, request_error::UNSUPPORTED_EXTENSION);
            assert_eq!(error.details, named);
        };
        let offered = publisher.publish(device(1), b"out".to_vec(), 1, none(), properties.clone());
        check(within(offered).await.err());

        // The same for a track asked for: its subscriber is told.
        let _announced = within(publisher.publish_namespace(device(1), none()))
            .await
            .unwrap();
        let subscribing = subscriber.subscribe(device(1), b"audio".to_vec(), none());
        let accepting = async {
            let request = next_request(&publisher).await;
            let accepted = Message::SubscribeOk {
                track_alias: 2,
                parameters: none(),
                properties: properties.clone(),
            };
            request.accept(accepted).await.unwrap()
        };
        let (refused, _responder) = within(async { tokio::join!(subscribing, accepting) }).await;
        check(refused.err());
        until(&fixture.relay, |stats| stats.tracks == 0).await;
    })
    .await
}

#[tokio::test]
async fn tracks_that_exist_are_offered_to_a_new_tracks_subscription() {
    run(async {
        let fixture = Fixture::start();
        let device_session = fixture.client().await;
        let first = fixture.client().await;
        let _tracks = within(first.subscribe_tracks(device(1), Parameters::default()))
            .await
            .unwrap();
        let publishing = publish(&device_session, device(1), b"out", 3);
        let taking = async {
            let request = next_request(&first).await;
            request.accept_publish().await.unwrap()
        };
        let (publication, _subscription) = within(async { tokio::join!(publishing, taking) }).await;
        let _publication = publication.unwrap();

        // A second session asks later, and wants no objects yet.
        let second = fixture.client().await;
        let quiet = Parameters {
            paused: Some(true),
            ..Parameters::default()
        };
        let _later = within(second.subscribe_tracks(Namespace::new(["rs"]), quiet))
            .await
            .unwrap();
        let request = next_request(&second).await;
        let Message::Publish {
            namespace,
            name,
            parameters,
            ..
        } = &request.message
        else {
            panic!("not a PUBLISH: {:?}", request.message)
        };
        assert_eq!((namespace, name.as_slice()), (&device(1), &b"out"[..]));
        assert_eq!(parameters.paused, Some(true));
        let _held = request.accept_publish().await.unwrap();

        device_session.send_object(&voice(3, 0, b"voice")).unwrap();
        within(first.read_datagram()).await.unwrap();
        until(&fixture.relay, |stats| stats.datagrams_out == 1).await;
        let nothing =
            tokio::time::timeout(Duration::from_millis(100), second.read_datagram()).await;
        assert!(nothing.is_err());
    })
    .await
}

#[tokio::test]
async fn a_waiting_subscription_ends_by_its_timeout_or_when_given_up() {
    run(async {
        let fixture = Fixture::start();
        let device_session = fixture.client().await;
        let brief = Parameters {
            rendezvous_timeout: Some(100),
            ..Parameters::default()
        };
        let refused = within(device_session.subscribe(device(1), b"in".to_vec(), brief)).await;
        let Err(Error::Refused(error)) = refused else {
            panic!("not refused")
        };
        assert_eq!(error.code, request_error::TIMEOUT);
        assert_eq!(fixture.relay.stats().tracks, 0);

        // Given up by the subscriber.
        let subscribing = device_session.subscribe(device(1), b"in".to_vec(), waiting());
        let waited = tokio::time::timeout(Duration::from_millis(100), subscribing).await;
        assert!(waited.is_err());
        until(&fixture.relay, |stats| stats.tracks == 0).await;

        // Given up because the device is gone.
        let holding = device_session.clone();
        tokio::task::spawn_local(async move {
            let _ = holding
                .subscribe(device(1), b"in".to_vec(), waiting())
                .await;
        });
        until(&fixture.relay, |stats| stats.waiting == 1).await;
        device_session.close(session_error::NO_ERROR, "");
        until(&fixture.relay, |stats| {
            stats.tracks == 0 && stats.sessions == 0
        })
        .await;
    })
    .await
}

#[tokio::test]
async fn an_announced_namespace_is_asked_for_the_tracks_that_wait() {
    run(async {
        let fixture = Fixture::start();
        let subscriber = fixture.client().await;
        let holding = subscriber.clone();
        let held = tokio::task::spawn_local(async move {
            holding
                .subscribe(device(1), b"audio".to_vec(), waiting())
                .await
        });
        until(&fixture.relay, |stats| stats.waiting == 1).await;

        let publisher = fixture.client().await;
        let _announcement = within(publisher.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let _responder = accept_subscribe(&publisher, b"audio", 4).await;
        let subscription = within(held).await.unwrap().unwrap();
        assert_eq!(fixture.relay.stats().waiting, 0);

        publisher.send_object(&voice(4, 0, b"voice")).unwrap();
        let datagram = within(subscriber.read_datagram()).await.unwrap();
        let object = ObjectDatagram::decode(&datagram).unwrap();
        assert_eq!(object.track_alias, subscription.track_alias);
    })
    .await
}

/// A track whose publisher goes away is served at once by another session
/// that announced its namespace meanwhile, as a relay below does over its
/// new link while it moves. Found by the chaos test: the subscriber waited
/// for an announcement that had come already.
#[tokio::test]
async fn a_track_whose_publisher_left_is_served_by_another_that_announced_it() {
    run(async {
        let fixture = Fixture::start();
        let first = fixture.client().await;
        let _first_announced = within(first.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let subscriber = fixture.client().await;
        let held = {
            let subscriber = subscriber.clone();
            tokio::task::spawn_local(async move {
                subscriber
                    .subscribe(device(1), b"talk".to_vec(), waiting())
                    .await
            })
        };
        let _first_serves = accept_subscribe(&first, b"talk", 1).await;
        let _subscription = within(held).await.unwrap().unwrap();
        // Another session announces the namespace too, then the first goes.
        let second = fixture.client().await;
        let _second_announced = within(second.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        first.close(0, "moved");
        let _second_serves = accept_subscribe(&second, b"talk", 2).await;
        assert_eq!(fixture.relay.stats().waiting, 0);
    })
    .await
}

/// A relay that takes one session and sends the next ones elsewhere.
fn one_session(goaway_timeout: Duration) -> Limits {
    Limits {
        sessions_max: 1,
        elsewhere: b"moqt://relay2.example:4443".to_vec(),
        goaway_timeout,
        ..Limits::default()
    }
}

#[tokio::test]
async fn a_session_over_the_soft_limit_is_sent_elsewhere_and_the_first_stays() {
    run(async {
        let fixture = Fixture::start_with(one_session(Duration::from_secs(10)));
        let first = fixture.client().await;
        let second = fixture.client().await;

        let goaway = within(second.goaway_received()).await.unwrap();
        assert_eq!(goaway.uri, b"moqt://relay2.example:4443");
        assert_eq!(goaway.timeout, 10_000);
        let refused =
            within(second.subscribe(device(1), b"audio".to_vec(), Parameters::default())).await;
        let Err(Error::Refused(error)) = refused else {
            panic!("not refused")
        };
        assert_eq!(error.code, request_error::GOING_AWAY);

        // The first session is served as usual and is not told to go.
        let _announcement = within(first.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        assert!(first.goaway().is_none());
        let stats = fixture.relay.stats();
        assert_eq!(
            (stats.sessions, stats.redirected, stats.namespaces),
            (1, 1, 1)
        );
    })
    .await
}

/// The soft limit is for devices: a relay below linking up is taken
/// whatever the count, as calls across the network need it.
#[tokio::test]
async fn a_relay_below_is_taken_over_the_soft_limit() {
    run(async {
        let fixture = Fixture::start_with(one_session(Duration::from_secs(10)));
        let _first = fixture.client().await;
        let below = Relay::with_locations(Limits::default(), "l1");
        let mut roots = RootCertStore::empty();
        roots.add(fixture.certificate.clone()).unwrap();
        let config = client_config(roots, limits()).unwrap();
        let (linking, endpoint, address) =
            (below.clone(), fixture.endpoint.clone(), fixture.address);
        tokio::task::spawn_local(async move {
            let _ = linking
                .connect_upstream(&endpoint, config, address, "localhost")
                .await;
        });
        within(async {
            while fixture.relay.stats().sessions < 2 && fixture.relay.stats().redirected == 0 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await;
        let stats = fixture.relay.stats();
        assert_eq!((stats.sessions, stats.redirected), (2, 0));
        // A further device is still sent elsewhere.
        let third = fixture.client().await;
        within(third.goaway_received()).await.unwrap();
        assert_eq!(fixture.relay.stats().redirected, 1);
    })
    .await
}

#[tokio::test]
async fn a_session_that_stays_after_goaway_is_closed() {
    run(async {
        let fixture = Fixture::start_with(one_session(Duration::from_millis(200)));
        let _first = fixture.client().await;
        let second = fixture.client().await;
        within(second.goaway_received()).await.unwrap();
        let reason = within(second.closed()).await;
        assert!(reason.contains("stayed after GOAWAY"), "{reason}");
        assert_eq!(fixture.relay.stats().sessions, 1);
    })
    .await
}

/// A server reaches a waiting device and
/// then leaves; another server must reach the device at once, as the
/// device keeps waiting. Before, the next PUBLISH waited 10 s for the
/// device's subscription, live already, and was refused "nobody listens".
#[tokio::test]
async fn a_waiting_device_is_reached_again_as_soon_as_its_publisher_leaves() {
    run(async {
        let fixture = Fixture::start();
        let device_session = fixture.client().await;
        let holding = device_session.clone();
        let held = tokio::task::spawn_local(async move {
            holding
                .subscribe(device(1), b"in".to_vec(), waiting())
                .await
        });
        until(&fixture.relay, |stats| stats.waiting == 1).await;
        let mut held = Some(held);
        let mut subscription = None;
        for round in 0..10u64 {
            let server = fixture.client().await;
            let publication = tokio::time::timeout(
                Duration::from_secs(1),
                publish(&server, device(1), b"in", 9),
            )
            .await;
            match publication {
                Ok(Ok(_)) => {}
                Ok(Err(error)) => panic!("round {round}: {error}"),
                Err(_) => panic!("round {round}: no answer within 1 s"),
            }
            if round == 0 {
                let first = held.take().expect("round 0");
                subscription = Some(within(first).await.unwrap().unwrap());
            }
            let subscription = subscription.as_ref().expect("taken in round 0");
            // The server's signal reaches the device.
            let mut writer = within(server.open_subgroup(signal_header(9, round)))
                .await
                .unwrap();
            writer.write(&payload(0, b"ring check")).await.unwrap();
            writer.finish();
            let mut stream = within(device_session.accept_subgroup()).await.unwrap();
            assert_eq!(stream.header.track_alias, subscription.track_alias);
            let received = within(stream.next()).await.unwrap().unwrap();
            assert_eq!(
                received.object.content,
                ObjectContent::Payload(b"ring check")
            );
            // The server's session ends, as when a desk goes away, and the
            // device waits again.
            server.close(0, "desk left");
            until(&fixture.relay, |stats| stats.waiting == 1).await;
        }
    })
    .await
}

/// A session that asks for the tracks of one name under a prefix is
/// offered only those, as the issuer service asks for certificate
/// requests without hearing every device's voice.
#[tokio::test]
async fn a_track_name_filter_offers_only_tracks_of_that_name() {
    run(async {
        let fixture = Fixture::start();
        let device_session = fixture.client().await;
        let issuer = fixture.client().await;
        let only_requests = Parameters {
            track_name: Some(b"cert-request".to_vec()),
            ..Parameters::default()
        };
        let _tracks = within(issuer.subscribe_tracks(Namespace::new(["rs"]), only_requests))
            .await
            .unwrap();

        // Another track of the device: nobody asked for it.
        let voice = within(publish(&device_session, device(1), b"voice", 3)).await;
        let Err(Error::Refused(error)) = voice else {
            panic!("offered to the filtered session")
        };
        assert_eq!(error.code, request_error::UNINTERESTED);

        // Its certificate request is offered.
        let publishing = publish(&device_session, device(1), b"cert-request", 4);
        let taking = async {
            let request = next_request(&issuer).await;
            let Message::Publish {
                namespace, name, ..
            } = &request.message
            else {
                panic!("not a PUBLISH: {:?}", request.message)
            };
            assert_eq!(
                (namespace, name.as_slice()),
                (&device(1), &b"cert-request"[..])
            );
            request.accept_publish().await.unwrap()
        };
        let (publication, _subscription) = within(async { tokio::join!(publishing, taking) }).await;
        assert!(publication.is_ok());
    })
    .await
}

/// UDP between one client and the relay at `to`, dropped both ways while
/// `cut`. Gives where the client is to connect, and the moments at which
/// the relay sent something, dropped or not.
fn line(to: SocketAddr, cut: Rc<Cell<bool>>) -> (SocketAddr, Rc<RefCell<Vec<Instant>>>) {
    let bind = || {
        let socket = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        socket.set_nonblocking(true).unwrap();
        Rc::new(tokio::net::UdpSocket::from_std(socket).unwrap())
    };
    let (front, back) = (bind(), bind());
    let address = front.local_addr().unwrap();
    let client = Rc::new(Cell::new(None));
    let sent = Rc::new(RefCell::new(Vec::new()));
    {
        let (front, back) = (front.clone(), back.clone());
        let (client, cut) = (client.clone(), cut.clone());
        spawn_local(async move {
            let mut buffer = vec![0; 65536];
            while let Ok((length, from)) = front.recv_from(&mut buffer).await {
                client.set(Some(from));
                if !cut.get() {
                    let _ = back.send_to(&buffer[..length], to).await;
                }
            }
        });
    }
    let moments = sent.clone();
    spawn_local(async move {
        let mut buffer = vec![0; 65536];
        while let Ok((length, _)) = back.recv_from(&mut buffer).await {
            moments.borrow_mut().push(Instant::now());
            if let (Some(client), false) = (client.get(), cut.get()) {
                let _ = front.send_to(&buffer[..length], client).await;
            }
        }
    });
    (address, sent)
}

/// A call to `options`' session over a line that is dead for `dark`: voice
/// every 20 ms and four pictures of 4 KB a second, which fill what the
/// relay may have unacknowledged. Gives the longest time the relay sent
/// nothing meanwhile, and how long after the line was back voice was heard.
async fn call_over_a_dead_line(
    fixture: &Fixture,
    number: u32,
    options: Vec<KeyValue>,
    dark: Duration,
) -> (Duration, Duration) {
    let server = fixture.client().await;
    let _announced = within(server.publish_namespace(device(number), Parameters::default()))
        .await
        .unwrap();
    let cut = Rc::new(Cell::new(false));
    let (address, sent) = line(fixture.address, cut.clone());
    let mut roots = RootCertStore::empty();
    roots.add(fixture.certificate.clone()).unwrap();
    let long = transport(64, 64, Duration::from_secs(60), None).unwrap();
    let connection = fixture
        .endpoint
        .connect_with(client_config(roots, long).unwrap(), address, "localhost")
        .unwrap()
        .await
        .unwrap();
    let listener = Session::start(connection, Role::Client, options)
        .await
        .unwrap();
    let mut held = Vec::new();
    for (name, alias) in [(&b"voice"[..], 1), (b"pictures", 2)] {
        let subscribing = listener.subscribe(device(number), name.to_vec(), Parameters::default());
        let accepting = accept_subscribe(&server, name, alias);
        let (subscribed, upstream) = within(async { tokio::join!(subscribing, accepting) }).await;
        held.push((subscribed.unwrap(), upstream));
    }
    let speaking = spawn_local(async move {
        let mut every = tokio::time::interval(Duration::from_millis(20));
        for group in 0.. {
            every.tick().await;
            server.send_object(&voice(1, group, &[0x5A; 120])).unwrap();
            if group % 12 == 0 {
                let header = signal_header(2, group);
                let mut picture = server.open_subgroup(header).await.unwrap();
                picture.write(&payload(0, &[7; 4096])).await.unwrap();
                picture.finish();
            }
        }
    });
    let hearing = listener.clone();
    let pictures = spawn_local(async move {
        while let Ok(mut picture) = hearing.accept_subgroup().await {
            while let Ok(Some(_)) = picture.next().await {}
        }
    });
    let calm = Instant::now() + Duration::from_secs(1);
    while Instant::now() < calm {
        within(listener.read_datagram()).await.unwrap();
    }

    cut.set(true);
    let from = Instant::now();
    // What still came before the cut is read meanwhile.
    let nothing_more = async { while listener.read_datagram().await.is_ok() {} };
    let lost = tokio::time::timeout(dark, nothing_more).await;
    assert!(lost.is_err(), "the session ended");
    cut.set(false);
    let back = Instant::now();
    tokio::time::timeout(dark + WAIT, listener.read_datagram())
        .await
        .expect("never heard again")
        .unwrap();
    let heard = back.elapsed();
    speaking.abort();
    pictures.abort();
    let mut last = from;
    let mut longest = Duration::ZERO;
    for &moment in sent.borrow().iter().filter(|&&moment| moment > from) {
        longest = longest.max(moment - last);
        last = moment;
    }
    (longest, heard)
}

/// Whoever is in a call is asked again and again while the line is dead, at
/// least once a second, so voice is back within a second of the line; a
/// busy machine is given one more. QUIC by itself waits twice as long each
/// time, and meanwhile the relay, its window full, does not even
/// acknowledge what it hears.
#[tokio::test]
async fn a_call_is_back_within_a_second_of_a_dead_line() {
    run(async {
        let fixture = Fixture::start();
        let dark = Duration::from_secs(6);
        let device_options = moqt_location::device_options(b"rs/site1/dev1", 1);
        let (to_device, to_server) = tokio::join!(
            call_over_a_dead_line(&fixture, 1, device_options, dark),
            call_over_a_dead_line(&fixture, 2, vec![implementation_option()], dark),
        );
        for (longest, heard) in [to_device, to_server] {
            assert!(longest < Duration::from_secs(2), "asked after {longest:?}");
            assert!(heard < Duration::from_secs(2), "heard after {heard:?}");
        }
    })
    .await
}
