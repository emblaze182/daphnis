//! A local relay below a core relay, over real QUIC on loopback:
//! devices at the local relay, a server standing in for telesto at the
//! core relay.

use moqt::session::Role;
use moqt::{
    request_error, KeyValue, Message, Namespace, ObjectContent, ObjectDatagram, Parameters,
    SubgroupHeader, SubgroupId, SubgroupObject,
};
use moqt_quic::{
    client_config, implementation_option, server_config, transport, Error, Event, Session,
};
use moqt_relay::{Limits, Relay};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::Endpoint;
use std::cell::Cell;
use std::future::Future;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::task::{spawn_local, LocalSet};

const WAIT: Duration = Duration::from_secs(5);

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

/// A relay on loopback, and what a client needs to reach it.
struct Fixture {
    relay: Relay,
    address: SocketAddr,
    certificate: CertificateDer<'static>,
    endpoint: Endpoint,
}

impl Fixture {
    /// Must be called inside a `LocalSet`.
    fn start() -> Fixture {
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let certificate = CertificateDer::from(generated.cert.der().to_vec());
        let key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
        let start = transport(8, 8, Duration::from_secs(10), None).unwrap();
        let config = server_config(vec![certificate.clone()], key, start).unwrap();
        let server = Endpoint::server(config, loopback()).unwrap();
        let address = server.local_addr().unwrap();
        let relay = Relay::with_limits(Limits::default());
        let serving = relay.clone();
        spawn_local(async move { serving.serve(server).await });
        Fixture {
            relay,
            address,
            certificate,
            endpoint: Endpoint::client(loopback()).unwrap(),
        }
    }

    fn client_config(&self) -> quinn::ClientConfig {
        let mut roots = RootCertStore::empty();
        roots.add(self.certificate.clone()).unwrap();
        client_config(
            roots,
            transport(64, 64, Duration::from_secs(10), None).unwrap(),
        )
        .unwrap()
    }

    async fn client(&self) -> Session {
        let connection = self
            .endpoint
            .connect_with(self.client_config(), self.address, "localhost")
            .unwrap()
            .await
            .unwrap();
        Session::start(connection, Role::Client, vec![implementation_option()])
            .await
            .unwrap()
    }
}

/// A core relay with a local relay linked below it.
async fn tiers() -> (Fixture, Fixture) {
    let core = Fixture::start();
    let local = Fixture::start();
    let relay = local.relay.clone();
    let config = core.client_config();
    let address = core.address;
    spawn_local(async move {
        let endpoint = Endpoint::client(loopback()).unwrap();
        let _ = relay
            .connect_upstream(&endpoint, config, address, "localhost")
            .await;
    });
    until(|| local.relay.upstream_connected()).await;
    (core, local)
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

fn signal_header(track_alias: u64) -> SubgroupHeader {
    SubgroupHeader {
        track_alias,
        group: 0,
        subgroup: SubgroupId::Zero,
        priority: None,
        has_properties: false,
        end_of_group: true,
        first_object: true,
    }
}

fn payload(bytes: &[u8]) -> SubgroupObject<'_> {
    SubgroupObject {
        object: 0,
        properties: None,
        content: ObjectContent::Payload(bytes),
    }
}

/// Sends one signal object on a new subgroup stream.
async fn signal(session: &Session, track_alias: u64, bytes: &[u8]) {
    let mut writer = within(session.open_subgroup(signal_header(track_alias)))
        .await
        .unwrap();
    writer.write(&payload(bytes)).await.unwrap();
    writer.finish();
}

/// Reads one signal object from the next subgroup stream.
async fn received(session: &Session) -> Vec<u8> {
    let mut stream = within(session.accept_subgroup()).await.unwrap();
    let object = within(stream.next()).await.unwrap().unwrap();
    match object.object.content {
        ObjectContent::Payload(bytes) => bytes.to_vec(),
        other => panic!("not a payload: {other:?}"),
    }
}

#[tokio::test]
async fn a_waiting_device_below_is_reached_from_above() {
    run(async {
        let (core, local) = tiers().await;
        let device_session = local.client().await;
        let server = core.client().await;

        // The device waits for its incoming signals at the local relay; the
        // subscription goes up and waits at the core relay.
        let holding = device_session.clone();
        let held = spawn_local(async move {
            holding
                .subscribe(device(1), b"in".to_vec(), waiting())
                .await
        });
        until(|| core.relay.stats().waiting == 1).await;
        assert_eq!(local.relay.stats().tracks, 1);

        // The server publishes the device's track at the core relay.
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
        signal(&server, 9, b"call request").await;
        assert_eq!(received(&device_session).await, b"call request");
    })
    .await
}

#[tokio::test]
async fn a_pause_below_reaches_the_publisher_above_and_a_resume_brings_voice_back() {
    run(async {
        let (core, local) = tiers().await;
        let device_session = core.client().await;
        let _announcement =
            within(device_session.publish_namespace(device(1), Parameters::default()))
                .await
                .unwrap();
        let desk = local.client().await;
        let subscribing = desk.subscribe(device(1), b"audio".to_vec(), Parameters::default());
        let accepting = async {
            let incoming = within(device_session.accept_request()).await.unwrap();
            let request = within(incoming.request())
                .await
                .unwrap()
                .expect("a request");
            let accepted = Message::SubscribeOk {
                track_alias: 1,
                parameters: Parameters::default(),
                properties: properties(),
            };
            request.accept(accepted).await.unwrap()
        };
        let (subscription, mut upstream) =
            within(async { tokio::join!(subscribing, accepting) }).await;
        let mut subscription = subscription.unwrap();

        // The device sends voice every 5 ms while it is not paused, and
        // tells each change.
        let sending = std::rc::Rc::new(std::cell::Cell::new(true));
        let (told, mut heard) = tokio::sync::mpsc::unbounded_channel();
        let state = sending.clone();
        spawn_local(async move {
            upstream
                .serve(|update| {
                    if let Some(paused) = update.paused {
                        state.set(!paused);
                        let _ = told.send(paused);
                    }
                    Ok(())
                })
                .await
        });
        let voice_session = device_session.clone();
        let state = sending.clone();
        spawn_local(async move {
            for group in 0.. {
                if state.get() {
                    let object = moqt::ObjectDatagram {
                        track_alias: 1,
                        group,
                        object: 0,
                        priority: None,
                        properties: None,
                        end_of_group: false,
                        content: ObjectContent::Payload(&[0x5A; 120]),
                    };
                    if voice_session.send_object(&object).is_err() {
                        return;
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        assert!(within(desk.read_datagram()).await.is_ok());

        let hold = |pause: bool| Parameters {
            paused: Some(pause),
            ..Parameters::default()
        };
        subscription.update(hold(true)).unwrap();
        assert_eq!(within(subscription.next()).await.unwrap(), Event::Updated);
        // Up both relays to the device, which stops.
        assert_eq!(within(heard.recv()).await, Some(true));
        tokio::time::sleep(Duration::from_millis(20)).await;
        while tokio::time::timeout(Duration::from_millis(1), desk.read_datagram())
            .await
            .is_ok()
        {}
        let quiet = tokio::time::timeout(Duration::from_millis(100), desk.read_datagram()).await;
        assert!(quiet.is_err(), "voice on hold");

        let resumed = std::time::Instant::now();
        subscription.update(hold(false)).unwrap();
        let back = async {
            loop {
                match subscription.next().await.unwrap() {
                    Event::Updated => {}
                    other => panic!("not an answer: {other:?}"),
                }
            }
        };
        let datagram = tokio::select! {
            datagram = within(desk.read_datagram()) => datagram.unwrap(),
            _ = back => unreachable!(),
        };
        let took = resumed.elapsed();
        assert!(ObjectDatagram::decode(&datagram).is_ok());
        assert_eq!(within(heard.recv()).await, Some(false));
        println!("resumed through two relays on loopback: voice back after {took:?}");
    })
    .await
}

#[tokio::test]
async fn many_devices_below_make_one_subscription_above() {
    run(async {
        let (core, local) = tiers().await;
        let one = local.client().await;
        let two = local.client().await;
        let server = core.client().await;
        let shared = Namespace::new(["rs", "site1", "all"]);
        let held: Vec<_> = [&one, &two]
            .into_iter()
            .map(|session| {
                let session = session.clone();
                let shared = shared.clone();
                spawn_local(
                    async move { session.subscribe(shared, b"news".to_vec(), waiting()).await },
                )
            })
            .collect();
        until(|| local.relay.stats().waiting == 0 && core.relay.stats().waiting == 1).await;
        // One track at the core relay, with one subscriber: the local relay.
        assert_eq!(core.relay.stats().tracks, 1);

        let _publication = within(server.publish(
            shared,
            b"news".to_vec(),
            4,
            Parameters::default(),
            properties(),
        ))
        .await
        .unwrap();
        // Both subscriptions are live before the first object is sent.
        let mut subscriptions = Vec::new();
        for holding in held {
            subscriptions.push(within(holding).await.unwrap().unwrap());
        }
        signal(&server, 4, b"to everyone").await;
        assert_eq!(received(&one).await, b"to everyone");
        assert_eq!(received(&two).await, b"to everyone");
    })
    .await
}

#[tokio::test]
async fn a_device_signal_below_reaches_the_session_above_that_asked_for_tracks() {
    run(async {
        let (core, local) = tiers().await;
        let device_session = local.client().await;
        let server = core.client().await;
        let site = Namespace::new(["rs", "site1"]);
        let _tracks = within(server.subscribe_tracks(site, Parameters::default()))
            .await
            .unwrap();

        let publishing = device_session.publish(
            device(1),
            b"out".to_vec(),
            3,
            Parameters::default(),
            properties(),
        );
        let taking = async {
            let incoming = within(server.accept_request()).await.unwrap();
            let request = within(incoming.request()).await.unwrap().unwrap();
            let Message::Publish {
                namespace, name, ..
            } = &request.message
            else {
                panic!("not a PUBLISH: {:?}", request.message)
            };
            assert_eq!((namespace, name.as_slice()), (&device(1), &b"out"[..]));
            request.accept_publish().await.unwrap()
        };
        let (publication, _subscription) = within(async { tokio::join!(publishing, taking) }).await;
        let _publication = publication.unwrap();
        signal(&device_session, 3, b"call request").await;
        assert_eq!(received(&server).await, b"call request");
    })
    .await
}

#[tokio::test]
async fn nobody_listening_above_is_reported_below() {
    run(async {
        let (_core, local) = tiers().await;
        let device_session = local.client().await;
        let refused = within(device_session.publish(
            device(1),
            b"out".to_vec(),
            3,
            Parameters::default(),
            properties(),
        ))
        .await;
        let Err(Error::Refused(error)) = refused else {
            panic!("not refused")
        };
        assert_eq!(error.code, request_error::UNINTERESTED);
        until(|| local.relay.stats().tracks == 0).await;
    })
    .await
}

#[tokio::test]
async fn an_announcement_below_routes_subscriptions_from_above() {
    run(async {
        let (core, local) = tiers().await;
        let device_session = local.client().await;
        let server = core.client().await;
        let _announced = within(device_session.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        until(|| core.relay.stats().namespaces == 1).await;

        // The server subscribes at the core relay; the device is asked.
        let subscribing = server.subscribe(device(1), b"status".to_vec(), Parameters::default());
        let answering = async {
            let incoming = within(device_session.accept_request()).await.unwrap();
            let request = within(incoming.request()).await.unwrap().unwrap();
            let Message::Subscribe { name, .. } = &request.message else {
                panic!("not a SUBSCRIBE: {:?}", request.message)
            };
            assert_eq!(name, b"status");
            let accepted = Message::SubscribeOk {
                track_alias: 5,
                parameters: Parameters::default(),
                properties: properties(),
            };
            request.accept(accepted).await.unwrap()
        };
        let (subscription, _responder) =
            within(async { tokio::join!(subscribing, answering) }).await;
        let _subscription = subscription.unwrap();
        signal(&device_session, 5, b"all fine").await;
        assert_eq!(received(&server).await, b"all fine");

        // When the device withdraws, so does the local relay above.
        drop(_announced);
        until(|| core.relay.stats().namespaces == 0).await;
    })
    .await
}

#[tokio::test]
async fn a_subscription_nobody_serves_above_is_refused_below() {
    run(async {
        let (_core, local) = tiers().await;
        let device_session = local.client().await;
        let refused =
            within(device_session.subscribe(device(2), b"in".to_vec(), Parameters::default()))
                .await;
        let Err(Error::Refused(error)) = refused else {
            panic!("not refused")
        };
        assert_eq!(error.code, request_error::DOES_NOT_EXIST);
        until(|| local.relay.stats().tracks == 0).await;
    })
    .await
}

/// A core relay with a local relay below it that connects again whenever
/// the link breaks, after 100 ms.
async fn reconnecting_tiers() -> (Fixture, Fixture) {
    let core = Fixture::start();
    let local = Fixture::start();
    let relay = local.relay.clone();
    let config = core.client_config();
    let address = core.address;
    spawn_local(async move {
        let endpoint = Endpoint::client(loopback()).unwrap();
        loop {
            let _ = relay
                .connect_upstream(&endpoint, config.clone(), address, "localhost")
                .await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    until(|| local.relay.upstream_connected()).await;
    (core, local)
}

/// Closes the link and waits until it is back.
async fn break_link(local: &Fixture) {
    local.relay.close_upstream();
    until(|| !local.relay.upstream_connected()).await;
    until(|| local.relay.upstream_connected()).await;
}

#[tokio::test]
async fn a_break_above_goes_unnoticed_below() {
    run(async {
        let (core, local) = reconnecting_tiers().await;
        let waiting_device = local.client().await;
        let announcing_device = local.client().await;
        let server = core.client().await;
        let holding = waiting_device.clone();
        let held = spawn_local(async move {
            holding
                .subscribe(device(1), b"in".to_vec(), waiting())
                .await
        });
        let _announced =
            within(announcing_device.publish_namespace(device(2), Parameters::default()))
                .await
                .unwrap();
        until(|| core.relay.stats().waiting == 1 && core.relay.stats().namespaces == 1).await;

        break_link(&local).await;
        // Both are back above, and the device's subscription never ended.
        until(|| core.relay.stats().waiting == 1 && core.relay.stats().namespaces == 1).await;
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
        signal(&server, 9, b"after the break").await;
        assert_eq!(received(&waiting_device).await, b"after the break");
    })
    .await
}

#[tokio::test]
async fn a_subscription_made_while_the_link_is_down_goes_up_when_it_returns() {
    run(async {
        let (core, local) = reconnecting_tiers().await;
        let device_session = local.client().await;
        local.relay.close_upstream();
        until(|| !local.relay.upstream_connected()).await;
        let holding = device_session.clone();
        let held = spawn_local(async move {
            holding
                .subscribe(device(1), b"in".to_vec(), waiting())
                .await
        });
        until(|| local.relay.stats().waiting == 1).await;
        until(|| local.relay.upstream_connected()).await;
        until(|| core.relay.stats().waiting == 1 && local.relay.stats().waiting == 0).await;
        assert!(!held.is_finished());
    })
    .await
}

#[tokio::test]
async fn a_local_publisher_takes_over_a_subscription_that_went_up() {
    run(async {
        let (core, local) = tiers().await;
        let callee = local.client().await;
        let caller = local.client().await;
        // The callee waits for the caller's track to it; nobody here
        // publishes it yet, so the subscription goes up and waits there.
        let holding = callee.clone();
        let held = spawn_local(async move {
            holding
                .subscribe(device(2), b"to-dev1".to_vec(), waiting())
                .await
        });
        until(|| core.relay.stats().waiting == 1).await;

        // The caller, at the same local relay, publishes it: the call stays
        // here, and the relay above stops waiting.
        let _publication = within(caller.publish(
            device(2),
            b"to-dev1".to_vec(),
            6,
            Parameters::default(),
            properties(),
        ))
        .await
        .unwrap();
        let _subscription = within(held).await.unwrap().unwrap();
        signal(&caller, 6, b"hello next door").await;
        assert_eq!(received(&callee).await, b"hello next door");
        until(|| core.relay.stats().waiting == 0).await;
    })
    .await
}

/// Measurement, not run by default: `DEVICES` devices wait at the local
/// relay, the link breaks and returns, and the time until all wait above
/// again is printed. `cargo test --release -p moqt-relay --test upstream
/// -- --ignored --nocapture`
#[tokio::test]
#[ignore]
async fn measure_restoring_waiting_subscriptions_after_a_break() {
    run(async {
        let devices: u32 = std::env::var("DEVICES")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(5000);
        let (core, local) = reconnecting_tiers().await;
        let mut sessions = Vec::new();
        for number in 0..devices {
            let session = local.client().await;
            let holding = session.clone();
            spawn_local(async move {
                holding
                    .subscribe(device(number), b"in".to_vec(), waiting())
                    .await
            });
            sessions.push(session);
        }
        let started = std::time::Instant::now();
        within(async {
            while core.relay.stats().waiting < u64::from(devices) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
        println!("{devices} devices: all waiting above {:?} after the last subscribed", started.elapsed());
        local.relay.close_upstream();
        until(|| !local.relay.upstream_connected()).await;
        let broke = std::time::Instant::now();
        until(|| local.relay.upstream_connected()).await;
        let back = std::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(60), async {
            while core.relay.stats().waiting < u64::from(devices) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("restored");
        println!(
            "RESULT devices={devices} link_back_after_ms={} restored_after_link_back_ms={} lost_below={}",
            (back - broke).as_millis(),
            back.elapsed().as_millis(),
            u64::from(devices) - local.relay.stats().tracks.min(u64::from(devices)),
        );
    })
    .await
}

/// A relay above that takes the session and answers no request: its
/// address, for as long as the task runs.
fn silent_above() -> (SocketAddr, CertificateDer<'static>) {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let certificate = CertificateDer::from(generated.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
    let limits = transport(64, 64, Duration::from_secs(10), None).unwrap();
    let config = server_config(vec![certificate.clone()], key, limits).unwrap();
    let endpoint = Endpoint::server(config, loopback()).unwrap();
    let address = endpoint.local_addr().unwrap();
    spawn_local(async move {
        let mut held = Vec::new();
        while let Some(incoming) = endpoint.accept().await {
            let Ok(connection) = incoming.await else {
                continue;
            };
            let options = vec![implementation_option()];
            if let Ok(session) = Session::start(connection, Role::Server, options).await {
                held.push(session);
            }
        }
    });
    (address, certificate)
}

/// An announcement and a SUBSCRIBE_TRACKS end with their own
/// request also while the relay above has not answered ours. Before,
/// they stayed registered for as long as the relay above was silent.
#[tokio::test]
async fn requests_end_while_the_relay_above_is_silent() {
    run(async {
        let (above, certificate) = silent_above();
        let local = Fixture::start();
        {
            let relay = local.relay.clone();
            let mut roots = RootCertStore::empty();
            roots.add(certificate).unwrap();
            let limits = transport(64, 64, Duration::from_secs(10), None).unwrap();
            let config = client_config(roots, limits).unwrap();
            spawn_local(async move {
                let endpoint = Endpoint::client(loopback()).unwrap();
                let _ = relay
                    .connect_upstream(&endpoint, config, above, "localhost")
                    .await;
            });
        }
        until(|| local.relay.upstream_connected()).await;
        let device = local.client().await;
        let namespace = Namespace::new(["xx", "acme", "4711"]);

        let announced = within(device.publish_namespace(namespace.clone(), Parameters::default()))
            .await
            .unwrap();
        until(|| local.relay.stats().namespaces == 1).await;
        drop(announced);
        until(|| local.relay.stats().namespaces == 0).await;

        // Once the first watch of a prefix is gone, a track is offered for
        // the second, as its Request ID shows: 2 and 4, after the 0 of the
        // announcement.
        let prefix = Namespace::new(["xx", "acme"]);
        let watching = within(device.subscribe_tracks(prefix.clone(), Parameters::default()))
            .await
            .unwrap();
        drop(watching);
        let _again = within(device.subscribe_tracks(prefix, Parameters::default()))
            .await
            .unwrap();
        let publisher = local.client().await;
        within(async {
            for number in 0.. {
                // Answered only once the silent relay above is given up.
                let (publisher, namespace) = (publisher.clone(), namespace.clone());
                let publishing = spawn_local(async move {
                    let name = format!("out{number}").into_bytes();
                    let parameters = Parameters::default();
                    let published = publisher.publish(namespace, name, number, parameters, vec![]);
                    published.await.map(drop)
                });
                let offered = async {
                    let incoming = device.accept_request().await.unwrap();
                    let request = incoming.request().await.unwrap().unwrap();
                    let (_, parameters) = request.message.request().unwrap();
                    let answers = parameters.subscribe_tracks_id;
                    let unwanted = moqt_quic::refusal(request_error::UNINTERESTED, "seen");
                    request.reject(unwanted).await.unwrap();
                    answers
                };
                let answers = offered.await;
                publishing.abort();
                match answers {
                    Some(4) => break,
                    other => assert_eq!(other, Some(2)),
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
    })
    .await;
}

/// The session here that announced a track's namespace goes. The subscriber
/// here that asked to wait waits above from then on: the track was
/// forgotten if it was let go before the announcement was.
#[tokio::test]
async fn a_track_whose_announcer_left_is_looked_for_above() {
    run(async {
        let (core, local) = tiers().await;
        let mut listeners = Vec::new();
        for number in 0..8 {
            let publisher = local.client().await;
            // The announcement is the session's second request.
            let other = publisher.publish_namespace(device(90 + number), Parameters::default());
            let _other = within(other).await.unwrap();
            let announcing = publisher.publish_namespace(device(number), Parameters::default());
            let _announced = within(announcing).await.unwrap();
            let listener = local.client().await;
            let subscribing = listener.subscribe(device(number), b"t".to_vec(), waiting());
            let answering = async {
                let incoming = within(publisher.accept_request()).await.unwrap();
                let request = within(incoming.request()).await.unwrap().unwrap();
                let accepted = Message::SubscribeOk {
                    track_alias: 5,
                    parameters: Parameters::default(),
                    properties: properties(),
                };
                request.accept(accepted).await.unwrap()
            };
            let (subscription, _responder) =
                within(async { tokio::join!(subscribing, answering) }).await;
            listeners.push((subscription.unwrap(), listener));
            publisher.close(0, "gone");
            until(|| core.relay.stats().waiting == listeners.len() as u64).await;
        }
    })
    .await;
}

/// A path to the relay above, its address, for as long as the task runs:
/// UDP passed through. While the cell says so, what goes up is held back,
/// and goes on in its order after that.
fn path_up(to: SocketAddr) -> (SocketAddr, Rc<Cell<bool>>) {
    let bind = || {
        let socket = std::net::UdpSocket::bind(loopback()).unwrap();
        socket.set_nonblocking(true).unwrap();
        Rc::new(UdpSocket::from_std(socket).unwrap())
    };
    let (front, back) = (bind(), bind());
    let address = front.local_addr().unwrap();
    let held = Rc::new(Cell::new(false));
    let below = Rc::new(Cell::new(None));
    {
        let (front, back) = (front.clone(), back.clone());
        let (held, below) = (held.clone(), below.clone());
        spawn_local(async move {
            let mut buffer = vec![0; 65536];
            while let Ok((length, from)) = front.recv_from(&mut buffer).await {
                below.set(Some(from));
                while held.get() {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                let _ = back.send_to(&buffer[..length], to).await;
            }
        });
    }
    spawn_local(async move {
        let mut buffer = vec![0; 65536];
        while let Ok((length, _)) = back.recv_from(&mut buffer).await {
            if let Some(below) = below.get() {
                let _ = front.send_to(&buffer[..length], below).await;
            }
        }
    });
    (address, held)
}

/// A device leaves the relay below, which asks above for its track, and
/// before that is known above, a subscriber there makes the relay above ask
/// below. Each then waits for the other: nobody looked for the device,
/// until the relay above gave up after 10 s and refused its subscriber.
#[tokio::test]
async fn two_relays_that_ask_each_other_find_the_device_where_it_is_now() {
    run(async {
        let core = Fixture::start();
        let local = Fixture::start();
        let (up, held) = path_up(core.address);
        {
            let relay = local.relay.clone();
            let config = core.client_config();
            spawn_local(async move {
                let endpoint = Endpoint::client(loopback()).unwrap();
                let _ = relay
                    .connect_upstream(&endpoint, config, up, "localhost")
                    .await;
            });
        }
        until(|| local.relay.upstream_connected()).await;
        let answer = |session: Session| async move {
            let incoming = within(session.accept_request()).await.unwrap();
            let request = within(incoming.request()).await.unwrap().unwrap();
            let Message::Subscribe { name, .. } = &request.message else {
                panic!("not a SUBSCRIBE: {:?}", request.message)
            };
            assert_eq!(name, b"t");
            let accepted = Message::SubscribeOk {
                track_alias: 5,
                parameters: Parameters::default(),
                properties: properties(),
            };
            request.accept(accepted).await.unwrap()
        };

        // The device is below, and a listener there has its track.
        let before = local.client().await;
        let _before = within(before.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let below = local.client().await;
        let subscribing = below.subscribe(device(1), b"t".to_vec(), waiting());
        let (subscription, _responder) =
            within(async { tokio::join!(subscribing, answer(before.clone())) }).await;
        let _below = subscription.unwrap();
        until(|| core.relay.stats().namespaces == 1).await;

        // It leaves, and what the relay below says of it is on its way up
        // when somebody above subscribes.
        held.set(true);
        before.close(0, "gone");
        until(|| local.relay.stats().namespaces == 0).await;
        let above = core.client().await;
        let subscribing = {
            let above = above.clone();
            spawn_local(async move { above.subscribe(device(1), b"t".to_vec(), waiting()).await })
        };
        until(|| core.relay.stats().tracks == 1).await;
        assert_eq!(core.relay.stats().namespaces, 1);
        held.set(false);
        until(|| core.relay.stats().namespaces == 0).await;

        // The device comes to the relay above, and both hear it.
        let now = core.client().await;
        let _now = within(now.publish_namespace(device(1), Parameters::default()))
            .await
            .unwrap();
        let _responder = answer(now.clone()).await;
        let _above = within(subscribing).await.unwrap().unwrap();
        signal(&now, 5, b"here now").await;
        assert_eq!(received(&above).await, b"here now");
        assert_eq!(received(&below).await, b"here now");
    })
    .await;
}
