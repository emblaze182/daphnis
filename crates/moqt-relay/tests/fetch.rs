//! FETCH through the relay: firmware images fetched by devices,
//! forwarded to the image's publisher or served from the relay's cache.

use moqt::session::Role;
use moqt::{
    request_error, FetchItem, FetchObject, Filter, KeyValue, Location, Missing, Namespace,
    Parameters,
};
use moqt_quic::{client_config, server_config, transport, Error, Fetch, Request, Session};
use moqt_relay::rules::Pattern;
use moqt_relay::{Limits, Relay};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::Endpoint;
use std::cell::Cell;
use std::future::Future;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;
use tokio::task::{spawn_local, LocalSet};

const WAIT: Duration = Duration::from_secs(10);

async fn within<F: Future>(future: F) -> F::Output {
    tokio::time::timeout(WAIT, future).await.expect("timed out")
}

async fn run<F: Future>(test: F) -> F::Output {
    LocalSet::new().run_until(test).await
}

fn loopback() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

struct Fixture {
    relay: Relay,
    address: SocketAddr,
    certificate: CertificateDer<'static>,
    endpoint: Endpoint,
}

impl Fixture {
    fn start(limits: Limits) -> Fixture {
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let certificate = CertificateDer::from(generated.cert.der().to_vec());
        let key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
        let start = transport(8, 8, Duration::from_secs(10), None).unwrap();
        let config = server_config(vec![certificate.clone()], key, start).unwrap();
        let server = Endpoint::server(config, loopback()).unwrap();
        let address = server.local_addr().unwrap();
        let relay = Relay::with_limits(limits);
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
        Session::start(connection, Role::Client, vec![])
            .await
            .unwrap()
    }
}

/// A core relay with a local relay linked below it.
async fn tiers(core_limits: Limits, local_limits: Limits) -> (Fixture, Fixture) {
    let core = Fixture::start(core_limits);
    let local = Fixture::start(local_limits);
    let relay = local.relay.clone();
    let config = core.client_config();
    let address = core.address;
    spawn_local(async move {
        let endpoint = Endpoint::client(loopback()).unwrap();
        let _ = relay
            .connect_upstream(&endpoint, config, address, "localhost")
            .await;
    });
    within(async {
        while !local.relay.upstream_connected() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    (core, local)
}

fn at(group: u64, object: u64) -> Location {
    Location { group, object }
}

/// The image: one group per chunk of 4,000 bytes.
const CHUNK: usize = 4000;
const CHUNKS: u64 = 750;

fn chunk(group: u64) -> Vec<u8> {
    vec![(group % 251) as u8; CHUNK]
}

fn image_namespace() -> Namespace {
    Namespace::new(["fw", "model-a"])
}

/// A FETCH of the image's chunks a filter names.
async fn ask(session: &Session, filter: Filter) -> Result<Fetch, Error> {
    let parameters = Parameters {
        location_filter: Some(filter),
        ..Parameters::default()
    };
    within(session.fetch(image_namespace(), b"2.4.1".to_vec(), parameters)).await
}

/// A firmware server: announces the image's namespace and answers every
/// FETCH from the image, counting them. `hold` keeps the answer open until
/// told, to see what waits meanwhile.
struct Server {
    fetches: Rc<Cell<u32>>,
    release: Rc<tokio::sync::Notify>,
}

async fn firmware_server(relay: &Fixture, hold: bool) -> Server {
    let session = relay.client().await;
    let announcement = session
        .publish_namespace(image_namespace(), Parameters::default())
        .await
        .unwrap();
    let fetches = Rc::new(Cell::new(0));
    let release = Rc::new(tokio::sync::Notify::new());
    let (counting, released) = (fetches.clone(), release.clone());
    spawn_local(async move {
        let _announcement = announcement;
        while let Ok(incoming) = session.accept_request().await {
            let Ok(Some(request)) = incoming.request().await else {
                continue;
            };
            counting.set(counting.get() + 1);
            let released = released.clone();
            spawn_local(async move {
                if hold {
                    released.notified().await;
                }
                let _ = serve(request).await;
            });
        }
    });
    Server { fetches, release }
}

async fn serve(request: Request) -> Result<(), Error> {
    let asked = request.message.request().unwrap().1.location_filter;
    let last = CHUNKS - 1;
    let (start, end) = match asked {
        Some(Filter::From(start)) => (start, last),
        Some(Filter::ToGroup(start, end)) => (start, end),
        other => panic!("not a range of chunks: {other:?}"),
    };
    if start.group > last {
        let past = moqt_quic::refusal(request_error::INVALID_RANGE, "past the end");
        return request.reject(past).await;
    }
    // The track ends with its last chunk, and the answer says so.
    let largest = (end >= last).then(|| at(last, 0));
    let mut writer = request.accept_fetch(largest, vec![]).await?;
    for group in start.group..=end.min(last) {
        let payload = chunk(group);
        let object = FetchItem::Object(FetchObject {
            group,
            subgroup: Some(0),
            object: 0,
            priority: 128,
            properties: None,
            payload: &payload,
        });
        writer.write(&object).await?;
    }
    if largest.is_some() {
        writer.write(&FetchItem::EndOfTrack).await?;
    }
    writer.finish();
    Ok(())
}

/// Fetches from `start` to the end of the image and checks every chunk.
async fn fetch_image(device: &Session, start: u64) -> u64 {
    let mut fetch = ask(device, Filter::From(at(start, 0))).await.unwrap();
    assert_eq!(fetch.largest, Some(at(CHUNKS - 1, 0)));
    let mut next = start;
    let mut ended = false;
    while let Some(item) = within(fetch.next()).await.unwrap() {
        assert!(!ended);
        match item {
            FetchItem::Object(object) => {
                assert_eq!(object.group, next);
                assert_eq!(object.payload, &chunk(next)[..]);
                next += 1;
            }
            other => {
                assert_eq!(other, FetchItem::EndOfTrack);
                ended = true;
            }
        }
    }
    assert!(ended);
    next - start
}

fn cache_firmware(relay: &Relay) {
    relay.set_cache(vec![Pattern::of("fw/**").unwrap()]);
}

#[tokio::test]
async fn a_fetch_is_forwarded_to_the_image_publisher() {
    run(async {
        let relay = Fixture::start(Limits::default());
        let server = firmware_server(&relay, false).await;
        let device = relay.client().await;
        assert_eq!(fetch_image(&device, 0).await, CHUNKS);
        assert_eq!(fetch_image(&device, 300).await, CHUNKS - 300);
        // Nothing kept: each fetch went to the server.
        assert_eq!(server.fetches.get(), 2);
        let stats = relay.relay.stats();
        assert_eq!((stats.fetches, stats.fetches_forwarded), (2, 2));
        assert_eq!(stats.fetch_cache_bytes, 0);
    })
    .await;
}

#[tokio::test]
async fn many_devices_fetching_one_image_cost_one_fetch_upstream() {
    run(async {
        // Turns for all twenty, so all of them wait for the one fill.
        let relay = Fixture::start(Limits {
            fetch_streams: 64,
            ..Limits::default()
        });
        cache_firmware(&relay.relay);
        let server = firmware_server(&relay, true).await;
        let mut devices = Vec::new();
        for _ in 0..20 {
            devices.push(relay.client().await);
        }
        let mut fetching = Vec::new();
        for device in devices.clone() {
            fetching.push(spawn_local(async move { fetch_image(&device, 0).await }));
        }
        // All twenty wait for the one fill; then the server answers it.
        within(async {
            while relay.relay.stats().fetches < 20 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await;
        server.release.notify_one();
        for fetched in fetching {
            assert_eq!(within(fetched).await.unwrap(), CHUNKS);
        }
        assert_eq!(server.fetches.get(), 1);
        // A device that broke off resumes from the cache.
        assert_eq!(fetch_image(&devices[3], 300).await, CHUNKS - 300);
        assert_eq!(server.fetches.get(), 1);
        let stats = relay.relay.stats();
        assert_eq!((stats.fetch_fills, stats.fetch_cache_hits), (1, 21));
        assert_eq!(stats.fetch_cache_bytes, CHUNKS * CHUNK as u64);
    })
    .await;
}

#[tokio::test]
async fn an_image_larger_than_the_cache_is_forwarded() {
    run(async {
        let limits = Limits {
            cache_bytes: 1 << 20,
            ..Limits::default()
        };
        let relay = Fixture::start(limits);
        cache_firmware(&relay.relay);
        let server = firmware_server(&relay, false).await;
        let device = relay.client().await;
        assert_eq!(fetch_image(&device, 0).await, CHUNKS);
        assert_eq!(fetch_image(&device, 0).await, CHUNKS);
        // The fill gave up at the cache's size; each fetch then went up.
        assert_eq!(server.fetches.get(), 3);
        assert_eq!(relay.relay.stats().fetch_cache_bytes, 0);
    })
    .await;
}

#[tokio::test]
async fn a_device_below_fetches_through_both_relays_and_both_keep_the_image() {
    run(async {
        let (core, local) = tiers(Limits::default(), Limits::default()).await;
        cache_firmware(&core.relay);
        cache_firmware(&local.relay);
        let server = firmware_server(&core, false).await;
        let first = local.client().await;
        assert_eq!(fetch_image(&first, 0).await, CHUNKS);
        let second = local.client().await;
        assert_eq!(fetch_image(&second, 100).await, CHUNKS - 100);
        assert_eq!(server.fetches.get(), 1);
        assert_eq!(core.relay.stats().fetch_fills, 1);
        assert_eq!(local.relay.stats().fetch_cache_hits, 2);
    })
    .await;
}

#[tokio::test]
async fn fetches_beyond_the_limit_wait_their_turn() {
    run(async {
        let limits = Limits {
            fetch_streams: 1,
            ..Limits::default()
        };
        let relay = Fixture::start(limits);
        let server = firmware_server(&relay, true).await;
        let (first, second) = (relay.client().await, relay.client().await);
        let one = spawn_local(async move { fetch_image(&first, 0).await });
        within(async {
            while server.fetches.get() < 1 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await;
        let two = spawn_local(async move { fetch_image(&second, 700).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        // The second waits at the relay: the server has not seen it.
        assert_eq!(server.fetches.get(), 1);
        server.release.notify_one();
        assert_eq!(within(one).await.unwrap(), CHUNKS);
        within(async {
            while server.fetches.get() < 2 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await;
        server.release.notify_one();
        assert_eq!(within(two).await.unwrap(), CHUNKS - 700);
    })
    .await;
}

/// A publisher of `maps/a` that answers a FETCH with one object and then
/// says nothing more. Tells when its answer is cancelled.
async fn silent_server(relay: &Fixture) -> tokio::sync::oneshot::Receiver<()> {
    let session = relay.client().await;
    let announcement = session
        .publish_namespace(Namespace::new(["maps", "a"]), Parameters::default())
        .await
        .unwrap();
    let (cancelled, told) = tokio::sync::oneshot::channel();
    spawn_local(async move {
        let _announcement = announcement;
        let incoming = session.accept_request().await.unwrap();
        let request = incoming.request().await.unwrap().unwrap();
        let mut writer = request.accept_fetch(None, vec![]).await.unwrap();
        let payload = chunk(0);
        let object = FetchItem::Object(FetchObject {
            group: 0,
            subgroup: Some(0),
            object: 0,
            priority: 128,
            properties: None,
            payload: &payload,
        });
        writer.write(&object).await.unwrap();
        writer.cancelled().await;
        let _ = cancelled.send(());
    });
    told
}

/// A FETCH of what the silent server publishes, its one object read.
async fn fetch_from_silent(device: &Session) -> moqt_quic::Fetch {
    let maps = Namespace::new(["maps", "a"]);
    let asked = device.fetch(maps, b"m".to_vec(), Parameters::default());
    let mut fetch = within(asked).await.unwrap();
    assert!(within(fetch.next()).await.unwrap().is_some());
    fetch
}

/// One turn in all, held by a FETCH whose source fell silent: another
/// device's FETCH from the cache does not wait for that source.
#[tokio::test]
async fn a_silent_source_keeps_no_turn() {
    run(async {
        let limits = Limits {
            fetch_streams: 1,
            ..Limits::default()
        };
        let relay = Fixture::start(limits);
        cache_firmware(&relay.relay);
        let _server = firmware_server(&relay, false).await;
        let (waits, other) = (relay.client().await, relay.client().await);
        assert_eq!(fetch_image(&other, 0).await, CHUNKS);
        let cancelled = silent_server(&relay).await;
        let given_back = relay.relay.stats().fetch_turns_given_back;
        let fetch = fetch_from_silent(&waits).await;
        assert_eq!(within(fetch_image(&other, 0)).await, CHUNKS);
        assert!(relay.relay.stats().fetch_turns_given_back > given_back);
        // The device that waits gives up: so does the relay at the source.
        drop(fetch);
        within(cancelled).await.unwrap();
    })
    .await;
}

/// The same while a cache fills: those that wait for the fill keep no
/// turn from a FETCH that needs nothing of it.
#[tokio::test]
async fn waiting_for_a_slow_fill_keeps_no_turn() {
    run(async {
        let limits = Limits {
            fetch_streams: 1,
            ..Limits::default()
        };
        let relay = Fixture::start(limits);
        relay.relay.set_cache(vec![
            Pattern::of("fw/**").unwrap(),
            Pattern::of("maps/**").unwrap(),
        ]);
        let _server = firmware_server(&relay, false).await;
        let (waits, other) = (relay.client().await, relay.client().await);
        assert_eq!(fetch_image(&other, 0).await, CHUNKS);
        let _silent = silent_server(&relay).await;
        let filling = spawn_local(async move {
            let maps = Namespace::new(["maps", "a"]);
            let _ = waits
                .fetch(maps, b"m".to_vec(), Parameters::default())
                .await;
        });
        within(async {
            while relay.relay.stats().fetch_fills < 2 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await;
        assert_eq!(within(fetch_image(&other, 0)).await, CHUNKS);
        assert!(!filling.is_finished());
        filling.abort();
    })
    .await;
}

#[tokio::test]
async fn a_fetch_nobody_publishes_is_refused() {
    run(async {
        let relay = Fixture::start(Limits::default());
        let device = relay.client().await;
        for cached in [false, true] {
            if cached {
                cache_firmware(&relay.relay);
            }
            let result = ask(&device, Filter::ToGroup(at(0, 0), 1)).await;
            let Err(Error::Refused(error)) = result else {
                panic!("not refused");
            };
            assert_eq!(error.code, request_error::DOES_NOT_EXIST);
        }
    })
    .await;
}

#[tokio::test]
async fn a_fetch_past_the_end_of_a_cached_image_is_an_invalid_range() {
    run(async {
        let relay = Fixture::start(Limits::default());
        cache_firmware(&relay.relay);
        let _server = firmware_server(&relay, false).await;
        let device = relay.client().await;
        assert_eq!(fetch_image(&device, 0).await, CHUNKS);
        let past = Filter::ToGroup(at(CHUNKS + 5, 0), CHUNKS + 9);
        let result = ask(&device, past).await;
        let Err(Error::Refused(error)) = result else {
            panic!("not refused");
        };
        assert_eq!(error.code, request_error::INVALID_RANGE);
    })
    .await;
}

/// Starts a FETCH of the whole image, reads its first object and then no
/// more, as a device that stops without cancelling would.
async fn stall(device: &Session) -> moqt_quic::Fetch {
    let mut fetch = ask(device, Filter::From(at(0, 0))).await.unwrap();
    assert!(matches!(within(fetch.next()).await, Ok(Some(_))));
    fetch
}

#[tokio::test]
async fn a_device_that_stops_reading_does_not_hold_up_the_others() {
    run(async {
        let limits = Limits {
            fetch_streams: 1,
            ..Limits::default()
        };
        let relay = Fixture::start(limits);
        cache_firmware(&relay.relay);
        let _server = firmware_server(&relay, false).await;
        let (stalled, reading) = (relay.client().await, relay.client().await);
        // The image is larger than a stream's receive window: the relay's
        // writes to the stalled device stop once it is full.
        let _held = stall(&stalled).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        // Well within the stalled session's idle timeout (10 s), which
        // would otherwise free the turn in the end.
        let fetched = tokio::time::timeout(Duration::from_secs(2), fetch_image(&reading, 0)).await;
        assert_eq!(fetched.expect("waited behind the stalled device"), CHUNKS);
    })
    .await;
}

#[tokio::test]
async fn a_fetch_that_makes_no_progress_is_ended() {
    run(async {
        let limits = Limits {
            fetch_patience: Duration::from_millis(300),
            ..Limits::default()
        };
        let relay = Fixture::start(limits);
        cache_firmware(&relay.relay);
        let _server = firmware_server(&relay, false).await;
        let device = relay.client().await;
        let mut held = stall(&device).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(relay.relay.stats().fetches_too_slow, 1);
        // What came before the end is still there; then the reset.
        let ended = within(async {
            loop {
                match held.next().await {
                    Ok(Some(_)) => continue,
                    other => break other.map(|_| ()),
                }
            }
        })
        .await;
        assert!(
            matches!(ended, Err(Error::Reset(code)) if code == u64::from(moqt::reset::TOO_FAR_BEHIND)),
            "{ended:?}"
        );
    })
    .await;
}

/// Serves one FETCH after the other with these answers, each the largest
/// object of FETCH_OK and its items, and counts them.
async fn answering(
    relay: &Fixture,
    properties: Vec<KeyValue>,
    answers: Vec<(Option<Location>, Vec<FetchItem<'static>>)>,
) -> Rc<Cell<usize>> {
    let session = relay.client().await;
    let announcement = session
        .publish_namespace(image_namespace(), Parameters::default())
        .await
        .unwrap();
    let served = Rc::new(Cell::new(0));
    let counting = served.clone();
    spawn_local(async move {
        let _announcement = announcement;
        while let Ok(incoming) = session.accept_request().await {
            let request = incoming.request().await.unwrap().unwrap();
            let (largest, items) = answers[counting.get().min(answers.len() - 1)].clone();
            counting.set(counting.get() + 1);
            let accepted = request.accept_fetch(largest, properties.clone()).await;
            // One the relay does not want is cancelled.
            let Ok(mut writer) = accepted else { continue };
            for item in &items {
                let _ = writer.write(item).await;
            }
            writer.finish();
        }
    });
    served
}

fn small(group: u64, object: u64) -> FetchItem<'static> {
    FetchItem::Object(FetchObject {
        group,
        subgroup: Some(0),
        object,
        priority: 128,
        properties: None,
        payload: b"12345678",
    })
}

/// All items of an answer, and its largest object.
async fn read_all(device: &Session, filter: Filter) -> (Option<Location>, Vec<FetchItem<'static>>) {
    let mut fetch = ask(device, filter).await.unwrap();
    let mut items = Vec::new();
    while let Some(item) = within(fetch.next()).await.unwrap() {
        items.push(match item {
            FetchItem::Object(object) => small(object.group, object.object),
            FetchItem::EndOfRange {
                group,
                object,
                missing,
            } => FetchItem::EndOfRange {
                group,
                object,
                missing,
            },
            FetchItem::EndOfGroup => FetchItem::EndOfGroup,
            FetchItem::EndOfTrack => FetchItem::EndOfTrack,
        });
    }
    (fetch.largest, items)
}

/// What the publisher says of objects that are missing reaches the device,
/// and an answer that lacks some is not kept as if it were whole.
#[tokio::test]
async fn missing_objects_are_told_and_not_kept() {
    run(async {
        for missing in [Missing::Unknown, Missing::TimedOut, Missing::Gone] {
            let items = vec![
                small(0, 0),
                FetchItem::EndOfRange {
                    group: 0,
                    object: 4,
                    missing,
                },
                small(1, 0),
                FetchItem::EndOfGroup,
            ];
            let relay = Fixture::start(Limits::default());
            cache_firmware(&relay.relay);
            let answer = (None, items.clone());
            let served = answering(&relay, vec![], vec![answer.clone()]).await;
            let device = relay.client().await;
            let range = Filter::ToGroup(at(0, 0), 1);
            assert_eq!(read_all(&device, range).await, answer);
            // Tried to keep it, then passed it on, and so again.
            assert_eq!(served.get(), 2);
            assert_eq!(read_all(&device, range).await, answer);
            assert_eq!(served.get(), 4);
            assert_eq!(relay.relay.stats().fetch_cache_bytes, 0);
        }
    })
    .await;
}

/// From the cache, any range of what was fetched, and each answer says
/// what its last object ends.
#[tokio::test]
async fn ranges_from_the_cache_end_as_their_objects_do() {
    run(async {
        let relay = Fixture::start(Limits::default());
        cache_firmware(&relay.relay);
        let first = vec![small(0, 0), small(0, 1), small(1, 0), FetchItem::EndOfGroup];
        let nothing_there = FetchItem::EndOfRange {
            group: 1,
            object: 3,
            missing: Missing::NonExistent,
        };
        let second = vec![
            small(1, 0),
            nothing_there,
            small(2, 5),
            FetchItem::EndOfTrack,
        ];
        let end = Some(at(2, 5));
        let answers = vec![(None, first.clone()), (end, second)];
        let served = answering(&relay, vec![], answers).await;
        let device = relay.client().await;
        // The first answer fills the cache, the second the rest of it.
        let here = read_all(&device, Filter::ToGroup(at(0, 0), 1)).await;
        assert_eq!(here, (None, first));
        let here = read_all(&device, Filter::From(at(1, 0))).await;
        let rest = vec![small(1, 0), small(2, 5), FetchItem::EndOfTrack];
        assert_eq!(here, (end, rest));
        assert_eq!(served.get(), 2);
        // Four objects of eight bytes: the one that came twice counts once.
        assert_eq!(relay.relay.stats().fetch_cache_bytes, 32);

        // All of it, with or without saying so; then parts.
        let all = vec![
            small(0, 0),
            small(0, 1),
            small(1, 0),
            small(2, 5),
            FetchItem::EndOfTrack,
        ];
        for filter in [
            Filter::None,
            Filter::From(at(0, 0)),
            Filter::ToGroup(at(0, 0), 2),
            Filter::To(at(0, 0), at(2, 5)),
            Filter::To(at(0, 0), at(9, 0)),
        ] {
            assert_eq!(
                read_all(&device, filter).await,
                (end, all.clone()),
                "{filter:?}"
            );
        }
        let parts = [
            (Filter::To(at(0, 1), at(0, 1)), vec![small(0, 1)]),
            // Up to a place where nothing is.
            (
                Filter::To(at(0, 1), at(2, 4)),
                vec![small(0, 1), small(1, 0)],
            ),
            (Filter::To(at(1, 1), at(1, 2)), vec![]),
        ];
        for (filter, items) in parts {
            assert_eq!(read_all(&device, filter).await, (None, items), "{filter:?}");
        }
        assert_eq!(served.get(), 2);
    })
    .await;
}

/// An answer to an open range has to name the largest object (3.2). One
/// that does not is kept as far as it went, not as all there will ever be.
#[tokio::test]
async fn an_open_range_without_its_largest_object_is_not_taken_for_whole() {
    run(async {
        let relay = Fixture::start(Limits::default());
        cache_firmware(&relay.relay);
        let early = vec![small(0, 0)];
        let later = vec![small(0, 0), small(0, 1)];
        // The relay fills its cache, and passes on what that did not bring.
        let answers = [&early, &early, &later].map(|items| (None, items.clone()));
        let _served = answering(&relay, vec![], answers.to_vec()).await;
        let device = relay.client().await;
        for items in [early, later] {
            assert_eq!(
                read_all(&device, Filter::From(at(0, 0))).await,
                (None, items)
            );
        }
    })
    .await;
}

/// A FETCH counts from no place that moves, and ends after it starts (3.2).
#[tokio::test]
async fn a_range_that_cannot_be_fetched_is_invalid() {
    run(async {
        let relay = Fixture::start(Limits::default());
        let server = firmware_server(&relay, false).await;
        let device = relay.client().await;
        for filter in [
            Filter::Groups(1),
            Filter::NextObject,
            Filter::To(at(3, 4), at(3, 3)),
        ] {
            let Err(Error::Refused(error)) = ask(&device, filter).await else {
                panic!("{filter:?} not refused");
            };
            assert_eq!(error.code, request_error::INVALID_RANGE, "{filter:?}");
        }
        assert_eq!(server.fetches.get(), 0);
    })
    .await;
}

/// An image with a property a relay must understand is refused, kept or
/// not (3.7).
#[tokio::test]
async fn an_image_the_relay_does_not_understand_is_refused() {
    run(async {
        for cached in [false, true] {
            let relay = Fixture::start(Limits::default());
            if cached {
                cache_firmware(&relay.relay);
            }
            let unknown = vec![KeyValue::Int(0x4000, 1)];
            let answers = vec![(None, vec![small(0, 0)])];
            let _served = answering(&relay, unknown, answers).await;
            let device = relay.client().await;
            let result = ask(&device, Filter::ToGroup(at(0, 0), 0)).await;
            let Err(Error::Refused(error)) = result else {
                panic!("not refused");
            };
            assert_eq!(error.code, request_error::UNSUPPORTED_EXTENSION);
            assert_eq!(relay.relay.stats().fetch_cache_bytes, 0);
        }
    })
    .await;
}
