//! Lookups over the network: a location server filled by a relay's
//! pushed track, and an asker such as telesto, over real QUIC on
//! loopback; and the key exchange the lookup endpoint takes.

use moqt::session::Role;
use moqt_location::lookup::{self, Answer, LookupClient};
use moqt_location::{Feed, LocationServer};
use moqt_quic::{
    client_config, implementation_option, server_config, transport, Credentials, KeyExchange,
    Session,
};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::{self, RootCertStore};
use quinn::Endpoint;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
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

/// A location server with its two endpoints, a relay pushing its feed to
/// it, and an asker.
struct Setup {
    server: LocationServer,
    feed: Feed,
    asker: LookupClient,
}

/// Must be called inside a `LocalSet`. `before` are lookup addresses tried
/// before the real one.
async fn setup(max_waiting: usize, before: Vec<SocketAddr>) -> Setup {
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
        spawn_local(async move { server.serve_lookups(lookups, max_waiting).await });
    }

    // The relay pushes its feed.
    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    let feed = Feed::new();
    let relay_end = Endpoint::client(loopback()).unwrap();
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
    {
        let feed = feed.clone();
        spawn_local(async move {
            let _keep = relay_end;
            let _ = feed.push(&session, "r1").await;
        });
    }

    let mut servers = before;
    servers.push(lookups_at);
    let asker = LookupClient::new(
        Endpoint::client(loopback()).unwrap(),
        lookup::client_config(roots).unwrap(),
        servers,
        "localhost",
    );
    Setup {
        server,
        feed,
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

fn found(connect_count: u64) -> Answer {
    Answer::Found {
        relay: "r1".into(),
        local: None,
        connect_count,
        core: None,
        addresses: Default::default(),
    }
}

#[tokio::test]
async fn a_device_is_found_where_its_relay_says() {
    run(async {
        let setup = setup(100, Vec::new()).await;
        setup.feed.arrived(b"xx/acme/4711", 3, 1);
        until(|| setup.server.lookup(b"xx/acme/4711").is_some()).await;
        let answer = within(setup.asker.lookup(b"xx/acme/4711", Duration::ZERO)).await;
        assert_eq!(answer, Ok(found(3)));
        let answer = within(setup.asker.lookup(b"xx/acme/0000", Duration::ZERO)).await;
        assert_eq!(answer, Ok(Answer::NotFound));
    })
    .await;
}

#[tokio::test]
async fn a_waiting_lookup_is_answered_when_the_device_arrives_or_gives_up() {
    run(async {
        let setup = setup(100, Vec::new()).await;
        let asker = setup.asker.clone();
        let waiting =
            spawn_local(async move { asker.lookup(b"xx/acme/4711", Duration::from_secs(5)).await });
        until(|| setup.server.waiting() == 1).await;
        setup.feed.arrived(b"xx/acme/4711", 9, 1);
        assert_eq!(within(waiting).await.unwrap(), Ok(found(9)));

        let gone = within(
            setup
                .asker
                .lookup(b"xx/acme/0000", Duration::from_millis(30)),
        )
        .await;
        assert_eq!(gone, Ok(Answer::NotFound));
        assert_eq!(setup.server.waiting(), 0);
    })
    .await;
}

#[tokio::test]
async fn a_lookup_away_from_where_the_device_is_waits_and_ends_with_it_there() {
    run(async {
        let setup = setup(100, Vec::new()).await;
        setup.feed.arrived(b"xx/acme/4711", 3, 1);
        until(|| setup.server.lookup(b"xx/acme/4711").is_some()).await;
        // Away from another relay: answered at once.
        let elsewhere = setup.asker.lookup_away(b"xx/acme/4711", WAIT, ("r0", None));
        assert_eq!(within(elsewhere).await, Ok(found(3)));
        // Away from where it is: it waits, then says where it is.
        let asker = setup.asker.clone();
        let waiting = spawn_local(async move {
            let wait = Duration::from_millis(300);
            asker.lookup_away(b"xx/acme/4711", wait, ("r1", None)).await
        });
        until(|| setup.server.waiting() == 1).await;
        assert_eq!(within(waiting).await.unwrap(), Ok(found(3)));
        assert_eq!(setup.server.waiting(), 0);
    })
    .await;
}

#[tokio::test]
async fn waiting_lookups_beyond_the_limit_are_answered_busy() {
    run(async {
        let setup = setup(2, Vec::new()).await;
        for number in 0..2 {
            let asker = setup.asker.clone();
            spawn_local(async move {
                asker
                    .lookup(format!("xx/acme/{number}").as_bytes(), WAIT)
                    .await
            });
        }
        until(|| setup.server.waiting() == 2).await;
        let third = within(setup.asker.lookup(b"xx/acme/2", WAIT)).await;
        assert_eq!(third, Ok(Answer::Busy));
        // An immediate lookup is not limited.
        let now = within(setup.asker.lookup(b"xx/acme/3", Duration::ZERO)).await;
        assert_eq!(now, Ok(Answer::NotFound));
    })
    .await;
}

#[tokio::test]
async fn many_lookups_in_flight_get_their_own_answers() {
    run(async {
        let setup = setup(1000, Vec::new()).await;
        for number in 0..200u64 {
            setup
                .feed
                .arrived(format!("xx/acme/{number}").as_bytes(), number + 1, number);
        }
        until(|| setup.server.stats().devices == 200).await;
        let lookups: Vec<_> = (0..400u64)
            .map(|number| {
                let asker = setup.asker.clone();
                // Half wait briefly for devices that never come.
                let wait = if number >= 200 {
                    Duration::from_millis(20)
                } else {
                    Duration::ZERO
                };
                spawn_local(async move {
                    let answer = asker
                        .lookup(format!("xx/acme/{number}").as_bytes(), wait)
                        .await;
                    (number, answer)
                })
            })
            .collect();
        for lookup in lookups {
            let (number, answer) = within(lookup).await.unwrap();
            let expected = if number < 200 {
                found(number + 1)
            } else {
                Answer::NotFound
            };
            assert_eq!(answer, Ok(expected), "device {number}");
        }
    })
    .await;
}

#[tokio::test]
async fn the_second_location_server_answers_when_the_first_is_away() {
    run(async {
        // An address where nothing answers.
        let silent = std::net::UdpSocket::bind(loopback()).unwrap();
        let setup = setup(100, vec![silent.local_addr().unwrap()]).await;
        setup.feed.arrived(b"xx/acme/4711", 1, 1);
        until(|| setup.server.lookup(b"xx/acme/4711").is_some()).await;
        let answer = within(setup.asker.lookup(b"xx/acme/4711", Duration::ZERO)).await;
        assert_eq!(answer, Ok(found(1)));
    })
    .await;
}

#[tokio::test]
async fn an_askers_waiting_lookups_end_with_it() {
    run(async {
        let setup = setup(100, Vec::new()).await;
        let asker = setup.asker.clone();
        let asking = spawn_local(async move {
            asker
                .lookup(b"xx/acme/never", Duration::from_secs(3600))
                .await
        });
        until(|| setup.server.waiting() == 1).await;
        // The asker goes away, as a core relay that died: its connection
        // closes, and the lookup it left waiting goes with it.
        asking.abort();
        drop(setup.asker);
        until(|| setup.server.waiting() == 0).await;
    })
    .await;
}

/// A lookup given up by its asker ends at the server too, and leaves the
/// others on the same link waiting: it was kept for as long as it was to
/// wait, and counted against the asker's limit.
#[tokio::test]
async fn a_lookup_given_up_ends_at_the_server() {
    run(async {
        let setup = setup(2, vec![]).await;
        let wait = Duration::from_secs(60);
        let kept = setup.asker.clone();
        let kept = spawn_local(async move { kept.lookup(b"xx/kept", wait).await });
        until(|| setup.server.waiting() == 1).await;
        for _ in 0..5 {
            let asked = async { until(|| setup.server.waiting() == 2).await };
            tokio::select! {
                answer = setup.asker.lookup(b"xx/given-up", wait) => panic!("{answer:?}"),
                () = asked => {}
            }
            until(|| setup.server.waiting() == 1).await;
        }
        // A name of no length was, and is, a device that is nowhere.
        let nowhere = within(setup.asker.lookup(b"", Duration::ZERO)).await;
        assert_eq!(nowhere, Ok(Answer::NotFound));
        assert!(!kept.is_finished());
    })
    .await;
}

/// Lookups given up before they began to wait, as both came at once, are
/// counted down too: each took one from the asker's limit for good, until
/// every waiting lookup on its link was answered busy.
#[tokio::test]
async fn a_lookup_given_up_at_once_is_counted_no_longer() {
    run(async {
        let (endpoint, config) = lookup_end();
        let address = endpoint.local_addr().unwrap();
        let server = LocationServer::new();
        {
            let server = server.clone();
            spawn_local(async move { server.serve_lookups(endpoint, 2).await });
        }
        let client = Endpoint::client(loopback()).unwrap();
        let connecting = client.connect_with(config, address, "localhost").unwrap();
        let connection = within(connecting).await.unwrap();
        let (mut send, mut receive) = connection.open_bi().await.unwrap();
        let mut answer = [0; 2];

        let mut asked = Vec::new();
        for id in 0..2 {
            lookup::put_lookup(&mut asked, id, WAIT, b"xx/given-up", None);
            lookup::put_lookup(&mut asked, id, Duration::ZERO, b"", None);
        }
        // Its answer says that those before it are done with.
        lookup::put_lookup(&mut asked, 2, Duration::ZERO, b"xx/now", None);
        send.write_all(&asked).await.unwrap();
        within(receive.read_exact(&mut answer)).await.unwrap();
        assert_eq!(answer, [2, lookup::status::NOT_FOUND]);

        let mut asked = Vec::new();
        let wait = Duration::from_millis(50);
        lookup::put_lookup(&mut asked, 3, wait, b"xx/waits", None);
        send.write_all(&asked).await.unwrap();
        within(receive.read_exact(&mut answer)).await.unwrap();
        assert_eq!(answer, [3, lookup::status::NOT_FOUND]);
    })
    .await;
}

/// A certificate for `localhost`, the lookup endpoint that shows it, and
/// an asker's configuration that trusts it.
fn lookup_end() -> (Endpoint, quinn::ClientConfig) {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let certificate = CertificateDer::from(generated.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone()).unwrap();
    let endpoint = Endpoint::server(
        lookup::server_config(vec![certificate], key).unwrap(),
        loopback(),
    )
    .unwrap();
    (endpoint, lookup::client_config(roots).unwrap())
}

/// Lookups that find no link share one try to connect. Before,
/// each waited for the one before it and then tried for itself, 3 s
/// each at a server that is away.
#[tokio::test]
async fn lookups_share_one_connect_to_a_server_that_is_away() {
    run(async {
        let silent = std::net::UdpSocket::bind(loopback()).unwrap();
        let (_unused, config) = lookup_end();
        let asker = LookupClient::new(
            Endpoint::client(loopback()).unwrap(),
            config,
            vec![silent.local_addr().unwrap()],
            "localhost",
        );
        let started = std::time::Instant::now();
        let lookups: Vec<_> = (0..5)
            .map(|_| {
                let asker = asker.clone();
                spawn_local(async move { asker.lookup(b"xx/acme/4711", Duration::ZERO).await })
            })
            .collect();
        for lookup in lookups {
            let answer = tokio::time::timeout(Duration::from_secs(20), lookup).await;
            assert_eq!(
                answer.unwrap().unwrap(),
                Err(lookup::LookupError::Unavailable)
            );
        }
        let took = started.elapsed();
        assert!(took < Duration::from_millis(4_500), "took {took:?}");
    })
    .await;
}

/// A lookup has a time limit of its own. A server that takes the
/// request and never answers no longer holds it for ever, and the next
/// lookup connects anew.
#[tokio::test]
async fn a_lookup_never_answered_ends_in_time() {
    run(async {
        let (endpoint, config) = lookup_end();
        let address = endpoint.local_addr().unwrap();
        let connections = std::rc::Rc::new(std::cell::Cell::new(0));
        {
            let connections = connections.clone();
            spawn_local(async move {
                let mut held = Vec::new();
                while let Some(incoming) = endpoint.accept().await {
                    let Ok(connection) = incoming.await else {
                        continue;
                    };
                    connections.set(connections.get() + 1);
                    // Takes the request stream and says nothing.
                    let stream = connection.accept_bi().await;
                    held.push((connection, stream));
                }
            });
        }
        let asker = LookupClient::new(
            Endpoint::client(loopback()).unwrap(),
            config,
            vec![address],
            "localhost",
        )
        .answer_within(Duration::from_millis(300));
        for round in 1..=2 {
            let answer = within(asker.lookup(b"xx/acme/4711", Duration::from_millis(100))).await;
            assert_eq!(answer, Err(lookup::LookupError::Unavailable));
            assert_eq!(connections.get(), round, "a link of its own each time");
        }
    })
    .await;
}

/// The location server's handshakes so far: hybrid, P-256.
fn handshakes(server: &LocationServer) -> (u64, u64) {
    let counts = server.handshakes();
    (
        counts.hybrid.load(Ordering::Relaxed),
        counts.p256.load(Ordering::Relaxed),
    )
}

#[tokio::test]
async fn our_askers_get_the_hybrid_and_each_connection_is_counted() {
    run(async {
        let setup = setup(100, Vec::new()).await;
        setup.feed.arrived(b"xx/acme/4711", 3, 1);
        until(|| setup.server.lookup(b"xx/acme/4711").is_some()).await;
        let answer = within(setup.asker.lookup(b"xx/acme/4711", Duration::ZERO)).await;
        assert_eq!(answer, Ok(found(3)));
        // The relay's push and the asker's connection.
        assert_eq!(handshakes(&setup.server), (2, 0));
    })
    .await;
}

/// An asker that offers P-256 alone, as a client on ring's defaults ends
/// up with.
fn p256_asker(roots: RootCertStore) -> quinn::ClientConfig {
    let mut tls =
        rustls::ClientConfig::builder_with_provider(moqt_quic::provider(KeyExchange::P256))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    tls.alpn_protocols = vec![lookup::alpn()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls)).unwrap();
    quinn::ClientConfig::new(Arc::new(crypto))
}

/// A location server with its lookup endpoint alone, taking
/// `key_exchange`, and the roots that trust it. Must be called inside a
/// `LocalSet`.
fn lookup_endpoint(key_exchange: KeyExchange) -> (LocationServer, SocketAddr, RootCertStore) {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let certificate = CertificateDer::from(generated.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
    let credentials = Credentials::new(certificate.clone(), key).unwrap();
    let server = LocationServer::new();
    let config = lookup::server_config_from(&credentials, None, key_exchange).unwrap();
    let lookups = Endpoint::server(config, loopback()).unwrap();
    let at = lookups.local_addr().unwrap();
    {
        let server = server.clone();
        spawn_local(async move { server.serve_lookups(lookups, 100).await });
    }
    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    (server, at, roots)
}

/// A connection with `config` to `at`, if it comes up, with its endpoint:
/// held until the server has counted it, so the asker's last handshake
/// message is not cut off by a close.
async fn connects(
    config: quinn::ClientConfig,
    at: SocketAddr,
) -> Option<(Endpoint, quinn::Connection)> {
    let asker = Endpoint::client(loopback()).unwrap();
    let connecting = asker.connect_with(config, at, "localhost").unwrap();
    let connection = within(connecting).await.ok()?;
    Some((asker, connection))
}

#[tokio::test]
async fn a_lookup_endpoint_takes_an_older_asker_on_p256_and_counts_it() {
    run(async {
        let (server, at, roots) = lookup_endpoint(KeyExchange::HybridOrP256);
        let older = connects(p256_asker(roots.clone()), at).await;
        assert!(older.is_some());
        until(|| handshakes(&server) == (0, 1)).await;
        let ours = connects(lookup::client_config(roots).unwrap(), at).await;
        assert!(ours.is_some());
        until(|| handshakes(&server) == (1, 1)).await;
    })
    .await;
}

#[tokio::test]
async fn a_lookup_endpoint_that_takes_only_the_hybrid_refuses_p256() {
    run(async {
        let (server, at, roots) = lookup_endpoint(KeyExchange::Hybrid);
        assert!(connects(p256_asker(roots.clone()), at).await.is_none());
        let ours = connects(lookup::client_config(roots).unwrap(), at).await;
        assert!(ours.is_some());
        until(|| handshakes(&server) == (1, 0)).await;
    })
    .await;
}
