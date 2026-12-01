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
use std::future::Future;
use std::net::SocketAddr;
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

/// A location server, the feeds of relay `c1`'s cores pushed to it, and an
/// asker.
struct Setup {
    server: LocationServer,
    feeds: Vec<Feed>,
    pushes: Vec<Session>,
    asker: LookupClient,
}

/// Must be called inside a `LocalSet`.
async fn setup(cores: u8) -> Setup {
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
        {
            let (feed, session) = (feed.clone(), session.clone());
            spawn_local(async move {
                let _ = feed.push_as(&session, "c1", Some(core)).await;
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
    }
}

#[test]
fn the_lookup_protocol_is_the_second_version() {
    assert!(lookup::alpn().ends_with(b"-lookup-2"));
}

#[tokio::test]
async fn a_device_is_found_on_the_core_that_reported_it() {
    run(async {
        let setup = setup(2).await;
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
        let setup = setup(2).await;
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
        let setup = setup(2).await;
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
        let setup = setup(2).await;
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
