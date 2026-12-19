//! A location server renews its certificate as a relay does: no connection outlives the certificate it was opened with.
//! The relays pushing to it are asked to reconnect (GOAWAY to the same
//! server) and move make before break, so no device drops out of its
//! table; a lookup connection is closed only while no lookup waits on it.

use moqt_location::lookup::{self, Answer, LookupClient};
use moqt_location::{push_to, CoreRelay, Feed, LocationServer};
use moqt_quic::{client_config, server_config_from, transport, Credentials};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::Endpoint;
use std::cell::Cell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;
use tokio::task::{spawn_local, LocalSet};

fn loopback() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

/// A self-signed certificate for `localhost`, ending in `seconds`.
fn ending_in(seconds: i64) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::hours(1);
    params.not_after = now + time::Duration::seconds(seconds);
    let certificate = params.self_signed(&key).unwrap();
    (
        certificate.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

#[tokio::test]
async fn a_renewed_location_server_moves_its_relays_and_askers_without_losing_a_device() {
    LocalSet::new()
        .run_until(async {
            // Its certificate ends in a minute; with a margin of 57 s it
            // asks every connection within about 3 s of its renewal.
            let (old, old_key) = ending_in(60);
            let credentials = Credentials::new(old.clone(), old_key).unwrap();
            let server = LocationServer::new();
            server.set_credentials(
                credentials.clone(),
                Duration::from_secs(57),
                Duration::from_secs(86400),
            );
            let limits = || transport(4, 4, Duration::from_secs(10), None).unwrap();
            let pushed = Endpoint::server(
                server_config_from(
                    &credentials,
                    limits(),
                    None,
                    moqt_quic::KeyExchange::HybridOrP256,
                )
                .unwrap(),
                loopback(),
            )
            .unwrap();
            let pushed_at = pushed.local_addr().unwrap();
            let lookups = Endpoint::server(
                lookup::server_config_from(
                    &credentials,
                    None,
                    moqt_quic::KeyExchange::HybridOrP256,
                )
                .unwrap(),
                loopback(),
            )
            .unwrap();
            let lookups_at = lookups.local_addr().unwrap();
            {
                let server = server.clone();
                spawn_local(async move { server.serve(pushed).await });
            }
            {
                let server = server.clone();
                spawn_local(async move { server.serve_lookups(lookups, 100).await });
            }

            // The new certificate is trusted beside the old, as one issuer's
            // would be.
            let (new, new_key) = ending_in(3600);
            let mut roots = RootCertStore::empty();
            roots.add(old).unwrap();
            roots.add(new.clone()).unwrap();
            let feed = Feed::new();
            spawn_local(push_to(
                feed.clone(),
                CoreRelay {
                    name: "r1".to_string(),
                    core: None,
                    addresses: Default::default(),
                },
                Endpoint::client(loopback()).unwrap(),
                client_config(roots.clone(), limits()).unwrap(),
                pushed_at,
                "localhost".to_string(),
                |_| {},
            ));
            feed.arrived(b"xx/acme/d1", 3, 1);
            let asker = Rc::new(LookupClient::new(
                Endpoint::client(loopback()).unwrap(),
                lookup::client_config(roots).unwrap(),
                vec![lookups_at],
                "localhost",
            ));
            tokio::time::timeout(Duration::from_secs(5), async {
                while server.lookup(b"xx/acme/d1").is_none() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("located");
            assert!(asker.lookup(b"xx/acme/d1", Duration::ZERO).await.is_ok());

            // A lookup that waits for a device across the renewal.
            let waiting = {
                let asker = asker.clone();
                spawn_local(
                    async move { asker.lookup(b"xx/acme/d2", Duration::from_secs(10)).await },
                )
            };
            tokio::time::sleep(Duration::from_millis(50)).await;
            credentials.replace(new, new_key).unwrap();

            // For 4 s the device never drops out; d2 comes after 3 s.
            let missing = Rc::new(Cell::new(0u32));
            for step in 0..800 {
                if server.lookup(b"xx/acme/d1").is_none() {
                    missing.set(missing.get() + 1);
                }
                if step == 600 {
                    feed.arrived(b"xx/acme/d2", 4, 2);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(
                missing.get(),
                0,
                "the relay's devices dropped out meanwhile"
            );
            assert_eq!(server.stats().dropped, 0);
            let answer = waiting.await.unwrap();
            assert!(
                matches!(answer, Ok(Answer::Found { .. })),
                "the waiting lookup was cut: {answer:?}"
            );
            // Both connections were asked to go: the push and the lookups.
            assert!(
                server.reconnects() >= 2,
                "{} asked to reconnect",
                server.reconnects()
            );
            // The relay moved its push when asked, not closed 10 s later.
            assert_eq!(server.moved(), 1, "the push did not move");
            // And the asker goes on, over a new connection.
            assert!(asker.lookup(b"xx/acme/d1", Duration::ZERO).await.is_ok());
        })
        .await;
}
