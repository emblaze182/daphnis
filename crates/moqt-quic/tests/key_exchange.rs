//! Which key exchange a handshake chooses: the post-quantum hybrid
//! between our own ends and with a device that offers it, P-256 for a
//! device that offers only that, again when it resumes and when it is
//! asked again for its key share, and no connection for such a device at
//! a relay that takes only the hybrid; and the handshakes counted by the
//! key exchange they chose.

use moqt_quic::{
    client_config, device_client_config, key_exchange, provider, relay_server_config, transport,
    KeyExchange, KeyExchangeCounts,
};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::rustls::crypto::ring::kx_group;
use quinn::rustls::crypto::SupportedKxGroup;
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::{self, RootCertStore};
use quinn::{ClientConfig, Endpoint};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// A relay that accepts one key exchange, and a client endpoint.
struct Relay {
    server: Endpoint,
    address: SocketAddr,
    client: Endpoint,
    roots: RootCertStore,
}

/// One connect's outcome: the key exchange each end saw, the client's
/// first, the bytes the client took in and the CRYPTO frames it sent.
struct Ends {
    client: Option<KeyExchange>,
    server: Option<KeyExchange>,
    received: u64,
    crypto_sent: u64,
}

fn limits() -> quinn::TransportConfig {
    transport(8, 8, Duration::from_secs(10), None).unwrap()
}

fn relay(accepted: KeyExchange) -> Relay {
    // A hundred names make the certificate some kilobytes, more than the
    // padding of the first datagrams hides: a handshake that sends it
    // takes in many more bytes than one resumed.
    let names = std::iter::once("localhost".to_string())
        .chain((0..100).map(|n| format!("name-{n:03}.example")))
        .collect::<Vec<_>>();
    let generated = rcgen::generate_simple_self_signed(names).unwrap();
    let certificate = CertificateDer::from(generated.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
    let config =
        relay_server_config(vec![certificate.clone()], key, limits(), None, accepted).unwrap();
    let loopback: SocketAddr = ([127, 0, 0, 1], 0).into();
    let server = Endpoint::server(config, loopback).unwrap();
    let address = server.local_addr().unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    let client = Endpoint::client(loopback).unwrap();
    Relay {
        server,
        address,
        client,
        roots,
    }
}

/// Connects once with `config`; `None` when the handshake failed. Waits
/// a little before it counts the bytes, so the ticket the relay sends
/// after the handshake is in every count.
async fn connect(relay: &Relay, config: ClientConfig) -> Option<Ends> {
    let connecting = relay
        .client
        .connect_with(config, relay.address, "localhost")
        .unwrap();
    let accepting = async { relay.server.accept().await.unwrap().await };
    let within = Duration::from_secs(10);
    let both = tokio::time::timeout(within, async { tokio::join!(connecting, accepting) });
    let (client, server) = match both.await.unwrap() {
        (Ok(client), Ok(server)) => (client, server),
        _ => return None,
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    let ends = Ends {
        client: key_exchange(&client),
        server: key_exchange(&server),
        received: client.stats().udp_rx.bytes,
        crypto_sent: client.stats().frame_tx.crypto,
    };
    client.close(0u32.into(), b"done");
    Some(ends)
}

/// The key exchange both ends saw, or `None` when the handshake failed.
async fn chosen(relay: &Relay, config: ClientConfig) -> Option<(KeyExchange, KeyExchange)> {
    let ends = connect(relay, config).await?;
    Some((ends.client?, ends.server?))
}

fn ours(relay: &Relay) -> ClientConfig {
    client_config(relay.roots.clone(), limits()).unwrap()
}

fn device(relay: &Relay, offered: KeyExchange) -> ClientConfig {
    device_client_config(relay.roots.clone(), limits(), None, offered).unwrap()
}

#[tokio::test]
async fn our_own_ends_choose_the_hybrid() {
    let relay = relay(KeyExchange::HybridOrP256);
    let hybrid = KeyExchange::Hybrid;
    assert_eq!(chosen(&relay, ours(&relay)).await, Some((hybrid, hybrid)));
}

#[tokio::test]
async fn a_device_that_offers_the_hybrid_gets_it() {
    let relay = relay(KeyExchange::HybridOrP256);
    let hybrid = KeyExchange::Hybrid;
    let offered = device(&relay, KeyExchange::HybridOrP256);
    assert_eq!(chosen(&relay, offered).await, Some((hybrid, hybrid)));
}

#[tokio::test]
async fn a_device_that_offers_only_p256_gets_p256() {
    let relay = relay(KeyExchange::HybridOrP256);
    let p256 = KeyExchange::P256;
    let offered = device(&relay, KeyExchange::P256);
    assert_eq!(chosen(&relay, offered).await, Some((p256, p256)));
}

#[tokio::test]
async fn a_relay_that_takes_only_the_hybrid_refuses_p256() {
    let relay = relay(KeyExchange::Hybrid);
    let hybrid = KeyExchange::Hybrid;
    assert_eq!(
        chosen(&relay, device(&relay, KeyExchange::P256)).await,
        None
    );
    assert_eq!(chosen(&relay, ours(&relay)).await, Some((hybrid, hybrid)));
}

/// Most of a relay's handshakes are a device coming back with its ticket:
/// a resumed handshake still makes a new key, so it is counted by the key
/// exchange it took. Resumed, the relay sends no certificate.
#[tokio::test]
async fn a_device_that_resumes_on_p256_still_gets_p256() {
    let relay = relay(KeyExchange::HybridOrP256);
    let p256 = Some(KeyExchange::P256);
    // One configuration, so one ticket store, as one device has.
    let config = device(&relay, KeyExchange::P256);
    let first = connect(&relay, config.clone()).await.unwrap();
    let again = connect(&relay, config).await.unwrap();
    assert_eq!((first.client, first.server), (p256, p256));
    assert_eq!((again.client, again.server), (p256, p256));
    assert!(
        again.received + 1_000 < first.received,
        "not resumed: {} bytes in, {} the first time",
        again.received,
        first.received
    );
}

/// A client that lists these groups, in this order.
fn offering(relay: &Relay, groups: Vec<&'static dyn SupportedKxGroup>) -> ClientConfig {
    let mut provider = provider(KeyExchange::P256);
    Arc::make_mut(&mut provider).kx_groups = groups;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(relay.roots.clone())
        .with_no_client_auth();
    tls.alpn_protocols = vec![moqt_quic::moqt::ALPN.to_vec()];
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
    config.transport_config(Arc::new(limits()));
    config
}

/// A client sends a key share for its first group only. One whose first
/// the relay does not take is asked again, sends a second ClientHello,
/// and gets P-256; the server reads the key exchange of the connection
/// that is up without fault.
#[tokio::test]
async fn a_device_asked_again_for_its_key_share_gets_p256() {
    let relay = relay(KeyExchange::HybridOrP256);
    let (x25519, p256) = (kx_group::X25519, kx_group::SECP256R1);
    let direct = connect(&relay, offering(&relay, vec![p256, x25519]))
        .await
        .unwrap();
    let asked_again = connect(&relay, offering(&relay, vec![x25519, p256]))
        .await
        .unwrap();
    let both = Some(KeyExchange::P256);
    assert_eq!((direct.client, direct.server), (both, both));
    assert_eq!((asked_again.client, asked_again.server), (both, both));
    assert_eq!(asked_again.crypto_sent, direct.crypto_sent + 1);
}

/// The relay takes the hybrid from any client that knows it, also one that
/// lists P-256 first.
#[tokio::test]
async fn a_client_that_lists_p256_before_the_hybrid_gets_the_hybrid() {
    let relay = relay(KeyExchange::HybridOrP256);
    let hybrid = rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768;
    let ends = connect(&relay, offering(&relay, vec![kx_group::SECP256R1, hybrid]))
        .await
        .unwrap();
    let chosen = Some(KeyExchange::Hybrid);
    assert_eq!((ends.client, ends.server), (chosen, chosen));
}

#[test]
fn a_key_exchange_is_shown_as_its_setting_is_written() {
    for (name, setting) in [
        ("hybrid", KeyExchange::Hybrid),
        ("hybrid-or-p256", KeyExchange::HybridOrP256),
        ("p256", KeyExchange::P256),
    ] {
        assert_eq!(name.parse::<KeyExchange>(), Ok(setting));
        assert_eq!(setting.to_string(), name);
    }
    assert!("x25519".parse::<KeyExchange>().is_err());
}

/// Connects once with each of `configs`, counting each handshake at the
/// relay's end in `counts`.
async fn connect_counted(relay: &Relay, counts: &KeyExchangeCounts, configs: &[ClientConfig]) {
    for config in configs {
        let connecting = relay
            .client
            .connect_with(config.clone(), relay.address, "localhost")
            .unwrap();
        let accepting = async { relay.server.accept().await.unwrap().await };
        let (client, server) = tokio::join!(connecting, accepting);
        counts.count(&server.unwrap());
        client.unwrap().close(0u32.into(), b"done");
    }
}

#[tokio::test]
async fn the_handshakes_are_counted_by_the_key_exchange_they_chose() {
    let relay = relay(KeyExchange::HybridOrP256);
    let counts = KeyExchangeCounts::default();
    assert_eq!(counts.changed(), None, "nothing to say before a handshake");
    let p256 = || device(&relay, KeyExchange::P256);
    connect_counted(&relay, &counts, &[ours(&relay), p256(), p256()]).await;
    assert_eq!(
        counts.changed().as_deref(),
        Some("handshakes_hybrid=1 handshakes_p256=2")
    );
    assert_eq!(counts.changed(), None, "said once until they change");
    connect_counted(&relay, &counts, &[p256()]).await;
    assert_eq!(
        counts.changed().as_deref(),
        Some("handshakes_hybrid=1 handshakes_p256=3"),
        "and again when they have"
    );
}
