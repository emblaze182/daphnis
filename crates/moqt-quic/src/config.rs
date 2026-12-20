//! QUIC configuration for MoQT: TLS 1.3 with the draft's ALPN, and the
//! transport limits a session needs.

use crate::Credentials;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::rustls::crypto::{CryptoProvider, SupportedKxGroup};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use quinn::rustls::server::WebPkiClientVerifier;
use quinn::rustls::{self, RootCertStore};
use quinn::{ClientConfig, IdleTimeout, ServerConfig, TransportConfig, VarInt};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub type ConfigError = Box<dyn std::error::Error + Send + Sync>;

/// The key exchanges an end offers, or a server accepts, in order of
/// preference. The hybrid joins ML-KEM-768 to P-256, so a key stays safe
/// even if a flaw is found in ML-KEM; P-256 alone is what devices use
/// until they move to the hybrid, and is turned off once they have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyExchange {
    /// The post-quantum hybrid only.
    Hybrid,
    /// The hybrid first, and P-256 alone.
    HybridOrP256,
    /// P-256 alone: the device's today.
    P256,
}

impl KeyExchange {
    fn groups(self) -> Vec<&'static dyn SupportedKxGroup> {
        let hybrid = rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768;
        let p256 = rustls::crypto::ring::kx_group::SECP256R1;
        match self {
            KeyExchange::Hybrid => vec![hybrid],
            KeyExchange::HybridOrP256 => vec![hybrid, p256],
            KeyExchange::P256 => vec![p256],
        }
    }
}

/// Each key exchange's name, as a setting is written and shown.
const KEY_EXCHANGE_NAMES: [(KeyExchange, &str); 3] = [
    (KeyExchange::Hybrid, "hybrid"),
    (KeyExchange::HybridOrP256, "hybrid-or-p256"),
    (KeyExchange::P256, "p256"),
];

impl std::str::FromStr for KeyExchange {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, String> {
        KEY_EXCHANGE_NAMES
            .iter()
            .find(|(_, known)| *known == name)
            .map(|(key_exchange, _)| *key_exchange)
            .ok_or_else(|| format!("no key exchange {name}: hybrid, hybrid-or-p256 or p256"))
    }
}

impl std::fmt::Display for KeyExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (_, name) = KEY_EXCHANGE_NAMES
            .iter()
            .find(|(key_exchange, _)| key_exchange == self)
            .expect("every key exchange is named");
        f.write_str(name)
    }
}

/// The key exchange a connection's handshake chose, the hybrid or P-256;
/// `None` for any other, which none of our ends offers or accepts. Only
/// for a connection that is up: quinn-proto panics if asked while a
/// server waits for the key share it asked again for.
pub fn key_exchange(connection: &quinn::Connection) -> Option<KeyExchange> {
    let data = connection
        .handshake_data()?
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .ok()?;
    match data.negotiated_key_exchange_group {
        rustls::NamedGroup::secp256r1MLKEM768 => Some(KeyExchange::Hybrid),
        rustls::NamedGroup::secp256r1 => Some(KeyExchange::P256),
        _ => None,
    }
}

/// Handshakes since a server started, by the key exchange they chose: for
/// the servers besides the relay, which show them as its statistics do.
#[derive(Debug, Default)]
pub struct KeyExchangeCounts {
    pub hybrid: AtomicU64,
    pub p256: AtomicU64,
    /// Both together when last said.
    said: AtomicU64,
}

impl KeyExchangeCounts {
    /// Counts the handshake of `connection`, which must be up.
    pub fn count(&self, connection: &quinn::Connection) {
        let counter = match key_exchange(connection) {
            Some(KeyExchange::Hybrid) => &self.hybrid,
            Some(KeyExchange::P256) => &self.p256,
            _ => return,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// `handshakes_hybrid=N handshakes_p256=N`, as the relay's statistics
    /// name them, if either has changed since it was last given.
    pub fn changed(&self) -> Option<String> {
        let hybrid = self.hybrid.load(Ordering::Relaxed);
        let p256 = self.p256.load(Ordering::Relaxed);
        let both = hybrid + p256;
        (self.said.swap(both, Ordering::Relaxed) != both)
            .then(|| format!("handshakes_hybrid={hybrid} handshakes_p256={p256}"))
    }

    /// Says the counts on standard output once a minute when they have
    /// changed, for as long as it runs.
    pub async fn say_each_minute(&self) {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            if let Some(line) = self.changed() {
                crate::say!("{line}");
            }
        }
    }
}

/// ring's TLS with the key exchanges of `key_exchange` (the hybrid's from
/// aws-lc-rs): what every end of ours builds its TLS on, and what a tool
/// that builds its own TLS should build on.
///
/// rustls calls ring's provider deprecated as it has no post-quantum key
/// exchange of its own; the groups put in here bring it.
#[allow(deprecated)]
pub fn provider(key_exchange: KeyExchange) -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = key_exchange.groups();
    Arc::new(provider)
}

/// Transport settings for a session.
///
/// `requests` is how many requests the peer may hold open at once. Every
/// subscription and every announced namespace keeps one bidirectional
/// stream open for as long as it lasts (6.4.2), so this limit is the number
/// of subscriptions a peer can hold on this connection, where QUIC's usual
/// default is 100. `streams` is how many subgroup streams the peer may have
/// open at once. Datagrams stay enabled, as MoQT requires (6.2.2).
pub fn transport(
    requests: u32,
    streams: u32,
    idle_timeout: Duration,
    keep_alive: Option<Duration>,
) -> Result<TransportConfig, ConfigError> {
    let mut config = TransportConfig::default();
    config
        .max_concurrent_bidi_streams(VarInt::from_u32(requests))
        .max_concurrent_uni_streams(VarInt::from_u32(streams))
        .max_idle_timeout(Some(IdleTimeout::try_from(idle_timeout)?))
        .keep_alive_interval(keep_alive);
    Ok(config)
}

/// A server configuration that accepts only the MoQT ALPN of this draft.
/// Clients show no certificate.
pub fn server_config(
    certificates: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    transport: TransportConfig,
) -> Result<ServerConfig, ConfigError> {
    server_config_with(certificates, key, transport, None)
}

/// A server configuration that checks client certificates against the
/// issuer: a client may show one, which must come from
/// `device_issuer`, whether a device's or a server's with its role. A
/// client that shows none gets through the handshake; the server refuses
/// it when its session starts.
pub fn device_server_config(
    certificates: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    transport: TransportConfig,
    device_issuer: CertificateDer<'static>,
) -> Result<ServerConfig, ConfigError> {
    server_config_with(certificates, key, transport, Some(device_issuer))
}

/// A server configuration that shows `credentials`, whatever they are at
/// each handshake, and checks client certificates against `device_issuer`
/// if given, as [`device_server_config`] does, taking only the key
/// exchanges in `key_exchange`. A swap of the credentials also forgets the
/// tickets given before it.
pub fn server_config_from(
    credentials: &Credentials,
    transport: TransportConfig,
    device_issuer: Option<CertificateDer<'static>>,
    key_exchange: KeyExchange,
) -> Result<ServerConfig, ConfigError> {
    let builder = server_builder(device_issuer, key_exchange)?;
    let mut tls = builder.with_cert_resolver(credentials.resolver());
    tls.ticketer = credentials.ticketer();
    finish_server(tls, transport, &[moqt::ALPN])
}

/// A relay's server configuration, as [`server_config_from`], that also
/// takes the NAT probe's ALPN ([`crate::probe`]) on the same port, and
/// only the key exchanges in `key_exchange`.
pub fn relay_server_config_from(
    credentials: &Credentials,
    transport: TransportConfig,
    device_issuer: Option<CertificateDer<'static>>,
    key_exchange: KeyExchange,
) -> Result<ServerConfig, ConfigError> {
    let builder = server_builder(device_issuer, key_exchange)?;
    let mut tls = builder.with_cert_resolver(credentials.resolver());
    tls.ticketer = credentials.ticketer();
    finish_server(tls, transport, &[moqt::ALPN, crate::probe::ALPN])
}

/// A relay's server configuration with one certificate, as
/// [`server_config`] or [`device_server_config`], that also takes the NAT
/// probe's ALPN, and only the key exchanges in `key_exchange`.
pub fn relay_server_config(
    certificates: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    transport: TransportConfig,
    device_issuer: Option<CertificateDer<'static>>,
    key_exchange: KeyExchange,
) -> Result<ServerConfig, ConfigError> {
    let mut tls =
        server_builder(device_issuer, key_exchange)?.with_single_cert(certificates, key)?;
    tls.ticketer = rustls::crypto::ring::Ticketer::new()?;
    finish_server(tls, transport, &[moqt::ALPN, crate::probe::ALPN])
}

type ServerBuilder = rustls::ConfigBuilder<rustls::ServerConfig, rustls::server::WantsServerCert>;

fn server_builder(
    device_issuer: Option<CertificateDer<'static>>,
    key_exchange: KeyExchange,
) -> Result<ServerBuilder, ConfigError> {
    let provider = provider(key_exchange);
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let builder = match device_issuer {
        None => builder.with_no_client_auth(),
        Some(issuer) => {
            let mut roots = RootCertStore::empty();
            roots.add(issuer)?;
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .allow_unauthenticated()
                .build()?;
            builder.with_client_cert_verifier(verifier)
        }
    };
    Ok(builder)
}

fn server_config_with(
    certificates: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    transport: TransportConfig,
    device_issuer: Option<CertificateDer<'static>>,
) -> Result<ServerConfig, ConfigError> {
    let mut tls = server_builder(device_issuer, KeyExchange::HybridOrP256)?
        .with_single_cert(certificates, key)?;
    // Stateless: the ticket key stays in this process, rotated every 6
    // hours with the previous one kept, and nothing is stored per client.
    tls.ticketer = rustls::crypto::ring::Ticketer::new()?;
    finish_server(tls, transport, &[moqt::ALPN])
}

fn finish_server(
    mut tls: rustls::ServerConfig,
    transport: TransportConfig,
    alpns: &[&[u8]],
) -> Result<ServerConfig, ConfigError> {
    tls.alpn_protocols = alpns.iter().map(|alpn| alpn.to_vec()).collect();
    // Reconnects to this server are resumed with TLS 1.3 tickets.
    tls.send_tls13_tickets = 1;
    let mut config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// A client configuration that offers only the MoQT ALPN of this draft and
/// trusts the given roots.
pub fn client_config(
    roots: RootCertStore,
    transport: TransportConfig,
) -> Result<ClientConfig, ConfigError> {
    client_config_alpn(
        roots,
        transport,
        None,
        moqt::ALPN,
        KeyExchange::HybridOrP256,
    )
}

/// A server's client configuration: it shows its certificate,
/// which carries its role and name, when it connects out, as a relay does
/// to the relay above, its peers and the location servers.
pub fn server_client_config(
    roots: RootCertStore,
    transport: TransportConfig,
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Result<ClientConfig, ConfigError> {
    let identity = Some((certificate, key));
    client_config_alpn(
        roots,
        transport,
        identity,
        moqt::ALPN,
        KeyExchange::HybridOrP256,
    )
}

/// A device's client configuration: it shows its certificate, where the
/// relay checks them, and keeps the tickets it is given, to resume its
/// next connect. Each device has its own. `key_exchange` is what the
/// device offers: P-256 alone today, the hybrid once it has moved.
pub fn device_client_config(
    roots: RootCertStore,
    transport: TransportConfig,
    identity: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
    key_exchange: KeyExchange,
) -> Result<ClientConfig, ConfigError> {
    client_config_alpn(roots, transport, identity, moqt::ALPN, key_exchange)
}

/// A client configuration that shows `credentials`, whatever they are at
/// each handshake: a server's, connecting out. A swap of the credentials
/// also drops the tickets stored before it, so the next connection shows
/// the new certificate.
pub fn client_config_from(
    roots: RootCertStore,
    transport: TransportConfig,
    credentials: &Credentials,
) -> Result<ClientConfig, ConfigError> {
    let mut tls = credentials.client_tls(roots)?;
    tls.alpn_protocols = vec![moqt::ALPN.to_vec()];
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// A client configuration that shows `credentials` and takes any server
/// whose certificate, from `roots`, names `role` in this network, whatever
/// name it is asked for: for servers found by a DNS name, which only finds
/// addresses.
pub fn client_config_for_any(
    roots: RootCertStore,
    transport: TransportConfig,
    credentials: &Credentials,
    role: device_auth::ServerRole,
) -> Result<ClientConfig, ConfigError> {
    let mut tls = credentials.client_tls_for_any(roots, role)?;
    tls.alpn_protocols = vec![moqt::ALPN.to_vec()];
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// A NAT probe's client configuration ([`crate::probe`]): the probe's ALPN,
/// the device's certificate where the relay checks them, and the key
/// exchange the device offers.
pub fn probe_client_config(
    roots: RootCertStore,
    transport: TransportConfig,
    identity: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
    key_exchange: KeyExchange,
) -> Result<ClientConfig, ConfigError> {
    client_config_alpn(roots, transport, identity, crate::probe::ALPN, key_exchange)
}

fn client_config_alpn(
    roots: RootCertStore,
    transport: TransportConfig,
    identity: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
    alpn: &[u8],
    key_exchange: KeyExchange,
) -> Result<ClientConfig, ConfigError> {
    let builder = rustls::ClientConfig::builder_with_provider(provider(key_exchange))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots);
    let mut tls = match identity {
        None => builder.with_no_client_auth(),
        Some((certificate, key)) => builder.with_client_auth_cert(vec![certificate], key)?,
    };
    tls.alpn_protocols = vec![alpn.to_vec()];
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(Arc::new(transport));
    Ok(config)
}
