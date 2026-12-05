//! QUIC configuration for MoQT: TLS 1.3 with the draft's ALPN, and the
//! transport limits a session needs.

use crate::Credentials;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use quinn::rustls::server::WebPkiClientVerifier;
use quinn::rustls::{self, RootCertStore};
use quinn::{ClientConfig, IdleTimeout, ServerConfig, TransportConfig, VarInt};
use std::sync::Arc;
use std::time::Duration;

pub type ConfigError = Box<dyn std::error::Error + Send + Sync>;

pub(crate) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Transport settings for a session.
///
/// `requests` is how many requests the peer may hold open at once. Every
/// subscription and every announced namespace keeps one bidirectional
/// stream open for as long as it lasts (3.3), so this limit is the number
/// of subscriptions a peer can hold on this connection, where QUIC's usual
/// default is 100. `streams` is how many subgroup streams the peer may have
/// open at once. Datagrams stay enabled, as MoQT requires (3.1).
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
/// if given, as [`device_server_config`] does. A swap of the credentials
/// also forgets the tickets given before it.
pub fn server_config_from(
    credentials: &Credentials,
    transport: TransportConfig,
    device_issuer: Option<CertificateDer<'static>>,
) -> Result<ServerConfig, ConfigError> {
    let builder = server_builder(device_issuer)?;
    let mut tls = builder.with_cert_resolver(credentials.resolver());
    tls.ticketer = credentials.ticketer();
    finish_server(tls, transport, &[moqt::ALPN])
}

/// A relay's server configuration, as [`server_config_from`], that also
/// takes the NAT probe's ALPN ([`crate::probe`]) on the same port.
pub fn relay_server_config_from(
    credentials: &Credentials,
    transport: TransportConfig,
    device_issuer: Option<CertificateDer<'static>>,
) -> Result<ServerConfig, ConfigError> {
    let builder = server_builder(device_issuer)?;
    let mut tls = builder.with_cert_resolver(credentials.resolver());
    tls.ticketer = credentials.ticketer();
    finish_server(tls, transport, &[moqt::ALPN, crate::probe::ALPN])
}

/// A relay's server configuration with one certificate, as
/// [`server_config`] or [`device_server_config`], that also takes the NAT
/// probe's ALPN.
pub fn relay_server_config(
    certificates: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    transport: TransportConfig,
    device_issuer: Option<CertificateDer<'static>>,
) -> Result<ServerConfig, ConfigError> {
    let mut tls = server_builder(device_issuer)?.with_single_cert(certificates, key)?;
    tls.ticketer = rustls::crypto::ring::Ticketer::new()?;
    finish_server(tls, transport, &[moqt::ALPN, crate::probe::ALPN])
}

type ServerBuilder = rustls::ConfigBuilder<rustls::ServerConfig, rustls::server::WantsServerCert>;

fn server_builder(
    device_issuer: Option<CertificateDer<'static>>,
) -> Result<ServerBuilder, ConfigError> {
    let builder = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let builder = match device_issuer {
        None => builder.with_no_client_auth(),
        Some(issuer) => {
            let mut roots = RootCertStore::empty();
            roots.add(issuer)?;
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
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
    let mut tls = server_builder(device_issuer)?.with_single_cert(certificates, key)?;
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
    client_config_with(roots, transport, None)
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
    client_config_with(roots, transport, Some((certificate, key)))
}

/// A device's client configuration: it shows its certificate and
/// keeps the tickets it is given, to resume its next connect. Each device
/// has its own.
pub fn device_client_config(
    roots: RootCertStore,
    transport: TransportConfig,
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Result<ClientConfig, ConfigError> {
    client_config_with(roots, transport, Some((certificate, key)))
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
/// and the device's certificate where the relay checks them.
pub fn probe_client_config(
    roots: RootCertStore,
    transport: TransportConfig,
    identity: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
) -> Result<ClientConfig, ConfigError> {
    client_config_alpn(roots, transport, identity, crate::probe::ALPN)
}

fn client_config_with(
    roots: RootCertStore,
    transport: TransportConfig,
    identity: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
) -> Result<ClientConfig, ConfigError> {
    client_config_alpn(roots, transport, identity, moqt::ALPN)
}

fn client_config_alpn(
    roots: RootCertStore,
    transport: TransportConfig,
    identity: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
    alpn: &[u8],
) -> Result<ClientConfig, ConfigError> {
    let builder = rustls::ClientConfig::builder_with_provider(provider())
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
