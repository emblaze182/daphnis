//! The asking side of the issuer's enrollment door: one
//! QUIC connection, `<network>-enroll-1`, one bidirectional stream with the
//! request in and back 0 and the answer, or 1 and the reason. A device or
//! relay shows its birth certificate and sends its certificate request;
//! the provisioner shows its certificate and asks `code ROLE NAME`; a new
//! server shows none and sends `enroll CODE`, a line feed and its request.

use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use quinn::rustls::{self, RootCertStore};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// How long one request may take.
const WAIT: Duration = Duration::from_secs(10);

/// The door's protocol name: `<network>-enroll-1`.
pub fn alpn() -> Vec<u8> {
    device_auth::alpn("enroll-1")
}

/// Sends `request` to the door at `to`, whose certificate must name
/// `server_name` and come from `roots`, showing `identity` if given, and
/// offering the hybrid key exchange first, as our own ends do.
/// Gives the answer, or the reason it was refused.
pub async fn ask(
    to: SocketAddr,
    server_name: &str,
    roots: RootCertStore,
    identity: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
    request: &[u8],
) -> Result<Vec<u8>, String> {
    let provider = moqt_quic::provider(moqt_quic::KeyExchange::HybridOrP256);
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| error.to_string())?
        .with_root_certificates(roots);
    let mut tls = match identity {
        Some((certificate, key)) => builder
            .with_client_auth_cert(vec![certificate], key)
            .map_err(|error| error.to_string())?,
        None => builder.with_no_client_auth(),
    };
    tls.alpn_protocols = vec![alpn()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls))
        .map_err(|error| error.to_string())?;
    let config = quinn::ClientConfig::new(Arc::new(crypto));
    let any: SocketAddr = match to {
        SocketAddr::V4(_) => ([0, 0, 0, 0], 0).into(),
        SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let endpoint = quinn::Endpoint::client(any).map_err(|error| error.to_string())?;
    let asking = async {
        let connection = endpoint
            .connect_with(config, to, server_name)
            .map_err(|error| error.to_string())?
            .await
            .map_err(|error| format!("handshake: {error}"))?;
        let (mut send, mut recv) = connection
            .open_bi()
            .await
            .map_err(|error| format!("handshake: {error}"))?;
        send.write_all(request)
            .await
            .map_err(|error| format!("sending: {error}"))?;
        send.finish().map_err(|error| error.to_string())?;
        let answer = recv
            .read_to_end(16 * 1024)
            .await
            .map_err(|error| format!("handshake: {error}"))?;
        connection.close(0u32.into(), b"");
        match answer.split_first() {
            Some((0, answer)) => Ok(answer.to_vec()),
            Some((_, why)) => Err(String::from_utf8_lossy(why).to_string()),
            None => Err("empty answer".to_string()),
        }
    };
    let answer = tokio::time::timeout(WAIT, asking)
        .await
        .map_err(|_| "no answer in time".to_string())?;
    // Our close is sent once the answer came; a door that refused us, or
    // a failed handshake, leaves nothing to wait for.
    if answer.is_ok() {
        endpoint.wait_idle().await;
    }
    answer
}

/// A new server's enrollment with a code: `request` is its
/// certificate request for a key it made itself. Gives its certificate.
pub async fn with_code(
    to: SocketAddr,
    server_name: &str,
    roots: RootCertStore,
    code: &str,
    request: &[u8],
) -> Result<Vec<u8>, String> {
    let mut sent = format!("enroll {}\n", code.trim()).into_bytes();
    sent.extend_from_slice(request);
    ask(to, server_name, roots, None, &sent).await
}

/// The provisioner asks for a new server's enrollment code,
/// showing its own certificate.
pub async fn code_for(
    to: SocketAddr,
    server_name: &str,
    roots: RootCertStore,
    provisioner: (CertificateDer<'static>, PrivateKeyDer<'static>),
    role: device_auth::ServerRole,
    name: &str,
) -> Result<String, String> {
    let request = format!("code {} {name}", role.label());
    let code = ask(
        to,
        server_name,
        roots,
        Some(provisioner),
        request.as_bytes(),
    )
    .await?;
    String::from_utf8(code).map_err(|_| "a code that is no text".to_string())
}

/// The provisioner's renewal at the door: `shown` is its
/// current certificate and key, `request` its certificate request for a
/// new key it made. Gives the new certificate.
pub async fn renew_at_door(
    to: SocketAddr,
    server_name: &str,
    roots: RootCertStore,
    shown: (CertificateDer<'static>, PrivateKeyDer<'static>),
    request: &[u8],
) -> Result<Vec<u8>, String> {
    let mut asked = b"renew\n".to_vec();
    asked.extend_from_slice(request);
    ask(to, server_name, roots, Some(shown), &asked).await
}
