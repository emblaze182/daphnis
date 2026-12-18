//! A handshake message belongs to one encryption level: one begun at one
//! level and ended at the next is refused, although its bytes are right.
//! rustls checks it, but only when told each piece's level, which our copy
//! of quinn-proto does (vendor/README.md).

use moqt_quic::{provider, relay_server_config, transport, KeyExchange};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::crypto::{
    ClientConfig, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, Session,
};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::{self, RootCertStore};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectError, ConnectionId, Side, SpaceId, TransportError, TransportErrorCode};
use std::any::Any;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// All a session has to send now, a flight for each level.
fn written(session: &mut dyn Session) -> Vec<Vec<u8>> {
    let mut flights = Vec::new();
    loop {
        let mut flight = Vec::new();
        let keys = session.write_handshake(&mut flight);
        flights.push(flight);
        if keys.is_none() {
            return flights;
        }
    }
}

/// A relay, and a client that knows its certificate.
fn relay_and_client() -> (quinn::ServerConfig, Arc<QuicClientConfig>) {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let certificate = CertificateDer::from(generated.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
    let limits = transport(8, 8, Duration::from_secs(10), None).unwrap();
    let both = KeyExchange::HybridOrP256;
    let relay = relay_server_config(vec![certificate.clone()], key, limits, None, both).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider(both))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![moqt_quic::moqt::ALPN.to_vec()];
    (relay, Arc::new(QuicClientConfig::try_from(tls).unwrap()))
}

/// A relay's session that waits for the client's last message, and that
/// message.
fn before_the_last_message() -> (Box<dyn Session>, Vec<u8>) {
    let (relay, client) = relay_and_client();
    let parameters = TransportParameters::read(Side::Client, &mut &[][..]).unwrap();
    let mut server = relay.crypto.start_session(1, &parameters);
    let mut client = client.start_session(1, "localhost", &parameters).unwrap();
    let levels = [SpaceId::Initial, SpaceId::Handshake];
    for (level, flight) in levels.into_iter().zip(written(&mut *client)) {
        server.read_handshake(level, &flight).unwrap();
    }
    for (level, flight) in levels.into_iter().zip(written(&mut *server)) {
        client.read_handshake(level, &flight).unwrap();
    }
    assert!(!client.is_handshaking());
    (server, written(&mut *client).concat())
}

#[test]
fn a_message_split_over_two_levels_is_refused() {
    let (mut server, last) = before_the_last_message();
    let (begun, ended) = last.split_at(10);
    server.read_handshake(SpaceId::Initial, begun).unwrap();
    let refused = server.read_handshake(SpaceId::Handshake, ended);
    // unexpected_message, RFC 8446 6.2
    assert_eq!(refused.unwrap_err().code, TransportErrorCode::crypto(10));
    assert!(server.is_handshaking());
}

#[test]
fn a_message_split_within_its_level_is_taken() {
    let (mut server, last) = before_the_last_message();
    for part in last.chunks(10) {
        server.read_handshake(SpaceId::Handshake, part).unwrap();
    }
    assert!(!server.is_handshaking());
}

/// What a client was given to read, by level: Initial, Handshake, Data.
type Heard = Arc<Mutex<[Vec<u8>; 3]>>;

/// The client's configuration, and its session, that note what they read.
struct Noting<T> {
    inner: T,
    heard: Heard,
}

impl ClientConfig for Noting<Arc<QuicClientConfig>> {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn Session>, ConnectError> {
        let inner = self
            .inner
            .clone()
            .start_session(version, server_name, params)?;
        let heard = self.heard.clone();
        Ok(Box::new(Noting { inner, heard }))
    }
}

impl Session for Noting<Box<dyn Session>> {
    fn read_handshake(&mut self, space: SpaceId, buf: &[u8]) -> Result<bool, TransportError> {
        self.heard.lock().unwrap()[space as usize].extend_from_slice(buf);
        self.inner.read_handshake(space, buf)
    }
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        self.inner.initial_keys(dst_cid, side)
    }
    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.inner.handshake_data()
    }
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.inner.peer_identity()
    }
    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        self.inner.early_crypto()
    }
    fn early_data_accepted(&self) -> Option<bool> {
        self.inner.early_data_accepted()
    }
    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }
    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        self.inner.transport_parameters()
    }
    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        self.inner.write_handshake(buf)
    }
    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        self.inner.next_1rtt_keys()
    }
    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.inner.is_valid_retry(orig_dst_cid, header, payload)
    }
    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.inner.export_keying_material(output, label, context)
    }
}

/// A connection hands over each message with the level of the packet it
/// came in: without that, the check above would see one level only.
#[tokio::test]
async fn a_connection_names_the_level_each_message_came_in() {
    let (relay, client) = relay_and_client();
    let loopback = "127.0.0.1:0".parse().unwrap();
    let server = quinn::Endpoint::server(relay, loopback).unwrap();
    let endpoint = quinn::Endpoint::client(loopback).unwrap();
    let heard = Heard::default();
    let noting = Noting {
        inner: client,
        heard: heard.clone(),
    };
    let config = quinn::ClientConfig::new(Arc::new(noting));
    let connecting = endpoint
        .connect_with(config, server.local_addr().unwrap(), "localhost")
        .unwrap();
    let accepted = async { server.accept().await.unwrap().await.unwrap() };
    let (_ours, _relays) = tokio::join!(async { connecting.await.unwrap() }, accepted);
    // The ticket, the one message at the last level, comes after the rest.
    let ticket = async {
        while heard.lock().unwrap()[SpaceId::Data as usize].is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), ticket)
        .await
        .expect("no message came at the last level");
    // ServerHello, EncryptedExtensions, NewSessionTicket: RFC 8446 4.
    let first = heard.lock().unwrap().each_ref().map(|level| level[0]);
    assert_eq!(first, [2, 8, 4]);
}
