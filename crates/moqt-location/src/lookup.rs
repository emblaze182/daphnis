//! Lookups over the network: telesto and
//! core relays ask a location server where a device is.
//!
//! A location server answers lookups on an endpoint of its own, with its
//! own ALPN, beside the MoQT endpoint where relays push their tracks. Each
//! asker holds one QUIC connection and sends its lookups one after another
//! on one stream; every lookup carries a number, and its answer the same
//! number, because a waiting lookup is answered later, when the
//! device appears, while others are answered at once.
//!
//! A lookup is its number, how long to wait in milliseconds (0: answer at
//! once), the device's name, and a place to be away from: a relay's name
//! (empty for none) and its core one plus its number (0: none); numbers as
//! QUIC variable-length integers. Without a place, a device found nowhere
//! is waited for. With one, the lookup is answered once the device is
//! reached somewhere else, as when it moves or its relay moves below
//! another, and at the end of the wait with where it is then: an asker
//! that sends a device's tracks there follows it so. A lookup without a
//! device's name, under the number of one that waits, gives that one up:
//! neither is answered.
//! An answer is the number, a status, and for a device found its connect
//! count, the relay where others reach it (the top of its chain),
//! its own relay when that is a different one (empty otherwise), and the
//! core of the top relay one plus its number, 0 when it names none, and
//! where that relay takes connections: how many internal and how many
//! public addresses, then each as 16 bytes of IPv6 (an IPv4 one mapped)
//! and its port. Waiting lookups per connection are
//! limited: beyond the limit a waiting lookup is answered `BUSY`. So is at
//! once any lookup of a device that a location server does not know while it
//! is being filled, as the device may be connected all the same: the asker
//! turns to another server.
//!
//! Not MoQT: a subscription per lookup would cost a stream each, many
//! times the lookup itself, which takes about 50 ns in the table.

use crate::addresses::{put_addresses, read_addresses, Addresses};
use crate::LocationServer;
use moqt::varint;
use moqt_quic::unreached;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use quinn::rustls::{self, RootCertStore};
use quinn::{
    ClientConfig, Connection, Endpoint, IdleTimeout, RecvStream, SendStream, ServerConfig,
    TransportConfig, VarInt,
};
use std::cell::Cell;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};

pub type ConfigError = Box<dyn std::error::Error + Send + Sync>;

/// The protocol name of lookups (ALPN): `<network>-lookup-4`. The second
/// version added the device's core to an answer, the third the place to
/// be away from to a lookup, the fourth the relay's addresses to an answer.
pub fn alpn() -> Vec<u8> {
    device_auth::alpn("lookup-4")
}
/// The longest device name looked up.
pub const MAX_DEVICE: usize = 4096;
/// Waiting lookups one connection may hold, by default.
pub const MAX_WAITING: usize = 10_000;

/// The status of an answer.
pub mod status {
    pub const FOUND: u8 = 0;
    pub const NOT_FOUND: u8 = 1;
    /// Too many waiting lookups on this connection, or a device not known
    /// to a server that is still being filled.
    pub const BUSY: u8 = 2;
}

/// How long a lookup connection may be silent before it counts as lost: a
/// location server that died without a word is noticed within it, and its
/// waiting lookups asked again elsewhere. One connection per asker, so the
/// keep-alive every second costs nothing.
const IDLE: Duration = Duration::from_secs(5);
const KEEP_ALIVE: Duration = Duration::from_secs(1);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// How long past its wait a lookup may stay unanswered.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(5);
const READ_CHUNK: usize = 16 * 1024;

fn transport(keep_alive: Option<Duration>) -> Result<TransportConfig, ConfigError> {
    let mut transport = TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(VarInt::from_u32(4))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .max_idle_timeout(Some(IdleTimeout::try_from(IDLE)?))
        .keep_alive_interval(keep_alive);
    Ok(transport)
}

/// The connection close code for an asker whose certificate does not
/// allow lookups.
pub const UNAUTHORIZED: u32 = 0x1;

/// The location server's configuration for its lookup endpoint, where
/// askers show no certificate. It takes the hybrid key exchange and
/// P-256, as every server of ours does by default.
pub fn server_config(
    certificates: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ServerConfig, ConfigError> {
    server_config_with(certificates, key, None)
}

/// The lookup endpoint's configuration where askers show a certificate
/// from `issuer`, whose role [`LocationServer::checking`] checks.
pub fn checking_server_config(
    certificates: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    issuer: CertificateDer<'static>,
) -> Result<ServerConfig, ConfigError> {
    server_config_with(certificates, key, Some(issuer))
}

/// The lookup endpoint's configuration showing `credentials`, whatever
/// they are at each handshake, so a renewal takes effect at once;
/// with an `issuer`, as [`checking_server_config`]; taking only the key
/// exchanges in `key_exchange`. A swap also forgets the tickets given
/// before it.
pub fn server_config_from(
    credentials: &moqt_quic::Credentials,
    issuer: Option<CertificateDer<'static>>,
    key_exchange: moqt_quic::KeyExchange,
) -> Result<ServerConfig, ConfigError> {
    let mut tls =
        server_builder(issuer, key_exchange)?.with_cert_resolver(credentials.server_resolver());
    tls.ticketer = credentials.ticketer();
    finish(tls)
}

fn server_config_with(
    certificates: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    issuer: Option<CertificateDer<'static>>,
) -> Result<ServerConfig, ConfigError> {
    let tls = server_builder(issuer, moqt_quic::KeyExchange::HybridOrP256)?
        .with_single_cert(certificates, key)?;
    finish(tls)
}

type ServerBuilder = rustls::ConfigBuilder<rustls::ServerConfig, rustls::server::WantsServerCert>;

fn server_builder(
    issuer: Option<CertificateDer<'static>>,
    key_exchange: moqt_quic::KeyExchange,
) -> Result<ServerBuilder, ConfigError> {
    let provider = moqt_quic::provider(key_exchange);
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    Ok(match issuer {
        None => builder.with_no_client_auth(),
        Some(issuer) => {
            let mut roots = RootCertStore::empty();
            roots.add(issuer)?;
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            )
            .allow_unauthenticated()
            .build()?;
            builder.with_client_cert_verifier(verifier)
        }
    })
}

fn finish(mut tls: rustls::ServerConfig) -> Result<ServerConfig, ConfigError> {
    tls.alpn_protocols = vec![alpn()];
    let mut config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    config.transport_config(Arc::new(transport(None)?));
    Ok(config)
}

/// An asker's configuration: it trusts the given roots. Every asker
/// offers the hybrid key exchange first, then P-256, as our own ends do.
pub fn client_config(roots: RootCertStore) -> Result<ClientConfig, ConfigError> {
    client_config_with(roots, None)
}

/// An asker's configuration that shows its certificate: a core
/// relay's or telesto's.
pub fn identified_client_config(
    roots: RootCertStore,
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Result<ClientConfig, ConfigError> {
    client_config_with(roots, Some((certificate, key)))
}

/// An asker's configuration that shows `credentials`, whatever they are
/// at each handshake: a core relay's, whose certificate is
/// renewed while it runs.
pub fn client_config_from(
    roots: RootCertStore,
    credentials: &moqt_quic::Credentials,
) -> Result<ClientConfig, ConfigError> {
    let mut tls = credentials.client_tls(roots)?;
    tls.alpn_protocols = vec![alpn()];
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(Arc::new(transport(Some(KEEP_ALIVE))?));
    Ok(config)
}

fn client_config_with(
    roots: RootCertStore,
    identity: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
) -> Result<ClientConfig, ConfigError> {
    let provider = moqt_quic::provider(moqt_quic::KeyExchange::HybridOrP256);
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots);
    let mut tls = match identity {
        None => builder.with_no_client_auth(),
        Some((certificate, key)) => builder.with_client_auth_cert(vec![certificate], key)?,
    };
    tls.alpn_protocols = vec![alpn()];
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(Arc::new(transport(Some(KEEP_ALIVE))?));
    Ok(config)
}

/// A place a device is reached at: the relay at the top of its chain,
/// and that relay's core on a relay server with a relay per core.
pub type Place<'a> = (&'a str, Option<u8>);

/// Appends one lookup.
pub fn put_lookup(
    out: &mut Vec<u8>,
    id: u64,
    wait: Duration,
    device: &[u8],
    away_from: Option<Place<'_>>,
) {
    varint::put(out, id);
    varint::put(out, u64::try_from(wait.as_millis()).unwrap_or(u64::MAX));
    varint::put(out, device.len() as u64);
    out.extend_from_slice(device);
    let (relay, core) = away_from.unwrap_or(("", None));
    varint::put(out, relay.len() as u64);
    out.extend_from_slice(relay.as_bytes());
    varint::put(out, core.map_or(0, |core| u64::from(core) + 1));
}

/// One lookup read: its number, wait, device and place to be away from,
/// and the bytes used.
struct Lookup<'a> {
    id: u64,
    wait: Duration,
    device: &'a [u8],
    away_from: Option<Place<'a>>,
    length: usize,
}

/// Reads one lookup. `Ok(None)` means more bytes are needed.
fn read_lookup(input: &[u8]) -> Result<Option<Lookup<'_>>, ()> {
    let mut at = 0;
    let mut next = || -> Option<u64> {
        let (value, used) = varint::get(&input[at..])?;
        at += used;
        Some(value)
    };
    let (Some(id), Some(wait), Some(length)) = (next(), next(), next()) else {
        return Ok(None);
    };
    let length = usize::try_from(length).map_err(|_| ())?;
    if length > MAX_DEVICE {
        return Err(());
    }
    let Some(device) = input[at..].get(..length) else {
        return Ok(None);
    };
    at += length;
    let Some((relay_length, used)) = varint::get(&input[at..]) else {
        return Ok(None);
    };
    at += used;
    let relay_length = usize::try_from(relay_length).map_err(|_| ())?;
    if relay_length > MAX_DEVICE {
        return Err(());
    }
    let Some(relay) = input[at..].get(..relay_length) else {
        return Ok(None);
    };
    at += relay_length;
    let Some((core, used)) = varint::get(&input[at..]) else {
        return Ok(None);
    };
    at += used;
    let relay = std::str::from_utf8(relay).map_err(|_| ())?;
    let core = match core {
        0 => None,
        plus_one => Some(u8::try_from(plus_one - 1).map_err(|_| ())?),
    };
    Ok(Some(Lookup {
        id,
        wait: Duration::from_millis(wait),
        device,
        away_from: (!relay.is_empty()).then_some((relay, core)),
        length: at,
    }))
}

/// The answer to a lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// `relay` is where others reach the device: the top of its chain of
    /// relays. `local` is the device's own relay, when different.
    Found {
        relay: String,
        local: Option<String>,
        connect_count: u64,
        /// The top relay's core, on a relay server with a relay per core:
        /// an asker connects to it there.
        core: Option<u8>,
        /// Where the top relay takes connections, as far as the location
        /// server knows.
        addresses: Arc<Addresses>,
    },
    NotFound,
    /// The location server holds too many waiting lookups of this asker, or
    /// does not know the device and is still being filled. From a
    /// [`LookupClient`]: every server it reached said so.
    Busy,
}

fn put_answer(out: &mut Vec<u8>, id: u64, answer: &Answer) {
    varint::put(out, id);
    match answer {
        Answer::Found {
            relay,
            local,
            connect_count,
            core,
            addresses,
        } => {
            out.push(status::FOUND);
            varint::put(out, *connect_count);
            for name in [relay.as_str(), local.as_deref().unwrap_or("")] {
                varint::put(out, name.len() as u64);
                out.extend_from_slice(name.as_bytes());
            }
            varint::put(out, core.map_or(0, |core| u64::from(core) + 1));
            put_addresses(out, addresses);
        }
        Answer::NotFound => out.push(status::NOT_FOUND),
        Answer::Busy => out.push(status::BUSY),
    }
}

/// Reads one answer: the number, the answer and the bytes used.
fn read_answer(input: &[u8]) -> Result<Option<(u64, Answer, usize)>, ()> {
    let Some((id, mut at)) = varint::get(input) else {
        return Ok(None);
    };
    let Some(&code) = input.get(at) else {
        return Ok(None);
    };
    at += 1;
    let answer = match code {
        status::FOUND => {
            let Some((connect_count, used)) = varint::get(&input[at..]) else {
                return Ok(None);
            };
            at += used;
            let mut names = [String::new(), String::new()];
            for name in &mut names {
                let Some((length, used)) = varint::get(&input[at..]) else {
                    return Ok(None);
                };
                at += used;
                let length = usize::try_from(length).map_err(|_| ())?;
                let Some(bytes) = input[at..].get(..length) else {
                    return Ok(None);
                };
                at += length;
                *name = String::from_utf8(bytes.to_vec()).map_err(|_| ())?;
            }
            let [relay, local] = names;
            let Some((core, used)) = varint::get(&input[at..]) else {
                return Ok(None);
            };
            at += used;
            let core = match core {
                0 => None,
                plus_one => Some(u8::try_from(plus_one - 1).map_err(|_| ())?),
            };
            let read = read_addresses(&input[at..]).map_err(|_| ())?;
            let Some((addresses, used)) = read else {
                return Ok(None);
            };
            at += used;
            Answer::Found {
                relay,
                local: (!local.is_empty()).then_some(local),
                connect_count,
                core,
                addresses: Arc::new(addresses),
            }
        }
        status::NOT_FOUND => Answer::NotFound,
        status::BUSY => Answer::Busy,
        _ => return Err(()),
    };
    Ok(Some((id, answer, at)))
}

impl LocationServer {
    /// Answers lookups on the endpoint until it is closed. The endpoint
    /// uses [`server_config`]. `max_waiting` limits the waiting lookups of
    /// one connection. Must run inside a `tokio::task::LocalSet`.
    pub async fn serve_lookups(&self, endpoint: Endpoint, max_waiting: usize) {
        while let Some(incoming) = endpoint.accept().await {
            let server = self.clone();
            tokio::task::spawn_local(async move {
                let Ok(connection) = incoming.await else {
                    return;
                };
                server.handshakes().count(&connection);
                if !server.may_look_up(&connection) {
                    connection.close(VarInt::from_u32(UNAUTHORIZED), b"not allowed to look up");
                    return;
                }
                let waiting = Rc::new(Cell::new(0usize));
                tokio::task::spawn_local(
                    server
                        .clone()
                        .wind_down_lookups_owned(connection.clone(), waiting.clone()),
                );
                while let Ok((send, receive)) = connection.accept_bi().await {
                    let server = server.clone();
                    let waiting = waiting.clone();
                    tokio::task::spawn_local(async move {
                        server.lookups(send, receive, waiting, max_waiting).await;
                    });
                }
            });
        }
    }

    fn answer_of(&self, located: Option<crate::Located>) -> Answer {
        match located {
            Some(located) => Answer::Found {
                relay: located.relay.to_string(),
                local: located.local.map(|local| local.to_string()),
                connect_count: located.connect_count,
                core: located.core,
                addresses: located.addresses,
            },
            None if self.filling() => Answer::Busy,
            None => Answer::NotFound,
        }
    }

    async fn lookups(
        &self,
        mut send: SendStream,
        mut receive: RecvStream,
        waiting: Rc<Cell<usize>>,
        max_waiting: usize,
    ) {
        // Answers go out through one writer, as waiting lookups finish
        // whenever their device appears.
        let (answers, mut outgoing) = mpsc::unbounded_channel::<Vec<u8>>();
        let writer = tokio::task::spawn_local(async move {
            let mut buffer = Vec::new();
            while let Some(first) = outgoing.recv().await {
                buffer.clear();
                buffer.extend_from_slice(&first);
                while let Ok(more) = outgoing.try_recv() {
                    buffer.extend_from_slice(&more);
                }
                if send.write_all(&buffer).await.is_err() {
                    return;
                }
            }
        });
        let mut chunk = vec![0u8; READ_CHUNK];
        let mut input = Vec::new();
        let mut output = Vec::new();
        // The waiting lookups of this stream: when the asker is gone, so
        // are they, not kept for as long as each would wait.
        // By their numbers, as the asker may give one up.
        let mut waits: HashMap<u64, tokio::task::JoinHandle<()>> = HashMap::new();
        'reading: while let Ok(Some(read)) = receive.read(&mut chunk).await {
            input.extend_from_slice(&chunk[..read]);
            let mut used = 0;
            loop {
                let lookup = match read_lookup(&input[used..]) {
                    Ok(Some(lookup)) => lookup,
                    Ok(None) => break,
                    Err(()) => break 'reading,
                };
                used += lookup.length;
                if lookup.device.is_empty() {
                    if let Some(given_up) = waits.remove(&lookup.id) {
                        given_up.abort();
                        continue;
                    }
                }
                let located = self.locate(lookup.device);
                let answered = match lookup.away_from {
                    _ if located.is_none() && self.filling() => true,
                    None => located.is_some(),
                    Some(from) => located
                        .as_ref()
                        .is_some_and(|located| (&*located.relay, located.core) != from),
                };
                if answered || lookup.wait.is_zero() {
                    put_answer(&mut output, lookup.id, &self.answer_of(located));
                } else if waiting.get() >= max_waiting {
                    put_answer(&mut output, lookup.id, &Answer::Busy);
                } else {
                    // Counted down however it ends, also when it is given up
                    // before its task first runs.
                    waiting.set(waiting.get() + 1);
                    let counted = Countdown(waiting.clone());
                    let (server, answers) = (self.clone(), answers.clone());
                    let (id, wait, device) = (lookup.id, lookup.wait, lookup.device.to_vec());
                    let away_from = lookup
                        .away_from
                        .map(|(relay, core)| (relay.to_string(), core));
                    if waits.len() >= 64 && waits.len().is_power_of_two() {
                        waits.retain(|_, wait| !wait.is_finished());
                    }
                    let waiting = tokio::task::spawn_local(async move {
                        let _counted = counted;
                        let located = match &away_from {
                            Some((relay, core)) => {
                                server.wait_away(&device, (relay, *core), wait).await
                            }
                            None => {
                                let found = server.wait_for(&device, wait).await;
                                found.and_then(|_| server.locate(&device))
                            }
                        };
                        let mut answer = Vec::new();
                        put_answer(&mut answer, id, &server.answer_of(located));
                        let _ = answers.send(answer);
                    });
                    // Numbers are the asker's: one used twice is its loss.
                    if let Some(before) = waits.insert(id, waiting) {
                        before.abort();
                    }
                }
            }
            input.drain(..used);
            if !output.is_empty() {
                let _ = answers.send(std::mem::take(&mut output));
            }
        }
        for wait in waits.values() {
            wait.abort();
        }
        drop(answers);
        let _ = writer.await;
    }
}

/// Counts a waiting lookup down when it ends, however it ends.
struct Countdown(Rc<Cell<usize>>);

impl Drop for Countdown {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

/// Why no answer came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupError {
    /// No location server could be reached, or the link broke.
    Unavailable,
    /// The device name is longer than [`MAX_DEVICE`].
    TooLong,
}

type Waiters = Arc<Mutex<HashMap<u64, oneshot::Sender<Answer>>>>;

struct Link {
    /// Held for one request's write only.
    send: tokio::sync::Mutex<SendStream>,
    waiters: Waiters,
    alive: Arc<AtomicBool>,
    _connection: Connection,
}

/// The outcome of one try to connect, shared by every lookup that waits
/// for it; `None` while it runs.
type Connected = Option<Result<Arc<Link>, LookupError>>;

enum LinkState {
    Down,
    /// One try runs, for all lookups that come meanwhile.
    Connecting(watch::Receiver<Connected>),
    Up(Arc<Link>),
}

/// One location server, and the link to it. The lock is never held across an
/// await: the connect runs outside it.
struct Server {
    address: SocketAddr,
    link: Mutex<LinkState>,
}

struct ClientInner {
    endpoint: Endpoint,
    config: ClientConfig,
    servers: Vec<Server>,
    /// The server asked first: the one that answered last.
    first: AtomicUsize,
    server_name: String,
    answer_within: Duration,
    next_id: AtomicU64,
}

/// An asker's link to the location servers of its region (telesto, or
/// a core relay). Clones share the link. It connects on first use,
/// and again after the link breaks, trying the servers in turn, and stays
/// with the first that answers. A lookup one of them is too busy for goes to
/// the next.
#[derive(Clone)]
pub struct LookupClient {
    inner: Arc<ClientInner>,
}

impl LookupClient {
    /// `config` comes from [`client_config`]; `server_name` is the name in
    /// the location servers' certificate.
    pub fn new(
        endpoint: Endpoint,
        config: ClientConfig,
        servers: Vec<SocketAddr>,
        server_name: &str,
    ) -> LookupClient {
        LookupClient {
            inner: Arc::new(ClientInner {
                endpoint,
                config,
                servers: servers
                    .into_iter()
                    .map(|address| Server {
                        address,
                        link: Mutex::new(LinkState::Down),
                    })
                    .collect(),
                first: AtomicUsize::new(0),
                server_name: server_name.to_string(),
                answer_within: ANSWER_TIMEOUT,
                next_id: AtomicU64::new(0),
            }),
        }
    }

    /// Sets how long past its wait a lookup may stay unanswered, 5 s
    /// unless set. To be called before the client is cloned; later it
    /// changes nothing.
    pub fn answer_within(mut self, limit: Duration) -> LookupClient {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.answer_within = limit;
        }
        self
    }

    /// Where the device is. With a `wait`, a device found nowhere is waited
    /// for that long. A lookup not answered within its wait and the
    /// time limit ends as unavailable, and the link is given up, so the
    /// next lookup connects anew.
    pub async fn lookup(&self, device: &[u8], wait: Duration) -> Result<Answer, LookupError> {
        self.ask(device, wait, None).await
    }

    /// Where the device is reached once that is no longer `from`, waiting
    /// up to `wait`; at its end, where it is reached then. As
    /// [`LookupClient::lookup`] otherwise.
    pub async fn lookup_away(
        &self,
        device: &[u8],
        wait: Duration,
        from: Place<'_>,
    ) -> Result<Answer, LookupError> {
        if from.0.is_empty() {
            return self.lookup(device, wait).await;
        }
        self.ask(device, wait, Some(from)).await
    }

    async fn ask(
        &self,
        device: &[u8],
        wait: Duration,
        away_from: Option<Place<'_>>,
    ) -> Result<Answer, LookupError> {
        let too_long = |text: &[u8]| text.len() > MAX_DEVICE;
        if too_long(device) || away_from.is_some_and(|(relay, _)| too_long(relay.as_bytes())) {
            return Err(LookupError::TooLong);
        }
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let mut request = Vec::with_capacity(device.len() + 32);
        put_lookup(&mut request, id, wait, device, away_from);
        let limit = wait.saturating_add(self.inner.answer_within);
        let servers = &self.inner.servers;
        let first = self.inner.first.load(Ordering::Relaxed);
        let mut outcome = Err(LookupError::Unavailable);
        for at in (first..servers.len()).chain(0..first) {
            let Ok(link) = self.link(at).await else {
                continue;
            };
            outcome = link.ask(id, &request, limit).await;
            match outcome {
                Ok(Answer::Busy) => continue,
                Ok(_) if at != first => {
                    // Asked first from now on. The other link closes when the
                    // last lookup still waiting on it has its answer.
                    self.inner.first.store(at, Ordering::Relaxed);
                    *servers[first].state() = LinkState::Down;
                }
                _ => {}
            }
            break;
        }
        outcome
    }

    /// The link to a server, connected if it must be. One try to connect
    /// runs at a time, on a task of its own, and every lookup that comes
    /// meanwhile waits for that one and shares what it finds.
    async fn link(&self, at: usize) -> Result<Arc<Link>, LookupError> {
        let mut connecting = {
            let mut state = self.inner.servers[at].state();
            match &*state {
                LinkState::Up(link) if link.alive.load(Ordering::Relaxed) => {
                    return Ok(link.clone())
                }
                // A try whose task is gone is no try.
                LinkState::Connecting(running) if running.has_changed().is_ok() => running.clone(),
                _ => {
                    let (done, running) = watch::channel(None);
                    *state = LinkState::Connecting(running.clone());
                    let client = self.clone();
                    tokio::spawn(async move {
                        let server = &client.inner.servers[at];
                        let connected = client.connect(server.address).await.map(Arc::new);
                        *server.state() = match &connected {
                            Ok(link) => LinkState::Up(link.clone()),
                            Err(_) => LinkState::Down,
                        };
                        let _ = done.send(Some(connected));
                    });
                    running
                }
            }
        };
        let connected = connecting
            .wait_for(|connected| connected.is_some())
            .await
            .map_err(|_| LookupError::Unavailable)?;
        connected.clone().unwrap_or(Err(LookupError::Unavailable))
    }

    async fn connect(&self, address: SocketAddr) -> Result<Link, LookupError> {
        let ClientInner {
            endpoint,
            config,
            server_name,
            ..
        } = &*self.inner;
        let server = format!("location server {server_name}");
        let opening = async {
            let connection = endpoint
                .connect_with(config.clone(), address, server_name)
                .map_err(|error| format!("not reached: {error}"))?
                .await
                .map_err(|error| unreached::why(&error))?;
            let (send, receive) = connection
                .open_bi()
                .await
                .map_err(|error| unreached::why(&error))?;
            Ok((connection, send, receive))
        };
        let opened = tokio::time::timeout(CONNECT_TIMEOUT, opening)
            .await
            .unwrap_or_else(|_| Err("not reached: timed out".to_string()));
        let (connection, send, receive) = opened.map_err(|why| {
            unreached::say(&server, address, &why);
            LookupError::Unavailable
        })?;
        unreached::reached(&server, address);
        let waiters: Waiters = Arc::default();
        let alive = Arc::new(AtomicBool::new(true));
        tokio::spawn(read_answers(receive, waiters.clone(), alive.clone()));
        Ok(Link {
            send: tokio::sync::Mutex::new(send),
            waiters,
            alive,
            _connection: connection,
        })
    }
}

impl Server {
    fn state(&self) -> std::sync::MutexGuard<'_, LinkState> {
        self.link
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }
}

impl Link {
    /// Sends one lookup and waits for its answer, up to `limit`. Without
    /// one the link is given up. Dropped before, only the lookup is, here and
    /// at the server.
    async fn ask(
        self: &Arc<Self>,
        id: u64,
        request: &[u8],
        limit: Duration,
    ) -> Result<Answer, LookupError> {
        let (sender, answer) = oneshot::channel();
        self.waiters().insert(id, sender);
        let mut asked = Asked {
            link: self,
            id,
            sent: false,
        };
        let asking = async {
            self.write(request).await?;
            asked.sent = true;
            answer.await.map_err(|_| LookupError::Unavailable)
        };
        let answered = tokio::time::timeout(limit, asking).await;
        answered
            .unwrap_or(Err(LookupError::Unavailable))
            .inspect_err(|_| {
                self.alive.store(false, Ordering::Relaxed);
            })
    }

    async fn write(&self, request: &[u8]) -> Result<(), LookupError> {
        let mut send = self.send.lock().await;
        // A write cut short before ours leaves the stream broken.
        if !self.alive.load(Ordering::Relaxed) {
            return Err(LookupError::Unavailable);
        }
        // So also when this lookup is dropped inside the write.
        let cut = CutShort(&self.alive);
        if send.write_all(request).await.is_err() {
            return Err(LookupError::Unavailable);
        }
        std::mem::forget(cut);
        Ok(())
    }

    fn waiters(&self) -> std::sync::MutexGuard<'_, HashMap<u64, oneshot::Sender<Answer>>> {
        self.waiters
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }
}

/// A lookup under way. Dropped without its answer, as when nobody waits for
/// the device any more, it is forgotten here and the server told, which would
/// keep it for as long as it was to wait.
struct Asked<'a> {
    link: &'a Arc<Link>,
    id: u64,
    sent: bool,
}

impl Drop for Asked<'_> {
    fn drop(&mut self) {
        let waited = self.link.waiters().remove(&self.id).is_some();
        if !waited || !self.sent || !self.link.alive.load(Ordering::Relaxed) {
            return;
        }
        let mut given_up = Vec::with_capacity(16);
        put_lookup(&mut given_up, self.id, Duration::ZERO, b"", None);
        let link = self.link.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = link.write(&given_up).await;
            });
        }
    }
}

/// Gives the link up when dropped: a request written in part.
struct CutShort<'a>(&'a AtomicBool);

impl Drop for CutShort<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

/// Hands each answer to the lookup with its number. When the link ends,
/// every waiting lookup learns it.
async fn read_answers(mut receive: RecvStream, waiters: Waiters, alive: Arc<AtomicBool>) {
    let mut chunk = vec![0u8; READ_CHUNK];
    let mut input = Vec::new();
    'reading: while let Ok(Some(read)) = receive.read(&mut chunk).await {
        input.extend_from_slice(&chunk[..read]);
        let mut used = 0;
        loop {
            match read_answer(&input[used..]) {
                Ok(Some((id, answer, length))) => {
                    used += length;
                    let waiter = waiters
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner())
                        .remove(&id);
                    if let Some(waiter) = waiter {
                        let _ = waiter.send(answer);
                    }
                }
                Ok(None) => break,
                Err(()) => break 'reading,
            }
        }
        input.drain(..used);
    }
    alive.store(false, Ordering::Relaxed);
    waiters
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookups_and_answers_read_back_in_pieces() {
        let mut bytes = Vec::new();
        put_lookup(
            &mut bytes,
            7,
            Duration::from_millis(1500),
            b"xx/acme/4711",
            Some(("c2", Some(3))),
        );
        put_lookup(&mut bytes, 8, Duration::ZERO, b"x", None);
        let first = read_lookup(&bytes).unwrap().unwrap();
        assert_eq!(
            (first.id, first.wait, first.device, first.away_from),
            (
                7,
                Duration::from_millis(1500),
                b"xx/acme/4711".as_slice(),
                Some(("c2", Some(3)))
            )
        );
        let second = read_lookup(&bytes[first.length..]).unwrap().unwrap();
        assert_eq!(
            (second.id, second.device, second.away_from),
            (8, b"x".as_slice(), None)
        );
        for cut in 0..first.length {
            assert!(matches!(read_lookup(&bytes[..cut]), Ok(None)));
        }

        let mut bytes = Vec::new();
        let found = Answer::Found {
            relay: "core-1".into(),
            local: Some("site-7".into()),
            connect_count: 1_731_400_000_000,
            core: Some(3),
            addresses: Arc::new(Addresses {
                internal: vec!["10.0.1.10:17443".parse().unwrap()],
                public: vec!["[2001:db8::a]:17443".parse().unwrap()],
            }),
        };
        put_answer(&mut bytes, 7, &found);
        put_answer(&mut bytes, 8, &Answer::NotFound);
        put_answer(&mut bytes, 9, &Answer::Busy);
        let (id, answer, used) = read_answer(&bytes).unwrap().unwrap();
        assert_eq!((id, &answer), (7, &found));
        for cut in 0..used {
            assert_eq!(read_answer(&bytes[..cut]), Ok(None));
        }
        let (id, answer, more) = read_answer(&bytes[used..]).unwrap().unwrap();
        assert_eq!((id, answer), (8, Answer::NotFound));
        let (id, answer, _) = read_answer(&bytes[used + more..]).unwrap().unwrap();
        assert_eq!((id, answer), (9, Answer::Busy));
    }

    #[test]
    fn a_name_too_long_is_refused() {
        let mut bytes = Vec::new();
        put_lookup(&mut bytes, 1, Duration::ZERO, &[b'a'; MAX_DEVICE + 1], None);
        assert!(read_lookup(&bytes).is_err());
        let mut bytes = Vec::new();
        let relay = "r".repeat(MAX_DEVICE + 1);
        put_lookup(&mut bytes, 1, Duration::ZERO, b"x", Some((&relay, None)));
        assert!(read_lookup(&bytes).is_err());
    }
}
