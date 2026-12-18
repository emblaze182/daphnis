//! A certificate and key that are replaced while the endpoint runs:
//! the next handshake, either way, shows the new
//! certificate, and running connections go on with the one they were
//! opened with. The old private key is dropped with the swap, as no
//! running connection uses it again.
//!
//! TLS 1.3 tickets would carry the old certificate past the swap: a
//! connection resumed with one skips the handshake that shows the
//! certificate, and so lives on the one it was first issued with. So a
//! swap also forgets every ticket: the server's ticket key is made anew,
//! and the client's stored tickets are dropped. The next connection after
//! a swap is a full handshake, once.

use crate::config::{provider, ConfigError, KeyExchange};
use quinn::rustls::client::{ClientSessionMemoryCache, ClientSessionStore, ResolvesClientCert};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use quinn::rustls::server::{ClientHello, ProducesTickets, ResolvesServerCert};
use quinn::rustls::sign::CertifiedKey;
use quinn::rustls::{self, NamedGroup, SignatureScheme};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use tokio::sync::watch;

/// A certificate and its key, shared by the TLS configurations that show
/// it, and replaced in all of them at once.
#[derive(Clone, Debug)]
pub struct Credentials(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    current: RwLock<Arc<CertifiedKey>>,
    tickets: RwLock<Arc<dyn ProducesTickets>>,
    /// Counts swaps, so stored client tickets from before one are dropped.
    generation: AtomicU64,
    /// When the current certificate expires, as Unix seconds.
    not_after: watch::Sender<i64>,
}

impl Credentials {
    pub fn new(
        certificate: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Credentials, ConfigError> {
        let (certified, not_after) = certified(certificate, key)?;
        Ok(Credentials(Arc::new(Inner {
            current: RwLock::new(certified),
            tickets: RwLock::new(rustls::crypto::ring::Ticketer::new()?),
            generation: AtomicU64::new(0),
            not_after: watch::channel(not_after).0,
        })))
    }

    /// Whether `replace` would take this certificate with this key: it can
    /// be read and matches the key. Changes nothing.
    pub fn check(
        certificate: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    ) -> Result<(), ConfigError> {
        certified(certificate, key).map(|_| ())
    }

    /// Shows `certificate` from the next handshake on, and forgets every
    /// ticket. A certificate that does not match its key, or cannot be
    /// read, is refused and changes nothing.
    pub fn replace(
        &self,
        certificate: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    ) -> Result<(), ConfigError> {
        let (certified, not_after) = certified(certificate, key)?;
        let tickets = rustls::crypto::ring::Ticketer::new()?;
        *self
            .0
            .current
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = certified;
        *self
            .0
            .tickets
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = tickets;
        self.0.generation.fetch_add(1, Ordering::SeqCst);
        self.0.not_after.send_replace(not_after);
        Ok(())
    }

    /// The certificate shown now.
    pub fn certificate(&self) -> CertificateDer<'static> {
        self.current().cert[0].clone()
    }

    /// Signs `message` with the current key, if `certificate` is still the
    /// one shown: ECDSA P-256 with SHA-256, DER encoded. A renewal's proof
    /// of the current key.
    pub fn sign_as(
        &self,
        certificate: &CertificateDer<'_>,
        message: &[u8],
    ) -> Result<Vec<u8>, ConfigError> {
        let current = self.current();
        if current.cert[0] != *certificate {
            return Err("the certificate was replaced meanwhile".into());
        }
        let signer = current
            .key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .ok_or("the key cannot sign with ECDSA P-256 and SHA-256")?;
        Ok(signer.sign(message)?)
    }

    /// When the certificate shown now expires, as Unix seconds.
    pub fn not_after(&self) -> i64 {
        *self.0.not_after.borrow()
    }

    /// Tells of every swap: the new certificate's expiry.
    pub fn changes(&self) -> watch::Receiver<i64> {
        self.0.not_after.subscribe()
    }

    fn current(&self) -> Arc<CertifiedKey> {
        self.0
            .current
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn tickets(&self) -> Arc<dyn ProducesTickets> {
        self.0
            .tickets
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// A TLS 1.3 client configuration that shows these credentials and
    /// trusts `roots`, its tickets dropped at every swap; the caller sets
    /// its ALPN.
    pub fn client_tls(
        &self,
        roots: rustls::RootCertStore,
    ) -> Result<rustls::ClientConfig, ConfigError> {
        let mut tls =
            rustls::ClientConfig::builder_with_provider(provider(KeyExchange::HybridOrP256))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(roots)
                .with_client_cert_resolver(self.resolver());
        tls.resumption = rustls::client::Resumption::store(self.session_store());
        Ok(tls)
    }

    /// [`Credentials::client_tls`] that takes any server whose certificate,
    /// from `roots`, names `role` in this network, whatever name it is
    /// asked for (`any_of_role`).
    pub fn client_tls_for_any(
        &self,
        roots: rustls::RootCertStore,
        role: device_auth::ServerRole,
    ) -> Result<rustls::ClientConfig, ConfigError> {
        let provider = provider(KeyExchange::HybridOrP256);
        let verifier = Arc::new(crate::any_of_role::AnyOfRole::new(roots, role, &provider));
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_cert_resolver(self.resolver());
        tls.resumption = rustls::client::Resumption::store(self.session_store());
        Ok(tls)
    }

    /// What a server's TLS configuration shows: these credentials at each
    /// handshake, for configurations made elsewhere, such as the location
    /// server's lookup endpoint.
    pub fn server_resolver(&self) -> Arc<dyn ResolvesServerCert> {
        self.resolver()
    }

    pub(crate) fn resolver(&self) -> Arc<Resolver> {
        Arc::new(Resolver(self.clone()))
    }

    /// The server's TLS tickets, made anew at every swap.
    pub fn ticketer(&self) -> Arc<dyn ProducesTickets> {
        Arc::new(Tickets(self.clone()))
    }

    pub(crate) fn session_store(&self) -> Arc<Store> {
        Arc::new(Store {
            credentials: self.clone(),
            cache: RwLock::new((0, Arc::new(ClientSessionMemoryCache::new(STORED)))),
        })
    }
}

/// Tickets a client keeps, as rustls keeps by default.
const STORED: usize = 256;

fn certified(
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Result<(Arc<CertifiedKey>, i64), ConfigError> {
    let (_, not_after) =
        device_auth::validity(&certificate).ok_or("a certificate whose validity cannot be read")?;
    // The key exchange plays no part in loading a key.
    let certified = CertifiedKey::from_der(vec![certificate], key, &provider(KeyExchange::P256))?;
    Ok((Arc::new(certified), not_after))
}

/// Picks the current certificate for each handshake, either way.
#[derive(Debug)]
pub(crate) struct Resolver(Credentials);

impl ResolvesServerCert for Resolver {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.current())
    }
}

impl ResolvesClientCert for Resolver {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(self.0.current())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The server's ticket key, made anew at every swap.
#[derive(Debug)]
pub(crate) struct Tickets(Credentials);

impl ProducesTickets for Tickets {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        self.0.tickets().lifetime()
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.0.tickets().encrypt(plain)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        self.0.tickets().decrypt(cipher)
    }
}

/// The client's stored tickets, dropped at every swap.
#[derive(Debug)]
pub(crate) struct Store {
    credentials: Credentials,
    cache: RwLock<(u64, Arc<ClientSessionMemoryCache>)>,
}

impl Store {
    fn now(&self) -> Arc<ClientSessionMemoryCache> {
        let generation = self.credentials.0.generation.load(Ordering::SeqCst);
        let mut cache = self
            .cache
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if cache.0 != generation {
            *cache = (generation, Arc::new(ClientSessionMemoryCache::new(STORED)));
        }
        cache.1.clone()
    }
}

impl ClientSessionStore for Store {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: NamedGroup) {
        self.now().set_kx_hint(server_name, group);
    }

    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
        self.now().kx_hint(server_name)
    }

    fn set_tls12_session(
        &self,
        server_name: ServerName<'static>,
        value: rustls::client::Tls12ClientSessionValue,
    ) {
        self.now().set_tls12_session(server_name, value);
    }

    fn tls12_session(
        &self,
        server_name: &ServerName<'_>,
    ) -> Option<rustls::client::Tls12ClientSessionValue> {
        self.now().tls12_session(server_name)
    }

    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        self.now().remove_tls12_session(server_name);
    }

    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: rustls::client::Tls13ClientSessionValue,
    ) {
        self.now().insert_tls13_ticket(server_name, value);
    }

    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<rustls::client::Tls13ClientSessionValue> {
        self.now().take_tls13_ticket(server_name)
    }
}

/// When a connection must go, as TLS checks
/// certificates only at the handshake: [`time_to_go`] returns at that time.
#[derive(Debug, Clone, Copy)]
pub struct Going {
    /// Asked to reconnect now, before `ends`; otherwise `ends` came first,
    /// or nothing gave a time to ask.
    pub asked: bool,
    /// When the earlier of the two certificates ends.
    pub ends: tokio::time::Instant,
}

/// Waits until a connection is to be asked to reconnect, or until a
/// certificate it was opened with ends: `own` is what we show, `peer_ends`
/// when the peer's certificate ends (Unix seconds). A peer whose
/// certificate ends is asked at a time `pick` chooses within `window`
/// before it ends; once `own` holds a newer certificate, the connection is
/// asked at a time `pick` chooses between now and the old one's end. Each
/// no later than `margin` before the end. `pick(first, last)` spreads the
/// connections of one server, so they do not all come back at once. None
/// when neither certificate ends.
pub async fn time_to_go(
    own: Option<&Credentials>,
    peer_ends: Option<i64>,
    margin: std::time::Duration,
    window: std::time::Duration,
    pick: impl Fn(tokio::time::Instant, tokio::time::Instant) -> tokio::time::Instant,
) -> Option<Going> {
    use tokio::time::Instant;
    let own_ends = own.map(Credentials::not_after);
    let ends = own_ends.into_iter().chain(peer_ends).min()?;
    let ends_at = instant_of(ends);
    let latest = |end: Instant| end.checked_sub(margin).unwrap_or_else(Instant::now);
    let mut ask_at = peer_ends.map(|peer| {
        let peer_at = instant_of(peer);
        let first = peer_at.checked_sub(window).unwrap_or_else(Instant::now);
        pick(first, latest(peer_at))
    });
    let mut renewals = own.map(Credentials::changes);
    loop {
        let asking = async {
            match ask_at {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        let renewed = async {
            match renewals.as_mut() {
                Some(renewals) => renewals.changed().await.is_ok(),
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = asking => break,
            _ = tokio::time::sleep_until(ends_at) => break,
            renewed = renewed => {
                let newer = renewals.as_mut().map(|renewals| *renewals.borrow_and_update());
                if !renewed {
                    renewals = None;
                } else if let (Some(newer), Some(old)) = (newer, own_ends) {
                    if newer > old {
                        let at = pick(Instant::now(), latest(instant_of(old)));
                        ask_at = Some(ask_at.map_or(at, |asked| asked.min(at)));
                        renewals = None;
                    }
                }
            }
        }
    }
    Some(Going {
        asked: ask_at.is_some(),
        ends: ends_at,
    })
}

/// The moment of a time in Unix seconds, as the clock of this machine
/// sees it now.
pub fn instant_of(unix_seconds: i64) -> tokio::time::Instant {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64();
    let ahead = (unix_seconds as f64 - now).max(0.0);
    let far = std::time::Duration::from_secs(10 * 365 * 24 * 3600);
    tokio::time::Instant::now() + std::time::Duration::from_secs_f64(ahead).min(far)
}
