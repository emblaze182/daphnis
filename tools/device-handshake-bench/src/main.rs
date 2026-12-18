//! Measures what device certificates would cost the relay per QUIC
//! handshake, against today's handshake, where only the relay shows a
//! certificate and the device proves its PSK inside MoQT (about 3 µs more).
//!
//! Cases, each with its own set of simulated devices, every device with its
//! own key, certificate and ticket store:
//!
//! - `none`: the relay shows its certificate, the device none (today).
//! - `p256`: the device shows an ECDSA P-256 certificate from the issuer.
//! - `ed25519`: the same with an Ed25519 certificate.
//!
//! Each case runs two rounds over the same devices: a full handshake, then
//! a resumed one with the TLS 1.3 ticket the relay gave in the first
//! round (stateless tickets, the ticket key kept in the relay). Tickets
//! actually used are counted, to show resumption happened.
//!
//! The relay side is one thread, so its CPU time per handshake is
//! measured apart. The devices run on other threads.
//!
//! Both build their TLS on moqt-quic's: the relay takes the post-quantum
//! hybrid or P-256, as the relay program does by default, and the devices
//! offer `--key-exchange`: `p256` (the default, the device's today),
//! `hybrid-or-p256` (the hybrid first, as the device will) or `hybrid`.
//! `--cases` picks the cases, all three by default.
//!
//! What a connect costs on the wire is counted at the device: the bytes
//! and UDP datagrams each way from its first packet until the relay's
//! ticket arrived (a resumed connect is given a new one) or 2 s passed
//! (counted in `tickets_late`), and then the bytes of the UDP datagram
//! that carries one voice frame alone. The waits are polled every
//! millisecond, so a wait under one reads as one to two. Run it under
//! `tc netem` on loopback to see the handshake times on a slow or lossy
//! link.
//!
//! Usage: device-handshake-bench [--devices N] [--concurrency N] [--runs N]
//!                               [--key-exchange NAME] [--cases none,p256,ed25519]
//!
//! Prints one RESULT line per case and round.

use moqt_quic::KeyExchange;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::rustls::client::{ClientSessionMemoryCache, ClientSessionStore, Resumption};
use quinn::rustls::client::{Tls12ClientSessionValue, Tls13ClientSessionValue};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use quinn::rustls::server::WebPkiClientVerifier;
use quinn::rustls::{self, NamedGroup, RootCertStore};
use quinn::{ClientConfig, Endpoint, ServerConfig, TransportConfig};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, SignatureAlgorithm,
};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

type Failure = Box<dyn std::error::Error + Send + Sync>;

const ALPN: &[u8] = b"handshake-bench";

/// Device side, per round: packets lost and sent during handshakes,
/// handshakes over 5 ms, and the sum of handshake times in µs.
static LOST: AtomicU64 = AtomicU64::new(0);
static SENT: AtomicU64 = AtomicU64::new(0);
static SLOW: AtomicU64 = AtomicU64::new(0);
static TOOK: AtomicU64 = AtomicU64::new(0);
/// The sum of waits from handshake to ticket, in µs, of the tickets that
/// came within 2 s; and the handshakes whose ticket did not.
static TICKET: AtomicU64 = AtomicU64::new(0);
static TICKET_LATE: AtomicU64 = AtomicU64::new(0);
/// Device side, per round: bytes and UDP datagrams sent (up) and received
/// (down) until the ticket arrived, and those of the voice frames.
static UP_BYTES: AtomicU64 = AtomicU64::new(0);
static UP_DATAGRAMS: AtomicU64 = AtomicU64::new(0);
static DOWN_BYTES: AtomicU64 = AtomicU64::new(0);
static DOWN_DATAGRAMS: AtomicU64 = AtomicU64::new(0);
static VOICE_BYTES: AtomicU64 = AtomicU64::new(0);
static VOICE_DATAGRAMS: AtomicU64 = AtomicU64::new(0);
/// Voice frames not counted: something else left with them, or nothing
/// left within 2 s.
static VOICE_SKIPPED: AtomicU64 = AtomicU64::new(0);
/// Every handshake's time in µs, per round.
static TIMES: Mutex<Vec<u64>> = Mutex::new(Vec::new());

/// A voice frame's payload, as the load tools send it.
const VOICE_PAYLOAD: [u8; 120] = [0; 120];

/// The relay takes what the relay program takes by default.
const RELAY_TAKES: KeyExchange = KeyExchange::HybridOrP256;

/// The value at `share` (0 to 1) of sorted `times`.
fn percentile(times: &[u64], share: f64) -> u64 {
    if times.is_empty() {
        return 0;
    }
    let at = ((times.len() - 1) as f64 * share).round() as usize;
    times[at]
}

fn thread_cpu() -> Duration {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is a valid timespec for the call to fill.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) };
    Duration::new(time.tv_sec as u64, time.tv_nsec as u32)
}

/// A ticket store that counts tickets given and used.
#[derive(Debug)]
struct Counting {
    inner: ClientSessionMemoryCache,
    stored: AtomicU64,
    used: Arc<AtomicU64>,
}

impl ClientSessionStore for Counting {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: NamedGroup) {
        self.inner.set_kx_hint(server_name, group)
    }
    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
        self.inner.kx_hint(server_name)
    }
    fn set_tls12_session(&self, server_name: ServerName<'static>, value: Tls12ClientSessionValue) {
        self.inner.set_tls12_session(server_name, value)
    }
    fn tls12_session(&self, server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        self.inner.tls12_session(server_name)
    }
    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        self.inner.remove_tls12_session(server_name)
    }
    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: Tls13ClientSessionValue,
    ) {
        self.stored.fetch_add(1, Ordering::Relaxed);
        self.inner.insert_tls13_ticket(server_name, value)
    }
    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<Tls13ClientSessionValue> {
        let ticket = self.inner.take_tls13_ticket(server_name);
        if ticket.is_some() {
            self.used.fetch_add(1, Ordering::Relaxed);
        }
        ticket
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Case {
    None,
    P256,
    Ed25519,
}

impl Case {
    fn name(self) -> &'static str {
        match self {
            Case::None => "none",
            Case::P256 => "p256",
            Case::Ed25519 => "ed25519",
        }
    }

    fn algorithm(self) -> Option<&'static SignatureAlgorithm> {
        match self {
            Case::None => None,
            Case::P256 => Some(&rcgen::PKCS_ECDSA_P256_SHA256),
            Case::Ed25519 => Some(&rcgen::PKCS_ED25519),
        }
    }
}

struct Issuer {
    certificate: Certificate,
    key: KeyPair,
}

impl Issuer {
    fn new() -> Result<Issuer, Failure> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params
            .distinguished_name
            .push(DnType::CommonName, "bench issuer");
        let certificate = params.self_signed(&key)?;
        Ok(Issuer { certificate, key })
    }

    fn leaf(
        &self,
        name: &str,
        hosts: Vec<String>,
        usage: ExtendedKeyUsagePurpose,
        algorithm: &'static SignatureAlgorithm,
    ) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), Failure> {
        let key = KeyPair::generate_for(algorithm)?;
        let mut params = CertificateParams::new(hosts)?;
        params.distinguished_name.push(DnType::CommonName, name);
        params.extended_key_usages = vec![usage];
        let certificate = params.signed_by(&key, &self.certificate, &self.key)?;
        Ok((
            certificate.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        ))
    }
}

fn transport() -> TransportConfig {
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(Duration::from_secs(10).try_into().expect("idle")));
    // The device seeks no larger packets: without this, both ends' probes
    // for them, just after the handshake, would be counted as its traffic.
    transport.mtu_discovery_config(None);
    transport
}

/// The relay's side, on its own thread: accepts handshakes and keeps its
/// CPU time and the number of devices that showed a certificate current.
struct Relay {
    address: SocketAddr,
    cpu_ns: Arc<AtomicU64>,
    handshakes: Arc<AtomicU64>,
    with_identity: Arc<AtomicU64>,
}

fn relay(issuer: &Issuer, case: Case) -> Result<Relay, Failure> {
    let (certificate, key) = issuer.leaf(
        "relay",
        vec!["localhost".into()],
        ExtendedKeyUsagePurpose::ServerAuth,
        &rcgen::PKCS_ECDSA_P256_SHA256,
    )?;
    let provider = moqt_quic::provider(RELAY_TAKES);
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let builder = if case == Case::None {
        builder.with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.add(issuer.certificate.der().clone())?;
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider).build()?;
        builder.with_client_cert_verifier(verifier)
    };
    let mut tls = builder.with_single_cert(vec![certificate], key)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    // Stateless tickets: the ticket key stays in the relay, nothing is
    // kept per device.
    tls.ticketer = rustls::crypto::ring::Ticketer::new()?;
    tls.send_tls13_tickets = 1;
    let mut config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    config.transport_config(Arc::new(transport()));

    let cpu_ns = Arc::new(AtomicU64::new(0));
    let handshakes = Arc::new(AtomicU64::new(0));
    let with_identity = Arc::new(AtomicU64::new(0));
    let (address_tx, address_rx) = std::sync::mpsc::channel();
    {
        let (cpu_ns, handshakes, with_identity) =
            (cpu_ns.clone(), handshakes.clone(), with_identity.clone());
        std::thread::Builder::new()
            .name("relay".into())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime");
                runtime.block_on(async move {
                    let endpoint =
                        Endpoint::server(config, ([127, 0, 0, 1], 0).into()).expect("endpoint");
                    address_tx
                        .send(endpoint.local_addr().expect("address"))
                        .expect("main waits");
                    {
                        let cpu_ns = cpu_ns.clone();
                        tokio::spawn(async move {
                            let mut tick = tokio::time::interval(Duration::from_millis(2));
                            loop {
                                tick.tick().await;
                                cpu_ns.store(thread_cpu().as_nanos() as u64, Ordering::Relaxed);
                            }
                        });
                    }
                    while let Some(incoming) = endpoint.accept().await {
                        let handshakes = handshakes.clone();
                        let with_identity = with_identity.clone();
                        tokio::spawn(async move {
                            let Ok(connection) = incoming.await else {
                                return;
                            };
                            if connection.peer_identity().is_some() {
                                with_identity.fetch_add(1, Ordering::Relaxed);
                            }
                            handshakes.fetch_add(1, Ordering::Relaxed);
                            connection.closed().await;
                        });
                    }
                });
            })?;
    }
    Ok(Relay {
        address: address_rx.recv()?,
        cpu_ns,
        handshakes,
        with_identity,
    })
}

/// One simulated device: its configuration, with its certificate and its
/// own ticket store.
struct Device {
    config: ClientConfig,
    store: Arc<Counting>,
}

fn device(
    issuer: &Issuer,
    case: Case,
    number: usize,
    used: &Arc<AtomicU64>,
    provider: &Arc<rustls::crypto::CryptoProvider>,
) -> Result<Device, Failure> {
    let mut roots = RootCertStore::empty();
    roots.add(issuer.certificate.der().clone())?;
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots);
    let mut tls = match case.algorithm() {
        None => builder.with_no_client_auth(),
        Some(algorithm) => {
            let (certificate, key) = issuer.leaf(
                &format!("xx/bench/site/{number}"),
                Vec::new(),
                ExtendedKeyUsagePurpose::ClientAuth,
                algorithm,
            )?;
            builder.with_client_auth_cert(vec![certificate], key)?
        }
    };
    let store = Arc::new(Counting {
        inner: ClientSessionMemoryCache::new(4),
        stored: AtomicU64::new(0),
        used: used.clone(),
    });
    tls.resumption = Resumption::store(store.clone());
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(Arc::new(transport()));
    Ok(Device { config, store })
}

/// Every device connects once, waits for its ticket, sends two voice
/// frames, counting the second, and closes.
async fn round(
    devices: &Arc<Vec<Device>>,
    endpoints: &[Endpoint],
    address: SocketAddr,
    concurrency: usize,
) -> Result<(), Failure> {
    let limit = Arc::new(Semaphore::new(concurrency));
    let mut tasks = Vec::with_capacity(devices.len());
    for number in 0..devices.len() {
        let permit = limit.clone().acquire_owned().await?;
        let devices = devices.clone();
        let endpoint = endpoints[number % endpoints.len()].clone();
        tasks.push(tokio::spawn(async move {
            let device = &devices[number];
            let stored = device.store.stored.load(Ordering::Relaxed);
            let connecting = endpoint.connect_with(device.config.clone(), address, "localhost")?;
            let started = Instant::now();
            let connection = connecting.await?;
            let took = started.elapsed().as_micros() as u64;
            SLOW.fetch_add(u64::from(took > 5_000), Ordering::Relaxed);
            TOOK.fetch_add(took, Ordering::Relaxed);
            TIMES.lock().expect("times").push(took);
            // The ticket arrives just after the handshake, a new one after
            // a resumed handshake too.
            let waiting = Instant::now();
            let deadline = waiting + Duration::from_secs(2);
            while device.store.stored.load(Ordering::Relaxed) == stored && Instant::now() < deadline
            {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            if device.store.stored.load(Ordering::Relaxed) == stored {
                TICKET_LATE.fetch_add(1, Ordering::Relaxed);
            } else {
                TICKET.fetch_add(waiting.elapsed().as_micros() as u64, Ordering::Relaxed);
            }
            let stats = connection.stats();
            LOST.fetch_add(stats.path.lost_packets, Ordering::Relaxed);
            SENT.fetch_add(stats.path.sent_packets, Ordering::Relaxed);
            UP_BYTES.fetch_add(stats.udp_tx.bytes, Ordering::Relaxed);
            UP_DATAGRAMS.fetch_add(stats.udp_tx.datagrams, Ordering::Relaxed);
            DOWN_BYTES.fetch_add(stats.udp_rx.bytes, Ordering::Relaxed);
            DOWN_DATAGRAMS.fetch_add(stats.udp_rx.datagrams, Ordering::Relaxed);
            // Two voice frames, each once its bytes have left; only the
            // second counts, as the first takes the acknowledgements still
            // waiting from the handshake along, and only if it left alone
            // (an acknowledgement inside its packet rides along).
            for frame in 0..2 {
                let before = connection.stats().udp_tx;
                connection.send_datagram(bytes::Bytes::from_static(&VOICE_PAYLOAD))?;
                let deadline = Instant::now() + Duration::from_secs(2);
                while connection.stats().udp_tx.bytes < before.bytes + VOICE_PAYLOAD.len() as u64
                    && Instant::now() < deadline
                {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                let after = connection.stats().udp_tx;
                if frame == 0 {
                    continue;
                }
                let sent = after.bytes - before.bytes;
                if after.datagrams == before.datagrams + 1
                    && (VOICE_PAYLOAD.len()..=2 * VOICE_PAYLOAD.len()).contains(&(sent as usize))
                {
                    VOICE_BYTES.fetch_add(sent, Ordering::Relaxed);
                    VOICE_DATAGRAMS.fetch_add(1, Ordering::Relaxed);
                } else {
                    VOICE_SKIPPED.fetch_add(1, Ordering::Relaxed);
                }
            }
            connection.close(0u32.into(), b"");
            drop(permit);
            Ok::<(), Failure>(())
        }));
    }
    for task in tasks {
        task.await??;
    }
    Ok(())
}

async fn measure(
    case: Case,
    count: usize,
    concurrency: usize,
    key_exchange: KeyExchange,
) -> Result<(), Failure> {
    let issuer = Issuer::new()?;
    let relay = relay(&issuer, case)?;
    let used = Arc::new(AtomicU64::new(0));
    let provider = moqt_quic::provider(key_exchange);
    let devices: Vec<Device> = (0..count)
        .map(|number| device(&issuer, case, number, &used, &provider))
        .collect::<Result<_, _>>()?;
    let devices = Arc::new(devices);
    let endpoints: Vec<Endpoint> = (0..4)
        .map(|_| Endpoint::client(([127, 0, 0, 1], 0).into()))
        .collect::<Result<_, _>>()?;

    for label in ["full", "resumed"] {
        tokio::time::sleep(Duration::from_millis(200)).await;
        for counter in [
            &LOST,
            &SENT,
            &SLOW,
            &TOOK,
            &TICKET,
            &TICKET_LATE,
            &UP_BYTES,
            &UP_DATAGRAMS,
            &DOWN_BYTES,
            &DOWN_DATAGRAMS,
            &VOICE_BYTES,
            &VOICE_DATAGRAMS,
            &VOICE_SKIPPED,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
        TIMES.lock().expect("times").clear();
        let used_before = used.load(Ordering::Relaxed);
        let handshakes_before = relay.handshakes.load(Ordering::Relaxed);
        let identity_before = relay.with_identity.load(Ordering::Relaxed);
        let cpu_before = relay.cpu_ns.load(Ordering::Relaxed);
        let started = Instant::now();
        round(&devices, &endpoints, relay.address, concurrency).await?;
        // Let the relay finish the closes and update its CPU figure.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let elapsed = started.elapsed().as_secs_f64() - 0.1;
        let handshakes = relay.handshakes.load(Ordering::Relaxed) - handshakes_before;
        let cpu = (relay.cpu_ns.load(Ordering::Relaxed) - cpu_before) as f64;
        let mut times = TIMES.lock().expect("times");
        times.sort_unstable();
        // The device's figures are a device connect's: every device that
        // connected, the same as the handshake times.
        let connected = times.len().max(1) as u64;
        let per = |counter: &AtomicU64| counter.load(Ordering::Relaxed) as f64 / connected as f64;
        let tickets = connected - TICKET_LATE.load(Ordering::Relaxed).min(connected);
        println!(
            "RESULT case={} key_exchange={key_exchange} round={label} devices={count} handshakes={handshakes} \
             with_identity={} tickets_used={} relay_us_per_handshake={:.1} handshakes_per_s={:.0} \
             lost_packets={} sent_packets={} slow_over_5ms={} mean_handshake_us={} mean_ticket_wait_us={} \
             tickets_late={} \
             handshake_p50_us={} p90_us={} p99_us={} max_us={} up_bytes={:.0} up_datagrams={:.2} \
             down_bytes={:.0} down_datagrams={:.2} voice_bytes_per_datagram={:.1} voice_skipped={}",
            case.name(),
            relay.with_identity.load(Ordering::Relaxed) - identity_before,
            used.load(Ordering::Relaxed) - used_before,
            cpu / handshakes.max(1) as f64 / 1e3,
            handshakes as f64 / elapsed,
            LOST.load(Ordering::Relaxed),
            SENT.load(Ordering::Relaxed),
            SLOW.load(Ordering::Relaxed),
            TOOK.load(Ordering::Relaxed) / connected,
            TICKET.load(Ordering::Relaxed) / tickets.max(1),
            TICKET_LATE.load(Ordering::Relaxed),
            percentile(&times, 0.5),
            percentile(&times, 0.9),
            percentile(&times, 0.99),
            times.last().copied().unwrap_or(0),
            per(&UP_BYTES),
            per(&UP_DATAGRAMS),
            per(&DOWN_BYTES),
            per(&DOWN_DATAGRAMS),
            VOICE_BYTES.load(Ordering::Relaxed) as f64
                / VOICE_DATAGRAMS.load(Ordering::Relaxed).max(1) as f64,
            VOICE_SKIPPED.load(Ordering::Relaxed),
        );
        times.clear();
    }
    Ok(())
}

fn main() -> Result<(), Failure> {
    let mut devices = 5000usize;
    let mut concurrency = 16usize;
    let mut runs = 1usize;
    let mut key_exchange = KeyExchange::P256;
    let mut cases = vec![Case::None, Case::P256, Case::Ed25519];
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    for pair in arguments.chunks(2) {
        let value = pair.get(1).ok_or("missing value")?;
        match pair[0].as_str() {
            "--devices" => devices = value.parse::<usize>()?.max(1),
            "--concurrency" => concurrency = value.parse::<usize>()?.max(1),
            "--runs" => runs = value.parse()?,
            "--key-exchange" => key_exchange = value.parse()?,
            "--cases" => {
                cases = value
                    .split(',')
                    .map(|name| {
                        [Case::None, Case::P256, Case::Ed25519]
                            .into_iter()
                            .find(|case| case.name() == name)
                            .ok_or_else(|| format!("no case {name}: none, p256 or ed25519"))
                    })
                    .collect::<Result<_, _>>()?
            }
            other => return Err(format!("unknown option {other}").into()),
        }
    }
    let runtime = tokio::runtime::Runtime::new()?;
    for _ in 0..runs {
        for &case in &cases {
            runtime.block_on(measure(case, devices, concurrency, key_exchange))?;
        }
    }
    Ok(())
}
