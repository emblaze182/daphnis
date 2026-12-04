//! Load test of FETCH at the MoQT relay: many devices fetch one
//! firmware image at once while calls carry voice through the same relay.
//!
//! The relay runs on one thread of its own, and its CPU time is read from
//! that thread. A firmware server announces the image's namespace and
//! answers FETCH from memory; the image is `--image` bytes in chunks of
//! `--chunk`, one group per chunk. `--calls` voice tracks run through the
//! relay, one datagram every 20 ms each, publisher and subscriber on a
//! thread of their own. After `--baseline` seconds of voice alone, every
//! device fetches the whole image at once; the run ends when all have it.
//!
//! Usage: moqt-fetch-load [--devices N] [--image BYTES] [--chunk BYTES]
//!                        [--calls N] [--baseline S] [--device-threads N]
//!                        [--fetch-streams N] [--cache 0|1] [--buffer BYTES]
//!                        [--window BYTES] [--read-rate BYTES] [--stalled N]
//!                        [--give-up S] [--give-back MS]
//!
//! `--window` gives every device that receive window per stream, as a
//! device's QUIC stack would (64 KB, say); zero keeps `quinn`'s own.
//! `--read-rate` makes every device read at most that many bytes a second,
//! as a device that keeps its uplink free would; zero reads at once.
//! `--stalled` adds that many devices that start their FETCH 200 ms before
//! the others and then never read, as a device that stops without
//! cancelling would. `--give-up` ends an update that has not finished
//! after that many seconds, and the RESULT line says how far it got.
//!
//! Prints one RESULT line: how long the update took, and each device's
//! time to its whole image; the relay's CPU during the update; the bytes
//! it sent; how often it fetched from the server; and voice latency
//! before and during the update.

use moqt::session::Role;
use moqt::{
    FetchItem, FetchKind, FetchObject, Location, Message, Namespace, ObjectContent, ObjectDatagram,
    Parameters,
};
use moqt_quic::{client_config, server_config, transport, Request, Session};
use moqt_relay::rules::Pattern;
use moqt_relay::{Limits, Relay, Stats};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::{Endpoint, EndpointConfig, TokioRuntime};
use socket2::{Domain, Socket, Type};
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type Failure = Box<dyn std::error::Error + Send + Sync>;

const PACKET_INTERVAL: Duration = Duration::from_millis(20);
const CALL_ALIAS: u64 = 1;

#[derive(Clone, Copy)]
struct Options {
    devices: usize,
    image: usize,
    chunk: usize,
    calls: usize,
    baseline: u64,
    device_threads: usize,
    fetch_streams: u32,
    cache: bool,
    buffer: usize,
    /// Each device's receive window per stream; zero keeps the default.
    window: u32,
    /// Bytes a second each device reads at most; zero reads at once.
    read_rate: u64,
    /// Devices that start a FETCH and never read.
    stalled: usize,
    /// Seconds after which the update is given up.
    give_up: u64,
    /// The relay's `Limits::fetch_give_back` in ms.
    give_back: u64,
}

/// Where the run is: setting up, voice alone, the update, done.
const SETUP: u8 = 0;
const BASELINE: u8 = 1;
const UPDATE: u8 = 2;
const DONE: u8 = 3;

struct Shared {
    epoch: Instant,
    phase: AtomicU8,
    /// Devices connected, and devices with the whole image.
    connected: AtomicU64,
    fetched: AtomicU64,
    failed: AtomicU64,
    /// Calls whose subscriber holds its subscription.
    calls_ready: AtomicU64,
    /// The relay's thread CPU and figures, refreshed every few ms.
    relay: Mutex<(Duration, Stats)>,
    /// Each device's time to its whole image, in ms.
    times: Mutex<Vec<u32>>,
    /// Voice latencies in µs, before the update and during it.
    voice: Mutex<(Vec<u32>, Vec<u32>)>,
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

/// A loopback UDP socket with the given buffers. Going above the system
/// limit needs the NET_ADMIN capability, which the build container has.
fn socket(buffer: usize) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    let address: SocketAddr = ([127, 0, 0, 1], 0).into();
    socket.bind(&address.into())?;
    let socket: UdpSocket = socket.into();
    if buffer > 0 {
        for option in BUFFERS {
            let value = buffer as libc::c_int;
            // SAFETY: the pointer and length describe `value`, which
            // outlives the call.
            let result = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    option,
                    (&value as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if result != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    Ok(socket)
}

fn limits() -> Result<quinn::TransportConfig, Failure> {
    transport(16, 16, Duration::from_secs(60), None)
}

fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

fn endpoint(buffer: usize) -> Result<Endpoint, Failure> {
    Ok(Endpoint::new(
        EndpointConfig::default(),
        None,
        socket(buffer)?,
        Arc::new(TokioRuntime),
    )?)
}

async fn connect(
    endpoint: &Endpoint,
    relay: SocketAddr,
    certificate: &CertificateDer<'static>,
    window: u32,
) -> Result<Session, Failure> {
    let mut roots = RootCertStore::empty();
    roots.add(certificate.clone())?;
    let mut transport = limits()?;
    if window > 0 {
        transport.stream_receive_window(window.into());
    }
    let config = client_config(roots, transport)?;
    let connection = endpoint.connect_with(config, relay, "localhost")?.await?;
    Ok(Session::start(connection, Role::Client, vec![]).await?)
}

fn image_namespace() -> Namespace {
    Namespace::new(["fw", "model-a"])
}

fn chunks(options: Options) -> u64 {
    options.image.div_ceil(options.chunk) as u64
}

/// Answers one FETCH from the image in memory.
async fn serve(request: Request, image: Arc<Vec<u8>>, chunk: usize) -> Result<(), Failure> {
    let Message::Fetch {
        kind: FetchKind::Standalone { start, end, .. },
        ..
    } = request.message.clone()
    else {
        return Ok(());
    };
    let total = image.len().div_ceil(chunk) as u64;
    let last = (if end.object == 0 {
        end.group + 1
    } else {
        end.group
    })
    .min(total);
    if last <= start.group {
        let past = moqt_quic::refusal(moqt::request_error::INVALID_RANGE, "past the end");
        request.reject(past).await?;
        return Ok(());
    }
    // Through group `last - 1`, whole; the track ends there only if that
    // is its last chunk.
    let end = Location {
        group: last - 1,
        object: 0,
    };
    let mut writer = request
        .accept_fetch(last == total, end, Parameters::default(), vec![])
        .await?;
    for group in start.group..last {
        let from = group as usize * chunk;
        let payload = &image[from..(from + chunk).min(image.len())];
        let object = FetchItem::Object(FetchObject {
            group,
            subgroup: Some(0),
            object: 0,
            priority: 128,
            properties: None,
            payload,
        });
        writer.write(&object).await?;
    }
    writer.finish();
    Ok(())
}

/// The firmware server: announces the image and answers every FETCH.
async fn firmware_server(session: Session, options: Options) -> Result<(), Failure> {
    let image: Arc<Vec<u8>> = Arc::new((0..options.image).map(|at| (at % 251) as u8).collect());
    let _announced = session
        .publish_namespace(image_namespace(), Parameters::default())
        .await?;
    while let Ok(incoming) = session.accept_request().await {
        let image = image.clone();
        tokio::task::spawn_local(async move {
            if let Ok(Some(request)) = incoming.request().await {
                let _ = serve(request, image, options.chunk).await;
            }
        });
    }
    Ok(())
}

fn call_namespace(number: usize) -> Namespace {
    Namespace::new(["rs", "load", &format!("call{number}")])
}

/// One call's publisher: announces, accepts the relay's subscription, sends
/// voice with its send time.
async fn speaker(number: usize, shared: Arc<Shared>, session: Session) -> Result<(), Failure> {
    let _announced = session
        .publish_namespace(call_namespace(number), Parameters::default())
        .await?;
    let request = session.accept_request().await?.request().await?;
    let request = request.ok_or("no SUBSCRIBE from the relay")?;
    let accepted = Message::SubscribeOk {
        track_alias: CALL_ALIAS,
        parameters: Parameters::default(),
        properties: vec![],
    };
    let _subscription = request.accept(accepted).await?;
    let mut tick = tokio::time::interval(PACKET_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut payload = vec![0x55u8; 120];
    let mut group = 0;
    while shared.phase.load(Ordering::Relaxed) != DONE {
        tick.tick().await;
        let now = shared.epoch.elapsed().as_nanos() as u64;
        payload[..8].copy_from_slice(&now.to_be_bytes());
        let _ = session.send_object(&ObjectDatagram {
            track_alias: CALL_ALIAS,
            group,
            object: 0,
            priority: None,
            properties: None,
            end_of_group: false,
            content: ObjectContent::Payload(&payload),
        });
        group += 1;
    }
    Ok(())
}

/// One call's listener: subscribes and records the latency of what comes.
async fn listener(number: usize, shared: Arc<Shared>, session: Session) -> Result<(), Failure> {
    let waiting = Parameters {
        rendezvous_timeout: Some(30_000),
        ..Parameters::default()
    };
    let _subscription = session
        .subscribe(call_namespace(number), b"audio".to_vec(), waiting)
        .await?;
    shared.calls_ready.fetch_add(1, Ordering::Relaxed);
    loop {
        let phase = shared.phase.load(Ordering::Relaxed);
        if phase == DONE {
            return Ok(());
        }
        let read = tokio::time::timeout(Duration::from_millis(100), session.read_datagram());
        let Ok(datagram) = read.await else { continue };
        let datagram = datagram?;
        let object = ObjectDatagram::decode(&datagram)?;
        let ObjectContent::Payload(payload) = object.content else {
            continue;
        };
        let mut sent = [0u8; 8];
        sent.copy_from_slice(&payload[..8]);
        let now = shared.epoch.elapsed().as_nanos() as u64;
        let micros = (now.saturating_sub(u64::from_be_bytes(sent)) / 1000).min(u64::from(u32::MAX));
        let mut voice = shared.voice.lock().expect("no panic holds it");
        match shared.phase.load(Ordering::Relaxed) {
            BASELINE => voice.0.push(micros as u32),
            UPDATE => voice.1.push(micros as u32),
            _ => {}
        }
    }
}

/// How much earlier the stalled devices start their FETCH than the others.
const STALLED_HEAD_START: Duration = Duration::from_millis(200);

/// A device that starts its FETCH with the update and never reads, holding
/// it until the run ends.
async fn stalled_device(shared: Arc<Shared>, options: Options, session: Session) {
    while shared.phase.load(Ordering::Relaxed) < UPDATE {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let kind = FetchKind::Standalone {
        namespace: image_namespace(),
        name: b"2.4.1".to_vec(),
        start: Location::default(),
        end: Location {
            group: chunks(options) - 1,
            object: 0,
        },
    };
    let fetch = session.fetch(kind, Parameters::default()).await;
    while shared.phase.load(Ordering::Relaxed) < DONE {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(fetch);
}

/// One device: waits for the update, fetches the whole image, checks its
/// length.
async fn device(shared: Arc<Shared>, options: Options, session: Session) {
    while shared.phase.load(Ordering::Relaxed) < UPDATE {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    if options.stalled > 0 {
        tokio::time::sleep(STALLED_HEAD_START).await;
    }
    let started = Instant::now();
    let kind = FetchKind::Standalone {
        namespace: image_namespace(),
        name: b"2.4.1".to_vec(),
        start: Location::default(),
        end: Location {
            group: chunks(options) - 1,
            object: 0,
        },
    };
    let whole = async {
        let mut fetch = session.fetch(kind, Parameters::default()).await.ok()?;
        let mut bytes = 0;
        let mut reading_since = None;
        while let Some(item) = fetch.next().await.ok()? {
            let reading_since = *reading_since.get_or_insert_with(Instant::now);
            if let FetchItem::Object(object) = item {
                bytes += object.payload.len();
            }
            if options.read_rate > 0 {
                // Keep to the rate from the first object on, so a device
                // that waited for its turn does not catch up at full speed.
                let due = Duration::from_secs_f64(bytes as f64 / options.read_rate as f64);
                if let Some(wait) = due.checked_sub(reading_since.elapsed()) {
                    tokio::time::sleep(wait).await;
                }
            }
        }
        (bytes == options.image).then_some(())
    };
    match whole.await {
        Some(()) => {
            let millis = started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
            shared.times.lock().expect("no panic holds it").push(millis);
            shared.fetched.fetch_add(1, Ordering::Relaxed);
        }
        None => {
            shared.failed.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn percentile(sorted: &[u32], wanted: f64) -> u32 {
    match sorted.len() {
        0 => 0,
        count => sorted[((count - 1) as f64 * wanted) as usize],
    }
}

fn main() -> Result<(), Failure> {
    let mut options = Options {
        devices: 1000,
        image: 3 << 20,
        chunk: 4000,
        calls: 50,
        baseline: 5,
        device_threads: 4,
        fetch_streams: 64,
        cache: true,
        buffer: 8 * 1024 * 1024,
        window: 0,
        read_rate: 0,
        stalled: 0,
        give_up: 1800,
        give_back: 10,
    };
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    for pair in arguments.chunks(2) {
        let value = pair.get(1).ok_or("missing value")?;
        match pair[0].as_str() {
            "--devices" => options.devices = value.parse()?,
            "--image" => options.image = value.parse()?,
            "--chunk" => options.chunk = value.parse::<usize>()?.max(1),
            "--calls" => options.calls = value.parse()?,
            "--baseline" => options.baseline = value.parse()?,
            "--device-threads" => options.device_threads = value.parse::<usize>()?.max(1),
            "--fetch-streams" => options.fetch_streams = value.parse()?,
            "--cache" => options.cache = value.parse::<u8>()? != 0,
            "--buffer" => options.buffer = value.parse()?,
            "--window" => options.window = value.parse()?,
            "--read-rate" => options.read_rate = value.parse()?,
            "--stalled" => options.stalled = value.parse()?,
            "--give-up" => options.give_up = value.parse()?,
            "--give-back" => options.give_back = value.parse()?,
            other => return Err(format!("unknown option {other}").into()),
        }
    }
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let certificate = CertificateDer::from(generated.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
    let shared = Arc::new(Shared {
        epoch: Instant::now(),
        phase: AtomicU8::new(SETUP),
        connected: AtomicU64::new(0),
        fetched: AtomicU64::new(0),
        failed: AtomicU64::new(0),
        calls_ready: AtomicU64::new(0),
        relay: Mutex::new((Duration::ZERO, Stats::default())),
        times: Mutex::new(Vec::new()),
        voice: Mutex::new((Vec::new(), Vec::new())),
    });

    // The relay, alone on its thread.
    let (address_tx, address_rx) = std::sync::mpsc::channel();
    let relay_shared = shared.clone();
    let relay_certificate = certificate.clone();
    std::thread::Builder::new()
        .name("relay".into())
        .spawn(move || -> Result<(), Failure> {
            let config = server_config(vec![relay_certificate], key, limits()?)?;
            let runtime = runtime()?;
            tokio::task::LocalSet::new().block_on(&runtime, async move {
                let endpoint = Endpoint::new(
                    EndpointConfig::default(),
                    Some(config),
                    socket(options.buffer)?,
                    Arc::new(TokioRuntime),
                )?;
                let relay = Relay::with_limits(Limits {
                    fetch_streams: options.fetch_streams,
                    fetch_give_back: Duration::from_millis(options.give_back),
                    ..Limits::default()
                });
                if options.cache {
                    relay.set_cache(vec![Pattern::of("fw/**")?]);
                }
                address_tx.send(endpoint.local_addr()?)?;
                let sampled = relay.clone();
                tokio::task::spawn_local(async move {
                    let mut tick = tokio::time::interval(Duration::from_millis(5));
                    loop {
                        tick.tick().await;
                        let sample = (thread_cpu(), sampled.stats());
                        *relay_shared.relay.lock().expect("no panic holds it") = sample;
                    }
                });
                relay.serve(endpoint).await;
                Ok(())
            })
        })?;
    let relay = address_rx.recv()?;

    // The firmware server and the calls, on a thread of their own.
    let calls_shared = shared.clone();
    let calls_certificate = certificate.clone();
    std::thread::Builder::new()
        .name("server-and-calls".into())
        .spawn(move || -> Result<(), Failure> {
            let runtime = runtime()?;
            tokio::task::LocalSet::new().block_on(&runtime, async move {
                let endpoint = endpoint(options.buffer)?;
                let server = connect(&endpoint, relay, &calls_certificate, 0).await?;
                tokio::task::spawn_local(firmware_server(server, options));
                let mut tasks = Vec::new();
                for number in 0..options.calls {
                    let speaking = connect(&endpoint, relay, &calls_certificate, 0).await?;
                    let listening = connect(&endpoint, relay, &calls_certificate, 0).await?;
                    tasks.push(tokio::task::spawn_local(speaker(
                        number,
                        calls_shared.clone(),
                        speaking,
                    )));
                    tasks.push(tokio::task::spawn_local(listener(
                        number,
                        calls_shared.clone(),
                        listening,
                    )));
                }
                for task in tasks {
                    task.await??;
                }
                Ok(())
            })
        })?;

    // The devices, spread over their threads.
    let mut threads = Vec::new();
    for thread in 0..options.device_threads {
        let device_shared = shared.clone();
        let device_certificate = certificate.clone();
        threads.push(
            std::thread::Builder::new()
                .name(format!("devices-{thread}"))
                .spawn(move || -> Result<(), Failure> {
                    runtime()?.block_on(async move {
                        let endpoint = endpoint(options.buffer)?;
                        let mut tasks = Vec::new();
                        let everyone = options.devices + options.stalled;
                        for number in (thread..everyone).step_by(options.device_threads) {
                            let session =
                                connect(&endpoint, relay, &device_certificate, options.window)
                                    .await?;
                            device_shared.connected.fetch_add(1, Ordering::Relaxed);
                            if number < options.stalled {
                                tasks.push(tokio::spawn(stalled_device(
                                    device_shared.clone(),
                                    options,
                                    session,
                                )));
                            } else {
                                tasks.push(tokio::spawn(device(
                                    device_shared.clone(),
                                    options,
                                    session,
                                )));
                            }
                        }
                        for task in tasks {
                            task.await?;
                        }
                        Ok(())
                    })
                })?,
        );
    }

    let setup = Instant::now();
    while shared.connected.load(Ordering::Relaxed) < (options.devices + options.stalled) as u64
        || shared.calls_ready.load(Ordering::Relaxed) < options.calls as u64
    {
        if setup.elapsed() > Duration::from_secs(300) {
            return Err("setup took too long".into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let setup_seconds = setup.elapsed().as_secs_f64();
    shared.phase.store(BASELINE, Ordering::Relaxed);
    std::thread::sleep(Duration::from_secs(options.baseline));

    let sample = || *shared.relay.lock().expect("no panic holds it");
    let (cpu_before, stats_before) = sample();
    let started = Instant::now();
    shared.phase.store(UPDATE, Ordering::Relaxed);
    while shared.fetched.load(Ordering::Relaxed) + shared.failed.load(Ordering::Relaxed)
        < options.devices as u64
    {
        if started.elapsed() > Duration::from_secs(options.give_up) {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let update_seconds = started.elapsed().as_secs_f64();
    // The sampler runs every 5 ms: wait for one after the end.
    std::thread::sleep(Duration::from_millis(20));
    let (cpu_after, stats_after) = sample();
    shared.phase.store(DONE, Ordering::Relaxed);
    let gave_up = shared.fetched.load(Ordering::Relaxed) + shared.failed.load(Ordering::Relaxed)
        < options.devices as u64;
    if !gave_up {
        for thread in threads {
            thread.join().expect("device thread")?;
        }
    }

    let relay_cpu = (cpu_after - cpu_before).as_secs_f64();
    let mut times = shared.times.lock().expect("no panic holds it").clone();
    times.sort_unstable();
    let (mut before, mut during) = shared.voice.lock().expect("no panic holds it").clone();
    before.sort_unstable();
    during.sort_unstable();
    let fetched = shared.fetched.load(Ordering::Relaxed);
    let sent_mb = (fetched as f64) * options.image as f64 / 1e6;
    let ms = |micros: u32| f64::from(micros) / 1000.0;
    let expected_during = options.calls as f64 * update_seconds / PACKET_INTERVAL.as_secs_f64();
    println!(
        "RESULT give_back_ms={} devices={} stalled={} read_rate={} image={} chunk={} window={} calls={} fetch_streams={} cache={} setup_s={setup_seconds:.1} \
         update_s={update_seconds:.2} gave_up={} fetched={fetched} failed={} \
         device_p50_s={:.2} device_p99_s={:.2} device_max_s={:.2} \
         relay_cpu_s={relay_cpu:.2} relay_cores={:.2} relay_us_per_mb={:.0} sent_mb={sent_mb:.0} \
         fetches={} forwarded={} hits={} fills={} cache_bytes={} too_slow={} given_back={} \
         voice_before_p50_ms={:.2} voice_before_p99_ms={:.2} voice_before_max_ms={:.2} \
         voice_during_p50_ms={:.2} voice_during_p99_ms={:.2} voice_during_max_ms={:.2} \
         voice_during_delivered={:.3}",
        options.give_back,
        options.devices,
        options.stalled,
        options.read_rate,
        options.image,
        options.chunk,
        options.window,
        options.calls,
        options.fetch_streams,
        u8::from(options.cache),
        u8::from(gave_up),
        shared.failed.load(Ordering::Relaxed),
        f64::from(percentile(&times, 0.5)) / 1000.0,
        f64::from(percentile(&times, 0.99)) / 1000.0,
        f64::from(percentile(&times, 1.0)) / 1000.0,
        relay_cpu / update_seconds,
        relay_cpu * 1e6 / sent_mb.max(1e-9),
        stats_after.fetches - stats_before.fetches,
        stats_after.fetches_forwarded - stats_before.fetches_forwarded,
        stats_after.fetch_cache_hits - stats_before.fetch_cache_hits,
        stats_after.fetch_fills - stats_before.fetch_fills,
        stats_after.fetch_cache_bytes,
        stats_after.fetches_too_slow - stats_before.fetches_too_slow,
        stats_after.fetch_turns_given_back - stats_before.fetch_turns_given_back,
        ms(percentile(&before, 0.5)),
        ms(percentile(&before, 0.99)),
        ms(percentile(&before, 1.0)),
        ms(percentile(&during, 0.5)),
        ms(percentile(&during, 0.99)),
        ms(percentile(&during, 1.0)),
        during.len() as f64 / expected_during.max(1.0),
    );
    std::process::exit(0);
}

/// The options that set the receive and send buffers: on Linux above the
/// system's limit (the test container has `CAP_NET_ADMIN`), elsewhere
/// within it.
#[cfg(target_os = "linux")]
const BUFFERS: [libc::c_int; 2] = [libc::SO_RCVBUFFORCE, libc::SO_SNDBUFFORCE];
#[cfg(not(target_os = "linux"))]
const BUFFERS: [libc::c_int; 2] = [libc::SO_RCVBUF, libc::SO_SNDBUF];
