//! Renewal over MoQT through the relays.
//!
//! The requester publishes one object, its PKCS#10 request in an envelope
//! that proves its current key (`moqt_location::envelope`), on the
//! track `cert-request` of its own namespace, and waits on `cert` of the same
//! namespace for one object: 0 and the certificate, or 1 and the reason.
//! The issuer service watches its prefixes at a core relay for the
//! `cert-request` tracks alone. Relays that find devices through location
//! servers pass a watch on to each other, core by core, so one request may
//! be heard at each of them: the first hearing is answered, no other.

use crate::Enrollment;
use moqt::{publish_done, request_error, Message, Namespace, ObjectContent, Parameters};
pub use moqt_location::renewal::{renew_over, ANSWER, RELAY_NAMESPACE, REQUEST};
use moqt_location::renewal::{send_one, WAIT};
use moqt_quic::{refusal, unreached, Session};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::spawn_local;

/// The name a namespace stands for: its fields joined by `/`, as a
/// device's name is.
pub fn name_of(namespace: &Namespace) -> Option<String> {
    let fields: Vec<&str> = namespace
        .fields()
        .iter()
        .map(|field| std::str::from_utf8(field).ok())
        .collect::<Option<_>>()?;
    Some(fields.join("/"))
}

/// Serves renewals on a session to a core relay until it ends: watches
/// each prefix for `cert-request` tracks, checks and signs each request,
/// and answers on the requester's `cert`. `place` names the relay, for the
/// clone check. Must run inside a `tokio::task::LocalSet`.
pub async fn serve_renewals(
    session: Session,
    prefixes: Vec<Namespace>,
    enrollment: Arc<Enrollment>,
    place: String,
) -> Result<(), moqt_quic::Error> {
    let mut _watches = Vec::new();
    for prefix in prefixes {
        let only_requests = Parameters {
            track_name: Some(REQUEST.to_vec()),
            ..Parameters::default()
        };
        _watches.push(session.subscribe_tracks(prefix, only_requests).await?);
    }
    // The requests taken, by the alias the relay gave them.
    let taken: Rc<RefCell<HashMap<u64, Namespace>>> = Rc::default();
    let next_alias = Rc::new(std::cell::Cell::new(1u64));
    let accepting = {
        let (session, taken) = (session.clone(), taken.clone());
        async move {
            loop {
                let incoming = session.accept_request().await?;
                let Ok(Some(request)) = incoming.request().await else {
                    continue;
                };
                let namespace = match &request.message {
                    Message::Publish {
                        namespace, name, ..
                    } if name.as_slice() == REQUEST => namespace.clone(),
                    _ => {
                        let not_here = refusal(request_error::NOT_SUPPORTED, "only cert-request");
                        let _ = request.reject(not_here).await;
                        continue;
                    }
                };
                let taken = taken.clone();
                spawn_local(async move {
                    if let Ok(mut subscription) = request.accept_publish().await {
                        let alias = subscription.track_alias;
                        taken.borrow_mut().insert(alias, namespace);
                        // Held until its one object came, or the wait is over.
                        let _ = tokio::time::timeout(WAIT, subscription.done()).await;
                        taken.borrow_mut().remove(&alias);
                    }
                });
            }
            #[allow(unreachable_code)]
            Ok::<(), moqt_quic::Error>(())
        }
    };
    let streams = async {
        loop {
            let mut stream = session.accept_subgroup().await?;
            let (session, taken, enrollment, place, next_alias) = (
                session.clone(),
                taken.clone(),
                enrollment.clone(),
                place.clone(),
                next_alias.clone(),
            );
            spawn_local(async move {
                let alias = stream.header.track_alias;
                // The stream may come a moment before the request is noted.
                let mut namespace = None;
                for _ in 0..100 {
                    namespace = taken.borrow().get(&alias).cloned();
                    if namespace.is_some() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                let Some(namespace) = namespace else {
                    return;
                };
                let Ok(Ok(Some(received))) = tokio::time::timeout(WAIT, stream.next()).await else {
                    return;
                };
                let ObjectContent::Payload(request) = received.object.content else {
                    return;
                };
                if enrollment.heard_before(request) {
                    return;
                }
                let reply = match name_of(&namespace) {
                    Some(name) => match renew(&enrollment, &name, request, &place) {
                        Ok(issued) => {
                            moqt_quic::esay!("renewed {} through {place}", issued.name);
                            [&[0u8][..], &issued.certificate].concat()
                        }
                        Err(why) => {
                            moqt_quic::esay!("renewal of {name} through {place} refused: {why}");
                            [&[1u8][..], why.as_bytes()].concat()
                        }
                    },
                    None => [&[1u8][..], b"namespace is no name"].concat(),
                };
                // Given back before the answer goes out: another request may
                // need it.
                drop(stream);
                answer(&session, namespace, &reply, &next_alias).await;
            });
        }
        #[allow(unreachable_code)]
        Ok::<(), moqt_quic::Error>(())
    };
    tokio::select! {
        result = accepting => result,
        result = streams => result,
    }
}

/// A device's renewal, or a server's under `.relay/<role>/<name>`.
fn renew(
    enrollment: &Enrollment,
    name: &str,
    request: &[u8],
    place: &str,
) -> Result<crate::Issued, String> {
    match name.split_once('/') {
        Some((RELAY_NAMESPACE, server)) => {
            let (role, server) = server
                .split_once('/')
                .ok_or("a server renews under .relay/<role>/<name>")?;
            let role = device_auth::ServerRole::from_label(role)
                .filter(|role| moqt_location::renewal::renews_over_moqt(*role))
                .ok_or("no role that renews over MoQT")?;
            enrollment.renew_server(role, server, request, place)
        }
        _ => enrollment.renew(name, request, place),
    }
}

/// Publishes the answer on the requester's `cert`, which it waits on. A
/// requester whose wait has not reached the relay yet is tried again.
async fn answer(
    session: &Session,
    namespace: Namespace,
    reply: &[u8],
    next_alias: &std::cell::Cell<u64>,
) {
    for _ in 0..3 {
        let alias = next_alias.get();
        next_alias.set(alias + 1);
        match send_one(session, namespace.clone(), ANSWER, alias, reply).await {
            Ok(publication) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let _ = publication.done(publish_done::TRACK_ENDED, 1, "").await;
                return;
            }
            Err(moqt_quic::Error::Refused(error)) if error.code == request_error::UNINTERESTED => {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            Err(_) => return,
        }
    }
}

/// How long one try to reach a relay may take, handshake and SETUP: with
/// quinn's first resend after about 1 s, room for one lost Initial and a
/// few round trips. A relay that is away gives no refusal, only silence.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// The wait before a core is connected to again after a watch that stood,
/// or after no answer. Doubled each time the relay answers and no watch
/// stands, up to the longest.
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(60);
/// A watch that lasted this long stood.
const STOOD: Duration = Duration::from_secs(10);
/// How many requests a core may hand over at once: the others wait there.
const REQUESTS: u32 = 8;
/// How many streams it may have open. Each request brings one, and a relay
/// drops what finds none free and tells nobody. So more than the requests:
/// a stream may still be read when the request it came for is over.
const STREAMS: u32 = 64;

/// A core relay the issuer service watches, shared by the tasks that watch
/// its cores.
struct Watched {
    enrollment: Arc<Enrollment>,
    /// The issuer service's own name.
    name: String,
    relay: String,
    address: SocketAddr,
    prefixes: Vec<Namespace>,
    /// The cores that have a task.
    cores: RefCell<HashSet<usize>>,
}

/// Serves renewal at one core relay for as long as the program runs, on
/// every core it says it runs, each over a connection of its own that names
/// the core. It may be back on more cores, or fewer: each connection says
/// anew how many there are.
pub async fn watch_relay(
    enrollment: Arc<Enrollment>,
    name: String,
    relay: String,
    address: SocketAddr,
    watch: Vec<Namespace>,
) {
    let relay = Watched {
        enrollment,
        name,
        relay,
        address,
        prefixes: watch,
        cores: RefCell::new(HashSet::from([0])),
    };
    // Every relay has a core 0, and one that runs a single relay does not
    // look at the number.
    watch_core(Rc::new(relay), 0).await;
}

/// Watches core `core` of a relay, until the relay says it has no such core.
async fn watch_core(relay: Rc<Watched>, core: usize) {
    let server_name = device_auth::server_name(device_auth::ServerRole::CoreRelay, &relay.relay);
    let at = format!("{server_name} core {core}");
    let mut pause = FIRST_PAUSE;
    loop {
        let connecting = connect(&relay, &server_name, core);
        let stood = match tokio::time::timeout(CONNECT_TIMEOUT, connecting).await {
            Ok(Ok(session)) => {
                unreached::connected(&at, relay.address);
                let cores = moqt_location::cores_of(session.peer_setup()).unwrap_or(1);
                let cores = usize::try_from(cores.clamp(1, 255)).unwrap_or(255);
                if core >= cores {
                    // The kernel there gave another core, which has a watch
                    // of its own.
                    session.close(moqt::session_error::NO_ERROR, "no such core");
                    relay.cores.borrow_mut().remove(&core);
                    return;
                }
                for other in 0..cores {
                    if relay.cores.borrow_mut().insert(other) {
                        spawn_local(watch_core(relay.clone(), other));
                    }
                }
                moqt_quic::esay!("watching for renewals at {at}");
                let since = Instant::now();
                let (prefixes, enrollment) = (relay.prefixes.clone(), relay.enrollment.clone());
                let ended =
                    serve_renewals(session, prefixes, enrollment, relay.relay.clone()).await;
                moqt_quic::esay!("renewals at {at} ended: {ended:?}");
                since.elapsed() >= STOOD
            }
            Ok(Err(why)) => {
                unreached::say(&at, relay.address, &why);
                false
            }
            Err(_) => {
                unreached::say(&at, relay.address, "not reached: no answer in time");
                true
            }
        };
        if stood {
            pause = FIRST_PAUSE;
        }
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(LONGEST_PAUSE);
    }
}

/// A session with core `core` of a relay, showing a certificate the issuer
/// gives itself.
async fn connect(relay: &Watched, server_name: &str, core: usize) -> Result<Session, String> {
    let issuer = relay.enrollment.issuer();
    let (certificate, key) = issuer
        .server_certificate(device_auth::ServerRole::Enroll, &relay.name, &[], 1)
        .map_err(|error| error.to_string())?;
    let mut roots = quinn::rustls::RootCertStore::empty();
    roots
        .add(quinn::rustls::pki_types::CertificateDer::from(
            issuer.der().to_vec(),
        ))
        .map_err(|error| error.to_string())?;
    let limits = moqt_quic::transport(
        REQUESTS,
        STREAMS,
        Duration::from_secs(30),
        Some(Duration::from_secs(5)),
    )
    .map_err(|error| error.to_string())?;
    let mut config = moqt_quic::server_client_config(roots, limits, certificate, key)
        .map_err(|error| error.to_string())?;
    moqt_quic::shared_port::to_core(&mut config, core);
    let any: SocketAddr = match relay.address {
        SocketAddr::V4(_) => ([0, 0, 0, 0], 0).into(),
        SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let endpoint = quinn::Endpoint::client(any).map_err(|error| error.to_string())?;
    let connection = endpoint
        .connect_with(config, relay.address, server_name)
        .map_err(|error| error.to_string())?
        .await
        .map_err(|error| unreached::why(&error))?;
    let options = vec![moqt_quic::implementation_option()];
    Session::start(connection, moqt::session::Role::Client, options)
        .await
        .map_err(|error| error.to_string())
}
