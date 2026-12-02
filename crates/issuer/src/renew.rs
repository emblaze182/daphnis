//! Renewal over MoQT through the relays.
//!
//! The requester publishes one object, its PKCS#10 request in an envelope
//! that proves its current key (`moqt_location::envelope`), on the
//! track `cert-request` of its own namespace, and waits on `cert` of the same
//! namespace for one object: 0 and the certificate, or 1 and the reason.
//! The issuer service watches its prefixes at a core relay for the
//! `cert-request` tracks alone.

use crate::Enrollment;
use moqt::{publish_done, request_error, Message, Namespace, ObjectContent, Parameters};
pub use moqt_location::renewal::{renew_over, ANSWER, RELAY_NAMESPACE, REQUEST};
use moqt_location::renewal::{send_one, WAIT};
use moqt_quic::{refusal, Session};
use std::cell::RefCell;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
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
                    if let Ok(mut subscription) =
                        request.accept_publish(Parameters::default()).await
                    {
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

/// Serves renewal at one core relay for as long as the program runs,
/// connecting again after a second when the session ends. A relay that
/// says it runs a relay per core is watched on every core, over a
/// connection to each that names it.
pub async fn watch_relay(
    enrollment: Arc<Enrollment>,
    name: String,
    relay: String,
    address: SocketAddr,
    watch: Vec<moqt::Namespace>,
) {
    watch_core(enrollment, name, relay, address, watch, None).await;
}

/// [`watch_relay`] on core `core` of the relay, or on whatever core the
/// kernel there gives when `None`.
async fn watch_core(
    enrollment: Arc<Enrollment>,
    name: String,
    relay: String,
    address: SocketAddr,
    watch: Vec<moqt::Namespace>,
    core: Option<usize>,
) {
    let server_name = device_auth::server_name(device_auth::ServerRole::CoreRelay, &relay);
    let at = match core {
        Some(core) => format!("{server_name} core {core}"),
        None => server_name.clone(),
    };
    loop {
        let session = async {
            let (certificate, key) = enrollment
                .issuer()
                .server_certificate(device_auth::ServerRole::Enroll, &name, &[], 1)
                .map_err(|error| error.to_string())?;
            let mut roots = quinn::rustls::RootCertStore::empty();
            roots
                .add(quinn::rustls::pki_types::CertificateDer::from(
                    enrollment.issuer().der().to_vec(),
                ))
                .map_err(|error| error.to_string())?;
            let limits =
                moqt_quic::transport(8, 8, Duration::from_secs(30), Some(Duration::from_secs(5)))
                    .map_err(|error| error.to_string())?;
            let mut config = moqt_quic::server_client_config(roots, limits, certificate, key)
                .map_err(|error| error.to_string())?;
            if let Some(core) = core {
                moqt_quic::shared_port::to_core(&mut config, core);
            }
            let any: SocketAddr = match address {
                SocketAddr::V4(_) => ([0, 0, 0, 0], 0).into(),
                SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
            };
            let endpoint = quinn::Endpoint::client(any).map_err(|error| error.to_string())?;
            let connection = endpoint
                .connect_with(config, address, &server_name)
                .map_err(|error| error.to_string())?
                .await
                .map_err(|error| error.to_string())?;
            let options = vec![moqt_quic::implementation_option()];
            moqt_quic::Session::start(connection, moqt::session::Role::Client, options)
                .await
                .map_err(|error| error.to_string())
        };
        match session.await {
            Ok(session) => {
                let cores = moqt_location::cores_of(session.peer_setup()).unwrap_or(1);
                if core.is_none() && cores > 1 {
                    // Every core, each on a connection of its own.
                    session.close(moqt::session_error::NO_ERROR, "watching every core");
                    let cores = usize::try_from(cores.min(255)).unwrap_or(255);
                    moqt_quic::esay!("{server_name} runs {cores} cores: watching each");
                    for core in 0..cores {
                        spawn_local(watch_core(
                            enrollment.clone(),
                            name.clone(),
                            relay.clone(),
                            address,
                            watch.clone(),
                            Some(core),
                        ));
                    }
                    return;
                }
                moqt_quic::esay!("watching for renewals at {at}");
                let ended =
                    serve_renewals(session, watch.clone(), enrollment.clone(), relay.clone()).await;
                moqt_quic::esay!("renewals at {at} ended: {ended:?}");
            }
            Err(why) => moqt_quic::esay!("cannot reach {at} at {address}: {why}"),
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}
