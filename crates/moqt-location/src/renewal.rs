//! Certificate renewal over MoQT, the requester's side: a
//! device or server with a valid certificate publishes one object, its
//! PKCS#10 request for a new key in an envelope that proves its current
//! key ([`crate::envelope`]), on `cert-request` of its own namespace,
//! and waits on `cert` of the same namespace for one object: 0 and the new
//! certificate, or 1 and the reason. Devices use their own namespace,
//! servers `.relay/<role>/<name>`, the role keeping two servers of one
//! name apart. The issuer service (`crates/issuer`) watches for the
//! requests at the core relays. A server keeps its certificate renewed
//! with [`keep_renewed`]; a new one enrolls with a code first, [`enroll`].

use moqt::session::Role;
use moqt::{
    publish_done, KeyValue, Namespace, ObjectContent, Parameters, SubgroupHeader, SubgroupId,
    SubgroupObject,
};
use moqt_quic::{implementation_option, Credentials, Session};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;
use tokio::task::spawn_local;

/// The track a requester publishes its request on.
pub const REQUEST: &[u8] = b"cert-request";
/// The track it waits on for the answer.
pub const ANSWER: &[u8] = b"cert";
/// The namespace servers renew under, `.relay/<role>/<name>`: our own extension of the namespaces the draft reserves.
pub const RELAY_NAMESPACE: &str = ".relay";

/// How long a request may take, at either end.
pub const WAIT: Duration = Duration::from_secs(10);

/// The namespace a server renews under.
pub fn server_namespace(role: device_auth::ServerRole, name: &str) -> Namespace {
    Namespace::new([RELAY_NAMESPACE, role.label(), name])
}

/// The server a renewal namespace names, if it is one.
pub fn server_of(namespace: &Namespace) -> Option<(device_auth::ServerRole, String)> {
    let [first, role, name] = namespace.fields() else {
        return None;
    };
    if first.as_slice() != RELAY_NAMESPACE.as_bytes() {
        return None;
    }
    let role = device_auth::ServerRole::from_label(std::str::from_utf8(role).ok()?)?;
    let name = String::from_utf8(name.clone()).ok()?;
    renews_over_moqt(role).then_some((role, name))
}

/// The roles that renew over MoQT: every server that holds a session to
/// a relay or can open one. The issuer service gives itself its own, and
/// the provisioner renews at the enrollment door.
pub fn renews_over_moqt(role: device_auth::ServerRole) -> bool {
    use device_auth::ServerRole;
    matches!(
        role,
        ServerRole::CoreRelay
            | ServerRole::Relay
            | ServerRole::LocationServer
            | ServerRole::CallServer
            | ServerRole::Director
    )
}

/// The one subgroup of a request or an answer.
pub fn header(track_alias: u64) -> SubgroupHeader {
    SubgroupHeader {
        track_alias,
        group: 0,
        subgroup: SubgroupId::Zero,
        priority: None,
        has_properties: false,
        end_of_group: true,
        first_object: true,
    }
}

/// Publishes one object on a track and ends it: a request or an answer.
pub async fn send_one(
    session: &Session,
    namespace: Namespace,
    name: &[u8],
    track_alias: u64,
    bytes: &[u8],
) -> Result<moqt_quic::Publication, moqt_quic::Error> {
    let publication = session
        .publish(
            namespace,
            name.to_vec(),
            track_alias,
            Parameters::default(),
            Vec::<KeyValue>::new(),
        )
        .await?;
    let mut writer = session.open_subgroup(header(track_alias)).await?;
    writer
        .write(&SubgroupObject {
            object: 0,
            properties: None,
            content: ObjectContent::Payload(bytes),
        })
        .await?;
    writer.finish();
    Ok(publication)
}

/// The requester's side: waits on `cert` of `namespace`, publishes
/// `request`, the envelope, on its `cert-request`, and gives the
/// certificate or the reason it was refused. For a session that takes no other subgroup
/// streams meanwhile. Must run inside a `tokio::task::LocalSet`.
pub async fn renew_over(
    session: &Session,
    namespace: Namespace,
    request: &[u8],
) -> Result<Vec<u8>, String> {
    let waiting = Parameters {
        rendezvous_timeout: Some(WAIT.as_millis() as u64),
        ..Parameters::default()
    };
    let subscribing = {
        let (session, namespace) = (session.clone(), namespace.clone());
        spawn_local(async move { session.subscribe(namespace, ANSWER.to_vec(), waiting).await })
    };
    // The wait goes out first, so the answer finds it.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let attempt = async {
        let publication = send_one(session, namespace, REQUEST, 1, request)
            .await
            .map_err(|error| format!("request: {error}"))?;
        let subscription = subscribing
            .await
            .map_err(|error| error.to_string())?
            .map_err(|error| format!("answer: {error}"))?;
        let mut stream = loop {
            let stream = session
                .accept_subgroup()
                .await
                .map_err(|error| format!("answer: {error}"))?;
            if stream.header.track_alias == subscription.track_alias {
                break stream;
            }
        };
        let received = stream
            .next()
            .await
            .map_err(|error| format!("answer: {error}"))?
            .ok_or("no answer")?;
        let ObjectContent::Payload(reply) = received.object.content else {
            return Err("no answer".to_string());
        };
        let _ = publication.done(publish_done::TRACK_ENDED, 1, "").await;
        match reply.split_first() {
            Some((0, certificate)) => Ok(certificate.to_vec()),
            Some((_, why)) => Err(String::from_utf8_lossy(why).to_string()),
            None => Err("empty answer".to_string()),
        }
    };
    tokio::time::timeout(WAIT, attempt)
        .await
        .map_err(|_| "no answer in time".to_string())?
}

/// The relay a server asks for its new certificate: a relay's relay above
/// or itself, any other server's core relay.
#[derive(Clone)]
pub enum AskAt {
    /// Always this relay: its address and the name its certificate gives.
    Fixed(SocketAddr, String),
    /// The relay this gives at each try, for a relay below whose relay
    /// above changes: the one its active link goes to. None, and the try
    /// fails, to be tried again.
    Each(Rc<dyn Fn() -> Option<(SocketAddr, String)>>),
}

/// Where and how a server renews its certificate.
#[derive(Clone)]
pub struct Renewal {
    /// What the server shows, swapped when renewed.
    pub credentials: Credentials,
    /// The relay asked.
    pub ask_at: AskAt,
    /// How to connect there, showing `credentials`
    /// (`moqt_quic::client_config_from`).
    pub config: quinn::ClientConfig,
    /// The server's certificate and key files, written on renewal.
    pub files: Option<(PathBuf, PathBuf)>,
    /// How long after a failed try to try again, at most.
    pub retry: Duration,
    /// The working issuer's certificate: an answer must be signed by it.
    pub issuer: CertificateDer<'static>,
}

/// Renews the certificate whenever a third of its life has passed, for as
/// long as it runs. Must run inside a `tokio::task::LocalSet`.
pub async fn keep_renewed(renewal: Renewal) {
    loop {
        let due = due(&renewal.credentials);
        tokio::time::sleep_until(due).await;
        match renew_once(&renewal).await {
            Ok(not_after) => {
                moqt_quic::say!(
                    "certificate renewed over MoQT, valid until {not_after} (Unix seconds)"
                );
            }
            Err(why) => {
                moqt_quic::say!("certificate not renewed: {why}");
                tokio::time::sleep(crate::jitter(renewal.retry)).await;
            }
        }
    }
}

/// When a third of the current certificate's life has passed.
fn due(credentials: &Credentials) -> tokio::time::Instant {
    let (born, ends) =
        device_auth::validity(&credentials.certificate()).unwrap_or((0, credentials.not_after()));
    let at = born + (ends - born) / 3;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64();
    let ahead = (at as f64 - now).clamp(0.0, 10.0 * 365.0 * 86400.0);
    tokio::time::Instant::now() + Duration::from_secs_f64(ahead)
}

/// A new key and a certificate request for it, named `common_name`.
fn new_key_and_request(common_name: &str) -> Result<(rcgen::KeyPair, Vec<u8>), String> {
    let key = rcgen::KeyPair::generate().map_err(|error| error.to_string())?;
    let mut params =
        rcgen::CertificateParams::new(Vec::<String>::new()).map_err(|error| error.to_string())?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    let request = params
        .serialize_request(&key)
        .map_err(|error| error.to_string())?
        .der()
        .to_vec();
    Ok((key, request))
}

/// A new server's enrollment with a code: makes its own key and
/// asks the issuer's door at `at`, whose certificate names `door`, for a
/// certificate named `common_name`. Gives the certificate and its key
/// (PKCS#8), checked to name `common_name`.
pub async fn enroll(
    at: SocketAddr,
    door: &str,
    roots: quinn::rustls::RootCertStore,
    code: &str,
    common_name: &str,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let (key, request) = new_key_and_request(common_name)?;
    let certificate = crate::enroll::with_code(at, door, roots, code, &request).await?;
    if device_auth::subject_common_name(&certificate).as_deref() != Some(common_name) {
        return Err("the certificate names another server".into());
    }
    Ok((certificate, key.serialize_der()))
}

/// Writes a file only its owner may read: a private key.
pub fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(bytes)
}

/// Writes a certificate and its key to the server's files: the key first,
/// readable by its owner alone, then the certificate.
pub fn write_files(
    certificate_file: &std::path::Path,
    key_file: &std::path::Path,
    certificate: &[u8],
    key: &[u8],
) -> Result<(), String> {
    write_private(key_file, key).map_err(|error| format!("key file: {error}"))?;
    std::fs::write(certificate_file, certificate)
        .map_err(|error| format!("certificate file: {error}"))
}

/// One renewal: asks on the server's own path, checks the answer names
/// the server as the current certificate does and fits the new key,
/// writes the files and swaps the certificate in. Returns the new certificate's end, as Unix seconds.
pub async fn renew_once(renewal: &Renewal) -> Result<i64, String> {
    let current = renewal.credentials.certificate();
    let Some(device_auth::Identity::Server { role, name }) = device_auth::identity(&current) else {
        return Err("the certificate is no server's".into());
    };
    if !renews_over_moqt(role) {
        return Err(format!("a {} does not renew over MoQT", role.label()));
    }
    let common_name =
        device_auth::subject_common_name(&current).ok_or("the certificate has no name")?;
    let (key, request) = new_key_and_request(&common_name)?;
    // The proof of the current key, signed with it.
    let envelope = crate::envelope::build(crate::envelope::now(), &current, &request, |message| {
        renewal
            .credentials
            .sign_as(&current, message)
            .map_err(|error| format!("signing: {error}"))
    })?;
    let (to, server_name) = match &renewal.ask_at {
        AskAt::Fixed(to, server_name) => (*to, server_name.clone()),
        AskAt::Each(linked) => linked().ok_or("no relay above linked now")?,
    };
    let any: SocketAddr = match to {
        SocketAddr::V4(_) => ([0, 0, 0, 0], 0).into(),
        SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let endpoint = quinn::Endpoint::client(any).map_err(|error| error.to_string())?;
    let asking = async {
        let connection = endpoint
            .connect_with(renewal.config.clone(), to, &server_name)
            .map_err(|error| error.to_string())?
            .await
            .map_err(|error| format!("connecting: {error}"))?;
        let options = vec![
            implementation_option(),
            KeyValue::Int(crate::CONNECT_COUNT_OPTION, crate::next_connect_count(0)),
        ];
        let session = Session::start(connection, Role::Client, options)
            .await
            .map_err(|error| format!("session: {error}"))?;
        let answer = renew_over(&session, server_namespace(role, &name), &envelope).await;
        session.close(moqt::session_error::NO_ERROR, "renewed");
        answer
    };
    let certificate = tokio::time::timeout(WAIT * 2, asking)
        .await
        .map_err(|_| "no answer in time".to_string())??;
    endpoint.close(0u32.into(), b"");
    take(renewal, certificate, key.serialize_der())
}

/// Takes the answer to a renewal: checks that it names the server as the
/// current certificate does, comes from the working issuer and
/// fits the new key, and only then writes the files and swaps it in,
/// so that a wrong answer leaves the files the server can start
/// from.
fn take(renewal: &Renewal, certificate: Vec<u8>, key: Vec<u8>) -> Result<i64, String> {
    let current = renewal.credentials.certificate();
    if device_auth::identity(&certificate) != device_auth::identity(&current) {
        return Err("the new certificate names another server".into());
    }
    if !signed_by(&certificate, &renewal.issuer) {
        return Err("the new certificate is not from the issuer".into());
    }
    Credentials::check(
        CertificateDer::from(certificate.clone()),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.clone())),
    )
    .map_err(|error| format!("the new certificate: {error}"))?;
    if let Some((certificate_file, key_file)) = &renewal.files {
        write_files(certificate_file, key_file, &certificate, &key)?;
    }
    renewal
        .credentials
        .replace(
            CertificateDer::from(certificate),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
        )
        .map_err(|error| error.to_string())?;
    Ok(renewal.credentials.not_after())
}

/// Whether `certificate` names `issuer` as its issuer and carries its
/// signature.
fn signed_by(certificate: &[u8], issuer: &[u8]) -> bool {
    let (Ok((_, certificate)), Ok((_, issuer))) = (
        x509_parser::parse_x509_certificate(certificate),
        x509_parser::parse_x509_certificate(issuer),
    ) else {
        return false;
    };
    certificate.issuer().as_raw() == issuer.subject().as_raw()
        && certificate
            .verify_signature(Some(issuer.public_key()))
            .is_ok()
}

/// Runs `apply` whenever `file` changes, looked at every `every` seconds;
/// for a certificate file renewed by others, and the relay's rule files.
pub async fn watch_file(file: PathBuf, every: u64, apply: impl Fn(&std::path::Path)) {
    let changed = |file: &std::path::Path| {
        std::fs::metadata(file)
            .and_then(|meta| meta.modified())
            .ok()
    };
    let mut seen = changed(&file);
    let mut tick = tokio::time::interval(Duration::from_secs(every.max(1)));
    loop {
        tick.tick().await;
        let now = changed(&file);
        if now == seen {
            continue;
        }
        seen = now;
        apply(&file);
    }
}

/// Takes a renewed certificate and key from their files into `credentials`
/// whenever the certificate file changes (the key written first), if it
/// names the same server; what the server renewed and wrote itself is in
/// already. Says what it did. Must run inside a `tokio::task::LocalSet`.
pub async fn take_renewed_files(
    credentials: Credentials,
    certificate_file: PathBuf,
    key_file: PathBuf,
    every: u64,
) {
    let identity = device_auth::identity(&credentials.certificate());
    watch_file(certificate_file, every, move |file| {
        let read = || -> Result<(Vec<u8>, Vec<u8>), String> {
            let certificate = std::fs::read(file).map_err(|error| error.to_string())?;
            let key = std::fs::read(&key_file).map_err(|error| error.to_string())?;
            if identity.is_some() && device_auth::identity(&certificate) != identity {
                return Err("it names another server".into());
            }
            Ok((certificate, key))
        };
        match read() {
            Ok((certificate, _)) if certificate == credentials.certificate().to_vec() => {}
            Ok((certificate, key)) => match credentials.replace(
                CertificateDer::from(certificate),
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
            ) {
                Ok(()) => moqt_quic::say!(
                    "certificate renewed, valid until {} (Unix seconds)",
                    credentials.not_after()
                ),
                Err(error) => moqt_quic::say!("certificate not changed: {error}"),
            },
            Err(error) => moqt_quic::say!("certificate not changed: {error}"),
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use device_auth::pki::Issuer;
    use device_auth::ServerRole;

    /// An answer that does not fit the key just made is refused
    /// before anything is written, so the files still start the server.
    #[test]
    fn a_wrong_answer_leaves_the_files_alone() {
        let issuer = Issuer::new("issuer").unwrap();
        let host = device_auth::server_name(ServerRole::CoreRelay, "c1");
        let leaf = issuer
            .server_role(ServerRole::CoreRelay, "c1", &host)
            .unwrap();
        let credentials = Credentials::new(leaf.certificate.clone(), leaf.private_key()).unwrap();
        let mut roots = quinn::rustls::RootCertStore::empty();
        roots.add(issuer.certificate()).unwrap();
        let config =
            moqt_quic::client_config_from(roots, quinn::TransportConfig::default(), &credentials)
                .unwrap();
        let dir = std::env::temp_dir().join(format!("renewal-take-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let files = (dir.join("c1.der"), dir.join("c1.key.der"));
        write_files(&files.0, &files.1, &leaf.certificate, &leaf.key).unwrap();
        let renewal = Renewal {
            credentials: credentials.clone(),
            ask_at: AskAt::Fixed(([127, 0, 0, 1], 1).into(), host.clone()),
            config,
            files: Some(files.clone()),
            retry: Duration::from_secs(1),
            issuer: issuer.certificate(),
        };

        // The right name, for a key that is not the one we made.
        let other = issuer
            .server_role(ServerRole::CoreRelay, "c1", &host)
            .unwrap();
        let (ours, _) = new_key_and_request(&host).unwrap();
        let taken = take(&renewal, other.certificate.to_vec(), ours.serialize_der());
        assert!(taken.is_err(), "a certificate for another key was taken");
        assert_eq!(std::fs::read(&files.0).unwrap(), leaf.certificate.to_vec());
        assert_eq!(std::fs::read(&files.1).unwrap(), leaf.key);
        assert_eq!(credentials.certificate(), leaf.certificate);

        // The right name and key, from an issuer of the same name
        // that is not ours.
        let rogue = Issuer::new("issuer").unwrap();
        let foreign = rogue
            .server_role(ServerRole::CoreRelay, "c1", &host)
            .unwrap();
        let taken = take(&renewal, foreign.certificate.to_vec(), foreign.key.clone());
        assert!(
            taken.is_err(),
            "a certificate from another issuer was taken"
        );
        assert_eq!(std::fs::read(&files.0).unwrap(), leaf.certificate.to_vec());
        assert_eq!(credentials.certificate(), leaf.certificate);

        // With its own key it is taken, written and shown.
        take(&renewal, other.certificate.to_vec(), other.key.clone()).unwrap();
        assert_eq!(std::fs::read(&files.0).unwrap(), other.certificate.to_vec());
        assert_eq!(std::fs::read(&files.1).unwrap(), other.key);
        assert_eq!(credentials.certificate(), other.certificate);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
