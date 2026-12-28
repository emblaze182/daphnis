//! Who a session is, by its certificate, and what it may ask for: a device
//! its own name and what the rules add, a relay below what the scopes leave it.

use crate::rules::{Grants, Limited, RelayScopes, Rules, Serving, Want};
use crate::{Hub, Relay};
use moqt::session::is_reserved;
use moqt::{session_error, Namespace};
use moqt_quic::Session;
use std::rc::Rc;
use tokio::sync::watch;

/// A device's grants, as they change with the rules.
pub(crate) type GrantsWatch = watch::Receiver<Rc<Grants>>;

/// A verified device here: its session, with the connect count it came
/// with, and where its grants are sent when the rules change.
pub(crate) struct Ruled {
    pub(crate) session_id: u64,
    pub(crate) session: Session,
    pub(crate) connect_count: u64,
    pub(crate) grants: watch::Sender<Rc<Grants>>,
}

/// What one request asks for, checked again whenever the rules change.
pub(crate) struct Guard {
    pub(crate) grants: Option<GrantsWatch>,
    want: Option<Want>,
}

impl Guard {
    pub(crate) fn new(grants: Option<GrantsWatch>, want: Option<Want>) -> Guard {
        Guard { grants, want }
    }

    pub(crate) fn allowed_now(&self) -> bool {
        match (&self.grants, &self.want) {
            (Some(grants), Some(want)) => grants.borrow().allows(want),
            (Some(_), None) => false,
            (None, _) => true,
        }
    }

    /// Resolves once the rules no longer allow the request; never for a
    /// session that is not checked.
    pub(crate) async fn lost(&mut self) {
        let Guard {
            grants: Some(grants),
            want: Some(want),
        } = self
        else {
            return std::future::pending().await;
        };
        loop {
            if grants.changed().await.is_err() {
                return std::future::pending().await;
            }
            if !grants.borrow().allows(want) {
                return;
            }
        }
    }
}

/// A relay below whose certificate was checked.
pub(crate) struct Scoped {
    pub(crate) name: String,
    pub(crate) session: Session,
    pub(crate) certificate: Serving,
    pub(crate) limited: watch::Sender<Rc<Limited>>,
    pub(crate) grants: watch::Sender<Rc<Grants>>,
}

/// What a relay above may be: a core relay, or a relay with relays below.
pub(crate) const ABOVE: &[device_auth::ServerRole] = &[
    device_auth::ServerRole::CoreRelay,
    device_auth::ServerRole::Relay,
];

/// What a peer must be.
pub(crate) const PEER: &[device_auth::ServerRole] = &[device_auth::ServerRole::CoreRelay];

/// Who a session is, as far as devices go.
pub(crate) struct Identity {
    pub(crate) name: Vec<u8>,
    pub(crate) connect_count: u64,
    /// The namespace of a device that showed a certificate.
    pub(crate) verified: Option<Namespace>,
}

/// Who a session is.
pub(crate) enum Who {
    /// A device: verified by its certificate, or only named in its SETUP
    /// where devices are not checked.
    Device(Identity),
    /// A relay below, by its name, linking up to us.
    RelayBelow {
        name: Vec<u8>,
        connect_count: u64,
        /// What its certificate lets it serve, where certificates are
        /// checked; without checks, anything.
        scope: Option<device_auth::Scope>,
    },
    /// A peer core relay: its requests are never passed on.
    Peer,
    /// A relay or location server renewing its own certificate: it shows its certificate and claims nothing, and is held to
    /// `.relay/<role>/<name>` as a device is to its namespace, with one
    /// session per name. Not a device: it is in no location feed.
    Renewing(Identity),
    /// Any other server, by its certificate's role and name: telesto, a
    /// director, the issuer service; without checks, anything at all.
    Server(Option<(device_auth::ServerRole, String)>),
}

impl Relay {
    /// Replaces the rules on the name tree. Every verified device
    /// gets its grants again, and each of its running requests that the
    /// new rules no longer allow is ended. Returns the devices updated.
    pub fn set_rules(&self, rules: Rules) -> usize {
        let hub = &self.hub;
        *hub.rules.borrow_mut() = Rc::new(rules);
        let rules = hub.rules.borrow().clone();
        let ruled = hub.ruled.borrow();
        for (device, ruled) in ruled.iter() {
            ruled.grants.send_replace(Rc::new(rules.grants(device)));
        }
        ruled.len()
    }

    /// Replaces the file that narrows what relays below may serve. A relay below whose limits the new file takes anything away
    /// from is closed: it links up again at once, and what it holds is
    /// checked afresh. One the file only widens again keeps its session.
    /// Returns the relays closed.
    pub fn set_relay_scopes(&self, scopes: RelayScopes) -> usize {
        let hub = &self.hub;
        *hub.relay_scopes.borrow_mut() = Rc::new(scopes);
        let scopes = hub.relay_scopes.borrow().clone();
        let mut closed = 0;
        for scoped in hub.scoped.borrow().values() {
            let new = scopes.limit(&scoped.name, scoped.certificate.clone());
            let old = scoped.limited.borrow().clone();
            if *old == new {
                continue;
            }
            let narrowed = match (&old.file, &new.file) {
                (_, None) => false,
                (None, Some(file)) => !scoped.certificate.within(file),
                (Some(old), Some(file)) => !old.within(file),
            };
            if narrowed {
                scoped
                    .session
                    .close(session_error::UNAUTHORIZED, "what it may serve narrowed");
                closed += 1;
            } else {
                scoped.grants.send_replace(Rc::new(new.grants()));
                scoped.limited.send_replace(Rc::new(new));
            }
        }
        closed
    }
}

impl Hub {
    /// Whether a request stays off the servers' renewal paths, other than
    /// the session's own: only for servers' ordinary sessions; others are
    /// held by their grants, or trusted.
    pub(crate) fn may_renew_there(&self, session_id: u64, want: Option<&Want>) -> bool {
        let paths = self.renewal_paths.borrow();
        let Some(own) = paths.get(&session_id) else {
            return true;
        };
        let namespace = match want {
            Some(Want::Publish(namespace) | Want::Subscribe(namespace)) => namespace,
            // A prefix reaches the paths if it is one of theirs or above.
            Some(Want::SubscribeUnder(prefix)) => {
                let renewals = Namespace::new([moqt_location::renewal::RELAY_NAMESPACE]);
                if prefix.is_prefix_of(&renewals) {
                    return false;
                }
                prefix
            }
            None => return true,
        };
        let renewals = moqt_location::renewal::RELAY_NAMESPACE.as_bytes();
        namespace.fields().first().map(Vec::as_slice) != Some(renewals) || namespace == own
    }

    /// Whether a session routes tracks by itself: our links to the relay
    /// above, and peer core relays. A track whose publisher went away is
    /// not looked for again on their behalf: they are told GOING_AWAY and
    /// look themselves.
    pub(crate) fn routes_itself(&self, session_id: u64) -> bool {
        self.link_sessions.borrow().contains_key(&session_id)
            || self.peer_sessions.borrow().contains(&session_id)
    }

    /// Whether a session is another relay's, a link, a peer or a relay
    /// below, which passes on what it has from elsewhere; not a
    /// publisher's own.
    pub(crate) fn relays(&self, session_id: u64) -> bool {
        self.routes_itself(session_id) || self.relay_names.borrow().get(session_id).is_some()
    }
}

/// Whether the server on a connection we opened is the one we meant:
/// its certificate names a server of one of `roles` whose own
/// name, `<name>.<role>.<network>`, is the one we connected to. TLS has
/// checked the certificate against the issuer and that name as a host
/// already; this checks the role and name the certificate itself carries.
pub(crate) fn is_server(
    connection: &quinn::Connection,
    server_name: &str,
    roles: &[device_auth::ServerRole],
) -> bool {
    matches!(
        device_auth::peer_identity(connection),
        Some(device_auth::Identity::Server { role, name })
            if roles.contains(&role) && device_auth::server_name(role, &name) == server_name
    )
}

/// A namespace the draft reserves (2.4.3), other than the one our own
/// extension defines: `.relay/<role>/<name>`, where servers renew their
/// certificates. A renewing session is held to its own
/// path, a server's ordinary session may use only its own
/// (`Hub::renewal_paths`), the issuer service watches them all, and no
/// device ever has one.
pub(crate) fn reserved(namespace: &Namespace) -> bool {
    is_reserved(namespace)
        && namespace.fields().first().map(Vec::as_slice)
            != Some(moqt_location::renewal::RELAY_NAMESPACE.as_bytes())
}

/// Finds out who a session is. Where certificates are checked, the certificate decides, which TLS has verified against the
/// issuer: a device's name is its namespace; a server's name carries its
/// role, and what a server claims in its SETUP must match it. A relay may
/// link up only with a relay certificate of the name it gives, and only a
/// core relay may be a peer; telesto and directors may connect; a
/// session without a certificate may not. Without checks, the SETUP alone
/// says who a session is. `Err` says why it must be closed.
pub(crate) fn identify(hub: &Hub, session: &Session) -> Result<Who, &'static str> {
    use device_auth::{Identity as Certified, ServerRole};
    let setup = session.peer_setup();
    let relay_claim = moqt_location::relay_name_of(setup);
    let peer_claim = moqt_location::peer_name_of(setup);
    let device_claim = moqt_location::device_name_of(setup);
    let connect_count = moqt_location::connect_count_of(setup);
    if !hub.checking {
        if let Some(name) = relay_claim {
            let connect_count = connect_count.ok_or("no connect count")?;
            return Ok(Who::RelayBelow {
                name,
                connect_count,
                scope: None,
            });
        }
        if peer_claim.is_some() {
            return Ok(Who::Peer);
        }
        return Ok(match (device_claim, connect_count) {
            (Some(name), Some(connect_count)) => Who::Device(Identity {
                name,
                connect_count,
                verified: None,
            }),
            _ => Who::Server(None),
        });
    }
    match device_auth::peer_identity(session.connection()) {
        None => Err("no certificate"),
        Some(Certified::Device(name)) => {
            if relay_claim.is_some() || peer_claim.is_some() {
                return Err("a device is no relay");
            }
            if device_claim.is_some_and(|claimed| claimed != name.as_bytes()) {
                return Err("name other than the certificate's");
            }
            let namespace =
                moqt_location::device_namespace(name.as_bytes()).ok_or("name is no namespace")?;
            Ok(Who::Device(Identity {
                name: name.into_bytes(),
                connect_count: connect_count.ok_or("no connect count")?,
                verified: Some(namespace),
            }))
        }
        Some(Certified::Server { role, name }) => {
            if device_claim.is_some() {
                return Err("a server is no device");
            }
            if let Some(claimed) = relay_claim {
                if role != ServerRole::Relay || claimed != name.as_bytes() {
                    return Err("relay name other than the certificate's");
                }
                let connect_count = connect_count.ok_or("no connect count")?;
                let scope = device_auth::peer_scope(session.connection()).unwrap_or_default();
                return Ok(Who::RelayBelow {
                    name: claimed,
                    connect_count,
                    scope: Some(scope),
                });
            }
            if let Some(claimed) = peer_claim {
                if role != ServerRole::CoreRelay || claimed != name.as_bytes() {
                    return Err("peer name other than the certificate's");
                }
                return Ok(Who::Peer);
            }
            if matches!(
                role,
                ServerRole::Relay | ServerRole::CoreRelay | ServerRole::LocationServer
            ) {
                let namespace = moqt_location::renewal::server_namespace(role, &name);
                return Ok(Who::Renewing(Identity {
                    name: namespace.fields().join(&b'/'),
                    connect_count: connect_count.ok_or("no connect count")?,
                    verified: Some(namespace),
                }));
            }
            match role {
                // The issuer service hears certificate requests and answers
                // them in devices' namespaces.
                ServerRole::CallServer | ServerRole::Director | ServerRole::Enroll => {
                    Ok(Who::Server(Some((role, name))))
                }
                _ => Err("role not taken here"),
            }
        }
    }
}
