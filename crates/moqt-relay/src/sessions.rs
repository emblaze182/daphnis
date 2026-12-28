//! The sessions from below, from the handshake to the end: taking a
//! connection, its requests, its streams and its datagrams.

use crate::below::take_feed_below;
use crate::directors::{serve_directors, DIRECTORS_TRACK};
use crate::drain::{leave_when_idle, send_elsewhere, wind_down};
use crate::identity::{identify, GrantsWatch, Guard, Ruled, Scoped, Who};
use crate::publish::{announce, publish, watch_namespaces, watch_tracks};
use crate::rules::{Serving, Want};
use crate::streams::subgroup;
use crate::subscribe::subscribe;
use crate::uplinks::active_link;
use crate::{add, fetch, probe, turns, Hub, Relay, PROBE_CLIENTS_EVERY, PROBE_EVERY};
use bytes::Bytes;
use moqt::message::REACH_OPTION;
use moqt::session::{Close, RequestKind, Role};
use moqt::{request_error, session_error, KeyValue, Message};
use moqt_quic::{implementation_option, refusal, Incoming, KeyExchange, Session};
use std::cell::Cell;
use std::rc::{Rc, Weak};
use tokio::sync::watch;
use tokio::task::spawn_local;
use tokio::time::Instant;

/// How many streams of one kind a session holds open, and how many it may.
struct Allowance {
    open: Rc<Cell<u32>>,
    limit: u32,
    max: u32,
}

impl Allowance {
    fn new(start: u32, max: u32) -> Allowance {
        Allowance {
            open: Rc::new(Cell::new(0)),
            limit: start.max(1),
            max: max.max(start).max(1),
        }
    }

    /// Counts a stream the peer opened, until the `Open` returned is
    /// dropped. Returns the new limit too when half of the old one is in
    /// use, so the peer never waits for more.
    fn opened(&mut self) -> (Open, Option<u32>) {
        self.open.set(self.open.get() + 1);
        let open = Open(self.open.clone());
        if self.open.get() < self.limit / 2 || self.limit >= self.max {
            return (open, None);
        }
        self.limit = self.limit.saturating_mul(2).min(self.max);
        (open, Some(self.limit))
    }
}

/// A stream counted in an allowance while it is served: the task serving
/// it holds this, and the count goes down when the task ends.
pub(crate) struct Open(Rc<Cell<u32>>);

impl Drop for Open {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

/// New connections taken at a rate: the connections that may start now,
/// up to a tenth of a second's worth, and when they were last counted.
#[derive(Default)]
pub(crate) struct Pace {
    room: f64,
    counted: Option<Instant>,
}

impl Pace {
    /// Whether one more connection may start now, at `per_second`; it is
    /// counted if so.
    pub(crate) fn admit(&mut self, per_second: u64, now: Instant) -> bool {
        let rate = per_second as f64;
        let most = (rate / 10.0).max(1.0);
        self.room = match self.counted {
            Some(counted) => {
                (self.room + now.duration_since(counted).as_secs_f64() * rate).min(most)
            }
            None => most,
        };
        self.counted = Some(now);
        if self.room < 1.0 {
            return false;
        }
        self.room -= 1.0;
        true
    }
}

/// A place among the handshakes in progress, given back when dropped.
pub(crate) struct Handshake(Rc<Hub>);

impl Handshake {
    fn begin(hub: &Rc<Hub>) -> Handshake {
        add(&hub.handshakes, 1);
        Handshake(hub.clone())
    }
}

impl Drop for Handshake {
    fn drop(&mut self) {
        self.0.handshakes.set(self.0.handshakes.get() - 1);
    }
}

/// A session whose datagrams are passed on, while it is held.
struct Passing<'a> {
    hub: &'a Hub,
    session_id: u64,
}

impl<'a> Passing<'a> {
    /// The datagrams of all sessions go to one pool, read by one task: a
    /// session's own is not woken for them.
    fn begin(hub: &'a Hub, session_id: u64, session: &Session) -> Self {
        debug_assert!(hub.passing_begun.get(), "nobody reads the pool");
        hub.passing.borrow_mut().insert(session_id, session.clone());
        session
            .connection()
            .pool_datagrams(&hub.datagrams, session_id);
        Self { hub, session_id }
    }
}

impl Drop for Passing<'_> {
    fn drop(&mut self) {
        self.hub.passing.borrow_mut().remove(&self.session_id);
    }
}

impl Relay {
    /// Accepts sessions on the endpoint until it is closed. Must run inside
    /// a `tokio::task::LocalSet`. The endpoint's server configuration comes
    /// from `moqt_quic::server_config`, so only the MoQT ALPN is accepted.
    pub async fn serve(&self, endpoint: quinn::Endpoint) {
        self.hub.begin_passing();
        let mut stopped = self.hub.stopped.0.subscribe();
        loop {
            tokio::select! {
                incoming = endpoint.accept() => match incoming {
                    // Past the handshakes in progress, a connection is
                    // refused before any handshake work: in a storm the
                    // relay finishes what it takes, and the rest go back
                    // to their wait at once.
                    Some(incoming) if self.hub.handshakes.get() >= self.hub.limits.handshakes_max => {
                        add(&self.hub.handshakes_refused, 1);
                        incoming.refuse();
                    }
                    // So is one faster than the handshakes a second: the
                    // calls carried here keep their share of the relay's
                    // time while a storm comes in.
                    Some(incoming) if !self.hub.paced() => {
                        add(&self.hub.handshakes_paced, 1);
                        incoming.refuse();
                    }
                    Some(incoming) => {
                        // Taken before the spawn, so the session's task
                        // holds a connecting handshake, not the whole
                        // incoming connection. One that cannot be taken
                        // now ends here: nothing is spawned, nothing counted.
                        let Ok(connecting) = incoming.accept() else {
                            continue;
                        };
                        let place = Handshake::begin(&self.hub);
                        spawn_local(session(self.hub.clone(), connecting, place));
                    }
                    None => return,
                },
                _ = stopped.wait_for(|stopped| *stopped) => {
                    // Every session on the endpoint ends with it.
                    endpoint.close(
                        quinn::VarInt::from_u32(session_error::NO_ERROR as u32),
                        b"relay shutting down",
                    );
                    return;
                }
            }
        }
    }
}

impl Hub {
    /// Has the datagrams of all sessions passed on. Called by whatever
    /// starts sessions, not by the sessions: those of a relay below have
    /// a task set of their own ([`turns`]), which ends with it.
    pub(crate) fn begin_passing(self: &Rc<Self>) {
        if !self.passing_begun.replace(true) {
            let pool = self.datagrams.clone();
            self.keep(spawn_local(pass_datagrams(Rc::downgrade(self), pool)));
        }
    }

    /// Passes on datagrams, each with the session it came from.
    pub(crate) fn pass(&self, came: &mut Vec<(u64, Bytes)>) {
        for (session_id, datagram) in came.drain(..) {
            if moqt_quic::is_padding(&datagram) {
                continue;
            }
            if let Err(error) = self.datagram(session_id, &datagram) {
                if let Some(session) = self.passing.borrow().get(&session_id) {
                    let close = Close::from(error);
                    session.close(close.code, close.reason);
                }
            }
        }
    }

    /// Whether a new connection may start now under
    /// `Limits::handshakes_per_second`; counted if so.
    fn paced(&self) -> bool {
        let per_second = self.limits.handshakes_per_second;
        per_second == 0 || self.pace.borrow_mut().admit(per_second, Instant::now())
    }
}

/// One session, from its handshake to its end.
pub(crate) async fn session(hub: Rc<Hub>, connecting: quinn::Connecting, place: Handshake) {
    // The QUIC handshake and the SETUP within one time: a device that
    // gave up its try holds no place.
    let deadline = tokio::time::Instant::now() + hub.limits.handshake_within;
    let connection = match tokio::time::timeout_at(deadline, connecting).await {
        Ok(Ok(connection)) => connection,
        Ok(Err(_)) => return,
        Err(_) => {
            add(&hub.handshakes_late, 1);
            return;
        }
    };
    match moqt_quic::key_exchange(&connection) {
        Some(KeyExchange::Hybrid) => add(&hub.handshakes_hybrid, 1),
        Some(KeyExchange::P256) => add(&hub.handshakes_p256, 1),
        _ => {}
    }
    // A NAT probe on the same port, told apart by its ALPN: no session.
    if moqt_quic::probe::is_probe(&connection) {
        drop(place);
        return probe::serve(hub, connection).await;
    }
    let mut options = vec![implementation_option()];
    // On a server with a relay per core, how many.
    if let Some(register) = hub.register.borrow().as_ref() {
        options.push(KeyValue::Int(moqt_location::CORES_OPTION, register.cores()));
    }
    // Our time, before anything is checked, so a device refused for a
    // count ahead of our clock has it.
    if hub.limits.clock.synchronised() {
        options.push(KeyValue::Int(
            moqt_location::TIME_OPTION,
            moqt_location::now_ms(),
        ));
    }
    let starting = Session::start(connection.clone(), Role::Server, options);
    let session = match tokio::time::timeout_at(deadline, starting).await {
        Ok(Ok(session)) => session,
        Ok(Err(_)) => return,
        Err(_) => {
            add(&hub.handshakes_late, 1);
            connection.close(
                quinn::VarInt::from_u32(session_error::CONTROL_MESSAGE_TIMEOUT as u32),
                b"no session in time",
            );
            return;
        }
    };
    drop(place);
    let who = match identify(&hub, &session) {
        Ok(who) => who,
        Err(why) => {
            add(&hub.devices_refused, 1);
            session.close(session_error::UNAUTHORIZED, why);
            return;
        }
    };
    // The soft limit is for devices: peer core relays, relays below
    // and servers whose certificate says what they are are always taken,
    // as calls across the network need them.
    let limited = match who {
        Who::Peer | Who::RelayBelow { .. } | Who::Renewing(_) => false,
        Who::Server(_) => !hub.checking,
        Who::Device(_) => true,
    };
    if limited && hub.sessions.get() >= hub.limits.sessions_max {
        add(&hub.redirected, 1);
        // The rare redirect keeps its state on the heap, so the task of
        // every session is not sized for it.
        Box::pin(send_elsewhere(&hub, &session, &hub.limits.elsewhere)).await;
        return;
    }
    // A draining relay takes no new devices.
    let elsewhere = match &who {
        Who::Device(_) => hub.next_elsewhere(&session),
        _ => None,
    };
    if let Some(elsewhere) = elsewhere {
        add(&hub.drained, 1);
        Box::pin(send_elsewhere(&hub, &session, &elsewhere)).await;
        return;
    }
    let counted = match &who {
        Who::Device(device) | Who::Renewing(device) => Some(device.connect_count),
        Who::RelayBelow { connect_count, .. } => Some(*connect_count),
        _ => None,
    };
    // A count far ahead of our clock would win every comparison for good.
    if let (Some(_), Some(count)) = (&hub.locations, counted) {
        if count > moqt_location::count_limit(hub.limits.count_ahead_max) {
            add(&hub.devices_ahead, 1);
            session.close(
                session_error::UNAUTHORIZED,
                "connect count ahead of the clock",
            );
            return;
        }
    }
    // The name a verified device is checked under; none for sessions
    // that are not checked.
    let scope = match &who {
        Who::Device(device) | Who::Renewing(device) => device.verified.clone().map(Rc::new),
        _ => None,
    };
    if matches!(who, Who::Device(_)) && scope.is_some() {
        add(&hub.devices_verified, 1);
    }
    // One session per verified device. A device that connects
    // again after a crash would otherwise find its old session holding
    // its tracks until the idle timeout; the higher connect count is the
    // newer session, and the older one is ended at once. A connect older
    // than the session here is refused. Only names from certificates
    // count, so nobody can end another device's session.
    let connect_count = counted.unwrap_or(0);
    if let Some(name) = &scope {
        let here = hub
            .ruled
            .borrow()
            .get(&**name)
            .map(|older| (older.connect_count, older.session_id, older.session.clone()));
        if here
            .as_ref()
            .is_some_and(|(known, _, _)| *known >= connect_count)
        {
            add(&hub.devices_older, 1);
            session.close(
                session_error::UNAUTHORIZED,
                "a newer session of this device is here",
            );
            return;
        }
        let moves = session
            .peer_setup()
            .iter()
            .any(|option| option.kind() == moqt_location::MOVE_OPTION);
        // Its session on another core of this server, asked before
        // the older session here is touched: a connect the register
        // refuses, as a newer session is on another core, ends nothing
        // here.
        let taken = hub
            .register
            .borrow()
            .as_ref()
            .is_none_or(|register| register.arrive(name, connect_count, moves));
        if !taken {
            add(&hub.devices_older, 1);
            session.close(
                session_error::UNAUTHORIZED,
                "a newer session of this device is here",
            );
            return;
        }
        // The older session here, a renewing server's as a device's.
        if let Some((_, older_id, older)) = here {
            if moves {
                // Make before break: the new session takes
                // over what the older one publishes, the device closes
                // the older one; we end it once it carries no call.
                add(&hub.devices_moved, 1);
                spawn_local(leave_when_idle(hub.clone(), older_id, older));
            } else {
                add(&hub.devices_replaced, 1);
                older.close(session_error::NO_ERROR, "the device connected again");
            }
        }
    }
    let session_id = hub.state.borrow_mut().next_id();
    add(&hub.sessions, 1);
    let peer = matches!(who, Who::Peer);
    let is_device = matches!(who, Who::Device(_));
    let is_relay_below = matches!(who, Who::RelayBelow { .. });
    let probe_every = if peer || is_relay_below {
        PROBE_EVERY
    } else {
        PROBE_CLIENTS_EVERY
    };
    session.connection().set_probe_every(Some(probe_every));
    if peer {
        hub.peer_sessions.borrow_mut().insert(session_id);
    }
    // A relay below: its feed is merged into ours. Its relay entry
    // is entered once the feed starts over this link, as a standby link of
    // it is no way to reach it.
    // What a relay below may serve, from its certificate narrowed by the
    // file: its requests are checked against it, and the
    // lines of its feed.
    // A server's ordinary session may renew on its own path alone; the
    // issuer service watches them all.
    if let Who::Server(Some((role, name))) = &who {
        if *role != device_auth::ServerRole::Enroll {
            let own = moqt_location::renewal::server_namespace(*role, name);
            hub.renewal_paths.borrow_mut().insert(session_id, own);
        }
    }
    let mut relay_grants = None;
    if let Who::RelayBelow { name, scope, .. } = &who {
        hub.relay_names
            .borrow_mut()
            .insert(session_id, name.clone());
        let limited = scope.as_ref().map(|scope| {
            let name = String::from_utf8_lossy(name).into_owned();
            let certificate = Serving::of(scope);
            let limited = hub.relay_scopes.borrow().limit(&name, certificate.clone());
            let (grants, granted) = watch::channel(Rc::new(limited.grants()));
            let (limits, limited) = watch::channel(Rc::new(limited));
            hub.scoped.borrow_mut().insert(
                session_id,
                Scoped {
                    name,
                    session: session.clone(),
                    certificate,
                    limited: limits,
                    grants,
                },
            );
            relay_grants = Some(granted);
            limited
        });
        if hub.locations.is_some() {
            spawn_local(take_feed_below(
                hub.clone(),
                session_id,
                session.clone(),
                name.clone(),
                limited,
            ));
        }
    }
    let claimed = match who {
        Who::Device(device) => Some((device.name, device.connect_count)),
        _ => None,
    };
    if let Some(own) = claimed
        .as_ref()
        .and_then(|(name, _)| moqt_location::device_namespace(name))
    {
        hub.own_names.borrow_mut().insert(session_id, own);
    }
    let grants = scope
        .clone()
        .map(|name| {
            let granted = Rc::new(hub.rules.borrow().grants(&name));
            let (sender, grants) = watch::channel(granted);
            let ruled = Ruled {
                session_id,
                session: session.clone(),
                connect_count,
                grants: sender,
            };
            hub.ruled.borrow_mut().insert(name, ruled);
            grants
        })
        .or(relay_grants);
    let device = hub.locations.as_ref().zip(claimed);
    if let Some((locations, (device, connect_count))) = &device {
        locations.feed.arrived(device, *connect_count, session_id);
    }
    if is_device {
        hub.devices.borrow_mut().insert(session_id, session.clone());
        if let Some(name) = &scope {
            hub.device_names
                .borrow_mut()
                .insert(session_id, name.clone());
        }
    }
    if is_relay_below {
        hub.relays_below
            .borrow_mut()
            .insert(session_id, session.clone());
        // One that comes while we drain is served, and told like those that
        // were here, so it moves nothing to us. Not without a place to go
        // to: it would link to us again at once.
        let elsewhere = hub.next_elsewhere(&session);
        if let Some(elsewhere) = elsewhere.filter(|uri| !uri.is_empty()) {
            hub.send_away(session.clone(), elsewhere);
        }
    }
    // A session that asked hears whether we reach the core, now if we are
    // cut off, and whenever that changes.
    let wants_reach = session
        .peer_setup()
        .iter()
        .any(|option| option.kind() == REACH_OPTION);
    if wants_reach {
        hub.reach_below
            .borrow_mut()
            .insert(session_id, session.clone());
        if let Some(cut) = hub.cut_off_now() {
            add(&hub.reach_sent, 1);
            let below = session.clone();
            spawn_local(async move {
                let _ = below.send_reach(cut.core, cut.cut_off_ms).await;
            });
        }
    }
    let winding = spawn_local(wind_down(
        hub.clone(),
        session_id,
        session.clone(),
        is_relay_below,
    ));
    if is_relay_below {
        // Its requests, thousands, share one turn on the thread; those its
        // end wakes run on after it. Boxed, so that a device's task has no
        // room for it.
        let requests = tokio::task::LocalSet::new();
        Box::pin(turns::in_turns(requests.run_until(run_session(
            &hub, session_id, &session, grants, is_device,
        ))))
        .await;
        spawn_local(turns::in_turns(requests));
    } else {
        run_session(&hub, session_id, &session, grants, is_device).await;
    }
    winding.abort();
    hub.reach_below.borrow_mut().remove(&session_id);
    hub.devices.borrow_mut().remove(&session_id);
    hub.device_names.borrow_mut().remove(session_id);
    hub.own_names.borrow_mut().remove(&session_id);
    hub.relays_below.borrow_mut().remove(&session_id);
    // Each request's task removes what it registered once it sees the
    // session end.
    hub.sessions.set(hub.sessions.get() - 1);
    // A newer session of the device may have taken its place.
    if let Some(name) = &scope {
        let mut ruled = hub.ruled.borrow_mut();
        if ruled
            .get(&**name)
            .is_some_and(|ours| ours.session_id == session_id)
        {
            ruled.remove(&**name);
        }
        if let Some(register) = hub.register.borrow().as_ref() {
            register.left(name, connect_count);
        }
    }
    hub.scoped.borrow_mut().remove(&session_id);
    hub.relay_names.borrow_mut().remove(session_id);
    hub.renewal_paths.borrow_mut().remove(&session_id);
    if peer {
        hub.peer_sessions.borrow_mut().remove(&session_id);
    }
    if let Some((locations, (device, _))) = &device {
        locations.feed.departed(device, session_id);
    }
}

/// Serves one session until it ends: its requests and its subgroup
/// streams. Its datagrams go to the hub's pool meanwhile ([`Passing`]).
/// Every session runs here, the link to the relay above
/// included. A device's limits rise only to the device maximums.
pub(crate) async fn run_session(
    hub: &Rc<Hub>,
    session_id: u64,
    session: &Session,
    grants: Option<GrantsWatch>,
    device: bool,
) {
    let connection = session.connection().clone();
    let limits = &hub.limits;
    let (requests_max, streams_max) = if device {
        (
            limits.requests_max.min(limits.device_requests_max),
            limits.streams_max.min(limits.device_streams_max),
        )
    } else {
        (limits.requests_max, limits.streams_max)
    };
    let mut requests = Allowance::new(limits.requests_start, requests_max);
    connection.set_max_concurrent_bi_streams(requests.limit.into());
    let mut streams = Allowance::new(limits.streams_start, streams_max);
    connection.set_max_concurrent_uni_streams(streams.limit.into());
    let _passing = Passing::begin(hub, session_id, session);
    loop {
        tokio::select! {
            // Each task is spawned as it is: a future wrapped in another
            // is held twice in the task.
            incoming = session.accept_request() => {
                let Ok(incoming) = incoming else { break };
                let (open, limit) = requests.opened();
                if let Some(limit) = limit {
                    connection.set_max_concurrent_bi_streams(limit.into());
                }
                spawn_local(request(
                    hub.clone(),
                    session_id,
                    session.clone(),
                    incoming,
                    grants.clone(),
                    open,
                ));
            }
            stream = session.accept_subgroup() => {
                let Ok(stream) = stream else { break };
                let (open, limit) = streams.opened();
                if let Some(limit) = limit {
                    connection.set_max_concurrent_uni_streams(limit.into());
                }
                spawn_local(subgroup(hub.clone(), session_id, stream, open));
            }
        }
    }
}

/// Passes on the datagrams of all sessions, as many as came at a time.
async fn pass_datagrams(hub: Weak<Hub>, pool: quinn::DatagramPool) {
    let mut came = Vec::new();
    loop {
        pool.read(&mut came).await;
        let Some(hub) = hub.upgrade() else { return };
        hub.pass(&mut came);
    }
}

pub(crate) async fn request(
    hub: Rc<Hub>,
    session_id: u64,
    session: Session,
    incoming: Incoming,
    grants: Option<GrantsWatch>,
    _open: Open,
) {
    let Ok(Some(request)) = incoming.request().await else {
        return;
    };
    // A device asks for the directors this relay holds: served here,
    // without a rule, and never passed on.
    if let Message::Subscribe {
        namespace, name, ..
    } = &request.message
    {
        if namespace.fields() == [moqt_location::renewal::RELAY_NAMESPACE.as_bytes()]
            && name == DIRECTORS_TRACK
        {
            return serve_directors(hub, session_id, &session, request).await;
        }
    }
    let want = Want::of(&request.message);
    if !hub.may_renew_there(session_id, want.as_ref()) {
        add(&hub.requests_outside, 1);
        let outside = refusal(request_error::UNAUTHORIZED, "another server's renewal path");
        let _ = request.reject(outside).await;
        return;
    }
    let guard = Guard::new(grants, want);
    if !guard.allowed_now() {
        add(&hub.requests_outside, 1);
        let outside = refusal(request_error::UNAUTHORIZED, "not allowed by the rules");
        let _ = request.reject(outside).await;
        return;
    }
    // The relay above asks for our location feed over our link;
    // nobody else may read it.
    if let (
        Some(locations),
        Message::Subscribe {
            namespace, name, ..
        },
    ) = (&hub.locations, &request.message)
    {
        if *namespace == moqt_location::track_namespace(&locations.name)
            && name == moqt_location::TRACK_NAME
        {
            // Over a standby link the feed starts once the link is active,
            // so the relays above report us under one of them only.
            let from_above = hub.link_sessions.borrow().contains_key(&session_id)
                || hub
                    .upstream
                    .borrow()
                    .as_ref()
                    .is_some_and(|(id, _)| *id == session_id);
            if from_above {
                let track_alias = hub.state.borrow_mut().next_id();
                let active = || active_link(hub.clone(), session_id);
                // Our own clock is the one that counts while it is
                // synchronised, whatever a relay above says.
                let told = if hub.limits.clock.synchronised() {
                    None
                } else {
                    moqt_location::time_of(session.peer_setup())
                };
                return locations
                    .feed
                    .serve(request, &session, track_alias, told, active)
                    .await;
            }
            let refused = refusal(request_error::UNAUTHORIZED, "only the relay above");
            let _ = request.reject(refused).await;
            return;
        }
    }
    // A request's task is as large as the largest kind of request it
    // serves inline. The kinds larger than a SUBSCRIBE, which devices hold
    // for their whole session, are kept on the heap for as long as they
    // last.
    match request.kind() {
        RequestKind::Subscribe => subscribe(hub, session_id, session, request, guard).await,
        RequestKind::PublishNamespace => {
            Box::pin(announce(hub, session_id, session, request, guard)).await
        }
        RequestKind::SubscribeNamespace => Box::pin(watch_namespaces(hub, request, guard)).await,
        RequestKind::Publish => Box::pin(publish(hub, session_id, request, guard)).await,
        RequestKind::SubscribeTracks => {
            watch_tracks(hub, session_id, session, request, guard).await
        }
        RequestKind::Fetch => Box::pin(fetch::fetch(hub, session_id, request, guard)).await,
    }
}
