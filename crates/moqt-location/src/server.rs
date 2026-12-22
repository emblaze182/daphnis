//! A location server's side: receiving the location-update tracks that
//! relays push to it, and answering lookups, including lookups
//! that wait.
//!
//! The location server keeps no list of relays. A relay connects, sends
//! one PUBLISH for `relay/<name>` and its track `locations`, and is known
//! by that name for as long as the session lasts. A checking location
//! server ([`LocationServer::checking`]) takes the track only from a core
//! relay's certificate of that name, and lookups only from telesto and
//! core relays.

mod copy;
mod region;
pub(crate) mod relays;
#[cfg(test)]
mod simulation;

pub use copy::FILL_TIME;

use crate::addresses::{addresses_of, Addresses};
use crate::records::Record;
use crate::TRACK_NAME;
use crate::{read_payload, Applied, Change, Directory, DirectoryStats, Found, Kind};
use moqt::session::Role;
use moqt::{request_error, reset, Message, ObjectContent};
use moqt_quic::{implementation_option, refusal, Request, Session};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};

#[derive(Default)]
struct Inner {
    directory: RefCell<Directory>,
    /// Lookups waiting for a device to appear, or to be reached away from
    /// where it was: woken by any change of the device's line, and those
    /// waiting for it elsewhere by any change of a relay's own line too,
    /// as a relay that moves takes its devices along.
    waiting: RefCell<crate::NameMap<Vec<u8>, Vec<Waiter>>>,
    /// How many of them wait for a device elsewhere.
    away: Cell<usize>,
    /// For each relay, the session whose track counts now. A relay that
    /// reconnects before its old session is seen to end must not lose its
    /// devices when the old one ends.
    current: RefCell<HashMap<u32, u64>>,
    next_session: Cell<u64>,
    /// The location servers being filled from this table, and those of other
    /// regions: every change that a relay tells here goes to each.
    copies: RefCell<Vec<mpsc::Sender<Record>>>,
    /// How often the core relays of this region, or where one is reached,
    /// may have changed.
    relays: watch::Sender<u64>,
    /// The list of them, as written last, and after how many changes.
    relays_written: RefCell<(u64, Rc<Vec<u8>>)>,
    /// This one being filled itself.
    filling: copy::Filling,
    /// Other regions that have not told all their relays have since this
    /// server started.
    untold: Cell<usize>,
    /// Peers must show a certificate with a role allowed here.
    checking: bool,
    /// What it shows, when it renews: no connection outlives the
    /// certificate it was opened with, ours or the peer's.
    credentials: RefCell<Option<moqt_quic::Credentials>>,
    /// No connection is asked later than this before a certificate ends.
    margin: Cell<Duration>,
    /// A peer whose certificate ends is asked within this before.
    window: Cell<Duration>,
    /// Connections asked to reconnect, and closed at a certificate's end.
    reconnects: Cell<u64>,
    closed_at_expiry: Cell<u64>,
    /// Relays' pushes that moved when asked, in time.
    moved: Cell<u64>,
    /// Handshakes on both endpoints since the start, by the key exchange
    /// they chose.
    handshakes: moqt_quic::KeyExchangeCounts,
}

/// A lookup that waits: woken to look again.
struct Waiter {
    /// It waits for the device to be reached elsewhere.
    away: bool,
    wake: oneshot::Sender<()>,
}

/// How long a relay told GOAWAY may take to move before it is closed.
const GOAWAY_TIMEOUT: Duration = Duration::from_secs(10);
/// How often a lookup connection that must go looks for a moment when no
/// lookup waits on it.
const IDLE_CHECK: Duration = Duration::from_millis(100);

/// One location server's table, filled by [`follow`]. Clones are handles
/// to the same table. Single-threaded: run it inside a
/// `tokio::task::LocalSet`.
#[derive(Clone, Default)]
pub struct LocationServer {
    inner: Rc<Inner>,
}

/// The most relays above a device's own relay that a chain may have. The
/// deepest planned is three (access, aggregation, core above an
/// on-premises relay); the bound also ends a chain that loops.
pub const MAX_CHAIN: usize = 8;

impl LocationServer {
    pub fn new() -> LocationServer {
        LocationServer::default()
    }

    /// A location server that checks roles in certificates: it
    /// takes a location-update track only from a core relay, under the
    /// core relay's name, and answers lookups only for telesto and core
    /// relays. Its endpoints must check certificates against the issuer
    /// (`moqt_quic::device_server_config`, `lookup::checking_server_config`).
    pub fn checking() -> LocationServer {
        LocationServer {
            inner: Rc::new(Inner {
                checking: true,
                ..Inner::default()
            }),
        }
    }

    /// What the server shows, swapped when it renews:
    /// once it holds a newer certificate, each connection opened with the
    /// old one is asked to reconnect at random before the old one ends,
    /// no later than `margin` before; a connection whose peer's
    /// certificate ends is asked within `window` before. A relay's push is
    /// told GOAWAY to this server and moves make before break; a lookup
    /// connection is closed at a moment when no lookup waits on it. Any
    /// connection still there when a certificate ends is closed.
    pub fn set_credentials(
        &self,
        credentials: moqt_quic::Credentials,
        margin: Duration,
        window: Duration,
    ) {
        *self.inner.credentials.borrow_mut() = Some(credentials);
        self.inner.margin.set(margin);
        self.inner.window.set(window);
    }

    /// Connections asked to reconnect so far.
    pub fn reconnects(&self) -> u64 {
        self.inner.reconnects.get()
    }

    /// The handshakes on both endpoints since the start, relays' pushes
    /// and lookups, by the key exchange they chose.
    pub fn handshakes(&self) -> &moqt_quic::KeyExchangeCounts {
        &self.inner.handshakes
    }

    /// Relays' pushes that moved when asked so far.
    pub fn moved(&self) -> u64 {
        self.inner.moved.get()
    }

    /// Connections closed as a certificate ended so far.
    pub fn closed_at_expiry(&self) -> u64 {
        self.inner.closed_at_expiry.get()
    }

    /// When a connection must go, if it must (`moqt_quic::time_to_go`).
    pub(crate) async fn time_to_go(
        &self,
        connection: &quinn::Connection,
    ) -> Option<moqt_quic::Going> {
        let own = self.inner.credentials.borrow().clone();
        let peer_ends = device_auth::peer_not_after(connection);
        moqt_quic::time_to_go(
            own.as_ref(),
            peer_ends,
            self.inner.margin.get(),
            self.inner.window.get(),
            |first, last| first + crate::jitter(last.saturating_duration_since(first)),
        )
        .await
    }

    /// A relay's push session, within its certificates: told GOAWAY to
    /// this server when it must go, closed if it stays.
    async fn wind_down_push(&self, session: Session) {
        let going = tokio::select! {
            going = self.time_to_go(session.connection()) => going,
            _ = session.closed() => None,
        };
        let Some(going) = going else {
            return;
        };
        let left = going
            .ends
            .saturating_duration_since(tokio::time::Instant::now());
        if going.asked && !left.is_zero() {
            self.inner.reconnects.set(self.inner.reconnects.get() + 1);
            let stay = GOAWAY_TIMEOUT.min(left);
            let millis = u64::try_from(stay.as_millis()).unwrap_or(u64::MAX);
            if session.send_goaway(b"", millis).await.is_ok()
                && tokio::time::timeout(stay, session.closed()).await.is_ok()
            {
                self.inner.moved.set(self.inner.moved.get() + 1);
                return;
            }
            if tokio::time::Instant::now() < going.ends {
                session.close(moqt::session_error::GOAWAY_TIMEOUT, "stayed after GOAWAY");
                return;
            }
        }
        tokio::time::sleep_until(going.ends).await;
        if session.connection().close_reason().is_none() {
            self.inner
                .closed_at_expiry
                .set(self.inner.closed_at_expiry.get() + 1);
            session.close(moqt::session_error::UNAUTHORIZED, "certificate expired");
        }
    }

    /// A lookup connection, within its certificates: closed when it must
    /// go, at a moment when no lookup waits on it, or at the end; the
    /// asker connects again with its next lookup.
    pub(crate) async fn wind_down_lookups(
        &self,
        connection: quinn::Connection,
        waiting: Rc<Cell<usize>>,
    ) {
        let going = tokio::select! {
            going = self.time_to_go(&connection) => going,
            _ = connection.closed() => None,
        };
        let Some(going) = going else {
            return;
        };
        if going.asked {
            self.inner.reconnects.set(self.inner.reconnects.get() + 1);
            while waiting.get() > 0 && tokio::time::Instant::now() < going.ends {
                tokio::time::sleep(IDLE_CHECK).await;
            }
            if waiting.get() == 0 {
                connection.close(0u32.into(), b"renewed: connect again");
                return;
            }
        }
        tokio::time::sleep_until(going.ends).await;
        if connection.close_reason().is_none() {
            self.inner
                .closed_at_expiry
                .set(self.inner.closed_at_expiry.get() + 1);
            connection.close(0u32.into(), b"certificate expired");
        }
    }

    /// [`LocationServer::wind_down_lookups`] on an owned handle, to spawn.
    pub(crate) async fn wind_down_lookups_owned(
        self,
        connection: quinn::Connection,
        waiting: Rc<Cell<usize>>,
    ) {
        self.wind_down_lookups(connection, waiting).await;
    }

    /// Whether a peer may push the track of the relay `relay`.
    fn may_push(&self, session: &Session, relay: &str) -> bool {
        if !self.inner.checking {
            return true;
        }
        matches!(
            device_auth::peer_identity(session.connection()),
            Some(device_auth::Identity::Server {
                role: device_auth::ServerRole::CoreRelay,
                name,
            }) if name == relay
        )
    }

    /// Whether a peer may ask where devices are.
    pub(crate) fn may_look_up(&self, connection: &quinn::Connection) -> bool {
        use device_auth::{Identity, ServerRole};
        !self.inner.checking
            || matches!(
                device_auth::peer_identity(connection),
                Some(Identity::Server {
                    role: ServerRole::CoreRelay | ServerRole::CallServer,
                    ..
                })
            )
    }

    /// Where the device was last seen.
    pub fn lookup(&self, device: &[u8]) -> Option<Found> {
        self.inner.directory.borrow().lookup(device)
    }

    /// Where a device can be reached: its relay, and if that relay
    /// is itself below another, up the chain to the one at the top, which
    /// is where others reach the device; `local` is the device's own relay
    /// when that is not the top one. A chain longer than [`MAX_CHAIN`]
    /// relays above the device's own, or one that loops, is answered as
    /// nowhere rather than with a relay short of the top; so is one whose
    /// next line may still come, while the server is being filled.
    pub fn locate(&self, device: &[u8]) -> Option<Located> {
        let first = self.lookup(device)?;
        let mut relay = first.relay.clone();
        let mut core = first.core;
        let mut addresses = first.addresses;
        let mut local = None;
        for _ in 0..=MAX_CHAIN {
            let Some(above) = self.lookup(&crate::relay_entry(relay.as_bytes())) else {
                if self.filling() && !self.inner.directory.borrow().tells(&relay) {
                    return None;
                }
                return Some(Located {
                    relay,
                    local,
                    connect_count: first.connect_count,
                    core,
                    addresses,
                });
            };
            local.get_or_insert_with(|| relay.clone());
            relay = above.relay;
            core = above.core;
            addresses = above.addresses;
        }
        None
    }

    /// Where the device is, waiting up to `timeout` for it to appear if it
    /// is nowhere now. No polling: the device's arrival answers.
    pub async fn wait_for(&self, device: &[u8], timeout: Duration) -> Option<Found> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(found) = self.lookup(device) {
                return Some(found);
            }
            if !self.woken(device, false, deadline).await {
                return None;
            }
        }
    }

    /// Where the device is reached once that is somewhere other than
    /// `from`, the relay at the top of its chain and that relay's core,
    /// waiting up to `timeout`; when the wait ends first, where it is
    /// reached now. A device that moves, and one whose relay moves below
    /// another relay, answers.
    pub async fn wait_away(
        &self,
        device: &[u8],
        from: (&str, Option<u8>),
        timeout: Duration,
    ) -> Option<Located> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let located = self.locate(device);
            let away = located
                .as_ref()
                .is_some_and(|located| (&*located.relay, located.core) != from);
            if away || !self.woken(device, true, deadline).await {
                return located;
            }
        }
    }

    /// Waits until a change wakes this lookup, or until `deadline`.
    async fn woken(&self, device: &[u8], away: bool, deadline: tokio::time::Instant) -> bool {
        let (wake, woken) = oneshot::channel();
        self.inner
            .waiting
            .borrow_mut()
            .entry(device.to_vec())
            .or_default()
            .push(Waiter { away, wake });
        if away {
            self.inner.away.set(self.inner.away.get() + 1);
        }
        // However this lookup ends, woken, timed out or given up with its
        // asker, it and any others that gave up are forgotten.
        let _forget = Forget {
            server: self,
            device,
            away,
        };
        tokio::time::timeout_at(deadline, woken).await.is_ok()
    }

    pub fn stats(&self) -> DirectoryStats {
        self.inner.directory.borrow().stats()
    }

    /// Lookups waiting now.
    pub fn waiting(&self) -> usize {
        self.inner.waiting.borrow().values().map(Vec::len).sum()
    }

    /// Wakes the lookups waiting on `device`, and for a relay's own line
    /// every lookup waiting for a device elsewhere.
    fn wake(&self, device: &[u8]) {
        let mut waiting = self.inner.waiting.borrow_mut();
        if waiting.is_empty() {
            return;
        }
        if let Some(waiters) = waiting.remove(device) {
            for waiter in waiters {
                let _ = waiter.wake.send(());
            }
        }
        if self.inner.away.get() == 0 || !device.starts_with(crate::RELAY_ENTRY) {
            return;
        }
        waiting.retain(|_, waiters| {
            // Dropped, its wake is told.
            waiters.retain(|waiter| !waiter.away);
            !waiters.is_empty()
        });
    }

    /// Applies what a relay reports, and passes on what it changed. A
    /// departure is passed on whatever it changed here: where this server
    /// has the device elsewhere since, another region may not have heard of
    /// that, and has it at the old relay still.
    fn apply(&self, relay: u32, changes: Vec<Change>) {
        let mut directory = self.inner.directory.borrow_mut();
        directory.set_count_limit(crate::count_limit(crate::COUNT_AHEAD_MAX));
        for change in changes {
            let applied = directory.apply(relay, &change);
            if applied == Applied::Here {
                self.wake(&change.device);
            }
            if applied != Applied::Nothing || !change.here {
                let source = relay;
                self.pass_on(|| Record::Line { source, change });
            }
        }
    }
}

/// Where a device can be reached: the relay at the top of its chain, and
/// its own relay when that is a different one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Located {
    pub relay: Rc<str>,
    pub local: Option<Rc<str>>,
    pub connect_count: u64,
    /// The core of the top relay where the device is reached, on a relay
    /// server with a relay per core.
    pub core: Option<u8>,
    /// Where the top relay takes connections, as far as it is known.
    pub addresses: Arc<Addresses>,
}

/// Why receiving from a relay ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Followed {
    /// The session ended before it carried a location-update track.
    Nothing,
    /// The track or the session ended; the relay's devices were dropped
    /// from the table, unless a newer session of the same relay had taken
    /// over.
    Lost,
}

impl LocationServer {
    /// Accepts relays' sessions on the endpoint until it is closed. The
    /// endpoint's server configuration comes from
    /// `moqt_quic::server_config`. Must run inside a
    /// `tokio::task::LocalSet`.
    pub async fn serve(&self, endpoint: quinn::Endpoint) {
        while let Some(incoming) = endpoint.accept().await {
            let server = self.clone();
            tokio::task::spawn_local(async move {
                let Ok(connection) = incoming.await else {
                    return;
                };
                server.handshakes().count(&connection);
                let options = vec![implementation_option()];
                if let Ok(session) = Session::start(connection, Role::Server, options).await {
                    // Until the session closes, track or not.
                    tokio::task::spawn_local({
                        let (server, session) = (server.clone(), session.clone());
                        async move { server.wind_down_push(session).await }
                    });
                    server.receive(&session).await;
                }
            });
        }
    }

    /// Receives one relay's location-update track on an established
    /// session, until the session or the track ends. The first PUBLISH of
    /// a location-update track is taken; anything else is refused, but for
    /// another location server's request to be filled.
    pub async fn receive(&self, session: &Session) -> Followed {
        let request = loop {
            let Ok(incoming) = session.accept_request().await else {
                return Followed::Nothing;
            };
            let Ok(Some(request)) = incoming.request().await else {
                continue;
            };
            if relays::asked(&request) {
                tokio::task::spawn_local(self.clone().give_relays(request, session.clone()));
                continue;
            }
            let refused = match relay_name(&request) {
                Some(relay) if self.may_push(session, relay) => break request,
                Some(_) => refusal(request_error::UNAUTHORIZED, "only that core relay"),
                None => match copy::asked(&request) {
                    Some(scope) => match self.copy_refused(session, scope) {
                        Some(refused) => refused,
                        None => {
                            self.give_copy(request, session, scope).await;
                            return Followed::Nothing;
                        }
                    },
                    None => refusal(request_error::NOT_SUPPORTED, "only location updates here"),
                },
            };
            let _ = request.reject(refused).await;
        };
        let name = relay_name(&request).expect("checked").to_string();
        let core = relay_core(&request);
        let id = self.inner.next_session.get() + 1;
        self.inner.next_session.set(id);
        let seen = session.connection().remote_address().ip();
        let addresses = Arc::new(addresses_of(session.peer_setup(), seen));
        let relay = self.inner.directory.borrow_mut().relay_core(&name, core);
        self.inner.current.borrow_mut().insert(relay, id);
        let subscription = match request.accept_publish().await {
            Ok(subscription) => subscription,
            Err(_) => {
                self.lost(relay, id);
                return Followed::Lost;
            }
        };
        let taking = objects(
            session,
            subscription,
            || self.started(relay, id, &addresses),
            |payload| self.take(relay, payload),
        );
        tokio::select! {
            _ = taking => {}
            _ = self.answer_others(session) => {}
        }
        self.lost(relay, id);
        Followed::Lost
    }

    /// A relay's track starts a new group, with a snapshot. Not before do
    /// the `addresses` its session `id` gave count, as until then another
    /// location server may still tell of it; nor do those of a session it
    /// has left.
    fn started(&self, relay: u32, id: u64, addresses: &Arc<Addresses>) {
        let mut directory = self.inner.directory.borrow_mut();
        let new = directory.snapshot_started(relay);
        if new {
            self.pass_on(|| directory.source(relay));
        }
        let current = self.inner.current.borrow().get(&relay) == Some(&id);
        if current && directory.server(relay, addresses) || new {
            self.pass_on(|| directory.server_of(relay));
            self.core_relays_changed();
        }
    }

    /// Takes one object of a relay's track.
    fn take(&self, relay: u32, payload: &[u8]) -> Result<(), &'static str> {
        let (kind, changes) = read_payload(payload)?;
        self.apply(relay, changes);
        if kind == Kind::SnapshotEnd {
            let mut directory = self.inner.directory.borrow_mut();
            let first = directory.snapshot_ended(relay, |device, connect_count, at| {
                self.pass_on(|| Record::Line {
                    source: relay,
                    change: Change {
                        device: device.to_vec(),
                        connect_count,
                        here: false,
                        at: at.map(|at| at.as_bytes().to_vec()),
                    },
                });
            });
            if first {
                self.pass_on(|| Record::Whole { source: relay });
            }
            self.relays_changed(&directory);
        }
        Ok(())
    }

    /// A relay's session is over: its devices are dropped, unless a newer
    /// session of the same relay has taken over.
    fn lost(&self, relay: u32, id: u64) {
        let mut current = self.inner.current.borrow_mut();
        if current.get(&relay) == Some(&id) {
            current.remove(&relay);
            if self.inner.directory.borrow_mut().relay_lost(relay) {
                self.pass_on(|| Record::Lost { source: relay });
                self.relay_lost_here();
                self.core_relays_changed();
            }
        }
    }

    /// Answers every further request on a session that has its one track,
    /// until the session ends: a relay may ask for the list of core relays,
    /// anything else is refused.
    async fn answer_others(&self, session: &Session) {
        while let Ok(incoming) = session.accept_request().await {
            let Ok(Some(other)) = incoming.request().await else {
                continue;
            };
            if relays::asked(&other) {
                tokio::task::spawn_local(self.clone().give_relays(other, session.clone()));
            } else {
                let refused = refusal(request_error::NOT_SUPPORTED, "one track per session");
                let _ = other.reject(refused).await;
            }
        }
    }
}

/// Gives a track's objects to `take` as they come, group after group, until
/// the track ends, and tells `started` of each group before its first.
async fn objects(
    session: &Session,
    mut subscription: moqt_quic::Subscription,
    mut started: impl FnMut(),
    mut take: impl FnMut(&[u8]) -> Result<(), &'static str>,
) {
    let mut current: Option<u64> = None;
    loop {
        let stream = tokio::select! {
            stream = session.accept_subgroup() => stream,
            _ = subscription.done() => return,
        };
        let Ok(mut stream) = stream else { return };
        let group = stream.header.group;
        if stream.header.track_alias != subscription.track_alias
            || current.is_some_and(|current| group <= current)
        {
            // Not ours, or an old group that arrived late.
            stream.stop(reset::CANCELLED);
            continue;
        }
        current = Some(group);
        started();
        loop {
            let next = tokio::select! {
                next = stream.next() => next,
                _ = subscription.done() => return,
            };
            let received = match next {
                Ok(Some(received)) => received,
                // The group ended, or was given up: a new one follows.
                Ok(None) | Err(_) => break,
            };
            let ObjectContent::Payload(payload) = received.object.content else {
                continue;
            };
            if take(payload).is_err() {
                session.close(
                    moqt::session_error::PROTOCOL_VIOLATION,
                    "bad location update",
                );
                return;
            }
        }
    }
}

/// The relay's name, if the request is the PUBLISH of a location-update
/// track: namespace `relay/<name>`, or `relay/<name>/<core>` from a core
/// of a relay server with a relay per core, track `locations`.
fn relay_name(request: &Request) -> Option<&str> {
    let Message::Publish {
        namespace, name, ..
    } = &request.message
    else {
        return None;
    };
    if name != TRACK_NAME {
        return None;
    }
    match namespace.fields() {
        [first, relay] if first == b"relay" => std::str::from_utf8(relay).ok(),
        [first, relay, core] if first == b"relay" && core_of(core).is_some() => {
            std::str::from_utf8(relay).ok()
        }
        _ => None,
    }
}

/// The core of a location-update track's PUBLISH, if it names one.
fn relay_core(request: &Request) -> Option<u8> {
    let Message::Publish { namespace, .. } = &request.message else {
        return None;
    };
    match namespace.fields() {
        [_, _, core] => core_of(core),
        _ => None,
    }
}

/// A core's number in decimal, as `track_namespace_of` writes it.
fn core_of(field: &[u8]) -> Option<u8> {
    let text = std::str::from_utf8(field).ok()?;
    let canonical = !text.starts_with('0') || text == "0";
    canonical.then(|| text.parse().ok()).flatten()
}

/// Forgets the waiting lookups of a device that have ended.
struct Forget<'a> {
    server: &'a LocationServer,
    device: &'a [u8],
    away: bool,
}

impl Drop for Forget<'_> {
    fn drop(&mut self) {
        if self.away {
            let away = &self.server.inner.away;
            away.set(away.get() - 1);
        }
        let mut waiting = self.server.inner.waiting.borrow_mut();
        if let Some(waiters) = waiting.get_mut(self.device) {
            waiters.retain(|waiter| !waiter.wake.is_closed());
            if waiters.is_empty() {
                waiting.remove(self.device);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reports `line` (a device or `relay:<name>` at `at`) from core
    /// relay `top`.
    fn report(server: &LocationServer, top: &str, line: &[u8], at: &str) {
        let source = server.inner.directory.borrow_mut().relay(top);
        let change = Change {
            device: line.to_vec(),
            connect_count: 1,
            here: true,
            at: Some(at.as_bytes().to_vec()),
        };
        server.apply(source, vec![change]);
    }

    /// A device at `r<depth>`, below `r<depth-1>` and so on up to `r1`,
    /// below core relay `c`.
    fn chain(depth: usize) -> LocationServer {
        let server = LocationServer::new();
        report(&server, "c", &crate::relay_entry(b"r1"), "c");
        for number in 2..=depth {
            let entry = crate::relay_entry(format!("r{number}").as_bytes());
            report(&server, "c", &entry, &format!("r{}", number - 1));
        }
        report(&server, "c", b"xx/acme/e", &format!("r{depth}"));
        server
    }

    /// A relay that started again elsewhere: what is still on its way from
    /// its session before says nothing of where it is reached.
    #[test]
    fn a_session_the_relay_has_left_does_not_say_where_it_is_reached() {
        let server = LocationServer::new();
        report(&server, "c", b"xx/acme/e", "c");
        let relay = server.inner.directory.borrow_mut().relay("c");
        let at = |port: u16| {
            Arc::new(Addresses {
                internal: vec![([10, 0, 1, 10], port).into()],
                public: Vec::new(),
            })
        };
        server.inner.current.borrow_mut().insert(relay, 2);
        server.started(relay, 2, &at(2));
        server.started(relay, 1, &at(1));
        assert_eq!(server.locate(b"xx/acme/e").unwrap().addresses, at(2));
    }

    #[test]
    fn a_chain_up_to_the_bound_is_followed_to_its_top() {
        for depth in 1..=MAX_CHAIN {
            let located = chain(depth).locate(b"xx/acme/e").unwrap();
            assert_eq!(&*located.relay, "c", "depth {depth}");
            let local = format!("r{depth}");
            assert_eq!(located.local.as_deref(), Some(local.as_str()));
        }
    }

    #[test]
    fn a_chain_beyond_the_bound_is_nowhere_rather_than_short_of_the_top() {
        assert!(chain(MAX_CHAIN + 1).locate(b"xx/acme/e").is_none());
        assert!(chain(MAX_CHAIN + 1).lookup(b"xx/acme/e").is_some());
    }

    /// Reports `line` from core relay `top`: at `at`, a relay below it,
    /// or at `top` itself; arrived, or left.
    fn line(
        server: &LocationServer,
        top: &str,
        line: &[u8],
        at: Option<&str>,
        count: u64,
        here: bool,
    ) {
        let source = server.inner.directory.borrow_mut().relay(top);
        let change = Change {
            device: line.to_vec(),
            connect_count: count,
            here,
            at: at.map(|at| at.as_bytes().to_vec()),
        };
        server.apply(source, vec![change]);
    }

    #[tokio::test]
    async fn a_lookup_away_is_answered_once_the_device_is_elsewhere() {
        let server = LocationServer::new();
        line(&server, "c1", b"xx/acme/d", None, 1, true);
        let waiting = server.wait_away(b"xx/acme/d", ("c1", None), Duration::from_secs(5));
        let moving = async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            // At c1 again, gone for a moment, another device elsewhere:
            // not yet.
            line(&server, "c1", b"xx/acme/d", None, 2, true);
            line(&server, "c1", b"xx/acme/d", None, 2, false);
            line(&server, "c2", b"xx/acme/other", None, 1, true);
            tokio::time::sleep(Duration::from_millis(10)).await;
            assert_eq!(server.waiting(), 1);
            line(&server, "c2", b"xx/acme/d", None, 3, true);
        };
        let (located, ()) = tokio::join!(waiting, moving);
        let located = located.unwrap();
        assert_eq!((&*located.relay, located.connect_count), ("c2", 3));
        assert_eq!(server.waiting(), 0);
    }

    #[tokio::test]
    async fn a_lookup_away_is_answered_once_the_relay_below_moves() {
        let server = LocationServer::new();
        line(
            &server,
            "c1",
            &crate::relay_entry(b"l5"),
            Some("c1"),
            1,
            true,
        );
        line(&server, "c1", b"xx/acme/d", Some("l5"), 1, true);
        let waiting = server.wait_away(b"xx/acme/d", ("c1", None), Duration::from_secs(5));
        let moving = async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            assert_eq!(server.waiting(), 1);
            line(
                &server,
                "c2",
                &crate::relay_entry(b"l5"),
                Some("c2"),
                2,
                true,
            );
        };
        let (located, ()) = tokio::join!(waiting, moving);
        let located = located.unwrap();
        assert_eq!(&*located.relay, "c2");
        assert_eq!(located.local.as_deref(), Some("l5"));
        assert_eq!(server.waiting(), 0);
    }

    #[tokio::test]
    async fn a_lookup_away_ends_with_where_the_device_is_then() {
        let server = LocationServer::new();
        line(&server, "c1", b"xx/acme/d", None, 1, true);
        let wait = Duration::from_millis(30);
        let located = server.wait_away(b"xx/acme/d", ("c1", None), wait).await;
        assert_eq!(&*located.unwrap().relay, "c1");
        let located = server.wait_away(b"xx/acme/d", ("c1", Some(2)), wait).await;
        assert_eq!(&*located.unwrap().relay, "c1");
        assert!(server
            .wait_away(b"xx/acme/none", ("c1", None), wait)
            .await
            .is_none());
        assert_eq!(server.waiting(), 0);
        assert_eq!(server.inner.away.get(), 0);
    }

    #[test]
    fn a_chain_that_loops_is_nowhere() {
        let server = LocationServer::new();
        report(&server, "c", &crate::relay_entry(b"r1"), "r2");
        report(&server, "c", &crate::relay_entry(b"r2"), "r1");
        report(&server, "c", b"xx/acme/e", "r1");
        assert!(server.locate(b"xx/acme/e").is_none());
    }
}
