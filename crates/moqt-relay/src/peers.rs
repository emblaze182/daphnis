//! The other core relays: finding a device at one of them, linking to it, and
//! asking them for what the sessions here watch.

use crate::follow::{follow_from_silent, Following};
use crate::identity::{is_server, PEER};
use crate::publish::{said, Said};
use crate::sessions::run_session;
use crate::tracks::{crossing, Cover, Downstream, Status, Target, TrackName, Wanted};
use crate::{cores, Hub, Relay, PROBE_EVERY, UPSTREAM_TIMEOUT};
use moqt::session::Role;
use moqt::{KeyValue, Namespace, Parameters};
use moqt_location::Addresses;
use moqt_quic::{implementation_option, Session};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::spawn_local;
use tokio::time::Instant;

/// How a core relay finds a device that is not here: the location
/// service, and the other core relays by name.
pub struct Locator {
    pub lookups: moqt_location::lookup::LookupClient,
    /// Where this relay reaches itself, if it runs a relay per core: each
    /// core is a peer of the others. Tried before the addresses the
    /// location servers have of it.
    pub own: Option<SocketAddr>,
    /// The endpoint and configuration links to peers are made with: one of
    /// IPv6 reaches IPv4 addresses too, not the other way round.
    pub endpoint: quinn::Endpoint,
    pub config: quinn::ClientConfig,
    /// The name every peer is reached by where certificates are not
    /// checked. Where they are, each peer is reached by its own
    /// name as a core relay, `c2.core-relay.relay-net`, and its
    /// certificate must name it so.
    pub server_name: String,
    /// What crosses between regions: watches of what lies under these
    /// prefixes are asked of the core relays of every region, all others of
    /// this region's only.
    pub across: Vec<Namespace>,
}

/// What a relay asks of others for its sessions' watches, for its
/// holders to follow.
pub(crate) struct Covered(watch::Sender<Rc<Cover>>);

impl Default for Covered {
    fn default() -> Covered {
        Covered(watch::channel(Rc::default()).0)
    }
}

/// How often a track is looked for again when the location service still
/// names the relay that just sent it away, before that answer is taken:
/// the relay refuses again if the device is truly not there.
const AVOID_TRIES: u32 = 5;

/// The first wait between those lookups, doubled each time.
const AVOID_BACKOFF: Duration = Duration::from_millis(5);

/// How long linking to a peer at one of its addresses may take, handshake
/// and SETUP: a few round trips between core relays on a healthy path.
const PEER_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// How long after one address of a peer the next is tried beside it.
const NEXT_ADDRESS: Duration = Duration::from_millis(200);

/// The first wait before a watch refused or ended at a relay elsewhere is
/// asked again, and before a peer that could not be reached is tried
/// again; each wait doubles up to `ASK_AGAIN_MAX`.
pub(crate) const ASK_AGAIN: Duration = Duration::from_millis(50);

pub(crate) const ASK_AGAIN_MAX: Duration = Duration::from_secs(1);

/// The watches held at one session, by what each asks: its number, and
/// the handle that ends it when dropped.
type Held = HashMap<Wanted, (u64, oneshot::Sender<()>)>;

/// Where a device is reached: the core relay at the top of its chain, and
/// that relay's core on a server with a relay per core.
pub(crate) type Place = (String, Option<u8>);

impl Relay {
    /// Lets this core relay find devices elsewhere, and repeat the
    /// watches of its sessions to the other core relays.
    pub fn set_locator(&self, locator: Locator) {
        let hub = &self.hub;
        let first = hub.locator.replace(Some(Rc::new(locator))).is_none();
        if first {
            let (linked, links) = mpsc::unbounded_channel();
            *hub.peers_linked.borrow_mut() = Some(linked);
            hub.begin_passing();
            hub.keep(spawn_local(serve_peers(hub.clone(), links)));
            hub.keep(spawn_local(follow_from_silent(hub.clone())));
        }
        hub.cover_changed();
        hub.repeat_to_peers();
    }
}

impl Hub {
    /// Whether a peer that watches here wants a track that is here, not from
    /// another peer, and that it does not have from here.
    pub(crate) fn peer_still_wants(&self, track_id: u64, session_id: u64) -> bool {
        let state = self.state.borrow();
        state.tracks.get(&track_id).is_some_and(|track| {
            let has = |subscriber: &Downstream| subscriber.session_id == session_id;
            let own = track
                .publisher()
                .is_some_and(|from| !self.routes_itself(from));
            own && !track.subscribers.iter().any(has)
                && state.track_watchers.iter().any(|watcher| {
                    watcher.routes && watcher.session_id == session_id && watcher.wants(&track.name)
                })
        })
    }

    /// The peer core relay we linked to over `session_id`.
    pub(crate) fn peer_place(&self, session_id: u64) -> Option<Place> {
        self.peers
            .borrow()
            .iter()
            .find(|(_, (id, _))| *id == session_id)
            .map(|(place, _)| place.clone())
    }

    /// The location service said where a core relay takes connections.
    pub(crate) fn reached_at(&self, relay: &str, addresses: Arc<Addresses>) {
        let mut servers = self.servers.borrow_mut();
        match servers.get_mut(relay) {
            Some(known) => *known = addresses,
            None => {
                servers.insert(relay.to_string(), addresses);
            }
        }
    }

    /// The session to a peer core relay by name, linking to it first if
    /// there is none: at the first of its addresses to answer, each tried a
    /// moment after the one before. Served like every session, so what it
    /// sends back arrives.
    pub(crate) async fn peer(
        self: &Rc<Self>,
        locator: &Locator,
        name: &str,
        core: Option<u8>,
        own: Option<String>,
    ) -> Option<(u64, Session)> {
        let key: Place = (name.to_string(), core);
        let lock = self
            .peer_connecting
            .borrow_mut()
            .entry(key.clone())
            .or_default()
            .clone();
        let asked = Instant::now();
        let mut in_vain = lock.lock().await;
        if self.stopped() {
            return None;
        }
        // A peer that told us GOAWAY, as before its certificate ends,
        // is linked to anew.
        if let Some(found) = self.peers.borrow().get(&key) {
            if found.1.goaway().is_none() && found.1.connection().close_reason().is_none() {
                return Some(found.clone());
            }
        }
        // Tried while this one waited for its turn: many that want the same
        // silent peer do not wait for it one after the other.
        if in_vain.is_some_and(|at| at >= asked) {
            return None;
        }
        let itself = locator.own.filter(|_| own.as_deref() == Some(name));
        let mut addresses: Vec<SocketAddr> = itself.into_iter().collect();
        {
            // With a device found there, then in the lists of core relays.
            let (servers, named) = (self.servers.borrow(), self.named.borrow());
            let listed = named.values().flatten();
            let listed = listed.filter(|relay| relay.name == name);
            let listed = listed.map(|relay| &relay.addresses);
            for address in servers
                .get(name)
                .into_iter()
                .chain(listed)
                .flat_map(|at| at.each())
            {
                if !addresses.contains(&address) {
                    addresses.push(address);
                }
            }
        }
        // A peer's core is named in the link's first connection ID, so the
        // kernel there delivers it to that core.
        let mut config = locator.config.clone();
        if let Some(core) = core {
            moqt_quic::shared_port::to_core(&mut config, usize::from(core));
        }
        let server_name = if self.checking {
            device_auth::server_name(device_auth::ServerRole::CoreRelay, name)
        } else {
            locator.server_name.clone()
        };
        let mut options = vec![implementation_option()];
        if let Some(own) = own {
            options.push(KeyValue::Bytes(
                moqt_location::PEER_OPTION,
                own.into_bytes(),
            ));
        }
        let mut tries = tokio::task::JoinSet::new();
        // When the one tried last has had its time, too.
        let mut limit = PEER_CONNECT_TIMEOUT;
        for (n, address) in (0..).zip(addresses) {
            let after = NEXT_ADDRESS * n;
            limit = PEER_CONNECT_TIMEOUT + after;
            let (endpoint, checking) = (locator.endpoint.clone(), self.checking);
            let (config, server_name) = (config.clone(), server_name.clone());
            let options = options.clone();
            tries.spawn_local(async move {
                tokio::time::sleep(after).await;
                let connection = endpoint
                    .connect_with(config, address, &server_name)
                    .ok()?
                    .await
                    .ok()?;
                if checking && !is_server(&connection, &server_name, PEER) {
                    connection.close(0u32.into(), b"not the peer named");
                    return None;
                }
                Session::start(connection, Role::Client, options).await.ok()
            });
        }
        let linking = async {
            while let Some(tried) = tries.join_next().await {
                if let Ok(Some(session)) = tried {
                    return Some(session);
                }
            }
            None
        };
        // A peer that does not answer is given up soon, and asked again
        // later by the search that wanted it.
        let linked = tokio::time::timeout(limit, linking).await;
        let Ok(Some(session)) = linked else {
            *in_vain = Some(Instant::now());
            return None;
        };
        session.connection().set_probe_every(Some(PROBE_EVERY));
        let session_id = self.state.borrow_mut().next_id();
        self.peers
            .borrow_mut()
            .insert(key.clone(), (session_id, session.clone()));
        self.peer_sessions.borrow_mut().insert(session_id);
        if let Some(linked) = &*self.peers_linked.borrow() {
            let _ = linked.send((key, session_id, session.clone()));
        }
        Some((session_id, session))
    }

    /// The watches here changed: what is asked of others follows. The
    /// asking starts with the first watch, so a relay nobody watches at
    /// links to no peer for it.
    pub(crate) fn cover_changed(self: &Rc<Self>) {
        let cover = self.state.borrow().cover();
        let wanted = !cover.is_empty();
        let across = match &*self.locator.borrow() {
            Some(locator) => crossing(&cover, &locator.across),
            None => Cover::new(),
        };
        for (covered, now) in [(&self.cover, cover), (&self.cover_across, across)] {
            covered.0.send_if_modified(|held| {
                let changed = **held != now;
                if changed {
                    *held = Rc::new(now);
                }
                changed
            });
        }
        if wanted && !self.repeating.replace(true) {
            self.keep(spawn_local(repeat_up(self.clone())));
            self.repeat_to_peers();
        }
    }

    /// Asks every core relay of this region and every other core of this
    /// server for what the watches here want, and those of other regions for
    /// what of it crosses. One asked on some of its cores already is asked
    /// again as a whole: the search for another core ends where no location
    /// server names the relay for a while.
    pub(crate) fn repeat_to_peers(self: &Rc<Self>) {
        let across = match &*self.locator.borrow() {
            Some(locator) if self.repeating.get() => !locator.across.is_empty(),
            _ => return,
        };
        let own = self.locations.as_ref().map(|locations| &locations.name);
        for relay in self.named.borrow().values().flatten() {
            if own != Some(&relay.name) && (across || !relay.elsewhere) {
                // Over the link there is, if any: it tells on which cores.
                self.repeat_to(&relay.name, relay.elsewhere, None);
            }
        }
        if let (Some(own), Some(register)) = (own, self.register.borrow().as_ref()) {
            let others = (0..register.cores())
                .filter_map(|core| u8::try_from(core).ok())
                .filter(|core| *core != register.core());
            for core in others {
                self.repeat_to(own, false, Some(core));
            }
        }
    }

    /// Asks one peer, of another region or of this one, on one core of it or
    /// on whichever it gives, unless it is asked there already.
    pub(crate) fn repeat_to(self: &Rc<Self>, name: &str, elsewhere: bool, core: Option<u8>) {
        let mut asked = self.asked.borrow_mut();
        if !asked.entry(name.to_string()).or_default().insert(core) {
            return;
        }
        let (hub, name) = (self.clone(), name.to_string());
        self.keep(spawn_local(async move {
            repeat_to_peer(&hub, &name, elsewhere, core).await;
            let mut asked = hub.asked.borrow_mut();
            if let Some(cores) = asked.get_mut(&name) {
                cores.remove(&core);
                if cores.is_empty() {
                    asked.remove(&name);
                }
            }
        }));
    }

    /// A relay elsewhere could not send us a PUBLISH for a track: the
    /// sessions here that want it are told so, and subscribe by
    /// themselves (3.6.3).
    fn skipped_elsewhere(&self, name: &TrackName) {
        let state = self.state.borrow();
        let wanting = state
            .track_watchers
            .iter()
            .filter(|watcher| !watcher.routes && watcher.wants(name));
        for watcher in wanting {
            watcher.skips.tell(name.clone());
        }
    }

    /// This core relay as the location service names a place.
    pub(crate) fn own_place(&self) -> Option<Place> {
        let name = self.locations.as_ref()?.name.clone();
        let core = self
            .register
            .borrow()
            .as_ref()
            .map(cores::CoreRegister::core);
        Some((name, core))
    }

    /// Where a PUBLISH into `namespace` from `session_id` is sent besides
    /// the sessions here, at a core relay that finds devices: after the
    /// device of the namespace, from where it is reached now. None for the
    /// device itself, and for a device reached through the publisher's own
    /// link (the relay below delivers there, and its devices' own tracks
    /// come that way). A device found nowhere now, and one at a relay that is
    /// not reached now, may be a moment later: the track, if others take it,
    /// is sent after it then.
    pub(crate) async fn where_to_send(
        self: &Rc<Self>,
        session_id: u64,
        namespace: &Namespace,
    ) -> Option<Following> {
        let locator = self.locator.borrow().clone()?;
        let own = self.own_place()?;
        let mine = self
            .own_names
            .borrow()
            .get(&session_id)
            .is_some_and(|name| name.is_prefix_of(namespace));
        if mine {
            return None;
        }
        let device = namespace.fields().join(&b'/');
        let through = self
            .locations
            .as_ref()
            .and_then(|locations| locations.feed.reached_through(&device));
        if let Some(through) = through {
            if through == session_id || self.siblings(session_id).contains(&through) {
                return None;
            }
            return Some(Following {
                device,
                place: own,
                peer: None,
            });
        }
        let answer = locator.lookups.lookup(&device, Duration::ZERO).await;
        let (relay, core, addresses) = match answer {
            Ok(moqt_location::lookup::Answer::Found {
                relay,
                core,
                addresses,
                ..
            }) => (relay, core, addresses),
            Err(moqt_location::lookup::LookupError::TooLong) => return None,
            Ok(_) | Err(moqt_location::lookup::LookupError::Unavailable) => {
                return Some(Following {
                    device,
                    place: Place::default(),
                    peer: None,
                });
            }
        };
        self.reached_at(&relay, addresses);
        let place = (relay, core);
        if place == own {
            return Some(Following {
                device,
                place,
                peer: None,
            });
        }
        let peer = self
            .peer(&locator, &place.0, place.1, Some(own.0.clone()))
            .await;
        Some(Following {
            device,
            place,
            peer,
        })
    }

    /// Offers a live track to the peer core relay at `place`, and waits
    /// for its answer: whether it takes the track, or has it already.
    pub(crate) async fn offer_to_peer(
        self: &Rc<Self>,
        locator: &Locator,
        track_id: u64,
        place: &Place,
    ) -> bool {
        let own = self
            .locations
            .as_ref()
            .map(|locations| locations.name.clone());
        let Some((peer_id, peer)) = self.peer(locator, &place.0, place.1, own).await else {
            return false;
        };
        let properties = {
            let state = self.state.borrow();
            let Some(track) = state.tracks.get(&track_id) else {
                return false;
            };
            if track.subscribers.iter().any(|s| s.session_id == peer_id) {
                return true;
            }
            let live = match &*track.status.borrow() {
                Status::Live(properties) => properties.clone(),
                _ => return false,
            };
            live
        };
        let (answered, mut answer) = watch::channel(None);
        let target = Target {
            session_id: peer_id,
            session: peer,
            asked: Rc::default(),
            skips: None,
            grants: None,
            answered: Some(answered),
        };
        self.offer(track_id, &properties, vec![target]);
        said(&mut answer).await != Said::NotNow
    }
}

/// Looks for the device of a waiting track elsewhere and, found at
/// another core relay, subscribes there, for as long as the track's
/// subscribers wait: a later one that waits longer keeps the search going.
/// Found here, the track keeps waiting for it below. Begun by [`Hub::look`],
/// and ended with the track or once it has a source.
///
/// An answer it cannot use is asked again after a wait that doubles up to
/// a second: none, as no location server
/// could be reached or it holds too many waiting lookups; one naming this relay while
/// the device is not here, or a relay it has no address of, as the location
/// service has not yet heard of a move or sees a chain broken for a
/// moment; or a peer it cannot reach now. One naming `avoid`, the peer
/// that just sent the track away, is asked again a few times, then taken:
/// that peer sends it away again if the device is not there.
pub(crate) async fn locate(hub: Rc<Hub>, id: u64, avoid: Option<Place>) {
    let Some(locator) = hub.locator.borrow().clone() else {
        return;
    };
    let namespace = match hub.state.borrow().tracks.get(&id) {
        Some(track) => track.name.0.clone(),
        None => return,
    };
    let own = hub
        .locations
        .as_ref()
        .map(|locations| locations.name.clone());
    let device = namespace.fields().join(&b'/');
    let mut backoff = AVOID_BACKOFF;
    let mut avoided = 0;
    while let Some(left) = hub.time_left(id) {
        let answer = locator.lookups.lookup(&device, left).await;
        let (relay, core) = match answer {
            Ok(moqt_location::lookup::Answer::Found {
                relay,
                core,
                addresses,
                ..
            }) => {
                hub.reached_at(&relay, addresses);
                (relay, core)
            }
            // Not found within that wait, no location server reachable, or
            // too many lookups waiting there: asked again, as below.
            Ok(moqt_location::lookup::Answer::NotFound | moqt_location::lookup::Answer::Busy)
            | Err(moqt_location::lookup::LookupError::Unavailable) => (String::new(), None),
            Err(moqt_location::lookup::LookupError::TooLong) => return,
        };
        // On a server with a relay per core, a device on another core of
        // this one is reached as at a peer, on its core.
        let own_core = hub
            .register
            .borrow()
            .as_ref()
            .map(cores::CoreRegister::core);
        let here = core.is_none() || core == own_core;
        let place = (relay, core);
        let relay = &place.0;
        if relay.is_empty() {
        } else if own.as_ref() == Some(relay) && here {
            if hub.holds(&namespace) {
                // Here: the track will come from below.
                return;
            }
        } else if avoid.as_ref() == Some(&place) && avoided < AVOID_TRIES {
            avoided += 1;
        } else if let Some(found) = hub.peer(&locator, relay, core, own.clone()).await {
            let mut state = hub.state.borrow_mut();
            let state = &mut *state;
            if let Some(mut track) = state.tracks.get_mut(&id) {
                state.waiting.remove(&track.name);
                hub.ask(id, &mut track, found);
            }
            return;
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(1));
    }
}

/// Serves the sessions we open to peers, each in a task of its own beside
/// this one. A peer is linked to from wherever it is first needed, as from a
/// request of a relay below, and those share one turn on the thread
/// ([`turns`](crate::turns)): served there, every call to the peer would share it too.
async fn serve_peers(hub: Rc<Hub>, mut links: mpsc::UnboundedReceiver<(Place, u64, Session)>) {
    while let Some((place, session_id, session)) = links.recv().await {
        let hub = hub.clone();
        spawn_local(async move {
            run_session(&hub, session_id, &session, None, false).await;
            let mut peers = hub.peers.borrow_mut();
            if peers.get(&place).is_some_and(|(id, _)| *id == session_id) {
                peers.remove(&place);
            }
            hub.peer_sessions.borrow_mut().remove(&session_id);
        });
    }
}

/// Holds what the watches here want at the relay above, whichever it is
/// now: asked anew over a new one, and let go over the old one once the
/// new has answered.
async fn repeat_up(hub: Rc<Hub>) {
    let mut cover = hub.cover.0.subscribe();
    let mut changes = hub.upstream_changes.0.subscribe();
    let mut previous = None;
    loop {
        changes.borrow_and_update();
        let above = hub
            .upstream
            .borrow()
            .clone()
            .filter(|(_, above)| above.goaway().is_none());
        let Some((_, above)) = above else {
            previous = None;
            if changes.changed().await.is_err() {
                return;
            }
            continue;
        };
        let changed = async {
            let _ = changes.changed().await;
        };
        previous = Some(hold_cover(&hub, &above, &mut cover, changed, previous.take()).await);
    }
}

/// Holds what the watches here want at one peer core relay, or what of it
/// crosses at one of another region: on one core of it, or on whichever core
/// its kernel gives. Linked to anew after a break or a GOAWAY, the old link
/// let go once the new has answered; tried again while it cannot be reached,
/// as long as a location server says it is there. A peer that says it runs a
/// relay per core is asked on each, over a link of its own.
async fn repeat_to_peer(hub: &Rc<Hub>, name: &str, elsewhere: bool, core: Option<u8>) {
    let mut cover = match elsewhere {
        true => hub.cover_across.0.subscribe(),
        false => hub.cover.0.subscribe(),
    };
    let mut wait = ASK_AGAIN;
    let mut previous = None;
    loop {
        if cover.borrow_and_update().is_empty() {
            previous = None;
            if cover.changed().await.is_err() {
                return;
            }
            continue;
        }
        let Some(locator) = hub.locator.borrow().clone() else {
            return;
        };
        let own = hub
            .locations
            .as_ref()
            .map(|locations| locations.name.clone());
        let here = own.as_deref() == Some(name);
        let Some((_, session)) = hub.peer(&locator, name, core, own).await else {
            let is_named = |relays: &Vec<moqt_location::NamedRelay>| {
                relays.iter().any(|relay| relay.name == name)
            };
            if hub.stopped() || !(here || hub.named.borrow().values().any(is_named)) {
                return;
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(ASK_AGAIN_MAX);
            continue;
        };
        let linked = Instant::now();
        // It may run on more cores, or fewer, than before it started again:
        // each is asked, or the peer as a whole if it has only one.
        let cores = moqt_location::cores_of(session.peer_setup()).unwrap_or(1);
        if !here {
            if cores > 1 {
                for other in (0..cores).filter_map(|core| u8::try_from(core).ok()) {
                    hub.repeat_to(name, elsewhere, Some(other));
                }
            } else {
                hub.repeat_to(name, elsewhere, None);
            }
            if core.is_some() != (cores > 1) {
                return;
            }
        }
        if core.is_some_and(|core| u64::from(core) >= cores) {
            return;
        }
        let gone = async {
            let _ = session.goaway_received().await;
        };
        previous = Some(hold_cover(hub, &session, &mut cover, gone, previous.take()).await);
        // One that takes every link and closes it at once, as it stops, is
        // not linked to as fast as links come up.
        if linked.elapsed() < ASK_AGAIN_MAX {
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(ASK_AGAIN_MAX);
        } else {
            wait = ASK_AGAIN;
        }
    }
}

/// Holds the cover at `session` until `ends`: each prefix asked once, one
/// refused or ended there asked again after a wait, one no longer wanted
/// let go. `previous`, the watches held where we asked before, are let go
/// once every first ask here is answered, make before break.
async fn hold_cover(
    hub: &Rc<Hub>,
    session: &Session,
    cover: &mut watch::Receiver<Rc<Cover>>,
    ends: impl std::future::Future<Output = ()>,
    mut previous: Option<Held>,
) -> Held {
    let (answers, mut answered) = mpsc::unbounded_channel();
    let mut held = Held::new();
    let mut number = 0;
    let mut first: Option<HashSet<u64>> = None;
    let mut again: Option<Instant> = None;
    let mut wait = ASK_AGAIN;
    // Whether to go through all that is wanted: at first, when it changed,
    // and when one is to be asked again; not at each answer.
    let mut due = true;
    tokio::pin!(ends);
    loop {
        if std::mem::take(&mut due) {
            again = None;
            let wanted = cover.borrow_and_update().clone();
            // Sorted, as `cover_of` makes it.
            held.retain(|asked, _| wanted.binary_search(asked).is_ok());
            let mut asked = HashSet::new();
            for what in wanted.iter() {
                if held.contains_key(what) {
                    continue;
                }
                number += 1;
                let (cancel, cancelled) = oneshot::channel();
                held.insert(what.clone(), (number, cancel));
                asked.insert(number);
                spawn_local(hold_watch(
                    hub.clone(),
                    session.clone(),
                    what.clone(),
                    number,
                    cancelled,
                    answers.clone(),
                ));
            }
            first.get_or_insert(asked);
        }
        if first.as_ref().is_some_and(HashSet::is_empty) {
            drop(previous.take());
        }
        tokio::select! {
            () = &mut ends => return held,
            changed = cover.changed() => {
                if changed.is_err() {
                    return held;
                }
                due = true;
                wait = ASK_AGAIN;
            }
            Some((what, asked, standing)) = answered.recv() => {
                if let Some(first) = first.as_mut() {
                    first.remove(&asked);
                }
                if standing {
                    wait = ASK_AGAIN;
                } else if held.get(&what).is_some_and(|(number, _)| *number == asked) {
                    held.remove(&what);
                    let at = Instant::now() + wait;
                    again = Some(again.map_or(at, |again| again.min(at)));
                    wait = (wait * 2).min(ASK_AGAIN_MAX);
                }
            }
            () = tokio::time::sleep_until(again.unwrap_or_else(Instant::now)), if again.is_some() => {
                due = true;
            }
        }
    }
}

/// One watch held at a session that routes tracks, until `cancelled` or
/// until it ends there; answers whether it stands, then that it ended.
/// Tracks the relay there could not send us a PUBLISH for go to the
/// sessions here that want them.
async fn hold_watch(
    hub: Rc<Hub>,
    session: Session,
    what: Wanted,
    number: u64,
    mut cancelled: oneshot::Receiver<()>,
    answers: mpsc::UnboundedSender<(Wanted, u64, bool)>,
) {
    let (prefix, name) = what.clone();
    let parameters = Parameters {
        track_name: name,
        ..Parameters::default()
    };
    let asking = tokio::time::timeout(
        UPSTREAM_TIMEOUT,
        session.subscribe_tracks(prefix, parameters),
    );
    let asked = tokio::select! {
        asked = asking => asked,
        _ = &mut cancelled => return,
    };
    let Ok(Ok(mut watch)) = asked else {
        let _ = answers.send((what, number, false));
        return;
    };
    let _ = answers.send((what.clone(), number, true));
    loop {
        tokio::select! {
            skipped = watch.skipped() => match skipped {
                Ok(name) => hub.skipped_elsewhere(&name),
                Err(_) => break,
            },
            _ = &mut cancelled => return,
        }
    }
    let _ = answers.send((what, number, false));
}
