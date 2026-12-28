//! Following a device that moves: what becomes of its tracks when it leaves,
//! goes silent or turns up at another relay.

use crate::links::Health;
use crate::peers::{Place, ASK_AGAIN, ASK_AGAIN_MAX};
use crate::publish::{publisher_of, said, Answer, Said};
use crate::subscribe::Ending;
use crate::tracks::{Left, Retired, State, Status, Track};
use crate::{add, Hub, Relay};
use moqt::KeyValue;
use moqt_quic::Session;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::Duration;
use tokio::sync::{watch, Notify};
use tokio::task::spawn_local;
use tokio::time::Instant;

/// How long subscribers below wait for a device that left before it is
/// looked for anew: longer than its own subscriptions take to end.
const LEFT_GRACE: Duration = Duration::from_millis(500);

/// A device a track published here is sent after: its name, where it
/// is reached, with an empty name if that is not known yet, and the session
/// to the peer core relay there, unless that is here or not reached now.
pub(crate) struct Following {
    pub(crate) device: Vec<u8>,
    pub(crate) place: Place,
    pub(crate) peer: Option<(u64, Session)>,
}

/// How long a lookup that follows a device waits before it is asked
/// again; a device that moves answers it at once.
const FOLLOW_WAIT: Duration = Duration::from_secs(10);

/// A relay that tracks come from, as [`follow_from_silent`] sees it.
struct Source {
    /// Where the location service places the devices reached over it.
    place: Place,
    /// Below this relay, not a peer.
    below: bool,
    /// The look at all of them that saw it last.
    look: u64,
    health: Health,
    /// While it is silent: its tracks that are followed, and the tasks.
    followed: HashSet<u64>,
    following: tokio::task::JoinSet<()>,
}

impl Relay {
    /// Tracks waiting here for a device that left are looked for anew.
    pub(crate) fn following_departures(self) -> Relay {
        if let Some(locations) = &self.hub.locations {
            let hub = Rc::downgrade(&self.hub);
            locations.feed.on_departure(move |device| {
                if let Some(hub) = hub.upgrade() {
                    hub.device_left(device);
                }
            });
        }
        self
    }
}

impl Hub {
    /// Whether a track is sent after its device by the follower told
    /// through `alone`.
    fn is_followed_by(&self, track_id: u64, alone: &Rc<Notify>) -> bool {
        let state = self.state.borrow();
        let track = state.tracks.get(&track_id);
        let follower = track.and_then(|track| track.follows.as_ref());
        follower.is_some_and(|follower| Rc::ptr_eq(follower, alone))
    }

    /// Whether a track exists and nobody takes it.
    fn is_alone(&self, track_id: u64) -> bool {
        let state = self.state.borrow();
        state
            .tracks
            .get(&track_id)
            .is_some_and(|track| track.subscribers.is_empty())
    }

    /// Lets a track kept for its device go, if still nobody takes it: as
    /// when a track's last subscriber leaves.
    fn let_go(&self, track_id: u64) {
        let mut state = self.state.borrow_mut();
        let alone = state
            .tracks
            .get(&track_id)
            .is_some_and(|track| track.subscribers.is_empty());
        if alone {
            if let Some(track) = state.remove_track(track_id) {
                track.status.send_replace(Status::Gone);
                track.cancel.notify_one();
            }
        }
    }

    /// The source of a track ended. Only the uplink it is on now counts,
    /// and not while it moves: a move finishes by itself. Gone, the track
    /// is looked for anew; ended, it ends.
    pub(crate) fn source_ended(self: &Rc<Self>, id: u64, uplink: (u64, u64), gone: bool) {
        // What it sent last may have come together with its end.
        let mut last = Vec::new();
        self.datagrams.take(&mut last);
        self.pass(&mut last);
        let ours = {
            let mut state = self.state.borrow_mut();
            let Some(mut track) = state.tracks.get_mut(&id) else {
                return;
            };
            if track.uplink != Some(uplink) {
                // The one it left: what it did not bring, the new one may.
                if let Some(retired) = &mut track.retired {
                    retired.ended |= retired.uplink == uplink;
                }
                return;
            }
            let moves = track.moving.is_some() || track.incoming.is_some();
            if moves {
                // Left to the move; kept in case the move is undone.
                track.left = Some(if gone {
                    Left::Gone
                } else {
                    Left::Ended(Status::Ended)
                });
                if let Some(moving) = &track.moving {
                    moving.notify_one();
                }
            }
            !moves
        };
        if !ours {
            return;
        }
        if gone {
            self.source_gone(id);
        } else {
            self.end(id, Status::Ended);
        }
    }

    /// The publisher of a track went away without ending it: a device or a
    /// relay below that moved, or the session the track came over broke.
    /// Relays above and peers among its subscribers are
    /// told GOING_AWAY and look for it themselves. The others keep their
    /// subscription if one of them asked to wait: the track waits here again
    /// and is looked for anew, above or through the location service, which
    /// is told to avoid a peer that just sent it away. With nobody left who
    /// waits, the track ends as gone.
    pub(crate) fn source_gone(self: &Rc<Self>, id: u64) {
        let (told, rerouted) = {
            let mut state = self.state.borrow_mut();
            let state = &mut *state;
            let Some(mut track) = state.tracks.get_mut(&id) else {
                return;
            };
            let told = self.take_routers(&mut track);
            let left = track.source.take();
            track.left = None;
            // Nobody sends it after a device any more.
            if let Some(follower) = track.follows.take() {
                follower.notify_one();
            }
            let retired = track.retired.take();
            let uplink = track.uplink.take();
            let seen = retired.as_ref().and_then(|retired| retired.seen);
            for uplink in [uplink, retired.as_ref().map(|retired| retired.uplink)]
                .into_iter()
                .flatten()
            {
                state.uplinks.remove(&uplink);
            }
            // Whatever still serves the old source stops.
            std::mem::replace(&mut track.cancel, Rc::new(Notify::new())).notify_one();
            let waits = track.subscribers.iter().any(|subscriber| subscriber.waits);
            // It had a publisher until now: the wait for the next one begins.
            if uplink.is_some() {
                track.until = track.wait.map(|wait| Instant::now() + wait);
            }
            // Kept for those that wait, what passed is remembered for the
            // drain time, as when a track moves: the source found next may
            // be behind this one, another core of ours or a peer that has
            // the track over a slower path, and bring again what passed.
            let remembered = uplink.or(retired.map(|retired| retired.uplink));
            let seen = track.largest.max(seen);
            if let Some(uplink) = remembered.filter(|_| waits && seen.is_some()) {
                track.retired = Some(Retired {
                    uplink,
                    from: None,
                    seen,
                    ended: true,
                });
                let (hub, drain) = (Rc::downgrade(self), self.drain());
                spawn_local(async move {
                    tokio::time::sleep(drain).await;
                    let Some(hub) = hub.upgrade() else { return };
                    let mut state = hub.state.borrow_mut();
                    let Some(mut track) = state.tracks.get_mut(&id) else {
                        return;
                    };
                    if track
                        .retired
                        .as_ref()
                        .is_some_and(|retired| retired.uplink == uplink)
                    {
                        track.retired = None;
                    }
                });
            }
            if waits {
                track.status.send_replace(Status::Waiting);
            }
            let name = track.name.clone();
            drop(track);
            if waits {
                state.waiting.insert(name);
            } else if let Some(track) = state.remove_track(id) {
                track.status.send_replace(Status::Gone);
            }
            (told, waits.then_some(left))
        };
        for evicted in told {
            evicted.notify_one();
        }
        if let Some(left) = rerouted {
            add(&self.rerouted, 1);
            self.look(id, left, left.and_then(|left| self.peer_place(left)));
        }
    }

    /// Takes the relays above and the peers off a track: each looks for it
    /// itself, once told through what this gives.
    pub(crate) fn take_routers(&self, track: &mut Track) -> Vec<Rc<Notify>> {
        let mut told = Vec::new();
        track.subscribers.retain(|subscriber| {
            let routes = self.routes_itself(subscriber.session_id);
            if routes {
                told.push(subscriber.evicted.clone());
            }
            !routes
        });
        told
    }

    /// A device left this relay and everything below it. Peers and
    /// relays above that wait here for its tracks are told GOING_AWAY at
    /// once, so they look elsewhere instead of waiting where the device
    /// will not appear. Subscribers below are given `LEFT_GRACE` first:
    /// the device's own subscriptions, which wait in its namespace too,
    /// end by then, and only the tracks others still wait for are looked
    /// for anew.
    fn device_left(self: &Rc<Self>, device: &[u8]) {
        let found: Vec<u64> = {
            let state = self.state.borrow();
            // Tracks are looked for by their namespace as the device's
            // name, so only those in exactly its namespace count.
            if !state.waiting.for_device(device) {
                return;
            }
            let Some(namespace) = moqt_location::device_namespace(device) else {
                return;
            };
            state
                .waiting
                .under(&namespace)
                .filter(|(waiting, _)| *waiting == namespace)
                .filter_map(|name| state.by_name.get(name).copied())
                .collect()
        };
        for id in found {
            let told = {
                let mut state = self.state.borrow_mut();
                let Some(mut track) = state.tracks.get_mut(&id) else {
                    continue;
                };
                let told = self.take_routers(&mut track);
                let unwanted = self.is_unwanted(&track);
                drop(track);
                if unwanted {
                    if let Some(track) = state.remove_track(id) {
                        track.status.send_replace(Status::Gone);
                        track.cancel.notify_one();
                    }
                } else if self.locator.borrow().is_some() {
                    self.keep(spawn_local(self.clone().look_again(id)));
                }
                told
            };
            for evicted in told {
                evicted.notify_one();
            }
        }
    }

    /// Looks for a track whose device left anew, after `LEFT_GRACE`, if it
    /// still waits here.
    async fn look_again(self: Rc<Self>, id: u64) {
        tokio::time::sleep(LEFT_GRACE).await;
        let waits = {
            let state = self.state.borrow();
            let track = state.tracks.get(&id);
            track.is_some_and(|track| state.waiting.contains(&track.name))
        };
        if waits {
            add(&self.rerouted, 1);
            self.look(id, None, None);
        }
    }

    /// Whether a track sent after a device still goes to its place: here,
    /// where the device or the relay below takes it by itself; at a peer
    /// core relay, while our link to it takes it.
    fn reaches(&self, track_id: u64, place: &Place) -> bool {
        if self.own_place().as_ref() == Some(place) {
            return true;
        }
        let peer = self.peers.borrow().get(place).map(|(peer_id, _)| *peer_id);
        peer.is_some_and(|peer_id| self.subscribes(track_id, peer_id))
    }

    /// Whether a session subscribes to a track.
    pub(crate) fn subscribes(&self, track_id: u64, session_id: u64) -> bool {
        let state = self.state.borrow();
        state.tracks.get(&track_id).is_some_and(|track| {
            track
                .subscribers
                .iter()
                .any(|subscriber| subscriber.session_id == session_id)
        })
    }

    /// Whether a track comes from the session `source`, or is asked for
    /// there, and is the device's own: one sent into a device is not where
    /// the device is, and follows it. From a relay below, where the device
    /// is `below`, only such tracks count.
    fn may_leave(&self, id: u64, source: u64, below: bool) -> bool {
        let state = self.state.borrow();
        state.tracks.get(&id).is_some_and(|track| {
            let from = track.uplink.map(|(from, _)| from).or(track.source);
            from == Some(source) && track.follows.is_none() && (!below || self.holds(&track.name.0))
        })
    }

    /// The device of a track left `source`, which is silent and cannot say
    /// so: the track is looked for anew, and not there.
    fn source_left(self: &Rc<Self>, id: u64, source: u64) {
        let uplink = {
            let mut state = self.state.borrow_mut();
            let Some(mut track) = state.tracks.get_mut(&id) else {
                return;
            };
            let from = track.uplink.map(|(from, _)| from).or(track.source);
            if from != Some(source) {
                return;
            }
            // Also if it was published to us: looked for, it is not taken
            // from there again, as its session is still open.
            track.source = Some(source);
            track.uplink
        };
        match uplink {
            Some(uplink) => self.source_ended(id, uplink, true),
            None => self.source_gone(id),
        }
    }
}

/// Whether a track comes from a publisher other than the one that these
/// properties name.
pub(crate) fn other_publisher(track: &Track, properties: &[KeyValue]) -> bool {
    track.uplink.is_some()
        && matches!(&*track.status.borrow(), Status::Live(theirs)
            if publisher_of(theirs) != publisher_of(properties))
}

/// Whether a track left with nobody is kept for the device it is sent
/// after: its follower is told, and the track stays.
pub(crate) fn kept_for_device(state: &State, track_id: u64) -> bool {
    let follower = state
        .tracks
        .get(&track_id)
        .and_then(|track| track.follows.clone());
    if let Some(alone) = &follower {
        alone.notify_one();
    }
    follower.is_some()
}

/// Sends a track published here into a device's namespace after the
/// device, for as long as the track lasts. Where the device is reached,
/// the track is offered until taken there, again after 50 ms doubling to
/// 1 s while the device has not asked for it; `placed` is the answer to
/// the first offer, if one was made. While its place is not known, a lookup
/// waits for the device to appear. Taken, a lookup waits for the device to be reached
/// elsewhere, as when it moves or its relay below moves, and the track is
/// offered there. The place before lets it go once the device's session
/// there ends; a device that comes here takes it as any subscriber does.
/// Left with nobody, as when the device's session or relay was lost
/// without a move, the track is kept for `Limits::follow_hold`: the
/// device is looked up anew and the track offered where it is found,
/// until taken; past the hold with nobody, it goes. Left by the link to
/// the device's place while others take it, as when the network to that
/// peer failed, it is offered there again the same way. Once its publisher
/// went away it is sent after the device no more: another publisher's is
/// followed anew.
pub(crate) async fn follow_device(
    hub: Rc<Hub>,
    track_id: u64,
    device: Vec<u8>,
    mut place: Place,
    placed: Option<Answer>,
) {
    let Some(locator) = hub.locator.borrow().clone() else {
        return;
    };
    let alone = Rc::new(Notify::new());
    let status = {
        let mut state = hub.state.borrow_mut();
        let Some(mut track) = state.tracks.get_mut(&track_id) else {
            return;
        };
        // Its publisher may have gone before this began.
        if track.uplink.is_none() {
            return;
        }
        track.follows = Some(alone.clone());
        track.status.subscribe()
    };
    let mut status = status;
    // Whether the lookup has said where the device is since the last offer:
    // only there is the track offered again, and only after the wait.
    let mut confirmed = placed.is_none();
    let mut taken = match placed {
        Some(mut answer) => tokio::select! {
            said = said(&mut answer) => said != Said::NotNow,
            _ = track_over(&mut status, Duration::ZERO) => return,
        },
        None => place.0.is_empty() || hub.own_place().as_ref() == Some(&place),
    };
    let mut wait = ASK_AGAIN;
    let mut last_offer = tokio::time::Instant::now();
    // Since when nobody takes the track, while it is kept.
    let mut alone_since: Option<tokio::time::Instant> = None;
    loop {
        if alone_since.is_some() && !hub.is_alone(track_id) {
            alone_since = None;
        }
        if !taken && confirmed {
            taken = hub.own_place().as_ref() == Some(&place) || {
                add(&hub.offered_after, 1);
                last_offer = tokio::time::Instant::now();
                hub.offer_to_peer(&locator, track_id, &place).await
            };
            confirmed = false;
        }
        // Taken, the lookup waits long for a move; not yet, it looks
        // again soon, and the track is offered again.
        let lasting = if taken { FOLLOW_WAIT } else { wait };
        let asking = locator
            .lookups
            .lookup_away(&device, lasting, (&place.0, place.1));
        let held = alone_since.map(|since| since + hub.limits.follow_hold);
        let answer = tokio::select! {
            answer = asking => answer,
            _ = track_over(&mut status, Duration::ZERO) => return,
            () = alone.notified() => {
                if !hub.is_followed_by(track_id, &alone) {
                    return;
                }
                let alone_now = hub.is_alone(track_id);
                if alone_now && alone_since.is_none() {
                    alone_since = Some(tokio::time::Instant::now());
                }
                if taken && (alone_now || !hub.reaches(track_id, &place)) {
                    taken = false;
                    confirmed = false;
                    // Refused just now, it was not taken: the wait goes on.
                    if last_offer.elapsed() > ASK_AGAIN_MAX {
                        wait = ASK_AGAIN;
                    }
                }
                continue;
            }
            () = tokio::time::sleep_until(held.unwrap_or_else(tokio::time::Instant::now)), if held.is_some() => {
                if hub.is_alone(track_id) {
                    hub.let_go(track_id);
                    return;
                }
                alone_since = None;
                continue;
            }
        };
        match answer {
            Ok(moqt_location::lookup::Answer::Found {
                relay,
                core,
                addresses,
                ..
            }) => {
                hub.reached_at(&relay, addresses);
                let found = (relay, core);
                if found != place {
                    place = found;
                    taken = false;
                    wait = ASK_AGAIN;
                } else if !taken {
                    wait = (wait * 2).min(ASK_AGAIN_MAX);
                }
                confirmed = true;
            }
            // Nowhere, or no answer: asked again after a wait.
            _ => {
                if paused(&mut status, &mut wait).await {
                    return;
                }
            }
        }
    }
}

/// Waits `wait`, then doubles it up to `ASK_AGAIN_MAX`. True if the track
/// ended meanwhile.
pub(crate) async fn paused(status: &mut watch::Receiver<Status>, wait: &mut Duration) -> bool {
    let over = tokio::select! {
        () = tokio::time::sleep(*wait) => false,
        _ = track_over(status, Duration::ZERO) => true,
    };
    *wait = (*wait * 2).min(ASK_AGAIN_MAX);
    over
}

/// At a core relay that finds devices: takes tracks away from relays that
/// fell silent, below it or peers it linked to, if their devices are found
/// elsewhere meanwhile.
///
/// A line that breaks for some seconds ends nothing, and nothing moves for
/// that alone: the link is most often back before anything else could be
/// set up. But a device may have left over a line of its own, or its relay
/// by another link, and the relay it left cannot say so while it is silent;
/// its session here would end only at its idle timeout. So the location
/// service is asked, for each track that comes from a silent relay, and
/// only as long as it is silent: while all is well nothing is asked.
///
/// A track a peer sends us after a device here needs none of this: its
/// sender follows the device (`follow_device`), over the peer's own link.
pub(crate) async fn follow_from_silent(hub: Rc<Hub>) {
    let rules = hub.hop_rules.borrow().clone();
    let mut sources: HashMap<u64, Source> = HashMap::new();
    let mut ticks = tokio::time::interval(rules.sample);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    for look in 1.. {
        ticks.tick().await;
        let mut any_silent = false;
        {
            let (peers, below) = (hub.peers.borrow(), hub.relays_below.borrow());
            let peers = peers
                .iter()
                .map(|(place, (id, session))| (Some(place), *id, session));
            let below = below.iter().map(|(id, session)| (None, *id, session));
            for (peer, id, session) in peers.chain(below) {
                let source = sources.entry(id).or_insert_with(|| Source {
                    place: peer
                        .cloned()
                        .or_else(|| hub.own_place())
                        .unwrap_or_default(),
                    below: peer.is_none(),
                    look,
                    health: Health::default(),
                    followed: HashSet::new(),
                    following: tokio::task::JoinSet::new(),
                });
                source.look = look;
                hub.judge(id, session, &mut source.health, &rules);
                if source.health.silent {
                    any_silent = true;
                } else if !source.followed.is_empty() {
                    source.followed.clear();
                    source.following = tokio::task::JoinSet::new();
                }
            }
        }
        // A session that ended: its tracks are looked for anew as they are.
        sources.retain(|_, source| source.look == look);
        if !any_silent {
            continue;
        }
        // The tracks that come from each, and those asked for there.
        let state = hub.state.borrow();
        let come = state
            .uplinks
            .iter()
            .map(|((from, _), track)| (*from, *track));
        let mut tracks: Vec<(u64, u64)> = come
            .filter(|(from, _)| sources.get(from).is_some_and(|from| from.health.silent))
            .collect();
        for (from, source) in &sources {
            if source.health.silent {
                let asked = state.tracks.ledger.tracks_of(*from);
                tracks.extend(asked.into_iter().map(|track| (*from, track)));
            }
        }
        for (from, track) in tracks {
            let Some(source) = sources.get_mut(&from) else {
                continue;
            };
            if !source.followed.contains(&track) && hub.may_leave(track, from, source.below) {
                source.followed.insert(track);
                let follow = follow_away(hub.clone(), track, from, source.place.clone());
                source.following.spawn_local(follow);
            }
        }
    }
}

/// Waits until the location service names another place than `place` for the
/// device of a track; then `source`, silent there, counts as gone.
async fn follow_away(hub: Rc<Hub>, id: u64, source: u64, place: Place) {
    let Some(locator) = hub.locator.borrow().clone() else {
        return;
    };
    let found = {
        let state = hub.state.borrow();
        state.tracks.get(&id).map(|track| {
            let device = track.name.0.fields().join(&b'/');
            (device, track.status.subscribe())
        })
    };
    let Some((device, mut status)) = found else {
        return;
    };
    let mut wait = ASK_AGAIN;
    loop {
        let asking = locator
            .lookups
            .lookup_away(&device, FOLLOW_WAIT, (&place.0, place.1));
        let answer = tokio::select! {
            answer = asking => answer,
            _ = track_over(&mut status, Duration::ZERO) => return,
        };
        if let Ok(moqt_location::lookup::Answer::Found {
            relay,
            core,
            addresses,
            ..
        }) = answer
        {
            hub.reached_at(&relay, addresses);
            let found = (relay, core);
            // Here, it comes from below by itself.
            if found != place && hub.own_place().as_ref() != Some(&found) {
                return hub.source_left(id, source);
            }
        }
        if paused(&mut status, &mut wait).await {
            return;
        }
    }
}

/// Resolves once the track is over for its subscribers: ended by its
/// publisher, or gone with it. For one that asked to wait `wait` for a
/// publisher, if at all, also once the track lost its publisher and has had
/// none for so long.
pub(crate) async fn track_over(status: &mut watch::Receiver<Status>, wait: Duration) -> Ending {
    let mut until = None;
    loop {
        match &*status.borrow_and_update() {
            Status::Ended | Status::Failed(_) => return Ending::TrackOver,
            Status::Gone => return Ending::Gone,
            Status::Live(_) => until = None,
            Status::Waiting | Status::Pending => {
                let from_now = (!wait.is_zero()).then(|| Instant::now() + wait);
                until = until.or(from_now);
            }
        }
        tokio::select! {
            // Gone without a word: only a publisher ends a track.
            changed = status.changed() => if changed.is_err() {
                return Ending::Gone;
            },
            () = tokio::time::sleep_until(until.unwrap_or_else(Instant::now)), if until.is_some() => {
                return Ending::Gone;
            }
        }
    }
}
