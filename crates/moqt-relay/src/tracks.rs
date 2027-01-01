//! The tracks a relay carries, and who takes them: plain data, and the
//! operations that keep its parts in step. Everything else in the relay reads
//! and changes this one record, [`State`].

use crate::identity::GrantsWatch;
use crate::publish::Said;
use moqt::{KeyValue, Location, Namespace, Parameters, RequestError};
use moqt_quic::Session;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use std::time::Duration;
use tokio::sync::{mpsc, watch, Notify};
use tokio::time::Instant;

/// How long a namespace subscriber may take to accept one message.
pub(crate) const WATCH_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Namespace changes, or tracks it is not offered, waiting for one
/// subscriber before it is dropped.
pub(crate) const WATCH_BACKLOG: usize = 1024;

pub(crate) type TrackName = (Namespace, Vec<u8>);

/// Where a track stands with its publisher.
#[derive(Debug, Clone)]
pub(crate) enum Status {
    /// Nobody publishes the track: its subscribers wait (9.19.6).
    Waiting,
    /// Our SUBSCRIBE is on its way.
    Pending,
    /// The publisher accepted, with these track properties.
    Live(Vec<KeyValue>),
    /// The publisher refused, or could not be asked.
    Failed(RequestError),
    /// The publisher ended the track.
    Ended,
    /// The publisher went away without ending the track, and nobody here
    /// waits for it to appear elsewhere: subscribers are told GOING_AWAY,
    /// so a relay that can route it anew does.
    Gone,
}

pub(crate) struct Publisher {
    pub(crate) session_id: u64,
    pub(crate) session: Session,
}

/// One subscriber of a track.
pub(crate) struct Downstream {
    pub(crate) session_id: u64,
    pub(crate) session: Session,
    /// False until SUBSCRIBE_OK is written: no object may come before it.
    pub(crate) live: bool,
    /// It asked for no objects (3.1.1).
    pub(crate) paused: bool,
    /// Whether it asked to wait for a publisher.
    pub(crate) waits: bool,
    /// The longest a datagram may wait to be sent to it, in milliseconds:
    /// as it asked, or as long as any may here ([`datagram_wait`](crate::subscribe::datagram_wait)).
    pub(crate) datagram_wait: u32,
    /// Subgroup streams opened for it, for PUBLISH_DONE (9.9).
    pub(crate) streams: Rc<Cell<u64>>,
    /// Told when it is taken off a track whose publisher went away: a
    /// relay above or a peer, which looks for the track elsewhere itself.
    pub(crate) evicted: Rc<Notify>,
}

// Measured on 64 bits; a 32-bit build is smaller and only checked not to
// grow past it.
#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<Downstream>() == 40);

#[cfg(not(target_pointer_width = "64"))]
const _: () = assert!(std::mem::size_of::<Downstream>() <= 40);

// One for each track a relay holds: on 64 bits 16 bytes more since a
// track knows whose answers to an offer are awaited, 424 before.
#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<Track>() == 440);

#[cfg(not(target_pointer_width = "64"))]
const _: () = assert!(std::mem::size_of::<Track>() <= 440);

pub(crate) struct Track {
    pub(crate) name: TrackName,
    pub(crate) status: watch::Sender<Status>,
    /// Tells the track's task that the last subscriber left.
    pub(crate) cancel: Rc<Notify>,
    /// Tells a publisher that offered the track that a subscriber is ready
    /// for its objects.
    pub(crate) ready: Rc<Notify>,
    /// The publisher's session and the alias it chose, once it accepted.
    pub(crate) uplink: Option<(u64, u64)>,
    /// The largest location seen or reported by the publisher (3.1.4).
    pub(crate) largest: Option<Location>,
    pub(crate) subscribers: Vec<Downstream>,
    /// Our PUBLISH requests for this track that are not answered yet.
    pub(crate) offers: Vec<Offer>,
    /// The longest a datagram of it may wait to be sent, in milliseconds,
    /// as its publisher says.
    pub(crate) datagram_wait: u32,
    /// The session our SUBSCRIBE for this track went to, until it is
    /// answered and while it lasts; none while the track waits here or is
    /// published to us.
    pub(crate) source: Option<u64>,
    /// The longest that a subscriber asked to wait for a publisher; none if
    /// none did. Whether one that did is still there, each says itself.
    pub(crate) wait: Option<Duration>,
    /// Until when a publisher is looked for: `wait` after the last such
    /// subscriber came, or after the track lost its publisher.
    pub(crate) until: Option<Instant>,
    /// Looks for the track's device elsewhere, while it waits here.
    pub(crate) search: Option<Search>,
    /// While the track moves to another session: the new uplink,
    /// which becomes the track's at its first object.
    pub(crate) incoming: Option<(u64, u64)>,
    /// Told when the track switched to `incoming`.
    pub(crate) moving: Option<Rc<Notify>>,
    /// The uplink the track left, still taken for objects on their way
    /// until it is dropped; objects on it from `from` on came over the new
    /// one already. Without `from`, the track switched before the new one
    /// brought anything; its first object sets `from`. For the drain time
    /// after the track's source went away, the uplink it had then, no
    /// longer taken: the source found next may be behind it, and skips
    /// what passed (`Hub::source_gone`).
    pub(crate) retired: Option<Retired>,
    /// How the track's uplink ended while the track was moving away from
    /// it: left to the move then, and acted on if the move is undone.
    pub(crate) left: Option<Left>,
    /// While voice passes on the track: datagrams, not signals or
    /// pictures on streams. A call is voice flowing, either way.
    pub(crate) voice: Option<Voice>,
    /// While the track is sent after a device (`follow_device`): told when
    /// its last subscriber leaves, as it is then kept for the device, and
    /// when its publisher went away, as nobody sends it then.
    pub(crate) follows: Option<Rc<Notify>>,
    /// Whether every subscriber has it paused: its uplinks are paused then
    /// too (7.2). Kept by [`TrackMut`].
    pub(crate) held: bool,
    /// Told when `held` changes, to the subscriptions that serve the track
    /// ([`Hub::done`](crate::Hub::done)); made by the first of them.
    pub(crate) held_changed: Option<Rc<Notify>>,
}

/// The task of a search ([`locate`](crate::peers::locate)). It ends when this is dropped: with
/// its track, and once that has a source.
pub(crate) struct Search(pub(crate) tokio::task::AbortHandle);

impl Drop for Search {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Voice on a track, as its datagrams are counted: the track carries a
/// call until none has passed for `VOICE_QUIET`.
pub(crate) struct Voice {
    /// Datagrams passed on, wrapping.
    pub(crate) heard: u32,
    /// `heard` when last looked at, and when it was seen to change then.
    seen: u32,
    since: Instant,
}

/// How long a call lasts past its last voice datagram. Voice comes
/// every 20 ms both ways for as long as a call runs, so a pause this long
/// is no call, while a moment lost on a path or a track moved is still
/// one.
const VOICE_QUIET: Duration = Duration::from_secs(3);

/// Tracks are looked at for voice that stopped at most this often, when
/// somebody asks who is in a call.
const VOICE_CHECK: Duration = Duration::from_millis(100);

/// How a track's uplink ended while the track moved.
pub(crate) enum Left {
    /// Its publisher went away: the track is looked for anew.
    Gone,
    /// The track ended there, with this status.
    Ended(Status),
}

/// The uplink a track left when it moved.
pub(crate) struct Retired {
    pub(crate) uplink: (u64, u64),
    pub(crate) from: Option<Location>,
    /// The largest location passed on when the track switched, or brought
    /// by this uplink since: the new one skips up to it.
    pub(crate) seen: Option<Location>,
    /// It has ended, and brings nothing more.
    pub(crate) ended: bool,
}

impl Track {
    /// The session that publishes the track here. While it goes over from
    /// one to another that is the new one, which is sure to bring it: what
    /// is asked of the track then holds when it has switched.
    pub(crate) fn publisher(&self) -> Option<u64> {
        self.incoming.or(self.uplink).map(|(session, _)| session)
    }

    /// What to do with an object on `uplink` at `at`: false to drop it as
    /// one the track's other uplink brings. The first object on the incoming
    /// uplink switches the track over to it first, in `Tracks::take`: from
    /// there on the new uplink brings the track, up to there the old one.
    /// The new one may bring earlier objects after its first, where packets
    /// overtake each other: they are taken only if the old one has ended,
    /// and did not bring them or later ones.
    fn take(&mut self, uplink: (u64, u64), at: Location) -> bool {
        match &mut self.retired {
            Some(retired) if retired.uplink == uplink => {
                let taken = retired.from.is_none_or(|from| at < from);
                if taken {
                    retired.seen = retired.seen.max(Some(at));
                }
                taken
            }
            Some(retired) if self.uplink == Some(uplink) => {
                retired.seen.is_none_or(|seen| at > seen)
                    && (retired.ended || retired.from.is_none_or(|from| at >= from))
            }
            _ => true,
        }
    }

    /// The track's new source answered, with the largest location it has
    /// (3.1.4). A relay, which passes on a publication it has from
    /// elsewhere, may have it over a slower path than the source that
    /// went away: what passed is still skipped (`Hub::source_gone`). The
    /// publisher itself starts a publication of its own, taken as it comes,
    /// and so does the very source that went away, back under its alias.
    pub(crate) fn answered(
        &mut self,
        uplink: (u64, u64),
        largest: Option<Location>,
        relayed: bool,
    ) {
        self.uplink = Some(uplink);
        self.largest = largest;
        self.search = None;
        let again = |retired: &Retired| retired.uplink == uplink;
        if !relayed || self.retired.as_ref().is_some_and(again) {
            self.retired = None;
        }
    }

    /// Makes the incoming uplink the track's. Objects on the old one from
    /// `from` on are dropped; all are taken without `from`.
    pub(crate) fn switch(&mut self, from: Option<Location>) {
        let Some(incoming) = self.incoming.take() else {
            return;
        };
        if let Some(uplink) = self.uplink.replace(incoming) {
            // What a source that went away just before brought is skipped
            // too: the uplink left now may not have caught up with it.
            let before = self.retired.take().and_then(|retired| retired.seen);
            self.retired = Some(Retired {
                uplink,
                from,
                seen: self.largest.max(before),
                ended: self.left.is_some(),
            });
        }
        self.source = Some(incoming.0);
        // The move went through: how the old uplink ended no longer
        // matters.
        self.left = None;
        if let Some(moving) = self.moving.take() {
            moving.notify_one();
        }
    }
}

/// One SUBSCRIBE_TRACKS.
pub(crate) struct TrackWatcher {
    pub(crate) id: u64,
    pub(crate) session_id: u64,
    pub(crate) session: Session,
    pub(crate) prefix: Namespace,
    /// Only tracks of this name, when it asked so.
    pub(crate) name: Option<Vec<u8>>,
    /// What our PUBLISH requests to it carry ([`offering`]).
    pub(crate) asked: Rc<Parameters>,
    pub(crate) skips: Skips,
    /// Another watch of its session that was there before it wants some of
    /// the same tracks. Those go to that one, as a session holds a track
    /// once.
    pub(crate) overlaps: bool,
    /// The session's grants, when it is a verified device.
    pub(crate) grants: Option<GrantsWatch>,
    /// The session routes tracks by itself: a peer core relay, or the
    /// relay above. It is offered no track that came from another such
    /// session, which would offer it to it as well, and its watch is not
    /// repeated.
    pub(crate) routes: bool,
}

/// Takes the tracks a SUBSCRIBE_TRACKS is sent no PUBLISH for, to be named
/// to it.
#[derive(Clone)]
pub(crate) struct Skips {
    pub(crate) names: mpsc::Sender<TrackName>,
    /// One was lost, as too many wait: the request ends, and whoever made
    /// it asks anew and hears them all.
    pub(crate) lost: Rc<Cell<bool>>,
}

impl Skips {
    pub(crate) fn tell(&self, name: TrackName) {
        // Closed, there is nobody left to tell.
        if let Err(mpsc::error::TrySendError::Full(_)) = self.names.try_send(name) {
            self.lost.set(true);
        }
    }
}

impl TrackWatcher {
    /// Whether it asked for this track.
    pub(crate) fn wants(&self, name: &TrackName) -> bool {
        self.prefix.is_prefix_of(&name.0) && self.name.as_ref().is_none_or(|only| *only == name.1)
    }
}

/// The parameters of a PUBLISH that answers a SUBSCRIBE_TRACKS: the first
/// ones of its subscription, as asked, and which request it answers
/// (3.6.2).
pub(crate) fn offering(request_id: u64, asked: &Parameters) -> Parameters {
    Parameters {
        authorization_tokens: Vec::new(),
        track_name: None,
        subscribe_tracks_id: Some(request_id),
        ..asked.clone()
    }
}

/// A prefix, and the track name where one is asked, that this relay asks
/// of others for its sessions.
pub(crate) type Wanted = (Namespace, Option<Vec<u8>>);

/// All it asks ([`State::cover`]).
pub(crate) type Cover = Vec<Wanted>;

/// The fewest prefixes that hold every one asked, each with the track name
/// where every one under it asks that prefix and that name.
pub(crate) fn cover_of(mut asked: Vec<(&Namespace, &Option<Vec<u8>>)>) -> Cover {
    // In this order every namespace under a prefix follows it, and a watch
    // of every name comes before those of one name.
    asked.sort_unstable();
    let mut cover: Cover = Vec::new();
    for (prefix, name) in asked {
        match cover.last_mut() {
            Some((held, only)) if held.is_prefix_of(prefix) => {
                if held != prefix || only != name {
                    *only = None;
                }
            }
            _ => cover.push((prefix.clone(), name.clone())),
        }
    }
    cover
}

/// What of a cover is asked of the core relays of other regions: what lies
/// under one of the prefixes that cross between regions, be a watch wider
/// than they are or narrower.
pub(crate) fn crossing(cover: &Cover, across: &[Namespace]) -> Cover {
    let each = cover.iter().flat_map(|(watched, name)| {
        across.iter().filter_map(move |across| {
            if across.is_prefix_of(watched) {
                Some((watched, name))
            } else {
                watched.is_prefix_of(across).then_some((across, name))
            }
        })
    });
    cover_of(each.collect())
}

/// A PUBLISH request of ours that is not answered yet.
pub(crate) struct Offer {
    pub(crate) session_id: u64,
    /// Another offer of the track to the same session, which goes out if it
    /// does not take this one.
    pub(crate) next: Option<Box<Target>>,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<Offer>() == 16);

/// A session to send our PUBLISH for a track to.
pub(crate) struct Target {
    pub(crate) session_id: u64,
    pub(crate) session: Session,
    /// Of the watch it is for; none for a session that did not ask.
    pub(crate) asked: Rc<Parameters>,
    pub(crate) skips: Option<Skips>,
    pub(crate) grants: Option<GrantsWatch>,
    /// For one that waits to know what the session said.
    pub(crate) answered: Option<watch::Sender<Option<Said>>>,
}

pub(crate) enum NamespaceChange {
    Published(Namespace),
    Withdrawn(Namespace),
}

/// One SUBSCRIBE_NAMESPACE.
pub(crate) struct Watcher {
    pub(crate) id: u64,
    pub(crate) prefix: Namespace,
    pub(crate) changes: mpsc::Sender<NamespaceChange>,
}

/// The tracks whose subscribers wait for a publisher, in the order that
/// puts the tracks of a namespace and all below it together, and how many
/// wait in each namespace, by a hash of the namespace as a device name
/// (`xx/acme/4711`), so a device that leaves is checked without a search.
/// Two names with one hash only cost a search, which compares names.
#[derive(Default)]
pub(crate) struct Waiting {
    tracks: BTreeSet<TrackName>,
    devices: HashMap<u64, u32>,
}

impl Waiting {
    /// The hash of a device name given as its fields, the same as of the
    /// name with its `/`.
    fn device<'a>(fields: impl Iterator<Item = &'a [u8]>) -> u64 {
        use std::hash::Hasher;
        let mut hasher = std::hash::DefaultHasher::new();
        for (index, field) in fields.enumerate() {
            if index > 0 {
                hasher.write(b"/");
            }
            hasher.write(field);
        }
        hasher.finish()
    }

    pub(crate) fn of(namespace: &Namespace) -> u64 {
        Waiting::device(namespace.fields().iter().map(Vec::as_slice))
    }

    pub(crate) fn insert(&mut self, name: TrackName) -> bool {
        let device = Waiting::of(&name.0);
        let new = self.tracks.insert(name);
        if new {
            *self.devices.entry(device).or_default() += 1;
        }
        new
    }

    pub(crate) fn remove(&mut self, name: &TrackName) -> bool {
        let removed = self.tracks.remove(name);
        if removed {
            let device = Waiting::of(&name.0);
            if let Some(count) = self.devices.get_mut(&device) {
                *count -= 1;
                if *count == 0 {
                    self.devices.remove(&device);
                }
            }
        }
        removed
    }

    pub(crate) fn contains(&self, name: &TrackName) -> bool {
        self.tracks.contains(name)
    }

    pub(crate) fn len(&self) -> usize {
        self.tracks.len()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &TrackName> {
        self.tracks.iter()
    }

    /// The tracks under a namespace.
    pub(crate) fn under<'a>(
        &'a self,
        namespace: &'a Namespace,
    ) -> impl Iterator<Item = &'a TrackName> {
        let from = (namespace.clone(), Vec::new());
        self.tracks
            .range(from..)
            .take_while(move |(waiting, _)| namespace.is_prefix_of(waiting))
    }

    /// Whether tracks may wait in the namespace that is this device's
    /// name.
    pub(crate) fn for_device(&self, device: &[u8]) -> bool {
        let hash = Waiting::device(device.split(|&byte| byte == b'/'));
        self.devices.contains_key(&hash)
    }
}

/// What a session has on the tracks: the tracks it carries, as
/// their source or a subscriber, and how many of them carry voice over
/// it, either way: calls, as opposed to tracks that only wait or carry
/// signals.
#[derive(Default)]
struct Load {
    tracks: HashSet<u64>,
    live: u32,
}

/// The sessions on one track: those it is carried over, and those its
/// voice passes over.
#[derive(Default, PartialEq, Debug)]
struct Footprint {
    carried: Vec<u64>,
    live: Vec<u64>,
}

impl Footprint {
    fn of(track: &Track) -> Footprint {
        let mut carried: Vec<u64> = track.source.into_iter().collect();
        let mut live = Vec::new();
        let voice = track.voice.is_some();
        if let Some((publisher, _)) = track.uplink.filter(|_| voice) {
            live.push(publisher);
            live.extend(track.source);
        }
        for subscriber in &track.subscribers {
            carried.push(subscriber.session_id);
            if subscriber.live && voice {
                live.push(subscriber.session_id);
            }
        }
        carried.sort_unstable();
        carried.dedup();
        live.sort_unstable();
        live.dedup();
        Footprint { carried, live }
    }
}

/// Every session's load, kept as tracks change, so nothing ever scans the
/// tracks to learn it.
#[derive(Default)]
pub(crate) struct Ledger {
    sessions: HashMap<u64, Load>,
    /// The sessions voice passes over now: as many as the calls.
    pub(crate) in_calls: HashSet<u64>,
}

impl Ledger {
    fn apply(&mut self, id: u64, before: &Footprint, after: &Footprint) {
        for session in &before.carried {
            if after.carried.binary_search(session).is_err() {
                self.sessions
                    .entry(*session)
                    .or_default()
                    .tracks
                    .remove(&id);
            }
        }
        for session in &after.carried {
            if before.carried.binary_search(session).is_err() {
                self.sessions.entry(*session).or_default().tracks.insert(id);
            }
        }
        for session in &before.live {
            if after.live.binary_search(session).is_err() {
                let load = self.sessions.entry(*session).or_default();
                load.live -= 1;
                if load.live == 0 {
                    self.in_calls.remove(session);
                }
            }
        }
        for session in &after.live {
            if before.live.binary_search(session).is_err() {
                let load = self.sessions.entry(*session).or_default();
                load.live += 1;
                if load.live == 1 {
                    self.in_calls.insert(*session);
                }
            }
        }
        for session in before.carried.iter().chain(&before.live) {
            let idle = self
                .sessions
                .get(session)
                .is_some_and(|load| load.tracks.is_empty() && load.live == 0);
            if idle {
                self.sessions.remove(session);
            }
        }
    }

    pub(crate) fn carries(&self, session_id: u64) -> bool {
        self.sessions
            .get(&session_id)
            .is_some_and(|load| !load.tracks.is_empty())
    }

    pub(crate) fn in_call(&self, session_id: u64) -> bool {
        self.sessions
            .get(&session_id)
            .is_some_and(|load| load.live > 0)
    }

    /// The tracks a session carries.
    pub(crate) fn tracks_of(&self, session_id: u64) -> Vec<u64> {
        self.sessions
            .get(&session_id)
            .map(|load| load.tracks.iter().copied().collect())
            .unwrap_or_default()
    }
}

/// The tracks, with the ledger of what each session has on them. A track
/// is changed only through `get_mut`, whose guard brings the ledger up to
/// date when it is dropped.
#[derive(Default)]
pub(crate) struct Tracks {
    pub(crate) map: HashMap<u64, Track>,
    pub(crate) ledger: Ledger,
    /// The tracks voice passes on, to find those it stopped on.
    voiced: HashSet<u64>,
    /// When they were last looked at.
    voice_checked: Option<Instant>,
}

impl Tracks {
    pub(crate) fn get(&self, id: &u64) -> Option<&Track> {
        self.map.get(id)
    }

    pub(crate) fn get_mut(&mut self, id: &u64) -> Option<TrackMut<'_>> {
        let before = Footprint::of(self.map.get(id)?);
        Some(TrackMut {
            id: *id,
            tracks: self,
            before,
        })
    }

    fn insert(&mut self, id: u64, track: Track) {
        let after = Footprint::of(&track);
        self.map.insert(id, track);
        self.ledger.apply(id, &Footprint::default(), &after);
        self.verify();
    }

    fn remove(&mut self, id: &u64) -> Option<Track> {
        let track = self.map.remove(id)?;
        self.voiced.remove(id);
        self.ledger
            .apply(*id, &Footprint::of(&track), &Footprint::default());
        self.verify();
        Some(track)
    }

    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&u64, &Track)> {
        self.map.iter()
    }

    /// Takes or drops an object at `at` on `uplink` (`Track::take`), the
    /// first on the track's incoming uplink switching it over; gives the
    /// track to pass the object on. The track's source, uplink and
    /// subscribers must not be changed through it.
    pub(crate) fn take(
        &mut self,
        id: u64,
        uplink: (u64, u64),
        at: Location,
    ) -> Option<(bool, &mut Track)> {
        // One lookup per object; the ledger is brought up to date by hand
        // in the rare case that the object switches the track over.
        let track = self.map.get_mut(&id)?;
        if track.incoming == Some(uplink) {
            let before = Footprint::of(track);
            track.switch(Some(at));
            let after = Footprint::of(track);
            if after != before {
                self.ledger.apply(id, &before, &after);
            }
        }
        // A track that switched before its new uplink brought anything
        // (`QUIET_SWITCH`): the first object there tells where the old one
        // stops, as at a switch.
        if let Some(retired) = &mut track.retired {
            if retired.from.is_none() && track.uplink == Some(uplink) {
                retired.from = Some(at);
            }
        }
        Some((track.take(uplink, at), track))
    }

    /// Voice began to pass on a track: it carries a call, over its
    /// publisher, its source and its subscribers.
    pub(crate) fn voice_began(&mut self, id: u64) {
        let Some(track) = self.map.get_mut(&id) else {
            return;
        };
        if track.voice.is_some() {
            return;
        }
        let before = Footprint::of(track);
        track.voice = Some(Voice {
            heard: 0,
            seen: 0,
            since: Instant::now(),
        });
        let after = Footprint::of(track);
        self.ledger.apply(id, &before, &after);
        self.voiced.insert(id);
        self.verify();
    }

    /// Ends the calls of the tracks no voice passed on for
    /// `VOICE_QUIET`; looks at most every `VOICE_CHECK`, and only at the
    /// tracks with voice.
    pub(crate) fn voice_stopped(&mut self, now: Instant) {
        if self
            .voice_checked
            .is_some_and(|at| now.saturating_duration_since(at) < VOICE_CHECK)
        {
            return;
        }
        self.voice_checked = Some(now);
        let (map, ledger) = (&mut self.map, &mut self.ledger);
        let mut ended = false;
        self.voiced.retain(|id| {
            let Some(track) = map.get_mut(id) else {
                return false;
            };
            let Some(voice) = &mut track.voice else {
                return false;
            };
            if voice.heard != voice.seen {
                voice.seen = voice.heard;
                voice.since = now;
                return true;
            }
            if now.saturating_duration_since(voice.since) < VOICE_QUIET {
                return true;
            }
            let before = Footprint::of(track);
            track.voice = None;
            ledger.apply(*id, &before, &Footprint::of(track));
            ended = true;
            false
        });
        if ended {
            self.verify();
        }
    }

    /// Raises the largest location the track has seen.
    pub(crate) fn saw(&mut self, id: u64, at: Location) {
        if let Some(track) = self.map.get_mut(&id) {
            if track.largest < Some(at) {
                track.largest = Some(at);
            }
        }
    }

    /// In debug builds, as in tests and the chaos test, the ledger is
    /// checked against the tracks after every change.
    fn verify(&self) {
        #[cfg(debug_assertions)]
        {
            let mut expected = Ledger::default();
            for (id, track) in &self.map {
                expected.apply(*id, &Footprint::default(), &Footprint::of(track));
            }
            let view = |ledger: &Ledger| -> BTreeMap<u64, (BTreeSet<u64>, u32)> {
                ledger
                    .sessions
                    .iter()
                    .map(|(session, load)| {
                        (*session, (load.tracks.iter().copied().collect(), load.live))
                    })
                    .collect()
            };
            assert_eq!(view(&self.ledger), view(&expected), "the ledger lost track");
            assert_eq!(
                self.ledger.in_calls, expected.in_calls,
                "the ledger lost a call"
            );
        }
    }
}

/// A track being changed; the ledger follows when it is dropped.
pub(crate) struct TrackMut<'a> {
    id: u64,
    tracks: &'a mut Tracks,
    before: Footprint,
}

impl std::ops::Deref for TrackMut<'_> {
    type Target = Track;
    fn deref(&self) -> &Track {
        self.tracks
            .map
            .get(&self.id)
            .expect("a guarded track stays")
    }
}

impl std::ops::DerefMut for TrackMut<'_> {
    fn deref_mut(&mut self) -> &mut Track {
        self.tracks
            .map
            .get_mut(&self.id)
            .expect("a guarded track stays")
    }
}

impl Drop for TrackMut<'_> {
    fn drop(&mut self) {
        let track: &mut Track = self;
        let held = !track.subscribers.is_empty()
            && track.subscribers.iter().all(|subscriber| subscriber.paused);
        if held != track.held {
            track.held = held;
            if let Some(changed) = &track.held_changed {
                changed.notify_waiters();
            }
        }
        let after = Footprint::of(self);
        if after != self.before {
            self.tracks.ledger.apply(self.id, &self.before, &after);
        }
        self.tracks.verify();
    }
}

#[derive(Default)]
pub(crate) struct State {
    next_id: u64,
    /// Who announced which namespace, the latest last.
    pub(crate) published: BTreeMap<Namespace, Vec<Publisher>>,
    pub(crate) tracks: Tracks,
    pub(crate) by_name: HashMap<TrackName, u64>,
    /// (publisher session, its Track Alias) to our track.
    pub(crate) uplinks: HashMap<(u64, u64), u64>,
    /// The tracks whose subscribers wait for a publisher.
    pub(crate) waiting: Waiting,
    pub(crate) watchers: Vec<Watcher>,
    pub(crate) track_watchers: Vec<TrackWatcher>,
}

impl State {
    pub(crate) fn next_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// The publisher for a namespace: the longest prefix of it announced by a
    /// session that is open, and among its announcers the latest; `but` only
    /// if there is no other.
    pub(crate) fn publisher_for(
        &self,
        namespace: &Namespace,
        but: Option<u64>,
    ) -> Option<(u64, Session)> {
        let fields = namespace.fields();
        (1..=fields.len()).rev().find_map(|length| {
            let prefix = Namespace(fields[..length].to_vec());
            let open =
                |publisher: &&Publisher| publisher.session.connection().close_reason().is_none();
            let mut publishers = self.published.get(&prefix)?.iter().rev().filter(open);
            let latest = publishers.next()?;
            let publisher = match but {
                Some(but) if latest.session_id == but => publishers
                    .find(|publisher| publisher.session_id != but)
                    .unwrap_or(latest),
                _ => latest,
            };
            Some((publisher.session_id, publisher.session.clone()))
        })
    }

    pub(crate) fn remove_track(&mut self, id: u64) -> Option<Track> {
        let track = self.tracks.remove(&id)?;
        self.by_name.remove(&track.name);
        self.waiting.remove(&track.name);
        let retired = track.retired.as_ref().map(|retired| retired.uplink);
        for uplink in [track.uplink, track.incoming, retired]
            .into_iter()
            .flatten()
        {
            self.uplinks.remove(&uplink);
        }
        Some(track)
    }

    pub(crate) fn add_track(&mut self, name: TrackName, status: Status) -> u64 {
        let id = self.next_id();
        self.by_name.insert(name.clone(), id);
        self.tracks.insert(
            id,
            Track {
                name,
                status: watch::channel(status).0,
                cancel: Rc::new(Notify::new()),
                ready: Rc::new(Notify::new()),
                uplink: None,
                largest: None,
                subscribers: Vec::new(),
                offers: Vec::new(),
                datagram_wait: u32::MAX,
                source: None,
                wait: None,
                until: None,
                search: None,
                incoming: None,
                moving: None,
                retired: None,
                left: None,
                voice: None,
                follows: None,
                held: false,
                held_changed: None,
            },
        );
        id
    }

    /// The sessions that asked for the tracks of this namespace with
    /// SUBSCRIBE_TRACKS, without the track's publisher and without those
    /// that are subscribed already (3.6). A track from a peer or the relay
    /// above goes to no peer: each peer asks every other for itself.
    /// Watches of a session that gets it through another are told so.
    pub(crate) fn targets(&self, track_id: u64, publisher_id: u64, routed: bool) -> Vec<Target> {
        let Some(track) = self.tracks.get(&track_id) else {
            return Vec::new();
        };
        self.track_watchers
            .iter()
            .filter(|watcher| {
                watcher.session_id != publisher_id
                    && !(routed && watcher.routes)
                    && watcher.wants(&track.name)
                    && !track
                        .subscribers
                        .iter()
                        .any(|subscriber| subscriber.session_id == watcher.session_id)
            })
            .filter(|watcher| {
                let twice = self.has_earlier_watch(watcher, &track.name);
                if twice {
                    watcher.skips.tell(track.name.clone());
                }
                !twice
            })
            .map(|watcher| Target {
                session_id: watcher.session_id,
                session: watcher.session.clone(),
                asked: watcher.asked.clone(),
                skips: Some(watcher.skips.clone()),
                grants: watcher.grants.clone(),
                answered: None,
            })
            .collect()
    }

    /// Whether a watch its session opened before wants this track too.
    pub(crate) fn has_earlier_watch(&self, watcher: &TrackWatcher, name: &TrackName) -> bool {
        watcher.overlaps
            && self
                .track_watchers
                .iter()
                .take_while(|other| other.id != watcher.id)
                .any(|other| other.session_id == watcher.session_id && other.wants(name))
    }

    /// What this relay's sessions ask for with SUBSCRIBE_TRACKS, as it is
    /// asked of the relay above and of the peer core relays: the fewest
    /// prefixes that hold every watch, each with a track name only where
    /// every watch under it asks that prefix and that name. Watches of the
    /// relay above and of peers are left out, so nothing goes round. Watches
    /// asked upward as they are would overlap, and a track be offered for
    /// the one and skipped for the other.
    pub(crate) fn cover(&self) -> Cover {
        cover_of(
            self.track_watchers
                .iter()
                .filter(|watcher| !watcher.routes)
                .map(|watcher| (&watcher.prefix, &watcher.name))
                .collect(),
        )
    }

    /// Tells the namespace subscribers whose prefix matches. One that
    /// cannot take the change is dropped, and its task resets its stream.
    pub(crate) fn notify(&mut self, namespace: &Namespace, published: bool) {
        self.watchers.retain(|watcher| {
            let Some(suffix) = namespace.suffix_after(&watcher.prefix) else {
                return true;
            };
            let change = if published {
                NamespaceChange::Published(suffix)
            } else {
                NamespaceChange::Withdrawn(suffix)
            };
            watcher.changes.try_send(change).is_ok()
        });
    }
}
