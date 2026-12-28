//! FETCH at the relay: a range of a track already published, as a
//! device fetches a firmware image chunk by chunk and resumes after a
//! break.
//!
//! A FETCH is a read, checked like a SUBSCRIBE, and routed
//! like one: to the session here that announced the namespace, else to the
//! relay above. Tracks under the namespaces given to [`Relay::set_cache`]
//! are kept here once fetched, so thousands of devices fetching one image
//! cost one fetch upstream: the first FETCH fills the cache, the others
//! wait for that fill and are all served from it. Everything else is
//! forwarded and nothing is kept. At most `Limits::fetch_streams` FETCHes
//! are served at once; others wait their turn, so firmware does not crowd
//! out calls on the relay's one core. A turn is held while a FETCH is
//! worked on: one whose write waits on the device gives it back, so
//! devices that read slowly or stop do not keep others waiting, and one
//! that takes nothing for `Limits::fetch_patience` is reset. One whose
//! source is silent for [`SOURCE_SILENT`] gives it back too, until there
//! is something to write.

use crate::identity::Guard;
use crate::rules::Pattern;
use crate::tracks::TrackName;
use crate::{add, going_away, not_understood, Hub, Relay};
use bytes::Bytes;
use moqt::session::is_reserved;
use moqt::{
    request_error, FetchItem, FetchObject, Filter, KeyValue, Location, Message, Missing, Namespace,
    Parameters,
};
use moqt_quic::{refusal, Error, FetchWriter, Request, Session};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};

/// The longest a fill of the cache may take before the FETCHes waiting for
/// it are forwarded instead.
const FILL_MAX: Duration = Duration::from_secs(60);

/// How long a FETCH's source may be silent before the FETCH gives back its
/// turn. Longer than an answer takes from another region, so the relay does
/// not ask for more at once than `Limits::fetch_streams` while the sources
/// answer.
const SOURCE_SILENT: Duration = Duration::from_secs(1);

/// A FETCH's turn among those served at once: held while it is worked
/// on, given back while the device takes nothing or the source is silent.
/// Without a turn it
/// writes nothing more: one byte tells it when the device takes data
/// again, and it waits for a turn before it goes on. So no more than the
/// FETCHes with turns are sending at once, however many devices are slow
/// or stopped, and calls keep their share of the relay.
struct Turn {
    turns: Arc<Semaphore>,
    held: Option<OwnedSemaphorePermit>,
}

impl Turn {
    /// Writes one item in turn. False when the device is gone or took
    /// nothing for the relay's patience; the answer is then cut short.
    async fn write(&mut self, hub: &Hub, writer: &mut FetchWriter, item: &FetchItem<'_>) -> bool {
        let written = async {
            writer.start(item)?;
            loop {
                if self.held.is_none() {
                    let Ok(turn) = self.turns.clone().acquire_owned().await else {
                        return Err(Error::Cancelled);
                    };
                    self.held = Some(turn);
                }
                if writer.write_started(hub.limits.fetch_give_back).await? {
                    return Ok(());
                }
                self.held = None;
                add(&hub.fetch_turns_given_back, 1);
                writer.wait_for_room().await?;
            }
        };
        match written.await {
            Ok(()) => true,
            Err(Error::Stalled) => {
                add(&hub.fetches_too_slow, 1);
                false
            }
            Err(_) => false,
        }
    }
}

impl Turn {
    /// Waits for what the source sends next, without the turn once it has
    /// been silent for [`SOURCE_SILENT`].
    async fn wait<T>(&mut self, hub: &Hub, coming: impl Future<Output = T>) -> T {
        let mut coming = std::pin::pin!(coming);
        if let Ok(came) = tokio::time::timeout(SOURCE_SILENT, &mut coming).await {
            return came;
        }
        if self.held.take().is_some() {
            add(&hub.fetch_turns_given_back, 1);
        }
        coming.await
    }
}

/// One object kept in the cache.
#[derive(Clone)]
struct Stored {
    subgroup: Option<u64>,
    priority: u8,
    properties: Option<Bytes>,
    payload: Bytes,
    /// Its publisher said that it is the last of its group.
    ends_group: bool,
}

impl Stored {
    fn bytes(&self) -> usize {
        self.payload.len() + self.properties.as_ref().map_or(0, Bytes::len)
    }
}

/// One cached track: the objects of the ranges fetched so far, and which
/// ranges those are, first and last location.
#[derive(Default)]
struct Cached {
    objects: BTreeMap<Location, Stored>,
    covered: Vec<(Location, Location)>,
    /// The track's last object, once its publisher said so.
    end_of_track: Option<Location>,
    properties: Vec<KeyValue>,
    /// Told when the fill under way ends.
    filling: Option<watch::Receiver<bool>>,
    /// Larger than the whole cache: always forwarded.
    too_big: bool,
    bytes: usize,
    used: u64,
}

impl Cached {
    /// Whether all of a range is here, as far as the track goes.
    fn covers(&self, (start, end): Range) -> bool {
        let end = match self.end_of_track {
            Some(last) if last < start => return true,
            Some(last) => end.min(last),
            None => end,
        };
        self.covered
            .iter()
            .any(|(from, to)| *from <= start && end <= *to)
    }

    fn cover(&mut self, range: Range) {
        self.covered.push(range);
        self.covered.sort();
        let mut merged: Vec<Range> = Vec::with_capacity(self.covered.len());
        for (from, to) in self.covered.drain(..) {
            match merged.last_mut() {
                Some(last) if from <= after(last.1) => last.1 = last.1.max(to),
                _ => merged.push((from, to)),
            }
        }
        self.covered = merged;
    }
}

/// What a track counts for in the cache beside its objects, about: its name
/// and its record. One that brought no object would stay for good otherwise.
const TRACK_BYTES: usize = 512;

/// The tracks kept for FETCH, bounded by size: the least recently used
/// track goes first.
#[derive(Default)]
pub(crate) struct Cache {
    patterns: Vec<Pattern>,
    tracks: HashMap<TrackName, Rc<RefCell<Cached>>>,
    bytes: usize,
    clock: u64,
}

impl Cache {
    fn wants(&self, namespace: &Namespace) -> bool {
        self.patterns
            .iter()
            .any(|pattern| pattern.matches(namespace))
    }

    fn track(&mut self, name: &TrackName) -> Rc<RefCell<Cached>> {
        self.clock += 1;
        let cached = self.tracks.entry(name.clone()).or_default().clone();
        cached.borrow_mut().used = self.clock;
        cached
    }

    /// Drops the least recently used tracks, other than `keep` and those
    /// being filled, until the cache fits.
    fn evict(&mut self, max: usize, keep: &TrackName) {
        while self.bytes + self.tracks.len() * TRACK_BYTES > max {
            let oldest = self
                .tracks
                .iter()
                .filter(|(name, cached)| *name != keep && cached.borrow().filling.is_none())
                .min_by_key(|(_, cached)| cached.borrow().used)
                .map(|(name, _)| name.clone());
            let Some(oldest) = oldest else {
                return;
            };
            if let Some(gone) = self.tracks.remove(&oldest) {
                self.bytes -= gone.borrow().bytes;
            }
        }
    }
}

impl Relay {
    /// Keeps tracks under these namespaces for FETCH, such as
    /// firmware images, up to `Limits::cache_bytes` in all.
    pub fn set_cache(&self, patterns: Vec<Pattern>) {
        self.hub.cache.borrow_mut().patterns = patterns;
    }
}

impl Hub {
    fn fetch_turns(&self) -> &Arc<Semaphore> {
        self.fetch_turns.get_or_init(|| {
            let turns = usize::try_from(self.limits.fetch_streams.max(1)).unwrap_or(1);
            Arc::new(Semaphore::new(turns))
        })
    }
}

/// First and last location of a range.
type Range = (Location, Location);

/// No object lies behind it: the end of a range that is open.
const LAST: Location = Location {
    group: u64::MAX,
    object: u64::MAX,
};

/// The location next to this one; the last one stays.
fn after(at: Location) -> Location {
    let (group, object) = match at.object.checked_add(1) {
        Some(object) => (at.group, object),
        None => match at.group.checked_add(1) {
            Some(group) => (group, 0),
            None => return at,
        },
    };
    Location { group, object }
}

/// The range a FETCH's location filter names (3.2). `None` for one a FETCH
/// cannot ask for: relative to the largest object, or ending before it
/// starts.
fn asked_range(filter: Option<Filter>) -> Option<Range> {
    let (start, end) = match filter {
        None | Some(Filter::None) => (Location::default(), LAST),
        Some(Filter::From(start)) => (start, LAST),
        Some(Filter::ToGroup(start, group)) => (
            start,
            Location {
                group,
                object: u64::MAX,
            },
        ),
        Some(Filter::To(start, end)) => (start, end),
        Some(Filter::Groups(_) | Filter::NextObject) => return None,
    };
    (start <= end).then_some((start, end))
}

/// The parameters of our own FETCH for a range.
fn asking((start, end): Range) -> Parameters {
    let filter = match end {
        LAST => Filter::From(start),
        Location {
            group,
            object: u64::MAX,
        } => Filter::ToGroup(start, group),
        end => Filter::To(start, end),
    };
    Parameters {
        location_filter: Some(filter),
        ..Parameters::default()
    }
}

/// A FETCH, for as long as it is served.
pub(crate) async fn fetch(hub: Rc<Hub>, session_id: u64, mut request: Request, mut guard: Guard) {
    let Message::Fetch {
        namespace,
        name,
        parameters,
        ..
    } = &request.message
    else {
        return;
    };
    if is_reserved(namespace) {
        let reserved = refusal(request_error::DOES_NOT_EXIST, "reserved namespace");
        let _ = request.reject(reserved).await;
        return;
    }
    let Some(range) = asked_range(parameters.location_filter) else {
        let invalid = refusal(request_error::INVALID_RANGE, "not a range to fetch");
        let _ = request.reject(invalid).await;
        return;
    };
    if parameters.group_order == Some(2) {
        let unsupported = refusal(request_error::NOT_SUPPORTED, "groups counting down");
        let _ = request.reject(unsupported).await;
        return;
    }
    let track = (namespace.clone(), name.clone());
    // Wait for a turn.
    let turns = hub.fetch_turns().clone();
    let held = tokio::select! {
        turn = turns.clone().acquire_owned() => match turn {
            Ok(turn) => turn,
            Err(_) => return,
        },
        _ = request.cancelled() => return,
        _ = guard.lost() => {
            add(&hub.requests_revoked, 1);
            let revoked = refusal(request_error::UNAUTHORIZED, "no longer allowed");
            let _ = request.reject(revoked).await;
            return;
        }
    };
    add(&hub.fetches, 1);
    let turn = Turn {
        turns,
        held: Some(held),
    };
    let cached_here = hub.cache.borrow().wants(&track.0);
    if cached_here {
        cached(hub, session_id, request, track, range, turn).await;
    } else {
        forward(&hub, session_id, request, &track, range, turn).await;
    }
}

/// Where a FETCH goes: the session here that announced the namespace, else
/// the relay above; never back to the session that asked.
fn source(hub: &Hub, namespace: &Namespace, requester: u64) -> Option<(u64, Session)> {
    let local = hub.state.borrow().publisher_for(namespace, None);
    local
        .filter(|(id, _)| *id != requester)
        .or_else(|| hub.upstream_for(requester))
}

/// Why a FETCH found nowhere to go.
fn no_source(hub: &Hub) -> moqt::RequestError {
    let reason = match hub.upstream.borrow().as_ref() {
        None => "no publisher here, and no relay above",
        Some((_, above)) if above.goaway().is_some() => {
            "no publisher here, and the relay above is going away"
        }
        Some(_) => "no publisher for this track",
    };
    refusal(request_error::DOES_NOT_EXIST, reason)
}

/// Forwards a FETCH and passes the answer on, object by object.
async fn forward(
    hub: &Hub,
    session_id: u64,
    mut request: Request,
    track: &TrackName,
    range: Range,
    mut turn: Turn,
) {
    let Some((_, source)) = source(hub, &track.0, session_id) else {
        let _ = request.reject(no_source(hub)).await;
        return;
    };
    add(&hub.fetches_forwarded, 1);
    let asked = tokio::select! {
        asked = turn.wait(hub, source.fetch(track.0.clone(), track.1.clone(), asking(range))) => asked,
        _ = request.cancelled() => return,
    };
    let mut upstream = match asked {
        Ok(upstream) => upstream,
        Err(Error::Refused(error)) => {
            let _ = request.reject(error).await;
            return;
        }
        Err(_) => {
            let _ = request.reject(going_away()).await;
            return;
        }
    };
    if let Some(unknown) = not_understood(&upstream.properties) {
        let _ = request.reject(unknown).await;
        return;
    }
    let properties = upstream.properties.clone();
    // Only one in the range says where the answer ends (3.2).
    let largest = upstream.largest.filter(|largest| *largest <= range.1);
    let answer = request.accept_fetch(largest, properties);
    let Ok(mut writer) = answer.await else {
        return;
    };
    writer.set_patience(hub.limits.fetch_patience);
    loop {
        let next = tokio::select! {
            next = turn.wait(hub, upstream.next()) => next,
            // Dropping `upstream` cancels it there too.
            () = writer.cancelled() => return,
        };
        match next {
            Ok(Some(item)) => {
                if !turn.write(hub, &mut writer, &item).await {
                    return;
                }
            }
            Ok(None) => return writer.finish(),
            // Dropping the writer resets the answer: cut short.
            Err(_) => return,
        }
    }
}

/// Serves a FETCH for a cached track: from the cache once the range is
/// there, filling it first if need be. Every FETCH that arrives during a
/// fill waits for it.
async fn cached(
    hub: Rc<Hub>,
    session_id: u64,
    mut request: Request,
    track: TrackName,
    range: Range,
    mut turn: Turn,
) {
    let mut filled_once = false;
    let max = usize::try_from(hub.limits.cache_bytes).unwrap_or(usize::MAX);
    loop {
        let cached = {
            let mut cache = hub.cache.borrow_mut();
            let cached = cache.track(&track);
            cache.evict(max, &track);
            cached
        };
        let (covered, filling, too_big) = {
            let cached = cached.borrow();
            let covered = cached.covers(range);
            (covered, cached.filling.clone(), cached.too_big)
        };
        if covered {
            return serve(&hub, request, &cached, range, turn).await;
        }
        // Not to be cached, or a fill that did not bring the range: pass
        // the FETCH on as it is.
        if too_big || filled_once {
            return forward(&hub, session_id, request, &track, range, turn).await;
        }
        let mut done = match filling {
            Some(done) => done,
            None => {
                let Some((_, source)) = source(&hub, &track.0, session_id) else {
                    let _ = request.reject(no_source(&hub)).await;
                    return;
                };
                let (tell, done) = watch::channel(false);
                cached.borrow_mut().filling = Some(done.clone());
                add(&hub.fetch_fills, 1);
                tokio::task::spawn_local(fill(hub.clone(), track.clone(), range, source, tell));
                done
            }
        };
        tokio::select! {
            _ = turn.wait(&hub, done.wait_for(|done| *done)) => {}
            _ = request.cancelled() => return,
        }
        filled_once = true;
    }
}

/// What a fill brought.
struct Filled {
    /// Up to where: the end asked for, or the largest object there was.
    end: Location,
    end_of_track: Option<Location>,
    properties: Vec<KeyValue>,
    objects: Vec<(Location, Stored)>,
}

/// Why a fill keeps nothing.
enum NotFilled {
    /// Larger than the whole cache.
    TooBig,
    /// No answer, or one cut short or with objects missing that may exist.
    Broken,
}

/// Fetches a range from upstream into the cache. The objects are kept only
/// once the whole answer came.
async fn fill(
    hub: Rc<Hub>,
    track: TrackName,
    range: Range,
    source: Session,
    tell: watch::Sender<bool>,
) {
    let max = usize::try_from(hub.limits.cache_bytes).unwrap_or(usize::MAX);
    let fetched = tokio::time::timeout(FILL_MAX, fetch_all(&source, &track, range, max)).await;
    let mut cache = hub.cache.borrow_mut();
    let cached = cache.track(&track);
    let mut added = 0;
    let mut replaced = 0;
    {
        let mut cached = cached.borrow_mut();
        cached.filling = None;
        match fetched {
            Ok(Ok(filled)) => {
                for (at, stored) in filled.objects {
                    added += stored.bytes();
                    // Some of it may have been here from another range.
                    if let Some(old) = cached.objects.insert(at, stored) {
                        replaced += old.bytes();
                    }
                }
                if filled.end_of_track.is_some() {
                    cached.end_of_track = filled.end_of_track;
                }
                cached.cover((range.0, filled.end));
                cached.properties = filled.properties;
                cached.bytes = cached.bytes + added - replaced;
            }
            Ok(Err(NotFilled::TooBig)) => cached.too_big = true,
            Ok(Err(NotFilled::Broken)) | Err(_) => {}
        }
    }
    cache.bytes = cache.bytes + added - replaced;
    cache.evict(max, &track);
    hub.fetch_cache_bytes.set(cache.bytes as u64);
    drop(cache);
    let _ = tell.send(true);
}

/// Fetches a range of a track, all of it or nothing, if it is no larger
/// than `max` bytes.
async fn fetch_all(
    source: &Session,
    track: &TrackName,
    range: Range,
    max: usize,
) -> Result<Filled, NotFilled> {
    let broken = |_: Error| NotFilled::Broken;
    let mut upstream = source
        .fetch(track.0.clone(), track.1.clone(), asking(range))
        .await
        .map_err(broken)?;
    if not_understood(&upstream.properties).is_some() {
        return Err(NotFilled::Broken);
    }
    let mut objects: Vec<(Location, Stored)> = Vec::new();
    let mut end_of_track = None;
    let mut last = range.0;
    let mut bytes = 0usize;
    while let Some(item) = upstream.next().await.map_err(broken)? {
        match item {
            FetchItem::Object(object) => {
                last = Location {
                    group: object.group,
                    object: object.object,
                };
                let stored = Stored {
                    subgroup: object.subgroup,
                    priority: object.priority,
                    properties: object.properties.map(Bytes::copy_from_slice),
                    payload: Bytes::copy_from_slice(object.payload),
                    ends_group: false,
                };
                bytes += stored.bytes();
                if bytes > max {
                    return Err(NotFilled::TooBig);
                }
                objects.push((last, stored));
            }
            // As a gap that is not marked.
            FetchItem::EndOfRange {
                group,
                object,
                missing: Missing::NonExistent,
            } => last = Location { group, object },
            FetchItem::EndOfRange { .. } => return Err(NotFilled::Broken),
            FetchItem::EndOfGroup => {
                if let Some((_, stored)) = objects.last_mut().filter(|(at, _)| *at == last) {
                    stored.ends_group = true;
                }
            }
            FetchItem::EndOfTrack => end_of_track = Some(last),
        }
    }
    let end = match upstream.largest {
        Some(largest) => largest.min(range.1),
        // It had to say how far the track goes (3.2): whole as far as it
        // went.
        None if range.1 == LAST => last,
        None => range.1,
    };
    Ok(Filled {
        end,
        end_of_track,
        properties: std::mem::take(&mut upstream.properties),
        objects,
    })
}

/// Answers a FETCH from the cache.
async fn serve(
    hub: &Hub,
    request: Request,
    cached: &Rc<RefCell<Cached>>,
    range: Range,
    mut turn: Turn,
) {
    let (objects, largest, properties) = {
        let cached = cached.borrow();
        let largest = cached.end_of_track.filter(|last| *last <= range.1);
        let end = largest.unwrap_or(range.1);
        // Nothing past the end of the track; checked before the range is
        // taken, which must not run backwards.
        let objects: Option<Vec<(Location, Stored)>> = (range.0 <= end).then(|| {
            let here = cached.objects.range(range.0..=end);
            here.map(|(at, stored)| (*at, stored.clone())).collect()
        });
        (objects, largest, cached.properties.clone())
    };
    let Some(objects) = objects else {
        let invalid = refusal(request_error::INVALID_RANGE, "past the end of the track");
        let _ = request.reject(invalid).await;
        return;
    };
    add(&hub.fetch_cache_hits, 1);
    let Ok(mut writer) = request.accept_fetch(largest, properties).await else {
        return;
    };
    writer.set_patience(hub.limits.fetch_patience);
    for (at, stored) in &objects {
        let object = FetchItem::Object(FetchObject {
            group: at.group,
            subgroup: stored.subgroup,
            object: at.object,
            priority: stored.priority,
            properties: stored.properties.as_deref(),
            payload: &stored.payload,
        });
        if !turn.write(hub, &mut writer, &object).await {
            return;
        }
    }
    let ending = match objects.last() {
        Some((at, _)) if largest == Some(*at) => Some(FetchItem::EndOfTrack),
        Some((_, stored)) if stored.ends_group => Some(FetchItem::EndOfGroup),
        _ => None,
    };
    if let Some(ending) = ending {
        if !turn.write(hub, &mut writer, &ending).await {
            return;
        }
    }
    writer.finish();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tracks asked for once that brought nothing are forgotten like any
    /// other, the least recently used first: each was kept for good, as it
    /// counted for nothing.
    #[test]
    fn tracks_that_brought_nothing_are_forgotten_too() {
        let mut cache = Cache::default();
        let max = 100_000;
        let name = |n: u32| (Namespace::new(["images"]), n.to_be_bytes().to_vec());
        for n in 0..10_000 {
            cache.track(&name(n));
            cache.evict(max, &name(n));
        }
        assert!(cache.tracks.len() < 1_000, "{} kept", cache.tracks.len());
        assert!(cache.tracks.contains_key(&name(9_999)));
    }
}
