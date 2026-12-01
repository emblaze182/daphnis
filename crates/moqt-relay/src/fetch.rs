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
//! out calls on the relay's one core. A turn is held only while a FETCH
//! writes: one whose write waits on the device gives it back, so
//! devices that read slowly or stop do not keep others waiting, and one
//! that takes nothing for `Limits::fetch_patience` is reset.

use crate::rules::Pattern;
use crate::{add, going_away, Guard, Hub, Relay, TrackName};
use bytes::Bytes;
use moqt::session::is_reserved;
use moqt::{
    request_error, FetchItem, FetchKind, FetchObject, KeyValue, Location, Message, Namespace,
    Parameters,
};
use moqt_quic::{refusal, Error, FetchWriter, Request, Session};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};

/// The longest a fill of the cache may take before the FETCHes waiting for
/// it are forwarded instead.
const FILL_MAX: Duration = Duration::from_secs(60);

/// A FETCH's turn among those served at once: held while it
/// writes, given back while the device takes nothing. Without a turn it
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

/// One object kept in the cache.
#[derive(Clone)]
struct Stored {
    subgroup: Option<u64>,
    priority: u8,
    properties: Option<Bytes>,
    payload: Bytes,
}

/// One cached track: the objects of the ranges fetched so far, and which
/// ranges those are, as [start, end) with the end exclusive.
#[derive(Default)]
struct Cached {
    objects: BTreeMap<Location, Stored>,
    covered: Vec<(Location, Location)>,
    /// Where the track ends, exclusive, once its publisher said so: no
    /// object exists from there on.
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
    fn covers(&self, start: Location, end: Location) -> bool {
        let end = match self.end_of_track {
            Some(track_end) => end.min(track_end).max(start),
            None => end,
        };
        start == end
            || self
                .covered
                .iter()
                .any(|(from, to)| *from <= start && end <= *to)
    }

    fn cover(&mut self, start: Location, end: Location) {
        self.covered.push((start, end));
        self.covered.sort();
        let mut merged: Vec<(Location, Location)> = Vec::with_capacity(self.covered.len());
        for (from, to) in self.covered.drain(..) {
            match merged.last_mut() {
                Some(last) if from <= last.1 => last.1 = last.1.max(to),
                _ => merged.push((from, to)),
            }
        }
        self.covered = merged;
    }
}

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
        while self.bytes > max {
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

/// The end of a range as FETCH and FETCH_OK give it (the last object plus
/// one, or object 0 for the whole group), as an exclusive location.
fn exclusive(end: Location) -> Location {
    if end.object == 0 {
        Location {
            group: end.group.saturating_add(1),
            object: 0,
        }
    } else {
        end
    }
}

/// An exclusive end as FETCH and FETCH_OK give it.
fn on_the_wire(end: Location) -> Location {
    if end.object == 0 && end.group > 0 {
        Location {
            group: end.group - 1,
            object: 0,
        }
    } else {
        end
    }
}

/// A FETCH, for as long as it is served.
pub(crate) async fn fetch(hub: Rc<Hub>, session_id: u64, mut request: Request, mut guard: Guard) {
    let Message::Fetch {
        kind, parameters, ..
    } = &request.message
    else {
        return;
    };
    let FetchKind::Standalone {
        namespace,
        name,
        start,
        end,
    } = kind.clone()
    else {
        let unsupported = refusal(request_error::NOT_SUPPORTED, "only standalone fetch");
        let _ = request.reject(unsupported).await;
        return;
    };
    if is_reserved(&namespace) {
        let reserved = refusal(request_error::DOES_NOT_EXIST, "reserved namespace");
        let _ = request.reject(reserved).await;
        return;
    }
    if parameters.group_order == Some(2) {
        let unsupported = refusal(request_error::NOT_SUPPORTED, "groups counting down");
        let _ = request.reject(unsupported).await;
        return;
    }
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
    let track = (namespace, name);
    let range = (start, exclusive(end));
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
    let local = hub.state.borrow().publisher_for(namespace);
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

fn standalone(track: &TrackName, range: (Location, Location)) -> FetchKind {
    FetchKind::Standalone {
        namespace: track.0.clone(),
        name: track.1.clone(),
        start: range.0,
        end: on_the_wire(range.1),
    }
}

/// Forwards a FETCH and passes the answer on, object by object.
async fn forward(
    hub: &Hub,
    session_id: u64,
    mut request: Request,
    track: &TrackName,
    range: (Location, Location),
    mut turn: Turn,
) {
    let Some((_, source)) = source(hub, &track.0, session_id) else {
        let _ = request.reject(no_source(hub)).await;
        return;
    };
    add(&hub.fetches_forwarded, 1);
    let asked = tokio::select! {
        asked = source.fetch(standalone(track, range), Parameters::default()) => asked,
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
    let properties = upstream.properties.clone();
    let answer = request.accept_fetch(
        upstream.end_of_track,
        upstream.end,
        Parameters::default(),
        properties,
    );
    let Ok(mut writer) = answer.await else {
        return;
    };
    writer.set_patience(hub.limits.fetch_patience);
    loop {
        match upstream.next().await {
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
    range: (Location, Location),
    turn: Turn,
) {
    let mut filled_once = false;
    loop {
        let cached = hub.cache.borrow_mut().track(&track);
        let (covered, filling, too_big) = {
            let cached = cached.borrow();
            let covered = cached.covers(range.0, range.1);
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
            _ = done.wait_for(|done| *done) => {}
            _ = request.cancelled() => return,
        }
        filled_once = true;
    }
}

/// What a fill brought: End Of Track, the exclusive end, the track's
/// properties, the objects and their bytes.
type Filled = (
    bool,
    Location,
    Vec<KeyValue>,
    Vec<(Location, Stored)>,
    usize,
);

/// Fetches a range from upstream into the cache. The objects are kept only
/// once the whole answer came.
async fn fill(
    hub: Rc<Hub>,
    track: TrackName,
    range: (Location, Location),
    source: Session,
    tell: watch::Sender<bool>,
) {
    let max = usize::try_from(hub.limits.cache_bytes).unwrap_or(usize::MAX);
    // `Err(true)`: larger than the whole cache.
    let fetched: Result<Result<Filled, bool>, _> = tokio::time::timeout(FILL_MAX, async {
        let mut upstream = source
            .fetch(standalone(&track, range), Parameters::default())
            .await
            .map_err(|_| false)?;
        let mut objects = Vec::new();
        let mut bytes = 0usize;
        while let Some(item) = upstream.next().await.map_err(|_| false)? {
            let FetchItem::Object(object) = item else {
                continue;
            };
            bytes += object.payload.len() + object.properties.map_or(0, <[u8]>::len);
            if bytes > max {
                return Err(true);
            }
            let at = Location {
                group: object.group,
                object: object.object,
            };
            objects.push((
                at,
                Stored {
                    subgroup: object.subgroup,
                    priority: object.priority,
                    properties: object.properties.map(Bytes::copy_from_slice),
                    payload: Bytes::copy_from_slice(object.payload),
                },
            ));
        }
        let end = exclusive(upstream.end);
        Ok((
            upstream.end_of_track,
            end,
            upstream.properties.clone(),
            objects,
            bytes,
        ))
    })
    .await;
    let mut cache = hub.cache.borrow_mut();
    let cached = cache.track(&track);
    let mut added = 0;
    {
        let mut cached = cached.borrow_mut();
        cached.filling = None;
        match fetched {
            Ok(Ok((end_of_track, end, properties, objects, bytes))) => {
                for (at, stored) in objects {
                    cached.objects.insert(at, stored);
                }
                if end_of_track {
                    cached.end_of_track = Some(end);
                }
                cached.cover(range.0, end.min(range.1).max(range.0));
                cached.properties = properties;
                cached.bytes += bytes;
                added = bytes;
            }
            Ok(Err(true)) => cached.too_big = true,
            Ok(Err(false)) | Err(_) => {}
        }
    }
    cache.bytes += added;
    cache.evict(max, &track);
    hub.fetch_cache_bytes.set(cache.bytes as u64);
    drop(cache);
    let _ = tell.send(true);
}

/// Answers a FETCH from the cache.
async fn serve(
    hub: &Hub,
    request: Request,
    cached: &Rc<RefCell<Cached>>,
    range: (Location, Location),
    mut turn: Turn,
) {
    let (objects, end, end_of_track, properties) = {
        let cached = cached.borrow();
        let (end, end_of_track) = match cached.end_of_track {
            Some(track_end) if track_end <= range.1 => (track_end, true),
            _ => (range.1, false),
        };
        // Nothing to send past the end of the track; checked before the
        // range is taken, which must not run backwards.
        let objects: Vec<(Location, Stored)> = if end <= range.0 {
            Vec::new()
        } else {
            cached
                .objects
                .range(range.0..end)
                .map(|(at, stored)| (*at, stored.clone()))
                .collect()
        };
        (objects, end, end_of_track, cached.properties.clone())
    };
    if end <= range.0 {
        let invalid = refusal(request_error::INVALID_RANGE, "past the end of the track");
        let _ = request.reject(invalid).await;
        return;
    }
    add(&hub.fetch_cache_hits, 1);
    let answer = request.accept_fetch(
        end_of_track,
        on_the_wire(end),
        Parameters::default(),
        properties,
    );
    let Ok(mut writer) = answer.await else {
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
    writer.finish();
}
