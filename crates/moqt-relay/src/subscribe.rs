//! Subscriptions, both ways: a subscriber joins a track here, and the track is
//! subscribed to where its publisher is, looked for as long as somebody waits.

use crate::follow::{kept_for_device, track_over};
use crate::identity::{reserved, Guard};
use crate::peers::{locate, Place};
use crate::streams::Arrivals;
use crate::tracks::{Downstream, Left, Search, Status, Track, TrackName};
use crate::{add, going_away, not_understood, Hub, Limits, UPSTREAM_TIMEOUT};
use moqt::{
    publish_done, request_error, Filter, Location, Message, Namespace, Parameters, RequestError,
};
use moqt_quic::{refusal, Error, Request, RequestEnd, Session};
use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;
use tokio::sync::{watch, Notify};
use tokio::task::spawn_local;
use tokio::time::Instant;

/// The longest a subscriber waits for a publisher, whatever it asks: a time
/// this far ahead can still be reckoned with.
const LONGEST_WAIT: Duration = Duration::from_secs(365 * 24 * 3600);

/// How much longer than a subscriber waits the answer of another relay, which
/// waits as long, may take.
const ANSWER_MARGIN: Duration = Duration::from_secs(1);

/// The longest retry interval of a publisher that we wait for on behalf of
/// subscribers: milliseconds plus one, as REQUEST_ERROR carries it (9.4.1).
const BUSY_MAX: u64 = UPSTREAM_TIMEOUT.as_millis() as u64 + 1;

/// The track properties OBJECT_DELIVERY_TIMEOUT and
/// SUBGROUP_DELIVERY_TIMEOUT (10.1, 10.2), in milliseconds.
pub(crate) const TIMEOUT_PROPERTIES: [u64; 2] = [0x02, 0x06];

/// How long a subscription refused as UNAVAILABLE waits at least before it
/// is asked again: an older one of ours is still at the other relay.
const DUPLICATE_RETRY: Duration = Duration::from_millis(50);

/// One track's subscription to its publisher.
struct Upstream {
    hub: Rc<Hub>,
    id: u64,
    publisher_id: u64,
}

impl Upstream {
    fn end(&self, status: Status) {
        if !self.still_ours() {
            return;
        }
        if self.hub.moving(self.id) {
            self.hub.left(self.id, Left::Ended(status));
        } else {
            self.hub.end(self.id, status);
        }
    }

    /// Whether the track still waits on this subscription, not taken over
    /// by a local publisher.
    fn still_ours(&self) -> bool {
        self.hub
            .state
            .borrow()
            .tracks
            .get(&self.id)
            .is_some_and(|track| track.source == Some(self.publisher_id))
    }

    /// `wait` is set when the subscription goes to the relay above and
    /// should wait there for a publisher (9.19.6).
    async fn run(
        self,
        publisher: Session,
        name: TrackName,
        cancel: Rc<Notify>,
        wait: Option<Duration>,
    ) {
        // Not paused, whatever the subscribers asked: paused later if they
        // all are ([`Hub::done`]).
        let parameters = Parameters {
            rendezvous_timeout: wait
                .map(|wait| u64::try_from(wait.as_micros().div_ceil(1000)).unwrap_or(u64::MAX)),
            ..Parameters::default()
        };
        // Another relay waited as long as it was asked to, or for a good
        // while, and a subscriber that waits longer came meanwhile.
        let asked = Instant::now();
        let waits_on = || {
            let waited = wait.map(|wait| wait.min(Duration::from_secs(1)));
            waited.is_some_and(|waited| asked.elapsed() >= waited)
                && self.hub.time_left(self.id).is_some()
        };
        let unanswered = Unanswered::new(&self.hub, self.publisher_id);
        let subscribing = tokio::time::timeout(
            UPSTREAM_TIMEOUT.max(wait.unwrap_or_default()),
            publisher.subscribe(name.0.clone(), name.1, parameters),
        );
        let answer = tokio::select! {
            answer = subscribing => answer,
            // The last subscriber left, and took the track with it.
            _ = cancel.notified() => return,
        };
        let mut subscription = match answer {
            Ok(Ok(subscription)) => subscription,
            // The publisher went away and sent us elsewhere.
            Ok(Err(Error::Refused(error))) if error.code == request_error::GOING_AWAY => {
                return self.gone();
            }
            // It cannot take it now, as when an older subscription of ours
            // is still there, and says when to ask again; subscribers that
            // wait keep waiting. One that says never, or not for long, is
            // left to them.
            Ok(Err(Error::Refused(error)))
                if error.code == request_error::UNAVAILABLE
                    && (1..=BUSY_MAX).contains(&error.retry_interval) =>
            {
                let again = Duration::from_millis(error.retry_interval - 1).max(DUPLICATE_RETRY);
                // Another relay: by then the track may be elsewhere.
                if self.hub.routes_itself(self.publisher_id) {
                    tokio::select! {
                        _ = tokio::time::sleep(again) => {}
                        _ = cancel.notified() => return,
                    }
                    return self.gone();
                }
                // A session here: the track waits, for another one too.
                self.gone();
                tokio::time::sleep(again).await;
                return self.hub.look(self.id, None, None);
            }
            Ok(Err(Error::Refused(error)))
                if error.code == request_error::TIMEOUT && waits_on() =>
            {
                return self.gone();
            }
            Err(_) if waits_on() => return self.gone(),
            Ok(Err(Error::Refused(error))) => return self.end(Status::Failed(error)),
            // The publisher's session went away before it answered, or
            // the relay above while the subscription waited there: looked
            // for anew, so subscribers that wait keep waiting.
            Ok(Err(_)) if wait.is_some() || publisher.connection().close_reason().is_some() => {
                return self.gone();
            }
            Ok(Err(_)) => {
                let gone = refusal(request_error::DOES_NOT_EXIST, "publisher is gone");
                return self.end(Status::Failed(gone));
            }
            Err(_) => {
                let late = refusal(request_error::TIMEOUT, "publisher did not answer");
                return self.end(Status::Failed(late));
            }
        };
        if let Some(unknown) = not_understood(&subscription.properties) {
            return self.end(Status::Failed(unknown));
        }
        {
            let mut state = self.hub.state.borrow_mut();
            let state = &mut *state;
            let uplink = (self.publisher_id, subscription.track_alias);
            let Some(mut track) = state.tracks.get_mut(&self.id) else {
                return;
            };
            // A local publisher took the track over meanwhile: the answer
            // from above is not wanted, and dropping it cancels there.
            if track.source != Some(self.publisher_id) {
                return;
            }
            let relayed = self.hub.relays(self.publisher_id);
            track.answered(uplink, subscription.parameters.largest_object, relayed);
            state.uplinks.insert(uplink, self.id);
        }
        let uplink = (self.publisher_id, subscription.track_alias);
        let mut arrivals = Arrivals::count(&self.hub, uplink);
        drop(unanswered);
        let properties = subscription.properties.clone();
        let properties = self.hub.signed(self.publisher_id, &name.0, properties);
        self.hub.set_published(self.id, properties);
        tokio::select! {
            done = self.hub.done(self.id, &mut subscription) => {
                if let Ok(done) = &done {
                    arrivals.all_in(done.stream_count).await;
                }
                let gone = went_away(&done);
                self.hub.source_ended(self.id, uplink, gone);
            }
            // Dropping the subscription cancels it at the publisher.
            _ = cancel.notified() => {}
        }
    }

    /// The publisher went away before it served the track: looked for anew.
    fn gone(&self) {
        if !self.still_ours() {
            return;
        }
        if self.hub.moving(self.id) {
            self.hub.left(self.id, Left::Gone);
        } else {
            self.hub.source_gone(self.id);
        }
    }
}

/// A SUBSCRIBE of ours without an answer, until this is dropped: once the
/// answer's Track Alias is known here, or there is none to come.
pub(crate) struct Unanswered {
    hub: Rc<Hub>,
    session_id: u64,
}

impl Unanswered {
    pub(crate) fn new(hub: &Rc<Hub>, session_id: u64) -> Unanswered {
        hub.unanswered
            .borrow_mut()
            .entry(session_id)
            .or_insert_with(|| watch::channel(0).0)
            // Only an answer is news to a stream that waits for one.
            .send_if_modified(|count| {
                *count += 1;
                false
            });
        Unanswered {
            hub: hub.clone(),
            session_id,
        }
    }
}

impl Drop for Unanswered {
    fn drop(&mut self) {
        let mut unanswered = self.hub.unanswered.borrow_mut();
        if let Some(count) = unanswered.get(&self.session_id) {
            count.send_modify(|count| *count -= 1);
            if *count.borrow() == 0 {
                unanswered.remove(&self.session_id);
            }
        }
    }
}

/// How a subscription we serve ended.
pub(crate) enum Ending {
    /// The subscriber ended it, or asked for an update we refuse.
    Peer(RequestEnd),
    /// The publisher ended the track.
    TrackOver,
    /// The publisher went away: the subscriber, a relay, looks for the
    /// track elsewhere.
    Gone,
    /// Changed rules no longer allow it.
    Revoked,
}

impl Hub {
    /// The relay above, for a request from `requester`; never for a request
    /// that came from above, and none while the relay above has told us
    /// GOAWAY, as it refuses every new request.
    pub(crate) fn upstream_for(&self, requester: u64) -> Option<(u64, Session)> {
        if self.link_sessions.borrow().contains_key(&requester) {
            return None;
        }
        self.upstream
            .borrow()
            .as_ref()
            .filter(|(id, above)| *id != requester && above.goaway().is_none())
            .cloned()
    }

    /// Adds a subscriber to a track, starting the track if it is new. With
    /// a `wait`, a track nobody publishes is kept until somebody does: here,
    /// or, with a relay above, there, as the subscription goes up.
    fn join(
        self: &Rc<Self>,
        name: TrackName,
        downstream: Downstream,
        wait: Duration,
    ) -> Result<(u64, watch::Receiver<Status>), RequestError> {
        let requester = downstream.session_id;
        let mut state = self.state.borrow_mut();
        // A peer looks for the device here only because the location
        // service named us; if it has left, the peer is sent away to look
        // again, not kept waiting where the device will not appear. So is
        // another relay whose answer we wait for ourselves: neither has the
        // track, and each would wait for the other. A peer may ask over
        // another session than ours to it, or through a third.
        let peer = self.peer_sessions.borrow().contains(&requester);
        let track = state.by_name.get(&name);
        let track = track.and_then(|id| state.tracks.get(id));
        let asked = track.filter(|track| track.uplink.is_none());
        let sent_away = state.publisher_for(&name.0, None).is_none()
            && match asked.and_then(|track| track.source) {
                Some(from) if self.routes_itself(from) => peer || from == requester,
                _ => {
                    let waits = track.is_none() || state.waiting.contains(&name);
                    peer && waits && !self.holds(&name.0)
                }
            };
        if sent_away {
            return Err(going_away());
        }
        let id = match state.by_name.get(&name) {
            Some(id) => *id,
            None => {
                let asked = state.publisher_for(&name.0, None).is_some()
                    || self.upstream_for(requester).is_some();
                if !asked && wait.is_zero() {
                    return Err(refusal(
                        request_error::DOES_NOT_EXIST,
                        "no publisher for this track",
                    ));
                }
                state.waiting.insert(name.clone());
                state.add_track(name, Status::Waiting)
            }
        };
        let status = {
            let mut track = state.tracks.get_mut(&id).expect("named tracks exist");
            let twice = track
                .subscribers
                .iter()
                .any(|other| other.session_id == requester);
            if twice {
                return Err(RequestError {
                    // Milliseconds plus one.
                    retry_interval: DUPLICATE_RETRY.as_millis() as u64 + 1,
                    ..refusal(
                        request_error::UNAVAILABLE,
                        "already subscribed to this track",
                    )
                });
            }
            track.subscribers.push(downstream);
            if !wait.is_zero() {
                track.wait = track.wait.max(Some(wait));
                track.until = track.until.max(Some(Instant::now() + wait));
            }
            track.status.subscribe()
        };
        drop(state);
        self.look(id, None, None);
        Ok((id, status))
    }

    /// Removes a subscriber. When the last one leaves that the track is kept
    /// for (`is_unwanted`), the track goes and its upstream subscription is
    /// cancelled; one sent after a device is kept for it instead
    /// (`Limits::follow_hold`). One sent after a device that others take too
    /// has its follower told all the same, as the one that left may have been
    /// the way to the device.
    pub(crate) fn leave(&self, track_id: u64, session_id: u64) {
        let mut state = self.state.borrow_mut();
        let (unwanted, follower) = {
            let Some(mut track) = state.tracks.get_mut(&track_id) else {
                return;
            };
            let before = track.subscribers.len();
            track
                .subscribers
                .retain(|subscriber| subscriber.session_id != session_id);
            let left = track.subscribers.len() < before;
            let unwanted = self.is_unwanted(&track);
            (unwanted, left.then(|| track.follows.clone()).flatten())
        };
        if unwanted && !kept_for_device(&state, track_id) {
            if let Some(track) = state.remove_track(track_id) {
                // A subscriber sent away meanwhile, still to be told, is
                // told GOING_AWAY, never that the track ended.
                track.status.send_replace(Status::Gone);
                track.cancel.notify_one();
            }
        } else if let Some(follower) = follower.filter(|_| !unwanted) {
            follower.notify_one();
        }
    }

    /// Removes the track and tells its subscribers how it ended.
    pub(crate) fn end(&self, track_id: u64, status: Status) {
        let removed = self.state.borrow_mut().remove_track(track_id);
        if let Some(track) = removed {
            track.status.send_replace(status);
        }
    }

    /// Waits until a subscription of ours that serves a track ends. The
    /// largest object its publisher tells of meanwhile is the track's, if
    /// none larger was seen (7.5). It is paused while every subscriber here
    /// has the track paused, and resumed once one has not (7.2), with one
    /// update at a time.
    pub(crate) async fn done(
        &self,
        track_id: u64,
        subscription: &mut moqt_quic::Subscription,
    ) -> Result<moqt_quic::Done, Error> {
        // Taken without the ledger's guard: it changes nobody's load.
        let changed = self
            .state
            .borrow_mut()
            .tracks
            .map
            .get_mut(&track_id)
            .map(|track| track.held_changed.get_or_insert_default().clone())
            .unwrap_or_default();
        loop {
            let held = {
                let state = self.state.borrow();
                let track = state.tracks.get(&track_id);
                track.map_or(subscription.paused(), |track| track.held)
            };
            if held != subscription.paused() && !subscription.updating() {
                subscription.update(Parameters {
                    paused: Some(held),
                    ..Parameters::default()
                })?;
            }
            let event = tokio::select! {
                event = subscription.next() => event?,
                () = changed.notified() => continue,
            };
            let largest = match event {
                moqt_quic::Event::Done(done) => return Ok(done),
                moqt_quic::Event::Largest(largest) => largest,
                moqt_quic::Event::Updated => continue,
            };
            if let Some(mut track) = self.state.borrow_mut().tracks.get_mut(&track_id) {
                track.largest = track.largest.max(Some(largest));
            }
        }
    }

    /// A subscriber's REQUEST_UPDATE (9.5): it pauses or resumes its
    /// subscription (3.1.1). What a subscription may not have here is
    /// refused, which ends it (9.5.1): a fill, range filters, a location
    /// filter with an end, a prefix. The rest is not looked at, as on
    /// SUBSCRIBE: priority, tokens, a new group; and its delivery timeouts,
    /// which stay as the subscription began.
    pub(crate) fn update(
        &self,
        track_id: u64,
        session_id: u64,
        update: &Parameters,
    ) -> Result<(), RequestError> {
        if update.fill.is_some() {
            return Err(refusal(request_error::NOT_SUPPORTED, "fill"));
        }
        if update.range_filters {
            return Err(refusal(
                request_error::INVALID_FILTER,
                "no range filters here",
            ));
        }
        if ends(update.location_filter) {
            return Err(no_end());
        }
        if update.namespace_prefix.is_some() {
            return Err(refusal(
                request_error::NOT_SUPPORTED,
                "prefix of a subscription",
            ));
        }
        let Some(paused) = update.paused else {
            return Ok(());
        };
        if let Some(mut track) = self.state.borrow_mut().tracks.get_mut(&track_id) {
            let subscriber = track
                .subscribers
                .iter_mut()
                .find(|subscriber| subscriber.session_id == session_id);
            if let Some(subscriber) = subscriber {
                subscriber.paused = paused;
            }
        }
        Ok(())
    }

    /// Marks a subscriber as ready for objects, and gives the largest
    /// location to report in its SUBSCRIBE_OK.
    pub(crate) fn largest(&self, track_id: u64) -> Option<Location> {
        let state = self.state.borrow();
        state.tracks.get(&track_id).and_then(|track| track.largest)
    }

    fn set_live(&self, track_id: u64, session_id: u64) {
        let mut state = self.state.borrow_mut();
        // Live counts in the ledger: changed through its guard.
        if let Some(mut track) = state.tracks.get_mut(&track_id) {
            let subscriber = track
                .subscribers
                .iter_mut()
                .find(|subscriber| subscriber.session_id == session_id);
            if let Some(subscriber) = subscriber {
                subscriber.live = true;
            }
            track.ready.notify_one();
        };
    }

    /// Looks for a publisher of a track that waits here: a session here that
    /// announced its namespace (7.7), else the relay above, else, at a core
    /// relay that finds devices, where its device is. Every search begins
    /// here, and goes on for as long as a subscriber waits; one that runs
    /// is not begun again.
    ///
    /// `gone` just let the track go: it is not asked again while its
    /// announcement stands, only once it says when, or announces anew, and
    /// nor is the relay above, as the track may still come from here.
    /// `avoid` is the peer that just sent the track away. The relay above
    /// and other relays are asked for subscribers of our own only: another
    /// relay looks there itself.
    pub(crate) fn look(self: &Rc<Self>, id: u64, gone: Option<u64>, avoid: Option<Place>) {
        let above = self.upstream.borrow().clone();
        let (here, own, searched) = {
            let state = self.state.borrow();
            let Some(track) = state.tracks.get(&id) else {
                return;
            };
            if !state.waiting.contains(&track.name) {
                return;
            }
            let mut subscribers = track.subscribers.iter();
            (
                state.publisher_for(&track.name.0, gone),
                subscribers.any(|subscriber| !self.routes_itself(subscriber.session_id)),
                track
                    .search
                    .as_ref()
                    .is_some_and(|search| !search.0.is_finished()),
            )
        };
        // Two relays that ask each other would keep each other waiting.
        let asks_us = |above_id: u64| self.subscribes(id, above_id);
        let from = match here {
            Some(here) => Some(here).filter(|(here_id, _)| Some(*here_id) != gone),
            // Not a link that closed and is not yet replaced, nor one told
            // GOAWAY, which refuses every new request: the track goes up
            // when the next link takes over.
            None => above.filter(|(above_id, above)| {
                let open = above.goaway().is_none() && above.connection().close_reason().is_none();
                own && open && !asks_us(*above_id)
            }),
        };
        if let Some(from) = from {
            let mut state = self.state.borrow_mut();
            let state = &mut *state;
            if let Some(mut track) = state.tracks.get_mut(&id) {
                state.waiting.remove(&track.name);
                self.ask(id, &mut track, from);
            }
            return;
        }
        if !own || searched || self.locator.borrow().is_none() {
            return;
        }
        let searching = spawn_local(locate(self.clone(), id, avoid));
        if let Some(mut track) = self.state.borrow_mut().tracks.get_mut(&id) {
            track.search = Some(Search(searching.abort_handle()));
        }
        self.keep(searching);
    }

    /// Subscribes to a track, which no longer waits here, at a session;
    /// another relay is asked to wait for a publisher as long as the track's
    /// subscribers still do.
    pub(crate) fn ask(self: &Rc<Self>, id: u64, track: &mut Track, from: (u64, Session)) {
        let (publisher_id, publisher) = from;
        let wait = track
            .until
            .filter(|_| self.routes_itself(publisher_id))
            .map(|until| until.saturating_duration_since(Instant::now()));
        track.source = Some(publisher_id);
        track.search = None;
        track.status.send_replace(Status::Pending);
        let upstream = Upstream {
            hub: self.clone(),
            id,
            publisher_id,
        };
        spawn_local(upstream.run(publisher, track.name.clone(), track.cancel.clone(), wait));
    }

    /// How long a publisher of a track is still looked for; none if no
    /// longer.
    pub(crate) fn time_left(&self, id: u64) -> Option<Duration> {
        let until = self.state.borrow().tracks.get(&id)?.until?;
        let left = until.saturating_duration_since(Instant::now());
        (!left.is_zero()).then_some(left)
    }

    /// Until when a subscriber that waits until `deadline` for a publisher
    /// is kept: another relay asked waits so long itself, and its answer
    /// takes a round trip more. None while a session here is asked, which has
    /// `UPSTREAM_TIMEOUT` to answer.
    fn kept_until(&self, id: u64, deadline: Instant) -> Option<Instant> {
        match self.state.borrow().tracks.get(&id)?.source {
            None => Some(deadline),
            Some(source) if self.routes_itself(source) => Some(deadline + ANSWER_MARGIN),
            Some(_) => None,
        }
    }

    /// Looks for the tracks that wait here under a namespace: it was
    /// announced, or an announcement of it ended.
    pub(crate) fn look_under(self: &Rc<Self>, namespace: &Namespace) {
        let found: Vec<u64> = {
            let state = self.state.borrow();
            let waiting = state.waiting.under(namespace);
            waiting
                .filter_map(|name| state.by_name.get(name).copied())
                .collect()
        };
        for id in found {
            self.look(id, None, None);
        }
    }

    /// The relay above is (back): every track that waits here is looked for
    /// there, unless a session here serves it.
    pub(crate) fn resume_waiting(self: &Rc<Self>) {
        let found: Vec<u64> = {
            let state = self.state.borrow();
            let waiting = state.waiting.iter();
            waiting
                .filter_map(|name| state.by_name.get(name).copied())
                .collect()
        };
        for id in found {
            self.look(id, None, None);
        }
    }

    /// Whether a track is to go: nobody takes it, nor was it offered to
    /// somebody who may. One that waits for a publisher, here or at a relay
    /// elsewhere, also goes when none of those that take it asked to wait.
    pub(crate) fn is_unwanted(&self, track: &Track) -> bool {
        let waiting = match *track.status.borrow() {
            Status::Waiting => true,
            Status::Pending => {
                track.wait.is_some() && track.source.is_some_and(|from| self.routes_itself(from))
            }
            _ => false,
        };
        if waiting {
            !track.subscribers.iter().any(|subscriber| subscriber.waits)
        } else {
            track.subscribers.is_empty() && track.offers.is_empty()
        }
    }

    /// Whether streams with this Track Alias of a session are taken here.
    pub(crate) fn knows(&self, uplink: (u64, u64)) -> bool {
        self.intakes.borrow().contains_key(&uplink)
            || self.state.borrow().uplinks.contains_key(&uplink)
    }

    /// Waits until a Track Alias is known, while the session still owes us
    /// an answer that may bring it: QUIC keeps no order between streams, so
    /// a track's first stream may come before its SUBSCRIBE_OK.
    pub(crate) async fn learn(&self, uplink: (u64, u64)) {
        let asking = self
            .unanswered
            .borrow()
            .get(&uplink.0)
            .map(|count| count.subscribe());
        let Some(mut asking) = asking else { return };
        let learning = async { while !self.knows(uplink) && asking.changed().await.is_ok() {} };
        let _ = tokio::time::timeout(UPSTREAM_TIMEOUT, learning).await;
    }
}

/// Whether a subscription ended without its track: the publisher went away,
/// GOING_AWAY from a relay or a session that closed, or it let the track go
/// without a word. Only PUBLISH_DONE ends a track.
pub(crate) fn went_away(done: &Result<moqt_quic::Done, Error>) -> bool {
    done.as_ref()
        .map_or(true, |done| done.status == publish_done::GOING_AWAY)
}

/// The longest a datagram may wait to be sent, in milliseconds: the
/// shortest of `own` and what is asked, where 0 asks for nothing (8). For
/// a datagram the timeouts of objects and of subgroups are the same.
pub(crate) fn datagram_wait(own: Duration, asked: impl Iterator<Item = u64>) -> u32 {
    let own = u64::try_from(own.as_millis()).unwrap_or(u64::MAX);
    let shortest = asked.filter(|ms| *ms > 0).fold(own, u64::min);
    u32::try_from(shortest).unwrap_or(u32::MAX)
}

/// [`datagram_wait`] for a subscriber, as its message asks.
pub(crate) fn asked_wait(limits: &Limits, asked: &Parameters) -> u32 {
    let timeouts = [
        asked.object_delivery_timeout,
        asked.subgroup_delivery_timeout,
    ];
    datagram_wait(limits.datagram_wait, timeouts.into_iter().flatten())
}

/// Whether a location filter has an end, which no subscription here may
/// have: nothing on the way of an object looks at where it is.
pub(crate) fn ends(filter: Option<Filter>) -> bool {
    matches!(filter, Some(Filter::ToGroup(..) | Filter::To(..)))
}

pub(crate) fn no_end() -> RequestError {
    refusal(request_error::NOT_SUPPORTED, "location filter with an end")
}

/// A subscriber's SUBSCRIBE, for as long as the subscription lasts.
pub(crate) async fn subscribe(
    hub: Rc<Hub>,
    session_id: u64,
    session: Session,
    mut request: Request,
    mut guard: Guard,
) {
    let Message::Subscribe {
        namespace,
        name,
        parameters,
        ..
    } = &request.message
    else {
        return;
    };
    if reserved(namespace) {
        let reserved = refusal(request_error::DOES_NOT_EXIST, "reserved namespace");
        let _ = request.reject(reserved).await;
        return;
    }
    if ends(parameters.location_filter) {
        let _ = request.reject(no_end()).await;
        return;
    }
    // How long this subscriber waits for a publisher (9.19.6).
    let wait = Duration::from_millis(parameters.rendezvous_timeout.unwrap_or(0));
    let wait = wait.min(hub.limits.wait_max).min(LONGEST_WAIT);
    let streams = Rc::new(Cell::new(0));
    let evicted = Rc::new(Notify::new());
    let downstream = Downstream {
        session_id,
        session,
        live: false,
        paused: parameters.paused == Some(true),
        waits: !wait.is_zero(),
        datagram_wait: asked_wait(&hub.limits, parameters),
        streams: streams.clone(),
        evicted: evicted.clone(),
    };
    let joined = hub.join((namespace.clone(), name.clone()), downstream, wait);
    let (track_id, mut status) = match joined {
        Ok(joined) => joined,
        Err(error) => {
            let _ = request.reject(error).await;
            return;
        }
    };

    // The draft wants the upstream subscription established before
    // SUBSCRIBE_OK goes downstream (7.5). Until then the subscriber may
    // give up, and a track without a publisher is waited for only so long:
    // as this subscriber asked, whatever others that take the track did.
    // Another relay that waits for one answers that it found none itself.
    let deadline = Instant::now() + wait;
    let properties = loop {
        let current = status.borrow_and_update().clone();
        let refused = match current {
            Status::Live(properties) => break properties,
            Status::Failed(error) => Some(error),
            Status::Ended => Some(refusal(request_error::DOES_NOT_EXIST, "track ended")),
            Status::Gone => Some(going_away()),
            Status::Waiting if wait.is_zero() => Some(refusal(
                request_error::DOES_NOT_EXIST,
                "no publisher for this track",
            )),
            Status::Waiting | Status::Pending => {
                let until = hub
                    .kept_until(track_id, deadline)
                    .filter(|_| !wait.is_zero());
                tokio::select! {
                    // Gone without a word: only a publisher ends a track.
                    changed = status.changed() => match changed {
                        Ok(()) => continue,
                        Err(_) => Some(going_away()),
                    },
                    () = tokio::time::sleep_until(until.unwrap_or(deadline)), if until.is_some() => {
                        Some(refusal(request_error::TIMEOUT, "no publisher appeared"))
                    }
                    _ = request.cancelled() => None,
                    _ = guard.lost() => {
                        add(&hub.requests_revoked, 1);
                        Some(refusal(request_error::UNAUTHORIZED, "no longer allowed"))
                    }
                    _ = evicted.notified() => Some(going_away()),
                }
            }
        };
        hub.leave(track_id, session_id);
        if let Some(error) = refused {
            let _ = request.reject(error).await;
        }
        return;
    };
    let accepted = Message::SubscribeOk {
        track_alias: track_id,
        parameters: Parameters {
            largest_object: hub.largest(track_id),
            ..Parameters::default()
        },
        properties: hub.told(session_id, properties),
    };
    let Ok(mut responder) = request.accept(accepted).await else {
        hub.leave(track_id, session_id);
        return;
    };
    hub.set_live(track_id, session_id);

    let end = tokio::select! {
        end = responder.serve(|update| hub.update(track_id, session_id, update)) => {
            Ending::Peer(end)
        }
        over = track_over(&mut status, wait) => over,
        _ = guard.lost() => Ending::Revoked,
        _ = evicted.notified() => Ending::Gone,
    };
    hub.leave(track_id, session_id);
    let _ = match end {
        Ending::Peer(RequestEnd::Cancelled) => return,
        Ending::Peer(RequestEnd::UpdateRefused) => {
            let status = publish_done::UPDATE_FAILED;
            responder
                .done(status, streams.get(), "update refused")
                .await
        }
        Ending::TrackOver => {
            let status = publish_done::TRACK_ENDED;
            responder.done(status, streams.get(), "track ended").await
        }
        Ending::Gone => {
            let status = publish_done::GOING_AWAY;
            responder
                .done(status, streams.get(), "publisher went away")
                .await
        }
        Ending::Revoked => {
            add(&hub.requests_revoked, 1);
            let status = publish_done::UNAUTHORIZED;
            responder
                .done(status, streams.get(), "no longer allowed")
                .await
        }
    };
}
