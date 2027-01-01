//! Tracks and namespaces offered without being asked for: PUBLISH and
//! PUBLISH_NAMESPACE, and the sessions that watch for them.

use crate::follow::{follow_device, kept_for_device, other_publisher, track_over};
use crate::identity::{reserved, Guard};
use crate::moves::take_over_publish;
use crate::peers::{ASK_AGAIN, ASK_AGAIN_MAX};
use crate::rules::Want;
use crate::streams::Arrivals;
use crate::subscribe::{
    asked_wait, datagram_wait, ends, no_end, went_away, Ending, TIMEOUT_PROPERTIES,
};
use crate::tracks::{
    offering, Downstream, NamespaceChange, Offer, Publisher, Skips, Status, Target, Track,
    TrackName, TrackWatcher, Watcher, WATCH_BACKLOG, WATCH_WRITE_TIMEOUT,
};
use crate::{add, not_understood, request_ok, Hub, UPSTREAM_TIMEOUT};
use moqt::message::{PUBLISHER_PROPERTY, TAKEN_DETAIL};
use moqt::{publish_done, request_error, KeyValue, Message, Namespace, Parameters, RequestError};
use moqt_quic::{refusal, Error, Request, RequestEnd, Session};
use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::time::Duration;
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::spawn_local;

/// What a relay that decides who publishes a track said to our offer of it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Said {
    /// It takes the track, or has it already.
    Has,
    /// Nobody there wants it now, or the answer was no word on the track, as
    /// its session broke or drains: it may be offered again.
    NotNow,
    /// Somebody else publishes the track there.
    Another,
}

impl Said {
    fn by(error: &Error) -> Said {
        match error {
            Error::Refused(refused)
                if refused
                    .details
                    .iter()
                    .any(|detail| detail.kind() == TAKEN_DETAIL) =>
            {
                Said::Another
            }
            Error::Refused(refused)
                if !matches!(
                    refused.code,
                    request_error::UNINTERESTED
                        | request_error::GOING_AWAY
                        | request_error::UNAVAILABLE
                        | request_error::TIMEOUT
                ) =>
            {
                Said::Has
            }
            _ => Said::NotNow,
        }
    }
}

/// The answer to an offer, once it is there.
pub(crate) type Answer = watch::Receiver<Option<Said>>;

impl Hub {
    /// The track has a publisher now, with these properties.
    pub(crate) fn set_published(&self, track_id: u64, properties: Vec<KeyValue>) {
        if let Some(mut track) = self.state.borrow_mut().tracks.get_mut(&track_id) {
            let timeouts = properties.iter().filter_map(|property| match property {
                KeyValue::Int(kind, ms) if TIMEOUT_PROPERTIES.contains(kind) => Some(*ms),
                _ => None,
            });
            track.datagram_wait = datagram_wait(Duration::MAX, timeouts);
            track.status.send_replace(Status::Live(properties));
        }
    }

    /// Sends our PUBLISH for a track to each target, each in its own task.
    /// For one that has yet to answer another it waits for that answer: two
    /// relays may bring us the track at once, and a second offer of it
    /// names an alias in use, which ends a server's session (3.1.3). One
    /// whose answer is waited for goes out all the same: it is to a relay,
    /// which refuses a second.
    pub(crate) fn offer(
        self: &Rc<Self>,
        track_id: u64,
        properties: &[KeyValue],
        targets: Vec<Target>,
    ) {
        let (name, targets) = {
            let mut state = self.state.borrow_mut();
            let Some(mut track) = state.tracks.get_mut(&track_id) else {
                return;
            };
            let offers = &mut track.offers;
            let now = targets.into_iter().filter_map(|target| {
                let session_id = target.session_id;
                let before = offers
                    .iter_mut()
                    .find(|offer| offer.session_id == session_id);
                if let Some(before) = before.filter(|_| target.answered.is_none()) {
                    before.next = Some(Box::new(target));
                    return None;
                }
                let next = None;
                offers.push(Offer { session_id, next });
                Some(target)
            });
            let now: Vec<Target> = now.collect();
            (track.name.clone(), now)
        };
        for target in targets {
            let offering = offer(
                self.clone(),
                track_id,
                name.clone(),
                properties.to_vec(),
                target,
            );
            spawn_local(offering);
        }
    }

    /// Our PUBLISH request to `session_id` was answered. Accepted, its session
    /// becomes a subscriber, unless the track is gone or the session is
    /// subscribed already. With nobody left to take the track, it goes. Also
    /// returns the offer to send the session now, if one waited and the
    /// session does not have the track.
    fn offer_answered(
        &self,
        track_id: u64,
        session_id: u64,
        accepted: Option<Downstream>,
    ) -> (Option<watch::Receiver<Status>>, Option<Box<Target>>) {
        let mut state = self.state.borrow_mut();
        let mut joined = None;
        let (unwanted, next) = {
            let Some(mut track) = state.tracks.get_mut(&track_id) else {
                return (None, None);
            };
            if let Some(downstream) = accepted {
                let twice = track
                    .subscribers
                    .iter()
                    .any(|other| other.session_id == downstream.session_id);
                if !twice {
                    track.subscribers.push(downstream);
                    track.ready.notify_one();
                    joined = Some(track.status.subscribe());
                }
            }
            let mut subscribers = track.subscribers.iter();
            let has = subscribers.any(|subscriber| subscriber.session_id == session_id);
            let mut offers = track.offers.iter();
            let answered = offers.position(|offer| offer.session_id == session_id);
            let answered = answered.expect("there since it was sent");
            let next = track.offers[answered].next.take().filter(|_| !has);
            // The next one takes its place.
            if next.is_none() {
                track.offers.swap_remove(answered);
            }
            (self.is_unwanted(&track), next)
        };
        if unwanted && !kept_for_device(&state, track_id) {
            if let Some(track) = state.remove_track(track_id) {
                track.cancel.notify_one();
            }
            return (joined, None);
        }
        (joined, next)
    }

    /// The refusal of a track that somebody else publishes; a relay is told
    /// so in a way that it can tell from others.
    fn taken_by_another(&self, session_id: u64) -> RequestError {
        let details = match self.relays(session_id) {
            true => vec![KeyValue::Int(TAKEN_DETAIL, 1)],
            false => Vec::new(),
        };
        RequestError {
            details,
            ..refusal(
                request_error::NOT_SUPPORTED,
                "track already has a publisher",
            )
        }
    }

    /// The properties of a track that `session_id` publishes, with its
    /// certified name where the track is not in its own namespace, so that
    /// every relay on the way knows whose it is. What a publisher says of
    /// that itself does not count; what a relay says is passed on. A session
    /// without such a name is known by this relay's and its number here.
    pub(crate) fn signed(
        &self,
        session_id: u64,
        namespace: &Namespace,
        mut properties: Vec<KeyValue>,
    ) -> Vec<KeyValue> {
        if self.relays(session_id) {
            return properties;
        }
        properties.retain(|property| property.kind() != PUBLISHER_PROPERTY);
        let (devices, servers) = (self.own_names.borrow(), self.renewal_paths.borrow());
        let name = match devices.get(&session_id).or(servers.get(&session_id)) {
            Some(own) if own.is_prefix_of(namespace) => return properties,
            Some(own) => own.fields().join(&b'/'),
            None => {
                let (relay, core) = self.own_place().unwrap_or_default();
                format!("?{relay}/{}/{session_id}", core.unwrap_or_default()).into_bytes()
            }
        };
        properties.push(KeyValue::Bytes(PUBLISHER_PROPERTY, name));
        properties
    }

    /// The properties of a track as a session is told them: who publishes it
    /// is between relays.
    pub(crate) fn told(&self, session_id: u64, mut properties: Vec<KeyValue>) -> Vec<KeyValue> {
        if !self.relays(session_id) {
            properties.retain(|property| property.kind() != PUBLISHER_PROPERTY);
        }
        properties
    }

    /// Whether a track has a publisher now other than the one that these
    /// properties name.
    pub(crate) fn has_another(&self, name: &TrackName, properties: &[KeyValue]) -> bool {
        let state = self.state.borrow();
        let id = state.by_name.get(name);
        id.and_then(|id| state.tracks.get(id))
            .is_some_and(|track| other_publisher(track, properties))
    }
}

/// Who publishes a track, by its properties (`Hub::signed`); none for a
/// track in its publisher's own namespace.
pub(crate) fn publisher_of(properties: &[KeyValue]) -> Option<&[u8]> {
    properties.iter().find_map(|property| match property {
        KeyValue::Bytes(PUBLISHER_PROPERTY, name) => Some(&name[..]),
        _ => None,
    })
}

/// The refusal of a track that nobody takes.
fn nobody_listens() -> RequestError {
    refusal(request_error::UNINTERESTED, "nobody listens")
}

/// Waits for what a relay says to an offer. One dropped unanswered was not
/// needed: the relay has the track.
pub(crate) async fn said(answer: &mut Answer) -> Said {
    let said = answer.wait_for(Option::is_some).await;
    said.ok().and_then(|said| *said).unwrap_or(Said::Has)
}

/// A publisher's PUBLISH, for as long as the track lasts (9.8).
pub(crate) async fn publish(hub: Rc<Hub>, session_id: u64, mut request: Request, mut guard: Guard) {
    let Message::Publish {
        namespace,
        name,
        track_alias,
        parameters,
        properties,
        ..
    } = &request.message
    else {
        return;
    };
    let refused = if reserved(namespace) {
        Some(refusal(request_error::DOES_NOT_EXIST, "reserved namespace"))
    } else {
        not_understood(properties)
    };
    if let Some(error) = refused {
        let _ = request.reject(error).await;
        return;
    }
    let key = (namespace.clone(), name.clone());
    let uplink = (session_id, *track_alias);
    let properties = hub.signed(session_id, namespace, properties.clone());
    // Who publishes a track has it until it ends: whoever comes second is
    // refused, wherever the two are. The same one may come another way.
    // Asked again after each wait below, as another may have come meanwhile.
    if hub.has_another(&key, &properties) {
        let _ = request.reject(hub.taken_by_another(session_id)).await;
        return;
    }

    // The relay below offers again, over another of its links, a track it
    // sends us: the track moves to the new link. A track we get
    // from a peer core relay or the relay above, published below us now,
    // moves the same way: the device came here.
    let below = !hub.routes_itself(session_id);
    // A track we subscribed to at a peer core relay, looking for a device
    // that the location service still placed there, moves the same way to
    // a peer that sends it after the device, which is here now: the
    // device's old place lets the track go once the device has left it.
    let after_device = hub.locations.is_some()
        && hub.peer_sessions.borrow().contains(&session_id)
        && hub.holds(namespace);
    let looked_up_elsewhere = |source: Option<u64>| {
        after_device
            && source.is_some_and(|source| {
                source != session_id && hub.peer_sessions.borrow().contains(&source)
            })
    };
    // A track another relay sends us stays where we get it from for now:
    // the other one stands by, as for a publisher that moved between two
    // other relays.
    let routed = hub.routes_itself(session_id);
    if below {
        hub.make_way(&key).await;
    }
    let moving = {
        let siblings = hub.siblings(session_id);
        let state = hub.state.borrow();
        state.by_name.get(&key).copied().and_then(|id| {
            let track = state.tracks.get(&id)?;
            let (publisher, _) = track.uplink.filter(|_| track.moving.is_none())?;
            if other_publisher(track, &properties) {
                return None;
            }
            let at_once = siblings.contains(&publisher)
                || (below && hub.routes_itself(publisher))
                || looked_up_elsewhere(track.source);
            let stands_by = routed && publisher != session_id;
            (at_once || stands_by).then_some((id, !at_once))
        })
    };
    if let Some((id, stands_by)) = moving {
        hub.settled(id).await;
        // Not one that lost its source meanwhile: it is looked for, and
        // taken below like any other.
        let moving = match hub.has_another(&key, &properties) {
            true => None,
            false => hub.begin_move(id),
        };
        if let Some(moving) = moving {
            if !stands_by && (below && hub.siblings(session_id).is_empty() || after_device) {
                add(&hub.taken_over, 1);
            }
            return take_over_publish(hub, moving, uplink, stands_by, request).await;
        }
    }

    // Into the namespace of a device other than the publisher: also to
    // the core relay where the device is, and after it when it moves.
    let following = if below {
        hub.where_to_send(session_id, namespace).await
    } else {
        None
    };

    // The track is ours to fill if subscribers wait for it, or if it is
    // new and somebody asked for the tracks of its namespace.
    let above = hub.upstream_for(session_id);
    // A track in somebody else's namespace may have another publisher that
    // is not known here. Relays that would know are offered it, and their
    // answers waited for: the one above, the core relay of the device whose
    // namespace it is, or the relay below that the device is at.
    let foreign = publisher_of(&properties).is_some();
    let below_to = foreign.then(|| hub.relay_below_to(namespace)).flatten();
    let below_to =
        below_to.filter(|(id, _)| *id != session_id && !hub.siblings(session_id).contains(id));
    let mut answers: Vec<Answer> = Vec::new();
    let started = {
        let mut state = hub.state.borrow_mut();
        let known = state.by_name.get(&key).copied();
        // A subscription that went up, or to a peer core relay, and still
        // waits for its answer is taken over by a publisher below: a call
        // between two devices of this relay stays here, and a device
        // that moved here is served from here. So is one that looked for
        // a device at its old place, by a peer that sends the track after
        // the device. The subscription elsewhere is cancelled; a late
        // answer is ignored.
        let taken_over = known.is_some_and(|id| {
            let Some(mut track) = state.tracks.get_mut(&id) else {
                return false;
            };
            let elsewhere = track.source.is_some_and(|source| hub.routes_itself(source));
            let takes = below && elsewhere || looked_up_elsewhere(track.source);
            if track.uplink.is_some() || !takes {
                return false;
            }
            track.cancel.notify_one();
            track.cancel = Rc::new(Notify::new());
            track.source = None;
            add(&hub.taken_over, 1);
            true
        });
        let track_id = match known {
            Some(id) if taken_over => Ok(id),
            Some(id) if state.waiting.remove(&key) => Ok(id),
            Some(id)
                if state
                    .tracks
                    .get(&id)
                    .is_some_and(|track| other_publisher(track, &properties)) =>
            {
                Err(hub.taken_by_another(session_id))
            }
            Some(_) => Err(refusal(
                request_error::NOT_SUPPORTED,
                "track already has a publisher",
            )),
            None => Ok(state.add_track(key, Status::Pending)),
        };
        track_id.and_then(|id| {
            let mut targets = state.targets(id, session_id, !below);
            let waits = {
                let mut track = state.tracks.get_mut(&id).expect("found or just added");
                // The relay above is offered the track like a session that
                // asked for tracks, unless it subscribes to it already.
                // So is the device's core relay, for a track sent after
                // a device.
                let to_device = following
                    .as_ref()
                    .and_then(|following| following.peer.as_ref());
                for (route_id, route) in above.iter().chain(to_device).chain(&below_to) {
                    let answered = foreign.then(|| {
                        let (answered, answer) = watch::channel(None);
                        answers.push(answer);
                        answered
                    });
                    // Already a subscriber: the answer dropped counts as
                    // taken.
                    if !track.subscribers.iter().any(|s| s.session_id == *route_id) {
                        targets.push(Target {
                            session_id: *route_id,
                            session: route.clone(),
                            asked: Rc::default(),
                            skips: None,
                            grants: None,
                            answered,
                        });
                    }
                }
                if track.subscribers.is_empty() && targets.is_empty() {
                    None
                } else {
                    track.answered(uplink, parameters.largest_object, hub.relays(session_id));
                    // A subscriber that was live with the publisher before,
                    // and kept waiting when it left, takes objects at once.
                    let live = track.subscribers.iter().any(|subscriber| subscriber.live);
                    Some((track.cancel.clone(), track.ready.clone(), live))
                }
            };
            let Some(waits) = waits else {
                state.remove_track(id);
                return Err(nobody_listens());
            };
            state.uplinks.insert(uplink, id);
            Ok((id, targets, waits))
        })
    };
    let (track_id, targets, (cancel, ready, live)) = match started {
        Ok(started) => started,
        Err(error) => {
            let _ = request.reject(error).await;
            return;
        }
    };
    // The subscribers that waited now get their SUBSCRIBE_OK, and the
    // sessions that asked for tracks get our PUBLISH.
    hub.set_published(track_id, properties.clone());
    hub.offer(track_id, &properties, targets);

    // The publisher may send as soon as it has our answer, so the answer
    // waits until one subscriber can take objects, and until the relays that
    // would know of another publisher have answered, if they do soon.
    let ready = async {
        if !live {
            let ready = tokio::time::timeout(UPSTREAM_TIMEOUT, ready.notified());
            ready.await.map_err(|_| nobody_listens())?;
        }
        let answered = async {
            for answer in &mut answers {
                said(answer).await;
            }
        };
        let _ = tokio::time::timeout(ASK_AGAIN_MAX, answered).await;
        Ok(())
    };
    let taken = tokio::select! {
        ready = ready => ready,
        // Everybody left, or refused.
        _ = cancel.notified() => Err(nobody_listens()),
        // It took its offer back, or left: no end of the track, and the
        // next one to offer it finds it free.
        () = request.cancelled() => return hub.source_ended(track_id, uplink, true),
        _ = guard.lost() => {
            add(&hub.requests_revoked, 1);
            Err(refusal(request_error::UNAUTHORIZED, "no longer allowed"))
        }
    };
    // Given up by the offer that heard of it (`offer`).
    let another = |answer: &Answer| *answer.borrow() == Some(Said::Another);
    if answers.iter().any(another) {
        let _ = request.reject(hub.taken_by_another(session_id)).await;
        return;
    }
    if let Err(refused) = taken {
        if refused.code == request_error::UNAUTHORIZED {
            // Not ended by its publisher: as below.
            hub.source_ended(track_id, uplink, true);
        } else {
            // Not one that has another source by now.
            hub.source_ended(track_id, uplink, false);
        }
        let _ = request.reject(refused).await;
        return;
    }
    // Counted before the answer: the publisher may send right after it.
    let mut arrivals = Arrivals::count(&hub, uplink);
    let Ok(mut subscription) = request.accept_publish().await else {
        // It took its offer back, or left: no end of the track.
        return hub.source_ended(track_id, uplink, true);
    };
    if let Some(following) = following {
        spawn_local(follow_device(
            hub.clone(),
            track_id,
            following.device,
            following.place,
            following.peer.and(answers.pop()),
        ));
    }
    tokio::select! {
        done = hub.done(track_id, &mut subscription) => {
            if let Ok(done) = &done {
                arrivals.all_in(done.stream_count).await;
            }
            let gone = went_away(&done);
            hub.source_ended(track_id, uplink, gone);
        }
        // Dropping the subscription cancels it at the publisher.
        _ = cancel.notified() => {}
        // Only its publisher ends a track: one that may no longer
        // publish it is gone, and subscribers that asked to wait wait on
        // for another.
        _ = guard.lost() => {
            add(&hub.requests_revoked, 1);
            hub.source_ended(track_id, uplink, true);
        }
    }
}

/// Our PUBLISH of one track to one session that asked for tracks, and the
/// subscription it starts.
async fn offer(
    hub: Rc<Hub>,
    track_id: u64,
    name: TrackName,
    properties: Vec<KeyValue>,
    target: Target,
) {
    // Offered under a prefix the session may hear, so allowed now; it
    // ends if the rules change.
    let mut guard = Guard::new(target.grants.clone(), Some(Want::Subscribe(name.0.clone())));
    let mut refused = Said::NotNow;
    let mut wait = ASK_AGAIN;
    let paused = target.asked.paused == Some(true);
    let told = match target.asked.include_properties {
        Some(false) => Vec::new(),
        _ => hub.told(target.session_id, properties.clone()),
    };
    let publication = loop {
        let parameters = Parameters {
            largest_object: hub.largest(track_id),
            include_properties: None,
            ..Parameters::clone(&target.asked)
        };
        let publishing = target.session.publish(
            name.0.clone(),
            name.1.clone(),
            track_id,
            parameters,
            told.clone(),
        );
        match tokio::time::timeout(UPSTREAM_TIMEOUT, publishing).await {
            Ok(Ok(publication)) => break Some(publication),
            // A peer that still has it from where the device was until now:
            // offered again until that one lets go.
            Ok(Err(Error::Refused(refused)))
                if refused.code == request_error::NOT_SUPPORTED
                    && target.answered.is_none()
                    && hub.peer_still_wants(track_id, target.session_id) =>
            {
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(ASK_AGAIN_MAX);
                if !hub.peer_still_wants(track_id, target.session_id) {
                    break None;
                }
            }
            Ok(Err(error)) => {
                refused = Said::by(&error);
                break None;
            }
            Err(_) => {
                // No stream to send it on, or no answer: the session can
                // subscribe by itself (3.6.3).
                if let Some(skips) = &target.skips {
                    skips.tell(name.clone());
                }
                break None;
            }
        }
    };
    let streams = Rc::new(Cell::new(0));
    let evicted = Rc::new(Notify::new());
    let accepted = publication.as_ref().map(|_| Downstream {
        session_id: target.session_id,
        session: target.session.clone(),
        live: true,
        paused,
        waits: false,
        datagram_wait: asked_wait(&hub.limits, &target.asked),
        streams: streams.clone(),
        evicted: evicted.clone(),
    });
    let (joined, next) = hub.offer_answered(track_id, target.session_id, accepted);
    if let Some(next) = next {
        let (hub, name, properties) = (hub.clone(), name.clone(), properties.clone());
        spawn_local(offer(hub, track_id, name, properties, *next));
    }
    if let Some(answered) = target.answered {
        let has = joined.is_some()
            || publication.is_some() && hub.subscribes(track_id, target.session_id);
        let said = if has { Said::Has } else { refused };
        answered.send_replace(Some(said));
        // Its publisher here loses it, unless that is another one by now, and
        // who waits for it here gets it from where the other one is.
        if said == Said::Another && !hub.has_another(&name, &properties) {
            hub.source_gone(track_id);
        }
    }
    let Some(mut publication) = publication else {
        return;
    };
    // Gone here meanwhile, or the session gets it another way already:
    // not ended by its publisher, so not TRACK_ENDED.
    let Some(mut status) = joined else {
        let gone = publish_done::GOING_AWAY;
        let _ = publication.done(gone, 0, "track not here").await;
        return;
    };
    let session_id = target.session_id;
    let end = tokio::select! {
        end = publication.serve(|update| hub.update(track_id, session_id, update)) => {
            Ending::Peer(end)
        }
        over = track_over(&mut status, Duration::ZERO) => over,
        _ = guard.lost() => Ending::Revoked,
        _ = evicted.notified() => Ending::Gone,
    };
    hub.leave(track_id, session_id);
    let _ = match end {
        Ending::Peer(RequestEnd::Cancelled) => return,
        Ending::Peer(RequestEnd::UpdateRefused) => {
            let status = publish_done::UPDATE_FAILED;
            publication
                .done(status, streams.get(), "update refused")
                .await
        }
        Ending::TrackOver => {
            let status = publish_done::TRACK_ENDED;
            publication.done(status, streams.get(), "track ended").await
        }
        Ending::Gone => {
            let status = publish_done::GOING_AWAY;
            publication
                .done(status, streams.get(), "publisher went away")
                .await
        }
        Ending::Revoked => {
            add(&hub.requests_revoked, 1);
            let status = publish_done::UNAUTHORIZED;
            publication
                .done(status, streams.get(), "no longer allowed")
                .await
        }
    };
}

/// A SUBSCRIBE_TRACKS, for as long as it lasts (9.17).
pub(crate) async fn watch_tracks(
    hub: Rc<Hub>,
    session_id: u64,
    session: Session,
    request: Request,
    mut guard: Guard,
) {
    let Message::SubscribeTracks {
        request_id,
        prefix,
        parameters,
    } = &request.message
    else {
        return;
    };
    if ends(parameters.location_filter) {
        let _ = request.reject(no_end()).await;
        return;
    }
    let prefix = prefix.clone();
    let only = parameters.track_name.clone();
    let asked = Rc::new(offering(*request_id, parameters));
    let routes = hub.routes_itself(session_id);
    let (names, mut skipped) = mpsc::channel(WATCH_BACKLOG);
    let lost = Rc::new(Cell::new(false));
    let skips = Skips {
        names,
        lost: lost.clone(),
    };
    let watcher_id = {
        let mut state = hub.state.borrow_mut();
        let overlaps = state.track_watchers.iter().any(|watcher| {
            watcher.session_id == session_id
                && (watcher.prefix.is_prefix_of(&prefix) || prefix.is_prefix_of(&watcher.prefix))
        });
        let id = state.next_id();
        state.track_watchers.push(TrackWatcher {
            id,
            session_id,
            session: session.clone(),
            prefix: prefix.clone(),
            name: only,
            asked: asked.clone(),
            skips: skips.clone(),
            overlaps,
            grants: guard.grants.clone(),
            routes,
        });
        id
    };
    let unregister = || {
        hub.state
            .borrow_mut()
            .track_watchers
            .retain(|watcher| watcher.id != watcher_id);
        hub.cover_changed();
    };
    let Ok(mut responder) = request.accept(request_ok()).await else {
        return unregister();
    };
    // Asked of the relay above and the peers too, merged with the other
    // watches here, for as long as it stands.
    hub.cover_changed();
    // The tracks that exist now; later ones are offered as they appear.
    // Those another watch of the session has got it already are named
    // first.
    let mut had: VecDeque<TrackName> = VecDeque::new();
    let existing: Vec<(u64, Vec<KeyValue>)> = {
        let state = hub.state.borrow();
        let watcher = state
            .track_watchers
            .iter()
            .find(|watcher| watcher.id == watcher_id)
            .expect("registered above");
        let elsewhere = |track: &Track| {
            track.publisher().is_some_and(|publisher| {
                publisher != session_id && !(routes && hub.routes_itself(publisher))
            })
        };
        let mut existing = Vec::new();
        for (id, track) in state.tracks.iter() {
            let Status::Live(properties) = &*track.status.borrow() else {
                continue;
            };
            if !watcher.wants(&track.name) || !elsewhere(track) {
                continue;
            }
            if state.has_earlier_watch(watcher, &track.name) {
                had.push_back(track.name.clone());
            } else if !track
                .subscribers
                .iter()
                .any(|subscriber| subscriber.session_id == session_id)
            {
                existing.push((*id, properties.clone()));
            }
        }
        existing
    };
    for (track_id, properties) in existing {
        let target = Target {
            session_id,
            session: session.clone(),
            asked: asked.clone(),
            skips: Some(skips.clone()),
            grants: guard.grants.clone(),
            answered: None,
        };
        hub.offer(track_id, &properties, vec![target]);
    }
    drop(skips);
    loop {
        let name = tokio::select! {
            biased;
            name = std::future::ready(had.pop_front()), if !had.is_empty() => name,
            name = skipped.recv() => name,
            _ = responder.ended() => None,
            _ = guard.lost() => {
                add(&hub.requests_revoked, 1);
                None
            }
        };
        let Some((namespace, name)) = name else { break };
        if lost.get() {
            break;
        }
        let Some(suffix) = namespace.suffix_after(&prefix) else {
            continue;
        };
        let message = Message::PublishSkipped { suffix, name };
        let sent = tokio::time::timeout(WATCH_WRITE_TIMEOUT, responder.send(&message)).await;
        if !matches!(sent, Ok(Ok(()))) {
            break;
        }
    }
    unregister();
}

/// A publisher's PUBLISH_NAMESPACE, for as long as it stands.
pub(crate) async fn announce(
    hub: Rc<Hub>,
    session_id: u64,
    session: Session,
    request: Request,
    mut guard: Guard,
) {
    let Message::PublishNamespace { namespace, .. } = &request.message else {
        return;
    };
    // An empty namespace would match every track: the whole relay's
    // subscriptions would go to one session.
    if namespace.fields().is_empty() {
        let empty = refusal(request_error::UNAUTHORIZED, "namespace without a field");
        let _ = request.reject(empty).await;
        return;
    }
    if reserved(namespace) {
        let reserved = refusal(request_error::DOES_NOT_EXIST, "reserved namespace");
        let _ = request.reject(reserved).await;
        return;
    }
    let namespace = namespace.clone();
    {
        let mut state = hub.state.borrow_mut();
        let publishers = state.published.entry(namespace.clone()).or_default();
        let first = publishers.is_empty();
        publishers.push(Publisher {
            session_id,
            session: session.clone(),
        });
        if first {
            state.notify(&namespace, true);
        }
    }
    if let Ok(mut responder) = request.accept(request_ok()).await {
        hub.look_under(&namespace);
        hub.take_over(session_id, &session, &namespace);
        // Announced above too, for as long as it stands here, so that
        // subscriptions there for this namespace come down to us; again
        // to a new session above after a break.
        let mut changes = hub.upstream_changes.0.subscribe();
        loop {
            let above = hub.upstream_for(session_id);
            let announcing = async {
                match &above {
                    Some((_, above)) => above
                        .publish_namespace(namespace.clone(), Parameters::default())
                        .await
                        .ok(),
                    None => None,
                }
            };
            // However the request ends, the announcement ends with it,
            // also while the relay above has not answered; a
            // refused update closes the stream as the draft asks (9.5.1).
            let _above = tokio::select! {
                above = announcing => above,
                _ = responder.ended() => break,
                _ = guard.lost() => {
                    add(&hub.requests_revoked, 1);
                    break;
                }
            };
            tokio::select! {
                _ = responder.ended() => break,
                _ = guard.lost() => {
                    add(&hub.requests_revoked, 1);
                    break;
                }
                changed = changes.changed() => if changed.is_err() { break },
            }
        }
    }
    let mut state = hub.state.borrow_mut();
    let Some(publishers) = state.published.get_mut(&namespace) else {
        return;
    };
    if let Some(at) = publishers
        .iter()
        .rposition(|publisher| publisher.session_id == session_id)
    {
        publishers.remove(at);
    }
    if publishers.is_empty() {
        state.published.remove(&namespace);
        state.notify(&namespace, false);
    }
    drop(state);
    // Those it let go before are looked for elsewhere now.
    hub.look_under(&namespace);
}

/// A SUBSCRIBE_NAMESPACE, for as long as it lasts.
pub(crate) async fn watch_namespaces(hub: Rc<Hub>, request: Request, mut guard: Guard) {
    let Message::SubscribeNamespace { prefix, .. } = &request.message else {
        return;
    };
    let prefix = prefix.clone();
    let (changes_tx, mut changes) = mpsc::channel(WATCH_BACKLOG);
    let (watcher_id, current) = {
        let mut state = hub.state.borrow_mut();
        // Namespaces under a prefix sort right after it.
        let current: Vec<Namespace> = state
            .published
            .range(prefix.clone()..)
            .map_while(|(namespace, _)| namespace.suffix_after(&prefix))
            .collect();
        let id = state.next_id();
        state.watchers.push(Watcher {
            id,
            prefix,
            changes: changes_tx,
        });
        (id, current)
    };
    let unregister = || {
        let mut state = hub.state.borrow_mut();
        state.watchers.retain(|watcher| watcher.id != watcher_id);
    };
    let Ok(mut responder) = request.accept(request_ok()).await else {
        return unregister();
    };
    // What exists now, then every change. Changes that came while the list
    // was being sent are waiting in the channel, in order.
    let mut pending = current
        .into_iter()
        .map(|suffix| Message::Namespace { suffix })
        .collect::<VecDeque<_>>();
    loop {
        let message = match pending.pop_front() {
            Some(message) => message,
            None => {
                let change = tokio::select! {
                    change = changes.recv() => change,
                    _ = responder.ended() => None,
                    _ = guard.lost() => {
                        add(&hub.requests_revoked, 1);
                        None
                    }
                };
                match change {
                    Some(NamespaceChange::Published(suffix)) => Message::Namespace { suffix },
                    Some(NamespaceChange::Withdrawn(suffix)) => Message::NamespaceDone { suffix },
                    // The subscriber ended the request, or it fell too far
                    // behind and was dropped: the stream is reset.
                    None => break,
                }
            }
        };
        let sent = tokio::time::timeout(WATCH_WRITE_TIMEOUT, responder.send(&message)).await;
        if !matches!(sent, Ok(Ok(()))) {
            break;
        }
    }
    unregister();
}
