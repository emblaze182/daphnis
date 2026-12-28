//! Moving live tracks from one session to another, make before break: nothing
//! is lost and nothing passes twice.

use crate::streams::Arrivals;
use crate::subscribe::{went_away, Unanswered};
use crate::tracks::{Left, Status, Target, Track, TrackName};
use crate::{Hub, UPSTREAM_TIMEOUT};
use moqt::{KeyValue, Namespace, Parameters};
use moqt_quic::{Request, Session};
use std::rc::Rc;
use std::time::Duration;
use tokio::sync::{oneshot, Notify};
use tokio::task::spawn_local;
use tokio::time::Instant;

/// How long a moving track that carries nothing waits for its first
/// object on the new uplink before it switches anyway.
const QUIET_SWITCH: Duration = Duration::from_millis(500);

/// How often a move that waits for the track's last move to finish looks
/// again, and how long past the drain time it waits at most.
const SETTLED_CHECK: Duration = Duration::from_millis(5);

const SETTLED_MARGIN: Duration = Duration::from_millis(100);

/// A live track on its way from one uplink to another.
pub(crate) struct Move {
    id: u64,
    name: TrackName,
    switch: Rc<Notify>,
    /// Ends the task of the old uplink.
    old_cancel: Rc<Notify>,
    /// The track's cancel from now on.
    cancel: Rc<Notify>,
}

impl Move {
    /// The move did not happen: the track stays with its old uplink. If
    /// that one ended meanwhile, which was left to the move, the track
    /// now goes the way it would have gone then.
    pub(crate) fn undo(&self, hub: &Rc<Hub>) {
        let left = {
            let mut state = hub.state.borrow_mut();
            let state = &mut *state;
            let Some(mut track) = state.tracks.get_mut(&self.id) else {
                return self.old_cancel.notify_one();
            };
            let incoming = track.incoming.take();
            track.moving = None;
            track.cancel = self.old_cancel.clone();
            let left = track.left.take();
            if let Some(incoming) = incoming {
                state.uplinks.remove(&incoming);
            }
            left
        };
        match left {
            Some(Left::Gone) => hub.source_gone(self.id),
            Some(Left::Ended(status)) => hub.end(self.id, status),
            None => {}
        }
    }

    /// Takes objects on `uplink`; the first switches the track to it.
    pub(crate) fn expect(&self, hub: &Hub, uplink: (u64, u64)) -> bool {
        let mut state = hub.state.borrow_mut();
        let state = &mut *state;
        let Some(mut track) = state.tracks.get_mut(&self.id) else {
            self.old_cancel.notify_one();
            return false;
        };
        track.incoming = Some(uplink);
        state.uplinks.insert(uplink, self.id);
        true
    }

    /// Keeps a second source of a track beside the one it has, until that one
    /// ends, or brings nothing any more while this one does: a relay that
    /// hops sends over both its links for a while, and its offers come in
    /// either order, so the one that came last may be the one it leaves.
    /// What the second one brings meanwhile is not taken. False if the track
    /// stays where it is.
    async fn stand_by(
        &self,
        hub: &Rc<Hub>,
        uplink: (u64, u64),
        subscription: &mut moqt_quic::Subscription,
    ) -> bool {
        let old = {
            let state = hub.state.borrow();
            state.tracks.get(&self.id).and_then(|track| track.uplink)
        };
        let brought = || {
            let counts = hub.arrivals.borrow();
            [old, Some(uplink)].map(|from| Some(*counts.get(&from?)?.borrow()))
        };
        let mut before = brought();
        let mut ahead = false;
        loop {
            tokio::select! {
                _ = self.switch.notified() => {
                    let ended = {
                        let state = hub.state.borrow();
                        let track = state.tracks.get(&self.id);
                        track.is_some_and(|track| track.left.is_some())
                    };
                    if ended {
                        // `finish` switches at once.
                        self.switch.notify_one();
                        break;
                    }
                    // Told to make way.
                    self.undo(hub);
                    return false;
                }
                _ = tokio::time::sleep(QUIET_SWITCH) => {
                    let now = brought();
                    let silent = now[0] == before[0];
                    if silent && ahead {
                        break;
                    }
                    ahead = silent && now[1] != before[1];
                    before = now;
                }
                _ = self.cancel.notified() => {
                    self.old_cancel.notify_one();
                    return false;
                }
                _ = hub.done(self.id, subscription) => {
                    self.undo(hub);
                    return false;
                }
            }
        }
        // From now on it comes from a relay that others can ask themselves.
        let told = match hub.state.borrow_mut().tracks.get_mut(&self.id) {
            Some(mut track) => hub.take_routers(&mut track),
            None => Vec::new(),
        };
        for evicted in told {
            evicted.notify_one();
        }
        self.expect(hub, uplink)
    }

    /// Waits for the switch, lets the old uplink drain and ends it, then
    /// serves the track from the new subscription for as long as it lasts.
    /// `switched` is told at the switch.
    async fn finish(
        self,
        hub: Rc<Hub>,
        uplink: (u64, u64),
        mut subscription: moqt_quic::Subscription,
        mut arrivals: Arrivals,
        switched: Option<oneshot::Sender<()>>,
    ) {
        tokio::select! {
            _ = self.switch.notified() => {}
            _ = tokio::time::sleep(QUIET_SWITCH) => {}
            _ = self.cancel.notified() => return self.old_cancel.notify_one(),
            _ = hub.done(self.id, &mut subscription) => return self.undo(&hub),
        }
        // A track that carries nothing, or whose old uplink has ended,
        // switches anyway.
        if let Some(mut track) = hub.state.borrow_mut().tracks.get_mut(&self.id) {
            track.switch(None);
        }
        if let Some(switched) = switched {
            let _ = switched.send(());
        }
        // The new uplink is served while the old one drains: paused and
        // resumed as the subscribers are, and its end kept for after.
        let drained = tokio::time::sleep(hub.drain());
        tokio::pin!(drained);
        let mut ended = None;
        loop {
            tokio::select! {
                () = &mut drained => break,
                _ = self.cancel.notified() => return self.old_cancel.notify_one(),
                done = hub.done(self.id, &mut subscription), if ended.is_none() => {
                    ended = Some(done);
                }
            }
        }
        self.old_cancel.notify_one();
        {
            let mut state = hub.state.borrow_mut();
            let retired = state
                .tracks
                .get_mut(&self.id)
                .and_then(|mut track| track.retired.take());
            if let Some(retired) = retired {
                state.uplinks.remove(&retired.uplink);
            }
        }
        let done = match ended {
            Some(done) => done,
            None => tokio::select! {
                done = hub.done(self.id, &mut subscription) => done,
                // Dropping the subscription cancels it at the publisher.
                _ = self.cancel.notified() => return,
            },
        };
        if let Ok(done) = &done {
            arrivals.all_in(done.stream_count).await;
        }
        let gone = went_away(&done);
        hub.source_ended(self.id, uplink, gone);
    }
}

impl Hub {
    /// Whether any track still goes to, or comes from, a session.
    pub(crate) fn carries(&self, session_id: u64) -> bool {
        self.state.borrow().tracks.ledger.carries(session_id)
    }

    /// Moves every track `from` picks, of those we subscribed to elsewhere,
    /// to the session `to`.
    /// A track that waits there for a publisher simply waits at the new
    /// one; a live one moves make before break. Returns, per live track,
    /// what tells when it switched.
    /// The tracks looked at are those the sessions `over` carry, from the
    /// ledger, not every track.
    pub(crate) fn move_from(
        self: &Rc<Self>,
        over: &[u64],
        from: impl Fn(&Track) -> bool,
        to: &(u64, Session),
    ) -> Vec<oneshot::Receiver<()>> {
        let mut switched = Vec::new();
        let mut state = self.state.borrow_mut();
        let state = &mut *state;
        let mut ids: Vec<u64> = over
            .iter()
            .flat_map(|session| state.tracks.ledger.tracks_of(*session))
            .filter(|id| {
                state.tracks.get(id).is_some_and(|track| {
                    track.incoming.is_none()
                        && track.moving.is_none()
                        && track.source.is_some_and(|source| source != to.0)
                        && from(track)
                })
            })
            .collect();
        ids.sort_unstable();
        ids.dedup();
        for id in ids {
            let mut track = state.tracks.get_mut(&id).expect("just found");
            if track.uplink.is_none() {
                // Not answered yet: asked again over the new session; the
                // old answer, when it comes, is no longer wanted.
                let old = std::mem::replace(&mut track.cancel, Rc::new(Notify::new()));
                old.notify_one();
                self.ask(id, &mut track, to.clone());
                continue;
            }
            let (done, receiver) = oneshot::channel();
            switched.push(receiver);
            spawn_local(relink(self.clone(), id, to.clone(), track.wait, done));
        }
        switched
    }

    /// Waits until the uplink a track left last is dropped, so its next
    /// move may start: at most the drain time and a little, as
    /// `Move::finish` drops it then.
    pub(crate) async fn settled(&self, id: u64) {
        let until = Instant::now() + self.drain() + SETTLED_MARGIN;
        while Instant::now() < until {
            let retired = self
                .state
                .borrow()
                .tracks
                .get(&id)
                .is_some_and(|track| track.retired.is_some());
            if !retired {
                return;
            }
            tokio::time::sleep(SETTLED_CHECK).await;
        }
    }

    /// A track offered from below: a source that stands by for it elsewhere
    /// (`Move::stand_by`) makes way, as the track is here now.
    pub(crate) async fn make_way(&self, name: &TrackName) {
        let moving = || {
            let state = self.state.borrow();
            let track = state.tracks.get(state.by_name.get(name)?)?;
            track.moving.clone().filter(|_| track.incoming.is_none())
        };
        let Some(standing) = moving() else { return };
        standing.notify_one();
        let until = Instant::now() + SETTLED_MARGIN;
        while moving().is_some() && Instant::now() < until {
            tokio::time::sleep(SETTLED_CHECK).await;
        }
    }

    /// Notes how a moving track's uplink ended, for a move that is undone.
    pub(crate) fn left(&self, id: u64, left: Left) {
        if let Some(mut track) = self.state.borrow_mut().tracks.get_mut(&id) {
            track.left = Some(left);
        }
    }

    /// Whether a track is on its way to another uplink: its old one ending
    /// meanwhile does not end it.
    pub(crate) fn moving(&self, id: u64) -> bool {
        self.state
            .borrow()
            .tracks
            .get(&id)
            .is_some_and(|track| track.moving.is_some())
    }

    /// A relay below announced a namespace over another of its links: the
    /// tracks under it that we get over its other links move to this one,
    /// make before break.
    /// A session below announced it: tracks under it that we get from a
    /// peer core relay or the relay above move to it the same way, as the
    /// device is here now.
    pub(crate) fn take_over(
        self: &Rc<Self>,
        session_id: u64,
        session: &Session,
        namespace: &Namespace,
    ) {
        let siblings = self.siblings(session_id);
        let below = !self.routes_itself(session_id);
        if siblings.is_empty() && !below {
            return;
        }
        let picked = |track: &Track| {
            namespace.is_prefix_of(&track.name.0)
                && track.source.is_some_and(|source| {
                    siblings.contains(&source) || (below && self.routes_itself(source))
                })
        };
        // The sessions such tracks can come from: the relay's other links,
        // and for a device that came here, our links and peers.
        let mut over: Vec<u64> = siblings.iter().copied().collect();
        if below {
            over.extend(self.link_sessions.borrow().keys().copied());
            over.extend(self.peer_sessions.borrow().iter().copied());
        }
        let _ = self.move_from(&over, picked, &(session_id, session.clone()));
    }

    /// Offers `to` every track we send up over the sessions `over`.
    pub(crate) fn offer_over(self: &Rc<Self>, over: &[u64], to: &(u64, Session)) {
        let offered: Vec<(u64, Vec<KeyValue>)> = {
            let state = self.state.borrow();
            let tracks_of = |session: &u64| state.tracks.ledger.tracks_of(*session);
            let mut ids: Vec<u64> = over.iter().flat_map(tracks_of).collect();
            ids.sort_unstable();
            ids.dedup();
            ids.into_iter()
                .filter_map(|id| state.tracks.get(&id).map(|track| (id, track)))
                .filter(|(_, track)| {
                    let sends = track
                        .subscribers
                        .iter()
                        .any(|s| over.contains(&s.session_id));
                    let has = track.subscribers.iter().any(|s| s.session_id == to.0);
                    sends && !has
                })
                .filter_map(|(id, track)| match &*track.status.borrow() {
                    Status::Live(properties) => Some((id, properties.clone())),
                    _ => None,
                })
                .collect()
        };
        for (id, properties) in offered {
            let target = Target {
                session_id: to.0,
                session: to.1.clone(),
                asked: Rc::default(),
                skips: None,
                grants: None,
                answered: None,
            };
            self.offer(id, &properties, vec![target]);
        }
    }

    /// Prepares a live track to move: the switch it tells, the old
    /// cancel, which ends the old uplink's task, and the new one. None
    /// while the track moves, and while the uplink it left last is still
    /// taken: a track knows one retired uplink, and a second move would
    /// let what the first one still brings pass unchecked. One only
    /// remembered after its source went away brings nothing.
    pub(crate) fn begin_move(&self, id: u64) -> Option<Move> {
        let mut state = self.state.borrow_mut();
        let state = &mut *state;
        let mut track = state.tracks.get_mut(&id)?;
        let taken = track
            .retired
            .as_ref()
            .is_some_and(|retired| state.uplinks.contains_key(&retired.uplink));
        // Nor one that lost its source while its move waited: it is looked
        // for anew.
        let sourced = track.uplink.is_some();
        if !sourced || track.incoming.is_some() || track.moving.is_some() || taken {
            return None;
        }
        let switch = Rc::new(Notify::new());
        track.moving = Some(switch.clone());
        track.left = None;
        let old_cancel = std::mem::replace(&mut track.cancel, Rc::new(Notify::new()));
        Some(Move {
            id,
            name: track.name.clone(),
            switch,
            old_cancel,
            cancel: track.cancel.clone(),
        })
    }
}

/// Moves a live track to the session `to`: subscribes there, switches at
/// the first object, then drops the old subscription.
async fn relink(
    hub: Rc<Hub>,
    id: u64,
    to: (u64, Session),
    wait: Option<Duration>,
    switched: oneshot::Sender<()>,
) {
    hub.settled(id).await;
    let Some(moving) = hub.begin_move(id) else {
        return;
    };
    // A track whose subscribers wait is asked to wait over the new link
    // too, as over the old one: one sent after a device there is not
    // there yet, while its sender follows. No longer than an answer is
    // waited for: the old uplink carries meanwhile.
    let parameters = Parameters {
        rendezvous_timeout: wait.map(|wait| {
            let wait = wait.min(UPSTREAM_TIMEOUT);
            u64::try_from(wait.as_millis()).unwrap_or(u64::MAX)
        }),
        ..Parameters::default()
    };
    let unanswered = Unanswered::new(&hub, to.0);
    let subscribing = tokio::time::timeout(
        UPSTREAM_TIMEOUT,
        to.1.subscribe(moving.name.0.clone(), moving.name.1.clone(), parameters),
    );
    let answer = tokio::select! {
        answer = subscribing => answer,
        _ = moving.cancel.notified() => return moving.old_cancel.notify_one(),
    };
    let Ok(Ok(subscription)) = answer else {
        return moving.undo(&hub);
    };
    // Somebody else publishes it there: it stays with who has it.
    let properties = hub.signed(to.0, &moving.name.0, subscription.properties.clone());
    if hub.has_another(&moving.name, &properties) {
        return moving.undo(&hub);
    }
    let uplink = (to.0, subscription.track_alias);
    let arrivals = Arrivals::count(&hub, uplink);
    if !moving.expect(&hub, uplink) {
        return;
    }
    drop(unanswered);
    moving
        .finish(hub, uplink, subscription, arrivals, Some(switched))
        .await;
}

/// Takes a track over from another link of the same relay below, which
/// offers it again with PUBLISH, or from a peer core relay or the
/// relay above, when the device publishes it below us now: switches at its
/// first object, then drops the old uplink. One that `stands_by` does so
/// only once the old uplink lets go (`Move::stand_by`).
pub(crate) async fn take_over_publish(
    hub: Rc<Hub>,
    moving: Move,
    uplink: (u64, u64),
    stands_by: bool,
    request: Request,
) {
    // Expected before the answer: the publisher may send right after it.
    let arrivals = Arrivals::count(&hub, uplink);
    if !stands_by {
        moving.expect(&hub, uplink);
    }
    let Ok(mut subscription) = request.accept_publish().await else {
        return moving.undo(&hub);
    };
    // While it came from a peer it was offered to no other. Now it is this
    // relay's own, and those that watch here are to have it from here.
    let routed = hub.routes_itself(uplink.0);
    let targets = hub.state.borrow().targets(moving.id, uplink.0, routed);
    let properties = subscription.properties.clone();
    let properties = hub.signed(uplink.0, &moving.name.0, properties);
    hub.offer(moving.id, &properties, targets);
    if stands_by && !moving.stand_by(&hub, uplink, &mut subscription).await {
        return;
    }
    moving
        .finish(hub, uplink, subscription, arrivals, None)
        .await;
}
