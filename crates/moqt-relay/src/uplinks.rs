//! The links to the relay above: holding them open, judging them, and hopping
//! from one to another. The rules they are judged by are in [`links`].

use crate::directors::{link_name, Asking};
use crate::identity::{is_server, ABOVE};
use crate::links::{Health, HopRules, Link, LinkStatus, Sample};
use crate::sessions::run_session;
use crate::tracks::Track;
use crate::{add, links, Hub, Relay, PROBE_EVERY};
use moqt::message::REACH_OPTION;
use moqt::session::{Reach, Role};
use moqt::{session_error, KeyValue};
use moqt_quic::{implementation_option, Error, Session};
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;
use tokio::task::spawn_local;
use tokio::time::Instant;

/// A relay above as a director's answer names it: its name and core.
type Named = (String, Option<u64>);

/// One link the relay holds.
pub(crate) struct LinkSlot {
    /// The link's number, for as long as it is held: links taken from the
    /// directors come and go.
    id: u64,
    name: String,
    /// The relay above: its address and the name its certificate gives.
    above: (SocketAddr, String),
    pub(crate) session: Option<(u64, Session)>,
    health: Health,
    /// For a link a director's answer named, the relay above as named
    /// there: its name and core. `None` for a link given.
    pub(crate) named: Option<Named>,
    /// Let go: once its session ends, it is not connected again.
    retired: bool,
    /// The task that holds it.
    task: Option<tokio::task::AbortHandle>,
}

impl LinkSlot {
    /// Whether this is the link of the session `active`; none is of none.
    fn is_of(&self, active: Option<u64>) -> bool {
        let held = self.session.as_ref().map(|(id, _)| *id);
        held.is_some() && held == active
    }

    /// The link's session, if it can take on what another link carries:
    /// open, and not told GOAWAY, after which it refuses every new request.
    fn open(&self) -> Option<&(u64, Session)> {
        self.session.as_ref().filter(|(_, session)| {
            session.connection().close_reason().is_none() && session.goaway().is_none()
        })
    }
}

/// Whether the path up reaches the core, and what the relay told below.
#[derive(Default)]
pub(crate) struct ReachState {
    /// We told below that we are cut off.
    pub(crate) told_cut: bool,
    /// When what we told last changed.
    told_at: Option<tokio::time::Instant>,
    /// The path up has been broken since then, counted from the break.
    broken_since: Option<tokio::time::Instant>,
    /// The path up has been good since then.
    good_since: Option<tokio::time::Instant>,
}

/// How long one try to link upward may take, handshake and SETUP: with
/// quinn's first resend after about 1 s, room for one lost Initial and a
/// few round trips.
const LINK_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// How often a link that is left is looked at for tracks still on it.
const LINK_CHECK: Duration = Duration::from_millis(5);

impl Relay {
    /// Opens the session to the relay above and serves it until it
    /// ends: subscriptions no local session can serve go up, publications
    /// and announcements are repeated up, and what comes down is passed on.
    /// Returns when the session ends; connecting again is the caller's.
    /// Must run inside a `tokio::task::LocalSet`.
    pub async fn connect_upstream(
        &self,
        endpoint: &quinn::Endpoint,
        config: quinn::ClientConfig,
        address: SocketAddr,
        server_name: &str,
    ) -> Result<(), Error> {
        self.hub.begin_passing();
        let connection = endpoint
            .connect_with(config, address, server_name)
            .map_err(|error| Error::Closed(error.to_string()))?
            .await
            .map_err(|error| Error::Closed(error.to_string()))?;
        if self.hub.checking && !is_server(&connection, server_name, ABOVE) {
            connection.close(0u32.into(), b"not the relay named");
            return Err(Error::Closed("not the relay named".to_string()));
        }
        let mut options = vec![implementation_option()];
        // Named, it tells the relay above who it is, which enters it as a
        // relay below in its location feed.
        if let Some(locations) = &self.hub.locations {
            let count = moqt_location::next_connect_count(0);
            options.extend(moqt_location::relay_options(
                locations.name.as_bytes(),
                count,
            ));
        }
        let session = Session::start(connection, Role::Client, options).await?;
        let hub = &self.hub;
        let session_id = hub.state.borrow_mut().next_id();
        hub.link_sessions
            .borrow_mut()
            .insert(session_id, session.clone());
        hub.activate(session_id, &session);
        run_session(hub, session_id, &session, None, false).await;
        hub.link_lost(session_id);
        Ok(())
    }

    /// Holds several links upward, each connected again
    /// whenever it drops: the first up becomes the relay above, the others
    /// stand by, and the relay hops between them by `rules`
    /// ([`links`]). Must run inside a `tokio::task::LocalSet`.
    pub fn hold_links(&self, links: Vec<Link>, rules: HopRules) {
        let hub = &self.hub;
        hub.begin_passing();
        let rules = Rc::new(rules);
        *hub.hop_rules.borrow_mut() = rules.clone();
        for link in links {
            hub.add_link(link, None, None);
        }
        hub.keep(spawn_local(judge_links(hub.clone(), rules)));
    }

    /// The links held, as the relay sees them now.
    pub fn links(&self) -> Vec<LinkStatus> {
        let active = self.hub.upstream.borrow().as_ref().map(|(id, _)| *id);
        self.hub
            .links
            .borrow()
            .iter()
            .map(|slot| LinkStatus {
                name: slot.name.clone(),
                up: slot.session.is_some(),
                active: slot
                    .session
                    .as_ref()
                    .is_some_and(|(id, _)| Some(*id) == active),
                rtt: slot.health.rtt,
                min_rtt: slot.health.min_rtt,
                loss: slot.health.loss,
                degrading: slot.health.degrading,
                sent: slot.session.as_ref().map_or(0, |(_, session)| {
                    session.connection().stats().udp_tx.datagrams
                }),
            })
            .collect()
    }

    /// The relay above that the active link goes to: its address and the
    /// name its certificate gives, as the link was given or a director
    /// named it. `None` while no link carries. A relay below renews its
    /// certificate there, whichever it is at the time.
    pub fn linked_above(&self) -> Option<(SocketAddr, String)> {
        let active = self.hub.upstream.borrow().as_ref().map(|(id, _)| *id)?;
        self.hub
            .links
            .borrow()
            .iter()
            .find(|slot| slot.is_of(Some(active)))
            .map(|slot| slot.above.clone())
    }

    /// Hops to the link named, make before break, whatever its health, as
    /// for draining a path. Returns false if it is not up, or a hop is
    /// under way.
    pub fn hop_to(&self, name: &str) -> bool {
        let hub = &self.hub;
        let to = hub
            .links
            .borrow()
            .iter()
            .find(|slot| slot.name == name)
            // Not one closed whose link loop has not noticed yet.
            .and_then(|slot| slot.open().cloned());
        let Some(to) = to else {
            return false;
        };
        if hub.hopping.get() {
            return false;
        }
        hub.hopping.set(true);
        let settle = hub.hop_rules.borrow().settle;
        spawn_local(hub.clone().hop(to, settle));
        true
    }

    /// Closes the session to the relay above, as for draining or a test of
    /// a break. Tracks that wait above wait here again.
    pub fn close_upstream(&self) {
        if let Some((_, above)) = self.hub.upstream.borrow().as_ref() {
            above.close(session_error::NO_ERROR, "closed below");
        }
    }

    /// Closes the session of the link named, active or not, as for a test
    /// of a break. Returns false if the link is not up.
    pub fn close_link(&self, name: &str) -> bool {
        let links = self.hub.links.borrow();
        let session = links
            .iter()
            .find(|slot| slot.name == name)
            .and_then(|slot| slot.session.as_ref());
        match session {
            Some((_, session)) => {
                session.close(session_error::NO_ERROR, "closed below");
                true
            }
            None => false,
        }
    }

    /// Whether the session to the relay above is up.
    pub fn upstream_connected(&self) -> bool {
        self.hub.upstream.borrow().is_some()
    }
}

impl Hub {
    /// Makes a link the relay above: announcements and track requests are
    /// repeated to it, and tracks that wait here go up to wait there.
    fn activate(self: &Rc<Self>, session_id: u64, session: &Session) {
        *self.upstream.borrow_mut() = Some((session_id, session.clone()));
        self.upstream_changes.bump();
        self.resume_waiting();
    }

    /// Takes one judgement of the path up: broken for how long, if
    /// at all, and whether another link offers a route. Tells those below
    /// that we are cut off once the path has been broken for
    /// `cut_off_after` with no route, and that we are connected again
    /// once it has been good for `steady_for`; what we tell changes at
    /// most once per `steady_for`.
    fn judge_reach(
        &self,
        broken_for: Option<Duration>,
        route: bool,
        now: tokio::time::Instant,
        rules: &HopRules,
    ) {
        let news = {
            let mut reach = self.reach.borrow_mut();
            match broken_for {
                Some(broken) => {
                    reach.good_since = None;
                    if reach.broken_since.is_none() {
                        reach.broken_since = Some(now.checked_sub(broken).unwrap_or(now));
                    }
                }
                None => {
                    reach.broken_since = None;
                    reach.good_since.get_or_insert(now);
                }
            }
            let may_change = reach
                .told_at
                .is_none_or(|told| now.duration_since(told) >= rules.steady_for);
            let cut_for = reach.broken_since.map(|since| now.duration_since(since));
            let good_for = reach.good_since.map(|since| now.duration_since(since));
            if !reach.told_cut
                && may_change
                && !route
                && !self.hopping.get()
                && cut_for.is_some_and(|cut| cut >= rules.cut_off_after)
            {
                reach.told_cut = true;
                reach.told_at = Some(now);
                Some(Reach {
                    core: false,
                    cut_off_ms: millis(cut_for.unwrap_or_default()),
                })
            } else if reach.told_cut
                && may_change
                && good_for.is_some_and(|good| good >= rules.steady_for)
            {
                reach.told_cut = false;
                reach.told_at = Some(now);
                Some(Reach {
                    core: true,
                    cut_off_ms: 0,
                })
            } else {
                None
            }
        };
        let Some(news) = news else {
            return;
        };
        let below: Vec<Session> = self.reach_below.borrow().values().cloned().collect();
        add(&self.reach_sent, below.len() as u64);
        for session in below {
            spawn_local(async move {
                let _ = session.send_reach(news.core, news.cut_off_ms).await;
            });
        }
    }

    /// What a session below that just came should hear: that we are cut
    /// off and since when, or nothing while we reach the core.
    pub(crate) fn cut_off_now(&self) -> Option<Reach> {
        let reach = self.reach.borrow();
        reach.told_cut.then(|| Reach {
            core: false,
            cut_off_ms: reach
                .broken_since
                .map_or(0, |since| millis(since.elapsed())),
        })
    }

    /// Runs `with` on the link `id`, if it is still held.
    fn with_link<R>(&self, id: u64, with: impl FnOnce(&mut LinkSlot) -> R) -> Option<R> {
        self.links
            .borrow_mut()
            .iter_mut()
            .find(|slot| slot.id == id)
            .map(with)
    }

    /// Holds `link`, connected again whenever it drops, until it is let
    /// go: `named` for one a director's answer named, `first` its session
    /// if already up, which becomes the relay above if there is none.
    /// Returns the link's number.
    pub(crate) fn add_link(
        self: &Rc<Self>,
        link: Link,
        named: Option<Named>,
        first: Option<(u64, Session)>,
    ) -> u64 {
        let id = self.next_link.get();
        self.next_link.set(id + 1);
        self.links.borrow_mut().push(LinkSlot {
            id,
            name: link.name.clone(),
            above: (link.address, link.server_name.clone()),
            session: first.clone(),
            health: Health::default(),
            named,
            retired: false,
            task: None,
        });
        // Taken as ours, and as the relay above, before its task runs, so
        // that another link up meanwhile does not take its place.
        if let Some((session_id, session)) = &first {
            self.link_sessions
                .borrow_mut()
                .insert(*session_id, session.clone());
            if self.upstream.borrow().is_none() {
                self.activate(*session_id, session);
            }
        }
        let rules = self.hop_rules.borrow().clone();
        let task = spawn_local(hold_link(self.clone(), id, link, rules, first));
        self.with_link(id, |slot| slot.task = Some(task.abort_handle()));
        self.keep(task);
        id
    }

    /// Lets the link `id` go: closed at once, unless it carries
    /// everything, which a hop away closes; then it is not connected
    /// again.
    fn retire_link(self: &Rc<Self>, id: u64) {
        let active = self.upstream.borrow().as_ref().map(|(id, _)| *id);
        let slot = {
            let mut links = self.links.borrow_mut();
            let Some(at) = links.iter().position(|slot| slot.id == id) else {
                return;
            };
            let carries = links[at]
                .session
                .as_ref()
                .is_some_and(|(session_id, _)| Some(*session_id) == active);
            if carries {
                links[at].retired = true;
                return;
            }
            links.remove(at)
        };
        if let Some(task) = slot.task {
            task.abort();
        }
        if let Some((session_id, session)) = slot.session {
            session.close(session_error::NO_ERROR, "link no longer needed");
            self.link_lost(session_id);
        }
    }

    /// The link to take in place of `left`: the healthy one with the
    /// shortest round-trip time. One told GOAWAY only if there is no other:
    /// it refuses what is new, but what it carries goes on. So does a
    /// session that was linked again and is in no slot any more, if the one
    /// that took its place is lost before all moved there.
    fn next_link(&self, left: u64) -> Option<(u64, Session)> {
        let links = self.links.borrow();
        let up = links.iter().filter_map(|slot| {
            let session = slot.session.as_ref()?;
            let open = session.1.connection().close_reason().is_none() && session.0 != left;
            let told = session.1.goaway().is_some();
            open.then_some(((told, slot.health.degrading, slot.health.rtt), session))
        });
        let best = up
            .min_by_key(|(order, _)| *order)
            .map(|(_, session)| session.clone());
        best.or_else(|| {
            let sessions = self.link_sessions.borrow();
            let open = sessions.iter().filter(|(id, session)| {
                **id != left && session.connection().close_reason().is_none()
            });
            let latest = open.max_by_key(|(id, _)| **id);
            latest.map(|(id, session)| (*id, session.clone()))
        })
    }

    /// Whether the link of this session is the relay above.
    fn is_above(&self, session_id: u64) -> bool {
        let upstream = self.upstream.borrow();
        upstream.as_ref().is_some_and(|(id, _)| *id == session_id)
    }

    /// Resolves once a link is not the relay above and nothing is on it
    /// any more, its last voice in.
    async fn link_unused(&self, session_id: u64) {
        let used = || self.is_above(session_id) || self.carries(session_id);
        loop {
            while used() {
                tokio::time::sleep(LINK_CHECK).await;
            }
            tokio::time::sleep(self.drain()).await;
            if !used() {
                return;
            }
        }
    }

    /// A link is gone. If it was the relay above, another link that is up
    /// takes its place at once, without a handshake ([`Hub::next_link`]).
    fn link_lost(self: &Rc<Self>, session_id: u64) {
        self.link_sessions.borrow_mut().remove(&session_id);
        let active = {
            let mut upstream = self.upstream.borrow_mut();
            let active = upstream.as_ref().is_some_and(|(id, _)| *id == session_id);
            if active {
                *upstream = None;
            }
            active
        };
        if !active {
            return;
        }
        self.upstream_changes.bump();
        if let Some((id, session)) = self.next_link(session_id) {
            self.activate(id, &session);
        }
    }

    /// Hops from the active link to `to`, make before break: the
    /// new link becomes the relay above, so announcements and track
    /// requests are repeated there; every track this relay gets over
    /// another link is subscribed again over the new one and switches at its
    /// first object; every track it sends up is offered over the new one.
    /// The old link is closed once nothing is left on it, or after
    /// `settle`.
    ///
    /// It is kept if the new one is lost meanwhile and it is the relay
    /// above again, or if the new one is told GOAWAY, and refuses what is
    /// still on the old one. If the new one is lost and a third link is the
    /// relay above, the hop goes on to that one.
    ///
    /// No hop begins to a session that is closed: it stays in its
    /// slot until its link loop notices, and its loss may be handled
    /// before the hop's first step; made the relay above after that, it
    /// would stay so for good.
    async fn hop(self: Rc<Self>, mut to: (u64, Session), settle: Duration) {
        if to.1.connection().close_reason().is_some() {
            self.hopping.set(false);
            return self.hop_on();
        }
        let from = self.upstream.borrow().clone();
        let Some(from) = from.filter(|from| from.0 != to.0) else {
            if self.upstream.borrow().is_none() {
                self.activate(to.0, &to.1);
            }
            return self.hopping.set(false);
        };
        self.hopping.set(true);
        self.link_left(from.0);
        *self.upstream.borrow_mut() = Some(to.clone());
        self.upstream_changes.bump();
        loop {
            // A hop that moved nothing may have left tracks on other links.
            let mut others: Vec<u64> = self.link_sessions.borrow().keys().copied().collect();
            others.retain(|id| *id != to.0);
            let on_others =
                |track: &Track| track.source.is_some_and(|source| others.contains(&source));
            let moved = self.move_from(&others, on_others, &to);
            self.offer_over(&others, &to);
            // Tracks that waited here, as the old link was told GOAWAY, go up.
            self.resume_waiting();
            let started = tokio::time::Instant::now();
            for switched in moved {
                let left = settle.saturating_sub(started.elapsed());
                let _ = tokio::time::timeout(left, switched).await;
            }
            // The relay above moves what it gets from us when it sees us on
            // the new link; then nothing is left on the old one.
            while self.carries(from.0) && self.is_above(to.0) && started.elapsed() < settle {
                tokio::time::sleep(LINK_CHECK).await;
            }
            tokio::time::sleep(self.drain()).await;
            let above = self.upstream.borrow().clone();
            match above.filter(|(id, _)| *id != to.0 && *id != from.0) {
                Some(third) => to = third,
                None => break,
            }
        }
        let carries = self.carries(from.0);
        if carries {
            add(&self.hops_unsettled, 1);
        }
        let kept = self.is_above(from.0) || carries && to.1.goaway().is_some();
        if !kept {
            from.1
                .close(session_error::NO_ERROR, "moved to another link");
            add(&self.hops, 1);
        }
        self.hopping.set(false);
        self.hop_on();
    }

    /// Takes a new sample of a link's health, and asks one that went quiet
    /// whether it is there. Whether it degraded for long enough to hop.
    pub(crate) fn judge(
        &self,
        id: u64,
        session: &Session,
        health: &mut Health,
        rules: &HopRules,
    ) -> bool {
        let connection = session.connection();
        let for_long = health.judge(Sample::of(connection), rules);
        if health.asks(self.calls_over(id), rules) {
            connection.ping();
        }
        for_long
    }

    /// Notes that the link of this session is left: it is not taken again
    /// for the hold-down.
    fn link_left(&self, session_id: u64) {
        let links = self.links.borrow();
        let of_it = |slot: &&LinkSlot| {
            let session = slot.session.as_ref();
            session.is_some_and(|(id, _)| *id == session_id)
        };
        if let Some(slot) = links.iter().find(of_it) {
            let now = tokio::time::Instant::now();
            let hold_down = self.hop_rules.borrow().hold_down;
            let mut left = self.links_left.borrow_mut();
            left.retain(|_, at| now.duration_since(*at) < hold_down);
            left.insert(slot.name.clone(), now);
        }
    }

    /// Whether the link of this name was left so short a time ago that it is
    /// not taken again.
    fn just_left(&self, name: &str) -> bool {
        let hold_down = self.hop_rules.borrow().hold_down;
        let left = self.links_left.borrow();
        left.get(name).is_some_and(|at| at.elapsed() < hold_down)
    }

    /// If the active link was told GOAWAY and another can take over, hops
    /// there. Looked at when it is told, and after every hop, as neither a
    /// GOAWAY nor a session that comes up during a hop starts another.
    fn hop_on(self: &Rc<Self>) {
        let Some((active, above)) = self.upstream.borrow().clone() else {
            return;
        };
        if above.goaway().is_none() || self.hopping.get() || self.stopped() {
            return;
        }
        let next = self.next_link(active);
        if let Some(next) = next.filter(|(_, session)| session.goaway().is_none()) {
            self.hopping.set(true);
            let settle = self.hop_rules.borrow().settle;
            spawn_local(self.clone().hop(next, settle));
        }
    }

    /// Voice began to pass over a session: if it is a mobile relay's
    /// active link, its standby is wanted at once, not at the next sample.
    pub(crate) fn call_over(&self, session_id: u64) {
        if self.hop_rules.borrow().on_demand.is_none() {
            return;
        }
        let active = self.upstream.borrow().as_ref().map(|(id, _)| *id);
        if active == Some(session_id) {
            self.standby_wanted
                .0
                .send_if_modified(|wanted| !std::mem::replace(wanted, true));
        }
    }

    /// A link was told GOAWAY by the relay above, which drains: if
    /// it is the active link and another is up and was not told so too, the
    /// relay hops there, make before break; the link is not taken again for
    /// the hold-down.
    fn link_told_away(self: &Rc<Self>, session_id: u64) {
        self.link_left(session_id);
        if self.is_above(session_id) {
            self.hop_on();
        }
    }
}

/// Whole milliseconds, as REACH carries them.
pub(crate) fn millis(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

/// Keeps one link up, connecting again after a random wait whenever it
/// drops, doubling up to a minute. Told GOAWAY to the same relay, as the
/// relay above asks before a certificate the link was opened with ends,
/// it links again at once and moves over, make before break;
/// the old session is served until nothing is left on it.
async fn hold_link(
    hub: Rc<Hub>,
    id: u64,
    link: Link,
    rules: Rc<HopRules>,
    first: Option<(u64, Session)>,
) {
    let mut window = rules.retry;
    let mut again: Option<(u64, Session)> = first;
    loop {
        if again.is_none() && rules.on_demand.is_some() {
            standby_needed(&hub).await;
        }
        if hub.with_link(id, |slot| slot.retired).unwrap_or(true) {
            hub.links.borrow_mut().retain(|slot| slot.id != id);
            return;
        }
        let opened = match again.take() {
            Some(opened) => Some(opened),
            None => open_link(&hub, &link).await,
        };
        if let Some((session_id, session)) = opened {
            window = rules.retry;
            let held = hub.with_link(id, |slot| {
                slot.session = Some((session_id, session.clone()));
                slot.health = Health::default();
            });
            if held.is_none() {
                session.close(session_error::NO_ERROR, "link no longer needed");
                return;
            }
            hub.link_sessions
                .borrow_mut()
                .insert(session_id, session.clone());
            // The first link up is the relay above; a link that comes up
            // while the active one has been told GOAWAY takes over, make
            // before break. A relay above that no link holds any more
            // counts as none.
            let told_away = hub
                .upstream
                .borrow()
                .as_ref()
                .filter(|(above, _)| hub.link_sessions.borrow().contains_key(above))
                .map(|(_, above)| above.goaway().is_some());
            match told_away {
                None => hub.activate(session_id, &session),
                Some(true) if !hub.hopping.get() => {
                    hub.hopping.set(true);
                    let settle = rules.settle;
                    spawn_local(hub.clone().hop((session_id, session.clone()), settle));
                }
                Some(_) => {}
            }
            // Served on its own, so it goes on while a new link is made.
            let mut running = {
                let (hub, session) = (hub.clone(), session.clone());
                spawn_local(async move {
                    run_session(&hub, session_id, &session, None, false).await;
                })
            };
            let unneeded = async {
                match rules.on_demand {
                    Some(linger) => standby_unneeded(&hub, session_id, linger).await,
                    None => std::future::pending().await,
                }
            };
            let told = async {
                match session.goaway_received().await {
                    Ok(goaway) => goaway,
                    Err(_) => std::future::pending().await,
                }
            };
            let (idle, goaway) = tokio::select! {
                _ = &mut running => (false, None),
                _ = unneeded => (true, None),
                goaway = told => (false, Some(goaway)),
            };
            if let Some(goaway) = goaway {
                hub.link_told_away(session_id);
                let next = if goaway.uri.is_empty() && !hub.stopped() {
                    open_link(&hub, &link).await
                } else {
                    None
                };
                if let Some(next) = next {
                    let hub = hub.clone();
                    spawn_local(async move {
                        // A standby carries nothing. What the active link
                        // carries moves first, however long that takes the
                        // link it moves to.
                        tokio::select! {
                            _ = &mut running => {}
                            () = hub.link_unused(session_id) => {
                                session.close(session_error::NO_ERROR, "linked again");
                                let _ = running.await;
                            }
                        }
                        hub.with_link(id, |slot| {
                            if slot
                                .session
                                .as_ref()
                                .is_some_and(|(held, _)| *held == session_id)
                            {
                                slot.session = None;
                            }
                        });
                        hub.link_lost(session_id);
                    });
                    again = Some(next);
                    continue;
                }
                let _ = running.await;
            } else if idle {
                session.close(session_error::NO_ERROR, "standby not needed");
                let _ = running.await;
            }
            let retired = hub
                .with_link(id, |slot| {
                    slot.session = None;
                    slot.retired
                })
                .unwrap_or(true);
            hub.link_lost(session_id);
            if retired {
                hub.links.borrow_mut().retain(|slot| slot.id != id);
                return;
            }
            if idle {
                continue;
            }
        }
        tokio::time::sleep(moqt_location::jitter(window)).await;
        window = rules.retry_after(window);
    }
}

/// Follows a director's answer: races the relays it names that no link
/// holds yet, the first up carrying everything at once if no link does;
/// then holds one link to carry everything and one to stand by, by
/// [`links::choose`] over the links up and those raced; moves make before
/// break where the one to carry everything changed; lets the others go,
/// and the fallback links once a named one carries everything. A link
/// that is down is kept while the answer names it, as it may be back
/// soon. While a hop runs, nothing is changed.
pub(crate) async fn follow(
    hub: &Rc<Hub>,
    asking: &mut Asking,
    answer: &director::ask::Answered,
    rules: &HopRules,
) {
    let named: Vec<Named> = answer
        .relays()
        .iter()
        .map(|place| (place.name.clone(), place.core))
        .collect();
    let held: Vec<Named> = hub
        .links
        .borrow()
        .iter()
        .filter_map(|slot| slot.named.clone())
        .collect();
    let mut race = tokio::task::JoinSet::new();
    for place in answer.relays() {
        let key = (place.name.clone(), place.core);
        if held.contains(&key) {
            continue;
        }
        let Some((address, endpoint)) = asking.reach(place) else {
            continue;
        };
        let mut config = asking.directed.linking.clone();
        let mut quiet = asking.directed.linking_quiet.clone();
        if let Some(core) = place.core.and_then(|core| usize::try_from(core).ok()) {
            moqt_quic::shared_port::to_core(&mut config, core);
            if let Some(quiet) = &mut quiet {
                moqt_quic::shared_port::to_core(quiet, core);
            }
        }
        let link = Link {
            name: link_name(place),
            endpoint,
            config,
            quiet,
            address,
            server_name: place.name.clone(),
        };
        let hub = hub.clone();
        race.spawn_local(async move {
            let opened = open_link(&hub, &link).await;
            (link, key, opened)
        });
    }
    let mut raced: Vec<(Link, Named, (u64, Session))> = Vec::new();
    while let Some(done) = race.join_next().await {
        let Ok((link, key, Some(opened))) = done else {
            continue;
        };
        if hub.stopped() {
            opened.1.close(session_error::NO_ERROR, "stopped");
        } else if hub.upstream.borrow().is_none() && !hub.hopping.get() {
            // With no link at all, the first up carries everything now.
            hub.add_link(link, Some(key), Some(opened));
        } else {
            raced.push((link, key, opened));
        }
    }
    let active_silent = || {
        let active = hub.upstream.borrow().as_ref().map(|(id, _)| *id);
        let links = hub.links.borrow();
        let of_active = |slot: &&LinkSlot| slot.is_of(active);
        links
            .iter()
            .find(of_active)
            .is_some_and(|slot| slot.health.silent)
    };
    // A line that is back brings new links up before the ones held are
    // heard again: these are given the time, as nothing is to move for that.
    if !raced.is_empty() {
        let until = Instant::now() + rules.silence;
        while active_silent() && !hub.hopping.get() && Instant::now() < until {
            tokio::time::sleep(rules.sample).await;
        }
    }
    if hub.hopping.get() || hub.stopped() {
        for (_, _, (_, session)) in raced {
            session.close(session_error::NO_ERROR, "not needed");
        }
        return;
    }
    let active = hub.upstream.borrow().as_ref().map(|(id, _)| *id);
    let active_silent = active_silent();
    // The links held that a director named and are up, then those raced. One
    // that is silent has no round-trip time to go by, and one told GOAWAY
    // none that counts, nor has the standby of a silent link until it
    // outlives that one. One just left is not to carry again, unless the
    // active link is silent.
    let just_left = |name: &str| !active_silent && hub.just_left(name);
    let mut aboves = Vec::new();
    let mut ups: Vec<u64> = Vec::new();
    let mut down_unnamed: Vec<u64> = Vec::new();
    let links = hub.links.borrow();
    let is_active = |slot: &&LinkSlot| slot.is_of(active);
    let silent = links.iter().find(is_active).filter(|_| active_silent);
    let counts = |slot: &LinkSlot| match silent {
        Some(active) => slot.health.outlives(&active.health, rules),
        None => !slot.health.silent,
    };
    for slot in links.iter() {
        let Some(key) = &slot.named else { continue };
        if slot.retired {
            continue;
        }
        match &slot.session {
            Some((session_id, session)) => {
                let carries = Some(*session_id) == active;
                let rtt = match slot.health.just_back() {
                    true => slot.health.min_rtt,
                    false => session.connection().rtt(),
                };
                aboves.push(links::Above {
                    active: carries,
                    standby: !carries,
                    left: just_left(&slot.name),
                    rtt: (slot.open().is_some() && counts(slot)).then_some(rtt),
                });
                ups.push(slot.id);
            }
            None if !named.contains(key) => down_unnamed.push(slot.id),
            None => {}
        }
    }
    drop(links);
    for (link, _, (_, session)) in &raced {
        aboves.push(links::Above {
            active: false,
            standby: false,
            left: just_left(&link.name),
            rtt: Some(session.connection().rtt()),
        });
    }
    let chosen = links::choose(&aboves, asking.directed.better_by);
    // The raced ones chosen are held now; the others closed.
    let mut chosen_ids: Vec<Option<u64>> = vec![None, None];
    for (place, at) in [chosen.active, chosen.standby].into_iter().enumerate() {
        if let Some(at) = at.filter(|at| *at < ups.len()) {
            chosen_ids[place] = Some(ups[at]);
        }
    }
    for (at, (link, key, opened)) in raced.into_iter().enumerate() {
        let at = ups.len() + at;
        let place = [chosen.active, chosen.standby]
            .iter()
            .position(|chosen| *chosen == Some(at));
        match place {
            Some(place) => chosen_ids[place] = Some(hub.add_link(link, Some(key), Some(opened))),
            None => opened.1.close(session_error::NO_ERROR, "not needed"),
        }
    }
    // Moves make before break to the one chosen to carry everything.
    if let Some(to) = chosen_ids[0] {
        let session = hub
            .links
            .borrow()
            .iter()
            .find(|slot| slot.id == to)
            .and_then(|slot| slot.session.clone());
        let carrying = hub.upstream.borrow().as_ref().map(|(id, _)| *id);
        match (session, carrying) {
            (Some(session), None) => hub.activate(session.0, &session.1),
            (Some(session), Some(carrying)) if carrying != session.0 => {
                hub.hopping.set(true);
                spawn_local(hub.clone().hop(session, rules.settle));
            }
            _ => {}
        }
    }
    // The others let go: links up not chosen, links down no longer
    // named, and the fallback links once a named link carries everything.
    let mut going: Vec<u64> = ups
        .into_iter()
        .filter(|id| !chosen_ids.contains(&Some(*id)))
        .collect();
    going.extend(down_unnamed);
    if chosen_ids[0].is_some() {
        going.extend(
            hub.links
                .borrow()
                .iter()
                .filter(|slot| slot.named.is_none())
                .map(|slot| slot.id),
        );
    }
    for id in going {
        hub.retire_link(id);
    }
}

/// Resolves once a mobile relay needs another link: calls run over the
/// active one, it degrades, or there is none, or only one it was told to
/// leave and holds no more ([`Hub::next_link`]).
async fn standby_needed(hub: &Hub) {
    let mut wanted = hub.standby_wanted.0.subscribe();
    let mut changes = hub.upstream_changes.0.subscribe();
    loop {
        let active = hub.upstream.borrow().as_ref().map(|(id, _)| *id);
        let held = hub.links.borrow().iter().any(|slot| slot.is_of(active));
        if *wanted.borrow_and_update() || !held {
            return;
        }
        tokio::select! {
            _ = wanted.changed() => {}
            _ = changes.changed() => {}
        }
    }
}

/// Resolves once a mobile relay's standby link has been neither active nor
/// wanted for `linger`.
async fn standby_unneeded(hub: &Hub, session_id: u64, linger: Duration) {
    let mut wanted = hub.standby_wanted.0.subscribe();
    let mut changes = hub.upstream_changes.0.subscribe();
    let idle = |wanted: bool| {
        !wanted
            && hub
                .upstream
                .borrow()
                .as_ref()
                .is_some_and(|(id, _)| *id != session_id)
    };
    loop {
        let quiet = idle(*wanted.borrow_and_update());
        tokio::select! {
            _ = tokio::time::sleep(linger), if quiet => return,
            _ = wanted.changed() => {}
            _ = changes.changed() => {}
        }
    }
}

/// Connects one link and starts its session, giving our name, so the
/// relay above takes our location feed over it once it is active.
async fn open_link(hub: &Hub, link: &Link) -> Option<(u64, Session)> {
    // A mobile relay's link opened while no standby is wanted carries
    // alone, and keeps alive seldom.
    let config = match &link.quiet {
        Some(quiet) if !*hub.standby_wanted.0.borrow() => quiet.clone(),
        _ => link.config.clone(),
    };
    let linking = async {
        let connection = link
            .endpoint
            .connect_with(config, link.address, &link.server_name)
            .ok()?
            .await
            .ok()?;
        if hub.checking && !is_server(&connection, &link.server_name, ABOVE) {
            connection.close(0u32.into(), b"not the relay named");
            return None;
        }
        // We want to hear whether the relay above reaches the core.
        let mut options = vec![implementation_option(), KeyValue::Int(REACH_OPTION, 1)];
        if let Some(locations) = &hub.locations {
            let count = moqt_location::next_connect_count(0);
            options.extend(moqt_location::relay_options(
                locations.name.as_bytes(),
                count,
            ));
        }
        Session::start(connection, Role::Client, options).await.ok()
    };
    // A relay above that is down gives no refusal once its socket is gone,
    // only silence: a try is given up soon and made again, so one that is
    // back is reached within seconds, not at the idle timeout.
    let session = tokio::time::timeout(LINK_CONNECT_TIMEOUT, linking)
        .await
        .ok()??;
    session.connection().set_probe_every(Some(PROBE_EVERY));
    let session_id = hub.state.borrow_mut().next_id();
    Some((session_id, session))
}

/// Reads every link's QUIC figures each sample, and hops when the active
/// link has degraded for long enough and a standby looks promising.
/// No hop while the active link does the job.
pub(crate) async fn judge_links(hub: Rc<Hub>, rules: Rc<HopRules>) {
    let mut ticks = tokio::time::interval(rules.sample);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut worn = links::Worn::default();
    loop {
        ticks.tick().await;
        let active = hub.upstream.borrow().as_ref().map(|(id, _)| *id);
        let now = tokio::time::Instant::now();
        let mut links = hub.links.borrow_mut();
        let mut degraded = false;
        let mut degrading = false;
        for slot in links.iter_mut() {
            let Some((id, session)) = &slot.session else {
                continue;
            };
            let for_long = hub.judge(*id, session, &mut slot.health, &rules);
            if Some(*id) == active {
                degraded = for_long;
                degrading = slot.health.degrading;
            }
        }
        // Whether the path up reaches the core; a relay above that
        // says it is cut off makes us look for another route, and without
        // one we tell those below once the time allowed has passed.
        let above = |slot: &LinkSlot| {
            slot.session
                .as_ref()
                .and_then(|(_, session)| *session.reach().borrow())
        };
        let usable = |slot: &LinkSlot| {
            slot.open().is_some()
                && !slot.health.silent
                && above(slot).is_none_or(|reach| reach.core)
        };
        // With no link active, a link that is down is not it.
        let current = links.iter().position(|slot| slot.is_of(active));
        let broken_for = match current {
            None => Some(Duration::ZERO),
            Some(index) if links[index].health.silent => Some(links[index].health.unheard()),
            Some(index) => above(&links[index])
                .filter(|reach| !reach.core)
                .map(|reach| Duration::from_millis(reach.cut_off_ms)),
        };
        let route = links
            .iter()
            .enumerate()
            .filter(|(index, slot)| Some(*index) != current && usable(slot))
            .min_by_key(|(_, slot)| slot.health.rtt)
            .map(|(index, _)| index);
        let cut_above = current.is_some_and(|index| {
            !links[index].health.silent && above(&links[index]).is_some_and(|reach| !reach.core)
        });
        hub.route_lost
            .set(broken_for.is_some() && route.is_none() && !hub.hopping.get());
        hub.judge_reach(broken_for, route.is_some(), now, &rules);
        if cut_above && !hub.hopping.get() {
            if let Some(route) = route {
                let to = links[route].session.clone().expect("up");
                drop(links);
                hub.hopping.set(true);
                spawn_local(hub.clone().hop(to, rules.settle));
                continue;
            }
        }
        // A mobile relay opens its standby at the first sign of trouble,
        // or while calls run over its link.
        if rules.on_demand.is_some() {
            let wanted = degrading || active.is_some_and(|id| hub.calls_over(id));
            hub.standby_wanted.0.send_if_modified(|current| {
                let changed = *current != wanted;
                *current = wanted;
                changed
            });
        }
        if !degraded || hub.hopping.get() {
            continue;
        }
        let Some(current) = links.iter().position(|slot| slot.is_of(active)) else {
            continue;
        };
        let silent = links[current].health.silent;
        let best = links
            .iter()
            .enumerate()
            .filter(|(index, slot)| {
                *index != current
                    && (silent || !hub.just_left(&slot.name))
                    && slot.health.promising(&links[current].health, &rules)
                    && usable(slot)
            })
            .min_by_key(|(_, slot)| slot.health.rtt)
            .map(|(index, _)| index);
        let Some(best) = best else {
            continue;
        };
        if !silent && !worn.may_hop(now, &rules) {
            continue;
        }
        let to = links[best].session.clone().expect("up");
        drop(links);
        hub.hopping.set(true);
        spawn_local(hub.clone().hop(to, rules.settle));
    }
}

/// Resolves once the link `session_id` is the relay above.
pub(crate) async fn active_link(hub: Rc<Hub>, session_id: u64) {
    let mut changes = hub.upstream_changes.0.subscribe();
    loop {
        let active = hub.upstream.borrow().as_ref().map(|(id, _)| *id);
        if active == Some(session_id) {
            return;
        }
        if changes.changed().await.is_err() {
            return std::future::pending().await;
        }
    }
}
