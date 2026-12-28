//! Sending sessions elsewhere: draining a relay before maintenance, idle
//! devices first and calls once they are over.

use crate::uplinks::millis;
use crate::{add, cores, Hub, Relay};
use moqt::session_error;
use moqt_quic::Session;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::time::Duration;
use tokio::task::spawn_local;
use tokio::time::Instant;

/// How to drain a relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drain {
    /// The session URI devices are sent to, as GOAWAY carries it, where no
    /// director names relays ([`Relay::ask_directors_when_draining`]); none
    /// when empty.
    pub elsewhere: Vec<u8>,
    /// The most idle devices sent away in a second, by this relay (one
    /// core): below what the relays they go to can take, as each arrives
    /// with a handshake. Devices in calls go at half of it.
    pub per_second: u32,
    /// How long devices in calls are left at least to end their calls.
    /// Those still in calls once it is up and every idle device has been
    /// told are sent away too, to move their calls make before break, and
    /// the drain ends once they have gone, at most the GOAWAY timeout
    /// ([`Limits::goaway_timeout`](crate::Limits::goaway_timeout)) after the last was told. A drain takes
    /// the longer of `within` and the idle devices over `per_second`, so
    /// a pod's grace period, after which it is killed anyway, must cover
    /// that and the GOAWAY timeout.
    pub within: Duration,
}

/// The recommended pace for draining, on each core: the relay the
/// devices go to takes them beside the calls it carries, and a drain needs
/// no speed.
pub const DRAIN_PER_SECOND: u32 = 300;

/// The longest session URI a GOAWAY carries, as devices read it.
pub const SESSION_URI_MAX: usize = 255;

/// Where a draining relay sends sessions, each list in turn: IPv6 first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DrainTo {
    /// For a session from a global IPv6 address.
    v6: Vec<Vec<u8>>,
    /// For any other.
    v4: Vec<Vec<u8>>,
}

impl DrainTo {
    /// From the relays a director named: each relay's IPv6 address for
    /// sessions with IPv6, its IPv4 address for the others; a family no
    /// relay has gives the other's list.
    pub(crate) fn from_places(places: &[&director::Place]) -> DrainTo {
        let uris = |pick: fn(&director::Place) -> Option<SocketAddr>| -> Vec<Vec<u8>> {
            places
                .iter()
                .filter_map(|place| session_uri(place, pick(place)?))
                .collect()
        };
        let (mut v6, mut v4) = (uris(|place| place.address6), uris(|place| place.address));
        if v6.is_empty() {
            v6.clone_from(&v4);
        }
        if v4.is_empty() {
            v4.clone_from(&v6);
        }
        DrainTo { v6, v4 }
    }

    /// One URI for every session: `--drain-to`'s.
    pub(crate) fn given(uri: Vec<u8>) -> DrainTo {
        DrainTo {
            v6: vec![uri.clone()],
            v4: vec![uri],
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.v6.is_empty() && self.v4.is_empty()
    }

    /// The list for a session from `from`.
    pub(crate) fn for_peer(&self, from: IpAddr) -> &[Vec<u8>] {
        if global_ipv6(from) {
            &self.v6
        } else {
            &self.v4
        }
    }

    /// Every URI, each once: the IPv6 ones first.
    fn all(&self) -> Vec<Vec<u8>> {
        let mut all = self.v6.clone();
        for uri in &self.v4 {
            if !all.contains(uri) {
                all.push(uri.clone());
            }
        }
        all
    }
}

/// How long a draining core waits for each director it asks.
const DRAIN_ASK_WAIT: Duration = Duration::from_secs(2);

/// What draining did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drained {
    /// Devices sent away that were connected when it started or came
    /// back while it ran.
    pub devices: u64,
    /// Of those, the devices sent away in calls once `within` was up.
    pub in_calls: u64,
    /// Relays below still carrying tracks through the relay: they had no
    /// other link to go to. A standby link of a relay below carries none.
    pub relays_below: usize,
    /// Devices still here when it ended: told to go and not gone yet, or
    /// idle ones not yet told when `within` was up.
    pub left: u64,
    /// The session URIs devices were sent to, in turn; none when there was
    /// nowhere to send them, and none were sent.
    pub to: Vec<Vec<u8>>,
    /// Whether a director named them; else they are the plan's.
    pub named: bool,
}

/// How often a session waiting for its call to end, to be asked to
/// reconnect, looks again; its call is over once it has carried no call
/// (no voice for `VOICE_QUIET`) for `CALL_QUIET` checks in a row (a
/// second), not in a moment while the call's track is moved, as after a
/// fault upstream.
const CALL_CHECK: Duration = Duration::from_millis(200);

const CALL_QUIET: u32 = 5;

impl Relay {
    /// Lets this core ask the directors it reports to
    /// ([`Relay::push_state`]) where to send its devices when it drains,
    /// with `config` (`director::ask::client_config`, the directors'
    /// names checked).
    pub fn ask_directors_when_draining(&self, config: quinn::ClientConfig) {
        *self.hub.drain_asking.borrow_mut() = Some(config);
    }

    /// Drains the relay, as before maintenance or after a core's fault.
    /// First it asks a director where to send its devices, if it may
    /// ([`Relay::ask_directors_when_draining`]): the relays the answer
    /// names, as a relay lives long and what it was given at its start may
    /// no longer be there; with no answer, `plan.elsewhere`; with neither,
    /// it sends no one and returns at once. Then new devices are sent
    /// there by GOAWAY, to each relay in turn; relays below are
    /// told GOAWAY too, and one with another link hops there, make before
    /// break; idle devices are sent away, at most `plan.per_second` a
    /// second, so they do not arrive elsewhere as a storm, every one of
    /// them however long it takes; a device in a call is left alone until
    /// the call is over, then sent away. Once every idle device has been
    /// told and `plan.within` is up, the asking included, the devices
    /// still in calls are sent away too, at half the pace: they move their
    /// calls make before break. A device still here past the GOAWAY
    /// timeout is closed. Returns once no device is left, and relays below
    /// that hop have had the time to; or once every idle device has been
    /// told and `plan.within` is up with no device in a call; or, with
    /// some, once they have gone or the GOAWAY timeout has passed since
    /// the last was told. The relay can then be shut down. Relays below
    /// that had no other link to go to still route through it, and
    /// devices still here, are counted.
    pub async fn drain(&self, plan: Drain) -> Drained {
        let hub = &self.hub;
        let deadline = tokio::time::Instant::now() + plan.within;
        // Said draining at once, so no director sends devices here
        // meanwhile; devices that come while it asks are taken.
        *hub.draining.borrow_mut() = Some(Rc::default());
        let mut to = tokio::time::timeout_at(deadline, ask_where_to_drain(hub))
            .await
            .unwrap_or_default();
        let named = !to.is_empty();
        if to.is_empty() && !plan.elsewhere.is_empty() {
            to = DrainTo::given(plan.elsewhere.clone());
        }
        let routing = || {
            let below: Vec<u64> = hub.relays_below.borrow().keys().copied().collect();
            below.into_iter().filter(|id| hub.carries(*id)).count()
        };
        if to.is_empty() {
            return Drained {
                devices: 0,
                in_calls: 0,
                relays_below: routing(),
                left: hub.devices.borrow().len() as u64,
                to: Vec::new(),
                named,
            };
        }
        *hub.draining.borrow_mut() = Some(Rc::new(to.clone()));
        let timeout = hub.limits.goaway_timeout;
        let timeout_ms = millis(timeout);
        let below: Vec<Session> = hub.relays_below.borrow().values().cloned().collect();
        for session in below {
            let elsewhere = hub.next_elsewhere(&session).unwrap_or_default();
            hub.send_away(session, elsewhere);
        }
        const TICK: Duration = Duration::from_millis(50);
        let per_tick = f64::from(plan.per_second.max(1)) * TICK.as_secs_f64();
        let mut credit = 0.0;
        let mut sent = 0;
        let mut in_calls_sent = 0;
        // Devices in the order they are sent away, each taken once; one in
        // a call, voice passing, waits aside until its call is over. A
        // tick costs what it sends and the calls, not every device.
        let mut queue: std::collections::VecDeque<u64> =
            hub.devices.borrow().keys().copied().collect();
        let mut aside: Vec<u64> = Vec::new();
        // Once `plan.within` is up: the devices sent away in calls, and
        // when the last was told.
        let mut evacuated: Option<Vec<u64>> = None;
        let mut last_told = None;
        loop {
            if hub.devices.borrow().is_empty() {
                break;
            }
            let now = tokio::time::Instant::now();
            let in_calls = hub.sessions_in_calls();
            if now >= deadline && evacuated.is_none() && queue.is_empty() {
                // Every idle device told and the time up: the calls go now.
                let devices = hub.devices.borrow();
                queue = aside
                    .drain(..)
                    .filter(|id| devices.contains_key(id))
                    .collect();
                evacuated = Some(queue.iter().copied().collect());
                // At the pace from their first tick: the credit saved up
                // while the calls ran would send twice as many at once.
                credit = 0.0;
            }
            if let Some(evacuated) = &evacuated {
                if queue.is_empty() {
                    let devices = hub.devices.borrow();
                    let gone = evacuated.iter().all(|id| !devices.contains_key(id));
                    if gone || last_told.is_none_or(|told| now >= told + timeout) {
                        break;
                    }
                }
            }
            // Devices in calls at half the pace: each moves its call, more
            // work where it goes than an idle device's arrival.
            let pace = if evacuated.is_some() {
                per_tick / 2.0
            } else {
                per_tick
            };
            credit = (credit + pace).min(pace.max(1.0) * 2.0);
            aside.retain(|id| {
                let calling = in_calls.contains(id);
                if !calling {
                    queue.push_front(*id);
                }
                calling
            });
            let mut picked: Vec<(u64, Session)> = Vec::new();
            while credit - picked.len() as f64 >= 1.0 {
                let Some(id) = queue.pop_front() else {
                    break;
                };
                let Some(session) = hub.devices.borrow().get(&id).cloned() else {
                    continue;
                };
                if evacuated.is_none() && in_calls.contains(&id) {
                    aside.push(id);
                    continue;
                }
                picked.push((id, session));
            }
            if evacuated.is_some() && !picked.is_empty() {
                last_told = Some(now + TICK);
                in_calls_sent += picked.len() as u64;
            }
            // Told one after another over the tick, so the relays named
            // take their handshakes as a stream: a tick's devices told at
            // once came as a burst, which cost calls voice in the tests.
            let count = picked.len() as u32;
            for (at, (_, session)) in picked.into_iter().enumerate() {
                credit -= 1.0;
                sent += 1;
                add(&hub.drained, 1);
                let elsewhere = hub.next_elsewhere(&session).unwrap_or_default();
                let after = TICK * at as u32 / count;
                hub.keep(spawn_local(async move {
                    tokio::time::sleep(after).await;
                    if session.send_goaway(&elsewhere, timeout_ms).await.is_err() {
                        return;
                    }
                    let stayed = tokio::time::timeout(timeout, session.closed()).await;
                    if stayed.is_err() {
                        session.close(session_error::GOAWAY_TIMEOUT, "stayed after GOAWAY");
                    }
                }));
            }
            tokio::time::sleep(TICK).await;
        }
        // Relays below that hop away take a settle time and a drain; those
        // still carrying tracks through here after it had nowhere to go.
        let rules = hub.hop_rules.borrow().clone();
        let deadline = deadline.min(tokio::time::Instant::now() + rules.settle + rules.drain * 2);
        while routing() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(TICK).await;
        }
        Drained {
            devices: sent,
            in_calls: in_calls_sent,
            relays_below: routing(),
            left: hub.devices.borrow().len() as u64,
            to: to.all(),
            named,
        }
    }
}

impl Hub {
    pub(crate) fn drain(&self) -> Duration {
        self.hop_rules.borrow().drain
    }

    /// Resolves once a session has carried no call for a second
    /// (`CALL_QUIET` checks), no voice for `VOICE_QUIET` before that, or
    /// at `until`.
    async fn call_ended(&self, session_id: u64, until: Instant) {
        let mut quiet = 0;
        while quiet < CALL_QUIET && Instant::now() < until {
            quiet = if self.calls_over(session_id) {
                0
            } else {
                quiet + 1
            };
            tokio::time::sleep(CALL_CHECK).await;
        }
    }

    /// The next number of the relay's own random sequence.
    fn next_random(&self) -> u64 {
        let mut x = self.random.get();
        if x == 0 {
            x = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(1, |time| time.as_nanos() as u64)
                | 1;
        }
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.random.set(x);
        x
    }

    /// While the relay drains, where to send `session`: the next place in
    /// turn of the list for its address ([`DrainTo::for_peer`]). `None`
    /// while it asks where.
    pub(crate) fn next_elsewhere(&self, session: &Session) -> Option<Vec<u8>> {
        let draining = self.draining.borrow();
        let list = draining
            .as_ref()?
            .for_peer(session.connection().remote_address().ip());
        if list.is_empty() {
            return None;
        }
        let v6 = global_ipv6(session.connection().remote_address().ip());
        let mut turns = self.drain_turns.get();
        let turn = &mut turns[usize::from(v6)];
        let uri = list[*turn % list.len()].clone();
        *turn = turn.wrapping_add(1);
        self.drain_turns.set(turns);
        Some(uri)
    }

    /// Tells a relay below, while this one drains, to move `elsewhere`.
    pub(crate) fn send_away(&self, session: Session, elsewhere: Vec<u8>) {
        let timeout = millis(self.limits.goaway_timeout);
        self.keep(spawn_local(async move {
            let _ = session.send_goaway(&elsewhere, timeout).await;
        }));
    }

    /// A number below `count`, picked at random; 0 for none.
    pub(crate) fn random_below(&self, count: usize) -> usize {
        match u64::try_from(count) {
            Ok(count) if count > 0 => (self.next_random() % count) as usize,
            _ => 0,
        }
    }

    /// A moment picked at random between `first` and `last`, evenly; now
    /// if both are past.
    fn between(&self, first: Instant, last: Instant) -> Instant {
        let x = self.next_random();
        let first = first.max(Instant::now());
        let span = last.saturating_duration_since(first);
        first + span.mul_f64((x % 1_000_000) as f64 / 1_000_000.0)
    }

    /// Whether voice passes over a session, either way: calls, as
    /// opposed to tracks that only wait or carry signals.
    pub(crate) fn calls_over(&self, session_id: u64) -> bool {
        let mut state = self.state.borrow_mut();
        state.tracks.voice_stopped(Instant::now());
        state.tracks.ledger.in_call(session_id)
    }

    /// The sessions voice passes over now, either way: calls, as
    /// opposed to tracks that only wait or carry signals: from the ledger,
    /// as many as the calls, whatever the number of tracks.
    pub(crate) fn sessions_in_calls(&self) -> HashSet<u64> {
        let mut state = self.state.borrow_mut();
        state.tracks.voice_stopped(Instant::now());
        state.tracks.ledger.in_calls.clone()
    }
}

/// Reports to every address `lookup.name` has, looking it up again every
/// `lookup.every`: a new address gets its own report, one gone stops. A
/// lookup that fails keeps the directors found before.
/// Where a draining core is to send its devices: the relays a director
/// names, `first` to `third`, as GOAWAYs' session URIs. It asks the
/// directors it holds a session with, from one at random, each at its
/// IPv6 address first, until one answers. Empty when it may not ask
/// ([`Relay::ask_directors_when_draining`]), or none answers or names one.
async fn ask_where_to_drain(hub: &Hub) -> DrainTo {
    let Some(config) = hub.drain_asking.borrow().clone() else {
        return DrainTo::default();
    };
    let held: Vec<director::state::DirectorPlace> = match hub.directors.borrow().as_ref() {
        Some(held) => held.borrow().as_ref().clone(),
        None => return DrainTo::default(),
    };
    let start = hub.random_below(held.len());
    for director in held.iter().cycle().skip(start).take(held.len()) {
        let mut addresses = director.addresses.clone();
        addresses.sort_by_key(SocketAddr::is_ipv4);
        for address in addresses {
            let any: SocketAddr = match address {
                SocketAddr::V4(_) => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
                SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
            };
            let Ok(endpoint) = quinn::Endpoint::client(any) else {
                continue;
            };
            let Ok(answer) = director::ask::ask(
                &endpoint,
                config.clone(),
                address,
                &director.name,
                director::DRAIN_REQUEST,
                DRAIN_ASK_WAIT,
            )
            .await
            else {
                continue;
            };
            let named: Vec<&director::Place> = [&answer.first, &answer.second, &answer.third]
                .into_iter()
                .flatten()
                .collect();
            let to = DrainTo::from_places(&named);
            if !to.is_empty() {
                return to;
            }
            // This director has nowhere to send them: another may.
            break;
        }
    }
    DrainTo::default()
}

/// The session URI a GOAWAY gives to send a session to `place` at
/// `address`, one of its addresses, as MoQT's URIs are (draft 23, 6.1
/// and 6.1.2: the client connects to the authority's host and port):
/// `moqt://<address:port>?n=<name>[&c=<core>]`, an IPv6 address in
/// brackets, `n` the name its certificate must give, `c` the core to name.
/// `None` when it would be longer than [`SESSION_URI_MAX`].
pub fn session_uri(place: &director::Place, address: SocketAddr) -> Option<Vec<u8>> {
    let mut uri = format!("moqt://{address}?n={}", place.name);
    if let Some(core) = place.core {
        uri.push_str("&c=");
        uri.push_str(&core.to_string());
    }
    (uri.len() <= SESSION_URI_MAX).then(|| uri.into_bytes())
}

/// Whether a session from `address` has IPv6 to go by: a global unicast
/// IPv6 address (2000::/3); not IPv4, nor IPv4 through a dual-stack
/// socket, link-local or unique local.
fn global_ipv6(address: IpAddr) -> bool {
    matches!(address, IpAddr::V6(v6) if v6.segments()[0] & 0xe000 == 0x2000)
}

/// Keeps a session within the certificates it was opened with, as TLS checks them only at the handshake. A session whose
/// peer's certificate is about to end is asked to reconnect (GOAWAY to the
/// same relay) at random within `wind_down` before it ends; once this
/// relay has a newer certificate, a session opened with the old one is
/// asked at random over the time the old one has left, so the sessions of
/// a relay do not all come back at once. Each is asked no later than
/// `expiry_margin` before the end. A device or server in a call is asked
/// once the call is over, a second after its voice stopped for
/// `VOICE_QUIET`; a relay below at its time, as it moves its
/// tracks make before break. One that stays is closed: a device or server
/// after the GOAWAY timeout, any session when the certificate ends.
pub(crate) async fn wind_down(hub: Rc<Hub>, session_id: u64, session: Session, relay_below: bool) {
    let own = hub.credentials.borrow().clone();
    let peer_ends = device_auth::peer_not_after(session.connection());
    // A device or server is asked only after its quiet second, which
    // must fit before the margin too.
    let margin = if relay_below {
        hub.limits.expiry_margin
    } else {
        hub.limits.expiry_margin + CALL_CHECK * CALL_QUIET
    };
    let Some(going) = moqt_quic::time_to_go(
        own.as_ref(),
        peer_ends,
        margin,
        hub.limits.wind_down,
        |first, last| hub.between(first, last),
    )
    .await
    else {
        return;
    };
    let ends_at = going.ends;
    if !relay_below {
        hub.call_ended(session_id, ends_at).await;
    }
    let left = ends_at.saturating_duration_since(Instant::now());
    if !left.is_zero() && going.asked {
        add(&hub.sent_to_reconnect, 1);
        let stay = if relay_below {
            left
        } else {
            hub.limits.goaway_timeout.min(left)
        };
        if session.send_goaway(b"", millis(stay)).await.is_ok()
            && tokio::time::timeout(stay, session.closed()).await.is_ok()
        {
            return;
        }
        if stay < left {
            // Not while a call runs on it, as one may have come since.
            if !relay_below {
                hub.call_ended(session_id, ends_at).await;
            }
            if Instant::now() < ends_at {
                session.close(session_error::GOAWAY_TIMEOUT, "stayed after GOAWAY");
                return;
            }
        }
    }
    tokio::time::sleep_until(ends_at).await;
    // A call is never cut by a certificate's end: it ends
    // first, within the longest call.
    if !relay_below {
        hub.call_ended(session_id, ends_at + hub.limits.longest_call)
            .await;
    }
    if session.connection().close_reason().is_none() {
        add(&hub.closed_at_expiry, 1);
        session.close(session_error::UNAUTHORIZED, "certificate expired");
    }
}

/// Ends this core's sessions of devices that connected again on another
/// core of the server: at once after a crash, once the
/// call is over for a device that moves.
pub(crate) async fn end_for_other_cores(
    hub: Rc<Hub>,
    mut endings: tokio::sync::mpsc::UnboundedReceiver<cores::Ending>,
) {
    while let Some(ending) = endings.recv().await {
        let older = hub
            .ruled
            .borrow()
            .get(&ending.name)
            .filter(|ours| ours.connect_count <= ending.connect_count)
            .map(|ours| (ours.session_id, ours.session.clone()));
        let Some((older_id, older)) = older else {
            continue;
        };
        if ending.moves {
            add(&hub.devices_moved, 1);
            spawn_local(leave_when_idle(hub.clone(), older_id, older));
        } else {
            add(&hub.devices_replaced, 1);
            older.close(session_error::NO_ERROR, "the device connected again");
        }
    }
}

/// An older session of a device that moved make before break:
/// the device closes it once its new session has taken over; if it
/// does not, it is ended once it carries no call, within the longest call.
pub(crate) async fn leave_when_idle(hub: Rc<Hub>, session_id: u64, session: Session) {
    let until = Instant::now() + hub.limits.longest_call;
    tokio::select! {
        _ = session.closed() => {}
        _ = hub.call_ended(session_id, until) => {
            session.close(session_error::NO_ERROR, "a newer session of the device took over");
        }
    }
}

/// The soft limit: tells a new session where to go instead, refuses
/// whatever it asks meanwhile (with GOING_AWAY, 9.2), and closes it if it
/// stays past the timeout.
pub(crate) async fn send_elsewhere(hub: &Hub, session: &Session, elsewhere: &[u8]) {
    let timeout = hub.limits.goaway_timeout;
    let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
    if session.send_goaway(elsewhere, timeout_ms).await.is_err() {
        return;
    }
    let refusing = async {
        while let Ok(incoming) = session.accept_request().await {
            // Refused by the session, as a GOAWAY has been sent.
            let _ = incoming.request().await;
        }
    };
    if tokio::time::timeout(timeout, refusing).await.is_err() {
        session.close(session_error::GOAWAY_TIMEOUT, "stayed after GOAWAY");
    }
}
