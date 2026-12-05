//! A relay's side: the devices at it and below it, and its location-update
//! track.
//!
//! A relay's feed holds its own devices, and the lines its relays below
//! report: each relay asks the relay below it for its track over
//! the link the one below opened, and merges the lines, keeping the name
//! of the relay each device is at. Only a core relay pushes its feed to
//! the location servers; its track then carries its whole subtree,
//! so a location server that starts catches up from one snapshot.

use crate::NameMap;
use crate::{put_change, track_namespace_of, Change, Kind, MAX_PAYLOAD, TRACK_NAME};
use moqt::{Message, ObjectContent, Parameters, SubgroupHeader, SubgroupId, SubgroupObject};
use moqt_quic::{Error, Publication, Request, RequestEnd, Responder, Session, SubgroupWriter};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use tokio::sync::mpsc;

/// The Track Alias of the location-update track when pushed: the only
/// track on a relay's session to a location server.
const TRACK_ALIAS: u64 = 1;

/// Changes waiting for one subscriber. One that falls further behind loses
/// its group and starts again from a snapshot.
const BACKLOG: usize = 1 << 16;

struct Here {
    connect_count: u64,
    source: Source,
}

/// Where a line of the feed comes from.
enum Source {
    /// A device's session here: the relay's number for the session, so an
    /// old session of the same device ending later does not remove the
    /// new one.
    Own(u64),
    /// A relay below: its session here, the snapshot of it that last
    /// confirmed the line, and the relay the device is at.
    Below {
        child: u64,
        generation: u32,
        at: Rc<[u8]>,
    },
}

impl Here {
    fn at(&self) -> Option<&[u8]> {
        match &self.source {
            Source::Own(_) => None,
            Source::Below { at, .. } => Some(at),
        }
    }
}

/// One more link that reports a line: a relay below that links
/// again to this relay has two links for a moment, and both carry its
/// feed. The line stays until the last link that reported it lets go.
#[derive(Clone, Copy)]
struct Claim {
    child: u64,
    generation: u32,
}

/// The further claims on lines, by device. Rare, so kept aside.
type Others = HashMap<Box<[u8]>, Vec<Claim>>;

/// Takes another link's claim on a line, to own it from now on.
fn next_claim(others: &mut Others, device: &[u8]) -> Option<Claim> {
    let list = others.get_mut(device)?;
    let next = list.pop();
    if list.is_empty() {
        others.remove(device);
    }
    next
}

/// What is told of a device that left.
type Departure = Rc<dyn Fn(&[u8])>;

#[derive(Default)]
struct State {
    devices: NameMap<Box<[u8]>, Here>,
    listeners: Vec<mpsc::Sender<Change>>,
    /// Each relay below, by its session: the generation of its snapshots.
    children: HashMap<u64, u32>,
    /// Lines reported over more than one link of a relay below.
    others: Others,
    /// Told of each device that is no longer here or below, if set.
    on_departure: Option<Departure>,
    /// Departures not yet told.
    departed: Vec<Vec<u8>>,
}

impl State {
    fn send(&mut self, change: Change) {
        self.listeners
            .retain(|listener| listener.try_send(change.clone()).is_ok());
        if !change.here && self.on_departure.is_some() {
            self.departed.push(change.device);
        }
    }
}

/// The devices connected to one relay. Clones are handles to the same
/// feed. Single-threaded, like the relay core it belongs to.
#[derive(Clone, Default)]
pub struct Feed {
    state: Rc<RefCell<State>>,
}

impl Feed {
    pub fn new() -> Feed {
        Feed::default()
    }

    /// Devices connected now.
    pub fn devices(&self) -> usize {
        self.state.borrow().devices.len()
    }

    /// Location servers receiving the track now.
    pub fn subscribers(&self) -> usize {
        self.state.borrow().listeners.len()
    }

    /// Whether a device is here or below.
    pub fn holds(&self, device: &[u8]) -> bool {
        self.state.borrow().devices.contains_key(device)
    }

    /// The session a device here or below is reached through: its own
    /// session here, or the link of the relay below that reported it.
    pub fn reached_through(&self, device: &[u8]) -> Option<u64> {
        let state = self.state.borrow();
        Some(match &state.devices.get(device)?.source {
            Source::Own(session) => *session,
            Source::Below { child, .. } => *child,
        })
    }

    /// Calls `departure` with each device that leaves this relay and all
    /// below it: not for one that only moved from one relay below to
    /// another, nor for an older session of a device whose newer session
    /// is here. Called after the feed has changed, so it may read the
    /// feed but must not change it.
    pub fn on_departure(&self, departure: impl Fn(&[u8]) + 'static) {
        self.state.borrow_mut().on_departure = Some(Rc::new(departure));
    }

    fn tell_departures(&self) {
        let (hook, departed) = {
            let mut state = self.state.borrow_mut();
            if state.departed.is_empty() {
                return;
            }
            (
                state.on_departure.clone(),
                std::mem::take(&mut state.departed),
            )
        };
        if let Some(hook) = hook {
            for device in departed {
                hook(&device);
            }
        }
    }

    /// A device's session has started. A newer session of the same device
    /// takes the place of an older one still open.
    pub fn arrived(&self, device: &[u8], connect_count: u64, session: u64) {
        let mut state = self.state.borrow_mut();
        if !state.others.is_empty() {
            state.others.remove(device);
        }
        state.devices.insert(
            device.into(),
            Here {
                connect_count,
                source: Source::Own(session),
            },
        );
        state.send(Change {
            device: device.to_vec(),
            connect_count,
            here: true,
            at: None,
        });
    }

    /// A device's session has ended. Nothing changes if a newer session of
    /// the device has taken its place.
    pub fn departed(&self, device: &[u8], session: u64) {
        let mut state = self.state.borrow_mut();
        let ours = state
            .devices
            .get(device)
            .is_some_and(|here| matches!(here.source, Source::Own(own) if own == session));
        if !ours {
            return;
        }
        let here = state.devices.remove(device).expect("just found");
        state.send(Change {
            device: device.to_vec(),
            connect_count: here.connect_count,
            here: false,
            at: None,
        });
        drop(state);
        self.tell_departures();
    }

    /// A relay below starts a new snapshot: lines it confirms from now on
    /// belong to the new generation.
    pub fn below_started(&self, child: u64) {
        let mut state = self.state.borrow_mut();
        let generation = state.children.entry(child).or_default();
        *generation = generation.wrapping_add(1);
    }

    /// One line from a relay below, named `child_name`. A device without
    /// a relay of its own in the line is at that relay. The higher connect
    /// count wins, so a late line about an old connect changes
    /// nothing. The same line over another link of the relay below is one
    /// more claim on it: it stays until every link that reported
    /// it lets go, whichever report came last.
    pub fn below(&self, child: u64, child_name: &[u8], change: &Change) {
        let mut guard = self.state.borrow_mut();
        let state = &mut *guard;
        let generation = *state.children.entry(child).or_default();
        let at: &[u8] = change.at.as_deref().unwrap_or(child_name);
        let device = change.device.as_slice();
        if !change.here {
            let Some(here) = state.devices.get_mut(device) else {
                return;
            };
            if here.connect_count != change.connect_count {
                return;
            }
            let Source::Below {
                child: owner,
                generation: owned,
                ..
            } = &mut here.source
            else {
                return;
            };
            if *owner != child {
                // Only this link's claim goes.
                if let Some(list) = state.others.get_mut(device) {
                    list.retain(|claim| claim.child != child);
                    if list.is_empty() {
                        state.others.remove(device);
                    }
                }
                return;
            }
            // Another link still reports it: that one owns the line now.
            if let Some(next) = next_claim(&mut state.others, device) {
                *owner = next.child;
                *owned = next.generation;
                return;
            }
            state.devices.remove(device);
            state.send(Change {
                device: change.device.clone(),
                connect_count: change.connect_count,
                here: false,
                at: Some(at.to_vec()),
            });
            drop(guard);
            self.tell_departures();
            return;
        }
        if let Some(here) = state.devices.get_mut(device) {
            if here.connect_count > change.connect_count {
                return;
            }
            if here.connect_count == change.connect_count {
                if let Source::Below {
                    child: owner,
                    at: known,
                    ..
                } = &here.source
                {
                    if *owner != child && **known == *at {
                        let list = state.others.entry(device.into()).or_default();
                        match list.iter_mut().find(|claim| claim.child == child) {
                            Some(claim) => claim.generation = generation,
                            None => list.push(Claim { child, generation }),
                        }
                        return;
                    }
                }
            }
        }
        if !state.others.is_empty() {
            state.others.remove(device);
        }
        state.devices.insert(
            change.device.clone().into_boxed_slice(),
            Here {
                connect_count: change.connect_count,
                source: Source::Below {
                    child,
                    generation,
                    at: at.into(),
                },
            },
        );
        state.send(Change {
            device: change.device.clone(),
            connect_count: change.connect_count,
            here: true,
            at: Some(at.to_vec()),
        });
    }

    /// A relay below finished a snapshot: its lines that the snapshot did
    /// not confirm are gone.
    pub fn below_snapshot_ended(&self, child: u64) {
        let mut state = self.state.borrow_mut();
        let generation = state.children.get(&child).copied().unwrap_or_default();
        self.drop_below(&mut state, |from, line| from == child && line != generation);
        drop(state);
        self.tell_departures();
    }

    /// A relay below is gone: none of its devices can be reached through
    /// it.
    pub fn below_lost(&self, child: u64) {
        let mut state = self.state.borrow_mut();
        state.children.remove(&child);
        self.drop_below(&mut state, |from, _| from == child);
        drop(state);
        self.tell_departures();
    }

    fn drop_below(&self, state: &mut State, gone: impl Fn(u64, u32) -> bool) {
        let mut departures = Vec::new();
        let State {
            devices, others, ..
        } = state;
        devices.retain(|device, here| {
            let Source::Below {
                child,
                generation,
                at,
            } = &mut here.source
            else {
                return true;
            };
            // The other links' claims that go too.
            if !others.is_empty() {
                if let Some(list) = others.get_mut(device) {
                    list.retain(|claim| !gone(claim.child, claim.generation));
                    if list.is_empty() {
                        others.remove(device);
                    }
                }
            }
            if !gone(*child, *generation) {
                return true;
            }
            // Another link still reports it: that one owns the line now.
            if let Some(next) = next_claim(others, device) {
                *child = next.child;
                *generation = next.generation;
                return true;
            }
            departures.push(Change {
                device: device.to_vec(),
                connect_count: here.connect_count,
                here: false,
                at: Some(at.to_vec()),
            });
            false
        });
        for departure in departures {
            state.send(departure);
        }
    }

    /// Answers the SUBSCRIBE of the relay above for this relay's track,
    /// over the link this relay opened, for as long as it lasts.
    /// `track_alias` must be unique among the tracks sent on the session.
    /// The track starts once `ready` resolves: a standby link sends
    /// nothing until it is active.
    pub async fn serve(
        &self,
        request: Request,
        session: &Session,
        track_alias: u64,
        ready: impl std::future::Future<Output = ()>,
    ) {
        let accepted = Message::SubscribeOk {
            track_alias,
            parameters: Parameters::default(),
            properties: Vec::new(),
        };
        let Ok(mut responder) = request.accept(accepted).await else {
            return;
        };
        tokio::select! {
            _ = ready => {}
            _ = responder.ended() => return,
        }
        self.send(session, track_alias, Ending::Subscribe(&mut responder))
            .await;
    }

    /// Pushes the location-update track of the relay named `relay` to a
    /// location server on an established session, with PUBLISH, for as
    /// long as the location server takes it. Returns when it ends.
    pub async fn push(&self, session: &Session, relay: &str) -> Result<(), Error> {
        self.push_as(session, relay, None).await
    }

    /// [`Feed::push`] for core `core` of a relay server with a relay per
    /// core: the location server keeps each core's devices apart,
    /// and answers lookups with the core.
    pub async fn push_as(
        &self,
        session: &Session,
        relay: &str,
        core: Option<u8>,
    ) -> Result<(), Error> {
        let mut publication = session
            .publish(
                track_namespace_of(relay, core),
                TRACK_NAME.to_vec(),
                TRACK_ALIAS,
                Parameters::default(),
                Vec::new(),
            )
            .await?;
        self.send(session, TRACK_ALIAS, Ending::Publish(&mut publication))
            .await;
        Ok(())
    }

    /// Sends the track as groups, each a snapshot and then the changes,
    /// until the receiver ends it.
    async fn send(&self, session: &Session, track_alias: u64, mut responder: Ending<'_>) {
        let mut group = 0;
        loop {
            // The snapshot and the start of the changes are taken together,
            // so no change falls between them.
            let (snapshot, mut changes) = {
                let mut state = self.state.borrow_mut();
                let (sender, changes) = mpsc::channel(BACKLOG);
                state.listeners.push(sender);
                let snapshot: Vec<Line> = state
                    .devices
                    .iter()
                    .map(|(device, here)| {
                        (device.clone(), here.connect_count, here.at().map(Box::from))
                    })
                    .collect();
                (snapshot, changes)
            };
            let header = SubgroupHeader {
                track_alias,
                group,
                subgroup: SubgroupId::Zero,
                priority: None,
                has_properties: false,
                end_of_group: false,
                first_object: true,
            };
            let mut writer = tokio::select! {
                opened = session.open_subgroup(header) => match opened {
                    Ok(writer) => writer,
                    Err(_) => return,
                },
                _ = responder.ended() => return,
            };
            let mut out = Writer {
                writer: &mut writer,
                object: 0,
                payload: Vec::with_capacity(MAX_PAYLOAD + 256),
            };
            if out.snapshot(snapshot).await.is_err() {
                return;
            }
            loop {
                let first = tokio::select! {
                    change = changes.recv() => change,
                    _ = responder.ended() => return,
                };
                // Dropped for being too far behind: a new group follows.
                let Some(first) = first else { break };
                out.start(Kind::Changes);
                out.put(&first);
                while out.payload.len() < MAX_PAYLOAD {
                    match changes.try_recv() {
                        Ok(change) => out.put(&change),
                        Err(_) => break,
                    }
                }
                if out.flush().await.is_err() {
                    return;
                }
            }
            writer.finish();
            group += 1;
        }
    }
}

/// A line of a snapshot: device, connect count, the relay it is at.
type Line = (Box<[u8]>, u64, Option<Box<[u8]>>);

/// How the receiver of a track ends it.
enum Ending<'a> {
    Publish(&'a mut Publication),
    Subscribe(&'a mut Responder),
}

impl Ending<'_> {
    async fn ended(&mut self) -> RequestEnd {
        match self {
            Ending::Publish(publication) => publication.ended().await,
            Ending::Subscribe(responder) => responder.ended().await,
        }
    }
}

/// Writes one group's objects.
struct Writer<'a> {
    writer: &'a mut SubgroupWriter,
    object: u64,
    payload: Vec<u8>,
}

impl Writer<'_> {
    fn start(&mut self, kind: Kind) {
        self.payload.clear();
        self.payload.push(kind as u8);
    }

    fn put(&mut self, change: &Change) {
        put_change(
            &mut self.payload,
            &change.device,
            change.connect_count,
            change.here,
            change.at.as_deref(),
        );
    }

    async fn flush(&mut self) -> Result<(), Error> {
        let object = SubgroupObject {
            object: self.object,
            properties: None,
            content: ObjectContent::Payload(&self.payload),
        };
        self.writer.write(&object).await?;
        self.object += 1;
        Ok(())
    }

    async fn snapshot(&mut self, devices: Vec<Line>) -> Result<(), Error> {
        self.start(Kind::Snapshot);
        for (device, connect_count, at) in devices {
            put_change(
                &mut self.payload,
                &device,
                connect_count,
                true,
                at.as_deref(),
            );
            if self.payload.len() >= MAX_PAYLOAD {
                self.flush().await?;
                self.start(Kind::Snapshot);
            }
        }
        if self.payload.len() > 1 {
            self.flush().await?;
        }
        self.start(Kind::SnapshotEnd);
        self.flush().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn here(device: &[u8], connect_count: u64) -> Change {
        Change {
            device: device.to_vec(),
            connect_count,
            here: true,
            at: None,
        }
    }

    /// A relay below that links again to the same relay above, as
    /// after GOAWAY, has two links for a moment, and a device that arrives
    /// then is reported over both. The line must stay until both links
    /// let go of it, whichever link's report came last.
    #[test]
    fn a_line_two_links_of_one_relay_report_stays_until_both_let_go() {
        const DEVICE: &[u8] = b"xx/acme/site1/d7";
        let (old_link, new_link) = (1u64, 2u64);
        for (first, second) in [(old_link, new_link), (new_link, old_link)] {
            let feed = Feed::new();
            let departures = Rc::new(Cell::new(0u32));
            feed.on_departure({
                let departures = departures.clone();
                move |_| departures.set(departures.get() + 1)
            });
            feed.below_started(old_link);
            feed.below_started(new_link);
            feed.below(first, b"l3", &here(DEVICE, 7));
            feed.below(second, b"l3", &here(DEVICE, 7));
            // The old link is closed once the relay below has moved over.
            feed.below_lost(old_link);
            assert!(feed.holds(DEVICE), "reported {first} then {second}");
            assert_eq!(departures.get(), 0, "reported {first} then {second}");
            // A snapshot over the new link that confirms the line keeps it.
            feed.below_started(new_link);
            feed.below(new_link, b"l3", &here(DEVICE, 7));
            feed.below_snapshot_ended(new_link);
            assert!(feed.holds(DEVICE));
            feed.below_lost(new_link);
            assert!(!feed.holds(DEVICE));
            assert_eq!(departures.get(), 1);
        }
    }

    /// One link saying the device left takes only that link's report away.
    #[test]
    fn a_departure_over_one_link_leaves_the_other_links_report() {
        const DEVICE: &[u8] = b"xx/acme/site1/d7";
        let feed = Feed::new();
        feed.below(1, b"l3", &here(DEVICE, 7));
        feed.below(2, b"l3", &here(DEVICE, 7));
        let gone = Change {
            here: false,
            ..here(DEVICE, 7)
        };
        feed.below(2, b"l3", &gone);
        assert!(feed.holds(DEVICE));
        feed.below(1, b"l3", &gone);
        assert!(!feed.holds(DEVICE));
    }
}
