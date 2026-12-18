//! A relay's side: the devices at it and below it, and its location-update
//! track.
//!
//! A relay's feed holds its own devices, and the lines its relays below
//! report: each relay asks the relay below it for its track over
//! the link the one below opened, and merges the lines, keeping the name
//! of the relay each device is at. Only a core relay pushes its feed to
//! the location servers; its track then carries its whole subtree,
//! so a location server that starts catches up from one snapshot.

use crate::{put_change, track_namespace_of, Change, Kind, MAX_PAYLOAD, TRACK_NAME};
use crate::{NameHasher, NameMap};
use moqt::{Message, ObjectContent, Parameters, SubgroupHeader, SubgroupId, SubgroupObject};
use moqt_quic::{Error, Publication, Request, RequestEnd, Responder, Session, SubgroupWriter};
use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::{BuildHasher, BuildHasherDefault};
use std::ops::Range;
use std::rc::Rc;
use tokio::sync::mpsc;

/// The Track Alias of the location-update track when pushed: the only
/// track on a relay's session to a location server.
const TRACK_ALIAS: u64 = 1;

/// Changes waiting for one subscriber. One that falls further behind loses
/// its group and starts again from a snapshot.
const BACKLOG: usize = 1 << 16;

/// The table is kept in this many parts, a power of two, and a device is
/// always in the part its name's hash says. A table that changes cannot be
/// read on from where a reader stopped, but one part after another can: a
/// part is read in one go, and a device never moves to one already read.
/// At 250,000 devices a part holds about 250.
const PARTS: usize = 1024;

/// Work over many devices is done in portions: a snapshot is written, and
/// the lines of a link that closed are looked for, in whole parts until they
/// hold at least this many devices; a relay below's lines are taken this
/// many at a time. The relay's thread also carries voice, which waits for
/// one portion at most.
pub const PORTION: usize = 250;

/// The part of the table a device is in, by bits 12 to 21 of its name's
/// hash. A table picks buckets by the low bits: here a part has bits of its
/// own for that up to 4,096 buckets (3.6 million devices in all), and at the
/// receiver, whose one table has the same hash, a part's devices lie close
/// together: with a million devices that saves it a third of the CPU of
/// taking the snapshot, measured against bits 40 to 49.
fn part_of(device: &[u8]) -> usize {
    let hash = BuildHasherDefault::<NameHasher>::default().hash_one(device);
    (hash >> 12) as usize % PARTS
}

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

/// The further claims on lines, by device.
type Others = NameMap<Box<[u8]>, Vec<Claim>>;

/// One part of the table. Each grows on its own, so no line that comes
/// waits for more than a part's growing.
#[derive(Default)]
struct Part {
    /// The devices here and below.
    devices: NameMap<Box<[u8]>, Here>,
    /// Those reported over more than one link of a relay below. Rare, so
    /// kept aside.
    others: Others,
}

const _: () = assert!(size_of::<Part>() == 64);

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

struct State {
    /// The table, in `PARTS` parts.
    parts: Box<[Part]>,
    listeners: Vec<mpsc::Sender<Change>>,
    /// Each relay below, by its session: the generation of its snapshots.
    children: HashMap<u64, u32>,
    /// Told of each device that is no longer here or below, if set.
    on_departure: Option<Departure>,
    /// Departures not yet told.
    departed: Vec<Vec<u8>>,
}

impl Default for State {
    fn default() -> State {
        State {
            parts: (0..PARTS).map(|_| Part::default()).collect(),
            listeners: Vec::new(),
            children: HashMap::new(),
            on_departure: None,
            departed: Vec::new(),
        }
    }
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
        let state = self.state.borrow();
        state.parts.iter().map(|part| part.devices.len()).sum()
    }

    /// Location servers receiving the track now.
    pub fn subscribers(&self) -> usize {
        self.state.borrow().listeners.len()
    }

    /// Whether a device is here or below.
    pub fn holds(&self, device: &[u8]) -> bool {
        let state = self.state.borrow();
        state.parts[part_of(device)].devices.contains_key(device)
    }

    /// The session a device here or below is reached through: its own
    /// session here, or the link of the relay below that reported it.
    pub fn reached_through(&self, device: &[u8]) -> Option<u64> {
        let state = self.state.borrow();
        Some(
            match &state.parts[part_of(device)].devices.get(device)?.source {
                Source::Own(session) => *session,
                Source::Below { child, .. } => *child,
            },
        )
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
        let part = &mut state.parts[part_of(device)];
        if !part.others.is_empty() {
            part.others.remove(device);
        }
        part.devices.insert(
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
        let devices = &mut state.parts[part_of(device)].devices;
        let ours = devices
            .get(device)
            .is_some_and(|here| matches!(here.source, Source::Own(own) if own == session));
        if !ours {
            return;
        }
        let here = devices.remove(device).expect("just found");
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
        let Part { devices, others } = &mut state.parts[part_of(device)];
        if !change.here {
            let Some(here) = devices.get_mut(device) else {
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
                if let Some(list) = others.get_mut(device) {
                    list.retain(|claim| claim.child != child);
                    if list.is_empty() {
                        others.remove(device);
                    }
                }
                return;
            }
            // Another link still reports it: that one owns the line now.
            if let Some(next) = next_claim(others, device) {
                *owner = next.child;
                *owned = next.generation;
                return;
            }
            devices.remove(device);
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
        if let Some(here) = devices.get_mut(device) {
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
                        let list = others.entry(device.into()).or_default();
                        match list.iter_mut().find(|claim| claim.child == child) {
                            Some(claim) => claim.generation = generation,
                            None => list.push(Claim { child, generation }),
                        }
                        return;
                    }
                }
            }
        }
        if !others.is_empty() {
            others.remove(device);
        }
        devices.insert(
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
    /// not confirm are gone. Until this returns, the caller gives nothing
    /// more from `child`.
    pub async fn below_snapshot_ended(&self, child: u64) {
        let generation = self.state.borrow().children.get(&child).copied();
        let generation = generation.unwrap_or_default();
        self.drop_below(|from, line| from == child && line != generation)
            .await;
    }

    /// A relay below is gone: none of its devices can be reached through
    /// it.
    pub async fn below_lost(&self, child: u64) {
        self.state.borrow_mut().children.remove(&child);
        self.drop_below(|from, _| from == child).await;
    }

    /// Takes away what relays below reported and `gone` picks, by link and
    /// generation, one portion of the table after another, with everything
    /// else on the thread between. What others change meanwhile is
    /// not for `gone` to pick, in a part already seen or not. Must run to
    /// its end: cut short, it leaves the rest of those lines for good.
    async fn drop_below(&self, gone: impl Fn(u64, u32) -> bool) {
        let mut part = 0;
        while part < PARTS {
            part = drop_portion(&mut self.state.borrow_mut(), part, &gone);
            self.tell_departures();
            tokio::task::yield_now().await;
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
            // The changes are kept from before the snapshot is read and go
            // out after it, in order. So whatever the table did meanwhile,
            // in a part already read or not, the receiver ends where the
            // table is.
            let (sender, mut changes) = mpsc::channel(BACKLOG);
            self.state.borrow_mut().listeners.push(sender);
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
                ends: Vec::new(),
            };
            if out.snapshot(&self.state).await.is_err() {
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
                if out.write(0..out.payload.len()).await.is_err() {
                    return;
                }
            }
            writer.finish();
            group += 1;
        }
    }
}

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
    /// Where each object in `payload` ends, while a snapshot is written.
    ends: Vec<usize>,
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

    /// Sends these bytes of `payload` as the next object.
    async fn write(&mut self, bytes: Range<usize>) -> Result<(), Error> {
        let object = SubgroupObject {
            object: self.object,
            properties: None,
            content: ObjectContent::Payload(&self.payload[bytes]),
        };
        self.writer.write(&object).await?;
        self.object += 1;
        Ok(())
    }

    /// Writes every device of the table, portion by portion. Everything
    /// else on the thread has its turn after each; with nothing else to do
    /// the next follows at once.
    async fn snapshot(&mut self, state: &RefCell<State>) -> Result<(), Error> {
        let mut part = 0;
        while part < PARTS {
            part = portion(
                &state.borrow().parts,
                part,
                &mut self.payload,
                &mut self.ends,
            );
            let mut start = 0;
            for at in 0..self.ends.len() {
                let end = self.ends[at];
                self.write(start..end).await?;
                start = end;
            }
            tokio::task::yield_now().await;
        }
        self.start(Kind::SnapshotEnd);
        self.write(0..self.payload.len()).await
    }
}

/// Takes away what `gone` picks in one portion of the table, from `part`
/// on, and tells the listeners. Returns the part to go on from.
fn drop_portion(state: &mut State, mut part: usize, gone: impl Fn(u64, u32) -> bool) -> usize {
    let mut departures = Vec::new();
    let mut lines = 0;
    while part < PARTS && lines < PORTION {
        let Part { devices, others } = &mut state.parts[part];
        lines += devices.len();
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
        part += 1;
    }
    for departure in departures {
        state.send(departure);
    }
    part
}

/// Reads one portion of the table, from `part` on, as snapshot objects one
/// behind the other in `payload`, each ending where `ends` says. Returns
/// the part to go on from.
fn portion(parts: &[Part], mut part: usize, payload: &mut Vec<u8>, ends: &mut Vec<usize>) -> usize {
    payload.clear();
    ends.clear();
    let (mut lines, mut start) = (0, 0);
    while part < PARTS && lines < PORTION {
        for (device, here) in &parts[part].devices {
            if payload.len() - start >= MAX_PAYLOAD {
                ends.push(payload.len());
                start = payload.len();
            }
            if payload.len() == start {
                payload.push(Kind::Snapshot as u8);
            }
            put_change(payload, device, here.connect_count, true, here.at());
        }
        lines += parts[part].devices.len();
        part += 1;
    }
    if payload.len() > start {
        ends.push(payload.len());
    }
    part
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{read_payload, Directory};
    use std::cell::Cell;
    use std::future::Future;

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
    #[tokio::test]
    async fn a_line_two_links_of_one_relay_report_stays_until_both_let_go() {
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
            feed.below_lost(old_link).await;
            assert!(feed.holds(DEVICE), "reported {first} then {second}");
            assert_eq!(departures.get(), 0, "reported {first} then {second}");
            // A snapshot over the new link that confirms the line keeps it.
            feed.below_started(new_link);
            feed.below(new_link, b"l3", &here(DEVICE, 7));
            feed.below_snapshot_ended(new_link).await;
            assert!(feed.holds(DEVICE));
            feed.below_lost(new_link).await;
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

    /// Reads the whole table in portions, `between` after each, and gives
    /// a directory the snapshot and then the changes, as a receiver does.
    fn received(feed: &Feed, mut between: impl FnMut(&Feed)) -> Directory {
        let mut directory = Directory::new();
        directory.set_count_limit(u64::MAX);
        let relay = directory.relay("c1");
        directory.snapshot_started(relay);
        let (sender, mut changes) = mpsc::channel(BACKLOG);
        feed.state.borrow_mut().listeners.push(sender);
        let (mut payload, mut ends, mut part) = (Vec::new(), Vec::new(), 0);
        while part < PARTS {
            part = portion(&feed.state.borrow().parts, part, &mut payload, &mut ends);
            let (mut start, mut read) = (0, 0);
            for &end in &ends {
                assert!(end - start < MAX_PAYLOAD + 5_000, "an object too large");
                let (kind, lines) = read_payload(&payload[start..end]).unwrap();
                assert_eq!(kind, Kind::Snapshot);
                for line in &lines {
                    directory.apply(relay, line);
                }
                read += lines.len();
                start = end;
            }
            assert_eq!(start, payload.len());
            // Parts are small here: no portion is much over its size.
            assert!(read < PORTION * 3 / 2, "{read} devices in one portion");
            between(feed);
        }
        directory.snapshot_ended(relay);
        while let Ok(change) = changes.try_recv() {
            directory.apply(relay, &change);
        }
        directory
    }

    /// The table goes on changing while it is read: devices arrive, leave
    /// and connect again, in parts already read and not yet. The receiver
    /// ends with the same devices and connect counts.
    #[test]
    fn a_table_that_changes_while_it_is_read_arrives_as_it_is() {
        let name = |number: u64| format!("xx/acme/{number}").into_bytes();
        let feed = Feed::new();
        // Each device's connect count, its session's number too; 0: away.
        let mut counts = vec![0u64; 20_000];
        for number in (0..counts.len()).step_by(2) {
            counts[number] = 1;
            feed.arrived(&name(number as u64), 1, 1);
        }
        let (mut random, mut count) = (1u64, 1u64);
        let directory = received(&feed, |feed| {
            for _ in 0..100 {
                random ^= random << 13;
                random ^= random >> 7;
                random ^= random << 17;
                let number = random % counts.len() as u64;
                let known = &mut counts[number as usize];
                if *known != 0 && random >> 32 & 1 == 0 {
                    feed.departed(&name(number), *known);
                    *known = 0;
                } else {
                    count += 1;
                    feed.arrived(&name(number), count, count);
                    *known = count;
                }
            }
        });
        assert!(count > 1_000, "too little changed: {count}");
        for (number, &count) in counts.iter().enumerate() {
            let found = directory.lookup(&name(number as u64));
            assert_eq!(found.map_or(0, |found| found.connect_count), count);
        }
    }

    /// A relay below moves from its old link to its new one. While the old
    /// one's lines are gone through, a portion at a time, devices
    /// leave, connect again and come here over the new link, and some connect
    /// to this relay itself. The table ends with what is told last of each,
    /// nothing through the old link, and a location server has the same.
    #[test]
    fn a_table_that_changes_while_a_link_is_lost_ends_as_it_is() {
        const DEVICES: u64 = 20_000;
        const OWN: u64 = 1 << 32;
        let (old_link, new_link) = (1u64, 2u64);
        let name = |number: u64| format!("xx/acme/{number}").into_bytes();
        let feed = Feed::new();
        for link in [old_link, new_link] {
            feed.below_started(link);
            for number in 0..DEVICES {
                feed.below(link, b"l3", &here(&name(number), 1));
            }
        }
        let mut directory = Directory::new();
        directory.set_count_limit(u64::MAX);
        let relay = directory.relay("c1");
        directory.snapshot_started(relay);
        for number in 0..DEVICES {
            let below = Change {
                at: Some(b"l3".to_vec()),
                ..here(&name(number), 1)
            };
            directory.apply(relay, &below);
        }
        directory.snapshot_ended(relay);
        let (sender, mut changes) = mpsc::channel(BACKLOG);
        feed.state.borrow_mut().listeners.push(sender);
        // Each device's connect count and the session it is reached
        // through; a count of 0: away.
        let mut known = vec![(1u64, new_link); DEVICES as usize];
        let (mut random, mut count, mut portions) = (1u64, 1u64, 0);
        let mut losing = std::pin::pin!(feed.below_lost(old_link));
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        while losing.as_mut().poll(&mut context).is_pending() {
            portions += 1;
            for _ in 0..100 {
                random ^= random << 13;
                random ^= random >> 7;
                random ^= random << 17;
                let number = random % DEVICES;
                let last = &mut known[number as usize];
                count += 1;
                *last = match random >> 32 & 3 {
                    0 | 1 if last.0 != 0 && last.1 == new_link => {
                        let gone = Change {
                            here: false,
                            ..here(&name(number), last.0)
                        };
                        feed.below(new_link, b"l3", &gone);
                        (0, 0)
                    }
                    2 => {
                        feed.arrived(&name(number), count, OWN + count);
                        (count, OWN + count)
                    }
                    _ => {
                        feed.below(new_link, b"l3", &here(&name(number), count));
                        (count, new_link)
                    }
                };
            }
        }
        let least = DEVICES as usize / PORTION * 3 / 4;
        assert!(portions >= least, "20,000 devices in {portions} portions");
        while let Ok(change) = changes.try_recv() {
            directory.apply(relay, &change);
        }
        for (number, &(count, through)) in known.iter().enumerate() {
            let device = name(number as u64);
            let reached = feed.reached_through(&device);
            assert_eq!(reached.unwrap_or(0), through, "device {number}");
            let found = directory.lookup(&device);
            assert_eq!(found.map_or(0, |found| found.connect_count), count);
        }
        let state = feed.state.borrow();
        assert!(state.parts.iter().all(|part| part.others.is_empty()));
    }

    /// Names as long as a namespace may be: a part alone is more than one
    /// object may carry, and is split.
    #[test]
    fn long_names_are_split_over_objects() {
        let name = |number: u64| format!("{number:04096}").into_bytes();
        let feed = Feed::new();
        for number in 0..20_000 {
            feed.arrived(&name(number), 1, 1);
        }
        let directory = received(&feed, |_| {});
        assert_eq!(directory.stats().devices, 20_000);
    }
}
