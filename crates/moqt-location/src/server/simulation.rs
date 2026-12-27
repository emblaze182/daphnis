//! Location servers, the relays that push to them and one server of another
//! region, all in one thread without a network: every step, what is sent and
//! what arrives, is drawn.

use super::copy::Sources;
use super::region::Link;
use super::LocationServer;
use crate::addresses::Addresses;
use crate::directory::Scope;
use crate::hash::PARTS;
use crate::records::Record;
use crate::track::{Objects, BACKLOG};
use crate::{put_change, relay_entry, Kind};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::ops::Range;
use std::sync::Arc;
use tokio::sync::mpsc;

const RELAYS: usize = 3;
/// A relay of the other region, which pushes to that region's server only.
const ELSEWHERE: usize = RELAYS;
/// That server.
const FAR: usize = 2;
const DEVICES: usize = 24;
/// Devices that never move, at the first relay, which the old server
/// never loses.
const STABLE: usize = 6;
/// Devices at a relay below, which is below a core relay itself.
const BELOW: usize = 4;

struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) as usize % limit
    }
}

/// What a relay sends to a server, or the copy to the new one, on its
/// way.
enum Sent {
    Started,
    Object(Vec<u8>),
}

/// A relay's session to one server.
#[derive(Default)]
struct Push {
    up: bool,
    /// The relay's port as this session said it.
    port: u16,
    way: VecDeque<Sent>,
}

/// A line a relay reports: its count, and the relay below it is at.
type Lines = HashMap<Vec<u8>, (u64, Option<&'static str>)>;

/// A server tells another one what it has: the part it goes on from, the
/// changes to come, and what is on its way.
struct Telling {
    from: usize,
    scope: Scope,
    part: usize,
    sender: mpsc::Sender<Record>,
    changes: mpsc::Receiver<Record>,
    named: Vec<bool>,
    way: VecDeque<Sent>,
}

impl Telling {
    fn start(servers: &[LocationServer], from: usize, scope: Scope) -> Telling {
        let (sender, changes) = mpsc::channel(BACKLOG);
        servers[from].inner.copies.borrow_mut().push(sender.clone());
        Telling {
            from,
            scope,
            part: 0,
            sender,
            changes,
            named: Vec::new(),
            way: VecDeque::from([Sent::Started]),
        }
    }

    /// Sends some of the changes so far, and some more of the table, or the
    /// end behind it.
    fn goes_on(&mut self, random: &mut Random, servers: &[LocationServer]) {
        let server = &servers[self.from];
        let mut out = Objects::default();
        for _ in 0..random.below(4) {
            let Ok(record) = self.changes.try_recv() else {
                break;
            };
            server.put_change_behind(self.scope, &record, &mut self.named, &mut out);
        }
        if self.part < PARTS {
            out.close();
            let directory = server.inner.directory.borrow();
            // So few devices are all one portion: a few parts at a time
            // instead.
            let until = (self.part + 1 + random.below(PARTS / 2)).min(PARTS);
            directory.parts_until(self.scope, self.part, until, &mut self.named, &mut out);
            self.part = until;
            if until == PARTS {
                self.sender.try_send(Record::Complete).unwrap();
            }
        }
        out.close();
        for object in out.each() {
            self.way.push_back(Sent::Object(object.to_vec()));
        }
    }

    /// Nothing is left to be sent or to arrive.
    fn over(&self) -> bool {
        self.part == PARTS && self.changes.is_empty() && self.way.is_empty()
    }
}

/// Relays that push to an old server and to a new one, which is being
/// filled from the old one, and a server of another region that follows
/// either of them.
struct World {
    random: Random,
    count: u64,
    relays: [Lines; RELAYS + 1],
    /// The ports the relays take connections on.
    ports: [u16; RELAYS + 1],
    /// By server, old, new and far, and relay.
    pushes: [[Push; RELAYS + 1]; 3],
    servers: [LocationServer; 3],
    copy: Option<Telling>,
    /// The new server's numbers for the old one's sources.
    sources: Sources,
    far: Option<Telling>,
    link: Link,
    /// Which of the devices that never move the far server has known.
    known: [bool; STABLE],
    /// The new server lost the first relay after it was full.
    lost_after: bool,
}

fn name(relay: usize) -> String {
    format!("c{relay}")
}

fn device(number: usize) -> Vec<u8> {
    format!("xx/{number}").into_bytes()
}

impl World {
    fn new(seed: u64) -> World {
        let servers = [(); 3].map(|()| LocationServer::new());
        servers[1].inner.filling.unfilled.set(true);
        servers[1].inner.filling.copying.set(true);
        for server in &servers {
            for relay in 0..=RELAYS {
                server.inner.directory.borrow_mut().relay(&name(relay));
            }
        }
        let mut world = World {
            random: Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1),
            count: 1,
            relays: Default::default(),
            ports: [1; RELAYS + 1],
            pushes: Default::default(),
            servers,
            copy: None,
            sources: Sources::default(),
            far: None,
            link: Link::default(),
            known: [false; STABLE],
            lost_after: false,
        };
        for number in 0..STABLE {
            world.report(0, device(number), Some((1, None)));
        }
        for number in 0..BELOW {
            world.report(1, device(100 + number), Some((1, Some("l1"))));
        }
        world.report(1, relay_entry(b"l1"), Some((1, Some("c1"))));
        world
    }

    /// A relay has a line, or no longer, and tells both servers.
    fn report(&mut self, relay: usize, line: Vec<u8>, now: Option<(u64, Option<&'static str>)>) {
        let before = match now {
            Some(now) => self.relays[relay].insert(line.clone(), now),
            None => self.relays[relay].remove(&line),
        };
        let Some((count, at)) = now.or(before) else {
            return;
        };
        let mut payload = vec![Kind::Changes as u8];
        let at = at.map(str::as_bytes);
        put_change(&mut payload, &line, count, now.is_some(), at);
        for pushes in &mut self.pushes {
            if pushes[relay].up {
                pushes[relay].way.push_back(Sent::Object(payload.clone()));
            }
        }
    }

    fn connect(&mut self, server: usize, relay: usize) {
        let push = &mut self.pushes[server][relay];
        push.up = true;
        push.port = self.ports[relay];
        push.way.push_back(Sent::Started);
        for (line, (count, at)) in &self.relays[relay] {
            let mut payload = vec![Kind::Snapshot as u8];
            put_change(&mut payload, line, *count, true, at.map(str::as_bytes));
            push.way.push_back(Sent::Object(payload));
        }
        let end = vec![Kind::SnapshotEnd as u8];
        push.way.push_back(Sent::Object(end));
        let id = server as u64 + 1;
        let current = &self.servers[server].inner.current;
        current.borrow_mut().insert(relay as u32, id);
    }

    /// A server falls too far behind a relay: the changes on their way
    /// are lost, and the relay starts again with a snapshot.
    fn fall_behind(&mut self, server: usize, relay: usize) {
        self.pushes[server][relay].way.clear();
        self.connect(server, relay);
    }

    /// A relay takes connections elsewhere from now on, and connects anew to
    /// tell so, before its old sessions are gone.
    fn relay_is_reached_elsewhere(&mut self) {
        let relay = self.random.below(RELAYS + 1);
        self.ports[relay] += 1;
        for server in 0..self.servers.len() {
            if self.pushes[server][relay].up {
                self.fall_behind(server, relay);
            }
        }
    }

    fn disconnect(&mut self, server: usize, relay: usize) {
        self.pushes[server][relay] = Push::default();
        let full = !self.servers[1].filling();
        self.servers[server].lost(relay as u32, server as u64 + 1);
        self.lost_after |= server == 1 && relay == 0 && full;
    }

    fn arrive(&mut self, server: usize, relay: usize) {
        let to = &self.servers[server];
        let push = &mut self.pushes[server][relay];
        match push.way.pop_front() {
            Some(Sent::Started) => {
                let addresses = Addresses {
                    internal: Vec::new(),
                    public: vec![SocketAddr::from(([203, 0, 113, 1], push.port))],
                };
                to.started(relay as u32, server as u64 + 1, &Arc::new(addresses));
            }
            Some(Sent::Object(payload)) => to.take(relay as u32, &payload).unwrap(),
            None => {}
        }
    }

    fn copy_starts(&mut self) {
        self.copy = Some(Telling::start(&self.servers, 0, Scope::Whole));
        self.sources = Sources::default();
        self.servers[1].inner.filling.again.set(false);
    }

    fn copy_arrives(&mut self) {
        let new = &self.servers[1];
        let Some(copy) = &mut self.copy else { return };
        match copy.way.pop_front() {
            Some(Sent::Started) => new.copy_starts(),
            Some(Sent::Object(payload)) => {
                new.take_records(&payload, &mut self.sources).unwrap();
            }
            None => {}
        }
    }

    /// The far server connects to the old or the new one, having lost the
    /// one it followed.
    fn far_follows(&mut self, from: usize) {
        self.far_lost();
        self.far = Some(Telling::start(&self.servers, from, Scope::Own));
    }

    fn far_lost(&mut self) {
        self.far = None;
        self.servers[FAR].region_gone(std::mem::take(&mut self.link));
    }

    /// The far server falls too far behind: it is told everything again.
    fn far_falls_behind(&mut self) {
        if let Some(far) = &self.far {
            let from = far.from;
            self.far = Some(Telling::start(&self.servers, from, Scope::Own));
        }
    }

    fn far_arrives(&mut self) {
        let Some(far) = &mut self.far else { return };
        match far.way.pop_front() {
            Some(Sent::Started) => self.link.started(),
            Some(Sent::Object(payload)) => {
                let server = &self.servers[FAR];
                server.take_region(&payload, &mut self.link).unwrap();
            }
            None => {}
        }
    }

    /// A device connects to a relay, and leaves the one it was at
    /// before or after; or it only leaves.
    fn device_moves(&mut self) {
        let line = device(STABLE + self.random.below(DEVICES - STABLE));
        let from: Vec<usize> = (0..=RELAYS)
            .filter(|&relay| self.relays[relay].contains_key(&line))
            .collect();
        let first = self.random.below(2) == 0;
        let leave = |world: &mut World| {
            for &relay in &from {
                world.report(relay, line.clone(), None);
            }
        };
        if first {
            leave(self);
        }
        if self.random.below(4) > 0 {
            let to = self.random.below(RELAYS + 1);
            self.count += 1;
            let count = self.count;
            self.report(to, line.clone(), Some((count, None)));
            if !first {
                for &relay in from.iter().filter(|&&relay| relay != to) {
                    self.report(relay, line.clone(), None);
                }
            }
        } else if !first {
            leave(self);
        }
    }

    /// The relay below links to another core relay, and leaves the one
    /// before only then: both report it and its devices for a moment,
    /// and the devices with the count they have.
    fn relay_moves(&mut self) {
        let entry = relay_entry(b"l1");
        let at = |world: &World, relay: usize| world.relays[relay].contains_key(&entry);
        let from = (0..RELAYS).find(|&relay| at(self, relay)).unwrap();
        let to = (from + 1 + self.random.below(RELAYS - 1)) % RELAYS;
        self.count += 1;
        let top = ["c0", "c1", "c2"][to];
        let count = self.count;
        self.report(to, entry.clone(), Some((count, Some(top))));
        for number in 0..BELOW {
            self.report(to, device(100 + number), Some((1, Some("l1"))));
        }
        for _ in 0..self.random.below(20) {
            self.arrives_somewhere();
        }
        for number in 0..BELOW {
            self.report(from, device(100 + number), None);
        }
        self.report(from, entry, None);
    }

    fn arrives_somewhere(&mut self) {
        match self.random.below(11) {
            0 => {
                if let Some(copy) = &mut self.copy {
                    copy.goes_on(&mut self.random, &self.servers);
                }
            }
            1 | 2 => self.copy_arrives(),
            3 => {
                if let Some(far) = &mut self.far {
                    far.goes_on(&mut self.random, &self.servers);
                }
            }
            4 | 5 => self.far_arrives(),
            6 => self.arrive(FAR, ELSEWHERE),
            at => {
                let relay = self.random.below(RELAYS);
                self.arrive(at % 2, relay);
            }
        }
    }

    fn step(&mut self) {
        match self.random.below(60) {
            0..=3 => self.device_moves(),
            4 => self.relay_moves(),
            5 | 6 => {
                let (server, relay) = (self.random.below(2), self.random.below(RELAYS));
                if !self.pushes[server][relay].up {
                    self.connect(server, relay);
                } else if self.random.below(2) == 0 {
                    self.fall_behind(server, relay);
                } else if (server, relay) != (0, 0) {
                    self.disconnect(server, relay);
                }
            }
            7 if self.random.below(4) == 0 => self.copy_starts(),
            7 => self.relay_is_reached_elsewhere(),
            8 => match self.random.below(8) {
                0 => self.far_lost(),
                1 | 2 => self.far_falls_behind(),
                at if at < 5 || self.far.is_none() => {
                    let from = self.random.below(2);
                    self.far_follows(from);
                }
                _ => {}
            },
            _ => self.arrives_somewhere(),
        }
        if self.servers[1].inner.filling.again.get() && self.copy.is_some() {
            self.copy_starts();
        }
    }

    /// Until everything sent has arrived.
    fn settle(&mut self) {
        loop {
            for server in 0..self.servers.len() {
                for relay in 0..=RELAYS {
                    while !self.pushes[server][relay].way.is_empty() {
                        self.arrive(server, relay);
                    }
                }
            }
            for telling in [&mut self.copy, &mut self.far].into_iter().flatten() {
                telling.goes_on(&mut self.random, &self.servers);
            }
            self.copy_arrives();
            self.far_arrives();
            if [&self.copy, &self.far]
                .into_iter()
                .flatten()
                .all(Telling::over)
            {
                break;
            }
        }
    }

    /// Where a device is, as these relays know it: the one with the highest
    /// count, and its port.
    fn truth(&self, relays: Range<usize>, line: &[u8]) -> Option<(String, u64, Vec<u16>)> {
        let at = |line: &[u8]| {
            relays
                .clone()
                .filter_map(|relay| Some((self.relays[relay].get(line)?, relay)))
                .max_by_key(|((count, _), _)| *count)
        };
        let ((count, below), relay) = at(line)?;
        let top = match below {
            Some(_) => at(&relay_entry(b"l1"))?.1,
            None => relay,
        };
        Some((name(top), *count, vec![self.ports[top]]))
    }
}

fn located(server: &LocationServer, line: &[u8]) -> Option<(String, u64, Vec<u16>)> {
    let located = server.locate(line)?;
    let ports = located.addresses.each().map(|address| address.port());
    Some((
        located.relay.to_string(),
        located.connect_count,
        ports.collect(),
    ))
}

/// The core relays a server would name, each with its port and whether it
/// is another region's.
fn core_relays(server: &LocationServer) -> BTreeMap<String, (Vec<u16>, bool)> {
    let directory = server.inner.directory.borrow();
    let relays = directory.core_relays().map(|(name, addresses, elsewhere)| {
        let ports = addresses.each().map(|address| address.port());
        (name.to_string(), (ports.collect(), elsewhere))
    });
    relays.collect()
}

/// Whatever order things happen and arrive in, the new server never says
/// a device is nowhere that was there all the time, once it is full, nor does
/// the server of the other region, once it has heard of it; and when all has
/// arrived each has the truth. Whenever the core relays a server names are
/// others than before, it has said so to those it names them to.
#[test]
fn servers_that_tell_each_other_while_everything_moves_end_with_the_truth() {
    let (mut full, mut by_copy, mut known) = (0, 0, 0);
    for seed in 1..=1_500u64 {
        let mut world = World::new(seed);
        world.connect(0, 0);
        while !world.pushes[0][0].way.is_empty() {
            world.arrive(0, 0);
        }
        world.connect(FAR, ELSEWHERE);
        let mut named = world.servers.each_ref().map(core_relays);
        let mut changes = world
            .servers
            .each_ref()
            .map(|server| server.inner.relays.subscribe());
        for step in 0..500 {
            if step == 20 {
                world.copy_starts();
            }
            world.step();
            for (server, changed) in changes.iter_mut().enumerate() {
                let now = core_relays(&world.servers[server]);
                let said = changed.has_changed().unwrap();
                assert!(
                    said || now == named[server],
                    "seed {seed} step {step}: server {server} names {now:?} unsaid"
                );
                changed.mark_unchanged();
                named[server] = now;
            }
            for number in 0..STABLE {
                let found = |server: usize| located(&world.servers[server], &device(number));
                if !world.servers[1].filling() && !world.lost_after {
                    assert!(
                        found(1).is_some(),
                        "seed {seed} step {step} device {number}"
                    );
                }
                let at_far = found(FAR).is_some();
                assert!(
                    at_far || !world.known[number],
                    "seed {seed} step {step} device {number} in the other region"
                );
                world.known[number] = at_far;
            }
        }
        full += usize::from(!world.servers[1].filling());
        known += usize::from(world.known == [true; STABLE]);
        // The old server has every relay, the new one those it has.
        for relay in 0..RELAYS {
            if !world.pushes[0][relay].up {
                world.connect(0, relay);
            }
            by_copy += usize::from(!world.pushes[1][relay].up);
        }
        // The far one follows one that has every relay; half of the time
        // it has for a while.
        if world.far.as_ref().is_none_or(|far| far.from != 0) {
            world.far_follows(0);
        }
        world.settle();
        assert!(!world.servers[1].filling(), "seed {seed}: not full");
        let mut there = 0;
        for line in (0..DEVICES).chain(100..100 + BELOW).map(device) {
            let here = world.truth(0..RELAYS, &line);
            let anywhere = world.truth(0..RELAYS + 1, &line);
            there += u64::from(anywhere.is_some());
            for (server, truth, which) in [
                (0, &here, "old"),
                (1, &here, "new"),
                (FAR, &anywhere, "other region's"),
            ] {
                let found = located(&world.servers[server], &line);
                let line = String::from_utf8_lossy(&line);
                assert_eq!(found, *truth, "seed {seed}: {line} at the {which} server");
            }
        }
        for (server, relays) in [(0, 0..RELAYS), (1, 0..RELAYS), (FAR, 0..RELAYS + 1)] {
            let elsewhere = |relay| (relay == ELSEWHERE) != (server == FAR);
            let there =
                relays.map(|relay| (name(relay), (vec![world.ports[relay]], elsewhere(relay))));
            let named = core_relays(&world.servers[server]);
            assert_eq!(named, there.collect(), "seed {seed}: server {server}");
        }
        let devices = world
            .servers
            .each_ref()
            .map(|server| server.stats().devices);
        assert_eq!(devices[0], devices[1], "seed {seed}");
        // With the relay below's own line.
        assert_eq!(devices[FAR], there + 1, "seed {seed}");
    }
    assert!(
        full > 1_000 && by_copy > 1_000 && known > 1_000,
        "{full} {by_copy} {known}"
    );
}
