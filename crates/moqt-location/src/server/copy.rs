//! Filling a location server that starts from another one of its region, so
//! that it knows every device before the relays have all connected again.
//!
//! The new server connects to the other one, where relays push, and
//! subscribes to its table: one track whose group carries the whole table
//! and then what changes in it ([`crate::records`]). It needs the copy of a
//! relay's devices only until that relay pushes them itself, and ends the
//! subscription once every relay does. Until it has the table it answers
//! lookups of devices it does not know with "busy", so that an asker turns
//! to another server.

use super::{objects, refuse_others, LocationServer};
use crate::directory::{Applied, Directory, Told};
use crate::hash::PARTS;
use crate::records::{put_record, read_record, Record};
use crate::track::{self, Ending, Objects, BACKLOG, TRACK_ALIAS};
use crate::TRACK_NAME;
use moqt::{request_error, Message, Namespace, Parameters, RequestError};
use moqt_quic::{refusal, unreached, Request, Session};
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::sync::{mpsc, Notify};
use tokio::time::Instant;

/// How long a new server waits for another one to fill it. By then every
/// relay has connected to it, at the latest a minute after it lost a
/// location server.
pub const FILL_TIME: Duration = Duration::from_secs(90);

/// How long another server may take to answer.
const CONNECT_TIME: Duration = Duration::from_secs(3);
/// Between two rounds of asking the other servers.
const PAUSE: Duration = Duration::from_secs(1);

/// A location server being filled.
#[derive(Default)]
pub(super) struct Filling {
    /// It does not have the whole table yet.
    unfilled: Cell<bool>,
    /// It takes another server's table, or looks for one.
    copying: Cell<bool>,
    /// The copy that comes is complete.
    complete: Cell<bool>,
    /// A relay that pushed its devices here was lost: the other server may
    /// still have them, and the copy starts again.
    again: Cell<bool>,
    /// One of these changed, or a relay's own snapshot is complete.
    changed: Notify,
    /// It has the whole table.
    full: Notify,
}

/// The namespace of a location server's whole table.
fn table() -> Namespace {
    Namespace::new(["location-server"])
}

/// Whether a request asks for the whole table.
pub(super) fn asked(request: &Request) -> bool {
    matches!(
        &request.message,
        Message::Subscribe { namespace, name, .. } if name == TRACK_NAME && *namespace == table()
    )
}

/// Giving the table to a server that starts.
impl LocationServer {
    /// Why a peer does not get the table, if it does not.
    pub(super) fn copy_refused(&self, session: &Session) -> Option<RequestError> {
        use device_auth::{Identity, ServerRole};
        let allowed = !self.inner.checking
            || matches!(
                device_auth::peer_identity(session.connection()),
                Some(Identity::Server {
                    role: ServerRole::LocationServer,
                    ..
                })
            );
        if !allowed {
            let reason = "only location servers";
            return Some(refusal(request_error::UNAUTHORIZED, reason));
        }
        self.inner.filling.copying.get().then(|| RequestError {
            retry_interval: PAUSE.as_millis() as u64 + 1,
            ..refusal(request_error::DOES_NOT_EXIST, "not full itself yet")
        })
    }

    /// Sends the table and what changes in it for as long as the other
    /// server takes it.
    pub(super) async fn give_copy(&self, request: Request, session: &Session) {
        let accepted = Message::SubscribeOk {
            track_alias: TRACK_ALIAS,
            parameters: Parameters::default(),
            properties: Vec::new(),
        };
        let Ok(mut responder) = request.accept(accepted).await else {
            return;
        };
        let copies = &self.inner.copies;
        let current = Cell::new(None);
        let named = RefCell::new(Vec::new());
        let sending = track::send(
            session,
            TRACK_ALIAS,
            Ending::Subscribe(&mut responder),
            0,
            || {
                let (sender, changes) = mpsc::channel(BACKLOG);
                current.set(Some(sender.clone()));
                copies.borrow_mut().push(sender);
                changes
            },
            |part, out| {
                let directory = self.inner.directory.borrow();
                let part = directory.portion(part, &mut named.borrow_mut(), out);
                if part == PARTS {
                    // It is complete behind the changes since its start. One
                    // too far behind for them does not hear it, and starts
                    // again.
                    let current = current.take().expect("set at the start");
                    copies.borrow_mut().retain(|copy| {
                        !copy.same_channel(&current) || copy.try_send(Record::Complete).is_ok()
                    });
                }
                part
            },
            |record, out| self.put_change_behind(&record, &mut named.borrow_mut(), out),
        );
        tokio::select! {
            _ = sending => {}
            _ = refuse_others(session) => {}
        }
    }

    /// Writes a change that comes behind the table. Its relay may have been
    /// lost before the table was read, and so not be named yet.
    fn put_change_behind(&self, record: &Record, named: &mut Vec<bool>, out: &mut Objects) {
        if let Record::Line { source, .. } | Record::Lost { source } = record {
            self.inner.directory.borrow().name(*source, named, out);
        }
        put_record(&mut out.bytes, record);
    }

    /// Passes a record on to the servers that are being filled from here.
    pub(super) fn pass_on(&self, record: impl FnOnce() -> Record) {
        let mut copies = self.inner.copies.borrow_mut();
        if copies.is_empty() {
            return;
        }
        let record = record();
        copies.retain(|copy| copy.try_send(record.clone()).is_ok());
    }
}

/// Taking the table of another server.
impl LocationServer {
    /// Whether devices may be missing here, as the server is still being
    /// filled: a device it does not know may be connected all the same.
    pub fn filling(&self) -> bool {
        self.inner.filling.unfilled.get()
    }

    /// Fills the server from one of the location servers at `others`, whose
    /// certificates show `name`, connecting from `endpoint`. The server
    /// counts as being filled from this call on, until it has the whole
    /// table, or `within` has passed ([`FILL_TIME`]). The future ends once
    /// every relay pushes its devices here itself, or no other server was
    /// there for that long. Must run inside a `tokio::task::LocalSet`.
    pub fn fill_from(
        &self,
        endpoint: quinn::Endpoint,
        config: quinn::ClientConfig,
        others: Vec<SocketAddr>,
        name: String,
        within: Duration,
    ) -> impl Future<Output = ()> {
        let started = Instant::now();
        self.inner.filling.unfilled.set(true);
        self.inner.filling.copying.set(true);
        let server = self.clone();
        async move {
            let filling = &server.inner.filling;
            let copying = async {
                let mut last = started;
                loop {
                    if server.copy_needless() {
                        return;
                    }
                    for &address in &others {
                        match server.copy_from(&endpoint, &config, address, &name).await {
                            Ok(true) => return,
                            Ok(false) => last = Instant::now(),
                            Err(why) => {
                                unreached::say(&format!("location server {name}"), address, &why);
                            }
                        }
                    }
                    if last.elapsed() >= within {
                        // What it had from them and no relay confirmed goes.
                        let mut directory = server.inner.directory.borrow_mut();
                        directory.copy_started();
                        directory.copy_ended();
                        return;
                    }
                    tokio::time::sleep(PAUSE).await;
                }
            };
            let waiting = async {
                let full = async {
                    while server.filling() {
                        filling.full.notified().await;
                    }
                };
                let devices = || server.stats().devices;
                match tokio::time::timeout_at(started + within, full).await {
                    Ok(()) => moqt_quic::say!(
                        "filled from another location server: {} devices in {:.1?}",
                        devices(),
                        started.elapsed()
                    ),
                    Err(_) => {
                        filling.unfilled.set(false);
                        moqt_quic::say!(
                            "not filled from another location server within {within:?}: \
                             {} devices known",
                            devices()
                        );
                    }
                }
            };
            tokio::join!(copying, waiting);
            filling.copying.set(false);
        }
    }

    /// Takes another server's table until every relay pushes its devices
    /// here itself (true) or the copy has to start again (false).
    async fn copy_from(
        &self,
        endpoint: &quinn::Endpoint,
        config: &quinn::ClientConfig,
        address: SocketAddr,
        name: &str,
    ) -> Result<bool, String> {
        let opening = async {
            let session = crate::connect(endpoint, config, address, name).await?;
            let subscription = session
                .subscribe(table(), TRACK_NAME.to_vec(), Parameters::default())
                .await
                .map_err(|error| format!("does not fill this one: {error}"))?;
            Ok::<_, String>((session, subscription))
        };
        let (session, subscription) = tokio::time::timeout(CONNECT_TIME, opening)
            .await
            .map_err(|_| "not reached: timed out")??;
        let filling = &self.inner.filling;
        filling.again.set(false);
        // This server's number for each source, by the other one's.
        let mut sources = Vec::new();
        // Only a copy that was complete once makes this a server to wait for.
        let good = Cell::new(false);
        let taking = objects(
            &session,
            subscription,
            || self.copy_starts(),
            |payload| {
                self.take_records(payload, &mut sources)?;
                if filling.complete.get() && !good.replace(true) {
                    unreached::reached(&format!("location server {name}"), address);
                }
                Ok(())
            },
        );
        let needless = async {
            while !filling.again.get() && !self.copy_needless() {
                filling.changed.notified().await;
            }
            self.copy_needless()
        };
        let done = tokio::select! {
            _ = taking => false,
            done = needless => done,
        };
        session.close(moqt::session_error::NO_ERROR, "no longer needed");
        if done || good.get() || filling.again.get() {
            Ok(done)
        } else {
            Err("does not fill this one: its table broke off".to_string())
        }
    }

    fn copy_starts(&self) {
        self.inner.filling.complete.set(false);
        self.inner.directory.borrow_mut().copy_started();
    }

    /// Whether a copy was complete and every relay pushes its devices here
    /// itself since.
    fn copy_needless(&self) -> bool {
        let directory = self.inner.directory.borrow();
        self.inner.filling.complete.get()
            && !directory.any(Told::Soon)
            && !directory.any(Told::ByCopy)
    }

    fn take_records(
        &self,
        mut rest: &[u8],
        sources: &mut Vec<Option<u32>>,
    ) -> Result<(), &'static str> {
        let mut directory = self.inner.directory.borrow_mut();
        directory.set_count_limit(crate::count_limit(crate::COUNT_AHEAD_MAX));
        let own = |sources: &[Option<u32>], source: u32| {
            let own = sources.get(source as usize).copied().flatten();
            own.ok_or("a relay not named before")
        };
        while !rest.is_empty() {
            let (record, after) = read_record(rest)?;
            rest = after;
            match record {
                Record::Line { source, change } => {
                    let applied = directory.copy_line(own(sources, source)?, &change);
                    if applied == Applied::Here {
                        self.wake(&change.device);
                    }
                }
                Record::Source { source, name, core } => {
                    let number = directory.relay_core(&name, core);
                    directory.copy_names(number);
                    let at = source as usize;
                    if sources.len() <= at {
                        sources.resize(at + 1, None);
                    }
                    sources[at] = Some(number);
                }
                Record::Lost { source } => directory.copy_lost(own(sources, source)?),
                Record::Complete => {
                    directory.copy_ended();
                    self.inner.filling.complete.set(true);
                }
            }
        }
        self.relays_changed(&directory);
        Ok(())
    }

    /// Looks whether the server has the whole table now: the copy is
    /// complete, and so is what each relay here has begun to push, as the
    /// copy no longer counts for that relay's devices.
    pub(super) fn relays_changed(&self, directory: &Directory) {
        let filling = &self.inner.filling;
        if !filling.copying.get() {
            return;
        }
        if filling.complete.get() && !directory.any(Told::Soon) {
            filling.unfilled.set(false);
            filling.full.notify_one();
        }
        filling.changed.notify_one();
    }

    /// A relay that pushed its devices here was lost.
    pub(super) fn relay_lost_here(&self) {
        let filling = &self.inner.filling;
        if filling.copying.get() {
            filling.complete.set(false);
            filling.again.set(true);
            filling.changed.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{put_change, relay_entry, Kind};
    use std::collections::{HashMap, VecDeque};

    const RELAYS: usize = 3;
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
        way: VecDeque<Sent>,
    }

    /// A line a relay reports: its count, and the relay below it is at.
    type Lines = HashMap<Vec<u8>, (u64, Option<&'static str>)>;

    /// Relays that push to an old server and to a new one, which is being
    /// filled from the old one, all in one thread without a network: every
    /// step, what is sent and what arrives, is drawn.
    struct World {
        random: Random,
        count: u64,
        relays: [Lines; RELAYS],
        /// By server, old and new, and relay.
        pushes: [[Push; RELAYS]; 2],
        servers: [LocationServer; 2],
        /// The copy: the part it goes on from, the records behind, those on
        /// their way, the new server's numbers for the sources.
        part: Option<usize>,
        changes: Option<mpsc::Receiver<Record>>,
        named: Vec<bool>,
        way: VecDeque<Sent>,
        sources: Vec<Option<u32>>,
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
            let servers = [LocationServer::new(), LocationServer::new()];
            servers[1].inner.filling.unfilled.set(true);
            servers[1].inner.filling.copying.set(true);
            for server in &servers {
                for relay in 0..RELAYS {
                    server.inner.directory.borrow_mut().relay(&name(relay));
                }
            }
            let mut world = World {
                random: Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1),
                count: 1,
                relays: Default::default(),
                pushes: Default::default(),
                servers,
                part: None,
                changes: None,
                named: Vec::new(),
                way: VecDeque::new(),
                sources: Vec::new(),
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
        fn report(
            &mut self,
            relay: usize,
            line: Vec<u8>,
            now: Option<(u64, Option<&'static str>)>,
        ) {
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

        fn disconnect(&mut self, server: usize, relay: usize) {
            self.pushes[server][relay] = Push::default();
            let full = !self.servers[1].filling();
            self.servers[server].lost(relay as u32, server as u64 + 1);
            self.lost_after |= server == 1 && relay == 0 && full;
        }

        fn arrive(&mut self, server: usize, relay: usize) {
            let to = &self.servers[server];
            match self.pushes[server][relay].way.pop_front() {
                Some(Sent::Started) => to.started(relay as u32),
                Some(Sent::Object(payload)) => to.take(relay as u32, &payload).unwrap(),
                None => {}
            }
        }

        fn copy_starts(&mut self) {
            let (sender, changes) = mpsc::channel(BACKLOG);
            self.servers[0].inner.copies.borrow_mut().clear();
            self.servers[0].inner.copies.borrow_mut().push(sender);
            self.changes = Some(changes);
            self.part = Some(0);
            self.way.clear();
            self.way.push_back(Sent::Started);
            self.sources.clear();
            self.servers[1].inner.filling.again.set(false);
        }

        /// The old server sends some more of its table, or of the changes
        /// behind it.
        fn copy_goes_on(&mut self) {
            let Some(changes) = &mut self.changes else {
                return;
            };
            let mut out = Objects::default();
            match self.part {
                Some(PARTS) => match changes.try_recv() {
                    Ok(record) => {
                        self.servers[0].put_change_behind(&record, &mut self.named, &mut out);
                    }
                    Err(_) => return,
                },
                Some(part) => {
                    let directory = self.servers[0].inner.directory.borrow();
                    // So few devices are all one portion: a few parts at a
                    // time instead.
                    let until = (part + 1 + self.random.below(PARTS / 2)).min(PARTS);
                    directory.parts_until(part, until, &mut self.named, &mut out);
                    self.part = Some(until);
                    if until == PARTS {
                        let copies = self.servers[0].inner.copies.borrow();
                        copies[0].try_send(Record::Complete).unwrap();
                    }
                }
                None => return,
            }
            out.close();
            for object in out.each() {
                self.way.push_back(Sent::Object(object.to_vec()));
            }
        }

        fn copy_arrives(&mut self) {
            let new = &self.servers[1];
            match self.way.pop_front() {
                Some(Sent::Started) => new.copy_starts(),
                Some(Sent::Object(payload)) => {
                    new.take_records(&payload, &mut self.sources).unwrap();
                }
                None => {}
            }
        }

        /// A device connects to a relay, and leaves the one it was at
        /// before or after; or it only leaves.
        fn device_moves(&mut self) {
            let line = device(STABLE + self.random.below(DEVICES - STABLE));
            let from: Vec<usize> = (0..RELAYS)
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
                let to = self.random.below(RELAYS);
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
            match self.random.below(7) {
                0 => self.copy_goes_on(),
                1 | 2 => self.copy_arrives(),
                at => {
                    let relay = self.random.below(RELAYS);
                    self.arrive(at % 2, relay);
                }
            }
        }

        fn step(&mut self) {
            match self.random.below(40) {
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
                _ => self.arrives_somewhere(),
            }
            if self.servers[1].inner.filling.again.get() && self.changes.is_some() {
                self.copy_starts();
            }
        }

        /// Until everything sent has arrived.
        fn settle(&mut self) {
            for _ in 0..3 * PARTS {
                for server in 0..2 {
                    for relay in 0..RELAYS {
                        while !self.pushes[server][relay].way.is_empty() {
                            self.arrive(server, relay);
                        }
                    }
                }
                self.copy_goes_on();
                while !self.way.is_empty() {
                    self.copy_arrives();
                }
            }
        }

        /// Where a device is, as its relays know it: the one with the
        /// highest count.
        fn truth(&self, line: &[u8]) -> Option<(String, u64)> {
            let at = |line: &[u8]| {
                (0..RELAYS)
                    .filter_map(|relay| Some((self.relays[relay].get(line)?, relay)))
                    .max_by_key(|((count, _), _)| *count)
            };
            let ((count, below), relay) = at(line)?;
            let top = match below {
                Some(_) => at(&relay_entry(b"l1"))?.1,
                None => relay,
            };
            Some((name(top), *count))
        }
    }

    fn located(server: &LocationServer, line: &[u8]) -> Option<(String, u64)> {
        let located = server.locate(line)?;
        Some((located.relay.to_string(), located.connect_count))
    }

    /// Whatever order things happen and arrive in, the new server never says
    /// a device is nowhere that was there all the time, once it is full; and
    /// when all has arrived it has what the old one has, which is the truth.
    #[test]
    fn a_server_filled_while_everything_moves_ends_with_the_truth() {
        let (mut full, mut by_copy) = (0, 0);
        for seed in 1..=1_500u64 {
            let mut world = World::new(seed);
            world.connect(0, 0);
            while !world.pushes[0][0].way.is_empty() {
                world.arrive(0, 0);
            }
            for step in 0..400 {
                if step == 20 {
                    world.copy_starts();
                }
                world.step();
                if !world.servers[1].filling() && !world.lost_after {
                    for number in 0..STABLE {
                        let found = located(&world.servers[1], &device(number));
                        assert!(found.is_some(), "seed {seed} step {step} device {number}");
                    }
                }
            }
            full += usize::from(!world.servers[1].filling());
            // The old server has every relay, the new one those it has.
            for relay in 0..RELAYS {
                if !world.pushes[0][relay].up {
                    world.connect(0, relay);
                }
                by_copy += usize::from(!world.pushes[1][relay].up);
            }
            world.settle();
            assert!(!world.servers[1].filling(), "seed {seed}: not full");
            for line in (0..DEVICES).chain(100..100 + BELOW).map(device) {
                let truth = world.truth(&line);
                for (server, which) in world.servers.iter().zip(["old", "new"]) {
                    let found = located(server, &line);
                    let line = String::from_utf8_lossy(&line);
                    assert_eq!(found, truth, "seed {seed}: {line} at the {which} server");
                }
            }
            let devices = world
                .servers
                .each_ref()
                .map(|server| server.stats().devices);
            assert_eq!(devices[0], devices[1], "seed {seed}");
        }
        assert!(full > 1_000 && by_copy > 1_000, "{full} {by_copy}");
    }
}
