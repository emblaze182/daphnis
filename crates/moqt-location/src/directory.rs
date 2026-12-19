//! The table of where every device is, as a location server keeps it. No
//! I/O: [`crate::LocationServer`] feeds it from the relays, and while the
//! server is being filled from another location server of its region.

use crate::hash::{part_of, PARTS};
use crate::records::{put_line, put_source, Record};
use crate::track::Objects;
use crate::{Change, NameMap, MAX_PAYLOAD, PORTION};
use std::rc::Rc;

/// Where a device was last seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The relay's name.
    pub relay: Rc<str>,
    pub connect_count: u64,
    /// The relay's core that reported the device, on a relay server with
    /// a relay per core.
    pub core: Option<u8>,
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    connect_count: u64,
    /// The relay the device is at.
    relay: u32,
    /// The relay that reported it: the same, or a core relay reporting its
    /// subtree.
    source: u32,
    /// The reporting relay's snapshot this entry was last confirmed by.
    generation: u32,
    /// Other core relays report the same, in [`Part::others`]: the
    /// device at the same relay with the same count. While a relay below
    /// moves from one core relay to another, both report its devices for
    /// a moment, in any order; the entry stays until the last of them
    /// lets go of it. Rare, so kept aside: the flag fits in the entry's
    /// padding.
    shared: bool,
}

const _: () = assert!(size_of::<(Box<[u8]>, Entry)>() == 40);

/// One more report of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Claim {
    source: u32,
    generation: u32,
}

type Others = NameMap<Box<[u8]>, Vec<Claim>>;

/// One part of the table. Each grows on its own, so no line that comes
/// waits for more than a part's growing.
#[derive(Default)]
struct Part {
    entries: NameMap<Box<[u8]>, Entry>,
    /// The further claims of shared entries.
    others: Others,
}

const _: () = assert!(size_of::<Part>() == 64);

/// What is left of a device's entry once claims on it were dropped.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Left {
    /// All: none was dropped.
    All,
    Some,
    Nothing,
}

/// Drops the claims `gone` picks from a device's entry.
fn drop_claims(
    entry: &mut Entry,
    others: &mut Others,
    device: &[u8],
    gone: impl Fn(Claim) -> bool,
) -> Left {
    let main = Claim {
        source: entry.source,
        generation: entry.generation,
    };
    if !entry.shared {
        return if gone(main) { Left::Nothing } else { Left::All };
    }
    let list = others.get_mut(device).expect("a shared entry's claims");
    let before = list.len();
    list.retain(|claim| !gone(*claim));
    let mut left = if list.len() < before {
        Left::Some
    } else {
        Left::All
    };
    if gone(main) {
        left = match list.pop() {
            Some(next) => {
                entry.source = next.source;
                entry.generation = next.generation;
                Left::Some
            }
            None => Left::Nothing,
        };
    }
    if list.is_empty() {
        others.remove(device);
        entry.shared = false;
    }
    left
}

/// Drops the claims `gone` picks from the whole table, and tells `left` of
/// each device that lost one: its name and its entry. Returns how many
/// devices are gone.
fn drop_everywhere(
    parts: &mut [Part],
    gone: impl Fn(Claim) -> bool,
    mut left: impl FnMut(&[u8], &Entry),
) -> u64 {
    let mut dropped = 0;
    for Part { entries, others } in parts {
        entries.retain(|device, entry| {
            let remains = drop_claims(entry, others, device, &gone);
            if remains != Left::All {
                left(device, entry);
            }
            dropped += u64::from(remains == Left::Nothing);
            remains != Left::Nothing
        });
    }
    dropped
}

/// Who tells the server of a source's devices: of a relay's, or of one core's
/// on a relay server with a relay per core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Told {
    /// Nobody: the source is not there.
    ByNobody,
    /// Another location server did, and has not named the source again in
    /// the copy of its table that comes now.
    Before,
    /// Another location server.
    ByCopy,
    /// The source itself, whose first snapshot is not complete yet: what
    /// another location server told stays until then.
    Soon,
    /// The source itself.
    ByItself,
}

struct RelayState {
    name: Rc<str>,
    /// The core that reports, for a relay server with a relay per core:
    /// each core is a source of its own.
    core: Option<u8>,
    told: Told,
    generation: u32,
}

/// Counts of what the directory has done.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DirectoryStats {
    pub devices: u64,
    /// Arrivals and departures applied, snapshots included.
    pub changes: u64,
    /// Arrivals ignored because a newer one was known.
    pub older_ignored: u64,
    /// Departures ignored because the device had moved on, or was not known.
    pub departures_ignored: u64,
    pub snapshots: u64,
    /// Arrivals refused because their connect count was further ahead
    /// than the clock allows. Should stay zero: anything else is
    /// a device with a clock far off, or a relay that lies.
    pub counts_ahead: u64,
    /// Devices dropped because their relay was lost or left them out of a
    /// snapshot.
    pub dropped: u64,
}

/// What a line changed in the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// Nothing.
    Nothing,
    /// The device is there, or one more source says so.
    Here,
    /// The device left, or one source less says it is there.
    Gone,
}

/// Every device's last known relay. The higher connect count wins, so a
/// late departure from an old relay cannot undo a newer arrival, and one
/// newer than the arrival known takes the device away wherever it was.
pub struct Directory {
    /// The table, in `PARTS` parts.
    parts: Box<[Part]>,
    relays: Vec<RelayState>,
    stats: DirectoryStats,
    /// The highest connect count accepted; set from the clock.
    count_limit: u64,
}

impl Default for Directory {
    fn default() -> Directory {
        Directory {
            parts: (0..PARTS).map(|_| Part::default()).collect(),
            relays: Vec::new(),
            stats: DirectoryStats::default(),
            count_limit: u64::MAX,
        }
    }
}

impl Directory {
    pub fn new() -> Directory {
        Directory::default()
    }

    /// Sets the highest connect count accepted from now on. The
    /// caller moves it with the clock, as `crate::count_limit` gives.
    pub fn set_count_limit(&mut self, limit: u64) {
        self.count_limit = limit;
    }

    /// Registers a relay by name, or finds it again. Returns its number.
    pub fn relay(&mut self, name: &str) -> u32 {
        self.relay_core(name, None)
    }

    /// Registers core `core` of a relay server with a relay per core,
    /// or finds it again: a source of its own.
    pub fn relay_core(&mut self, name: &str, core: Option<u8>) -> u32 {
        if let Some(at) = self
            .relays
            .iter()
            .position(|relay| &*relay.name == name && relay.core == core)
        {
            return at as u32;
        }
        self.relays.push(RelayState {
            name: name.into(),
            core,
            told: Told::ByNobody,
            generation: 0,
        });
        (self.relays.len() - 1) as u32
    }

    pub fn lookup(&self, device: &[u8]) -> Option<Found> {
        let entry = self.parts[part_of(device)].entries.get(device)?;
        let relay = &self.relays[entry.relay as usize];
        Some(Found {
            relay: relay.name.clone(),
            connect_count: entry.connect_count,
            core: relay.core,
        })
    }

    pub fn stats(&self) -> DirectoryStats {
        DirectoryStats {
            devices: self
                .parts
                .iter()
                .map(|part| part.entries.len() as u64)
                .sum(),
            ..self.stats
        }
    }

    /// A relay starts a new snapshot: entries it confirms from now on
    /// belong to the new generation. Returns whether the relay was not
    /// telling its devices itself until now.
    pub fn snapshot_started(&mut self, relay: u32) -> bool {
        let state = &mut self.relays[relay as usize];
        state.generation = state.generation.wrapping_add(1);
        self.stats.snapshots += 1;
        let new = !matches!(state.told, Told::Soon | Told::ByItself);
        if new {
            state.told = Told::Soon;
        }
        new
    }

    /// The relay's snapshot is complete: its devices that the snapshot did
    /// not confirm are gone. `left` is told of each: its name, its connect
    /// count, and the relay it was at if that is another one.
    pub fn snapshot_ended(&mut self, relay: u32, mut left: impl FnMut(&[u8], u64, Option<&str>)) {
        let relays = &mut self.relays;
        relays[relay as usize].told = Told::ByItself;
        let generation = relays[relay as usize].generation;
        self.stats.dropped += drop_everywhere(
            &mut self.parts,
            |claim| claim.source == relay && claim.generation != generation,
            |device, entry| {
                let at = (entry.relay != relay).then(|| &*relays[entry.relay as usize].name);
                left(device, entry.connect_count, at);
            },
        );
    }

    /// The relay is lost: none of the devices it reported can be reached
    /// through it. What only another location server told of it stays.
    /// Returns whether the relay told its devices itself until now.
    pub fn relay_lost(&mut self, relay: u32) -> bool {
        let told = self.relays[relay as usize].told;
        if matches!(told, Told::ByCopy | Told::Before) {
            return false;
        }
        self.relays[relay as usize].told = Told::ByNobody;
        self.drop_source(relay);
        told != Told::ByNobody
    }

    fn drop_source(&mut self, relay: u32) {
        self.stats.dropped +=
            drop_everywhere(&mut self.parts, |claim| claim.source == relay, |_, _| {});
    }

    /// Applies one arrival or departure reported by a relay, `source`.
    /// The device is at the relay the change names, or at `source` itself.
    pub fn apply(&mut self, source: u32, change: &Change) -> Applied {
        self.stats.changes += 1;
        let ahead = change.connect_count > self.count_limit;
        if ahead && change.here {
            self.stats.counts_ahead += 1;
            return Applied::Nothing;
        }
        let generation = self.relays[source as usize].generation;
        let relay = match &change.at {
            Some(at) => self.relay(&String::from_utf8_lossy(at)),
            None => source,
        };
        let device = change.device.as_slice();
        let Part { entries, others } = &mut self.parts[part_of(device)];
        let known = entries.get_mut(device);
        if !change.here {
            let left = match known {
                // Only the reporting relay's own claim goes; another core
                // relay may still report the device there.
                Some(entry)
                    if entry.connect_count == change.connect_count && entry.relay == relay =>
                {
                    drop_claims(entry, others, device, |claim| claim.source == source)
                }
                // The device connected again after what is known of it.
                Some(entry) if entry.connect_count < change.connect_count && !ahead => {
                    Left::Nothing
                }
                _ => Left::All,
            };
            match left {
                Left::All => {
                    self.stats.departures_ignored += 1;
                    return Applied::Nothing;
                }
                Left::Some => {}
                Left::Nothing => forget(entries, others, device),
            }
            return Applied::Gone;
        }
        let new = Entry {
            connect_count: change.connect_count,
            relay,
            source,
            generation,
            shared: false,
        };
        match known {
            Some(entry) if entry.connect_count > change.connect_count => {
                self.stats.older_ignored += 1;
                return Applied::Nothing;
            }
            // The same device at the same relay.
            Some(entry) if entry.connect_count == change.connect_count && entry.relay == relay => {
                if entry.source == source {
                    entry.generation = generation;
                    return Applied::Nothing;
                }
                // Reported by one more core relay: a claim more, whatever
                // order the reports come in.
                entry.shared = true;
                let list = others.entry(device.into()).or_default();
                if let Some(claim) = list.iter_mut().find(|claim| claim.source == source) {
                    claim.generation = generation;
                    return Applied::Nothing;
                }
                list.push(Claim { source, generation });
            }
            Some(entry) => {
                if entry.shared {
                    others.remove(device);
                }
                *entry = new;
            }
            None => {
                entries.insert(device.into(), new);
            }
        }
        Applied::Here
    }

    /// Whether a relay of this name tells its devices, itself or through
    /// another location server.
    pub(crate) fn tells(&self, name: &str) -> bool {
        self.relays
            .iter()
            .any(|relay| &*relay.name == name && relay.told != Told::ByNobody)
    }

    /// Whether `told` holds for any source.
    pub(crate) fn any(&self, told: Told) -> bool {
        self.relays.iter().any(|relay| relay.told == told)
    }
}

/// Takes a device out of its part, with every claim on it.
fn forget(entries: &mut NameMap<Box<[u8]>, Entry>, others: &mut Others, device: &[u8]) {
    if entries.remove(device).is_some_and(|entry| entry.shared) {
        others.remove(device);
    }
}

/// Being filled from another location server's table. A source that tells its
/// devices itself is believed over what the other server says of it, which
/// may be older.
impl Directory {
    /// A copy of the other server's table starts, or starts again: what the
    /// last one brought stays until this one is complete.
    pub(crate) fn copy_started(&mut self) {
        for relay in &mut self.relays {
            if matches!(relay.told, Told::ByCopy | Told::Before) {
                relay.told = Told::Before;
                relay.generation = relay.generation.wrapping_add(1);
            }
        }
    }

    /// The other server names a source that tells it its devices.
    pub(crate) fn copy_names(&mut self, source: u32) {
        let told = &mut self.relays[source as usize].told;
        if matches!(told, Told::ByNobody | Told::Before) {
            *told = Told::ByCopy;
        }
    }

    /// Applies one line of the other server's table, or a change of it.
    pub(crate) fn copy_line(&mut self, source: u32, change: &Change) -> Applied {
        if self.relays[source as usize].told == Told::ByCopy {
            return self.apply(source, change);
        }
        // The source tells this line itself, or has taken it back already.
        // But the device did connect there, so an older line is outdated.
        self.stats.changes += 1;
        let device = change.device.as_slice();
        let Part { entries, others } = &mut self.parts[part_of(device)];
        let older = entries
            .get(device)
            .is_some_and(|entry| entry.connect_count < change.connect_count);
        if !older || change.connect_count > self.count_limit {
            return Applied::Nothing;
        }
        forget(entries, others, device);
        Applied::Gone
    }

    /// The other server lost a source.
    pub(crate) fn copy_lost(&mut self, source: u32) {
        let told = &mut self.relays[source as usize].told;
        if *told == Told::ByCopy {
            *told = Told::ByNobody;
            self.drop_source(source);
        }
    }

    /// The copy is complete: what an earlier one brought and this one did
    /// not is gone.
    pub(crate) fn copy_ended(&mut self) {
        let relays = &self.relays;
        self.stats.dropped += drop_everywhere(
            &mut self.parts,
            |claim| {
                let source = &relays[claim.source as usize];
                match source.told {
                    Told::Before => true,
                    Told::ByCopy => claim.generation != source.generation,
                    _ => false,
                }
            },
            |_, _| {},
        );
        for relay in &mut self.relays {
            if relay.told == Told::Before {
                relay.told = Told::ByNobody;
            }
        }
    }
}

/// Filling another location server from this table.
impl Directory {
    /// The record that names a source.
    pub(crate) fn source(&self, source: u32) -> Record {
        let relay = &self.relays[source as usize];
        Record::Source {
            source,
            name: relay.name.clone(),
            core: relay.core,
        }
    }

    /// Names a source unless `named` says that was done: before the first
    /// record about it.
    pub(crate) fn name(&self, source: u32, named: &mut Vec<bool>, out: &mut Objects) {
        let at = source as usize;
        if named.len() <= at {
            named.resize(self.relays.len(), false);
        }
        if !std::mem::replace(&mut named[at], true) {
            let relay = &self.relays[at];
            put_source(&mut out.bytes, source, &relay.name, relay.core);
        }
    }

    /// Writes one portion of the table, from `part` on, as records, and
    /// returns the part to go on from. `named` has the sources named so far.
    pub(crate) fn portion(&self, part: usize, named: &mut Vec<bool>, out: &mut Objects) -> usize {
        let mut until = part;
        let mut lines = 0;
        while until < PARTS && lines < PORTION {
            lines += self.parts[until].entries.len();
            until += 1;
        }
        self.parts_until(part, until, named, out);
        until
    }

    /// Writes the parts from `part` until `until` as records. Those known at
    /// the start are named there, as one may have no line.
    pub(crate) fn parts_until(
        &self,
        part: usize,
        until: usize,
        named: &mut Vec<bool>,
        out: &mut Objects,
    ) {
        if part == 0 {
            named.clear();
            for (source, relay) in self.relays.iter().enumerate() {
                if relay.told != Told::ByNobody {
                    self.name(source as u32, named, out);
                }
            }
        }
        for Part { entries, others } in &self.parts[part..until] {
            for (device, entry) in entries {
                let further = entry.shared.then(|| &others[device]);
                let further = further.into_iter().flatten().map(|claim| claim.source);
                for source in std::iter::once(entry.source).chain(further) {
                    if out.open() >= MAX_PAYLOAD {
                        out.close();
                    }
                    self.name(source, named, out);
                    let at = (entry.relay != source)
                        .then(|| self.relays[entry.relay as usize].name.as_bytes());
                    let count = entry.connect_count;
                    put_line(&mut out.bytes, source, device, count, true, at);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn here(device: &str, count: u64) -> Change {
        Change {
            device: device.as_bytes().to_vec(),
            connect_count: count,
            here: true,
            at: None,
        }
    }

    fn gone(device: &str, count: u64) -> Change {
        Change {
            here: false,
            ..here(device, count)
        }
    }

    #[test]
    fn a_late_departure_from_the_old_relay_does_not_undo_the_move() {
        let mut directory = Directory::new();
        let a = directory.relay("a");
        let b = directory.relay("b");
        directory.apply(a, &here("4711", 1));
        directory.apply(b, &here("4711", 2));
        directory.apply(a, &gone("4711", 1));
        assert_eq!(&*directory.lookup(b"4711").unwrap().relay, "b");
        // An arrival with an older count, reported late, changes nothing.
        assert_eq!(directory.apply(a, &here("4711", 1)), Applied::Nothing);
        assert_eq!(&*directory.lookup(b"4711").unwrap().relay, "b");
        directory.apply(b, &gone("4711", 2));
        assert_eq!(directory.lookup(b"4711"), None);
    }

    /// A server that was not told of an arrival, as one that just started
    /// and is being filled, still hears the departure: the device was there
    /// later than the server knows, so what it knows is outdated.
    #[test]
    fn a_departure_newer_than_the_entry_takes_it_away() {
        let mut directory = Directory::new();
        let (first, second) = (directory.relay("c1"), directory.relay("c2"));
        directory.apply(first, &here("d1", 5));
        directory.apply(second, &gone("d1", 6));
        assert_eq!(directory.lookup(b"d1"), None);
        // A count the clock does not allow says nothing.
        directory.set_count_limit(100);
        directory.apply(first, &here("d1", 7));
        directory.apply(second, &gone("d1", 101));
        let found = directory.lookup(b"d1").unwrap();
        assert_eq!((&*found.relay, found.connect_count), ("c1", 7));
    }

    /// The clock is put back while a device is there: its own departure still
    /// counts, whatever the clock allows now.
    #[test]
    fn a_device_that_leaves_after_the_clock_was_put_back_is_gone() {
        let mut directory = Directory::new();
        let relay = directory.relay("c1");
        directory.apply(relay, &here("d1", 7));
        directory.set_count_limit(5);
        assert_eq!(directory.apply(relay, &gone("d1", 7)), Applied::Gone);
        assert_eq!(directory.lookup(b"d1"), None);
    }

    #[test]
    fn a_relay_below_moving_between_core_relays_keeps_its_devices_in_any_order() {
        let below = |device: &str, at: &str| Change {
            at: Some(at.as_bytes().to_vec()),
            ..here(device, 7)
        };
        let gone_below = |device: &str, at: &str| Change {
            here: false,
            ..below(device, at)
        };
        // The new core relay's report first, the old one's late, then the
        // old one lets go: the device stays at l3.
        let mut directory = Directory::new();
        let (c1, c3) = (directory.relay("c1"), directory.relay("c3"));
        directory.apply(c3, &below("4711", "l3"));
        directory.apply(c1, &below("4711", "l3"));
        directory.apply(c1, &gone_below("4711", "l3"));
        assert_eq!(&*directory.lookup(b"4711").unwrap().relay, "l3");
        // The other order too, and losing the old core relay.
        let mut directory = Directory::new();
        let (c1, c3) = (directory.relay("c1"), directory.relay("c3"));
        directory.apply(c1, &below("4711", "l3"));
        directory.apply(c3, &below("4711", "l3"));
        directory.relay_lost(c1);
        assert_eq!(&*directory.lookup(b"4711").unwrap().relay, "l3");
        // Once the last report lets go, it goes.
        directory.apply(c3, &gone_below("4711", "l3"));
        assert_eq!(directory.lookup(b"4711"), None);
        // A snapshot of one core relay without it keeps the other's claim.
        let mut directory = Directory::new();
        let (c1, c3) = (directory.relay("c1"), directory.relay("c3"));
        directory.apply(c1, &below("4711", "l3"));
        directory.apply(c3, &below("4711", "l3"));
        directory.snapshot_started(c3);
        directory.snapshot_ended(c3, |_, _, _| {});
        assert_eq!(&*directory.lookup(b"4711").unwrap().relay, "l3");
        directory.snapshot_started(c1);
        directory.snapshot_ended(c1, |_, _, _| {});
        assert_eq!(directory.lookup(b"4711"), None);
    }

    #[test]
    fn a_count_ahead_of_the_clock_is_refused_and_cannot_take_a_device() {
        let mut directory = Directory::new();
        let a = directory.relay("a");
        let b = directory.relay("b");
        directory.set_count_limit(1_000);
        assert_eq!(directory.apply(a, &here("4711", 900)), Applied::Here);
        // A huge count would win for good; it is refused.
        assert_eq!(
            directory.apply(b, &here("4711", u64::MAX)),
            Applied::Nothing
        );
        assert_eq!(&*directory.lookup(b"4711").unwrap().relay, "a");
        assert_eq!(directory.stats().counts_ahead, 1);
        // Within the limit, the higher count still wins.
        assert_eq!(directory.apply(b, &here("4711", 1_000)), Applied::Here);
        assert_eq!(&*directory.lookup(b"4711").unwrap().relay, "b");
    }

    #[test]
    fn a_snapshot_drops_the_devices_it_does_not_confirm() {
        let mut directory = Directory::new();
        let a = directory.relay("a");
        let b = directory.relay("b");
        directory.apply(a, &here("1", 1));
        directory.apply(a, &here("2", 1));
        directory.apply(b, &here("3", 1));
        directory.snapshot_started(a);
        directory.apply(a, &here("2", 1));
        directory.snapshot_ended(a, |_, _, _| {});
        assert_eq!(directory.lookup(b"1"), None);
        assert!(directory.lookup(b"2").is_some());
        assert!(
            directory.lookup(b"3").is_some(),
            "another relay's device stays"
        );
        directory.relay_lost(b);
        assert_eq!(directory.lookup(b"3"), None);
    }

    #[test]
    fn a_core_relay_reports_its_subtree_and_takes_it_along() {
        let mut directory = Directory::new();
        let core = directory.relay("c1");
        let below = |device: &str, at: &str| Change {
            at: Some(at.as_bytes().to_vec()),
            ..here(device, 1)
        };
        directory.apply(core, &below("4711", "l2"));
        directory.apply(core, &below("relay:l2", "c1"));
        directory.apply(core, &here("4712", 1));
        assert_eq!(&*directory.lookup(b"4711").unwrap().relay, "l2");
        assert_eq!(&*directory.lookup(b"4712").unwrap().relay, "c1");
        // A departure must come from the same report and relay.
        let other = directory.relay("c2");
        directory.apply(
            other,
            &Change {
                here: false,
                ..below("4711", "l2")
            },
        );
        assert_eq!(&*directory.lookup(b"4711").unwrap().relay, "l2");
        // A new snapshot of c1 without 4711 drops it, though it is at l2.
        directory.snapshot_started(core);
        directory.apply(core, &here("4712", 1));
        directory.snapshot_ended(core, |_, _, _| {});
        assert_eq!(directory.lookup(b"4711"), None);
        assert!(directory.lookup(b"4712").is_some());
        // Losing c1 drops everything it reported.
        directory.apply(core, &below("4711", "l2"));
        directory.relay_lost(core);
        assert_eq!(directory.stats().devices, 0);
    }
}
