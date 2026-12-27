//! The table of where every device is, as a location server keeps it. No
//! I/O: [`crate::LocationServer`] feeds it from the relays of its region,
//! from the location servers of the others, and while it is being filled from
//! another one of its own.

use crate::addresses::Addresses;
use crate::hash::{part_of, PARTS};
use crate::records::{put_line, put_record, put_source, Has, Record};
use crate::track::Objects;
use crate::{Change, NameMap, MAX_PAYLOAD, PORTION};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

/// How long a device of another region is last known for, once nobody there
/// tells of its relay any more.
pub(crate) const KEEP: Duration = Duration::from_secs(86_400);

/// Where a device was last seen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The relay's name.
    pub relay: Rc<str>,
    pub connect_count: u64,
    /// The relay's core that reported the device, on a relay server with
    /// a relay per core.
    pub core: Option<u8>,
    /// Where the relay takes connections, if it is a core relay.
    pub addresses: Arc<Addresses>,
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

// Measured on 64 bits; a 32-bit build is smaller and only checked not to
// grow past it.
#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<(Box<[u8]>, Entry)>() == 40);
#[cfg(not(target_pointer_width = "64"))]
const _: () = assert!(size_of::<(Box<[u8]>, Entry)>() <= 40);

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

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Part>() == 64);
#[cfg(not(target_pointer_width = "64"))]
const _: () = assert!(size_of::<Part>() <= 64);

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
    /// A location server of the source's own region, which is another than
    /// this one's, and does not have all its lines itself yet.
    RegionSoon,
    /// A location server of the source's own region, another than this one's.
    ByRegion,
    /// Nobody now. What a server of its region told stays until then, unless
    /// that region tells again: only the way to it may be cut.
    LastKnown { until: Instant },
}

struct RelayState {
    name: Rc<str>,
    /// The core that reports, for a relay server with a relay per core:
    /// each core is a source of its own.
    core: Option<u8>,
    told: Told,
    generation: u32,
    /// The number of its last snapshot here, counted over all relays.
    began: u64,
    addresses: Arc<Addresses>,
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
    /// The relays' numbers, by their names.
    numbers: NameMap<Box<[u8]>, u32>,
    stats: DirectoryStats,
    /// The highest connect count accepted; set from the clock.
    count_limit: u64,
}

impl Default for Directory {
    fn default() -> Directory {
        Directory {
            parts: (0..PARTS).map(|_| Part::default()).collect(),
            relays: Vec::new(),
            numbers: NameMap::default(),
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
        let of_core;
        let key = match core {
            None => name.as_bytes(),
            // No name has this byte: names are UTF-8.
            Some(core) => {
                of_core = [name.as_bytes(), &[0xFF, core]].concat();
                &of_core
            }
        };
        if let Some(&number) = self.numbers.get(key) {
            return number;
        }
        let number = self.relays.len() as u32;
        self.numbers.insert(key.into(), number);
        self.relays.push(RelayState {
            name: name.into(),
            core,
            told: Told::ByNobody,
            generation: 0,
            began: 0,
            addresses: Arc::default(),
        });
        number
    }

    pub fn lookup(&self, device: &[u8]) -> Option<Found> {
        let entry = self.parts[part_of(device)].entries.get(device)?;
        let relay = &self.relays[entry.relay as usize];
        Some(Found {
            relay: relay.name.clone(),
            connect_count: entry.connect_count,
            core: relay.core,
            addresses: relay.addresses.clone(),
        })
    }

    /// A relay that pushes here says where it takes connections. Returns
    /// whether that changed.
    pub(crate) fn server(&mut self, relay: u32, addresses: &Arc<Addresses>) -> bool {
        let known = &mut self.relays[relay as usize].addresses;
        let changed = known != addresses;
        if changed {
            *known = addresses.clone();
        }
        changed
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
        state.began = self.stats.snapshots;
        let new = !matches!(state.told, Told::Soon | Told::ByItself);
        if new {
            state.told = Told::Soon;
        }
        new
    }

    /// The relay's snapshot is complete: its devices that the snapshot did
    /// not confirm are gone. `left` is told of each: its name, its connect
    /// count, and the relay it was at if that is another one. Returns whether
    /// it is the relay's first since it tells its devices itself.
    pub fn snapshot_ended(
        &mut self,
        relay: u32,
        mut left: impl FnMut(&[u8], u64, Option<&str>),
    ) -> bool {
        let relays = &mut self.relays;
        let told = std::mem::replace(&mut relays[relay as usize].told, Told::ByItself);
        let generation = relays[relay as usize].generation;
        self.stats.dropped += drop_everywhere(
            &mut self.parts,
            |claim| claim.source == relay && claim.generation != generation,
            |device, entry| {
                let at = (entry.relay != relay).then(|| &*relays[entry.relay as usize].name);
                left(device, entry.connect_count, at);
            },
        );
        told != Told::ByItself
    }

    /// The relay is lost: none of the devices it reported can be reached
    /// through it. What only another location server told of it stays.
    /// Returns whether the relay told its devices itself until now.
    pub fn relay_lost(&mut self, relay: u32) -> bool {
        let told = self.relays[relay as usize].told;
        if !matches!(told, Told::ByNobody | Told::Soon | Told::ByItself) {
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
        let RelayState {
            generation, told, ..
        } = self.relays[source as usize];
        // Another region's servers hear of a relay once it pushes here, so
        // every line of its first snapshot is news to them, also one known
        // here from elsewhere.
        let confirmed = if told == Told::Soon {
            Applied::Here
        } else {
            Applied::Nothing
        };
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
                    return confirmed;
                }
                // Reported by one more core relay: a claim more, whatever
                // order the reports come in.
                entry.shared = true;
                let list = others.entry(device.into()).or_default();
                if let Some(claim) = list.iter_mut().find(|claim| claim.source == source) {
                    claim.generation = generation;
                    return confirmed;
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

    /// The other server names a source that tells it its devices, or one of
    /// another region: what it has of that one is last known here.
    pub(crate) fn copy_names(&mut self, source: u32, has: Has, now: Instant) {
        let told = &mut self.relays[source as usize].told;
        if matches!(told, Told::ByNobody | Told::Before | Told::LastKnown { .. }) {
            *told = match has {
                Has::All | Has::Part => Told::ByCopy,
                Has::Heard(keep) => {
                    let keep = Duration::from_secs(keep.into()).min(KEEP);
                    Told::LastKnown { until: now + keep }
                }
            };
        }
    }

    /// The other server says where a source takes connections: not believed
    /// over the source itself.
    pub(crate) fn copy_server(&mut self, source: u32, addresses: Arc<Addresses>) {
        let relay = &mut self.relays[source as usize];
        if matches!(relay.told, Told::ByCopy | Told::LastKnown { .. }) {
            relay.addresses = addresses;
        }
    }

    /// Applies one line of the other server's table, or a change of it.
    pub(crate) fn copy_line(&mut self, source: u32, change: &Change) -> Applied {
        if matches!(
            self.relays[source as usize].told,
            Told::ByCopy | Told::LastKnown { .. }
        ) {
            return self.apply(source, change);
        }
        // The source tells this line itself, here or to a server of its own
        // region that this one follows, or has taken it back already.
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

/// The sources one location server of another region tells of, by their
/// numbers here.
#[derive(Default)]
pub(crate) struct Region {
    told: Vec<InRegion>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum InRegion {
    #[default]
    No,
    /// Not named again yet since it began to tell all it has once more.
    Before,
    Yes,
    /// It tells what it last knew of it, nobody here having known it.
    LastKnown,
}

impl Region {
    /// It begins to tell all it has, or begins again.
    pub(crate) fn started(&mut self) {
        for told in &mut self.told {
            *told = match told {
                InRegion::Yes | InRegion::Before => InRegion::Before,
                InRegion::No | InRegion::LastKnown => InRegion::No,
            };
        }
    }

    fn of(&self, source: u32) -> InRegion {
        self.told.get(source as usize).copied().unwrap_or_default()
    }
}

/// Being told by a location server of another region what its own relays
/// have. Nothing is dropped because someone was lost there: it stays as last
/// known until the device connects elsewhere or its relay is told of again.
/// The other server also tells what it last knew of relays nobody tells it
/// of, as those of a region whose servers have all just started: that is
/// taken where nothing is known of the relay.
impl Directory {
    /// The other server names a source, all of whose lines follow. They are
    /// not taken if another region tells of it already, or it pushes here
    /// itself. Returns false if that should not be, as both regions have it:
    /// what one only last knew of it is no such case.
    pub(crate) fn region_names(
        &mut self,
        region: &mut Region,
        source: u32,
        has: Has,
        now: Instant,
    ) -> bool {
        let tells = self.tells_of(region, source);
        let relay = &mut self.relays[source as usize];
        let (told, as_what) = match has {
            Has::All => (Told::ByRegion, InRegion::Yes),
            Has::Part => (Told::RegionSoon, InRegion::Yes),
            Has::Heard(keep) => {
                let keep = Duration::from_secs(keep.into()).min(KEEP);
                (Told::LastKnown { until: now + keep }, InRegion::LastKnown)
            }
        };
        let free = match relay.told {
            Told::ByNobody => true,
            Told::LastKnown { .. } => as_what == InRegion::Yes,
            _ => tells && as_what == InRegion::Yes,
        };
        if free {
            relay.generation = relay.generation.wrapping_add(1);
            relay.told = told;
            let at = source as usize;
            if region.told.len() <= at {
                region.told.resize(at + 1, InRegion::No);
            }
            region.told[at] = as_what;
        }
        free || as_what == InRegion::LastKnown
    }

    /// Applies one line of the other server's, or a change of it.
    pub(crate) fn region_line(&mut self, region: &Region, source: u32, change: &Change) -> Applied {
        if !self.heard_of(region, source) {
            return Applied::Nothing;
        }
        self.apply(source, change)
    }

    /// The other server says where a source takes connections.
    pub(crate) fn region_server(
        &mut self,
        region: &Region,
        source: u32,
        addresses: Arc<Addresses>,
    ) {
        if self.heard_of(region, source) {
            self.relays[source as usize].addresses = addresses;
        }
    }

    /// Whether what that server says of a source is taken: it is the one to
    /// tell of it, or last knew of it what nobody here did.
    fn heard_of(&self, region: &Region, source: u32) -> bool {
        self.tells_of(region, source)
            || region.of(source) == InRegion::LastKnown
                && matches!(self.relays[source as usize].told, Told::LastKnown { .. })
    }

    /// Whether that server is the one to tell of a source: it named it, and
    /// the source has not begun to push here itself since.
    fn tells_of(&self, region: &Region, source: u32) -> bool {
        matches!(region.of(source), InRegion::Before | InRegion::Yes)
            && matches!(
                self.relays[source as usize].told,
                Told::RegionSoon | Told::ByRegion
            )
    }

    /// The other server has all lines of a source now, and has sent them
    /// unless it is still `telling` all it has.
    pub(crate) fn region_whole(&mut self, region: &Region, source: u32, telling: bool) {
        if !self.tells_of(region, source) {
            return;
        }
        let relay = &mut self.relays[source as usize];
        relay.told = Told::ByRegion;
        let generation = relay.generation;
        if !telling {
            self.stats.dropped += drop_everywhere(
                &mut self.parts,
                |claim| claim.source == source && claim.generation != generation,
                |_, _| {},
            );
        }
    }

    /// Nobody tells of a source of another region any more.
    pub(crate) fn region_lost(&mut self, region: &mut Region, source: u32, now: Instant) {
        if self.tells_of(region, source) {
            self.relays[source as usize].told = Told::LastKnown { until: now + KEEP };
        }
        if let Some(told) = region.told.get_mut(source as usize) {
            *told = InRegion::No;
        }
    }

    /// The other server has told all it has: of each source it has whole, a
    /// device it did not confirm is gone, and a source it did not name is
    /// lost there.
    pub(crate) fn region_told(&mut self, region: &mut Region, now: Instant) {
        for source in 0..region.told.len() as u32 {
            if region.of(source) == InRegion::Before {
                self.region_lost(region, source, now);
            }
        }
        let relays = &self.relays;
        self.stats.dropped += drop_everywhere(
            &mut self.parts,
            |claim| {
                let source = &relays[claim.source as usize];
                source.told == Told::ByRegion
                    && claim.generation != source.generation
                    && region.of(claim.source) == InRegion::Yes
            },
            |_, _| {},
        );
    }

    /// The other server is gone, with all it told of.
    pub(crate) fn region_gone(&mut self, mut region: Region, now: Instant) {
        for source in 0..region.told.len() as u32 {
            self.region_lost(&mut region, source, now);
        }
    }

    /// Forgets what was last known for long enough.
    pub(crate) fn forget_last_known(&mut self, now: Instant) {
        let over = |told: Told| matches!(told, Told::LastKnown { until } if until <= now);
        if !self.relays.iter().any(|relay| over(relay.told)) {
            return;
        }
        let relays = &self.relays;
        self.stats.dropped += drop_everywhere(
            &mut self.parts,
            |claim| over(relays[claim.source as usize].told),
            |_, _| {},
        );
        for relay in &mut self.relays {
            if over(relay.told) {
                relay.told = Told::ByNobody;
            }
        }
    }
}

/// What of the table another location server is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scope {
    /// All of it: to a server of this region that starts.
    Whole,
    /// What the relays that push here have, and what was last known of relays
    /// nobody tells of: to a server of another region.
    Own,
}

impl RelayState {
    /// Whether another server is given its lines.
    fn within(&self, scope: Scope) -> bool {
        match scope {
            Scope::Whole => self.told != Told::ByNobody,
            Scope::Own => matches!(
                self.told,
                Told::Soon | Told::ByItself | Told::LastKnown { .. }
            ),
        }
    }

    /// What this server has of its lines, for another one.
    fn has(&self) -> Has {
        match self.told {
            Told::ByItself | Told::ByCopy | Told::Before => Has::All,
            Told::Soon | Told::ByNobody => Has::Part,
            Told::RegionSoon | Told::ByRegion => Has::Heard(KEEP.as_secs() as u32),
            Told::LastKnown { until } => {
                let left = until.saturating_duration_since(Instant::now());
                Has::Heard(left.min(KEEP).as_secs() as u32)
            }
        }
    }
}

/// Telling another location server from this table.
impl Directory {
    /// The record that names a source.
    pub(crate) fn source(&self, source: u32) -> Record {
        let relay = &self.relays[source as usize];
        Record::Source {
            source,
            name: relay.name.clone(),
            core: relay.core,
            has: relay.has(),
        }
    }

    /// The record that says where a source takes connections.
    pub(crate) fn server_of(&self, source: u32) -> Record {
        let addresses = self.relays[source as usize].addresses.clone();
        Record::Server { source, addresses }
    }

    /// The core relays of every region, each once however many of its cores
    /// tell, with where it is reached, as the core said whose snapshot began
    /// last, and whether it is another region's. One that died and is back
    /// with other cores has both here until its silence is noticed. One of
    /// another region that is only last known is left out.
    pub(crate) fn core_relays(&self) -> impl Iterator<Item = (&str, &Addresses, bool)> {
        let mut relays: Vec<(&RelayState, bool)> = Vec::new();
        let mut places = HashMap::new();
        for relay in &self.relays {
            let elsewhere = match relay.told {
                Told::ByItself | Told::Soon | Told::ByCopy | Told::Before => false,
                Told::ByRegion | Told::RegionSoon => true,
                Told::ByNobody | Told::LastKnown { .. } => continue,
            };
            let place = *places.entry(&*relay.name).or_insert(relays.len());
            match relays.get_mut(place) {
                Some((named, _)) if named.began >= relay.began => {}
                Some(named) => *named = (relay, elsewhere),
                None => relays.push((relay, elsewhere)),
            }
        }
        let named = relays.into_iter();
        named.map(|(relay, elsewhere)| (&*relay.name, &*relay.addresses, elsewhere))
    }

    /// Says where a source takes connections: to another region what is
    /// meant for it.
    pub(crate) fn put_server(&self, scope: Scope, source: u32, out: &mut Objects) {
        let addresses = &self.relays[source as usize].addresses;
        let addresses = match scope {
            Scope::Whole => addresses.clone(),
            Scope::Own => Arc::new(addresses.elsewhere()),
        };
        put_record(&mut out.bytes, &Record::Server { source, addresses });
    }

    /// Names a source, with where it takes connections, unless `named` says
    /// that was done: before the first record about it.
    pub(crate) fn name(&self, scope: Scope, source: u32, named: &mut Vec<bool>, out: &mut Objects) {
        let at = source as usize;
        if named.len() <= at {
            named.resize(self.relays.len(), false);
        }
        if !std::mem::replace(&mut named[at], true) {
            let relay = &self.relays[at];
            put_source(&mut out.bytes, source, &relay.name, relay.core, relay.has());
            self.put_server(scope, source, out);
        }
    }

    /// Writes one portion of the table, from `part` on, as records, and
    /// returns the part to go on from. `named` has the sources named so far.
    pub(crate) fn portion(
        &self,
        scope: Scope,
        part: usize,
        named: &mut Vec<bool>,
        out: &mut Objects,
    ) -> usize {
        let mut until = part;
        let mut lines = 0;
        while until < PARTS && lines < PORTION {
            lines += self.parts[until].entries.len();
            until += 1;
        }
        self.parts_until(scope, part, until, named, out);
        until
    }

    /// Writes the parts from `part` until `until` as records. Those known at
    /// the start are named there, as one may have no line.
    pub(crate) fn parts_until(
        &self,
        scope: Scope,
        part: usize,
        until: usize,
        named: &mut Vec<bool>,
        out: &mut Objects,
    ) {
        if part == 0 {
            named.clear();
            for (source, relay) in self.relays.iter().enumerate() {
                if relay.within(scope) {
                    self.name(scope, source as u32, named, out);
                }
            }
        }
        for Part { entries, others } in &self.parts[part..until] {
            for (device, entry) in entries {
                let further = entry.shared.then(|| &others[device]);
                let further = further.into_iter().flatten().map(|claim| claim.source);
                for source in std::iter::once(entry.source).chain(further) {
                    if !self.relays[source as usize].within(scope) {
                        continue;
                    }
                    if out.open() >= MAX_PAYLOAD {
                        out.close();
                    }
                    self.name(scope, source, named, out);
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

    /// A relay known from another region begins to push here: those who
    /// follow this server are told each of its lines, as they hear of it for
    /// the first time.
    #[test]
    fn a_relay_that_pushes_here_at_last_is_news_line_by_line() {
        let mut directory = Directory::new();
        let source = directory.relay("w1");
        let now = Instant::now();
        directory.copy_names(source, Has::Heard(100), now);
        assert_eq!(directory.copy_line(source, &here("4711", 1)), Applied::Here);
        assert!(directory.snapshot_started(source));
        assert_eq!(directory.apply(source, &here("4711", 1)), Applied::Here);
        assert!(directory.snapshot_ended(source, |_, _, _| {}));
        assert!(!directory.snapshot_started(source));
        assert_eq!(directory.apply(source, &here("4711", 1)), Applied::Nothing);
        assert!(!directory.snapshot_ended(source, |_, _, _| {}));
    }

    /// What was last known goes after a day, or after what was left of it at
    /// the server that passed it on. Nothing else does.
    #[test]
    fn what_was_last_known_is_forgotten_after_a_day() {
        let mut directory = Directory::new();
        let now = Instant::now();
        let seconds = |seconds| now + Duration::from_secs(seconds);
        let [own, lost, passed_on] = ["e1", "w1", "s1"].map(|name| directory.relay(name));
        directory.snapshot_started(own);
        directory.apply(own, &here("1", 1));
        directory.snapshot_ended(own, |_, _, _| {});
        let mut region = Region::default();
        assert!(directory.region_names(&mut region, lost, Has::All, now));
        directory.region_line(&region, lost, &here("2", 1));
        directory.region_told(&mut region, now);
        directory.copy_names(passed_on, Has::Heard(100), now);
        directory.copy_line(passed_on, &here("3", 1));
        let left = |directory: &mut Directory, at| {
            directory.forget_last_known(at);
            ["1", "2", "3"].map(|device| directory.lookup(device.as_bytes()).is_some())
        };
        assert_eq!(left(&mut directory, seconds(99)), [true, true, true]);
        assert_eq!(left(&mut directory, seconds(100)), [true, true, false]);
        directory.region_gone(region, seconds(200));
        assert_eq!(left(&mut directory, seconds(86_599)), [true, true, false]);
        assert_eq!(left(&mut directory, seconds(86_600)), [true, false, false]);
        assert_eq!(left(&mut directory, seconds(200_000)), [true, false, false]);
    }

    /// Two regions tell of their relays at the same time. The end of what
    /// one tells takes away nothing of the other, which is not through.
    #[test]
    fn a_region_that_has_told_all_takes_nothing_from_another() {
        let mut directory = Directory::new();
        let now = Instant::now();
        let [west, south] = ["w1", "s1"].map(|name| directory.relay(name));
        let mut regions = [Region::default(), Region::default()];
        for (region, source, device) in [(0, west, "1"), (1, south, "2")] {
            let region = &mut regions[region];
            assert!(directory.region_names(region, source, Has::All, now));
            directory.region_line(region, source, &here(device, 1));
            directory.region_told(region, now);
        }
        let [west_tells, south_tells] = &mut regions;
        // Both begin again; the west is through, with nothing.
        south_tells.started();
        assert!(directory.region_names(south_tells, south, Has::All, now));
        west_tells.started();
        assert!(directory.region_names(west_tells, west, Has::All, now));
        directory.region_told(west_tells, now);
        assert_eq!(directory.lookup(b"1"), None);
        assert!(directory.lookup(b"2").is_some());
        directory.region_told(south_tells, now);
        assert_eq!(directory.lookup(b"2"), None);
    }

    /// Two regions tell of a relay of the same name: the first is believed,
    /// for as long as it tells of it.
    #[test]
    fn of_two_regions_with_one_relay_the_first_is_believed() {
        let mut directory = Directory::new();
        let now = Instant::now();
        let relay = directory.relay("c1");
        let [mut west, mut south] = [Region::default(), Region::default()];
        assert!(directory.region_names(&mut west, relay, Has::All, now));
        directory.region_line(&west, relay, &here("1", 1));
        directory.region_told(&mut west, now);
        assert!(!directory.region_names(&mut south, relay, Has::All, now));
        assert_eq!(
            directory.region_line(&south, relay, &here("2", 1)),
            Applied::Nothing
        );
        directory.region_told(&mut south, now);
        directory.region_gone(south, now);
        assert!(directory.lookup(b"1").is_some());
        assert_eq!(directory.lookup(b"2"), None);
        directory.region_gone(west, now);
        let mut south = Region::default();
        assert!(directory.region_names(&mut south, relay, Has::All, now));
        assert_eq!(
            directory.region_line(&south, relay, &here("2", 1)),
            Applied::Here
        );
    }

    /// A server of another region that was too far behind to be told that a
    /// relay was lost there, and is told everything again, does not hear of
    /// the relay: it is last known from then on, not told of for ever.
    #[test]
    fn a_relay_not_named_again_is_last_known() {
        let mut directory = Directory::new();
        let now = Instant::now();
        let west = directory.relay("w1");
        let mut region = Region::default();
        assert!(directory.region_names(&mut region, west, Has::All, now));
        directory.region_line(&region, west, &here("1", 1));
        directory.region_told(&mut region, now);
        region.started();
        directory.region_told(&mut region, now);
        assert!(directory.lookup(b"1").is_some());
        assert!(matches!(
            directory.relays[west as usize].told,
            Told::LastKnown { .. }
        ));
        directory.forget_last_known(now + KEEP);
        assert_eq!(directory.lookup(b"1"), None);
    }

    /// What this server last knew of a relay is not mixed with what another
    /// one did: it may know of a device that it is gone.
    #[test]
    fn what_is_last_known_here_counts_over_what_another_last_knew() {
        let mut directory = Directory::new();
        let now = Instant::now();
        let west = directory.relay("w1");
        let mut region = Region::default();
        assert!(directory.region_names(&mut region, west, Has::All, now));
        directory.region_line(&region, west, &here("1", 1));
        directory.region_line(&region, west, &gone("1", 1));
        directory.region_gone(region, now);
        let mut other = Region::default();
        directory.region_names(&mut other, west, Has::Heard(100), now);
        directory.region_line(&other, west, &here("1", 1));
        directory.region_told(&mut other, now);
        assert_eq!(directory.lookup(b"1"), None);
        // Its region's word does.
        assert!(directory.region_names(&mut other, west, Has::Part, now));
        directory.region_line(&other, west, &here("1", 1));
        assert!(directory.lookup(b"1").is_some());
    }
}
