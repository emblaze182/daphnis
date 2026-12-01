//! The table of where every device is, as a location server keeps it. No
//! I/O: [`crate::follow`] feeds it from the relays.

use crate::Change;
use crate::NameMap;
use std::collections::HashMap;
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
    /// Other core relays report the same, in [`Directory::others`]: the
    /// device at the same relay with the same count. While a relay below
    /// moves from one core relay to another, both report its devices for
    /// a moment, in any order; the entry stays until the last of them
    /// lets go of it. Rare, so kept aside: the flag fits in the entry's
    /// padding.
    shared: bool,
}

/// One more report of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Claim {
    source: u32,
    generation: u32,
}

type Others = HashMap<Box<[u8]>, Vec<Claim>>;

/// Drops the claims `gone` picks from a device's entry. Returns false
/// when none is left.
fn drop_claims(
    entry: &mut Entry,
    others: &mut Others,
    device: &[u8],
    gone: impl Fn(Claim) -> bool,
) -> bool {
    let main = Claim {
        source: entry.source,
        generation: entry.generation,
    };
    if !entry.shared {
        return !gone(main);
    }
    let Some(list) = others.get_mut(device) else {
        entry.shared = false;
        return !gone(main);
    };
    list.retain(|claim| !gone(*claim));
    if gone(main) {
        let Some(next) = list.pop() else {
            others.remove(device);
            entry.shared = false;
            return false;
        };
        entry.source = next.source;
        entry.generation = next.generation;
    }
    if list.is_empty() {
        others.remove(device);
        entry.shared = false;
    }
    true
}

/// Adds or renews the claim of `source` on a device's entry.
fn claim(entry: &mut Entry, others: &mut Others, device: &[u8], source: u32, generation: u32) {
    if entry.source == source {
        entry.generation = generation;
        return;
    }
    let list = others.entry(device.into()).or_default();
    entry.shared = true;
    match list.iter_mut().find(|claim| claim.source == source) {
        Some(claim) => claim.generation = generation,
        None => list.push(Claim { source, generation }),
    }
}

struct RelayState {
    name: Rc<str>,
    /// The core that reports, for a relay server with a relay per core:
    /// each core is a source of its own.
    core: Option<u8>,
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
    /// Departures ignored because the device had moved on.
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

/// Every device's last known relay. The higher connect count wins, so a
/// late departure from an old relay cannot undo a newer arrival.
pub struct Directory {
    entries: NameMap<Box<[u8]>, Entry>,
    /// The further claims of shared entries.
    others: Others,
    relays: Vec<RelayState>,
    stats: DirectoryStats,
    /// The highest connect count accepted; set from the clock.
    count_limit: u64,
}

impl Default for Directory {
    fn default() -> Directory {
        Directory {
            entries: NameMap::default(),
            others: Others::new(),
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
            generation: 0,
        });
        (self.relays.len() - 1) as u32
    }

    pub fn lookup(&self, device: &[u8]) -> Option<Found> {
        self.entries.get(device).map(|entry| {
            let relay = &self.relays[entry.relay as usize];
            Found {
                relay: relay.name.clone(),
                connect_count: entry.connect_count,
                core: relay.core,
            }
        })
    }

    pub fn stats(&self) -> DirectoryStats {
        DirectoryStats {
            devices: self.entries.len() as u64,
            ..self.stats
        }
    }

    /// A relay starts a new snapshot: entries it confirms from now on
    /// belong to the new generation.
    pub fn snapshot_started(&mut self, relay: u32) {
        let state = &mut self.relays[relay as usize];
        state.generation = state.generation.wrapping_add(1);
        self.stats.snapshots += 1;
    }

    /// The relay's snapshot is complete: its devices that the snapshot did
    /// not confirm are gone.
    pub fn snapshot_ended(&mut self, relay: u32) {
        let generation = self.relays[relay as usize].generation;
        let before = self.entries.len();
        let others = &mut self.others;
        self.entries.retain(|device, entry| {
            drop_claims(entry, others, device, |claim| {
                claim.source == relay && claim.generation != generation
            })
        });
        self.stats.dropped += (before - self.entries.len()) as u64;
    }

    /// The relay is lost: none of the devices it reported can be reached
    /// through it.
    pub fn relay_lost(&mut self, relay: u32) {
        let before = self.entries.len();
        let others = &mut self.others;
        self.entries.retain(|device, entry| {
            drop_claims(entry, others, device, |claim| claim.source == relay)
        });
        self.stats.dropped += (before - self.entries.len()) as u64;
    }

    /// Applies one arrival or departure reported by a relay, `source`.
    /// The device is at the relay the change names, or at `source` itself.
    /// Returns true when the device is now known to be there.
    pub fn apply(&mut self, source: u32, change: &Change) -> bool {
        self.stats.changes += 1;
        let generation = self.relays[source as usize].generation;
        let relay = match &change.at {
            Some(at) => self.relay(&String::from_utf8_lossy(at)),
            None => source,
        };
        let new = Entry {
            connect_count: change.connect_count,
            relay,
            source,
            generation,
            shared: false,
        };
        if !change.here {
            // Only the reporting relay's own claim goes; another core
            // relay may still report the device there.
            let device = change.device.as_slice();
            let left = match self.entries.get_mut(device) {
                Some(entry)
                    if entry.relay == relay && entry.connect_count == change.connect_count =>
                {
                    let claimed = entry.source == source
                        || (entry.shared
                            && self.others.get(device).is_some_and(|list| {
                                list.iter().any(|claim| claim.source == source)
                            }));
                    claimed.then(|| {
                        drop_claims(entry, &mut self.others, device, |claim| {
                            claim.source == source
                        })
                    })
                }
                _ => None,
            };
            match left {
                Some(false) => {
                    self.entries.remove(change.device.as_slice());
                }
                Some(true) => {}
                None => self.stats.departures_ignored += 1,
            }
            return false;
        }
        if change.connect_count > self.count_limit {
            self.stats.counts_ahead += 1;
            return false;
        }
        match self.entries.get_mut(change.device.as_slice()) {
            Some(entry) if entry.connect_count > change.connect_count => {
                self.stats.older_ignored += 1;
                false
            }
            // The same device at the same relay, reported by one more core
            // relay: a claim more, whatever order the reports come in.
            Some(entry) if entry.connect_count == change.connect_count && entry.relay == relay => {
                claim(entry, &mut self.others, &change.device, source, generation);
                true
            }
            Some(entry) => {
                if entry.shared {
                    self.others.remove(change.device.as_slice());
                }
                *entry = new;
                true
            }
            None => {
                self.entries
                    .insert(change.device.clone().into_boxed_slice(), new);
                true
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
        assert!(!directory.apply(a, &here("4711", 1)));
        assert_eq!(&*directory.lookup(b"4711").unwrap().relay, "b");
        directory.apply(b, &gone("4711", 2));
        assert_eq!(directory.lookup(b"4711"), None);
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
        directory.snapshot_ended(c3);
        assert_eq!(&*directory.lookup(b"4711").unwrap().relay, "l3");
        directory.snapshot_started(c1);
        directory.snapshot_ended(c1);
        assert_eq!(directory.lookup(b"4711"), None);
    }

    #[test]
    fn a_count_ahead_of_the_clock_is_refused_and_cannot_take_a_device() {
        let mut directory = Directory::new();
        let a = directory.relay("a");
        let b = directory.relay("b");
        directory.set_count_limit(1_000);
        assert!(directory.apply(a, &here("4711", 900)));
        // A huge count would win for good; it is refused.
        assert!(!directory.apply(b, &here("4711", u64::MAX)));
        assert_eq!(&*directory.lookup(b"4711").unwrap().relay, "a");
        assert_eq!(directory.stats().counts_ahead, 1);
        // Within the limit, the higher count still wins.
        assert!(directory.apply(b, &here("4711", 1_000)));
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
        directory.snapshot_ended(a);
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
        directory.snapshot_ended(core);
        assert_eq!(directory.lookup(b"4711"), None);
        assert!(directory.lookup(b"4712").is_some());
        // Losing c1 drops everything it reported.
        directory.apply(core, &below("4711", "l2"));
        directory.relay_lost(core);
        assert_eq!(directory.stats().devices, 0);
    }
}
