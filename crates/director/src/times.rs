//! Round-trip times by network, which each relay core reports to every
//! director, and which the director keeps to choose by.
//!
//! A core groups its connections by network, the address with the bits
//! beyond the network's size cleared (`/16` for IPv4 and `/32` for IPv6 by
//! default), and gives for each the number of connections and the least
//! and the median round-trip time, QUIC's own smoothed figure of each
//! connection. It publishes them on `.director/times` (with its core's
//! number when the relay runs several): every `--times-full-every` seconds
//! the whole list, at most `--times-networks` networks, those with the
//! most connections; in between, every `--times-every` seconds, only the
//! networks that changed. A network missing from a whole list is
//! forgotten for that core.
//!
//! An object is a list of fields as in the state ([`crate::state`]):
//! whether it is a whole list (0x02), and each network (0x01): its family
//! (4 or 6), its address, its size in bits, then the connections, the
//! least and the median time in microseconds, as variable-length integers.
//! A network with no connections in a list of changes is gone.

use moqt_quic::moqt::{varint, Namespace};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

/// The track's name.
pub const TRACK: &[u8] = b"times";
/// The track alias a relay core gives it.
pub(crate) const ALIAS: u64 = 3;

/// A network: an address with the bits beyond `bits` cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Network {
    pub address: IpAddr,
    pub bits: u8,
}

impl Network {
    /// The network of `bits` that `address` is in; an IPv4 address mapped
    /// into IPv6 counts as IPv4. `None` if `bits` is beyond the address.
    pub fn of(address: IpAddr, bits: u8) -> Option<Network> {
        let address = address.to_canonical();
        let address = match address {
            IpAddr::V4(v4) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(bits.min(32)))
                    .unwrap_or(0);
                (bits <= 32).then_some(IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask)))?
            }
            IpAddr::V6(v6) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(bits.min(128)))
                    .unwrap_or(0);
                (bits <= 128).then_some(IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask)))?
            }
        };
        Some(Network { address, bits })
    }
}

/// A network's figures at one relay core.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Figure {
    pub connections: u32,
    pub min_us: u32,
    pub median_us: u32,
}

/// One network of a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkTime {
    pub network: Network,
    pub figure: Figure,
}

/// One object of the track.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Times {
    /// The whole list, in place of the one before; otherwise changes.
    pub full: bool,
    pub networks: Vec<NetworkTime>,
}

const NETWORK: u64 = 0x01;
const FULL: u64 = 0x02;

impl Times {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + self.networks.len() * 24);
        varint::put(&mut out, FULL);
        varint::put(&mut out, u64::from(self.full));
        let mut entry = Vec::with_capacity(32);
        for network in &self.networks {
            entry.clear();
            match network.network.address {
                IpAddr::V4(v4) => {
                    entry.push(4);
                    entry.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    entry.push(6);
                    entry.extend_from_slice(&v6.octets());
                }
            }
            entry.push(network.network.bits);
            let figure = network.figure;
            varint::put(&mut entry, u64::from(figure.connections));
            varint::put(&mut entry, u64::from(figure.min_us));
            varint::put(&mut entry, u64::from(figure.median_us));
            varint::put(&mut out, NETWORK);
            varint::put(&mut out, entry.len() as u64);
            out.extend_from_slice(&entry);
        }
        out
    }

    /// The object in a payload; `None` if it is not one.
    pub fn decode(mut input: &[u8]) -> Option<Times> {
        let mut times = Times::default();
        while !input.is_empty() {
            let (field, used) = varint::get(input)?;
            input = &input[used..];
            let (value, used) = varint::get(input)?;
            input = &input[used..];
            if field % 2 == 1 {
                let length = usize::try_from(value).ok()?;
                let bytes = input.get(..length)?;
                input = &input[length..];
                if field == NETWORK {
                    times.networks.push(network_time(bytes)?);
                }
                continue;
            }
            if field == FULL {
                times.full = value != 0;
            }
        }
        Some(times)
    }
}

fn network_time(bytes: &[u8]) -> Option<NetworkTime> {
    let (&family, rest) = bytes.split_first()?;
    let (address, rest) = match family {
        4 => {
            let octets: [u8; 4] = rest.get(..4)?.try_into().ok()?;
            (IpAddr::from(octets), &rest[4..])
        }
        6 => {
            let octets: [u8; 16] = rest.get(..16)?.try_into().ok()?;
            (IpAddr::from(octets), &rest[16..])
        }
        _ => return None,
    };
    let (&bits, mut rest) = rest.split_first()?;
    let network = Network::of(address, bits)?;
    let mut number = || -> Option<u32> {
        let (value, used) = varint::get(rest)?;
        rest = &rest[used..];
        u32::try_from(value).ok()
    };
    let figure = Figure {
        connections: number()?,
        min_us: number()?,
        median_us: number()?,
    };
    Some(NetworkTime { network, figure })
}

/// The namespace of a core's track: `.director/times`, and the core's
/// number for a relay that runs several.
pub fn namespace(core: Option<u8>) -> Namespace {
    let mut fields = vec![crate::state::NAMESPACE.to_vec(), TRACK.to_vec()];
    if let Some(core) = core {
        fields.push(core.to_string().into_bytes());
    }
    Namespace::new(fields)
}

/// Whether `namespace` is a times track's.
pub fn is_namespace(namespace: &Namespace) -> bool {
    matches!(namespace.fields(), [first, track, ..] if first == crate::state::NAMESPACE && track == TRACK)
}

/// How a relay core groups its connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grouping {
    /// The size of an IPv4 network, in bits.
    pub bits_v4: u8,
    /// The size of an IPv6 network, in bits.
    pub bits_v6: u8,
    /// The most networks in a list: those with the most connections.
    pub limit: usize,
}

impl Default for Grouping {
    fn default() -> Grouping {
        Grouping {
            bits_v4: 16,
            bits_v6: 32,
            limit: 4096,
        }
    }
}

/// Groups connections, each by its address and round-trip time, by
/// network: for each, the connections and the least and the median time,
/// the networks with the most connections first, at most `grouping.limit`.
pub fn group(
    connections: impl IntoIterator<Item = (IpAddr, Duration)>,
    grouping: Grouping,
) -> Vec<NetworkTime> {
    let mut by_network: HashMap<Network, Vec<u32>> = HashMap::new();
    for (address, rtt) in connections {
        let address = address.to_canonical();
        let bits = match address {
            IpAddr::V4(_) => grouping.bits_v4,
            IpAddr::V6(_) => grouping.bits_v6,
        };
        let Some(network) = Network::of(address, bits) else {
            continue;
        };
        let us = u32::try_from(rtt.as_micros()).unwrap_or(u32::MAX);
        by_network.entry(network).or_default().push(us);
    }
    let mut networks: Vec<NetworkTime> = by_network
        .into_iter()
        .map(|(network, mut times)| {
            let middle = (times.len() - 1) / 2;
            let (_, &mut median_us, _) = times.select_nth_unstable(middle);
            let min_us = times.iter().copied().min().unwrap_or(median_us);
            NetworkTime {
                network,
                figure: Figure {
                    connections: u32::try_from(times.len()).unwrap_or(u32::MAX),
                    min_us,
                    median_us,
                },
            }
        })
        .collect();
    networks.sort_unstable_by(|a, b| {
        b.figure
            .connections
            .cmp(&a.figure.connections)
            .then(a.network.cmp(&b.network))
    });
    networks.truncate(grouping.limit);
    networks
}

/// How far a time must move, in microseconds, for a network to count as
/// changed.
const MOVED_US: u32 = 1000;

/// What changed from `before`, the list a director holds, to `now`: the
/// networks that are new, those whose least or median time moved by a
/// millisecond or more, and those gone, with no connections.
pub fn changes(before: &HashMap<Network, Figure>, now: &[NetworkTime]) -> Vec<NetworkTime> {
    let mut changed = Vec::new();
    let mut seen = HashSet::with_capacity(now.len());
    for network in now {
        seen.insert(network.network);
        let moved = match before.get(&network.network) {
            None => true,
            Some(old) => {
                old.min_us.abs_diff(network.figure.min_us) >= MOVED_US
                    || old.median_us.abs_diff(network.figure.median_us) >= MOVED_US
            }
        };
        if moved {
            changed.push(*network);
        }
    }
    for network in before.keys() {
        if !seen.contains(network) {
            changed.push(NetworkTime {
                network: *network,
                figure: Figure {
                    connections: 0,
                    min_us: 0,
                    median_us: 0,
                },
            });
        }
    }
    changed
}

/// The times every relay core reported to this director, by network, and
/// for each core the networks it holds there, by its session.
#[derive(Default)]
pub struct Store {
    by_network: HashMap<Network, HashMap<u64, Figure>>,
    by_session: HashMap<u64, (String, HashSet<Network>)>,
    /// The network sizes seen, to find an asker's networks.
    sizes: BTreeSet<(bool, u8)>,
}

impl Store {
    /// Takes an object of the times track of the relay `relay`, on its
    /// session `session`.
    pub fn take(&mut self, relay: &str, session: u64, times: Times) {
        let (_, held) = self
            .by_session
            .entry(session)
            .or_insert_with(|| (relay.to_string(), HashSet::new()));
        if times.full {
            for network in held.drain() {
                if let Some(figures) = self.by_network.get_mut(&network) {
                    figures.remove(&session);
                    if figures.is_empty() {
                        self.by_network.remove(&network);
                    }
                }
            }
        }
        for network in times.networks {
            let key = network.network;
            if network.figure.connections == 0 {
                held.remove(&key);
                if let Some(figures) = self.by_network.get_mut(&key) {
                    figures.remove(&session);
                    if figures.is_empty() {
                        self.by_network.remove(&key);
                    }
                }
                continue;
            }
            held.insert(key);
            self.sizes.insert((key.address.is_ipv6(), key.bits));
            self.by_network
                .entry(key)
                .or_default()
                .insert(session, network.figure);
        }
    }

    /// Forgets everything a session reported.
    pub fn forget(&mut self, session: u64) {
        let Some((_, held)) = self.by_session.remove(&session) else {
            return;
        };
        for network in held {
            if let Some(figures) = self.by_network.get_mut(&network) {
                figures.remove(&session);
                if figures.is_empty() {
                    self.by_network.remove(&network);
                }
            }
        }
    }

    /// The figures for `address` at each relay, by the relay's name: of
    /// the smallest network that has any, and at each relay from the core
    /// with the most connections there.
    pub fn at(&self, address: IpAddr) -> HashMap<&str, Figure> {
        let address = address.to_canonical();
        let mut found: HashMap<&str, Figure> = HashMap::new();
        for &(v6, bits) in self.sizes.iter().rev() {
            if v6 != address.is_ipv6() {
                continue;
            }
            let Some(figures) = Network::of(address, bits).and_then(|n| self.by_network.get(&n))
            else {
                continue;
            };
            for (session, figure) in figures {
                let Some((relay, _)) = self.by_session.get(session) else {
                    continue;
                };
                let best = found.entry(relay.as_str()).or_insert(*figure);
                if figure.connections > best.connections {
                    *best = *figure;
                }
            }
            if !found.is_empty() {
                break;
            }
        }
        found
    }

    /// Calls `each` with the session and figure of every core that has a
    /// figure for `address`, of the smallest network that has any.
    pub fn each_at(&self, address: IpAddr, mut each: impl FnMut(u64, Figure)) {
        let address = address.to_canonical();
        for &(v6, bits) in self.sizes.iter().rev() {
            if v6 != address.is_ipv6() {
                continue;
            }
            let Some(figures) = Network::of(address, bits).and_then(|n| self.by_network.get(&n))
            else {
                continue;
            };
            for (session, figure) in figures {
                each(*session, *figure);
            }
            return;
        }
    }

    /// How many figures are kept, for all networks and cores.
    pub fn len(&self) -> usize {
        self.by_network.values().map(HashMap::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.by_network.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(address: &str, rtt_ms: u64) -> (IpAddr, Duration) {
        (address.parse().unwrap(), Duration::from_millis(rtt_ms))
    }

    #[test]
    fn connections_are_grouped_by_network_with_the_least_and_the_median() {
        let grouped = group(
            [
                at("203.0.113.7", 30),
                at("203.0.9.1", 10),
                at("203.0.200.200", 20),
                at("::ffff:198.51.100.1", 50),
                at("2001:db8:1:2::9", 40),
                at("2001:db8:ffff::1", 60),
            ],
            Grouping::default(),
        );
        // 203.0/16 has three, the most; then by connections, then network.
        assert_eq!(grouped.len(), 3, "{grouped:?}");
        assert_eq!(
            grouped[0].network,
            Network::of("203.0.0.0".parse().unwrap(), 16).unwrap()
        );
        assert_eq!(
            grouped[0].figure,
            Figure {
                connections: 3,
                min_us: 10_000,
                median_us: 20_000
            }
        );
        // The IPv6 ones share a /32, the lower middle of two its median;
        // the mapped IPv4 address counts as IPv4.
        assert_eq!(
            grouped[1].network,
            Network::of("2001:db8::".parse().unwrap(), 32).unwrap()
        );
        assert_eq!(
            grouped[2].network.address,
            "198.51.0.0".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            grouped[1].figure,
            Figure {
                connections: 2,
                min_us: 40_000,
                median_us: 40_000
            }
        );
        // At most `limit`, those with the most connections.
        let one = group(
            [
                at("203.0.113.7", 30),
                at("203.0.9.1", 10),
                at("192.0.2.1", 5),
            ],
            Grouping {
                limit: 1,
                ..Grouping::default()
            },
        );
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].figure.connections, 2);
    }

    #[test]
    #[ignore = "a measurement: cargo test --release -p director measure_grouping -- --ignored --nocapture"]
    fn measure_grouping() {
        // A core with 67,000 connections from 2,000 networks: what one
        // grouping costs it, every --times-every.
        let connections: Vec<(IpAddr, Duration)> = (0..67_000u32)
            .map(|i| {
                let network = i % 2_000;
                let address = Ipv4Addr::new(
                    10 + (network / 256) as u8,
                    (network % 256) as u8,
                    (i / 256 % 256) as u8,
                    (i % 256) as u8,
                );
                (
                    IpAddr::V4(address),
                    Duration::from_micros(u64::from(5_000 + i % 40_000)),
                )
            })
            .collect();
        let mut best = Duration::MAX;
        for _ in 0..20 {
            let started = std::time::Instant::now();
            let grouped = group(connections.iter().copied(), Grouping::default());
            best = best.min(started.elapsed());
            assert_eq!(grouped.len(), 2_000);
        }
        println!("MEASURE grouping 67000 connections in 2000 networks: {best:?} (best of 20)");
    }

    #[test]
    fn a_list_comes_back_as_it_was_sent() {
        let sent = Times {
            full: true,
            networks: group(
                [at("203.0.113.7", 30), at("2001:db8::1", 12)],
                Grouping {
                    bits_v4: 24,
                    bits_v6: 48,
                    limit: 10,
                },
            ),
        };
        assert_eq!(Times::decode(&sent.encode()), Some(sent.clone()));
        let changes = Times {
            full: false,
            ..sent
        };
        assert_eq!(Times::decode(&changes.encode()), Some(changes));
        assert_eq!(Times::decode(b""), Some(Times::default()));
        // A network that is no address is no list.
        let mut wrong = Vec::new();
        varint::put(&mut wrong, NETWORK);
        varint::put(&mut wrong, 3);
        wrong.extend_from_slice(&[5, 1, 2]);
        assert_eq!(Times::decode(&wrong), None);
    }

    #[test]
    fn only_what_moved_by_a_millisecond_is_a_change() {
        let before_list = group(
            [at("203.0.113.7", 30), at("198.51.100.1", 50)],
            Grouping::default(),
        );
        let before: HashMap<Network, Figure> =
            before_list.iter().map(|n| (n.network, n.figure)).collect();
        let now = group(
            [
                (
                    ("203.0.113.7").parse().unwrap(),
                    Duration::from_micros(30_400),
                ),
                at("192.0.2.1", 8),
            ],
            Grouping::default(),
        );
        let mut changed = changes(&before, &now);
        changed.sort_by_key(|n| n.network);
        // 192.0/16 is new; 198.51/16 is gone; 203.0/16 moved 0.4 ms only.
        assert_eq!(changed.len(), 2, "{changed:?}");
        assert_eq!(
            changed[0].network.address,
            "192.0.0.0".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            changed[1].network.address,
            "198.51.0.0".parse::<IpAddr>().unwrap()
        );
        assert_eq!(changed[1].figure.connections, 0);
    }

    #[test]
    fn the_store_keeps_each_cores_figures_until_replaced_changed_or_forgotten() {
        let mut store = Store::default();
        let list = |full, networks| Times { full, networks };
        let asker: IpAddr = "203.0.113.99".parse().unwrap();
        // c1 on two cores and c2 report 203.0/16.
        store.take(
            "c1",
            1,
            list(true, group([at("203.0.1.1", 30)], Grouping::default())),
        );
        store.take(
            "c1",
            2,
            list(
                true,
                group(
                    [at("203.0.1.1", 20), at("203.0.1.2", 22)],
                    Grouping::default(),
                ),
            ),
        );
        store.take(
            "c2",
            3,
            list(true, group([at("203.0.1.1", 70)], Grouping::default())),
        );
        let found = store.at(asker);
        // c1's figure is its core with the most connections there.
        assert_eq!(found["c1"].median_us, 20_000);
        assert_eq!(found["c2"].median_us, 70_000);
        // A change moves c2; a whole list without the network drops it.
        store.take(
            "c2",
            3,
            list(false, group([at("203.0.1.1", 40)], Grouping::default())),
        );
        assert_eq!(store.at(asker)["c2"].median_us, 40_000);
        store.take(
            "c2",
            3,
            list(true, group([at("192.0.2.1", 5)], Grouping::default())),
        );
        assert!(!store.at(asker).contains_key("c2"));
        // A change with no connections drops it too; a session's end, all.
        store.take(
            "c1",
            2,
            list(
                false,
                vec![NetworkTime {
                    network: Network::of(asker, 16).unwrap(),
                    figure: Figure {
                        connections: 0,
                        min_us: 0,
                        median_us: 0,
                    },
                }],
            ),
        );
        assert_eq!(store.at(asker)["c1"].median_us, 30_000);
        store.forget(1);
        assert!(store.at(asker).is_empty());
        store.forget(3);
        assert!(store.is_empty());
    }

    #[test]
    fn the_smallest_network_with_figures_is_taken() {
        let mut store = Store::default();
        let narrow = Grouping {
            bits_v4: 24,
            ..Grouping::default()
        };
        store.take(
            "c1",
            1,
            Times {
                full: true,
                networks: group([at("203.0.113.1", 30)], narrow),
            },
        );
        store.take(
            "c2",
            2,
            Times {
                full: true,
                networks: group([at("203.0.9.1", 50)], Grouping::default()),
            },
        );
        // 203.0.113.99 is in c1's /24: that one is taken alone.
        let found = store.at("203.0.113.99".parse().unwrap());
        assert_eq!(found.len(), 1);
        assert_eq!(found["c1"].median_us, 30_000);
        // 203.0.7.1 is in c2's /16 only.
        let found = store.at("203.0.7.1".parse().unwrap());
        assert_eq!(found.len(), 1);
        assert!(found.contains_key("c2"));
    }
}
