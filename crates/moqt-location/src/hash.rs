//! A fast hash for device names, for the tables that hold every device.
//!
//! Rust's default hash (SipHash) resists attackers who choose keys to make
//! a table slow, and costs for it: it was 58% of a location server's CPU. Device names here
//! come only from relays, which will prove themselves with certificates,
//! and a relay's devices with theirs, so nobody outside
//! chooses them freely. This hash mixes 8 bytes at a time: a
//! multiplication and a rotation per word, so a change in any byte reaches
//! every bit, and MurmurHash3's final mix at the end. Not for keys from
//! untrusted peers.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

/// Odd, with bits spread evenly; the multiplier `rustc-hash` 2 uses.
const K: u64 = 0xf135_7aea_2e62_a9c5;

#[derive(Debug, Default, Clone, Copy)]
pub struct NameHasher(u64);

impl NameHasher {
    #[inline]
    fn add(&mut self, word: u64) {
        // A multiplication only carries changes upward; the rotation
        // brings them back down to the bits the table picks buckets by.
        self.0 = (self.0 ^ word).wrapping_mul(K).rotate_left(29);
    }
}

impl Hasher for NameHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let length = bytes.len();
        if length >= 8 {
            let mut at = 0;
            while at + 8 < length {
                self.add(read8(&bytes[at..]));
                at += 8;
            }
            // The last 8 bytes, overlapping the word before if need be:
            // no copy of a short tail. The length is hashed too, so names
            // of different lengths stay apart.
            self.add(read8(&bytes[length - 8..]));
        } else if length >= 4 {
            let first = u64::from(read4(bytes));
            let last = u64::from(read4(&bytes[length - 4..]));
            self.add(first << 32 | last);
        } else if length > 0 {
            let word = u64::from(bytes[0]) << 16
                | u64::from(bytes[length / 2]) << 8
                | u64::from(bytes[length - 1]);
            self.add(word);
        }
    }

    #[inline]
    fn write_usize(&mut self, value: usize) {
        self.add(value as u64);
    }

    #[inline]
    fn write_u64(&mut self, value: u64) {
        self.add(value);
    }

    #[inline]
    fn finish(&self) -> u64 {
        // MurmurHash3's final mix: the table picks buckets by the low bits
        // and compares the top 7 before comparing names, so every bit of
        // the result must depend on every bit of the input.
        let mut h = self.0;
        h ^= h >> 33;
        h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
        h ^= h >> 33;
        h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        h ^ (h >> 33)
    }
}

#[inline]
fn read8(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes"))
}

#[inline]
fn read4(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes[..4].try_into().expect("4 bytes"))
}

/// A table keyed by device names, with the fast hash.
pub type NameMap<K, V> = HashMap<K, V, BuildHasherDefault<NameHasher>>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::hash::BuildHasher;

    fn hash(name: &[u8]) -> u64 {
        BuildHasherDefault::<NameHasher>::default().hash_one(name)
    }

    #[test]
    fn similar_names_spread_over_the_buckets() {
        // A million names that differ only in a few digits, as serials
        // do, must spread over the buckets of a table of 2^20 (low bits)
        // and over the 128 tags the table compares first (top 7 bits).
        for shape in [0, 1, 2] {
            let mut buckets = vec![0u32; 1 << 20];
            let mut tags = [0u32; 128];
            for number in 0..1_000_000u32 {
                let name = match shape {
                    0 => format!("xx/load/device/{number:09}"),
                    1 => format!("xx/acme/{number:07}"),
                    _ => format!("{number}"),
                };
                let hashed = hash(name.as_bytes());
                buckets[(hashed & ((1 << 20) - 1)) as usize] += 1;
                tags[(hashed >> 57) as usize] += 1;
            }
            let worst = buckets.iter().max().copied().unwrap_or(0);
            assert!(worst <= 12, "shape {shape}: a bucket holds {worst} names");
            let most = tags.iter().max().copied().unwrap_or(0);
            assert!(
                most < 1_000_000 / 128 * 11 / 10,
                "shape {shape}: a tag holds {most} names"
            );
        }
        // Names that are prefixes of each other differ too.
        assert_ne!(hash(b"xx/acme/4711"), hash(b"xx/acme/4711\0"));
    }
}
