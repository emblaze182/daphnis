//! Where a core relay takes connections: what the location servers keep of
//! each beside the devices, and say with where a device is. No I/O.

use moqt::{varint, KeyValue, SetupOption};
use std::net::{IpAddr, SocketAddr};

/// SETUP option of a core relay that pushes its devices: its
/// [`Addresses`], as [`put_addresses`] writes them. Our own type.
pub const ADDRESSES_OPTION: u64 = 0x3F0F;

/// The most addresses of a kind.
pub const MAX_ADDRESSES: usize = 8;

/// An address as it travels: 16 bytes of IPv6, an IPv4 one mapped, and the
/// port.
const ADDRESS: usize = 18;

/// Where a core relay takes connections, each with its port, IPv4 or IPv6.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Addresses {
    /// From within its region.
    pub internal: Vec<SocketAddr>,
    /// From anywhere.
    pub public: Vec<SocketAddr>,
}

impl Addresses {
    /// All, in the order to try them.
    pub fn each(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.internal.iter().chain(&self.public).copied()
    }

    /// What another region is told: the public ones, or all if it has none,
    /// as where the regions share a network of their own.
    pub(crate) fn elsewhere(&self) -> Addresses {
        if self.public.is_empty() {
            return self.clone();
        }
        Addresses {
            internal: Vec::new(),
            public: self.public.clone(),
        }
    }
}

pub(crate) fn put_addresses(out: &mut Vec<u8>, addresses: &Addresses) {
    for kind in [&addresses.internal, &addresses.public] {
        varint::put(out, kind.len() as u64);
    }
    for address in addresses.each() {
        let ip = match address.ip() {
            IpAddr::V4(ip) => ip.to_ipv6_mapped(),
            IpAddr::V6(ip) => ip,
        };
        out.extend_from_slice(&ip.octets());
        out.extend_from_slice(&address.port().to_be_bytes());
    }
}

/// Reads addresses, and gives the bytes used. `Ok(None)` means more bytes
/// are needed.
pub(crate) fn read_addresses(input: &[u8]) -> Result<Option<(Addresses, usize)>, &'static str> {
    let mut at = 0;
    let mut counts = [0; 2];
    for count in &mut counts {
        let Some((value, used)) = varint::get(&input[at..]) else {
            return Ok(None);
        };
        if value > MAX_ADDRESSES as u64 {
            return Err("too many addresses");
        }
        *count = value as usize;
        at += used;
    }
    let end = at + (counts[0] + counts[1]) * ADDRESS;
    let Some(bytes) = input.get(at..end) else {
        return Ok(None);
    };
    let mut addresses = bytes.chunks_exact(ADDRESS).map(|address| {
        let ip: [u8; 16] = address[..16].try_into().expect("16 bytes");
        let port = u16::from_be_bytes([address[16], address[17]]);
        SocketAddr::new(IpAddr::from(ip).to_canonical(), port)
    });
    let internal = addresses.by_ref().take(counts[0]).collect();
    let public = addresses.collect();
    Ok(Some((Addresses { internal, public }, end)))
}

/// The SETUP option with a core relay's addresses.
pub(crate) fn addresses_option(addresses: &Addresses) -> SetupOption {
    let mut bytes = Vec::new();
    put_addresses(&mut bytes, addresses);
    KeyValue::Bytes(ADDRESSES_OPTION, bytes)
}

/// The addresses a core relay gave in its SETUP, and where it is `seen`: an
/// internal one without an IP address, as of a relay that listens on all it
/// has, gets that one.
pub(crate) fn addresses_of(options: &[SetupOption], seen: IpAddr) -> Addresses {
    let told = options.iter().find_map(|option| match option {
        KeyValue::Bytes(ADDRESSES_OPTION, bytes) => read_addresses(bytes).ok().flatten(),
        _ => None,
    });
    let Some((mut addresses, _)) = told else {
        return Addresses::default();
    };
    for address in &mut addresses.internal {
        if address.ip().is_unspecified() {
            address.set_ip(seen.to_canonical());
        }
    }
    addresses
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addresses(internal: &[&str], public: &[&str]) -> Addresses {
        let parse = |texts: &[&str]| texts.iter().map(|text| text.parse().unwrap()).collect();
        Addresses {
            internal: parse(internal),
            public: parse(public),
        }
    }

    #[test]
    fn addresses_read_back_as_written_and_wait_for_the_rest() {
        for written in [
            Addresses::default(),
            addresses(&["10.0.1.10:17443"], &[]),
            addresses(
                &["10.0.1.10:17443", "[fd00::a]:17443"],
                &["203.0.113.10:443", "[2001:db8::a]:17443"],
            ),
        ] {
            let mut bytes = Vec::new();
            put_addresses(&mut bytes, &written);
            for cut in 0..bytes.len() {
                assert_eq!(read_addresses(&bytes[..cut]), Ok(None), "cut at {cut}");
            }
            let length = bytes.len();
            bytes.push(7);
            assert_eq!(read_addresses(&bytes), Ok(Some((written, length))));
        }
        assert!(read_addresses(&[0, 9]).is_err());
    }

    #[test]
    fn a_relay_that_listens_everywhere_is_reached_where_it_is_seen() {
        let given = addresses(
            &["0.0.0.0:17443", "[::]:17444", "10.9.9.9:1"],
            &["203.0.113.10:443"],
        );
        let setup = [addresses_option(&given)];
        let seen = "::ffff:10.0.1.10".parse().unwrap();
        let expected = addresses(
            &["10.0.1.10:17443", "10.0.1.10:17444", "10.9.9.9:1"],
            &["203.0.113.10:443"],
        );
        assert_eq!(addresses_of(&setup, seen), expected);
        assert_eq!(addresses_of(&[], seen), Addresses::default());
    }

    #[test]
    fn another_region_is_told_the_public_ones_if_there_are_any() {
        let both = addresses(&["10.0.1.10:1"], &["203.0.113.10:1"]);
        assert_eq!(both.elsewhere(), addresses(&[], &["203.0.113.10:1"]));
        let internal = addresses(&["10.0.1.10:1"], &[]);
        assert_eq!(internal.elsewhere(), internal);
    }
}
