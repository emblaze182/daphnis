//! What a location server sends to another one: its whole table to one of
//! its region that it fills, what its own relays have to one of another
//! region, and then what changes in it. No I/O.
//!
//! An object's payload is records back to back. Each begins with a byte
//! saying what it is: a line of the table, as in a relay's track
//! ([`crate::put_change`]), with the number of the relay that reports it; a
//! relay's name for such a number, before its first line; where that relay
//! takes connections; a relay that is lost, with all its lines; that all lines of a relay are there; or that the
//! table is complete.

use crate::addresses::{put_addresses, read_addresses, Addresses};
use crate::{put_change, read_bytes, read_change, Change};
use moqt::varint;
use std::rc::Rc;
use std::sync::Arc;

const LINE: u8 = 0;
const SOURCE: u8 = 1;
const LOST: u8 = 2;
const COMPLETE: u8 = 3;
const WHOLE: u8 = 4;
const SERVER: u8 = 5;

/// The most relays, and cores of relays, a table may have: a number beyond
/// is an error, as whoever reads keeps a list by number.
const MAX_SOURCES: u32 = 1 << 16;

/// What the giving server has of a source's lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Has {
    /// All, from the source itself.
    All,
    /// Not all yet: the source's first snapshot there is not complete.
    Part,
    /// What another region's server told it, to be kept as last known for
    /// so many seconds.
    Heard(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Record {
    Line {
        source: u32,
        change: Change,
    },
    Source {
        source: u32,
        name: Rc<str>,
        core: Option<u8>,
        has: Has,
    },
    /// Where the source, a core relay, takes connections: behind its name,
    /// and whenever that changes.
    Server {
        source: u32,
        addresses: Arc<Addresses>,
    },
    /// The source's session at the giving server ended.
    Lost {
        source: u32,
    },
    /// The giving server has all lines of a source now that it had in part.
    Whole {
        source: u32,
    },
    /// All the giving server has was sent.
    Complete,
}

pub(crate) fn put_line(
    out: &mut Vec<u8>,
    source: u32,
    device: &[u8],
    connect_count: u64,
    here: bool,
    at: Option<&[u8]>,
) {
    out.push(LINE);
    varint::put(out, u64::from(source));
    put_change(out, device, connect_count, here, at);
}

pub(crate) fn put_source(out: &mut Vec<u8>, source: u32, name: &str, core: Option<u8>, has: Has) {
    out.push(SOURCE);
    varint::put(out, u64::from(source));
    varint::put(out, name.len() as u64);
    out.extend_from_slice(name.as_bytes());
    varint::put(out, core.map_or(0, |core| u64::from(core) + 1));
    let has = match has {
        Has::All => 0,
        Has::Part => 1,
        Has::Heard(keep) => u64::from(keep) + 2,
    };
    varint::put(out, has);
}

pub(crate) fn put_record(out: &mut Vec<u8>, record: &Record) {
    match record {
        Record::Line { source, change } => {
            let Change {
                device,
                connect_count,
                here,
                at,
            } = change;
            put_line(out, *source, device, *connect_count, *here, at.as_deref());
        }
        Record::Source {
            source,
            name,
            core,
            has,
        } => put_source(out, *source, name, *core, *has),
        Record::Server { source, addresses } => {
            out.push(SERVER);
            varint::put(out, u64::from(*source));
            put_addresses(out, addresses);
        }
        Record::Lost { source } => {
            out.push(LOST);
            varint::put(out, u64::from(*source));
        }
        Record::Whole { source } => {
            out.push(WHOLE);
            varint::put(out, u64::from(*source));
        }
        Record::Complete => out.push(COMPLETE),
    }
}

/// Reads the next record, and gives what follows it.
pub(crate) fn read_record(input: &[u8]) -> Result<(Record, &[u8]), &'static str> {
    let (&what, rest) = input.split_first().ok_or("no record")?;
    if what == COMPLETE {
        return Ok((Record::Complete, rest));
    }
    let (source, used) = varint::get(rest).ok_or("cut relay number")?;
    let rest = &rest[used..];
    let source = u32::try_from(source)
        .ok()
        .filter(|&source| source < MAX_SOURCES)
        .ok_or("relay number too large")?;
    match what {
        LINE => {
            let (change, rest) = read_change(rest)?;
            Ok((Record::Line { source, change }, rest))
        }
        SOURCE => {
            let (name, rest) = read_bytes(rest).ok_or("cut relay name")?;
            let name = std::str::from_utf8(name).map_err(|_| "relay name not UTF-8")?;
            let (core, used) = varint::get(rest).ok_or("cut core")?;
            let rest = &rest[used..];
            let core = match core {
                0 => None,
                plus_one => Some(u8::try_from(plus_one - 1).map_err(|_| "core too large")?),
            };
            let (has, used) = varint::get(rest).ok_or("cut word on its lines")?;
            let has = match has {
                0 => Has::All,
                1 => Has::Part,
                keep => Has::Heard(u32::try_from(keep - 2).map_err(|_| "kept too long")?),
            };
            let record = Record::Source {
                source,
                name: name.into(),
                core,
                has,
            };
            Ok((record, &rest[used..]))
        }
        SERVER => {
            let (addresses, used) = read_addresses(rest)?.ok_or("cut addresses")?;
            let addresses = Arc::new(addresses);
            Ok((Record::Server { source, addresses }, &rest[used..]))
        }
        LOST => Ok((Record::Lost { source }, rest)),
        WHOLE => Ok((Record::Whole { source }, rest)),
        _ => Err("unknown record"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_read_back_as_written_and_cut_ones_are_refused() {
        let line = |here, at: Option<&[u8]>| Record::Line {
            source: 300,
            change: Change {
                device: b"xx/acme/4711".to_vec(),
                connect_count: 1_700_000_000_000,
                here,
                at: at.map(<[u8]>::to_vec),
            },
        };
        let source = |core, has| Record::Source {
            source: 300,
            name: "c1".into(),
            core,
            has,
        };
        let records = [
            source(None, Has::All),
            source(Some(255), Has::Part),
            source(None, Has::Heard(86_400)),
            Record::Server {
                source: 300,
                addresses: Arc::new(Addresses {
                    internal: vec!["10.0.1.10:17443".parse().unwrap()],
                    public: vec!["[2001:db8::a]:17443".parse().unwrap()],
                }),
            },
            line(true, None),
            line(false, Some(b"l1")),
            Record::Lost { source: 7 },
            Record::Whole { source: 7 },
            Record::Complete,
        ];
        let mut payload = Vec::new();
        for record in &records {
            put_record(&mut payload, record);
        }
        let mut rest = payload.as_slice();
        for record in &records {
            let (read, after) = read_record(rest).unwrap();
            assert_eq!(&read, record);
            let length = rest.len() - after.len();
            for cut in 0..length {
                assert!(
                    read_record(&rest[..cut]).is_err(),
                    "{record:?} cut at {cut}"
                );
            }
            rest = after;
        }
        assert!(rest.is_empty());
        assert!(read_record(&[9, 0]).is_err());
        let mut far = Vec::new();
        put_record(
            &mut far,
            &Record::Lost {
                source: MAX_SOURCES,
            },
        );
        assert!(read_record(&far).is_err());
    }
}
