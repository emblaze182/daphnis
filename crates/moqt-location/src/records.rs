//! What a location server sends to another of its region that it fills: its
//! whole table, and then what changes in it. No I/O.
//!
//! An object's payload is records back to back. Each begins with a byte
//! saying what it is: a line of the table, as in a relay's track
//! ([`crate::put_change`]), with the number of the relay that reports it; a
//! relay's name for such a number, before its first line; a relay that is
//! lost, with all its lines; or that the table is complete.

use crate::{put_change, read_bytes, read_change, Change};
use moqt::varint;
use std::rc::Rc;

const LINE: u8 = 0;
const SOURCE: u8 = 1;
const LOST: u8 = 2;
const COMPLETE: u8 = 3;

/// The most relays, and cores of relays, a table may have: a number beyond
/// is an error, as whoever reads keeps a list by number.
const MAX_SOURCES: u32 = 1 << 16;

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
    },
    Lost {
        source: u32,
    },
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

pub(crate) fn put_source(out: &mut Vec<u8>, source: u32, name: &str, core: Option<u8>) {
    out.push(SOURCE);
    varint::put(out, u64::from(source));
    varint::put(out, name.len() as u64);
    out.extend_from_slice(name.as_bytes());
    varint::put(out, core.map_or(0, |core| u64::from(core) + 1));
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
        Record::Source { source, name, core } => put_source(out, *source, name, *core),
        Record::Lost { source } => {
            out.push(LOST);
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
            let core = match core {
                0 => None,
                plus_one => Some(u8::try_from(plus_one - 1).map_err(|_| "core too large")?),
            };
            let name = name.into();
            Ok((Record::Source { source, name, core }, &rest[used..]))
        }
        LOST => Ok((Record::Lost { source }, rest)),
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
        let source = |core| Record::Source {
            source: 300,
            name: "c1".into(),
            core,
        };
        let records = [
            source(None),
            source(Some(255)),
            line(true, None),
            line(false, Some(b"l1")),
            Record::Lost { source: 7 },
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
