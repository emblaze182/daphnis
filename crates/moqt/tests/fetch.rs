//! The FETCH data stream (11.4): round trips, bytes built by hand from the
//! draft text, and broken input.

use moqt::{session_error, Error, FetchHeader, FetchItem, FetchObject, FetchStream, Missing};

fn object(group: u64, subgroup: Option<u64>, id: u64, payload: &[u8]) -> FetchItem<'_> {
    FetchItem::Object(FetchObject {
        group,
        subgroup,
        object: id,
        priority: 128,
        properties: None,
        payload,
    })
}

fn range(group: u64, object: u64, missing: Missing) -> FetchItem<'static> {
    FetchItem::EndOfRange {
        group,
        object,
        missing,
    }
}

fn write_all(items: &[FetchItem], descending: bool) -> Vec<u8> {
    let mut writer = FetchStream::new(descending);
    let mut bytes = Vec::new();
    for item in items {
        writer.write(item, &mut bytes).unwrap();
    }
    bytes
}

fn read_all(mut bytes: &[u8], descending: bool) -> Vec<FetchItem<'_>> {
    let mut reader = FetchStream::new(descending);
    let mut items = Vec::new();
    while !bytes.is_empty() {
        let (item, used) = reader.next(bytes).unwrap();
        items.push(item);
        bytes = &bytes[used..];
    }
    items
}

#[test]
fn a_fetch_stream_round_trips_in_either_order() {
    let chunk = [7u8; 4000];
    let ascending = vec![
        object(0, Some(0), 0, &chunk),
        object(0, Some(0), 1, b"tail"),
        object(0, Some(1), 3, b""),
        object(2, Some(5), 0, b"x"),
        object(2, Some(6), 1, b"y"),
        object(2, None, 9, b"datagram"),
        range(4, 2, Missing::Unknown),
        object(4, Some(0), 3, b"after"),
        // A range may end in the group it starts in.
        range(4, 9, Missing::TimedOut),
        FetchItem::EndOfGroup,
        range(9, 0, Missing::NonExistent),
        range(9, 1, Missing::Gone),
        object(9, Some(0), 2, b"last"),
        FetchItem::EndOfTrack,
    ];
    let bytes = write_all(&ascending, false);
    assert_eq!(read_all(&bytes, false), ascending);
    let descending = vec![
        object(9, Some(0), 0, b"a"),
        object(9, Some(0), 1, b"b"),
        FetchItem::EndOfTrack,
        object(3, Some(2), 0, b"c"),
        range(2, 7, Missing::Unknown),
        object(0, Some(0), 4, b"d"),
    ];
    let bytes = write_all(&descending, true);
    assert_eq!(read_all(&bytes, true), descending);
}

#[test]
fn a_fetch_stream_matches_the_draft_layout() {
    let mut bytes = Vec::new();
    FetchHeader { request_id: 6 }.encode(&mut bytes);
    assert_eq!(bytes, [0x05, 6]);
    assert_eq!(
        FetchHeader::decode(&bytes),
        Ok((FetchHeader { request_id: 6 }, 2))
    );
    // First object {3, 0} in subgroup 0 at priority 128: Group and Object
    // ID Deltas absolute, subgroup zero, priority given. The next object
    // in subgroup 0 of the same group takes the rest from the prior one:
    // flags 0. One in the prior subgroup, 4, says so with 0x01.
    let items = [object(3, Some(0), 0, b"ab"), object(3, Some(0), 1, b"c")];
    let flags = 0x08 | 0x04 | 0x10;
    assert_eq!(
        write_all(&items, false),
        [flags, 3, 0, 128, 2, b'a', b'b', 0x00, 1, b'c']
    );
    let items = [object(3, Some(4), 0, b"a"), object(3, Some(4), 1, b"b")];
    assert_eq!(
        write_all(&items, false),
        [flags | 0x03, 3, 4, 0, 128, 1, b'a', 0x01, 1, b'b']
    );
}

/// How the IDs count from the item before (11.4.1.1, 11.4.2.1).
#[test]
fn ids_on_a_fetch_stream_count_as_the_draft_says() {
    let first = [0x1C, 3, 5, 128, 0];
    let cases: [(&str, FetchItem, &[u8]); 7] = [
        // In a group: the prior ID plus the delta plus 2, as plus 1 needs
        // no delta.
        ("the next object", object(3, Some(0), 6, b""), &[0x00, 0]),
        ("one left out", object(3, Some(0), 7, b""), &[0x04, 0, 0]),
        // In a later group: the prior group plus the delta plus 1, and the
        // object's own ID.
        (
            "the next group",
            object(4, Some(0), 5, b""),
            &[0x0C, 0, 5, 0],
        ),
        // A range: the delta of the group as it is, and in the same group
        // the prior ID plus the delta plus 1.
        (
            "a range to the next object",
            range(3, 6, Missing::NonExistent),
            &[0x80, 0x8C, 0, 0],
        ),
        (
            "a range to another group",
            range(5, 6, Missing::Unknown),
            &[0x81, 0x0C, 2, 6],
        ),
        ("the group's end", FetchItem::EndOfGroup, &[0x80, 0x80]),
        ("the track's end", FetchItem::EndOfTrack, &[0x80, 0x81]),
    ];
    for (why, item, wire) in cases {
        let items = [object(3, Some(0), 5, b""), item];
        let bytes = write_all(&items, false);
        assert_eq!(bytes, [&first[..], wire].concat(), "{why}");
        assert_eq!(read_all(&bytes, false), items, "{why}");
    }
    // Counting down, the group's delta is taken away.
    let down = [object(3, Some(0), 5, b""), object(1, Some(0), 2, b"")];
    let bytes = write_all(&down, true);
    assert_eq!(bytes, [&first[..], &[0x0C, 1, 2, 0]].concat());
    assert_eq!(read_all(&bytes, true), down);
    // First on the stream, a range gives its place in full.
    let alone = [range(7, 9, Missing::Gone)];
    assert_eq!(write_all(&alone, false), [0x84, 0x0C, 7, 9]);
}

#[test]
fn a_broken_fetch_stream_is_refused_with_the_code_that_says_why() {
    use session_error::*;
    let check = |why: &str, code: u64, result: Result<(), Error>| match result {
        Err(Error::Protocol(found, _)) => assert_eq!(found, code, "{why}"),
        other => panic!("{why}: {other:?}"),
    };
    let cases: [(&str, &[u8]); 5] = [
        ("first object without its group", &[0x04 | 0x10, 0, 128, 0]),
        (
            "first object referring to a prior subgroup",
            &[0x0C | 0x10 | 0x01, 0, 0, 128, 0],
        ),
        ("first object without a priority", &[0x0C, 0, 0, 0]),
        ("the end of a group before any object", &[0x80, 0x80]),
        ("serialization flags 0x90", &[0x80, 0x90, 0, 0]),
    ];
    for (why, bytes) in cases {
        let result = FetchStream::new(false).next(bytes).map(|_| ());
        check(why, MALFORMED_OBJECT, result);
    }
    let header = FetchHeader::decode(&[0x06, 1]).map(|_| ());
    check("not a fetch stream", INVALID_STREAM_HEADER, header);
    // A group below zero, counting down, and an object after the last.
    for (why, next) in [
        ("a group below zero", &[0x0C, 5, 0, 0][..]),
        ("a range below zero", &[0x80, 0x8C, 5, 0][..]),
        (
            "an object after the last of its group",
            &[0x80, 0x80, 0x00, 0][..],
        ),
    ] {
        let mut reader = FetchStream::new(true);
        let first = write_all(&[object(1, Some(0), 0, b"a")], true);
        reader.next(&first).unwrap();
        let mut rest = next;
        let result = loop {
            match reader.next(rest) {
                Ok((_, used)) => rest = &rest[used..],
                Err(error) => break Err(error),
            }
        };
        check(why, DELTA_ENCODING_OVERFLOW, result);
    }
}

#[test]
fn a_cut_fetch_object_waits_for_more_bytes() {
    let bytes = write_all(&[object(0, Some(0), 0, b"payload")], false);
    for cut in 0..bytes.len() {
        assert_eq!(
            FetchStream::new(false).next(&bytes[..cut]),
            Err(Error::Incomplete),
            "cut at {cut}"
        );
    }
}

#[test]
fn writing_out_of_order_is_refused() {
    let mut writer = FetchStream::new(false);
    let mut bytes = Vec::new();
    writer
        .write(&object(5, Some(0), 3, b"a"), &mut bytes)
        .unwrap();
    assert!(writer
        .write(&object(4, Some(0), 0, b"b"), &mut bytes)
        .is_err());
    assert!(writer
        .write(&object(5, Some(0), 3, b"b"), &mut bytes)
        .is_err());
    assert!(writer
        .write(&range(5, 3, Missing::Gone), &mut bytes)
        .is_err());
}

#[test]
fn the_highest_object_id_is_written_back_as_read() {
    // Written back without overflowing, next to the one before and after
    // one left out.
    for before in [u64::MAX - 1, u64::MAX - 2] {
        let items = [
            object(0, Some(0), before, b"a"),
            object(0, Some(0), u64::MAX, b"b"),
        ];
        let bytes = write_all(&items, false);
        assert_eq!(read_all(&bytes, false), items);
    }
}

#[test]
fn damaged_fetch_input_never_panics() {
    let good = write_all(
        &[
            object(0, Some(0), 0, b"abc"),
            object(1, Some(3), 2, b"de"),
            range(5, 0, Missing::Unknown),
            FetchItem::EndOfGroup,
        ],
        false,
    );
    for index in 0..good.len() {
        for value in [0u8, 1, 0x3F, 0x40, 0x7F, 0x80, 0xC0, 0xFF] {
            let mut bytes = good.clone();
            bytes[index] = value;
            let mut reader = FetchStream::new(index % 2 == 0);
            let mut rest = &bytes[..];
            while let Ok((_, used)) = reader.next(rest) {
                rest = &rest[used..];
                if rest.is_empty() {
                    break;
                }
            }
        }
    }
}
