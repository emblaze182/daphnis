//! FETCH, FETCH_OK and the FETCH data stream (10.12, 10.13, 11.4.4):
//! round trips, bytes built by hand from the draft text, and broken input.

use moqt::{
    Error, FetchHeader, FetchItem, FetchKind, FetchObject, FetchStream, KeyValue, Location,
    Message, Namespace, Parameters,
};

fn at(group: u64, object: u64) -> Location {
    Location { group, object }
}

fn firmware() -> FetchKind {
    FetchKind::Standalone {
        namespace: Namespace::new(["fw", "model-a"]),
        name: b"2.4.1".to_vec(),
        start: at(0, 0),
        end: at(750, 0),
    }
}

fn round_trip(message: &Message) {
    let mut bytes = Vec::new();
    message.encode(&mut bytes).unwrap();
    assert_eq!(Message::decode(&bytes), Ok((message.clone(), bytes.len())));
}

#[test]
fn fetch_and_fetch_ok_round_trip() {
    for kind in [
        firmware(),
        FetchKind::RelativeJoining {
            joining_request_id: 4,
            start: 2,
        },
        FetchKind::AbsoluteJoining {
            joining_request_id: 6,
            start: 0,
        },
    ] {
        let fetch = Message::Fetch {
            request_id: 8,
            kind,
            parameters: Parameters {
                group_order: Some(1),
                fill_timeout: Some(2000),
                ..Parameters::default()
            },
        };
        assert!(fetch.is_request());
        assert_eq!(fetch.request_id(), Some(8));
        round_trip(&fetch);
    }
    round_trip(&Message::FetchOk {
        end_of_track: true,
        end: at(749, 3),
        parameters: Parameters::default(),
        properties: vec![KeyValue::Int(0x22, 1)],
    });
}

#[test]
fn a_standalone_fetch_matches_the_draft_layout() {
    let fetch = Message::Fetch {
        request_id: 2,
        kind: FetchKind::Standalone {
            namespace: Namespace::new(["fw"]),
            name: b"v1".to_vec(),
            start: at(5, 0),
            end: at(7, 0),
        },
        parameters: Parameters::default(),
    };
    let mut bytes = Vec::new();
    fetch.encode(&mut bytes).unwrap();
    // Type 0x16, length, Request ID 2, Fetch Type 1, one namespace field
    // "fw", name "v1", start {5, 0}, end {7, 0}, no parameters.
    let payload = [2, 1, 1, 2, b'f', b'w', 2, b'v', b'1', 5, 0, 7, 0, 0];
    let mut expected = vec![0x16, 0, payload.len() as u8];
    expected.extend_from_slice(&payload);
    assert_eq!(bytes, expected);
}

#[test]
fn a_broken_fetch_is_a_protocol_violation() {
    let framed = |kind: u8, payload: &[u8]| {
        let mut bytes = vec![kind, 0, payload.len() as u8];
        bytes.extend_from_slice(payload);
        bytes
    };
    let cases: [(&str, Vec<u8>); 4] = [
        ("an unknown fetch type", framed(0x16, &[2, 4, 1, 0, 0])),
        (
            "an end before the start",
            framed(0x16, &[2, 1, 1, 2, b'f', b'w', 1, b'v', 5, 3, 5, 3, 0]),
        ),
        ("End Of Track of 2", framed(0x18, &[2, 1, 0, 0])),
        ("a cut FETCH_OK", framed(0x18, &[1, 1])),
    ];
    for (why, bytes) in cases {
        let result = Message::decode(&bytes);
        assert!(
            matches!(result, Err(Error::Protocol(_))),
            "{why}: {result:?}"
        );
    }
    // The end is the last object plus one: {5, 4} asks for {5, 3} alone.
    let one = framed(0x16, &[2, 1, 1, 2, b'f', b'w', 1, b'v', 5, 3, 5, 4, 0]);
    assert!(Message::decode(&one).is_ok());
}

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
        FetchItem::EndOfRange {
            group: 4,
            object: 2,
            unknown: true,
        },
        object(4, Some(0), 3, b"after"),
        FetchItem::EndOfRange {
            group: 9,
            object: 0,
            unknown: false,
        },
    ];
    let bytes = write_all(&ascending, false);
    assert_eq!(read_all(&bytes, false), ascending);
    let descending = vec![
        object(9, Some(0), 0, b"a"),
        object(9, Some(0), 1, b"b"),
        object(3, Some(2), 0, b"c"),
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

#[test]
fn a_broken_fetch_stream_is_a_protocol_violation() {
    let cases: [(&str, &[u8]); 5] = [
        ("first object without its group", &[0x04 | 0x10, 0, 128, 0]),
        (
            "first object referring to a prior subgroup",
            &[0x0C | 0x10 | 0x01, 0, 0, 128, 0],
        ),
        ("first object without a priority", &[0x0C, 0, 0, 0]),
        ("serialization flags 0x80", &[0x40, 0x80, 0, 0]),
        ("not a fetch stream", &[0x06, 1]),
    ];
    for (why, bytes) in cases {
        let result = if why == "not a fetch stream" {
            FetchHeader::decode(bytes).map(|_| ())
        } else {
            FetchStream::new(false).next(bytes).map(|_| ())
        };
        assert!(
            matches!(result, Err(Error::Protocol(_))),
            "{why}: {result:?}"
        );
    }
    // A group below zero, counting down.
    let mut reader = FetchStream::new(true);
    let first = write_all(&[object(1, Some(0), 0, b"a")], true);
    reader.next(&first).unwrap();
    assert!(matches!(
        reader.next(&[0x08 | 0x04, 5, 0, 0]),
        Err(Error::Protocol(_))
    ));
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
        .write(&object(5, Some(0), 2, b"b"), &mut bytes)
        .is_err());
}

#[test]
fn the_highest_object_id_is_written_back_as_read() {
    // In one group the Object ID is the prior one plus the delta
    // (11.4.4.1), so a delta of 0 gives the same ID again, also the
    // highest a vi64 holds; it is written back without overflowing.
    let items = [
        object(0, Some(0), u64::MAX, b"a"),
        object(0, Some(0), u64::MAX, b"b"),
    ];
    let bytes = write_all(&items, false);
    assert_eq!(read_all(&bytes, false), items);
}

#[test]
fn damaged_fetch_input_never_panics() {
    let good = write_all(
        &[
            object(0, Some(0), 0, b"abc"),
            object(1, Some(3), 2, b"de"),
            FetchItem::EndOfRange {
                group: 5,
                object: 0,
                unknown: true,
            },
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
