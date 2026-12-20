//! Round trips, hand-built bytes from the draft text, and malformed input.

use moqt::message::{setup_option, Redirect, REDIRECT_DETAIL};
use moqt::{
    request_error, session_error, Error, Filter, KeyValue, Location, Message, Namespace,
    ObjectContent, ObjectDatagram, Parameters, RequestError, SubgroupHeader, SubgroupId,
    SubgroupObject, SubgroupReader,
};

fn device() -> Namespace {
    Namespace::new(["rs", "site1", "dev42"])
}

fn at(group: u64, object: u64) -> Location {
    Location { group, object }
}

fn none() -> Parameters {
    Parameters::default()
}

/// Every parameter a SUBSCRIBE may carry.
fn subscribe_parameters() -> Parameters {
    Parameters {
        object_delivery_timeout: Some(200),
        authorization_tokens: vec![vec![3, 0x10, 1, 2, 3], vec![2, 7]],
        rendezvous_timeout: Some(5000),
        subgroup_delivery_timeout: Some(100),
        paused: Some(true),
        subscriber_priority: Some(1),
        location_filter: Some(Filter::To(at(4, 0), at(6, 9))),
        group_order: Some(2),
        fill: Some(Box::new(Parameters {
            fill_timeout: Some(10),
            location_filter: Some(Filter::From(at(1, 0))),
            ..none()
        })),
        new_group_request: Some(17),
        include_properties: Some(false),
        ..none()
    }
}

fn every_message() -> Vec<Message> {
    vec![
        Message::Setup {
            options: vec![
                // In ascending type order, as they are sent.
                KeyValue::Bytes(setup_option::PATH, b"/moq".to_vec()),
                KeyValue::Int(setup_option::MAX_AUTH_TOKEN_CACHE_SIZE, 4096),
                KeyValue::Bytes(setup_option::MOQT_IMPLEMENTATION, b"daphnis".to_vec()),
                KeyValue::Bytes(0x3F01, vec![]),
            ],
        },
        Message::Setup { options: vec![] },
        Message::Goaway {
            uri: b"moqt://relay2.example".to_vec(),
            timeout: 30_000,
        },
        Message::Goaway {
            uri: vec![],
            timeout: 0,
        },
        // Our own: cut off for 2.5 s, then reaching the core.
        Message::Reach {
            core: false,
            cut_off_ms: 2500,
        },
        Message::Reach {
            core: true,
            cut_off_ms: 0,
        },
        Message::Subscribe {
            request_id: 0,
            namespace: device(),
            name: b"signal".to_vec(),
            parameters: Parameters::default(),
        },
        Message::Subscribe {
            request_id: 1 << 40,
            namespace: device(),
            name: b"x".to_vec(),
            parameters: subscribe_parameters(),
        },
        Message::SubscribeOk {
            track_alias: 7,
            parameters: Parameters {
                expires: Some(0),
                largest_object: Some(Location {
                    group: 1,
                    object: 0,
                }),
                ..Parameters::default()
            },
            properties: vec![KeyValue::Int(0x38, 1), KeyValue::Bytes(0x39, b"x".to_vec())],
        },
        Message::RequestOk {
            parameters: Parameters::default(),
            properties: vec![],
        },
        Message::RequestError(RequestError {
            code: moqt::request_error::DOES_NOT_EXIST,
            retry_interval: 0,
            reason: "no such track".into(),
            details: vec![],
        }),
        Message::RequestError(RequestError {
            code: request_error::REDIRECT,
            retry_interval: 0,
            reason: String::new(),
            details: vec![
                // No URI, namespace "a", name "t", then one unknown.
                KeyValue::Bytes(REDIRECT_DETAIL, vec![0, 1, 1, b'a', 1, b't']),
                KeyValue::Int(0x40, 7),
            ],
        }),
        Message::RequestUpdate {
            request_id: 12,
            parameters: Parameters {
                paused: Some(false),
                namespace_prefix: Some(Namespace::new(["rs"])),
                ..none()
            },
        },
        Message::PublishStateNotify {
            parameters: Parameters {
                largest_object: Some(at(5, 1)),
                location_filter: Some(Filter::NextObject),
                ..none()
            },
        },
        Message::Fetch {
            request_id: 14,
            namespace: device(),
            name: b"signal".to_vec(),
            parameters: Parameters {
                fill_timeout: Some(2000),
                location_filter: Some(Filter::ToGroup(at(3, 1), 9)),
                ..none()
            },
        },
        Message::PublishNamespace {
            request_id: 2,
            namespace: device(),
            parameters: Parameters::default(),
        },
        Message::Namespace {
            suffix: Namespace::new(["dev42"]),
        },
        Message::NamespaceDone {
            suffix: Namespace::new(["dev42"]),
        },
        Message::SubscribeNamespace {
            request_id: 4,
            prefix: Namespace::default(),
            parameters: Parameters {
                authorization_tokens: vec![vec![1]],
                ..none()
            },
        },
        Message::PublishDone {
            status: moqt::publish_done::TRACK_ENDED,
            stream_count: 12,
            reason: String::new(),
        },
        Message::Publish {
            request_id: 6,
            namespace: device(),
            name: b"signal".to_vec(),
            track_alias: 3,
            parameters: Parameters {
                largest_object: Some(Location {
                    group: 2,
                    object: 0,
                }),
                paused: Some(true),
                subscribe_tracks_id: Some(10),
                ..Parameters::default()
            },
            properties: vec![KeyValue::Int(0x38, 1)],
        },
        Message::Publish {
            request_id: 8,
            namespace: device(),
            name: b"x".to_vec(),
            track_alias: 1 << 33,
            parameters: Parameters::default(),
            properties: vec![],
        },
        Message::SubscribeTracks {
            request_id: 10,
            prefix: Namespace::new(["rs", "site1"]),
            parameters: Parameters {
                object_delivery_timeout: Some(200),
                location_filter: Some(Filter::Groups(0)),
                track_name: Some(b"cert-request".to_vec()),
                ..none()
            },
        },
        Message::PublishSkipped {
            suffix: Namespace::new(["dev42"]),
            name: b"signal".to_vec(),
        },
    ]
}

#[test]
fn every_message_round_trips() {
    for message in every_message() {
        let mut bytes = Vec::new();
        message.encode(&mut bytes).unwrap();
        let (decoded, used) = Message::decode(&bytes).unwrap();
        assert_eq!(decoded, message);
        assert_eq!(used, bytes.len());
    }
}

#[test]
fn messages_back_to_back_on_a_stream() {
    let mut stream = Vec::new();
    for message in every_message() {
        message.encode(&mut stream).unwrap();
    }
    let mut at = 0;
    for message in every_message() {
        let (decoded, used) = Message::decode(&stream[at..]).unwrap();
        assert_eq!(decoded, message);
        at += used;
    }
    assert_eq!(at, stream.len());
}

#[test]
fn a_cut_message_waits_for_more_bytes() {
    for message in every_message() {
        let mut bytes = Vec::new();
        message.encode(&mut bytes).unwrap();
        for cut in 0..bytes.len() {
            assert_eq!(
                Message::decode(&bytes[..cut]),
                Err(Error::Incomplete),
                "{message:?} cut at {cut}"
            );
        }
    }
}

/// SUBSCRIBE written byte by byte from Figure 12, with a PAUSED and a
/// LOCATION_FILTER parameter.
#[test]
fn subscribe_matches_the_draft_layout() {
    let bytes = [
        0x03, // type
        0x19, // length 25, a varint
        0x02, // request ID 2
        0x02, // two namespace fields
        0x02, b'r', b's', // "rs"
        0x05, b'd', b'e', b'v', b'4', b'2', // "dev42"
        0x06, b's', b'i', b'g', b'n', b'a', b'l', // name
        0x02, // two parameters
        0x11, 0x01, // PAUSED = 1, a uint8
        0x10, 0x02, 0x05, 0x00, // LOCATION_FILTER (0x21): from {5, 0}
    ];
    let (message, used) = Message::decode(&bytes).unwrap();
    assert_eq!(used, bytes.len());
    assert_eq!(
        message,
        Message::Subscribe {
            request_id: 2,
            namespace: Namespace::new(["rs", "dev42"]),
            name: b"signal".to_vec(),
            parameters: Parameters {
                paused: Some(true),
                location_filter: Some(Filter::From(at(5, 0))),
                ..Parameters::default()
            },
        }
    );
    let mut again = Vec::new();
    message.encode(&mut again).unwrap();
    assert_eq!(again, bytes);
}

/// Each form of the location filter in a FETCH, from Table 6.
#[test]
fn location_filters_match_the_draft_layout() {
    let cases: [(Filter, &[u8]); 6] = [
        (Filter::None, &[0]),
        (Filter::Groups(2), &[1, 2]),
        (Filter::From(at(5, 3)), &[2, 5, 3]),
        // The end group counts from the start group.
        (Filter::ToGroup(at(5, 3), 7), &[3, 5, 3, 2]),
        (Filter::To(at(5, 3), at(5, 4)), &[4, 5, 3, 0, 4]),
        (Filter::NextObject, &[5]),
    ];
    for (filter, wire) in cases {
        let fetch = Message::Fetch {
            request_id: 0,
            namespace: Namespace::new(["fw"]),
            name: b"v".to_vec(),
            parameters: Parameters {
                location_filter: Some(filter),
                ..none()
            },
        };
        let mut payload = vec![0, 1, 2, b'f', b'w', 1, b'v', 1, 0x21];
        payload.extend_from_slice(wire);
        let mut bytes = Vec::new();
        fetch.encode(&mut bytes).unwrap();
        assert_eq!(bytes, framed(0x16, &payload), "{filter:?}");
        assert_eq!(Message::decode(&bytes), Ok((fetch, bytes.len())));
    }
}

#[test]
fn a_long_message_has_a_longer_length() {
    for (size, length) in [(100, 1), (200, 2), (8192, 2)] {
        let message = Message::Goaway {
            uri: vec![b'u'; size],
            timeout: 5,
        };
        let mut bytes = vec![0xEE];
        message.encode(&mut bytes).unwrap();
        // Type, length, then the URI's own length, the URI and the timeout.
        let uri_length = if size < 128 { 1 } else { 2 };
        assert_eq!(bytes.len(), 1 + 1 + length + uri_length + size + 1);
        assert_eq!(
            Message::decode(&bytes[1..]),
            Ok((message, bytes.len() - 1)),
            "{size}"
        );
    }
}

/// A peer that says a message is longer than any may be is not given the
/// memory to send it.
#[test]
fn a_message_over_the_limit_is_refused_by_its_length() {
    let mut bytes = vec![0x03];
    moqt::varint::put(&mut bytes, 0x1_0000);
    assert!(matches!(
        Message::decode(&bytes),
        Err(Error::Protocol(session_error::FIELD_LENGTH_EXCEEDED, _))
    ));
    let mut bytes = vec![0x03];
    moqt::varint::put(&mut bytes, 0xFFFF);
    assert_eq!(Message::decode(&bytes), Err(Error::Incomplete));
}

#[test]
fn setup_uses_the_two_byte_type_and_ignores_unknown_options() {
    let message = Message::Setup {
        options: vec![KeyValue::Bytes(setup_option::PATH, b"/".to_vec())],
    };
    let mut bytes = Vec::new();
    message.encode(&mut bytes).unwrap();
    // 0x2F00 as a two-byte vi64 is 0xAF 0x00.
    assert_eq!(&bytes[..2], &[0xAF, 0x00]);
    // Unknown options, repeated, are kept and not refused (9.1).
    let unknown = Message::Setup {
        options: vec![KeyValue::Int(0x40, 1), KeyValue::Int(0x40, 2)],
    };
    let mut bytes = Vec::new();
    unknown.encode(&mut bytes).unwrap();
    assert_eq!(Message::decode(&bytes).unwrap().0, unknown);
}

fn framed(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![kind, payload.len() as u8];
    bytes.extend_from_slice(payload);
    bytes
}

#[test]
fn malformed_messages_are_refused_with_the_code_that_says_why() {
    use session_error::*;
    let overflow = [0xFF; 9];
    // A SUBSCRIBE to "a", "t" with these parameters, their count first.
    let subscribe = |parameters: &[u8]| {
        let mut payload = vec![0, 1, 1, b'a', 1, b't'];
        payload.extend_from_slice(parameters);
        framed(0x03, &payload)
    };
    let cases: &[(&str, u64, Vec<u8>)] = &[
        ("unknown type", UNEXPECTED_MESSAGE, framed(0x7E, &[])),
        ("an old setup", UNEXPECTED_MESSAGE, framed(0x20, &[])),
        ("an old PUBLISH_OK", UNEXPECTED_MESSAGE, framed(0x1E, &[])),
        ("an old FETCH_OK", UNEXPECTED_MESSAGE, framed(0x18, &[])),
        (
            "empty namespace field",
            INVALID_TRACK_NAMESPACE,
            framed(0x06, &[0, 1, 0, 0]),
        ),
        ("33 namespace fields", INVALID_TRACK_NAMESPACE, {
            let mut payload = vec![0, 33];
            for _ in 0..33 {
                payload.extend_from_slice(&[1, b'a']);
            }
            payload.push(0);
            framed(0x06, &payload)
        }),
        (
            "empty track name",
            PROTOCOL_VIOLATION,
            framed(0x03, &[0, 1, 1, b'a', 0, 0]),
        ),
        (
            "bytes after the message",
            MALFORMED_MESSAGE,
            framed(0x0E, &[1, 1, b'a', 0xFF]),
        ),
        (
            "field past the length",
            MALFORMED_MESSAGE,
            framed(0x0E, &[2, 1, b'a']),
        ),
        (
            "unknown parameter",
            INVALID_PARAMETER,
            subscribe(&[1, 0x7E, 0]),
        ),
        (
            "FORWARD, which is no more",
            INVALID_PARAMETER,
            subscribe(&[1, 0x10, 1]),
        ),
        (
            "a parameter of another message",
            INVALID_PARAMETER,
            subscribe(&[1, 0x08, 1]),
        ),
        (
            "any parameter in a NAMESPACE",
            INVALID_PARAMETER,
            framed(0x08, &[1, 1, b'a', 1, 0x03, 0]),
        ),
        (
            "repeated parameter",
            INVALID_PARAMETER,
            subscribe(&[2, 0x11, 1, 0, 1]),
        ),
        ("PAUSED 2", INVALID_PARAMETER, subscribe(&[1, 0x11, 2])),
        ("GROUP_ORDER 0", INVALID_PARAMETER, subscribe(&[1, 0x22, 0])),
        (
            "unknown filter",
            INVALID_PARAMETER,
            subscribe(&[1, 0x21, 6]),
        ),
        (
            "a rendezvous timeout inside FILL_PARAMETERS",
            INVALID_PARAMETER,
            subscribe(&[1, 0x23, 1, 0x04, 1]),
        ),
        (
            "a parameter type that overflows",
            DELTA_ENCODING_OVERFLOW,
            {
                let mut parameters = vec![2, 0x11, 1];
                parameters.extend_from_slice(&overflow);
                subscribe(&parameters)
            },
        ),
        (
            "a filter whose end group overflows",
            DELTA_ENCODING_OVERFLOW,
            {
                let mut parameters = vec![1, 0x21, 3, 1, 0];
                parameters.extend_from_slice(&overflow);
                subscribe(&parameters)
            },
        ),
        (
            "REDIRECT without where to",
            MALFORMED_MESSAGE,
            framed(0x05, &[0x34, 0, 0]),
        ),
        (
            "a redirect cut short",
            MALFORMED_KEY_VALUE,
            framed(0x05, &[0x34, 0, 0, 1, 2, 0, 1]),
        ),
        // REACH, type 0x3F10 as a two-byte varint, with core neither 0
        // nor 1, and with nothing after the flag.
        ("REACH core 2", INVALID_FIELD, vec![0xBF, 0x10, 2, 2, 0]),
        ("REACH cut short", MALFORMED_MESSAGE, vec![0xBF, 0x10, 1, 0]),
    ];
    for (why, code, bytes) in cases {
        match Message::decode(bytes) {
            Err(Error::Protocol(found, _)) => assert_eq!(found, *code, "{why}"),
            other => panic!("{why}: {other:?}"),
        }
    }
}

#[test]
fn a_parameter_a_message_may_not_carry_is_not_written() {
    for message in [
        Message::RequestOk {
            parameters: Parameters {
                paused: Some(true),
                ..none()
            },
            properties: vec![],
        },
        Message::Subscribe {
            request_id: 0,
            namespace: device(),
            name: b"t".to_vec(),
            parameters: Parameters {
                range_filters: true,
                ..none()
            },
        },
    ] {
        let result = message.encode(&mut Vec::new());
        assert!(
            matches!(
                result,
                Err(Error::Protocol(session_error::INVALID_PARAMETER, _))
            ),
            "{message:?}: {result:?}"
        );
    }
}

/// We allow no range filters, so they are read past, and the request can
/// be refused with INVALID_FILTER instead of the session closed.
#[test]
fn range_filters_are_read_past_and_marked() {
    // SUBSCRIBE with a SUBGROUP_FILTER (0x25) of 3 bytes, an
    // OBJECTID_FILTER (0x26) of none, then NEW_GROUP_REQUEST (0x32).
    let payload = [0, 1, 1, b'a', 1, b't', 3, 0x25, 3, 0, 1, 2, 1, 0, 0x0C, 9];
    let (message, _) = Message::decode(&framed(0x03, &payload)).unwrap();
    let (_, parameters) = message.request().unwrap();
    assert!(parameters.range_filters);
    assert_eq!(parameters.new_group_request, Some(9));
}

#[test]
fn a_redirect_says_where_to_ask_instead() {
    let error = |code, details| RequestError {
        code,
        retry_interval: 0,
        reason: String::new(),
        details,
    };
    let detail = KeyValue::Bytes(REDIRECT_DETAIL, vec![1, b'u', 1, 1, b'a', 1, b't']);
    let redirect = Redirect {
        uri: b"u".to_vec(),
        namespace: Namespace::new(["a"]),
        name: b"t".to_vec(),
    };
    assert_eq!(
        error(request_error::REDIRECT, vec![detail.clone()]).redirect(),
        Ok(Some(redirect))
    );
    // With another code the detail means nothing.
    assert_eq!(
        error(request_error::TIMEOUT, vec![detail]).redirect(),
        Ok(None)
    );
    assert!(error(request_error::REDIRECT, vec![]).redirect().is_err());
}

#[test]
fn a_known_request_not_built_can_be_refused() {
    assert_eq!(
        Message::decode(&framed(0x0D, &[])),
        Err(Error::NotImplemented(0x0D))
    );
}

#[test]
fn a_key_value_pair_with_a_short_value_is_a_formatting_error() {
    // Option 0x01 says 5 bytes and gives 2.
    let setup = [0xAF, 0x00, 0x04, 0x01, 0x05, b'/', b'a'];
    assert!(matches!(
        Message::decode(&setup),
        Err(Error::Protocol(session_error::MALFORMED_KEY_VALUE, _))
    ));
}

#[test]
fn namespace_prefixes_match_field_by_field() {
    let device = device();
    assert!(Namespace::new(["rs"]).is_prefix_of(&device));
    assert!(Namespace::default().is_prefix_of(&device));
    assert!(device.is_prefix_of(&device));
    assert!(!Namespace::new(["r"]).is_prefix_of(&device));
    assert!(!Namespace::new(["rssite1"]).is_prefix_of(&device));
    let prefix = Namespace::new(["rs", "site1"]);
    let suffix = device.suffix_after(&prefix).unwrap();
    assert_eq!(suffix, Namespace::new(["dev42"]));
    assert_eq!(Namespace::join(&prefix, &suffix), device);
    assert_eq!(
        Namespace::new(["example.net", "team2"]).to_string(),
        "example.2enet-team2"
    );
}

fn datagram(content: ObjectContent<'_>) -> ObjectDatagram<'_> {
    ObjectDatagram {
        track_alias: 3,
        group: 1000,
        object: 0,
        priority: None,
        properties: None,
        end_of_group: false,
        content,
    }
}

#[test]
fn datagrams_round_trip_in_every_shape() {
    let voice = [0x55u8; 120];
    let properties = {
        let mut bytes = Vec::new();
        KeyValue::write_all(&[KeyValue::Int(0x38, 48_000)], &mut bytes).unwrap();
        bytes
    };
    let mut shapes = Vec::new();
    for object in [0, 5] {
        for priority in [None, Some(7)] {
            for with_properties in [false, true] {
                for end_of_group in [false, true] {
                    for content in [
                        ObjectContent::Payload(&voice[..]),
                        ObjectContent::Status(0x4),
                    ] {
                        if end_of_group && matches!(content, ObjectContent::Status(_)) {
                            continue;
                        }
                        if with_properties && matches!(content, ObjectContent::Status(_)) {
                            continue;
                        }
                        shapes.push(ObjectDatagram {
                            object,
                            priority,
                            properties: with_properties.then_some(&properties[..]),
                            end_of_group,
                            ..datagram(content)
                        });
                    }
                }
            }
        }
    }
    for shape in shapes {
        let mut bytes = Vec::new();
        shape.encode(&mut bytes).unwrap();
        assert_eq!(ObjectDatagram::decode(&bytes).unwrap(), shape);
    }
}

#[test]
fn a_voice_datagram_is_small() {
    // One 20 ms Opus packet, object 0 in its own group.
    let voice = [0u8; 120];
    let mut bytes = Vec::new();
    datagram(ObjectContent::Payload(&voice))
        .encode(&mut bytes)
        .unwrap();
    // Type, alias 3, group 1000 (two bytes), then the payload.
    assert_eq!(bytes.len(), 1 + 1 + 2 + 120);
    assert_eq!(bytes[0], 0x0C);
}

#[test]
fn an_empty_object_that_ends_its_group_keeps_its_end_of_group() {
    // A status datagram cannot end a group (11.2), so an empty object
    // that does is written with END_OF_GROUP and no payload, a form the
    // draft's types allow: a relay passes on what a publisher sent.
    let last = ObjectDatagram {
        object: 5,
        end_of_group: true,
        ..datagram(ObjectContent::Payload(&[]))
    };
    let mut bytes = Vec::new();
    last.encode(&mut bytes).unwrap();
    assert_eq!(bytes[0], 0x0A);
    assert_eq!(ObjectDatagram::decode(&bytes).unwrap(), last);
}

#[test]
fn an_empty_normal_object_is_sent_as_a_status() {
    let mut bytes = Vec::new();
    datagram(ObjectContent::Payload(&[]))
        .encode(&mut bytes)
        .unwrap();
    assert_eq!(
        ObjectDatagram::decode(&bytes).unwrap().content,
        ObjectContent::Status(0)
    );
}

#[test]
fn malformed_datagrams_are_refused() {
    use session_error::*;
    for (code, bytes) in [
        // Status with end of group; a subgroup type, not a datagram.
        (INVALID_STREAM_HEADER, &[0x22, 1, 1, 0][..]),
        (INVALID_STREAM_HEADER, &[0x10, 1, 1][..]),
        (INVALID_OBJECT_STATUS, &[0x2C, 1, 1, 9][..]),
        // Properties bit, empty properties; bytes after the status; cut
        // short.
        (MALFORMED_OBJECT, &[0x0D, 1, 1, 0][..]),
        (MALFORMED_OBJECT, &[0x2C, 1, 1, 0, 0][..]),
        (MALFORMED_OBJECT, &[0x0C, 1][..]),
    ] {
        match ObjectDatagram::decode(bytes) {
            Err(Error::Protocol(found, _)) => assert_eq!(found, code, "{bytes:02x?}"),
            other => panic!("{bytes:02x?}: {other:?}"),
        }
    }
}

#[test]
fn subgroup_streams_round_trip() {
    let headers = [
        SubgroupHeader {
            track_alias: 9,
            group: 4,
            subgroup: SubgroupId::Zero,
            priority: Some(2),
            has_properties: false,
            end_of_group: true,
            first_object: true,
        },
        SubgroupHeader {
            track_alias: 9,
            group: 4,
            subgroup: SubgroupId::Explicit(3),
            priority: None,
            has_properties: true,
            end_of_group: false,
            first_object: false,
        },
        SubgroupHeader {
            track_alias: 1 << 50,
            group: u64::MAX,
            subgroup: SubgroupId::FirstObject,
            priority: None,
            has_properties: false,
            end_of_group: false,
            first_object: false,
        },
    ];
    let properties = [0x38u8, 0x05];
    for header in headers {
        let objects = [
            SubgroupObject {
                object: 2,
                properties: header.has_properties.then_some(&properties[..]),
                content: ObjectContent::Payload(b"call accept"),
            },
            SubgroupObject {
                object: 3,
                properties: None,
                content: ObjectContent::Payload(b"x"),
            },
            SubgroupObject {
                object: 10,
                properties: None,
                content: ObjectContent::Status(0x3),
            },
        ];
        let mut stream = Vec::new();
        header.encode(&mut stream);
        let mut writer = SubgroupReader::new(header);
        for object in &objects {
            writer.write(object, &mut stream).unwrap();
        }

        let (read_header, mut at) = SubgroupHeader::decode(&stream).unwrap();
        assert_eq!(read_header, header);
        let mut reader = SubgroupReader::new(read_header);
        for object in &objects {
            let (read, used) = reader.next(&stream[at..]).unwrap();
            assert_eq!(&read, object);
            at += used;
        }
        assert_eq!(at, stream.len());
        assert!(reader.subgroup_id(Some(2)).is_some());
    }
}

#[test]
fn a_cut_subgroup_object_waits_for_more_bytes() {
    let header = SubgroupHeader {
        track_alias: 1,
        group: 1,
        subgroup: SubgroupId::Zero,
        priority: None,
        has_properties: true,
        end_of_group: false,
        first_object: true,
    };
    let mut bytes = Vec::new();
    SubgroupReader::new(header)
        .write(
            &SubgroupObject {
                object: 300,
                properties: Some(&[0x38, 0x01]),
                content: ObjectContent::Payload(b"hello"),
            },
            &mut bytes,
        )
        .unwrap();
    for cut in 0..bytes.len() {
        assert_eq!(
            SubgroupReader::new(header).next(&bytes[..cut]),
            Err(Error::Incomplete)
        );
    }
    let mut header_bytes = Vec::new();
    header.encode(&mut header_bytes);
    for cut in 0..header_bytes.len() {
        assert_eq!(
            SubgroupHeader::decode(&header_bytes[..cut]),
            Err(Error::Incomplete)
        );
    }
}

#[test]
fn invalid_subgroup_types_are_refused() {
    for kind in [0x16u8, 0x1F, 0x00, 0x0C, 0x20, 0x7E] {
        assert!(
            matches!(
                SubgroupHeader::decode(&[kind, 1, 1, 1, 1]),
                Err(Error::Protocol(..))
            ),
            "{kind:#x}"
        );
    }
}

#[test]
fn object_ids_must_rise_when_writing() {
    let mut writer = SubgroupReader::new(SubgroupHeader {
        track_alias: 1,
        group: 1,
        subgroup: SubgroupId::Zero,
        priority: None,
        has_properties: false,
        end_of_group: false,
        first_object: false,
    });
    let object = |id| SubgroupObject {
        object: id,
        properties: None,
        content: ObjectContent::Payload(b"a"),
    };
    let mut out = Vec::new();
    writer.write(&object(5), &mut out).unwrap();
    assert!(writer.write(&object(5), &mut out).is_err());
}

/// Every prefix and every single-byte change of valid input either reads or
/// fails cleanly; nothing panics.
#[test]
fn damaged_input_never_panics() {
    let mut samples: Vec<Vec<u8>> = Vec::new();
    for message in every_message() {
        let mut bytes = Vec::new();
        message.encode(&mut bytes).unwrap();
        samples.push(bytes);
    }
    let mut voice = Vec::new();
    datagram(ObjectContent::Payload(b"opus"))
        .encode(&mut voice)
        .unwrap();
    samples.push(voice);
    for sample in &samples {
        for at in 0..sample.len() {
            for value in [0x00, 0x3F, 0x7F, 0x80, 0xBF, 0xFF] {
                let mut damaged = sample.clone();
                damaged[at] = value;
                let _ = Message::decode(&damaged);
                let _ = ObjectDatagram::decode(&damaged);
                let _ = SubgroupHeader::decode(&damaged);
                let _ = KeyValue::read_all(&damaged);
            }
        }
    }
}
