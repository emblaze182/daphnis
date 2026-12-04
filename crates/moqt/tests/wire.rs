//! Round trips, hand-built bytes from the draft text, and malformed input.

use moqt::message::setup_option;
use moqt::{
    Error, Filter, KeyValue, Location, Message, Namespace, ObjectContent, ObjectDatagram,
    Parameters, RequestError, SubgroupHeader, SubgroupId, SubgroupObject, SubgroupReader,
};

fn device() -> Namespace {
    Namespace::new(["rs", "site1", "dev42"])
}

fn every_message() -> Vec<Message> {
    let full = Parameters {
        object_delivery_timeout: Some(200),
        authorization_tokens: vec![vec![3, 0x10, 1, 2, 3], vec![2, 7]],
        rendezvous_timeout: Some(5000),
        subgroup_delivery_timeout: Some(100),
        expires: Some(60_000),
        largest_object: Some(Location {
            group: 9,
            object: 3,
        }),
        fill_timeout: Some(10),
        forward: Some(true),
        subscriber_priority: Some(1),
        subscription_filter: Some(Filter::AbsoluteRange(
            Location {
                group: 4,
                object: 0,
            },
            2,
        )),
        group_order: Some(2),
        new_group_request: Some(17),
        namespace_prefix: Some(Namespace::new(["rs"])),
        track_name: Some(b"cert-request".to_vec()),
    };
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
            request_id: None,
        },
        Message::Goaway {
            uri: vec![],
            timeout: 0,
            request_id: Some(6),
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
            name: vec![],
            parameters: full.clone(),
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
            redirect: vec![],
        }),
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
                forward: Some(false),
                ..Parameters::default()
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
                forward: Some(false),
                ..Parameters::default()
            },
            properties: vec![KeyValue::Int(0x38, 1)],
        },
        Message::Publish {
            request_id: 8,
            namespace: device(),
            name: vec![],
            track_alias: 1 << 33,
            parameters: Parameters::default(),
            properties: vec![],
        },
        Message::SubscribeTracks {
            request_id: 10,
            prefix: Namespace::new(["rs", "site1"]),
            parameters: Parameters::default(),
        },
        Message::PublishBlocked {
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

/// SUBSCRIBE written byte by byte from Figure 10, with a FORWARD parameter.
#[test]
fn subscribe_matches_the_draft_layout() {
    let bytes = [
        0x03, // type
        0x00, 0x15, // length 21
        0x02, // request ID 2
        0x02, // two namespace fields
        0x02, b'r', b's', // "rs"
        0x05, b'd', b'e', b'v', b'4', b'2', // "dev42"
        0x06, b's', b'i', b'g', b'n', b'a', b'l', // name
        0x01, // one parameter
        0x10, 0x00, // FORWARD = 0, a uint8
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
                forward: Some(false),
                ..Parameters::default()
            },
        }
    );
    let mut again = Vec::new();
    message.encode(&mut again).unwrap();
    assert_eq!(again, bytes);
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
    // Unknown options, repeated, are kept and not refused (10.3).
    let unknown = Message::Setup {
        options: vec![KeyValue::Int(0x40, 1), KeyValue::Int(0x40, 2)],
    };
    let mut bytes = Vec::new();
    unknown.encode(&mut bytes).unwrap();
    assert_eq!(Message::decode(&bytes).unwrap().0, unknown);
}

fn framed(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![kind, 0, payload.len() as u8];
    bytes.extend_from_slice(payload);
    bytes
}

#[test]
fn malformed_messages_are_refused() {
    let cases: &[(&str, Vec<u8>)] = &[
        ("unknown type", framed(0x7E, &[])),
        ("reserved old setup", framed(0x20, &[])),
        ("empty namespace field", framed(0x06, &[0, 1, 0, 0])),
        ("33 namespace fields", {
            let mut payload = vec![0, 33];
            for _ in 0..33 {
                payload.extend_from_slice(&[1, b'a']);
            }
            payload.push(0);
            framed(0x06, &payload)
        }),
        ("bytes after the message", framed(0x08, &[1, 1, b'a', 0xFF])),
        ("field past the length", framed(0x08, &[2, 1, b'a'])),
        ("unknown parameter", framed(0x06, &[0, 0, 1, 0x7E, 0])),
        (
            "repeated parameter",
            framed(0x06, &[0, 0, 2, 0x10, 1, 0, 1]),
        ),
        ("FORWARD 2", framed(0x06, &[0, 0, 1, 0x10, 2])),
        ("GROUP_ORDER 0", framed(0x06, &[0, 0, 1, 0x22, 0])),
        ("unknown filter", framed(0x06, &[0, 0, 1, 0x21, 1, 9])),
        // REACH, type 0x3F10 as a two-byte varint, with core neither 0
        // nor 1, and with nothing after the flag.
        ("REACH core 2", vec![0xBF, 0x10, 0, 2, 2, 0]),
        ("REACH cut short", vec![0xBF, 0x10, 0, 1, 0]),
    ];
    for (why, bytes) in cases {
        let result = Message::decode(bytes);
        assert!(
            matches!(
                result,
                Err(Error::Protocol(_) | Error::UnknownMessage(_) | Error::KeyValue(_))
            ),
            "{why}: {result:?}"
        );
    }
}

#[test]
fn known_requests_not_built_can_be_refused() {
    for kind in [0x0Du8, 0x02] {
        assert_eq!(
            Message::decode(&framed(kind, &[])),
            Err(Error::NotImplemented(u64::from(kind)))
        );
    }
}

#[test]
fn a_key_value_pair_with_a_short_value_is_a_formatting_error() {
    // Option 0x01 says 5 bytes and gives 2.
    let setup = [0xAF, 0x00, 0x00, 0x04, 0x01, 0x05, b'/', b'a'];
    assert!(matches!(Message::decode(&setup), Err(Error::KeyValue(_))));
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
    // A status datagram cannot end a group (11.3.1), so an empty object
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
    for bytes in [
        &[0x22, 1, 1, 0][..],    // status with end of group
        &[0x10, 1, 1][..],       // a subgroup type, not a datagram
        &[0x2C, 1, 1, 9][..],    // unknown status
        &[0x0D, 1, 1, 0][..],    // properties bit, empty properties
        &[0x2C, 1, 1, 0, 0][..], // bytes after the status
        &[0x0C, 1][..],          // cut short
    ] {
        assert!(
            matches!(ObjectDatagram::decode(bytes), Err(Error::Protocol(_))),
            "{bytes:02x?}"
        );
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
                Err(Error::Protocol(_))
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
