//! Writes the starting inputs of the fuzz targets into the folder given,
//! one folder a target, from the crates' own writers and test issuer: a
//! fuzzer that starts from well-formed input reaches the deeper fields
//! sooner. `seeds DIR`.

use device_auth::pki::Issuer;
use device_auth::{Scope, ServerRole};
use director::state::{DirectorPlace, Directors, State};
use director::times::{Figure, Network, NetworkTime, Times};
use moqt::{
    request_error, FetchHeader, FetchItem, FetchObject, FetchStream, Filter, KeyValue, Location,
    Message, Missing, Namespace, ObjectContent, ObjectDatagram, Parameters, RequestError,
    SubgroupHeader, SubgroupId, SubgroupObject, SubgroupReader,
};
use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::args().nth(1).ok_or("seeds DIR")?;
    let dir = Path::new(&dir);
    let write = |target: &str, name: &str, bytes: &[u8]| -> std::io::Result<()> {
        let folder = dir.join(target);
        std::fs::create_dir_all(&folder)?;
        std::fs::write(folder.join(name), bytes)
    };

    // Certificates as the relay sees them: the issuer's, a device's, a
    // server's, a relay's with its scope in alternative names.
    let issuer = Issuer::new("seed issuer")?;
    write("certificate", "issuer", &issuer.certificate())?;
    write(
        "certificate",
        "device",
        &issuer.client("xx/acme/d1")?.certificate,
    )?;
    let server = issuer.server_role(ServerRole::CoreRelay, "c1", "localhost")?;
    write("certificate", "core-relay", &server.certificate)?;
    let relay = issuer.relay_serving("l1", "localhost", &["xx/acme/**"], &["l2"])?;
    write("certificate", "relay", &relay.certificate)?;
    let scope = Scope {
        serves: vec!["xx/acme/**".to_string()],
        hears: vec!["yy/**".to_string()],
        relays: vec!["l3".to_string()],
    };
    let scoped = issuer.relay_scoped("l2", "localhost", &scope, None)?;
    write("certificate", "relay-scoped", &scoped.certificate)?;

    // moqt: the first byte picks the reader (fuzz_targets/wire.rs).
    let namespace = Namespace(vec![b"xx".to_vec(), b"acme".to_vec(), b"d1".to_vec()]);
    let start = Location {
        group: 2,
        object: 1,
    };
    // All that both SUBSCRIBE and SUBSCRIBE_TRACKS may carry; each has one
    // more of its own.
    let parameters = Parameters {
        object_delivery_timeout: Some(500),
        authorization_tokens: vec![b"token".to_vec()],
        paused: Some(true),
        subscriber_priority: Some(64),
        location_filter: Some(Filter::ToGroup(start, 9)),
        group_order: Some(1),
        fill: Some(Box::new(Parameters {
            fill_timeout: Some(100),
            location_filter: Some(Filter::To(start, start)),
            ..Parameters::default()
        })),
        include_properties: Some(true),
        ..Parameters::default()
    };
    // Where to ask instead: a URI, the namespace "a", the track "t".
    let redirect = [&[1, b'u'][..], &[1, 1, b'a'], &[1, b't']].concat();
    let messages = [
        Message::Setup {
            options: vec![
                KeyValue::Int(2, 100),
                KeyValue::Bytes(5, b"daphnis".to_vec()),
            ],
        },
        Message::Goaway {
            uri: b"moqt://192.0.2.10:17443?n=c2.core-relay.relay-net".to_vec(),
            timeout: 30_000,
        },
        Message::Reach {
            core: false,
            cut_off_ms: 1500,
        },
        Message::Subscribe {
            request_id: 2,
            namespace: namespace.clone(),
            name: b"in".to_vec(),
            parameters: Parameters {
                rendezvous_timeout: Some(30_000),
                ..parameters.clone()
            },
        },
        Message::RequestUpdate {
            request_id: 8,
            parameters: Parameters {
                location_filter: Some(Filter::Groups(1)),
                namespace_prefix: Some(namespace.clone()),
                ..Parameters::default()
            },
        },
        Message::RequestError(RequestError {
            code: request_error::REDIRECT,
            retry_interval: 0,
            reason: "elsewhere".to_string(),
            details: vec![
                KeyValue::Bytes(moqt::message::REDIRECT_DETAIL, redirect),
                KeyValue::Int(moqt::message::UNSUPPORTED_PROPERTY_DETAIL, 0x4000),
            ],
        }),
        Message::Fetch {
            request_id: 10,
            namespace: namespace.clone(),
            name: b"2.4.1".to_vec(),
            parameters: Parameters {
                location_filter: Some(Filter::From(start)),
                ..Parameters::default()
            },
        },
        Message::PublishNamespace {
            request_id: 4,
            namespace: namespace.clone(),
            parameters: Parameters::default(),
        },
        Message::SubscribeTracks {
            request_id: 6,
            prefix: namespace.clone(),
            parameters: Parameters {
                track_name: Some(b"in".to_vec()),
                ..parameters
            },
        },
        Message::Namespace { suffix: namespace },
        Message::PublishDone {
            status: 2,
            stream_count: 1,
            reason: "gone".to_string(),
        },
    ];
    for (number, message) in messages.iter().enumerate() {
        let mut out = vec![0];
        message.encode(&mut out)?;
        write("wire", &format!("message-{number}"), &out)?;
    }
    let datagram = ObjectDatagram {
        track_alias: 1,
        group: 2,
        object: 3,
        priority: Some(128),
        properties: None,
        end_of_group: false,
        content: ObjectContent::Payload(b"voice"),
    };
    let mut out = vec![1];
    datagram.encode(&mut out)?;
    write("wire", "datagram", &out)?;
    let header = SubgroupHeader {
        track_alias: 1,
        group: 0,
        subgroup: SubgroupId::Explicit(4),
        priority: None,
        has_properties: true,
        end_of_group: false,
        first_object: true,
    };
    let mut out = vec![2];
    header.encode(&mut out);
    let mut properties = Vec::new();
    KeyValue::write_all(&[KeyValue::Int(2, 7)], &mut properties)?;
    let mut writer = SubgroupReader::new(header);
    for (object, properties) in [(0, Some(&properties[..])), (2, None)] {
        let object = SubgroupObject {
            object,
            properties,
            content: ObjectContent::Payload(b"chunk"),
        };
        writer.write(&object, &mut out)?;
    }
    write("wire", "subgroup", &out)?;
    let mut out = vec![3];
    FetchHeader { request_id: 7 }.encode(&mut out);
    let mut writer = FetchStream::new(false);
    for (group, object) in [(0, 0), (0, 1), (2, 0)] {
        let item = FetchItem::Object(FetchObject {
            group,
            subgroup: Some(0),
            object,
            priority: 128,
            properties: None,
            payload: b"image",
        });
        writer.write(&item, &mut out)?;
    }
    for missing in [Missing::Unknown, Missing::TimedOut, Missing::Gone] {
        let gap = FetchItem::EndOfRange {
            group: 3,
            object: missing as u64,
            missing,
        };
        writer.write(&gap, &mut out)?;
    }
    writer.write(&FetchItem::EndOfTrack, &mut out)?;
    write("wire", "fetch", &out)?;
    let mut out = vec![4];
    moqt::varint::put(&mut out, 16_384);
    write("wire", "varint", &out)?;
    let mut out = vec![5];
    KeyValue::write_all(
        &[KeyValue::Int(2, 1), KeyValue::Bytes(3, b"value".to_vec())],
        &mut out,
    )?;
    write("wire", "pairs", &out)?;

    // The director's tracks and answer: the first byte picks the reader
    // (fuzz_targets/director.rs).
    let place = DirectorPlace {
        name: "d1.director.relay-net".to_string(),
        addresses: vec!["192.0.2.2:17443".parse()?, "[2001:db8::2]:17443".parse()?],
    };
    let state = State {
        region: "here".to_string(),
        addresses: vec!["203.0.113.9:17443".parse()?],
        cores: 2,
        sessions: 1000,
        in_calls: 12,
        max_sessions: Some(50_000),
        cpu: 0.25,
        draining: false,
        directors: vec![place.clone()],
    };
    write("director", "state", &[&[0][..], &state.encode()].concat())?;
    let directors = Directors {
        list: vec![place],
        leaving: false,
    };
    write(
        "director",
        "directors",
        &[&[1][..], &directors.encode()].concat(),
    )?;
    let network = Network::of("198.51.100.7".parse()?, 16).ok_or("network")?;
    let times = Times {
        full: true,
        networks: vec![NetworkTime {
            network,
            figure: Figure {
                connections: 30,
                min_us: 900,
                median_us: 1500,
            },
        }],
    };
    write("director", "times", &[&[2][..], &times.encode()].concat())?;
    let answer = br#"{"version":1,"valid_for":3600,"first":{"address":"203.0.113.10:17443","address6":"[2001:db8::a]:17443","name":"c1.core-relay.relay-net","core":2},"second":{"address":"203.0.113.11:17443","name":"c2.core-relay.relay-net"},"failover":[{"address":"203.0.113.12:17443","name":"c3.core-relay.relay-net"}],"directors":[{"address":"203.0.113.2:17443","name":"d1.director.relay-net"}],"time":1764590400123}"#;
    write("director", "answer", &[&[3][..], &answer[..]].concat())?;
    Ok(())
}
