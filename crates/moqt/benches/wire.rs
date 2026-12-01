//! Wire cost per voice object and per signal message: what a relay and a
//! device pay before any QUIC work.
//!
//! Run with `cargo bench -p moqt`.

use criterion::{black_box, Criterion};
use moqt::{
    Message, Namespace, ObjectContent, ObjectDatagram, Parameters, SubgroupHeader, SubgroupId,
    SubgroupObject, SubgroupReader,
};
use std::time::Duration;

fn main() {
    let mut criterion = Criterion::default()
        .measurement_time(Duration::from_secs(3))
        .configure_from_args();

    // One 20 ms Opus packet as a datagram.
    let voice = [0x55u8; 120];
    let object = ObjectDatagram {
        track_alias: 17,
        group: 123_456,
        object: 0,
        priority: None,
        properties: None,
        end_of_group: false,
        content: ObjectContent::Payload(&voice),
    };
    let mut encoded = Vec::new();
    object.encode(&mut encoded).unwrap();

    criterion.bench_function("datagram/encode", |bencher| {
        let mut out = Vec::with_capacity(256);
        bencher.iter(|| {
            out.clear();
            black_box(&object).encode(&mut out).unwrap();
            black_box(out.len())
        })
    });
    criterion.bench_function("datagram/decode", |bencher| {
        bencher.iter(|| black_box(ObjectDatagram::decode(black_box(&encoded)).unwrap()))
    });
    // What a relay does per datagram and subscriber: read, swap the alias,
    // write again.
    criterion.bench_function("datagram/relay", |bencher| {
        let mut out = Vec::with_capacity(256);
        bencher.iter(|| {
            let mut read = ObjectDatagram::decode(black_box(&encoded)).unwrap();
            read.track_alias = 99;
            out.clear();
            read.encode(&mut out).unwrap();
            black_box(out.len())
        })
    });

    // One signal message on a subgroup stream: header and object.
    let header = SubgroupHeader {
        track_alias: 4,
        group: 812,
        subgroup: SubgroupId::Zero,
        priority: None,
        has_properties: false,
        end_of_group: true,
        first_object: true,
    };
    let signal = [0x11u8; 60];
    let mut stream = Vec::new();
    header.encode(&mut stream);
    let header_len = stream.len();
    SubgroupReader::new(header)
        .write(
            &SubgroupObject {
                object: 0,
                properties: None,
                content: ObjectContent::Payload(&signal),
            },
            &mut stream,
        )
        .unwrap();
    criterion.bench_function("subgroup/decode", |bencher| {
        bencher.iter(|| {
            let (header, _) = SubgroupHeader::decode(black_box(&stream)).unwrap();
            let mut reader = SubgroupReader::new(header);
            black_box(reader.next(&stream[header_len..]).unwrap())
        })
    });

    // A SUBSCRIBE as telesto sends it for one device's signal track.
    let subscribe = Message::Subscribe {
        request_id: 1024,
        namespace: Namespace::new(["rs", "site1", "dev000042"]),
        name: b"signal".to_vec(),
        parameters: Parameters::default(),
    };
    let mut subscribe_bytes = Vec::new();
    subscribe.encode(&mut subscribe_bytes).unwrap();
    criterion.bench_function("subscribe/encode", |bencher| {
        let mut out = Vec::with_capacity(128);
        bencher.iter(|| {
            out.clear();
            black_box(&subscribe).encode(&mut out).unwrap();
            black_box(out.len())
        })
    });
    criterion.bench_function("subscribe/decode", |bencher| {
        bencher.iter(|| black_box(Message::decode(black_box(&subscribe_bytes)).unwrap()))
    });

    criterion.final_summary();
}
