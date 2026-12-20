//! moqt's readers, given any bytes, as any device may send: none may
//! panic, and what one reads its writer writes, and that is read again
//! the same. The first byte picks the reader: a control message, an
//! object datagram, a subgroup stream, a FETCH stream (its high bit
//! descending), a variable-length integer, or key-value pairs.
#![no_main]

use libfuzzer_sys::fuzz_target;
use moqt::{
    FetchHeader, FetchStream, KeyValue, Message, ObjectContent, ObjectDatagram, Parameters,
    SubgroupHeader, SubgroupReader,
};

fuzz_target!(|data: &[u8]| {
    let Some((&which, input)) = data.split_first() else {
        return;
    };
    match which & 0x7F {
        0 => message(input),
        1 => datagram(input),
        2 => subgroup(input),
        3 => fetch(input, which & 0x80 != 0),
        4 => varint(input),
        5 => pairs(input),
        _ => {}
    }
});

fn message(input: &[u8]) {
    let Ok((message, used)) = Message::decode(input) else {
        return;
    };
    assert!(used <= input.len());
    // Range filters are read past and not kept, so nothing writes them.
    let parameters = match &message {
        Message::RequestUpdate { parameters, .. } => Some(parameters),
        other => other.request().map(|(_, parameters)| parameters),
    };
    let filtered = |parameters: &Parameters| parameters.range_filters;
    if parameters.is_some_and(|parameters| {
        filtered(parameters) || parameters.fill.as_deref().is_some_and(filtered)
    }) {
        return;
    }
    let mut out = Vec::new();
    message
        .encode(&mut out)
        .expect("a message read can be written");
    let (again, again_used) = Message::decode(&out).expect("a message written can be read");
    assert_eq!(again_used, out.len());
    assert_eq!(again, message);
}

fn datagram(input: &[u8]) {
    let Ok(datagram) = ObjectDatagram::decode(input) else {
        return;
    };
    let mut out = Vec::new();
    datagram
        .encode(&mut out)
        .expect("a datagram read can be written");
    let again = ObjectDatagram::decode(&out).expect("a datagram written can be read");
    // An empty normal object is written as the Normal status (11.1.1),
    // unless it ends its group.
    let read = match datagram.content {
        ObjectContent::Payload([]) if !datagram.end_of_group => ObjectDatagram {
            content: ObjectContent::Status(0),
            ..datagram
        },
        _ => datagram,
    };
    assert_eq!(again, read);
}

fn subgroup(input: &[u8]) {
    let Ok((header, mut at)) = SubgroupHeader::decode(input) else {
        return;
    };
    assert!(at <= input.len());
    let mut out = Vec::new();
    header.encode(&mut out);
    let (again, header_length) = SubgroupHeader::decode(&out).expect("a header written");
    assert_eq!(again, header);
    assert_eq!(header_length, out.len());
    let (mut reader, mut writer) = (SubgroupReader::new(header), SubgroupReader::new(header));
    let mut objects = Vec::new();
    while let Ok((object, used)) = reader.next(&input[at..]) {
        assert!(used > 0 && used <= input.len() - at);
        at += used;
        writer
            .write(&object, &mut out)
            .expect("an object read can be written");
        objects.push(object);
    }
    let mut back = SubgroupReader::new(header);
    let mut at = header_length;
    for object in &objects {
        let (again, used) = back
            .next(&out[at..])
            .expect("an object written can be read");
        assert_eq!(&again, object);
        at += used;
    }
    assert_eq!(at, out.len());
}

fn fetch(input: &[u8], descending: bool) {
    let Ok((header, mut at)) = FetchHeader::decode(input) else {
        return;
    };
    assert!(at <= input.len());
    let mut out = Vec::new();
    header.encode(&mut out);
    let header_length = out.len();
    let (mut reader, mut writer) = (FetchStream::new(descending), FetchStream::new(descending));
    let mut items = Vec::new();
    while let Ok((item, used)) = reader.next(&input[at..]) {
        assert!(used > 0 && used <= input.len() - at);
        at += used;
        writer
            .write(&item, &mut out)
            .expect("an item read can be written");
        items.push(item);
    }
    let (again, used) = FetchHeader::decode(&out).expect("a header written");
    assert_eq!((again, used), (header, header_length));
    let mut back = FetchStream::new(descending);
    let mut at = header_length;
    for item in &items {
        let (again, used) = back.next(&out[at..]).expect("an item written can be read");
        assert_eq!(&again, item);
        at += used;
    }
    assert_eq!(at, out.len());
}

fn varint(input: &[u8]) {
    let Some((value, used)) = moqt::varint::get(input) else {
        return;
    };
    assert!(used >= 1 && used <= input.len());
    let mut out = Vec::new();
    moqt::varint::put(&mut out, value);
    assert_eq!(out.len(), moqt::varint::len(value));
    assert_eq!(moqt::varint::get(&out), Some((value, out.len())));
}

fn pairs(input: &[u8]) {
    let Ok(pairs) = KeyValue::read_all(input) else {
        return;
    };
    assert!(KeyValue::check_all(input).is_ok());
    let mut out = Vec::new();
    KeyValue::write_all(&pairs, &mut out).expect("pairs read can be written");
    assert_eq!(
        KeyValue::read_all(&out).expect("pairs written can be read"),
        pairs
    );
}
