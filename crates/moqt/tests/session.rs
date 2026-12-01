//! The session rules that need no I/O: Request IDs, the control stream,
//! track aliases, responses and the message buffer.

use moqt::message::setup_option;
use moqt::session::{
    is_reserved, is_unsupported_request, Admission, Close, ControlEvent, Goaway, MessageBuffer,
    Reach, RequestKind, Role, State,
};
use moqt::{session_error, Error, KeyValue, Message, Namespace, Parameters, RequestError};

fn setup() -> Message {
    Message::Setup { options: vec![] }
}

fn goaway(uri: &[u8], request_id: Option<u64>) -> Message {
    Message::Goaway {
        uri: uri.to_vec(),
        timeout: 5000,
        request_id,
    }
}

#[test]
fn request_ids_count_by_two_from_the_role() {
    let mut client = State::new(Role::Client);
    assert_eq!([client.next_request_id(), client.next_request_id()], [0, 2]);
    let mut server = State::new(Role::Server);
    assert_eq!([server.next_request_id(), server.next_request_id()], [1, 3]);
}

#[test]
fn peer_request_ids_need_the_peer_parity_and_no_repeat() {
    let mut server = State::new(Role::Server);
    assert_eq!(server.peer_request(0), Ok(Admission::Process));
    // Streams can arrive out of order.
    assert_eq!(server.peer_request(6), Ok(Admission::Process));
    assert_eq!(server.peer_request(2), Ok(Admission::Process));
    assert_eq!(server.peer_request(4), Ok(Admission::Process));
    for repeated in [0, 2, 4, 6] {
        let error = server.peer_request(repeated).unwrap_err();
        assert_eq!(error.code, session_error::INVALID_REQUEST_ID);
    }
    let error = server.peer_request(9).unwrap_err();
    assert_eq!(error.code, session_error::INVALID_REQUEST_ID);

    let mut client = State::new(Role::Client);
    assert_eq!(client.peer_request(1), Ok(Admission::Process));
    assert_eq!(
        client.peer_request(2).unwrap_err().code,
        session_error::INVALID_REQUEST_ID
    );
}

#[test]
fn a_peer_that_skips_request_ids_is_stopped() {
    let mut server = State::new(Role::Server);
    // ID 0 never arrives, so everything waits above the floor.
    let mut result = Ok(Admission::Process);
    for id in (2..300_000).step_by(2) {
        result = server.peer_request(id);
        if result.is_err() {
            break;
        }
    }
    assert_eq!(result.unwrap_err().code, session_error::INVALID_REQUEST_ID);
}

#[test]
fn thousands_of_requests_may_arrive_out_of_order() {
    // A relay failing over sends thousands of requests at once; they
    // arrive reordered by flow control, the first one last.
    let mut server = State::new(Role::Server);
    for id in (2..20_000).step_by(2) {
        assert_eq!(server.peer_request(id), Ok(Admission::Process));
    }
    assert_eq!(server.peer_request(0), Ok(Admission::Process));
    assert_eq!(server.start_goaway(), Some(20_000));
}

#[test]
fn after_our_goaway_new_requests_are_refused() {
    let mut server = State::new(Role::Server);
    server.peer_request(0).unwrap();
    // The smallest request of the peer that we have not seen.
    assert_eq!(server.start_goaway(), Some(2));
    assert_eq!(server.start_goaway(), None);
    assert_eq!(server.peer_request(2), Ok(Admission::GoingAway));
}

#[test]
fn control_stream_starts_with_one_setup() {
    let mut state = State::new(Role::Server);
    assert_eq!(
        state.control(goaway(b"", Some(1))).unwrap_err(),
        Close::violation("control stream without SETUP")
    );

    let mut state = State::new(Role::Server);
    let options = vec![
        KeyValue::Bytes(setup_option::PATH, b"/moq".to_vec()),
        KeyValue::Bytes(0x3F01, vec![1, 2]),
    ];
    assert_eq!(
        state.control(Message::Setup {
            options: options.clone()
        }),
        Ok(ControlEvent::Setup(options))
    );
    assert_eq!(
        state.control(setup()).unwrap_err().code,
        session_error::PROTOCOL_VIOLATION
    );
}

#[test]
fn a_server_may_not_send_path_or_authority() {
    for (option, code) in [
        (setup_option::PATH, session_error::INVALID_PATH),
        (setup_option::AUTHORITY, session_error::INVALID_AUTHORITY),
    ] {
        let mut client = State::new(Role::Client);
        let error = client
            .control(Message::Setup {
                options: vec![KeyValue::Bytes(option, b"x".to_vec())],
            })
            .unwrap_err();
        assert_eq!(error.code, code);
    }
}

#[test]
fn goaway_rules() {
    // A client takes a URI and a request ID of its own parity.
    let mut client = State::new(Role::Client);
    client.control(setup()).unwrap();
    assert!(!client.going_away());
    assert_eq!(
        client.control(goaway(b"moqt://relay2", Some(4))),
        Ok(ControlEvent::Goaway(Goaway {
            uri: b"moqt://relay2".to_vec(),
            timeout: 5000,
            request_id: 4,
        }))
    );
    assert!(client.going_away());
    assert_eq!(
        client.control(goaway(b"", Some(4))).unwrap_err(),
        Close::violation("second GOAWAY")
    );

    // Wrong parity for the receiver.
    let mut client = State::new(Role::Client);
    client.control(setup()).unwrap();
    assert_eq!(
        client.control(goaway(b"", Some(3))).unwrap_err().code,
        session_error::INVALID_REQUEST_ID
    );

    // A client cannot send a server elsewhere.
    let mut server = State::new(Role::Server);
    server.control(setup()).unwrap();
    assert_eq!(
        server
            .control(goaway(b"moqt://x", Some(1)))
            .unwrap_err()
            .code,
        session_error::PROTOCOL_VIOLATION
    );

    // On the control stream the request ID is required.
    let mut server = State::new(Role::Server);
    server.control(setup()).unwrap();
    assert_eq!(
        server.control(goaway(b"", None)).unwrap_err().code,
        session_error::PROTOCOL_VIOLATION
    );
}

#[test]
fn only_setup_and_goaway_belong_on_a_control_stream() {
    let mut state = State::new(Role::Server);
    state.control(setup()).unwrap();
    let error = state
        .control(Message::Subscribe {
            request_id: 0,
            namespace: Namespace::new(["a"]),
            name: b"t".to_vec(),
            parameters: Parameters::default(),
        })
        .unwrap_err();
    assert_eq!(error.code, session_error::PROTOCOL_VIOLATION);
}

#[test]
fn a_track_alias_names_one_track() {
    let mut state = State::new(Role::Client);
    state.alias_add(7).unwrap();
    state.alias_add(8).unwrap();
    assert_eq!(
        state.alias_add(7).unwrap_err().code,
        session_error::DUPLICATE_TRACK_ALIAS
    );
    state.alias_remove(7);
    state.alias_add(7).unwrap();
}

#[test]
fn responses_are_checked_by_request_kind() {
    let subscribe_ok = Message::SubscribeOk {
        track_alias: 1,
        parameters: Parameters::default(),
        properties: vec![],
    };
    let request_ok = Message::RequestOk {
        parameters: Parameters::default(),
        properties: vec![],
    };
    let with_properties = Message::RequestOk {
        parameters: Parameters::default(),
        properties: vec![KeyValue::Int(0x3800, 1)],
    };
    let error = Message::RequestError(RequestError {
        code: 0x10,
        retry_interval: 0,
        reason: String::new(),
        redirect: vec![],
    });
    let done = Message::PublishDone {
        status: 2,
        stream_count: 0,
        reason: String::new(),
    };
    let namespace = Message::Namespace {
        suffix: Namespace::new(["dev1"]),
    };
    let namespace_done = Message::NamespaceDone {
        suffix: Namespace::new(["dev1"]),
    };
    let stream_goaway = goaway(b"", None);
    let control_goaway = goaway(b"", Some(0));

    use RequestKind::*;
    for kind in [Subscribe, PublishNamespace, SubscribeNamespace] {
        assert!(kind.check_first_response(&error).is_ok());
        assert!(kind.check_first_response(&done).is_err());
        assert!(kind.check_first_response(&stream_goaway).is_err());
        assert!(kind.check_later_response(&stream_goaway).is_ok());
        assert!(kind.check_later_response(&control_goaway).is_err());
        assert!(kind.check_later_response(&error).is_err());
    }
    assert!(Subscribe.check_first_response(&subscribe_ok).is_ok());
    assert!(Subscribe.check_first_response(&request_ok).is_err());
    assert!(Subscribe.check_later_response(&done).is_ok());
    assert!(Subscribe.check_later_response(&namespace).is_err());

    for kind in [PublishNamespace, SubscribeNamespace] {
        assert!(kind.check_first_response(&request_ok).is_ok());
        assert!(kind.check_first_response(&with_properties).is_err());
        assert!(kind.check_first_response(&subscribe_ok).is_err());
        assert!(kind.check_later_response(&done).is_err());
    }
    assert!(SubscribeNamespace.check_later_response(&namespace).is_ok());
    assert!(SubscribeNamespace
        .check_later_response(&namespace_done)
        .is_ok());
    assert!(PublishNamespace.check_later_response(&namespace).is_err());

    assert_eq!(RequestKind::of(&done), None);
    assert_eq!(
        RequestKind::of(&Message::PublishNamespace {
            request_id: 0,
            namespace: Namespace::new(["a"]),
            parameters: Parameters::default(),
        }),
        Some(PublishNamespace)
    );
}

#[test]
fn reserved_namespaces_start_with_a_period() {
    assert!(is_reserved(&Namespace::new(["."])));
    assert!(is_reserved(&Namespace::new([".session", "x"])));
    assert!(!is_reserved(&Namespace::new(["rs", ".x"])));
    assert!(!is_reserved(&Namespace::default()));
}

#[test]
fn message_buffer_gives_whole_messages_across_any_split() {
    let messages = [
        setup(),
        goaway(b"moqt://relay2.example", Some(2)),
        Message::PublishDone {
            status: 2,
            stream_count: 9,
            reason: "ended".into(),
        },
    ];
    let mut bytes = Vec::new();
    for message in &messages {
        message.encode(&mut bytes).unwrap();
    }
    for chunk in 1..bytes.len() {
        let mut buffer = MessageBuffer::new();
        let mut read = Vec::new();
        for part in bytes.chunks(chunk) {
            buffer.push(part);
            while let Some(message) = buffer.pop().unwrap() {
                read.push(message);
            }
        }
        assert_eq!(read, messages, "chunks of {chunk}");
        assert!(buffer.is_empty());
    }
}

#[test]
fn message_buffer_peeks_the_type_and_skips_a_request_it_cannot_read() {
    // A TRACK_STATUS (0x0D) with Request ID 6 and some payload, then a
    // SETUP.
    let mut bytes = vec![0x0D, 0x00, 0x03, 0x06, 0xAA, 0xBB];
    setup().encode(&mut bytes).unwrap();
    let mut buffer = MessageBuffer::new();
    assert_eq!(buffer.peek_type(), None);
    buffer.push(&bytes[..2]);
    assert_eq!(buffer.peek_type(), Some(0x0D));
    assert_eq!(buffer.pop(), Ok(None));
    buffer.push(&bytes[2..]);
    assert_eq!(buffer.pop(), Err(Error::NotImplemented(0x0D)));
    assert!(is_unsupported_request(0x0D));
    assert!(!is_unsupported_request(0x16));
    assert!(!is_unsupported_request(0x02));
    assert_eq!(buffer.skip(), Some(6));
    assert_eq!(buffer.pop(), Ok(Some(setup())));
    assert!(buffer.is_empty());
}

#[test]
fn message_buffer_reports_broken_input() {
    let mut buffer = MessageBuffer::new();
    // Type 0x7A is not a message of the draft.
    buffer.push(&[0x7A, 0x00, 0x00]);
    assert_eq!(buffer.pop(), Err(Error::UnknownMessage(0x7A)));
    let close = Close::from(Error::UnknownMessage(0x7A));
    assert_eq!(close.code, session_error::PROTOCOL_VIOLATION);
    let close = Close::from(Error::KeyValue("x"));
    assert_eq!(close.code, session_error::KEY_VALUE_FORMATTING_ERROR);

    // Bytes left over for a stream that is not a message stream.
    let mut buffer = MessageBuffer::new();
    buffer.push(&[0x10, 0x01, 0x02]);
    assert_eq!(buffer.take(), vec![0x10, 0x01, 0x02]);
    assert!(buffer.is_empty());
}

fn reach(core: bool, cut_off_ms: u64) -> Message {
    Message::Reach { core, cut_off_ms }
}

#[test]
fn reach_comes_from_the_relay_above_any_number_of_times() {
    // A client hears from the server, its relay above, as often as the
    // path changes.
    let mut client = State::new(Role::Client);
    client.control(setup()).unwrap();
    for (core, cut_off_ms) in [(false, 2000), (true, 0), (false, 0)] {
        assert_eq!(
            client.control(reach(core, cut_off_ms)),
            Ok(ControlEvent::Reach(Reach { core, cut_off_ms }))
        );
    }
    // Not before SETUP.
    let mut client = State::new(Role::Client);
    assert_eq!(
        client.control(reach(false, 0)).unwrap_err(),
        Close::violation("control stream without SETUP")
    );
    // Never from a client: it has no session below it.
    let mut server = State::new(Role::Server);
    server.control(setup()).unwrap();
    assert_eq!(
        server.control(reach(true, 0)).unwrap_err(),
        Close::violation("REACH from a client")
    );
}
