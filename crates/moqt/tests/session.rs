//! The session rules that need no I/O: Request IDs, the control stream,
//! track aliases, responses and the message buffer.

use moqt::message::setup_option;
use moqt::session::{
    is_reserved, Admission, Close, ControlEvent, Goaway, MessageBuffer, Reach, RequestKind, Role,
    State,
};
use moqt::{
    request_error, session_error, Error, KeyValue, Location, Message, Namespace, Parameters,
    RequestError,
};

fn setup() -> Message {
    Message::Setup { options: vec![] }
}

fn goaway(uri: &[u8]) -> Message {
    Message::Goaway {
        uri: uri.to_vec(),
        timeout: 5000,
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
fn a_request_id_that_never_comes_ends_nothing() {
    // A request its sender gave up before we read it: its ID, 4, is never
    // seen. The session goes on however many requests follow.
    let mut server = State::new(Role::Server);
    for id in (0..300_000).step_by(2).filter(|id| *id != 4) {
        assert_eq!(server.peer_request(id), Ok(Admission::Process), "{id}");
    }
    for repeated in [0, 2, 6, 299_998] {
        let error = server.peer_request(repeated).unwrap_err();
        assert_eq!(error.code, session_error::INVALID_REQUEST_ID);
    }
    // Late, not repeated.
    assert_eq!(server.peer_request(4), Ok(Admission::Process));
    assert!(server.peer_request(4).is_err());
}

#[test]
fn many_request_ids_that_never_come_end_nothing() {
    // Every other request given up unread, for longer than gaps are kept.
    let mut server = State::new(Role::Server);
    for id in (0..1_200_000).step_by(4) {
        assert_eq!(server.peer_request(id), Ok(Admission::Process), "{id}");
    }
    // The latest are still told apart.
    assert!(server.peer_request(1_199_996).is_err());
    assert_eq!(server.peer_request(1_199_994), Ok(Admission::Process));
    assert!(server.peer_request(1_199_994).is_err());
}

#[test]
fn a_gap_in_the_request_ids_fills_in_any_order() {
    for order in [[2, 4, 6], [6, 4, 2], [4, 2, 6], [4, 6, 2]] {
        let mut server = State::new(Role::Server);
        assert_eq!(server.peer_request(0), Ok(Admission::Process));
        assert_eq!(server.peer_request(8), Ok(Admission::Process));
        for id in order {
            assert_eq!(server.peer_request(id), Ok(Admission::Process), "{order:?}");
            assert!(server.peer_request(id).is_err(), "{order:?}");
        }
        assert_eq!(server.peer_request(10), Ok(Admission::Process));
    }
}

#[test]
fn the_highest_request_id_is_no_trouble() {
    let mut client = State::new(Role::Client);
    assert!(client.peer_request(u64::MAX).is_err());
    assert_eq!(client.peer_request(u64::MAX - 2), Ok(Admission::Process));
    assert!(client.peer_request(u64::MAX - 2).is_err());
    assert_eq!(client.peer_request(1), Ok(Admission::Process));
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
    for repeated in [0, 2, 19_998] {
        assert!(server.peer_request(repeated).is_err());
    }
}

#[test]
fn after_our_goaway_new_requests_are_refused() {
    let mut server = State::new(Role::Server);
    server.peer_request(0).unwrap();
    assert!(server.start_goaway());
    assert!(!server.start_goaway());
    assert_eq!(server.peer_request(2), Ok(Admission::GoingAway));
}

#[test]
fn control_stream_starts_with_one_setup() {
    let mut state = State::new(Role::Server);
    assert_eq!(
        state.control(goaway(b"")).unwrap_err().code,
        session_error::UNEXPECTED_MESSAGE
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
        session_error::UNEXPECTED_MESSAGE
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
    // A client takes a URI, once.
    let mut client = State::new(Role::Client);
    client.control(setup()).unwrap();
    assert!(!client.going_away());
    assert_eq!(
        client.control(goaway(b"moqt://relay2")),
        Ok(ControlEvent::Goaway(Goaway {
            uri: b"moqt://relay2".to_vec(),
            timeout: 5000,
        }))
    );
    assert!(client.going_away());
    assert_eq!(
        client.control(goaway(b"")).unwrap_err().code,
        session_error::UNEXPECTED_MESSAGE
    );

    // A client cannot send a server elsewhere, only say that it goes.
    let mut server = State::new(Role::Server);
    server.control(setup()).unwrap();
    assert_eq!(
        server.control(goaway(b"moqt://x")).unwrap_err().code,
        session_error::ROLE_VIOLATION
    );
    assert!(server.control(goaway(b"")).is_ok());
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
    assert_eq!(error.code, session_error::UNEXPECTED_MESSAGE);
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

fn refused(code: u64, details: Vec<KeyValue>) -> Message {
    Message::RequestError(RequestError {
        code,
        retry_interval: 0,
        reason: String::new(),
        details,
    })
}

#[test]
fn a_redirect_fits_the_request_and_the_side_that_asked() {
    let to = |detail: &[u8]| {
        let detail = KeyValue::Bytes(moqt::message::REDIRECT_DETAIL, detail.to_vec());
        refused(request_error::REDIRECT, vec![detail])
    };
    // To namespace "a" at "u": a track there, or the namespace alone.
    let track = to(&[1, b'u', 1, 1, b'a', 1, b't']);
    let namespace = to(&[1, b'u', 1, 1, b'a', 0]);
    let here = to(&[0, 1, 1, b'a', 1, b't']);
    let code = |kind: RequestKind, message, role| {
        let result = kind.check_first_response(message, role);
        result.err().map(|close| close.code)
    };
    use RequestKind::*;
    assert_eq!(code(Subscribe, &track, Role::Client), None);
    assert_eq!(code(SubscribeNamespace, &namespace, Role::Client), None);
    assert_eq!(
        code(SubscribeNamespace, &track, Role::Client),
        Some(session_error::INVALID_FIELD)
    );
    // A server makes no connection to a place its client names.
    assert_eq!(
        code(Subscribe, &track, Role::Server),
        Some(session_error::ROLE_VIOLATION)
    );
    assert_eq!(code(Subscribe, &here, Role::Server), None);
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
    let with_largest = Message::RequestOk {
        parameters: Parameters {
            largest_object: Some(Location::default()),
            ..Parameters::default()
        },
        properties: vec![],
    };
    let error = refused(request_error::DOES_NOT_EXIST, vec![]);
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

    use RequestKind::*;
    let first =
        |kind: RequestKind, message: &Message| kind.check_first_response(message, Role::Client);
    for kind in [Subscribe, PublishNamespace, SubscribeNamespace, Fetch] {
        assert!(first(kind, &error).is_ok());
        assert!(first(kind, &done).is_err());
        assert!(first(kind, &goaway(b"")).is_err());
        assert!(kind.check_later_response(&goaway(b"")).is_err());
        assert!(kind.check_later_response(&error).is_err());
    }
    assert!(first(Subscribe, &subscribe_ok).is_ok());
    assert!(first(Subscribe, &request_ok).is_err());
    assert!(Subscribe.check_later_response(&done).is_ok());
    assert!(Subscribe.check_later_response(&namespace).is_err());

    // Only a FETCH hears the track's properties and its largest object.
    for ok in [&request_ok, &with_properties, &with_largest] {
        assert!(first(Fetch, ok).is_ok());
    }
    for kind in [
        Publish,
        PublishNamespace,
        SubscribeNamespace,
        SubscribeTracks,
    ] {
        assert!(first(kind, &request_ok).is_ok());
        let code = |message| first(kind, message).unwrap_err().code;
        assert_eq!(code(&with_properties), session_error::INVALID_FIELD);
        assert_eq!(code(&with_largest), session_error::INVALID_PARAMETER);
        assert_eq!(code(&subscribe_ok), session_error::UNEXPECTED_MESSAGE);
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
        goaway(b"moqt://relay2.example"),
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
    let mut bytes = vec![0x0D, 0x03, 0x06, 0xAA, 0xBB];
    setup().encode(&mut bytes).unwrap();
    let mut buffer = MessageBuffer::new();
    assert_eq!(buffer.peek_type(), None);
    buffer.push(&bytes[..1]);
    assert_eq!(buffer.peek_type(), Some(0x0D));
    assert_eq!(buffer.pop(), Ok(None));
    buffer.push(&bytes[1..]);
    assert_eq!(buffer.pop(), Err(Error::NotImplemented(0x0D)));
    assert_eq!(buffer.skip(), Some(6));
    assert_eq!(buffer.pop(), Ok(Some(setup())));
    assert!(buffer.is_empty());
}

#[test]
fn message_buffer_reports_broken_input() {
    let mut buffer = MessageBuffer::new();
    // Type 0x7A is not a message of the draft.
    buffer.push(&[0x7A, 0x00]);
    let close = Close::from(buffer.pop().unwrap_err());
    assert_eq!(close.code, session_error::UNEXPECTED_MESSAGE);
    let close = Close::from(Error::Incomplete);
    assert_eq!(close.code, session_error::MALFORMED_MESSAGE);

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
        client.control(reach(false, 0)).unwrap_err().code,
        session_error::UNEXPECTED_MESSAGE
    );
    // Never from a client: it has no session below it.
    let mut server = State::new(Role::Server);
    server.control(setup()).unwrap();
    assert_eq!(
        server.control(reach(true, 0)).unwrap_err().code,
        session_error::ROLE_VIOLATION
    );
}
