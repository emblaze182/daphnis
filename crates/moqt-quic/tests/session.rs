//! Sessions over real QUIC on loopback: our client against our server, and
//! hand-written bytes against our server for what our client never sends.

use moqt::message::setup_option;
use moqt::session::{Reach, Role, PADDING_DATAGRAM, PADDING_STREAM};
use moqt::{
    publish_done, request_error, session_error, varint, Filter, KeyValue, Location, Message,
    Namespace, ObjectContent, ObjectDatagram, Parameters, SubgroupHeader, SubgroupId,
    SubgroupObject,
};
use moqt_quic::{
    client_config, implementation_option, refusal, server_config, transport, Error, Event,
    NamespaceEvent, Request, RequestEnd, Session,
};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::{Connection, Endpoint};
use std::net::SocketAddr;
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(5);

/// A client and a server endpoint on loopback, and their connection.
async fn connect() -> (Endpoint, Endpoint, Connection, Connection) {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let certificate = CertificateDer::from(generated.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(generated.key_pair.serialize_der()));
    let limits = || transport(64, 64, Duration::from_secs(10), None).unwrap();
    let server = server_config(vec![certificate.clone()], key, limits()).unwrap();
    let loopback: SocketAddr = ([127, 0, 0, 1], 0).into();
    let server_endpoint = Endpoint::server(server, loopback).unwrap();
    let address = server_endpoint.local_addr().unwrap();

    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    let mut client_endpoint = Endpoint::client(loopback).unwrap();
    client_endpoint.set_default_client_config(client_config(roots, limits()).unwrap());

    let connecting = client_endpoint.connect(address, "localhost").unwrap();
    let accepting = async { server_endpoint.accept().await.unwrap().await.unwrap() };
    let (client, server) = tokio::join!(connecting, accepting);
    (client_endpoint, server_endpoint, client.unwrap(), server)
}

/// A client session and a server session over one connection. The
/// endpoints are returned so they live as long as the test.
async fn pair() -> (Session, Session, (Endpoint, Endpoint)) {
    let (client_endpoint, server_endpoint, client, server) = connect().await;
    let client_options = vec![
        KeyValue::Bytes(setup_option::PATH, b"/devices".to_vec()),
        implementation_option(),
    ];
    let (client, server) = tokio::join!(
        Session::start(client, Role::Client, client_options),
        Session::start(server, Role::Server, vec![implementation_option()]),
    );
    (
        client.unwrap(),
        server.unwrap(),
        (client_endpoint, server_endpoint),
    )
}

/// A server session against a client that is only a QUIC connection with
/// its SETUP sent, so a test can write any bytes.
async fn raw_pair() -> (Connection, Session, (Endpoint, Endpoint)) {
    let (client_endpoint, server_endpoint, client, server) = connect().await;
    let mut control = client.open_uni().await.unwrap();
    control.write_all(&encoded(&setup())).await.unwrap();
    // The control stream must stay open for the whole session.
    std::mem::forget(control);
    let server = Session::start(server, Role::Server, vec![]).await.unwrap();
    (client, server, (client_endpoint, server_endpoint))
}

fn setup() -> Message {
    Message::Setup { options: vec![] }
}

fn encoded(message: &Message) -> Vec<u8> {
    let mut bytes = Vec::new();
    message.encode(&mut bytes).unwrap();
    bytes
}

fn device() -> Namespace {
    Namespace::new(["rs", "site1", "dev42"])
}

fn subscribe_ok(track_alias: u64) -> Message {
    Message::SubscribeOk {
        track_alias,
        parameters: Parameters::default(),
        properties: vec![],
    }
}

fn request_ok() -> Message {
    Message::RequestOk {
        parameters: Parameters::default(),
        properties: vec![],
    }
}

/// The next request on a session, read.
async fn next_request(session: &Session) -> Request {
    let incoming = session.accept_request().await.unwrap();
    incoming.request().await.unwrap().expect("a request")
}

async fn within<F: std::future::Future>(future: F) -> F::Output {
    tokio::time::timeout(WAIT, future).await.expect("timed out")
}

/// The application error code a connection was closed with.
async fn close_code(connection: &Connection) -> u64 {
    match within(connection.closed()).await {
        quinn::ConnectionError::ApplicationClosed(close) => close.error_code.into_inner(),
        quinn::ConnectionError::LocallyClosed => match connection.close_reason().expect("closed") {
            quinn::ConnectionError::ApplicationClosed(close) => close.error_code.into_inner(),
            other => panic!("closed otherwise: {other}"),
        },
        other => panic!("closed otherwise: {other}"),
    }
}

#[tokio::test]
async fn setup_is_exchanged_with_its_options() {
    let (client, server, _endpoints) = pair().await;
    assert!(server
        .peer_setup()
        .contains(&KeyValue::Bytes(setup_option::PATH, b"/devices".to_vec())));
    assert_eq!(client.peer_setup(), [implementation_option()]);
    let protocol = client
        .connection()
        .handshake_data()
        .unwrap()
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .unwrap()
        .protocol;
    assert_eq!(protocol.as_deref(), Some(moqt::ALPN));
}

#[tokio::test]
async fn a_subscription_carries_datagrams_and_a_subgroup_stream_until_done() {
    let (client, server, _endpoints) = pair().await;
    let subscribing = client.subscribe(device(), b"signal".to_vec(), Parameters::default());
    let answering = async {
        let request = next_request(&server).await;
        let Message::Subscribe {
            request_id,
            namespace,
            name,
            ..
        } = &request.message
        else {
            panic!("not a SUBSCRIBE: {:?}", request.message)
        };
        assert_eq!(
            (*request_id, namespace, name.as_slice()),
            (0, &device(), &b"signal"[..])
        );
        request.accept(subscribe_ok(5)).await.unwrap()
    };
    let (subscription, responder) = within(async { tokio::join!(subscribing, answering) }).await;
    let mut subscription = subscription.unwrap();
    assert_eq!(subscription.track_alias, 5);

    // One voice packet as a datagram.
    let voice = [0x55u8; 120];
    server
        .send_object(&ObjectDatagram {
            track_alias: 5,
            group: 9,
            object: 0,
            priority: None,
            properties: None,
            end_of_group: false,
            content: ObjectContent::Payload(&voice),
        })
        .unwrap();
    let datagram = within(client.read_datagram()).await.unwrap();
    let object = ObjectDatagram::decode(&datagram).unwrap();
    assert_eq!((object.track_alias, object.group), (5, 9));
    assert_eq!(object.content, ObjectContent::Payload(&voice));

    // Two signal objects on one subgroup stream.
    let header = SubgroupHeader {
        track_alias: 5,
        group: 1,
        subgroup: SubgroupId::Zero,
        priority: None,
        has_properties: false,
        end_of_group: true,
        first_object: true,
    };
    let mut writer = within(server.open_subgroup(header)).await.unwrap();
    for (object, payload) in [(0, &b"call request"[..]), (1, &b"end"[..])] {
        let object = SubgroupObject {
            object,
            properties: None,
            content: ObjectContent::Payload(payload),
        };
        writer.write(&object).await.unwrap();
    }
    writer.finish();

    let mut stream = within(client.accept_subgroup()).await.unwrap();
    assert_eq!(stream.header, header);
    let first = within(stream.next()).await.unwrap().unwrap();
    assert_eq!(first.object.object, 0);
    assert_eq!(
        first.object.content,
        ObjectContent::Payload(b"call request")
    );
    let second = within(stream.next()).await.unwrap().unwrap();
    assert_eq!(second.object.object, 1);
    assert_eq!(second.object.content, ObjectContent::Payload(b"end"));
    // What a relay would pass on: the object exactly as sent.
    assert_eq!(second.raw, [0, 3, b'e', b'n', b'd']);
    assert!(within(stream.next()).await.unwrap().is_none());

    responder
        .done(publish_done::TRACK_ENDED, 1, "ended")
        .await
        .unwrap();
    let done = within(subscription.done()).await.unwrap();
    assert_eq!(
        (done.status, done.stream_count, done.reason.as_str()),
        (publish_done::TRACK_ENDED, 1, "ended")
    );
}

#[tokio::test]
async fn a_refused_subscription_reports_the_error() {
    let (client, server, _endpoints) = pair().await;
    let subscribing = client.subscribe(device(), b"signal".to_vec(), Parameters::default());
    let refusing = async {
        let request = next_request(&server).await;
        let mut error = refusal(request_error::DOES_NOT_EXIST, "no such track");
        error.retry_interval = 501;
        request.reject(error).await.unwrap();
    };
    let (subscription, ()) = within(async { tokio::join!(subscribing, refusing) }).await;
    let Err(Error::Refused(error)) = subscription else {
        panic!("not refused")
    };
    assert_eq!(error.code, request_error::DOES_NOT_EXIST);
    assert_eq!(error.retry_interval, 501);
    assert_eq!(error.reason, "no such track");

    // The session is still usable, and the next request has the next ID.
    let subscribing = client.subscribe(device(), b"signal".to_vec(), Parameters::default());
    let answering = async {
        let request = next_request(&server).await;
        assert_eq!(request.message.request().unwrap().0, 2);
        request.accept(subscribe_ok(1)).await.unwrap()
    };
    let (subscription, _responder) = within(async { tokio::join!(subscribing, answering) }).await;
    assert_eq!(subscription.unwrap().track_alias, 1);
}

#[tokio::test]
async fn dropping_a_subscription_cancels_it_at_the_publisher() {
    let (client, server, _endpoints) = pair().await;
    let subscribing = client.subscribe(device(), b"audio".to_vec(), Parameters::default());
    let answering = async {
        let request = next_request(&server).await;
        request.accept(subscribe_ok(3)).await.unwrap()
    };
    let (subscription, mut responder) =
        within(async { tokio::join!(subscribing, answering) }).await;
    drop(subscription.unwrap());
    assert_eq!(within(responder.ended()).await, RequestEnd::Cancelled);

    // The alias is free again for a new subscription.
    let subscribing = client.subscribe(device(), b"audio".to_vec(), Parameters::default());
    let answering = async {
        let request = next_request(&server).await;
        request.accept(subscribe_ok(3)).await.unwrap()
    };
    let (subscription, _responder) = within(async { tokio::join!(subscribing, answering) }).await;
    assert_eq!(subscription.unwrap().track_alias, 3);
}

#[tokio::test]
async fn a_publisher_that_drops_the_request_cancels_the_subscriber() {
    let (client, server, _endpoints) = pair().await;
    let subscribing = client.subscribe(device(), b"audio".to_vec(), Parameters::default());
    let answering = async {
        let request = next_request(&server).await;
        request.accept(subscribe_ok(3)).await.unwrap()
    };
    let (subscription, responder) = within(async { tokio::join!(subscribing, answering) }).await;
    let mut subscription = subscription.unwrap();
    drop(responder);
    assert_eq!(within(subscription.done()).await, Err(Error::Cancelled));
}

#[tokio::test]
async fn two_tracks_on_one_alias_end_the_session() {
    let (client, server, _endpoints) = pair().await;
    let answering = async {
        let first = next_request(&server).await.accept(subscribe_ok(7)).await;
        let second = next_request(&server).await.accept(subscribe_ok(7)).await;
        (first, second)
    };
    let subscribing = async {
        let first = client
            .subscribe(device(), b"a".to_vec(), Parameters::default())
            .await;
        let second = client
            .subscribe(device(), b"b".to_vec(), Parameters::default())
            .await;
        (first, second)
    };
    let ((first, second), _responders) =
        within(async { tokio::join!(subscribing, answering) }).await;
    assert!(first.is_ok());
    assert!(matches!(second, Err(Error::Closed(_))));
    assert_eq!(
        close_code(server.connection()).await,
        session_error::DUPLICATE_TRACK_ALIAS
    );
}

#[tokio::test]
async fn namespaces_are_announced_and_watched() {
    let (client, server, _endpoints) = pair().await;

    // The client announces a namespace; the server accepts.
    let announcing = client.publish_namespace(device(), Parameters::default());
    let accepting = async {
        let request = next_request(&server).await;
        assert!(matches!(
            &request.message,
            Message::PublishNamespace { namespace, .. } if *namespace == device()
        ));
        request.accept(request_ok()).await.unwrap()
    };
    let (announcement, mut announced) = within(async { tokio::join!(announcing, accepting) }).await;
    let announcement = announcement.unwrap();

    // The client watches a prefix; the server reports two changes.
    let prefix = Namespace::new(["rs", "site1"]);
    let watching = client.subscribe_namespace(prefix.clone(), Parameters::default());
    let reporting = async {
        let request = next_request(&server).await;
        assert!(matches!(
            &request.message,
            Message::SubscribeNamespace { prefix: asked, .. } if *asked == prefix
        ));
        let mut responder = request.accept(request_ok()).await.unwrap();
        let suffix = Namespace::new(["dev42"]);
        responder
            .send(&Message::Namespace {
                suffix: suffix.clone(),
            })
            .await
            .unwrap();
        responder
            .send(&Message::NamespaceDone { suffix })
            .await
            .unwrap();
        responder
    };
    let (watch, mut watched) = within(async { tokio::join!(watching, reporting) }).await;
    let mut watch = watch.unwrap();
    assert_eq!(
        within(watch.next()).await,
        Ok(NamespaceEvent::Published(device()))
    );
    assert_eq!(
        within(watch.next()).await,
        Ok(NamespaceEvent::Withdrawn(device()))
    );

    // Dropping each side's request ends it at the other.
    drop(watch);
    assert_eq!(within(watched.ended()).await, RequestEnd::Cancelled);
    drop(announcement);
    assert_eq!(within(announced.ended()).await, RequestEnd::Cancelled);
}

#[tokio::test]
async fn a_watch_ends_when_the_publisher_closes_it() {
    let (client, server, _endpoints) = pair().await;
    let watching = client.subscribe_namespace(Namespace::new(["rs"]), Parameters::default());
    let accepting = async { next_request(&server).await.accept(request_ok()).await };
    let (watch, responder) = within(async { tokio::join!(watching, accepting) }).await;
    let mut watch = watch.unwrap();
    responder.unwrap().finish();
    assert_eq!(within(watch.next()).await, Err(Error::Cancelled));
}

#[tokio::test]
async fn goaway_reaches_the_peer_and_new_requests_are_refused() {
    let (client, server, _endpoints) = pair().await;
    assert_eq!(client.goaway(), None);
    server
        .send_goaway(b"moqt://relay2.example", 3000)
        .await
        .unwrap();
    let goaway = within(client.goaway_received()).await.unwrap();
    assert_eq!(goaway.uri, b"moqt://relay2.example");
    assert_eq!(goaway.timeout, 3000);
    assert_eq!(client.goaway(), Some(goaway));

    let subscribing = client.subscribe(device(), b"signal".to_vec(), Parameters::default());
    let refusing = async {
        let incoming = server.accept_request().await.unwrap();
        assert!(incoming.request().await.unwrap().is_none());
    };
    let (subscription, ()) = within(async { tokio::join!(subscribing, refusing) }).await;
    let Err(Error::Refused(error)) = subscription else {
        panic!("not refused")
    };
    assert_eq!(error.code, request_error::GOING_AWAY);
}

#[tokio::test]
async fn padding_is_dropped() {
    let (client, server, _endpoints) = pair().await;
    let mut padding = Vec::new();
    varint::put(&mut padding, PADDING_DATAGRAM);
    padding.extend_from_slice(&[0; 40]);
    server.send_datagram(padding.into(), None).unwrap();
    let mut stream = server.connection().open_uni().await.unwrap();
    let mut padding = Vec::new();
    varint::put(&mut padding, PADDING_STREAM);
    padding.extend_from_slice(&[0; 400]);
    stream.write_all(&padding).await.unwrap();

    server
        .send_object(&ObjectDatagram {
            track_alias: 1,
            group: 0,
            object: 0,
            priority: None,
            properties: None,
            end_of_group: false,
            content: ObjectContent::Payload(b"real"),
        })
        .unwrap();
    let datagram = within(client.read_datagram()).await.unwrap();
    let object = ObjectDatagram::decode(&datagram).unwrap();
    assert_eq!(object.content, ObjectContent::Payload(b"real"));
    // The padding stream was stopped, and the session is still up.
    assert!(within(stream.stopped()).await.unwrap().is_some());
    assert!(client.connection().close_reason().is_none());
}

#[tokio::test]
async fn a_stream_is_opened_without_waiting_when_there_is_room() {
    let (client, server, _endpoints) = pair().await;
    let header = SubgroupHeader {
        track_alias: 2,
        group: 4,
        subgroup: SubgroupId::Explicit(3),
        priority: Some(10),
        has_properties: false,
        end_of_group: false,
        first_object: true,
    };
    let mut writer = server.try_open_subgroup(header).unwrap().expect("room");
    // One object, written as a relay does: bytes that are already encoded.
    assert!(writer.try_write_raw(&[0, 2, b'h', b'i']).unwrap());
    writer.finish();

    let mut stream = within(client.accept_subgroup()).await.unwrap();
    assert_eq!(stream.header, header);
    let received = within(stream.next()).await.unwrap().unwrap();
    assert_eq!(received.object.content, ObjectContent::Payload(b"hi"));
    assert!(within(stream.next()).await.unwrap().is_none());
}

/// A stream its sender lets go of inside an object is reset. Ended there, it
/// would break the protocol, and the receiver would close the session.
#[tokio::test]
async fn a_stream_dropped_before_its_end_is_reset() {
    let (client, server, _endpoints) = pair().await;
    let header = SubgroupHeader {
        track_alias: 2,
        group: 4,
        subgroup: SubgroupId::Zero,
        priority: None,
        has_properties: false,
        end_of_group: false,
        first_object: true,
    };
    let mut writer = server.try_open_subgroup(header).unwrap().expect("room");
    assert!(writer
        .try_write_raw(&[0, 2, b'h', b'i', 0, 2, b'h'])
        .unwrap());
    let mut stream = within(client.accept_subgroup()).await.unwrap();
    assert!(within(stream.next()).await.unwrap().is_some());
    drop(writer);
    let ended = within(stream.next()).await;
    assert!(matches!(ended, Err(Error::Reset(_))), "{ended:?}");
    assert!(client.connection().close_reason().is_none());
}

/// Writes a request by hand and reads the answer's first message.
async fn raw_request(client: &Connection, bytes: &[u8]) -> (quinn::SendStream, Message) {
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    send.write_all(bytes).await.unwrap();
    let mut answer = Vec::new();
    let message = loop {
        match Message::decode(&answer) {
            Ok((message, _)) => break message,
            Err(moqt::Error::Incomplete) => {}
            Err(error) => panic!("bad answer: {error}"),
        }
        let chunk = within(recv.read_chunk(4096, true)).await.unwrap().unwrap();
        answer.extend_from_slice(&chunk.bytes);
    };
    // Keep the receive side open, as a requester does.
    std::mem::forget(recv);
    (send, message)
}

#[tokio::test]
async fn requests_this_code_does_not_know_are_refused_not_fatal() {
    let (client, server, _endpoints) = raw_pair().await;
    // The server reads requests in the background.
    let serving = server.clone();
    tokio::spawn(async move {
        while let Ok(incoming) = serving.accept_request().await {
            if let Ok(Some(request)) = incoming.request().await {
                let _ = request.accept(subscribe_ok(1)).await.map(std::mem::forget);
            }
        }
    });

    let subscribe = |request_id, parameters| Message::Subscribe {
        request_id,
        namespace: device(),
        name: b"signal".to_vec(),
        parameters,
    };
    let fill = Parameters {
        fill: Some(Box::default()),
        ..Parameters::default()
    };
    for (why, request, code) in [
        // With only a Request ID in its payload: refused before anything
        // else is read.
        (
            "TRACK_STATUS",
            vec![0x0D, 0x01, 0],
            request_error::NOT_SUPPORTED,
        ),
        (
            "a subscription with a fill",
            encoded(&subscribe(2, fill)),
            request_error::NOT_SUPPORTED,
        ),
        // SUBSCRIBE to "a", "t" with an empty SUBGROUP_FILTER (0x25).
        (
            "a range filter",
            vec![0x03, 0x09, 4, 1, 1, b'a', 1, b't', 1, 0x25, 0],
            request_error::INVALID_FILTER,
        ),
    ] {
        let (_send, answer) = raw_request(&client, &request).await;
        let Message::RequestError(error) = answer else {
            panic!("{why} not refused: {answer:?}")
        };
        assert_eq!(error.code, code, "{why}");
    }

    // The session still works, with the next Request ID.
    let subscribe = subscribe(6, Parameters::default());
    let (_send, answer) = raw_request(&client, &encoded(&subscribe)).await;
    assert_eq!(answer, subscribe_ok(1));
    assert!(server.connection().close_reason().is_none());
}

fn paused(paused: bool) -> Parameters {
    Parameters {
        paused: Some(paused),
        ..Parameters::default()
    }
}

#[tokio::test]
async fn a_subscription_is_paused_and_resumed_and_each_update_answered() {
    let (client, server, _endpoints) = pair().await;
    let subscribing = client.subscribe(device(), b"audio".to_vec(), Parameters::default());
    let answering = async {
        next_request(&server)
            .await
            .accept(subscribe_ok(3))
            .await
            .unwrap()
    };
    let (subscription, mut responder) =
        within(async { tokio::join!(subscribing, answering) }).await;
    let mut subscription = subscription.unwrap();
    assert!(!subscription.paused());

    let mut told = Vec::new();
    let serving = responder.serve(|update| {
        told.push(update.paused);
        Ok(())
    });
    let asking = async {
        for pause in [true, false] {
            subscription.update(paused(pause)).unwrap();
            assert_eq!(subscription.paused(), pause);
            assert_eq!(within(subscription.next()).await.unwrap(), Event::Updated);
        }
        // An update without PAUSED leaves it as it was (9.19.18).
        let priority = Parameters {
            subscriber_priority: Some(3),
            ..Parameters::default()
        };
        subscription.update(priority).unwrap();
        assert!(!subscription.paused());
        assert_eq!(within(subscription.next()).await.unwrap(), Event::Updated);
        drop(subscription);
    };
    let (end, ()) = within(async { tokio::join!(serving, asking) }).await;
    assert_eq!(end, RequestEnd::Cancelled);
    assert_eq!(told, [Some(true), Some(false), None]);
}

#[tokio::test]
async fn a_refused_update_is_answered_and_the_publisher_ends_the_subscription() {
    let (client, server, _endpoints) = pair().await;
    let subscribing = client.subscribe(device(), b"audio".to_vec(), Parameters::default());
    let answering = async {
        next_request(&server)
            .await
            .accept(subscribe_ok(3))
            .await
            .unwrap()
    };
    let (subscription, mut responder) =
        within(async { tokio::join!(subscribing, answering) }).await;
    let mut subscription = subscription.unwrap();
    let refusing = async {
        let end = responder
            .serve(|_| Err(refusal(request_error::NOT_SUPPORTED, "not here")))
            .await;
        assert_eq!(end, RequestEnd::UpdateRefused);
        responder
            .done(publish_done::UPDATE_FAILED, 0, "update refused")
            .await
            .unwrap();
    };
    let asking = async {
        subscription.update(paused(true)).unwrap();
        assert_eq!(within(subscription.next()).await.unwrap(), Event::Updated);
        // Refused, the subscription ends next: nothing more to ask.
        assert!(subscription.updating());
        let Event::Done(done) = within(subscription.next()).await.unwrap() else {
            panic!("not ended")
        };
        assert_eq!(done.status, publish_done::UPDATE_FAILED);
    };
    within(async { tokio::join!(refusing, asking) }).await;
}

#[tokio::test]
async fn a_publication_is_paused_and_resumed_by_its_subscriber() {
    let (client, server, _endpoints) = pair().await;
    let publishing = client.publish(device(), b"audio".to_vec(), 4, paused(true), vec![]);
    let accepting = async { next_request(&server).await.accept_publish().await.unwrap() };
    let (publication, subscription) = within(async { tokio::join!(publishing, accepting) }).await;
    let mut publication = publication.unwrap();
    let mut subscription = subscription;
    // It came paused, and stays so until the subscriber resumes it (3.1.1).
    assert!(subscription.paused());

    let mut told = Vec::new();
    let serving = publication.serve(|update| {
        told.push(update.paused);
        Ok(())
    });
    let asking = async {
        for pause in [false, true] {
            subscription.update(paused(pause)).unwrap();
            assert_eq!(within(subscription.next()).await.unwrap(), Event::Updated);
        }
        drop(subscription);
    };
    let (end, ()) = within(async { tokio::join!(serving, asking) }).await;
    assert_eq!(end, RequestEnd::Cancelled);
    assert_eq!(told, [Some(false), Some(true)]);
}

#[tokio::test]
async fn a_request_update_is_refused_and_ends_the_request() {
    let (client, server, _endpoints) = raw_pair().await;
    let subscribe = Message::Subscribe {
        request_id: 0,
        namespace: device(),
        name: b"signal".to_vec(),
        parameters: Parameters::default(),
    };
    let asking = async {
        let (mut send, mut recv) = client.open_bi().await.unwrap();
        send.write_all(&encoded(&subscribe)).await.unwrap();
        // REQUEST_UPDATE with Request ID 2 and no parameters.
        send.write_all(&[0x02, 0x02, 0x02, 0x00]).await.unwrap();
        let mut answer = Vec::new();
        let mut messages = Vec::new();
        while messages.len() < 3 {
            let chunk = within(recv.read_chunk(4096, true)).await.unwrap().unwrap();
            answer.extend_from_slice(&chunk.bytes);
            while let Ok((message, used)) = Message::decode(&answer) {
                answer.drain(..used);
                messages.push(message);
            }
        }
        (send, messages)
    };
    let answering = async {
        let mut responder = next_request(&server)
            .await
            .accept(subscribe_ok(1))
            .await
            .unwrap();
        assert_eq!(responder.ended().await, RequestEnd::UpdateRefused);
        responder
            .done(publish_done::UPDATE_FAILED, 0, "update not supported")
            .await
            .unwrap();
    };
    let ((_send, messages), ()) = within(async { tokio::join!(asking, answering) }).await;
    assert_eq!(messages[0], subscribe_ok(1));
    assert!(matches!(
        &messages[1],
        Message::RequestError(error) if error.code == request_error::NOT_SUPPORTED
    ));
    assert!(matches!(
        &messages[2],
        Message::PublishDone { status, .. } if *status == publish_done::UPDATE_FAILED
    ));
}

/// What breaks the rules, the code the session must close with, and how to
/// send it.
#[tokio::test]
async fn rule_breaks_close_the_session_with_the_right_code() {
    // An unknown unidirectional stream type.
    let (client, server, _endpoints) = raw_pair().await;
    let mut stream = client.open_uni().await.unwrap();
    stream.write_all(&[0x3F]).await.unwrap();
    assert_eq!(
        close_code(&client).await,
        session_error::INVALID_STREAM_HEADER
    );
    drop(server);

    // A second control stream.
    let (client, server, _endpoints) = raw_pair().await;
    let mut stream = client.open_uni().await.unwrap();
    stream.write_all(&encoded(&setup())).await.unwrap();
    assert_eq!(close_code(&client).await, session_error::UNEXPECTED_MESSAGE);
    drop(server);

    // A request stream that starts with a response.
    let (client, server, _endpoints) = raw_pair().await;
    let serving = server.clone();
    tokio::spawn(async move {
        while let Ok(incoming) = serving.accept_request().await {
            let _ = incoming.request().await;
        }
    });
    let (mut send, _recv) = client.open_bi().await.unwrap();
    send.write_all(&encoded(&request_ok())).await.unwrap();
    assert_eq!(close_code(&client).await, session_error::UNEXPECTED_MESSAGE);

    // A Request ID of the server's parity, then one used twice.
    for ids in [[1u64, 3], [0, 0]] {
        let (client, server, _endpoints) = raw_pair().await;
        tokio::spawn(async move {
            while let Ok(incoming) = server.accept_request().await {
                if let Ok(Some(request)) = incoming.request().await {
                    let _ = request.accept(subscribe_ok(1)).await.map(std::mem::forget);
                }
            }
        });
        for request_id in ids {
            let subscribe = Message::Subscribe {
                request_id,
                namespace: device(),
                name: request_id.to_string().into_bytes(),
                parameters: Parameters::default(),
            };
            let (mut send, recv) = client.open_bi().await.unwrap();
            let _ = send.write_all(&encoded(&subscribe)).await;
            std::mem::forget((send, recv));
        }
        assert_eq!(close_code(&client).await, session_error::INVALID_REQUEST_ID);
    }

    // A subgroup stream that ends inside an object.
    let (client, server, _endpoints) = raw_pair().await;
    let reading = server.clone();
    tokio::spawn(async move {
        while let Ok(mut stream) = reading.accept_subgroup().await {
            while let Ok(Some(_)) = stream.next().await {}
        }
    });
    let mut stream = client.open_uni().await.unwrap();
    // Header: type 0x70 (zero subgroup, default priority, first object),
    // alias 1, group 0. Then an object that claims 5 bytes and has 2.
    stream
        .write_all(&[0x70, 0x01, 0x00, 0x00, 0x05, 1, 2])
        .await
        .unwrap();
    stream.finish().unwrap();
    assert_eq!(close_code(&client).await, session_error::TRUNCATED_OBJECT);

    // The control stream closed.
    let (client_endpoint, server_endpoint, client, server) = connect().await;
    let mut control = client.open_uni().await.unwrap();
    control.write_all(&encoded(&setup())).await.unwrap();
    let server = Session::start(server, Role::Server, vec![]).await.unwrap();
    control.finish().unwrap();
    assert_eq!(
        close_code(&client).await,
        session_error::CLOSED_CONTROL_STREAM
    );
    drop((server, client_endpoint, server_endpoint));
}

/// What a subscriber may not send after its SUBSCRIBE was answered.
#[tokio::test]
async fn what_only_the_other_side_may_send_closes_the_session() {
    for (why, message, code) in [
        (
            "GOAWAY for a request of its own",
            Message::Goaway {
                uri: vec![],
                timeout: 0,
            },
            session_error::PROTOCOL_VIOLATION,
        ),
        (
            "a state change told to the publisher",
            Message::PublishStateNotify {
                parameters: Parameters::default(),
            },
            session_error::ROLE_VIOLATION,
        ),
        (
            "an answer to nothing",
            request_ok(),
            session_error::UNEXPECTED_MESSAGE,
        ),
    ] {
        let (client, server, _endpoints) = raw_pair().await;
        tokio::spawn(async move {
            let request = next_request(&server).await;
            let mut responder = request.accept(subscribe_ok(1)).await.unwrap();
            assert_eq!(responder.ended().await, RequestEnd::Cancelled);
            std::mem::forget(server);
        });
        let subscribe = Message::Subscribe {
            request_id: 0,
            namespace: device(),
            name: b"signal".to_vec(),
            parameters: Parameters::default(),
        };
        let (mut send, _answer) = raw_request(&client, &encoded(&subscribe)).await;
        send.write_all(&encoded(&message)).await.unwrap();
        assert_eq!(close_code(&client).await, code, "{why}");
    }
}

/// The publisher may ask once, on the request's own stream, that the
/// subscriber take it elsewhere, and may say that something changed.
#[tokio::test]
async fn a_publisher_may_ask_once_to_move_a_subscription() {
    for times in [1, 2] {
        // Our client against a server written by hand.
        let (client_endpoint, server_endpoint, client, server) = connect().await;
        let mut control = server.open_uni().await.unwrap();
        control.write_all(&encoded(&setup())).await.unwrap();
        let client = Session::start(client, Role::Client, vec![]).await.unwrap();
        let goaway = Message::Goaway {
            uri: b"moqt://relay2.example".to_vec(),
            timeout: 0,
        };
        let notify = Message::PublishStateNotify {
            parameters: Parameters {
                largest_object: Some(Location::default()),
                ..Parameters::default()
            },
        };
        let done = Message::PublishDone {
            status: publish_done::TRACK_ENDED,
            stream_count: 0,
            reason: String::new(),
        };
        let mut answer = encoded(&subscribe_ok(1));
        for _ in 0..times {
            answer.extend_from_slice(&encoded(&goaway));
        }
        answer.extend_from_slice(&encoded(&notify));
        answer.extend_from_slice(&encoded(&done));
        let answering = async {
            let (mut send, recv) = server.accept_bi().await.unwrap();
            send.write_all(&answer).await.unwrap();
            (send, recv)
        };
        let subscribing = client.subscribe(device(), b"signal".to_vec(), Parameters::default());
        let (subscription, _streams) = within(async { tokio::join!(subscribing, answering) }).await;
        let ended = within(subscription.unwrap().done()).await;
        if times == 1 {
            assert_eq!(ended.unwrap().status, publish_done::TRACK_ENDED);
        } else {
            assert!(ended.is_err());
            assert_eq!(close_code(&server).await, session_error::UNEXPECTED_MESSAGE);
        }
        drop((control, client_endpoint, server_endpoint));
    }
}

#[tokio::test]
async fn the_last_handle_closes_the_session() {
    let (client, server, _endpoints) = pair().await;
    let second = server.clone();
    drop(server);
    assert!(client.connection().close_reason().is_none());
    drop(second);
    assert_eq!(
        close_code(client.connection()).await,
        session_error::NO_ERROR
    );
}

#[tokio::test]
async fn a_publish_starts_a_subscription_from_the_publisher_and_ends_with_done() {
    let (client, server, _endpoints) = pair().await;
    let properties = vec![KeyValue::Int(0x38, 1)];
    let publishing = client.publish(
        device(),
        b"signal".to_vec(),
        7,
        Parameters::default(),
        properties.clone(),
    );
    let answering = async {
        let request = next_request(&server).await;
        let Message::Publish {
            namespace,
            name,
            track_alias,
            ..
        } = &request.message
        else {
            panic!("not a PUBLISH: {:?}", request.message)
        };
        assert_eq!(
            (namespace, name.as_slice(), *track_alias),
            (&device(), &b"signal"[..], 7)
        );
        // A PUBLISH is not answered like the other requests.
        request.accept_publish().await.unwrap()
    };
    let (publication, subscription) = within(async { tokio::join!(publishing, answering) }).await;
    let publication = publication.unwrap();
    let mut subscription = subscription;
    assert_eq!(subscription.track_alias, 7);
    assert_eq!(subscription.properties, properties);

    client
        .send_object(&ObjectDatagram {
            track_alias: 7,
            group: 0,
            object: 0,
            priority: None,
            properties: None,
            end_of_group: false,
            content: ObjectContent::Payload(b"call request"),
        })
        .unwrap();
    let datagram = within(server.read_datagram()).await.unwrap();
    assert_eq!(ObjectDatagram::decode(&datagram).unwrap().track_alias, 7);

    publication
        .done(publish_done::TRACK_ENDED, 0, "ended")
        .await
        .unwrap();
    let done = within(subscription.done()).await.unwrap();
    assert_eq!(done.status, publish_done::TRACK_ENDED);
}

#[tokio::test]
async fn a_publish_can_be_refused_or_cancelled_by_the_subscriber() {
    let (client, server, _endpoints) = pair().await;
    let publish = |alias| {
        client.publish(
            device(),
            b"signal".to_vec(),
            alias,
            Parameters::default(),
            vec![],
        )
    };

    let refusing = async {
        let request = next_request(&server).await;
        let unwanted = refusal(request_error::UNINTERESTED, "nobody listens");
        request.reject(unwanted).await.unwrap();
    };
    let (refused, ()) = within(async { tokio::join!(publish(1), refusing) }).await;
    let Err(Error::Refused(error)) = refused else {
        panic!("not refused")
    };
    assert_eq!(error.code, request_error::UNINTERESTED);

    // Accepted, then cancelled by dropping.
    let accepting = async {
        let request = next_request(&server).await;
        request.accept_publish().await.unwrap()
    };
    let (publication, subscription) = within(async { tokio::join!(publish(2), accepting) }).await;
    let mut publication = publication.unwrap();
    drop(subscription);
    assert_eq!(within(publication.ended()).await, RequestEnd::Cancelled);

    // The alias is free again once the subscription is gone.
    let again = async {
        let request = next_request(&server).await;
        request.accept_publish().await.unwrap()
    };
    let (publication, _subscription) = within(async { tokio::join!(publish(2), again) }).await;
    assert!(publication.is_ok());
}

/// A track offered paused stays paused until the subscriber resumes it;
/// the publisher hears that in a request of its own (3.1.1).
#[tokio::test]
async fn a_track_offered_paused_is_resumed() {
    let (client, server, _endpoints) = raw_pair().await;
    let publish = Message::Publish {
        request_id: 0,
        namespace: device(),
        name: b"signal".to_vec(),
        track_alias: 7,
        parameters: Parameters {
            paused: Some(true),
            ..Parameters::default()
        },
        properties: vec![],
    };
    let publishing = async {
        let (mut send, mut recv) = client.open_bi().await.unwrap();
        send.write_all(&encoded(&publish)).await.unwrap();
        let mut answer = Vec::new();
        let mut messages = Vec::new();
        while messages.len() < 2 {
            let chunk = within(recv.read_chunk(4096, true)).await.unwrap().unwrap();
            answer.extend_from_slice(&chunk.bytes);
            while let Ok((message, used)) = Message::decode(&answer) {
                answer.drain(..used);
                messages.push(message);
            }
        }
        let done = Message::PublishDone {
            status: publish_done::TRACK_ENDED,
            stream_count: 0,
            reason: String::new(),
        };
        let mut rest = encoded(&request_ok());
        rest.extend_from_slice(&encoded(&done));
        send.write_all(&rest).await.unwrap();
        (send, recv, messages)
    };
    let accepting = async {
        let request = next_request(&server).await;
        let mut subscription = request.accept_publish().await.unwrap();
        assert!(subscription.paused());
        subscription.update(paused(false)).unwrap();
        subscription.done().await.unwrap()
    };
    let ((_send, _recv, messages), done) =
        within(async { tokio::join!(publishing, accepting) }).await;
    let resume = Message::RequestUpdate {
        request_id: 1,
        parameters: Parameters {
            paused: Some(false),
            ..Parameters::default()
        },
    };
    assert_eq!(messages, [request_ok(), resume]);
    assert_eq!(done.status, publish_done::TRACK_ENDED);
}

/// A subscriber that does not want the track's properties is not sent
/// them.
#[tokio::test]
async fn properties_are_left_out_when_not_wanted() {
    let (client, server, _endpoints) = pair().await;
    let properties = vec![KeyValue::Int(0x38, 1)];
    for (include_properties, expected) in [
        (None, properties.clone()),
        (Some(true), properties.clone()),
        (Some(false), vec![]),
    ] {
        let parameters = Parameters {
            include_properties,
            location_filter: Some(Filter::NextObject),
            ..Parameters::default()
        };
        let subscribing = client.subscribe(device(), b"signal".to_vec(), parameters);
        let answering = async {
            let response = Message::SubscribeOk {
                track_alias: 1,
                parameters: Parameters::default(),
                properties: properties.clone(),
            };
            let request = next_request(&server).await;
            request.accept(response).await.unwrap()
        };
        let (subscription, _responder) =
            within(async { tokio::join!(subscribing, answering) }).await;
        assert_eq!(
            subscription.unwrap().properties,
            expected,
            "{include_properties:?}"
        );
    }
}

#[tokio::test]
async fn tracks_under_a_prefix_are_asked_for_and_skipped_ones_are_named() {
    let (client, server, _endpoints) = pair().await;
    let prefix = Namespace::new(["rs", "site1"]);
    let watching = client.subscribe_tracks(prefix.clone(), Parameters::default());
    let answering = async {
        let request = next_request(&server).await;
        let Message::SubscribeTracks { prefix: asked, .. } = &request.message else {
            panic!("not a SUBSCRIBE_TRACKS: {:?}", request.message)
        };
        assert_eq!(asked, &prefix);
        request.accept(request_ok()).await.unwrap()
    };
    let (watch, mut responder) = within(async { tokio::join!(watching, answering) }).await;
    let mut watch = watch.unwrap();

    let skipped = Message::PublishSkipped {
        suffix: Namespace::new(["dev42"]),
        name: b"signal".to_vec(),
    };
    responder.send(&skipped).await.unwrap();
    let (namespace, name) = within(watch.skipped()).await.unwrap();
    assert_eq!((namespace, name.as_slice()), (device(), &b"signal"[..]));

    drop(watch);
    assert_eq!(within(responder.ended()).await, RequestEnd::Cancelled);
}

#[tokio::test]
async fn a_request_held_without_an_answer_sees_its_requester_give_up() {
    let (client, server, _endpoints) = pair().await;
    let holding = async {
        let mut request = next_request(&server).await;
        request.cancelled().await;
    };
    let giving_up = async {
        let subscribing = client.subscribe(device(), b"signal".to_vec(), Parameters::default());
        let waited = tokio::time::timeout(Duration::from_millis(100), subscribing).await;
        assert!(waited.is_err());
    };
    within(async { tokio::join!(holding, giving_up) }).await;
    assert!(server.connection().close_reason().is_none());
}

#[tokio::test]
async fn reach_comes_down_as_often_as_the_path_changes() {
    let (client, server, _endpoints) = pair().await;
    let mut reach = client.reach();
    assert_eq!(*reach.borrow(), None);
    server.send_reach(false, 2000).await.unwrap();
    within(reach.changed()).await.unwrap();
    let heard = *reach.borrow_and_update();
    assert_eq!(
        heard,
        Some(Reach {
            core: false,
            cut_off_ms: 2000
        })
    );
    server.send_reach(true, 0).await.unwrap();
    within(reach.changed()).await.unwrap();
    let heard = *reach.borrow_and_update();
    assert_eq!(
        heard,
        Some(Reach {
            core: true,
            cut_off_ms: 0
        })
    );
    // The session goes on as before.
    assert!(client.goaway().is_none());
}
