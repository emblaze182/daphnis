//! FETCH over real QUIC on loopback: our client fetches from our server.

use moqt::session::Role;
use moqt::{
    request_error, session_error, FetchItem, FetchObject, Filter, Location, Namespace, Parameters,
};
use moqt_quic::{client_config, refusal, server_config, transport, Error, Request, Session};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::Endpoint;
use std::net::SocketAddr;
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(10);

async fn within<F: std::future::Future>(future: F) -> F::Output {
    tokio::time::timeout(WAIT, future).await.expect("in time")
}

/// A client session and a server session over one connection on loopback.
async fn pair() -> (Session, Session, (Endpoint, Endpoint)) {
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
    let (client, server) = tokio::join!(
        Session::start(client.unwrap(), Role::Client, vec![]),
        Session::start(server, Role::Server, vec![]),
    );
    (
        client.unwrap(),
        server.unwrap(),
        (client_endpoint, server_endpoint),
    )
}

fn at(group: u64, object: u64) -> Location {
    Location { group, object }
}

/// A firmware image as a track: one group per chunk.
const CHUNK: usize = 4000;
const CHUNKS: u64 = 750;

fn chunk(group: u64) -> Vec<u8> {
    vec![(group % 251) as u8; CHUNK]
}

/// Fetches the image's chunks from `start` to `end`, the last one
/// included.
async fn image(client: &Session, start: u64, end: u64) -> Result<moqt_quic::Fetch, Error> {
    let parameters = Parameters {
        location_filter: Some(Filter::ToGroup(at(start, 0), end)),
        ..Parameters::default()
    };
    let namespace = Namespace::new(["fw", "model-a"]);
    within(client.fetch(namespace, b"2.4.1".to_vec(), parameters)).await
}

async fn next_request(session: &Session) -> Request {
    let incoming = session.accept_request().await.unwrap();
    incoming.request().await.unwrap().expect("a request")
}

/// Serves the image's chunks, as asked.
async fn serve(request: Request) -> Result<(), Error> {
    let asked = request.message.request().unwrap().1.location_filter;
    let Some(Filter::ToGroup(start, end)) = asked else {
        panic!("not a range of chunks: {asked:?}");
    };
    // The answer says so when it ends with the image.
    let last = CHUNKS - 1;
    let largest = (end >= last).then(|| at(last, 0));
    let mut writer = request.accept_fetch(largest, vec![]).await?;
    for group in start.group..=end.min(last) {
        let payload = chunk(group);
        let object = FetchItem::Object(FetchObject {
            group,
            subgroup: Some(0),
            object: 0,
            priority: 128,
            properties: None,
            payload: &payload,
        });
        writer.write(&object).await?;
    }
    if largest.is_some() {
        writer.write(&FetchItem::EndOfTrack).await?;
    }
    writer.finish();
    Ok(())
}

#[tokio::test]
async fn a_whole_image_is_fetched_and_resumed_from_where_it_broke() {
    let (client, server, _endpoints) = pair().await;
    tokio::spawn(async move {
        loop {
            let request = next_request(&server).await;
            tokio::spawn(serve(request));
        }
    });
    // The whole image; the end asked for is past it, FETCH_OK says where
    // it ends.
    let mut fetch = image(&client, 0, 10_000).await.unwrap();
    assert_eq!(fetch.largest, Some(at(CHUNKS - 1, 0)));
    let mut got = 0;
    while let Some(item) = within(fetch.next()).await.unwrap() {
        match item {
            FetchItem::Object(object) => {
                assert_eq!(object.group, got);
                assert_eq!(object.payload, &chunk(got)[..]);
                got += 1;
            }
            other => {
                assert_eq!(other, FetchItem::EndOfTrack);
                assert_eq!(got, CHUNKS);
            }
        }
    }
    assert_eq!(got, CHUNKS);
    // Broken off at chunk 300, then resumed from there.
    let mut fetch = image(&client, 300, CHUNKS).await.unwrap();
    let mut groups = Vec::new();
    while let Some(item) = within(fetch.next()).await.unwrap() {
        if let FetchItem::Object(object) = item {
            groups.push(object.group);
        }
    }
    assert_eq!(groups, (300..CHUNKS).collect::<Vec<_>>());
    assert!(client.connection().close_reason().is_none());
}

#[tokio::test]
async fn a_refused_fetch_says_why() {
    let (client, server, _endpoints) = pair().await;
    let serving = server.clone();
    tokio::spawn(async move {
        let request = next_request(&serving).await;
        let refused = refusal(request_error::INVALID_RANGE, "no such range");
        request.reject(refused).await.unwrap();
    });
    let result = image(&client, 900, 901).await;
    let Err(Error::Refused(error)) = result else {
        panic!("not refused")
    };
    assert_eq!(error.code, request_error::INVALID_RANGE);
}

/// A publisher with nothing from the start on has to refuse; saying it
/// ends before the start breaks the rules (3.2).
#[tokio::test]
async fn an_answer_that_ends_before_the_start_closes_the_session() {
    let (client, server, _endpoints) = pair().await;
    let answering = async {
        let request = next_request(&server).await;
        request.accept_fetch(Some(at(4, 0)), vec![]).await
    };
    let (fetched, _writer) = within(async { tokio::join!(image(&client, 5, 9), answering) }).await;
    assert!(fetched.is_err());
    let closed = within(server.connection().closed()).await;
    let quinn::ConnectionError::ApplicationClosed(closed) = closed else {
        panic!("{closed:?}")
    };
    assert_eq!(
        closed.error_code.into_inner(),
        session_error::PROTOCOL_VIOLATION
    );
}

#[tokio::test]
async fn a_requester_that_gives_up_stops_the_publisher() {
    let (client, server, _endpoints) = pair().await;
    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    let serving = server.clone();
    tokio::spawn(async move {
        let request = next_request(&serving).await;
        let _ = done_tx.send(serve(request).await);
    });
    let mut fetch = image(&client, 0, CHUNKS).await.unwrap();
    assert!(within(fetch.next()).await.unwrap().is_some());
    drop(fetch);
    let served = within(done_rx).await.unwrap();
    assert!(matches!(served, Err(Error::Reset(_))), "{served:?}");
    assert!(client.connection().close_reason().is_none());
}

#[tokio::test]
async fn a_publisher_that_gives_up_is_seen_as_a_reset() {
    let (client, server, _endpoints) = pair().await;
    let serving = server.clone();
    tokio::spawn(async move {
        let request = next_request(&serving).await;
        let mut writer = request.accept_fetch(None, vec![]).await.unwrap();
        let payload = chunk(0);
        let first = FetchItem::Object(FetchObject {
            group: 0,
            subgroup: Some(0),
            object: 0,
            priority: 128,
            properties: None,
            payload: &payload,
        });
        writer.write(&first).await.unwrap();
        // Dropped before it finished: cut short.
    });
    // The reset may overtake FETCH_OK, as QUIC drops what a reset stream
    // had not delivered: the fetch is then cancelled before it starts.
    // Either way the requester learns the answer was cut short.
    let fetched = image(&client, 0, 10).await;
    let result = match fetched {
        Ok(mut fetch) => {
            let mut result = Ok(false);
            for _ in 0..2 {
                result = within(fetch.next()).await.map(|item| item.is_some());
            }
            result
        }
        Err(error) => Err(error),
    };
    assert!(
        matches!(result, Err(Error::Reset(_) | Error::Cancelled)),
        "{result:?}"
    );
    assert!(client.connection().close_reason().is_none());
}
