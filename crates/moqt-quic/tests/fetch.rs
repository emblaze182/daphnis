//! FETCH over real QUIC on loopback: our client fetches from our server.

use moqt::session::Role;
use moqt::{
    request_error, FetchItem, FetchKind, FetchObject, Location, Message, Namespace, Parameters,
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

fn image(start: Location, end: Location) -> FetchKind {
    FetchKind::Standalone {
        namespace: Namespace::new(["fw", "model-a"]),
        name: b"2.4.1".to_vec(),
        start,
        end,
    }
}

async fn next_request(session: &Session) -> Request {
    let incoming = session.accept_request().await.unwrap();
    incoming.request().await.unwrap().expect("a request")
}

/// Serves the image from `start` to the end, as asked.
async fn serve(request: Request) -> Result<(), Error> {
    let Message::Fetch {
        kind: FetchKind::Standalone { start, end, .. },
        ..
    } = request.message.clone()
    else {
        panic!("not a standalone fetch");
    };
    // An end in object 0 asks for that whole group.
    let last = (end.group + 1).min(CHUNKS);
    // Through group `last - 1`, whole; the track ends there only if that
    // is its last chunk.
    let mut writer = request
        .accept_fetch(
            last == CHUNKS,
            at(last - 1, 0),
            Parameters::default(),
            vec![],
        )
        .await?;
    for group in start.group..last {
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
    let mut fetch = within(client.fetch(image(at(0, 0), at(10_000, 0)), Parameters::default()))
        .await
        .unwrap();
    assert!(fetch.end_of_track);
    assert_eq!(fetch.end, at(CHUNKS - 1, 0));
    let mut got = 0;
    while let Some(item) = within(fetch.next()).await.unwrap() {
        let FetchItem::Object(object) = item else {
            panic!("no ranges in this image")
        };
        assert_eq!(object.group, got);
        assert_eq!(object.payload, &chunk(got)[..]);
        got += 1;
    }
    assert_eq!(got, CHUNKS);
    // Broken off at chunk 300, then resumed from there.
    let mut fetch = within(client.fetch(image(at(300, 0), at(CHUNKS, 0)), Parameters::default()))
        .await
        .unwrap();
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
    let result = within(client.fetch(image(at(900, 0), at(901, 0)), Parameters::default())).await;
    let Err(Error::Refused(error)) = result else {
        panic!("not refused")
    };
    assert_eq!(error.code, request_error::INVALID_RANGE);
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
    let mut fetch = within(client.fetch(image(at(0, 0), at(CHUNKS, 0)), Parameters::default()))
        .await
        .unwrap();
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
        let mut writer = request
            .accept_fetch(false, at(10, 0), Parameters::default(), vec![])
            .await
            .unwrap();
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
    let fetched = within(client.fetch(image(at(0, 0), at(10, 0)), Parameters::default())).await;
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
