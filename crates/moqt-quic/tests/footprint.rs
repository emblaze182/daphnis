//! What an idle session costs in memory: our client session and our
//! server session over QUIC on loopback, counted by this test binary's
//! own allocator. A connected device keeps its session for hours, so
//! every byte here is paid once per device.

use moqt::message::setup_option;
use moqt::session::Role;
use moqt::KeyValue;
use moqt_quic::{client_config, implementation_option, server_config, transport, Session};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::Endpoint;
use std::alloc::{GlobalAlloc, Layout, System};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicIsize, Ordering::Relaxed};
use std::time::Duration;

/// Bytes allocated and not yet freed, by anyone in this binary.
static LIVE: AtomicIsize = AtomicIsize::new(0);

struct Counting;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract is passed on to System unchanged.
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            LIVE.fetch_add(layout.size() as isize, Relaxed);
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract is passed on to System unchanged.
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if !pointer.is_null() {
            LIVE.fetch_add(layout.size() as isize, Relaxed);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract is passed on to System unchanged.
        unsafe { System.dealloc(pointer, layout) };
        LIVE.fetch_sub(layout.size() as isize, Relaxed);
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller's contract is passed on to System unchanged.
        let new_pointer = unsafe { System.realloc(pointer, layout, new_size) };
        if !new_pointer.is_null() {
            LIVE.fetch_sub(layout.size() as isize, Relaxed);
            LIVE.fetch_add(new_size as isize, Relaxed);
        }
        new_pointer
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// One client session and one server session: a connection between the
/// two endpoints, then a session started on each side. Each step is
/// under a 10 s timeout, so a hang fails the test instead of blocking it.
async fn pair(
    client_endpoint: &Endpoint,
    server_endpoint: &Endpoint,
    address: SocketAddr,
) -> (Session, Session) {
    let (client, server) = tokio::time::timeout(Duration::from_secs(10), async {
        let connecting = async {
            client_endpoint
                .connect(address, "localhost")
                .unwrap()
                .await
                .unwrap()
        };
        let accepting = async { server_endpoint.accept().await.unwrap().await.unwrap() };
        tokio::join!(connecting, accepting)
    })
    .await
    .expect("connect timed out");
    let client_options = vec![
        KeyValue::Bytes(setup_option::PATH, b"/devices".to_vec()),
        implementation_option(),
    ];
    let (client, server) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            Session::start(client, Role::Client, client_options),
            Session::start(server, Role::Server, vec![implementation_option()]),
        )
    })
    .await
    .expect("session start timed out");
    (client.unwrap(), server.unwrap())
}

/// An idle session pair, client and server, keeps no more than BOUND
/// bytes, measured over SESSIONS pairs after they settle.
#[tokio::test(flavor = "current_thread")]
async fn an_idle_session_pair_keeps_little() {
    const SESSIONS: usize = 100;
    // Measured 57,986 with the post-quantum hybrid our ends choose. It was
    // 61,205 while each connection had a task, a timer and a socket handle
    // of its own in quinn, and 67,221 while rustls kept, on each side, its
    // handshake input buffer (about 2,200 bytes with the hybrid), its list
    // of message spans (640) and its queue of messages to send (128). The
    // room left is less than the span list kept by either side.
    const BOUND: isize = 58_500;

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

    // One pair first, kept to the end: tables and buffers made once per
    // process are then in place before the measurement starts.
    let (client, server) = pair(&client_endpoint, &server_endpoint, address).await;
    let mut clients = vec![client];
    let mut servers = vec![server];

    tokio::time::sleep(Duration::from_secs(1)).await;
    let before = LIVE.load(Relaxed);

    // More pairs, kept so nothing is dropped; each session owns its
    // connection, so keeping the sessions keeps the connections.
    for _ in 0..SESSIONS {
        let (client, server) = pair(&client_endpoint, &server_endpoint, address).await;
        clients.push(client);
        servers.push(server);
    }

    // The handshakes' last packets and acknowledgements are done.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let after = LIVE.load(Relaxed);

    // No session ended during the count: one that did would have given
    // back its memory, and the count would come out too low.
    for session in clients.iter().chain(&servers) {
        let ended = tokio::time::timeout(Duration::ZERO, session.closed()).await;
        assert!(ended.is_err(), "a session ended during the count");
    }

    let each = (after - before) / SESSIONS as isize;
    println!("FOOTPRINT bytes per idle session pair: {each}");
    assert!(
        each <= BOUND,
        "an idle session pair keeps {each} bytes, more than {BOUND}"
    );

    drop(clients);
    drop(servers);
}
