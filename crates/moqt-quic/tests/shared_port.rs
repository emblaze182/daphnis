//! Every core on one address and port: each core's socket
//! joins one `SO_REUSEPORT` group, and a small kernel program delivers each
//! packet to the core whose number its connection ID carries. A client
//! that wants a given core names it in its first connection ID; one that
//! does not lands on a random core. A connection stays on its core when
//! the peer's address changes (NAT rebinding, WLAN to cellular), which the
//! kernel's own hash of addresses would break.

use moqt_quic::shared_port::{self, CoreCids};
use moqt_quic::{client_config, server_config, transport};
use quinn::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::RootCertStore;
use quinn::{
    ClientConfig, Connection, ConnectionId, ConnectionIdGenerator, Endpoint, EndpointConfig,
    TokioRuntime,
};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

const CORES: usize = 4;
const WAIT: Duration = Duration::from_secs(5);

async fn within<F: std::future::Future>(future: F) -> F::Output {
    tokio::time::timeout(WAIT, future).await.expect("timed out")
}

#[test]
fn every_connection_id_names_its_core_and_little_else() {
    for core in 0..CORES {
        let mut cids = CoreCids::new(core, CORES);
        let mut first_bytes = std::collections::HashSet::new();
        for _ in 0..200 {
            let cid = cids.generate_cid();
            assert_eq!(cid.len(), shared_port::CID_LEN);
            assert_eq!(usize::from(cid[0]) % CORES, core);
            first_bytes.insert(cid[0]);
        }
        // The first byte is not the core number itself: an observer
        // learns only the core, not one fixed value.
        assert!(first_bytes.len() > 16, "{}", first_bytes.len());
    }
}

/// A core takes the connection IDs its key made for its own, in this
/// process or a later one with the same key, and no other: not another
/// key's, nor random ones. quinn sends a stateless reset only for those it
/// takes.
#[test]
fn a_core_takes_only_the_connection_ids_its_key_made() {
    let mut made = CoreCids::with_key(2, CORES, b"one key");
    let again = CoreCids::with_key(2, CORES, b"one key");
    let other = CoreCids::with_key(2, CORES, b"another key");
    for _ in 0..1_000 {
        let cid = made.generate_cid();
        assert!(made.validate(&cid).is_ok());
        assert!(again.validate(&cid).is_ok());
        assert!(other.validate(&cid).is_err());
    }
    let mut random = [0u8; shared_port::CID_LEN];
    let mut taken = 0;
    for _ in 0..100_000 {
        getrandom::getrandom(&mut random).unwrap();
        if made.validate(&ConnectionId::new(&random)).is_ok() {
            taken += 1;
        }
    }
    assert_eq!(taken, 0);
}

/// Cores sharing `ip`'s port, each answering a datagram with its number.
/// Returns the shared address and a client configuration that trusts them.
fn start_cores(ip: IpAddr) -> (SocketAddr, ClientConfig) {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let certificate = CertificateDer::from(generated.cert.der().to_vec());
    let key = generated.key_pair.serialize_der();
    let sockets = shared_port::bind(SocketAddr::new(ip, 0), CORES).unwrap();
    let shared = sockets[0].local_addr().unwrap();
    for (core, socket) in sockets.into_iter().enumerate() {
        assert_eq!(socket.local_addr().unwrap(), shared);
        let mut endpoint_config = EndpointConfig::default();
        endpoint_config.cid_generator(move || Box::new(CoreCids::new(core, CORES)));
        let config = server_config(
            vec![certificate.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.clone())),
            transport(64, 4, Duration::from_secs(10), None).unwrap(),
        )
        .unwrap();
        let endpoint = Endpoint::new(
            endpoint_config,
            Some(config),
            socket,
            Arc::new(shared_port::Runtime),
        )
        .unwrap();
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                tokio::spawn(async move {
                    let Ok(connection) = incoming.await else {
                        return;
                    };
                    while connection.read_datagram().await.is_ok() {
                        let _ = connection.send_datagram(vec![core as u8].into());
                    }
                });
            }
        });
    }
    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    let config = client_config(
        roots,
        transport(4, 4, Duration::from_secs(10), None).unwrap(),
    )
    .unwrap();
    (shared, config)
}

fn client_endpoint(ip: IpAddr) -> Endpoint {
    Endpoint::new(
        EndpointConfig::default(),
        None,
        UdpSocket::bind(SocketAddr::new(ip, 0)).unwrap(),
        Arc::new(TokioRuntime),
    )
    .unwrap()
}

/// The core that answers on `connection`.
async fn core_of(connection: &Connection) -> usize {
    // Datagrams may be lost while a new path is checked.
    within(async {
        loop {
            connection.send_datagram(vec![0].into()).unwrap();
            let answer =
                tokio::time::timeout(Duration::from_millis(100), connection.read_datagram());
            if let Ok(answer) = answer.await {
                return usize::from(answer.unwrap()[0]);
            }
        }
    })
    .await
}

/// A client per core that names its core lands there, and keeps hearing
/// it while it moves to new ports.
async fn a_named_core_is_reached_and_kept(ip: IpAddr) {
    let (shared, config) = start_cores(ip);
    for core in 0..CORES {
        let mut config = config.clone();
        shared_port::to_core(&mut config, core);
        let endpoint = client_endpoint(ip);
        let connection = within(endpoint.connect_with(config, shared, "localhost").unwrap())
            .await
            .unwrap();
        assert_eq!(core_of(&connection).await, core, "a new connection");
        // New ports in turn: a peer behind a NAT that rebinds, or a device
        // that moves to another network.
        for step in 1..=2 * CORES {
            endpoint
                .rebind(UdpSocket::bind(SocketAddr::new(ip, 0)).unwrap())
                .unwrap();
            assert_eq!(core_of(&connection).await, core, "after move {step}");
        }
        connection.close(0u32.into(), b"done");
    }
}

#[tokio::test]
async fn a_connection_reaches_the_core_it_names_and_stays_when_its_address_changes() {
    a_named_core_is_reached_and_kept([127, 0, 0, 1].into()).await;
}

#[tokio::test]
async fn the_same_over_ipv6() {
    a_named_core_is_reached_and_kept(std::net::Ipv6Addr::LOCALHOST.into()).await;
}

#[tokio::test]
async fn connections_that_name_no_core_spread_over_the_cores() {
    let ip: IpAddr = [127, 0, 0, 1].into();
    let (shared, config) = start_cores(ip);
    let endpoint = client_endpoint(ip);
    let mut seen = [0usize; CORES];
    for _ in 0..40 {
        let connection = within(
            endpoint
                .connect_with(config.clone(), shared, "localhost")
                .unwrap(),
        )
        .await
        .unwrap();
        seen[core_of(&connection).await] += 1;
        connection.close(0u32.into(), b"done");
    }
    // 40 random first connection IDs over 4 cores: every core gets some.
    assert!(seen.iter().all(|&count| count > 0), "{seen:?}");
}

/// Whether the kernel's UDP GRO is on for `socket`.
#[cfg(target_os = "linux")]
fn gro(socket: &UdpSocket) -> bool {
    use std::os::fd::AsRawFd;
    const UDP_GRO: libc::c_int = 104; // linux/udp.h
    let mut value: libc::c_int = 0;
    let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: the pointers describe `value` and `length`, which outlive
    // the call.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_UDP,
            UDP_GRO,
            (&mut value as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
    value != 0
}

/// The kernel's UDP GRO joins datagrams of one flow, the same addresses
/// and ports, before a socket is chosen: the kernel program would see the
/// first one's connection ID only, and give them all to its core. A peer
/// that links to several cores from one socket sends such a flow. quinn
/// turns GRO on for every socket it takes; the shared port's runtime keeps
/// it off.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_shared_sockets_join_no_datagrams() {
    let ip = IpAddr::from([127, 0, 0, 1]);
    let runtimes: [(Arc<dyn quinn::Runtime>, bool); 2] = [
        (Arc::new(TokioRuntime), true),
        (Arc::new(shared_port::Runtime), false),
    ];
    for (runtime, joins) in runtimes {
        for socket in shared_port::bind(SocketAddr::new(ip, 0), CORES).unwrap() {
            let same = socket.try_clone().unwrap();
            let endpoint =
                Endpoint::new(EndpointConfig::default(), None, socket, runtime.clone()).unwrap();
            assert_eq!(gro(&same), joins, "{runtime:?}");
            // A socket taken anew, as when an endpoint moves to another.
            endpoint.rebind(same.try_clone().unwrap()).unwrap();
            assert_eq!(gro(&same), joins, "{runtime:?} after a rebind");
        }
    }
}
