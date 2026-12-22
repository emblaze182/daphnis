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

/// Sends one datagram to each core at `address`, and checks that each core
/// hears its own and nothing else.
#[cfg(target_os = "linux")]
fn each_core_hears_its_own(sockets: &[UdpSocket], address: SocketAddr) {
    let peer = UdpSocket::bind(SocketAddr::new(address.ip(), 0)).unwrap();
    for core in 0..sockets.len() as u8 {
        // As a short header packet, its connection ID from byte 1.
        peer.send_to(&[0x40, core, 0, 0, 0, 0, 0, 0], address)
            .unwrap();
    }
    let mut packet = [0u8; 64];
    for (core, socket) in sockets.iter().enumerate() {
        socket.set_nonblocking(false).unwrap();
        socket.set_read_timeout(Some(WAIT)).unwrap();
        let heard = socket.recv_from(&mut packet);
        assert!(heard.is_ok(), "core {core} at {address}: {heard:?}");
        assert_eq!(usize::from(packet[1]), core, "at {address}");
        socket.set_nonblocking(true).unwrap();
        let more = socket.recv_from(&mut packet);
        assert!(more.is_err(), "core {core} at {address} heard more");
    }
}

/// Listening on every address, the cores hear IPv4 and IPv6, as one core's
/// socket does.
#[cfg(target_os = "linux")]
#[test]
fn cores_on_every_address_hear_ipv4_and_ipv6() {
    for cores in [1, 2, CORES] {
        let sockets = shared_port::bind("[::]:0".parse().unwrap(), cores).unwrap();
        let port = sockets[0].local_addr().unwrap().port();
        each_core_hears_its_own(&sockets, (std::net::Ipv6Addr::LOCALHOST, port).into());
        each_core_hears_its_own(&sockets, (std::net::Ipv4Addr::LOCALHOST, port).into());
    }
}

/// A server on a port in use is refused, with one core or several on either
/// side: the kernel would share the port among the cores of both, and
/// packets would reach cores that do not know them. The first server goes
/// on hearing all of its own, and the port is free once it has gone.
#[cfg(target_os = "linux")]
#[test]
fn a_port_in_use_is_refused_to_a_second_server() {
    let ip = IpAddr::from([127, 0, 0, 1]);
    for (first, second) in [(CORES, CORES), (2, 1), (1, 2)] {
        let sockets = shared_port::bind(SocketAddr::new(ip, 0), first).unwrap();
        let address = sockets[0].local_addr().unwrap();
        let refused = shared_port::bind(address, second);
        assert_eq!(
            refused.err().map(|error| error.kind()),
            Some(std::io::ErrorKind::AddrInUse),
            "{second} cores beside {first}"
        );
        each_core_hears_its_own(&sockets, address);
        drop(sockets);
        each_core_hears_its_own(&shared_port::bind(address, second).unwrap(), address);
    }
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
