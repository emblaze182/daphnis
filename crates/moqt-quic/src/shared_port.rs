//! Every core on one address and port.
//!
//! Each core runs its own relay with its own socket, and the sockets share
//! one address and port (`SO_REUSEPORT`). The kernel's usual choice among
//! them is a hash of the peer's address and port, which a QUIC connection
//! outlives: after NAT rebinding or a move from WLAN to cellular its
//! packets would reach a core that does not know it. So a classic BPF
//! program in the kernel ([`bind`]) delivers every packet by the first
//! byte of the connection ID it carries, modulo the number of cores:
//!
//! - every connection ID a core gives out names that core ([`CoreCids`]),
//!   so once the handshake is over every packet reaches its core, from
//!   whatever address;
//! - a new connection's first packets carry the client's own first
//!   connection ID. A client that wants a given core names it there
//!   ([`to_core`]), as a server that looked a device up does; any other
//!   client sends a random one and lands on a random core, which spreads
//!   devices over the cores.
//!
//! A core's number in the connection ID tells an observer which core a
//! connection is on, and nothing more: the next three bytes are random, so
//! is the first byte among the values that name the same core, and the
//! last four are a keyed check of the first four, which looks random to
//! anyone without the key. The check lets a core tell the IDs it gave out
//! from any other: quinn sends a stateless reset only for those.
//!
//! The kernel's UDP GRO is off on these sockets ([`Runtime`]). With it on,
//! a network card's datagrams of one flow, the same addresses and ports,
//! are joined into one before a socket is chosen, and the kernel program
//! sees only the first one's connection ID: all of them go to its core. A
//! peer that links to several cores from one socket, as a relay core does
//! to the cores of another relay, sends such a flow, and the other cores'
//! packets would reach a core that does not know them.

use quinn::{ConnectionId, ConnectionIdGenerator};
use quinn_proto::InvalidCid;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

/// The length of our connection IDs: 8 bytes, the first naming the core.
pub const CID_LEN: usize = 8;

/// The length of the check at the end of our connection IDs.
const CHECK_LEN: usize = 4;

/// Connection IDs that name their core: the first byte modulo the number
/// of cores is the core. The last four bytes are an HMAC-SHA256 of the
/// first four under the core's key, so the core takes no other ID for one
/// of its own ([`ConnectionIdGenerator::validate`]): one in 2^32 of
/// random IDs passes.
#[derive(Debug, Clone)]
pub struct CoreCids {
    core: u8,
    cores: u8,
    key: ring::hmac::Key,
}

impl CoreCids {
    /// Connection IDs for core `core` of `cores` (at most 255), checked
    /// with a random key. An endpoint checks with its own generator's key
    /// only: give each endpoint one.
    pub fn new(core: usize, cores: usize) -> Self {
        let mut key = [0u8; 32];
        getrandom::getrandom(&mut key).expect("the system's random numbers");
        Self::with_key(core, cores, &key)
    }

    /// Connection IDs for core `core` of `cores` (at most 255), checked
    /// with `key`: the same key takes an earlier process's IDs for its
    /// own.
    pub fn with_key(core: usize, cores: usize, key: &[u8]) -> Self {
        assert!(
            cores > 0 && cores <= 255 && core < cores,
            "core {core} of {cores}"
        );
        Self {
            core: core as u8,
            cores: cores as u8,
            key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key),
        }
    }

    /// The check of an ID's first bytes.
    fn check(&self, head: &[u8]) -> [u8; CHECK_LEN] {
        let tag = ring::hmac::sign(&self.key, head);
        tag.as_ref()[..CHECK_LEN].try_into().expect("32 bytes")
    }
}

impl ConnectionIdGenerator for CoreCids {
    fn generate_cid(&mut self) -> ConnectionId {
        let mut bytes = [0u8; CID_LEN];
        let (head, check) = bytes.split_at_mut(CID_LEN - CHECK_LEN);
        getrandom::getrandom(head).expect("the system's random numbers");
        // A random first byte among those naming this core.
        let cores = u16::from(self.cores);
        let mut first = u16::from(head[0]) - u16::from(head[0]) % cores + u16::from(self.core);
        if first > 255 {
            first -= cores;
        }
        head[0] = first as u8;
        check.copy_from_slice(&self.check(head));
        ConnectionId::new(&bytes)
    }

    fn validate(&self, cid: &ConnectionId) -> Result<(), InvalidCid> {
        if cid.len() != CID_LEN {
            return Err(InvalidCid);
        }
        let (head, check) = cid.split_at(CID_LEN - CHECK_LEN);
        match self.check(head)[..] == *check {
            true => Ok(()),
            false => Err(InvalidCid),
        }
    }

    fn cid_len(&self) -> usize {
        CID_LEN
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

/// Makes a client's connections start on core `core` of a server that
/// shares one port among its cores: the first connection ID it sends,
/// which the client chooses, names the core in its first byte; the other
/// bytes are random (RFC 9000 7.2). The client need not know how many
/// cores the server has.
pub fn to_core(config: &mut quinn::ClientConfig, core: usize) {
    assert!(core < 255, "core {core}");
    config.initial_dst_cid_provider(Arc::new(move || {
        let mut bytes = [0u8; CID_LEN];
        getrandom::getrandom(&mut bytes).expect("the system's random numbers");
        bytes[0] = core as u8;
        ConnectionId::new(&bytes)
    }));
}

/// quinn's tokio runtime, for the sockets of a shared port: every socket
/// it takes has the kernel's UDP GRO turned off, which quinn turns on.
/// Give it to each core's endpoint, as `Arc::new(Runtime)`.
#[derive(Debug)]
pub struct Runtime;

/// The UDP socket option for GRO, from `linux/udp.h`.
#[cfg(target_os = "linux")]
const UDP_GRO: libc::c_int = 104;

/// Turns the kernel's UDP GRO off for `socket`.
#[cfg(target_os = "linux")]
fn gro_off(socket: &UdpSocket) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let off: libc::c_int = 0;
    // SAFETY: the pointer and length describe `off`, which outlives the
    // call.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_UDP,
            UDP_GRO,
            (&off as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Other systems join no datagrams here.
#[cfg(not(target_os = "linux"))]
fn gro_off(_socket: &UdpSocket) -> std::io::Result<()> {
    Ok(())
}

impl quinn::Runtime for Runtime {
    fn new_timer(&self, at: std::time::Instant) -> std::pin::Pin<Box<dyn quinn::AsyncTimer>> {
        quinn::TokioRuntime.new_timer(at)
    }

    fn spawn(&self, future: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>) {
        quinn::TokioRuntime.spawn(future);
    }

    fn wrap_udp_socket(
        &self,
        socket: UdpSocket,
    ) -> std::io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        // The same socket under a second descriptor, as quinn keeps the
        // first; it is closed again on return, the socket stays open.
        let same = socket.try_clone()?;
        let wrapped = quinn::TokioRuntime.wrap_udp_socket(socket)?;
        gro_off(&same)?;
        Ok(wrapped)
    }

    fn now(&self) -> std::time::Instant {
        quinn::TokioRuntime.now()
    }

    fn come_back(&self, cx: &mut std::task::Context) {
        quinn::TokioRuntime.come_back(cx);
    }
}

/// One UDP socket per core, all on `address` (a port of 0 takes a free
/// one, then shared), in core order, with the kernel program that delivers
/// packets by core. Socket `i` is core `i`'s; give it [`CoreCids`] for
/// core `i` of `cores`. A port another server is on is refused, as it is
/// to a single socket.
#[cfg(target_os = "linux")]
pub fn bind(address: SocketAddr, cores: usize) -> std::io::Result<Vec<UdpSocket>> {
    use socket2::{Domain, Socket, Type};
    use std::os::fd::AsRawFd;
    if cores == 0 || cores > 255 {
        return Err(std::io::Error::other(format!("{cores} cores: 1 to 255")));
    }
    let mut address = address;
    let mut sockets = Vec::with_capacity(cores);
    for core in 0..cores {
        let socket = Socket::new(Domain::for_address(address), Type::DGRAM, None)?;
        // The first socket shares the port only once it has it: one that
        // shares from the start would join another server's sockets there
        // (the kernel lets one user's programs do that), and packets would
        // reach cores that do not know them.
        if core > 0 {
            socket.set_reuse_port(true)?;
        }
        socket.bind(&address.into())?;
        if core == 0 {
            socket.set_reuse_port(true)?;
        }
        let socket: UdpSocket = socket.into();
        address = socket.local_addr()?;
        sockets.push(socket);
    }
    // One socket has nothing to choose from, and the kernel takes the
    // program only for sockets that share.
    if cores == 1 {
        return Ok(sockets);
    }
    let program = program(cores as u32);
    let filter = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_ptr().cast_mut(),
    };
    // SAFETY: the pointer and length describe `filter`, whose program
    // outlives the call; the kernel copies it.
    let result = unsafe {
        libc::setsockopt(
            sockets[0].as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_REUSEPORT_CBPF,
            (&filter as *const libc::sock_fprog).cast(),
            std::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(sockets)
}

/// Not built for other systems: the kernel program is Linux's.
#[cfg(not(target_os = "linux"))]
pub fn bind(_address: SocketAddr, _cores: usize) -> std::io::Result<Vec<UdpSocket>> {
    Err(std::io::Error::other("a shared port needs Linux"))
}

/// The kernel program: it returns the index of the socket, that is the
/// core, from the first byte of the packet's destination connection ID,
/// modulo the number of cores. It sees the UDP payload at offset 0. A short
/// header packet carries that ID from byte 1; a long header packet (the
/// handshake) after its first byte, 4 bytes of version and a length byte,
/// from byte 6. A packet too short to read returns 0: core 0 drops it.
#[cfg(target_os = "linux")]
fn program(cores: u32) -> [libc::sock_filter; 8] {
    const LDB: u16 = 0x30; // BPF_LD | BPF_B | BPF_ABS
    const JSET: u16 = 0x45; // BPF_JMP | BPF_JSET | BPF_K
    const MOD: u16 = 0x94; // BPF_ALU | BPF_MOD | BPF_K
    const RET_A: u16 = 0x16; // BPF_RET | BPF_A
    let op = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    [
        // 0: the first byte; the long header bit.
        op(LDB, 0, 0, 0),
        op(JSET, 3, 0, 0x80),
        // 2: short header: the connection ID from byte 1.
        op(LDB, 0, 0, 1),
        op(MOD, 0, 0, cores),
        op(RET_A, 0, 0, 0),
        // 5: long header: the connection ID from byte 6.
        op(LDB, 0, 0, 6),
        op(MOD, 0, 0, cores),
        op(RET_A, 0, 0, 0),
    ]
}
