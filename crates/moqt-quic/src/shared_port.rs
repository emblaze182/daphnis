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
//! connection is on, and nothing more: the rest of the ID is random, and
//! so is the first byte among the values that name the same core.

use quinn::{ConnectionId, ConnectionIdGenerator};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

/// The length of our connection IDs: 8 bytes, the first naming the core.
pub const CID_LEN: usize = 8;

/// Connection IDs that name their core: the first byte modulo the number
/// of cores is the core.
#[derive(Debug, Clone, Copy)]
pub struct CoreCids {
    core: u8,
    cores: u8,
}

impl CoreCids {
    /// Connection IDs for core `core` of `cores` (at most 255).
    pub fn new(core: usize, cores: usize) -> Self {
        assert!(
            cores > 0 && cores <= 255 && core < cores,
            "core {core} of {cores}"
        );
        Self {
            core: core as u8,
            cores: cores as u8,
        }
    }
}

impl ConnectionIdGenerator for CoreCids {
    fn generate_cid(&mut self) -> ConnectionId {
        let mut bytes = [0u8; CID_LEN];
        getrandom::getrandom(&mut bytes).expect("the system's random numbers");
        // A random first byte among those naming this core.
        let cores = u16::from(self.cores);
        let mut first = u16::from(bytes[0]) - u16::from(bytes[0]) % cores + u16::from(self.core);
        if first > 255 {
            first -= cores;
        }
        bytes[0] = first as u8;
        ConnectionId::new(&bytes)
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

/// One UDP socket per core, all on `address` (a port of 0 takes a free
/// one, then shared), in core order, with the kernel program that delivers
/// packets by core. Socket `i` is core `i`'s; give it [`CoreCids`] for
/// core `i` of `cores`.
#[cfg(target_os = "linux")]
pub fn bind(address: SocketAddr, cores: usize) -> std::io::Result<Vec<UdpSocket>> {
    use socket2::{Domain, Socket, Type};
    use std::os::fd::AsRawFd;
    if cores == 0 || cores > 255 {
        return Err(std::io::Error::other(format!("{cores} cores: 1 to 255")));
    }
    let mut address = address;
    let mut sockets = Vec::with_capacity(cores);
    for _ in 0..cores {
        let socket = Socket::new(Domain::for_address(address), Type::DGRAM, None)?;
        if address.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        socket.set_reuse_port(true)?;
        socket.bind(&address.into())?;
        let socket: UdpSocket = socket.into();
        address = socket.local_addr()?;
        sockets.push(socket);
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
