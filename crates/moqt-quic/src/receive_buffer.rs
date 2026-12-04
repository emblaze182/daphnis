//! A UDP socket's receive buffer.
//!
//! A relay core reads its socket on one thread. While that thread is busy,
//! datagrams wait in the socket's receive buffer, and once it is full the
//! kernel drops them. With the kernel's default, about 200 KB, a burst of
//! 30,000 devices subscribing at once lost about 240,000 datagrams in three
//! seconds, and devices whose every try was lost were closed at the idle
//! timeout.
//!
//! Systems differ above their limit. Linux takes a larger size and keeps
//! its limit (`net.core.rmem_max`), or forces the size for a process with
//! `CAP_NET_ADMIN`. macOS takes it on a new socket and keeps its limit
//! (`kern.ipc.maxsockbuf`), but refuses it on a socket that holds its limit
//! already; FreeBSD refuses it. So where the system refuses a size, the
//! largest it takes is searched for, in about two dozen calls, and not
//! computed from its settings, as what it takes depends on what the socket
//! holds. The sockets after the first ask for what the first was given.

use std::net::UdpSocket;

/// The receive buffer a relay asks for on each of its sockets: 8 MiB.
pub const RECEIVE_BUFFER: usize = 8 << 20;

/// What a socket's receive buffer came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiveBuffer {
    /// The size the system took being asked for: what was asked, or the
    /// largest it took where it refused that. It may hold less, as `kept`
    /// says. Another socket of this process asks for this.
    pub taken: usize,
    /// The bytes the kernel keeps for data: on Linux half the figure it
    /// reports, which counts its own bookkeeping too.
    pub kept: usize,
}

/// Asks for a receive buffer of `bytes` on `socket`, above the system's
/// limit if the process may (`CAP_NET_ADMIN`, Linux) and within it
/// otherwise; where the system refuses the size, the largest it takes.
/// Zero asks for nothing.
pub fn size_receive_buffer(socket: &UdpSocket, bytes: usize) -> std::io::Result<ReceiveBuffer> {
    let socket = socket2::SockRef::from(socket);
    let mut taken = bytes;
    if bytes > 0 && !forced(&socket, bytes) && socket.set_recv_buffer_size(bytes).is_err() {
        let held = socket.recv_buffer_size()?;
        taken = largest_taken(held, bytes, |size| {
            socket.set_recv_buffer_size(size).is_ok()
        });
    }
    let reported = socket.recv_buffer_size()?;
    let kept = if cfg!(target_os = "linux") {
        reported / 2
    } else {
        reported
    };
    Ok(ReceiveBuffer { taken, kept })
}

/// The largest size up to `asked` that `set` takes, starting from `held`,
/// which the socket holds and which is taken: halving the interval between
/// the largest taken and the smallest refused, to the byte. `set` changes
/// nothing when it refuses, so the socket holds the result.
fn largest_taken(held: usize, asked: usize, mut set: impl FnMut(usize) -> bool) -> usize {
    let (mut taken, mut refused) = (held.min(asked), asked);
    while refused - taken > 1 {
        let middle = taken + (refused - taken) / 2;
        if set(middle) {
            taken = middle;
        } else {
            refused = middle;
        }
    }
    taken
}

/// Sets the buffer above the system's limit; false if the process may not.
#[cfg(target_os = "linux")]
fn forced(socket: &socket2::SockRef<'_>, bytes: usize) -> bool {
    use std::os::fd::AsRawFd;
    let value = libc::c_int::try_from(bytes).unwrap_or(libc::c_int::MAX);
    // SAFETY: a valid descriptor, and an option value that outlives the
    // call.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUFFORCE,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    result == 0
}

#[cfg(not(target_os = "linux"))]
fn forced(_socket: &socket2::SockRef<'_>, _bytes: usize) -> bool {
    false
}

/// What to raise on this system for a receive buffer of `bytes`, for the
/// warning when less was kept.
pub fn receive_buffer_advice(bytes: usize) -> String {
    if cfg!(target_os = "linux") {
        format!("Give the process CAP_NET_ADMIN, or raise net.core.rmem_max to {bytes} or more")
    } else if cfg!(target_os = "macos") {
        format!(
            "Raise kern.ipc.maxsockbuf to {bytes} or more (sysctl -w kern.ipc.maxsockbuf={bytes})"
        )
    } else {
        format!("Raise the system's limit on a socket's receive buffer to {bytes} or more")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A system that holds `held` bytes and refuses anything above
    /// `limit`, as macOS does; counts the calls.
    struct Refusing {
        held: usize,
        limit: usize,
        calls: usize,
    }

    impl Refusing {
        fn set(&mut self, bytes: usize) -> bool {
            self.calls += 1;
            let taken = bytes <= self.limit;
            if taken {
                self.held = bytes;
            }
            taken
        }
    }

    #[test]
    fn the_largest_size_the_system_takes_is_found() {
        // As measured on a Mac: 786,896 held at first, 8,782,056 the most.
        let mut system = Refusing {
            held: 786_896,
            limit: 8_782_056,
            calls: 0,
        };
        let held = system.held;
        let found = largest_taken(held, 16 << 20, |bytes| system.set(bytes));
        assert_eq!(found, 8_782_056);
        // The socket holds what was found, in about 24 calls.
        assert_eq!(system.held, 8_782_056);
        assert!(system.calls <= 25, "{} calls", system.calls);
    }

    #[test]
    fn a_system_that_takes_nothing_more_keeps_what_it_holds() {
        let mut system = Refusing {
            held: 212_992,
            limit: 212_992,
            calls: 0,
        };
        let found = largest_taken(212_992, 8 << 20, |bytes| system.set(bytes));
        assert_eq!(found, 212_992);
        assert_eq!(system.held, 212_992);
    }
}
