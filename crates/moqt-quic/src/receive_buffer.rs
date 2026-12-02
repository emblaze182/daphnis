//! A UDP socket's receive buffer.
//!
//! A relay core reads its socket on one thread. While that thread is busy,
//! datagrams wait in the socket's receive buffer, and once it is full the
//! kernel drops them. With the kernel's default, about 200 KB, a burst of
//! 30,000 devices subscribing at once lost about 240,000 datagrams in three
//! seconds, and devices whose every try was lost were closed at the idle
//! timeout.

use std::net::UdpSocket;

/// The receive buffer a relay asks for on each of its sockets: 8 MiB.
pub const RECEIVE_BUFFER: usize = 8 << 20;

/// Asks for a receive buffer of `bytes` on `socket`, above the system's
/// limit (`net.core.rmem_max`) if the process may (`CAP_NET_ADMIN`, Linux)
/// and within it otherwise; zero asks for nothing. Returns the bytes the
/// kernel keeps for data: on Linux half the figure it reports, which counts
/// its own bookkeeping too.
pub fn size_receive_buffer(socket: &UdpSocket, bytes: usize) -> std::io::Result<usize> {
    let socket = socket2::SockRef::from(socket);
    if bytes > 0 && !forced(&socket, bytes) {
        socket.set_recv_buffer_size(bytes)?;
    }
    let reported = socket.recv_buffer_size()?;
    Ok(if cfg!(target_os = "linux") {
        reported / 2
    } else {
        reported
    })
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
