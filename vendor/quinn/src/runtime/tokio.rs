use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Instant,
};
#[cfg(target_os = "linux")]
use std::{mem::MaybeUninit, os::fd::AsRawFd};

use tokio::{
    io::Interest,
    time::{Sleep, sleep_until},
};

use super::{AsyncTimer, AsyncUdpSocket, Runtime, UdpPollHelper};

/// A Quinn runtime for Tokio
#[derive(Debug)]
pub struct TokioRuntime;

impl Runtime for TokioRuntime {
    fn new_timer(&self, t: Instant) -> Pin<Box<dyn AsyncTimer>> {
        Box::pin(sleep_until(t.into()))
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        tokio::spawn(future);
    }

    fn wrap_udp_socket(&self, sock: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        Ok(Arc::new(UdpSocket {
            inner: udp::UdpSocketState::new((&sock).into())?,
            io: tokio::net::UdpSocket::from_std(sock)?,
        }))
    }

    fn now(&self) -> Instant {
        tokio::time::Instant::now().into_std()
    }

    /// daphnis: tokio polls a task that woke itself up to 61 times before it looks at the future
    /// of `block_on`, which holds all of a `LocalSet`'s tasks; one that yields waits for it.
    fn come_back(&self, cx: &mut Context) {
        let yielding = std::pin::pin!(tokio::task::yield_now());
        // It is ready only when polled again.
        let _ = yielding.poll(cx);
    }
}

impl AsyncTimer for Sleep {
    fn reset(self: Pin<&mut Self>, t: Instant) {
        Self::reset(self, t.into())
    }
    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<()> {
        Future::poll(self, cx)
    }
}

#[derive(Debug)]
struct UdpSocket {
    io: tokio::net::UdpSocket,
    inner: udp::UdpSocketState,
}

impl AsyncUdpSocket for UdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn super::UdpPoller>> {
        Box::pin(UdpPollHelper::new(move || {
            let socket = self.clone();
            async move { socket.io.writable().await }
        }))
    }

    fn try_send(&self, transmit: &udp::Transmit) -> io::Result<()> {
        self.io.try_io(Interest::WRITABLE, || {
            self.inner.send((&self.io).into(), transmit)
        })
    }

    /// daphnis: up to [`linux::AT_ONCE`] messages go in one system call
    ///
    /// A message that the kernel refuses goes to quinn-udp's own send, by itself: what is done
    /// about an error, and about a network card without segmentation, stays there alone.
    #[cfg(target_os = "linux")]
    fn try_send_many(&self, transmits: &[udp::Transmit<'_>]) -> io::Result<usize> {
        let mut done = 0;
        for batch in transmits.chunks(linux::AT_ONCE) {
            // Only what the batch needs is written: to clear the room for 64 made a call with one
            // datagram an eighth slower.
            let mut parts = [const { MaybeUninit::uninit() }; linux::AT_ONCE];
            let mut messages = [const { MaybeUninit::uninit() }; linux::AT_ONCE];
            for ((transmit, parts), message) in batch.iter().zip(&mut parts).zip(&mut messages) {
                linux::prepare(
                    transmit,
                    parts.write(linux::NO_PARTS),
                    message.write(linux::NO_MESSAGE),
                );
            }
            let end = done + batch.len();
            while done < end {
                let waiting = &mut messages[batch.len() - (end - done)..batch.len()];
                let sent = self.io.try_io(Interest::WRITABLE, || {
                    // SAFETY: `waiting` is that many messages, each written above, and all they
                    // point to is alive and stays where it is: `parts` until the end of this
                    // batch, the contents as long as `transmits`. The kernel writes to the
                    // messages' `msg_len` only.
                    let sent = unsafe {
                        libc::sendmmsg(
                            self.io.as_raw_fd(),
                            waiting.as_mut_ptr().cast(),
                            waiting.len() as _,
                            0,
                        )
                    };
                    usize::try_from(sent).map_err(|_| io::Error::last_os_error())
                });
                let sent = match sent {
                    Err(e) if e.kind() != io::ErrorKind::WouldBlock => {
                        self.try_send(&transmits[done]).map(|()| 1)
                    }
                    sent => sent,
                };
                match sent {
                    Ok(sent) => done += sent,
                    Err(e) if done == 0 => return Err(e),
                    Err(_) => return Ok(done),
                }
            }
        }
        Ok(done)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            if let Ok(res) = self.io.try_io(Interest::READABLE, || {
                self.inner.recv((&self.io).into(), bufs, meta)
            }) {
                return Poll::Ready(Ok(res));
            }
        }
    }

    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.gro_segments()
    }
}

/// daphnis: `sendmmsg`'s messages, which say all that quinn-udp's send says of a datagram
#[cfg(target_os = "linux")]
mod linux {
    use std::{
        ffi::c_int,
        mem,
        net::{IpAddr, SocketAddr},
        ptr,
    };

    /// The most messages in one system call
    pub(super) const AT_ONCE: usize = 64;

    /// What a message points to, beside the contents
    #[derive(Clone, Copy)]
    #[repr(C)]
    pub(super) struct Parts {
        contents: libc::iovec,
        /// ECN mark, segment size and source address: at most 24, 24 and 40 bytes
        control: [u8; 88],
        destination: Destination,
    }

    #[derive(Clone, Copy)]
    #[repr(C)]
    union Destination {
        v4: libc::sockaddr_in,
        v6: libc::sockaddr_in6,
    }

    // 12,800 bytes on the stack for a call; the kernel wants `control` on a whole word.
    const _: () = assert!(mem::size_of::<Parts>() <= 136 && mem::size_of::<libc::mmsghdr>() <= 64);
    const _: () = assert!(mem::offset_of!(Parts, control) % mem::size_of::<usize>() == 0);

    pub(super) const NO_PARTS: Parts = Parts {
        contents: libc::iovec {
            iov_base: ptr::null_mut(),
            iov_len: 0,
        },
        control: [0; 88],
        destination: Destination {
            v4: libc::sockaddr_in {
                sin_family: 0,
                sin_port: 0,
                sin_addr: libc::in_addr { s_addr: 0 },
                sin_zero: [0; 8],
            },
        },
    };

    // SAFETY: plain numbers and pointers, for which zero is a value.
    pub(super) const NO_MESSAGE: libc::mmsghdr = unsafe { mem::zeroed() };

    pub(super) fn prepare(
        transmit: &udp::Transmit<'_>,
        parts: &mut Parts,
        message: &mut libc::mmsghdr,
    ) {
        parts.contents.iov_base = transmit.contents.as_ptr().cast_mut().cast();
        parts.contents.iov_len = transmit.contents.len();

        let destination_len = match transmit.destination {
            SocketAddr::V4(to) => {
                parts.destination.v4 = libc::sockaddr_in {
                    sin_family: libc::AF_INET as _,
                    sin_port: to.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(to.ip().octets()),
                    },
                    sin_zero: [0; 8],
                };
                mem::size_of::<libc::sockaddr_in>()
            }
            SocketAddr::V6(to) => {
                parts.destination.v6 = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as _,
                    sin6_port: to.port().to_be(),
                    sin6_flowinfo: to.flowinfo(),
                    sin6_addr: libc::in6_addr {
                        s6_addr: to.ip().octets(),
                    },
                    sin6_scope_id: to.scope_id(),
                };
                mem::size_of::<libc::sockaddr_in6>()
            }
        };

        // An IPv4 address mapped into IPv6 is IPv4 to the kernel.
        let (level, kind) = match transmit.destination.ip().to_canonical() {
            IpAddr::V4(_) => (libc::IPPROTO_IP, libc::IP_TOS),
            IpAddr::V6(_) => (libc::IPPROTO_IPV6, libc::IPV6_TCLASS),
        };
        let ecn = transmit.ecn.map_or(0, |ecn| ecn as c_int);
        let control = &mut parts.control;
        let mut control_len = put(control, 0, level, kind, &ecn.to_ne_bytes());
        // A single datagram is not announced as segments: some network drivers refuse that.
        if let Some(size) = transmit
            .segment_size
            .filter(|size| *size < transmit.contents.len())
        {
            let size = (size as u16).to_ne_bytes();
            control_len = put(
                control,
                control_len,
                libc::SOL_UDP,
                libc::UDP_SEGMENT,
                &size,
            );
        }
        match transmit.src_ip {
            Some(IpAddr::V4(from)) => {
                // `in_pktinfo`: no interface, the source, and a field only receiving fills.
                let mut info = [0; 12];
                info[4..8].copy_from_slice(&from.octets());
                control_len = put(
                    control,
                    control_len,
                    libc::IPPROTO_IP,
                    libc::IP_PKTINFO,
                    &info,
                );
            }
            Some(IpAddr::V6(from)) => {
                // `in6_pktinfo`: the source and no interface.
                let mut info = [0; 20];
                info[..16].copy_from_slice(&from.octets());
                let (level, kind) = (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO);
                control_len = put(control, control_len, level, kind, &info);
            }
            None => {}
        }

        let header = &mut message.msg_hdr;
        header.msg_name = ptr::from_mut(&mut parts.destination).cast();
        header.msg_namelen = destination_len as _;
        header.msg_iov = &mut parts.contents;
        header.msg_iovlen = 1;
        header.msg_control = parts.control.as_mut_ptr().cast();
        header.msg_controllen = control_len as _;
    }

    /// Writes a control message at `at` as the kernel reads it, its length, level, kind and value,
    /// and returns where the next one goes, on a whole word
    fn put(control: &mut [u8; 88], at: usize, level: c_int, kind: c_int, value: &[u8]) -> usize {
        const WORD: usize = mem::size_of::<usize>();
        let len = WORD + 8 + value.len();
        let message = &mut control[at..at + len];
        message[..WORD].copy_from_slice(&len.to_ne_bytes());
        message[WORD..WORD + 4].copy_from_slice(&level.to_ne_bytes());
        message[WORD + 4..WORD + 8].copy_from_slice(&kind.to_ne_bytes());
        message[WORD + 8..].copy_from_slice(value);
        (at + len).next_multiple_of(WORD)
    }
}
