//! Many datagrams in one call, `try_send_many` of our quinn copy, between
//! real sockets. Each test runs twice: with tokio's socket, which hands the
//! kernel up to 64 datagrams at once, and with a socket that has only
//! `try_send`, for what the trait does by itself. Both must do the same.
//!
//! Linux only: all of 127.0.0.0/8 is on its loopback, and the last test
//! needs a link of its own.
#![cfg(target_os = "linux")]

use quinn::udp::{EcnCodepoint, RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Runtime, UdpPoller};
use std::future::poll_fn;
use std::io::{ErrorKind, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::process::Command;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

/// A socket that has only `try_send`.
#[derive(Debug)]
struct OneByOne(Arc<dyn AsyncUdpSocket>);

impl AsyncUdpSocket for OneByOne {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.0.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> std::io::Result<()> {
        self.0.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        self.0.poll_recv(cx, buffers, meta)
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

fn socket_on(address: &str) -> Arc<dyn AsyncUdpSocket> {
    let socket = std::net::UdpSocket::bind(address).unwrap();
    quinn::TokioRuntime.wrap_udp_socket(socket).unwrap()
}

/// Waits until `socket` takes datagrams. A new one takes none before tokio
/// has looked at it once.
async fn writable(socket: &Arc<dyn AsyncUdpSocket>) {
    let mut poller = socket.clone().create_io_poller();
    let writable = poll_fn(|cx| poller.as_mut().poll_writable(cx));
    let waited = tokio::time::timeout(Duration::from_secs(5), writable).await;
    waited.expect("the socket stays full").unwrap();
}

/// Two senders on `address`: tokio's socket and one that has only `try_send`.
async fn senders_on(address: &str) -> [Arc<dyn AsyncUdpSocket>; 2] {
    let senders = [socket_on(address), Arc::new(OneByOne(socket_on(address)))];
    writable(&senders[0]).await;
    writable(&senders[1]).await;
    senders
}

fn plain(destination: SocketAddr, contents: &[u8]) -> Transmit<'_> {
    Transmit {
        destination,
        ecn: None,
        contents,
        segment_size: None,
        src_ip: None,
    }
}

#[derive(Debug, PartialEq)]
struct Received {
    contents: Vec<u8>,
    ecn: Option<EcnCodepoint>,
    from: IpAddr,
}

/// The next `count` datagrams, then checks that no other waits. What the
/// kernel joined on the way is taken apart again.
async fn receive(socket: &Arc<dyn AsyncUdpSocket>, count: usize) -> Vec<Received> {
    let mut received = Vec::new();
    let mut buffer = vec![0; 1 << 16];
    let mut meta = [RecvMeta::default()];
    let mut take = async |received: &mut Vec<Received>| {
        poll_fn(|cx| socket.poll_recv(cx, &mut [IoSliceMut::new(&mut buffer)], &mut meta))
            .await
            .unwrap();
        for contents in buffer[..meta[0].len].chunks(meta[0].stride) {
            received.push(Received {
                contents: contents.to_vec(),
                ecn: meta[0].ecn,
                from: meta[0].addr.ip(),
            });
        }
    };
    while received.len() < count {
        let waited = tokio::time::timeout(Duration::from_secs(5), take(&mut received)).await;
        assert!(waited.is_ok(), "{} of {count} came", received.len());
    }
    let more = tokio::time::timeout(Duration::from_millis(20), take(&mut received)).await;
    assert!(more.is_err(), "more came than was sent: {received:?}");
    received
}

fn contents(received: Vec<Received>) -> Vec<Vec<u8>> {
    received.into_iter().map(|one| one.contents).collect()
}

#[tokio::test]
async fn datagrams_arrive_whole_and_in_order() {
    let receiver = socket_on("127.0.0.1:0");
    let to = receiver.local_addr().unwrap();
    let sent: Vec<Vec<u8>> = (1..=9u8)
        .map(|n| vec![n; 1 + 130 * usize::from(n)])
        .collect();
    let transmits: Vec<_> = sent.iter().map(|one| plain(to, one)).collect();
    for sender in senders_on("127.0.0.1:0").await {
        assert_eq!(sender.try_send_many(&[]).unwrap(), 0);
        assert_eq!(sender.try_send_many(&transmits).unwrap(), 9);
        assert_eq!(contents(receive(&receiver, 9).await), sent);
    }
}

/// Each datagram of a call keeps its own ECN mark and source address, over
/// IPv4, IPv6 and IPv4 by an IPv6 socket.
#[tokio::test]
async fn each_datagram_keeps_its_mark_and_its_source() {
    use EcnCodepoint::{Ce, Ect0, Ect1};
    let four = ["127.0.0.5", "127.0.0.6", "127.0.0.7", "127.0.0.8"];
    let mapped = four.map(|address| format!("::ffff:{address}"));
    // The receiver, the sender, the sources asked for, the sources seen.
    let cases = [
        ("127.0.0.1:0", "0.0.0.0:0", four, four),
        ("[::1]:0", "[::]:0", ["::1"; 4], ["::1"; 4]),
        (
            "127.0.0.1:0",
            "[::]:0",
            mapped.each_ref().map(|a| a.as_str()),
            four,
        ),
    ];
    for (receiver, sender, sources, seen) in cases {
        let receiver = socket_on(receiver);
        let mut to = receiver.local_addr().unwrap();
        if let (IpAddr::V4(address), true) = (to.ip(), sender.starts_with('[')) {
            to.set_ip(address.to_ipv6_mapped().into());
        }
        let marks = [Some(Ect0), None, Some(Ce), Some(Ect1)];
        let transmits: Vec<_> = (0..4)
            .map(|n| Transmit {
                ecn: marks[n],
                src_ip: Some(sources[n].parse().unwrap()),
                ..plain(to, b"marked")
            })
            .collect();
        let expected: Vec<_> = (0..4)
            .map(|n| Received {
                contents: b"marked".to_vec(),
                ecn: marks[n],
                from: seen[n].parse().unwrap(),
            })
            .collect();
        for sender in senders_on(sender).await {
            assert_eq!(sender.try_send_many(&transmits).unwrap(), 4);
            assert_eq!(receive(&receiver, 4).await, expected, "to {to}");
        }
    }
}

/// One of the messages is several datagrams, which the kernel takes apart.
#[tokio::test]
async fn a_message_in_segments_goes_between_plain_ones() {
    for (receiver, sender) in [("127.0.0.1:0", "0.0.0.0:0"), ("[::1]:0", "[::]:0")] {
        let receiver = socket_on(receiver);
        let to = receiver.local_addr().unwrap();
        let long: Vec<u8> = (0..250u8).collect();
        let transmits = [
            plain(to, b"before"),
            Transmit {
                ecn: Some(EcnCodepoint::Ect0),
                segment_size: Some(100),
                src_ip: Some(to.ip()),
                ..plain(to, &long)
            },
            // A size that is not below the contents' is no segment size.
            Transmit {
                segment_size: Some(5),
                ..plain(to, b"after")
            },
        ];
        let expected = [
            b"before",
            &long[..100],
            &long[100..200],
            &long[200..],
            b"after",
        ];
        for sender in senders_on(sender).await {
            assert_eq!(sender.try_send_many(&transmits).unwrap(), 3);
            let received = receive(&receiver, 5).await;
            assert!(received[1..4]
                .iter()
                .all(|one| one.ecn == Some(EcnCodepoint::Ect0)));
            assert_eq!(contents(received), expected);
        }
    }
}

/// More than one system call takes, to several addresses in turn.
#[tokio::test]
async fn more_than_64_go_in_one_call() {
    let receivers = ["127.0.0.1:0", "127.0.0.2:0", "127.0.0.3:0"].map(socket_on);
    let sent: Vec<Vec<u8>> = (0..200u8).map(|n| vec![n; 150]).collect();
    let transmits: Vec<_> = sent
        .iter()
        .zip(receivers.iter().cycle())
        .map(|(one, receiver)| plain(receiver.local_addr().unwrap(), one))
        .collect();
    for sender in senders_on("0.0.0.0:0").await {
        for count in [63, 64, 65, 128, 129, 200] {
            assert_eq!(sender.try_send_many(&transmits[..count]).unwrap(), count);
            for (n, receiver) in receivers.iter().enumerate() {
                let own: Vec<_> = sent[..count].iter().skip(n).step_by(3).cloned().collect();
                let received = receive(receiver, own.len()).await;
                assert_eq!(contents(received), own, "receiver {n} of {count}");
            }
        }
    }
}

/// A datagram the kernel refuses is dropped, as `try_send` drops it, and
/// counts as done: one too large, one from an address that is not ours.
#[tokio::test]
async fn a_refused_datagram_does_not_hold_up_the_rest() {
    let large = vec![0; 70_000];
    let small: Vec<Vec<u8>> = (0..70u8).map(|n| vec![n; 20]).collect();
    // The first ones; two in a row, two at the edge of what one system call
    // takes, and the last.
    let places: [&[usize]; 2] = [&[0, 1], &[5, 6, 63, 64, 69]];
    for (receiver, sender, foreign) in [
        ("127.0.0.1:0", "0.0.0.0:0", "192.0.2.1"),
        ("[::1]:0", "[::]:0", "2001:db8::1"),
    ] {
        let receiver = socket_on(receiver);
        let to = receiver.local_addr().unwrap();
        for refused in places {
            let transmits: Vec<_> = (0..70)
                .map(|n| match refused.contains(&n) {
                    true if n % 2 == 0 => plain(to, &large),
                    true => Transmit {
                        src_ip: Some(foreign.parse().unwrap()),
                        ..plain(to, &small[n])
                    },
                    false => plain(to, &small[n]),
                })
                .collect();
            let expected: Vec<_> = (0..70)
                .filter(|n| !refused.contains(n))
                .map(|n| small[n].clone())
                .collect();
            for sender in senders_on(sender).await {
                assert_eq!(sender.try_send_many(&transmits).unwrap(), 70);
                let received = receive(&receiver, expected.len()).await;
                assert_eq!(contents(received), expected, "to {to}");
            }
        }
    }
}

/// Runs `ip` with these words: whether it did it.
fn ip(words: &str) -> bool {
    let done = Command::new("ip").args(words.split(' ')).output();
    done.is_ok_and(|done| done.status.success())
}

/// A link of our own whose other end answers nobody, removed when dropped.
/// Loopback never makes a sender wait; here a datagram stays in the send
/// buffer until the neighbour it is for is known.
struct SilentLink;

impl Drop for SilentLink {
    fn drop(&mut self) {
        ip("link del silent0");
    }
}

/// A socket that takes only some says how many, and the rest goes later,
/// each once. Setting the link up needs `CAP_NET_ADMIN`, which the test
/// container has.
#[tokio::test]
async fn a_full_socket_takes_some_and_the_rest_later() {
    if !ip("link add silent0 type veth peer name silent1") {
        eprintln!("not tested: no link of our own without CAP_NET_ADMIN");
        return;
    }
    let _link = SilentLink;
    assert!(ip("addr add 198.51.100.1/24 dev silent0"));
    assert!(ip("link set silent0 up") && ip("link set silent1 up"));

    let receiver = socket_on("127.0.0.1:0");
    let to = receiver.local_addr().unwrap();
    let sent: Vec<Vec<u8>> = (0..100u8).map(|n| vec![n; 150]).collect();
    for (one_by_one, neighbour) in [(false, "198.51.100.8"), (true, "198.51.100.9")] {
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        // The smallest the kernel has: a few datagrams.
        socket2::SockRef::from(&socket)
            .set_send_buffer_size(1)
            .unwrap();
        let mut sender = quinn::TokioRuntime.wrap_udp_socket(socket).unwrap();
        if one_by_one {
            sender = Arc::new(OneByOne(sender));
        }
        writable(&sender).await;
        // 70 that arrive, 20 that wait for the neighbour, 10 that arrive.
        let silent = SocketAddr::new(neighbour.parse().unwrap(), 9);
        let transmits: Vec<_> = (0..100)
            .map(|n| plain(if (70..90).contains(&n) { silent } else { to }, &sent[n]))
            .collect();

        let some = sender.try_send_many(&transmits).unwrap();
        assert!((71..90).contains(&some), "{some} of 100 went");
        // The socket is known to be full at once, not after one more try.
        let mut poller = sender.clone().create_io_poller();
        let state = poll_fn(|cx| Poll::Ready(poller.as_mut().poll_writable(cx))).await;
        assert!(state.is_pending(), "a full socket is taken for writable");
        let full = sender.try_send_many(&transmits[some..]).unwrap_err();
        assert_eq!(full.kind(), ErrorKind::WouldBlock);
        assert_eq!(contents(receive(&receiver, 70).await), sent[..70]);

        // The neighbour is known: what waited for it leaves the buffer.
        let known = format!("neigh replace {neighbour} lladdr 02:00:00:00:00:09 dev silent0");
        assert!(ip(&known));
        let mut done = some;
        while done < transmits.len() {
            writable(&sender).await;
            match sender.try_send_many(&transmits[done..]) {
                Ok(n) => done += n,
                Err(e) => assert_eq!(e.kind(), ErrorKind::WouldBlock),
            }
        }
        assert_eq!(done, 100);
        assert_eq!(contents(receive(&receiver, 10).await), sent[90..]);
    }
}
