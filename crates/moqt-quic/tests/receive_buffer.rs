//! A socket's receive buffer, asked for above the system's limit where the
//! process may: the test container has `CAP_NET_ADMIN`. Elsewhere the
//! second test gets the most the system gives: on a Mac its limit, 8 MiB by
//! default.

use moqt_quic::{size_receive_buffer, RECEIVE_BUFFER};
use std::net::UdpSocket;

#[test]
fn a_socket_gets_the_receive_buffer_it_asks_for() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sized = size_receive_buffer(&socket, RECEIVE_BUFFER).unwrap();
    assert_eq!(sized.kept, RECEIVE_BUFFER);
    assert_eq!(sized.taken, RECEIVE_BUFFER);
}

#[test]
fn a_socket_asked_for_more_than_the_system_gives_gets_the_most_it_gives() {
    // 64 MiB: forced in the test container; on a Mac taken, and its limit
    // kept.
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let asked = 64 << 20;
    let sized = size_receive_buffer(&socket, asked).unwrap();
    assert!(sized.taken <= asked, "{sized:?}");
    assert!(sized.kept >= 1 << 20, "{sized:?}");
    // Another socket asking for what the first took gets it as it is.
    let other = UdpSocket::bind("127.0.0.1:0").unwrap();
    let again = size_receive_buffer(&other, sized.taken).unwrap();
    assert_eq!(again.taken, sized.taken);
    println!("asked {asked}, taken {}, kept {}", sized.taken, sized.kept);
}
