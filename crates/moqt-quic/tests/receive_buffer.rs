//! A socket's receive buffer, asked for above the system's limit where the
//! process may: the test container has `CAP_NET_ADMIN`.

use moqt_quic::{size_receive_buffer, RECEIVE_BUFFER};
use std::net::UdpSocket;

#[test]
fn a_socket_gets_the_receive_buffer_it_asks_for() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let kept = size_receive_buffer(&socket, RECEIVE_BUFFER).unwrap();
    assert_eq!(kept, RECEIVE_BUFFER);
}
