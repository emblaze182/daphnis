//! The NAT probe, beside MoQT on a relay's port: a device on a second,
//! silent connection asks the relay for a pong after a delay, to learn how
//! long its NAT keeps a mapping without traffic. A pong that comes shows
//! the mapping lasted the delay; one that does not, that it did not.
//!
//! The connection's ALPN is [`ALPN`], and the client shows its device
//! certificate where the relay checks them. Ping and pong are QUIC
//! DATAGRAMs, so a pong the NAT dropped is never sent again, and a late
//! pong cannot pass for one in time. Both are two variable-length
//! integers as QUIC encodes them (RFC 9000, 16), not as MoQT does, and
//! nothing after them: a sequence number the client chooses, then the
//! delay in milliseconds. The relay sends the pong with the
//! ping's numbers once the delay has passed, on the same connection, to
//! the address the connection uses then. Nothing else is sent on the
//! connection; anything else closes it with [`BROKEN`], as do a delay
//! over the relay's longest and more pongs pending than it keeps. A relay
//! that takes no more probes, or a client without a device's certificate
//! where one is needed, gets [`REFUSED`]. A probe is never a device at the
//! relay: it has no session, no location and no tracks.

use std::time::Duration;

/// The probe's ALPN.
pub const ALPN: &[u8] = b"nat-probe/1";

/// The application error codes a probe connection is closed with.
pub const REFUSED: u32 = 1;
pub const BROKEN: u32 = 2;

/// A ping, or the pong that answers it: the sequence number and the
/// delay in milliseconds. Numbers past 2^62 - 1 are sent as that.
pub fn encode(sequence: u64, delay: Duration) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    put(&mut out, sequence);
    put(&mut out, delay.as_millis().min(u128::from(LARGEST)) as u64);
    out
}

/// The sequence number and the delay of a ping or a pong, if it is one:
/// two variable-length integers and nothing after them.
pub fn decode(datagram: &[u8]) -> Option<(u64, Duration)> {
    let (sequence, used) = get(datagram)?;
    let (delay, more) = get(&datagram[used..])?;
    (used + more == datagram.len()).then(|| (sequence, Duration::from_millis(delay)))
}

/// The largest number a QUIC variable-length integer holds.
const LARGEST: u64 = (1 << 62) - 1;

fn put(out: &mut Vec<u8>, value: u64) {
    let value = value.min(LARGEST);
    match value {
        0..=0x3f => out.push(value as u8),
        0x40..=0x3fff => out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes()),
        0x4000..=0x3fff_ffff => out.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

fn get(input: &[u8]) -> Option<(u64, usize)> {
    let first = *input.first()?;
    let length = 1usize << (first >> 6);
    let bytes = input.get(..length)?;
    let value = bytes[1..]
        .iter()
        .fold(u64::from(first & 0x3f), |value, byte| {
            (value << 8) | u64::from(*byte)
        });
    Some((value, length))
}

/// Whether the connection's ALPN is the probe's.
pub fn is_probe(connection: &quinn::Connection) -> bool {
    connection
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|data| data.protocol)
        .is_some_and(|protocol| protocol == ALPN)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ping_is_two_numbers_and_nothing_after_them() {
        let ping = encode(7, Duration::from_millis(90_000));
        assert_eq!(decode(&ping), Some((7, Duration::from_millis(90_000))));
        assert_eq!(ping.len(), 1 + 4);
        let mut longer = ping.clone();
        longer.push(0);
        assert_eq!(decode(&longer), None);
        assert_eq!(decode(&ping[..1]), None);
        assert_eq!(decode(&[]), None);
    }

    #[test]
    fn numbers_are_encoded_as_quic_does() {
        // RFC 9000, A.1.
        let cases: [(u64, &[u8]); 4] = [
            (37, &[0x25]),
            (15_293, &[0x7b, 0xbd]),
            (494_878_333, &[0x9d, 0x7f, 0x3e, 0x7d]),
            (
                151_288_809_941_952_652,
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
            ),
        ];
        for (value, bytes) in cases {
            let mut out = Vec::new();
            put(&mut out, value);
            assert_eq!(out, bytes, "{value}");
            assert_eq!(get(bytes), Some((value, bytes.len())));
        }
    }
}
