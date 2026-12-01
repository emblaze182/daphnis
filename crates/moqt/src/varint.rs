//! MoQT variable-length integers, "vi64" (1.4.1).
//!
//! Not the QUIC varint: the number of leading 1 bits in the first byte gives
//! the length, 1 to 9 bytes, and all 64-bit values can be written.

/// Bytes needed to write `value` in the shortest form.
pub fn len(value: u64) -> usize {
    match value {
        0..=0x7F => 1,
        0x80..=0x3FFF => 2,
        0x4000..=0x1F_FFFF => 3,
        0x20_0000..=0x0FFF_FFFF => 4,
        0x1000_0000..=0x7_FFFF_FFFF => 5,
        0x8_0000_0000..=0x3FF_FFFF_FFFF => 6,
        0x400_0000_0000..=0x1_FFFF_FFFF_FFFF => 7,
        0x2_0000_0000_0000..=0xFF_FFFF_FFFF_FFFF => 8,
        _ => 9,
    }
}

/// Appends `value` in the shortest form.
pub fn put(out: &mut Vec<u8>, value: u64) {
    let length = len(value);
    if length == 9 {
        out.push(0xFF);
        out.extend_from_slice(&value.to_be_bytes());
        return;
    }
    let bytes = value.to_be_bytes();
    let start = out.len();
    out.extend_from_slice(&bytes[8 - length..]);
    // length - 1 one bits, then a zero bit.
    out[start] |= !(0xFFu8 >> (length - 1));
}

/// Reads one value from the start of `input`: the value and the bytes used,
/// or `None` when `input` is too short. Longer than needed encodings are
/// valid (1.4.1).
pub fn get(input: &[u8]) -> Option<(u64, usize)> {
    let first = *input.first()?;
    let length = first.leading_ones() as usize + 1;
    if length >= 9 {
        let bytes: [u8; 8] = input.get(1..9)?.try_into().ok()?;
        return Some((u64::from_be_bytes(bytes), 9));
    }
    let rest = input.get(1..length)?;
    // At 8 bytes no bit of the first byte is left, so shift in 16 bits.
    let mut value = u64::from(first & (0xFFu16 >> length) as u8);
    for &byte in rest {
        value = (value << 8) | u64::from(byte);
    }
    Some((value, length))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The examples in Table 2 of the draft.
    const EXAMPLES: &[(&[u8], u64)] = &[
        (&[0x25], 37),
        (&[0x80, 0x25], 37),
        (&[0xbb, 0xbd], 15_293),
        (&[0xed, 0x7f, 0x3e, 0x7d], 226_442_877),
        (&[0xfa, 0xa1, 0xa0, 0xe4, 0x03, 0xd8], 2_893_212_287_960),
        (
            &[0xfc, 0x89, 0x98, 0xab, 0xc6, 0x6b, 0xc0],
            151_288_809_941_952,
        ),
        (
            &[0xfe, 0xfa, 0x31, 0x8f, 0xa8, 0xe3, 0xca, 0x11],
            70_423_237_261_249_041,
        ),
        (&[0xff; 9], u64::MAX),
    ];

    #[test]
    fn draft_examples_decode() {
        for (bytes, value) in EXAMPLES {
            assert_eq!(get(bytes), Some((*value, bytes.len())), "{bytes:02x?}");
        }
    }

    #[test]
    fn draft_examples_encode_when_shortest() {
        for (bytes, value) in EXAMPLES {
            if len(*value) == bytes.len() {
                let mut out = Vec::new();
                put(&mut out, *value);
                assert_eq!(&out, bytes);
            }
        }
    }

    #[test]
    fn every_boundary_round_trips() {
        for bits in 0..64 {
            for value in [(1u64 << bits) - 1, 1u64 << bits, (1u64 << bits) + 1] {
                let mut out = vec![0xAA];
                put(&mut out, value);
                assert_eq!(out.len() - 1, len(value));
                assert_eq!(get(&out[1..]), Some((value, len(value))), "{value}");
            }
        }
        let mut out = Vec::new();
        put(&mut out, u64::MAX);
        assert_eq!(get(&out), Some((u64::MAX, 9)));
    }

    #[test]
    fn short_input_is_incomplete() {
        for (bytes, _) in EXAMPLES {
            for cut in 0..bytes.len() {
                assert_eq!(get(&bytes[..cut]), None);
            }
        }
    }
}
