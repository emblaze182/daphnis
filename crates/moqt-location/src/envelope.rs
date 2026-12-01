//! The renewal envelope: a renewal
//! proves the current key itself, not by the namespace it came in.
//! The object on `cert-request` carries the requester's current
//! certificate, its PKCS#10 request for the new key, the time, and a
//! signature with the current key over a fixed label and all of that.
//!
//! ```text
//! 0x01 | time u64 | len u16 | certificate | len u16 | request | len u16 | signature
//! signed = label() || every byte from the version to the end of the request
//! ```
//!
//! Integers are big-endian; the signature is ECDSA P-256 with SHA-256,
//! DER encoded; nothing may follow it.

use ring::signature::{self, EcdsaKeyPair, UnparsedPublicKey};

/// The envelope's version, its first byte. A bare PKCS#10 request, the
/// format before, starts with `0x30`.
pub const VERSION: u8 = 1;

/// What every signature starts with, not sent: the network's name and
/// `-renewal-1`, as the door's protocol is `<network>-enroll-1`, such as
/// `relay-net-renewal-1`. A signature for one network is none for another.
pub fn label() -> Vec<u8> {
    device_auth::alpn("renewal-1")
}

/// How far the requester's clock may be from the issuer's, either way.
pub const CLOCK_SKEW: u64 = 600;

/// An envelope read, its parts borrowed from it.
#[derive(Debug, PartialEq, Eq)]
pub struct Opened<'a> {
    /// The requester's clock, in Unix seconds.
    pub time: u64,
    /// The current certificate, in DER.
    pub certificate: &'a [u8],
    /// The PKCS#10 request for the new key, in DER.
    pub request: &'a [u8],
    /// The signature with the current key, in DER.
    pub signature: &'a [u8],
    /// The envelope up to the end of the request: what is signed, after
    /// the label.
    body: &'a [u8],
}

impl Opened<'_> {
    /// The bytes the signature is over.
    pub fn signed(&self) -> Vec<u8> {
        signed(self.body)
    }
}

/// The bytes a signature is over: the label, then the envelope up to the
/// end of the request.
pub fn signed(body: &[u8]) -> Vec<u8> {
    [&label()[..], body].concat()
}

/// The envelope up to the end of the request, unsigned.
pub fn body(time: u64, certificate: &[u8], request: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(13 + certificate.len() + request.len());
    out.push(VERSION);
    out.extend_from_slice(&time.to_be_bytes());
    for part in [certificate, request] {
        let length = u16::try_from(part.len()).map_err(|_| "part too large")?;
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(part);
    }
    Ok(out)
}

/// The whole envelope: `sign` is given the bytes to sign and gives the
/// signature, with the current key.
pub fn build(
    time: u64,
    certificate: &[u8],
    request: &[u8],
    sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<Vec<u8>, String> {
    let mut out = body(time, certificate, request)?;
    let signature = sign(&signed(&out))?;
    let length = u16::try_from(signature.len()).map_err(|_| "signature too large")?;
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(&signature);
    Ok(out)
}

/// Reads an envelope. Any fault is `format`: a wrong version, the old
/// format, lengths that do not fit, or bytes after the signature.
pub fn open(bytes: &[u8]) -> Result<Opened<'_>, &'static str> {
    const FORMAT: &str = "format";
    let (&version, rest) = bytes.split_first().ok_or(FORMAT)?;
    if version != VERSION {
        return Err(FORMAT);
    }
    let (time, mut rest) = rest.split_first_chunk::<8>().ok_or(FORMAT)?;
    let mut part = || -> Result<&[u8], &'static str> {
        let (length, after) = rest.split_first_chunk::<2>().ok_or(FORMAT)?;
        let length = usize::from(u16::from_be_bytes(*length));
        if after.len() < length {
            return Err(FORMAT);
        }
        let (part, after) = after.split_at(length);
        rest = after;
        Ok(part)
    };
    let certificate = part()?;
    let request = part()?;
    let body_end = 13 + certificate.len() + request.len();
    let signature = part()?;
    if !rest.is_empty() || certificate.is_empty() || request.is_empty() || signature.is_empty() {
        return Err(FORMAT);
    }
    Ok(Opened {
        time: u64::from_be_bytes(*time),
        certificate,
        request,
        signature,
        body: &bytes[..body_end],
    })
}

/// Signs as a requester holding its key in PKCS#8: ECDSA P-256 with
/// SHA-256, DER encoded. For devices in tests and tools; a server signs
/// with its `moqt_quic::Credentials`.
pub fn sign_pkcs8(pkcs8: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
    let rng = ring::rand::SystemRandom::new();
    let key = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &rng)
        .map_err(|_| "not a P-256 key")?;
    let signature = key.sign(&rng, message).map_err(|_| "signing failed")?;
    Ok(signature.as_ref().to_vec())
}

/// Whether `signature` (DER) is one over `message` by the P-256 public key
/// `point` (uncompressed, as in a certificate's subject public key).
pub fn verify(point: &[u8], message: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, point)
        .verify(message, signature)
        .is_ok()
}

/// The clock, in Unix seconds, as the envelope carries it.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> rcgen::KeyPair {
        rcgen::KeyPair::generate().unwrap()
    }

    #[test]
    fn the_layout_is_the_one_in_the_spec() {
        let envelope = build(0x0102_0304_0506_0708, b"CERT", b"REQ", |_| {
            Ok(b"SG".to_vec())
        })
        .unwrap();
        assert_eq!(
            envelope,
            [
                &[1u8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 4][..],
                b"CERT",
                &[0, 3],
                b"REQ",
                &[0, 2],
                b"SG",
            ]
            .concat()
        );
        let opened = open(&envelope).unwrap();
        assert_eq!(
            (
                opened.time,
                opened.certificate,
                opened.request,
                opened.signature
            ),
            (0x0102_0304_0506_0708, &b"CERT"[..], &b"REQ"[..], &b"SG"[..])
        );
        // The label, then the envelope up to the end of the request.
        assert_eq!(label(), b"relay-net-renewal-1");
        assert_eq!(
            opened.signed(),
            [&b"relay-net-renewal-1"[..], &envelope[..20]].concat()
        );
    }

    #[test]
    fn a_signature_verifies_with_the_key_it_was_made_with_alone() {
        let (ours, theirs) = (key(), key());
        let envelope = build(now(), b"CERT", b"REQ", |message| {
            sign_pkcs8(&ours.serialize_der(), message)
        })
        .unwrap();
        let opened = open(&envelope).unwrap();
        assert!(verify(
            ours.public_key_raw(),
            &opened.signed(),
            opened.signature
        ));
        assert!(!verify(
            theirs.public_key_raw(),
            &opened.signed(),
            opened.signature
        ));
        // Any byte changed in what is signed: no longer verifies.
        let mut changed = envelope.clone();
        changed[12] ^= 1;
        let opened = open(&changed).unwrap();
        assert!(!verify(
            ours.public_key_raw(),
            &opened.signed(),
            opened.signature
        ));
    }

    #[test]
    fn anything_but_an_exact_envelope_is_format() {
        let envelope = build(1, b"CERT", b"REQ", |_| Ok(b"SG".to_vec())).unwrap();
        // The old format, a bare PKCS#10 request.
        assert_eq!(open(&[0x30, 0x82, 0x01, 0x00]), Err("format"));
        assert_eq!(open(&[]), Err("format"));
        let mut other_version = envelope.clone();
        other_version[0] = 2;
        assert_eq!(open(&other_version), Err("format"));
        // Cut anywhere, or with a byte after the signature.
        for end in 0..envelope.len() {
            assert_eq!(open(&envelope[..end]), Err("format"), "cut at {end}");
        }
        assert_eq!(open(&[&envelope[..], &[0]].concat()), Err("format"));
        // Empty parts.
        let empty = build(1, b"", b"REQ", |_| Ok(b"SG".to_vec())).unwrap();
        assert_eq!(open(&empty), Err("format"));
    }
}
