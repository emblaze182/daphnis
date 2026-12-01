//! What one signature check costs the relay, as `rustls` does it during a
//! handshake with a device certificate: two per full handshake,
//! the device's signature over the handshake and the issuer's over the
//! device's certificate. Also the relay's own signature, made in every
//! full handshake.

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use quinn::rustls::crypto::ring::default_provider;
use quinn::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::rustls::SignatureScheme;

fn bench(c: &mut Criterion) {
    let provider = default_provider();
    let message = [7u8; 128];
    for (name, algorithm, scheme) in [
        (
            "p256",
            &rcgen::PKCS_ECDSA_P256_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
        ),
        ("ed25519", &rcgen::PKCS_ED25519, SignatureScheme::ED25519),
    ] {
        let key = rcgen::KeyPair::generate_for(algorithm).expect("key");
        let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let signing = provider
            .key_provider
            .load_private_key(private)
            .expect("signing key");
        let signer = signing.choose_scheme(&[scheme]).expect("scheme");
        let signature = signer.sign(&message).expect("sign");
        let verifier = provider
            .signature_verification_algorithms
            .mapping
            .iter()
            .find(|(candidate, _)| *candidate == scheme)
            .map(|(_, algorithms)| algorithms[0])
            .expect("verifier");
        let public = key.public_key_raw().to_vec();
        assert!(verifier
            .verify_signature(&public, &message, &signature)
            .is_ok());
        c.bench_function(&format!("{name}: check one signature"), |b| {
            b.iter(|| verifier.verify_signature(black_box(&public), &message, &signature))
        });
        c.bench_function(&format!("{name}: make one signature"), |b| {
            b.iter(|| signer.sign(black_box(&message)))
        });
    }
}

criterion_group!(benches, bench);
criterion_main!(benches);
