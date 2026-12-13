//! Stateless resets that outlast the process.
//!
//! A QUIC server gives each of its connection IDs a stateless reset token
//! made from a key; a peer that gets a packet ending in that token knows
//! the connection is gone (RFC 9000, 10.3). quinn's key is random in each
//! process, so a server started again cannot reset the connections it had,
//! and their peers find out only at their idle time. Here the key comes
//! from a secret kept in a file, one key per core: a server started again
//! with the same file ends them at their next packet, and a core resets
//! only its own connections.
//!
//! After a restart every peer's next packet calls for a reset, and quinn
//! sends at most one in 20 ms: with a secret, a core sends up to one a
//! millisecond. A reset goes only to a packet whose connection ID passes
//! the core's keyed check, one it gave out (its key from the secret too),
//! so junk, a scan or another service's packet draws none, and a reset is
//! smaller than the packet it answers.
//!
//! Whoever has the secret can end the server's connections whose
//! connection IDs it sees: it is kept as a private key is.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crate::shared_port::CoreCids;

/// The secret's length in bytes.
pub const SECRET_LEN: usize = 32;

/// The secret in `path`; if there is no such file, a new one written
/// there, readable by its owner only, and `true`.
pub fn secret_in(path: &Path) -> io::Result<([u8; SECRET_LEN], bool)> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let secret = <[u8; SECRET_LEN]>::try_from(bytes.as_slice()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{} bytes, not {SECRET_LEN}", bytes.len()),
                )
            })?;
            Ok((secret, false))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut secret = [0; SECRET_LEN];
            getrandom::getrandom(&mut secret)
                .map_err(|error| io::Error::other(error.to_string()))?;
            // Written whole or not at all: a file cut short by a crash
            // would stop every later start.
            let mut new = path.as_os_str().to_owned();
            new.push(".new");
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut file = options.open(&new)?;
            io::Write::write_all(&mut file, &secret)?;
            file.sync_all()?;
            std::fs::rename(&new, path)?;
            Ok((secret, true))
        }
        Err(error) => Err(error),
    }
}

/// The endpoint configuration of core `core` of `cores`: on several cores
/// its connection IDs name the core ([`CoreCids`]). With `secret`, its
/// reset key and its connection IDs' check are the core's, from the
/// secret, and it sends up to one reset a millisecond; without, random
/// keys and one reset in 20 ms, as quinn's default.
pub fn endpoint_config(
    secret: Option<&[u8; SECRET_LEN]>,
    core: usize,
    cores: usize,
) -> quinn::EndpointConfig {
    let Some(secret) = secret else {
        let mut config = quinn::EndpointConfig::default();
        if cores > 1 {
            let ids = CoreCids::new(core, cores);
            config.cid_generator(move || Box::new(ids.clone()));
        }
        return config;
    };
    let mut config = quinn::EndpointConfig::new(Arc::new(key(secret, core)));
    // quinn sends a reset only for a connection ID its generator takes for
    // one of its own: that check's key outlasts the process too.
    let check = derived(secret, core, "connection ids");
    if cores > 1 {
        let ids = CoreCids::with_key(core, cores, check.as_ref());
        config.cid_generator(move || Box::new(ids.clone()));
    } else {
        let key = u64::from_le_bytes(check.as_ref()[..8].try_into().expect("32 bytes"));
        config.cid_generator(move || {
            Box::new(quinn_proto::HashedConnectionIdGenerator::from_key(key))
        });
    }
    config.min_reset_interval(Duration::from_millis(1));
    config
}

/// Core `core`'s reset key.
fn key(secret: &[u8; SECRET_LEN], core: usize) -> ring::hmac::Key {
    let tag = derived(secret, core, "stateless reset");
    ring::hmac::Key::new(ring::hmac::HMAC_SHA256, tag.as_ref())
}

/// The HMAC-SHA256 of what a key is for and its core's number, under the
/// secret.
fn derived(secret: &[u8; SECRET_LEN], core: usize, what: &str) -> ring::hmac::Tag {
    let master = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    ring::hmac::sign(&master, format!("{what}, core {core}").as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn::crypto::HmacKey;

    fn token(secret: &[u8; SECRET_LEN], core: usize) -> [u8; 32] {
        let mut out = [0; 32];
        key(secret, core).sign(b"a connection id", &mut out);
        out
    }

    #[test]
    fn each_core_has_its_own_key_and_the_same_one_each_time() {
        let (one, other) = ([1; SECRET_LEN], [2; SECRET_LEN]);
        assert_eq!(token(&one, 0), token(&one, 0));
        assert_ne!(token(&one, 0), token(&one, 1));
        assert_ne!(token(&one, 0), token(&other, 0));
    }

    #[test]
    fn a_missing_secret_is_made_once_then_read() {
        let path = std::env::temp_dir().join(format!("moqt-quic-reset-{}.key", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let (made, was_made) = secret_in(&path).unwrap();
        assert!(was_made);
        let (read, was_made) = secret_in(&path).unwrap();
        assert!(!was_made);
        assert_eq!(made, read);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::write(&path, [0; 16]).unwrap();
        let refused = secret_in(&path).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
        let _ = std::fs::remove_file(&path);
    }
}
