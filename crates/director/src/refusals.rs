//! Saying on stderr when a director's certificate is refused: a relay
//! given a wrong name, or a director with the wrong certificate, would
//! otherwise try again and again without a word. Each director and
//! address is said once, and again only when the reason changes or after
//! a connection there succeeded.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Mutex;

/// What was said last, by director and address. Shared by every core.
static SAID: Mutex<BTreeMap<(SocketAddr, String), String>> = Mutex::new(BTreeMap::new());

/// At most this many kept; more, and all are forgotten.
const MOST: usize = 1024;

/// Why `error` ended a connect: the reason this side's TLS refused the
/// peer's certificate, or nothing for any other end.
pub(crate) fn certificate_refused(error: &quinn::ConnectionError) -> Option<&str> {
    match error {
        quinn::ConnectionError::TransportError(error)
            if (0x100..0x200).contains(&u64::from(error.code)) =>
        {
            Some(&error.reason)
        }
        _ => None,
    }
}

/// Says why the director `name` at `address` is refused, unless just that
/// was said last.
pub(crate) fn say(name: &str, address: SocketAddr, why: &str) {
    let line = format!("director {name} at {address}: {why}");
    {
        let mut said = SAID.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = (address, name.to_string());
        if said.get(&key) == Some(&line) {
            return;
        }
        if said.len() >= MOST {
            said.clear();
        }
        said.insert(key, line.clone());
    }
    moqt_quic::esay!("{line}");
}

/// A connection to the director `name` at `address` succeeded: a refusal
/// there is said again.
pub(crate) fn connected(name: &str, address: SocketAddr) {
    let mut said = SAID.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if !said.is_empty() {
        said.remove(&(address, name.to_string()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_is_kept_until_it_changes_or_the_director_connects() {
        let address: SocketAddr = ([192, 0, 2, 1], 17443).into();
        let name = "refusals-test.director.relay-net";
        let kept = || {
            SAID.lock()
                .unwrap()
                .get(&(address, name.to_string()))
                .cloned()
        };
        say(name, address, "first");
        assert_eq!(
            kept().as_deref(),
            Some(&*format!("director {name} at {address}: first"))
        );
        say(name, address, "second");
        assert!(kept().unwrap().ends_with("second"));
        connected(name, address);
        assert_eq!(kept(), None);
    }
}
