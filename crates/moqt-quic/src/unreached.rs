//! Saying on stderr when a server cannot be reached: a program given a
//! wrong address or name, or a server with the wrong certificate, would
//! otherwise try again and again without a word. Of each server and
//! address, each reason is said once until a connection there succeeds:
//! not at every try, nor in turn by two cores that fail for two reasons.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Mutex;

/// The reasons said, by address and server. Shared by every core.
static SAID: Mutex<BTreeSet<(SocketAddr, String, String)>> = Mutex::new(BTreeSet::new());

/// At most this many kept; more, and all are forgotten.
const MOST: usize = 1024;

/// Why `error` ended a connect: the reason this side's TLS refused the
/// peer's certificate, or nothing for any other end.
pub fn certificate_refused(error: &quinn::ConnectionError) -> Option<&str> {
    match error {
        quinn::ConnectionError::TransportError(error)
            if (0x100..0x200).contains(&u64::from(error.code)) =>
        {
            Some(&error.reason)
        }
        _ => None,
    }
}

/// What to say when `error` ended a connect.
pub fn why(error: &quinn::ConnectionError) -> String {
    match certificate_refused(error) {
        Some(why) => format!("certificate refused: {why}"),
        None => format!("not reached: {error}"),
    }
}

/// Says why `server`, such as "director NAME", is not reached at
/// `address`, unless that was said already. Whether it was said now.
pub fn say(server: &str, address: SocketAddr, why: &str) -> bool {
    {
        let mut said = SAID.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if said.len() >= MOST {
            said.clear();
        }
        if !said.insert((address, server.to_string(), why.to_string())) {
            return false;
        }
    }
    crate::esay!("{server} at {address}: {why}");
    true
}

/// [`connected`], and says so if it was said that `server` is not reached.
pub fn reached(server: &str, address: SocketAddr) {
    if connected(server, address) {
        crate::esay!("{server} at {address}: reached");
    }
}

/// A connection to `server` at `address` succeeded: what keeps a later one
/// from it is said again. Whether something was said before this one.
pub fn connected(server: &str, address: SocketAddr) -> bool {
    let mut said = SAID.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let before = said.len();
    said.retain(|(at, name, _)| *at != address || name != server);
    said.len() < before
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_reason_is_said_once_until_the_server_connects() {
        let address: SocketAddr = ([192, 0, 2, 1], 17443).into();
        let name = "director unreached-test.director.relay-net";
        assert!(say(name, address, "first"));
        assert!(!say(name, address, "first"));
        assert!(say(name, address, "second"));
        // As two cores that fail for two reasons, each in turn.
        assert!(!say(name, address, "first"));
        assert!(!say(name, address, "second"));
        // Another address, or another server, is one of its own.
        let other: SocketAddr = ([192, 0, 2, 2], 17443).into();
        assert!(say(name, other, "first"));
        assert!(connected(name, address));
        assert!(!connected(name, address), "nothing was said since");
        assert!(say(name, address, "first"));
        assert!(!say(name, other, "first"), "forgotten with another's");
    }
}
