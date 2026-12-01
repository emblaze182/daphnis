//! Limits on new connections before any handshake work, for services that
//! anyone may reach: the enrollment door and the director.
//! So many a minute from one address, so many a second in all;
//! a connection over either is refused at once (`Incoming::refuse`), and
//! its asker tries elsewhere.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

const MINUTE: Duration = Duration::from_secs(60);
const SECOND: Duration = Duration::from_secs(1);

/// Addresses remembered before the old ones are swept.
const ADDRESSES_KEPT: usize = 100_000;

/// What the gate says of one more connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
    Yes,
    /// Its address is at its limit for this minute; `first` the first
    /// time this minute, so it is reported once.
    AddressFull {
        first: bool,
    },
    /// The total for this second is reached; `report` at most once a
    /// minute.
    TotalFull {
        report: bool,
    },
}

/// Counts connections per address a minute and in all a second.
#[derive(Debug)]
pub struct Gate {
    per_address: u32,
    per_second: u32,
    addresses: HashMap<IpAddr, (Instant, u32)>,
    second: Option<(Instant, u32)>,
    reported: Option<Instant>,
}

impl Gate {
    pub fn new(per_address: u32, per_second: u32) -> Gate {
        Gate {
            per_address,
            per_second,
            addresses: HashMap::new(),
            second: None,
            reported: None,
        }
    }

    /// Whether one more connection from `from` is taken now; it is
    /// counted if so.
    pub fn admit(&mut self, from: IpAddr) -> Admit {
        self.admit_at(from, Instant::now())
    }

    fn admit_at(&mut self, from: IpAddr, now: Instant) -> Admit {
        let second = match self.second {
            Some((started, count)) if now.duration_since(started) < SECOND => (started, count),
            _ => (now, 0),
        };
        if second.1 >= self.per_second {
            self.second = Some(second);
            let report = self
                .reported
                .is_none_or(|at| now.duration_since(at) >= MINUTE);
            if report {
                self.reported = Some(now);
            }
            return Admit::TotalFull { report };
        }
        if self.addresses.len() > ADDRESSES_KEPT {
            self.addresses
                .retain(|_, (started, _)| now.duration_since(*started) < MINUTE);
        }
        let address = self.addresses.entry(from).or_insert((now, 0));
        if now.duration_since(address.0) >= MINUTE {
            *address = (now, 0);
        }
        if address.1 >= self.per_address {
            let first = address.1 == self.per_address;
            if first {
                address.1 += 1;
            }
            return Admit::AddressFull { first };
        }
        address.1 += 1;
        self.second = Some((second.0, second.1 + 1));
        Admit::Yes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_gets_its_share_a_minute_and_all_together_theirs_a_second() {
        let start = Instant::now();
        let a: IpAddr = [192, 0, 2, 1].into();
        let b: IpAddr = [192, 0, 2, 2].into();
        let mut gate = Gate::new(2, 3);
        assert_eq!(gate.admit_at(a, start), Admit::Yes);
        assert_eq!(gate.admit_at(a, start), Admit::Yes);
        assert_eq!(gate.admit_at(a, start), Admit::AddressFull { first: true });
        assert_eq!(gate.admit_at(a, start), Admit::AddressFull { first: false });
        assert_eq!(gate.admit_at(b, start), Admit::Yes);
        // Three in this second: the total is reached, for b as well.
        assert_eq!(gate.admit_at(b, start), Admit::TotalFull { report: true });
        assert_eq!(gate.admit_at(b, start), Admit::TotalFull { report: false });
        // The next second b may go on; a only in the next minute.
        let later = start + SECOND;
        assert_eq!(gate.admit_at(b, later), Admit::Yes);
        assert_eq!(gate.admit_at(a, later), Admit::AddressFull { first: false });
        assert_eq!(gate.admit_at(a, start + MINUTE), Admit::Yes);
    }
}
