//! daphnis: the timers of all of an endpoint's connections, in one wheel.
//!
//! A bucket for each millisecond of the next eight seconds, and in each a
//! list of connections, linked through the table of timers by index. A
//! connection is in one bucket at most, so nothing is allocated when a
//! timer moves. Most timers move later, with every packet: that only
//! writes down the new deadline, and the wheel looks at it when it comes
//! to the bucket. A deadline further away than the wheel reaches waits in
//! the last bucket and is put on again from there.
//!
//! Time is counted in milliseconds since the endpoint began. It needs only
//! `std`, so its tests run with the workspace, from
//! `crates/moqt-quic/tests/quinn_wheel.rs`.

const BUCKETS: usize = 8192;
const WORDS: usize = BUCKETS / 64;
const NOBODY: u32 = u32::MAX;
const NEVER: u64 = u64::MAX;

/// One connection's timer. An endpoint with many idle connections reads
/// them one after the other, so they are kept small and together.
#[derive(Debug, Clone, Copy)]
struct Timer {
    deadline: u64,
    /// The millisecond whose bucket it is in, or `NEVER`.
    filed: u64,
    previous: u32,
    next: u32,
}

const _: () = assert!(std::mem::size_of::<Timer>() == 24);

const UNSET: Timer = Timer {
    deadline: NEVER,
    filed: NEVER,
    previous: NOBODY,
    next: NOBODY,
};

#[derive(Debug)]
pub(crate) struct Wheel {
    /// By the connection's number.
    timers: Vec<Timer>,
    /// The first connection in each bucket.
    first: Box<[u32]>,
    /// A bit for each bucket that has somebody in it.
    occupied: [u64; WORDS],
    /// Everything up to this millisecond has been looked at.
    swept: u64,
}

impl Wheel {
    pub(crate) fn new() -> Self {
        Self {
            timers: Vec::new(),
            first: vec![NOBODY; BUCKETS].into(),
            occupied: [0; WORDS],
            swept: 0,
        }
    }

    /// Sets or clears a connection's deadline. One that has passed already
    /// comes with the next millisecond.
    pub(crate) fn set(&mut self, id: u32, deadline: Option<u64>) {
        if self.timers.len() <= id as usize {
            self.timers.resize(id as usize + 1, UNSET);
        }
        let deadline = deadline.unwrap_or(NEVER);
        self.timers[id as usize].deadline = deadline;
        if deadline != NEVER && self.place(deadline) < self.timers[id as usize].filed {
            self.take_out(id);
            self.put_in(id);
        }
    }

    /// Forgets a connection: its number may be another's from now on.
    pub(crate) fn remove(&mut self, id: u32) {
        if (id as usize) < self.timers.len() {
            self.take_out(id);
            self.timers[id as usize] = UNSET;
        }
    }

    /// Calls `due` with each connection whose deadline has come by `now`.
    /// Its timer is unset.
    pub(crate) fn due(&mut self, now: u64, mut due: impl FnMut(u32)) {
        if now <= self.swept {
            return;
        }
        // Nobody is further away than the wheel is long.
        let last = now.min(self.swept + BUCKETS as u64 - 1);
        let mut at = self.swept;
        self.swept = now;
        while let Some(next) = self.occupied_after(at).filter(|next| *next <= last) {
            at = next;
            let bucket = at as usize % BUCKETS;
            self.occupied[bucket / 64] &= !(1 << (bucket % 64));
            let mut id = std::mem::replace(&mut self.first[bucket], NOBODY);
            while id != NOBODY {
                let timer = &mut self.timers[id as usize];
                let (this, next) = (id, timer.next);
                let deadline = timer.deadline;
                timer.filed = NEVER;
                timer.previous = NOBODY;
                timer.next = NOBODY;
                if deadline <= now {
                    timer.deadline = NEVER;
                    due(this);
                } else if deadline != NEVER {
                    self.put_in(this);
                }
                id = next;
            }
        }
    }

    /// When to look again, if anybody waits: no deadline is before it.
    pub(crate) fn next(&self) -> Option<u64> {
        self.occupied_after(self.swept)
    }

    /// The millisecond whose bucket a deadline goes in now.
    fn place(&self, deadline: u64) -> u64 {
        deadline.clamp(self.swept + 1, self.swept + BUCKETS as u64 - 1)
    }

    fn put_in(&mut self, id: u32) {
        let filed = self.place(self.timers[id as usize].deadline);
        let bucket = filed as usize % BUCKETS;
        let next = std::mem::replace(&mut self.first[bucket], id);
        self.occupied[bucket / 64] |= 1 << (bucket % 64);
        let timer = &mut self.timers[id as usize];
        timer.filed = filed;
        timer.previous = NOBODY;
        timer.next = next;
        if next != NOBODY {
            self.timers[next as usize].previous = id;
        }
    }

    fn take_out(&mut self, id: u32) {
        let Timer {
            filed,
            previous,
            next,
            ..
        } = self.timers[id as usize];
        if filed == NEVER {
            return;
        }
        if next != NOBODY {
            self.timers[next as usize].previous = previous;
        }
        if previous != NOBODY {
            self.timers[previous as usize].next = next;
        } else {
            let bucket = filed as usize % BUCKETS;
            self.first[bucket] = next;
            if next == NOBODY {
                self.occupied[bucket / 64] &= !(1 << (bucket % 64));
            }
        }
        self.timers[id as usize].filed = NEVER;
    }

    /// The first millisecond after `at` whose bucket has somebody in it,
    /// one turn of the wheel ahead at most.
    fn occupied_after(&self, at: u64) -> Option<u64> {
        let start = (at + 1) as usize % BUCKETS;
        let (word, bit) = (start / 64, start % 64);
        for ahead in 0..=WORDS {
            let mut bits = self.occupied[(word + ahead) % WORDS];
            if ahead == 0 {
                bits &= !0 << bit;
            } else if ahead == WORDS {
                bits &= !(!0 << bit);
            }
            if bits != 0 {
                let distance = ahead * 64 + bits.trailing_zeros() as usize - bit;
                return Some(at + 1 + distance as u64);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn due(wheel: &mut Wheel, now: u64) -> Vec<u32> {
        let mut due = Vec::new();
        wheel.due(now, |id| due.push(id));
        due.sort();
        due
    }

    #[test]
    fn a_deadline_comes_when_it_is_due_and_once() {
        let mut wheel = Wheel::new();
        wheel.set(0, Some(10));
        wheel.set(1, Some(10));
        wheel.set(2, Some(11));
        assert_eq!(wheel.next(), Some(10));
        assert_eq!(due(&mut wheel, 9), []);
        assert_eq!(due(&mut wheel, 10), [0, 1]);
        assert_eq!(wheel.next(), Some(11));
        assert_eq!(due(&mut wheel, 11), [2]);
        assert_eq!(wheel.next(), None);
        assert_eq!(due(&mut wheel, 100_000), []);
    }

    #[test]
    fn a_deadline_that_moves_counts_as_it_is_last() {
        let mut wheel = Wheel::new();
        wheel.set(0, Some(10));
        wheel.set(0, Some(500));
        assert_eq!(due(&mut wheel, 400), []);
        assert_eq!(wheel.next(), Some(500));
        wheel.set(0, Some(420));
        assert_eq!(wheel.next(), Some(420));
        wheel.set(0, None);
        assert_eq!(due(&mut wheel, 1000), []);
        assert_eq!(wheel.next(), None);
    }

    #[test]
    fn a_deadline_beyond_the_wheel_comes_in_its_time() {
        let mut wheel = Wheel::new();
        wheel.set(0, Some(30_000));
        let mut now = 0;
        while let Some(next) = wheel.next() {
            assert!(next > now && next <= 30_000, "{next} after {now}");
            now = next;
            let came = due(&mut wheel, now);
            assert_eq!(came.is_empty(), now < 30_000, "at {now}");
        }
        assert_eq!(now, 30_000);
    }

    #[test]
    fn a_deadline_that_has_passed_comes_next() {
        let mut wheel = Wheel::new();
        assert_eq!(due(&mut wheel, 50), []);
        wheel.set(0, Some(20));
        assert_eq!(wheel.next(), Some(51));
        assert_eq!(due(&mut wheel, 51), [0]);
    }

    #[test]
    fn a_removed_connection_leaves_the_others_in_place() {
        let mut wheel = Wheel::new();
        for id in 0..4 {
            wheel.set(id, Some(10));
        }
        wheel.remove(1);
        wheel.remove(3);
        wheel.remove(0);
        wheel.remove(9);
        assert_eq!(due(&mut wheel, 10), [2]);
        wheel.set(1, Some(20));
        wheel.remove(1);
        assert_eq!(wheel.next(), None);
    }

    /// Against a table looked through from end to end, over leaps longer
    /// than the wheel too.
    #[test]
    fn it_agrees_with_a_plain_table() {
        let mut wheel = Wheel::new();
        let mut plain = [NEVER; 40];
        let mut seed = 7u64;
        let mut random = |below: u64| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) % below
        };
        let mut now = 0;
        for step in 0..200_000 {
            let id = random(40) as usize;
            match random(10) {
                0 => {
                    wheel.remove(id as u32);
                    plain[id] = NEVER;
                }
                1 => {
                    wheel.set(id as u32, None);
                    plain[id] = NEVER;
                }
                2..=6 => {
                    let reach = [3, 100, 9_000, 40_000][random(4) as usize];
                    // Never in the past here: that one has its own test.
                    let deadline = now + 1 + random(reach);
                    wheel.set(id as u32, Some(deadline));
                    plain[id] = deadline;
                }
                _ => {
                    now += [1, 5, 300, 20_000][random(4) as usize];
                    let mut expected = Vec::new();
                    for (id, deadline) in plain.iter_mut().enumerate() {
                        if *deadline <= now {
                            *deadline = NEVER;
                            expected.push(id as u32);
                        }
                    }
                    assert_eq!(due(&mut wheel, now), expected, "step {step}, at {now}");
                }
            }
            let first = plain.iter().min().unwrap();
            match wheel.next() {
                Some(next) => assert!(next > now && next <= *first, "step {step}"),
                None => assert_eq!(*first, NEVER, "step {step}"),
            }
        }
    }
}
