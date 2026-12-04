//! What a director reads from a relay core (its state, its round-trip
//! times), what a core reads from a director (the directors list), and a
//! relay's reader of a director's answer, given any bytes: none may panic,
//! and what one reads is written, read again and written the same. The
//! first byte picks the reader.
#![no_main]

use director::ask::Answered;
use director::state::{Directors, State};
use director::times::Times;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&which, input)) = data.split_first() else {
        return;
    };
    match which & 0x7F {
        0 => {
            if let Some(state) = State::decode(input) {
                let once = state.encode();
                let again = State::decode(&once).expect("a state written can be read");
                assert_eq!(again.encode(), once);
            }
        }
        1 => {
            if let Some(directors) = Directors::decode(input) {
                let once = directors.encode();
                let again = Directors::decode(&once).expect("a list written can be read");
                assert_eq!(again, directors);
            }
        }
        2 => {
            if let Some(times) = Times::decode(input) {
                let once = times.encode();
                let again = Times::decode(&once).expect("times written can be read");
                assert_eq!(again, times);
            }
        }
        3 => {
            if let Some(answered) = Answered::read(input) {
                let named = answered.relays();
                assert!(named.len() <= 3 + answered.failover.len());
            }
        }
        _ => {}
    }
});
