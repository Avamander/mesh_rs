//! Property test for the per-key write ledger: verifies that under random interleavings of new
//! writes, transient flash failures, and time advances, flash state converges to the latest write
//! for each key.

extern crate alloc;

use std::collections::HashMap;

#[path = "../src/store/flash_store/ledger.rs"]
// Clearing and discarding are driven by the storage task, not here
#[allow(dead_code)]
mod ledger;

use ledger::{Ledger, Outcome};

/// A write under a key: a value to store, or `None` to remove the key
type Write = (u8, Option<u8>);

const RETRY_MS: u64 = 5_000;

struct XorShift(u64);

impl XorShift {
    fn next(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % below
    }
}

fn apply(flash: &mut HashMap<u8, u8>, (key, value): Write) {
    match value {
        Some(v) => flash.insert(key, v),
        None => flash.remove(&key),
    };
}

#[test]
fn converges_on_latest_write() {
    for seed in 1..=2_000u64 {
        let mut rng = XorShift(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut ledger: Ledger<u8, Write> = Ledger::new();
        let mut flash: HashMap<u8, u8> = HashMap::new();
        let mut latest: HashMap<u8, Option<u8>> = HashMap::new();
        // The storage task writes one record at a time, so at most one is in flight
        let mut in_flight: Option<Write> = None;
        let mut now = 0u64;

        for _ in 0..200 {
            match rng.next(4) {
                0 => {
                    let key = rng.next(4) as u8;
                    let value = (rng.next(3) != 0).then(|| rng.next(256) as u8);
                    ledger.queue(key, (key, value), now);
                    latest.insert(key, value);
                }
                1 if in_flight.is_none() => in_flight = ledger.take_due(now),
                2 => {
                    if let Some(write) = in_flight.take() {
                        let outcome = if rng.next(2) == 0 {
                            apply(&mut flash, write);
                            Outcome::Stored
                        } else {
                            Outcome::Retry
                        };
                        ledger.settle(write.0, write, outcome, now + RETRY_MS);
                    }
                }
                _ => now += rng.next(3_000),
            }
        }

        // The flash accepts everything from here on
        if let Some(write) = in_flight.take() {
            apply(&mut flash, write);
            ledger.settle(write.0, write, Outcome::Stored, now + RETRY_MS);
        }
        while let Some(at) = ledger.next_due() {
            now = now.max(at);
            let write = ledger.take_due(now).expect("a write due by now");
            apply(&mut flash, write);
            ledger.settle(write.0, write, Outcome::Stored, now + RETRY_MS);
        }

        assert!(ledger.is_empty(), "seed {seed}: a stored write remained pending");
        let expected: HashMap<u8, u8> = latest.iter().filter_map(|(&k, &v)| v.map(|v| (k, v))).collect();
        assert_eq!(flash, expected, "seed {seed}");
    }
}
