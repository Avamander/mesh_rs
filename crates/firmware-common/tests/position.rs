//! The last-known fix on the host: the gate that selects when a record gets a flash write, and the
//! writer around it, compiled with the store modules it writes through.

extern crate alloc;

#[path = "../src/store/records/mod.rs"]
#[allow(dead_code)]
mod records;

#[path = "../src/store/flash_store/mod.rs"]
#[allow(dead_code)]
mod flash_store;

// The record is stamped with the wall clock, and the gate ages it against the same one
#[path = "../src/clock/wall_clock.rs"]
#[allow(dead_code)]
mod wall_clock;

/// The power loop as the intake reaches it: a fix wakes it, and nothing here waits on that
mod power {
    pub fn note_fix() {}
}

#[path = "../src/location/position.rs"]
#[allow(dead_code)]
mod position;

use position::Fix;
use records::{COARSE_E6, LastFixRecord};

/// Test wall-clock timestamp
const NOW: u32 = 1_700_000_000;

fn fix(lat_e6: i32, lon_e6: i32) -> Fix {
    Fix {
        lat_e6,
        lon_e6,
        alt_m: 30,
    }
}

/// Count and drain queued `LastFix` writes
fn queued_writes() -> usize {
    let mut n = 0;
    while let Some(write) = flash_store::try_next_write() {
        if matches!(write, flash_store::StorageWrite::LastFix(_)) {
            n += 1;
        }
    }
    n
}

/// Both gates on their own boundary.
/// This tests a pure function and not the writer, because the writer reads a clock that advances while a test runs
/// and an instant cannot be split against one.
#[test]
fn supersedes_boundaries() {
    let held = LastFixRecord::new(59_440_000, 24_750_000, 30, NOW);
    let standing = fix(59_440_000, 24_750_000);

    // With nothing on record, any fix supersedes
    assert!(position::supersedes(None, standing, NOW));

    // One short of a whole quantum is the place the record names, either way and either axis
    for (lat_e6, lon_e6, moved) in [
        (59_440_000 + COARSE_E6 - 1, 24_750_000, false),
        (59_440_000 + COARSE_E6, 24_750_000, true),
        (59_440_000 - COARSE_E6 + 1, 24_750_000, false),
        (59_440_000 - COARSE_E6, 24_750_000, true),
        (59_440_000, 24_750_000 + COARSE_E6 - 1, false),
        (59_440_000, 24_750_000 + COARSE_E6, true),
    ] {
        assert_eq!(
            position::supersedes(Some(held), fix(lat_e6, lon_e6), NOW),
            moved,
            "at {lat_e6},{lon_e6}"
        );
    }

    // A second short of the refresh the record stands, and on the instant it is superseded
    assert!(!position::supersedes(
        Some(held),
        standing,
        NOW + position::REFRESH_SECS - 1
    ));
    assert!(position::supersedes(Some(held), standing, NOW + position::REFRESH_SECS));
}

/// The writer around that gate: what it stamps records with, what it quantises them to, and the
/// forced write on shutdown.
/// This is one case, because the record, the clock and the write queue are all process-global and two cases would
/// race.
#[test]
fn publish_quantises() {
    let _clock = wall_clock::test_guard();
    wall_clock::reset_for_test();
    position::restore_last_known(None);
    let _ = queued_writes();

    // A record that could never be aged is worse than none, so an unseeded clock writes nothing
    position::publish(fix(59_437_123, 24_745_678));
    assert_eq!(queued_writes(), 0, "an unseeded clock provides no stamp");
    assert!(position::last_known().is_none());

    wall_clock::set_wall_clock_unix(NOW, wall_clock::ClockSource::Gnss);
    position::publish(fix(59_437_123, 24_745_678));
    let record = position::last_known().expect("the first fix produces a record");
    assert_eq!(queued_writes(), 1);
    assert_eq!(
        (record.lat_e6, record.lon_e6),
        (59_440_000, 24_750_000),
        "the nearest quantum, and nothing finer is ever written"
    );

    // Moments later, 600 m off and short of a whole quantum: neither gate is tripped
    position::publish(fix(59_446_000, 24_752_000));
    assert_eq!(queued_writes(), 0, "a fix that trips neither gate queues no write");

    // The way down writes the node's latest position, bypassing the gate
    position::flush_last_known();
    assert_eq!(queued_writes(), 1);
    assert_eq!(
        position::last_known().map(|r| (r.lat_e6, r.lon_e6)),
        Some((59_450_000, 24_750_000)),
        "the write stores the latest fix, not the one on record"
    );
}

/// Stale means older than `STALE_SECS`
#[test]
fn stale_fix_uses_operator() {
    let _clock = wall_clock::test_guard();
    wall_clock::reset_for_test();
    wall_clock::set_wall_clock_unix(NOW, wall_clock::ClockSource::Gnss);
    position::reset_for_test();

    let held = LastFixRecord::new(59_440_000, 24_750_000, 30, NOW - 31 * 24 * 60 * 60);
    position::restore_last_known(Some(held));
    position::set_client_location(Some((1, 2)));

    assert_eq!(position::local_position(), Some((1, 2)));
}
