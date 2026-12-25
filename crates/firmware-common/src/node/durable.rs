//! Small node state retained across reboots: lifetime totals, room permissions, and recent dedup keys.
//!
//! Each state category occupies one record and is restored by its consumer.
//! The engine loop owns the dedup ring and permission table, so only it can snapshot them.
//! The power-off path requests a snapshot before shutdown.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::Cell;

use embassy_sync::blocking_mutex::Mutex as BlockingMutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, with_timeout};
use mesh_core::DedupSeen;
use mesh_core::proto::meshcore::state::{AclEntry, State};
use mesh_core::records::{acl_fingerprint, acl_record, dedup_record, dedup_seen, replay_acl};
use portable_atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::engine::{ClockSource, clock_source, seeded_wall_clock_unix};
use crate::flash_store::{StorageWrite, persist, store_mounted, try_persist};
use crate::records::{AclRecord, DedupRecord, RECORD_VERSION, StatsRecord};

/// Longest interval between writes of the lifetime totals, so a power loss without warning loses at most this much
/// traffic.
const STATS_INTERVAL_MS: u64 = 6 * 3600 * 1000;

/// Time the power-off path waits for the engine loop to take its snapshot
pub const CAPTURE_TIMEOUT: Duration = Duration::from_secs(2);

/// The traffic totals from before this boot, which the since-boot counters are added to
static BASELINE: BlockingMutex<CriticalSectionRawMutex, Cell<StatsRecord>> =
    BlockingMutex::new(Cell::new(StatsRecord {
        version: RECORD_VERSION,
        recv_flood: 0,
        recv_direct: 0,
        sent_flood: 0,
        sent_direct: 0,
        tx_air_secs: 0,
        rx_air_secs: 0,
        dups: 0,
        recv_errors: 0,
    }));

/// Stats record on flash, so a node whose figures have not changed rewrites nothing
static FILED: BlockingMutex<CriticalSectionRawMutex, Cell<Option<StatsRecord>>> = BlockingMutex::new(Cell::new(None));

/// Uptime at which the next cadence write is due
static NEXT_STATS_MS: AtomicU64 = AtomicU64::new(STATS_INTERVAL_MS);

/// Duplicate packets dropped by the engine, published by the engine loop because the count is stored in protocol
/// state while other lifetime totals come from the radio loop.
static DUPS: AtomicU32 = AtomicU32::new(0);

/// Fingerprint of the ACL stored in flash.
/// Seeded by the boot restore, so a node that changes nothing rewrites nothing.
static ACL_FP: AtomicU64 = AtomicU64::new(0);

/// Whether an engine loop is serving the capture, since only that task holds the dedup ring
static SERVED: AtomicBool = AtomicBool::new(false);
/// The power-off path's request for the snapshot only the engine loop can take
static CAPTURE: Signal<CriticalSectionRawMutex, ()> = Signal::new();
/// Signalled by the engine loop once the snapshot is taken
static CAPTURED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Install the baseline the store held, before the engine loop's first step.
/// A node never switched off cleanly starts from zero.
pub fn restore_stats(record: Option<StatsRecord>) {
    let Some(record) = record else {
        return;
    };
    BASELINE.lock(|cell| cell.set(record));
    // Baseline already stored on flash, so the first cadence write on an idle node finds nothing to write
    FILED.lock(|cell| cell.set(Some(record)));
}

/// The traffic totals since the node was first switched on: the baseline plus this boot's own tallies
#[must_use]
pub fn lifetime() -> StatsRecord {
    fold(
        BASELINE.lock(Cell::get),
        crate::transport::packet_counts(),
        crate::engine::tx_airtime_us(),
        crate::engine::rx_airtime_us(),
        DUPS.load(Ordering::Relaxed),
    )
}

/// A baseline and one boot's tallies.
/// The since-boot counters are only added to the baseline, never seeded from it, so two reboots cannot count the same
/// frame twice.
fn fold(
    base: StatsRecord,
    live: crate::transport::PacketCounts,
    tx_air_us: u64,
    rx_air_us: u64,
    dups: u32,
) -> StatsRecord {
    StatsRecord {
        version: RECORD_VERSION,
        recv_flood: base.recv_flood.saturating_add(live.rx_flood),
        recv_direct: base.recv_direct.saturating_add(live.rx_direct),
        sent_flood: base.sent_flood.saturating_add(live.tx_flood),
        sent_direct: base.sent_direct.saturating_add(live.tx_direct),
        tx_air_secs: base.tx_air_secs.saturating_add(air_secs(tx_air_us)),
        rx_air_secs: base.rx_air_secs.saturating_add(air_secs(rx_air_us)),
        dups: base.dups.saturating_add(dups),
        recv_errors: base.recv_errors.saturating_add(live.rx_errors),
    }
}

/// Microseconds of airtime as whole seconds, rounded so a boot's remainder is as often kept as dropped rather than
/// always lost.
fn air_secs(us: u64) -> u32 {
    u32::try_from(us.saturating_add(500_000) / 1_000_000).unwrap_or(u32::MAX)
}

/// File the lifetime totals, unless they match what flash already holds
fn file_stats() {
    if !store_mounted() {
        return;
    }
    let now = lifetime();
    if FILED.lock(Cell::get) == Some(now) {
        return;
    }
    if try_persist(StorageWrite::Stats(now)) {
        FILED.lock(|cell| cell.set(Some(now)));
    }
}

/// Record what the boot restore seated, so the first step after it files nothing.
/// Called even for an empty table, or a node nobody has granted anything on would write one record per boot.
pub fn seed_acl(acl: &[AclEntry]) {
    ACL_FP.store(acl_fingerprint(acl), Ordering::Relaxed);
}

/// File the permission table when it has moved since last written.
/// The mount is checked before the fold, so a board with nowhere to put it neither folds nor marks the table written.
fn file_acl(acl: &[AclEntry]) {
    if !store_mounted() {
        return;
    }
    let fp = acl_fingerprint(acl);
    if ACL_FP.load(Ordering::Relaxed) == fp {
        return;
    }
    if try_persist(StorageWrite::Acl(Box::new(acl_record(acl)))) {
        ACL_FP.store(fp, Ordering::Relaxed);
    }
}

/// Seat the permission table a stored record holds, and mark the result as filed
pub fn restore_acl(state: &mut State, record: Option<&AclRecord>) {
    if let Some(record) = record {
        replay_acl(state, record);
    }
    seed_acl(&state.acl);
}

/// Runs after every engine loop step: publishes the dup count, files the permission table if it changed, and files
/// the lifetime totals when the cadence is due.
/// The cadence is checked against the step clock and not a separate timer, since an idle node has nothing new to file.
pub fn after_step(state: &State, now_ms: u64) {
    DUPS.store(
        u32::from(state.stats.direct_dups) + u32::from(state.stats.flood_dups),
        Ordering::Relaxed,
    );
    file_acl(&state.acl);
    if now_ms >= NEXT_STATS_MS.load(Ordering::Relaxed) {
        NEXT_STATS_MS.store(now_ms.saturating_add(STATS_INTERVAL_MS), Ordering::Relaxed);
        file_stats();
    }
}

/// The engine loop claims the capture, and until it does a power-off requests no snapshot
pub fn attach() {
    SERVED.store(true, Ordering::Relaxed);
}

/// The engine loop's select arm: a power-off request for the snapshot
pub fn wait_capture() -> impl Future<Output = ()> {
    CAPTURE.wait()
}

/// File the node's state at power-down, and signal completion.
/// The permission table is not here: it only ever moves inside a step, and [`after_step`] has already filed it.
pub fn serve_capture(seen: &[DedupSeen]) {
    file_stats();
    file_dedup(seen);
    CAPTURED.signal(());
}

/// Store the ring's newest keys with wall-clock timestamps.
/// A node whose clock is not set cannot stamp them, so it stores none: the record would be dated as ancient on restore.
fn file_dedup(seen: &[DedupSeen]) {
    if seen.is_empty() || !store_mounted() {
        return;
    }
    let Some(taken_unix) = snapshot_clock() else {
        return;
    };
    persist(StorageWrite::Dedup(Box::new(dedup_record(seen, taken_unix))));
}

/// Stored dedup keys still valid for restoration, aged against the local node clock by [`dedup_seen`].
/// Returns an empty list when the wall clock is unavailable.
#[must_use]
pub fn restorable_dedup(record: Option<&DedupRecord>) -> Vec<DedupSeen> {
    match (record, snapshot_clock()) {
        (Some(record), Some(now)) => dedup_seen(record, now),
        _ => Vec::new(),
    }
}

/// The wall clock where it is worth judging a snapshot against, nothing otherwise.
/// A checkpoint kept across a reset is enough, seconds old against a horizon minutes wide.
/// A panel-typed time is not: it is the one source that can be wrong by more than the horizon and still be held.
fn snapshot_clock() -> Option<u32> {
    (clock_source() >= ClockSource::Restored)
        .then(seeded_wall_clock_unix)
        .flatten()
}

/// Request the snapshot only the engine loop can take, and wait for it.
/// Returns at once on a board with no engine loop serving, which has no snapshot state to save.
pub async fn capture() {
    if !SERVED.load(Ordering::Relaxed) {
        return;
    }
    CAPTURED.reset();
    CAPTURE.signal(());
    if with_timeout(CAPTURE_TIMEOUT, CAPTURED.wait()).await.is_err() {
        defmt::warn!("power off: snapshot unavailable");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::PacketCounts;
    use mesh_core::proto::meshcore::login::PERM_READ_ONLY;
    use mesh_core::proto::meshcore::state::MAX_ACL;
    use mesh_core::records::{
        AclEntryRecord, DEDUP_HORIZON_SECS, DEDUP_ROLE_DISPATCH, DEDUP_ROLE_FORWARD, DedupEntryRecord,
    };
    use mesh_core::{DedupKey, SeenSet};

    fn counts(rx_flood: u32, tx_flood: u32) -> PacketCounts {
        PacketCounts {
            tx_flood,
            tx_direct: 0,
            rx_flood,
            rx_direct: 0,
            rx_errors: 0,
            rx_crc_errors: 0,
        }
    }

    /// A power-off stores the lifetime totals, and the next boot adds only its own traffic.
    /// Seeding since-boot counters from the baseline would double every figure at each reboot.
    #[test]
    fn stats_fold_no_double_count() {
        let first = fold(StatsRecord::default(), counts(3, 1), 2_000_000, 0, 5);
        assert_eq!((first.recv_flood, first.sent_flood, first.dups), (3, 1, 5));

        // The next boot, before any traffic, holds the restored totals exactly once
        let carried = fold(first, counts(0, 0), 0, 0, 0);
        assert_eq!(carried, first);

        let second = fold(first, counts(2, 0), 1_000_000, 0, 1);
        assert_eq!((second.recv_flood, second.sent_flood, second.dups), (5, 1, 6));
        assert_eq!(second.tx_air_secs, 3, "airtime accumulates in whole seconds");
    }

    /// A table stored by a build with a larger cap is capped to this build's cap on restore, and what fits round-trips
    /// unchanged.
    #[test]
    fn acl_round_trip_capped() {
        let mut state = State::default();
        for i in 0..MAX_ACL {
            state.set_acl([u8::try_from(i).unwrap_or(0xFF); 32], PERM_READ_ONLY);
        }
        let record = acl_record(&state.acl);
        assert_eq!(record.entries.len(), MAX_ACL);

        let mut restored = State::default();
        restore_acl(&mut restored, Some(&record));
        assert_eq!(acl_record(&restored.acl), record, "restored as it was stored");

        // Two more than the table holds: the newcomers evict the oldest non-admins, so what comes back is capped rather
        // than truncated at the front.
        let mut over = record;
        over.entries.push(AclEntryRecord {
            pubkey: [0xA0; 32],
            perms: PERM_READ_ONLY,
        });
        over.entries.push(AclEntryRecord {
            pubkey: [0xA1; 32],
            perms: PERM_READ_ONLY,
        });
        let mut capped = State::default();
        restore_acl(&mut capped, Some(&over));
        assert_eq!(capped.acl.len(), MAX_ACL);
        assert!(
            capped.acl.iter().any(|e| e.pubkey == [0xA1; 32]),
            "the last entry stored is one of the ones kept"
        );
    }

    /// A snapshot is restored only while it and its keys are inside the horizon, measured on the wall clock because a
    /// monotonic instant restarts at a reboot.
    #[test]
    fn dedup_horizon_filter() {
        let _guard = crate::wall_clock::test_guard();
        crate::wall_clock::reset_for_test();
        const NOW: u32 = 1_767_323_045;

        let fresh = DedupRecord {
            version: RECORD_VERSION,
            taken_unix: NOW - 10,
            entries: alloc::vec![
                DedupEntryRecord {
                    key: 1,
                    age_secs: 5,
                    roles: DEDUP_ROLE_DISPATCH | DEDUP_ROLE_FORWARD,
                },
                DedupEntryRecord {
                    key: 2,
                    age_secs: DEDUP_HORIZON_SECS + 60,
                    roles: DEDUP_ROLE_FORWARD,
                },
            ],
        };

        // With the clock unset the ages cannot be measured, so no key is restored
        assert!(restorable_dedup(Some(&fresh)).is_empty());

        crate::engine::set_wall_clock_unix(NOW, ClockSource::Restored);
        let seated = restorable_dedup(Some(&fresh));
        assert_eq!(seated.len(), 1, "only the key inside the horizon");
        assert_eq!(seated[0].key, DedupKey(1));
        assert_eq!(
            seated[0].roles,
            SeenSet {
                dispatch: true,
                forward: true
            }
        );
        assert!(
            seated[0].age_ms >= 15_000,
            "the key's age includes the reboot's own delay on top of its stored age"
        );

        let stale = DedupRecord {
            taken_unix: NOW - DEDUP_HORIZON_SECS - 60,
            ..fresh
        };
        assert!(
            restorable_dedup(Some(&stale)).is_empty(),
            "past the horizon the whole snapshot goes, not just its oldest keys"
        );

        crate::wall_clock::reset_for_test();
    }
}
