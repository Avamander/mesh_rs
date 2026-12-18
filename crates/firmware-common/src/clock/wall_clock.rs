//! Node wall clock derived from a Unix epoch base and monotonic uptime.
//! State is RAM-only and uses the build epoch until a source initializes it.

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_time::Instant;
use mesh_core::proto::meshcore::TimeTier;
use portable_atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};

/// Notifies checkpoint writers whenever the clock changes
static CLOCK_CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// A second clock-change notification, for a receiver task re-seeding a GNSS module's coarse clock.
/// Separate from [`CLOCK_CHANGED`] because an `embassy` `Signal` wakes only its one registered
/// waker, and that one is the checkpoint writer's, so a second consumer sharing it would race.
static CLOCK_CHANGED_AID: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Notifies a board's external RTC writer whenever a [`ClockSource::is_synced`] source sets the clock.
/// A third signal for the same single-waker reason as [`CLOCK_CHANGED_AID`].
static CLOCK_SYNCED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Unix time corresponding to monotonic uptime zero
static WALL_EPOCH_BASE: AtomicU32 = AtomicU32::new(0);

/// When this firmware was built, the lower bound for any clock reading on this node.
/// Zero until the engine records it.
static BUILD_EPOCH: AtomicU32 = AtomicU32::new(0);

/// Current [`ClockSource`] encoded as a `u8`
static CLOCK_SOURCE: AtomicU8 = AtomicU8::new(ClockSource::Unset as u8);

/// Set by `gps sync`, so the receiver's next time report is written whatever the drift
static GNSS_SYNC: AtomicBool = AtomicBool::new(false);

/// Set while the [`ClockSource::Ambient`] clock came from a GNSS receiver rather than a tower, so
/// aiding never sends a receiver its own time back. Cleared by every other write.
static AMBIENT_FROM_RECEIVER: AtomicBool = AtomicBool::new(false);

/// Clock source in increasing priority order
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum ClockSource {
    /// No source, reads use the build epoch
    Unset = 0,
    /// Entered manually on the device
    Manual = 1,
    /// Restored from a retained-RAM checkpoint
    Restored = 2,
    /// Obtained without local verification: a clock tower's reply over the mesh, or a GNSS
    /// receiver's decoded time before a fix.
    Ambient = 3,
    /// Set by a companion command or the Current Time Service
    App = 4,
    /// Synchronized over SNTP
    Network = 5,
    /// Received from a GNSS fix
    Gnss = 6,
}

impl ClockSource {
    /// Whether this source was obtained during the current boot
    #[must_use]
    pub fn is_fresh(self) -> bool {
        !matches!(self, ClockSource::Unset | ClockSource::Restored)
    }

    /// Whether this source is a user entry or a time reference.
    /// An external RTC is set from these sources only, never from a restored checkpoint, a mesh clock tower or a
    /// receiver's time before a fix.
    #[must_use]
    pub fn is_synced(self) -> bool {
        matches!(self, ClockSource::Manual | ClockSource::App | ClockSource::Network | ClockSource::Gnss)
    }

    /// Wire tier reported in a time reply for this source
    #[must_use]
    pub fn tier(self) -> TimeTier {
        match self {
            ClockSource::Unset => TimeTier::Unset,
            ClockSource::Manual => TimeTier::Manual,
            ClockSource::Restored => TimeTier::Restored,
            // The tier below every primary source, which a requester never takes a time from
            ClockSource::Ambient => TimeTier::Mesh,
            ClockSource::App => TimeTier::App,
            ClockSource::Network => TimeTier::Network,
            ClockSource::Gnss => TimeTier::Gnss,
        }
    }
}

/// Minimum drift corrected when the current source reports again
pub const STEP_THRESHOLD_SECS: u32 = 5;

/// Result of applying a clock-source update
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Correction {
    /// A higher-priority source initialized the clock
    Seed,
    /// The current source corrected drift beyond the threshold
    Step,
    /// No change was required or permitted
    Hold,
}

#[must_use]
pub fn clock_source() -> ClockSource {
    match CLOCK_SOURCE.load(Ordering::Relaxed) {
        1 => ClockSource::Manual,
        2 => ClockSource::Restored,
        3 => ClockSource::Ambient,
        4 => ClockSource::App,
        5 => ClockSource::Network,
        6 => ClockSource::Gnss,
        _ => ClockSource::Unset,
    }
}

/// Seconds since boot, saturating rather than wrapping at the 136-year mark
pub fn uptime_secs() -> u32 {
    u32::try_from(Instant::now().as_secs()).unwrap_or(u32::MAX)
}

/// Apply `now_unix` according to `source` priority.
/// A higher-priority source replaces a lower one,
/// and the current source corrects drift only past [`STEP_THRESHOLD_SECS`],
/// or at any drift on the first receiver report after [`request_gnss_sync`].
pub fn claim(now_unix: u32, source: ClockSource) -> Correction {
    let held = clock_source();
    let forced = source == ClockSource::Gnss && GNSS_SYNC.swap(false, Ordering::Relaxed);
    let decision = if source > held {
        Correction::Seed
    } else if forced
        || (source == held && seeded_wall_clock_unix().is_none_or(|now| now.abs_diff(now_unix) > STEP_THRESHOLD_SECS))
    {
        Correction::Step
    } else {
        Correction::Hold
    };
    if decision != Correction::Hold {
        write(now_unix, source);
    }
    decision
}

/// Claim a GNSS receiver's decoded time before a fix as [`ClockSource::Ambient`], marked as the
/// receiver's own so aiding leaves it out.
/// A time before this firmware's build is a receiver's lost clock, whatever validity it reports,
/// so it is never claimed.
pub fn claim_receiver_time(now_unix: u32) -> Correction {
    if build_epoch().is_some_and(|build| now_unix < build) {
        return Correction::Hold;
    }
    let decision = claim(now_unix, ClockSource::Ambient);
    if decision != Correction::Hold {
        AMBIENT_FROM_RECEIVER.store(true, Ordering::Relaxed);
    }
    decision
}

/// Have the receiver's next time report set the clock even inside [`STEP_THRESHOLD_SECS`]
pub fn request_gnss_sync() {
    GNSS_SYNC.store(true, Ordering::Relaxed);
}

/// Whether a [`request_gnss_sync`] still waits for the receiver's next time report
#[must_use]
pub fn gnss_sync_pending() -> bool {
    GNSS_SYNC.load(Ordering::Relaxed)
}

/// Set the wall clock without applying source-priority rules
pub fn set_wall_clock_unix(now_unix: u32, source: ClockSource) {
    write(now_unix, source);
}

fn write(now_unix: u32, source: ClockSource) {
    WALL_EPOCH_BASE.store(now_unix.saturating_sub(uptime_secs()), Ordering::Relaxed);
    CLOCK_SOURCE.store(source as u8, Ordering::Relaxed);
    AMBIENT_FROM_RECEIVER.store(false, Ordering::Relaxed);
    CLOCK_CHANGED.signal(());
    CLOCK_CHANGED_AID.signal(());
    if source.is_synced() {
        CLOCK_SYNCED.signal(());
    }
}

/// Wait until the wall clock changes
pub fn wait_clock_changed() -> impl Future<Output = ()> {
    CLOCK_CHANGED.wait()
}

/// Wait until the wall clock changes, for a GNSS receiver task re-seeding its coarse time.
/// A separate channel from [`wait_clock_changed`], which the checkpoint writer waits on.
pub fn wait_clock_changed_aid() -> impl Future<Output = ()> {
    CLOCK_CHANGED_AID.wait()
}

/// Wait until a [`ClockSource::is_synced`] source sets the wall clock, for a board's external RTC writer
pub fn wait_clock_synced() -> impl Future<Output = ()> {
    CLOCK_SYNCED.wait()
}

/// Record when this firmware was built, as the settings are restored and as the engine starts
pub fn note_build_epoch(epoch: u32) {
    BUILD_EPOCH.store(epoch, Ordering::Relaxed);
}

/// When this firmware was built, or `None` before [`note_build_epoch`]
#[must_use]
pub fn build_epoch() -> Option<u32> {
    Some(BUILD_EPOCH.load(Ordering::Relaxed)).filter(|&epoch| epoch != 0)
}

/// The Unix time at uptime zero, the build epoch while no source has set the clock
pub(crate) fn wall_epoch_base(build_epoch: u32) -> u32 {
    match clock_source() {
        ClockSource::Unset => build_epoch,
        _ => WALL_EPOCH_BASE.load(Ordering::Relaxed),
    }
}

/// The current Unix time from the active base, or from the build epoch while unset
#[must_use]
pub fn wall_clock_unix(build_epoch: u32) -> u32 {
    wall_epoch_base(build_epoch).saturating_add(uptime_secs())
}

/// The current Unix time, or `None` before a source initializes the clock
#[must_use]
pub fn seeded_wall_clock_unix() -> Option<u32> {
    match clock_source() {
        ClockSource::Unset => None,
        _ => Some(WALL_EPOCH_BASE.load(Ordering::Relaxed).saturating_add(uptime_secs())),
    }
}

/// Return the current Unix time for GNSS coarse-time aiding, or `None` when unseeded or when the
/// active clock already came from the GNSS receiver.
/// Time obtained from a mesh clock tower is still returned.
#[must_use]
pub fn aiding_clock_unix() -> Option<u32> {
    match clock_source() {
        ClockSource::Unset | ClockSource::Gnss => None,
        ClockSource::Ambient if AMBIENT_FROM_RECEIVER.load(Ordering::Relaxed) => None,
        _ => seeded_wall_clock_unix(),
    }
}

/// Serializes tests that share the process-global clock state
#[cfg(any(test, feature = "test-support"))]
static TEST_LOCKED: portable_atomic::AtomicBool = portable_atomic::AtomicBool::new(false);

#[cfg(any(test, feature = "test-support"))]
pub struct TestGuard;

#[cfg(any(test, feature = "test-support"))]
impl Drop for TestGuard {
    fn drop(&mut self) {
        TEST_LOCKED.store(false, Ordering::Release);
    }
}

/// Acquire the shared no-std test lock
#[cfg(any(test, feature = "test-support"))]
pub fn test_guard() -> TestGuard {
    while TEST_LOCKED
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    TestGuard
}

#[cfg(any(test, feature = "test-support"))]
pub fn reset_for_test() {
    WALL_EPOCH_BASE.store(0, Ordering::Relaxed);
    CLOCK_SOURCE.store(ClockSource::Unset as u8, Ordering::Relaxed);
    GNSS_SYNC.store(false, Ordering::Relaxed);
    AMBIENT_FROM_RECEIVER.store(false, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reset() {
        reset_for_test();
    }

    /// 2026-01-02T03:04:05Z, away from epoch boundaries
    const NOW: u32 = 1_767_323_045;
    /// A value well beyond the correction threshold
    const ELSEWHERE: u32 = NOW + 3_600;
    const BUILD: u32 = 1_500_000_000;

    /// Whether the clock is within scheduling tolerance of `epoch`
    fn reads(epoch: u32) -> bool {
        seeded_wall_clock_unix().is_some_and(|now| (epoch..=epoch + 2).contains(&now))
    }

    /// Set initial clock state without source-priority checks
    fn holding(source: ClockSource, epoch: u32) {
        reset();
        if source != ClockSource::Unset {
            set_wall_clock_unix(epoch, source);
        }
    }

    /// An uninitialized clock reports no seeded time and uses the build epoch fallback
    #[test]
    fn unset_clock_fallback() {
        let _guard = test_guard();
        reset();
        assert_eq!(clock_source(), ClockSource::Unset);
        assert_eq!(seeded_wall_clock_unix(), None);
        // The fallback counts real uptime, which earlier tests in this binary have already advanced
        let before = uptime_secs();
        let fallback = wall_clock_unix(BUILD);
        let after = uptime_secs();
        assert!(
            (BUILD + before..=BUILD + after).contains(&fallback),
            "an unclaimed clock counts uptime from the build epoch, got {fallback}"
        );
    }

    /// Higher-priority sources replace lower ones, and an equal source corrects drift past the step
    #[test]
    fn claim_corrections() {
        let _guard = test_guard();
        let step = STEP_THRESHOLD_SECS;
        // Initial state, offered update, expected result, and final state
        let table = [
            (
                (ClockSource::Unset, 0),
                (ClockSource::Manual, NOW),
                Correction::Seed,
                (ClockSource::Manual, NOW),
            ),
            (
                (ClockSource::Manual, NOW),
                (ClockSource::Restored, ELSEWHERE),
                Correction::Seed,
                (ClockSource::Restored, ELSEWHERE),
            ),
            (
                (ClockSource::Restored, NOW),
                (ClockSource::App, ELSEWHERE),
                Correction::Seed,
                (ClockSource::App, ELSEWHERE),
            ),
            (
                (ClockSource::App, NOW),
                (ClockSource::Network, ELSEWHERE),
                Correction::Seed,
                (ClockSource::Network, ELSEWHERE),
            ),
            (
                (ClockSource::Network, NOW),
                (ClockSource::Gnss, ELSEWHERE),
                Correction::Seed,
                (ClockSource::Gnss, ELSEWHERE),
            ),
            // Lower-priority claims do not replace the active source
            (
                (ClockSource::Gnss, NOW),
                (ClockSource::Network, ELSEWHERE),
                Correction::Hold,
                (ClockSource::Gnss, NOW),
            ),
            (
                (ClockSource::Restored, NOW),
                (ClockSource::Manual, ELSEWHERE),
                Correction::Hold,
                (ClockSource::Restored, NOW),
            ),
            // The active source corrects drift in either direction
            (
                (ClockSource::Network, NOW),
                (ClockSource::Network, NOW + step + 1),
                Correction::Step,
                (ClockSource::Network, NOW + step + 1),
            ),
            (
                (ClockSource::Network, NOW),
                (ClockSource::Network, NOW - step - 1),
                Correction::Step,
                (ClockSource::Network, NOW - step - 1),
            ),
            // Drift at or below the threshold is ignored
            (
                (ClockSource::Network, NOW),
                (ClockSource::Network, NOW + step),
                Correction::Hold,
                (ClockSource::Network, NOW),
            ),
            (
                (ClockSource::Gnss, NOW),
                (ClockSource::Gnss, NOW),
                Correction::Hold,
                (ClockSource::Gnss, NOW),
            ),
        ];

        for (i, ((held, at), (writer, offered), want, (after, epoch))) in table.into_iter().enumerate() {
            holding(held, at);
            // Ignore the setup write when checking notifications
            CLOCK_CHANGED.reset();
            let decision = claim(offered, writer);
            assert_eq!(decision, want, "row {i}: {writer:?} offering {offered} to {held:?}");
            assert_eq!(clock_source(), after, "row {i}: clock source");
            assert!(
                reads(epoch),
                "row {i}: clock reads {:?}, expected {epoch}",
                seeded_wall_clock_unix()
            );
            // Notify checkpoint writers only when the clock changes
            assert_eq!(
                CLOCK_CHANGED.signaled(),
                decision != Correction::Hold,
                "row {i}: the change signal fires iff the clock moved"
            );
        }
    }

    /// Unconditional writes bypass source priority for explicit user corrections
    #[test]
    fn manual_overrides_gnss() {
        let _guard = test_guard();
        holding(ClockSource::Gnss, NOW);
        set_wall_clock_unix(ELSEWHERE, ClockSource::Manual);
        assert_eq!(clock_source(), ClockSource::Manual);
        assert!(reads(ELSEWHERE));
    }
}

// The retained-RAM checkpoint that keeps this clock across resets, a board-agnostic 8-byte record

/// Magic bytes gating a restore, where a mismatch (or layout change) is treated as a cold boot
pub const MAGIC: [u8; 2] = *b"TK";

/// Size in bytes: magic (2) + warm boots (2) + epoch (4)
pub const LEN: usize = 8;

/// A wall-clock checkpoint, with the epoch 4-aligned so updates are atomic and need no checksum
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    /// Warm boots since the last cold start (a magic mismatch restarts at 0)
    pub warm_boots: u16,
    /// Unix seconds when the checkpoint was written
    pub epoch: u32,
}

impl Checkpoint {
    /// Encodes to bytes: `T K | warm_boots LE | epoch LE`
    #[must_use]
    pub fn encode(&self) -> [u8; LEN] {
        let mut out = [0u8; LEN];
        out[0..2].copy_from_slice(&MAGIC);
        out[2..4].copy_from_slice(&self.warm_boots.to_le_bytes());
        out[4..8].copy_from_slice(&self.epoch.to_le_bytes());
        out
    }

    /// Decodes a record, or `None` on a magic mismatch
    #[must_use]
    pub fn decode(bytes: &[u8; LEN]) -> Option<Checkpoint> {
        if bytes[0..2] != MAGIC {
            return None;
        }
        Some(Checkpoint {
            warm_boots: u16::from_le_bytes([bytes[2], bytes[3]]),
            epoch: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        })
    }

    /// True if the checkpoint is strictly newer than the build epoch
    #[must_use]
    pub fn is_fresher_than(&self, build_epoch: u32) -> bool {
        self.epoch > build_epoch
    }
}

/// Boot decision: the warm boot count to keep and the epoch to restore (if any)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootDecision {
    pub warm_boots: u16,
    pub restore_epoch: Option<u32>,
}

/// Derives the boot decision. Cold boots restart the counter and restore nothing.
/// Warm boots increment the counter and restore the time if it beats the build epoch.
#[must_use]
pub fn boot_decision(loaded: Option<Checkpoint>, build_epoch: u32) -> BootDecision {
    BootDecision {
        warm_boots: loaded.map_or(0, |cp| cp.warm_boots.saturating_add(1)),
        restore_epoch: loaded.filter(|cp| cp.is_fresher_than(build_epoch)).map(|cp| cp.epoch),
    }
}

#[cfg(test)]
mod checkpoint_tests {
    use super::{BootDecision, Checkpoint, LEN, boot_decision};

    #[test]
    fn byte_layout() {
        let bytes = Checkpoint {
            warm_boots: 0x0201,
            epoch: 0x0A0B_0C0D,
        }
        .encode();
        assert_eq!(&bytes[0..2], b"TK", "magic leads the record");
        assert_eq!(&bytes[2..4], &[0x01, 0x02], "warm_boots is little-endian");
        assert_eq!(
            &bytes[4..8],
            &[0x0D, 0x0C, 0x0B, 0x0A],
            "epoch is little-endian at offset 4"
        );
    }

    /// Covers cold-boot garbage and a magic bit flip
    #[test]
    fn missing_magic_rejected() {
        assert_eq!(Checkpoint::decode(&[0x00; LEN]), None);
        assert_eq!(Checkpoint::decode(&[0xFF; LEN]), None);

        let mut bytes = Checkpoint {
            warm_boots: 3,
            epoch: 1_781_000_000,
        }
        .encode();
        bytes[1] ^= 0x01;
        assert_eq!(Checkpoint::decode(&bytes), None);
    }

    const BUILD: u32 = 1_781_000_000;

    #[test]
    fn checkpoint_restore() {
        for (what, loaded, want) in [
            ("no record at all", None, (0, None)),
            ("a time past the build", Some((4, BUILD + 30)), (5, Some(BUILD + 30))),
            ("a time equal to the build", Some((0, BUILD)), (1, None)),
            ("a time older than the build", Some((0, BUILD - 1)), (1, None)),
            (
                "a count at its ceiling",
                Some((u16::MAX, BUILD + 1)),
                (u16::MAX, Some(BUILD + 1)),
            ),
        ] {
            let loaded = loaded.map(|(warm_boots, epoch)| Checkpoint { warm_boots, epoch });
            let (warm_boots, restore_epoch) = want;
            assert_eq!(
                boot_decision(loaded, BUILD),
                BootDecision {
                    warm_boots,
                    restore_epoch,
                },
                "{what}"
            );
        }
    }
}
