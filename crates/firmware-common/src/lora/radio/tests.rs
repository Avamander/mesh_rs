//! Host tests of the radio loop's calibration seed, sniff arm and wait, and guard streak

use super::*;

/// A stored offset is where the next run's calibration starts, and only on the carrier it was
/// measured against. On any other carrier the loop starts again from centre.
#[test]
fn offset_matches_carrier() {
    const CARRIER: u32 = 869_525_000;
    const BW: u32 = 250_000;

    restore_freqcal(None);
    assert_eq!(calibration(CARRIER, BW).applied_hz(), 0);

    restore_freqcal(Some(crate::records::FreqCalRecord {
        version: crate::records::RECORD_VERSION,
        applied_hz: 1_200,
        base_hz: CARRIER,
    }));
    let cal = calibration(CARRIER, BW);
    assert_eq!(cal.applied_hz(), 1_200);
    assert_eq!(cal.freq_hz(), CARRIER + 1_200);
    assert_eq!(
        calibration(868_000_000, BW).applied_hz(),
        0,
        "a node retuned since it settled starts from centre"
    );

    // A record from a build with a wider bound is clamped to this build's bound
    restore_freqcal(Some(crate::records::FreqCalRecord {
        version: crate::records::RECORD_VERSION,
        applied_hz: 10_000_000,
        base_hz: CARRIER,
    }));
    assert!(calibration(CARRIER, BW).applied_hz() < 100_000);
    restore_freqcal(None);
}

/// Only SleepListen arms the sniff, and only when the preset's preamble yields a plan
#[test]
fn sniff_arm_modes() {
    let plan = SniffPlan {
        rx_us: 44_020,
        sleep_us: 31_768,
        cad_period_us: 43_544,
    };
    assert_eq!(sniff_arm(PowerMode::SleepListen, Some(plan)), Some(plan));
    assert_eq!(
        sniff_arm(PowerMode::SleepListen, None),
        None,
        "no plan falls back to the single-RX arm"
    );
    assert_eq!(sniff_arm(PowerMode::Full, Some(plan)), None);
    assert_eq!(sniff_arm(PowerMode::Battery, Some(plan)), None);
}

/// The wait wakes for a pending frame's retry window, never spins faster than the retry
/// floor, never outlasts the guard, and is skipped while a frame is queued with nothing
/// pending, since that frame is due now rather than on the next unrelated wake.
#[test]
fn sniff_wait_intervals() {
    assert_eq!(sniff_wait(false, 0, false, 5_000), Some(SNIFF_GUARD_MS));
    assert_eq!(
        sniff_wait(true, 0, false, 5_000),
        Some(SNIFF_RETRY_MS),
        "a budget-deferred frame retries at the floor, not hot"
    );
    assert_eq!(
        sniff_wait(true, 9_000, false, 5_000),
        Some(4_000),
        "a channel-held frame wakes at its jittered retry time"
    );
    assert_eq!(
        sniff_wait(true, u64::MAX, false, 5_000),
        Some(SNIFF_GUARD_MS),
        "a distant hold wakes at the guard"
    );
    assert_eq!(
        sniff_wait(false, 0, true, 5_000),
        None,
        "a queued frame skips the wait outright"
    );
    assert_eq!(
        sniff_wait(true, 9_000, true, 5_000),
        Some(4_000),
        "queued frames wait behind the pending frame's hold"
    );
}

/// A silent guard rearm builds the streak, and the limit-th one both escalates and clears it,
/// so the next rearm starts counting fresh rather than escalating on every one after.
#[test]
fn guard_streak_escalates() {
    let (s1, esc1) = sniff_guard_escalate(0);
    assert_eq!((s1, esc1), (1, false));
    let (s2, esc2) = sniff_guard_escalate(s1);
    assert_eq!((s2, esc2), (2, false));
    let (s3, esc3) = sniff_guard_escalate(s2);
    assert_eq!(
        (s3, esc3),
        (0, true),
        "the {SNIFF_GUARD_STREAK_LIMIT}th silent rearm escalates and resets"
    );
    let (s4, esc4) = sniff_guard_escalate(s3);
    assert_eq!((s4, esc4), (1, false), "the streak after escalation starts over");
}
