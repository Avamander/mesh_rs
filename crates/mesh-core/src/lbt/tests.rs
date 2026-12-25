use super::*;

fn obs(rssi_dbm: Option<i16>, preamble: bool) -> WindowObs {
    WindowObs {
        rssi_dbm,
        preamble_without_packet: preamble,
    }
}

/// Mode None gates nothing: a loud window, a preamble, even a stale CAD result all read Clear
#[test]
fn none_mode_gates_nothing() {
    let mut gate = LbtGate::new();
    gate.note_cad(true);
    gate.note_window(obs(Some(-40), true), LbtMode::None, -90);
    assert_eq!(gate.allow_tx(0), LbtDecision::Clear);
    assert_eq!(gate.busy_reasons(), (false, false, false));
}

/// Rssi mode: busy strictly above the absolute threshold, clear at/below it or with no sample
#[test]
fn rssi_threshold() {
    let threshold = -90;
    for (rssi, expect_busy, why) in [
        (Some(-80), true, "above the threshold is busy"),
        (Some(-90), false, "at the threshold is clear"),
        (Some(-100), false, "below the threshold is clear"),
        (None, false, "no sample fails open"),
    ] {
        let mut gate = LbtGate::new();
        gate.note_window(obs(rssi, false), LbtMode::Rssi, threshold);
        let decision = gate.allow_tx(0);
        assert_eq!(
            decision,
            if expect_busy {
                LbtDecision::Busy
            } else {
                LbtDecision::Clear
            },
            "{why}"
        );
    }
}

/// The busy result holds a frame per observation and clears the moment a window reads quiet
#[test]
fn busy_per_observation() {
    let mut gate = LbtGate::new();
    gate.note_window(obs(Some(-80), false), LbtMode::Rssi, -90);
    assert_eq!(gate.allow_tx(0), LbtDecision::Busy);
    assert_eq!(gate.busy_reasons(), (true, false, false));
    gate.note_window(obs(Some(-115), true), LbtMode::Rssi, -90);
    assert_eq!(gate.allow_tx(100), LbtDecision::Busy, "preamble alone is busy");
    assert_eq!(gate.busy_reasons(), (false, true, false));
    gate.note_window(obs(Some(-115), false), LbtMode::Rssi, -90);
    assert_eq!(gate.allow_tx(200), LbtDecision::Clear);
}

/// A CAD busy result holds the frame, and the next window supersedes it as fresher evidence
#[test]
fn cad_busy_until_next_window() {
    let mut gate = LbtGate::new();
    gate.note_window(obs(None, false), LbtMode::Cad, -90);
    gate.note_cad(true);
    assert_eq!(gate.allow_tx(0), LbtDecision::Busy);
    assert_eq!(gate.busy_reasons(), (false, false, true));
    gate.note_window(obs(None, false), LbtMode::Cad, -90);
    assert_eq!(gate.allow_tx(100), LbtDecision::Clear, "quiet window supersedes");
}

/// Preamble-without-packet is busy evidence in Cad mode too, whichever probe the mode runs
#[test]
fn preamble_gates_in_cad_mode() {
    let mut gate = LbtGate::new();
    gate.note_window(obs(Some(-40), true), LbtMode::Cad, -90);
    assert_eq!(gate.allow_tx(0), LbtDecision::Busy);
    assert_eq!(
        gate.busy_reasons(),
        (false, true, false),
        "preamble, not the loud sample: Cad mode ignores RSSI"
    );
}

/// A clear CAD alone does not lift preamble evidence.
/// Expiry lifts it and leaves the CAD result in force.
#[test]
fn expired_preamble_releases() {
    let mut gate = LbtGate::new();
    gate.note_window(obs(None, true), LbtMode::Cad, -90);
    gate.note_cad(false);
    assert_eq!(gate.allow_tx(0), LbtDecision::Busy);
    gate.expire_preamble();
    gate.note_cad(false);
    assert_eq!(gate.allow_tx(200), LbtDecision::Clear);

    gate.note_window(obs(None, true), LbtMode::Cad, -90);
    gate.expire_preamble();
    gate.note_cad(true);
    assert_eq!(gate.allow_tx(400), LbtDecision::Busy, "a busy CAD still holds");
}

/// A persistent busy channel must not block transmission: at the timeout the gate re-initialises
/// the receiver and clears its busy state, a subsequent busy timeout forces transmission, and the
/// timer resets.
#[test]
fn persistent_busy_forces() {
    let rssi: fn(&mut LbtGate) = |gate| gate.note_window(obs(Some(-60), false), LbtMode::Rssi, -90);
    let cad: fn(&mut LbtGate) = |gate| gate.note_cad(true);

    for (label, feed) in [("a loud rssi window", rssi), ("a busy cad verdict", cad)] {
        let mut gate = LbtGate::new();
        feed(&mut gate);
        assert_eq!(gate.allow_tx(0), LbtDecision::Busy, "{label}");
        feed(&mut gate);
        assert_eq!(gate.allow_tx(LBT_FORCE_AFTER_MS - 1), LbtDecision::Busy, "{label}");
        feed(&mut gate);
        assert_eq!(gate.allow_tx(LBT_FORCE_AFTER_MS), LbtDecision::Recover, "{label}");
        assert_eq!(
            gate.busy_reasons(),
            (false, false, false),
            "{label}: the recovery drops the evidence the wedged receiver produced"
        );
        feed(&mut gate);
        assert_eq!(gate.allow_tx(LBT_FORCE_AFTER_MS + 100), LbtDecision::Forced, "{label}");
        feed(&mut gate);
        assert_eq!(
            gate.allow_tx(LBT_FORCE_AFTER_MS + 200),
            LbtDecision::Busy,
            "{label}: scheduled again"
        );
    }
}

/// A recovery whose fresh receiver reads clear clears at once, and the force clock starts over
#[test]
fn quiet_recovery_clears() {
    let mut gate = LbtGate::new();
    gate.note_cad(true);
    assert_eq!(gate.allow_tx(0), LbtDecision::Busy);
    assert_eq!(gate.allow_tx(LBT_FORCE_AFTER_MS), LbtDecision::Recover);
    gate.note_cad(false);
    assert_eq!(gate.allow_tx(LBT_FORCE_AFTER_MS + 100), LbtDecision::Clear);
    gate.note_cad(true);
    assert_eq!(
        gate.allow_tx(2 * LBT_FORCE_AFTER_MS),
        LbtDecision::Busy,
        "the clock restarted at the Clear decision"
    );
}

/// Persistent CAD-busy reaches the same cap: one shared clock, one recovery, one forced send
#[test]
fn persistent_cad_busy_cap() {
    let mut gate = LbtGate::new();
    gate.note_cad(true);
    assert_eq!(gate.allow_tx(0), LbtDecision::Busy);
    gate.note_cad(true);
    assert_eq!(gate.allow_tx(LBT_FORCE_AFTER_MS - 1), LbtDecision::Busy);
    gate.note_cad(true);
    assert_eq!(gate.allow_tx(LBT_FORCE_AFTER_MS), LbtDecision::Recover);
    gate.note_cad(true);
    assert_eq!(gate.allow_tx(LBT_FORCE_AFTER_MS + 100), LbtDecision::Forced);
    gate.note_cad(true);
    assert_eq!(
        gate.allow_tx(LBT_FORCE_AFTER_MS + 200),
        LbtDecision::Busy,
        "scheduled again"
    );
}

/// A pre-retune busy can't force a frame
#[test]
fn reset_clears_evidence() {
    let mut gate = LbtGate::new();
    gate.note_cad(true);
    assert_eq!(gate.allow_tx(0), LbtDecision::Busy);
    gate.reset();
    assert_eq!(gate.allow_tx(1), LbtDecision::Clear);
    assert_eq!(gate.busy_reasons(), (false, false, false));
    gate.note_cad(true);
    assert_eq!(
        gate.allow_tx(LBT_FORCE_AFTER_MS),
        LbtDecision::Busy,
        "the force clock restarted at the reset, not before it"
    );
}

fn feed(cad: &mut AmbientCad, busy: bool, n: usize) {
    for _ in 0..n {
        let _ = cad.note_ambient_probe(busy, true);
    }
}

/// Enough busy probes desensitize a step before the window fills, and the window resets after
#[test]
fn noisy_window_raises_once() {
    let mut cad = AmbientCad::new();
    feed(&mut cad, true, CAD_BUSY_RAISE as usize);
    assert_eq!(cad.offset(), 1);
    // One short of another raise, which holds only if the prior window's hits were cleared
    feed(&mut cad, true, CAD_BUSY_RAISE as usize - 1);
    assert_eq!(cad.offset(), 1);
}

/// A middling window (neither busy nor quiet) holds the offset but still resets
#[test]
fn middling_window_holds_offset() {
    let mut cad = AmbientCad::new();
    feed(&mut cad, true, CAD_BUSY_RAISE as usize);
    let middling = CAD_QUIET_LOWER as usize + 1;
    feed(&mut cad, true, middling);
    feed(&mut cad, false, CAD_WINDOW as usize - middling);
    assert_eq!(cad.offset(), 1);
    // The next window starts clean: a lone busy probe is nowhere near a raise
    feed(&mut cad, true, 1);
    assert_eq!(cad.offset(), 1);
}

/// A step at the ceiling or floor reports nothing
#[test]
fn pinned_step_reports_nothing() {
    let mut cad = AmbientCad::new();
    // The raise lands on the probe that reaches the busy threshold
    feed(&mut cad, true, CAD_BUSY_RAISE as usize - 1);
    assert_eq!(cad.note_ambient_probe(true, true), Some(CadTune::Desensitized));
    // The lower lands on the probe that fills a quiet window
    feed(&mut cad, false, CAD_WINDOW as usize - 1);
    assert_eq!(cad.note_ambient_probe(false, true), Some(CadTune::Sensitized));
    // Floored: the same quiet window resolves with nothing to report
    feed(&mut cad, false, CAD_WINDOW as usize - 1);
    assert_eq!(cad.note_ambient_probe(false, true), None);
    for _ in 0..CAD_MAX_OFFSET {
        feed(&mut cad, true, CAD_BUSY_RAISE as usize);
    }
    assert_eq!(cad.offset(), CAD_MAX_OFFSET);
    // Ceilinged: a noisy window resolves with nothing to report either
    feed(&mut cad, true, CAD_BUSY_RAISE as usize - 1);
    assert_eq!(cad.note_ambient_probe(true, true), None);
}

/// An idle probe runs only in Cad mode, only while no frame is queued, and only on the cadence.
/// All three conditions must hold, and [`AmbientCad::stamp`] resets the timer.
#[test]
fn idle_probe_conditions() {
    let mut cad = AmbientCad::new();
    for (mode, idle, now, want, why) in [
        (LbtMode::Cad, true, CAD_PROBE_INTERVAL_MS, true, "all three"),
        (LbtMode::None, true, CAD_PROBE_INTERVAL_MS, false, "mode off"),
        (LbtMode::Rssi, true, CAD_PROBE_INTERVAL_MS, false, "other mode"),
        (LbtMode::Cad, false, CAD_PROBE_INTERVAL_MS, false, "busy tx"),
        (LbtMode::Cad, true, CAD_PROBE_INTERVAL_MS - 1, false, "early"),
    ] {
        assert_eq!(cad.probe_due(mode, idle, now), want, "{why}");
    }

    cad.stamp(10_000);
    for (now, want, why) in [
        (10_000 + CAD_PROBE_INTERVAL_MS - 1, false, "early again"),
        (10_000 + CAD_PROBE_INTERVAL_MS, true, "an interval past the stamp"),
    ] {
        assert_eq!(cad.probe_due(LbtMode::Cad, true, now), want, "{why}");
    }
}

/// A consult counts as this interval's probe: it stamps the cadence, so a burst adds one sample
#[test]
fn consult_replaces_due_probe() {
    let mut cad = AmbientCad::new();
    assert!(cad.probe_due(LbtMode::Cad, true, CAD_PROBE_INTERVAL_MS));
    assert_eq!(cad.note_consult(true, CAD_PROBE_INTERVAL_MS, true), None);
    assert!(
        !cad.probe_due(LbtMode::Cad, true, CAD_PROBE_INTERVAL_MS),
        "the consult replaces the idle probe for this interval"
    );

    // A burst of consults inside one interval contributes exactly the one sample
    for _ in 0..50 {
        assert_eq!(cad.note_consult(true, CAD_PROBE_INTERVAL_MS + 1, true), None);
    }
    // The raise then takes the full CAD_BUSY_RAISE intervals
    let mut at = CAD_PROBE_INTERVAL_MS;
    for _ in 0..(CAD_BUSY_RAISE - 2) {
        at += CAD_PROBE_INTERVAL_MS;
        assert_eq!(cad.note_consult(true, at, true), None);
    }
    at += CAD_PROBE_INTERVAL_MS;
    assert_eq!(
        cad.note_consult(true, at, true),
        Some(CadTune::Desensitized),
        "the tenth busy sample, one per interval, raises the offset"
    );
}

/// A retune clears the offset (the base detPeak derives from the spreading factor, so an offset
/// kept from the old channel would desensitize CAD on a new channel), while a window restart preserves it.
/// Either way the part-filled window is dropped and the next probe falls due at once.
#[test]
fn retune_clears_offset() {
    let reset: fn(&mut AmbientCad) = |cad| cad.reset();
    let restart: fn(&mut AmbientCad) = |cad| cad.restart_window();

    for (label, op, want_offset) in [("a retune", reset, 0), ("a regime change", restart, 1)] {
        let mut cad = AmbientCad::new();
        feed(&mut cad, true, CAD_BUSY_RAISE as usize);
        feed(&mut cad, true, CAD_BUSY_RAISE as usize - 1); // a part-filled second window
        cad.stamp(50_000);
        assert_eq!(cad.offset(), 1, "{label}");
        assert!(!cad.due(50_000), "{label}");

        op(&mut cad);
        assert_eq!(cad.offset(), want_offset, "{label}");
        assert!(cad.due(50_000), "{label}: the next probe falls due at once");

        // One more busy probe is nowhere near a raise, so the part-filled window is dropped too
        feed(&mut cad, true, 1);
        assert_eq!(cad.offset(), want_offset, "{label}");
    }
}

/// Clearing the busy clock after a clean neighbor RX prevents voluntary deferrals from forcing a transmit
#[test]
fn lbt_gate_clear_busy_clock_prevents_forced_tx() {
    let mut gate = LbtGate::new();
    gate.note_cad(true);
    assert_eq!(gate.allow_tx(0), LbtDecision::Busy);
    gate.clear_busy_clock();
    gate.note_cad(true);
    assert_eq!(gate.allow_tx(LBT_FORCE_AFTER_MS), LbtDecision::Busy);
    assert_eq!(gate.allow_tx(2 * LBT_FORCE_AFTER_MS - 1), LbtDecision::Busy);
    assert_eq!(gate.allow_tx(2 * LBT_FORCE_AFTER_MS), LbtDecision::Recover);
}

/// High ambient channel utilization suppresses CAD desensitization on both idle probes and consults
#[test]
fn ambient_cad_skips_desensitize_on_probe_and_consult_when_disallowed() {
    let mut cad = AmbientCad::new();
    for _ in 0..CAD_BUSY_RAISE {
        assert_eq!(cad.note_ambient_probe(true, false), None);
    }
    assert_eq!(cad.offset(), 0);
    assert_eq!(cad.window(), (0, 0));

    let mut at = CAD_PROBE_INTERVAL_MS;
    for _ in 0..CAD_BUSY_RAISE {
        assert_eq!(cad.note_consult(true, at, false), None);
        at += CAD_PROBE_INTERVAL_MS;
    }
    assert_eq!(cad.offset(), 0);

    // Lowering still operates on quiet windows even when desensitizing is gated off
    feed(&mut cad, true, CAD_BUSY_RAISE as usize);
    assert_eq!(cad.offset(), 1);
    for _ in 0..(CAD_WINDOW - 1) {
        assert_eq!(cad.note_ambient_probe(false, false), None);
    }
    assert_eq!(cad.note_ambient_probe(false, false), Some(CadTune::Sensitized));
    assert_eq!(cad.offset(), 0);
}
