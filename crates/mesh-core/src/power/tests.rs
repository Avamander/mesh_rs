use super::*;

const IDLE_NEVER: Idle = Idle {
    secs: 0,
    after_secs: Some(DEFAULT_SLEEP_LISTEN_SECS),
};
const IDLE_LONG: Idle = Idle {
    secs: DEFAULT_SLEEP_LISTEN_SECS.get(),
    after_secs: Some(DEFAULT_SLEEP_LISTEN_SECS),
};

const IDLE_FOREVER: Idle = Idle {
    secs: u32::MAX,
    after_secs: NonZeroU32::new(1),
};

/// Policy x supply x idle, including a board that cannot sense its supply and never degrades
#[test]
fn policy_table() {
    use PowerMode::{Battery as BatteryMode, Full, SleepListen as Sleep};
    use PowerPolicy::{AlwaysFull, Auto, Battery as BatteryPolicy, SleepListen as SleepPolicy};
    use PowerSource::{Battery as OnCell, Charging, Plugged, Unknown};

    let cases = [
        (Auto, Plugged, IDLE_LONG, Full),
        (Auto, Charging, IDLE_LONG, Full),
        (Auto, Unknown, IDLE_LONG, Full),
        (Auto, Unknown, IDLE_FOREVER, Full),
        (Auto, OnCell, IDLE_NEVER, BatteryMode),
        (Auto, OnCell, IDLE_LONG, Sleep),
        (AlwaysFull, OnCell, IDLE_LONG, Full),
        (BatteryPolicy, Plugged, IDLE_NEVER, BatteryMode),
        (SleepPolicy, Plugged, IDLE_NEVER, Sleep),
    ];
    for (policy, source, idle, want) in cases {
        assert_eq!(
            effective_mode(policy, source, idle, SocFloor::Clear),
            want,
            "{policy:?} on {source:?} after {}s idle",
            idle.secs
        );
    }
}

/// Engaging is immediate, release waits for the margin, and a sleep-margin recovery relaxes one
/// level.
#[test]
fn soc_floor_hysteresis() {
    let mut floor = SocFloor::Clear;
    assert!(!floor.update(50), "a healthy cell moves nothing");
    assert!(floor.update(9), "below ten floors battery");
    assert_eq!(floor, SocFloor::Battery);
    assert!(!floor.update(12), "recovered but inside the margin holds");
    assert!(floor.update(13), "past the margin releases");
    assert_eq!(floor, SocFloor::Clear);
    assert!(floor.update(4), "below five floors sleep-listen outright");
    assert_eq!(floor, SocFloor::SleepListen);
    assert!(!floor.update(7), "inside the sleep margin holds");
    assert!(floor.update(8), "past it relaxes one level");
    assert_eq!(floor, SocFloor::Battery);
    assert!(floor.update(2), "a collapse re-floors sleep-listen");
    assert_eq!(floor, SocFloor::SleepListen);
    assert!(floor.update(100));
    assert_eq!(floor, SocFloor::Clear);
}

/// The floor caps every policy, never lifts a deeper saving mode, and applies only on the cell
#[test]
fn soc_floor_battery_only() {
    use PowerSource::{Battery as OnCell, Charging, Plugged, Unknown};

    let cases = [
        (PowerPolicy::AlwaysFull, OnCell, SocFloor::Battery, PowerMode::Battery),
        (
            PowerPolicy::AlwaysFull,
            OnCell,
            SocFloor::SleepListen,
            PowerMode::SleepListen,
        ),
        (PowerPolicy::Auto, OnCell, SocFloor::Battery, PowerMode::Battery),
        (
            PowerPolicy::SleepListen,
            OnCell,
            SocFloor::Battery,
            PowerMode::SleepListen,
        ),
        (PowerPolicy::AlwaysFull, Plugged, SocFloor::SleepListen, PowerMode::Full),
        (
            PowerPolicy::AlwaysFull,
            Charging,
            SocFloor::SleepListen,
            PowerMode::Full,
        ),
        (PowerPolicy::Auto, Unknown, SocFloor::SleepListen, PowerMode::Full),
    ];
    for (policy, source, floor, want) in cases {
        assert_eq!(
            effective_mode(policy, source, IDLE_NEVER, floor),
            want,
            "{policy:?} on {source:?} floored {floor:?}"
        );
    }
}

#[test]
fn idle_threshold_inclusive() {
    let at = |secs, after_secs| {
        Idle {
            secs,
            after_secs: NonZeroU32::new(after_secs),
        }
        .reached()
    };
    assert!(!at(299, 300), "one second short still counts as active");
    assert!(at(300, 300), "the threshold itself fires");
    assert!(at(u32::MAX, 300));
    assert!(!at(u32::MAX, 0), "zero means never sleep-listen");
}

/// The loop only arms a timer when the clock alone can still move the mode
#[test]
fn idle_countdown_armed() {
    let cell = PowerSource::Battery;
    assert_eq!(
        idle_countdown_secs(
            PowerPolicy::Auto,
            cell,
            Idle {
                secs: 120,
                after_secs: NonZeroU32::new(300)
            }
        ),
        Some(180)
    );
    assert_eq!(
        idle_countdown_secs(PowerPolicy::Auto, cell, IDLE_LONG),
        None,
        "already sleep-listening"
    );
    assert_eq!(
        idle_countdown_secs(
            PowerPolicy::Auto,
            cell,
            Idle {
                secs: 0,
                after_secs: None
            }
        ),
        None,
        "the drop is switched off"
    );
    assert_eq!(
        idle_countdown_secs(PowerPolicy::Auto, PowerSource::Plugged, IDLE_NEVER),
        None,
        "plugged in, the clock changes nothing"
    );
    assert_eq!(
        idle_countdown_secs(PowerPolicy::SleepListen, cell, IDLE_NEVER),
        None,
        "a pinned policy ignores the clock"
    );
}

/// Sensing alone does not change the mode, so Auto still selects Full on an unknown power source
#[test]
fn powersaving_by_supply() {
    use SupplySense::{Fixed, HostOnly, Sensed, Unsensed};

    let mains = Fixed(PowerSource::Plugged);
    let cases = [
        (true, Sensed, Ok(PowerPolicy::Auto)),
        (true, HostOnly, Ok(PowerPolicy::SleepListen)),
        (true, Unsensed, Ok(PowerPolicy::SleepListen)),
        (true, mains, Err(FixedSupply(PowerSource::Plugged))),
        (false, Sensed, Ok(PowerPolicy::AlwaysFull)),
        (false, HostOnly, Ok(PowerPolicy::AlwaysFull)),
        (false, Unsensed, Ok(PowerPolicy::AlwaysFull)),
        (false, mains, Ok(PowerPolicy::AlwaysFull)),
    ];
    for (on, sense, want) in cases {
        assert_eq!(
            powersaving_policy(on, sense),
            want,
            "powersaving {} on {sense:?}",
            if on { "on" } else { "off" }
        );
    }

    let unknown = PowerSource::Unknown;
    assert_eq!(
        effective_mode(PowerPolicy::Auto, unknown, IDLE_LONG, SocFloor::Clear),
        PowerMode::Full,
        "the default policy on an unsensed supply still runs at full"
    );
    assert_eq!(
        effective_mode(PowerPolicy::SleepListen, unknown, IDLE_NEVER, SocFloor::Clear),
        PowerMode::SleepListen,
        "explicit SleepListen policy allows sleep without power-source sensing"
    );
}

/// The bytes round-trip, and an unmodelled one falls back to a safe default
#[test]
fn byte_round_trips() {
    for policy in [
        PowerPolicy::Auto,
        PowerPolicy::AlwaysFull,
        PowerPolicy::Battery,
        PowerPolicy::SleepListen,
    ] {
        assert_eq!(PowerPolicy::from_u8(policy.as_u8()), policy);
    }
    assert_eq!(PowerPolicy::from_u8(200), PowerPolicy::Auto);

    for source in [
        PowerSource::Unknown,
        PowerSource::Battery,
        PowerSource::Plugged,
        PowerSource::Charging,
    ] {
        assert_eq!(PowerSource::from_u8(source.as_u8()), source);
    }
    assert_eq!(PowerSource::from_u8(200), PowerSource::Unknown);

    for mode in [PowerMode::Full, PowerMode::Battery, PowerMode::SleepListen] {
        assert_eq!(PowerMode::from_u8(mode.as_u8()), mode);
    }
    assert_eq!(PowerMode::from_u8(200), PowerMode::Full);

    for floor in [SocFloor::Clear, SocFloor::Battery, SocFloor::SleepListen] {
        assert_eq!(SocFloor::from_u8(floor.as_u8()), floor);
    }
    assert_eq!(SocFloor::from_u8(200), SocFloor::Clear);

    for sense in [
        SupplySense::Sensed,
        SupplySense::HostOnly,
        SupplySense::Unsensed,
        SupplySense::Fixed(PowerSource::Plugged),
        SupplySense::Fixed(PowerSource::Charging),
    ] {
        assert_eq!(SupplySense::from_u8(sense.as_u8()), sense);
    }
    assert_eq!(SupplySense::from_u8(200), SupplySense::Sensed);
}

/// A period that shortens as the node saves power is clamped, so each mode holds to the one
/// before it.
#[test]
fn cadence_never_shortens() {
    let backwards = Cadence::new(30_000, 5_000, 1_000);
    assert_eq!(backwards.period_ms(PowerMode::Battery), 30_000);
    assert_eq!(backwards.period_ms(PowerMode::SleepListen), 30_000);
    // A partly-backwards table clamps only where it needs to
    let partial = Cadence::new(1_000, 10_000, 2_000);
    assert_eq!(partial.period_ms(PowerMode::Battery), 10_000);
    assert_eq!(partial.period_ms(PowerMode::SleepListen), 10_000);
}
