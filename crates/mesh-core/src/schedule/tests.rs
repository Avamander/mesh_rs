use super::*;

// The gate is inclusive (used + airtime <= max): exactly on budget admits, one µs over rejects
#[test]
fn can_send_inclusive() {
    let mut budget = DutyCycleBudget::new(100); // 100_000 us
    budget.record(40_000, 0);
    assert_eq!(budget.used_us(0), 40_000);
    assert!(
        budget.can_send(60_000, 0),
        "a frame that exactly fills the budget is admitted"
    );
    assert!(
        !budget.can_send(60_001, 0),
        "a frame one microsecond over budget is rejected"
    );
    assert!(budget.can_send(59_999, 0), "under budget still fits");
}

// Flood delay = airtime * 0.52 * rand * tx_delay_factor, floored/capped.
// Direct is within 5 * airtime * direct_tx_delay_factor.
#[test]
fn delays_bounded() {
    // rand=0 produces zero delay, and rand=5 with big airtime and a large factor caps at 5 s
    assert_eq!(flood_delay_ms(51_456, 1.0, 0.0), 0);
    assert_eq!(flood_delay_ms(1_000_000, 10.0, 5.0), MAX_DELAY_MS);
    // 51.456 ms * 0.52 * 2.5 * 1.0 = 66.89 ms
    assert_eq!(flood_delay_ms(51_456, 1.0, 2.5), 66);
    // 1000 ms * 0.52 * 5 * 1.0 = 2600 ms, pinning CW_BASE_PERCENT at 52
    assert_eq!(flood_delay_ms(1_000_000, 1.0, 5.0), 2600);
    // 100 ms * 0.2 = 20 ms, so every direct delay lands in [0, 100], and a zero factor yields 0
    let mut rng = Rng::new(0xDEAD_BEEF);
    assert!((0..64).all(|_| direct_delay_ms(100_000, 0.2, &mut rng) <= 100));
    assert_eq!(direct_delay_ms(100_000, 0.0, &mut rng), 0);
}

// Every sample is in range, varies, and spans most of the range over a run
#[test]
fn rng_range_and_spread() {
    type Sample = fn(&mut Rng) -> f32;
    type InRange = fn(f32) -> bool;
    let cases: [(&str, u64, Sample, InRange, f32); 2] = [
        (
            "the contention sample",
            0xDEAD_BEEF,
            |rng| rng.next_0_to_5(),
            |v| (0.0..5.0).contains(&v),
            5.0,
        ),
        (
            "the cad retry hold",
            0x1234_5678,
            |rng| cad_retry_jitter_ms(rng) as f32,
            |v| (120.0..=360.0).contains(&v),
            240.0,
        ),
    ];

    for (label, seed, sample, in_range, width) in cases {
        let mut rng = Rng::new(seed);
        let (mut lo, mut hi) = (f32::MAX, f32::MIN);
        let mut last = f32::NAN;
        let mut distinct = 0;
        for _ in 0..512 {
            let v = sample(&mut rng);
            assert!(in_range(v), "{label}: {v} is out of range");
            lo = lo.min(v);
            hi = hi.max(v);
            if (v - last).abs() > f32::EPSILON {
                distinct += 1;
            }
            last = v;
        }
        assert!(distinct > 400, "{label}: consecutive samples differ");
        assert!(hi - lo > width / 2.0, "{label}: the samples span the range");
    }
}

// A zero bound yields zero rather than dividing by zero
#[test]
fn next_below_zero() {
    let mut rng = Rng::new(1);
    assert_eq!(rng.next_below(0), 0);
}

// Reception score is 0 at/below the SF's SNR threshold, rises with SNR, and drops with length
#[test]
fn score_ordering() {
    // SF8 threshold is -10 dB: at or below it the packet is unrecoverable -> 0
    assert_eq!(packet_score(-10.0, 16, 8), 0.0);
    assert_eq!(packet_score(-25.0, 16, 8), 0.0);
    let strong = packet_score(0.0, 16, 8);
    assert!(strong > 0.9, "strong short frame scores high, got {strong}");
    let long = packet_score(0.0, 200, 8);
    assert!(long < strong, "longer frame scores lower: {long} vs {strong}");
    // Unsupported spreading factor -> 0
    assert_eq!(packet_score(0.0, 16, 6), 0.0);
}

// Biased only when a score is present and the base is at least 50 ms
#[test]
fn scored_delay_eligibility() {
    assert_eq!(scored_delay_ms(1000, None), 1000, "no score -> unbiased");
    assert_eq!(scored_delay_ms(40, Some(1.0)), 40, "sub-50 ms base -> unbiased");
    assert_eq!(scored_delay_ms(1000, Some(1.0)), 200, "top score -> 0.2x");
    assert_eq!(scored_delay_ms(1000, Some(0.0)), 1000, "zero score -> unchanged");
    assert_eq!(scored_delay_ms(1000, Some(0.5)), 500, "half score -> 0.5x");
}

// A flood frame's delay is the randomized flood window from the rng, not the fixed direct delay
#[test]
fn flood_random_delay() {
    let airtime_us = 51_456;
    let tx_delay_factor = 1.0;
    // Advance the rng to the first non-zero delay so the assertion is not the trivial 0 == 0
    let mut expect_rng = Rng::new(0xABCD);
    let mut samples = 0;
    let expected = loop {
        samples += 1;
        let d = flood_delay_ms(airtime_us, tx_delay_factor, expect_rng.next_0_to_5());
        if d > 0 {
            break d;
        }
    };
    let mut rng = Rng::new(0xABCD);
    for _ in 0..samples - 1 {
        rng.next_0_to_5(); // advance to just before the matching sample
    }

    let mut budget = DutyCycleBudget::new(3600);
    // direct factor 9.9 would produce a very different delay if the wrong branch ran
    assert_eq!(
        plan_transmit(
            &mut budget,
            &mut rng,
            true,
            TxPacing::Relay { after_ms: 0 },
            airtime_us,
            0,
            tx_delay_factor,
            9.9,
            None,
        ),
        TxPlan::Send { delay_ms: expected }
    );
}

// An originated direct frame waits the fixed hold, independent of airtime, factors and the rng
#[test]
fn direct_fixed_delay() {
    let mut budget = DutyCycleBudget::new(3600);
    let mut rng = Rng::new(0xABCD);
    assert_eq!(
        plan_transmit(
            &mut budget,
            &mut rng,
            false,
            TxPacing::Origin,
            999_999,
            0,
            7.0,
            0.5,
            None
        ),
        TxPlan::Send {
            delay_ms: DIRECT_ORIGIN_HOLD_MS
        }
    );
}

// The gate runs before the delay, so an over-budget frame consumes nothing from the rng
#[test]
fn gate_before_delay() {
    let mut budget = DutyCycleBudget::new(1); // 1 ms/min = 1_000 us
    budget.record(1_000, 0); // fill the tiny budget
    let mut rng = Rng::new(0x1234);
    let mut untouched = Rng::new(0x1234);
    assert_eq!(
        plan_transmit(&mut budget, &mut rng, true, TxPacing::Origin, 60_000, 0, 1.0, 0.0, None),
        TxPlan::Defer
    );
    assert_eq!(
        rng.next_0_to_5(),
        untouched.next_0_to_5(),
        "a deferred frame must not advance the rng"
    );
}

// Airtime charged at key-up frees once it ages out of the window (gate-at-now, record-at-tx_ms)
#[test]
fn airtime_freed_after_window() {
    let mut budget = DutyCycleBudget::new(100); // 100_000 us/min
    let mut rng = Rng::new(1);
    // Gate admits at now_ms = 0, and the frame keys up after a delay, recording at tx_ms = 500
    assert!(matches!(
        plan_transmit(
            &mut budget,
            &mut rng,
            false,
            TxPacing::Origin,
            60_000,
            0,
            1.0,
            0.0,
            None
        ),
        TxPlan::Send { .. }
    ));
    assert_eq!(budget.used_us(0), 0, "nothing is charged before key-up");
    budget.record(60_000, 500);
    assert_eq!(budget.used_us(500), 60_000);
    // A second 60_000 us frame breaches the budget (120_000 > 100_000), so it and a smaller frame
    // both defer.
    assert_eq!(
        plan_transmit(
            &mut budget,
            &mut rng,
            false,
            TxPacing::Origin,
            60_000,
            600,
            1.0,
            0.0,
            None
        ),
        TxPlan::Defer
    );
    assert_eq!(
        plan_transmit(
            &mut budget,
            &mut rng,
            false,
            TxPacing::Origin,
            50_000,
            600,
            1.0,
            0.0,
            None
        ),
        TxPlan::Defer
    );
    // Once the entry at tx_ms = 500 ages out of the 60 s window, the budget frees again
    assert!(matches!(
        plan_transmit(
            &mut budget,
            &mut rng,
            false,
            TxPacing::Origin,
            60_000,
            61_000,
            1.0,
            0.0,
            None
        ),
        TxPlan::Send { .. }
    ));
    assert_eq!(budget.used_us(61_000), 0, "the aged-out entry is evicted");
}

// A high reception score shortens a flood's delay via scored_delay_ms, while a direct frame
// ignores it.
#[test]
fn high_score_shortens_flood() {
    let airtime_us = 1_000_000;
    // Advance to a sample whose base delay clears the 50 ms gate, so the plans differ by score
    let mut probe = Rng::new(7);
    let mut samples = 0;
    loop {
        samples += 1;
        if flood_delay_ms(airtime_us, 1.0, probe.next_0_to_5()) >= 50 {
            break;
        }
    }
    let plan_delay = |score: Option<f32>| {
        let mut budget = DutyCycleBudget::new(3600);
        let mut rng = Rng::new(7);
        for _ in 0..samples - 1 {
            rng.next_0_to_5();
        }
        let pacing = TxPacing::Origin;
        match plan_transmit(&mut budget, &mut rng, true, pacing, airtime_us, 0, 1.0, 0.0, score) {
            TxPlan::Send { delay_ms } => delay_ms,
            TxPlan::Defer => unreachable!("within budget"),
        }
    };
    let base = plan_delay(None);
    let scored = plan_delay(Some(1.0));
    assert!(base >= 50, "base must clear the score gate, got {base}");
    assert_eq!(scored, scored_delay_ms(base, Some(1.0)), "flood applies the score bias");
    assert!(
        scored < base,
        "a high score shortens the flood delay: {scored} < {base}"
    );
    // A direct frame ignores the score entirely
    let mut budget = DutyCycleBudget::new(3600);
    let mut rng = Rng::new(7);
    assert_eq!(
        plan_transmit(
            &mut budget,
            &mut rng,
            false,
            TxPacing::Origin,
            airtime_us,
            0,
            1.0,
            0.5,
            Some(1.0)
        ),
        TxPlan::Send {
            delay_ms: DIRECT_ORIGIN_HOLD_MS
        }
    );
}

// A full band drops the newest frame instead of growing without bound, leaving other bands
// unaffected.
#[test]
fn full_band_drops_newest() {
    use alloc::vec;

    let mut queue = TxQueue::default();
    let pacing = TxPacing::Origin;
    for i in 0..TX_BAND_CAP {
        assert!(queue.push(TxPriority::Data, pacing, vec![i as u8]));
    }
    assert!(
        !queue.push(TxPriority::Data, pacing, vec![0xFF]),
        "frame past the band cap is dropped"
    );
    assert!(
        queue.push(TxPriority::Ack, pacing, vec![0xAC]),
        "a different band still accepts"
    );
    assert_eq!(queue.pop(), Some((pacing, vec![0xAC])));
    assert_eq!(queue.pop(), Some((pacing, vec![0])), "band kept its oldest frames");
}

// A delayed flood frame does not head-of-line block a direct frame that is ready earlier
#[cfg(feature = "repeater")]
#[test]
fn qos_queue_preempts_delayed_flood_for_direct() {
    use alloc::vec;
    use mesh_qos::{QosRadioConfig, TxBand};

    let mut q = QosTxQueue::default();
    let cfg = QosRadioConfig::default();
    let mut expired = alloc::vec::Vec::new();
    let _ = q.push(
        QueuedFrame {
            enqueued_ms: 0,
            ready_at_ms: 2_000,
            prio: TxPriority::Data,
            pacing: TxPacing::Relay { after_ms: 0 },
            qos: OutQos {
                band: TxBand::FloodAdvert,
                hops: 2,
                hash_size: 1,
                borrowed: false,
                admitted: true,
            },
            airtime_us: 1_000_000,
            frame: vec![0xAA],
        },
        true,
    );
    let _ = q.push(
        QueuedFrame {
            enqueued_ms: 50,
            ready_at_ms: 100,
            prio: TxPriority::Data,
            pacing: TxPacing::Relay { after_ms: 0 },
            qos: OutQos {
                band: TxBand::DirectData,
                hops: 1,
                hash_size: 2,
                borrowed: false,
                admitted: true,
            },
            airtime_us: 300_000,
            frame: vec![0xDD],
        },
        true,
    );

    assert_eq!(q.next_ready_ms(), Some(100));
    assert!(q.pop_ready(50, &cfg, &mut expired).is_none());
    let first = q.pop_ready(100, &cfg, &mut expired).expect("direct frame ready at 100");
    assert_eq!(first.frame, vec![0xDD]);
    assert!(q.pop_ready(1_999, &cfg, &mut expired).is_none());
    let second = q.pop_ready(2_000, &cfg, &mut expired).expect("flood frame ready at 2000");
    assert_eq!(second.frame, vec![0xAA]);
}

// Flood bands order ready frames by fewer hops first and evict oldest (drop-head) when full
#[cfg(feature = "repeater")]
#[test]
fn qos_queue_hop_ordering_and_drop_head() {
    use alloc::vec;
    use mesh_qos::{QosRadioConfig, TxBand};

    let mut q = QosTxQueue::default();
    let cfg = QosRadioConfig::default();
    let mut expired = alloc::vec::Vec::new();
    let cap = TxBand::FloodAdvert.queue_cap();
    for i in 0..8u8 {
        let push = q.push(
            QueuedFrame {
                enqueued_ms: u64::from(i),
                ready_at_ms: 0,
                prio: TxPriority::Data,
                pacing: TxPacing::Relay { after_ms: 0 },
                qos: OutQos {
                    band: TxBand::FloodAdvert,
                    hops: 8 - i,
                    hash_size: 1,
                    borrowed: false,
                    admitted: true,
                },
                airtime_us: 1_000_000,
                frame: vec![i],
            },
            true,
        );
        if usize::from(i) < cap {
            assert_eq!(push, QueuePush::Admitted);
        } else {
            assert!(matches!(
                push,
                QueuePush::EvictedOldest { admitted: true, .. }
            ));
        }
    }
    assert_eq!(q.len(), cap);
    // Remaining frames include id 7 (1 hop), which pops first
    let first = q.pop_ready(100, &cfg, &mut expired).unwrap();
    assert_eq!(first.frame, vec![7]);
    assert_eq!(first.qos.hops, 1);
}

// Stale flood frames past their class TTL are purged and reported for token refund
#[cfg(feature = "repeater")]
#[test]
fn qos_queue_stale_ttl_expires_and_reports() {
    use alloc::vec;
    use mesh_qos::{QosClass, QosRadioConfig, TxBand};

    let mut q = QosTxQueue::default();
    let cfg = QosRadioConfig::default();
    let _ = q.push(
        QueuedFrame {
            enqueued_ms: 1_000,
            ready_at_ms: 50_000,
            prio: TxPriority::Data,
            pacing: TxPacing::Relay { after_ms: 0 },
            qos: OutQos {
                band: TxBand::Bulk,
                hops: 1,
                hash_size: 1,
                borrowed: false,
                admitted: true,
            },
            airtime_us: 400_000,
            frame: vec![1],
        },
        true,
    );
    let mut expired = alloc::vec::Vec::new();
    q.purge_expired(5_000, &cfg, &mut expired);
    assert!(expired.is_empty());
    // Bulk TTL is 10_000 ms, so at 11_001 ms it expires
    q.purge_expired(11_001, &cfg, &mut expired);
    assert_eq!(expired, vec![(QosClass::Bulk, 400_000, crate::tx_tag(&[1]))]);
    assert!(q.is_empty());
}

// ADRR rotates across backlogged flood bands instead of starving FloodGroup behind FloodInteractive
#[cfg(feature = "repeater")]
#[test]
fn qos_queue_adrr_balances_flood_bands() {
    use alloc::vec;
    use mesh_qos::{QosRadioConfig, TxBand};

    let mut q = QosTxQueue::default();
    let cfg = QosRadioConfig::default();
    let mut expired = alloc::vec::Vec::new();
    for i in 0..4u8 {
        let _ = q.push(
            QueuedFrame {
                enqueued_ms: 0,
                ready_at_ms: 0,
                prio: TxPriority::Data,
                pacing: TxPacing::Relay { after_ms: 0 },
                qos: OutQos {
                    band: TxBand::FloodInteractive,
                    hops: 1,
                    hash_size: 1,
                    borrowed: false,
                    admitted: true,
                },
                airtime_us: 600_000,
                frame: vec![0x10 + i],
            },
            true,
        );
        let _ = q.push(
            QueuedFrame {
                enqueued_ms: 0,
                ready_at_ms: 0,
                prio: TxPriority::Data,
                pacing: TxPacing::Relay { after_ms: 0 },
                qos: OutQos {
                    band: TxBand::FloodGroup,
                    hops: 1,
                    hash_size: 1,
                    borrowed: false,
                    admitted: true,
                },
                airtime_us: 600_000,
                frame: vec![0x20 + i],
            },
            true,
        );
    }
    let mut bands = alloc::vec::Vec::new();
    while let Some(f) = q.pop_ready(0, &cfg, &mut expired) {
        bands.push(f.qos.band);
    }
    assert_eq!(bands.len(), 8);
    // Neither band monopolizes the first 4 slots
    assert!(bands[..4].contains(&TxBand::FloodInteractive));
    assert!(bands[..4].contains(&TxBand::FloodGroup));
}

// Multipart ACK copies chained with TxPacing::Hold{300} stay in order, spaced 300 ms after the prior send,
// and a 4.8 s ack_hold_ms is never clipped to MAX_DELAY_MS.
#[cfg(feature = "repeater")]
#[test]
fn multipart_hold_chains_after_prior_tx_and_preserves_ack_hold() {
    use alloc::vec;
    use mesh_qos::{QosMode, QosRadioConfig, TxBand};

    let mut rng = Rng::new(42);
    let mut cfg = QosRadioConfig::default();
    let delay = compute_release_delay_ms(
        &mut rng,
        false,
        TxPacing::Relay { after_ms: 4_800 },
        OutQos {
            band: TxBand::DirectControl,
            hops: 1,
            hash_size: 1,
            borrowed: false,
            admitted: true,
        },
        400_000,
        0.5,
        0.5,
        None,
        &cfg,
        16,
        0,
    );
    assert!(delay >= 4_800, "ack_hold_ms must not be clipped (got {delay})");

    for mode in [QosMode::On, QosMode::Off] {
        cfg.mode = mode;
        let sched = cfg.scheduler_active();
        let mut q = QosTxQueue::default();
        let mut expired = alloc::vec::Vec::new();
        let qos_first = OutQos {
            band: TxBand::DirectControl,
            hops: 1,
            hash_size: 1,
            borrowed: false,
            admitted: true,
        };
        let qos_extra = OutQos {
            admitted: false,
            ..qos_first
        };
        // Copy 1 (multipart wrapper) has a 900 ms hold + draw, and copy 2 and plain copy 3 have Hold{300}
        let _ = q.push(
            QueuedFrame {
                enqueued_ms: 0,
                ready_at_ms: 900,
                prio: TxPriority::Data,
                pacing: TxPacing::Relay { after_ms: 600 },
                qos: qos_first,
                airtime_us: 200_000,
                frame: vec![1],
            },
            sched,
        );
        let _ = q.push(
            QueuedFrame {
                enqueued_ms: 0,
                ready_at_ms: 300,
                prio: TxPriority::Data,
                pacing: TxPacing::Hold { ms: 300 },
                qos: qos_extra,
                airtime_us: 200_000,
                frame: vec![2],
            },
            sched,
        );
        let _ = q.push(
            QueuedFrame {
                enqueued_ms: 0,
                ready_at_ms: 300,
                prio: TxPriority::Data,
                pacing: TxPacing::Hold { ms: 300 },
                qos: qos_extra,
                airtime_us: 200_000,
                frame: vec![3],
            },
            sched,
        );

        // At t=300..899 nothing may overtake copy 1
        assert_eq!(q.next_ready_ms(), Some(900));
        assert!(q.pop_ready(899, &cfg, &mut expired).is_none());

        let c1 = q.pop_ready(900, &cfg, &mut expired).expect("copy 1 first");
        assert_eq!(c1.frame, vec![1]);
        // Copy 1 finishes TX at t=1100, arming copy 2 for t=1400
        q.arm_hold_after_tx(c1.prio, c1.qos.band, sched, 1_100);
        assert!(q.pop_ready(1_399, &cfg, &mut expired).is_none());
        let c2 = q.pop_ready(1_400, &cfg, &mut expired).expect("copy 2 second");
        assert_eq!(c2.frame, vec![2]);
        // Copy 2 finishes TX at t=1600, arming plain ACK copy 3 for t=1900
        q.arm_hold_after_tx(c2.prio, c2.qos.band, sched, 1_600);
        assert!(q.pop_ready(1_899, &cfg, &mut expired).is_none());
        let c3 = q.pop_ready(1_900, &cfg, &mut expired).expect("plain ACK last");
        assert_eq!(c3.frame, vec![3]);
    }
}
