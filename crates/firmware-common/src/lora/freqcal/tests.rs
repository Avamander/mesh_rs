//! Frequency self-calibration tests: the FEI conversion, and the rules that keep a burst, an
//! outlying neighbour, or the loop's own correction from moving the centre.

use super::*;

const EU_NARROW: u32 = 869_618_000;
const NARROW_BW: u32 = 62_500;
const WIDE_BW: u32 = 250_000;

/// Fill the ring with `err_hz`, spacing samples past the rate limit, and return the new centre.
/// `now` advances across calls, as the clock does.
fn converge(cal: &mut FreqCal, err_hz: i32, now: &mut u64) -> Option<u32> {
    for _ in 0..SAMPLES {
        *now += SAMPLE_INTERVAL_MS;
        assert!(cal.push(err_hz, *now), "a spaced-out sample counts");
    }
    cal.take_correction()
}

// The datasheet's 20-bit two's-complement value scales by 2^24 / 32 MHz * BW/500, so one LSB is a
// fraction of a Hz and the sign is bit 19.
#[test]
fn sx1276_fei_scaling() {
    assert_eq!(fei_to_hz(0, WIDE_BW), 0);
    assert_eq!(fei_to_hz(1000, WIDE_BW), 262);
    // 0x100000 - 1000: the same magnitude, negative
    assert_eq!(fei_to_hz(0x0F_FC18, WIDE_BW), -262);
    // Bit 19 set is the most negative value, not a large positive one
    assert!(fei_to_hz(0x08_0000, NARROW_BW) < -30_000);
    // The scale is proportional to bandwidth: a quarter of the bandwidth needs four times the count
    assert_eq!(fei_to_hz(1000, WIDE_BW), fei_to_hz(4000, NARROW_BW));
}

// A positive error means our centre sits above the signal, so it moves down: FRFnew = FRF - FErr
#[test]
fn positive_error_tunes_down() {
    let mut now = 0u64;
    let mut cal = FreqCal::new(EU_NARROW, NARROW_BW);
    let corrected = converge(&mut cal, 8_000, &mut now).expect("8 kHz is past hysteresis");
    assert_eq!(corrected, EU_NARROW - MAX_STEP_HZ as u32, "one bounded step down");
    assert_eq!(cal.freq_hz(), corrected);

    let mut cal = FreqCal::new(EU_NARROW, NARROW_BW);
    let corrected = converge(&mut cal, -8_000, &mut now).expect("negative error tunes up");
    assert_eq!(corrected, EU_NARROW + MAX_STEP_HZ as u32);
}

// One packet, or a burst of them, must never move the node: samples are rate-limited and the ring
// must fill before a correction is computed.
#[test]
fn sample_burst_rate_limited() {
    let mut cal = FreqCal::new(EU_NARROW, NARROW_BW);
    assert!(cal.push(9_000, 0), "the first sample counts");
    for i in 1..100 {
        assert!(!cal.push(9_000, i * 100), "a sample inside the rate limit is dropped");
    }
    assert!(cal.take_correction().is_none(), "the ring never filled");
    assert_eq!(cal.freq_hz(), EU_NARROW, "an unconverged node keeps its frequency");
}

// The median ignores a minority of wild readings, so one badly tuned neighbour leaves the centre
#[test]
fn minority_outliers_ignored() {
    let mut cal = FreqCal::new(EU_NARROW, NARROW_BW);
    let mut now = 0u64;
    // Three wild samples among eight: the median is inside hysteresis, so nothing moves
    for err in [40_000, -40_000, 40_000, 100, -100, 0, 200, -50] {
        now += SAMPLE_INTERVAL_MS;
        cal.push(err, now);
    }
    assert!(cal.take_correction().is_none(), "the median is near zero");
    assert_eq!(cal.freq_hz(), EU_NARROW);
}

// An error too small to degrade sensitivity is left uncorrected, so the node does not dither
#[test]
fn small_error_ignored() {
    let mut now = 0u64;
    let mut cal = FreqCal::new(EU_NARROW, NARROW_BW);
    // 5% of 62.5 kHz is 3125 Hz
    assert!(converge(&mut cal, 3_000, &mut now).is_none(), "inside hysteresis");
    assert_eq!(cal.freq_hz(), EU_NARROW);
    assert!(converge(&mut cal, 3_200, &mut now).is_some(), "past hysteresis");
}

// Convergence is bounded twice over: each step is small, and the total can never exceed a plausible
// crystal error, so a loop fed bad measurements moves a bounded distance rather than off the band.
#[test]
fn total_clamped_to_ppm() {
    let by_crystal = (i64::from(EU_NARROW) * MAX_CORRECTION_PPM / 1_000_000) as u32;
    for bw in [NARROW_BW, WIDE_BW] {
        let mut now = 0u64;
        let mut cal = FreqCal::new(EU_NARROW, bw);
        for _ in 0..100 {
            converge(&mut cal, 40_000, &mut now);
        }
        assert_eq!(cal.freq_hz(), EU_NARROW - by_crystal, "pinned at {bw} Hz bw");
        assert!(
            converge(&mut cal, 40_000, &mut now).is_none(),
            "no correction once pinned"
        );
    }
}

// Closed loop: a node whose crystal puts its actual centre `crystal_err_hz` above nominal receives
// each peer at that offset, and the offset shrinks as it retunes. Returns the residual error.
fn settle(cal: &mut FreqCal, crystal_err_hz: i32, rounds: usize, now: &mut u64) -> i32 {
    let residual = |cal: &FreqCal| (i64::from(cal.freq_hz()) - i64::from(EU_NARROW)) as i32 + crystal_err_hz;
    for _ in 0..rounds {
        let measured = residual(cal);
        converge(cal, measured, now);
    }
    residual(cal)
}

// The loop corrects a crystal's own error until the residual is too small to step, even past the
// modem's +/-25% capture window, since bounding by that window would leave a 25 ppm node 10 kHz
// out. At zero it is stable, not merely convergent.
#[test]
fn converges_past_capture_window() {
    let ppm = |n: i64| (i64::from(EU_NARROW) * n / 1_000_000) as i32;
    let window = (NARROW_BW / 4) as i32;
    let hysteresis = (NARROW_BW / 20) as i32;
    // A 20 ppm crystal puts a 869 MHz node 17.4 kHz out, a 25 ppm one past the capture window
    for (crystal_ppm, rounds, past_window, bound) in [
        (20, 100, false, hysteresis),
        (25, 100, true, hysteresis),
        (0, 50, false, 1),
    ] {
        let mut now = 0u64;
        let mut cal = FreqCal::new(EU_NARROW, NARROW_BW);
        let residual = settle(&mut cal, ppm(crystal_ppm), rounds, &mut now);
        let applied = (i64::from(EU_NARROW) - i64::from(cal.freq_hz())) as i32;
        assert!(residual.abs() < bound, "{crystal_ppm} ppm: residual {residual} Hz");
        assert_eq!(
            applied > window,
            past_window,
            "{crystal_ppm} ppm: corrected {applied} Hz"
        );
    }
}

// Corrections are expressed against the configured centre, never compounded onto a drifting one, so
// a node that overshoots steps straight back.
#[test]
fn correction_reversible() {
    let mut now = 0u64;
    let mut cal = FreqCal::new(EU_NARROW, NARROW_BW);
    converge(&mut cal, 8_000, &mut now).unwrap();
    converge(&mut cal, 8_000, &mut now).unwrap();
    assert_eq!(cal.freq_hz(), EU_NARROW - 2 * MAX_STEP_HZ as u32);
    converge(&mut cal, -8_000, &mut now).unwrap();
    assert_eq!(cal.freq_hz(), EU_NARROW - MAX_STEP_HZ as u32, "steps back");
}

// Sign extension and both bandwidth scalings through the one conversion: each LSB is 1.55 Hz per
// 1600 kHz-normalized bandwidth, and the 20-bit field is two's complement.
#[test]
fn sx126x_fei_table() {
    let cases: [(u32, u32, i32); 5] = [
        (0, 500_000, 0),
        // 1000 * 31 * 500_000 / 32_000_000
        (1_000, 500_000, 484),
        // The same magnitude negative: 0x100000 - 1000
        (0x000F_FC18, 500_000, -484),
        // Narrow bandwidth scales the same LSB down: 1000 * 31 * 62_500 / 32_000_000
        (1_000, 62_500, 60),
        // The most negative representable field
        (0x0008_0000, 62_500, -31_744),
    ];
    for (raw, bw_hz, want) in cases {
        assert_eq!(sx126x_fei_to_hz(raw, bw_hz), want, "raw {raw:#07X} at {bw_hz} Hz");
    }
}

// The wrapper passes the measurement through untouched and reports that it does not calibrate, so
// a TCXO board's offset graph does not take on every sender's drift.
#[test]
fn measure_only_forwards() {
    struct Fixed;
    impl FreqErrorSource for Fixed {
        async fn freq_error_hz(&mut self, _bw_hz: u32) -> Option<i32> {
            Some(1234)
        }
    }
    assert!(Fixed.calibrates(), "a bare source calibrates by default");
    let mut wrapped = MeasureOnly(Fixed);
    assert!(!wrapped.calibrates());
    let measured = embassy_futures::block_on(wrapped.freq_error_hz(62_500));
    assert_eq!(measured, Some(1234));
}
