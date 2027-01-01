//! Filter battery voltage and estimate remaining charge.
//!
//! Terminal voltage uses an exponential moving average that retains load-related sag.
//! Charge estimation excludes samples associated with new transmit airtime, then applies the
//! board's [`Curve`].
//! Reports change by at most one percentage point per update after seeding and never decrease while external power is
//! detected.

pub use mesh_core::battery::{Chemistry, Curve};
use mesh_core::power::{PowerSource, SOC_FLOOR_BATTERY_PCT};

/// Exponential moving average with 1/4 weight for the new sample, seeded by `mv` when empty
#[must_use]
pub fn ema_step(prev: Option<i32>, mv: i32) -> i32 {
    prev.map_or(mv, |p| p + (mv - p) / 4)
}

/// Filtered terminal voltage and estimated remaining charge
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Reading {
    /// Smoothed terminal voltage in millivolts, including voltage sag under load
    pub mv: u16,
    /// Estimated usable charge as a percentage, adjusted for the board's cutoff voltage
    pub percent: u8,
}

/// Per-task voltage filters, charge estimate, and transmit-airtime history for a fixed curve
pub struct Gauge {
    curve: Curve,
    ema: Option<i32>,
    est: Option<i32>,
    reported: Option<u8>,
    external: bool,
    absent: bool,
    airtime_us: u64,
}

impl Gauge {
    #[must_use]
    pub const fn new(curve: Curve) -> Gauge {
        Gauge {
            curve,
            ema: None,
            est: None,
            reported: None,
            external: false,
            absent: false,
            airtime_us: 0,
        }
    }

    /// Process a cell-voltage sample using the current power source and cumulative transmit
    /// airtime.
    /// An unchanged airtime counter makes the sample eligible for the resting-voltage estimate.
    /// Passing source and airtime explicitly keeps the gauge independent of the engine and power tasks.
    ///
    /// Return `None` when an eligible sample falls below the curve's empty voltage and the source
    /// is not reported as battery power. Such readings are treated as an absent cell.
    pub fn update(&mut self, mv: i32, source: PowerSource, tx_airtime_us: u64) -> Option<Reading> {
        // Apply `adc.multiplier` after board-specific divider scaling.
        // Keep `PROBE` uncorrected so console diagnostics can compare the raw and calibrated readings.
        let mv = apply_multiplier(mv);
        let ema = ema_step(self.ema, mv);
        self.ema = Some(ema);

        let rested = tx_airtime_us == self.airtime_us;
        self.airtime_us = tx_airtime_us;

        let absent = rested && mv < i32::from(self.curve.empty_mv) && !source.on_battery();
        if absent != self.absent {
            self.absent = absent;
            if absent {
                defmt::info!(
                    "battery: treating cell as absent, {=i32} mV is below the configured cutoff",
                    mv
                );
            }
        }
        if absent {
            // Clear the estimate so a subsequently detected cell starts with a fresh reading
            self.est = None;
            self.reported = None;
            ESTIMATE.store(pack(ema, 0), portable_atomic::Ordering::Relaxed);
            return None;
        }

        // Reset the charge estimate after external power is removed
        let external = source.on_external_power();
        if self.external && !external {
            self.est = None;
            self.reported = None;
        }
        self.external = external;

        if rested {
            self.est = Some(match self.est {
                None => mv,
                // Accept voltage recovery immediately and smooth decreases with 1/8 weight
                Some(e) if mv >= e => mv,
                Some(e) => e + (mv - e) / 8,
            });
        }

        let candidate = self.curve.percent(self.est.unwrap_or(mv));
        let percent = match self.reported {
            None => candidate,
            Some(prev) => {
                let stepped = step_toward(prev, candidate);
                // Hold or raise the reported percentage while external power lifts the cell voltage
                if external { stepped.max(prev) } else { stepped }
            }
        };
        self.reported = Some(percent);

        // Diagnostic values for the battery console command
        ESTIMATE.store(pack(ema, self.est.unwrap_or(0)), portable_atomic::Ordering::Relaxed);
        CURVE.store(pack_curve(self.curve), portable_atomic::Ordering::Relaxed);

        Some(Reading {
            mv: ema.clamp(0, i32::from(u16::MAX)) as u16,
            percent,
        })
    }

    /// Charge percentage at the estimated resting voltage, or `None` before the first sample without transmit load
    #[must_use]
    pub fn resting_percent(&self) -> Option<u8> {
        self.est.map(|mv| self.curve.percent(mv))
    }
}

/// Largest accepted difference between a fuel gauge and the resting-voltage estimate, in percentage points.
/// Wrong readings reported for the AXP2101 differ by 35 points or more, and correct readings by up to 17.
const GAUGE_TOLERANCE: u8 = 25;
/// Consecutive failed comparisons before the fuel gauge is reset
const GAUGE_RESET_AFTER: u8 = 10;

/// Charge to publish, selected by [`GaugeCheck::update`]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Selection {
    pub percent: u8,
    /// True once per start, when the caller has to reset the fuel gauge
    pub reset: bool,
}

/// Selection between the percentage of a fuel gauge without a validity flag and the voltage estimate of [`Gauge`].
/// The two are compared only on battery power, because a charger raises the cell voltage.
/// The last result applies while external power is connected.
#[derive(Default)]
pub struct GaugeCheck {
    passed: bool,
    failures: u8,
    reset_done: bool,
    published: Option<u8>,
    /// True while the published value moves by one point per update.
    /// False while it equals the voltage estimate, which [`Gauge`] already limits.
    stepping: bool,
    external: bool,
}

impl GaugeCheck {
    /// Select the charge from `voltage`, the percentage reported by [`Gauge::update`], `resting`, its
    /// [`Gauge::resting_percent`], and `gauge`, the percentage of the fuel gauge.
    pub fn update(&mut self, voltage: u8, resting: Option<u8>, gauge: Option<u8>, source: PowerSource) -> Selection {
        let resting = resting.filter(|_| source.on_battery());
        if let Some(resting) = resting {
            self.passed = gauge.is_some_and(|percent| percent.abs_diff(resting) <= GAUGE_TOLERANCE);
            // The gauge also omits a reading on an empty cell
            let agrees = self.passed || (gauge.is_none() && resting <= GAUGE_TOLERANCE);
            self.failures = if agrees { 0 } else { self.failures.saturating_add(1) };
        }
        let reset = self.failures >= GAUGE_RESET_AFTER && !self.reset_done;
        self.reset_done |= reset;

        let external = source.on_external_power();
        // `Gauge` replaces its charging estimate when external power is removed
        if self.external && !external && !self.stepping {
            self.published = None;
        }
        self.external = external;

        let gauge = gauge.filter(|_| self.passed);
        let nearly_empty = resting.is_some_and(|resting| resting < SOC_FLOOR_BATTERY_PCT);
        let target = match gauge {
            // The tolerance would otherwise hide an empty cell from the low-battery limits
            Some(percent) if nearly_empty => percent.min(voltage),
            Some(percent) => percent,
            None => voltage,
        };
        let percent = match self.published {
            // A nearly empty cell is published at once, because one point per sample delays the low-battery limits
            Some(previous) if !nearly_empty && (gauge.is_some() || self.stepping) => step_toward(previous, target),
            _ => target,
        };
        self.published = Some(percent);
        self.stepping = gauge.is_some() || percent != target;
        Selection { percent, reset }
    }

    /// Discard the comparison result and the published value after the cell was removed
    pub fn clear(&mut self) {
        *self = GaugeCheck {
            reset_done: self.reset_done,
            ..GaugeCheck::default()
        };
    }
}

/// Move at most one percentage point from `from` toward `to`
fn step_toward(from: u8, to: u8) -> u8 {
    match to.cmp(&from) {
        core::cmp::Ordering::Greater => from + 1,
        core::cmp::Ordering::Less => from - 1,
        core::cmp::Ordering::Equal => from,
    }
}

/// Latest published cell voltage for companion queries, including on boards without a display.
/// Zero stands for no reading, which [`latest_mv`] reports as `None`.
/// Companion clients derive their own charge percentage.
static LATEST_MV: portable_atomic::AtomicU16 = portable_atomic::AtomicU16::new(0);

/// Publish millivolts, clamped to the `u16` range to prevent wraparound.
/// A sample at or below zero counts as no reading.
pub fn publish(mv: i32) {
    LATEST_MV.store(
        mv.clamp(0, i32::from(u16::MAX)) as u16,
        portable_atomic::Ordering::Relaxed,
    );
}

/// Latest published cell voltage in millivolts
#[must_use]
pub fn latest_mv() -> Option<u16> {
    let mv = LATEST_MV.load(portable_atomic::Ordering::Relaxed);
    (mv != 0).then_some(mv)
}

/// The cell's charge for the BLE Battery Service.
/// `None` until a gauge reports a cell and while it detects none, so a board without a cell rejects the read.
static LEVEL: embassy_sync::blocking_mutex::Mutex<
    embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex,
    core::cell::Cell<Option<u8>>,
> = embassy_sync::blocking_mutex::Mutex::new(core::cell::Cell::new(None));
/// Raised when [`LEVEL`] moves, for the BLE session that notifies it
static LEVEL_CHANGED: embassy_sync::signal::Signal<embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex, ()> =
    embassy_sync::signal::Signal::new();

/// Record the gauge's result: a charge percent, or `None` when it detects no cell
pub fn note_level(level: Option<u8>) {
    let level = level.map(|percent| percent.min(100));
    if LEVEL.lock(|cell| cell.replace(level)) != level {
        LEVEL_CHANGED.signal(());
    }
}

/// Charge percent reported by the Battery Service, or `None` while no cell is detected
#[must_use]
pub fn level() -> Option<u8> {
    LEVEL.lock(core::cell::Cell::get)
}

/// Resolves once the level has moved since the last wait
pub fn level_changed() -> impl Future<Output = ()> {
    LEVEL_CHANGED.wait()
}

/// Values exposed by the battery console command.
/// `PROBE` packs pin voltage and divider-scaled cell voltage into two 16-bit fields.
/// `ESTIMATE` similarly packs filtered terminal voltage and the resting estimate.
/// `CURVE` stores chemistry and voltage limits.
/// Each word is read atomically, and the three words do not form a single synchronized snapshot.
static PROBE: portable_atomic::AtomicU32 = portable_atomic::AtomicU32::new(0);
static ESTIMATE: portable_atomic::AtomicU32 = portable_atomic::AtomicU32::new(0);
static CURVE: portable_atomic::AtomicU32 = portable_atomic::AtomicU32::new(0);

/// Pack two millivolt readings into 16-bit fields, clamping each to prevent wraparound
fn pack(hi: i32, lo: i32) -> u32 {
    let hi = hi.clamp(0, i32::from(u16::MAX)) as u32;
    let lo = lo.clamp(0, i32::from(u16::MAX)) as u32;
    (hi << 16) | lo
}

/// Thirteen bits hold every supported full-cell voltage in millivolts
const CURVE_FULL_BITS: u32 = 13;
const CURVE_FULL_MASK: u32 = (1 << CURVE_FULL_BITS) - 1;

/// Empty voltage in bits 0..=15, full voltage in bits 16..=28, and chemistry in bits 29..=31
fn pack_curve(curve: Curve) -> u32 {
    (u32::from(curve.chemistry as u8) << (16 + CURVE_FULL_BITS))
        | ((u32::from(curve.full_mv) & CURVE_FULL_MASK) << 16)
        | u32::from(curve.empty_mv)
}

/// Decode a packed curve, returning `None` for an unknown chemistry identifier
fn unpack_curve(word: u32) -> Option<Curve> {
    Some(Curve {
        chemistry: Chemistry::from_u8((word >> (16 + CURVE_FULL_BITS)) as u8)?,
        full_mv: ((word >> 16) & CURVE_FULL_MASK) as u16,
        empty_mv: word as u16,
    })
}

/// Record pin voltage and divider-scaled cell voltage before user calibration
pub fn note_probe(pin_mv: i32, cell_mv: i32) {
    PROBE.store(pack(pin_mv, cell_mv), portable_atomic::Ordering::Relaxed);
}

/// Battery diagnostic values read from the shared atomic records
pub struct Snapshot {
    /// ADC-pin voltage before divider scaling
    pub pin_mv: u16,
    /// Cell voltage after divider scaling, before user calibration
    pub cell_mv: u16,
    /// Filtered terminal voltage after user calibration, in millivolts
    pub ema_mv: u16,
    /// Estimated resting voltage used for charge calculation, in millivolts
    pub est_mv: u16,
    /// Configured chemistry and usable voltage limits
    pub curve: Curve,
}

impl Snapshot {
    /// Charge percentage from the resting estimate, before report smoothing or charging limits
    #[must_use]
    pub fn percent(&self) -> u8 {
        self.curve.percent(i32::from(self.est_mv))
    }
}

/// The latest diagnostic values, or `None` before any estimate is recorded
#[must_use]
pub fn snapshot() -> Option<Snapshot> {
    use portable_atomic::Ordering::Relaxed;

    let estimate = ESTIMATE.load(Relaxed);
    // Zero means no voltage estimate has been recorded
    if estimate == 0 {
        return None;
    }
    let probe = PROBE.load(Relaxed);
    let curve = unpack_curve(CURVE.load(Relaxed))?;
    Some(Snapshot {
        pin_mv: (probe >> 16) as u16,
        cell_mv: probe as u16,
        ema_mv: (estimate >> 16) as u16,
        est_mv: estimate as u16,
        curve,
    })
}

/// Default `adc.multiplier`, in thousandths, where 1000 is no correction
pub const MULTIPLIER_DEFAULT_MILLI: u16 = 1000;
/// Allow calibration factors from 0.5× through 2×.
/// Larger corrections require checking the board's divider configuration.
const MULTIPLIER_MIN_MILLI: u16 = 500;
const MULTIPLIER_MAX_MILLI: u16 = 2000;

/// Active calibration factor in thousandths, applied to each gauge sample.
/// Initialized to the default and optionally restored from persistent settings at boot.
static MULTIPLIER_MILLI: portable_atomic::AtomicU16 = portable_atomic::AtomicU16::new(MULTIPLIER_DEFAULT_MILLI);

/// Current calibration factor in thousandths
#[must_use]
pub fn multiplier_milli() -> u16 {
    MULTIPLIER_MILLI.load(portable_atomic::Ordering::Relaxed)
}

/// Clamp the calibration factor to its supported range and return the stored value
pub fn set_multiplier_milli(milli: u16) -> u16 {
    let milli = clamp_multiplier(milli);
    MULTIPLIER_MILLI.store(milli, portable_atomic::Ordering::Relaxed);
    milli
}

/// Restore the default calibration factor
pub fn reset_multiplier() {
    MULTIPLIER_MILLI.store(MULTIPLIER_DEFAULT_MILLI, portable_atomic::Ordering::Relaxed);
}

/// Restore an optional persisted calibration factor, clamped to the current limits.
/// `None` leaves the active value unchanged.
pub fn restore_adc_cal(milli: Option<u16>) {
    if let Some(milli) = milli {
        set_multiplier_milli(milli);
    }
}

/// Calibrate the raw cell reading against the configured full-cell voltage.
/// Store and return the factor in thousandths.
/// Return `None` without a usable sample or when the required correction exceeds the allowed range.
/// Use the raw divider result so repeated calibration replaces the factor instead of compounding it.
pub fn calibrate_full() -> Option<u16> {
    let s = snapshot()?;
    let milli = full_cal_milli(i32::from(s.curve.full_mv), i32::from(s.cell_mv))?;
    MULTIPLIER_MILLI.store(milli, portable_atomic::Ordering::Relaxed);
    Some(milli)
}

fn clamp_multiplier(milli: u16) -> u16 {
    milli.clamp(MULTIPLIER_MIN_MILLI, MULTIPLIER_MAX_MILLI)
}

/// Calculate the factor in thousandths that maps `raw_cell_mv` to `full_mv`.
/// Return `None` for a nonpositive reading, overflow, or an out-of-range factor.
fn full_cal_milli(full_mv: i32, raw_cell_mv: i32) -> Option<u16> {
    if raw_cell_mv <= 0 {
        return None;
    }
    let milli = u16::try_from(full_mv.checked_mul(1000)? / raw_cell_mv).ok()?;
    (MULTIPLIER_MIN_MILLI..=MULTIPLIER_MAX_MILLI)
        .contains(&milli)
        .then_some(milli)
}

/// Scale cell voltage by a factor in thousandths
fn scale(mv: i32, milli: u16) -> i32 {
    mv * i32::from(milli) / 1000
}

/// Cell voltage in millivolts after `adc.multiplier`, from the voltage after divider scaling
#[must_use]
pub fn apply_multiplier(mv: i32) -> i32 {
    scale(mv, multiplier_milli())
}

/// Time between the end of a transmission and a cell sample, so the sample excludes the transmit sag
pub const SAMPLE_AFTER_TX: embassy_time::Duration = embassy_time::Duration::from_millis(250);
/// Longest wait for [`SAMPLE_AFTER_TX`], after which the sample is taken even if a transmission was more recent
pub const SAMPLE_WAIT_MAX: embassy_time::Duration = embassy_time::Duration::from_secs(10);

/// Calibrated cell voltage in millivolts under which the divider has no cell connected
pub const NO_CELL_MV: i32 = 1000;

/// Default `battery assume` voltage in millivolts
#[cfg(feature = "battery-assume")]
pub const ASSUME_DEFAULT_MV: u16 = 3900;
/// Lowest accepted `battery assume` voltage in millivolts
#[cfg(feature = "battery-assume")]
pub const ASSUME_MIN_MV: u16 = 2000;
/// Highest accepted `battery assume` voltage in millivolts
#[cfg(feature = "battery-assume")]
pub const ASSUME_MAX_MV: u16 = 4100;
/// Margin in millivolts above the `battery assume` voltage at which assumed battery operation ends
#[cfg(feature = "battery-assume")]
const ASSUME_RETURN_MARGIN_MV: u16 = 100;
/// Highest voltage in millivolts required to end assumed battery operation, 50 mV under the 4.2 V charge voltage
#[cfg(feature = "battery-assume")]
const ASSUME_RETURN_MAX_MV: u16 = 4150;
/// Consecutive samples required to start or end assumed battery operation
#[cfg(feature = "battery-assume")]
const ASSUME_SAMPLES: u8 = 3;

/// `battery assume` voltage in millivolts, where zero stores off and [`assume_mv`] returns `None`
#[cfg(feature = "battery-assume")]
static ASSUME_MV: portable_atomic::AtomicU16 = portable_atomic::AtomicU16::new(ASSUME_DEFAULT_MV);

/// Whether the detection was turned off since the last [`AssumeDetector::update`], which then restarts its counts
#[cfg(feature = "battery-assume")]
static ASSUME_RESTART: portable_atomic::AtomicBool = portable_atomic::AtomicBool::new(false);

/// Calibrated cell voltage in millivolts of the latest sample passed to [`AssumeDetector::update`]
#[cfg(feature = "battery-assume")]
static ASSUME_SAMPLE_MV: embassy_sync::blocking_mutex::Mutex<
    embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex,
    core::cell::Cell<Option<u16>>,
> = embassy_sync::blocking_mutex::Mutex::new(core::cell::Cell::new(None));

/// `battery assume` voltage in millivolts, or `None` while battery detection by voltage is off
#[cfg(feature = "battery-assume")]
#[must_use]
pub fn assume_mv() -> Option<u16> {
    let mv = ASSUME_MV.load(portable_atomic::Ordering::Relaxed);
    (mv != 0).then_some(mv)
}

/// Whether `mv` is within the accepted `battery assume` range
#[cfg(feature = "battery-assume")]
#[must_use]
pub fn assume_mv_valid(mv: u16) -> bool {
    (ASSUME_MIN_MV..=ASSUME_MAX_MV).contains(&mv)
}

/// Set the `battery assume` voltage, or turn battery detection by voltage off with `None`.
/// The next sample uses the new value.
#[cfg(feature = "battery-assume")]
pub fn set_assume_mv(mv: Option<u16>) {
    ASSUME_MV.store(mv.unwrap_or(0), portable_atomic::Ordering::Relaxed);
    if mv.is_none() {
        ASSUME_RESTART.store(true, portable_atomic::Ordering::Relaxed);
    }
}

/// Restore the stored `battery assume` setting at boot, ignoring a stored voltage outside the accepted range
#[cfg(feature = "battery-assume")]
pub fn restore_assume(settings: &[mesh_core::proto::meshcore::NodeSetting]) {
    use mesh_core::proto::meshcore::NodeSetting;

    let stored = settings.iter().rev().find_map(|setting| match setting {
        NodeSetting::BatteryAssume(mv) => Some(*mv),
        _ => None,
    });
    match stored {
        Some(Some(mv)) if assume_mv_valid(mv) => set_assume_mv(Some(mv)),
        Some(None) => set_assume_mv(None),
        _ => {}
    }
}

/// Calibrated cell voltage in millivolts of the latest sample used for battery detection, or `None` before the first
#[cfg(feature = "battery-assume")]
#[must_use]
pub fn assume_sample_mv() -> Option<u16> {
    ASSUME_SAMPLE_MV.lock(core::cell::Cell::get)
}

/// Battery detection by cell voltage for a board without supply sensing, switching after [`ASSUME_SAMPLES`] samples.
/// Returns `None` until [`ASSUME_SAMPLES`] consecutive under-threshold samples or one sample at or above threshold.
#[cfg(feature = "battery-assume")]
#[derive(Default)]
pub struct AssumeDetector {
    /// Consecutive samples under the `battery assume` voltage
    under: u8,
    /// Consecutive samples at or above the return voltage, or without a cell
    over: u8,
    assumed: bool,
    /// Whether the samples since the detection started have given a result
    decided: bool,
}

#[cfg(feature = "battery-assume")]
impl AssumeDetector {
    #[must_use]
    pub const fn new() -> AssumeDetector {
        AssumeDetector {
            under: 0,
            over: 0,
            assumed: false,
            decided: false,
        }
    }

    /// Process a cell-voltage sample taken after divider scaling, and return whether battery operation is assumed.
    /// The result is `None` while the detection is off or the samples have not decided.
    /// `threshold` is [`assume_mv`], and `None` ends assumed battery operation at once.
    /// Assumed battery operation also ends when the detection was off for less than the time between two samples.
    pub fn update(&mut self, mv: i32, threshold: Option<u16>) -> Option<bool> {
        let mv = apply_multiplier(mv);
        ASSUME_SAMPLE_MV.lock(|cell| cell.set(Some(mv.max(0).min(i32::from(u16::MAX)) as u16)));
        let restart = ASSUME_RESTART.swap(false, portable_atomic::Ordering::Relaxed);
        let Some(threshold) = threshold else {
            if self.assumed {
                defmt::info!(
                    "battery: sample {=i32} mV, detection off, assumed battery operation ended",
                    mv
                );
            }
            *self = AssumeDetector::new();
            return None;
        };
        if restart {
            *self = AssumeDetector::new();
        }
        let back = threshold
            .saturating_add(ASSUME_RETURN_MARGIN_MV)
            .min(ASSUME_RETURN_MAX_MV);
        if mv < NO_CELL_MV || mv >= i32::from(back) {
            self.under = 0;
            self.over = self.over.saturating_add(1);
        } else if mv < i32::from(threshold) {
            self.over = 0;
            self.under = self.under.saturating_add(1);
        } else {
            self.under = 0;
            self.over = 0;
        }
        if !self.assumed && self.under >= ASSUME_SAMPLES {
            self.assumed = true;
            defmt::info!(
                "battery: sample {=i32} mV, threshold {=u16} mV, battery operation assumed",
                mv,
                threshold
            );
        } else if self.assumed && self.over >= ASSUME_SAMPLES {
            self.assumed = false;
            defmt::info!(
                "battery: sample {=i32} mV, threshold {=u16} mV, assumed battery operation ended at {=u16} mV",
                mv,
                threshold,
                back
            );
        }
        self.decided |= self.assumed || self.under == 0;
        self.decided.then_some(self.assumed)
    }
}

/// Voltage margin below full used by the battery-power heuristic
const CHARGER_FLOAT_MARGIN_MV: u16 = 200;

/// Infer battery operation when estimated resting voltage is more than 200 mV below full.
/// This supplements boards that detect USB hosts but cannot directly detect wall chargers.
/// Return `false` until a nonzero resting estimate is available.
/// This is a voltage-based heuristic, not a direct measurement of the power source.
#[must_use]
pub fn on_cell_certain() -> bool {
    use portable_atomic::Ordering::Relaxed;

    let estimate = ESTIMATE.load(Relaxed);
    let est_mv = estimate as u16;
    if est_mv == 0 {
        return false;
    }
    let Some(curve) = unpack_curve(CURVE.load(Relaxed)) else {
        return false;
    };
    est_mv.saturating_add(CHARGER_FLOAT_MARGIN_MV) < curve.full_mv
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_mv_saturates() {
        publish(3812);
        assert_eq!(latest_mv(), Some(3812));
        publish(-1);
        assert_eq!(latest_mv(), None);
        publish(i32::MAX);
        assert_eq!(latest_mv(), Some(u16::MAX));
    }

    /// Seed a gauge with one resting sample while running on battery power
    fn seeded(curve: Curve, mv: i32) -> (Gauge, u8) {
        let mut g = Gauge::new(curve);
        let r = g.update(mv, PowerSource::Battery, 0).unwrap();
        (g, r.percent)
    }

    /// Transmit sag is excluded from the charge estimate but kept in the terminal voltage
    #[test]
    fn tx_sag_keeps_percent() {
        let (mut g, start) = seeded(Curve::GENERIC, 3900);
        let sag = g.update(3500, PowerSource::Battery, 9_000).unwrap();
        assert_eq!(sag.percent, start);
        assert!(sag.mv < 3900, "terminal voltage reflects the sag");
        let back = g.update(3900, PowerSource::Battery, 9_000).unwrap();
        assert_eq!(
            back.percent, start,
            "the rested reading returns to the starting percentage"
        );
    }

    #[test]
    fn charging_latches() {
        let mut g = Gauge::new(Curve::GENERIC);
        let high = g.update(4180, PowerSource::Charging, 0).unwrap();
        assert!(high.percent >= 95);
        // A lower charging voltage does not reduce the reported percentage
        let latched = g.update(3840, PowerSource::Charging, 0).unwrap();
        assert_eq!(
            latched.percent, high.percent,
            "on a charger the percentage only holds or rises"
        );
        // The first battery-powered sample replaces the charging estimate
        let real = g.update(3840, PowerSource::Battery, 0).unwrap();
        assert!(real.percent < 60, "the surface charge is not counted in the discharge");
    }

    #[test]
    fn unknown_source_unlatched() {
        let (mut g, start) = seeded(Curve::GENERIC, 3900);
        let lower = g.update(3700, PowerSource::Unknown, 0).unwrap();
        assert!(lower.percent < start, "Unknown is not a charger");
    }

    #[test]
    fn deadband_limits_step() {
        let mut g = Gauge::new(Curve::GENERIC);
        let first = g.update(3900, PowerSource::Battery, 0).unwrap();
        assert!(first.percent > 1, "the first report seeds outright, not up from zero");
        let jump = g.update(4200, PowerSource::Battery, 0).unwrap();
        assert_eq!(jump.percent, first.percent + 1, "a big jump moves one point");
    }

    #[test]
    fn below_cutoff_reaches_zero() {
        let mut g = Gauge::new(Curve::GENERIC);
        g.update(3900, PowerSource::Battery, 0).unwrap();
        for _ in 0..200 {
            g.update(3200, PowerSource::Battery, 0).unwrap();
        }
        let bottom = g.update(3200, PowerSource::Battery, 0).unwrap();
        assert_eq!(bottom.percent, 0);
    }

    /// Published charge over repeated updates, for readings reported for the AXP2101 and for changes of cell and source
    #[test]
    fn gauge_check_selection() {
        use PowerSource::{Battery, Charging};
        // (voltage estimate, gauge, source, updates, published charge after the last update)
        type Step = (u8, Option<u8>, PowerSource, u8, u8);
        let cases: [(&str, &[Step]); 9] = [
            ("agreeing gauge", &[(83, Some(97), Battery, 1, 97)]),
            (
                "wrong first reading",
                &[(84, Some(1), Battery, 1, 84), (84, Some(88), Battery, 4, 88)],
            ),
            ("difference of 35 points", &[(76, Some(41), Battery, 3, 76)]),
            ("no reading on a full cell", &[(97, None, Battery, 1, 97)]),
            (
                "charging before the first comparison",
                &[
                    (96, Some(70), Charging, 5, 96),
                    // The charging estimate is replaced at once
                    (80, Some(70), Battery, 1, 70),
                ],
            ),
            (
                "charging after a passed comparison",
                &[(60, Some(50), Battery, 1, 50), (90, Some(52), Charging, 5, 52)],
            ),
            (
                "charging after a failed comparison",
                &[(76, Some(41), Battery, 1, 76), (90, Some(42), Charging, 1, 90)],
            ),
            (
                "gauge that stops following the cell",
                &[(60, Some(50), Battery, 1, 50), (20, Some(50), Battery, 3, 47)],
            ),
            (
                "empty cell within the tolerance",
                &[(30, Some(28), Battery, 1, 28), (5, Some(28), Battery, 1, 5)],
            ),
        ];
        for (name, steps) in cases {
            let mut check = GaugeCheck::default();
            for &(voltage, gauge, source, updates, want) in steps {
                let mut last = None;
                for _ in 0..updates {
                    last = Some(check.update(voltage, Some(voltage), gauge, source).percent);
                }
                assert_eq!(last, Some(want), "{name}");
            }
        }

        // One reset per start, even after a change of the cell, and none without a resting voltage
        let mut check = GaugeCheck::default();
        let mut resets = |updates: u8, resting: Option<u8>| {
            let count = (0..updates)
                .filter(|_| check.update(90, resting, Some(1), Battery).reset)
                .count();
            check.clear();
            count
        };
        assert_eq!(resets(30, None), 0);
        assert_eq!(resets(GAUGE_RESET_AFTER - 1, Some(90)), 0);
        assert_eq!(resets(30, Some(90)), 1);
        assert_eq!(resets(30, Some(90)), 0);
    }

    /// Calibration bounds, checked on the pure helpers so parallel tests do not modify the shared factor
    #[test]
    fn calibration_bounded() {
        // A low reading needs an upward correction, and a matching reading needs none
        assert_eq!(super::full_cal_milli(4200, 4000), Some(1050));
        assert_eq!(super::full_cal_milli(4200, 4200), Some(1000));
        // Corrections outside the 0.5× to 2× range are rejected
        assert_eq!(super::full_cal_milli(4200, 2000), None); // 2.1x
        assert_eq!(super::full_cal_milli(4200, 9000), None); // 0.46x
        assert_eq!(super::full_cal_milli(4200, 0), None);
        // Explicitly supplied factors clamp to the supported range
        assert_eq!(super::clamp_multiplier(5000), 2000);
        assert_eq!(super::clamp_multiplier(100), 500);
        assert_eq!(super::clamp_multiplier(1050), 1050);
        // Linear scaling and the identity factor
        assert_eq!(super::scale(4000, 1050), 4200);
        assert_eq!(super::scale(4000, 1000), 4000);
    }
}
