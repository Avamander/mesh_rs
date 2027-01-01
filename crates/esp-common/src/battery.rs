//! Battery sampling through the calibrated internal ADC, an external ADC or a BQ27220 fuel gauge.
//!
//! Boards configure ADC pins because esp-hal's calibration setup requires a private trait.
//! A board with an external ADC or a power management IC implements [`CellSampler`].
//! This module handles sampling intervals, divider scaling, filtering, and publication.

use bq27220::Bq27220;
use embassy_time::{Duration, Timer};
use esp_hal::Blocking;
use esp_hal::analog::adc::{Adc, AdcCalCurve, AdcChannel, AdcPin, Attenuation};
use firmware_common::battery::{Gauge, GaugeCheck, Reading};
use firmware_common::charger::{ChargeState, Charger};
use firmware_common::power::{Beat, Cadence, PowerSource, hold_awake, note_power_source};
use mesh_core::battery::Curve;

use crate::bus::I2cDev;

/// Sample every 30 seconds in normal mode and every 120 seconds in reduced-power modes
const CADENCE: Cadence = Cadence::new(30_000, 120_000, 120_000);

/// ADC attenuation used for the supported battery-divider inputs
pub const ATTENUATION: Attenuation = Attenuation::_11dB;

/// Battery ADC peripheral: ADC1 on ESP32-S3 (ADC2 with `battery-adc2`), ADC2 on ESP32-P4 for the GPIO53 divider
#[cfg(all(feature = "esp32s3", not(feature = "battery-adc2")))]
pub type CellAdc = esp_hal::peripherals::ADC1<'static>;
#[cfg(any(feature = "esp32p4", all(feature = "esp32s3", feature = "battery-adc2")))]
pub type CellAdc = esp_hal::peripherals::ADC2<'static>;

/// eFuse-based curve calibration that returns ADC-pin voltage in millivolts
pub type BatCal = AdcCalCurve<CellAdc>;

/// Consecutive failed samples or gauge reads after which the last reading is withdrawn
const WITHDRAW_AFTER: u8 = 3;

/// Number of conversions averaged while a switched divider is connected
const GATED_BURST: u32 = 8;

/// Control a switched voltage divider around each sample.
/// `open` connects the divider, waits for settling and returns whether the divider is connected, and `close`
/// disconnects it after sampling.
/// Use [`NoGate`] for an always-connected divider.
#[allow(async_fn_in_trait, reason = "one implementor per board, never boxed")]
pub trait Gate {
    async fn open(&mut self) -> bool;
    async fn close(&mut self);
}

/// No-op gate for an always-connected voltage divider
pub struct NoGate;

impl Gate for NoGate {
    async fn open(&mut self) -> bool {
        true
    }
    async fn close(&mut self) {}
}

/// Source of cell voltage samples, with an optional fuel gauge
#[allow(async_fn_in_trait, reason = "one implementor per board, never boxed")]
pub trait CellSampler {
    /// Take one sample and return `(pin_mv, cell_mv)`, or `None` if it failed
    async fn sample(&mut self) -> Option<(i32, i32)>;

    /// Whether [`CellSampler::charge_percent`] reads a fuel gauge, which [`run_sampler`] compares with the voltage
    const HAS_GAUGE: bool = false;

    /// Charge percentage of the fuel gauge, or `None` without a reading
    async fn charge_percent(&mut self) -> Option<u8> {
        None
    }

    /// Restart the estimate of the fuel gauge
    async fn reset_gauge(&mut self) {}
}

/// Internal ADC input on a battery divider that `gate` connects for each sample
pub struct AdcSampler<P, G> {
    adc: Adc<'static, CellAdc, Blocking>,
    pin: AdcPin<P, CellAdc, BatCal>,
    multiplier_pct: i32,
    gate: G,
    /// Conversions averaged per sample
    conversions: u32,
}

impl<P: AdcChannel, G: Gate> AdcSampler<P, G> {
    /// Sampler of a switched divider, averaging a burst of conversions per sample.
    /// `multiplier_pct` converts pin voltage to cell voltage: 200 represents a 2:1 divider.
    #[must_use]
    pub fn gated(
        adc: Adc<'static, CellAdc, Blocking>,
        pin: AdcPin<P, CellAdc, BatCal>,
        multiplier_pct: i32,
        gate: G,
    ) -> AdcSampler<P, G> {
        AdcSampler {
            adc,
            pin,
            multiplier_pct,
            gate,
            conversions: GATED_BURST,
        }
    }
}

impl<P: AdcChannel, G: Gate> CellSampler for AdcSampler<P, G> {
    async fn sample(&mut self) -> Option<(i32, i32)> {
        let connected = self.gate.open().await;
        let reading = connected
            .then(|| sample_mv(&mut self.adc, &mut self.pin, self.multiplier_pct, self.conversions))
            .flatten();
        self.gate.close().await;
        reading
    }
}

/// Continuously sample an always-connected battery divider.
/// `multiplier_pct` converts pin voltage to cell voltage: 200 represents a 2:1 divider.
/// `curve` defines the cell chemistry and usable voltage range.
///
/// `publish` receives `(millivolts, percent)`.
/// The callback avoids requiring the `firmware_common::ui` feature on boards without a display.
pub async fn run<P: AdcChannel>(
    adc: Adc<'static, CellAdc, Blocking>,
    pin: AdcPin<P, CellAdc, BatCal>,
    multiplier_pct: i32,
    curve: Curve,
    publish: fn(u16, u8),
) {
    let sampler = AdcSampler {
        adc,
        pin,
        multiplier_pct,
        gate: NoGate,
        conversions: 1,
    };
    run_sampler(sampler, curve, publish).await;
}

/// Continuously sample a switched battery divider.
/// Connect `gate`, average a burst of conversions, then disconnect it before the next interval.
pub async fn run_gated<P: AdcChannel, G: Gate>(
    adc: Adc<'static, CellAdc, Blocking>,
    pin: AdcPin<P, CellAdc, BatCal>,
    multiplier_pct: i32,
    curve: Curve,
    publish: fn(u16, u8),
    gate: G,
) {
    run_sampler(AdcSampler::gated(adc, pin, multiplier_pct, gate), curve, publish).await;
}

/// Poll a BQ27220 fuel gauge and charger, reporting voltage, charge, and power source.
/// Use gauge-reported charge when its configuration is valid, otherwise estimate from voltage.
/// `publish` receives `(millivolts, percent)` without requiring a UI dependency.
pub async fn run_gauge(gauge_i2c: I2cDev, charger_i2c: I2cDev, publish: fn(u16, u8)) -> ! {
    // Poll conservatively to avoid exceeding the gauge's command-rate limit
    const BEAT: Duration = Duration::from_secs(5);

    let mut gauge = Bq27220::new(gauge_i2c);
    let mut charger = Charger::probe(charger_i2c).await;
    if charger.is_none() {
        defmt::warn!("charger not detected");
    }
    // Check gauge configuration once at startup to select the charge-estimation method
    let trusted = matches!(gauge.configured().await, Ok(true));
    if !trusted {
        defmt::warn!("battery: gauge configuration unavailable");
    }
    let curve = Curve::GENERIC;
    let mut misses: u8 = 0;
    loop {
        Timer::after(BEAT).await;
        // Keep peripheral clocks running until the I2C transfers complete
        let _awake = hold_awake();
        match gauge.read().await {
            Ok(reading) if reading.battery_present() => {
                let percent = if trusted {
                    reading.soc_percent
                } else {
                    curve.percent(i32::from(reading.voltage_mv))
                };
                misses = 0;
                firmware_common::battery::note_level(Some(percent));
                firmware_common::power::note_soc(percent);
                publish(reading.voltage_mv, percent);
            }
            // Keep the last reading for the panel when no battery is detected, but the Battery
            // Service rejects reads rather than report it.
            Ok(_) => firmware_common::battery::note_level(None),
            Err(_) => {
                defmt::debug!("battery: gauge read failed");
                misses = misses.saturating_add(1);
                if misses == WITHDRAW_AFTER {
                    firmware_common::battery::note_level(None);
                }
            }
        }
        if let Some(charger) = charger.as_mut() {
            match charger.status().await {
                Ok(status) => {
                    let source = match (status.power_good, status.state) {
                        (false, _) => PowerSource::Battery,
                        (true, ChargeState::PreCharge | ChargeState::FastCharge) => PowerSource::Charging,
                        (true, _) => PowerSource::Plugged,
                    };
                    note_power_source(source);
                }
                Err(_) => defmt::debug!("charger: status read failed"),
            }
        }
    }
}

/// Continuously sample the cell with `sampler`, and publish the filtered voltage and the charge.
/// The charge is the voltage estimate, or the percentage of a fuel gauge that passes [`GaugeCheck`].
/// `curve` defines the cell chemistry and usable voltage range.
/// `publish` receives `(millivolts, percent)`.
pub async fn run_sampler<S: CellSampler>(mut sampler: S, curve: Curve, publish: fn(u16, u8)) {
    let mut gauge = Gauge::new(curve);
    let mut check = GaugeCheck::default();
    let mut last: Option<Reading> = None;
    let mut misses: u8 = 0;
    let mut beat = Beat::new(CADENCE);
    #[cfg(feature = "battery-assume")]
    let mut detector = firmware_common::battery::AssumeDetector::new();
    #[cfg(feature = "battery-floor")]
    let mut cutoff = firmware_common::battery_floor::Cutoff::new();
    loop {
        // Whether the next sample is due after `CUTOFF_RESAMPLE` instead of the sampling interval
        #[cfg(feature = "battery-floor")]
        let mut resample = false;
        // Sample after the transmit sag has recovered, since battery detection compares single samples
        #[cfg(feature = "battery-assume")]
        firmware_common::transport::wait_tx_quiet(
            firmware_common::battery::SAMPLE_AFTER_TX,
            firmware_common::battery::SAMPLE_WAIT_MAX,
        )
        .await;
        let reading = sampler.sample().await;
        // A failed sample republishes the previous reading until `WITHDRAW_AFTER` consecutive failures withdraw it
        if let Some((pin_mv, cell_mv)) = reading {
            misses = 0;
            firmware_common::battery::note_probe(pin_mv, cell_mv);
            // Battery detection uses the sample and not the gauge reading, which is `None` for a cell under the
            // curve's empty voltage.
            #[cfg(feature = "battery-assume")]
            firmware_common::power::note_battery_assumed(
                detector.update(cell_mv, firmware_common::battery::assume_mv()),
            );
            #[cfg(feature = "battery-floor")]
            {
                resample = cutoff.update(cell_mv, firmware_common::power::battery_assumed());
            }
            // An assumed battery source lets the gauge report a cell under the curve's empty voltage
            #[cfg(feature = "battery-assume")]
            let source = firmware_common::power::effective_source();
            #[cfg(not(feature = "battery-assume"))]
            let source = firmware_common::power::power_source();
            last = gauge.update(cell_mv, source, firmware_common::engine::tx_airtime_us());
            if S::HAS_GAUGE {
                if let Some(reading) = last.as_mut() {
                    let charge = sampler.charge_percent().await;
                    let resting = gauge.resting_percent();
                    defmt::info!("battery: gauge {}, voltage {} (percent)", charge, reading.percent);
                    let selection = check.update(reading.percent, resting, charge, source);
                    reading.percent = selection.percent;
                    if selection.reset {
                        defmt::warn!("battery: fuel gauge differs from the cell voltage, resetting the gauge");
                        sampler.reset_gauge().await;
                    }
                } else {
                    check.clear();
                }
            }
            firmware_common::battery::note_level(last.map(|r| r.percent));
        } else {
            misses = misses.saturating_add(1);
            if misses >= WITHDRAW_AFTER && last.take().is_some() {
                firmware_common::battery::note_level(None);
                check.clear();
            }
        }
        match last {
            Some(r) => {
                firmware_common::power::note_soc(r.percent);
                // USB SOF detection alone cannot identify battery power.
                // Use the voltage-based heuristic to permit reduced-power operation when the source is otherwise
                // unknown.
                #[cfg(not(feature = "battery-assume"))]
                firmware_common::power::note_on_cell(firmware_common::battery::on_cell_certain());
                publish(r.mv, r.percent);
                defmt::info!("battery: {}.{:03}V {}%", r.mv / 1000, r.mv % 1000, r.percent);
            }
            // Without a battery reading, do not infer that the board is running on its cell
            #[cfg(not(feature = "battery-assume"))]
            None => firmware_common::power::note_on_cell(false),
            // Battery detection reported this sample above, and a cell under the empty voltage has no gauge reading
            #[cfg(feature = "battery-assume")]
            None => {}
        }
        #[cfg(feature = "battery-floor")]
        if resample {
            Timer::after(firmware_common::battery_floor::CUTOFF_RESAMPLE).await;
            continue;
        }
        beat.next().await;
    }
}

/// Average `samples` blocking ADC conversions and return `(pin_mv, cell_mv)`.
/// Return `None` if any conversion fails. Callers must supply a nonzero sample count.
pub fn sample_mv<P: AdcChannel>(
    adc: &mut Adc<'static, CellAdc, Blocking>,
    pin: &mut AdcPin<P, CellAdc, BatCal>,
    multiplier_pct: i32,
    samples: u32,
) -> Option<(i32, i32)> {
    // Calibration already returns millivolts, so apply only the divider multiplier here
    let mut sum: i32 = 0;
    for _ in 0..samples {
        sum += i32::from(nb::block!(adc.read_oneshot(pin)).ok()?);
    }
    let pin_mv = sum / samples as i32;
    let cell_mv = sum * multiplier_pct / (samples as i32 * 100);
    Some((pin_mv, cell_mv))
}
