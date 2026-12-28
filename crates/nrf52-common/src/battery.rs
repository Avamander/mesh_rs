//! Battery measurement through a resistor divider and one SAADC channel.
//!
//! This module provides voltage conversion, charge estimation, console reporting, and sampling at
//! the power mode's cadence.
//! For a switched divider, [`Gate`] enables the divider, waits for it to
//! settle, and disables it after each conversion. A continuously connected divider needs no gate.
//! The supply detector determines the board's power source, with charger status lines refining it
//! through `supply::set_refine`.

use embassy_nrf::gpio::Output;
use embassy_nrf::saadc::{ChannelConfig, Gain, Input, Saadc, Time};
use embassy_time::{Duration, Timer};
use firmware_common::battery::{Curve, Gauge};
use firmware_common::power::{Beat, Cadence, PowerSource};

/// Cell sampling interval: 30 s in Full mode and 120 s in the reduced modes.
/// With `battery-floor`, the next sample after a sample under the floor is due after `CUTOFF_RESAMPLE`.
const CADENCE: Cadence = Cadence::new(30_000, 120_000, 120_000);

/// The schematic-dependent parameters of a board's cell sense
#[derive(Clone, Copy)]
pub struct Sense {
    /// The HAL default is 1/6, a 3.6 V full scale on the 0.6 V internal reference
    pub gain: Gain,
    /// TACQ, which the divider's source impedance sets
    pub tacq: Time,
    /// The SAADC's full scale at `gain`, in millivolts
    pub full_scale_mv: i32,
    /// The divider's ratio in thousandths, cell over pin
    pub multiplier_milli: i32,
    pub curve: Curve,
    /// Receives a settled reading: `publish_telemetry` on screenless boards, or the UI store's `set_battery` on panel
    /// boards.
    pub publish: fn(u16, u8),
}

/// The switch that puts a divider across the cell, high for on
pub struct Gate {
    pub pin: Output<'static>,
    /// Time for the divider to charge once it is switched in
    pub settle: Duration,
}

/// The cell sense a board passes to its battery task
pub struct Battery {
    pub saadc: Saadc<'static, 1>,
    pub gate: Option<Gate>,
    pub sense: Sense,
}

impl Sense {
    /// One SAADC channel at this sense's scale
    #[must_use]
    pub fn channel<'d>(&self, pin: impl Input + 'd) -> ChannelConfig<'d> {
        let mut channel = ChannelConfig::single_ended(pin);
        channel.gain = self.gain;
        channel.time = self.tacq;
        channel
    }

    /// The voltage at the pin, before the divider is undone
    #[must_use]
    pub fn pin_to_mv(&self, raw: i16) -> i32 {
        i32::from(raw.max(0)) * self.full_scale_mv / 4096
    }

    /// A raw reading as a cell voltage, the same arithmetic every `board-check` probe uses.
    ///
    /// The full-scale division comes before the divider multiplier, because applying both factors
    /// at once overflows an `i32` on a floating pin's reading.
    /// This loses one rounding step at the pin, a few millivolts at the cell.
    #[must_use]
    pub fn raw_to_mv(&self, raw: i16) -> i32 {
        self.pin_to_mv(raw) * self.multiplier_milli / 1000
    }
}

/// [`Sense::publish`] for a board whose telemetry reads the cell off `firmware_common::battery`
pub fn publish_telemetry(mv: u16, _percent: u8) {
    firmware_common::battery::publish(i32::from(mv));
}

/// The supply for the console line
fn supply_text(source: PowerSource) -> &'static str {
    match source {
        PowerSource::Battery => "on battery",
        PowerSource::Charging => "charging",
        PowerSource::Unknown => "supply unknown",
        PowerSource::Plugged => "external power",
    }
}

/// Switch the divider in, let it charge, convert, and take it back out
pub async fn sample(saadc: &mut Saadc<'static, 1>, gate: Option<&mut Gate>) -> i16 {
    let mut buf = [0i16; 1];
    match gate {
        Some(gate) => {
            gate.pin.set_high();
            Timer::after(gate.settle).await;
            saadc.sample(&mut buf).await;
            gate.pin.set_low();
        }
        None => saadc.sample(&mut buf).await,
    }
    buf[0]
}

/// One cell reading in millivolts, calibrated, with the untrustworthy first conversion after the
/// calibration discarded.
/// Used by checks that run before the task starts.
pub async fn read_once(battery: &mut Battery) -> i32 {
    battery.saadc.calibrate().await;
    let _ = sample(&mut battery.saadc, battery.gate.as_mut()).await;
    let raw = sample(&mut battery.saadc, battery.gate.as_mut()).await;
    battery.sense.raw_to_mv(raw)
}

/// Sample the cell on the power mode's cadence, publish the gauge's settled reading, and note the
/// pin voltage for the battery console command's calibration check.
#[embassy_executor::task]
pub async fn battery_task(battery: Battery) {
    let Battery {
        mut saadc,
        mut gate,
        sense,
    } = battery;
    saadc.calibrate().await;
    // The first conversion after calibration is not trustworthy, so taking it here keeps it out of
    // the gauge's average.
    let _ = sample(&mut saadc, gate.as_mut()).await;

    let mut gauge = Gauge::new(sense.curve);
    let mut beat = Beat::new(CADENCE);
    #[cfg(feature = "battery-floor")]
    let mut cutoff = firmware_common::battery_floor::Cutoff::new();
    loop {
        // Sample after the voltage sag of a transmission has ended, since the runtime cutoff compares single samples
        #[cfg(feature = "battery-floor")]
        firmware_common::transport::wait_tx_quiet(
            firmware_common::battery::SAMPLE_AFTER_TX,
            firmware_common::battery::SAMPLE_WAIT_MAX,
        )
        .await;
        let raw = sample(&mut saadc, gate.as_mut()).await;
        let mv = sense.raw_to_mv(raw);
        firmware_common::battery::note_probe(sense.pin_to_mv(raw), mv);

        // The supply detector determines the power source, including the charger lines
        let source = firmware_common::power::power_source();
        #[cfg(feature = "battery-floor")]
        let resample = cutoff.update(mv, source.on_battery());
        let reading = gauge.update(mv, source, firmware_common::engine::tx_airtime_us());
        firmware_common::battery::note_level(reading.map(|r| r.percent));
        if let Some(reading) = reading {
            firmware_common::power::note_soc(reading.percent);
            (sense.publish)(reading.mv, reading.percent);
            defmt::info!(
                "battery: {=u16}.{=u16:03}V {=u8}%, {=str}",
                reading.mv / 1000,
                reading.mv % 1000,
                reading.percent,
                supply_text(source),
            );
        }
        #[cfg(feature = "battery-floor")]
        if resample {
            Timer::after(firmware_common::battery_floor::CUTOFF_RESAMPLE).await;
            continue;
        }
        beat.next().await;
    }
}
