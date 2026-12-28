//! Battery sampling for the Heltec V3.
//! The sampling loop is `esp_common::battery`, and this module supplies the board's pin, divider ratio, and divider
//! switch.
//!
//! VBAT reaches ADC1 on GPIO1 through a divider that a gate (GPIO37) only connects while a reading is taken, so the
//! divider draws nothing at rest.
//! The reading is published to `firmware_common::battery`, which the panel's power page and the console line both read
//! back.

use embassy_executor::{SpawnError, SpawnToken};
use embassy_time::{Duration, Timer};
use esp_common::battery::{AdcSampler, BatCal, CellSampler, Gate, ATTENUATION};
use esp_common::battery_hold::CellGauge;
use esp_hal::analog::adc::{Adc, AdcConfig};
use esp_hal::gpio::{Flex, InputConfig, Level, OutputConfig, Pull};
use esp_hal::peripherals::{ADC1, GPIO1, GPIO37};
use firmware_common::battery_floor::{Limits, LI_ION_WAKE_MV};

/// The divider ratio in percent, where a plain half would be 200.
/// The two upstream references differ (5.42 against Meshtastic's 5.12), so this value needs an on-hardware calibration
/// check.
const MULTIPLIER_PCT: i32 = 542;

/// Gate settle before the divider output is stable
const SETTLE: Duration = Duration::from_millis(10);

/// Drives the gate (GPIO37) so the divider only loads the cell while it is read.
/// `active` is the level that switches the divider in, probed at boot because it flipped at board revision 3.2.
struct DividerGate<'d> {
    pin: Flex<'d>,
    active: Level,
}

impl Gate for DividerGate<'_> {
    async fn open(&mut self) -> bool {
        self.pin.set_level(self.active);
        Timer::after(SETTLE).await;
        true
    }

    async fn close(&mut self) {
        self.pin.set_level(!self.active);
    }
}

/// Publish the reading to the shared battery state, which the panel power page and the console line
/// read.
fn sink(millivolts: u16, _percent: u8) {
    firmware_common::battery::publish(i32::from(millivolts));
}

/// Pins of the battery divider
pub struct Divider {
    pub vbat: GPIO1<'static>,
    pub gate: GPIO37<'static>,
}

impl CellGauge for Divider {
    /// Limits of a Li-ion cell
    const LIMITS: Limits = Limits {
        floor_mv: 3300,
        wake_mv: LI_ION_WAKE_MV,
    };

    async fn read_once(&mut self, adc1: ADC1<'static>) -> Option<(i32, i32)> {
        sampler(adc1, self.vbat.reborrow(), self.gate.reborrow()).sample().await
    }

    fn task(self, adc1: ADC1<'static>) -> Result<SpawnToken<impl Sized>, SpawnError> {
        battery_task(adc1, self)
    }
}

/// Sampler of the divider, with the gate inactive until the first sample
fn sampler<'d>(adc1: ADC1<'static>, vbat: GPIO1<'d>, gate_pin: GPIO37<'d>) -> AdcSampler<GPIO1<'d>, DividerGate<'d>> {
    let mut config = AdcConfig::new();
    let pin = config.enable_pin_with_cal::<_, BatCal>(vbat, ATTENUATION);
    let adc = Adc::new(adc1, config);

    // The gate's polarity flipped at board revision 3.2.
    // Its resting level identifies the revision, so probe it as an input and take the inverse as the level that
    // switches the divider in.
    let mut ctrl = Flex::new(gate_pin);
    ctrl.apply_input_config(&InputConfig::default().with_pull(Pull::None));
    ctrl.set_input_enable(true);
    let active = !ctrl.level();
    // Hold it inactive as an output until the first reading
    ctrl.set_level(!active);
    ctrl.apply_output_config(&OutputConfig::default());
    ctrl.set_output_enable(true);
    AdcSampler::gated(adc, pin, MULTIPLIER_PCT, DividerGate { pin: ctrl, active })
}

#[embassy_executor::task]
async fn battery_task(adc1: ADC1<'static>, divider: Divider) {
    let curve = firmware_common::battery::Curve::GENERIC;
    esp_common::battery::run_sampler(sampler(adc1, divider.vbat, divider.gate), curve, sink).await;
}
