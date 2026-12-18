//! Battery sampling for the Heltec V3.
//! The sampling loop is `esp_common::battery`, and this module supplies the board's pin, divider ratio, and divider
//! switch.
//!
//! VBAT reaches ADC1 on GPIO1 through a divider that a gate (GPIO37) only connects while a reading is taken, so the
//! divider draws nothing at rest.
//! The reading is published to `firmware_common::battery`, which the panel's power page and the console line both read
//! back.

use embassy_time::{Duration, Timer};
use esp_common::battery::{BatCal, Gate, ATTENUATION};
use esp_hal::analog::adc::{Adc, AdcConfig};
use esp_hal::gpio::{Flex, InputConfig, Level, OutputConfig, Pull};
use esp_hal::peripherals::{ADC1, GPIO1, GPIO37};

/// The divider ratio in percent, where a plain half would be 200.
/// The two upstream references differ (5.42 against Meshtastic's 5.12), so this value needs an on-hardware calibration
/// check.
const MULTIPLIER_PCT: i32 = 542;

/// Gate settle before the divider output is stable
const SETTLE: Duration = Duration::from_millis(10);

/// Drives the gate (GPIO37) so the divider only loads the cell while it is read.
/// `active` is the level that switches the divider in, probed at boot because it flipped at board revision 3.2.
struct DividerGate {
    pin: Flex<'static>,
    active: Level,
}

impl Gate for DividerGate {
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

#[embassy_executor::task]
pub async fn battery_task(adc1: ADC1<'static>, vbat: GPIO1<'static>, gate_pin: GPIO37<'static>) {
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
    let gate = DividerGate { pin: ctrl, active };

    let curve = firmware_common::battery::Curve::GENERIC;
    esp_common::battery::run_gated(adc, pin, MULTIPLIER_PCT, curve, sink, gate).await;
}
