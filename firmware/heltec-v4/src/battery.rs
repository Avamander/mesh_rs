//! Battery sampling for the Heltec V4.
//! The sampling loop is `esp_common::battery`, and this module supplies the board's pin, divider ratio, and divider
//! switch.
//!
//! VBAT reaches ADC1 on GPIO1 through a divider that ADC_CTRL (GPIO37) only connects while a reading is taken, so the
//! divider draws nothing at rest.
//! The reading is published to `firmware_common::battery`, which the panel's power page and the console line both read
//! back.

use embassy_time::{Duration, Timer};
use esp_common::battery::{BatCal, Gate, ATTENUATION};
use esp_hal::analog::adc::{Adc, AdcConfig};
use esp_hal::gpio::{Level, Output, OutputConfig};
use esp_hal::peripherals::{ADC1, GPIO1, GPIO37};

/// The divider ratio in percent, where a plain half would be 200.
/// The two upstream references differ (5.42 against Meshtastic's 5.12), so this value needs an on-hardware calibration
/// check.
const MULTIPLIER_PCT: i32 = 542;

/// ADC_CTRL settle before the divider output is stable
const SETTLE: Duration = Duration::from_millis(10);

/// Drives ADC_CTRL (GPIO37) so the divider only loads the cell while it is read
struct AdcCtrl(Output<'static>);

impl Gate for AdcCtrl {
    async fn open(&mut self) -> bool {
        self.0.set_high();
        Timer::after(SETTLE).await;
        true
    }

    async fn close(&mut self) {
        self.0.set_low();
    }
}

/// Publish the reading to the shared battery state, which the panel power page and the console line
/// read.
fn sink(millivolts: u16, _percent: u8) {
    firmware_common::battery::publish(i32::from(millivolts));
}

#[embassy_executor::task]
pub async fn battery_task(adc1: ADC1<'static>, vbat: GPIO1<'static>, adc_ctrl: GPIO37<'static>) {
    let mut config = AdcConfig::new();
    let pin = config.enable_pin_with_cal::<_, BatCal>(vbat, ATTENUATION);
    let adc = Adc::new(adc1, config);
    let gate = AdcCtrl(Output::new(adc_ctrl, Level::Low, OutputConfig::default()));
    let curve = firmware_common::battery::Curve::GENERIC;
    esp_common::battery::run_gated(adc, pin, MULTIPLIER_PCT, curve, sink, gate).await;
}
