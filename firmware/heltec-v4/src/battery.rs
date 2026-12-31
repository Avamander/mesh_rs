//! Battery sampling for the Heltec V4.
//! The sampling loop is `esp_common::battery`, and this module supplies the board's pin, divider ratio, and divider
//! switch.
//!
//! VBAT reaches ADC1 on GPIO1 through a divider.
//! On the R2 board ADC_CTRL (GPIO37) only connects the divider while a reading is taken, so it draws nothing at rest.
//! The R8 board does not have a divider switch.
//! The reading is published to `firmware_common::battery`, which the panel's power page and the console line both read
//! back.

use embassy_executor::{SpawnError, SpawnToken};
use embassy_time::{Duration, Timer};
use esp_common::battery::{AdcSampler, BatCal, CellSampler, Gate, ATTENUATION};
use esp_common::battery_hold::CellGauge;
use esp_hal::analog::adc::{Adc, AdcConfig};
use esp_hal::gpio::{Level, Output, OutputConfig};
use esp_hal::peripherals::{ADC1, GPIO1, GPIO37};
use firmware_common::battery_floor::{Limits, LI_ION_WAKE_MV};

/// The divider ratio of the R2 board in percent, where a plain half would be 200.
/// The two upstream references differ (5.42 against Meshtastic's 5.12), so this value needs an on-hardware calibration
/// check.
const R2_MULTIPLIER_PCT: i32 = 542;

/// The divider ratio of the R8 board in percent, 4.9 * 1.035 in both upstream references
const R8_MULTIPLIER_PCT: i32 = 507;

/// ADC_CTRL settle before the divider output is stable
const SETTLE: Duration = Duration::from_millis(10);

/// Drives ADC_CTRL (GPIO37) so the divider only loads the cell while it is read, or `None` without a divider switch
struct AdcCtrl<'d>(Option<Output<'d>>);

impl Gate for AdcCtrl<'_> {
    async fn open(&mut self) -> bool {
        if let Some(pin) = &mut self.0 {
            pin.set_high();
            Timer::after(SETTLE).await;
        }
        true
    }

    async fn close(&mut self) {
        if let Some(pin) = &mut self.0 {
            pin.set_low();
        }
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
    /// The divider switch, `None` on the R8 board
    pub adc_ctrl: Option<GPIO37<'static>>,
}

impl CellGauge for Divider {
    /// Limits of a Li-ion cell
    const LIMITS: Limits = Limits {
        floor_mv: 3300,
        wake_mv: LI_ION_WAKE_MV,
    };

    async fn read_once(&mut self, adc1: ADC1<'static>) -> Option<(i32, i32)> {
        let adc_ctrl = self.adc_ctrl.as_mut().map(|pin| pin.reborrow());
        sampler(adc1, self.vbat.reborrow(), adc_ctrl).sample().await
    }

    fn task(self, adc1: ADC1<'static>) -> Result<SpawnToken<impl Sized>, SpawnError> {
        battery_task(adc1, self)
    }
}

/// Sampler of the divider, with ADC_CTRL low until the first sample.
/// The divider ratio is that of the R2 board with ADC_CTRL and that of the R8 board without it.
fn sampler<'d>(
    adc1: ADC1<'static>,
    vbat: GPIO1<'d>,
    adc_ctrl: Option<GPIO37<'d>>,
) -> AdcSampler<GPIO1<'d>, AdcCtrl<'d>> {
    let mut config = AdcConfig::new();
    let pin = config.enable_pin_with_cal::<_, BatCal>(vbat, ATTENUATION);
    let adc = Adc::new(adc1, config);
    let multiplier_pct = if adc_ctrl.is_some() {
        R2_MULTIPLIER_PCT
    } else {
        R8_MULTIPLIER_PCT
    };
    let gate = AdcCtrl(adc_ctrl.map(|pin| Output::new(pin, Level::Low, OutputConfig::default())));
    AdcSampler::gated(adc, pin, multiplier_pct, gate)
}

#[embassy_executor::task]
async fn battery_task(adc1: ADC1<'static>, divider: Divider) {
    let curve = firmware_common::battery::Curve::GENERIC;
    esp_common::battery::run_sampler(sampler(adc1, divider.vbat, divider.adc_ctrl), curve, sink).await;
}
