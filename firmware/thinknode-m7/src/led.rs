//! The two LEDs, which with the button are the whole user interface.
//!
//! GPIO 3 sinks its LED and GPIO 46 sources its LED, so the polarity is held here rather than at every
//! call site.
//! The variant declares GPIO 46 twice, as both `LED_PAIRING` and `LED_LORA`, so the physical
//! case LED driven by each pin needs a bench check.

pub use esp_common::led::TxLed as Led;
use esp_hal::peripherals::{GPIO3, GPIO46, LEDC};

/// Duty cycle of a lit LED in percent
const DUTY_PCT: u8 = 25;

/// The status LED and the pairing / LoRa LED, off at boot
pub fn claim(ledc: LEDC<'static>, status: GPIO3<'static>, activity: GPIO46<'static>) -> (Led, Led) {
    esp_common::led::led_pair(ledc, status, activity, DUTY_PCT)
}
