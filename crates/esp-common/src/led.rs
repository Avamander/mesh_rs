//! PWM-driven LED for activity and status indication.
//!
//! Dimming prevents bright surface-mount LEDs from glaring, with each board supplying the pin and duty cycle.

use embedded_hal::digital::{ErrorType, OutputPin};
use esp_hal::gpio::interconnect::PeripheralOutput;
use esp_hal::ledc::LowSpeed;
use esp_hal::ledc::channel::{Channel, ChannelIFace};
use esp_hal::peripherals::LEDC;

use crate::pwm::{pwm_channel, pwm_pair};

/// Dimmed PWM LED driven as a plain [`OutputPin`].
/// `set_high` applies the configured lit duty cycle instead of full on, and `set_low` turns it off.
pub struct TxLed {
    channel: Channel<'static, LowSpeed>,
    /// Duty of a lit LED
    lit_pct: u8,
    /// Duty of an unlit LED, 100 when the pin sinks the LED
    unlit_pct: u8,
}

impl ErrorType for TxLed {
    type Error = core::convert::Infallible;
}

impl OutputPin for TxLed {
    fn set_low(&mut self) -> Result<(), Self::Error> {
        let _ = self.channel.set_duty(self.unlit_pct);
        Ok(())
    }

    fn set_high(&mut self) -> Result<(), Self::Error> {
        let _ = self.channel.set_duty(self.lit_pct);
        Ok(())
    }
}

/// Bring up the LEDC channel that drives the TX LED, initially off.
/// `duty_pct` is the duty of a lit LED, low enough to reduce the glare of a bright part since the eye's response is
/// nonlinear.
/// The channel outlives this call, so the timer it reads is stored in a `'static` cell.
/// The driver has no teardown, so the `Ledc` handle is free to drop once the two are built.
#[must_use]
pub fn tx_led(ledc: LEDC<'static>, pin: impl PeripheralOutput<'static>, duty_pct: u8) -> TxLed {
    // 24 kHz is above the flicker band, starting off. A failed bring-up leaves the LED off
    let (channel, ok) = pwm_channel(ledc, pin, 24, 0);
    if !ok {
        defmt::warn!("tx led config failed");
    }
    TxLed {
        channel,
        lit_pct: duty_pct,
        unlit_pct: 0,
    }
}

/// Bring up two LEDC channels for an LED sunk by `sink` and an LED sourced by `source`, both initially off.
/// `duty_pct` is the brightness of a lit LED.
#[must_use]
pub fn led_pair(
    ledc: LEDC<'static>,
    sink: impl PeripheralOutput<'static>,
    source: impl PeripheralOutput<'static>,
    duty_pct: u8,
) -> (TxLed, TxLed) {
    let (sink, source, ok) = pwm_pair(ledc, sink, source, 24, 100, 0);
    if !ok {
        defmt::warn!("led config failed");
    }
    (
        TxLed {
            channel: sink,
            lit_pct: 100 - duty_pct.min(100),
            unlit_pct: 100,
        },
        TxLed {
            channel: source,
            lit_pct: duty_pct,
            unlit_pct: 0,
        },
    )
}
