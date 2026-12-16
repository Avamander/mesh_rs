//! PWM-driven activity LED for transmit indication.
//!
//! Dimming prevents bright surface-mount LEDs from glaring.
//! Each board supplies the pin and resting
//! duty cycle as constructor arguments.

use embedded_hal::digital::{ErrorType, OutputPin};
use esp_hal::gpio::interconnect::PeripheralOutput;
use esp_hal::ledc::LowSpeed;
use esp_hal::ledc::channel::{Channel, ChannelIFace};
use esp_hal::peripherals::LEDC;

use crate::pwm::pwm_channel;

/// The transmit-activity LED, driven as a dimmed PWM.
/// `set_high` sets the board's chosen duty instead of full on, and `set_low` turns it off.
/// The radio loop drives it as a plain [`OutputPin`].
pub struct TxLed {
    channel: Channel<'static, LowSpeed>,
    duty_pct: u8,
}

impl ErrorType for TxLed {
    type Error = core::convert::Infallible;
}

impl OutputPin for TxLed {
    fn set_low(&mut self) -> Result<(), Self::Error> {
        let _ = self.channel.set_duty(0);
        Ok(())
    }

    fn set_high(&mut self) -> Result<(), Self::Error> {
        let _ = self.channel.set_duty(self.duty_pct);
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
    TxLed { channel, duty_pct }
}
