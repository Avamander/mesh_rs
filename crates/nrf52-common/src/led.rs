//! One LED as a dimmed on/off switch, with the polarity held here rather than at every call site.
//!
//! A lit LED is driven by a PWM block at [`BRIGHTNESS_PCT`].
//! An unlit LED is held at its inactive level by the GPIO with the PWM block disabled.

use core::convert::Infallible;
use core::sync::atomic::AtomicU16;

use embassy_nrf::Peri;
use embassy_nrf::gpio::{Level, Output, OutputDrive, Pin, Port};
use embassy_nrf::pac;
use embassy_nrf::pac::pwm::{Pwm, vals};
use embassy_nrf::pac::shared::regs::Psel;
use embedded_hal::digital::{ErrorType, OutputPin};

use crate::gpio_early::{ActiveLevel, EarlyLed, EarlyPin};

/// Duty cycle of a lit LED in percent
pub const BRIGHTNESS_PCT: u16 = 25;
/// PWM block of a board's transmit or status LED
pub const PRIMARY: Pwm = pac::PWM2;
/// PWM block of an LED that is lit independently of the [`PRIMARY`] LED
const SECONDARY: Pwm = pac::PWM3;

/// Counter top at the 16 MHz PWM clock, a 62.5 µs period
const TOP: u16 = 1000;
/// Compare value of a lit LED
const LIT: u16 = (TOP as u32 * BRIGHTNESS_PCT as u32 / 100) as u16;
/// `POLARITY = FallingEdge` (bit 15): output is high while counter is below compare
const FALLING_EDGE: u16 = 0x8000;
/// Sequence of a lit active-high LED, in RAM because EasyDMA cannot read flash
static ACTIVE_HIGH: AtomicU16 = AtomicU16::new(LIT | FALLING_EDGE);
/// Sequence of a lit active-low LED
static ACTIVE_LOW: AtomicU16 = AtomicU16::new(LIT);

/// The register-level handle of the LED on `pin`
#[must_use]
pub fn early(pin: &impl Pin, active_level: ActiveLevel) -> EarlyLed {
    let port = match pin.port() {
        Port::Port0 => pac::P0,
        Port::Port1 => pac::P1,
    };
    EarlyLed::new(EarlyPin::new(port, pin.pin()), active_level)
}

/// Light `led` from `pwm`.
/// The pin must already be an output at its inactive level.
pub fn light(pwm: Pwm, led: EarlyLed) {
    darken(pwm);
    let port = u32::from(led.pin.port == pac::P1);
    let sequence = match led.active_level {
        ActiveLevel::High => &ACTIVE_HIGH,
        ActiveLevel::Low => &ACTIVE_LOW,
    };
    pwm.psel().out(0).write_value(Psel(port << 5 | u32::from(led.pin.pin)));
    pwm.enable().write(|w| w.set_enable(true));
    pwm.mode().write(|w| w.set_updown(vals::Updown::Up));
    pwm.prescaler()
        .write(|w| w.set_prescaler(vals::Prescaler::from_bits(0)));
    pwm.countertop().write(|w| w.set_countertop(TOP));
    pwm.loop_().write(|w| w.set_cnt(vals::LoopCnt::Disabled));
    pwm.decoder().write(|w| {
        w.set_load(vals::Load::Common);
        w.set_mode(vals::Mode::RefreshCount);
    });
    let seq = pwm.dma().seq(0);
    seq.ptr().write_value(sequence.as_ptr() as u32);
    seq.maxcnt().write(|w| w.0 = 1);
    seq.refresh().write(|w| w.0 = 0);
    seq.enddelay().write(|w| w.0 = 0);
    // The PWM repeats the loaded compare value until it is stopped
    pwm.tasks_dma().seq(0).start().write_value(1);
}

/// Stop `pwm`, which returns its pin to the inactive level set in the GPIO
pub fn darken(pwm: Pwm) {
    pwm.tasks_stop().write_value(1);
    pwm.enable().write(|w| w.set_enable(false));
    pwm.psel().out(0).write_value(Psel(1 << 31));
}

pub struct Led {
    /// The claimed pin, an output at the inactive level
    _pin: Output<'static>,
    led: EarlyLed,
    pwm: Pwm,
}

impl Led {
    /// Claim the board's transmit or status LED, initially off
    #[must_use]
    pub fn new(pin: Peri<'static, impl Pin>, active_level: ActiveLevel) -> Led {
        Led::on_pwm(PRIMARY, pin, active_level)
    }

    /// Claim an LED that is lit independently of the LED from [`Led::new`], initially off
    #[must_use]
    pub fn secondary(pin: Peri<'static, impl Pin>, active_level: ActiveLevel) -> Led {
        Led::on_pwm(SECONDARY, pin, active_level)
    }

    fn on_pwm(pwm: Pwm, pin: Peri<'static, impl Pin>, active_level: ActiveLevel) -> Led {
        let inactive_level = match active_level {
            ActiveLevel::Low => Level::High,
            ActiveLevel::High => Level::Low,
        };
        let led = early(&*pin, active_level);
        Led {
            _pin: Output::new(pin, inactive_level, OutputDrive::Standard),
            led,
            pwm,
        }
    }

    pub fn on(&mut self) {
        light(self.pwm, self.led);
    }

    pub fn off(&mut self) {
        darken(self.pwm);
    }
}

impl Drop for Led {
    /// Disable the PWM block, which otherwise continues to drive the pin
    fn drop(&mut self) {
        self.off();
    }
}

impl ErrorType for Led {
    type Error = Infallible;
}

/// `OutputPin::set_high` turns the LED on and `set_low` turns it off, regardless of electrical
/// polarity. Callers such as the radio loop therefore need not know the board's LED polarity.
impl OutputPin for Led {
    fn set_high(&mut self) -> Result<(), Infallible> {
        self.on();
        Ok(())
    }

    fn set_low(&mut self) -> Result<(), Infallible> {
        self.off();
        Ok(())
    }
}
