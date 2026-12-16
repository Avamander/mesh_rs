//! One LED as an on/off switch, with the polarity held here rather than at every call site

use core::convert::Infallible;

use embassy_nrf::Peri;
use embassy_nrf::gpio::{Level, Output, OutputDrive, Pin};
use embedded_hal::digital::{ErrorType, OutputPin};

use crate::gpio_early::ActiveLevel;

pub struct Led {
    pin: Output<'static>,
    active_level: ActiveLevel,
}

impl Led {
    /// Claim the LED, initially off
    #[must_use]
    pub fn new(pin: Peri<'static, impl Pin>, active_level: ActiveLevel) -> Led {
        let inactive_level = match active_level {
            ActiveLevel::Low => Level::High,
            ActiveLevel::High => Level::Low,
        };
        Led {
            pin: Output::new(pin, inactive_level, OutputDrive::Standard),
            active_level,
        }
    }

    pub fn on(&mut self) {
        match self.active_level {
            ActiveLevel::Low => self.pin.set_low(),
            ActiveLevel::High => self.pin.set_high(),
        }
    }

    pub fn off(&mut self) {
        match self.active_level {
            ActiveLevel::Low => self.pin.set_high(),
            ActiveLevel::High => self.pin.set_low(),
        }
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
