//! The two LEDs, which with the button are the whole user interface.
//!
//! GPIO 3 sinks its LED and GPIO 46 sources one, so the polarity is held here rather than at every
//! call site.
//! The variant declares GPIO 46 twice, as both `LED_PAIRING` and `LED_LORA`, so which of
//! the two LEDs on the case each pin drives needs a bench check.

use embedded_hal::digital::{ErrorType, OutputPin};
use esp_hal::gpio::{Level, Output, OutputConfig};
use esp_hal::peripherals::{GPIO3, GPIO46};

/// An LED and the level that lights it
pub struct Led {
    pin: Output<'static>,
    lit: Level,
}

impl Led {
    pub fn on(&mut self) {
        self.pin.set_level(self.lit);
    }

    pub fn off(&mut self) {
        self.pin.set_level(!self.lit);
    }

    pub fn set(&mut self, on: bool) {
        if on {
            self.on()
        } else {
            self.off()
        }
    }
}

impl ErrorType for Led {
    type Error = core::convert::Infallible;
}

/// Maps logical high to lit and low to off regardless of pin polarity, used by callers such as the radio loop
impl OutputPin for Led {
    fn set_high(&mut self) -> Result<(), Self::Error> {
        self.on();
        Ok(())
    }

    fn set_low(&mut self) -> Result<(), Self::Error> {
        self.off();
        Ok(())
    }
}

/// The status LED, off at boot
pub fn status(pin: GPIO3<'static>) -> Led {
    Led {
        pin: Output::new(pin, Level::High, OutputConfig::default()),
        lit: Level::Low,
    }
}

/// The pairing / LoRa LED, off at boot
pub fn activity(pin: GPIO46<'static>) -> Led {
    Led {
        pin: Output::new(pin, Level::Low, OutputConfig::default()),
        lit: Level::High,
    }
}
