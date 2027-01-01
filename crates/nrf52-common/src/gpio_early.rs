//! Raw-register GPIO operations before HAL initialization.
//!
//! These operations run at the start of `main`, before clocks, the executor, or drivers are
//! initialized, so a later hang cannot disable the DFU button check or boot marker.
//! `embassy_nrf::gpio` cannot be used until after `init`.
//! Each board supplies its pin and polarity.

use embassy_nrf::pac;
use embassy_nrf::pac::gpio::vals;

/// GPIO port block and bit index for raw-register pin operations
#[derive(Clone, Copy)]
pub struct EarlyPin {
    pub port: pac::gpio::Gpio,
    pub pin: u8,
}

impl EarlyPin {
    #[must_use]
    pub const fn new(port: pac::gpio::Gpio, pin: u8) -> EarlyPin {
        EarlyPin { port, pin }
    }

    const fn mask(self) -> u32 {
        1 << self.pin
    }

    /// Whether the pin's `LATCH` bit is set, which before HAL initialization means that the pin woke the chip from
    /// System OFF.
    /// Every other reset clears `LATCH`.
    pub(crate) fn latched(self) -> bool {
        self.port.latch().read().0 & self.mask() != 0
    }

    /// Clear the pin's `LATCH` bit, which the chip sets again at once while the pin is at its sense level
    #[cfg(feature = "battery-floor")]
    pub(crate) fn clear_latch(self) {
        self.port.latch().write(|w| w.0 = self.mask());
    }
}

/// Whether any `LATCH` bit is set, which before HAL initialization means that a pin woke the chip from System OFF
pub(crate) fn any_latched() -> bool {
    (pac::P0.latch().read().0 | pac::P1.latch().read().0) != 0
}

/// Pin level that means the button is down.
/// A board wires one or the other and the pull follows it:
/// a line that reads low when pressed has a pull-up, and a line that reads high when pressed has a pull-down.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Pressed {
    Low,
    High,
}

/// Electrical level that turns on an LED.
/// Boards with an anode-driven LED use `High`, boards with a cathode-driven LED use `Low`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ActiveLevel {
    Low,
    High,
}

/// An LED's pin and active level for early GPIO operations
#[derive(Clone, Copy)]
pub struct EarlyLed {
    pub pin: EarlyPin,
    pub active_level: ActiveLevel,
}

impl EarlyLed {
    #[must_use]
    pub const fn new(pin: EarlyPin, active_level: ActiveLevel) -> EarlyLed {
        EarlyLed { pin, active_level }
    }
}

/// Drive the LED's pin to its active level
fn on(led: EarlyLed) {
    match led.active_level {
        ActiveLevel::High => led.pin.port.outset().write(|w| w.0 = led.pin.mask()),
        ActiveLevel::Low => led.pin.port.outclr().write(|w| w.0 = led.pin.mask()),
    }
}

/// Configure the LED's pin as an output at its inactive level
#[cfg(feature = "hold-blink")]
pub(crate) fn led_off(led: EarlyLed) {
    off(led);
    led.pin.port.dirset().write(|w| w.0 = led.pin.mask());
}

/// Drive the LED's pin to its inactive level
fn off(led: EarlyLed) {
    match led.active_level {
        ActiveLevel::High => led.pin.port.outclr().write(|w| w.0 = led.pin.mask()),
        ActiveLevel::Low => led.pin.port.outset().write(|w| w.0 = led.pin.mask()),
    }
}

/// Configure a GPIO pin as an output and drive it high before HAL initialization
pub fn drive_high(pin: EarlyPin) {
    pin.port.dirset().write(|w| w.0 = pin.mask());
    pin.port.outset().write(|w| w.0 = pin.mask());
}

/// Configure a GPIO pin as an output and drive it low before HAL initialization or System OFF
pub fn drive_low(pin: EarlyPin) {
    pin.port.dirset().write(|w| w.0 = pin.mask());
    pin.port.outclr().write(|w| w.0 = pin.mask());
}

/// Light the LED before HAL initialization to indicate that execution entered `main`
pub fn led_on(led: EarlyLed) {
    led.pin.port.dirset().write(|w| w.0 = led.pin.mask());
    on(led);
}

/// Blink the LED `n` times with busy-wait delays, ending off.
/// Counting the blinks locates a hang before a console is available, with a 1 s off gap before the sequence.
pub fn blink(led: EarlyLed, n: u32) {
    led.pin.port.dirset().write(|w| w.0 = led.pin.mask());
    off(led);
    cortex_m::asm::delay(64_000_000);
    for _ in 0..n {
        on(led);
        cortex_m::asm::delay(64_000_000 / 8);
        off(led);
        cortex_m::asm::delay(64_000_000 / 8);
    }
}

/// Same as [`blink`], paced by `embassy_time::Timer` so the executor can service the USB console during blinks.
/// Requires `embassy_nrf::init`.
pub async fn blink_live(led: EarlyLed, n: u32) {
    use embassy_time::{Duration, Timer};

    led.pin.port.dirset().write(|w| w.0 = led.pin.mask());
    off(led);
    Timer::after(Duration::from_millis(1000)).await;
    for _ in 0..n {
        on(led);
        Timer::after(Duration::from_millis(125)).await;
        off(led);
        Timer::after(Duration::from_millis(125)).await;
    }
}

/// Failure indication: `n` slow 500 ms blinks between one-second gaps, distinguishable from a [`mark`] count.
/// Uses busy-waits only, so timing is identical before and after HAL initialization.
pub fn slow_blink(led: EarlyLed, n: u32) {
    led.pin.port.dirset().write(|w| w.0 = led.pin.mask());
    off(led);
    cortex_m::asm::delay(64_000_000);
    for _ in 0..n {
        on(led);
        cortex_m::asm::delay(64_000_000 / 2);
        off(led);
        cortex_m::asm::delay(64_000_000 / 2);
    }
    cortex_m::asm::delay(64_000_000);
}

/// Blink a numbered boot stage when the `boot-markers` feature is enabled.
/// Each stage blinks its stage number quickly so the last observed count identifies the completed stage.
/// Failures use [`slow_blink`] with 500 ms pulses to distinguish them from stage markers.
pub fn mark(_led: EarlyLed, _stage: u32) {
    #[cfg(feature = "boot-markers")]
    blink(_led, _stage);
}

/// A numbered boot stage once an executor runs: [`mark`] busy-waits and would starve the console
pub async fn mark_live(_led: EarlyLed, _stage: u32) {
    #[cfg(feature = "boot-markers")]
    blink_live(_led, _stage).await;
}

/// Sample the button pin once and return true when its logic level matches `pressed`.
/// Enables the opposing internal pull resistor so a floating line reads as released.
#[must_use]
pub(crate) fn button_held(pin: EarlyPin, pressed: Pressed) -> bool {
    pin.port.pin_cnf(pin.pin as usize).write(|w| {
        w.set_input(vals::Input::Connect);
        w.set_pull(match pressed {
            Pressed::Low => vals::Pull::Pullup,
            Pressed::High => vals::Pull::Pulldown,
        });
    });
    // Allow 1 ms at 64 MHz for the internal pull resistor to settle the pin level
    cortex_m::asm::delay(64_000);
    reads_pressed(pin, pressed)
}

/// Whether the pin is at its pressed level now
fn reads_pressed(pin: EarlyPin, pressed: Pressed) -> bool {
    let high = pin.port.in_().read().0 & pin.mask() != 0;
    high == (pressed == Pressed::High)
}

/// Pin reads in [`button_released`], which at 64 MHz take longer than two periods of a 32.768 kHz clock signal
#[cfg(feature = "battery-floor")]
const RELEASE_READS: u32 = 2000;

/// Whether the button pin reads released in every one of [`RELEASE_READS`] reads, so a clock signal is not a release.
/// Otherwise the pin is disconnected, since its pull draws about 250 µA into a line at the pressed level.
#[cfg(feature = "battery-floor")]
#[must_use]
pub(crate) fn button_released(pin: EarlyPin, pressed: Pressed) -> bool {
    let released = !button_held(pin, pressed) && (0..RELEASE_READS).all(|_| !reads_pressed(pin, pressed));
    if !released {
        pin.port
            .pin_cnf(pin.pin as usize)
            .write(|w| w.set_input(vals::Input::Disconnect));
    }
    released
}
