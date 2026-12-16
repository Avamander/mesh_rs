//! Raw-register GPIO operations before HAL initialization.
//!
//! These operations run at the start of `main`, before clocks, the executor, or drivers are
//! initialized, so a later hang cannot disable the DFU button check or boot marker.
//! `embassy_nrf::gpio` cannot be used until after `init`. Each board supplies its pin and polarity.

use embassy_nrf::pac;
use embassy_nrf::pac::gpio::vals;

/// One pin, as these helpers address it: the GPIO block and the bit within it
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

/// Drive the LED's pin to its inactive level
fn off(led: EarlyLed) {
    match led.active_level {
        ActiveLevel::High => led.pin.port.outclr().write(|w| w.0 = led.pin.mask()),
        ActiveLevel::Low => led.pin.port.outset().write(|w| w.0 = led.pin.mask()),
    }
}

/// Drive a pin high to mark that the reset handler reached `main`, before any console exists.
/// This drives a peripheral rail rather than an LED, so the caller selects the polarity.
pub fn drive_high(pin: EarlyPin) {
    pin.port.dirset().write(|w| w.0 = pin.mask());
    pin.port.outset().write(|w| w.0 = pin.mask());
}

/// Drive a pin low, for a rail or a switch enable that must be off through System OFF
pub fn drive_low(pin: EarlyPin) {
    pin.port.dirset().write(|w| w.0 = pin.mask());
    pin.port.outclr().write(|w| w.0 = pin.mask());
}

/// Light the LED to mark that the reset handler reached `main`, before any console exists
pub fn led_on(led: EarlyLed) {
    led.pin.port.dirset().write(|w| w.0 = led.pin.mask());
    on(led);
}

/// `n` busy-wait blinks, ending off. Counting them locates a hang on a board with no console yet.
/// The off second before them separates the count from the previous one.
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

/// Same as [`blink`], paced by the time driver rather than a busy-wait: a marker that holds `main` also
/// stops the console, and a host drops a port that stops answering. Needs `embassy_nrf::init`.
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

/// A numbered boot stage, compiled out unless `boot-markers` is on.
/// Each stage blinks its own number, so the highest count reached is the last stage that completed
/// and a hang stops after it.
/// Stages blink quickly and failures ([`slow_blink`]) slowly, so the two cannot be confused.
pub fn mark(_led: EarlyLed, _stage: u32) {
    #[cfg(feature = "boot-markers")]
    blink(_led, _stage);
}

/// A numbered boot stage once an executor runs: [`mark`] busy-waits and would starve the console
pub async fn mark_live(_led: EarlyLed, _stage: u32) {
    #[cfg(feature = "boot-markers")]
    blink_live(_led, _stage).await;
}

/// Whether the button is held right now, sampled once.
/// The pull opposes `pressed`, so an unconnected or floating line reads as released
/// and does not trigger whatever this check gates.
#[must_use]
pub(crate) fn button_held(pin: EarlyPin, pressed: Pressed) -> bool {
    pin.port.pin_cnf(pin.pin as usize).write(|w| {
        w.set_input(vals::Input::Connect);
        w.set_pull(match pressed {
            Pressed::Low => vals::Pull::Pullup,
            Pressed::High => vals::Pull::Pulldown,
        });
    });
    // The pull has to charge the line before it means anything
    cortex_m::asm::delay(64_000);
    let high = pin.port.in_().read().0 & pin.mask() != 0;
    high == (pressed == Pressed::High)
}
