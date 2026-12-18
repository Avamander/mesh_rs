//! Shared LEDC PWM setup for activity LEDs and backlights.
//! Each board calls one builder, allocating Timer0 once and returning channels for duty control.

use alloc::boxed::Box;
use esp_hal::gpio::DriveMode;
use esp_hal::gpio::interconnect::PeripheralOutput;
use esp_hal::ledc::channel::{self, Channel, ChannelIFace};
use esp_hal::ledc::timer::{self, TimerIFace};
use esp_hal::ledc::{LSGlobalClkSource, Ledc, LowSpeed};
use esp_hal::peripherals::LEDC;
use esp_hal::time::Rate;

/// Configure Timer0 for 8-bit duty resolution at `freq_khz`
fn timer_at(ledc: &mut Ledc<'static>, freq_khz: u32) -> (&'static timer::Timer<'static, LowSpeed>, bool) {
    ledc.set_global_slow_clock(LSGlobalClkSource::APBClk);
    let mut timer = ledc.timer::<LowSpeed>(timer::Number::Timer0);
    let ok = timer
        .configure(timer::config::Config {
            duty: timer::config::Duty::Duty8Bit,
            clock_source: timer::LSClockSource::APBClk,
            frequency: Rate::from_khz(freq_khz),
        })
        .is_ok();
    // Keep the timer alive for the returned channels after the Ledc builder is dropped
    let timer: &'static timer::Timer<'static, LowSpeed> = Box::leak(Box::new(timer));
    (timer, ok)
}

/// Configure LEDC Timer0/Channel0 at `freq_khz` with an initial duty percentage.
/// The returned boolean is true only if both timer and channel configuration succeeded.
#[must_use]
pub fn pwm_channel(
    ledc: LEDC<'static>,
    pin: impl PeripheralOutput<'static>,
    freq_khz: u32,
    resting_duty: u8,
) -> (Channel<'static, LowSpeed>, bool) {
    let mut ledc = Ledc::new(ledc);
    let (timer, mut ok) = timer_at(&mut ledc, freq_khz);
    let mut channel = ledc.channel::<LowSpeed>(channel::Number::Channel0, pin);
    ok &= channel
        .configure(channel::config::Config {
            timer,
            duty_pct: resting_duty,
            drive_mode: DriveMode::PushPull,
        })
        .is_ok();
    (channel, ok)
}

/// Configure two PWM channels sharing Timer0, with independent initial duty percentages
#[must_use]
pub fn pwm_pair(
    ledc: LEDC<'static>,
    pin_a: impl PeripheralOutput<'static>,
    pin_b: impl PeripheralOutput<'static>,
    freq_khz: u32,
    resting_a: u8,
    resting_b: u8,
) -> (Channel<'static, LowSpeed>, Channel<'static, LowSpeed>, bool) {
    let mut ledc = Ledc::new(ledc);
    let (timer, ok) = timer_at(&mut ledc, freq_khz);
    pair_on(&ledc, timer, ok, pin_a, pin_b, resting_a, resting_b)
}

/// Configure Channel0 and Channel1 on Timer0 as [`pwm_pair`] does, and return the LEDC controller for Timer1 to
/// Timer3 and Channel2 to Channel7.
/// The controller is created once per boot, since creating it resets the LEDC peripheral.
#[must_use]
pub fn pwm_pair_open(
    ledc: LEDC<'static>,
    pin_a: impl PeripheralOutput<'static>,
    pin_b: impl PeripheralOutput<'static>,
    freq_khz: u32,
    resting_a: u8,
    resting_b: u8,
) -> (Channel<'static, LowSpeed>, Channel<'static, LowSpeed>, &'static Ledc<'static>, bool) {
    let mut ledc = Ledc::new(ledc);
    let (timer, ok) = timer_at(&mut ledc, freq_khz);
    let ledc: &'static Ledc<'static> = Box::leak(Box::new(ledc));
    let (a, b, ok) = pair_on(ledc, timer, ok, pin_a, pin_b, resting_a, resting_b);
    (a, b, ledc, ok)
}

/// Configure Channel0 and Channel1 on `timer`, returning `ok` cleared if either configuration fails
fn pair_on(
    ledc: &Ledc<'static>,
    timer: &'static timer::Timer<'static, LowSpeed>,
    mut ok: bool,
    pin_a: impl PeripheralOutput<'static>,
    pin_b: impl PeripheralOutput<'static>,
    resting_a: u8,
    resting_b: u8,
) -> (Channel<'static, LowSpeed>, Channel<'static, LowSpeed>, bool) {
    let mut a = ledc.channel::<LowSpeed>(channel::Number::Channel0, pin_a);
    ok &= a
        .configure(channel::config::Config {
            timer,
            duty_pct: resting_a,
            drive_mode: DriveMode::PushPull,
        })
        .is_ok();
    let mut b = ledc.channel::<LowSpeed>(channel::Number::Channel1, pin_b);
    ok &= b
        .configure(channel::config::Config {
            timer,
            duty_pct: resting_b,
            drive_mode: DriveMode::PushPull,
        })
        .is_ok();
    (a, b, ok)
}
