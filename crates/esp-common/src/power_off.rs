//! Deep sleep and wake-pin configuration.
//!
//! Deep sleep stops the CPU and most of the RTC domain, clears main RAM, and wakes via a system
//! reset when the configured low-power GPIO pin reaches its wake level.
//!
//! `esp_rtos::sleep::configure` consumes `LPWR` to build the light-sleep idle hook and returns the
//! [`DeepSleep`] handle alongside it, so boards that support deep sleep must retain that handle.
//!
//! On ESP32-P4, only GPIO0 through GPIO15 can wake from deep sleep.
//! Boards whose wake button is wired to another pin use [`standby`] instead,
//! entering light sleep between events and resetting the chip when the button is pressed.

#[cfg(feature = "esp32p4")]
use core::sync::atomic::{AtomicBool, Ordering};

use esp_hal::gpio::{Event, Input, InputConfig, InputPin, Level, LpPin, Pull, WakeupConfig};
use esp_hal::peripherals::LPWR;
use esp_hal::rtc_cntl::sleep::LowPower;
use esp_rtos::sleep::DeepSleep;

/// Wait 250 ms so the console sends its last lines, then enter [`deep_sleep`]
pub async fn deep_sleep_after_console(sleep: DeepSleep, pin: impl LpPin + InputPin + 'static, level: Level) -> ! {
    embassy_time::Timer::after_millis(250).await;
    deep_sleep(sleep, pin, level)
}

/// Whether the node is standing by, for the button task that ends it
#[cfg(feature = "esp32p4")]
static STANDBY: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "esp32p4")]
#[must_use]
pub fn in_standby() -> bool {
    STANDBY.load(Ordering::Relaxed)
}

/// Stand by in place of deep sleep: `shutdown` first (a co-processor held in reset), then the MCU
/// allowed to stop between events regardless of the power mode, so the light sleep that follows
/// ends on BOOT alone once the radio is asleep, since the touch task sleeps with the MCU.
/// Never
/// returns: a press resets the chip and the node boots clean, as a deep-sleep wake would have.
///
/// Call with the node already prepared (`firmware_common::power_off::prepare`).
#[cfg(feature = "esp32p4")]
pub async fn standby(shutdown: impl core::future::Future<Output = ()>) -> ! {
    shutdown.await;
    STANDBY.store(true, Ordering::Relaxed);
    firmware_common::power::note_standby();
    // A second hold ends the standby too, where the button task has not reset the chip itself
    firmware_common::power::wait_power_off().await;
    crate::reset::full_system_reset()
}

/// Enter deep sleep, waking when `pin` reaches `level`. Never returns: waking resets the chip.
///
/// Only some pads reach the low-power domain (GPIO0..=GPIO21 on the S3, GPIO0..=GPIO15 on the P4,
/// the classic RTC pins on the ESP32), which the `LpPin` bound enforces at compile time, since an
/// ordinary pin would sleep the node with no way back.
///
/// The pad is pulled against the wake level, because a pad already sitting at that level ends the
/// sleep the moment it starts.
///
/// Call with the node already prepared (`firmware_common::power_off::prepare`): this stops the CPU
/// where it stands, so anything not already flushed is lost.
pub fn deep_sleep(mut sleep: DeepSleep, pin: impl LpPin + InputPin + 'static, level: Level) -> ! {
    let (pull, event) = match level {
        Level::Low => (Pull::Up, Event::LowLevel),
        Level::High => (Pull::Down, Event::HighLevel),
    };
    let mut wake = Input::new(pin, InputConfig::default().with_pull(pull));
    wake.apply_wakeup_config(&WakeupConfig::default().with_low_power_path(true))
        .expect("wake pad reaches the low-power domain");
    // The interrupt trigger of the pin is the wake condition
    wake.listen(event);
    clear_wake_timer();
    crate::watchdog::disarm();
    sleep.deep_sleep()
}

/// Disarm the wake timer, which the scheduler's idle hook leaves armed for the next task deadline.
/// An armed timer ends the deep sleep at that deadline, and a deadline in the past makes the sleep call panic.
pub(crate) fn clear_wake_timer() {
    // SAFETY: the idle hook, the other user of the wake timer, does not run while this core is busy
    #[allow(unsafe_code, reason = "the scheduler's idle hook owns LPWR")]
    LowPower::new(unsafe { LPWR::steal() }).clear_wakeup_deadline();
}
