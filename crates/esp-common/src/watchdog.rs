//! RTC watchdog (RWDT) at its longest stage 0 timeout, fed by a task on the main executor.
//!
//! Stage 0 resets the system (action 4), which also resets the RTC peripherals and so disarms the RWDT.
//! The stage 0 hold is in RTC slow clock ticks, shifted left by `EFUSE_WDT_DELAY_SEL + 1` on the S3 and the P4
//! (S3 TRM §13.2.2.2), so the longest timeout is 7.95 h on the ESP32 and 17.5 h on the S3 and the P4 at 136 kHz.
//! The counter also runs in sleep, so deep sleep and the halt after a panic loop disarm it first.

// Register writes into the RTC watchdog, which the HAL exposes only through a driver owned by `Rtc`
#![allow(unsafe_code)]

use embassy_executor::Spawner;

/// Write protection key of the RWDT registers
const WKEY: u32 = 0x50D8_3AA1;

/// Stage action that resets the system, including the RTC peripherals
const RESET_SYSTEM: u8 = 4;

/// Stage 0 hold register value (RTC slow clock ticks, shifted right by `EFUSE_WDT_DELAY_SEL + 1` on S3 and P4)
#[cfg(not(feature = "watchdog-bench"))]
fn hold() -> u32 {
    u32::MAX
}

/// Stage 0 hold register value for the bench timeout (RTC slow clock ticks, shifted right on S3 and P4)
#[cfg(feature = "watchdog-bench")]
fn hold() -> u32 {
    let ticks = u64::from(firmware_common::watchdog::BENCH_TIMEOUT_SECS) * u64::from(slow_hz());
    #[cfg(not(feature = "esp32"))]
    let ticks = ticks >> (1 + u32::from(esp_hal::efuse::rwdt_multiplier()));
    u32::try_from(ticks).unwrap_or(u32::MAX)
}

/// Nominal RTC slow clock frequency in Hz
fn slow_hz() -> u32 {
    esp_hal::clock::RtcClock::slow_freq().as_hz()
}

/// Nominal timeout in seconds of a stage 0 hold value
fn timeout_secs(hold: u32) -> u64 {
    let ticks = u64::from(hold);
    #[cfg(not(feature = "esp32"))]
    let ticks = ticks << (1 + u32::from(esp_hal::efuse::rwdt_multiplier()));
    ticks / u64::from(slow_hz().max(1))
}

/// Arm the RWDT and spawn the feed task.
/// Called once by the node entry function on the main executor, before the console is up.
pub fn start(spawner: Spawner) {
    arm(hold());
    spawner.spawn(watchdog_task().expect("spawn watchdog"));
}

/// Log the RWDT state read from its registers.
/// Called by the clock restore, which runs after the console wait.
pub(crate) fn report() {
    if let Some(hold) = armed_hold() {
        defmt::info!("watchdog: running, timeout {=u64} s", timeout_secs(hold));
    }
}

#[embassy_executor::task]
async fn watchdog_task() -> ! {
    firmware_common::watchdog::feed_loop(feed).await
}

/// RWDT register access through the peripheral `$periph`, with the register names of the chip.
/// The `wdtconfig0` fields have the same names on every chip.
macro_rules! rwdt {
    ($periph:ident, $wprotect:ident, $config0:ident, $config1:ident, $feed:ident, $feed_bit:ident) => {
        /// Stage 0 hold register value of an enabled RWDT
        fn armed_hold() -> Option<u32> {
            let regs = esp_hal::peripherals::$periph::regs();
            regs.$config0().read().wdt_en().bit_is_set().then(|| regs.$config1().read().bits())
        }

        /// Run `write` with the write protection of the RWDT registers lifted.
        /// The critical section keeps the feed task, a disarm and a reset from interleaving their unlock and lock
        /// writes.
        fn unlocked<R>(write: impl FnOnce() -> R) -> R {
            critical_section::with(|_| {
                let regs = esp_hal::peripherals::$periph::regs();
                regs.$wprotect().write(|w| unsafe { w.bits(WKEY) });
                let result = write();
                regs.$wprotect().write(|w| unsafe { w.bits(0) });
                result
            })
        }

        /// Enable stage 0 with `hold` and the system reset action, then restart the count
        pub(crate) fn arm(hold: u32) {
            unlocked(|| {
                let regs = esp_hal::peripherals::$periph::regs();
                regs.$config1().write(|w| unsafe { w.bits(hold) });
                regs.$config0().write(|w| unsafe {
                    w.wdt_stg0().bits(RESET_SYSTEM);
                    w.wdt_stg1().bits(0);
                    w.wdt_stg2().bits(0);
                    w.wdt_stg3().bits(0);
                    w.wdt_sys_reset_length().bits(7);
                    w.wdt_cpu_reset_length().bits(7);
                    w.wdt_flashboot_mod_en().clear_bit();
                    w.wdt_pause_in_slp().clear_bit();
                    w.wdt_en().set_bit()
                });
                regs.$feed().write(|w| w.$feed_bit().set_bit());
            });
        }

        /// Restart the stage 0 count
        fn feed() {
            unlocked(|| esp_hal::peripherals::$periph::regs().$feed().write(|w| w.$feed_bit().set_bit()));
        }

        /// Disable the RWDT, which otherwise counts through deep sleep and resets the chip out of it.
        /// Called before deep sleep and before the halt after a panic loop.
        pub fn disarm() {
            unlocked(|| esp_hal::peripherals::$periph::regs().$config0().write(|w| unsafe { w.bits(0) }));
        }
    };
}

#[cfg(any(feature = "esp32", feature = "esp32s3"))]
rwdt!(LPWR, wdtwprotect, wdtconfig0, wdtconfig1, wdtfeed, wdt_feed);
#[cfg(feature = "esp32p4")]
rwdt!(LP_WDT, wprotect, config0, config1, feed, feed);
