//! nRF52840 WDT at its longest timeout, fed by a task on the main executor.
//!
//! `CRV = 0xFFFFFFFF` gives 2^32 / 32768 Hz = 36.4 h (PS v1.11 §6.36).
//! The counter runs while the CPU sleeps and pauses while a debugger halts the CPU.
//! A soft reset leaves the WDT running with the configuration of the image that started it, and a watchdog, pin,
//! brownout or power-on reset stops it (PS v1.11 §5.3.6.8).

use embassy_executor::Spawner;
use embassy_nrf::Peri;
use embassy_nrf::peripherals::WDT;
use embassy_nrf::wdt::{Config, HaltConfig, SleepConfig, Watchdog, WatchdogHandle};

/// CRV in 32768 Hz ticks, for a timeout of (CRV + 1) / 32768 s
#[cfg(not(feature = "watchdog-bench"))]
const TIMEOUT_TICKS: u32 = u32::MAX;
/// CRV in 32768 Hz ticks in a `watchdog-bench` build, for a timeout of (CRV + 1) / 32768 s
#[cfg(feature = "watchdog-bench")]
const TIMEOUT_TICKS: u32 = firmware_common::watchdog::BENCH_TIMEOUT_SECS * 32_768 - 1;

/// Timeout in seconds
const TIMEOUT_SECS: u64 = (TIMEOUT_TICKS as u64 + 1) / 32_768;

/// Feed method of the running WDT
enum Feed {
    /// The WDT runs with this firmware's configuration and RR0 alone enabled
    Handle(WatchdogHandle),
    /// The WDT runs with the configuration of another image, so every enabled reload register is fed
    Foreign,
}

/// Start the WDT, or adopt a WDT left running by a soft reset, and spawn the feed task.
/// Called once by the node entry function on the main executor.
pub fn start(spawner: Spawner, wdt: Peri<'static, WDT>) {
    let mut config = Config::default();
    config.timeout_ticks = TIMEOUT_TICKS;
    config.action_during_sleep = SleepConfig::Run;
    config.action_during_debug_halt = HaltConfig::Pause;
    let feed = match Watchdog::try_new::<WDT, 1>(wdt, config) {
        Ok((_wdt, [handle])) => {
            defmt::info!("watchdog: running, timeout {=u64} s", TIMEOUT_SECS);
            Feed::Handle(handle)
        }
        Err(_) => {
            let wdt = embassy_nrf::pac::WDT;
            defmt::warn!(
                "watchdog: running with CRV {=u32:#x} and RREN {=u32:#x} from another image, fed until the next reset",
                wdt.crv().read(),
                wdt.rren().read().0
            );
            feed_if_running();
            Feed::Foreign
        }
    };
    spawner.spawn(watchdog_task(feed).expect("spawn watchdog"));
}

/// Feed every enabled reload register when the WDT runs.
/// Called by code that runs before [`start`] and outlasts the running timeout, such as the low-battery hold.
pub fn feed_if_running() {
    let wdt = embassy_nrf::pac::WDT;
    if !wdt.runstatus().read().runstatus() {
        return;
    }
    let enabled = wdt.rren().read().0;
    for index in 0..8 {
        if enabled & (1 << index) != 0 {
            wdt.rr(index).write(|w| w.set_rr(embassy_nrf::pac::wdt::vals::Rr::Reload));
        }
    }
}

#[embassy_executor::task]
async fn watchdog_task(feed: Feed) -> ! {
    match feed {
        Feed::Handle(mut handle) => firmware_common::watchdog::feed_loop(|| handle.pet()).await,
        Feed::Foreign => firmware_common::watchdog::feed_loop(feed_if_running).await,
    }
}
