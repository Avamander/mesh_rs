//! Automatic light sleep while the node is sleep-listening with its display off.
//!
//! The scheduler's idle hook (`esp_rtos::sleep::configure` with `esp_rtos::start_with_idle_hook`)
//! enters light sleep when no [`WakeLock`] is held, all cores are idle, and the next timer deadline is sufficiently
//! distant.
//! [`wake_lock_task`] holds a lock while the node is not sleep-listening.
//! Active radio controllers and peripheral transactions that need running clocks also hold locks.
//!
//! GPIO wake inputs use level-triggered waits rather than edge-triggered waits.
//! Edge triggers do not wake the MCU from light sleep, while level triggers also detect inputs asserted before sleep
//! entry.
//!
//! On classic ESP32, the SX1276 cannot duty-cycle autonomously.
//! The radio loop therefore sleeps the MCU between timed CAD and preamble probes,
//! holding a wake lock during each probe and receive window.
//! Its suspended UART console releases the RX and TX drivers and waits for a low level on the RX pin.

use embassy_executor::Spawner;
use esp_hal::peripherals::{LPWR, TIMG0};
use esp_hal::rtc_cntl::WakeLock;
use esp_hal::timer::timg::TimerGroup;
use firmware_common::power::{SleepGate, register_awake_hooks};

/// Start the scheduler with light sleep as its idle step, spawn [`wake_lock_task`], and return the deep-sleep handle
/// the power-off path enters through.
/// The wake-lock task holds a lock from its first await onward, so bring-up never sleeps.
#[must_use]
pub fn start_scheduler(spawner: Spawner, timg0: TIMG0<'static>, lpwr: LPWR<'static>) -> esp_rtos::sleep::DeepSleep {
    let timg0 = TimerGroup::new(timg0);
    let sleep = esp_rtos::sleep::configure(lpwr);
    esp_rtos::start_with_idle_hook(timg0.timer0, sleep.light_sleep_hook);
    spawner.spawn(wake_lock_task().expect("spawn wake lock"));
    sleep.deep_sleep
}

/// Hold the chip awake except while the power policy allows the MCU to stop between events
#[embassy_executor::task]
pub async fn wake_lock_task() -> ! {
    // The counted pair any driver holds across work a stopped clock would break
    register_awake_hooks(WakeLock::acquire, WakeLock::release);
    let mut gate = SleepGate::new();
    let mut lock = Some(WakeLock::new());
    loop {
        if lock.is_some() {
            gate.wait_may_sleep().await;
            lock = None;
        } else {
            gate.wait_awake().await;
            lock = Some(WakeLock::new());
        }
    }
}
