//! Retained-RAM wall-clock restoration and 1 Hz checkpointing.
//!
//! The restore-then-refresh policy comes from `firmware_common::clock_persist`.
//! This module provides the nRF52 retained store and `RESETREAS` decoding using boot information from the board.

// SoftDevice reset-reason SVCs require unsafe FFI calls
#![allow(unsafe_code)]

use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};

use alloc::format;

use firmware_common::clock_persist::{self, BootFacts, RefreshSource};
use firmware_common::power::{Cadence, period};
#[cfg(feature = "battery-floor")]
use firmware_common::wall_clock;
use mesh_core::reset::ResetCause;

use crate::retained;

static RESET_REASON: AtomicU32 = AtomicU32::new(0);
/// Whether [`capture_reset_reason`] already read and cleared `RESETREAS` during boot
static CAPTURED: AtomicBool = AtomicBool::new(false);
/// Whether a pin woke the chip from System OFF, stored by [`capture_gpio_wake`]
static GPIO_WAKE: AtomicBool = AtomicBool::new(false);
static WARM_BOOTS: AtomicU16 = AtomicU16::new(0);

/// `POWER.RESETREAS` as read at boot, for logging the raw bits
#[must_use]
pub(crate) fn reset_reason() -> u32 {
    RESET_REASON.load(Ordering::Relaxed)
}

/// Cause of the last board reset, decoded from the captured `RESETREAS` value and GPIO `LATCH` registers
#[must_use]
pub fn reset_cause() -> ResetCause {
    decode(reset_reason(), GPIO_WAKE.load(Ordering::Relaxed))
}

/// Store whether a pin woke the chip from System OFF.
/// Called before HAL initialization, which clears `LATCH`.
pub(crate) fn capture_gpio_wake() {
    GPIO_WAKE.store(crate::gpio_early::any_latched(), Ordering::Relaxed);
}

/// Warm-boot count since the last cold start, restored during boot
#[must_use]
pub fn warm_boots() -> u16 {
    WARM_BOOTS.load(Ordering::Relaxed)
}

/// `RESETREAS` bit positions
mod bits {
    pub const RESETPIN: u32 = 1 << 0;
    pub const DOG: u32 = 1 << 1;
    pub const SREQ: u32 = 1 << 2;
    pub const LOCKUP: u32 = 1 << 3;
    /// Woken from System OFF by the GPIO DETECT signal, which is the wake button
    pub const OFF: u32 = 1 << 16;
    pub const LPCOMP: u32 = 1 << 17;
    /// Woken by a debugger claiming the interface
    pub const DIF: u32 = 1 << 18;
    pub const NFC: u32 = 1 << 19;
    /// Woken from System OFF by a supply arriving on VBUS, no arming needed (wakes on the rising edge)
    pub const VBUS: u32 = 1 << 20;
}

/// Decode `RESETREAS`, which is cumulative until cleared so it can have several bits set at once.
/// No bit set means the on-chip reset generator fired (power-on or brownout, indistinguishable).
/// The fleet bootloader clears `RESETPIN` and `OFF`, so a pin reset also reads as no bit set after it.
/// `gpio_wake` reports a GPIO wake from `LATCH`, which the bootloader does not clear.
/// A wake bit takes precedence over a reset bit, since leaving System OFF is itself a reset,
/// and a lockup takes precedence over the other resets.
fn decode(reas: u32, gpio_wake: bool) -> ResetCause {
    let set = |bit: u32| reas & bit != 0;
    if gpio_wake || set(bits::OFF) {
        ResetCause::WokeButton
    } else if reas == 0 {
        ResetCause::PowerOn
    } else if set(bits::VBUS) {
        ResetCause::WokePlugged
    } else if set(bits::LPCOMP) {
        ResetCause::WokeVoltage
    } else if set(bits::NFC) {
        ResetCause::WokeNfc
    } else if set(bits::DIF) {
        ResetCause::WokeDebug
    } else if set(bits::LOCKUP) {
        ResetCause::Lockup
    } else if set(bits::DOG) {
        ResetCause::Watchdog
    } else if set(bits::RESETPIN) {
        ResetCause::Pin
    } else if set(bits::SREQ) {
        ResetCause::Soft
    } else {
        ResetCause::Warm
    }
}

/// Restore the wall clock from the retained checkpoint and save the updated boot record.
/// Call once at boot before the first advert so the advert uses the restored wall clock.
pub(crate) fn restore(build_epoch: u32) -> BootFacts {
    if !CAPTURED.load(Ordering::Relaxed) {
        capture_reset_reason();
    }

    let facts = clock_persist::restore(retained::load(), build_epoch);
    WARM_BOOTS.store(facts.warm_boots, Ordering::Relaxed);
    retained::save(&facts.plant);
    clock_persist::restore_rate(&retained::load_rate(), retained::save_rate);
    #[cfg(feature = "radio-update")]
    firmware_common::lora::radio_service::install(retained::load_radio, retained::save_radio);
    clock_persist::set_temperature_reader(die_temperature_c);
    facts
}

/// Unix time at uptime zero for low-battery hold checkpoints, or `None` without a known time.
/// Before [`restore`], reuses the retained checkpoint only when it is newer than `build_epoch`.
#[cfg(feature = "battery-floor")]
pub(crate) fn hold_epoch_base(build_epoch: u32) -> Option<u32> {
    match wall_clock::seeded_wall_clock_unix() {
        Some(now) => Some(now.saturating_sub(wall_clock::uptime_secs())),
        None => retained::load()
            .filter(|cp| cp.is_fresher_than(build_epoch))
            .map(|cp| cp.epoch),
    }
}

/// Measure die temperature in whole °C using the TEMP peripheral, which powers down its analog frontend on completion
/// (nRF52840 PS v1.11 §6.28).
/// Calls `sd_temp_get` when the SoftDevice is enabled because the SoftDevice reserves TEMP.
fn die_temperature_c() -> Option<i16> {
    #[cfg(feature = "softdevice")]
    if crate::usb::stack_owns_power() {
        let mut quarters: i32 = 0;
        // SAFETY: an SVC into the running SoftDevice, which writes one word through a pointer to a live local
        let ret = unsafe { nrf_softdevice::raw::sd_temp_get(&raw mut quarters) };
        return (ret == 0).then(|| quarter_degrees(quarters));
    }
    let temp = embassy_nrf::pac::TEMP;
    temp.events_datardy().write_value(0);
    temp.tasks_start().write_value(1);
    // A measurement takes 36 µs (tTEMP), so 100 polls of 640 cycles at 64 MHz allow 1 ms
    for _ in 0..100 {
        if temp.events_datardy().read() != 0 {
            temp.events_datardy().write_value(0);
            return Some(quarter_degrees(temp.temp().read() as i32));
        }
        cortex_m::asm::delay(640);
    }
    temp.tasks_stop().write_value(1);
    None
}

/// Whole °C, rounded to nearest, of a reading in units of 0.25 °C
fn quarter_degrees(quarters: i32) -> i16 {
    i16::try_from((quarters + 2).div_euclid(4)).unwrap_or(i16::MAX)
}

/// Read and clear `RESETREAS`, publish the decoded cause, and count a watchdog reset.
/// Called once per boot, by the clock restore unless the boot path called it before.
/// A board whose boot path can enter System OFF must call `capture_reset_reason` first, because a wake bit left set
/// across System OFF appears as a wake on the next reset and skips the DFU button check.
/// The same applies to a boot path that can end in the low-battery hold, which resets before the clock restore.
pub fn capture_reset_reason() {
    RESET_REASON.store(read_and_clear_resetreas(), Ordering::Relaxed);
    CAPTURED.store(true, Ordering::Relaxed);
    let cause = reset_cause();
    firmware_common::power::note_reset_cause(cause);
    retained::save_watchdog(firmware_common::watchdog::restore_count(
        &retained::load_watchdog(),
        cause,
    ));
}

/// Restore the wall clock from retained RAM and log the restored state
pub fn restore_and_log(build_epoch: u32) {
    let boot = restore(build_epoch);
    let (verb, cause) = (boot.verb(), boot.cause.label());
    let (reason, warm) = (reset_reason(), u32::from(boot.warm_boots));
    let line = format!("clock: {verb} ({cause}), reset=0x{reason:08X}, warm boots {warm}");
    defmt::info!("{=str}", line.as_str());
}

/// The checkpoint writer as a task, which the executor macro needs to be concrete.
/// `source` is the board's [`RefreshSource`], so a repeater and a node share the loop and differ in one argument.
#[embassy_executor::task]
pub async fn checkpoint_task(source: RefreshSource) -> ! {
    refresh(source).await
}

/// Periodic wall-clock checkpoint loop.
/// `source` selects whether an unsynchronized board persists its build-epoch fallback for monotonic advert timestamps.
/// Checkpoints run at 1 Hz normally and at 0.1 Hz while trimmed, and a clock sync writes immediately.
pub(crate) async fn refresh(source: RefreshSource) -> ! {
    clock_persist::refresh_loop(
        || period(CHECKPOINT),
        source,
        |epoch| {
            retained::checkpoint_epoch(epoch);
        },
    )
    .await
}

/// 1 Hz while unrestricted, a tenth of that once the node is trimming
const CHECKPOINT: Cadence = Cadence::new(1_000, 10_000, 10_000);

fn read_and_clear_resetreas() -> u32 {
    // Reading or clearing POWER directly faults while the SoftDevice owns POWER, so call the SoftDevice SVCs.
    // Otherwise read and write-1-to-clear `POWER.RESETREAS` directly.
    #[cfg(feature = "softdevice")]
    if crate::usb::stack_owns_power() {
        let mut reas: u32 = 0;
        // SAFETY: SVCs into the running SoftDevice.
        // Get writes one word through a pointer to a live local, and clr accepts the mask by value,
        // clearing exactly the bits that were set.
        unsafe {
            nrf_softdevice::raw::sd_power_reset_reason_get(&raw mut reas);
            nrf_softdevice::raw::sd_power_reset_reason_clr(reas);
        }
        return reas;
    }
    let reg = embassy_nrf::pac::POWER.resetreas();
    let reas = reg.read();
    reg.write_value(reas);
    reas.0
}
