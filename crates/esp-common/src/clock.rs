//! Wall-clock persistence across warm reboots using RTC memory and the RTC timer.
//!
//! The Unix epoch is periodically checkpointed into `rtc_fast` memory on every chip.
//! On ESP32-S3 and ESP32-P4 the hardware RTC timer is set as well, which runs through deep sleep, and a boot takes
//! the later of the timer and the checkpoint.
//! The RWDT system reset clears the S3's RTC timer and its boot-time STORE registers, as measured on the MeshPager X2.

// Accesses the persistent boot record in `rtc_fast` memory through volatile pointers
#![allow(unsafe_code)]

use esp_hal::rtc_cntl::{SocResetReason, reset_reason};
use esp_hal::system::Cpu;
use firmware_common::clock_persist::{self, BootFacts, RefreshSource};
#[cfg(feature = "radio-update")]
use firmware_common::lora::radio_service::RECORD_LEN as RADIO_LEN;
use firmware_common::wall_clock::{Checkpoint, LEN, RATE_LEN};
use mesh_core::reset::ResetCause;

/// Reset cause decoded once by [`note_boot`]
static CAUSE: critical_section::Mutex<core::cell::Cell<Option<ResetCause>>> =
    critical_section::Mutex::new(core::cell::Cell::new(None));

/// Cause of the reset into this boot, as decoded by [`note_boot`].
/// Before `note_boot`, the cause is decoded from the SoC reset reason without the S3 requested-reset marker.
#[must_use]
pub fn reset_cause() -> ResetCause {
    critical_section::with(|cs| CAUSE.borrow(cs).get()).unwrap_or_else(decode)
}

/// Decode and store the reset cause, called once by [`note_boot`].
/// The S3 performs every requested reset with the RWDT, so a marker set by `full_system_reset` decodes an RWDT
/// system reset as a soft reset.
fn decode_once() -> ResetCause {
    let cause = decode();
    #[cfg(feature = "esp32s3")]
    let cause =
        if crate::reset::requested::take() && matches!(reset_reason(Cpu::ProCpu), Some(SocResetReason::SysRtcWdt)) {
            ResetCause::Soft
        } else {
            cause
        };
    critical_section::with(|cs| CAUSE.borrow(cs).set(Some(cause)));
    cause
}

/// Decode and publish the reset cause, and update the watchdog reset count in `rtc_fast` memory.
/// Only the first call of a boot has an effect.
/// Called by [`restore`], and before it by a boot that can end in the low-battery hold.
pub(crate) fn note_boot() {
    if critical_section::with(|cs| CAUSE.borrow(cs).get()).is_some() {
        return;
    }
    let cause = decode_once();
    firmware_common::power::note_reset_cause(cause);
    save_watchdog(firmware_common::watchdog::restore_count(&load_watchdog(), cause));
}

/// Map the SoC reset reason for CPU 0 to [`ResetCause`]
fn decode() -> ResetCause {
    match reset_reason(Cpu::ProCpu) {
        Some(SocResetReason::ChipPowerOn) => ResetCause::PowerOn,
        #[cfg(feature = "esp32")]
        Some(SocResetReason::SysBrownOut) => ResetCause::Brownout,
        #[cfg(feature = "esp32s3")]
        Some(SocResetReason::SysBrownOut | SocResetReason::CorePwrGlitch) => ResetCause::Brownout,
        #[cfg(feature = "esp32")]
        Some(SocResetReason::CoreSw | SocResetReason::Cpu0Sw) => ResetCause::Soft,
        #[cfg(feature = "esp32s3")]
        Some(SocResetReason::CoreSw | SocResetReason::CpuSw) => ResetCause::Soft,
        #[cfg(feature = "esp32")]
        Some(
            SocResetReason::CoreMwdt0
            | SocResetReason::CoreMwdt1
            | SocResetReason::CoreRtcWdt
            | SocResetReason::CpuMwdt0
            | SocResetReason::Cpu0RtcWdt
            | SocResetReason::SysRtcWdt,
        ) => ResetCause::Watchdog,
        #[cfg(feature = "esp32s3")]
        Some(
            SocResetReason::CoreMwdt0
            | SocResetReason::CoreMwdt1
            | SocResetReason::CoreRtcWdt
            | SocResetReason::CpuMwdt0
            | SocResetReason::CpuMwdt1
            | SocResetReason::CpuRtcWdt
            | SocResetReason::SysRtcWdt
            | SocResetReason::SysSuperWdt,
        ) => ResetCause::Watchdog,
        #[cfg(feature = "esp32p4")]
        Some(SocResetReason::SysBrownOut) => ResetCause::Brownout,
        #[cfg(feature = "esp32p4")]
        Some(SocResetReason::CoreSw | SocResetReason::Cpu0Sw) => ResetCause::Soft,
        #[cfg(feature = "esp32p4")]
        Some(
            SocResetReason::CoreMwdt0
            | SocResetReason::CoreMwdt1
            | SocResetReason::CoreRtcWdt
            | SocResetReason::Cpu0Mwdt0
            | SocResetReason::Cpu0Mwdt1
            | SocResetReason::Cpu0RtcWdt
            | SocResetReason::SysRtcWdt
            | SocResetReason::SysSuperWdt,
        ) => ResetCause::Watchdog,
        #[cfg(feature = "battery-floor")]
        Some(SocResetReason::CoreDeepSleep) if woke_on_timer() => ResetCause::WokeAlarm,
        Some(SocResetReason::CoreDeepSleep) => ResetCause::WokeButton,
        _ => ResetCause::Warm,
    }
}

/// Whether the RTC timer alone ended the last sleep.
/// A light sleep replaces the wake source of the boot.
#[cfg(feature = "battery-floor")]
fn woke_on_timer() -> bool {
    use esp_hal::rtc_cntl::{WakeupSource, wakeup_cause};

    let cause = wakeup_cause();
    !cause.is_empty() && cause.iter().all(|source| source == WakeupSource::Timer)
}

/// Persistent 8-byte checkpoint record in `rtc_fast` RAM (magic, warm-boot count, and Unix epoch)
#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut CLOCK_RECORD: Record = Record { bytes: [0; LEN] };

/// 4-byte aligned wrapper so epoch updates can write a single aligned `u32` word
#[repr(C, align(4))]
struct Record {
    bytes: [u8; LEN],
}

// SAFETY: `Record` contains only a byte array valid for any bit pattern
unsafe impl esp_hal::Persistable for Record {}

fn load_record() -> Option<Checkpoint> {
    // SAFETY: read once at boot on a single core before any tasks are spawned
    let bytes = unsafe { core::ptr::read_volatile(&raw const CLOCK_RECORD.bytes) };
    Checkpoint::decode(&bytes)
}

fn save_record(cp: &Checkpoint) {
    let bytes = cp.encode();
    // SAFETY: single-core access to the persistent `rtc_fast` record
    unsafe { core::ptr::write_volatile(&raw mut CLOCK_RECORD.bytes, bytes) };
}

fn checkpoint_epoch(epoch: u32) {
    // SAFETY: single-core aligned `u32` write to the epoch field at byte offset 4
    unsafe {
        let epoch_ptr = (&raw mut CLOCK_RECORD.bytes).cast::<u8>().add(4).cast::<u32>();
        core::ptr::write_volatile(epoch_ptr, epoch);
    }
}

/// Persistent rate estimate of the uptime timebase in `rtc_fast` RAM, validated by its magic and check byte
#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut RATE_RECORD: RateRecord = RateRecord { bytes: [0; RATE_LEN] };

#[repr(C, align(4))]
struct RateRecord {
    bytes: [u8; RATE_LEN],
}

// SAFETY: `RateRecord` contains only a byte array valid for any bit pattern
unsafe impl esp_hal::Persistable for RateRecord {}

fn load_rate() -> [u8; RATE_LEN] {
    // SAFETY: read once at boot on a single core before any tasks are spawned
    unsafe { core::ptr::read_volatile(&raw const RATE_RECORD.bytes) }
}

fn save_rate(bytes: &[u8; RATE_LEN]) {
    // SAFETY: single-core access to the persistent `rtc_fast` record
    unsafe { core::ptr::write_volatile(&raw mut RATE_RECORD.bytes, *bytes) };
}

/// Persistent watchdog reset count in `rtc_fast` RAM, validated by its magic and check byte
#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut WATCHDOG_RECORD: WatchdogRecord = WatchdogRecord {
    bytes: [0; firmware_common::watchdog::COUNT_LEN],
};

#[repr(C, align(4))]
struct WatchdogRecord {
    bytes: [u8; firmware_common::watchdog::COUNT_LEN],
}

// SAFETY: `WatchdogRecord` contains only a byte array valid for any bit pattern
unsafe impl esp_hal::Persistable for WatchdogRecord {}

fn load_watchdog() -> [u8; firmware_common::watchdog::COUNT_LEN] {
    // SAFETY: read once at boot on a single core before any tasks are spawned
    unsafe { core::ptr::read_volatile(&raw const WATCHDOG_RECORD.bytes) }
}

fn save_watchdog(bytes: [u8; firmware_common::watchdog::COUNT_LEN]) {
    // SAFETY: single-core access to the persistent `rtc_fast` record
    unsafe { core::ptr::write_volatile(&raw mut WATCHDOG_RECORD.bytes, bytes) };
}

/// Persistent LR11xx radio service request and outcome in `rtc_fast` RAM, validated by its magic and check byte
#[cfg(feature = "radio-update")]
#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut RADIO_RECORD: RadioRecord = RadioRecord { bytes: [0; RADIO_LEN] };

#[cfg(feature = "radio-update")]
#[repr(C, align(4))]
struct RadioRecord {
    bytes: [u8; RADIO_LEN],
}

// SAFETY: `RadioRecord` contains only a byte array valid for any bit pattern
#[cfg(feature = "radio-update")]
unsafe impl esp_hal::Persistable for RadioRecord {}

#[cfg(feature = "radio-update")]
fn load_radio() -> [u8; RADIO_LEN] {
    // SAFETY: single-core access to the persistent `rtc_fast` record
    unsafe { core::ptr::read_volatile(&raw const RADIO_RECORD.bytes) }
}

#[cfg(feature = "radio-update")]
fn save_radio(bytes: &[u8; RADIO_LEN]) {
    // SAFETY: single-core access to the persistent `rtc_fast` record
    unsafe { core::ptr::write_volatile(&raw mut RADIO_RECORD.bytes, *bytes) };
}

/// Restore the wall clock from `rtc_fast` memory at boot and write the updated boot record
#[cfg(feature = "esp32")]
pub fn restore(build_epoch: u32) -> BootFacts {
    note_boot();
    // Register the hardware RNG before any task starts
    crate::random::install();

    let facts = clock_persist::restore(load_record(), build_epoch);
    save_record(&facts.plant);
    clock_persist::restore_rate(&load_rate(), save_rate);
    #[cfg(feature = "radio-update")]
    firmware_common::lora::radio_service::install(load_radio, save_radio);

    defmt::info!(
        "clock: {=str} ({=str}), warm boots {=u16}",
        facts.verb(),
        facts.cause.label(),
        facts.warm_boots
    );
    crate::watchdog::report();
    facts
}

/// Periodically write the current Unix epoch to the `rtc_fast` checkpoint record
#[cfg(feature = "esp32")]
pub async fn refresh(source: RefreshSource) -> ! {
    clock_persist::refresh_loop(|| firmware_common::power::period(CHECKPOINT), source, checkpoint_epoch).await
}

/// Background task that checkpoints the wall clock (including the `build_epoch` fallback)
#[cfg(feature = "esp32")]
#[embassy_executor::task]
pub async fn refresh_task(build_epoch: u32) -> ! {
    refresh(RefreshSource::FallbackFrom(build_epoch)).await
}

/// Checkpoint cadence (1 s when active, 10 s when power-trimmed)
const CHECKPOINT: firmware_common::power::Cadence = firmware_common::power::Cadence::new(1_000, 10_000, 10_000);

/// Warm-boot count restored at startup
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
static WARM_BOOTS: core::sync::atomic::AtomicU16 = core::sync::atomic::AtomicU16::new(0);

/// Return the warm-boot count recorded for the current boot
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
#[must_use]
pub fn warm_boots() -> u16 {
    WARM_BOOTS.load(core::sync::atomic::Ordering::Relaxed)
}

/// Read the current RTC timer value in whole seconds
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
fn timer_epoch(rtc: &esp_hal::rtc_cntl::Rtc<'_>) -> u32 {
    u32::try_from(rtc.current_time_us() / 1_000_000).unwrap_or(0)
}

/// Restore the wall clock from the later of the RTC timer and the `rtc_fast` checkpoint at boot, and update the
/// persistent boot record.
///
/// Call after [`crate::reset::reboot_if_post_flash`] so post-flash reboots do not read an
/// uninitialized RTC timer or double-count warm boots.
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
pub fn restore(rtc: &esp_hal::rtc_cntl::Rtc<'_>, build_epoch: u32) -> BootFacts {
    note_boot();
    // `esp_hal::time::Instant`, read by the embassy time driver, is a SYSTIMER count
    firmware_common::wall_clock::note_timebase(firmware_common::wall_clock::Timebase::EspSystimerXtal);
    // Register the hardware RNG before any task starts
    crate::random::install();

    let loaded = load_record().map(|record| Checkpoint {
        warm_boots: record.warm_boots,
        epoch: timer_epoch(rtc).max(record.epoch),
    });
    let facts = clock_persist::restore(loaded, build_epoch);
    WARM_BOOTS.store(facts.warm_boots, core::sync::atomic::Ordering::Relaxed);
    save_record(&facts.plant);
    clock_persist::restore_rate(&load_rate(), save_rate);
    #[cfg(feature = "radio-update")]
    firmware_common::lora::radio_service::install(load_radio, save_radio);
    clock_persist::set_temperature_reader(crate::tsens::die_temperature_c);

    defmt::info!(
        "clock: {=str} ({=str}), warm boots {=u16}",
        facts.verb(),
        facts.cause.label(),
        facts.warm_boots
    );
    crate::watchdog::report();
    facts
}

/// Periodically checkpoint the seeded wall clock, and set the hardware RTC timer from a clock synchronized during
/// this boot.
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
#[embassy_executor::task]
pub async fn refresh_task(rtc: esp_hal::rtc_cntl::Rtc<'static>) -> ! {
    clock_persist::refresh_loop(
        || firmware_common::power::period(CHECKPOINT),
        RefreshSource::Seeded,
        move |epoch| {
            checkpoint_epoch(epoch);
            if firmware_common::engine::clock_source().is_fresh() {
                rtc.set_current_time_us(u64::from(epoch) * 1_000_000);
            }
        },
    )
    .await
}
