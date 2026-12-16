//! Wall-clock persistence across warm reboots using RTC memory and the RTC timer.
//!
//! On ESP32, the Unix epoch is periodically checkpointed into `rtc_fast` memory.
//! On ESP32-S3 and ESP32-P4, the epoch is read from the hardware RTC timer while `rtc_fast` memory stores the
//! validation magic and warm-boot counter.

// Accesses the persistent boot record in `rtc_fast` memory through volatile pointers
#![allow(unsafe_code)]

use esp_hal::rtc_cntl::{SocResetReason, reset_reason};
use esp_hal::system::Cpu;
use firmware_common::clock_persist::{self, BootFacts, RefreshSource};
use firmware_common::wall_clock::{Checkpoint, LEN};
use mesh_core::reset::ResetCause;

/// Map the SoC reset reason for CPU 0 to [`ResetCause`]
#[must_use]
pub fn reset_cause() -> ResetCause {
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
        Some(SocResetReason::CoreDeepSleep) => ResetCause::WokeButton,
        _ => ResetCause::Warm,
    }
}

/// Persistent 8-byte checkpoint record in `rtc_fast` RAM (magic, warm-boot count, and Unix epoch)
#[cfg(feature = "esp32")]
#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut CLOCK_RECORD: Record = Record { bytes: [0; LEN] };

/// 4-byte aligned wrapper so epoch updates can write a single aligned `u32` word
#[cfg(feature = "esp32")]
#[repr(C, align(4))]
struct Record {
    bytes: [u8; LEN],
}

// SAFETY: `Record` contains only a byte array valid for any bit pattern
#[cfg(feature = "esp32")]
unsafe impl esp_hal::Persistable for Record {}

#[cfg(feature = "esp32")]
fn load_record() -> Option<Checkpoint> {
    // SAFETY: read once at boot on a single core before any tasks are spawned
    let bytes = unsafe { core::ptr::read_volatile(&raw const CLOCK_RECORD.bytes) };
    Checkpoint::decode(&bytes)
}

#[cfg(feature = "esp32")]
fn save_record(cp: &Checkpoint) {
    let bytes = cp.encode();
    // SAFETY: single-core access to the persistent `rtc_fast` record
    unsafe { core::ptr::write_volatile(&raw mut CLOCK_RECORD.bytes, bytes) };
}

#[cfg(feature = "esp32")]
fn checkpoint_epoch(epoch: u32) {
    // SAFETY: single-core aligned `u32` write to the epoch field at byte offset 4
    unsafe {
        let epoch_ptr = (&raw mut CLOCK_RECORD.bytes).cast::<u8>().add(4).cast::<u32>();
        core::ptr::write_volatile(epoch_ptr, epoch);
    }
}

/// Restore the wall clock from `rtc_fast` memory at boot and write the updated boot record
#[cfg(feature = "esp32")]
pub fn restore(build_epoch: u32) -> BootFacts {
    firmware_common::power::note_reset_cause(reset_cause());
    // Register the hardware RNG before any task starts
    crate::random::install();

    let facts = clock_persist::restore(load_record(), build_epoch);
    save_record(&facts.plant);

    defmt::info!(
        "clock: {=str} ({=str}), warm boots {=u16}",
        facts.verb(),
        facts.cause.label(),
        facts.warm_boots
    );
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
#[cfg(feature = "esp32")]
const CHECKPOINT: firmware_common::power::Cadence = firmware_common::power::Cadence::new(1_000, 10_000, 10_000);

/// Interval between RTC timer resynchronizations from the system wall clock
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
const REFRESH: embassy_time::Duration = embassy_time::Duration::from_secs(60);

/// Persistent 8-byte boot record in `rtc_fast` RAM (magic, warm-boot count, and boot epoch)
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut CLOCK_RECORD: [u8; LEN] = [0; LEN];

/// Warm-boot count restored at startup
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
static WARM_BOOTS: core::sync::atomic::AtomicU16 = core::sync::atomic::AtomicU16::new(0);

/// Return the warm-boot count recorded for the current boot
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
#[must_use]
pub fn warm_boots() -> u16 {
    WARM_BOOTS.load(core::sync::atomic::Ordering::Relaxed)
}

/// Read and decode the persistent boot record, returning `None` on a cold boot
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
fn load_record() -> Option<Checkpoint> {
    // SAFETY: read once at boot before any tasks run
    let bytes = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(CLOCK_RECORD)) };
    Checkpoint::decode(&bytes)
}

/// Encode and write `cp` to the persistent boot record
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
fn save_record(cp: &Checkpoint) {
    let bytes = cp.encode();
    // SAFETY: written once at boot before any tasks run
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(CLOCK_RECORD), bytes) };
}

/// Read the current RTC timer value in whole seconds
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
fn timer_epoch(rtc: &esp_hal::rtc_cntl::Rtc<'_>) -> u32 {
    u32::try_from(rtc.current_time_us() / 1_000_000).unwrap_or(0)
}

/// Restore the wall clock from the RTC timer at boot and update the persistent boot record.
///
/// Call after [`crate::reset::reboot_if_post_flash`] so post-flash reboots do not read an
/// uninitialized RTC timer or double-count warm boots.
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
pub fn restore(rtc: &esp_hal::rtc_cntl::Rtc<'_>, build_epoch: u32) -> BootFacts {
    firmware_common::power::note_reset_cause(reset_cause());
    // Register the hardware RNG before any task starts
    crate::random::install();

    // When the `rtc_fast` magic is valid, the RTC timer in the same power domain also survived reset
    let loaded = load_record().map(|record| Checkpoint {
        warm_boots: record.warm_boots,
        epoch: timer_epoch(rtc),
    });
    let facts = clock_persist::restore(loaded, build_epoch);
    WARM_BOOTS.store(facts.warm_boots, core::sync::atomic::Ordering::Relaxed);
    save_record(&facts.plant);
    facts
}

/// Periodically update the hardware RTC timer when the system wall clock is synchronized from an
/// external time source.
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
#[embassy_executor::task]
pub async fn refresh_task(rtc: esp_hal::rtc_cntl::Rtc<'static>) -> ! {
    clock_persist::refresh_loop(
        || REFRESH,
        RefreshSource::Seeded,
        move |epoch| {
            if firmware_common::engine::clock_source().is_fresh() {
                rtc.set_current_time_us(u64::from(epoch) * 1_000_000);
            }
        },
    )
    .await
}
