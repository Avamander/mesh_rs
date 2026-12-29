//! System reset with RTC-domain preservation, shared by ESP boards

// Volatile access to the persistent reset marker in `rtc_fast` RAM
#![allow(unsafe_code)]

/// Reboot with the low-power domain left standing, so the panic stash and the persistent clock
/// record both survive into the next boot.
///
/// The classic ESP32 clears no reset level's RAM (TRM §7.1.1), so a plain software reset already
/// is that reset.
/// The P4's software reset resets the high-performance core alone, leaving the LP
/// domain that holds the LP SRAM and the LP timer powered.
/// The S3 goes through the RTC watchdog
/// instead: an RWDT stage-0 *system* reset returns the RTC-peripheral registers to defaults but
/// leaves internal memory intact (S3 TRM §7.1.1, §10.3).
/// On the MeshPager X2 it also cleared the 48-bit RTC timer and the STORE retention registers, so the clock
/// checkpoint is kept in `rtc_fast` memory.
pub fn full_system_reset() -> ! {
    #[cfg(any(feature = "esp32", feature = "esp32p4"))]
    esp_hal::system::software_reset();

    #[cfg(feature = "esp32s3")]
    {
        requested::mark();
        // The critical section stops the feed task from restarting the count until the reset.
        // Stage 0 hold of 2000 slow clock ticks, tens of milliseconds, counted from the feed in `arm`.
        critical_section::with(|_| {
            crate::watchdog::arm(2000);
            loop {
                core::hint::spin_loop();
            }
        })
    }
}

/// Marker of a reset requested through [`full_system_reset`], which the S3 performs with the RWDT
#[cfg(feature = "esp32s3")]
pub(crate) mod requested {
    /// Marker value, `REQS` in ASCII
    const REQUESTED: u32 = 0x5245_5153;

    /// Persistent marker in `rtc_fast` RAM, which survives the RWDT system reset
    #[esp_hal::ram(unstable(rtc_fast, persistent))]
    static mut MARKER: Marker = Marker(0);

    #[repr(C, align(4))]
    struct Marker(u32);

    // SAFETY: `Marker` contains only a `u32`, valid for any bit pattern
    unsafe impl esp_hal::Persistable for Marker {}

    /// Set the marker before the RWDT reset
    pub(super) fn mark() {
        // SAFETY: single-core volatile write to the persistent marker immediately before the reset
        unsafe { core::ptr::write_volatile(&raw mut MARKER.0, REQUESTED) };
    }

    /// Whether the marker is set, clearing it.
    /// Called once at boot by the reset cause decode.
    pub(crate) fn take() -> bool {
        // SAFETY: single-core access at boot before any task is spawned
        let set = unsafe { core::ptr::read_volatile(&raw const MARKER.0) } == REQUESTED;
        // SAFETY: same as the read above
        unsafe { core::ptr::write_volatile(&raw mut MARKER.0, 0) };
        set
    }
}

/// Reboot once if this boot came straight off a flash, which leaves the RTC clock tree unpopulated.
/// The first thing a board's `main` does after `esp_hal::init`: [`crate::clock::restore`] reads the
/// RTC timer and counts a warm boot, and a nonfunctional clock tree makes both wrong.
///
/// The classic ESP32 plants its epoch in the record rather than the timer, so it reads a fresh
/// flash correctly and needs no such reboot.
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
pub fn reboot_if_post_flash() {
    use esp_hal::rtc_cntl::{SocResetReason, reset_reason};
    use esp_hal::system::Cpu;

    if matches!(
        reset_reason(Cpu::ProCpu),
        Some(SocResetReason::CoreUsbUart | SocResetReason::CoreUsbJtag)
    ) {
        full_system_reset();
    }
}
