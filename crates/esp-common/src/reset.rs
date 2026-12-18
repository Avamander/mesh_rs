//! System reset with RTC-domain preservation, shared by ESP boards

// Register writes into the RTC watchdog, which the HAL exposes only as raw PAC fields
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
        let rtc = esp_hal::peripherals::LPWR::regs();
        rtc.wdtwprotect().write(|w| unsafe { w.wdt_wkey().bits(0x50D8_3AA1) });
        // Stage 0 hold: ~2000 slow-clock ticks, tens of milliseconds
        rtc.wdtconfig1().write(|w| unsafe { w.bits(2000) });
        rtc.wdtconfig0().write(|w| unsafe {
            // Action 4 (ResetSystem) not 3: only it resets RTC peripherals, disarming the RWDT
            w.wdt_stg0().bits(4);
            w.wdt_stg1().bits(0);
            w.wdt_stg2().bits(0);
            w.wdt_stg3().bits(0);
            w.wdt_sys_reset_length().bits(7);
            w.wdt_cpu_reset_length().bits(7);
            w.wdt_flashboot_mod_en().clear_bit();
            w.wdt_en().set_bit()
        });
        rtc.wdtwprotect().write(|w| unsafe { w.wdt_wkey().bits(0) });
        loop {
            core::hint::spin_loop();
        }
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
