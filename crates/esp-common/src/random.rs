//! Hardware random number generator registration for `firmware_common::random`.
//!
//! `esp_hal::rng::Rng` mixes physical entropy while the RF subsystem, the SAR ADC or RC_FAST_CLK
//! feeds it, and spaces reads by the required APB cycle count.

/// Fills `buf` from the hardware RNG, with the RF's ADC powered for the draw once a radio has calibrated the PHY.
/// Before that, RC_FAST_CLK is the only noise source.
fn chip_random(buf: &mut [u8]) -> bool {
    // A controller in modem sleep powers the RF down between its events
    #[cfg(all(feature = "esp32s3", any(feature = "ble", feature = "wifi")))]
    let _phy = esp_phy::last_calibration_result().map(|_| esp_phy::enable_phy());
    esp_hal::rng::Rng::new().read(buf);
    true
}

/// Registers the hardware RNG with `firmware_common::random`
pub fn install() {
    // RC_FAST_CLK keeps the RNG true once the SAR ADC source is reverted (P4 TRM 35.4).
    // The clock gate resets to enabled, so this sets it explicitly.
    #[cfg(feature = "esp32p4")]
    esp_hal::peripherals::LP_PERI::regs()
        .clk_en()
        .modify(|_, w| w.ck_en_rng().set_bit());
    firmware_common::random::install(chip_random);
}
