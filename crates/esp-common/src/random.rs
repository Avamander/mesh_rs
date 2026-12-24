//! Hardware random number generator registration for `firmware_common::random`.
//!
//! `esp_hal::rng::Rng` mixes physical entropy while the RF subsystem, the SAR ADC or RC_FAST_CLK
//! feeds it, and spaces reads by the required APB cycle count.

/// Fills `buf` from the hardware RNG, with the RF's ADC powered for the draw while a radio controller exists.
/// Without a controller, RC_FAST_CLK is the only noise source.
fn chip_random(buf: &mut [u8]) -> bool {
    // A controller in modem sleep powers the RF down between its events
    #[cfg(all(feature = "esp32s3", any(feature = "ble", feature = "wifi")))]
    let _phy = modem_powered().then(esp_phy::enable_phy);
    esp_hal::rng::Rng::new().read(buf);
    true
}

/// Whether a radio controller has calibrated the PHY and the modem power domain is on.
/// `esp-radio` powers the domain off with its last controller.
/// Releasing the PHY with the domain off would save invalid baseband registers, and the next controller would restore
/// them and receive nothing.
#[cfg(all(feature = "esp32s3", any(feature = "ble", feature = "wifi")))]
fn modem_powered() -> bool {
    let powered_down = esp_hal::peripherals::LPWR::regs()
        .dig_pwc()
        .read()
        .wifi_force_pd()
        .bit_is_set();
    esp_phy::last_calibration_result().is_some() && !powered_down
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
