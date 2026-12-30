//! HAL configuration and clock start-up

// The DC/DC power-mode SVC into the SoftDevice has no safe wrapper
#![allow(unsafe_code)]

pub(crate) use embassy_nrf::config::LfclkSource;

/// The HAL config a board starts from.
/// `lfclk` follows the schematic: boards with a 32.768 kHz crystal on XL1/XL2 pass [`LfclkSource::ExternalXtal`],
/// while boards without a crystal use the default internal RC (two orders of magnitude less accurate) for the RTC.
/// `embassy_nrf::init` waits for the crystal without a bound, which is recoverable only where the
/// board's DFU button check runs first.
#[must_use]
pub(crate) fn config(lfclk: LfclkSource) -> embassy_nrf::config::Config {
    let mut config = embassy_nrf::config::Config::default();
    config.lfclk_source = lfclk;
    config
}

/// Same as [`config`], with the two interrupts that embassy defaults to P0 moved out of the SoftDevice's way.
/// Levels 0, 1 and 4 are reserved for the SoftDevice, and an app handler at one delays its protocol timing and trips
/// its assert.
/// GPIOTE and the RTC time driver priorities are set here, before `embassy_nrf::init` arms them,
/// since a board builds neither later.
/// Peripheral drivers arm their own interrupts at the reset default 0, which `softdevice::lower_app_priorities`
/// lowers later over each board's `APP_INTERRUPTS`.
#[must_use]
pub(crate) fn config_under_softdevice(lfclk: LfclkSource) -> embassy_nrf::config::Config {
    use embassy_nrf::interrupt::Priority;

    let mut config = config(lfclk);
    config.gpiote_interrupt_priority = Priority::P2;
    config.time_interrupt_priority = Priority::P2;
    config
}

/// Switch REG1 from the LDO to the DC/DC converter, recovering most of the regulator loss at the
/// currents a transmitting radio draws.
///
/// **Board-specific: only call this where the DC/DC inductors are fitted.** Setting `DCDCEN` without
/// the LC filter leaves the output unstable.
/// While the SoftDevice is enabled, use [`enable_dcdc_via_softdevice`] instead.
/// This sets REG1 only, and `DCDCEN0` controls the upstream HV regulator.
pub(crate) fn enable_dcdc() {
    embassy_nrf::pac::POWER.dcdcen().write(|w| w.set_dcdcen(true));
}

/// [`enable_dcdc`] through the SoftDevice, for a build that has enabled it.
/// Returns the SoftDevice's return code for the caller to log, since this crate has no logger.
#[cfg(feature = "softdevice")]
#[must_use]
pub(crate) fn enable_dcdc_via_softdevice() -> u32 {
    // SAFETY: an SVC into the enabled SoftDevice, taking no pointers
    unsafe {
        nrf_softdevice::raw::sd_power_dcdc_mode_set(
            nrf_softdevice::raw::NRF_POWER_DCDC_MODES_NRF_POWER_DCDC_ENABLE as u8,
        )
    }
}

/// Start the external 32 MHz crystal (USBD needs it) with a bounded wait.
/// Returns false if it did not start, so boot continues instead of hanging in the HAL's unbounded `HFCLKSTARTED`
/// loop.
#[must_use]
pub fn start_hfxo_bounded() -> bool {
    let clock = embassy_nrf::pac::CLOCK;
    clock.events_hfclkstarted().write_value(0);
    clock.tasks_hfclkstart().write_value(1);
    for _ in 0..1000 {
        if clock.events_hfclkstarted().read() != 0 {
            return true;
        }
        cortex_m::asm::delay(64_000);
    }
    false
}
