//! Low-battery hold at boot.
//!
//! A cell under the floor without bus power does not boot the node.
//! The chip waits in System ON with the radio asleep, the 32 MHz crystal and the SAADC off, and the RTC running.
//! The cell is read again every [`HOLD_RECHECK`], and bus power and the wake button are polled every [`HOLD_POLL`].
//! The hold ends with a system reset when the cell reaches the wake voltage, when bus power arrives, or when the wake
//! button is pressed and released.
//!
//! The hold stores a hold request in retained RAM.
//! With a hold request the boot check compares the cell with the wake voltage instead of the floor.
//! Every release clears the request.
//!
//! The limits are the stored `battery floor` setting, or the board default from [`BootLock`] when none is stored.
//! Every cell reading is scaled by the stored `adc.multiplier`.
//!
//! Run [`check`] before enabling the SoftDevice while the application owns CLOCK and POWER.

use embassy_nrf::pac;
use embassy_time::{Duration, Instant, Timer};
pub use firmware_common::battery_floor::LI_ION_WAKE_MV;
use firmware_common::battery_floor::{self, BootLockState, Limits};
use firmware_common::store_task::Mounted;

use crate::battery::Battery;
use crate::gpio_early::{EarlyPin, Pressed, button_held, drive_low};

/// Interval between cell readings during the hold
pub const HOLD_RECHECK: Duration = Duration::from_secs(600);

/// Interval between reads of `USBREGSTATUS` and the wake button `LATCH` bit during the hold
const HOLD_POLL: Duration = Duration::from_secs(1);

/// Default limits of a board and the pins driven low for the hold
pub struct BootLock {
    /// Cell voltage in millivolts under which the node does not boot without bus power
    pub floor_mv: u16,
    /// Cell voltage in millivolts that ends the hold
    pub wake_mv: u16,
    /// Supply enables, and signal lines to the parts they supply, driven low for the hold
    pub low_pins: &'static [EarlyPin],
}

impl BootLock {
    #[must_use]
    pub const fn limits(&self) -> Limits {
        Limits {
            floor_mv: self.floor_mv,
            wake_mv: self.wake_mv,
        }
    }
}

/// Event that ends the hold
#[derive(Clone, Copy)]
enum Release {
    Cell,
    BusPower,
    Button,
}

impl Release {
    const fn label(self) -> &'static str {
        match self {
            Release::Cell => "cell voltage",
            Release::BusPower => "bus power",
            Release::Button => "button press",
        }
    }
}

/// Cell voltage in millivolts after `adc.multiplier`
async fn read_cell(battery: &mut Battery) -> i32 {
    firmware_common::battery::apply_multiplier(crate::battery::read_once(battery).await)
}

/// Apply the settings in `store`, read the cell, and return when the node boots, or hold and reset otherwise.
/// `store` comes from the `mount` function of the board's store module.
/// `wake` is the wake button, and `sleep_radio` puts the LoRa chip to sleep for the hold.
pub async fn check(
    lock: &BootLock,
    store: &Mounted,
    battery: &mut Battery,
    wake: Option<(EarlyPin, Pressed)>,
    sleep_radio: impl AsyncFnOnce(),
) {
    firmware_common::battery::restore_adc_cal(store.adc_milli());
    battery_floor::init(lock.limits(), store.settings());
    // No limits while the floor is off
    let Some(limits) = battery_floor::limits() else {
        crate::retained::clear_hold_request();
        return;
    };
    let cell_mv = read_cell(battery).await;
    let requested = crate::retained::hold_requested();
    match battery_floor::state(limits, requested, cell_mv, crate::supply::bus_powered()) {
        BootLockState::Boots => crate::retained::clear_hold_request(),
        BootLockState::BootsOnBus => {
            crate::retained::clear_hold_request();
            defmt::warn!(
                "battery: cell {=i32} mV, floor {=u16} mV, wake {=u16} mV, booting on bus power",
                cell_mv,
                limits.floor_mv,
                limits.wake_mv,
            );
        }
        BootLockState::Holds => hold(lock, limits, battery, wake, sleep_radio, cell_mv).await,
    }
}

/// Store the hold request, switch everything off, wait for a release event, and reset
async fn hold(
    lock: &BootLock,
    limits: Limits,
    battery: &mut Battery,
    wake: Option<(EarlyPin, Pressed)>,
    sleep_radio: impl AsyncFnOnce(),
    mut cell_mv: i32,
) -> ! {
    crate::retained::request_hold();
    defmt::warn!(
        "battery: low-battery hold entered, cell {=i32} mV, floor {=u16} mV, wake {=u16} mV",
        cell_mv,
        limits.floor_mv,
        limits.wake_mv,
    );

    sleep_radio().await;
    disable_spims();
    for pin in lock.low_pins {
        drive_low(*pin);
    }
    // Only USBD needs the 32 MHz crystal before the SoftDevice is enabled, and USBD is disabled without bus power
    pac::CLOCK.tasks_hfclkstop().write_value(1);
    crate::config::exit_constant_latency();
    set_saadc_enabled(false);
    // `LATCH` records a press shorter than `HOLD_POLL`, and the GPIOTE handler would clear it
    crate::power_off::silence_gpiote();

    let mut armed = false;
    let mut pressed_seen = false;
    let mut recheck = Instant::now() + HOLD_RECHECK;
    let release = loop {
        // A runtime cutoff reaches the hold through a soft reset, which leaves the WDT running
        crate::watchdog::feed_if_running();
        if crate::supply::bus_powered() {
            break Release::BusPower;
        }
        if let Some((pin, pressed)) = wake {
            if armed {
                pressed_seen |= pin.latched();
                // Reset after the release, because the DFU button check at boot reads the same pin
                if pressed_seen && !button_held(pin, pressed) {
                    break Release::Button;
                }
            } else if !button_held(pin, pressed) {
                // Arm after the release, so the press that woke the node from System OFF does not end the hold
                crate::power_off::arm_sense(pin, pressed);
                pin.clear_latch();
                armed = true;
            }
        }
        if Instant::now() >= recheck {
            recheck += HOLD_RECHECK;
            set_saadc_enabled(true);
            cell_mv = read_cell(battery).await;
            set_saadc_enabled(false);
            if battery_floor::state(limits, true, cell_mv, false) == BootLockState::Boots {
                break Release::Cell;
            }
        }
        Timer::after(HOLD_POLL).await;
    };

    crate::retained::clear_hold_request();
    defmt::warn!(
        "battery: low-battery hold ended by {=str}, cell {=i32} mV, floor {=u16} mV, wake {=u16} mV, resetting",
        release.label(),
        cell_mv,
        limits.floor_mv,
        limits.wake_mv,
    );
    cortex_m::peripheral::SCB::sys_reset()
}

/// Disable the SPI masters of the radio and the display, which draw current while enabled.
/// Only a reset makes SPIM3 usable again.
fn disable_spims() {
    for spim in [pac::SPIM2, pac::SPIM3] {
        spim.enable().write(|w| w.set_enable(pac::spim::vals::Enable::Disabled));
    }
    // SAFETY: the write that nRF52840 anomaly 195 specifies after `ENABLE` is cleared, without which SPIM3 draws about
    // 900 µA. The register belongs to SPIM3, which no driver uses until the reset at the end of the hold.
    #[allow(unsafe_code, reason = "the register is not in the PAC")]
    unsafe {
        core::ptr::write_volatile(0x4002_F004 as *mut u32, 1);
    }
}

/// Enable or disable the SAADC, which retains its channel configuration while disabled
fn set_saadc_enabled(on: bool) {
    pac::SAADC.enable().write(|w| w.set_enable(on));
}
