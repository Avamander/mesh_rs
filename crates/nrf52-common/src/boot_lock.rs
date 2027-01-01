//! Low-battery hold at boot.
//!
//! A cell under the floor without bus power does not boot the node.
//! The chip waits in System ON with the radio asleep, the 32 MHz crystal and the SAADC off, and the RTC running.
//! The cell is read again every [`HOLD_RECHECK`], and bus power and the wake button are polled every [`HOLD_POLL`].
//! The hold ends with a system reset when the cell reaches the wake voltage, when bus power arrives, or when the wake
//! button is pressed and released.
//! The wake button is armed once its line reads released, so a line that another part drives does not end the hold.
//!
//! The hold stores a hold request in retained RAM.
//! With a hold request the boot check compares the cell with the wake voltage instead of the floor.
//! Every release replaces the request with the GNSS deferral, which [`check`] passes to `firmware_common::power` on
//! each boot until the deferral ends.
//! The hold advances the retained wall-clock checkpoint every [`HOLD_POLL`].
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
use crate::gpio_early::{EarlyPin, Pressed, button_held, button_released, drive_low};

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
    /// LED that blinks once at each cell reading and three times when the hold ends (`hold-blink` feature)
    pub led: Option<crate::gpio_early::EarlyLed>,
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

/// Apply settings from `store` and check the cell, returning to boot or entering a low-battery hold until reset.
/// `build_epoch` is the image build time, `wake` is the wake button, and `sleep_radio` sleeps the LoRa chip.
pub async fn check(
    lock: &BootLock,
    build_epoch: u32,
    store: &Mounted,
    battery: &mut Battery,
    wake: Option<(EarlyPin, Pressed)>,
    sleep_radio: impl AsyncFnOnce(),
) {
    #[cfg(feature = "hold-blink")]
    if let Some(led) = lock.led {
        blink(led, 1).await;
    }
    firmware_common::battery::restore_adc_cal(store.adc_milli());
    battery_floor::init(lock.limits(), store.settings());
    // No limits while the floor is off
    let Some(limits) = battery_floor::limits() else {
        crate::retained::clear_hold();
        return;
    };
    let cell_mv = read_cell(battery).await;
    let requested = crate::retained::hold_requested();
    match battery_floor::state(limits, requested, cell_mv, crate::supply::bus_powered()) {
        BootLockState::Boots => {}
        BootLockState::BootsOnBus => defmt::warn!(
            "battery: cell {=i32} mV, floor {=u16} mV, wake {=u16} mV, booting on bus power",
            cell_mv,
            limits.floor_mv,
            limits.wake_mv,
        ),
        BootLockState::Holds => hold(lock, build_epoch, limits, battery, wake, sleep_radio, cell_mv).await,
    }
    crate::retained::end_hold();
    if crate::retained::gnss_deferred() {
        // Publish the supply before the power loop starts, since external power suspends the deferral
        crate::supply::refresh();
        firmware_common::power::defer_gnss(crate::retained::clear_gnss_deferral);
    }
}

/// Store the hold request, switch everything off, wait for a release event, and reset
async fn hold(
    lock: &BootLock,
    build_epoch: u32,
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
    set_saadc_enabled(false);
    // `LATCH` records a press shorter than `HOLD_POLL`, and the GPIOTE handler would clear it
    crate::power_off::silence_gpiote();

    let mut armed = false;
    let mut pressed_seen = false;
    let mut recheck = Instant::now() + HOLD_RECHECK;
    let epoch_base = crate::clock::hold_epoch_base(build_epoch);
    let release = loop {
        // A runtime cutoff reaches the hold through a soft reset, which leaves the WDT running
        crate::watchdog::feed_if_running();
        // The next boot restores the wall clock from the checkpoint, so include the time in the hold
        if let Some(base) = epoch_base {
            crate::retained::checkpoint_epoch(base.saturating_add(firmware_common::wall_clock::uptime_secs()));
        }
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
            } else if button_released(pin, pressed) {
                // Arm after the release, so the press that woke the node from System OFF does not end the hold
                crate::power_off::arm_sense(pin, pressed);
                pin.clear_latch();
                armed = true;
            }
        }
        if Instant::now() >= recheck {
            recheck += HOLD_RECHECK;
            #[cfg(feature = "hold-blink")]
            if let Some(led) = lock.led {
                blink(led, 1).await;
            }
            set_saadc_enabled(true);
            cell_mv = read_cell(battery).await;
            set_saadc_enabled(false);
            if battery_floor::state(limits, true, cell_mv, false) == BootLockState::Boots {
                break Release::Cell;
            }
        }
        Timer::after(HOLD_POLL).await;
    };

    #[cfg(feature = "hold-blink")]
    if let Some(led) = lock.led {
        blink(led, 3).await;
    }
    crate::retained::end_hold();
    defmt::warn!(
        "battery: low-battery hold ended by {=str}, cell {=i32} mV, floor {=u16} mV, wake {=u16} mV, resetting",
        release.label(),
        cell_mv,
        limits.floor_mv,
        limits.wake_mv,
    );
    cortex_m::peripheral::SCB::sys_reset()
}

/// Blink `led` `count` times
#[cfg(feature = "hold-blink")]
async fn blink(led: crate::gpio_early::EarlyLed, count: u32) {
    crate::gpio_early::led_off(led);
    for _ in 0..count {
        crate::led::light(crate::led::PRIMARY, led);
        Timer::after_millis(100).await;
        crate::led::darken(crate::led::PRIMARY);
        Timer::after_millis(200).await;
    }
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
