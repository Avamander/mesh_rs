//! Low-battery boot protection.
//!
//! If the battery voltage is below the configured radio-operation threshold and no bus power is
//! available, the node enters System OFF instead of completing boot.
//! LPCOMP wakes the chip when charging raises the battery voltage above the configured wake threshold.
//! A 3.3 V threshold prevents boot for much of the charge range of LiFePO4, LTO, and sodium-ion cells.
//!
//! `wake_sixteenths` selects the comparator reference at the input pin in sixteenths of VDD.
//! Account for the board's voltage divider when selecting the corresponding battery wake voltage.
//! If the board has a switched divider, its gate is driven high before entering System OFF, which
//! retains that output.
//! LPCOMP is configured to wake on an upward crossing of its reference.
//! The wake button is configured independently, and either source resets the chip, so the check runs again.
//!
//! Call this check before enabling the SoftDevice, while the application owns SAADC, POWER, and
//! LPCOMP.

use alloc::format;

use embassy_nrf::pac;
use embassy_nrf::pac::lpcomp::vals;
use firmware_common::battery::Curve;

use crate::gpio_early::{EarlyPin, Pressed, drive_high};

/// Supply voltage divided by the comparator's reference, the 3.3 V regulator every nRF board here runs on
const VDD_MV: u32 = 3300;

/// A reading under this is a divider that is not connected across the cell, since a chip fed
/// from a cell that low would not be running this check.
const PLAUSIBLE_MV: i32 = 1000;

/// A board's boot lock: the voltage floor that blocks boot, and the comparator's wake sense
pub struct BootLock {
    /// The curve that converts the cell voltage to the percent shown in the log line
    pub curve: Curve,
    /// Cell millivolts under which the node does not boot on the cell alone
    pub floor_mv: u16,
    /// The comparator's reference in sixteenths of VDD, the wake voltage at the pin
    pub wake_sixteenths: u8,
    /// AIN0 to AIN7, the divider's tap
    pub ain: u8,
    /// The divider's ratio in thousandths, cell over pin
    pub divider_milli: u16,
    /// The pin that switches the divider across the cell, held high through the sleep
    pub gate: Option<EarlyPin>,
}

impl BootLock {
    /// The cell voltage the reference resolves to through the divider, before the hysteresis
    #[must_use]
    pub const fn wake_mv(&self) -> u32 {
        VDD_MV * self.wake_sixteenths as u32 / 16 * self.divider_milli as u32 / 1000
    }
}

/// Boot lock state for one cell reading
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BootLockState {
    /// The cell powers the node, or the reading is not a cell's
    Boots,
    /// The cell alone would not, and the bus powers the node
    BootsOnBus,
    /// The cell alone would not, and nothing else feeds the node
    Sleeps,
}

impl BootLockState {
    /// The boot decision as text for the bring-up log line
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            BootLockState::Boots => "the node boots",
            BootLockState::BootsOnBus => "the node boots on bus power alone, the cell is under the floor",
            BootLockState::Sleeps => "the node sleeps until a charger lifts the cell",
        }
    }
}

/// Return the boot lock state for one cell reading
#[must_use]
pub fn state(lock: &BootLock, cell_mv: i32, bus_powered: bool) -> BootLockState {
    if cell_mv < PLAUSIBLE_MV || cell_mv >= i32::from(lock.floor_mv) {
        BootLockState::Boots
    } else if bus_powered {
        BootLockState::BootsOnBus
    } else {
        BootLockState::Sleeps
    }
}

/// Act on the reading: return when the node boots, and put it to sleep otherwise.
/// The decision is logged on the console first, so a bench log shows why the boot stopped.
/// `wake` is the pin whose press wakes the sleeping node, the same one a power-off arms.
pub async fn check(lock: &BootLock, cell_mv: i32, wake: Option<(EarlyPin, Pressed)>) {
    let percent = lock.curve.percent(cell_mv);
    let floor = i32::from(lock.floor_mv);
    let wake_mv = lock.wake_mv();
    match state(lock, cell_mv, crate::supply::bus_powered()) {
        BootLockState::Boots => return,
        BootLockState::BootsOnBus => {
            log_state(format!(
                "battery: the cell reads {}.{:03} V ({percent}%), under the {}.{:03} V it needs to \
                 run the radio on its own, and the bus powers the node",
                cell_mv / 1000,
                cell_mv % 1000,
                floor / 1000,
                floor % 1000,
                percent = u32::from(percent),
            ));
            return;
        }
        BootLockState::Sleeps => {}
    }
    log_state(format!(
        "battery: the cell reads {}.{:03} V ({percent}%), under the {}.{:03} V it needs to run the \
         radio, and no bus feeds the node. Sleeping until a charger lifts the cell past {}.{:03} V\
         {}",
        cell_mv / 1000,
        cell_mv % 1000,
        floor / 1000,
        floor % 1000,
        wake_mv / 1000,
        wake_mv % 1000,
        if wake.is_some() { " or the button wakes it" } else { "" },
        percent = u32::from(percent),
    ));

    if let Some(gate) = lock.gate {
        drive_high(gate);
    }
    if !arm_comparator(lock) {
        log_state(format!(
            "battery: the comparator already reads the cell above {}.{:03} V, so the node boots",
            wake_mv / 1000,
            wake_mv % 1000,
        ));
        return;
    }
    // Wait for the console to send the log line before the core stops
    embassy_time::Timer::after_millis(250).await;
    crate::power_off::system_off(wake)
}

/// Point the comparator at the cell and start it.
/// Returns whether the cell is under the reference, so the upward crossing that wakes the node has not happened yet.
/// A cell already above the reference cannot cross it again, so the comparator is stopped and the node boots.
fn arm_comparator(lock: &BootLock) -> bool {
    let comp = pac::LPCOMP;
    // The pin is the SAADC's for as long as the SAADC is enabled, and the two cannot share it
    pac::SAADC.enable().write(|w| w.set_enable(false));

    comp.tasks_stop().write_value(1);
    comp.enable().write(|w| w.set_enable(vals::Enable::Disabled));
    comp.psel().write(|w| w.set_psel(vals::PselPsel::from_bits(lock.ain)));
    comp.refsel().write(|w| w.set_refsel(refsel(lock.wake_sixteenths)));
    comp.anadetect().write(|w| w.set_anadetect(vals::Anadetect::Up));
    // 35 mV at the pin, so a cell resting at the reference cannot wake the node on noise
    comp.hyst().write(|w| w.set_hyst(true));
    // ANADETECT is the wake path, so no event needs an interrupt behind it
    comp.intenclr().write(|w| {
        w.set_ready(true);
        w.set_down(true);
        w.set_up(true);
        w.set_cross(true);
    });
    comp.events_ready().write_value(0);
    comp.events_up().write_value(0);
    comp.events_down().write_value(0);
    comp.events_cross().write_value(0);
    comp.enable().write(|w| w.set_enable(vals::Enable::Enabled));
    comp.tasks_start().write_value(1);

    // READY lands 140 µs after START, and System OFF must not be entered with it still to come
    for _ in 0..20 {
        if comp.events_ready().read() != 0 {
            break;
        }
        cortex_m::asm::delay(3200);
    }
    comp.events_ready().write_value(0);

    comp.tasks_sample().write_value(1);
    if comp.result().read().result() == vals::Result::Above {
        comp.tasks_stop().write_value(1);
        comp.enable().write(|w| w.set_enable(vals::Enable::Disabled));
        pac::SAADC.enable().write(|w| w.set_enable(true));
        return false;
    }
    true
}

/// The REFSEL code for a VDD fraction in sixteenths.
/// An even count selects an eighths code from 0 to 6, and an odd count selects a sixteenths code from 8 to 15.
const fn refsel(sixteenths: u8) -> vals::Refsel {
    let sixteenths = if sixteenths < 1 {
        1
    } else if sixteenths > 15 {
        15
    } else {
        sixteenths
    };
    vals::Refsel::from_bits(if sixteenths % 2 == 0 {
        sixteenths / 2 - 1
    } else {
        8 + sixteenths / 2
    })
}

/// Log a boot lock state line over defmt
fn log_state(line: alloc::string::String) {
    defmt::warn!("{=str}", line.as_str());
}
