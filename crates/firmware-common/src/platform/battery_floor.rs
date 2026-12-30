//! Low-battery limits: the `battery floor` setting over the board default, the hold decision for one cell reading,
//! and the runtime cutoff.
//!
//! The boot check calls [`init`] before the first cell reading, and `battery floor` calls [`set`].
//! The battery task of a board passes every cell sample to [`Cutoff::update`].
//! Every cell voltage here is in millivolts after `adc.multiplier`, except the sample passed to [`Cutoff::update`].

use core::cell::Cell;

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_time::Duration;
pub use mesh_core::battery::Limits;
use mesh_core::proto::meshcore::NodeSetting;

use crate::battery::{NO_CELL_MV, apply_multiplier};

/// Wake voltage in millivolts of a Li-ion cell, a resting cell at about a third of its charge
pub const LI_ION_WAKE_MV: u16 = 3600;

/// Lowest accepted floor in millivolts, 300 mV under the 1.8 V of a discharged LTO cell
pub const MIN_MV: u16 = 1500;
/// Highest accepted wake voltage in millivolts, 100 mV under the charge voltage of a 4.2 V Li-ion cell
pub const MAX_MV: u16 = 4100;
/// Smallest accepted difference between the floor and the wake voltage in millivolts
pub const MIN_GAP_MV: u16 = 100;

/// Board default and current value of the `battery floor` setting, each `None` for off
#[derive(Clone, Copy)]
struct Setting {
    default: Option<Limits>,
    current: Option<Limits>,
}

/// `battery floor` setting, off until [`init`]
static SETTING: Mutex<CriticalSectionRawMutex, Cell<Setting>> = Mutex::new(Cell::new(Setting {
    default: None,
    current: None,
}));

/// Set the board default and apply the `battery floor` setting in `settings`, called once by the boot check.
/// Stored limits outside the accepted range are ignored.
pub fn init(default: Limits, settings: &[NodeSetting]) {
    let stored = settings.iter().rev().find_map(|setting| match setting {
        NodeSetting::BatteryFloor(limits) => Some(*limits),
        _ => None,
    });
    let current = match stored {
        Some(None) => None,
        Some(Some(limits)) if valid(limits) => Some(limits),
        _ => Some(default),
    };
    SETTING.lock(|cell| {
        cell.set(Setting {
            default: Some(default),
            current,
        });
    });
}

/// Current limits, or `None` while the floor is off
#[must_use]
pub fn limits() -> Option<Limits> {
    SETTING.lock(Cell::get).current
}

/// Set the limits, or turn the floor off with `None`, which also ends the GNSS deferral after a hold.
/// The caller checks new limits with [`valid`].
pub fn set(limits: Option<Limits>) {
    if limits.is_none() {
        crate::power::end_gnss_deferral();
    }
    SETTING.lock(|cell| {
        cell.set(Setting {
            current: limits,
            ..cell.get()
        });
    });
}

/// Whether the current limits equal the board default
#[must_use]
pub fn is_default() -> bool {
    let setting = SETTING.lock(Cell::get);
    setting.current == setting.default
}

/// Whether both voltages are in the accepted range and the wake voltage is at least [`MIN_GAP_MV`] above the floor
#[must_use]
pub fn valid(limits: Limits) -> bool {
    limits.floor_mv >= MIN_MV
        && limits.wake_mv <= MAX_MV
        && limits.wake_mv >= limits.floor_mv.saturating_add(MIN_GAP_MV)
}

/// Boot lock state for one cell reading
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BootLockState {
    /// The cell powers the node, or the reading is not from a cell
    Boots,
    /// Cell voltage is below the threshold, and bus power is present
    BootsOnBus,
    /// Cell voltage is below the threshold without bus power
    Holds,
}

/// Return the boot lock state for one cell reading.
/// The threshold is the wake voltage when `requested` is set, and the floor otherwise.
#[must_use]
pub fn state(limits: Limits, requested: bool, cell_mv: i32, bus_powered: bool) -> BootLockState {
    let threshold = if requested { limits.wake_mv } else { limits.floor_mv };
    if cell_mv < NO_CELL_MV || cell_mv >= i32::from(threshold) {
        BootLockState::Boots
    } else if bus_powered {
        BootLockState::BootsOnBus
    } else {
        BootLockState::Holds
    }
}

/// Consecutive cell samples under the floor that start the runtime cutoff
pub const CUTOFF_SAMPLES: u8 = 3;

/// Time until the next cell sample after a sample under the floor, shorter than the 120 s of the reduced power modes
pub const CUTOFF_RESAMPLE: Duration = Duration::from_secs(10);

/// Runtime cutoff for the battery task of a board.
/// On battery, [`CUTOFF_SAMPLES`] consecutive cell samples under the floor request the power-off that ends in the
/// low-battery hold.
/// A sample at or above the floor, a sample without a cell, external power or `battery floor off` restarts the count.
#[derive(Default)]
pub struct Cutoff {
    /// Consecutive samples under the floor, at most [`CUTOFF_SAMPLES`]
    under: u8,
    requested: bool,
}

impl Cutoff {
    #[must_use]
    pub const fn new() -> Cutoff {
        Cutoff {
            under: 0,
            requested: false,
        }
    }

    /// Process a cell-voltage sample taken after divider scaling and after `wait_tx_quiet`.
    /// `on_battery` is whether the cell alone powers the node.
    /// Returns whether the next sample is due after [`CUTOFF_RESAMPLE`] instead of the sampling interval.
    pub fn update(&mut self, mv: i32, on_battery: bool) -> bool {
        let mv = apply_multiplier(mv);
        let low = limits().filter(|limits| on_battery && mv >= NO_CELL_MV && mv < i32::from(limits.floor_mv));
        let Some(limits) = low else {
            *self = Cutoff::new();
            return false;
        };
        if self.under < CUTOFF_SAMPLES {
            self.under += 1;
        }
        if self.under < CUTOFF_SAMPLES {
            return true;
        }
        // A requested radio service boot ends with a reboot within its time limit, and a reset during the image write
        // leaves the chip in the bootloader.
        #[cfg(feature = "radio-update")]
        if crate::radio_service::wanted().is_some_and(|want| want.requested) {
            return false;
        }
        if !self.requested {
            self.requested = true;
            if crate::power::request_battery_cutoff() {
                defmt::warn!(
                    "battery: sample {=i32} mV, floor {=u16} mV, wake {=u16} mV, powering off",
                    mv,
                    limits.floor_mv,
                    limits.wake_mv,
                );
            } else {
                defmt::warn!(
                    "battery: sample {=i32} mV, floor {=u16} mV, no power-off task on this board",
                    mv,
                    limits.floor_mv,
                );
            }
        }
        false
    }
}
