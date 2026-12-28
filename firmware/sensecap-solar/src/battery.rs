//! The cell sense: the XIAO nRF52840 Plus's always-connected divider into AIN7, 1 MΩ over 499 kΩ, and the boot lock
//! read through it.
//! The carrier's CN3165 has no status line to the nRF, so solar charging does not appear in the reported supply.

use nrf52_common::battery::Sense;
use nrf52_common::boot_lock::{BootLock, LI_ION_WAKE_MV};
use nrf52_common::xiao_cell::PLUS_DIVIDER_MILLI;

/// AIN7 through the Plus's divider
pub const SENSE: Sense = nrf52_common::xiao_cell::sense(PLUS_DIVIDER_MILLI);

/// Low-battery hold limits: a 3.1 V floor, above the 2.80 V cutoff of the protector, and a 3.6 V wake voltage
pub const BOOT_LOCK: BootLock = BootLock {
    floor_mv: 3100,
    wake_mv: LI_ION_WAKE_MV,
    low_pins: &[],
};
