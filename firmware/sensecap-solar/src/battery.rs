//! The cell sense: the XIAO nRF52840 Plus's always-connected divider into AIN7, 1 MΩ over 499 kΩ, and the boot lock
//! read through it.
//! The carrier's CN3165 has no status line to the nRF, so solar charging does not appear in the reported supply.

use firmware_common::battery::Curve;
use nrf52_common::battery::Sense;
use nrf52_common::boot_lock::BootLock;
use nrf52_common::xiao_cell::PLUS_DIVIDER_MILLI;

/// AIN7 through the Plus's divider
pub const SENSE: Sense = nrf52_common::xiao_cell::sense(PLUS_DIVIDER_MILLI);

/// Blocks boot on a cell under 3.1 V, above the protector's 2.80 V cutoff, and wakes on the LPCOMP at 6/16 of VDD on
/// AIN7 (upstream's `PWRMGT_LPCOMP_REFSEL`), a cell near 3.72 V through this divider.
/// The divider's low side is already driven low, and System OFF retains that output, so no gate needs to be driven.
pub const BOOT_LOCK: BootLock = BootLock {
    curve: Curve::GENERIC,
    floor_mv: 3100,
    wake_sixteenths: 6,
    ain: 7,
    divider_milli: PLUS_DIVIDER_MILLI,
    gate: None,
    low_pins: &[],
};
