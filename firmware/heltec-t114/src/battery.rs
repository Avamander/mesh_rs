//! The cell sense: a 390 kΩ over 100 kΩ divider into AIN2 that `ADC_Ctrl` (P0.06) switches across the cell for each
//! sample, and the boot lock read through it.
//! The LGS4056H charger has no status line to the nRF, so solar charging does not appear in the reported supply.

use embassy_nrf::pac;
use embassy_nrf::saadc::{Gain, Time};
use embassy_time::Duration;
use firmware_common::battery::Curve;
use nrf52_common::battery::Sense;
use nrf52_common::boot_lock::BootLock;
use nrf52_common::gpio_early::EarlyPin;

/// The divider's ratio in thousandths, cell over pin
const DIVIDER_MILLI: u16 = 4900;

/// AIN2 through the divider, at 1/5 gain for a 3.0 V full scale
pub const SENSE: Sense = Sense {
    gain: Gain::Gain1_5,
    tacq: Time::_10US,
    full_scale_mv: 3000,
    multiplier_milli: DIVIDER_MILLI as i32,
    curve: Curve::GENERIC,
    publish: nrf52_common::battery::publish_telemetry,
};

/// Time for the divider to charge once it is switched in
pub const SETTLE: Duration = Duration::from_millis(20);

/// Blocks boot on a cell under 3.3 V, and wakes on the LPCOMP at 4/16 of VDD on AIN2, a cell near 4.04 V through this
/// divider. Both values are upstream's.
/// The gate is driven high through System OFF, so the comparator's input stays connected to the cell.
pub const BOOT_LOCK: BootLock = BootLock {
    curve: Curve::GENERIC,
    floor_mv: 3300,
    wake_sixteenths: 4,
    ain: 2,
    divider_milli: DIVIDER_MILLI,
    gate: Some(EarlyPin::new(pac::P0, 6)),
    low_pins: &[],
};
