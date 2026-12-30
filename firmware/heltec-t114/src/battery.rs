//! The cell sense: a 390 kΩ over 100 kΩ divider into AIN2 that `ADC_Ctrl` (P0.06) switches across the cell for each
//! sample, and the boot lock read through it.
//! The LGS4056H charger has no status line to the nRF, so solar charging does not appear in the reported supply.

use embassy_nrf::saadc::{Gain, Time};
use embassy_time::Duration;
use firmware_common::battery::Curve;
use nrf52_common::battery::Sense;
use nrf52_common::boot_lock::{BootLock, LI_ION_WAKE_MV};

/// AIN2 through the divider, at 1/5 gain for a 3.0 V full scale
pub const SENSE: Sense = Sense {
    gain: Gain::Gain1_5,
    tacq: Time::_10US,
    full_scale_mv: 3000,
    // Divider ratio in thousandths, cell over pin
    multiplier_milli: 4900,
    curve: Curve::GENERIC,
    publish: nrf52_common::battery::publish_telemetry,
};

/// Time for the divider to charge once it is switched in
pub const SETTLE: Duration = Duration::from_millis(20);

/// Low-battery hold limits: a 3.3 V floor and a 3.6 V wake voltage
pub const BOOT_LOCK: BootLock = BootLock {
    floor_mv: 3300,
    wake_mv: LI_ION_WAKE_MV,
    low_pins: &[],
    led: None,
};
