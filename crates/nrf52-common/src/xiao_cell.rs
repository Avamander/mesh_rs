//! Battery sensing for XIAO nRF52840 boards.
//!
//! R16 (1 MΩ) connects `BAT` to P0.31 (AIN7), and R17 connects P0.31 to P0.14 (`READ_BAT`), with no transistor between
//! them.
//! When P0.14 is released after reset, P0.31 follows the battery through R16 and exceeds the pad's absolute maximum
//! (VDD + 0.3 V) above approximately 3.6 V.
//! Driving P0.14 high holds P0.31 at that limit, and only driving it low keeps P0.31 within rating.
//! Therefore, drive P0.14 low before HAL initialization and keep it low while powered.
//! The divider then draws about 2.8 µA from a full cell.
//!
//! VBUS indicates the board's supply source.
//! The BQ25100's `CHG` signal on P0.17 indicates only USB charging.
//! The BQ25100 charges at 50 mA because P0.13 (`HICHG`) is floating, and driving it low would select 100 mA.

use embassy_nrf::gpio::{Level, Output, OutputDrive};
use embassy_nrf::saadc::{Gain, Time};
use embassy_nrf::{Peri, pac, peripherals};
use firmware_common::battery::Curve;
use static_cell::StaticCell;

use crate::battery::Sense;
use crate::gpio_early::EarlyPin;

/// The XIAO nRF52840 Plus's R17, 499 kΩ: 1499k over 499k, cell over pin
pub const PLUS_DIVIDER_MILLI: u16 = 3004;
/// The XIAO nRF52840 and Sense v1.1's R17, 510 kΩ: 1510k over 510k, cell over pin
pub const V1_1_DIVIDER_MILLI: u16 = 2961;

/// P0.14 (`READ_BAT`), which controls the divider's low side
const DIVIDER_LOW_SIDE: EarlyPin = EarlyPin::new(pac::P0, 14);

/// Output that keeps the divider's low side driven low for the program's lifetime.
/// Dropping the `Output` would disconnect the pin.
static DIVIDER_LOW_SIDE_PIN: StaticCell<Output<'static>> = StaticCell::new();

/// Drive the divider's low side low before HAL initialization, keeping P0.31 within its rated range
pub fn drive_divider_low_early() {
    crate::gpio_early::drive_low(DIVIDER_LOW_SIDE);
}

/// Keep the divider's low side driven low after HAL initialization.
/// `Standard0Disconnect1` releases the pin on an accidental high write instead of driving P0.31 to its absolute-maximum
/// limit.
pub fn hold_divider_low(pin: Peri<'static, peripherals::P0_14>) {
    DIVIDER_LOW_SIDE_PIN.init(Output::new(pin, Level::Low, OutputDrive::Standard0Disconnect1));
}

/// AIN7 at 1/3 gain on the internal reference, a 1.8 V full scale over the 1.40 to 1.42 V a full cell puts on the pin.
/// TACQ 40 µs for the divider's 333 to 338 kΩ source, against the 400 kΩ the SAADC allows at 20 µs.
#[must_use]
pub const fn sense(divider_milli: u16) -> Sense {
    Sense {
        gain: Gain::Gain1_3,
        tacq: Time::_40US,
        full_scale_mv: 1800,
        multiplier_milli: divider_milli as i32,
        curve: Curve::GENERIC,
        publish: crate::battery::publish_telemetry,
    }
}
