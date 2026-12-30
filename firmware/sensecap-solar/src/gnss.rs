//! SenseCAP Solar Node P1-Pro XIAO L76K GNSS module on the carrier's GNSS headers, power-gated by
//! a TPS22916 load switch (ON on P1.05).
//! The board passes the receiver's lines and a buffered UARTE's peripherals to a [`Hook`], which
//! either disables the receiver or runs it.
//! A P1 has no module fitted, so the lines are unconnected.

use embassy_executor::Spawner;
use embassy_nrf::gpio::Output;
use embassy_nrf::{peripherals, Peri};
use firmware_common::power::GnssSwitch;
use static_cell::StaticCell;

/// The receiver's peripherals: UARTE0 with TIMER1, PPI channels 0 and 1 and PPI group 0 for its buffered receive, none
/// of which the repeater or a SoftDevice uses.
/// UARTE0's interrupt is left for the hook's build to bind.
pub struct Parts {
    pub uarte: Peri<'static, peripherals::UARTE0>,
    pub timer: Peri<'static, peripherals::TIMER1>,
    pub ppi_ch0: Peri<'static, peripherals::PPI_CH0>,
    pub ppi_ch1: Peri<'static, peripherals::PPI_CH1>,
    pub ppi_group: Peri<'static, peripherals::PPI_GROUP0>,
    /// MCU TX, D6
    pub tx: Peri<'static, peripherals::P1_11>,
    /// MCU RX, D7
    pub rx: Peri<'static, peripherals::P1_12>,
    /// TPS22916 ON, high for on, claimed low because releasing it would leave ON floating
    pub enable: Output<'static>,
    /// `RESET`, which holds the module in reset while driven high
    pub reset: Peri<'static, peripherals::P1_03>,
    /// `WAKE_UP`
    pub wake_up: Peri<'static, peripherals::P0_02>,
}

/// GNSS power-loop and power-off handles returned by the boot hook
pub struct Gnss {
    /// Switch used by the power loop to stop and wake the receiver
    pub switch: Option<GnssSwitch>,
    /// Stops the receiver and waits for its rail to drop, since System OFF latches P1.05 as driven
    pub stop: Option<nrf52_common::Hook>,
}

/// Takes the receiver's parts once at boot, before the repeater starts, and spawns whatever runs it
pub type Hook = fn(Spawner, Parts) -> Gnss;

/// The rail held off for the life of the node
static RAIL: StaticCell<Output<'static>> = StaticCell::new();

/// The public image's hook: the rail is off, and every other line is undriven so none is
/// held high into a module with no supply.
pub fn disable(_: Spawner, parts: Parts) -> Gnss {
    RAIL.init(parts.enable);
    Gnss {
        switch: None,
        stop: None,
    }
}
