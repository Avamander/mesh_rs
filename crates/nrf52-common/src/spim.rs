//! SPI devices on the SPIM instances, each with a dedicated bus.
//!
//! The nRF52840 clears the `ENABLE` register of SPIM3 when the CPU sleeps while USBD is disabled and a USB supply is
//! present.
//! Transfers of the disabled instance complete without driving the bus, and reads return zeros.

use embassy_nrf::gpio::{Level, Output, OutputDrive, Pin};
use embassy_nrf::interrupt::typelevel::{Binding, Interrupt as _};
use embassy_nrf::spim::{Config, Frequency, Instance, InterruptHandler, Spim};
use embassy_nrf::{Peri, interrupt, pac};
use embassy_time::Delay;
use embedded_hal_bus::spi::ExclusiveDevice;
use firmware_common::spi_bus::EnabledBus;

/// SPI device on a dedicated SPIM instance
pub type Device<'d> = ExclusiveDevice<EnabledBus<Spim<'d>>, Output<'d>, Delay>;

/// SPI device in mode 0 with `cs` high.
/// 8 MHz is the maximum `frequency` of every instance except SPIM3, which runs at up to 32 MHz.
pub fn device<'d, T: Instance>(
    spim: Peri<'d, T>,
    irqs: impl Binding<T::Interrupt, InterruptHandler<T>> + 'd,
    sck: Peri<'d, impl Pin>,
    miso: Peri<'d, impl Pin>,
    mosi: Peri<'d, impl Pin>,
    cs: Peri<'d, impl Pin>,
    frequency: Frequency,
) -> Device<'d> {
    on_bus::<T>(Spim::new(spim, irqs, sck, miso, mosi, config::<T>(frequency)), cs)
}

/// [`device`] without MISO, for a write-only peripheral
pub fn device_txonly<'d, T: Instance>(
    spim: Peri<'d, T>,
    irqs: impl Binding<T::Interrupt, InterruptHandler<T>> + 'd,
    sck: Peri<'d, impl Pin>,
    mosi: Peri<'d, impl Pin>,
    cs: Peri<'d, impl Pin>,
    frequency: Frequency,
) -> Device<'d> {
    on_bus::<T>(Spim::new_txonly(spim, irqs, sck, mosi, config::<T>(frequency)), cs)
}

/// Maximum clock frequency of the instance `T`
#[must_use]
pub fn max_frequency<T: Instance>() -> Frequency {
    if is_spim3::<T>() { Frequency::M32 } else { Frequency::M8 }
}

fn on_bus<'d, T: Instance>(spim: Spim<'d>, cs: Peri<'d, impl Pin>) -> Device<'d> {
    let bus = EnabledBus::new(spim, is_spim3::<T>().then_some(enable_spim3 as fn()));
    let cs = Output::new(cs, Level::High, OutputDrive::Standard);
    ExclusiveDevice::new(bus, cs, Delay).expect("spi device")
}

fn config<T: Instance>(frequency: Frequency) -> Config {
    debug_assert!(
        is_spim3::<T>() || !matches!(frequency, Frequency::M16 | Frequency::M32),
        "only SPIM3 runs above 8 MHz"
    );
    let mut config = Config::default();
    config.frequency = frequency;
    config
}

fn is_spim3<T: Instance>() -> bool {
    T::Interrupt::IRQ == interrupt::SPIM3
}

fn enable_spim3() {
    pac::SPIM3
        .enable()
        .write(|w| w.set_enable(pac::spim::vals::Enable::Enabled));
}
