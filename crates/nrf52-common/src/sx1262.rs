//! nRF52 board support for an SX1262 over SPIM.
//!
//! This module supplies the HAL pin types, the shared SPI handle used by diagnostic readers, and the supply or switch
//! enable required before the reset pulse.
//! Shared initialization is implemented in `firmware_common::sx1262`, and each board supplies its [`Module`] and
//! [`Pins`].

use embassy_nrf::gpio::{Input, Output};
use embassy_nrf::spim::Spim;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use embassy_time::{Delay, Duration, Timer};
use embedded_hal_bus::spi::ExclusiveDevice;
use firmware_common::BoardConfig;
use firmware_common::freqcal::Sx126xFei;
use firmware_common::noise::Sx126xRssi;
use firmware_common::radio::{BusyLine, SharedSpiDev};
use firmware_common::radiodiag::Sx126xDiag;
pub use firmware_common::sx1262::Module;
pub use lora_phy::mod_params::RadioError;
pub use lora_phy::sx126x::TcxoCtrlVoltage;
use mesh_core::RadioConfig;
use static_cell::StaticCell;

pub type SpiDev = ExclusiveDevice<Spim<'static>, Output<'static>, Delay>;
/// Radio SPI handle allowing diagnostic readers (freq-error, RSSI, diagnostics) to share the chip
pub type RadioSpi = SharedSpiDev<SpiDev>;
/// Scheduler state.
/// DIO1 and BUSY are wrapped in `BusyLine` so the diagnostics reader can share them.
pub type Sched = firmware_common::sx1262::Sched<SpiDev, Output<'static>, BusyLine<Input<'static>>>;
/// Carrier-offset reader, measurement only on a TCXO module
pub type Fei = Sx126xFei<RadioSpi>;
/// Idle-window RSSI reader
pub type Rssi = Sx126xRssi<RadioSpi>;
/// Self-diagnostics reader for a status view
pub type Diag = Sx126xDiag<RadioSpi, BusyLine<Input<'static>>>;

static RADIO_SPI: StaticCell<Mutex<CriticalSectionRawMutex, SpiDev>> = StaticCell::new();
/// Holds BUSY for lora-phy and the diagnostics reader
static RADIO_BUSY: StaticCell<Mutex<CriticalSectionRawMutex, Input<'static>>> = StaticCell::new();
/// Holds the enable for the program's lifetime, since a dropped `Output` would let it float
static RADIO_POWER: StaticCell<Output<'static>> = StaticCell::new();

/// A supply or switch enable the chip needs up before its reset pulse, such as a rail behind the chip and its TCXO or
/// an antenna switch's own enable.
/// Claimed low, raised and settled by [`build`].
pub struct Power {
    pub pin: Output<'static>,
    /// Time the chip, its TCXO or the switch need after the enable rises
    pub settle: Duration,
}

/// SX1262 control lines
pub struct Pins {
    pub reset: Output<'static>,
    pub dio1: Input<'static>,
    pub busy: Input<'static>,
    pub power: Option<Power>,
    /// The receive LNA's own enable, which lora-phy drives as `rf_switch_rx`.
    /// `None` where DIO2 switches the antenna alone.
    pub rxen: Option<Output<'static>>,
}

/// Reset the chip and send SetSleep, for a boot that stops before [`build`].
/// A failure is logged.
/// [`Pins::power`] is high during the exchange and low afterwards.
/// A chip whose [`Pins::power`] enables only the antenna switch draws its standby current without SetSleep.
/// `inline` compiles it in the calling crate, so it shares the SPIM code there.
#[inline]
pub async fn sleep(spi: &mut SpiDev, pins: &mut Pins) {
    if let Some(power) = &mut pins.power {
        power.pin.set_high();
        Timer::after(power.settle).await;
    }
    if let Err(err) = firmware_common::sx1262::reset_and_sleep(spi, &mut pins.reset, &mut pins.busy).await {
        defmt::warn!("sx1262: SetSleep failed: {=?}", err);
    }
    if let Some(power) = &mut pins.power {
        power.pin.set_low();
    }
}

/// Radio scheduler driven by the radio task and its shared diagnostic readers
pub struct Radio {
    pub sched: Sched,
    pub fei: Fei,
    pub rssi: Rssi,
    pub diag: Diag,
}

/// Raise the module's enable, bring the chip up and return the scheduler and its readers.
/// `preset` is already overlaid with any persisted radio params.
/// Boxed so the bring-up and the driver code it shares with the radio task are emitted once here, not again in each
/// board bin.
#[inline(never)]
pub fn build(
    spi: SpiDev,
    pins: Pins,
    module: Module,
    cfg: &BoardConfig,
    preset: RadioConfig,
    jitter_seed: u64,
    heap_stats: fn() -> (usize, usize),
) -> core::pin::Pin<alloc::boxed::Box<dyn core::future::Future<Output = Result<Radio, RadioError>> + '_>> {
    build_for::<firmware_common::radio::NoHooks>(spi, pins, module, cfg, preset, jitter_seed, heap_stats)
}

/// [`build`] for a chip the radio loop then drives with hooks `H`.
/// Generic only so the bring-up is emitted in the crate that instantiates that loop, which shares the driver code
/// between the two.
#[inline(never)]
pub fn build_for<H: firmware_common::radio::RadioHooks + 'static>(
    spi: SpiDev,
    pins: Pins,
    module: Module,
    cfg: &BoardConfig,
    preset: RadioConfig,
    jitter_seed: u64,
    heap_stats: fn() -> (usize, usize),
) -> core::pin::Pin<alloc::boxed::Box<dyn core::future::Future<Output = Result<Radio, RadioError>> + '_>> {
    let fut: alloc::boxed::Box<dyn core::future::Future<Output = Result<Radio, RadioError>> + '_> =
        alloc::boxed::Box::new(bring_up::<H>(spi, pins, module, cfg, preset, jitter_seed, heap_stats));
    alloc::boxed::Box::into_pin(fut)
}

#[allow(
    clippy::extra_unused_type_parameters,
    reason = "`H` makes the crate that instantiates the radio loop emit this function"
)]
async fn bring_up<H>(
    spi: SpiDev,
    pins: Pins,
    module: Module,
    cfg: &BoardConfig,
    preset: RadioConfig,
    jitter_seed: u64,
    heap_stats: fn() -> (usize, usize),
) -> Result<Radio, RadioError> {
    // Whatever the enable feeds is not accessed on the bus until it settles
    if let Some(Power { pin, settle }) = pins.power {
        RADIO_POWER.init(pin).set_high();
        Timer::after(settle).await;
    }

    let spi = SharedSpiDev::new(RADIO_SPI.init(Mutex::new(spi)));
    // Shared so nothing clocks the chip while BUSY is high
    let busy: &'static Mutex<CriticalSectionRawMutex, Input<'static>> = RADIO_BUSY.init(Mutex::new(pins.busy));
    let sched = firmware_common::sx1262::build(
        spi,
        firmware_common::sx1262::Pins {
            reset: firmware_common::sx1262::Reset::Pin(pins.reset),
            dio1: BusyLine::owned(pins.dio1),
            busy: BusyLine::shared(busy),
            rf_switch_rx: pins.rxen,
            rf_switch_tx: None,
        },
        module,
        preset,
        cfg,
        jitter_seed,
        heap_stats,
    )
    .await?;
    Ok(Radio {
        sched,
        fei: Sx126xFei::new(spi),
        rssi: Sx126xRssi::new(spi),
        diag: Sx126xDiag::new(spi, BusyLine::shared(busy)),
    })
}
