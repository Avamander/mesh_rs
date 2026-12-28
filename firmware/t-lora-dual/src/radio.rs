//! Dual LR1121 radio configuration: one shared SPI bus, per-radio reset/BUSY/IRQ lines, and the
//! switch table and TCXO voltage of each radio for the shared LR11xx bring-up.
//! Radio 0 operates in sub-GHz and radio 1 operates at a fixed 2.4 GHz frequency.
//!
//! Both radios share one bus (GPIO 25/33/32), each with its own chip select (GPIO 27 / GPIO 13), NRESET (GPIO 26 /
//! GPIO 21), BUSY (GPIO 36 / GPIO 39) and DIO9 IRQ (GPIO 37 / GPIO 34).
//! The BUSY wait lora-phy performs is outside the SPI transaction, so a radio waiting on its own chip never holds the
//! bus while the other needs it.

use embassy_embedded_hal::shared_bus::asynch::spi::SpiDevice as SharedBusDevice;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use esp_hal::Async;
use esp_hal::gpio::{Input, InputConfig, Level, Output, OutputConfig, Pull};
use esp_hal::peripherals::{
    GPIO13, GPIO21, GPIO25, GPIO26, GPIO27, GPIO32, GPIO33, GPIO34, GPIO36, GPIO37, GPIO39, SPI2,
};
use esp_hal::spi::Mode;
use esp_hal::spi::master::{Config as SpiConfig, Spi};
use esp_hal::time::Rate;
use firmware_common::BoardConfig;
use firmware_common::lr11xx::{self as shared, Module};
use lora_phy::mod_params::RadioError;
use lr11xx::{IrqDio, RfSwitchTable, SubGhzPa, ops};
use mesh_core::RadioConfig;
use static_cell::StaticCell;

/// The physical SPI bus both radios share: one clock and mode for both chips
pub type SpiBus = Mutex<CriticalSectionRawMutex, Spi<'static, Async>>;
/// One radio's handle on the shared bus, asserting its own chip select
pub type SpiDev = SharedBusDevice<'static, CriticalSectionRawMutex, Spi<'static, Async>, Output<'static>>;
/// Scheduler state, identical for both radios, where only the `BoardConfig` and preset they were
/// built with differ.
pub type Sched = shared::Sched<SpiDev, Input<'static>, Input<'static>>;
/// Carrier-sense reader
pub type Rssi = shared::Rssi;

/// 32 MHz TCXO start-up allowance.
/// One oscillator drives both chips' VTCXO pins, so one constant covers both the chips' programmed delay and the sniff
/// plan's wake budget (`BoardConfig::sniff_wake_us`).
pub const TCXO_WAKE_US: u32 = 5_000;

/// The 2.4 GHz transport's fixed carrier: the top of the band, clear of Wi-Fi and BLE advertising
pub const BAND24_FREQ_HZ: u32 = 2_482_500_000;
/// The 2.4 GHz transport's conservative default drive.
/// The AT2401C's datasheet gives 25 dB of small-signal gain, and the driver's +13 dBm high-frequency-PA ceiling would
/// exceed the front end's +5 dBm absolute-maximum input rating and drive its output toward +38 dBm.
/// This value is well under both that rating and the FEM's +22 dBm saturation.
pub const BAND24_TX_POWER_DBM: i32 = -15;

/// Frequency band configured for a radio instance.
/// Each radio has an identical RF chain (an MXD8721 sub-GHz switch and an AT2401C 2.4 GHz front end feeding one antenna
/// through a diplexer), so the band a given chip drives is set by configuration, not by wiring.
#[derive(Copy, Clone)]
pub enum Band {
    SubGhz,
    Band24,
}

/// RF switch table of the radio driving `band`, and the 3.3 V TCXO.
/// The antenna-switch DIOs are DIO5 to DIO8 (bit 0 is DIO5), taken from the vendor schematic and the factory firmware's
/// switch table.
/// DIO5/DIO6 drive the MXD8721 sub-GHz SPDT (TX selects DIO5, RX selects DIO6), and DIO7/DIO8 drive the AT2401C 2.4 GHz
/// front end (RXEN on DIO7, TXEN on DIO8).
/// Each radio's table only enables the half of the switch its own band uses and leaves the other band's DIOs untouched
/// in every row, so a stray PA selection can never key the front end of the other band.
fn module(band: Band) -> Module {
    let rf_switch = match band {
        Band::SubGhz => RfSwitchTable {
            enable: 0b0000_0011,
            standby: 0b0000_0000,
            rx: 0b0000_0010,
            tx: 0b0000_0001,
            tx_hp: 0b0000_0001,
            // No 2.4 GHz front end enabled on the sub-GHz radio
            tx_hf: 0,
            gnss: 0,
            wifi: 0,
        },
        Band::Band24 => RfSwitchTable {
            enable: 0b0000_1100,
            standby: 0b0000_0000,
            rx: 0b0000_0100,
            // The sub-GHz switch is left unchanged, as this radio never transmits through RFO
            tx: 0,
            tx_hp: 0,
            tx_hf: 0b0000_1000,
            gnss: 0,
            wifi: 0,
        },
    };
    Module {
        rf_switch,
        tcxo: ops::TcxoTune::V3p3,
        // `RFO_LP_LF` is not connected on either radio
        sub_ghz_pa: SubGhzPa::HighPower,
        irq_dio: IrqDio::Dio9,
    }
}

/// The bus both radios share: 8 MHz mode 0, half the LR1121's maximum and the rate the other LR11xx
/// boards use.
pub fn spi_bus(
    spi: SPI2<'static>,
    sck: GPIO25<'static>,
    miso: GPIO33<'static>,
    mosi: GPIO32<'static>,
) -> &'static SpiBus {
    static BUS: StaticCell<SpiBus> = StaticCell::new();
    let spi = Spi::new(
        spi,
        SpiConfig::default()
            .with_frequency(Rate::from_mhz(8))
            .with_mode(Mode::_0),
    )
    .expect("radio spi init")
    .with_sck(sck)
    .with_miso(miso)
    .with_mosi(mosi)
    .into_async();
    BUS.init(Mutex::new(spi))
}

/// A radio's handle on the shared bus, chip select idle high
#[must_use]
pub fn spi_device(bus: &'static SpiBus, nss: Output<'static>) -> SpiDev {
    SharedBusDevice::new(bus, nss)
}

/// Radio 0's (sub-GHz) chip select, NRESET, BUSY and DIO9 lines
pub fn sub_ghz_lines(
    nss: GPIO27<'static>,
    reset: GPIO26<'static>,
    busy: GPIO36<'static>,
    irq: GPIO37<'static>,
) -> (Output<'static>, Output<'static>, Input<'static>, Input<'static>) {
    let floating = InputConfig::default().with_pull(Pull::None);
    (
        Output::new(nss, Level::High, OutputConfig::default()),
        Output::new(reset, Level::High, OutputConfig::default()),
        Input::new(busy, floating),
        Input::new(irq, floating),
    )
}

/// Radio 1's (2.4 GHz) chip select, NRESET, BUSY and DIO9 lines
pub fn band24_lines(
    nss: GPIO13<'static>,
    reset: GPIO21<'static>,
    busy: GPIO39<'static>,
    irq: GPIO34<'static>,
) -> (Output<'static>, Output<'static>, Input<'static>, Input<'static>) {
    let floating = InputConfig::default().with_pull(Pull::None);
    (
        Output::new(nss, Level::High, OutputConfig::default()),
        Output::new(reset, Level::High, OutputConfig::default()),
        Input::new(busy, floating),
        Input::new(irq, floating),
    )
}

/// Bring up one LR1121: reset it, probe its version, and build the scheduler state against `preset`
/// and `cfg`'s carrier, power and duty budget.
#[allow(clippy::too_many_arguments)]
pub async fn build_radio(
    spi: SpiDev,
    reset: Output<'static>,
    irq: Input<'static>,
    busy: Input<'static>,
    band: Band,
    cfg: &BoardConfig,
    preset: RadioConfig,
    jitter_seed: u64,
) -> Result<(Sched, Rssi, ops::Version), RadioError> {
    // Static storage for NRESET and the shared-device mutex for the rest of the program, because nothing downstream
    // holds either and a dropped `Output` would release the line.
    // There is one cell pair per band, since each radio calls this once.
    static SUB_GHZ_RESET: StaticCell<Output<'static>> = StaticCell::new();
    static BAND24_RESET: StaticCell<Output<'static>> = StaticCell::new();
    static SUB_GHZ_SPI: StaticCell<Mutex<CriticalSectionRawMutex, SpiDev>> = StaticCell::new();
    static BAND24_SPI: StaticCell<Mutex<CriticalSectionRawMutex, SpiDev>> = StaticCell::new();

    let (reset, spi) = match band {
        Band::SubGhz => (SUB_GHZ_RESET.init(reset), SUB_GHZ_SPI.init(Mutex::new(spi))),
        Band::Band24 => (BAND24_RESET.init(reset), BAND24_SPI.init(Mutex::new(spi))),
    };
    shared::build(
        spi,
        reset,
        busy,
        irq,
        module(band),
        preset,
        cfg,
        jitter_seed,
        heap_stats,
    )
    .await
}

/// Heap probe for the diag heartbeat, as (used, total) bytes
fn heap_stats() -> (usize, usize) {
    let used = esp_alloc::HEAP.used();
    (used, used + esp_alloc::HEAP.free())
}
