//! SX1262 radio configuration and dedicated SPI bus for the Heltec WiFi LoRa 32 V4, driven by
//! `esp_common::radio`, with control lines wrapped in [`fem::ControlPin`] for the external FEM.

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use embassy_time::Delay;
use embedded_hal_bus::spi::ExclusiveDevice;
use esp_hal::gpio::Output;
use esp_hal::spi::master::Spi;
use esp_hal::Async;
use firmware_common::sx1262;
use lora_phy::sx126x::TcxoCtrlVoltage;
use static_cell::StaticCell;

use crate::fem;

/// The radio is the only device on this bus, so its handle asserts CS without arbitration
pub type SpiDev = ExclusiveDevice<Spi<'static, Async>, Output<'static>, Delay>;

/// DIO1 is enabled as a light-sleep wake source, so a received packet wakes a sleeping node
pub type Sched = esp_common::radio::Sched<SpiDev, fem::ControlPin>;
/// Carrier-offset reader, measurement only on this TCXO module
pub type Fei = esp_common::radio::Fei<SpiDev>;
/// Carrier-sense reader: the idle-window RSSI and the preamble-without-packet flag the LBT gate
/// treats as busy in every mode but off.
pub type Rssi = esp_common::radio::Rssi<SpiDev>;
/// Self-diagnostics reader, read on console or panel request
pub type Diag = esp_common::radio::Diag<SpiDev>;

/// DIO3 feeds the 1.8 V TCXO and the module fits the VREG inductor, with the boosted receive path, the 140 mA OCP
/// ceiling and the RX-quality register patch this variant ships.
/// The FEM's +12 dB is subtracted from the chip's output setting, so `tx_power_dbm` is radiated power.
pub const MODULE: sx1262::Module = sx1262::Module {
    tcxo_ctrl: Some(TcxoCtrlVoltage::Ctrl1V8),
    use_dcdc: true,
    rx_boost: true,
    ocp_ma: Some(140),
    rx_patch: true,
    pa_gain_db: 12,
};

/// Static cell storing the radio's SPI bus handle (defined per board because Rust `static` items
/// cannot be generic over the SPI device type).
pub static RADIO_SPI: StaticCell<Mutex<CriticalSectionRawMutex, SpiDev>> = StaticCell::new();
