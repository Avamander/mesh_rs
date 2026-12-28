//! LR1110 front end of the board: RF switch table, TCXO voltage and start-up allowance.
//! The SPI host serves only the radio, so the radio uses an exclusive SPI device.

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use esp_hal::gpio::{Input, Output};
use firmware_common::BoardConfig;
use firmware_common::lr11xx::{self as shared, Module};
use lora_phy::mod_params::RadioError;
use lr11xx::{IrqDio, RfSwitchTable, SubGhzPa, ops};
use mesh_core::RadioConfig;
use static_cell::StaticCell;

use crate::board;

/// Scheduler state
pub type Sched = shared::Sched<board::SpiDev, Input<'static>, Input<'static>>;
/// Carrier-sense reader
pub type Rssi = shared::Rssi;

static RADIO_SPI: StaticCell<Mutex<CriticalSectionRawMutex, board::SpiDev>> = StaticCell::new();

/// Static storage for NRESET for the rest of the program, because nothing downstream holds it and
/// a dropped `Output` would release the line.
static RESET_PIN: StaticCell<Output<'static>> = StaticCell::new();

/// 32 MHz TCXO start-up allowance, used as both the chip's programmed delay and the sniff plan's wake budget
pub const TCXO_WAKE_US: u32 = 5_000;

/// RF switch table and the 1.8 V TCXO
fn module() -> Module {
    Module {
        rf_switch: RfSwitchTable {
            enable: board::RF_SWITCH_ENABLE,
            standby: board::RF_SWITCH_STANDBY,
            rx: board::RF_SWITCH_RX,
            tx: board::RF_SWITCH_TX,
            tx_hp: board::RF_SWITCH_TX_HP,
            // No 2.4 GHz front end on this board
            tx_hf: 0,
            gnss: board::RF_SWITCH_GNSS,
            wifi: board::RF_SWITCH_WIFI,
        },
        tcxo: ops::TcxoTune::V1p8,
        sub_ghz_pa: SubGhzPa::ByPower,
        irq_dio: IrqDio::Dio9,
    }
}

/// Bring-up result over the LR1110 lines
pub type Bringup = shared::Bringup<board::SpiDev, Input<'static>, Input<'static>>;

/// LR1110 driver of a radio service boot
#[cfg(feature = "radio-update")]
pub type ServiceDev = lr11xx::Lr11xx<shared::RadioSpi<board::SpiDev>, Input<'static>>;

/// Build the scheduler state and the carrier-sense reader, or open the chip for a radio service boot, and return
/// the chip version for the caller to log.
pub async fn build_radio(
    spi: board::SpiDev,
    reset: Output<'static>,
    irq: Input<'static>,
    busy: Input<'static>,
    cfg: &BoardConfig,
    preset: RadioConfig,
    jitter_seed: u64,
) -> Result<Bringup, RadioError> {
    let spi = RADIO_SPI.init(Mutex::new(spi));
    let reset = RESET_PIN.init(reset);
    let heap_stats = esp_common::census::heap_stats;
    #[cfg(feature = "radio-update")]
    {
        shared::build_or_service(spi, reset, busy, irq, module(), preset, cfg, jitter_seed, heap_stats).await
    }
    #[cfg(not(feature = "radio-update"))]
    {
        shared::build(spi, reset, busy, irq, module(), preset, cfg, jitter_seed, heap_stats)
            .await
            .map(|(sched, rssi, version)| Bringup::Radio(sched, rssi, version))
    }
}

/// Radio service boot with images from the resource server
#[cfg(feature = "radio-update")]
#[embassy_executor::task]
pub async fn service_task(
    dev: ServiceDev,
    version: ops::Version,
    request: Option<firmware_common::lora::radio_service::Request>,
) {
    firmware_common::lora::radio_service::serve(dev, version, request, true).await
}
