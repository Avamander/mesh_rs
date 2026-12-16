//! LR1110 radio configuration: RF switch table, TCXO voltage, and reset pin.
//! The switch table and TCXO voltage populate `lr11xx::Config`, which the driver reprograms on
//! every cold start because a chip reset clears them.
//!
//! The SPI host serves only the radio, but the carrier-sense reader is a second user of the same chip, because the LBT
//! gate reads RSSI and the preamble flag between windows.
//! The shared handle serves that second user, not bus contention.

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use embassy_time::Delay;
use esp_hal::gpio::{Input, Output};
use firmware_common::noise::Lr11xxRssi;
use firmware_common::radio::{RadioSched, SharedSpiDev};
use firmware_common::BoardConfig;
use lora_phy::mod_params::RadioError;
use lora_phy::LoRa;
use lr11xx::{ops, Config, Lr11xx, Lr11xxRadio, RfSwitchTable, Tcxo};
use mesh_core::RadioConfig;
use static_cell::StaticCell;

use crate::board;

/// Radio SPI handle allowing the carrier-sense reader to share the chip
pub type RadioSpi = SharedSpiDev<board::SpiDev>;
/// The device, its BUSY line and the IRQ line lora-phy waits on (chip DIO9)
pub type Radio = Lr11xxRadio<RadioSpi, Input<'static>, Input<'static>>;
/// Scheduler state
pub type Sched = RadioSched<Radio, Delay>;
/// Carrier-sense reader: idle-window RSSI, and the preamble-without-packet flag the LBT gate reads
pub type Rssi = Lr11xxRssi<RadioSpi>;

static RADIO_SPI: StaticCell<Mutex<CriticalSectionRawMutex, board::SpiDev>> = StaticCell::new();

/// Static storage for NRESET for the rest of the program, because nothing downstream holds it and
/// a dropped `Output` would release the line.
static RESET_PIN: StaticCell<Output<'static>> = StaticCell::new();

/// 32 MHz TCXO start-up allowance.
/// One constant feeds both the chip's programmed delay and the sniff plan's wake budget (`BoardConfig::sniff_wake_us`),
/// so the two cannot diverge.
pub const TCXO_WAKE_US: u32 = 5_000;
/// The same allowance in the chip's 30.52 us (32.768 kHz) steps, rounded up so the programmed delay
/// is never shorter than the plan's budget.
const TCXO_STARTUP_STEPS: u32 = ((TCXO_WAKE_US as u64 * 32_768).div_ceil(1_000_000)) as u32;

/// The board's RF front-end configuration for the driver
fn radio_config() -> Config {
    Config {
        rf_switch: Some(
            RfSwitchTable {
                enable: board::RF_SWITCH_ENABLE,
                standby: board::RF_SWITCH_STANDBY,
                rx: board::RF_SWITCH_RX,
                tx: board::RF_SWITCH_TX,
                tx_hp: board::RF_SWITCH_TX_HP,
                // No 2.4 GHz front end on this board
                tx_hf: 0,
                gnss: board::RF_SWITCH_GNSS,
                wifi: board::RF_SWITCH_WIFI,
            }
            .config(),
        ),
        tcxo: Some(Tcxo {
            tune: ops::TcxoTune::V1p8,
            startup_steps: TCXO_STARTUP_STEPS,
        }),
        // No 32 kHz part feeds the LR1110 here, and the sleeps are untimed
        lf_clock: ops::LfClkSel::Rc,
    }
}

/// Build the scheduler state and the carrier-sense reader, and return the chip version for the
/// caller to log.
pub async fn build_radio(
    spi: board::SpiDev,
    reset: Output<'static>,
    irq: Input<'static>,
    busy: Input<'static>,
    cfg: &BoardConfig,
    preset: RadioConfig,
    jitter_seed: u64,
) -> Result<(Sched, Rssi, ops::Version), RadioError> {
    if !board::radio_hard_reset(RESET_PIN.init(reset), &busy).await {
        return Err(RadioError::Reset);
    }
    let spi = SharedSpiDev::new(RADIO_SPI.init(Mutex::new(spi)));
    let dev = Lr11xx::new(spi, busy).await?;
    let mut radio = Lr11xxRadio::new(dev, irq, radio_config());
    let version = radio.dev.version().await?;
    // Private network syncword
    let lora = LoRa::new(radio, false, Delay).await?;
    let sched = firmware_common::radio::build_sched(
        lora,
        preset,
        firmware_common::radio::TxPath::DIRECT,
        cfg.freq_hz,
        cfg.max_airtime_per_minute_ms,
        cfg.sniff_wake_us,
        jitter_seed,
        esp_common::census::heap_stats,
    )
    .await?;
    Ok((sched, Lr11xxRssi::new(spi), version))
}
