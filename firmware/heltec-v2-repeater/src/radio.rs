//! SX1276 radio configuration and SPI wiring for the Heltec LoRa32 V2

use embassy_futures::select::select;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use embassy_time::Delay;
use embedded_hal::spi::ErrorType;
use embedded_hal_async::delay::DelayNs;
use embedded_hal_async::spi::{Operation, SpiDevice};
use embedded_hal_bus::spi::ExclusiveDevice;
use esp_hal::Async;
use esp_hal::gpio::{Input, Output};
use esp_hal::spi::master::Spi;
use firmware_common::BoardConfig;
use firmware_common::freqcal::Sx1276Fei;
use firmware_common::noise::Sx127xRssi;
use firmware_common::radio::RadioSched;
use lora_phy::LoRa;
use lora_phy::mod_params::RadioError;
use lora_phy::mod_traits::InterfaceVariant;
use lora_phy::sx127x::{Config as Sx127xConfig, Sx1276, Sx127x};
use mesh_core::RadioConfig;
use static_cell::StaticCell;

/// The SX1276 sits alone on the SPI bus, NSS driven as the device CS
pub type SpiDev = ExclusiveDevice<Spi<'static, Async>, Output<'static>, Delay>;
type SpiMutex = Mutex<CriticalSectionRawMutex, SpiDev>;
pub type Radio = Sx127x<SharedSpi, HeltecV2Iv, Sx1276>;
pub type Sched = RadioSched<Radio, Delay>;
/// This board's frequency-error reader: the SX1276 reports the offset of each received packet
pub type Fei = Sx1276Fei<SharedSpi>;
/// This board's carrier-sense reader.
/// The SX1276 has no CAD the gate can use, so listen-before-talk here compares the instantaneous RSSI against the
/// threshold and checks for header-without-packet.
pub type Rssi = Sx127xRssi<SharedSpi>;

/// Shared SPI handle for lora-phy and the frequency-error reader
pub struct SharedSpi(&'static SpiMutex);

impl ErrorType for SharedSpi {
    type Error = <SpiDev as ErrorType>::Error;
}

impl SpiDevice<u8> for SharedSpi {
    async fn transaction(&mut self, operations: &mut [Operation<'_, u8>]) -> Result<(), Self::Error> {
        let mut spi = self.0.lock().await;
        spi.transaction(operations).await
    }
}

/// SX1276 interface pins (RST, DIO0, DIO1)
pub struct HeltecV2Iv {
    reset: Output<'static>,
    dio0: Input<'static>,
    dio1: Input<'static>,
}

impl HeltecV2Iv {
    #[must_use]
    pub fn new(reset: Output<'static>, dio0: Input<'static>, dio1: Input<'static>) -> HeltecV2Iv {
        HeltecV2Iv { reset, dio0, dio1 }
    }
}

impl InterfaceVariant for HeltecV2Iv {
    async fn reset(&mut self, delay: &mut impl DelayNs) -> Result<(), RadioError> {
        delay.delay_ms(10).await;
        self.reset.set_low();
        delay.delay_ms(10).await;
        self.reset.set_high();
        delay.delay_ms(10).await;
        Ok(())
    }

    // SX127x has no BUSY line
    async fn wait_on_busy(&mut self) -> Result<(), RadioError> {
        Ok(())
    }

    async fn await_irq(&mut self) -> Result<(), RadioError> {
        select(self.dio0.wait_for_high(), self.dio1.wait_for_high()).await;
        Ok(())
    }

    // The board routes the antenna directly, with no RF switch GPIOs
    async fn enable_rf_switch_rx(&mut self) -> Result<(), RadioError> {
        Ok(())
    }
    async fn enable_rf_switch_tx(&mut self) -> Result<(), RadioError> {
        Ok(())
    }
    async fn disable_rf_switch(&mut self) -> Result<(), RadioError> {
        Ok(())
    }
}

/// Brings up SX1276 on `preset` and builds shared scheduler state with the frequency-error and RSSI
/// readers.
pub async fn build_radio(
    spi: SpiDev,
    iv: HeltecV2Iv,
    cfg: &BoardConfig,
    preset: RadioConfig,
    jitter_seed: u64,
) -> Result<(Sched, Fei, Rssi), RadioError> {
    static SPI: StaticCell<SpiMutex> = StaticCell::new();
    let spi: &'static SpiMutex = SPI.init(Mutex::new(spi));

    let sx_config = Sx127xConfig {
        chip: Sx1276,
        tcxo_used: false, // Runs from a crystal
        tx_boost: true,   // Antenna wired to PA_BOOST
        rx_boost: false,
    };
    let sx = Sx127x::new(SharedSpi(spi), iv, sx_config);
    // `false` selects the private network sync word 0x12.
    // The SX1276 also receives about 10 to 40 % of the frames sent with another sync word.
    let lora = LoRa::new(sx, false, Delay).await?;
    let sched = firmware_common::radio::build_sched(
        lora,
        preset,
        firmware_common::radio::TxPath::DIRECT,
        cfg.freq_hz,
        cfg.max_airtime_per_minute_ms,
        cfg.sniff_wake_us,
        jitter_seed,
        heap_stats,
    )
    .await?;
    Ok((sched, Sx1276Fei::new(SharedSpi(spi)), Sx127xRssi::new(SharedSpi(spi))))
}

/// Heap probe for the diag heartbeat, as (used, total) bytes
fn heap_stats() -> (usize, usize) {
    let used = esp_alloc::HEAP.used();
    (used, used + esp_alloc::HEAP.free())
}
