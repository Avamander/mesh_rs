//! Shared SPI and I2C bus types for ESP32 boards.
//!
//! Board crates configure pins and construct the buses.
//! Devices on a shared SPI bus use [`SpiDev`] to apply their configuration for each transaction.
//! Dedicated SPI buses, such as the P4 board's radio bus, use `ExclusiveDevice` instead.

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use esp_hal::Async;
use esp_hal::gpio::Output;
use esp_hal::i2c::master::{Config as I2cConfig, I2c, SoftwareTimeout};
use esp_hal::rtc_cntl::WakeLock;
use esp_hal::spi::master::SpiDma;
use esp_hal::time::{Duration, Rate};

/// Mutex-protected SPI bus with DMA support.
///
/// DMA transfers buffers directly from internal RAM or PSRAM, avoiding repeated FIFO
/// servicing for display frames and SD blocks.
/// Flash-resident buffers cannot be read by DMA, so short transfers use the FIFO,
/// and longer transfers use the scratch buffers supplied by [`crate::spi_scratch!`].
pub type SpiBus = Mutex<CriticalSectionRawMutex, SpiDma<'static, Async>>;

type SharedSpi = embassy_embedded_hal::shared_bus::asynch::spi::SpiDeviceWithConfig<
    'static,
    CriticalSectionRawMutex,
    SpiDma<'static, Async>,
    Output<'static>,
>;

/// Device handle that applies its SPI configuration and controls its chip-select pin.
/// A newtype rather than an alias, so the shared-bus transaction is emitted once here and not again in every
/// crate that drives a device.
pub struct SpiDev(SharedSpi);

impl SpiDev {
    #[must_use]
    pub fn new(bus: &'static SpiBus, cs: Output<'static>, config: esp_hal::spi::master::Config) -> Self {
        SpiDev(SharedSpi::new(bus, cs, config))
    }
}

impl embedded_hal_async::spi::ErrorType for SpiDev {
    type Error = <SharedSpi as embedded_hal_async::spi::ErrorType>::Error;
}

impl embedded_hal_async::spi::SpiDevice for SpiDev {
    #[inline(never)]
    async fn transaction(
        &mut self,
        operations: &mut [embedded_hal_async::spi::Operation<'_, u8>],
    ) -> Result<(), Self::Error> {
        // A transmit-only DMA transfer does not hold a wake lock in esp-hal, and light sleep stops its clock
        let _awake = WakeLock::new();
        self.0.transaction(operations).await
    }
}

/// Minimum transfer size for DMA, in bytes.
///
/// Smaller transfers use the FIFO to avoid DMA setup overhead.
/// This also allows short flash-resident constants, such as `&[0xFF; 10]`, to be sent without a scratch copy.
/// Set this threshold in each device's configuration, which is applied per transaction.
pub const SPI_DMA_FLOOR: usize = 64;

/// Scratch-buffer size for transfers whose buffers are inaccessible to DMA.
///
/// One SD block accommodates filesystem writes from flash-resident constants, such as
/// zero-filled blocks.
/// Without sufficient scratch space, the driver rejects these transfers with `BufferTooSmall`.
pub const SPI_DMA_SCRATCH: usize = 512;

/// Attach DMA scratch buffers when constructing an SPI bus.
///
/// Each invocation allocates separate static buffers.
/// All DMA-backed buses need these buffers because any device driver may submit a flash-resident constant.
#[macro_export]
macro_rules! spi_scratch {
    ($spi:expr) => {{
        let (rx, rx_desc, tx, tx_desc) = ::esp_hal::dma_buffers!($crate::bus::SPI_DMA_SCRATCH);
        // dma_buffers! provides aligned static buffers.
        // Validate their alignment with the safe constructors before passing them to the DMA driver.
        use ::esp_hal::dma::aligned::DmaAlignedMut;
        $spi.with_buffers(
            ::esp_hal::dma::DmaRxBuf::new(
                DmaAlignedMut::new(rx_desc).expect("SPI RX descriptors must be DMA-aligned"),
                DmaAlignedMut::new(rx).expect("SPI RX scratch buffer must be DMA-aligned"),
            )
            .expect("SPI RX scratch buffer must be valid for DMA"),
            ::esp_hal::dma::DmaTxBuf::new(
                DmaAlignedMut::new(tx_desc).expect("SPI TX descriptors must be DMA-aligned"),
                DmaAlignedMut::new(tx).expect("SPI TX scratch buffer must be DMA-aligned"),
            )
            .expect("SPI TX scratch buffer must be valid for DMA"),
        )
    }};
}

/// I2C configuration at `clock` with a 10 ms per-byte timeout.
/// A whole-transaction timeout also counts CPU time between steps and can fail without a bus fault.
#[must_use]
pub fn i2c_config(clock: Rate) -> I2cConfig {
    I2cConfig::default()
        .with_frequency(clock)
        .with_software_timeout(SoftwareTimeout::PerByte(Duration::from_millis(10)))
}

/// Mutex-protected I2C bus shared by multiple devices
pub type I2cBus = Mutex<CriticalSectionRawMutex, I2c<'static, Async>>;

type SharedI2c =
    embassy_embedded_hal::shared_bus::asynch::i2c::I2cDevice<'static, CriticalSectionRawMutex, I2c<'static, Async>>;

/// Device handle on an [`I2cBus`] (the target address is supplied per transaction).
/// A newtype rather than an alias, so the shared-bus operations are emitted once here and not again in every crate
/// that drives a device.
/// Each operation forwards to the shared handle's operation of the same name.
#[derive(Clone)]
pub struct I2cDev(SharedI2c);

impl I2cDev {
    #[must_use]
    pub fn new(bus: &'static I2cBus) -> Self {
        I2cDev(SharedI2c::new(bus))
    }
}

impl embedded_hal_async::i2c::ErrorType for I2cDev {
    type Error = <SharedI2c as embedded_hal_async::i2c::ErrorType>::Error;
}

impl embedded_hal_async::i2c::I2c for I2cDev {
    #[inline(never)]
    async fn read(&mut self, address: u8, read: &mut [u8]) -> Result<(), Self::Error> {
        self.0.read(address, read).await
    }

    #[inline(never)]
    async fn write(&mut self, address: u8, write: &[u8]) -> Result<(), Self::Error> {
        self.0.write(address, write).await
    }

    #[inline(never)]
    async fn write_read(&mut self, address: u8, write: &[u8], read: &mut [u8]) -> Result<(), Self::Error> {
        self.0.write_read(address, write, read).await
    }

    #[inline(never)]
    async fn transaction(
        &mut self,
        address: u8,
        operations: &mut [embedded_hal_async::i2c::Operation<'_>],
    ) -> Result<(), Self::Error> {
        self.0.transaction(address, operations).await
    }
}
