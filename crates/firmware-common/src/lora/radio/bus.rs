//! The radio's SPI and pin wrappers, and the SX126x presence check

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use embassy_time::Timer;
use embedded_hal::digital::OutputPin;
use embedded_hal::spi::ErrorType;
use embedded_hal_async::spi::{Operation, SpiDevice};

/// No-op TX-activity LED for boards without one
pub struct NoLed;

impl embedded_hal::digital::ErrorType for NoLed {
    type Error = core::convert::Infallible;
}

impl OutputPin for NoLed {
    fn set_low(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn set_high(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// Shared SPI handle allowing diagnostic readers (RSSI, frequency error) to access the radio chip
pub struct SharedSpiDev<S: 'static>(&'static Mutex<CriticalSectionRawMutex, S>);

impl<S> SharedSpiDev<S> {
    #[must_use]
    pub fn new(device: &'static Mutex<CriticalSectionRawMutex, S>) -> SharedSpiDev<S> {
        SharedSpiDev(device)
    }
}

impl<S> Clone for SharedSpiDev<S> {
    fn clone(&self) -> SharedSpiDev<S> {
        *self
    }
}

impl<S> Copy for SharedSpiDev<S> {}

impl<S: ErrorType> ErrorType for SharedSpiDev<S> {
    type Error = S::Error;
}

impl<S: SpiDevice> SpiDevice<u8> for SharedSpiDev<S> {
    async fn transaction(&mut self, operations: &mut [Operation<'_, u8>]) -> Result<(), Self::Error> {
        let mut spi = self.0.lock().await;
        spi.transaction(operations).await
    }
}

/// Wraps a wait pin for sharing between driver and diag reader
pub enum BusyLine<P: 'static> {
    /// Driver's own pin (no locking)
    Owned(P),
    /// Pin shared with diagnostics reader
    Shared(&'static Mutex<CriticalSectionRawMutex, P>),
}

impl<P: 'static> BusyLine<P> {
    #[must_use]
    pub fn owned(pin: P) -> BusyLine<P> {
        BusyLine::Owned(pin)
    }

    #[must_use]
    pub fn shared(pin: &'static Mutex<CriticalSectionRawMutex, P>) -> BusyLine<P> {
        BusyLine::Shared(pin)
    }
}

impl<P: embedded_hal::digital::ErrorType> embedded_hal::digital::ErrorType for BusyLine<P> {
    type Error = P::Error;
}

impl<P: embedded_hal::digital::InputPin> embedded_hal::digital::InputPin for BusyLine<P> {
    fn is_high(&mut self) -> Result<bool, Self::Error> {
        match self {
            BusyLine::Owned(pin) => pin.is_high(),
            // Decline read if locked
            BusyLine::Shared(mutex) => match mutex.try_lock() {
                Ok(mut pin) => pin.is_high(),
                Err(_) => Ok(true),
            },
        }
    }

    fn is_low(&mut self) -> Result<bool, Self::Error> {
        self.is_high().map(|high| !high)
    }
}

impl<P: embedded_hal_async::digital::Wait> embedded_hal_async::digital::Wait for BusyLine<P> {
    async fn wait_for_high(&mut self) -> Result<(), Self::Error> {
        match self {
            BusyLine::Owned(pin) => pin.wait_for_high().await,
            BusyLine::Shared(mutex) => mutex.lock().await.wait_for_high().await,
        }
    }

    async fn wait_for_low(&mut self) -> Result<(), Self::Error> {
        match self {
            BusyLine::Owned(pin) => pin.wait_for_low().await,
            BusyLine::Shared(mutex) => mutex.lock().await.wait_for_low().await,
        }
    }

    async fn wait_for_rising_edge(&mut self) -> Result<(), Self::Error> {
        match self {
            BusyLine::Owned(pin) => pin.wait_for_rising_edge().await,
            BusyLine::Shared(mutex) => mutex.lock().await.wait_for_rising_edge().await,
        }
    }

    async fn wait_for_falling_edge(&mut self) -> Result<(), Self::Error> {
        match self {
            BusyLine::Owned(pin) => pin.wait_for_falling_edge().await,
            BusyLine::Shared(mutex) => mutex.lock().await.wait_for_falling_edge().await,
        }
    }

    async fn wait_for_any_edge(&mut self) -> Result<(), Self::Error> {
        match self {
            BusyLine::Owned(pin) => pin.wait_for_any_edge().await,
            BusyLine::Shared(mutex) => mutex.lock().await.wait_for_any_edge().await,
        }
    }
}

/// SX126x presence check opcodes
pub const OP_WRITE_REGISTER: u8 = 0x0D;
pub const OP_READ_REGISTER: u8 = 0x1D;
/// LoRa syncword register
pub const REG_LORA_SYNCWORD: u16 = 0x0740;

/// SX126x presence check
pub async fn sx126x_chip_present<Spi: SpiDevice<u8>, Reset: OutputPin>(spi: &mut Spi, reset: &mut Reset) -> bool {
    // The datasheet's reset sequence
    let _ = reset.set_low();
    Timer::after_millis(20).await;
    let _ = reset.set_high();
    Timer::after_millis(20).await;
    sx126x_answers(spi).await
}

/// SX126x presence check on a chip that `reset`, a board function, resets without an NRST line
pub async fn sx126x_chip_present_after(
    spi: &mut impl SpiDevice<u8>,
    reset: fn() -> crate::sx1262::BoardResetFuture,
) -> bool {
    reset().await;
    Timer::after_millis(20).await;
    sx126x_answers(spi).await
}

/// Whether a syncword register write reads back
async fn sx126x_answers<Spi: SpiDevice<u8>>(spi: &mut Spi) -> bool {
    const CANARY: [u8; 2] = [0x55, 0xAA];
    let mut write = [
        OP_WRITE_REGISTER,
        (REG_LORA_SYNCWORD >> 8) as u8,
        REG_LORA_SYNCWORD as u8,
        CANARY[0],
        CANARY[1],
    ];
    if spi.transfer_in_place(&mut write).await.is_err() {
        defmt::warn!("spi transfer failed during radio presence check");
    }

    // A ReadRegister answer starts its data at index 4
    let mut read = [
        OP_READ_REGISTER,
        (REG_LORA_SYNCWORD >> 8) as u8,
        REG_LORA_SYNCWORD as u8,
        0x00,
        0x00,
        0x00,
    ];
    if spi.transfer_in_place(&mut read).await.is_err() {
        defmt::warn!("spi transfer failed during radio presence check");
    }
    let present = read[4..6] == CANARY;
    if !present {
        defmt::error!(
            "no SX126x on the spi bus: wrote {=[u8]:02x} to 0x0740, read back {=[u8]:02x}",
            CANARY,
            read[4..6]
        );
    }
    present
}
