//! First-boot identity entropy (SX1276 RSSI noise + ESP32 RNG)

use embassy_time::Timer;
use embedded_hal_async::spi::SpiDevice;
use esp_hal::gpio::Output;
use esp_hal::rng::Rng as HwRng;
use esp_storage::FlashStorage;
use sha2::{Digest, Sha256};

/// Identity partition offset (partitions.csv)
pub const FLASH_OFFSET: u32 = 0x3F_F000;
/// Identity record sector size
pub const SECTOR_SIZE: u32 = FlashStorage::SECTOR_SIZE;

const REG_OP_MODE: u8 = 0x01;
const REG_FRF_MSB: u8 = 0x06;
const REG_RSSI_WIDEBAND: u8 = 0x2C;

/// Samples SX1276 wideband RSSI and hardware RNG for entropy
pub async fn gather_seed<SPI: SpiDevice<u8>>(
    spi: &mut SPI,
    reset: &mut Output<'static>,
    hw_rng: &mut HwRng,
    freq_hz: u32,
) -> [u8; 32] {
    reset.set_low();
    Timer::after_millis(10).await;
    reset.set_high();
    Timer::after_millis(10).await;

    write_reg(spi, REG_OP_MODE, 0x00).await; // FSK sleep, the only mode LongRangeMode changes in
    Timer::after_millis(1).await;
    write_reg(spi, REG_OP_MODE, 0x80).await; // LoRa mode, sleep
    Timer::after_millis(1).await;
    write_reg(spi, REG_OP_MODE, 0x81).await; // standby
    let frf = (u64::from(freq_hz) << 19) / 32_000_000; // Frf steps of Fxosc/2^19
    write_reg(spi, REG_FRF_MSB, (frf >> 16) as u8).await;
    write_reg(spi, REG_FRF_MSB + 1, (frf >> 8) as u8).await;
    write_reg(spi, REG_FRF_MSB + 2, frf as u8).await;
    write_reg(spi, REG_OP_MODE, 0x85).await; // RX continuous
    Timer::after_millis(10).await;

    let mut hasher = Sha256::new();
    for _ in 0..1024 {
        hasher.update([read_reg(spi, REG_RSSI_WIDEBAND).await]);
        Timer::after_micros(100).await;
    }
    for _ in 0..16 {
        hasher.update(hw_rng.random().to_le_bytes());
    }
    write_reg(spi, REG_OP_MODE, 0x80).await; // back to sleep, the driver resets the chip anyway
    hasher.finalize().into()
}

// SX127x SPI framing: address high bit set = write, clear = read
async fn write_reg<SPI: SpiDevice<u8>>(spi: &mut SPI, addr: u8, value: u8) {
    let _ = spi.write(&[addr | 0x80, value]).await;
}

async fn read_reg<SPI: SpiDevice<u8>>(spi: &mut SPI, addr: u8) -> u8 {
    let mut buf = [addr & 0x7F, 0];
    let _ = spi.transfer_in_place(&mut buf).await;
    buf[1]
}
