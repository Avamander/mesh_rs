//! Async I2C driver for the TI BQ27220 fuel gauge
#![no_std]

use embedded_hal_async::i2c::I2c;

/// Default BQ27220 7-bit I2C address
pub const ADDR: u8 = 0x55;

// Standard 16-bit little-endian command registers
const TEMPERATURE: u8 = 0x06;
const STATE_OF_CHARGE: u8 = 0x2C;
const OPERATION_STATUS: u8 = 0x3A;

/// `BatteryStatus()` bit indicating that a battery is present
const BATTPRES: u16 = 1 << 3;
/// `OperationStatus()` bit indicating that gauge initialization is complete
const INITCOMP: u16 = 1 << 5;
/// `OperationStatus()` bit indicating that a configuration update is in progress
const CFGUPDATE: u16 = 1 << 10;

/// Snapshot of fuel gauge measurements
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct GaugeReading {
    /// Cell voltage in millivolts
    pub voltage_mv: u16,
    /// State of charge (`0..=100%`) relative to `FullChargeCapacity()`
    pub soc_percent: u8,
    /// Instantaneous sense-resistor current in milliamps (positive when charging)
    pub current_ma: i16,
    /// Temperature in `0.1 K` units
    pub temperature_dk: u16,
    /// Raw `BatteryStatus()` register value
    pub status: u16,
}

impl GaugeReading {
    /// Whether `BATTPRES` is set in [`Self::status`]
    #[must_use]
    pub fn battery_present(&self) -> bool {
        self.status & BATTPRES != 0
    }
}

/// Async I2C driver for the BQ27220 fuel gauge
pub struct Bq27220<I2C> {
    i2c: I2C,
}

impl<I2C: I2c> Bq27220<I2C> {
    pub fn new(i2c: I2C) -> Bq27220<I2C> {
        Bq27220 { i2c }
    }

    /// Read Temperature (0x06), Voltage (0x08), BatteryStatus (0x0A), Current (0x0C), and
    /// StateOfCharge (0x2C) in one auto-incrementing transfer.
    pub async fn read(&mut self) -> Result<GaugeReading, I2C::Error> {
        let mut block = [0u8; (STATE_OF_CHARGE - TEMPERATURE + 1) as usize];
        self.i2c.write_read(ADDR, &[TEMPERATURE], &mut block).await?;
        let soc = block[(STATE_OF_CHARGE - TEMPERATURE) as usize];
        Ok(GaugeReading {
            temperature_dk: u16::from_le_bytes([block[0], block[1]]),
            voltage_mv: u16::from_le_bytes([block[2], block[3]]),
            status: u16::from_le_bytes([block[4], block[5]]),
            current_ma: i16::from_le_bytes([block[6], block[7]]),
            soc_percent: soc.min(100),
        })
    }

    /// Whether gauge initialization is complete (`INITCOMP`) and no configuration update is active
    /// (`CFGUPDATE`).
    pub async fn configured(&mut self) -> Result<bool, I2C::Error> {
        let status = self.word(OPERATION_STATUS).await?;
        Ok(status & INITCOMP != 0 && status & CFGUPDATE == 0)
    }

    async fn word(&mut self, command: u8) -> Result<u16, I2C::Error> {
        let mut bytes = [0u8; 2];
        self.i2c.write_read(ADDR, &[command], &mut bytes).await?;
        Ok(u16::from_le_bytes(bytes))
    }
}
