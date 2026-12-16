//! Async I2C driver for the Cellwise CW2217 fuel gauge
#![no_std]

use embedded_hal_async::delay::DelayNs;
use embedded_hal_async::i2c::I2c;

/// CW2217 7-bit I2C address
pub const ADDR: u8 = 0x64;

/// `CHIP_ID` value of the CW2217
pub const CHIP_ID: u8 = 0xA0;

/// Battery profile length in bytes, written to registers 0x10..=0x5F
pub const PROFILE_LEN: usize = 80;

/// Battery profile of the MeshPocket V2 cell
pub const PROFILE: [u8; PROFILE_LEN] = [
    0x46, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xAE, 0xC4, 0xBF, 0xC6, 0xB3, 0xAB, 0xC7, 0x9F,
    0x8F, 0xD9, 0xC5, 0xA3, 0x92, 0x78, 0x65, 0x57, 0x4E, 0x4B, 0x46, 0x7E, 0x4F, 0xE0, 0x3A, 0xE7,
    0xC1, 0xC9, 0xCD, 0xD3, 0xD5, 0xD6, 0xD8, 0xD9, 0xCF, 0xD1, 0xBF, 0xB2, 0xAC, 0xB1, 0xAF, 0xC2,
    0xAA, 0xC7, 0xCE, 0xCE, 0xE6, 0xFF, 0xFF, 0x49, 0x20, 0x00, 0xAB, 0x10, 0x00, 0xB0, 0x44, 0x00,
    0x00, 0x00, 0x64, 0x28, 0xD3, 0x29, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xA6,
];

mod reg {
    pub const CHIP_ID: u8 = 0x00;
    /// 16-bit, big-endian
    pub const VCELL: u8 = 0x02;
    /// 16-bit, big-endian, integer percent in the high byte
    pub const SOC: u8 = 0x04;
    pub const TEMP: u8 = 0x06;
    pub const MODE_CONFIG: u8 = 0x08;
    pub const GPIO_CONFIG: u8 = 0x0A;
    pub const SOC_ALERT: u8 = 0x0B;
    pub const BAT_PROFILE: u8 = 0x10;
    pub const IC_STATE: u8 = 0xA7;
}

/// `MODE_CONFIG` values
mod mode {
    pub const ACTIVE: u8 = 0x00;
    pub const RESTART: u8 = 0x30;
    pub const SLEEP: u8 = 0xF0;
}

/// `SOC_ALERT` bit set once a profile has been written
const UPDATE_FLG: u8 = 0x80;
/// `IC_STATE` bits 3 and 2, both set once the gauge runs on the written profile
const IC_READY_MARK: u8 = 0x0C;

/// Wait between the reads of a 16-bit register
const DOUBLE_READ_MS: u32 = 4;
/// `IC_STATE` polls after a profile write
const READY_POLLS: u32 = 50;
/// Wait before each `IC_STATE` poll
const READY_POLL_MS: u32 = 100;

/// An error from the gauge driver
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Error<E> {
    /// An I2C transfer failed
    I2c(E),
    /// `CHIP_ID` read back as this value instead of [`CHIP_ID`]
    ChipId(u8),
    /// `IC_STATE` did not report ready within 50 polls after a profile write, and the gauge was put to sleep
    Timeout,
}

/// Snapshot of fuel gauge measurements
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct GaugeReading {
    /// Cell voltage in millivolts
    pub voltage_mv: u16,
    /// State of charge in percent, at most 100
    pub soc_percent: u8,
    /// Temperature in 0.1 °C units
    pub temperature_dc: i16,
    /// Registers 0x10..=0x5F equal [`PROFILE`]
    pub profile_matches: bool,
    /// `MODE_CONFIG` is active, so the measurements are current.
    /// In sleep mode they are the last ones taken.
    pub active: bool,
}

/// Async I2C driver for the CW2217 fuel gauge
pub struct Cw2217<I2C, D> {
    i2c: I2C,
    delay: D,
}

impl<I2C: I2c, D: DelayNs> Cw2217<I2C, D> {
    pub fn new(i2c: I2C, delay: D) -> Cw2217<I2C, D> {
        Cw2217 { i2c, delay }
    }

    /// Read `CHIP_ID`
    pub async fn chip_id(&mut self) -> Result<u8, Error<I2C::Error>> {
        self.read_u8(reg::CHIP_ID).await
    }

    /// Check `CHIP_ID` and return whether the battery profile has to be written.
    /// A write is needed when `MODE_CONFIG` is not active, `UPDATE_FLG` is clear, or the profile registers differ from
    /// [`PROFILE`].
    pub async fn needs_profile_write(&mut self) -> Result<bool, Error<I2C::Error>> {
        let id = self.chip_id().await?;
        if id != CHIP_ID {
            return Err(Error::ChipId(id));
        }
        if self.read_u8(reg::MODE_CONFIG).await? != mode::ACTIVE {
            return Ok(true);
        }
        if self.read_u8(reg::SOC_ALERT).await? & UPDATE_FLG == 0 {
            return Ok(true);
        }
        Ok(!self.profile_matches().await?)
    }

    /// Write [`PROFILE`], set `UPDATE_FLG`, restart into active mode and poll `IC_STATE` until the gauge reports ready.
    /// After 50 polls 100 ms apart without ready, the gauge is put to sleep and [`Error::Timeout`] is returned.
    pub async fn write_profile(&mut self) -> Result<(), Error<I2C::Error>> {
        self.sleep().await?;
        for (register, &value) in (reg::BAT_PROFILE..).zip(PROFILE.iter()) {
            self.write_u8(register, value).await?;
        }
        // Set UPDATE_FLG with an alert threshold of 0 %
        self.write_u8(reg::SOC_ALERT, UPDATE_FLG).await?;
        self.write_u8(reg::GPIO_CONFIG, 0).await?;
        self.activate().await?;
        for _ in 0..READY_POLLS {
            self.delay.delay_ms(READY_POLL_MS).await;
            if self.read_u8(reg::IC_STATE).await? & IC_READY_MARK == IC_READY_MARK {
                return Ok(());
            }
        }
        self.sleep().await?;
        Err(Error::Timeout)
    }

    /// Restart the gauge and put it into sleep mode
    pub async fn sleep(&mut self) -> Result<(), Error<I2C::Error>> {
        self.restart_into(mode::SLEEP).await
    }

    /// Restart the gauge and put it into active mode
    pub async fn activate(&mut self) -> Result<(), Error<I2C::Error>> {
        self.restart_into(mode::ACTIVE).await
    }

    /// Read the mode, state of charge, cell voltage and temperature, and compare the profile registers with
    /// [`PROFILE`].
    pub async fn read(&mut self) -> Result<GaugeReading, Error<I2C::Error>> {
        let active = self.read_u8(reg::MODE_CONFIG).await? == mode::ACTIVE;
        let soc = self.read_u16(reg::SOC).await?;
        let vcell = self.read_u16(reg::VCELL).await?;
        let temp = self.read_u8(reg::TEMP).await?;
        let profile_matches = self.profile_matches().await?;
        Ok(GaugeReading {
            // VCELL is in units of 312.5 µV
            voltage_mv: ((u32::from(vcell) * 5) >> 4) as u16,
            soc_percent: ((soc >> 8) as u8).min(100),
            // TEMP is in units of 0.5 °C from -40 °C
            temperature_dc: i16::from(temp) * 5 - 400,
            profile_matches,
            active,
        })
    }

    /// Whether registers 0x10..=0x5F equal [`PROFILE`], read one byte a transfer up to the first difference
    pub async fn profile_matches(&mut self) -> Result<bool, Error<I2C::Error>> {
        for (register, &value) in (reg::BAT_PROFILE..).zip(PROFILE.iter()) {
            if self.read_u8(register).await? != value {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Write `MODE_CONFIG` restart and wait 20 ms, then write `mode` and wait 10 ms
    async fn restart_into(&mut self, mode: u8) -> Result<(), Error<I2C::Error>> {
        self.write_u8(reg::MODE_CONFIG, mode::RESTART).await?;
        self.delay.delay_ms(20).await;
        self.write_u8(reg::MODE_CONFIG, mode).await?;
        self.delay.delay_ms(10).await;
        Ok(())
    }

    /// Read a big-endian 16-bit register twice 4 ms apart, and a third time 4 ms later if the two reads differ
    async fn read_u16(&mut self, register: u8) -> Result<u16, Error<I2C::Error>> {
        let first = self.read_be16(register).await?;
        self.delay.delay_ms(DOUBLE_READ_MS).await;
        let second = self.read_be16(register).await?;
        if first == second {
            return Ok(second);
        }
        self.delay.delay_ms(DOUBLE_READ_MS).await;
        self.read_be16(register).await
    }

    async fn read_be16(&mut self, register: u8) -> Result<u16, Error<I2C::Error>> {
        let mut bytes = [0u8; 2];
        self.i2c
            .write_read(ADDR, &[register], &mut bytes)
            .await
            .map_err(Error::I2c)?;
        Ok(u16::from_be_bytes(bytes))
    }

    async fn read_u8(&mut self, register: u8) -> Result<u8, Error<I2C::Error>> {
        let mut byte = [0u8; 1];
        self.i2c
            .write_read(ADDR, &[register], &mut byte)
            .await
            .map_err(Error::I2c)?;
        Ok(byte[0])
    }

    async fn write_u8(&mut self, register: u8, value: u8) -> Result<(), Error<I2C::Error>> {
        self.i2c
            .write(ADDR, &[register, value])
            .await
            .map_err(Error::I2c)
    }
}
