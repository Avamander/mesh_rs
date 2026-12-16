//! BQ25896-family charger over I2C: charge phase and input presence off one status register.
//!
//! The SY6970 and BQ25896 share a register map at `0x6A` and `0x6B`.
//! The probe checks the REG14 part number so a different device at that address is not mistaken for a charger.

use embedded_hal_async::i2c::I2c;

/// The SY6970's fixed address
pub const ADDR_SY6970: u8 = 0x6A;
/// The BQ25896's fixed address
pub const ADDR_BQ25896: u8 = 0x6B;

/// `VBUS_STAT`, `CHRG_STAT`, `PG_STAT` and `VSYS_STAT` in one byte
const REG0B_STATUS: u8 = 0x0B;
/// Part number, temperature profile and device revision
const REG14_PART: u8 = 0x14;

/// `PN[2:0]`, bits 5:3 of REG14, the part-number identity
const PN_MASK: u8 = 0b0011_1000;
const PN_SHIFT: u8 = 3;
/// `PN` reads 001 on the SY6970 and 000 on the BQ25896
const PN_SY6970: u8 = 0b001;
const PN_BQ25896: u8 = 0b000;

/// `PG_STAT`: the input is present and good
const PG_STAT: u8 = 1 << 2;

/// `CHRG_STAT[1:0]`, the charging phase
#[derive(Copy, Clone, Debug, Eq, PartialEq, defmt::Format)]
pub enum ChargeState {
    NotCharging,
    /// Below `VBATLOWV`
    PreCharge,
    FastCharge,
    /// Termination reached, the cell full
    Done,
}

/// One read of the status register
#[derive(Copy, Clone, Debug, defmt::Format)]
pub struct ChargerReading {
    /// The input is present and good, as a cable in the socket reads
    pub power_good: bool,
    /// `VBUS_STAT[2:0]` as read: 0 no input, 7 OTG where this side powers the bus
    pub vbus_stat: u8,
    pub state: ChargeState,
}

/// One charger on the shared I2C bus
pub struct Charger<I2C> {
    i2c: I2C,
    addr: u8,
}

impl<I2C: I2c> Charger<I2C> {
    /// Probe both addresses and keep the first charger whose REG14 part number matches the chip expected there
    pub async fn probe(mut i2c: I2C) -> Option<Charger<I2C>> {
        for (addr, part_number) in [(ADDR_SY6970, PN_SY6970), (ADDR_BQ25896, PN_BQ25896)] {
            let mut reg14 = [0u8];
            if i2c.write_read(addr, &[REG14_PART], &mut reg14).await.is_ok()
                && (reg14[0] & PN_MASK) >> PN_SHIFT == part_number
            {
                defmt::info!("charger: detected at {=u8:#04x}, REG14 {=u8:#04x}", addr, reg14[0]);
                return Some(Charger { i2c, addr });
            }
        }
        None
    }

    /// The detected charger address
    #[must_use]
    pub fn address(&self) -> u8 {
        self.addr
    }

    /// The charging phase and input presence right now
    pub async fn status(&mut self) -> Result<ChargerReading, I2C::Error> {
        let mut status = [0u8];
        self.i2c.write_read(self.addr, &[REG0B_STATUS], &mut status).await?;
        let state = match (status[0] >> 3) & 0x03 {
            0 => ChargeState::NotCharging,
            1 => ChargeState::PreCharge,
            2 => ChargeState::FastCharge,
            _ => ChargeState::Done,
        };
        Ok(ChargerReading {
            power_good: status[0] & PG_STAT != 0,
            vbus_stat: status[0] >> 5,
            state,
        })
    }
}
