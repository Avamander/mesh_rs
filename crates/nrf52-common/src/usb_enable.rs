//! The USB enable marker in `UICR.CUSTOMER[31]`, which names a GPIO the fleet bootloader drives before USB starts.
//!
//! The word is `MAGIC << 16 | level << 8 | pin`, with `pin` as `port * 32 + pin`, and bits 15..9 zero.
//! An erased word means no marker, and the bootloader leaves every pin untouched for any word that does not decode.

// `uicr_write` is unsafe because it takes a raw register address
#![allow(unsafe_code)]

use embassy_nrf::pac;

/// Index of the marker word in `UICR.CUSTOMER`, at 0x100010FC
pub const CUSTOMER_INDEX: usize = 31;
/// Value of the top 16 bits of a valid marker
pub const MAGIC: u16 = 0xC5B0;
/// Bit set for an output driven high
pub const LEVEL_BIT: u32 = 1 << 8;
/// Bits 15..9, zero in a valid marker
const RESERVED_MASK: u32 = 0xFE00;
/// Highest GPIO on the nRF52840, P1.15
const MAX_PIN: u8 = 47;
/// Value of a UICR word after `ERASEUICR`
const ERASED: u32 = 0xFFFF_FFFF;

/// Result of [`ensure`]
#[derive(Clone, Copy, PartialEq, Eq, defmt::Format)]
pub enum Outcome {
    /// The marker was written into the erased word
    Written,
    /// The word already has the marker value
    Present,
    /// The word has this other value
    Conflict(u32),
}

/// Marker word for `pin` (`port * 32 + pin`) driven at `high`
pub const fn encode(pin: u8, high: bool) -> u32 {
    (MAGIC as u32) << 16 | if high { LEVEL_BIT } else { 0 } | pin as u32
}

/// The pin (`port * 32 + pin`) and level of a valid marker word
pub const fn decode(word: u32) -> Option<(u8, bool)> {
    let pin = (word & 0xFF) as u8;
    if (word >> 16) as u16 != MAGIC || word & RESERVED_MASK != 0 || pin > MAX_PIN {
        return None;
    }
    Some((pin, word & LEVEL_BIT != 0))
}

/// Check `UICR.CUSTOMER[31]` for the marker for `pin` at `high`, and write the marker only when the word is erased.
/// Called before the SoftDevice is enabled, because the SoftDevice owns NVMC while it runs.
pub fn ensure(pin: u8, high: bool) -> Outcome {
    let reg = pac::UICR.customer(CUSTOMER_INDEX);
    let value = encode(pin, high);
    let current = reg.read();
    if current == value {
        return Outcome::Present;
    }
    // A non-erased word would be ANDed with the marker, so only an erased word is written
    if current != ERASED {
        return Outcome::Conflict(current);
    }
    // SAFETY: the address is `UICR.CUSTOMER[31]`, a valid UICR register
    match unsafe { embassy_nrf::uicr_write(reg.as_ptr(), value) } {
        embassy_nrf::WriteResult::Written => Outcome::Written,
        embassy_nrf::WriteResult::Noop => Outcome::Present,
        embassy_nrf::WriteResult::Failed => Outcome::Conflict(reg.read()),
    }
}
