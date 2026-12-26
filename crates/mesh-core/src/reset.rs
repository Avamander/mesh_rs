//! Platform-independent reset causes decoded from MCU reset registers.
//!
//! Each chip decodes its own register into these causes, mapping a cause its register does not
//! distinguish to the nearest one it does.
//! Two properties matter to a node: whether RAM was retained, which determines whether a retained record is valid,
//! and which source woke the chip from the deepest sleep, which separates a wake-button press from a USB supply
//! arriving.

/// The reset a board booted from
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ResetCause {
    /// First power applied, so RAM was undefined and anything retained is garbage
    PowerOn,
    /// The supply sagged below the chip's threshold, invalidating RAM on chips that distinguish
    /// brownout from power-on.
    Brownout,
    /// The reset pin was pulled
    Pin,
    /// A watchdog expired
    Watchdog,
    /// Software requested the reset
    Soft,
    /// The CPU locked up and the chip reset itself
    Lockup,
    /// Woke from the deepest sleep on the wake button
    WokeButton,
    /// Woke from the deepest sleep because a supply arrived on the USB pin
    WokePlugged,
    /// Woke from the deepest sleep on a voltage comparator
    WokeVoltage,
    /// Woke from the deepest sleep because a debugger attached
    WokeDebug,
    /// Woke from the deepest sleep on an NFC field
    WokeNfc,
    /// Woke from the deepest sleep on the alarm of an external RTC
    WokeAlarm,
    /// Some other reset the chip does not name, with RAM intact
    Warm,
}

impl ResetCause {
    /// Encoded byte value for this reset cause
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            ResetCause::PowerOn => 0,
            ResetCause::Brownout => 1,
            ResetCause::Pin => 2,
            ResetCause::Watchdog => 3,
            ResetCause::Soft => 4,
            ResetCause::Lockup => 5,
            ResetCause::WokeButton => 6,
            ResetCause::WokePlugged => 7,
            ResetCause::WokeVoltage => 8,
            ResetCause::WokeDebug => 9,
            ResetCause::WokeNfc => 10,
            ResetCause::Warm => 11,
            ResetCause::WokeAlarm => 12,
        }
    }

    /// Decode a reset cause from a byte, returning `None` for unknown values (such as an
    /// uninitialized state byte on boards that do not decode a reset register).
    #[must_use]
    pub const fn from_u8(byte: u8) -> Option<ResetCause> {
        match byte {
            0 => Some(ResetCause::PowerOn),
            1 => Some(ResetCause::Brownout),
            2 => Some(ResetCause::Pin),
            3 => Some(ResetCause::Watchdog),
            4 => Some(ResetCause::Soft),
            5 => Some(ResetCause::Lockup),
            6 => Some(ResetCause::WokeButton),
            7 => Some(ResetCause::WokePlugged),
            8 => Some(ResetCause::WokeVoltage),
            9 => Some(ResetCause::WokeDebug),
            10 => Some(ResetCause::WokeNfc),
            11 => Some(ResetCause::Warm),
            12 => Some(ResetCause::WokeAlarm),
            _ => None,
        }
    }

    /// The cause in words for a status row or a boot line, shared so a panel and a console show
    /// the same text for one boot.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            ResetCause::PowerOn => "power-on",
            ResetCause::Brownout => "brownout",
            ResetCause::Pin => "pin reset",
            ResetCause::Watchdog => "watchdog",
            ResetCause::Soft => "soft reset",
            ResetCause::Lockup => "CPU lockup",
            ResetCause::WokeButton => "woke on button",
            ResetCause::WokePlugged => "woke on USB",
            ResetCause::WokeVoltage => "woke on voltage",
            ResetCause::WokeDebug => "woke on debugger",
            ResetCause::WokeNfc => "woke on NFC",
            ResetCause::WokeAlarm => "woke on alarm",
            ResetCause::Warm => "warm reset",
        }
    }
}
