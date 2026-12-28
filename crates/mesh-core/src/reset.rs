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
    /// Woke from the deepest sleep on an RTC alarm, from the RTC timer of the MCU or an external RTC
    WokeAlarm,
    /// Some other reset the chip does not name, with RAM intact
    Warm,
}

impl ResetCause {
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
