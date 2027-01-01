//! Power modes and the policy that selects them, shared by every caller that sets or reports the
//! mode so all of them apply the same decision logic.

use core::num::NonZeroU32;

/// Default idle timeout in seconds before `Auto` enters sleep-listen on battery power
pub const DEFAULT_SLEEP_LISTEN_SECS: NonZeroU32 = NonZeroU32::new(300).unwrap();

/// Default interval in seconds between periodic GNSS fixes: one day on a repeater, and 10 minutes on any other node,
/// including a companion with repeat mode.
pub const DEFAULT_GNSS_FIX_INTERVAL_SECS: NonZeroU32 =
    NonZeroU32::new(if cfg!(all(feature = "repeater", not(feature = "client-repeat"))) {
        24 * 60 * 60
    } else {
        600
    })
    .unwrap();

/// Policy bytes, as persisted and as stored in the configuration overlay
pub const POWER_POLICY_AUTO: u8 = 0;
pub const POWER_POLICY_ALWAYS_FULL: u8 = 1;
pub const POWER_POLICY_BATTERY: u8 = 2;
pub const POWER_POLICY_SLEEP_LISTEN: u8 = 3;

/// The node's active power mode. No mode drops a packet, since RX and LBT behave the same in each
#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
pub enum PowerMode {
    /// Continuous single-RX, every service on
    #[default]
    Full,
    /// Same mesh behaviour with longer intervals for BLE advertising, periodic tasks and LEDs
    Battery,
    /// Wakes on packets and the wake button only: radio sniffs, MCU sleeps, screen off, GNSS stopped
    SleepListen,
}

impl PowerMode {
    /// Encode as the `u8` representation stored in the mode atomic
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            PowerMode::Full => 0,
            PowerMode::Battery => 1,
            PowerMode::SleepListen => 2,
        }
    }

    /// Read the mode atomic back
    #[must_use]
    pub const fn from_u8(byte: u8) -> PowerMode {
        match byte {
            1 => PowerMode::Battery,
            2 => PowerMode::SleepListen,
            _ => PowerMode::Full,
        }
    }
}

/// Saved power policy: `Auto` follows the power source, while other policies select a fixed mode
#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
pub enum PowerPolicy {
    /// Full while plugged in, Battery on the cell, SleepListen once idle
    #[default]
    Auto,
    AlwaysFull,
    Battery,
    SleepListen,
}

impl PowerPolicy {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            PowerPolicy::Auto => POWER_POLICY_AUTO,
            PowerPolicy::AlwaysFull => POWER_POLICY_ALWAYS_FULL,
            PowerPolicy::Battery => POWER_POLICY_BATTERY,
            PowerPolicy::SleepListen => POWER_POLICY_SLEEP_LISTEN,
        }
    }

    /// Decode a policy byte, defaulting to `Auto` for unrecognized values
    #[must_use]
    pub const fn from_u8(byte: u8) -> PowerPolicy {
        match byte {
            POWER_POLICY_ALWAYS_FULL => PowerPolicy::AlwaysFull,
            POWER_POLICY_BATTERY => PowerPolicy::Battery,
            POWER_POLICY_SLEEP_LISTEN => PowerPolicy::SleepListen,
            _ => PowerPolicy::Auto,
        }
    }
}

/// The node's power source. `Unknown` (no sensing) is treated as plugged, so the mode never drops
#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
pub enum PowerSource {
    /// The board has no external-power detection
    #[default]
    Unknown,
    /// Running off the cell
    Battery,
    /// External power, the cell full or absent
    Plugged,
    /// External power with the cell taking charge
    Charging,
}

impl PowerSource {
    /// True only when sensing reports that the node runs off the cell
    #[must_use]
    pub const fn on_battery(self) -> bool {
        matches!(self, PowerSource::Battery)
    }

    /// True when drawing external power, so terminal voltage reflects the charger rather than the pack.
    /// `Unknown` is not external: a suspended host and a wall charger are indistinguishable on
    /// boards that sense only USB frames.
    #[must_use]
    pub const fn on_external_power(self) -> bool {
        matches!(self, PowerSource::Plugged | PowerSource::Charging)
    }

    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            PowerSource::Unknown => 0,
            PowerSource::Battery => 1,
            PowerSource::Plugged => 2,
            PowerSource::Charging => 3,
        }
    }

    #[must_use]
    pub const fn from_u8(byte: u8) -> PowerSource {
        match byte {
            1 => PowerSource::Battery,
            2 => PowerSource::Plugged,
            3 => PowerSource::Charging,
            _ => PowerSource::Unknown,
        }
    }
}

/// Power-source sensing available on a board, declared at boot.
/// Determines the policy for the `powersaving` toggle because `Auto` reduces power only when the
/// source is known to be `Battery`.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
pub enum SupplySense {
    /// Battery or charger sensing can identify operation on battery power
    #[default]
    Sensed,
    /// USB frames identify an attached host as `Plugged`, and no frames means `Unknown`
    HostOnly,
    /// No power-source detection, so the source is `Unknown`
    Unsensed,
    /// Fixed power source, such as PoE or a mains input
    Fixed(PowerSource),
}

impl SupplySense {
    /// Encode the sensing method, with fixed supplies storing the source in the low nibble
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            SupplySense::Sensed => 0,
            SupplySense::HostOnly => 1,
            SupplySense::Unsensed => 2,
            SupplySense::Fixed(source) => 0x10 | source.as_u8(),
        }
    }

    /// Decode the sensing method, using the default for unrecognized bytes
    #[must_use]
    pub const fn from_u8(byte: u8) -> SupplySense {
        match byte {
            1 => SupplySense::HostOnly,
            2 => SupplySense::Unsensed,
            b if b & 0x10 != 0 => SupplySense::Fixed(PowerSource::from_u8(b & 0x0F)),
            _ => SupplySense::Sensed,
        }
    }
}

/// `powersaving on` rejected: the board runs on this fixed supply and never sleeps
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FixedSupply(pub PowerSource);

/// Select a policy for the `powersaving` toggle based on power-source sensing.
/// On selects `Auto` when battery power can be detected, or explicit `SleepListen` otherwise.
/// Fixed-supply boards reject on. Off selects `AlwaysFull` on every board.
pub const fn powersaving_policy(on: bool, sense: SupplySense) -> Result<PowerPolicy, FixedSupply> {
    if !on {
        return Ok(PowerPolicy::AlwaysFull);
    }
    match sense {
        SupplySense::Sensed => Ok(PowerPolicy::Auto),
        SupplySense::HostOnly | SupplySense::Unsensed => Ok(PowerPolicy::SleepListen),
        SupplySense::Fixed(source) => Err(FixedSupply(source)),
    }
}

/// Below this state of charge the mode is floored at Battery
pub const SOC_FLOOR_BATTERY_PCT: u8 = 10;
/// Below this state of charge the mode is floored at SleepListen
pub const SOC_FLOOR_SLEEP_PCT: u8 = 5;
/// Hysteresis margin in percentage points above a charge floor before releasing it, preventing mode
/// flapping on boundary readings.
pub const SOC_FLOOR_RECOVER_PCT: u8 = 3;

/// The lowest power-saving level a draining cell allows.
/// Engages as charge falls through each threshold, releases past the recovery margin, and caps every policy only on
/// the cell (see [`effective_mode`]).
/// The floor only selects the power mode.
/// A board with the `battery floor` setting powers off when the cell voltage falls under that setting, and other
/// boards run until the cell is empty.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
pub enum SocFloor {
    /// The cell allows every mode
    #[default]
    Clear,
    /// Below [`SOC_FLOOR_BATTERY_PCT`]: at most Battery
    Battery,
    /// Below [`SOC_FLOOR_SLEEP_PCT`]: SleepListen
    SleepListen,
}

impl SocFloor {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            SocFloor::Clear => 0,
            SocFloor::Battery => 1,
            SocFloor::SleepListen => 2,
        }
    }

    #[must_use]
    pub const fn from_u8(byte: u8) -> SocFloor {
        match byte {
            1 => SocFloor::Battery,
            2 => SocFloor::SleepListen,
            _ => SocFloor::Clear,
        }
    }

    /// Fold one state-of-charge reading in, reporting whether the floor moved.
    /// Engaging is immediate, releasing waits for the recovery margin, and a sleep-margin recovery relaxes one
    /// level.
    pub fn update(&mut self, percent: u8) -> bool {
        let held_sleep =
            matches!(*self, SocFloor::SleepListen) && percent < SOC_FLOOR_SLEEP_PCT + SOC_FLOOR_RECOVER_PCT;
        let held_battery = !matches!(*self, SocFloor::Clear) && percent < SOC_FLOOR_BATTERY_PCT + SOC_FLOOR_RECOVER_PCT;
        let next = if percent < SOC_FLOOR_SLEEP_PCT || held_sleep {
            SocFloor::SleepListen
        } else if percent < SOC_FLOOR_BATTERY_PCT || held_battery {
            SocFloor::Battery
        } else {
            SocFloor::Clear
        };
        let moved = next != *self;
        *self = next;
        moved
    }

    /// Clamp `mode` to at least this floor's power-saving level
    #[must_use]
    pub const fn apply(self, mode: PowerMode) -> PowerMode {
        let cap = match self {
            SocFloor::Clear => return mode,
            SocFloor::Battery => PowerMode::Battery,
            SocFloor::SleepListen => PowerMode::SleepListen,
        };
        if mode.as_u8() >= cap.as_u8() { mode } else { cap }
    }
}

/// User inactivity timer and sleep-listen threshold
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Idle {
    /// Seconds since the last input activity
    pub secs: u32,
    /// Idle timeout in seconds before `Auto` enters sleep-listen, or `None` to disable
    pub after_secs: Option<NonZeroU32>,
}

impl Idle {
    /// Whether the node has been idle long enough for `Auto` to sleep-listen
    #[must_use]
    pub const fn reached(self) -> bool {
        match self.after_secs {
            Some(after) => self.secs >= after.get(),
            None => false,
        }
    }
}

/// Target power mode for the node.
/// Every caller reads the policy table through this function, so no two callers can select different modes.
/// The floor applies only on the cell.
#[must_use]
pub const fn effective_mode(policy: PowerPolicy, source: PowerSource, idle: Idle, floor: SocFloor) -> PowerMode {
    let mode = match policy {
        PowerPolicy::AlwaysFull => PowerMode::Full,
        PowerPolicy::Battery => PowerMode::Battery,
        PowerPolicy::SleepListen => PowerMode::SleepListen,
        PowerPolicy::Auto if !source.on_battery() => PowerMode::Full,
        PowerPolicy::Auto if idle.reached() => PowerMode::SleepListen,
        PowerPolicy::Auto => PowerMode::Battery,
    };
    if source.on_battery() { floor.apply(mode) } else { mode }
}

/// Seconds until the idle timer reaches the sleep-listen threshold, or `None` if not counting down
#[must_use]
pub const fn idle_countdown_secs(policy: PowerPolicy, source: PowerSource, idle: Idle) -> Option<u32> {
    match (policy, idle.after_secs) {
        (PowerPolicy::Auto, Some(after)) if source.on_battery() && idle.secs < after.get() => {
            Some(after.get() - idle.secs)
        }
        _ => None,
    }
}

/// Period of a periodic task, per mode.
/// Each site specifies its own three periods rather than a shared multiplier,
/// since tick duration and value differ too much between a clock checkpoint and a battery gauge.
/// A task reads [`period_ms`](Cadence::period_ms) each period, so a mode change takes effect from the next tick.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Cadence {
    full_ms: u32,
    battery_ms: u32,
    sleep_listen_ms: u32,
}

impl Cadence {
    /// Create a cadence whose periods are clamped to be non-decreasing across power-saving modes
    #[must_use]
    pub const fn new(full_ms: u32, battery_ms: u32, sleep_listen_ms: u32) -> Cadence {
        let battery_ms = if battery_ms > full_ms { battery_ms } else { full_ms };
        let sleep_listen_ms = if sleep_listen_ms > battery_ms {
            sleep_listen_ms
        } else {
            battery_ms
        };
        Cadence {
            full_ms,
            battery_ms,
            sleep_listen_ms,
        }
    }

    /// A cadence identical in every mode, for a fixed period such as a heartbeat
    #[must_use]
    pub const fn fixed(period_ms: u32) -> Cadence {
        Cadence {
            full_ms: period_ms,
            battery_ms: period_ms,
            sleep_listen_ms: period_ms,
        }
    }

    /// The period to wait before the next tick in `mode`
    #[must_use]
    pub const fn period_ms(self, mode: PowerMode) -> u32 {
        match mode {
            PowerMode::Full => self.full_ms,
            PowerMode::Battery => self.battery_ms,
            PowerMode::SleepListen => self.sleep_listen_ms,
        }
    }
}

#[cfg(test)]
mod tests;
