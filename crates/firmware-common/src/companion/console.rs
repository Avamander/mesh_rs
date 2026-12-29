//! Shared console command grammar: the line accumulator and the parser into [`ConsoleCommand`]

use mesh_core::power::PowerPolicy;
use mesh_core::proto::meshcore::cli::{Expect, Invalid};

/// Accumulates command lines from a byte stream, resyncing on overflow rather than growing
pub struct LineAccumulator<const CAP: usize> {
    buf: [u8; CAP],
    len: usize,
    /// Set when a line exceeds `CAP`, with the tail discarded so it cannot match as a command
    overflowed: bool,
}

impl<const CAP: usize> Default for LineAccumulator<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> LineAccumulator<CAP> {
    #[must_use]
    pub const fn new() -> Self {
        LineAccumulator {
            buf: [0u8; CAP],
            len: 0,
            overflowed: false,
        }
    }

    /// Feed bytes and dispatch complete, non-empty lines (without terminators)
    pub fn feed(&mut self, bytes: &[u8], mut dispatch: impl FnMut(&[u8])) {
        for &b in bytes {
            if b == b'\r' || b == b'\n' {
                // Dispatch un-overflowed content and re-arm
                if self.len > 0 && !self.overflowed {
                    dispatch(&self.buf[..self.len]);
                }
                self.len = 0;
                self.overflowed = false;
            } else if !self.overflowed {
                if self.len < self.buf.len() {
                    self.buf[self.len] = b;
                    self.len += 1;
                } else {
                    // Poison overlong line so tail isn't accidentally dispatched
                    self.overflowed = true;
                }
            }
            // else: mid-overflow, discard the byte and wait for the terminator
        }
    }
}

/// Return the slice after the first occurrence of `needle`
#[must_use]
pub fn after<'a>(haystack: &'a [u8], needle: &[u8]) -> Option<&'a [u8]> {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|start| &haystack[start + needle.len()..])
}

/// The whitespace-separated words of a line
pub fn words(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    text.split(|c: &u8| c.is_ascii_whitespace()).filter(|w| !w.is_empty())
}

/// A plain unsigned decimal word, `None` for anything else so a malformed number is rejected
#[must_use]
pub fn decimal(word: &[u8]) -> Option<i32> {
    if word.is_empty() {
        return None;
    }
    let mut n: i32 = 0;
    for &c in word {
        let digit = c.checked_sub(b'0').filter(|d| *d < 10)?;
        n = n.checked_mul(10)?.checked_add(i32::from(digit))?;
    }
    Some(n)
}

/// Commands served by every node.
/// A line none of them reads is [`Unparsed`](Self::Unparsed), which the dispatch offers to the installed vendor hook.
pub enum ConsoleCommand {
    WipeIdentity,
    StorageFormatConfirm,
    StorageFormat,
    StorageStatus,
    /// Report the settings that differ from their default as `key = value` lines, like a repeater's `config`
    Config,
    /// Report the battery gauge's pin and cell millivolts, its estimate, percent and curve
    Battery,
    /// Report or set the cell voltage under which battery operation is assumed (`battery assume [<mV>|off]`)
    #[cfg(feature = "battery-assume")]
    BatteryAssume(BatteryAssumeCmd),
    /// Report or set the low-battery floor and wake voltages (`battery floor [<floor mV> <wake mV>|off]`)
    #[cfg(feature = "battery-floor")]
    BatteryFloor(BatteryFloorCmd),
    /// Report the radio loop's duty-cycle sniff guard tallies
    Radio,
    /// Report each radio's channel line: noise floor, listen-before-talk results and the ambient CAD calibration
    Cad,
    /// Reboot into the bootloader, confirmed with `ok` on the way down
    Dfu,
    /// Reboot into the bootloader's DFU mode advertising on BLE Coded PHY, confirmed before the reset
    OtaCoded,
    /// Report the board, the running version and the bootloader entered by a DFU handoff
    Identify,
    /// Report the power policy, or set it. `None` is a bare `power-policy`, which reports
    PowerPolicy(Option<PowerPolicy>),
    /// Power-saving toggle, where the handler selects a policy from the board's power-source
    /// sensing. `None` requests the current status.
    PowerSaving(Option<bool>),
    /// Report or set whether public-channel discovery is enabled. `None` reports the current state
    Discovery(Option<bool>),
    /// Idle seconds before `Auto` sleep-listens, where `None` never does and a typed zero reads
    /// as `None`.
    PowerSleepAfter(Option<core::num::NonZeroU32>),
    /// Seconds between the fixes a sleep-listening node wakes its receiver for, where `None` never
    /// does and a typed zero reads as `None`.
    PowerGnssFixInterval(Option<core::num::NonZeroU32>),
    /// Report the login server's credentials, or set/clear one. `None` is a bare `login` (report)
    #[cfg(feature = "login")]
    Login(Option<LoginSet>),
    /// Read or set the battery ADC calibration factor (`set/get adc.multiplier`)
    Adc(AdcCmd),
    /// Configure or query the local timezone rule and network preference (`set/get tz`, `tz.network`, `tz.offset`)
    Tz(TzCommand),
    /// The companion CLI's `set wifi.*` and `get wifi.*` lines.
    /// A build with no Wi-Fi radio answers unsupported.
    WifiProp(WifiProp),
    /// Replace the node's key with a 64-byte expanded private key (`set prv.key <128 hex>`), the form in a MeshCore
    /// repeater's exported config.
    /// The record is written and a reboot applies it.
    /// `None` when the value is not 128 hex digits.
    SetPrivateKey(Option<[u8; 64]>),
    /// Stall the main executor until the hardware watchdog resets the chip (`wedge executor|irq`)
    #[cfg(feature = "watchdog-bench")]
    Wedge(crate::watchdog::Wedge),
    /// A recognized command whose value fails its check, replied as the composed text
    Rejected(Invalid),
    /// A non-blank line none of the commands above reads
    Unparsed,
}

/// The value in a `set wifi.*` line, one byte over the longest field so an oversized one is
/// rejected rather than cut.
pub type WifiValue = heapless::Vec<u8, { mesh_core::wifi::SECRET_MAX + 1 }>;

/// One companion CLI `wifi.*` line
#[derive(Debug, PartialEq, Eq)]
pub enum WifiProp {
    /// `wifi`: the link, the saved network, whether a password is set, and the time sync
    Report,
    /// `set wifi.ssid <name>`
    SetSsid(WifiValue),
    /// `set wifi.pwd <secret>`
    SetPassword(WifiValue),
    /// `set wifi.enabled <n>`, any nonzero number switching it on
    SetEnabled(bool),
    /// `set wifi.clear`: remove the network and its password
    Clear,
    GetSsid,
    GetPassword,
    GetEnabled,
    /// `get wifi.status`: whether the station holds an address
    GetStatus,
    GetIp,
    /// `set wifi.companion on|off`
    #[cfg(feature = "tcp-companion")]
    SetCompanion(bool),
    #[cfg(feature = "tcp-companion")]
    GetCompanion,
    /// `set wifi.companion.allow <addr> <mask>` as address then mask, or `any` as `None`
    #[cfg(feature = "tcp-companion")]
    SetCompanionAllow(Option<([u8; 4], [u8; 4])>),
    #[cfg(feature = "tcp-companion")]
    GetCompanionAllow,
}

/// Console `tz` subcommand operating on the local timezone rule and network preference
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TzCommand {
    /// `set tz <rule>`, with the parse result so the handler can report the failing component
    Set(Result<mesh_core::tz::TzRule, mesh_core::tz::TzError>),
    /// `get tz`
    Get,
    /// `set tz.network on|off`
    SetNetwork(bool),
    /// `get tz.network`
    GetNetwork,
    /// `set tz.offset <hours>` (in seconds) or `get tz.offset` (`None`)
    Offset(Option<i32>),
}

/// Console `battery assume` subcommand
#[cfg(feature = "battery-assume")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatteryAssumeCmd {
    /// Report the setting, the latest sample and whether battery operation is assumed
    Report,
    /// Turn battery detection by voltage off
    Off,
    /// Set the voltage in millivolts, checked against the accepted range by the handler
    Set(i32),
    /// A value that is neither `off` nor a decimal number, or trailing words
    Invalid,
}

/// Parse the words after `battery assume`
#[cfg(feature = "battery-assume")]
fn battery_assume_cmd(value: Option<&[u8]>, trailing: Option<&[u8]>) -> BatteryAssumeCmd {
    match (value, trailing) {
        (None, _) => BatteryAssumeCmd::Report,
        (Some(b"off"), None) => BatteryAssumeCmd::Off,
        (Some(word), None) => decimal(word).map_or(BatteryAssumeCmd::Invalid, BatteryAssumeCmd::Set),
        (Some(_), Some(_)) => BatteryAssumeCmd::Invalid,
    }
}

/// Console `battery floor` subcommand
#[cfg(feature = "battery-floor")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatteryFloorCmd {
    /// Report both voltages or off
    Report,
    /// Set both voltages, checked against the accepted range by the handler, or turn the floor off with `None`
    Set(Option<mesh_core::battery::Limits>),
    /// A line that is neither `off` nor two decimal numbers
    Invalid,
}

/// Parse the words after `battery floor`
#[cfg(feature = "battery-floor")]
fn battery_floor_cmd(floor: Option<&[u8]>, wake: Option<&[u8]>, trailing: Option<&[u8]>) -> BatteryFloorCmd {
    let millivolts = |word| u16::try_from(decimal(word)?).ok();
    match (floor, wake, trailing) {
        (None, _, _) => BatteryFloorCmd::Report,
        (Some(b"off"), None, _) => BatteryFloorCmd::Set(None),
        (Some(floor), Some(wake), None) => match (millivolts(floor), millivolts(wake)) {
            (Some(floor_mv), Some(wake_mv)) => {
                BatteryFloorCmd::Set(Some(mesh_core::battery::Limits { floor_mv, wake_mv }))
            }
            _ => BatteryFloorCmd::Invalid,
        },
        _ => BatteryFloorCmd::Invalid,
    }
}

/// Console `set/get adc.multiplier` subcommand.
/// It sets a milli-unit factor, auto-calibrates against a full (4.2 V) cell, resets to the compile-time default,
/// or reports the current factor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdcCmd {
    /// Set the factor in milli-units (`1050` = 1.05x), clamped to the supported range by the handler
    Set(u16),
    /// Calibrate against a full cell: pick the factor that reads the present cell as 4.2 V
    Full,
    /// Reset to the compile-time default
    Default,
    /// Report the current factor
    Report,
}

/// Parse an unsigned decimal (`1.05`) to milli-units (1050), three fractional digits significant
fn parse_milli(s: &[u8]) -> Option<u16> {
    let s = core::str::from_utf8(s).ok()?;
    let (int_part, frac_part) = s.split_once('.').unwrap_or((s, ""));
    let whole = mesh_core::text::parse_u32(int_part)?;
    let mut frac = 0u32;
    let mut digits = 0;
    for c in frac_part.chars() {
        if digits == 3 {
            break;
        }
        frac = frac * 10 + c.to_digit(10)?;
        digits += 1;
    }
    for _ in digits..3 {
        frac *= 10;
    }
    u16::try_from(whole.checked_mul(1000)?.checked_add(frac)?).ok()
}

/// Parse `set adc.multiplier <value|full|default>` or `get adc.multiplier`
fn adc_line(line: &[u8]) -> Option<ConsoleCommand> {
    let mut rest = words(line);
    let verb = rest.next()?;
    if rest.next()? != b"adc.multiplier" {
        return None;
    }
    match verb {
        b"get" => Some(ConsoleCommand::Adc(AdcCmd::Report)),
        b"set" => {
            let arg = rest.next().unwrap_or_default();
            let cmd = match arg {
                b"full" => AdcCmd::Full,
                b"default" | b"0" => AdcCmd::Default,
                _ => AdcCmd::Set(parse_milli(arg)?),
            };
            Some(ConsoleCommand::Adc(cmd))
        }
        _ => None,
    }
}

/// Parse `set tz <rule>`, `get tz`, `set tz.network on|off`, `get tz.network`, and `set/get tz.offset` (with optional
/// sign and decimal hours, converted to seconds).
/// Parse errors and out-of-range offsets are forwarded to the handler so it can report specific diagnostics.
fn tz_line(line: &[u8]) -> Option<ConsoleCommand> {
    let mut rest = words(line);
    let verb = rest.next()?;
    let key = rest.next()?;
    let cmd = match (verb, key) {
        // Pass the remainder of the line so embedded spaces are rejected as trailing text
        (b"set", b"tz") => TzCommand::Set(mesh_core::tz::TzRule::parse(after(line, key)?.trim_ascii())),
        (b"get", b"tz") => TzCommand::Get,
        (b"set", b"tz.network") => match rest.next().and_then(on_off) {
            Some(on) => TzCommand::SetNetwork(on),
            None => {
                return Some(ConsoleCommand::Rejected(Invalid::new("tz.network", Expect::OnOff)));
            }
        },
        (b"get", b"tz.network") => TzCommand::GetNetwork,
        (b"set", b"tz.offset") => TzCommand::Offset(Some(tz_secs(rest.next()?)?)),
        (b"get", b"tz.offset") => TzCommand::Offset(None),
        _ => return None,
    };
    Some(ConsoleCommand::Tz(cmd))
}

/// Signed decimal hours as seconds, to the thousandth of an hour (3.6 s)
fn tz_secs(word: &[u8]) -> Option<i32> {
    let (sign, magnitude) = match word.split_first()? {
        (b'-', rest) => (-1, rest),
        (b'+', rest) => (1, rest),
        _ => (1, word),
    };
    let milli_hours = i32::from(parse_milli(magnitude)?);
    Some(sign * (milli_hours * 3600 / 1000))
}

/// The decimal count trailing a command word, or zero when there is none
#[must_use]
pub fn trailing_count(text: &[u8]) -> u32 {
    let mut n: u32 = 0;
    let mut seen = false;
    for &c in text {
        match c {
            b'0'..=b'9' => {
                seen = true;
                n = n.saturating_mul(10).saturating_add(u32::from(c - b'0'));
            }
            b' ' | b'\t' | b'\r' | b'\n' => {
                if seen {
                    break;
                }
            }
            _ => break,
        }
    }
    n
}

/// A toggle word. Anything else is neither, so the line reports instead of guessing
#[inline(never)]
#[must_use]
pub fn on_off(word: &[u8]) -> Option<bool> {
    match word {
        b"on" | b"yes" | b"true" => Some(true),
        b"off" | b"no" | b"false" => Some(false),
        _ => None,
    }
}

/// Bare `wifi` status command, parsed on all builds so builds without Wi-Fi report it as unavailable
fn wifi_line(line: &[u8]) -> Option<ConsoleCommand> {
    let mut rest = words(line);
    (rest.next()? == b"wifi" && rest.next().is_none()).then_some(ConsoleCommand::WifiProp(WifiProp::Report))
}

/// Wi-Fi property commands (`set wifi.ssid|wifi.pwd|wifi.enabled|wifi.clear` and `get wifi.*`).
/// Parsed on all builds so builds without Wi-Fi report it as unavailable.
fn wifi_prop_line(line: &[u8]) -> Option<ConsoleCommand> {
    let mut rest = words(line);
    let verb = rest.next()?;
    let key = rest.next()?;
    // The value is free text after the key, so a passphrase keeps its inner spaces
    let value = || {
        let value = after(line, key)?.trim_ascii();
        let kept = value.get(..mesh_core::wifi::SECRET_MAX + 1).unwrap_or(value);
        WifiValue::from_slice(kept).ok()
    };
    let prop = match (verb, key) {
        (b"set", b"wifi.ssid") => WifiProp::SetSsid(value()?),
        (b"set", b"wifi.pwd") => WifiProp::SetPassword(value()?),
        // Read as a C integer would be: leading digits, nothing numeric reading as zero
        (b"set", b"wifi.enabled") => WifiProp::SetEnabled(trailing_count(rest.next()?) != 0),
        (b"set", b"wifi.clear") => WifiProp::Clear,
        (b"get", b"wifi.ssid") => WifiProp::GetSsid,
        (b"get", b"wifi.pwd") => WifiProp::GetPassword,
        (b"get", b"wifi.enabled") => WifiProp::GetEnabled,
        (b"get", b"wifi.status") => WifiProp::GetStatus,
        (b"get", b"wifi.ip") => WifiProp::GetIp,
        #[cfg(feature = "tcp-companion")]
        (b"set", b"wifi.companion") => WifiProp::SetCompanion(on_off(rest.next()?)?),
        #[cfg(feature = "tcp-companion")]
        (b"get", b"wifi.companion") => WifiProp::GetCompanion,
        #[cfg(feature = "tcp-companion")]
        (b"set", b"wifi.companion.allow") => {
            let first = rest.next()?;
            let allow = if first == b"any" {
                None
            } else {
                Some((ipv4(first)?, ipv4(rest.next()?)?))
            };
            WifiProp::SetCompanionAllow(allow)
        }
        #[cfg(feature = "tcp-companion")]
        (b"get", b"wifi.companion.allow") => WifiProp::GetCompanionAllow,
        _ => return None,
    };
    Some(ConsoleCommand::WifiProp(prop))
}

/// A dotted-quad IPv4 address, `None` for anything else
#[cfg(feature = "tcp-companion")]
fn ipv4(word: &[u8]) -> Option<[u8; 4]> {
    let mut parts = word.split(|&c| c == b'.');
    let mut out = [0u8; 4];
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || !part.iter().all(u8::is_ascii_digit) {
            return None;
        }
        *slot = u8::try_from(decimal(part)?).ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// Longest login value a line may contain, one over [`MAX_PASSWORD_LEN`] to detect an oversized one
#[cfg(feature = "login")]
pub const LOGIN_VALUE_MAX: usize = mesh_core::proto::meshcore::login::MAX_PASSWORD_LEN + 1;

/// A value as it arrived off the link, before the handler checks it fits the wire login
#[cfg(feature = "login")]
pub type LoginValue = heapless::Vec<u8, LOGIN_VALUE_MAX>;

/// Credential update parsed from a `login` command
#[cfg(feature = "login")]
#[derive(Debug, PartialEq, Eq)]
pub enum LoginSet {
    /// The management (admin) password. Empty admits a blank password
    Admin(LoginValue),
    /// The guest password. Empty admits a blank password
    Guest(LoginValue),
    /// The read-only password, used on a repeater or sensor. Empty admits a blank password
    ReadOnly(LoginValue),
    /// Unset one credential, so it admits no login
    Unset(crate::login::Which),
    /// Unset all credentials
    Clear,
}

/// Parse `login <admin|guest|ro> <value>` or `login clear [admin|guest|ro]`, the rest of the line being the value.
/// A bare command or unknown field returns `None`, which requests a report.
#[cfg(feature = "login")]
fn login_command(tail: &[u8]) -> Option<LoginSet> {
    use crate::login::Which;

    let mut fields = words(tail);
    let field = fields.next()?;
    if field == b"clear" {
        return match fields.next() {
            None => Some(LoginSet::Clear),
            Some(b"admin") => Some(LoginSet::Unset(Which::Admin)),
            Some(b"guest") => Some(LoginSet::Unset(Which::Guest)),
            Some(b"ro") => Some(LoginSet::Unset(Which::ReadOnly)),
            Some(_) => None,
        };
    }
    match field {
        b"admin" => Some(LoginSet::Admin(login_value(tail, field)?)),
        b"guest" => Some(LoginSet::Guest(login_value(tail, field)?)),
        b"ro" => Some(LoginSet::ReadOnly(login_value(tail, field)?)),
        _ => None,
    }
}

/// The trimmed credential free text after `keyword`, capped one byte past the wire login length so
/// the handler can still reject an over-long value. An empty value admits a blank password.
#[cfg(feature = "login")]
fn login_value(text: &[u8], keyword: &[u8]) -> Option<LoginValue> {
    let value = after(text, keyword).unwrap_or_default();
    let value = value
        .strip_prefix(b" ")
        .unwrap_or(value)
        .trim_ascii_end()
        .trim_ascii_start();
    heapless::Vec::from_slice(&value[..value.len().min(LOGIN_VALUE_MAX)]).ok()
}

/// Parse a `login` line, or the standard `password` / `guest.password` / `ro.password` aliases.
/// The command is the first word because the password is free text, so these anchor before the literal command scan.
#[cfg(feature = "login")]
fn login_line(line: &[u8]) -> Option<ConsoleCommand> {
    let first = words(line).next()?;
    let set = match first {
        b"login" => login_command(after(line, b"login")?),
        b"password" => Some(LoginSet::Admin(login_value(line, first)?)),
        b"guest.password" => Some(LoginSet::Guest(login_value(line, first)?)),
        b"ro.password" => Some(LoginSet::ReadOnly(login_value(line, first)?)),
        _ => return None,
    };
    Some(ConsoleCommand::Login(set))
}

/// Builds without a login server do not handle `login` commands
#[cfg(not(feature = "login"))]
fn login_line(_line: &[u8]) -> Option<ConsoleCommand> {
    None
}

/// The words `power-policy` takes, in [`POLICIES`] order
pub const POLICY_WORDS: &[&str] = &["auto", "full", "battery", "sleep"];
const POLICIES: [PowerPolicy; 4] = [
    PowerPolicy::Auto,
    PowerPolicy::AlwaysFull,
    PowerPolicy::Battery,
    PowerPolicy::SleepListen,
];

/// A `power-policy` line: a bare one reports, a policy word sets, and any other word is rejected
fn power_policy_line(text: &[u8]) -> ConsoleCommand {
    let Some(word) = words(text).next() else {
        return ConsoleCommand::PowerPolicy(None);
    };
    POLICY_WORDS
        .iter()
        .position(|w| w.as_bytes() == word)
        .and_then(|i| POLICIES.get(i).copied())
        .map_or(
            ConsoleCommand::Rejected(Invalid::new("power-policy", Expect::OneOf(POLICY_WORDS))),
            |policy| ConsoleCommand::PowerPolicy(Some(policy)),
        )
}

/// `set prv.key <128 hex>`.
/// Only accepted on a local link, so a node's private key is never set over the mesh.
fn prv_key_line(line: &[u8]) -> Option<ConsoleCommand> {
    let mut rest = words(line);
    if rest.next()? != b"set" || rest.next()? != b"prv.key" {
        return None;
    }
    let value = rest.next();
    let key = match (value, rest.next()) {
        (Some(hex), None) => expanded_key_hex(hex),
        _ => None,
    };
    Some(ConsoleCommand::SetPrivateKey(key))
}

/// Exactly 128 hex digits, either case, as the 64 bytes they spell
fn expanded_key_hex(hex: &[u8]) -> Option<[u8; 64]> {
    let mut key = [0u8; 64];
    mesh_core::hex::decode_into(hex, &mut key)?;
    Some(key)
}

impl ConsoleCommand {
    /// The command in `line`, [`Unparsed`](Self::Unparsed) where there is none, and `None` for a blank line
    #[must_use]
    pub fn parse(line: &[u8]) -> Option<Self> {
        // The families parse their own lines, each anchored on its first word or its key
        let family = wifi_line(line)
            .or_else(|| login_line(line))
            .or_else(|| adc_line(line))
            .or_else(|| prv_key_line(line))
            .or_else(|| tz_line(line))
            .or_else(|| wifi_prop_line(line));
        if family.is_some() {
            return family;
        }
        // The remaining commands match on the line's first word.
        // A payload or engine line passed through the frame-CLI fallback never matches by containing a command word.
        let mut rest = words(line);
        let first = rest.next()?;
        let second = rest.next();
        let confirm = second == Some(b"confirm");
        let command = match first {
            b"power-sleep-after" => after(line, b"power-sleep-after")
                .map(|tail| Self::PowerSleepAfter(core::num::NonZeroU32::new(trailing_count(tail)))),
            b"power-gnss-fix-interval" => after(line, b"power-gnss-fix-interval")
                .map(|tail| Self::PowerGnssFixInterval(core::num::NonZeroU32::new(trailing_count(tail)))),
            b"power-policy" => after(line, b"power-policy").map(power_policy_line),
            // Accept on or off, and other arguments request the current status
            b"powersaving" => Some(Self::PowerSaving(match second {
                Some(b"off") => Some(false),
                Some(b"on") => Some(true),
                _ => None,
            })),
            // Accept on or off, and other arguments report the current state
            b"discovery" => Some(Self::Discovery(match second {
                Some(b"off") => Some(false),
                Some(b"on") => Some(true),
                _ => None,
            })),
            b"wipe-identity" => Some(Self::WipeIdentity),
            b"storage-format" => Some(if confirm {
                Self::StorageFormatConfirm
            } else {
                Self::StorageFormat
            }),
            b"storage" => Some(Self::StorageStatus),
            b"config" => Some(Self::Config),
            #[cfg(feature = "battery-assume")]
            b"battery" if second == Some(b"assume") => {
                Some(Self::BatteryAssume(battery_assume_cmd(rest.next(), rest.next())))
            }
            #[cfg(feature = "battery-floor")]
            b"battery" if second == Some(b"floor") => {
                let (floor, wake, trailing) = (rest.next(), rest.next(), rest.next());
                Some(Self::BatteryFloor(battery_floor_cmd(floor, wake, trailing)))
            }
            b"battery" => Some(Self::Battery),
            // A `radio` line with a subcommand is left to the vendor hook
            b"radio" if second.is_none() => Some(Self::Radio),
            b"cad" => Some(Self::Cad),
            b"identify" | b"board" => Some(Self::Identify),
            b"dfu" => Some(Self::Dfu),
            b"ota" if second == Some(b"coded") => Some(Self::OtaCoded),
            #[cfg(feature = "watchdog-bench")]
            b"wedge" if second == Some(b"executor") => Some(Self::Wedge(crate::watchdog::Wedge::Executor)),
            #[cfg(feature = "watchdog-bench")]
            b"wedge" if second == Some(b"irq") => Some(Self::Wedge(crate::watchdog::Wedge::Irq)),
            _ => None,
        };
        Some(command.unwrap_or(Self::Unparsed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// Feed each chunk through the accumulator in order and collect every line dispatched
    fn run<const CAP: usize>(feeds: &[&[u8]]) -> Vec<Vec<u8>> {
        let mut acc = LineAccumulator::<CAP>::new();
        let mut got: Vec<Vec<u8>> = Vec::new();
        for bytes in feeds {
            acc.feed(bytes, |line| got.push(line.to_vec()));
        }
        got
    }

    /// A 128-digit hex key parses as an import, and any other value as a rejection
    #[test]
    fn prv_key_128_digits() {
        let hex = "28D75BA03660816B76F31334C48082718B10C9496F49A7A38B72A7F77DD4C877\
                   5ed9296000c2415b09122a28c3711edb83abe43cb1eade1a5018771f72f8be25";
        let line = alloc::format!("set prv.key {hex}");
        let Some(ConsoleCommand::SetPrivateKey(Some(key))) = ConsoleCommand::parse(line.as_bytes()) else {
            panic!("a 128-digit key is an import");
        };
        assert_eq!(&key[..2], &[0x28, 0xD7]);
        assert_eq!(&key[62..], &[0xbe, 0x25]);
        for bad in [
            "set prv.key",
            "set prv.key 28D7",
            "set prv.key zz",
            &alloc::format!("set prv.key {hex} extra"),
            &alloc::format!("set prv.key {}", &hex[..127]),
        ] {
            assert!(
                matches!(
                    ConsoleCommand::parse(bad.as_bytes()),
                    Some(ConsoleCommand::SetPrivateKey(None))
                ),
                "{bad}"
            );
        }
        assert!(matches!(
            ConsoleCommand::parse(b"get prv.key"),
            Some(ConsoleCommand::Unparsed)
        ));
    }

    /// The login grammar: a value per credential with an empty one kept as the blank password, `clear` with a
    /// credential unsetting that one, and a bare `clear` unsetting every credential.
    /// An unknown word after `clear` and a bare `login` request a report.
    #[cfg(feature = "login")]
    #[test]
    fn login_words() {
        use crate::login::Which;

        let value = |v: &[u8]| LoginValue::from_slice(v).unwrap();
        let cases = [
            (&b"login guest hunter2"[..], Some(LoginSet::Guest(value(b"hunter2")))),
            (b"login guest", Some(LoginSet::Guest(value(b"")))),
            (b"login ro", Some(LoginSet::ReadOnly(value(b"")))),
            (b"login clear guest", Some(LoginSet::Unset(Which::Guest))),
            (b"login clear admin", Some(LoginSet::Unset(Which::Admin))),
            (b"login clear", Some(LoginSet::Clear)),
            (b"login clear bogus", None),
            (b"login", None),
        ];
        for (line, want) in cases {
            let text = core::str::from_utf8(line).unwrap_or("");
            match ConsoleCommand::parse(line) {
                Some(ConsoleCommand::Login(got)) => assert_eq!(got, want, "{text}"),
                _ => panic!("{text} is a login command"),
            }
        }
    }

    /// A line is bounded by its buffer.
    /// The capacity fits, one byte over drops the line and its tail, and the next terminator resyncs.
    /// A line split across feeds is one line.
    #[test]
    fn overlong_line_dropped() {
        // Every row runs a 4-byte buffer, so what varies is the bytes fed through it
        type Lines = &'static [&'static [u8]];
        let cases: &[(Lines, Lines)] = &[
            (&[b"abcd\n"], &[b"abcd"]),
            (&[b"abcde\n"], &[]),
            (&[b"xxxxxdfu\n"], &[]),
            (&[b"xxxxxxx\nok\n"], &[b"ok"]),
            (&[b"df", b"u\n"], &[b"dfu"]),
        ];
        for &(feeds, want) in cases {
            let got = run::<4>(feeds);
            let got: Vec<&[u8]> = got.iter().map(Vec::as_slice).collect();
            assert_eq!(got, want, "{feeds:?}");
        }
    }

    /// The power grammar covers each policy word, a bare line that reports without setting,
    /// and an unknown word that is rejected.
    #[test]
    fn power_policy_words() {
        for (line, want) in [
            (&b"power-policy auto"[..], Some(Some(PowerPolicy::Auto))),
            (b"power-policy full", Some(Some(PowerPolicy::AlwaysFull))),
            (b"power-policy battery", Some(Some(PowerPolicy::Battery))),
            (b"power-policy sleep", Some(Some(PowerPolicy::SleepListen))),
            (b"power-policy", Some(None)),
            (b"power-policy slep", None),
            (b"power-policy asleep", None),
            (b"power-policy autosleep", None),
        ] {
            let got = match ConsoleCommand::parse(line) {
                Some(ConsoleCommand::PowerPolicy(p)) => Some(p),
                Some(ConsoleCommand::Rejected(_)) => None,
                _ => panic!("{}", core::str::from_utf8(line).unwrap_or("")),
            };
            assert_eq!(got, want, "{}", core::str::from_utf8(line).unwrap_or(""));
        }
        // Parse the toggle without selecting a board-specific power policy
        for (line, want) in [
            (&b"powersaving off"[..], Some(false)),
            (b"powersaving on", Some(true)),
            (b"powersaving", None),
            (b"powersaving auto", None),
        ] {
            let got = ConsoleCommand::parse(line);
            assert!(
                matches!(got, Some(ConsoleCommand::PowerSaving(on)) if on == want),
                "{}",
                core::str::from_utf8(line).unwrap_or("")
            );
        }
    }

    /// The battery calibration line accepts a decimal factor in milli-units and the auto-cal and default words.
    /// A bad value is reported and not applied.
    #[test]
    fn adc_multiplier_values() {
        let adc = |line: &[u8]| match ConsoleCommand::parse(line) {
            Some(ConsoleCommand::Adc(cmd)) => Some(cmd),
            _ => None,
        };
        assert_eq!(adc(b"set adc.multiplier 1.05"), Some(AdcCmd::Set(1050)));
        assert_eq!(adc(b"set adc.multiplier full"), Some(AdcCmd::Full));
        assert_eq!(adc(b"set adc.multiplier default"), Some(AdcCmd::Default));
        assert_eq!(adc(b"set adc.multiplier 0"), Some(AdcCmd::Default));
        assert_eq!(adc(b"get adc.multiplier"), Some(AdcCmd::Report));
        assert_eq!(adc(b"set adc.multiplier wat"), None);
    }

    /// The sleep-after line takes its count, and a bare line parses as `None`, the off setting
    #[test]
    fn sleep_after_count() {
        assert!(matches!(
            ConsoleCommand::parse(b"power-sleep-after 120"),
            Some(ConsoleCommand::PowerSleepAfter(Some(secs))) if secs.get() == 120
        ));
        assert!(matches!(
            ConsoleCommand::parse(b"power-sleep-after"),
            Some(ConsoleCommand::PowerSleepAfter(None))
        ));
    }

    /// A bare `wifi` line is the status report, and the stock `set wifi.*` spellings set the settings.
    /// A secret is free text that may spell out other commands.
    #[test]
    fn wifi_properties() {
        let value = |bytes: &[u8]| WifiValue::from_slice(bytes).expect("the test value fits");
        for (line, want) in [
            (&b"wifi"[..], WifiProp::Report),
            (b"set wifi.ssid kodu", WifiProp::SetSsid(value(b"kodu"))),
            (
                b"set wifi.pwd dfu storage-format",
                WifiProp::SetPassword(value(b"dfu storage-format")),
            ),
            (b"set wifi.clear", WifiProp::Clear),
            (b"get wifi.pwd", WifiProp::GetPassword),
        ] {
            let got = ConsoleCommand::parse(line);
            assert!(
                matches!(got, Some(ConsoleCommand::WifiProp(ref prop)) if *prop == want),
                "{}",
                core::str::from_utf8(line).unwrap_or("")
            );
        }
        #[cfg(feature = "tcp-companion")]
        for (line, want) in [
            (&b"set wifi.companion on"[..], WifiProp::SetCompanion(true)),
            (b"set wifi.companion off", WifiProp::SetCompanion(false)),
            (b"get wifi.companion", WifiProp::GetCompanion),
            (
                b"set wifi.companion.allow 192.168.1.0 255.255.255.0",
                WifiProp::SetCompanionAllow(Some(([192, 168, 1, 0], [255, 255, 255, 0]))),
            ),
            (b"set wifi.companion.allow any", WifiProp::SetCompanionAllow(None)),
            (b"get wifi.companion.allow", WifiProp::GetCompanionAllow),
        ] {
            let got = ConsoleCommand::parse(line);
            assert!(
                matches!(got, Some(ConsoleCommand::WifiProp(ref prop)) if *prop == want),
                "{}",
                core::str::from_utf8(line).unwrap_or("")
            );
        }
        // A malformed address or a missing mask is not a property
        #[cfg_attr(feature = "tcp-companion", allow(unused_mut))]
        let mut not_properties: Vec<&[u8]> = alloc::vec![
            b"set wifi.companion.allow 192.168.1 255.255.255.0",
            b"set wifi.companion.allow 192.168.1.256 255.255.255.0",
            b"set wifi.companion.allow 192.168.1.0",
            b"set wifi.companion maybe",
        ];
        // Without the TCP companion no companion line is a property
        #[cfg(not(feature = "tcp-companion"))]
        not_properties.extend([
            &b"set wifi.companion on"[..],
            b"get wifi.companion",
            b"get wifi.companion.allow",
        ]);
        for line in not_properties {
            assert!(!matches!(
                ConsoleCommand::parse(line),
                Some(ConsoleCommand::WifiProp(_))
            ));
        }
        // A space-separated field after the bare command is not a property
        assert!(!matches!(
            ConsoleCommand::parse(b"wifi ssid kodu"),
            Some(ConsoleCommand::WifiProp(_))
        ));

        // The word is a command only at the start of a line.
        // A line containing it in its payload parses as the command that starts the line.
        assert!(matches!(
            ConsoleCommand::parse(b"sd ls WIFI"),
            Some(ConsoleCommand::Unparsed)
        ));
    }
}
