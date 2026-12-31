//! Admin-DM text command parser: maps tokens from an authenticated admin's CLI_DATA DM to typed
//! actions that the engine applies to live state and announces through events.
//!
//! A driver persists a `set` from [`Event::SettingChanged`](super::Event::SettingChanged), and the
//! `region` and `channel` tables and the login passwords from their own [`Event`](super::Event)s,
//! so the changes are restored after a reboot.

use alloc::string::String;
use alloc::vec::Vec;
#[cfg(feature = "rtc-wake")]
use core::num::NonZeroU16;

use super::NodeSetting;
use super::config::{AdvertLocPolicy, LbtMode, TelemetryClass, TelemetryMode};
#[cfg(feature = "repeater")]
use super::routing::LoopDetect;
use super::transport::is_hashtag_channel_name;
use crate::text::{parse_u8, parse_u32};

/// A parsed admin command, `Unknown` for unrecognized or malformed input
#[derive(Debug, PartialEq, Eq)]
pub enum AdminCommand {
    /// Apply a runtime setting (`set <param> <value>`)
    Set(NodeSetting),
    /// Report a parameter's current value (`get <param>`)
    Get(GetKey),
    /// List every settable parameter that differs from its default (`get config`), one `name value`
    /// line each.
    /// `start` pages: an over-long reply ends `... next:<n>`, which `get config <n>`
    /// resumes.
    GetConfig {
        start: usize,
    },
    /// Provision a client's ACL permission byte with the full 32-byte pubkey (`setperm <pubkey-hex> <0-255>`)
    SetPerm {
        key: [u8; 32],
        perms: u8,
    },
    /// Originate a self-advert (`advert` = flood, `advert.zerohop` = zero-hop)
    Advert {
        zero_hop: bool,
    },
    /// Broadcast an active node-discovery probe (`discover.neighbors`).
    /// Each replying repeater is recorded as a direct neighbour.
    DiscoverNeighbours,
    /// List the direct-neighbour table (`neighbors`), one `id:secs_ago:snr` line each, newest first
    Neighbours,
    /// Drop neighbours whose public key starts with a hex prefix (`neighbor.remove <hex>`), every one when it is empty
    NeighbourRemove(Vec<u8>),
    /// Use, or stop using, the contact whose public key starts with a hex prefix for this node's time requests
    /// (`contact.timesource <hex> on|off`).
    /// Flips the time-tower flag bit, and the favourite bit with it on nodes without a companion app (repeater, room,
    /// sensor).
    ContactTimeSource {
        prefix: Vec<u8>,
        on: bool,
    },
    /// Set the wall clock to a Unix epoch (`time <secs>`)
    SetClock(u32),
    /// Set the wall clock from the command message's own timestamp (`clock sync`)
    SyncClock,
    /// Report the wall clock (`clock`)
    GetClock,
    /// Reset the node (`reboot`), rejected when the host does not support rebooting
    Reboot,
    /// Return the wall clock to the firmware's build time and reboot (`clkreboot`), so a node
    /// whose clock ran ahead stops rejecting fresh logins as replays.
    ClockResetReboot,
    /// Reboot into the bootloader's DFU mode advertising on BLE Coded PHY (`ota coded`)
    OtaCoded,
    /// Install the offered firmware, or reboot into BLE DFU on a board that does not download its own (`start ota`)
    StartOta,
    /// One of the local text stats reports (`stats-core`, `stats-packets`, `stats-radio`)
    Stats(StatsReport),
    /// Set a login password (`password <pw>` for admin, `set guest.password <pw>` for guest,
    /// `set ro.password <pw>` for read-only).
    /// An empty value admits a blank login.
    SetPassword {
        kind: super::login::PasswordKind,
        value: Vec<u8>,
    },
    /// Store a room-server post from the node itself (`room.post <text>`)
    RoomPost(Vec<u8>),
    /// Retune the carrier frequency in kHz (`set freq <MHz>`), keeping modulation unchanged
    SetFreq(u32),
    /// Dump the ACL (`get acl`), one `perms pubkey` line each. Local links only
    GetAcl,
    /// Zero the link stats counters (`clear stats`)
    ClearStats,
    /// Upsert a region into the table, serving it (`region allowf <name>`)
    RegionAllow(Vec<u8>),
    /// Upsert a region into the table with flood forwarding disabled (`region denyf <name>`)
    RegionDeny(Vec<u8>),
    /// Drop a region from the table (`region remove <name>`)
    RegionRemove(Vec<u8>),
    /// Report one region by name (`region get <name>`): its name and whether it serves flood
    RegionGet(Vec<u8>),
    /// Report the whole region table in upstream's export format (`region`)
    RegionTree,
    /// List the region names that serve flood or that are denied (`region list allowed|denied`)
    RegionList {
        denied: bool,
    },
    /// Add a region to the table served, or enable flood forwarding on an existing entry
    /// (`region put <name>`).
    RegionPut(Vec<u8>),
    /// Upstream's `region load`/`region save`: the table is live and persisted on change, so
    /// both return OK without modifying state.
    RegionSaved,
    /// Set or clear the origin flood scope by region name (`region default <name>` / `<null>`)
    SetScope(Option<Vec<u8>>),
    /// Set or clear the home region by name (`region home <name>` / `*`)
    SetHomeRegion(Option<Vec<u8>>),
    /// Add a public hashtag channel name to the advertised list (`channel advertise <name>`)
    ChannelAdvertise(Vec<u8>),
    /// Drop a name from the advertised-channel list (`channel remove <name>`)
    ChannelRemove(Vec<u8>),
    /// List the advertised-channel names (`channel list`)
    ChannelList,
    /// Switch the front end's receive-path LNA (`set radio.fem.rxgain on|off`).
    /// Separate from [`NodeSetting`] because boards without the switch return unsupported.
    SetFemRxGain(bool),
    /// Report the firmware version string (`ver`)
    Ver,
    /// Report the board name (`board`)
    Board,
    /// Report the board's identify line, with the bootloader's BLE DFU address where known (`identify`)
    Identify,
    /// Report power supply status (`power`): battery millivolts, then whether USB, solar charger,
    /// external power, and charger are detected (`n/a` when a sense line is absent).
    Power,
    /// Power the node off (`poweroff`, `shutdown`): the host persists state and powers down
    PowerOff,
    /// Power the node off with a wake alarm, set in minutes from now (`poweroff <minutes>`)
    #[cfg(feature = "rtc-wake")]
    PowerOffFor(NonZeroU16),
    /// Set the advertised latitude (`set lat <deg>`) in 1e-6 degrees, keeping the current longitude
    SetLat(i32),
    /// Set the advertised longitude (`set lon <deg>`) in 1e-6 degrees, keeping the current latitude
    SetLon(i32),
    /// Set the telemetry mode of one class on a chat node (`set telemetry.base`, `set telemetry.loc`,
    /// `set telemetry.env`), keeping the modes of the other two classes.
    SetTelemetryMode {
        class: TelemetryClass,
        mode: TelemetryMode,
    },
    /// Copy the last sensed GPS fix into the advertised location (`gps setloc`)
    GpsSetLoc,
    /// Report whether the receiver is on and running and how old its last fix is (bare `gps`)
    GpsStatus,
    /// Report the receiver's link and solution detail for a no-fix diagnosis (`gps diag`)
    GpsDiag,
    /// Report the last fix with its age and the acquisition time so far (`gps fix`)
    GpsFix,
    /// Report the time to first fix and the runs of starts with and without one (`gps fix_stats`)
    GpsFixStats,
    /// Control the GNSS receiver hardware (`gps on|off|sync|period|firstfix|once`) via the
    /// board's control callback.
    GnssHw(crate::GnssHwCommand),
    /// Change the listen-before-talk mode, keeping the RSSI threshold unless one is given
    /// (`set lbt none|cad|rssi [dbm]`, and upstream's `set cad on|off`).
    SetLbt {
        mode: LbtMode,
        rssi_threshold: Option<i16>,
    },
    /// Enable RSSI listen-before-talk with a threshold offset in dB above the measured noise floor
    /// (upstream `set int.thresh <n>`).
    SetLbtRelative(u8),
    /// Configure ambient CAD calibration (`set cad.offset|cad.auto|cad.probe|cad.reset`)
    CadTune(CadTune),
    /// Configure or inspect repeater airtime QoS (`qos ...`)
    #[cfg(feature = "repeater")]
    Qos(mesh_qos::cli::QosCmd),
    /// Unrecognized command handled by the relay filter, passed unparsed by the engine
    Extension(String),
    /// Recognized command whose argument fails a check no [`Invalid`] form describes
    Rejected(&'static str),
    /// Recognized key whose value fails its check, replied as the composed [`Invalid`] text
    Invalid(Invalid),
    /// Recognized upstream companion radio command without a corresponding setting (`af`,
    /// `dutycycle`, `rxdelay`, `txdelay`, `direct.txdelay`, `agc.reset.interval`, `radio.rxgain`),
    /// returning [`UNSUPPORTED`]. LBT and ambient CAD calibration replace these settings.
    Unsupported,
    /// A `set` or `get` naming no key here, left to the platform layer like `Unknown`
    UnknownSetting,
    Unknown,
}

/// The reply to a line no command set recognizes
pub const UNKNOWN_COMMAND: &str = "Unknown command";
/// The reply to a `set` or `get` naming no setting
pub const UNKNOWN_SETTING: &str = "Error: unknown setting";
/// The reply to a recognized command this node has no capability for
pub const UNSUPPORTED: &str = "Error: unsupported";
/// Reply to a console command requiring hardware or a feature absent on the current board
pub const BOARD_UNSUPPORTED: &str = "Error: not supported on this board";
/// The `poweroff` reply on a node without a power-off path
pub const POWER_OFF_UNSUPPORTED: &str = "Error: this node cannot power off";
/// The `poweroff <minutes>` reply when the RTC time is not set
#[cfg(feature = "rtc-wake")]
pub const RTC_TIME_LOST: &str = "Error: real-time clock is not set. Set the clock first.";
/// The reply to a value no [`Expect`] form describes
pub const INVALID_VALUE: &str = "Error: invalid value";
/// The `ota coded` reply on a board without the Nordic Secure bootloader
pub const OTA_CODED_UNSUPPORTED: &str = "ota coded: not supported on this board";
/// The `ota coded` reply sent before the reboot into the bootloader
pub const OTA_CODED_OK: &str = "OK - rebooting with BLE Coded PHY DFU indicator";
/// The `start ota` reply on a board with neither firmware downloads nor the Nordic Secure bootloader
pub const START_OTA_UNSUPPORTED: &str = "start ota: not supported on this board";
/// The `start ota` reply sent before the reboot into the bootloader
pub const START_OTA_OK: &str = "OK - rebooting into BLE DFU";

/// The reply to a line the node CLI and the platform layer both left unrecognized
#[must_use]
pub fn unrecognized(line: &str) -> &'static str {
    match split_first(line.trim_ascii()).0 {
        "set" | "get" => UNKNOWN_SETTING,
        _ => UNKNOWN_COMMAND,
    }
}

/// Format a frame CLI reply (`CMD_RUN_CLI_COMMAND`) to match upstream's CLI output.
/// A value read with `get <key>` is formatted as `> <value>`, and an unknown or unsupported key as `??: <key>`.
/// Returns `None` for an accepted `poweroff`, which produces an empty reply and suppresses the response frame.
/// Every other reply is returned as given.
#[must_use]
pub fn frame_cli_reply(line: &str, reply: Vec<u8>) -> Option<Vec<u8>> {
    let command = parse(line);
    let power_off = match command {
        AdminCommand::PowerOff => true,
        #[cfg(feature = "rtc-wake")]
        AdminCommand::PowerOffFor(_) => true,
        _ => false,
    };
    if reply.is_empty() && power_off {
        return None;
    }
    let Some(key) = line.trim_ascii().strip_prefix("get ") else {
        return Some(reply);
    };
    if !matches!(
        command,
        AdminCommand::Get(_) | AdminCommand::UnknownSetting | AdminCommand::Unsupported
    ) {
        return Some(reply);
    }
    let no_value = [UNKNOWN_SETTING, UNSUPPORTED, BOARD_UNSUPPORTED]
        .iter()
        .any(|text| reply == text.as_bytes());
    let (lead, body) = if no_value {
        ("??: ", key.trim_ascii().as_bytes())
    } else if reply.starts_with(b"Error") {
        return Some(reply);
    } else {
        ("> ", reply.as_slice())
    };
    let mut out = Vec::with_capacity(lead.len() + body.len());
    out.extend_from_slice(lead.as_bytes());
    out.extend_from_slice(body);
    Some(out)
}

/// The values a recognized key accepts, written into its rejection at reply time
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    /// `on` or `off`
    OnOff,
    /// An integer within `lo..=hi`, with an optional unit word
    Range { lo: i32, hi: i32, unit: &'static str },
    /// Zero, or an integer within `lo..=hi`
    ZeroOrRange { lo: i32, hi: i32, unit: &'static str },
    /// An integer of at least `lo`
    AtLeast { lo: i32, unit: &'static str },
    /// One of the words the parser matches against
    OneOf(&'static [&'static str]),
    /// A fixed layout of fields, spelled out
    Form(&'static str),
    /// Nothing the forms above describe
    Value,
}

impl Expect {
    /// Whether `n` in units of `1 / scale` lies within a [`Range`](Self::Range), so a check on kHz
    /// or microdegrees uses the bounds the reply prints.
    #[must_use]
    pub fn contains(self, n: i64, scale: i64) -> bool {
        match self {
            Expect::Range { lo, hi, .. } => (i64::from(lo) * scale..=i64::from(hi) * scale).contains(&n),
            _ => false,
        }
    }
}

/// A recognized key whose value failed its check, formatted once at reply time as
/// `Error: <key> is <expectation>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Invalid {
    pub key: &'static str,
    pub expect: Expect,
}

impl Invalid {
    #[must_use]
    pub const fn new(key: &'static str, expect: Expect) -> Self {
        Invalid { key, expect }
    }
}

impl core::fmt::Display for Invalid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        fn unit(f: &mut core::fmt::Formatter<'_>, unit: &str) -> core::fmt::Result {
            if unit.is_empty() {
                return Ok(());
            }
            f.write_str(" ")?;
            f.write_str(unit)
        }
        if self.expect == Expect::Value {
            return f.write_str(INVALID_VALUE);
        }
        f.write_str("Error: ")?;
        f.write_str(self.key)?;
        f.write_str(" is ")?;
        match self.expect {
            Expect::OnOff => f.write_str("on or off"),
            Expect::Range { lo, hi, unit: u } => {
                write!(f, "{lo} to {hi}")?;
                unit(f, u)
            }
            Expect::ZeroOrRange { lo, hi, unit: u } => {
                write!(f, "0 or {lo} to {hi}")?;
                unit(f, u)
            }
            Expect::AtLeast { lo, unit: u } => {
                write!(f, "{lo} or more")?;
                unit(f, u)
            }
            Expect::OneOf(words) => {
                f.write_str("one of ")?;
                for (i, word) in words.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    f.write_str(word)?;
                }
                Ok(())
            }
            Expect::Form(form) => f.write_str(form),
            Expect::Value => Ok(()),
        }
    }
}

/// An admin or guest password past the wire login length, replied by both command sets
pub struct PasswordTooLong;

impl core::fmt::Display for PasswordTooLong {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Error: password takes at most {} characters",
            super::login::MAX_PASSWORD_LEN
        )
    }
}

/// The position of `value` in a parser's word table
#[must_use]
pub fn word_index(words: &[&str], value: &str) -> Option<usize> {
    words.iter().position(|w| *w == value)
}

/// A hop count, the cap every flood limit shares
const HOPS: Expect = Expect::Range {
    lo: 0,
    hi: 64,
    unit: "",
};
const MULTI_ACKS: Expect = Expect::Range { lo: 0, hi: 3, unit: "" };
const PATH_HASH_MODE: Expect = Expect::Range { lo: 0, hi: 2, unit: "" };
#[cfg(feature = "repeater")]
const PATH_HASH_SIZE: Expect = Expect::Range { lo: 1, hi: 3, unit: "" };
const NAME: Expect = Expect::Range {
    lo: 1,
    hi: super::companion::NODE_NAME_MAX as i32,
    unit: "bytes",
};
const FREQ: Expect = Expect::Range {
    lo: 150,
    hi: 2500,
    unit: "MHz",
};
const BW: Expect = Expect::Range {
    lo: 7,
    hi: 500,
    unit: "kHz",
};
const SF: Expect = Expect::Range {
    lo: 5,
    hi: 12,
    unit: "",
};
const CR: Expect = Expect::Range { lo: 5, hi: 8, unit: "" };
const LAT: Expect = Expect::Range {
    lo: -90,
    hi: 90,
    unit: "degrees",
};
const LON: Expect = Expect::Range {
    lo: -180,
    hi: 180,
    unit: "degrees",
};
const TX: Expect = Expect::Range {
    lo: i8::MIN as i32,
    hi: i8::MAX as i32,
    unit: "dBm",
};
const ADVERT_INTERVAL: Expect = Expect::ZeroOrRange {
    lo: super::config::LOCAL_ADVERT_INTERVAL_MIN_MINS as i32,
    hi: super::config::LOCAL_ADVERT_INTERVAL_MAX_MINS as i32,
    unit: "minutes",
};
const FLOOD_ADVERT_INTERVAL: Expect = Expect::ZeroOrRange {
    lo: super::config::SELF_ADVERT_INTERVAL_MIN_HOURS as i32,
    hi: super::config::SELF_ADVERT_INTERVAL_MAX_HOURS as i32,
    unit: "hours",
};
const KEEP_ALIVE_INTERVAL: Expect = Expect::ZeroOrRange {
    lo: super::login::KEEP_ALIVE_MIN_SECS as i32,
    hi: super::login::KEEP_ALIVE_MAX_SECS as i32,
    unit: "seconds",
};
const CLOCK_TOWER_INTERVAL: Expect = Expect::AtLeast {
    lo: super::config::CLOCK_TOWER_INTERVAL_MIN_SECS as i32,
    unit: "seconds",
};
/// The listen-before-talk threshold an `Rssi` gate accepts
pub const LBT_RSSI: Expect = Expect::Range {
    lo: super::config::LBT_RSSI_MIN_DBM as i32,
    hi: super::config::LBT_RSSI_MAX_DBM as i32,
    unit: "dBm",
};
const INT_THRESH: Expect = Expect::Range {
    lo: 0,
    hi: u8::MAX as i32,
    unit: "dB",
};
const CAD_OFFSET: Expect = Expect::Range {
    lo: 0,
    hi: CAD_OFFSET_MAX as i32,
    unit: "",
};
const CAD_PROBE: Expect = Expect::Range {
    lo: 10,
    hi: 3600,
    unit: "seconds",
};
/// Minutes until the wake alarm of `poweroff <minutes>`.
/// The alarm compares the day of the month but not the month, and its time is rounded up to a whole minute.
/// The longest wait is therefore two minutes shorter than the 28 days of February.
#[cfg(feature = "rtc-wake")]
const WAKE_MINUTES: Expect = Expect::Range {
    lo: 1,
    hi: WAKE_MINUTES_MAX as i32,
    unit: "minutes",
};
#[cfg(feature = "rtc-wake")]
const WAKE_MINUTES_MAX: u16 = 28 * 24 * 60 - 2;
/// Longest `owner.info` text in bytes, matching upstream so an owner-info reply fits one packet
const MAX_OWNER_INFO_LEN: usize = 119;
const OWNER_INFO: Expect = Expect::Form("at most 119 bytes");
const RADIO_FORM: Expect = Expect::Form("freq,bw,sf,cr");

#[cfg(feature = "repeater")]
const LOOP_DETECT_WORDS: &[&str] = &["off", "minimal", "moderate", "strict"];
const ADVERT_LOC_WORDS: &[&str] = &["none", "share", "prefs"];
/// CLI names for telemetry modes in `TELEM_MODE_*` order: deny all, allow contacts with the permission bit, allow all
const TELEMETRY_MODE_WORDS: &[&str] = &["never", "device", "always"];
const LBT_WORDS: &[&str] = &["none", "cad", "rssi"];

/// Text stats report requested by a `stats-*` command
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatsReport {
    Core,
    Packets,
    Radio,
}

/// Operator instruction for ambient CAD calibration, forwarded to the radio loop
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CadTune {
    /// Hold the detPeak offset at this value until `Auto`
    Pin(u8),
    /// Hold the offset at its current calibrated value
    Hold,
    /// Return offset control to automatic calibration
    Auto,
    /// Stop the idle probe
    ProbeOff,
    /// Run the idle probe every N seconds
    ProbeEvery(u32),
    /// Run the idle probe at the cadence derived from the modulation
    ProbeAuto,
    /// Restart the calibration window
    Reset,
}

/// Maximum detPeak offset supported by calibration and the radio loop
const CAD_OFFSET_MAX: u8 = crate::lbt::CAD_MAX_OFFSET;

/// A readable runtime parameter (`get <key>`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GetKey {
    Name,
    #[cfg(feature = "repeater")]
    Repeat,
    #[cfg(feature = "repeater")]
    LoopDetect,
    FloodMaxUnscoped,
    FloodMaxAdvert,
    /// Hop cap for every flood (`get flood.max`)
    FloodMax,
    #[cfg(feature = "repeater")]
    RepeatUnrestrictedHops,
    #[cfg(feature = "repeater")]
    RepeatRestrictPathHashSize,
    PathHashMode,
    MultiAcks,
    ManualAdd,
    OwnerInfo,
    Role,
    PublicKey,
    LocalAdvertInterval,
    SelfAdvertInterval,
    /// Whether this node serves time requests (`get clock.tower`)
    ClockTower,
    /// Seconds between outbound time requests from this node (`get clock.tower.interval`)
    ClockTowerInterval,
    /// Whether a room admits a no-password login as a read-only guest (`get allow.read.only`)
    AllowReadOnly,
    /// Keep-alive interval in seconds suggested to room clients, `0` when off (`get room.keepalive`)
    KeepAliveInterval,
    /// Whether a connected app may replace this node's private key (`get key.import`)
    KeyImport,
    /// The guest password, empty when unset (`get guest.password`)
    GuestPassword,
    /// The read-only password, empty when unset (`get ro.password`)
    RoPassword,
    FemRxGain,
    /// Advertised latitude in decimal degrees (`get lat`)
    Lat,
    /// Advertised longitude in decimal degrees (`get lon`)
    Lon,
    /// The advertised-location sharing policy as `none`/`share`/`prefs` (`get advert.loc`, and
    /// the compatibility spelling `gps advert`).
    AdvertLocPolicy,
    /// The telemetry mode of one class as `never`/`device`/`always` (`get telemetry.base`, `get telemetry.loc`,
    /// `get telemetry.env`).
    TelemetryMode(TelemetryClass),
    /// Radio centre frequency in MHz (`get freq`)
    Freq,
    /// Radio modulation as `freq-MHz,bw-kHz,sf,cr` (`get radio`)
    Radio,
    /// Transmit power in dBm (`get tx`)
    TxPower,
    /// The origin default flood scope's region name, or `<null>` when unscoped (`region default`)
    DefaultScope,
    /// The home region's name, or `*` when unset (`region home`)
    HomeRegion,
    /// The listen-before-talk mode and RSSI threshold as `<mode> <dbm> dBm` (`get lbt`)
    Lbt,
    /// The RSSI threshold's height above the noise floor in dB (upstream's `get int.thresh`)
    IntThresh,
    /// The ambient CAD calibration and the channel busy-probe counts on one line (`get cad`)
    Cad,
}

#[must_use]
pub fn parse(line: &str) -> AdminCommand {
    let line = line.trim_ascii();
    let (cmd, rest) = split_first(line);
    match cmd {
        "reboot" => AdminCommand::Reboot,
        "clkreboot" => AdminCommand::ClockResetReboot,
        "ota" if rest.trim_ascii() == "coded" => AdminCommand::OtaCoded,
        "start" if rest.trim_ascii() == "ota" => AdminCommand::StartOta,
        "stats-core" => AdminCommand::Stats(StatsReport::Core),
        "stats-packets" => AdminCommand::Stats(StatsReport::Packets),
        "stats-radio" => AdminCommand::Stats(StatsReport::Radio),
        // The rest of the line is the password and may contain spaces.
        // A bare `password` is rejected so an empty command cannot accidentally admit blank admin logins.
        "password" if !rest.trim_ascii().is_empty() => AdminCommand::SetPassword {
            kind: super::login::PasswordKind::Admin,
            value: rest.trim_ascii().as_bytes().to_vec(),
        },
        "room.post" => match rest.trim_ascii() {
            "" => AdminCommand::Rejected("Error: empty message"),
            text => AdminCommand::RoomPost(text.as_bytes().to_vec()),
        },
        "poweroff" | "shutdown" => parse_power_off(rest.trim_ascii()),
        "power" => AdminCommand::Power,
        "clear" if rest.trim_ascii() == "stats" => AdminCommand::ClearStats,
        "ver" => AdminCommand::Ver,
        "board" => AdminCommand::Board,
        "identify" => AdminCommand::Identify,
        "advert" => AdminCommand::Advert { zero_hop: false },
        "advert.zerohop" => AdminCommand::Advert { zero_hop: true },
        "discover.neighbors" | "discover" => AdminCommand::DiscoverNeighbours,
        "neighbors" | "neighbours" => AdminCommand::Neighbours,
        // An empty prefix matches every neighbour, so a bare `neighbor.remove` clears the table as upstream does
        "neighbor.remove" | "neighbour.remove" => match rest.trim_ascii() {
            "" => AdminCommand::NeighbourRemove(Vec::new()),
            hex => crate::hex::decode(hex).map_or(AdminCommand::Rejected(BAD_PUBKEY), AdminCommand::NeighbourRemove),
        },
        "contact.timesource" => parse_contact_timesource(rest.trim_ascii()),
        "clock" => match rest.trim_ascii() {
            "sync" => AdminCommand::SyncClock,
            // Intentional divergence: upstream replies with the time to any `clock` line, and these reach the console
            "rate" | "calibrate" | "beacon" | "beacon on" | "beacon off" => AdminCommand::Unknown,
            _ => AdminCommand::GetClock,
        },
        "time" => parse_u32(rest.trim_ascii()).map_or(AdminCommand::Unknown, AdminCommand::SetClock),
        "setperm" => parse_setperm(rest),
        "region" => parse_region(rest.trim_ascii()),
        "channel" => parse_channel(rest.trim_ascii()),
        #[cfg(feature = "repeater")]
        "qos" => AdminCommand::Qos(mesh_qos::cli::parse(rest.trim_ascii())),
        // `gnss` is the correct term, and `gps` upstream's spelling of the same family
        "gps" | "gnss" => parse_gps(rest.trim_ascii()),
        "get" => parse_get(rest.trim_ascii()),
        "set" => {
            let (param, value) = split_first(rest);
            parse_set(param, value.trim_ascii())
        }
        _ => AdminCommand::Unknown,
    }
}

/// Parse the optional minutes argument of `poweroff`.
/// Intentional divergence: upstream ignores the argument.
fn parse_power_off(minutes: &str) -> AdminCommand {
    if minutes.is_empty() {
        return AdminCommand::PowerOff;
    }
    #[cfg(feature = "rtc-wake")]
    let command = parse_u32(minutes)
        .and_then(|minutes| u16::try_from(minutes).ok())
        .filter(|&minutes| minutes <= WAKE_MINUTES_MAX)
        .and_then(NonZeroU16::new)
        .map_or(
            AdminCommand::Invalid(Invalid::new("poweroff", WAKE_MINUTES)),
            AdminCommand::PowerOffFor,
        );
    #[cfg(not(feature = "rtc-wake"))]
    let command = AdminCommand::Rejected(BOARD_UNSUPPORTED);
    command
}

/// Split the optional 3-char correlation prefix from a companion CLI line (a line over 4 bytes with `|` at byte 2).
/// Stripped before dispatch and prepended to the reply (e.g., `xx|Unknown command`).
#[must_use]
pub fn split_reply_prefix(line: &str) -> (&str, &str) {
    let line = line.trim_start_matches(' ');
    let bytes = line.as_bytes();
    if bytes.len() > 4 && bytes[2] == b'|' {
        line.split_at_checked(3).unwrap_or(("", line))
    } else {
        ("", line)
    }
}

/// Split `reply` into `RESP_CODE_CLI_REPLY` frame payloads, each prefixed with `prefix` and bounded to one frame.
/// A multi-frame reply breaks after the last newline that fits, or on a UTF-8 character boundary when a single line
/// exceeds the frame budget.
/// Every frame except the last replaces `|` in the prefix with `+`, allowing the host to concatenate frame bodies until
/// the terminating `|` frame.
#[must_use]
pub fn split_cli_reply(prefix: &[u8], reply: &[u8]) -> Vec<Vec<u8>> {
    // One opcode byte precedes the text in each frame
    let budget = (super::companion::MAX_FRAME_SIZE - 1).saturating_sub(prefix.len());
    let more: Vec<u8> = match prefix {
        [a, b, b'|'] => alloc::vec![*a, *b, b'+'],
        _ => prefix.to_vec(),
    };
    let frame = |lead: &[u8], body: &[u8]| {
        let mut text = Vec::with_capacity(lead.len() + body.len());
        text.extend_from_slice(lead);
        text.extend_from_slice(body);
        text
    };
    let mut frames = Vec::new();
    let mut rest = reply;
    while rest.len() > budget {
        let cut = match rest[..budget].iter().rposition(|&b| b == b'\n') {
            // Keep the newline with its line so concatenating bodies restores the reply
            Some(at) => at + 1,
            // Back off any UTF-8 continuation bytes so no character is split across two frames
            None => (1..=budget)
                .rev()
                .find(|&at| rest.get(at).is_none_or(|&b| b & 0xC0 != 0x80))
                .unwrap_or(budget),
        };
        frames.push(frame(&more, &rest[..cut]));
        rest = &rest[cut..];
    }
    frames.push(frame(prefix, rest));
    frames
}

/// Split `s` into its first whitespace-delimited token and the untrimmed remainder
fn split_first(s: &str) -> (&str, &str) {
    match s.split_once(|c: char| c.is_ascii_whitespace()) {
        Some((head, tail)) => (head, tail),
        None => (s, ""),
    }
}

fn parse_set(param: &str, value: &str) -> AdminCommand {
    // Handled separately from `NodeSetting` so boards without the switch return unsupported
    if param == "radio.fem.rxgain" {
        return parse_on_off(value).map_or(
            AdminCommand::Invalid(Invalid::new("radio.fem.rxgain", Expect::OnOff)),
            AdminCommand::SetFemRxGain,
        );
    }
    // An upstream radio command with no corresponding setting returns unsupported, not unknown
    if is_unsupported_radio_word(param) {
        return AdminCommand::Unsupported;
    }
    if param == "lbt" {
        return parse_lbt(value);
    }
    if let Some(cmd) = parse_cad(param, value) {
        return cmd;
    }
    // The carrier alone, under the companion band, with the modulation unchanged
    if param == "freq" {
        return match parse_mhz_to_khz(value) {
            Some(khz) if FREQ.contains(i64::from(khz), 1000) => AdminCommand::SetFreq(khz),
            _ => AdminCommand::Invalid(Invalid::new("freq", FREQ)),
        };
    }
    // The rest of the line is the password, an empty one admitting blank logins
    let kind = match param {
        "guest.password" => Some(super::login::PasswordKind::Guest),
        "ro.password" => Some(super::login::PasswordKind::ReadOnly),
        _ => None,
    };
    if let Some(kind) = kind {
        return AdminCommand::SetPassword {
            kind,
            value: value.as_bytes().to_vec(),
        };
    }
    // Latitude and longitude are stored as one pair, so each sets its half and keeps the other
    if param == "lat" {
        return parse_deg_to_micro(value)
            .filter(|&micro| LAT.contains(i64::from(micro), 1_000_000))
            .map_or(AdminCommand::Invalid(Invalid::new("lat", LAT)), AdminCommand::SetLat);
    }
    if param == "lon" {
        return parse_deg_to_micro(value)
            .filter(|&micro| LON.contains(i64::from(micro), 1_000_000))
            .map_or(AdminCommand::Invalid(Invalid::new("lon", LON)), AdminCommand::SetLon);
    }
    if param == "owner.info" {
        // `|` separates lines on the CLI and is stored as a newline
        return if value.len() <= MAX_OWNER_INFO_LEN {
            AdminCommand::Set(NodeSetting::OwnerInfo(value.replace('|', "\n").into_bytes()))
        } else {
            AdminCommand::Invalid(Invalid::new("owner.info", OWNER_INFO))
        };
    }
    // The three telemetry modes are stored as one byte, so each key sets its class and keeps the other two
    if let Some((key, class)) = telemetry_class(param) {
        return parse_telemetry_mode(value).map_or(
            AdminCommand::Invalid(Invalid::new(key, Expect::OneOf(TELEMETRY_MODE_WORDS))),
            |mode| AdminCommand::SetTelemetryMode { class, mode },
        );
    }
    // freq MHz, bandwidth kHz, SF and CR, retuning the live RadioParams
    if param == "radio" {
        return match parse_radio_params(value) {
            Ok(setting) => AdminCommand::Set(setting),
            Err(invalid) => AdminCommand::Invalid(invalid),
        };
    }
    // A recognized key returns its valid values when the value fails to parse or is out of bounds
    let (key, expect, setting): (&'static str, Expect, Option<NodeSetting>) = match param {
        "name" => ("name", NAME, parse_name(value).map(NodeSetting::Name)),
        #[cfg(feature = "repeater")]
        "repeat" => ("repeat", Expect::OnOff, parse_on_off(value).map(NodeSetting::Repeat)),
        "manual.add" => (
            "manual.add",
            Expect::OnOff,
            parse_on_off(value).map(NodeSetting::ManualAdd),
        ),
        #[cfg(feature = "repeater")]
        "loop.detect" => (
            "loop.detect",
            Expect::OneOf(LOOP_DETECT_WORDS),
            word_index(LOOP_DETECT_WORDS, value)
                .and_then(|i| {
                    [
                        LoopDetect::Off,
                        LoopDetect::Minimal,
                        LoopDetect::Moderate,
                        LoopDetect::Strict,
                    ]
                    .get(i)
                    .copied()
                })
                .map(NodeSetting::LoopDetect),
        ),
        "flood.max.unscoped" => (
            "flood.max.unscoped",
            HOPS,
            parse_u8_in(value, HOPS).map(NodeSetting::FloodMaxUnscoped),
        ),
        "flood.max.advert" => (
            "flood.max.advert",
            HOPS,
            parse_u8_in(value, HOPS).map(NodeSetting::FloodMaxAdvert),
        ),
        "flood.max" => ("flood.max", HOPS, parse_u8_in(value, HOPS).map(NodeSetting::FloodMax)),
        "allow.read.only" => (
            "allow.read.only",
            Expect::OnOff,
            parse_on_off(value).map(NodeSetting::AllowReadOnly),
        ),
        "room.keepalive" => (
            "room.keepalive",
            KEEP_ALIVE_INTERVAL,
            zero_or_in(value, KEEP_ALIVE_INTERVAL)
                .and_then(|secs| u16::try_from(secs.unwrap_or(0)).ok())
                .map(NodeSetting::KeepAliveInterval),
        ),
        "key.import" => (
            "key.import",
            Expect::OnOff,
            parse_on_off(value).map(NodeSetting::KeyImport),
        ),
        #[cfg(feature = "repeater")]
        "repeat.unrestricted.hops" => (
            "repeat.unrestricted.hops",
            HOPS,
            parse_u8_in(value, HOPS).map(NodeSetting::RepeatUnrestrictedHops),
        ),
        #[cfg(feature = "repeater")]
        "repeat.restrict.path.hash.size" => (
            "repeat.restrict.path.hash.size",
            PATH_HASH_SIZE,
            parse_u8_in(value, PATH_HASH_SIZE).map(NodeSetting::RepeatRestrictPathHashSize),
        ),
        "multi.acks" => (
            "multi.acks",
            MULTI_ACKS,
            parse_u8_in(value, MULTI_ACKS).map(NodeSetting::MultiAcks),
        ),
        "path.hash.mode" => (
            "path.hash.mode",
            PATH_HASH_MODE,
            parse_path_hash_mode(value).map(NodeSetting::PathHashMode),
        ),
        "advert.loc" => (
            "advert.loc",
            Expect::OneOf(ADVERT_LOC_WORDS),
            parse_advert_loc(value).map(NodeSetting::AdvertLocPolicy),
        ),
        "advert.interval" => (
            "advert.interval",
            ADVERT_INTERVAL,
            zero_or_in(value, ADVERT_INTERVAL)
                .map(|mins| NodeSetting::LocalAdvertInterval(mins.map(|m| u64::from(m) * 60 * 1000))),
        ),
        "flood.advert.interval" => (
            "flood.advert.interval",
            FLOOD_ADVERT_INTERVAL,
            zero_or_in(value, FLOOD_ADVERT_INTERVAL)
                .map(|hours| NodeSetting::SelfAdvertInterval(hours.map(|h| u64::from(h) * 60 * 60 * 1000))),
        ),
        // Radio TX power limits are validated when applied
        "tx" => ("tx", TX, value.parse::<i8>().ok().map(NodeSetting::TxPower)),
        "clock.tower" => (
            "clock.tower",
            Expect::OnOff,
            parse_on_off(value).map(NodeSetting::ClockTower),
        ),
        "clock.tower.interval" => (
            "clock.tower.interval",
            CLOCK_TOWER_INTERVAL,
            parse_u32(value)
                .filter(|&secs| secs >= super::config::CLOCK_TOWER_INTERVAL_MIN_SECS)
                .map(NodeSetting::ClockTowerInterval),
        ),
        _ => return AdminCommand::UnknownSetting,
    };
    setting.map_or(AdminCommand::Invalid(Invalid::new(key, expect)), AdminCommand::Set)
}

/// A decimal `u8` within the bounds of a [`Expect::Range`]
fn parse_u8_in(value: &str, expect: Expect) -> Option<u8> {
    parse_u8(value).filter(|&n| expect.contains(i64::from(n), 1))
}

/// Zero as `None`, or a decimal within the bounds of an [`Expect::ZeroOrRange`]
fn zero_or_in(value: &str, expect: Expect) -> Option<Option<u32>> {
    let Expect::ZeroOrRange { lo, hi, unit } = expect else {
        return None;
    };
    let n = parse_u32(value)?;
    if n == 0 {
        return Some(None);
    }
    Expect::Range { lo, hi, unit }
        .contains(i64::from(n), 1)
        .then_some(Some(n))
}

/// `contact.timesource <hex-prefix> on|off`: the public-key prefix of the contact to use, or stop
/// using, for this node's time requests.
fn parse_contact_timesource(rest: &str) -> AdminCommand {
    let (prefix, value) = split_first(rest);
    match (crate::hex::decode(prefix), parse_on_off(value.trim_ascii())) {
        (Some(prefix), Some(on)) => AdminCommand::ContactTimeSource { prefix, on },
        _ => AdminCommand::Unknown,
    }
}

/// `set radio <freq-MHz>,<bw-kHz>,<sf>,<cr>`: four numbers validated to the companion band, comma- or space-separated,
/// decimal MHz and kHz parsed with integer math.
/// A malformed line names the layout and an out-of-range field names its own bounds.
fn parse_radio_params(value: &str) -> Result<NodeSetting, Invalid> {
    let form = Invalid::new("radio", RADIO_FORM);
    let mut parts = value
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|s| !s.is_empty());
    let mut part = || parts.next().ok_or(form);
    let (freq, bw, sf, cr) = (part()?, part()?, part()?, part()?);
    let freq_khz = parse_mhz_to_khz(freq).ok_or(form)?;
    let bandwidth_khz = parse_bw_khz(bw).ok_or(form)?;
    let spreading_factor = parse_u8(sf).ok_or(form)?;
    let coding_rate = parse_u8(cr).ok_or(form)?;
    for (key, expect, n, scale) in [
        ("freq", FREQ, i64::from(freq_khz), 1000),
        ("bw", BW, i64::from(bandwidth_khz), 1),
        ("sf", SF, i64::from(spreading_factor), 1),
        ("cr", CR, i64::from(coding_rate), 1),
    ] {
        if !expect.contains(n, scale) {
            return Err(Invalid::new(key, expect));
        }
    }
    Ok(NodeSetting::RadioParams {
        freq_khz,
        spreading_factor,
        bandwidth_khz,
        coding_rate,
    })
}

/// Parse a decimal-MHz string (`869.525`) to integer kHz (three fractional digits, no float)
fn parse_mhz_to_khz(s: &str) -> Option<u32> {
    let (int_part, frac_part) = s.split_once('.').unwrap_or((s, ""));
    let mhz = parse_u32(int_part)?;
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
    mhz.checked_mul(1000)?.checked_add(frac)
}

/// Parse a kHz bandwidth string to integer kHz, truncating any fractional part to match nominal
/// bandwidth labels (`62` for 62.5 kHz).
fn parse_bw_khz(s: &str) -> Option<u32> {
    parse_u32(s.split_once('.').map_or(s, |(i, _)| i))
}

/// Parse a signed decimal-degree string (`51.5`, `-122.06`) to 1e-6 degrees (microdegrees) with six
/// fractional digits and no float parsing. Returns `None` on non-digits or `i32` overflow.
fn parse_deg_to_micro(s: &str) -> Option<i32> {
    let (neg, s) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let (int_part, frac_part) = s.split_once('.').unwrap_or((s, ""));
    let deg = if int_part.is_empty() {
        0
    } else {
        i64::from(parse_u32(int_part)?)
    };
    let mut frac = 0i64;
    let mut digits = 0;
    for c in frac_part.chars() {
        if digits == 6 {
            break;
        }
        frac = frac * 10 + i64::from(c.to_digit(10)?);
        digits += 1;
    }
    for _ in digits..6 {
        frac *= 10;
    }
    let micro = deg.checked_mul(1_000_000)?.checked_add(frac)?;
    i32::try_from(if neg { -micro } else { micro }).ok()
}

/// Whether `word` is an upstream radio command with no corresponding setting.
/// Both `get` and `set` return `Error: unsupported`.
fn is_unsupported_radio_word(word: &str) -> bool {
    matches!(
        word,
        "af" | "dutycycle"
            | "rxdelay"
            | "txdelay"
            | "direct.txdelay"
            | "agc.reset.interval"
            | "radio.rxgain"
            | "extra.sf"
    )
}

/// `set lbt none|cad|rssi [dbm]`: the mode plus an optional dBm threshold, else the current one
fn parse_lbt(value: &str) -> AdminCommand {
    let (mode, dbm) = split_first(value);
    let Some(mode) = parse_lbt_mode(mode) else {
        return AdminCommand::Invalid(Invalid::new("lbt", Expect::OneOf(LBT_WORDS)));
    };
    let rssi_threshold = match dbm.trim_ascii() {
        "" => None,
        dbm => match dbm.parse::<i16>() {
            Ok(dbm) => Some(dbm),
            Err(_) => return AdminCommand::Invalid(Invalid::new("rssi", LBT_RSSI)),
        },
    };
    AdminCommand::SetLbt { mode, rssi_threshold }
}

/// A listen-before-talk mode word, `off` also read as `none`
fn parse_lbt_mode(word: &str) -> Option<LbtMode> {
    let word = if word == "off" { "none" } else { word };
    word_index(LBT_WORDS, word).and_then(|i| [LbtMode::None, LbtMode::Cad, LbtMode::Rssi].get(i).copied())
}

/// The `cad.*` family plus upstream `cad`/`int.thresh` mapped onto listen-before-talk
fn parse_cad(param: &str, value: &str) -> Option<AdminCommand> {
    Some(match param {
        // Upstream's on/off is the Cad mode against none, the threshold left as it is
        "cad" => match parse_on_off(value) {
            Some(on) => AdminCommand::SetLbt {
                mode: if on { LbtMode::Cad } else { LbtMode::None },
                rssi_threshold: None,
            },
            None => AdminCommand::Invalid(Invalid::new("cad", Expect::OnOff)),
        },
        "int.thresh" => parse_u8(value).map_or(
            AdminCommand::Invalid(Invalid::new("int.thresh", INT_THRESH)),
            AdminCommand::SetLbtRelative,
        ),
        "cad.offset" => match parse_u8_in(value, CAD_OFFSET) {
            Some(offset) => AdminCommand::CadTune(CadTune::Pin(offset)),
            None => AdminCommand::Invalid(Invalid::new("cad.offset", CAD_OFFSET)),
        },
        "cad.auto" => match parse_on_off(value) {
            Some(true) => AdminCommand::CadTune(CadTune::Auto),
            Some(false) => AdminCommand::CadTune(CadTune::Hold),
            None => AdminCommand::Invalid(Invalid::new("cad.auto", Expect::OnOff)),
        },
        "cad.probe" => match value {
            "off" => AdminCommand::CadTune(CadTune::ProbeOff),
            "auto" => AdminCommand::CadTune(CadTune::ProbeAuto),
            secs => match parse_u32(secs) {
                Some(secs) if CAD_PROBE.contains(i64::from(secs), 1) => {
                    AdminCommand::CadTune(CadTune::ProbeEvery(secs))
                }
                _ => AdminCommand::Invalid(Invalid::new("cad.probe", CAD_PROBE)),
            },
        },
        "cad.reset" => AdminCommand::CadTune(CadTune::Reset),
        _ => return None,
    })
}

fn parse_get(param: &str) -> AdminCommand {
    let (head, rest) = split_first(param);
    if head == "config" {
        // A non-numeric cursor reads as 0, so `get config` and `get config <garbage>` start over
        return AdminCommand::GetConfig {
            start: rest.trim_ascii().parse::<usize>().unwrap_or(0),
        };
    }
    if param == "acl" {
        return AdminCommand::GetAcl;
    }
    let key = match param {
        "name" => GetKey::Name,
        #[cfg(feature = "repeater")]
        "repeat" => GetKey::Repeat,
        #[cfg(feature = "repeater")]
        "loop.detect" => GetKey::LoopDetect,
        "flood.max.unscoped" => GetKey::FloodMaxUnscoped,
        "flood.max.advert" => GetKey::FloodMaxAdvert,
        "flood.max" => GetKey::FloodMax,
        "allow.read.only" => GetKey::AllowReadOnly,
        "room.keepalive" => GetKey::KeepAliveInterval,
        "key.import" => GetKey::KeyImport,
        "guest.password" => GetKey::GuestPassword,
        "ro.password" => GetKey::RoPassword,
        #[cfg(feature = "repeater")]
        "repeat.unrestricted.hops" => GetKey::RepeatUnrestrictedHops,
        #[cfg(feature = "repeater")]
        "repeat.restrict.path.hash.size" => GetKey::RepeatRestrictPathHashSize,
        "path.hash.mode" => GetKey::PathHashMode,
        "multi.acks" => GetKey::MultiAcks,
        "manual.add" => GetKey::ManualAdd,
        "owner.info" => GetKey::OwnerInfo,
        "role" => GetKey::Role,
        "public.key" => GetKey::PublicKey,
        "advert.interval" => GetKey::LocalAdvertInterval,
        "flood.advert.interval" => GetKey::SelfAdvertInterval,
        "advert.loc" => GetKey::AdvertLocPolicy,
        "clock.tower" => GetKey::ClockTower,
        "clock.tower.interval" => GetKey::ClockTowerInterval,
        "radio.fem.rxgain" => GetKey::FemRxGain,
        "lat" => GetKey::Lat,
        "lon" => GetKey::Lon,
        "freq" => GetKey::Freq,
        "radio" => GetKey::Radio,
        "tx" => GetKey::TxPower,
        "lbt" => GetKey::Lbt,
        "int.thresh" => GetKey::IntThresh,
        "cad" => GetKey::Cad,
        _ if is_unsupported_radio_word(param) => return AdminCommand::Unsupported,
        _ => match telemetry_class(param) {
            Some((_, class)) => GetKey::TelemetryMode(class),
            None => return AdminCommand::UnknownSetting,
        },
    };
    AdminCommand::Get(key)
}

/// Parse `gps`/`gnss` subcommands: bare status, `diag`, `fix`, `fix_stats`, `setloc`, and `advert [none|share|prefs]`
/// (alias for `get`/`set advert.loc`).
/// Hardware subcommands (`on`/`off`/`sync`/`period`/`firstfix`/`once`) are delegated to the board control callback.
fn parse_gps(rest: &str) -> AdminCommand {
    if let Some(command) = parse_gnss_hw(rest) {
        return AdminCommand::GnssHw(command);
    }
    let (sub, arg) = split_first(rest);
    match sub {
        "" => AdminCommand::GpsStatus,
        "diag" if arg.trim_ascii().is_empty() => AdminCommand::GpsDiag,
        "fix" if arg.trim_ascii().is_empty() => AdminCommand::GpsFix,
        "fix_stats" if arg.trim_ascii().is_empty() => AdminCommand::GpsFixStats,
        // Copy the last sensed fix into the advertised location
        "setloc" => AdminCommand::GpsSetLoc,
        "advert" => match arg.trim_ascii() {
            "" => AdminCommand::Get(GetKey::AdvertLocPolicy),
            value => parse_advert_loc(value).map_or(
                AdminCommand::Invalid(Invalid::new("gps advert", Expect::OneOf(ADVERT_LOC_WORDS))),
                |policy| AdminCommand::Set(NodeSetting::AdvertLocPolicy(policy)),
            ),
        },
        _ => AdminCommand::Unknown,
    }
}

/// Parse GNSS receiver hardware subcommands from the remainder of a `gps`/`gnss` line, returning
/// `None` for other subcommands. Shared with the firmware console.
#[must_use]
pub fn parse_gnss_hw(rest: &str) -> Option<crate::GnssHwCommand> {
    use crate::{GnssDuration, GnssHwCommand};
    let (sub, arg) = split_first(rest.trim_ascii());
    let arg = arg.trim_ascii();
    let duration = || match arg {
        "" => GnssDuration::Read,
        value => parse_duration(value).map_or(GnssDuration::Invalid, GnssDuration::Set),
    };
    Some(match sub {
        "on" => GnssHwCommand::On,
        "off" => GnssHwCommand::Off,
        "sync" => GnssHwCommand::Sync,
        "period" => GnssHwCommand::Period(duration()),
        "firstfix" => GnssHwCommand::FirstFix(duration()),
        "once" if arg.is_empty() => GnssHwCommand::Once { sync: false },
        "once" if arg == "-s" => GnssHwCommand::Once { sync: true },
        _ => return None,
    })
}

/// Parse `<n>[s|m|h|d]` into seconds (defaulting to seconds), rejecting values that overflow `u32`
fn parse_duration(value: &str) -> Option<u32> {
    let (digits, unit) = match value.as_bytes().last()? {
        b's' => (value.get(..value.len() - 1)?, 1),
        b'm' => (value.get(..value.len() - 1)?, 60),
        b'h' => (value.get(..value.len() - 1)?, 60 * 60),
        b'd' => (value.get(..value.len() - 1)?, 24 * 60 * 60),
        _ => (value, 1),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    parse_u32(digits)?.checked_mul(unit)
}

/// An advertised-location policy word, the three upstream defines
fn parse_advert_loc(value: &str) -> Option<AdvertLocPolicy> {
    word_index(ADVERT_LOC_WORDS, value).and_then(|i| {
        [AdvertLocPolicy::None, AdvertLocPolicy::Share, AdvertLocPolicy::Prefs]
            .get(i)
            .copied()
    })
}

/// Map a `telemetry.*` setting name to its canonical key and [`TelemetryClass`]
fn telemetry_class(param: &str) -> Option<(&'static str, TelemetryClass)> {
    Some(match param {
        "telemetry.base" => ("telemetry.base", TelemetryClass::Base),
        "telemetry.loc" => ("telemetry.loc", TelemetryClass::Location),
        "telemetry.env" => ("telemetry.env", TelemetryClass::Environment),
        _ => return None,
    })
}

/// Parse a CLI mode word from [`TELEMETRY_MODE_WORDS`] into a [`TelemetryMode`]
fn parse_telemetry_mode(value: &str) -> Option<TelemetryMode> {
    word_index(TELEMETRY_MODE_WORDS, value).and_then(|i| {
        [TelemetryMode::Deny, TelemetryMode::AllowFlags, TelemetryMode::AllowAll]
            .get(i)
            .copied()
    })
}

/// Reply to a public key or key prefix that is not hex of the required command length
const BAD_PUBKEY: &str = "Error: bad pubkey";

/// `setperm <pubkey-hex> <0-255>`: the full 32-byte pubkey (64 hex chars) and the permission byte, which is the 2-bit
/// role plus 64 for low priority alerts and 128 for high priority alerts.
/// The ACL keys on the full pubkey, so a prefix is rejected here.
fn parse_setperm(rest: &str) -> AdminCommand {
    let (key_hex, perm_str) = split_first(rest.trim_ascii());
    let Some(key) = crate::hex::decode(key_hex).and_then(|k| <[u8; 32]>::try_from(k).ok()) else {
        return AdminCommand::Rejected(BAD_PUBKEY);
    };
    match parse_u8(perm_str.trim_ascii()) {
        Some(perms) => AdminCommand::SetPerm { key, perms },
        None => AdminCommand::Rejected("Error: bad params"),
    }
}

/// `region put <name> [*]` / `region allowf <name>` / `region denyf <name>` / `region remove <name>`, and the origin
/// flood scope as `region default [name]` (bare reads it, `<null>`/`none`/`off` clears it, and a name sets it).
/// The home region as `region home [name]` (bare reads it, `*` clears it, and a name sets it).
/// `region load` and `region save` return OK because the table is live.
fn parse_region(rest: &str) -> AdminCommand {
    let (sub, name) = split_first(rest);
    let name = name.trim_ascii();
    if sub.is_empty() {
        return AdminCommand::RegionTree;
    }
    if sub == "default" {
        return match name {
            "" => AdminCommand::Get(GetKey::DefaultScope),
            "<null>" | "none" | "off" => AdminCommand::SetScope(None),
            n => AdminCommand::SetScope(Some(n.as_bytes().to_vec())),
        };
    }
    // Upstream's wildcard `*` is region id 0, which also means unset
    if sub == "home" {
        return match name {
            "" => AdminCommand::Get(GetKey::HomeRegion),
            "*" => AdminCommand::SetHomeRegion(None),
            n => AdminCommand::SetHomeRegion(Some(n.as_bytes().to_vec())),
        };
    }
    // `list allowed|denied` filters the table by serving flag
    if sub == "list" {
        return match name {
            "allowed" => AdminCommand::RegionList { denied: false },
            "denied" => AdminCommand::RegionList { denied: true },
            _ => AdminCommand::Rejected("Error: use allowed or denied"),
        };
    }
    // Upstream file verbs: the table is live and persisted on change, so both are no-ops
    if sub == "load" || sub == "save" {
        return AdminCommand::RegionSaved;
    }
    if name.is_empty() {
        return AdminCommand::Unknown;
    }
    match sub {
        // `put <name> [parent]`: the table is flat, so only the wildcard root is a known parent
        "put" => match split_first(name) {
            (region, parent) if matches!(parent.trim_ascii(), "" | "*") => {
                AdminCommand::RegionPut(region.as_bytes().to_vec())
            }
            _ => AdminCommand::Rejected("Error: unknown parent"),
        },
        "allowf" => AdminCommand::RegionAllow(name.as_bytes().to_vec()),
        "denyf" => AdminCommand::RegionDeny(name.as_bytes().to_vec()),
        "remove" => AdminCommand::RegionRemove(name.as_bytes().to_vec()),
        "get" => AdminCommand::RegionGet(name.as_bytes().to_vec()),
        _ => AdminCommand::Unknown,
    }
}

/// `channel advertise <name>` / `channel remove <name>` / `channel list`: the repeater's
/// advertised public hashtag-channel list, served in reply to `ANON_REQ_TYPE_CHANNELS` queries.
fn parse_channel(rest: &str) -> AdminCommand {
    let (sub, name) = split_first(rest);
    let name = name.trim_ascii();
    if sub == "list" {
        return AdminCommand::ChannelList;
    }
    if name.is_empty() {
        return AdminCommand::Unknown;
    }
    match sub {
        "advertise" if is_hashtag_channel_name(name.as_bytes()) => {
            AdminCommand::ChannelAdvertise(name.as_bytes().to_vec())
        }
        "advertise" => AdminCommand::Rejected("Error: name must start with # and not #$"),
        "remove" => AdminCommand::ChannelRemove(name.as_bytes().to_vec()),
        _ => AdminCommand::Unknown,
    }
}

pub fn parse_on_off(value: &str) -> Option<bool> {
    match value {
        "on" => Some(true),
        "off" => Some(false),
        _ => None,
    }
}

pub fn parse_path_hash_mode(value: &str) -> Option<u8> {
    parse_u8(value).filter(|&n| n <= 2)
}

pub fn parse_name(value: &str) -> Option<Vec<u8>> {
    if value.is_empty() || value.len() > super::companion::NODE_NAME_MAX {
        None
    } else {
        Some(value.as_bytes().to_vec())
    }
}

#[cfg(test)]
mod tests;
