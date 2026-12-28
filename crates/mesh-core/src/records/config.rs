//! The config store's per-setting records and the timezone state rebuilt from them

use super::*;

use core::num::NonZeroU32;

use crate::proto::meshcore::routing::LoopDetect;
use crate::proto::meshcore::{AdvertLocPolicy, DevicePin, NodeSetting, TelemetryModes, transport};
use crate::tz::{TZ_RULE_MAX, TzRule, TzSource};

/// Key of a setting in the config store, a stable byte independent of `NodeSetting` discriminants
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, RecordDecode)]
#[cbor(index_only)]
#[repr(u8)]
pub enum ConfigKey {
    #[n(0)]
    Name,
    #[n(1)]
    PathHashMode,
    #[n(2)]
    MultiAcks,
    #[n(3)]
    ManualAdd,
    #[n(4)]
    AutoAdd,
    #[n(5)]
    OriginScope,
    #[n(6)]
    Repeat,
    #[n(7)]
    LoopDetect,
    #[n(8)]
    FloodMaxUnscoped,
    #[n(9)]
    FloodMaxAdvert,
    #[n(10)]
    RepeatUnrestrictedHops,
    #[n(11)]
    RepeatRestrictPathHashSize,
    #[n(12)]
    OwnerInfo,
    #[n(13)]
    RegionKeys,
    #[n(14)]
    RadioParams,
    #[n(15)]
    TxPower,
    #[n(16)]
    AdvertLocation,
    #[n(17)]
    AdvertLocPolicy,
    // Byte 18 is reserved, so the next key specifies an explicit discriminant
    #[n(19)]
    Lbt = 19,
    #[n(20)]
    LocalAdvertInterval,
    #[n(21)]
    SelfAdvertInterval,
    #[n(22)]
    Regions,
    #[n(23)]
    DevicePin,
    #[n(24)]
    PowerPolicy,
    #[n(25)]
    SleepListenSecs,
    #[n(26)]
    FemRxGain,
    #[n(27)]
    CadPin,
    #[n(28)]
    AdvertisedChannels,
    #[n(29)]
    ClockTower,
    #[n(30)]
    ClockTowerInterval,
    #[n(31)]
    GnssFixIntervalSecs,
    // Bytes 32 and 33 are used for single-value relay-filter records, so subsequent keys specify
    // explicit discriminants.
    #[n(34)]
    TimezoneRule = 34,
    #[n(35)]
    TimezoneFollowNetwork = 35,
    #[n(36)]
    HomeRegion = 36,
    #[n(37)]
    FloodMax = 37,
    #[n(38)]
    AllowReadOnly = 38,
    #[n(39)]
    KeyImport = 39,
    #[n(40)]
    GnssUserOff = 40,
    #[n(41)]
    BleEnabled = 41,
    #[n(42)]
    GnssAcquisition = 42,
    #[n(43)]
    UsbData = 43,
    #[cfg(feature = "repeater")]
    #[n(44)]
    QosMode = 44,
    #[cfg(feature = "repeater")]
    #[n(45)]
    QosFlags = 45,
    #[cfg(feature = "repeater")]
    #[n(46)]
    QosOverrides = 46,
    #[n(47)]
    KeepAliveInterval = 47,
    #[n(48)]
    TelemetryModes = 48,
    #[cfg(feature = "battery-assume")]
    #[n(49)]
    BatteryAssume = 49,
    #[cfg(feature = "battery-floor")]
    #[n(50)]
    BatteryFloor = 50,
}

impl ConfigKey {
    /// Every config key, iterated to load the config at boot.
    /// Byte 13 (`RegionKeys`) is reserved and skipped (its table is stored under `Regions`), and byte 18 is reserved.
    pub const ALL: &'static [ConfigKey] = &[
        ConfigKey::Name,
        ConfigKey::PathHashMode,
        ConfigKey::MultiAcks,
        ConfigKey::ManualAdd,
        ConfigKey::AutoAdd,
        ConfigKey::OriginScope,
        ConfigKey::Repeat,
        ConfigKey::LoopDetect,
        ConfigKey::FloodMaxUnscoped,
        ConfigKey::FloodMaxAdvert,
        ConfigKey::RepeatUnrestrictedHops,
        ConfigKey::RepeatRestrictPathHashSize,
        ConfigKey::OwnerInfo,
        ConfigKey::RadioParams,
        ConfigKey::TxPower,
        ConfigKey::AdvertLocation,
        ConfigKey::AdvertLocPolicy,
        ConfigKey::Lbt,
        ConfigKey::LocalAdvertInterval,
        ConfigKey::SelfAdvertInterval,
        ConfigKey::Regions,
        ConfigKey::DevicePin,
        ConfigKey::PowerPolicy,
        ConfigKey::SleepListenSecs,
        ConfigKey::FemRxGain,
        ConfigKey::CadPin,
        ConfigKey::AdvertisedChannels,
        ConfigKey::ClockTower,
        ConfigKey::ClockTowerInterval,
        ConfigKey::GnssFixIntervalSecs,
        ConfigKey::TimezoneRule,
        ConfigKey::TimezoneFollowNetwork,
        ConfigKey::HomeRegion,
        ConfigKey::FloodMax,
        ConfigKey::AllowReadOnly,
        ConfigKey::KeyImport,
        ConfigKey::GnssUserOff,
        ConfigKey::BleEnabled,
        ConfigKey::GnssAcquisition,
        ConfigKey::UsbData,
        #[cfg(feature = "repeater")]
        ConfigKey::QosMode,
        #[cfg(feature = "repeater")]
        ConfigKey::QosFlags,
        #[cfg(feature = "repeater")]
        ConfigKey::QosOverrides,
        ConfigKey::KeepAliveInterval,
        ConfigKey::TelemetryModes,
        #[cfg(feature = "battery-assume")]
        ConfigKey::BatteryAssume,
        #[cfg(feature = "battery-floor")]
        ConfigKey::BatteryFloor,
    ];

    /// Config store key byte for this setting, matching its CBOR index
    #[must_use]
    pub const fn byte(self) -> u8 {
        self as u8
    }
}

/// A 128-bit region transport key stored as a CBOR byte string
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, RecordDecode)]
pub struct RegionKey(#[cbor(n(0), with = "minicbor::bytes")] pub [u8; 16]);

/// Stored region table entry: the bare name and its deny-flood flag.
/// The region key is a one-way hash of the name and is derived on read.
#[derive(Debug, PartialEq, Eq, Encode, RecordDecode)]
pub struct RegionEntry {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub name: Vec<u8>,
    #[n(1)]
    pub deny_flood: bool,
}

/// One advertised public-channel name as stored: the `#hashtag` name as bytes. Re-validated on read
#[derive(Debug, PartialEq, Eq, Encode, RecordDecode)]
pub struct AdvertisedChannelEntry {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub name: Vec<u8>,
}

/// Stored manual override for one QoS class
#[cfg(feature = "repeater")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, RecordDecode)]
pub struct QosClassOverrideRecord {
    #[n(0)]
    pub class_idx: u8,
    #[n(1)]
    pub min_permille: u16,
    #[n(2)]
    pub max_permille: u16,
    #[n(3)]
    pub burst_ms: u16,
}

impl RegionEntry {
    /// The live region for this entry, or `None` if the name fails the current naming rules.
    /// An entry with such a name, written by another or a newer build, is dropped.
    fn region(&self) -> Option<transport::Region> {
        let name = core::str::from_utf8(&self.name).ok()?;
        let bare = transport::normalize_region_name(name)?;
        Some(transport::Region {
            name: bare.as_bytes().to_vec(),
            key: transport::derive_region_key(bare),
            deny_flood: self.deny_flood,
        })
    }
}

/// One setting's value as stored. Transient overrides (like `SendScope`) are omitted
#[derive(Debug, PartialEq, Eq, Encode, RecordDecode)]
#[record(inline_never)]
pub enum ConfigValue {
    #[n(0)]
    Name(#[cbor(n(0), with = "minicbor::bytes")] Vec<u8>),
    #[n(1)]
    PathHashMode(#[n(0)] u8),
    #[n(2)]
    MultiAcks(#[n(0)] u8),
    #[n(3)]
    ManualAdd(#[n(0)] bool),
    #[n(4)]
    AutoAdd {
        #[n(0)]
        config: u8,
        #[n(1)]
        max_hops: u8,
    },
    #[n(5)]
    OriginScope(#[n(0)] Option<RegionKey>),
    #[n(6)]
    Repeat(#[n(0)] bool),
    /// Stored as an explicit wire byte rather than enum declaration order: see [`ConfigKey`]
    #[n(7)]
    LoopDetect(#[n(0)] u8),
    #[n(8)]
    FloodMaxUnscoped(#[n(0)] u8),
    #[n(9)]
    FloodMaxAdvert(#[n(0)] u8),
    #[n(10)]
    RepeatUnrestrictedHops(#[n(0)] u8),
    #[n(11)]
    RepeatRestrictPathHashSize(#[n(0)] u8),
    #[n(12)]
    OwnerInfo(#[cbor(n(0), with = "minicbor::bytes")] Vec<u8>),
    #[n(13)]
    RegionKeys(#[n(0)] Vec<RegionKey>),
    #[n(14)]
    RadioParams {
        #[n(0)]
        freq_khz: u32,
        #[n(1)]
        spreading_factor: u8,
        #[n(2)]
        bandwidth_khz: u32,
        #[n(3)]
        coding_rate: u8,
    },
    #[n(15)]
    TxPower(#[n(0)] i8),
    #[n(16)]
    AdvertLocation(#[n(0)] Option<LatLon>),
    /// The policy's own wire byte, which already round-trips an unknown value verbatim
    #[n(17)]
    AdvertLocPolicy(#[n(0)] u8),
    #[n(19)]
    Lbt {
        #[n(0)]
        mode: u8,
        #[n(1)]
        rssi_threshold: i16,
    },
    #[n(20)]
    LocalAdvertInterval(#[n(0)] Option<u64>),
    #[n(21)]
    SelfAdvertInterval(#[n(0)] Option<u64>),
    #[n(22)]
    Regions(#[n(0)] Vec<RegionEntry>),
    /// The PIN's six digits, or `0` when the owner set none and the build default applies
    #[n(23)]
    DevicePin(#[n(0)] u32),
    /// The policy's own `POWER_POLICY_*` byte, which already reads an unmodelled value as `Auto`
    #[n(24)]
    PowerPolicy(#[n(0)] u8),
    /// Idle seconds before `Auto` sleep-listens, `0` never
    #[n(25)]
    SleepListenSecs(#[n(0)] u32),
    #[n(26)]
    FemRxGain(#[n(0)] bool),
    /// Manual CAD detPeak offset, or `None` when using automatic calibration
    #[n(27)]
    CadPin(#[n(0)] Option<u8>),
    /// The public `#hashtag` channels a repeater advertises for discovery
    #[n(28)]
    AdvertisedChannels(#[n(0)] Vec<AdvertisedChannelEntry>),
    /// Whether this node responds to mesh time requests
    #[n(29)]
    ClockTower(#[n(0)] bool),
    /// Seconds between outbound time requests, floored on apply
    #[n(30)]
    ClockTowerInterval(#[n(0)] u32),
    /// Seconds between the fixes a sleep-listening node wakes its sleeping receiver for, `0` never
    #[n(31)]
    GnssFixIntervalSecs(#[n(0)] u32),
    /// Canonical POSIX `TZ` rule string (re-parsed on read) and its [`TzSource`] byte
    #[n(34)]
    TimezoneRule {
        #[cbor(n(0), with = "minicbor::bytes")]
        rule: Vec<u8>,
        #[n(1)]
        source: u8,
    },
    /// Whether DHCP timezone offers automatically update the active timezone rule
    #[n(35)]
    TimezoneFollowNetwork(#[n(0)] bool),
    #[n(36)]
    HomeRegion(#[n(0)] Option<RegionKey>),
    /// Hop cap for every flood
    #[n(37)]
    FloodMax(#[n(0)] u8),
    /// Whether a room admits a no-password login as a read-only guest
    #[n(38)]
    AllowReadOnly(#[n(0)] bool),
    /// Whether a connected app may replace this node's private key
    #[n(39)]
    KeyImport(#[n(0)] bool),
    /// Whether the GNSS receiver is held off by the user
    #[n(40)]
    GnssUserOff(#[n(0)] bool),
    /// Whether BLE companion advertising is enabled
    #[n(41)]
    BleEnabled(#[n(0)] bool),
    /// Whether the receiver runs periodically in every mode, and its first fix limit in seconds
    #[n(42)]
    GnssAcquisition {
        #[n(0)]
        periodic: bool,
        #[n(1)]
        first_fix_secs: u32,
    },
    /// Whether the USB data switch connects USB to the MCU
    #[n(43)]
    UsbData(#[n(0)] bool),
    /// Repeater QoS enforcement mode byte (`0=off, 1=monitor, 2=on`)
    #[cfg(feature = "repeater")]
    #[n(44)]
    QosMode(#[n(0)] u8),
    /// Repeater QoS feature bitmask byte
    #[cfg(feature = "repeater")]
    #[n(45)]
    QosFlags(#[n(0)] u8),
    /// Repeater QoS manual per-class quota overrides
    #[cfg(feature = "repeater")]
    #[n(46)]
    QosOverrides(#[n(0)] Vec<QosClassOverrideRecord>),
    /// Keep-alive interval in seconds suggested to room clients, `0` when off
    #[n(47)]
    KeepAliveInterval(#[n(0)] u16),
    /// Telemetry modes byte of a chat node, as `SELF_INFO` reports it
    #[n(48)]
    TelemetryModes(#[n(0)] u8),
    /// Cell voltage in millivolts under which the board assumes battery operation, or `None` when detection is off
    #[cfg(feature = "battery-assume")]
    #[n(49)]
    BatteryAssume(#[n(0)] Option<u16>),
    /// Cell voltage limits of the low-battery hold, or `None` when the floor is off
    #[cfg(feature = "battery-floor")]
    #[n(50)]
    BatteryFloor(#[n(0)] Option<CellLimits>),
}

/// Cell voltage limits of the low-battery hold in millivolts
#[cfg(feature = "battery-floor")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, RecordDecode)]
pub struct CellLimits {
    #[n(0)]
    pub floor_mv: u16,
    #[n(1)]
    pub wake_mv: u16,
}

/// Geographic coordinates in 1e-6 degrees
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, RecordDecode)]
pub struct LatLon {
    #[n(0)]
    pub lat: i32,
    #[n(1)]
    pub lon: i32,
}

/// Stable numbering for loop-detection modes to avoid format breaks
const LOOP_OFF: u8 = 0;
const LOOP_MINIMAL: u8 = 1;
const LOOP_MODERATE: u8 = 2;
const LOOP_STRICT: u8 = 3;

impl ConfigValue {
    /// The persistable form of a served region table
    #[must_use]
    pub fn regions(regions: &[transport::Region]) -> ConfigValue {
        ConfigValue::Regions(
            regions
                .iter()
                .map(|r| RegionEntry {
                    name: r.name.clone(),
                    deny_flood: r.deny_flood,
                })
                .collect(),
        )
    }

    /// The persistable form of the advertised public channel list
    #[must_use]
    pub fn advertised_channels(names: &[Vec<u8>]) -> ConfigValue {
        ConfigValue::AdvertisedChannels(
            names
                .iter()
                .map(|name| AdvertisedChannelEntry { name: name.clone() })
                .collect(),
        )
    }

    /// The persistable form of a setting, or `None` if it shouldn't be persisted
    #[must_use]
    pub fn from_setting(setting: &NodeSetting) -> Option<ConfigValue> {
        Some(match setting {
            NodeSetting::Name(name) => ConfigValue::Name(name.clone()),
            NodeSetting::PathHashMode(mode) => ConfigValue::PathHashMode(*mode),
            NodeSetting::MultiAcks(n) => ConfigValue::MultiAcks(*n),
            NodeSetting::ManualAdd(on) => ConfigValue::ManualAdd(*on),
            NodeSetting::AutoAdd { config, max_hops } => ConfigValue::AutoAdd {
                config: *config,
                max_hops: *max_hops,
            },
            NodeSetting::OriginScope(key) => ConfigValue::OriginScope(key.map(RegionKey)),
            NodeSetting::HomeRegion(key) => ConfigValue::HomeRegion(key.map(RegionKey)),
            NodeSetting::FloodMax(n) => ConfigValue::FloodMax(*n),
            NodeSetting::AllowReadOnly(on) => ConfigValue::AllowReadOnly(*on),
            NodeSetting::KeepAliveInterval(secs) => ConfigValue::KeepAliveInterval(*secs),
            NodeSetting::KeyImport(on) => ConfigValue::KeyImport(*on),
            NodeSetting::GnssUserOff(off) => ConfigValue::GnssUserOff(*off),
            NodeSetting::BleEnabled(on) => ConfigValue::BleEnabled(*on),
            NodeSetting::UsbData(on) => ConfigValue::UsbData(*on),
            #[cfg(feature = "battery-assume")]
            NodeSetting::BatteryAssume(mv) => ConfigValue::BatteryAssume(*mv),
            #[cfg(feature = "battery-floor")]
            NodeSetting::BatteryFloor(limits) => ConfigValue::BatteryFloor(limits.map(|l| CellLimits {
                floor_mv: l.floor_mv,
                wake_mv: l.wake_mv,
            })),
            NodeSetting::GnssAcquisition {
                periodic,
                first_fix_secs,
            } => ConfigValue::GnssAcquisition {
                periodic: *periodic,
                first_fix_secs: *first_fix_secs,
            },
            NodeSetting::Repeat(on) => ConfigValue::Repeat(*on),
            NodeSetting::LoopDetect(mode) => ConfigValue::LoopDetect(match mode {
                LoopDetect::Off => LOOP_OFF,
                LoopDetect::Minimal => LOOP_MINIMAL,
                LoopDetect::Moderate => LOOP_MODERATE,
                LoopDetect::Strict => LOOP_STRICT,
            }),
            NodeSetting::FloodMaxUnscoped(hops) => ConfigValue::FloodMaxUnscoped(*hops),
            NodeSetting::FloodMaxAdvert(hops) => ConfigValue::FloodMaxAdvert(*hops),
            NodeSetting::RepeatUnrestrictedHops(hops) => ConfigValue::RepeatUnrestrictedHops(*hops),
            NodeSetting::RepeatRestrictPathHashSize(size) => ConfigValue::RepeatRestrictPathHashSize(*size),
            NodeSetting::OwnerInfo(info) => ConfigValue::OwnerInfo(info.clone()),
            NodeSetting::RegionKeys(keys) => ConfigValue::RegionKeys(keys.iter().copied().map(RegionKey).collect()),
            NodeSetting::RadioParams {
                freq_khz,
                spreading_factor,
                bandwidth_khz,
                coding_rate,
            } => ConfigValue::RadioParams {
                freq_khz: *freq_khz,
                spreading_factor: *spreading_factor,
                bandwidth_khz: *bandwidth_khz,
                coding_rate: *coding_rate,
            },
            NodeSetting::TxPower(dbm) => ConfigValue::TxPower(*dbm),
            NodeSetting::DevicePin(pin) => ConfigValue::DevicePin(DevicePin::to_wire(*pin)),
            NodeSetting::AdvertLocation(at) => ConfigValue::AdvertLocation(at.map(|(lat, lon)| LatLon { lat, lon })),
            NodeSetting::AdvertLocPolicy(policy) => ConfigValue::AdvertLocPolicy(policy.as_u8()),
            NodeSetting::TelemetryModes(modes) => ConfigValue::TelemetryModes(modes.as_u8()),
            NodeSetting::TimezoneRule { rule, source } => ConfigValue::TimezoneRule {
                rule: rule_text(rule)?,
                source: source.as_u8(),
            },
            NodeSetting::TimezoneFollowNetwork(on) => ConfigValue::TimezoneFollowNetwork(*on),
            NodeSetting::Lbt { mode, rssi_threshold } => ConfigValue::Lbt {
                mode: mode.as_u8(),
                rssi_threshold: *rssi_threshold,
            },
            // Transient override, never persisted
            NodeSetting::SendScope(_) => return None,
            // The sensed location is a measurement that the next fix replaces, so it is not persisted.
            // Persisting it would wear the flash at the fix rate and restore a stale position at boot as current.
            NodeSetting::SensedLocation(_) => return None,
            NodeSetting::Regions(regions) => ConfigValue::regions(regions),
            NodeSetting::LocalAdvertInterval(interval) => ConfigValue::LocalAdvertInterval(*interval),
            NodeSetting::SelfAdvertInterval(interval) => ConfigValue::SelfAdvertInterval(*interval),
            NodeSetting::PowerPolicy(byte) => ConfigValue::PowerPolicy(*byte),
            NodeSetting::SleepListenSecs(secs) => ConfigValue::SleepListenSecs(secs.map_or(0, NonZeroU32::get)),
            NodeSetting::GnssFixIntervalSecs(secs) => ConfigValue::GnssFixIntervalSecs(secs.map_or(0, NonZeroU32::get)),
            NodeSetting::FemRxGain(on) => ConfigValue::FemRxGain(*on),
            NodeSetting::CadPin(offset) => ConfigValue::CadPin(*offset),
            NodeSetting::AdvertisedChannels(names) => ConfigValue::advertised_channels(names),
            NodeSetting::ClockTower(on) => ConfigValue::ClockTower(*on),
            NodeSetting::ClockTowerInterval(secs) => ConfigValue::ClockTowerInterval(*secs),
            #[cfg(feature = "repeater")]
            NodeSetting::QosMode(mode) => ConfigValue::QosMode(mode.as_u8()),
            #[cfg(feature = "repeater")]
            NodeSetting::QosFlags(flags) => ConfigValue::QosFlags(flags.bits()),
            #[cfg(feature = "repeater")]
            NodeSetting::QosOverrides(overrides) => ConfigValue::QosOverrides(
                overrides
                    .iter()
                    .map(|ov| QosClassOverrideRecord {
                        class_idx: ov.class_idx,
                        min_permille: ov.min_permille,
                        max_permille: ov.max_permille,
                        burst_ms: ov.burst_ms,
                    })
                    .collect(),
            ),
            // `Extension` is stored by the build in a dedicated record, and `AutoAddBits` as the `AutoAdd` setting that
            // the engine reports after applying it.
            NodeSetting::AutoAddBits(_) | NodeSetting::Extension { .. } => return None,
        })
    }

    /// Back to the setting the engine applies at boot
    #[must_use]
    pub fn to_setting(&self) -> NodeSetting {
        match self {
            ConfigValue::Name(name) => NodeSetting::Name(name.clone()),
            ConfigValue::PathHashMode(mode) => NodeSetting::PathHashMode(*mode),
            ConfigValue::MultiAcks(n) => NodeSetting::MultiAcks(*n),
            ConfigValue::ManualAdd(on) => NodeSetting::ManualAdd(*on),
            ConfigValue::AutoAdd { config, max_hops } => NodeSetting::AutoAdd {
                config: *config,
                max_hops: *max_hops,
            },
            ConfigValue::OriginScope(key) => NodeSetting::OriginScope(key.map(|k| k.0)),
            ConfigValue::HomeRegion(key) => NodeSetting::HomeRegion(key.map(|k| k.0)),
            ConfigValue::FloodMax(n) => NodeSetting::FloodMax(*n),
            ConfigValue::AllowReadOnly(on) => NodeSetting::AllowReadOnly(*on),
            ConfigValue::KeepAliveInterval(secs) => NodeSetting::KeepAliveInterval(*secs),
            ConfigValue::KeyImport(on) => NodeSetting::KeyImport(*on),
            ConfigValue::GnssUserOff(off) => NodeSetting::GnssUserOff(*off),
            ConfigValue::BleEnabled(on) => NodeSetting::BleEnabled(*on),
            ConfigValue::UsbData(on) => NodeSetting::UsbData(*on),
            #[cfg(feature = "battery-assume")]
            ConfigValue::BatteryAssume(mv) => NodeSetting::BatteryAssume(*mv),
            #[cfg(feature = "battery-floor")]
            ConfigValue::BatteryFloor(limits) => NodeSetting::BatteryFloor(limits.map(|l| crate::battery::Limits {
                floor_mv: l.floor_mv,
                wake_mv: l.wake_mv,
            })),
            ConfigValue::GnssAcquisition {
                periodic,
                first_fix_secs,
            } => NodeSetting::GnssAcquisition {
                periodic: *periodic,
                first_fix_secs: *first_fix_secs,
            },
            ConfigValue::Repeat(on) => NodeSetting::Repeat(*on),
            ConfigValue::LoopDetect(byte) => NodeSetting::LoopDetect(match *byte {
                LOOP_MINIMAL => LoopDetect::Minimal,
                LOOP_MODERATE => LoopDetect::Moderate,
                LOOP_STRICT => LoopDetect::Strict,
                // Safe default for unknown modes
                _ => LoopDetect::Off,
            }),
            ConfigValue::FloodMaxUnscoped(hops) => NodeSetting::FloodMaxUnscoped(*hops),
            ConfigValue::FloodMaxAdvert(hops) => NodeSetting::FloodMaxAdvert(*hops),
            ConfigValue::RepeatUnrestrictedHops(hops) => NodeSetting::RepeatUnrestrictedHops(*hops),
            ConfigValue::RepeatRestrictPathHashSize(size) => NodeSetting::RepeatRestrictPathHashSize(*size),
            ConfigValue::OwnerInfo(info) => NodeSetting::OwnerInfo(info.clone()),
            ConfigValue::RegionKeys(keys) => NodeSetting::RegionKeys(keys.iter().map(|k| k.0).collect()),
            ConfigValue::RadioParams {
                freq_khz,
                spreading_factor,
                bandwidth_khz,
                coding_rate,
            } => NodeSetting::RadioParams {
                freq_khz: *freq_khz,
                spreading_factor: *spreading_factor,
                bandwidth_khz: *bandwidth_khz,
                coding_rate: *coding_rate,
            },
            ConfigValue::TxPower(dbm) => NodeSetting::TxPower(*dbm),
            ConfigValue::DevicePin(pin) => NodeSetting::DevicePin(DevicePin::from_wire(*pin).ok().flatten()),
            ConfigValue::AdvertLocation(at) => NodeSetting::AdvertLocation(at.map(|at| (at.lat, at.lon))),
            ConfigValue::AdvertLocPolicy(byte) => NodeSetting::AdvertLocPolicy(AdvertLocPolicy::from_u8(*byte)),
            ConfigValue::TelemetryModes(byte) => NodeSetting::TelemetryModes(TelemetryModes::from_u8(*byte)),
            // `to_setting` falls back to UTC, and `to_setting_checked` drops unparseable rules
            ConfigValue::TimezoneRule { rule, source } => match TzRule::parse(rule) {
                Ok(rule) => NodeSetting::TimezoneRule {
                    rule,
                    source: TzSource::from_u8(*source),
                },
                Err(_) => NodeSetting::TimezoneRule {
                    rule: TzRule::UTC,
                    source: TzSource::Unset,
                },
            },
            ConfigValue::TimezoneFollowNetwork(on) => NodeSetting::TimezoneFollowNetwork(*on),
            ConfigValue::Lbt { mode, rssi_threshold } => NodeSetting::Lbt {
                mode: crate::proto::meshcore::LbtMode::from_u8(*mode),
                rssi_threshold: *rssi_threshold,
            },
            ConfigValue::LocalAdvertInterval(interval) => NodeSetting::LocalAdvertInterval(*interval),
            ConfigValue::SelfAdvertInterval(interval) => NodeSetting::SelfAdvertInterval(*interval),
            ConfigValue::Regions(entries) => NodeSetting::Regions(
                entries
                    .iter()
                    .filter_map(RegionEntry::region)
                    .take(crate::budget::REGIONS_CAP)
                    .collect(),
            ),
            ConfigValue::PowerPolicy(byte) => NodeSetting::PowerPolicy(*byte),
            ConfigValue::SleepListenSecs(secs) => NodeSetting::SleepListenSecs(NonZeroU32::new(*secs)),
            ConfigValue::GnssFixIntervalSecs(secs) => NodeSetting::GnssFixIntervalSecs(NonZeroU32::new(*secs)),
            ConfigValue::FemRxGain(on) => NodeSetting::FemRxGain(*on),
            ConfigValue::CadPin(offset) => NodeSetting::CadPin(*offset),
            ConfigValue::AdvertisedChannels(entries) => {
                NodeSetting::AdvertisedChannels(entries.iter().map(|e| e.name.clone()).collect())
            }
            ConfigValue::ClockTower(on) => NodeSetting::ClockTower(*on),
            ConfigValue::ClockTowerInterval(secs) => NodeSetting::ClockTowerInterval(*secs),
            #[cfg(feature = "repeater")]
            ConfigValue::QosMode(byte) => NodeSetting::QosMode(mesh_qos::QosMode::from_u8(*byte).unwrap_or_default()),
            #[cfg(feature = "repeater")]
            ConfigValue::QosFlags(bits) => NodeSetting::QosFlags(mesh_qos::QosFlags::from_bits_truncate(*bits)),
            #[cfg(feature = "repeater")]
            ConfigValue::QosOverrides(entries) => NodeSetting::QosOverrides(
                entries
                    .iter()
                    .map(|e| mesh_qos::ClassOverride {
                        class_idx: e.class_idx,
                        min_permille: e.min_permille,
                        max_permille: e.max_permille,
                        burst_ms: e.burst_ms,
                    })
                    .collect(),
            ),
        }
    }

    /// Like `to_setting`, but returns `None` for values that decode to nonsense (e.g. an unknown
    /// LBT mode), so the reader drops them rather than applying them.
    #[must_use]
    pub fn to_setting_checked(&self) -> Option<NodeSetting> {
        if let ConfigValue::Lbt { mode, .. } = self {
            // A round-trip that does not survive is a byte no variant owns
            if crate::proto::meshcore::LbtMode::from_u8(*mode).as_u8() != *mode {
                return None;
            }
        }
        if let ConfigValue::DevicePin(pin) = self
            && DevicePin::from_wire(*pin).is_err()
        {
            return None;
        }
        // Skip a rule that this build cannot parse, so the default applies
        if let ConfigValue::TimezoneRule { rule, .. } = self
            && TzRule::parse(rule).is_err()
        {
            return None;
        }
        #[cfg(feature = "repeater")]
        if let ConfigValue::QosMode(byte) = self
            && mesh_qos::QosMode::from_u8(*byte).is_none()
        {
            return None;
        }
        Some(self.to_setting())
    }

    /// Returns the config store key of this value
    #[must_use]
    pub fn key(&self) -> ConfigKey {
        match self {
            ConfigValue::Name(_) => ConfigKey::Name,
            ConfigValue::PathHashMode(_) => ConfigKey::PathHashMode,
            ConfigValue::MultiAcks(_) => ConfigKey::MultiAcks,
            ConfigValue::ManualAdd(_) => ConfigKey::ManualAdd,
            ConfigValue::AutoAdd { .. } => ConfigKey::AutoAdd,
            ConfigValue::OriginScope(_) => ConfigKey::OriginScope,
            ConfigValue::HomeRegion(_) => ConfigKey::HomeRegion,
            ConfigValue::FloodMax(_) => ConfigKey::FloodMax,
            ConfigValue::AllowReadOnly(_) => ConfigKey::AllowReadOnly,
            ConfigValue::KeepAliveInterval(_) => ConfigKey::KeepAliveInterval,
            ConfigValue::KeyImport(_) => ConfigKey::KeyImport,
            ConfigValue::GnssUserOff(_) => ConfigKey::GnssUserOff,
            ConfigValue::BleEnabled(_) => ConfigKey::BleEnabled,
            ConfigValue::UsbData(_) => ConfigKey::UsbData,
            #[cfg(feature = "battery-assume")]
            ConfigValue::BatteryAssume(_) => ConfigKey::BatteryAssume,
            #[cfg(feature = "battery-floor")]
            ConfigValue::BatteryFloor(_) => ConfigKey::BatteryFloor,
            ConfigValue::GnssAcquisition { .. } => ConfigKey::GnssAcquisition,
            ConfigValue::Repeat(_) => ConfigKey::Repeat,
            ConfigValue::LoopDetect(_) => ConfigKey::LoopDetect,
            ConfigValue::FloodMaxUnscoped(_) => ConfigKey::FloodMaxUnscoped,
            ConfigValue::FloodMaxAdvert(_) => ConfigKey::FloodMaxAdvert,
            ConfigValue::RepeatUnrestrictedHops(_) => ConfigKey::RepeatUnrestrictedHops,
            ConfigValue::RepeatRestrictPathHashSize(_) => ConfigKey::RepeatRestrictPathHashSize,
            ConfigValue::OwnerInfo(_) => ConfigKey::OwnerInfo,
            ConfigValue::RegionKeys(_) => ConfigKey::RegionKeys,
            ConfigValue::RadioParams { .. } => ConfigKey::RadioParams,
            ConfigValue::TxPower(_) => ConfigKey::TxPower,
            ConfigValue::DevicePin(_) => ConfigKey::DevicePin,
            ConfigValue::AdvertLocation(_) => ConfigKey::AdvertLocation,
            ConfigValue::AdvertLocPolicy(_) => ConfigKey::AdvertLocPolicy,
            ConfigValue::TelemetryModes(_) => ConfigKey::TelemetryModes,
            ConfigValue::Lbt { .. } => ConfigKey::Lbt,
            ConfigValue::LocalAdvertInterval(_) => ConfigKey::LocalAdvertInterval,
            ConfigValue::SelfAdvertInterval(_) => ConfigKey::SelfAdvertInterval,
            ConfigValue::Regions(_) => ConfigKey::Regions,
            ConfigValue::PowerPolicy(_) => ConfigKey::PowerPolicy,
            ConfigValue::SleepListenSecs(_) => ConfigKey::SleepListenSecs,
            ConfigValue::GnssFixIntervalSecs(_) => ConfigKey::GnssFixIntervalSecs,
            ConfigValue::FemRxGain(_) => ConfigKey::FemRxGain,
            ConfigValue::CadPin(_) => ConfigKey::CadPin,
            ConfigValue::AdvertisedChannels(_) => ConfigKey::AdvertisedChannels,
            ConfigValue::ClockTower(_) => ConfigKey::ClockTower,
            ConfigValue::ClockTowerInterval(_) => ConfigKey::ClockTowerInterval,
            ConfigValue::TimezoneRule { .. } => ConfigKey::TimezoneRule,
            ConfigValue::TimezoneFollowNetwork(_) => ConfigKey::TimezoneFollowNetwork,
            #[cfg(feature = "repeater")]
            ConfigValue::QosMode(_) => ConfigKey::QosMode,
            #[cfg(feature = "repeater")]
            ConfigValue::QosFlags(_) => ConfigKey::QosFlags,
            #[cfg(feature = "repeater")]
            ConfigValue::QosOverrides(_) => ConfigKey::QosOverrides,
        }
    }
}

/// Format `rule` into its canonical POSIX `TZ` bytes for flash, or `None` if the text exceeds
/// [`TZ_RULE_MAX`], which `TzRule::parse` rules out for every rule it returns.
fn rule_text(rule: &TzRule) -> Option<Vec<u8>> {
    let mut text = heapless::String::<TZ_RULE_MAX>::new();
    rule.format(&mut text).ok()?;
    Some(text.as_bytes().to_vec())
}

/// Active local timezone rule, its provenance, and whether network offers may update it
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TzState {
    pub rule: TzRule,
    pub source: TzSource,
    pub follow_network: bool,
}

impl TzState {
    /// Default state: `UTC0`, [`TzSource::Unset`], and `follow_network` enabled
    pub const DEFAULT: TzState = TzState {
        rule: TzRule::UTC,
        source: TzSource::Unset,
        follow_network: true,
    };
}

impl Default for TzState {
    fn default() -> TzState {
        TzState::DEFAULT
    }
}

// Keep `TzState` compact across the firmware owner and the UI store
const _: () = assert!(core::mem::size_of::<TzState>() <= 56);

/// Builds [`TzState`] from stored settings.
/// Any field without a stored setting defaults to its value in [`TzState::DEFAULT`].
#[must_use]
pub fn timezone_state(settings: &[NodeSetting]) -> TzState {
    let mut state = TzState::DEFAULT;
    for setting in settings {
        match setting {
            NodeSetting::TimezoneRule { rule, source } => {
                state.rule = *rule;
                state.source = *source;
            }
            NodeSetting::TimezoneFollowNetwork(on) => state.follow_network = *on,
            _ => {}
        }
    }
    state
}

/// One setting as the config store holds it
#[derive(Debug, PartialEq, Eq, Encode, RecordDecode)]
pub struct ConfigRecord {
    #[n(0)]
    pub version: u8,
    #[n(1)]
    pub value: ConfigValue,
}

impl ConfigRecord {
    #[must_use]
    pub fn new(value: ConfigValue) -> ConfigRecord {
        ConfigRecord {
            version: RECORD_VERSION,
            value,
        }
    }

    /// The persistable form of a runtime setting, or `None` for a session-only one
    #[must_use]
    pub fn from_setting(setting: &NodeSetting) -> Option<ConfigRecord> {
        ConfigValue::from_setting(setting).map(ConfigRecord::new)
    }
}

impl Record for ConfigRecord {
    fn version(&self) -> u8 {
        self.version
    }
}
