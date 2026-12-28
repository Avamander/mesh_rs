//! Node configuration.
//!
//! This module defines the boot [`Config`], contact auto-add policy, and runtime [`NodeSetting`]
//! values applied in RAM by `Command::Configure` and the admin CLI.

use alloc::vec::Vec;
use core::num::NonZeroU32;

use crate::airtime::Modem;
use crate::types::{ProtoError, TimeTier};

use super::{GroupChannel, LoginConfig, MeshCoreProto, PacketFilter, login, response, routing, transport};

/// Advert location policy (`adv_loc_policy`) byte, reported in SELF_INFO. See [`AdvertLocPolicy`]
pub const ADVERT_LOC_NONE: u8 = 0;
pub const ADVERT_LOC_SHARE: u8 = 1;
pub const ADVERT_LOC_PREFS: u8 = 2;

/// Coordinates included in an originated advert.
/// The policy is stored separately from the coordinates, so an app can disable and re-enable location sharing without
/// discarding or sending them again.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
pub enum AdvertLocPolicy {
    /// Include no coordinates
    #[default]
    None,
    /// Include the local GNSS receiver fix
    Share,
    /// Include the client-configured coordinates
    Prefs,
    /// Any other byte, preserved verbatim
    Unknown(u8),
}

impl AdvertLocPolicy {
    /// Decode the SELF_INFO / SET_OTHER_PARAMS policy byte
    #[must_use]
    pub fn from_u8(byte: u8) -> AdvertLocPolicy {
        match byte {
            ADVERT_LOC_NONE => AdvertLocPolicy::None,
            ADVERT_LOC_SHARE => AdvertLocPolicy::Share,
            ADVERT_LOC_PREFS => AdvertLocPolicy::Prefs,
            other => AdvertLocPolicy::Unknown(other),
        }
    }

    #[must_use]
    pub fn as_u8(self) -> u8 {
        match self {
            AdvertLocPolicy::None => ADVERT_LOC_NONE,
            AdvertLocPolicy::Share => ADVERT_LOC_SHARE,
            AdvertLocPolicy::Prefs => ADVERT_LOC_PREFS,
            AdvertLocPolicy::Unknown(byte) => byte,
        }
    }

    /// Whether an originated advert includes coordinates (`true` for every policy except `None`)
    #[must_use]
    pub fn shares(self) -> bool {
        !matches!(self, AdvertLocPolicy::None)
    }

    /// Select the coordinates to advertise.
    /// `Share` returns the GNSS receiver fix, or the stored coordinates when there is no fix.
    /// Every other sharing policy returns the stored coordinates.
    #[must_use]
    pub fn coordinates(self, sensed: Option<(i32, i32)>, stored: Option<(i32, i32)>) -> Option<(i32, i32)> {
        match self {
            AdvertLocPolicy::None => None,
            AdvertLocPolicy::Share => sensed.or(stored),
            _ => stored,
        }
    }
}

/// Telemetry class selected by one `TELEM_PERM_*` bit
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum TelemetryClass {
    /// Battery voltage (`TELEM_PERM_BASE`)
    Base,
    /// GNSS position (`TELEM_PERM_LOCATION`)
    Location,
    /// Every other sensor reading (`TELEM_PERM_ENVIRONMENT`)
    Environment,
}

impl TelemetryClass {
    pub const ALL: [TelemetryClass; 3] = [
        TelemetryClass::Base,
        TelemetryClass::Location,
        TelemetryClass::Environment,
    ];

    /// `TELEM_PERM_*` bit of the class
    #[must_use]
    pub const fn perm(self) -> u8 {
        match self {
            TelemetryClass::Base => response::TELEM_PERM_BASE,
            TelemetryClass::Location => response::TELEM_PERM_LOCATION,
            TelemetryClass::Environment => response::TELEM_PERM_ENVIRONMENT,
        }
    }

    /// Bit offset of the class's mode in the [`TelemetryModes`] byte
    const fn shift(self) -> u8 {
        match self {
            TelemetryClass::Base => 0,
            TelemetryClass::Location => 2,
            TelemetryClass::Environment => 4,
        }
    }
}

/// Access policy for one telemetry class on a chat node (`TELEM_MODE_*`)
#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
pub enum TelemetryMode {
    /// Deny all requests for this telemetry class
    #[default]
    Deny,
    /// Allow contacts whose flags include the permission bit for this telemetry class
    AllowFlags,
    /// Allow all requesters to read this telemetry class
    AllowAll,
}

/// Telemetry modes of a chat node as the `SET_OTHER_PARAMS` and `SELF_INFO` byte: the base mode in bits 0 and 1,
/// the location mode in bits 2 and 3, and the environment mode in bits 4 and 5.
/// A mode value of 3 is stored and reported as received, and denies the class.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
pub struct TelemetryModes(u8);

impl TelemetryModes {
    /// Decode the mode byte, clearing its two unused top bits
    #[must_use]
    pub const fn from_u8(byte: u8) -> TelemetryModes {
        TelemetryModes(byte & 0b0011_1111)
    }

    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self.0
    }

    #[must_use]
    pub const fn mode(self, class: TelemetryClass) -> TelemetryMode {
        match (self.0 >> class.shift()) & 0b11 {
            1 => TelemetryMode::AllowFlags,
            2 => TelemetryMode::AllowAll,
            _ => TelemetryMode::Deny,
        }
    }

    /// Return a copy of these modes with `class` set to `mode`
    #[must_use]
    pub const fn with_mode(self, class: TelemetryClass, mode: TelemetryMode) -> TelemetryModes {
        let bits = match mode {
            TelemetryMode::Deny => 0,
            TelemetryMode::AllowFlags => 1,
            TelemetryMode::AllowAll => 2,
        };
        TelemetryModes((self.0 & !(0b11 << class.shift())) | (bits << class.shift()))
    }

    /// Return the `TELEM_PERM_*` mask granted to a requester with `contact_flags` (pass `0` for non-contacts).
    /// Flag permission bits are shifted left by 1 relative to `TELEM_PERM_*` because bit 0 is the favourite flag.
    #[must_use]
    pub fn permissions(self, contact_flags: u8) -> u8 {
        let by_flags = contact_flags >> 1;
        let mut granted = 0;
        for class in TelemetryClass::ALL {
            granted |= match self.mode(class) {
                TelemetryMode::Deny => 0,
                TelemetryMode::AllowFlags => by_flags & class.perm(),
                TelemetryMode::AllowAll => class.perm(),
            };
        }
        granted
    }
}

/// Scope of an originated FLOOD (`CMD_SET_FLOOD_SCOPE_KEY`), a live override of the persisted default
#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
pub enum FloodScope {
    /// Fall back to the node's configured default scope
    #[default]
    Default,
    /// Scope every originated flood to this transport key
    Key([u8; 16]),
    /// A channel-slot lock that outranks even the live session override: a region channel's scope
    /// derives from its own name. Re-derived at every construction, never persisted.
    Pinned([u8; 16]),
    /// Originate plain, unscoped floods whatever the default is
    Unscoped,
}

/// Contact auto-add policy for a newcomer's advert: which roles are stored automatically and how
/// many hops away.
#[derive(Debug, PartialEq, Eq)]
pub struct AutoAddConfig {
    /// `true` stores only the roles in `role_mask`, `false` (the default) stores every role
    pub manual_add: bool,
    /// With `manual_add` on, the `ADV_TYPE_*` role bits (`AUTO_ADD_*`) allowed to auto-add
    pub role_mask: u8,
    /// The hop ceiling, applied with or without `manual_add` as upstream applies it: `0` no limit,
    /// `1` direct only, `N` up to `N-1` hops. Default 6.
    pub max_hops: u8,
}

impl Default for AutoAddConfig {
    /// Every role, within 6 hops
    fn default() -> AutoAddConfig {
        AutoAddConfig {
            manual_add: false,
            role_mask: 0,
            max_hops: 6,
        }
    }
}

impl AutoAddConfig {
    /// Whether a newcomer's `adv_type` advert `hops` flood-hops away is auto-stored: its role
    /// enabled (every role with `manual_add` off) and within the hop ceiling.
    #[must_use]
    pub fn should_store(&self, adv_type: u8, hops: u8) -> bool {
        // The role bit for ADV_TYPE_N is `1 << N` (AUTO_ADD_CHAT..SENSOR = bits 1..4)
        let role_allowed = !self.manual_add || (adv_type < 8 && self.role_mask & (1 << adv_type) != 0);
        role_allowed && (self.max_hops == 0 || hops < self.max_hops)
    }
}

/// Six-digit BLE pairing PIN (`100_000..=999_999`)
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DevicePin(u32);

/// Error returned when a BLE PIN wire value is neither `0` (disabled) nor six digits
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct NotSixDigits;

impl DevicePin {
    /// Returns `Some(DevicePin)` if `pin` is in `100_000..=999_999`
    #[must_use]
    pub const fn new(pin: u32) -> Option<Self> {
        if matches!(pin, 100_000..=999_999) {
            Some(Self(pin))
        } else {
            None
        }
    }

    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Decodes a PIN wire value (`SET_DEVICE_PIN` / `DEVICE_INFO`), where `0` means no custom PIN
    pub const fn from_wire(pin: u32) -> Result<Option<Self>, NotSixDigits> {
        match pin {
            0 => Ok(None),
            pin => match Self::new(pin) {
                Some(pin) => Ok(Some(pin)),
                None => Err(NotSixDigits),
            },
        }
    }

    /// Encodes an optional PIN to its wire value (`0` when `None`)
    #[must_use]
    pub const fn to_wire(pin: Option<Self>) -> u32 {
        match pin {
            Some(pin) => pin.0,
            None => 0,
        }
    }
}

/// A single runtime-configurable node setting, applied by [`Command::Configure`](super::Command::Configure).
/// The engine applies it in RAM only, so a restart reverts to the boot config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeSetting {
    /// Display name advertised to the mesh (`SET_ADVERT_NAME` / `set name`)
    Name(Vec<u8>),
    /// Path-hash mode 0..=2 (`SET_PATH_HASH_MODE` / `set path.hash.mode`), mapping to a 1..=3 width
    PathHashMode(u8),
    /// Extra DIRECT-ACK redundancy copies (`SET_OTHER_PARAMS` multi_acks / `set multi.acks`)
    MultiAcks(u8),
    /// Auto-add master switch (`SET_OTHER_PARAMS` manual-add bit / `set manual.add`)
    ManualAdd(bool),
    /// Auto-add role bitmask and hop ceiling (`SET_AUTOADD_CONFIG`).
    /// The low `AUTO_ADD_OVERWRITE_OLDEST` bit also sets the contact-table-full overwrite policy.
    AutoAdd { config: u8, max_hops: u8 },
    /// Auto-add role bitmask and overwrite bit of a `SET_AUTOADD_CONFIG` frame without the hop byte.
    /// The hop ceiling in effect is kept, and the engine reports the result as [`NodeSetting::AutoAdd`] in
    /// [`Event::SettingChanged`](super::Event::SettingChanged) for the driver to store.
    AutoAddBits(u8),
    /// Region key that scopes locally originated FLOOD frames, `None` unscoped
    /// (`SET_DEFAULT_FLOOD_SCOPE`).
    OriginScope(Option<[u8; 16]>),
    /// Region key this node considers home (`region home`), reported by the CLI only
    HomeRegion(Option<[u8; 16]>),
    /// A connected app's live flood-scope override (`SET_FLOOD_SCOPE_KEY`)
    SendScope(FloodScope),
    /// Enable/disable packet forwarding at runtime (`set repeat on|off`). `false` = repeat off
    Repeat(bool),
    /// Loop-detection level (`set loop.detect off|minimal|moderate|strict`)
    LoopDetect(routing::LoopDetect),
    /// Unscoped-FLOOD hop cap (`set flood.max.unscoped`), `0` dropping all unscoped flood
    FloodMaxUnscoped(u8),
    /// ADVERT-FLOOD hop cap (`set flood.max.advert`), `0` dropping all advert flood
    FloodMaxAdvert(u8),
    /// Hop cap for every flood, scoped or not (`set flood.max`), the structural cap at 64
    FloodMax(u8),
    /// Distant-node restriction threshold (`set repeat.unrestricted.hops`).
    /// Packets past this hop count are subject to the region and hash-width restrictions.
    /// The default of 64 disables it.
    RepeatUnrestrictedHops(u8),
    /// Minimum path-hash width a distant packet must use to still be relayed
    /// (`set repeat.restrict.path.hash.size`). Default 1 = disabled.
    RepeatRestrictPathHashSize(u8),
    /// Free-text owner/contact info (`set owner.info`)
    OwnerInfo(Vec<u8>),
    /// Replace the region transport keys this node relays TRANSPORT_FLOOD for, an empty set
    /// relaying none.
    RegionKeys(Vec<[u8; 16]>),
    /// Replace the region table (`region allowf/denyf/remove`), relay keys re-derived from
    /// non-denied entries.
    Regions(Vec<transport::Region>),
    /// Replace the public hashtag channel list advertised to discovering nodes, invalid names
    /// dropped.
    AdvertisedChannels(Vec<Vec<u8>>),
    /// Track a live radio retune: SF / bandwidth-kHz / CR feed the airtime model, preserving the
    /// preset's preamble/header/CRC (a no-op with no preset). Frequency is read-back only.
    RadioParams {
        freq_khz: u32,
        spreading_factor: u8,
        bandwidth_khz: u32,
        coding_rate: u8,
    },
    /// Transmit power in dBm (`SET_RADIO_TX_POWER`), stored as config-of-record for read-back.
    /// The radio transport applies it to the chip.
    TxPower(i8),
    /// BLE pairing PIN (`SET_DEVICE_PIN`), `None` for the node's built-in default.
    /// A node that cannot enforce a PIN rejects the command.
    DevicePin(Option<DevicePin>),
    /// LBT Mode and RSSI threshold
    Lbt { mode: LbtMode, rssi_threshold: i16 },
    /// detPeak offset of the ambient CAD calibration (`set cad.offset`), `None` while it is being learned.
    /// The radio loop applies it, and the board's config store restores it at boot.
    CadPin(Option<u8>),
    /// Advertised location in 1e-6 degrees (`SET_ADVERT_LATLON`), `None` to clear.
    /// SELF_INFO reports it.
    AdvertLocation(Option<(i32, i32)>),
    /// Latest GNSS receiver position in 1e-6 degrees, or `None` if unknown.
    /// It is never set by a client or persisted.
    SensedLocation(Option<(i32, i32)>),
    /// Whether originated self-adverts include the location (`SET_OTHER_PARAMS`), independent of
    /// the coordinates.
    AdvertLocPolicy(AdvertLocPolicy),
    /// Telemetry classes that a chat node serves to requesters (`SET_OTHER_PARAMS` / `set telemetry.base`,
    /// `set telemetry.loc`, `set telemetry.env`).
    TelemetryModes(TelemetryModes),
    /// Local timezone rule and its configuration source, owned by the board and ignored by the
    /// protocol engine.
    TimezoneRule {
        rule: crate::tz::TzRule,
        source: crate::tz::TzSource,
    },
    /// Whether DHCP timezone offers automatically update the active timezone rule (board-owned)
    TimezoneFollowNetwork(bool),
    /// Periodic zero-hop advert interval (`set advert.interval <mins>`)
    LocalAdvertInterval(Option<crate::types::Instant>),
    /// Periodic flood advert interval (`set flood.advert.interval <hours>`)
    SelfAdvertInterval(Option<crate::types::Instant>),
    /// Active power policy byte ([`POWER_POLICY_*`](crate::power)).
    /// The board handles it, and the protocol engine ignores it.
    PowerPolicy(u8),
    /// Idle timeout in seconds before the `Auto` policy enters sleep-listen, or `None` to disable.
    /// Board-owned alongside [`PowerPolicy`](NodeSetting::PowerPolicy).
    SleepListenSecs(Option<core::num::NonZeroU32>),
    /// Interval in seconds between periodic GNSS fixes during sleep-listen, or `None` to disable.
    /// Board-owned alongside [`PowerPolicy`](NodeSetting::PowerPolicy).
    GnssFixIntervalSecs(Option<core::num::NonZeroU32>),
    /// Front-end receive-path gain (`set radio.fem.rxgain`).
    /// The board's driver sets the engine's copy at boot and applies changes to the switch.
    FemRxGain(bool),
    /// Serve time requests from other nodes (`set clock.tower on|off`)
    ClockTower(bool),
    /// Interval in seconds between outbound time requests from this node
    /// (`set clock.tower.interval <secs>`), clamped to at least 300 on apply.
    ClockTowerInterval(u32),
    /// Admit a login matching no password as a read-only guest (`set allow.read.only on|off`),
    /// active on a room server only.
    AllowReadOnly(bool),
    /// Keep-alive interval in seconds suggested to room clients in the login reply, `0` when off
    /// (`set room.keepalive <secs>`).
    /// Rounded down to a multiple of 16 s on apply.
    KeepAliveInterval(u16),
    /// Whether a connected companion app may replace this node's private key
    /// (`set key.import on|off`, `CMD_IMPORT_PRIVATE_KEY`).
    KeyImport(bool),
    /// Whether the user has turned the GNSS receiver off (`gps on|off`).
    /// The board handles it, like [`PowerPolicy`](NodeSetting::PowerPolicy).
    GnssUserOff(bool),
    /// `periodic` is whether the receiver runs periodically on the fix interval in every mode (`gps period`).
    /// `first_fix_secs` is the longest search in seconds of a periodic acquisition before the first fix since boot,
    /// `0` for no limit (`gps firstfix`).
    /// The board handles both, like [`PowerPolicy`](NodeSetting::PowerPolicy).
    GnssAcquisition { periodic: bool, first_fix_secs: u32 },
    /// Whether BLE companion advertising is enabled (`ble on|off`), applied by the board's BLE task
    BleEnabled(bool),
    /// Whether the board's USB data switch connects USB to the MCU (`usb-data on|off`), applied by the board
    UsbData(bool),
    /// Cell voltage in millivolts under which the board assumes battery operation, `None` for off (`battery assume`).
    /// The board handles it, like [`PowerPolicy`](NodeSetting::PowerPolicy).
    #[cfg(feature = "battery-assume")]
    BatteryAssume(Option<u16>),
    /// Cell voltage limits of the low-battery hold, `None` for off (`battery floor`).
    /// The board handles them, like [`PowerPolicy`](NodeSetting::PowerPolicy).
    #[cfg(feature = "battery-floor")]
    BatteryFloor(Option<crate::battery::Limits>),
    /// Relay filter setting, applied by the filter and ignored by the protocol engine.
    /// `key` identifies the setting in the filter's numbering.
    Extension { key: u8, value: u32 },
    /// Repeater QoS enforcement mode (`qos on|off|monitor`)
    #[cfg(feature = "repeater")]
    QosMode(mesh_qos::QosMode),
    /// Repeater QoS feature bitmask (`qos <adm|sched|pacing|fair> on|off`)
    #[cfg(feature = "repeater")]
    QosFlags(mesh_qos::QosFlags),
    /// Repeater QoS manual per-class quota overrides (`qos class ...`, `qos reset`)
    #[cfg(feature = "repeater")]
    QosOverrides(Vec<mesh_qos::ClassOverride>),
}

impl NodeSetting {
    /// Out-of-line clone, so the derived `Clone` is emitted once instead of at each call site
    #[inline(never)]
    #[must_use]
    pub fn duplicate(&self) -> NodeSetting {
        self.clone()
    }
}

/// Shortest nonzero zero-hop advert interval in minutes
pub const LOCAL_ADVERT_INTERVAL_MIN_MINS: u32 = 360;
/// Longest zero-hop advert interval in minutes
pub const LOCAL_ADVERT_INTERVAL_MAX_MINS: u32 = 1440;
/// Shortest nonzero flood advert interval in hours
pub const SELF_ADVERT_INTERVAL_MIN_HOURS: u32 = 12;
/// Longest flood advert interval in hours
pub const SELF_ADVERT_INTERVAL_MAX_HOURS: u32 = 168;

/// Minimum interval in seconds between outbound time requests
pub const CLOCK_TOWER_INTERVAL_MIN_SECS: u32 = 300;
/// Default interval in seconds between outbound time requests
pub const CLOCK_TOWER_INTERVAL_DEFAULT_SECS: u32 = 1800;
/// Time request intervals in seconds offered in settings and stepped through by the unanswered request back-off
pub const CLOCK_TOWER_INTERVAL_STEPS: [u32; 5] = [900, 1_800, 3_600, 10_800, 43_200];

/// `AUTO_ADD_OVERWRITE_OLDEST` bit of the auto-add config byte.
/// When it is set, a new contact replaces the oldest entry of a full contact table.
pub const AUTO_ADD_OVERWRITE_OLDEST: u8 = 0x01;

/// Lowest RSSI threshold accepted by an `Rssi` listen-before-talk gate, in dBm
pub const LBT_RSSI_MIN_DBM: i16 = -110;
/// Highest RSSI threshold accepted by an `Rssi` listen-before-talk gate, in dBm
pub const LBT_RSSI_MAX_DBM: i16 = -40;

/// Listen-Before-Talk (LBT) strategy for the radio
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum LbtMode {
    /// No LBT: key up and transmit immediately
    #[default]
    None,
    /// Channel Activity Detection: hardware correlator checks for LoRa symbols before transmitting
    Cad,
    /// Received Signal Strength Indication: checks if raw RF energy is below a threshold
    Rssi,
}

impl LbtMode {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            LbtMode::None => 0,
            LbtMode::Cad => 1,
            LbtMode::Rssi => 2,
        }
    }

    #[must_use]
    pub const fn from_u8(mode: u8) -> Self {
        match mode {
            1 => LbtMode::Cad,
            2 => LbtMode::Rssi,
            _ => LbtMode::None,
        }
    }
}

#[derive(Debug)]
pub struct Config {
    /// Login-server passwords.
    /// When unset, `ANON_REQ` frames are delivered verbatim via [`Event::AnonReq`](super::Event::AnonReq).
    pub login: LoginConfig,
    /// Operator-provisioned group channels (pre-shared keys), seeded into [`State`](super::State)
    /// at boot.
    pub channels: Vec<GroupChannel>,
    /// Radio preset for estimating a frame's airtime when scaling the ACK-retransmit timeout.
    /// `None` means no modelled radio, so no airtime is stamped.
    pub radio: Option<Modem>,
    /// Radio centre frequency in kHz, config-of-record so SELF_INFO reports the live value.
    /// It is not an airtime input, because time-on-air is frequency-independent.
    /// `None` when the host supplied no frequency.
    pub radio_freq_khz: Option<NonZeroU32>,
    /// Radio transmit power in dBm (config-of-record)
    pub tx_power_dbm: i8,
    /// Advertised location in 1e-6 degrees, or `None` when unset.
    /// `SELF_INFO` reports it under every policy, and `(0, 0)` on the wire means unset.
    pub advert_location: Option<(i32, i32)>,
    /// Latest GNSS receiver position in 1e-6 degrees, or `None` with no receiver or fix.
    /// It is not persisted or reported by `SELF_INFO`.
    pub sensed_location: Option<(i32, i32)>,
    /// Coordinates included in originated self-adverts, by default `None` (no location shared)
    pub advert_loc_policy: AdvertLocPolicy,
    /// Local telemetry readings (battery voltage plus optional extra sensors) served in reply to
    /// `GET_TELEMETRY_DATA` requests. When `None`, telemetry requests receive no reply.
    pub self_telemetry: Option<response::SelfTelemetry>,
    /// Telemetry classes that a chat node serves in reply to `GET_TELEMETRY_DATA` (defaults to denying all classes).
    /// Other roles grant telemetry classes based on the requester's login permissions.
    pub telemetry_modes: TelemetryModes,
    /// When the contact table is full, overwrite the least-recently-seen contact instead of dropping the new one.
    /// The default is `true`.
    /// When `false`, the engine emits [`Event::ContactsFull`](super::Event::ContactsFull).
    pub overwrite_oldest_contact_when_full: bool,
    /// Contacts held in RAM, and raw adverts kept among them, in place of the budget's `HOT_CONTACTS` and
    /// `MAX_ADVERT_PAYLOADS`, or `None` for the budget values.
    pub resident_contacts: Option<usize>,
    /// Default region key scoping locally originated FLOOD frames (as `TRANSPORT_FLOOD`), or `None` for unscoped.
    /// It applies to flooded DM and group sends, never to DIRECT frames or adverts.
    /// [`send_scope`](Config::send_scope) overrides it per session.
    pub origin_scope: Option<[u8; 16]>,
    /// Region key this node considers home (`region home`), reported by the CLI only
    pub home_region: Option<[u8; 16]>,
    /// Per-session live override of [`origin_scope`](Config::origin_scope)
    pub send_scope: FloodScope,
    /// Named transport regions served by this node and listed in anonymous regions replies.
    /// Each entry has the region name and its derived forward-filter key.
    pub regions: Vec<transport::Region>,
    /// Public hashtag channel names advertised in anonymous channels replies
    pub advertised_channels: Vec<Vec<u8>>,
    /// Extra DIRECT ACK copies: an origin sends one MULTIPART-wrapped duplicate ahead of the plain
    /// ACK when > 0, and relays forward up to the configured count (each wrapper byte producing a
    /// distinct packet hash).
    /// `0` sends a single ACK (default 1).
    pub multi_acks: u8,
    /// Contact auto-add policy applied to inbound adverts (default: auto-add everything)
    pub autoadd: AutoAddConfig,
    /// LBT Mode (0 = None, 1 = CAD, 2 = RSSI)
    pub lbt_mode: LbtMode,
    /// LBT RSSI threshold (dBm)
    pub lbt_rssi_threshold: i16,
    /// Runtime forwarding disable switch (`set repeat off`): when `true`, the node originates its
    /// own traffic but relays nothing, overriding the role-derived repeat setting (default
    /// `false`). With `client-repeat` a companion starts with `true`.
    pub forwarding_disabled: bool,
    /// Whether the admin CLI's `time <secs>` and `clock sync` may set the wall clock and emit
    /// [`Event::ClockSet`](super::Event::ClockSet).
    /// When `false` (default), clock updates return `ERR: clock is host-managed`.
    pub clock_settable: bool,
    /// Serve time requests from other nodes (`clock.tower`) when
    /// [`clock_tier`](Config::clock_tier) ranks above `Mesh`, ensuring a clock tower only serves
    /// primary time sources (app, network, or GNSS). Disabled by default.
    pub clock_tower: bool,
    /// Whether a connected companion app may replace this node's private key (`key.import`,
    /// enabled by default).
    pub key_import: bool,
    /// Current wall clock source tier reported in outgoing time replies
    pub clock_tier: TimeTier,
    /// Interval in seconds between outgoing time requests to designated clock-tower contacts
    /// (`clock.tower.interval`).
    pub clock_tower_interval_secs: u32,
    /// Radio front-end receive-path gain (`radio.fem.rxgain`).
    /// It is `Some` on boards with a switchable receive LNA, set by the driver at boot, and `None` when unsupported.
    /// Changes emit [`Event::FemRxGainChanged`](super::Event::FemRxGainChanged).
    pub fem_rxgain: Option<bool>,
    /// Callback returning the radio loop's channel observations, installed by the driver.
    /// When `None` (default), `get cad` and `int.thresh` return unsupported, and stats report
    /// noise floor, queue depth, and receive errors as 0.
    pub channel_readback: Option<crate::ChannelReader>,
    /// Callback returning GNSS receiver link counters, installed by the driver.
    /// When `None` (default), `gps diag` returns unsupported.
    pub gnss_readback: Option<crate::GnssReader>,
    /// Callback handling GNSS receiver hardware subcommands, installed by the driver.
    /// When `None` (default), `gps on|off|sync|period|firstfix|once` return unsupported.
    pub gnss_control: Option<crate::GnssController>,
    /// Callback returning board power supply measurements, installed by the driver.
    /// When `None` (default), `power` reports the telemetry battery voltage and `n/a` for all sense lines.
    pub supply_readback: Option<crate::SupplyReader>,
    /// Callback returning the board identity string for the `board` CLI command, installed by the
    /// driver. When `None` (default), `board` returns unsupported.
    pub board_readback: Option<fn() -> &'static str>,
    /// Callback returning the board's identify line for the `identify` CLI command, installed by the driver.
    /// When `None` (default), `identify` returns unsupported.
    pub identify_readback: Option<fn() -> &'static str>,
    /// Firmware build timestamp in Unix seconds, shown as the build date by `ver` (`0` omits it)
    pub build_epoch: u32,
    /// Callback checking whether the host supports rebooting, installed by the driver.
    /// When `None` (default) or returning `false`, `reboot` returns an error.
    pub reboot_served: Option<fn() -> bool>,
    /// Callback checking whether the board has a power-off path, installed by the driver.
    /// When `None` (default) or returning `false`, `poweroff` returns an error.
    pub power_off_served: Option<fn() -> bool>,
    /// Callback checking whether the RTC has a valid time for a wake alarm, installed by the driver.
    /// When `None` (default) or returning `false`, `poweroff <minutes>` returns an error.
    #[cfg(feature = "rtc-wake")]
    pub wake_alarm_ready: Option<fn() -> bool>,
    /// Callback checking whether the board can reboot into BLE DFU, installed by the driver.
    /// When `None` (default), `ota coded` and `start ota` reply that the board does not support them.
    pub ota_dfu: Option<crate::DfuCheck>,
    /// Callback handling a remote admin's `set` and `get` lines for board settings, installed by the driver.
    /// When `None` (default), these lines reply with [`UNKNOWN_SETTING`](super::cli::UNKNOWN_SETTING).
    pub board_settings: Option<crate::BoardSettings>,
    /// Callback handling `start ota`, installed by the driver on boards that download their own firmware.
    /// When `None` (default), `start ota` reboots into BLE DFU.
    pub start_ota: Option<crate::StartOta>,
    /// Whether login passwords set via the CLI are persisted across reboots by the driver
    pub login_stored: bool,
    /// Free-text owner/contact info reported in an owner-info reply (`set owner.info`)
    pub owner_info: Vec<u8>,
    /// Interval between periodic zero-hop local adverts (`None` disables, minimum 6h).
    /// They are sent DIRECT with an empty path, so only immediate neighbours record the node.
    pub local_advert_interval: Option<crate::types::Instant>,
    /// Interval between periodic flooded self-adverts (`None` disables, minimum 12h)
    pub self_advert_interval: Option<crate::types::Instant>,
    /// Repeater transmit duty-cycle budget in milliseconds per minute, used to scale QoS token rates (default 6000 ms)
    pub max_airtime_per_minute_ms: u32,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            login: LoginConfig::default(),
            channels: Vec::new(),
            radio: None,
            radio_freq_khz: None,
            tx_power_dbm: 0,
            lbt_mode: LbtMode::default(),
            lbt_rssi_threshold: -90,
            advert_location: None,
            sensed_location: None,
            advert_loc_policy: AdvertLocPolicy::default(),
            self_telemetry: None,
            telemetry_modes: TelemetryModes::default(),
            overwrite_oldest_contact_when_full: true,
            resident_contacts: None,
            origin_scope: None,
            home_region: None,
            send_scope: FloodScope::default(),
            regions: Vec::new(),
            advertised_channels: Vec::new(),
            multi_acks: 1,
            autoadd: AutoAddConfig::default(),
            forwarding_disabled: false,
            clock_settable: false,
            clock_tower: false,
            key_import: true,
            clock_tier: TimeTier::Unset,
            clock_tower_interval_secs: CLOCK_TOWER_INTERVAL_DEFAULT_SECS,
            fem_rxgain: None,
            channel_readback: None,
            gnss_readback: None,
            gnss_control: None,
            supply_readback: None,
            board_readback: None,
            identify_readback: None,
            build_epoch: 0,
            reboot_served: None,
            power_off_served: None,
            #[cfg(feature = "rtc-wake")]
            wake_alarm_ready: None,
            ota_dfu: None,
            board_settings: None,
            start_ota: None,
            login_stored: false,
            owner_info: Vec::new(),
            local_advert_interval: None,
            self_advert_interval: Some(12 * 60 * 60 * 1000), // Default 12 hours
            max_airtime_per_minute_ms: 6_000,
        }
    }
}

impl Config {
    /// Effective flood scope for originated FLOOD packets: a session override (`send_scope`) takes
    /// precedence over the node default (`origin_scope`).
    #[must_use]
    pub fn flood_scope(&self) -> Option<[u8; 16]> {
        match self.send_scope {
            FloodScope::Unscoped => None,
            FloodScope::Key(key) | FloodScope::Pinned(key) => Some(key),
            FloodScope::Default => self.origin_scope,
        }
    }

    /// Add the public hashtag channel `name` (preserving case) to the advertised list.
    /// A name that is not a valid hashtag channel or that would exceed capacity is rejected.
    /// Duplicate names are ignored.
    pub fn add_advertised_channel(&mut self, name: Vec<u8>) -> Result<(), crate::types::ProtoError> {
        if !transport::is_hashtag_channel_name(&name) {
            return Err(crate::types::ProtoError::Other("not a public #channel name"));
        }
        if self.advertised_channels.contains(&name) {
            return Ok(());
        }
        if self.advertised_channels.len() >= crate::budget::ADVERTISED_CHANNELS_CAP {
            return Err(crate::types::ProtoError::Other("advertised channel list full"));
        }
        self.advertised_channels.push(name);
        Ok(())
    }

    /// Stop advertising `name`, reporting whether it was listed
    pub fn remove_advertised_channel(&mut self, name: &[u8]) -> bool {
        let before = self.advertised_channels.len();
        self.advertised_channels.retain(|n| n != name);
        self.advertised_channels.len() != before
    }

    /// Replace the advertised list, keeping only hashtag channel names, each once, within budget
    pub fn set_advertised_channels(&mut self, names: Vec<Vec<u8>>) {
        self.advertised_channels.clear();
        for name in names {
            let _ = self.add_advertised_channel(name);
        }
    }
}

impl<F: PacketFilter> MeshCoreProto<F> {
    /// Apply one [`NodeSetting`] to in-RAM identity/config, validating where a value has a range.
    /// Shared by [`Command::Configure`](super::Command::Configure) and the admin CLI. RAM only.
    pub(super) fn apply_setting(&mut self, setting: NodeSetting) -> Result<(), ProtoError> {
        match setting {
            NodeSetting::Name(name) => self.identity.name = name,
            NodeSetting::PathHashMode(mode) => {
                // Wire mode 0..=2 maps to a 1..=3 originating hash width
                if mode > 2 {
                    return Err(ProtoError::Other("path-hash mode out of 0..=2"));
                }
                self.identity.set_path_hash_size(mode + 1)?;
            }
            NodeSetting::MultiAcks(n) => self.cfg.multi_acks = n,
            NodeSetting::ManualAdd(on) => self.cfg.autoadd.manual_add = on,
            NodeSetting::AutoAdd { config, max_hops } => {
                // Bit 0 is the overwrite-oldest control, not a role bit: strip it from the role
                // mask so role-0 adverts do not pass the gate when overwrite is enabled.
                self.cfg.autoadd.role_mask = config & !AUTO_ADD_OVERWRITE_OLDEST;
                self.cfg.autoadd.max_hops = max_hops;
                self.cfg.overwrite_oldest_contact_when_full = config & AUTO_ADD_OVERWRITE_OLDEST != 0;
            }
            NodeSetting::AutoAddBits(config) => {
                let max_hops = self.cfg.autoadd.max_hops;
                return self.apply_setting(NodeSetting::AutoAdd { config, max_hops });
            }
            NodeSetting::OriginScope(scope) => self.cfg.origin_scope = scope,
            NodeSetting::HomeRegion(key) => self.cfg.home_region = key,
            NodeSetting::SendScope(scope) => self.cfg.send_scope = scope,
            NodeSetting::Repeat(on) => {
                #[cfg(feature = "client-repeat")]
                if on && self.identity.role == super::advert::Role::Chat && !self.has_repeat_carrier() {
                    return Err(ProtoError::Other("no repeat carrier in this band"));
                }
                self.cfg.forwarding_disabled = !on;
            }
            NodeSetting::LoopDetect(ld) => self.identity.forward.loop_detect = ld,
            NodeSetting::FloodMaxUnscoped(n) => self.identity.forward.flood_max_unscoped = n,
            NodeSetting::FloodMaxAdvert(n) => self.identity.forward.flood_max_advert = n,
            NodeSetting::FloodMax(n) => self.identity.forward.flood_max = n,
            NodeSetting::RepeatUnrestrictedHops(n) => {
                self.identity.forward.repeat_unrestricted_hops = n;
            }
            NodeSetting::RepeatRestrictPathHashSize(n) => {
                self.identity.forward.repeat_restrict_path_hash_size = n;
            }
            NodeSetting::OwnerInfo(info) => self.cfg.owner_info = info,
            NodeSetting::RegionKeys(keys) => self.identity.forward.transport_keys = keys,
            NodeSetting::Regions(mut regions) => {
                regions.truncate(crate::budget::REGIONS_CAP);
                self.identity.forward.transport_keys = transport::derived_transport_keys(&regions);
                self.cfg.regions = regions;
            }
            NodeSetting::AdvertisedChannels(names) => self.cfg.set_advertised_channels(names),
            NodeSetting::RadioParams {
                freq_khz,
                spreading_factor,
                bandwidth_khz,
                coding_rate,
            } => {
                self.cfg.radio_freq_khz = NonZeroU32::new(freq_khz);
                if let Some(Modem::Lora(rc)) = self.cfg.radio.as_mut() {
                    rc.sf = spreading_factor;
                    rc.bw_hz = crate::airtime::RadioConfig::bw_hz_from_khz(bandwidth_khz);
                    rc.cr_denom = coding_rate;
                }
            }
            NodeSetting::TxPower(dbm) => self.cfg.tx_power_dbm = dbm,
            // DevicePin is applied and persisted board-side, and is accepted here as a no-op
            // so all settings share a single Configure path.
            NodeSetting::DevicePin(_) => {}
            NodeSetting::Lbt { mode, rssi_threshold } => {
                if !(LBT_RSSI_MIN_DBM..=LBT_RSSI_MAX_DBM).contains(&rssi_threshold) {
                    return Err(ProtoError::Other("LBT RSSI threshold out of -110..=-40 dBm"));
                }
                // Mode availability is not visible here, so the radio driver degrades unsupported
                // modes (Cad to Rssi).
                self.cfg.lbt_mode = mode;
                self.cfg.lbt_rssi_threshold = rssi_threshold;
            }
            NodeSetting::AdvertLocation(loc) => self.cfg.advert_location = loc,
            NodeSetting::SensedLocation(loc) => self.cfg.sensed_location = loc,
            NodeSetting::AdvertLocPolicy(policy) => self.cfg.advert_loc_policy = policy,
            NodeSetting::TelemetryModes(modes) => self.cfg.telemetry_modes = modes,
            // Timezone is owned by the board, persisted on the way through and restored at boot
            NodeSetting::TimezoneRule { .. } | NodeSetting::TimezoneFollowNetwork(_) => {}
            NodeSetting::LocalAdvertInterval(interval) => self.cfg.local_advert_interval = interval,
            NodeSetting::SelfAdvertInterval(interval) => self.cfg.self_advert_interval = interval,
            NodeSetting::ClockTower(on) => self.cfg.clock_tower = on,
            NodeSetting::ClockTowerInterval(secs) => {
                self.cfg.clock_tower_interval_secs = secs.max(CLOCK_TOWER_INTERVAL_MIN_SECS);
            }
            NodeSetting::AllowReadOnly(on) => self.cfg.login.allow_read_only = on,
            NodeSetting::KeepAliveInterval(secs) => {
                if secs != 0 && !(login::KEEP_ALIVE_MIN_SECS..=login::KEEP_ALIVE_MAX_SECS).contains(&secs) {
                    return Err(ProtoError::Other("keep-alive interval out of 800..=4080 s"));
                }
                self.cfg.login.keep_alive_secs = secs - secs % login::KEEP_ALIVE_UNIT_SECS;
            }
            NodeSetting::KeyImport(on) => self.cfg.key_import = on,
            // Power, front end, and CAD pin settings are owned by the board, persisted and restored at boot
            NodeSetting::PowerPolicy(_)
            | NodeSetting::SleepListenSecs(_)
            | NodeSetting::GnssFixIntervalSecs(_)
            | NodeSetting::GnssUserOff(_)
            | NodeSetting::GnssAcquisition { .. }
            | NodeSetting::BleEnabled(_)
            | NodeSetting::UsbData(_)
            | NodeSetting::FemRxGain(_)
            | NodeSetting::CadPin(_) => {}
            #[cfg(feature = "battery-assume")]
            NodeSetting::BatteryAssume(_) => {}
            #[cfg(feature = "battery-floor")]
            NodeSetting::BatteryFloor(_) => {}
            NodeSetting::Extension { key, value } => self.filter.apply_setting(key, value),
            #[cfg(feature = "repeater")]
            NodeSetting::QosMode(mode) => self.qos.set_mode(mode),
            #[cfg(feature = "repeater")]
            NodeSetting::QosFlags(flags) => self.qos.set_flags(flags),
            #[cfg(feature = "repeater")]
            NodeSetting::QosOverrides(overrides) => self.qos.restore_overrides(&overrides),
        }
        Ok(())
    }
}
