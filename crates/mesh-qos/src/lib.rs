#![no_std]
//! Airtime-based repeater Quality of Service: signed hierarchical token buckets, CBQ priority
//! borrowing, ambient channel-utilization throttling, heavy-hitter flood fairness, and optional
//! adaptive contention pacing.

extern crate alloc;

pub mod cli;
pub mod defaults;
pub mod heavy;
pub mod htb;
pub mod pacing;
pub mod snapshot;

pub use defaults::{DEFAULT_CLASSES, PROFILE_VERSION};
pub use heavy::{HEAVY_SLOTS, HeavySlot};
pub use htb::{ClassStats, Decision, QosEngine};
pub use pacing::{PacingLoop, lbt_post_rx_delay_ms, pacing_delay_ms, post_budget_jitter_ms};
pub use snapshot::{ClassSnapshot, QosSnapshot};

/// Number of relay traffic classes
pub const CLASS_COUNT: usize = 6;

/// Relay traffic class ordered from highest priority (0) to lowest (5)
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum QosClass {
    /// Direct/TDirect Ack and Multipart confirmations
    DirectControl = 0,
    /// Direct/TDirect routed application traffic (TxtMsg, Req, Response, Path, AnonReq, Advert, GrpTxt, GrpData)
    DirectData = 1,
    /// Flood/TFlood interactive traffic (TxtMsg, Req, Response, AnonReq, Path, Ack)
    FloodInteractive = 2,
    /// Flood/TFlood group chat (GrpTxt)
    FloodGroup = 3,
    /// Flood/TFlood node adverts (Advert)
    FloodAdvert = 4,
    /// Direct Trace, Control, RawCustom, unknown, and Flood GrpData, RawCustom, unknown
    Bulk = 5,
}

impl QosClass {
    /// Every class in priority order
    pub const ALL: [QosClass; CLASS_COUNT] = [
        QosClass::DirectControl,
        QosClass::DirectData,
        QosClass::FloodInteractive,
        QosClass::FloodGroup,
        QosClass::FloodAdvert,
        QosClass::Bulk,
    ];

    /// Classify a MeshCore `(payload_type, is_flood)` pair into its relay QoS class
    #[must_use]
    pub const fn classify(payload_type: u8, is_flood: bool) -> QosClass {
        if !is_flood {
            match payload_type {
                3 | 10 => QosClass::DirectControl,
                0 | 1 | 2 | 4 | 5 | 6 | 7 | 8 => QosClass::DirectData,
                _ => QosClass::Bulk,
            }
        } else {
            match payload_type {
                0 | 1 | 2 | 3 | 7 | 8 => QosClass::FloodInteractive,
                5 => QosClass::FloodGroup,
                4 => QosClass::FloodAdvert,
                _ => QosClass::Bulk,
            }
        }
    }

    /// Decode a class index (`0..CLASS_COUNT`)
    #[must_use]
    pub const fn from_index(idx: u8) -> Option<QosClass> {
        match idx {
            0 => Some(QosClass::DirectControl),
            1 => Some(QosClass::DirectData),
            2 => Some(QosClass::FloodInteractive),
            3 => Some(QosClass::FloodGroup),
            4 => Some(QosClass::FloodAdvert),
            5 => Some(QosClass::Bulk),
            _ => None,
        }
    }

    /// Parse a CLI class name
    #[must_use]
    pub fn from_name(name: &str) -> Option<QosClass> {
        match name {
            "dctrl" => Some(QosClass::DirectControl),
            "ddata" => Some(QosClass::DirectData),
            "fint" => Some(QosClass::FloodInteractive),
            "fgrp" => Some(QosClass::FloodGroup),
            "fadv" => Some(QosClass::FloodAdvert),
            "bulk" => Some(QosClass::Bulk),
            _ => None,
        }
    }

    /// Discriminant index of this class
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Short CLI and telemetry name of this class
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            QosClass::DirectControl => "dctrl",
            QosClass::DirectData => "ddata",
            QosClass::FloodInteractive => "fint",
            QosClass::FloodGroup => "fgrp",
            QosClass::FloodAdvert => "fadv",
            QosClass::Bulk => "bulk",
        }
    }

    /// Array index (`0..CLASS_COUNT`)
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// True for classes carrying flood-amplified traffic
    #[must_use]
    pub const fn is_flood_class(self) -> bool {
        matches!(
            self,
            QosClass::FloodInteractive | QosClass::FloodGroup | QosClass::FloodAdvert | QosClass::Bulk
        )
    }

    /// True for classes covered by per-flow heavy-hitter fairness
    #[must_use]
    pub const fn tracks_heavy_hitter(self) -> bool {
        matches!(
            self,
            QosClass::FloodInteractive | QosClass::FloodAdvert | QosClass::Bulk
        )
    }
}

/// Number of outbound transmit queue bands (`Local` plus [`CLASS_COUNT`] relay classes)
pub const BAND_COUNT: usize = 1 + CLASS_COUNT;

/// Transmit queue priority band, ordered most-urgent first (`Local` = 0, then [`QosClass`] 1..=6)
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Debug, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum TxBand {
    /// Originated by this node (admin CLI replies, status, own adverts) and never shed by relay QoS
    #[default]
    Local = 0,
    DirectControl = 1,
    DirectData = 2,
    FloodInteractive = 3,
    FloodGroup = 4,
    FloodAdvert = 5,
    Bulk = 6,
}

impl TxBand {
    /// Band for a relayed QoS class
    #[must_use]
    pub const fn from_class(class: QosClass) -> TxBand {
        match class {
            QosClass::DirectControl => TxBand::DirectControl,
            QosClass::DirectData => TxBand::DirectData,
            QosClass::FloodInteractive => TxBand::FloodInteractive,
            QosClass::FloodGroup => TxBand::FloodGroup,
            QosClass::FloodAdvert => TxBand::FloodAdvert,
            QosClass::Bulk => TxBand::Bulk,
        }
    }

    /// Relay QoS class of this band, or `None` for [`TxBand::Local`]
    #[must_use]
    pub const fn class(self) -> Option<QosClass> {
        match self {
            TxBand::Local => None,
            TxBand::DirectControl => Some(QosClass::DirectControl),
            TxBand::DirectData => Some(QosClass::DirectData),
            TxBand::FloodInteractive => Some(QosClass::FloodInteractive),
            TxBand::FloodGroup => Some(QosClass::FloodGroup),
            TxBand::FloodAdvert => Some(QosClass::FloodAdvert),
            TxBand::Bulk => Some(QosClass::Bulk),
        }
    }

    /// Array index (`0..BAND_COUNT`)
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Queue capacity for this band under FQ-CoDel bounds
    #[must_use]
    pub const fn queue_cap(self) -> usize {
        match self {
            TxBand::Local | TxBand::DirectControl | TxBand::DirectData => 8,
            TxBand::FloodInteractive => 6,
            TxBand::FloodGroup | TxBand::FloodAdvert | TxBand::Bulk => 4,
        }
    }

    /// True when a full band drops its oldest queued frame rather than the newest
    #[must_use]
    pub const fn drop_head_on_full(self) -> bool {
        matches!(
            self,
            TxBand::FloodInteractive | TxBand::FloodGroup | TxBand::FloodAdvert | TxBand::Bulk
        )
    }
}

/// Per-class quota and scheduling parameters
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ClassConfig {
    /// Guaranteed minimum airtime share in per-mille (`0..=1000`) of `max_airtime_per_minute_ms`
    pub min_permille: u16,
    /// Hard maximum airtime ceiling in per-mille (`0..=1000`)
    pub max_permille: u16,
    /// Committed token bucket burst depth in milliseconds of airtime
    pub burst_ms: u16,
    /// Borrowing and scheduling priority (`0` = highest)
    pub prio: u8,
    /// Maximum queue sojourn time in milliseconds before dropping a stale relay (`0` = never expire)
    pub stale_ttl_ms: u16,
}

/// Compact persisted operator override for one class
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ClassOverride {
    pub class_idx: u8,
    pub min_permille: u16,
    pub max_permille: u16,
    pub burst_ms: u16,
}

/// Master operating mode of repeater QoS
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum QosMode {
    /// Bypassed completely, so legacy forwarding and scheduling apply
    Off = 0,
    /// Dry-run shadow evaluation updating all counters without shedding any relay
    Monitor = 1,
    /// Active enforcement
    #[default]
    On = 2,
}

impl QosMode {
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<QosMode> {
        match v {
            0 => Some(QosMode::Off),
            1 => Some(QosMode::Monitor),
            2 => Some(QosMode::On),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            QosMode::Off => "off",
            QosMode::Monitor => "monitor",
            QosMode::On => "on",
        }
    }
}

/// Granular subsystem feature bitmask
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct QosFlags(pub u8);

impl QosFlags {
    /// HTB per-class admission and `ChUtil` storm throttling
    pub const ADMISSION: u8 = 1 << 0;
    /// Class-aware `TxQueue`, preemption, hop-ordered flood ties, ADRR, and stale-TTL expiry
    pub const SCHEDULER: u8 = 1 << 1;
    /// EDCA uniform adaptive contention pacing with closed-loop LBT/CRC AIMD (default off)
    pub const PACING: u8 = 1 << 2;
    /// Five-minute EWMA per-flow heavy-hitter dampener for `fint`, `fadv`, and `bulk`
    pub const FAIRNESS: u8 = 1 << 3;
    /// All recognized flag bits
    pub const ALL: u8 = Self::ADMISSION | Self::SCHEDULER | Self::PACING | Self::FAIRNESS;
    /// Default flags on a fresh repeater build: admission, scheduler, and fairness on with pacing off
    pub const DEFAULT_BITS: u8 = Self::ADMISSION | Self::SCHEDULER | Self::FAIRNESS;

    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    #[must_use]
    pub const fn from_bits_truncate(bits: u8) -> QosFlags {
        QosFlags(bits & Self::ALL)
    }

    #[must_use]
    pub const fn contains(self, bit: u8) -> bool {
        (self.0 & bit) != 0
    }

    pub fn set(&mut self, bit: u8, on: bool) {
        if on {
            self.0 |= bit & Self::ALL;
        } else {
            self.0 &= !bit;
        }
    }
}

impl Default for QosFlags {
    fn default() -> QosFlags {
        QosFlags(Self::DEFAULT_BITS)
    }
}

/// Compact runtime QoS settings forwarded from the engine to the radio task
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct QosRadioConfig {
    pub mode: QosMode,
    pub flags: QosFlags,
    /// Per-class committed weights (`min_permille`) used by ADRR across backlogged flood bands
    pub min_permille: [u16; CLASS_COUNT],
    /// Per-class stale-flood sojourn TTLs in milliseconds (`0` disables expiry)
    pub stale_ttl_ms: [u16; CLASS_COUNT],
}

impl Default for QosRadioConfig {
    fn default() -> QosRadioConfig {
        let mut min_permille = [0u16; CLASS_COUNT];
        let mut stale_ttl_ms = [0u16; CLASS_COUNT];
        let mut i = 0;
        while i < CLASS_COUNT {
            min_permille[i] = DEFAULT_CLASSES[i].min_permille;
            stale_ttl_ms[i] = DEFAULT_CLASSES[i].stale_ttl_ms;
            i += 1;
        }
        QosRadioConfig {
            mode: QosMode::default(),
            flags: QosFlags::default(),
            min_permille,
            stale_ttl_ms,
        }
    }
}

impl QosRadioConfig {
    /// True when the class-aware `TxQueue` scheduler is active
    #[must_use]
    pub const fn scheduler_active(self) -> bool {
        matches!(self.mode, QosMode::On) && self.flags.contains(QosFlags::SCHEDULER)
    }

    /// True when adaptive contention pacing is active
    #[must_use]
    pub const fn pacing_active(self) -> bool {
        matches!(self.mode, QosMode::On) && self.flags.contains(QosFlags::PACING)
    }
}

/// Extract the 16-bit heavy-hitter flow key for a relayed packet, or `None` when not tracked
#[must_use]
pub fn extract_flow_key(class: QosClass, payload_type: u8, payload: &[u8]) -> Option<u16> {
    if !class.tracks_heavy_hitter() {
        return None;
    }
    match payload_type {
        // Req, Response, TxtMsg, Path, AnonReq: payload[0] = dest_hash, payload[1] = src_hash
        0 | 1 | 2 | 7 | 8 => {
            let dest = *payload.first()?;
            let src = *payload.get(1)?;
            Some((u16::from(src) << 8) | u16::from(dest))
        }
        // Advert: non-vanity pubkey bytes at offsets 8 and 14
        4 => {
            let b0 = *payload.get(8)?;
            let b1 = *payload.get(14)?;
            Some((u16::from(b0) << 8) | u16::from(b1))
        }
        // GrpData: on-air channel hash byte
        6 => payload.first().map(|&ch| u16::from(ch)),
        _ => None,
    }
}
