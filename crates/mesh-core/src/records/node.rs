//! Single-record node state: the channel seeding marker, login passwords, traffic totals and dedup keys

use super::*;

/// Marker record indicating default channels were seeded at first boot
#[derive(Debug, PartialEq, Eq, Encode, RecordDecode)]
pub struct ChannelsSeededRecord {
    #[n(0)]
    pub version: u8,
}

impl Record for ChannelsSeededRecord {
    fn version(&self) -> u8 {
        self.version
    }
}

/// Repeater/room login passwords stored in flash, overriding build-time defaults
#[derive(Debug, PartialEq, Eq, Encode, RecordDecode)]
pub struct LoginRecord {
    #[n(0)]
    pub version: u8,
    /// Admin login password (`None` or empty disables admin login)
    #[cbor(n(1), with = "minicbor::bytes")]
    pub admin: Option<Vec<u8>>,
    /// Guest login password (`None` or empty disables guest login)
    #[cbor(n(2), with = "minicbor::bytes")]
    pub guest: Option<Vec<u8>>,
    /// Read-only login password (`None` or empty disables read-only login)
    #[cbor(n(3), with = "minicbor::bytes")]
    pub ro: Option<Vec<u8>>,
}

impl Record for LoginRecord {
    fn version(&self) -> u8 {
        self.version
    }
}

/// Cumulative traffic totals persisted across reboots, written periodically and at power-off.
/// Companion protocol responses report since-boot totals, while these provide lifetime baseline
/// counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Encode, RecordDecode)]
pub struct StatsRecord {
    #[n(0)]
    pub version: u8,
    /// Received flood and direct frames
    #[n(1)]
    pub recv_flood: u32,
    #[n(2)]
    pub recv_direct: u32,
    /// Transmitted flood and direct frames
    #[n(3)]
    pub sent_flood: u32,
    #[n(4)]
    pub sent_direct: u32,
    /// Cumulative transmit and receive airtime in seconds
    #[n(5)]
    pub tx_air_secs: u32,
    #[n(6)]
    pub rx_air_secs: u32,
    /// Duplicate packets dropped
    #[n(7)]
    pub dups: u32,
    /// Received packets rejected due to CRC or header errors
    #[n(8)]
    pub recv_errors: u32,
}

impl Record for StatsRecord {
    fn version(&self) -> u8 {
        self.version
    }
}

/// Recent deduplication keys saved at power-off so a node rebooting mid-flood does not re-forward packets already
/// processed.
/// Stamped with the wall clock and restored only when the clock is valid and the keys are within the deduplication
/// window.
#[derive(Debug, PartialEq, Eq, Encode, RecordDecode)]
pub struct DedupRecord {
    #[n(0)]
    pub version: u8,
    /// Wall-clock timestamp when the snapshot was captured
    #[n(1)]
    pub taken_unix: u32,
    #[n(2)]
    pub entries: Vec<DedupEntryRecord>,
}

/// Single deduplication cache entry
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, RecordDecode)]
pub struct DedupEntryRecord {
    #[n(0)]
    pub key: u64,
    /// Seconds before `taken_unix` when this key was last seen
    #[n(1)]
    pub age_secs: u32,
    /// Bitmask of completed packet roles ([`DEDUP_ROLE_DISPATCH`], [`DEDUP_ROLE_FORWARD`])
    #[n(2)]
    pub roles: u8,
}


/// Maximum number of deduplication keys saved in a snapshot
pub const DEDUP_SNAPSHOT_MAX: usize = 32;

/// [`DedupEntryRecord::roles`] bit for a key already dispatched locally
pub const DEDUP_ROLE_DISPATCH: u8 = 0b01;
/// [`DedupEntryRecord::roles`] bit for a key already forwarded
pub const DEDUP_ROLE_FORWARD: u8 = 0b10;

impl Record for DedupRecord {
    fn version(&self) -> u8 {
        self.version
    }
}
