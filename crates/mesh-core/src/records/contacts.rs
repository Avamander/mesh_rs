//! Contact, advert and room access records

use super::*;

/// A learned return route to a peer (hash width and hop bytes in packet order)
#[derive(Debug, PartialEq, Eq, Encode, RecordDecode)]
pub struct PathRecord {
    /// Per-hop hash width, 1..=3 (the wire encodes it in two bits)
    #[n(0)]
    pub hash_size: u8,
    /// `hop_count * hash_size` bytes, in packet order
    #[cbor(n(1), with = "minicbor::bytes")]
    pub hops: Vec<u8>,
}


/// A contact record. Appended only on material change (new key/path/name) to preserve flash wear
#[derive(Debug, PartialEq, Eq, Encode, RecordDecode)]
pub struct ContactRecord {
    #[n(0)]
    pub version: u8,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub public_key: [u8; 32],
    /// Unvalidated display name bytes
    #[cbor(n(2), with = "minicbor::bytes")]
    pub name: Vec<u8>,
    /// The advert type byte (role in the low nibble)
    #[n(3)]
    pub adv_type: u8,
    #[n(4)]
    pub favourite: bool,
    /// The peer's own last advert timestamp, on their clock
    #[n(5)]
    pub last_advert_ts: u32,
    /// Local wall-clock timestamp of the last material change, used to sort the contact list
    #[n(6)]
    pub lastmod: u32,
    #[n(7)]
    pub position: Option<LatLon>,
    /// Hop count on the return route (superseded by `path` for routing, kept for UI)
    #[n(8)]
    pub path_hops: Option<u8>,
    /// The learned return route, preserving paths across reboots
    #[n(9)]
    pub path: Option<PathRecord>,
    /// Wall-clock time of the last packet received from or sent to this peer, used to rank contacts at boot restore.
    /// Additive field: a record without it decodes `None`, and the rank uses `lastmod`.
    #[n(10)]
    pub last_active: Option<u32>,
    /// The whole flags byte managed by the client.
    /// The low bit is `favourite`, and the upper bits are per-contact telemetry permissions the node only echoes back.
    /// Additive field: an older record decodes `None`, and `favourite` is then the only bit.
    #[n(11)]
    pub flags: Option<u8>,
    /// Room resume cursor, the newest signed post timestamp received from this peer.
    /// It is sent in the next room login, so the room resumes its push from that post.
    /// Additive field: an older record decodes `None`, which is read as 0 and causes one full replay.
    #[n(12)]
    pub sync_since: Option<u32>,
}


impl Record for ContactRecord {
    fn version(&self) -> u8 {
        self.version
    }
}

/// Return the restored client-managed flags byte, falling back to `favourite` in bit 0 for older
/// records.
#[must_use]
pub fn contact_flags(r: &ContactRecord) -> u8 {
    r.flags.unwrap_or(u8::from(r.favourite))
}

/// The public-key prefix a contact record is filed and ranked under
#[must_use]
pub fn record_prefix(r: &ContactRecord) -> [u8; 8] {
    key_prefix(&r.public_key)
}

/// The first 8 bytes of `public_key`, which [`contact_key`](super::keys::contact_key) and
/// [`advert_key`](super::keys::advert_key) file a contact under.
#[must_use]
pub fn key_prefix(public_key: &[u8; 32]) -> [u8; 8] {
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&public_key[..8]);
    prefix
}

/// Position quantization step in 1e-6 degrees (0.01°, approximately 1.1 km)
pub const COARSE_E6: i32 = 10_000;

/// Round `deg_e6` to the nearest [`COARSE_E6`], rounding ties away from zero
#[must_use]
pub fn coarse_e6(deg_e6: i32) -> i32 {
    let half = COARSE_E6 / 2;
    let toward = if deg_e6 >= 0 { half } else { -half };
    (deg_e6.saturating_add(toward) / COARSE_E6) * COARSE_E6
}

/// The raw signed advert of a contact, used for export and resharing after RAM eviction.
/// It is written only when the advert content changes.
#[derive(Debug, PartialEq, Eq, Encode, RecordDecode)]
pub struct AdvertRecord {
    #[n(0)]
    pub version: u8,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub payload: Vec<u8>,
}


impl Record for AdvertRecord {
    fn version(&self) -> u8 {
        self.version
    }
}

/// Who may use this node's room, stored whole and rewritten whenever an entry moves
#[derive(Debug, PartialEq, Eq, Encode, RecordDecode)]
pub struct AclRecord {
    #[n(0)]
    pub version: u8,
    #[n(1)]
    pub entries: Vec<AclEntryRecord>,
}


/// One permission grant: whose key, and what it may do
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, RecordDecode)]
pub struct AclEntryRecord {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub pubkey: [u8; 32],
    #[n(1)]
    pub perms: u8,
}


impl Record for AclRecord {
    fn version(&self) -> u8 {
        self.version
    }
}
