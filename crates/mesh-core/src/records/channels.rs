//! Group channel records and the default channels seeded into an empty store

use super::*;

use crate::proto::meshcore::GroupChannel;

/// A configured group channel
#[derive(Debug, Clone, PartialEq, Eq, Encode, RecordDecode)]
pub struct ChannelRecord {
    #[n(0)]
    pub version: u8,
    /// The slot index (stable identity)
    #[n(1)]
    pub index: u8,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub name: Vec<u8>,
    /// The secret buffer. A 128-bit key occupies the first 16 bytes
    #[cbor(n(3), with = "minicbor::bytes")]
    pub secret: [u8; 32],
    /// Number of significant bytes in `secret`, for example 16 for a 128-bit key.
    /// Zero is the tombstone an older build wrote for a deleted slot.
    #[n(4)]
    pub key_len: u8,
    /// The channel's own flood scope, [`CHANNEL_SCOPE_UNSCOPED`] or [`CHANNEL_SCOPE_KEY`].
    /// An absent or any other value inherits the node default, including in records written without this field.
    #[n(5)]
    pub scope_kind: Option<u8>,
    /// The pinned scope key when `scope_kind` is [`CHANNEL_SCOPE_KEY`]
    #[n(6)]
    pub scope_key: Option<RegionKey>,
}


/// Shared 128-bit key of the "mesh-rs" channel (index 1), baked into every image
pub const DEVELOPMENT_PSK: [u8; 16] = [
    0xB9, 0x3A, 0x0A, 0xB3, 0x86, 0x54, 0xD6, 0x5F, 0x50, 0xE2, 0x47, 0xEF, 0xDE, 0x96, 0xC0, 0x56,
];

/// The channels a store gains on its first boot, and a node without a store runs on, in slot order
#[must_use]
pub fn default_channel_records() -> Vec<ChannelRecord> {
    alloc::vec![
        ChannelRecord::from_group(0, b"Public".to_vec(), &GroupChannel::public()),
        ChannelRecord::from_group(1, b"mesh-rs".to_vec(), &GroupChannel::from_psk16(&DEVELOPMENT_PSK),),
    ]
}

/// `ChannelRecord::scope_kind`: the channel always floods plain, whatever the node default
pub const CHANNEL_SCOPE_UNSCOPED: u8 = 1;
/// `ChannelRecord::scope_kind`: the channel floods under `scope_key`
pub const CHANNEL_SCOPE_KEY: u8 = 2;

impl Record for ChannelRecord {
    fn version(&self) -> u8 {
        self.version
    }
}

impl ChannelRecord {
    /// A tombstone for a deleted slot, as builds that re-seeded the default channels every boot
    /// wrote. The one-time default seeding reads it to leave a deleted default out.
    #[must_use]
    pub fn deleted(index: u8) -> ChannelRecord {
        ChannelRecord {
            version: RECORD_VERSION,
            index,
            name: Vec::new(),
            secret: [0u8; 32],
            key_len: 0,
            scope_kind: None,
            scope_key: None,
        }
    }

    /// Encode a channel's flood scope into this record's scope fields
    pub fn set_scope(&mut self, scope: crate::proto::meshcore::FloodScope) {
        use crate::proto::meshcore::FloodScope;
        (self.scope_kind, self.scope_key) = match scope {
            FloodScope::Default => (None, None),
            // A pin re-derives from the record's own name and secret, so it stores as inherit
            FloodScope::Pinned(_) => (None, None),
            FloodScope::Unscoped => (Some(CHANNEL_SCOPE_UNSCOPED), None),
            FloodScope::Key(k) => (Some(CHANNEL_SCOPE_KEY), Some(RegionKey(k))),
        };
    }

    /// Copy `stored`'s scope onto this record when this record has no scope and they are the same channel
    /// (same name and key).
    /// A record with its own scope keeps it.
    pub fn carry_scope_from(&mut self, stored: &ChannelRecord) {
        if self.scope_kind.is_none()
            && self.name == stored.name
            && self.secret == stored.secret
            && self.key_len == stored.key_len
        {
            self.scope_kind = stored.scope_kind;
            self.scope_key = stored.scope_key;
        }
    }

    /// Whether this record marks the slot deleted rather than configured
    #[must_use]
    pub fn is_deleted(&self) -> bool {
        self.key_len == 0
    }

    /// The full record of a slot holding `group` under `name`
    #[must_use]
    pub fn from_group(index: u8, name: Vec<u8>, group: &GroupChannel) -> ChannelRecord {
        let mut record = ChannelRecord {
            version: RECORD_VERSION,
            index,
            name,
            secret: group.secret,
            key_len: group.key_len as u8,
            scope_kind: None,
            scope_key: None,
        };
        record.set_scope(group.scope);
        record
    }

    /// The group channel, or `None` if the key length is invalid
    #[must_use]
    pub fn group(&self) -> Option<GroupChannel> {
        use crate::proto::meshcore::{FloodScope, group::region_channel_scope};
        let key_len = usize::from(self.key_len);
        let psk = self.secret.get(..key_len)?;
        let mut group = GroupChannel::from_psk(psk).ok()?;
        // A `+` record whose key matches its name floods under that region, re-derived so a
        // companion write that stored an inherit scope cannot strip the lock.
        group.scope = match region_channel_scope(&self.name, &self.secret, key_len) {
            Some(key) => FloodScope::Pinned(key),
            None => match (self.scope_kind, self.scope_key) {
                (Some(CHANNEL_SCOPE_UNSCOPED), _) => FloodScope::Unscoped,
                (Some(CHANNEL_SCOPE_KEY), Some(RegionKey(k))) => FloodScope::Key(k),
                _ => FloodScope::Default,
            },
        };
        Some(group)
    }
}
