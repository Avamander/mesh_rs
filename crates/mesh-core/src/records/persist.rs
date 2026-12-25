//! Records written from engine state, commands and events, and the fingerprints that gate contact writes to material
//! changes.

use core::num::NonZeroU32;

use super::*;
use crate::map::SmallMap;
use crate::proto::meshcore::cli::CadTune;
use crate::proto::meshcore::header::Path;
use crate::proto::meshcore::state::{AclEntry, ContactInfo, GpsLocation, State};
use crate::proto::meshcore::{Command, ContactSnapshot, Event, NodeSetting};
use crate::{DedupKey, DedupSeen, SeenSet};

/// Config record written for a command before the engine applies it, or `None` when the command changes no stored
/// setting.
/// A rejected setting is still written and is rejected again on replay.
#[must_use]
pub fn command_write(cmd: &Command) -> Option<ConfigRecord> {
    match cmd {
        Command::Configure(setting) => ConfigRecord::from_setting(setting),
        _ => None,
    }
}

/// A record written for a state change the engine announces with an event
#[derive(Debug, PartialEq, Eq)]
pub enum ConfigWrite {
    /// One setting, filed under [`ConfigValue::key`]
    Config(ConfigRecord),
    /// A channel's scope fields with an empty name, patched onto the slot's stored record
    ChannelScope(ChannelRecord),
    /// All three login passwords, filed whole
    Login(LoginRecord),
}

/// Record written for an event outside `Command::Configure`: the admin CLI's `set`, `region`, `scope` and password
/// commands, `SetDefaultScope` and `SetChannelScope`.
/// `CadTune::Hold` pins the offset the radio driver measured, so it maps to no write here.
#[must_use]
pub fn config_change_write(ev: &Event) -> Option<ConfigWrite> {
    let setting = match ev {
        Event::RegionsChanged(regions) => {
            return Some(ConfigWrite::Config(ConfigRecord::new(ConfigValue::regions(regions))));
        }
        Event::AdvertisedChannelsChanged(names) => {
            return Some(ConfigWrite::Config(ConfigRecord::new(
                ConfigValue::advertised_channels(names),
            )));
        }
        Event::SettingChanged(setting) => return ConfigRecord::from_setting(setting).map(ConfigWrite::Config),
        Event::LoginPasswordsChanged(passwords) => {
            return Some(ConfigWrite::Login(LoginRecord {
                version: RECORD_VERSION,
                admin: passwords.admin.clone(),
                guest: passwords.guest.clone(),
                ro: passwords.ro.clone(),
            }));
        }
        Event::OriginScopeChanged(key) => NodeSetting::OriginScope(*key),
        Event::HomeRegionChanged(key) => NodeSetting::HomeRegion(*key),
        Event::FemRxGainChanged(on) => NodeSetting::FemRxGain(*on),
        Event::LbtChanged { mode, rssi_threshold } => NodeSetting::Lbt {
            mode: *mode,
            rssi_threshold: *rssi_threshold,
        },
        // A pinned offset is stored, a learned one and the probe cadence are not
        Event::CadTune(CadTune::Pin(offset)) => NodeSetting::CadPin(Some(*offset)),
        Event::CadTune(CadTune::Auto) => NodeSetting::CadPin(None),
        Event::ChannelScopeChanged { channel_idx, channel } => {
            let mut record = ChannelRecord {
                version: RECORD_VERSION,
                index: *channel_idx,
                name: Vec::new(),
                secret: channel.secret,
                key_len: channel.key_len as u8,
                scope_kind: None,
                scope_key: None,
            };
            record.set_scope(channel.scope);
            return Some(ConfigWrite::ChannelScope(record));
        }
        _ => return None,
    };
    ConfigRecord::from_setting(&setting).map(ConfigWrite::Config)
}

/// FNV-1a step, folding `bytes` into the running hash
fn fnv1a(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Cheap fingerprint of persistent `ContactRecord` fields, ignoring freshness, so a plain advert refresh writes
/// nothing.
/// Location folds in at [`coarse_e6`], so a fix jittering inside one cell writes nothing either.
#[must_use]
pub fn contact_fingerprint(c: &ContactInfo) -> u64 {
    let mut hash = fnv1a(0xcbf2_9ce4_8422_2325, &c.name);
    hash = fnv1a(hash, &[c.role.as_u8(), c.flags]);
    // The room resume cursor is persistent, not freshness: folding it in rewrites the record when a push advances it,
    // so a reboot resumes the room rather than replaying it.
    hash = fnv1a(hash, &c.sync_since.to_le_bytes());
    if let Some(gps) = &c.gps {
        // Divergence: upstream persists any move, a move inside one cell is skipped to spare flash
        hash = fnv1a(hash, &coarse_e6(gps.lat).to_le_bytes());
        hash = fnv1a(hash, &coarse_e6(gps.lon).to_le_bytes());
    }
    if let Some(path) = &c.out_path {
        hash = fnv1a(hash, &[path.hash_size()]);
        hash = fnv1a(hash, path.hops());
    }
    hash
}

/// Fingerprint of the advert's fields (name, role, location), excluding timestamp/signature so bare refreshes avoid
/// blob rewrites.
/// A zero hash folds into 1.
/// Location folds in at [`coarse_e6`].
fn advert_content_fingerprint(c: &ContactInfo) -> NonZeroU32 {
    let mut hash = fnv1a(0xcbf2_9ce4_8422_2325, &c.name);
    hash = fnv1a(hash, &[c.role.as_u8()]);
    if let Some(gps) = &c.gps {
        hash = fnv1a(hash, &coarse_e6(gps.lat).to_le_bytes());
        hash = fnv1a(hash, &coarse_e6(gps.lon).to_le_bytes());
    }
    NonZeroU32::new(hash as u32).unwrap_or(NonZeroU32::MIN)
}

/// Maximum lead of a contact's activity over its stored stamp before the record is rewritten.
/// Bounds wear to one write per contact per day, nothing against the seven-day expiry it feeds.
pub const ACTIVITY_QUANTUM_SECS: u32 = 24 * 60 * 60;

/// Two persist fingerprints (FNV, 32-bit) gating `ContactRecord` and advert blob writes, plus the activity timestamp
/// the record was last written with.
/// A collision skips a write, which the next change corrects.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct PersistFp {
    /// Hash of the material contact fields, gating the `ContactRecord` write
    pub record: u32,
    /// Hash of the advert's fields, gating the advert-blob write.
    /// `None` while the stored blob's content is unknown, so the first advert after boot rewrites it (idempotently).
    pub blob: Option<NonZeroU32>,
    /// The `last_active` stamp in the stored record.
    /// A contact whose live activity outruns this by [`ACTIVITY_QUANTUM_SECS`] is rewritten even when nothing material
    /// changed.
    pub last_active: Option<NonZeroU32>,
}

/// Contact write fingerprints keyed by [`key_prefix`]
pub type ContactFingerprints = SmallMap<[u8; 8], PersistFp>;

/// The fingerprints of the contacts `state` holds after a replay, so an unchanged first advert rewrites nothing.
/// No blob fingerprint: the stored blob's content is unknown without a read, so the first advert rewrites it
/// idempotently.
#[must_use]
pub fn seed_fingerprints(state: &State, capacity: usize) -> ContactFingerprints {
    let mut fps = SmallMap::with_capacity(capacity);
    for c in state.contacts.iter() {
        fps.insert(
            key_prefix(&c.public_key),
            PersistFp {
                record: contact_fingerprint(c) as u32,
                blob: None,
                // Restored timestamp so the catch-up rewrite triggers after real activity
                // rather than immediately after every boot.
                last_active: c.last_active,
            },
        );
    }
    fps
}

/// Drop the fingerprints of contacts absent from the table.
/// The store state for an absent contact is unknown, so re-learning it writes its record once.
pub fn prune_fingerprints(fps: &mut ContactFingerprints, state: &State) {
    fps.retain(|prefix, _| state.contacts.iter().any(|c| key_prefix(&c.public_key) == *prefix));
}

/// The persisted form of a contact, read from the engine's live table (the only place the learned path is stored).
/// Freshness fields (`last_advert_ts`, `lastmod`, `last_active`) are stored but do not gate persistence.
#[must_use]
pub fn to_contact_record(c: &ContactInfo) -> ContactRecord {
    ContactRecord {
        // The record stores `0` for a contact never received from
        last_active: Some(c.last_active.map_or(0, NonZeroU32::get)),
        sync_since: Some(c.sync_since),
        version: RECORD_VERSION,
        public_key: c.public_key,
        name: c.name.to_vec(),
        adv_type: c.role.as_u8(),
        // Both halves of the same byte: `favourite` is what the keep-ordering and every record written before `flags`
        // existed read, `flags` is what the app gets back.
        favourite: c.flags & 1 != 0,
        flags: Some(c.flags),
        last_advert_ts: c.last_advert_ts,
        lastmod: c.lastmod,
        position: c.gps.map(|g| LatLon { lat: g.lat, lon: g.lon }),
        path_hops: c.out_path.as_ref().map(Path::hop_count),
        path: c.out_path.as_ref().map(|p| PathRecord {
            hash_size: p.hash_size(),
            hops: p.hops().to_vec(),
        }),
    }
}

/// Maps a stored `ContactRecord` to a `ContactSnapshot` for `ResumeContact`, the inverse of [`to_contact_record`].
/// Paths with an invalid hash width or past the path limits are dropped.
#[must_use]
pub fn to_contact_snapshot(c: &ContactRecord) -> ContactSnapshot {
    ContactSnapshot {
        public_key: c.public_key,
        name: c.name.clone(),
        adv_type: c.adv_type,
        flags: contact_flags(c),
        last_advert_ts: c.last_advert_ts,
        lastmod: c.lastmod,
        out_path: c
            .path
            .as_ref()
            .and_then(|p| Path::new(p.hash_size, p.hops.clone()).ok()),
        gps: c.position.map(|ll| GpsLocation {
            lat: ll.lat,
            lon: ll.lon,
            updated_ts: c.last_advert_ts,
        }),
        // A record written before the activity stamp existed falls back to `lastmod`, the same stand-in
        // `contact_record_rank` uses, and a stored `0` is a contact never received from.
        last_active: NonZeroU32::new(c.last_active.unwrap_or(c.lastmod)),
        sync_since: c.sync_since.unwrap_or(0),
        // Neither is stored in the contact record: the secret is re-derived on demand, and the advert blob is stored
        // under its own key, read only for Share or Export.
        has_shared_secret: false,
        has_advert: false,
    }
}

/// A contact write produced by [`contact_change`]
#[derive(Debug, PartialEq, Eq)]
pub enum ContactWrite {
    /// The contact's record, filed under [`contact_key`](super::keys::contact_key)
    Contact(ContactRecord),
    /// The contact's raw signed advert, filed under [`advert_key`](super::keys::advert_key)
    Advert { prefix: [u8; 8], record: AdvertRecord },
    /// Remove the contact's record and advert
    Remove([u8; 8]),
}

/// Produce the contact writes an engine event calls for, reading the contact from `state` rather than the event.
/// A record write is gated on [`contact_fingerprint`] and the activity quantum, and an advert blob write on the advert
/// content.
/// `write` returns whether it accepted the write, and a fingerprint moves only for an accepted one, so a rejected write
/// is produced again on the next event for that contact.
/// The return value of `write` for [`ContactWrite::Remove`] is ignored.
pub fn contact_change(
    state: &State,
    ev: &Event,
    fps: &mut ContactFingerprints,
    mut write: impl FnMut(ContactWrite) -> bool,
) {
    let (public_key, is_advert) = match ev {
        Event::Advert { public_key, .. } => (public_key, true),
        Event::PathLearned { peer } => (peer, false),
        // A command mutated the table (client add/push, rename, path reset).
        // The record is written from the table like the path-learned arm and includes no advert, so no blob.
        Event::ContactStored { public_key } => (public_key, false),
        // DM traffic changes nothing material, but it does move the peer up the LRU.
        // Nothing is written unless the stored stamp has fallen a whole quantum behind, as checked below.
        Event::Text { from, .. }
        | Event::CommandData { from, .. }
        | Event::CliCommand { from, .. }
        | Event::SignedText { from, .. } => (from, false),
        // The contact is forgotten, so the record goes with it.
        // The store can hold one this run never wrote, so the removal does not depend on a held fingerprint.
        Event::ContactEvicted { public_key } => {
            let prefix = key_prefix(public_key);
            fps.remove(&prefix);
            write(ContactWrite::Remove(prefix));
            return;
        }
        // A slot lost where the store holds the contact anyway.
        // The record is what the peer's next DM faults back in, so its fingerprint is kept and a re-promotion writes
        // nothing.
        Event::ContactDemoted { .. } => return,
        _ => return,
    };
    // `is_new` fires even when a full table dropped the newcomer, so read the table rather than the event: no entry
    // means there is nothing to persist.
    let Some(c) = state.contact(public_key) else {
        return;
    };
    let prefix = key_prefix(&c.public_key);
    let before = fps.get(&prefix).copied();
    let mut fp = before.unwrap_or_default();

    let record = contact_fingerprint(c) as u32;
    let activity = c.last_active;
    // Either the contact itself changed, or its activity passed the stored timestamp by a whole quantum.
    // Both write the same record with the current timestamp, so a material change also updates the activity.
    let outran = activity.is_some_and(|now| {
        fp.last_active
            .is_none_or(|filed| now.get().saturating_sub(filed.get()) >= ACTIVITY_QUANTUM_SECS)
    });
    if (fp.record != record || outran) && write(ContactWrite::Contact(to_contact_record(c))) {
        fp.record = record;
        fp.last_active = activity;
    }
    // The advert blob is gated on its own hash rather than the record hash, stored only on a new blob
    if is_advert && let Some(blob) = &c.advert_payload {
        let content = Some(advert_content_fingerprint(c));
        if fp.blob != content
            && write(ContactWrite::Advert {
                prefix,
                record: AdvertRecord {
                    version: RECORD_VERSION,
                    payload: blob.clone(),
                },
            })
        {
            fp.blob = content;
        }
    }

    // An absent entry and an empty fingerprint are equivalent, so a rejected contact does not occupy a slot.
    // The map holds up to twice the contact table, dropping non-resident contacts past that limit.
    if Some(fp) != before && fp != PersistFp::default() {
        fps.insert(prefix, fp);
        // Only an insert grows the map, and the contact just written is one the table holds
        if fps.len() > state.contact_cap().saturating_mul(2) {
            prune_fingerprints(fps, state);
        }
    }
}

/// The permission table as one record, written whole because an entry moving reorders the rest
#[must_use]
pub fn acl_record(acl: &[AclEntry]) -> AclRecord {
    AclRecord {
        version: RECORD_VERSION,
        entries: acl
            .iter()
            .map(|e| AclEntryRecord {
                pubkey: e.pubkey,
                perms: e.perms,
            })
            .collect(),
    }
}

/// A fold over the permission table that moves whenever an entry is added, dropped or re-permissioned, and over its
/// order too, which an eviction changes.
#[must_use]
pub fn acl_fingerprint(acl: &[AclEntry]) -> u64 {
    acl.iter().fold(0xcbf2_9ce4_8422_2325, |h, e| {
        let key = u64::from_le_bytes(e.pubkey[..8].try_into().unwrap_or_default());
        (h ^ key ^ u64::from(e.perms)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// Maximum age of a dedup snapshot that is still restored, and the same bound on each key inside it.
/// A reboot covers the flood in flight, seconds of traffic, so this is generous.
pub const DEDUP_HORIZON_SECS: u32 = 300;

/// The dedup ring's dispatched or forwarded keys as a record stamped `taken_unix`
#[must_use]
pub fn dedup_record(seen: &[DedupSeen], taken_unix: u32) -> DedupRecord {
    DedupRecord {
        version: RECORD_VERSION,
        taken_unix,
        entries: seen
            .iter()
            .filter(|s| s.roles.dispatch || s.roles.forward)
            .map(|s| DedupEntryRecord {
                key: s.key.0,
                age_secs: u32::try_from(s.age_ms / 1000).unwrap_or(u32::MAX),
                roles: u8::from(s.roles.dispatch) | (u8::from(s.roles.forward) << 1),
            })
            .collect(),
    }
}

/// The keys of a stored snapshot to seat in the dedup ring at `now_unix`.
/// Empty when the snapshot is past [`DEDUP_HORIZON_SECS`].
/// Inside it, a key past the horizon is dropped and the rest keep their full age, so the restart's own delay counts.
#[must_use]
pub fn dedup_seen(record: &DedupRecord, now_unix: u32) -> Vec<DedupSeen> {
    let elapsed = now_unix.saturating_sub(record.taken_unix);
    if elapsed > DEDUP_HORIZON_SECS {
        return Vec::new();
    }
    record
        .entries
        .iter()
        .filter_map(|e| {
            let age = elapsed.saturating_add(e.age_secs);
            (age <= DEDUP_HORIZON_SECS).then(|| DedupSeen {
                key: DedupKey(e.key),
                age_ms: u64::from(age) * 1000,
                roles: SeenSet {
                    dispatch: e.roles & DEDUP_ROLE_DISPATCH != 0,
                    forward: e.roles & DEDUP_ROLE_FORWARD != 0,
                },
            })
        })
        .collect()
}
