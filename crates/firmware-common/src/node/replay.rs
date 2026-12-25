//! Boot-time replay of saved node state into a new engine, synchronously before the engine task
//! spawns, so restored nodes are addressable from the first packet.

use alloc::vec::Vec;

use mesh_core::proto::meshcore::state::State;
use mesh_core::proto::meshcore::{NodeSetting, PacketFilter};
use mesh_core::records::{ReplayIssue, replay_channels, replay_contacts, replay_settings};

use crate::engine::Engine;
use crate::flash_store::persist_config;
use crate::records::{ChannelRecord, ConfigRecord, ContactRecord};
use crate::store_task::Boot;

/// Store a node name like a live rename, used on first boot for the identity's random suffix
pub fn persist_name(name: Vec<u8>) {
    if let Some(record) = ConfigRecord::from_setting(&NodeSetting::Name(name)) {
        persist_config(record);
    }
}

/// The node's stored name among the replayed settings
#[must_use]
pub fn stored_name(settings: &[NodeSetting]) -> Option<&[u8]> {
    settings.iter().find_map(|s| match s {
        NodeSetting::Name(name) => Some(name.as_slice()),
        _ => None,
    })
}

/// Returns the name of a node with a store: the last stored name, or `base` with a suffix made from `suffix`.
/// A generated name is persisted on first boot.
/// Call `resolve_name` before the engine consumes the identity, so the mesh advert, the companion signing copy, and
/// the BLE name all use the same name.
#[must_use]
pub fn resolve_name(settings: &[NodeSetting], base: &str, suffix: [u8; 2]) -> alloc::string::String {
    match stored_name(settings) {
        // An empty stored record reads as no name: everything downstream needs one, and the BLE
        // stack rejects an empty name outright.
        Some(name) if !name.is_empty() => alloc::string::String::from_utf8_lossy(name).into_owned(),
        _ => {
            let name = crate::identity::suffixed_name(base, suffix);
            persist_name(name.clone());
            alloc::string::String::from_utf8_lossy(&name).into_owned()
        }
    }
}

/// Replay the stored state into a new engine.
/// Settings are applied first, so nothing advertises under a default that a stored setting replaces.
/// Channels, contacts, the ACL and the dedup keys follow.
/// The contact buffer, the largest boot allocation, is freed, so the starting tasks can use that memory.
pub fn all<X, F: PacketFilter>(engine: &mut Engine<F>, state: &mut State, boot: &mut Boot<X>) {
    settings(engine, state, &boot.settings);
    channels(engine, state, &boot.channels);
    contacts(engine, state, core::mem::take(&mut boot.contacts));
    crate::durable::restore_acl(state, boot.acl.as_ref());
    dedup(engine, boot.dedup.as_ref());
}

/// Restore the dedup keys stored at power-off, so a reboot during a flood does not forward a packet twice.
/// Key ages are measured from boot, where the engine clock starts.
/// The store has already dropped every key older than its horizon, which covers the duration of a restart.
pub fn dedup<F: PacketFilter>(engine: &mut Engine<F>, record: Option<&crate::records::DedupRecord>) {
    let seen = crate::durable::restorable_dedup(record);
    if seen.is_empty() {
        return;
    }
    defmt::info!("restored {} dedup keys from flash", seen.len());
    engine.restore_dedup(seen, 0);
}

/// Replay stored settings as `Configure` commands overlaid on defaults, logging rejections
pub fn settings<F: PacketFilter>(engine: &mut Engine<F>, state: &mut State, settings: &[NodeSetting]) {
    if settings.is_empty() {
        return;
    }
    // Seed the shared timezone state for the console and status pages on headless boards
    crate::tz::seed(crate::records::timezone_state(settings));
    // A screenless node's fallbacks to the operator's location cannot read the engine config, so it is mirrored here
    for setting in settings {
        if let NodeSetting::AdvertLocation(at) = setting {
            crate::position::set_client_location(*at);
        }
    }
    replay_settings(engine, state, settings, &mut log_issue);
    defmt::info!("restored {} settings from flash", settings.len());
}

/// Replay stored group channels as `SetChannel` into an engine built with no channels.
/// A channel with an unusable key is skipped and logged.
pub fn channels<F: PacketFilter>(engine: &mut Engine<F>, state: &mut State, channels: &[ChannelRecord]) {
    if channels.is_empty() {
        return;
    }
    replay_channels(engine, state, channels, &mut log_issue);
    defmt::info!("restored {} channels from flash", channels.len());
}

/// Replay the best-ranked stored contacts, leaving the rest in flash for a DM to fault back in
pub fn contacts<F: PacketFilter>(engine: &mut Engine<F>, state: &mut State, contacts: Vec<ContactRecord>) {
    if contacts.is_empty() {
        return;
    }
    let stored = contacts.len();
    let resident = replay_contacts(engine, state, contacts, &mut log_issue);
    defmt::info!("restored {} of {} contacts from flash", resident, stored);
}

/// Log a stored record the replay skipped
fn log_issue(issue: ReplayIssue) {
    match issue {
        ReplayIssue::Rejected { kind, err } => defmt::warn!("storage: a stored {=str} was rejected: {}", kind, err),
        ReplayIssue::UnusableChannel(index) => {
            defmt::warn!("storage: channel {=u8} has an unusable key, skipped", index);
        }
    }
}
