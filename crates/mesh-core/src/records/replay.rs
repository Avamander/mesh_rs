//! Replay of stored records into a fresh engine before it handles its first packet.
//!
//! Each replay drains the engine's outputs as it goes, so a restore queues no write: replaying a contact emits
//! `Event::ContactStored`, which a driver would otherwise persist again.

use super::*;
use crate::engine::{Input, NodeEngine, Output};
use crate::proto::meshcore::header::Path;
use crate::proto::meshcore::state::State;
use crate::proto::meshcore::{Command, MeshCoreProto, NodeSetting, PacketFilter};
use crate::types::ProtoError;

/// A stored record a replay skipped
#[derive(Debug)]
pub enum ReplayIssue {
    /// The engine rejected a stored record of this kind (`setting`, `channel` or `contact`)
    Rejected { kind: &'static str, err: ProtoError },
    /// The stored channel in this slot has an unusable key
    UnusableChannel(u8),
}

/// Drain `outputs`, reporting each `CmdError` as a rejected record of `kind`
fn drain_rejections<F: PacketFilter>(
    outputs: &mut Vec<Output<MeshCoreProto<F>>>,
    kind: &'static str,
    issue: &mut impl FnMut(ReplayIssue),
) {
    for out in outputs.drain(..) {
        if let Output::CmdError(err) = out {
            issue(ReplayIssue::Rejected { kind, err });
        }
    }
}

/// Replay stored settings as `Configure` commands overlaid on the defaults.
/// Settings come first, so nothing advertises under a default it is about to replace.
pub fn replay_settings<F: PacketFilter>(
    engine: &mut NodeEngine<MeshCoreProto<F>>,
    state: &mut State,
    settings: &[NodeSetting],
    issue: &mut impl FnMut(ReplayIssue),
) {
    let mut outputs = Vec::new();
    for setting in settings {
        engine.handle(
            state,
            Input::AppCmd {
                cmd: Command::Configure(setting.duplicate()),
                now: 0,
            },
            &mut outputs,
        );
        drain_rejections(&mut outputs, "setting", issue);
    }
}

/// Replay stored group channels as `SetChannel` into an engine built with none.
/// A channel with an unusable key is skipped.
pub fn replay_channels<F: PacketFilter>(
    engine: &mut NodeEngine<MeshCoreProto<F>>,
    state: &mut State,
    channels: &[ChannelRecord],
    issue: &mut impl FnMut(ReplayIssue),
) {
    let mut outputs = Vec::new();
    for ch in channels {
        let Some(group) = ch.group() else {
            issue(ReplayIssue::UnusableChannel(ch.index));
            continue;
        };
        engine.handle(
            state,
            Input::AppCmd {
                cmd: Command::SetChannel {
                    channel_idx: ch.index,
                    channel: Some(group),
                },
                now: 0,
            },
            &mut outputs,
        );
        drain_rejections(&mut outputs, "channel", issue);
    }
}

/// Replay stored contacts as `AddUpdateContact` commands, with paths of out-of-range hash widths dropped to no path,
/// and return how many were replayed.
/// Only the best-ranked [`State::contact_cap`] by [`hot_set`] are replayed, and the rest are read from the store when a
/// DM faults one back, since feeding them all would evict down to the same count at one demotion per record.
pub fn replay_contacts<F: PacketFilter>(
    engine: &mut NodeEngine<MeshCoreProto<F>>,
    state: &mut State,
    mut contacts: Vec<ContactRecord>,
    issue: &mut impl FnMut(ReplayIssue),
) -> usize {
    if contacts.is_empty() {
        return 0;
    }
    let resident = hot_set(&contacts, state.contact_cap());
    // Pre-allocate to avoid memory spikes from doubling reallocations
    engine.reserve_contacts(state, resident.len());
    let mut outputs = Vec::new();
    for &i in &resident {
        let Some(c) = contacts.get_mut(i) else {
            continue;
        };
        // The records are dropped after the replay, so each name and path is moved out whole
        let out_path = c.path.take().and_then(|p| Path::new(p.hash_size, p.hops).ok());
        engine.handle(
            state,
            Input::AppCmd {
                cmd: Command::AddUpdateContact {
                    public_key: c.public_key,
                    adv_type: c.adv_type,
                    flags: contact_flags(c),
                    out_path,
                    name: core::mem::take(&mut c.name),
                    gps_lat: c.position.map(|ll| ll.lat),
                    gps_lon: c.position.map(|ll| ll.lon),
                    last_advert_ts: c.last_advert_ts,
                    lastmod: Some(c.lastmod),
                    // The peer's LRU stamp when stored, which the handler maps onto this run's clock.
                    // A stored `0` is a contact never received from.
                    last_active: c.last_active.map(core::num::NonZeroU32::new),
                    token: None,
                },
                now: 0,
            },
            &mut outputs,
        );
        drain_rejections(&mut outputs, "contact", issue);
        // The room resume cursor is not an `AddUpdateContact` field, so set it with the same forward-only advance a
        // push uses. A record without a cursor leaves it at 0.
        if let Some(since) = c.sync_since.filter(|&s| s > 0) {
            state.advance_sync_since(&c.public_key, since);
        }
    }
    resident.len()
}

/// Seat a stored permission table in written order.
/// Applied through [`State::set_acl`] so a record from a build with a larger table meets this one's cap and eviction.
pub fn replay_acl(state: &mut State, record: &AclRecord) {
    for entry in &record.entries {
        state.set_acl(entry.pubkey, entry.perms);
    }
}
