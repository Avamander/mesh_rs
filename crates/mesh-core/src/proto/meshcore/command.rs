//! Application command definitions and frame construction.
//!
//! Applications issue [`Command`] values, which the `build` dispatcher passes to the corresponding
//! per-command frame builder.

use super::requests::ReturnRoute;
use super::*;
use crate::sync::Arc;

/// Framing and correlation options for a text message send
#[derive(Clone, Copy)]
struct TextOpts {
    txt_type: txt::TxtType,
    attempt: u8,
    timestamp: Option<u32>,
    token: Option<u64>,
    /// ACK wait in milliseconds of a text the engine does not retransmit, `None` for one it does
    once_ms: Option<u32>,
}

/// Commands from the app to the mesh
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    /// Send a text DM to a contact (by public key).
    /// `token` correlates the resulting [`Event::Sent`](Event::Sent) (`None` when uncorrelated).
    /// `txt_type` selects the content type: [`Plain`](txt::TxtType::Plain) is ACK-tracked, and
    /// [`CliData`](txt::TxtType::CliData) is fire-and-forget and never ACKed.
    /// `attempt` and `timestamp` are encoded into the message so a retry reproduces the ACK CRC, while
    /// `CliData` always uses the node clock so a stale timestamp cannot trip the replay window.
    /// [`SignedPlain`](txt::TxtType::SignedPlain) cannot be originated (room-server redistribution
    /// format).
    SendText {
        to: [u8; 32],
        text: Vec<u8>,
        token: Option<u64>,
        txt_type: txt::TxtType,
        attempt: u8,
        /// When `None`, the engine stamps a first attempt with the current clock, advancing a
        /// supplied first-attempt timestamp only if it collides with an already-issued second.
        timestamp: Option<u32>,
    },
    /// Like [`SendText`](Self::SendText) but addressed by a 6-byte pubkey prefix (the companion
    /// wire form), resolved against the contact table.
    /// Delivers [`Event::SendFailed`] if no contact matches.
    SendTextToPrefix {
        dest_prefix: [u8; 6],
        text: Vec<u8>,
        token: Option<u64>,
        txt_type: txt::TxtType,
        attempt: u8,
        timestamp: Option<u32>,
    },
    /// Send one attempt of a plain text DM without engine retransmission, leaving retries to the caller.
    /// An ACK within `ack_wait_ms` of the key-up delivers [`Event::Ack`] with the CRC of this attempt's
    /// [`Event::Sent`].
    /// `attempt` is 0 to 3, and every attempt of one message has the same `timestamp`.
    /// `None` uses the node clock, advanced past the seconds already issued, and [`state::PendingAck::timestamp`] then
    /// has the value used.
    SendTextOnce {
        to: [u8; 32],
        text: Vec<u8>,
        token: Option<u64>,
        attempt: u8,
        timestamp: Option<u32>,
        ack_wait_ms: u32,
    },
    /// Send an unACKed, non-retransmitted call signalling message to a contact, DIRECT via its path or flooded.
    /// Uses the node clock advanced past prior timestamps, and `token` correlates [`Event::Sent`] with `crc: None`.
    #[cfg(feature = "voice-call")]
    SendCall {
        to: [u8; 32],
        msg: call::CallMessage,
        token: Option<u64>,
    },
    /// Send an ANON_REQ (e.g. an info request) to a node by public key.
    /// A contact is sent it DIRECT over its cached path or flooded without one, and a non-contact is
    /// sent it zero-hop DIRECT.
    /// An info request to a contact without a path fails with [`SendFailReason::NoPath`].
    /// A fresh tag is prepended to `data` and echoed in [`Event::Sent`] as the ID reflected by the
    /// peer's RESPONSE.
    /// `token` correlates the event with this command.
    SendAnonReq {
        to: [u8; 32],
        data: Vec<u8>,
        token: Option<u64>,
    },
    /// Originate a RAW_CUSTOM packet: opaque application bytes sent DIRECT along `path` (never
    /// flooded), transmitted verbatim with no MeshCore framing or encryption.
    SendRawCustom { path: Path, data: Vec<u8> },
    /// Transmit `packet` unchanged with priority `prio`.
    /// `packet` is a complete mesh packet that parses as a [`Frame`].
    SendRawPacket { prio: TxPriority, packet: Vec<u8> },
    /// Originate a zero-hop CONTROL/discovery packet: `payload` is plaintext control bytes starting
    /// with the control byte (`0x80` marker set).
    /// The packet is sent DIRECT with an empty path so no repeater re-floods it.
    SendControl { payload: Vec<u8> },
    /// Send a group text on a configured channel (FLOOD GRP_TXT).
    /// `channel_idx` addresses the channel by table index (the 1-byte wire hash can collide, whereas
    /// the index cannot).
    /// The local node's name is prepended as `"name: text"`.
    /// `timestamp: None` uses the node clock (group messages have no replay window).
    /// `token` is echoed in the loopback [`Event::GroupText`] of the local node's post.
    SendGroupText {
        channel_idx: u8,
        text: Vec<u8>,
        timestamp: Option<u32>,
        token: Option<u64>,
    },
    /// Send a binary datagram on a configured channel (GRP_DATA).
    /// `channel_idx` addresses the channel like [`SendGroupText`](Self::SendGroupText), `data_type`
    /// identifies the payload kind, and `data` is the payload (with no per-sender identity included).
    /// `direct_path: None` floods it, while `Some(path)` routes it DIRECT over the supplied path.
    /// `token` is echoed in the loopback [`Event::GroupData`].
    SendGroupData {
        channel_idx: u8,
        data_type: u16,
        data: Vec<u8>,
        direct_path: Option<Path>,
        token: Option<u64>,
    },
    /// Provision or clear a group channel at `channel_idx` (the app-side join flow).
    /// `Some` writes the channel, and `None` clears the slot to empty so later indices do not shift.
    /// Emits no wire packet or event.
    SetChannel {
        channel_idx: u8,
        channel: Option<GroupChannel>,
    },
    /// Set the flood scope for a channel's originations: `Default` uses the node's scope
    /// resolution, while `Key` and `Unscoped` override it.
    /// The scope is applied in place and announced via [`Event::ChannelScopeChanged`] for persistence.
    /// Fails if the slot is empty.
    /// Emits no wire packet.
    SetChannelScope { channel_idx: u8, scope: FloodScope },
    /// Apply a runtime configuration change in-RAM (name, path-hash mode, multi-acks, auto-add,
    /// ...). Emits no wire packet or event.
    Configure(NodeSetting),
    /// Provision a client `pubkey` with a persistent ACL permission byte (`setperm`).
    /// A guest-role byte removes the entry.
    /// Emits no wire packet.
    /// Callers must be admin-authorized.
    SetPerm { pubkey: [u8; 32], perms: u8 },
    /// Set or clear the default flood scope, upserting the named region first when `key` derives
    /// from `name` so the region name is preserved for `SELF_INFO` readbacks.
    /// `key: None` clears the scope.
    /// A `key` not derived from `name` sets the raw scope key without upserting a region.
    /// Emits [`Event::RegionsChanged`] (if the table changed) and [`Event::OriginScopeChanged`] for
    /// persistence.
    /// Emits no wire packet.
    SetDefaultScope { name: Vec<u8>, key: Option<[u8; 16]> },
    /// Broadcast the local node's signed self-advert (FLOOD)
    Advertise,
    /// Send the local node's signed self-advert zero-hop so immediate neighbours record the local node without
    /// re-flooding.
    AdvertiseLocal,
    /// Query a contact for its telemetry (`GET_TELEMETRY_DATA` request).
    /// The reply is delivered as [`Event::Telemetry`] echoing `token`, or [`Event::SendFailed`] if the
    /// contact is unknown.
    RequestTelemetry { to: [u8; 32], token: Option<u64> },
    /// Probe both directions of the route to a contact: sends a forced-FLOOD telemetry request
    /// whose PATH-return reply is delivered as [`Event::PathDiscoveryResponse`] containing both
    /// paths.
    /// The forward path is cached as the contact's `out_path` only if it has none.
    /// Emits [`Event::Sent`] with the tag, or [`Event::SendFailed`] if the contact is unknown.
    SendPathDiscovery { to: [u8; 32], token: Option<u64> },
    /// Send a contact its return path to the local node: a PATH packet without an extra, sent DIRECT over the
    /// contact's `out_path` and never flooded.
    /// `path` lists the hops from the contact to the local node, which the contact stores as its route for replies.
    /// Emits [`Event::Sent`] without a `crc`, as the packet has no reply.
    /// Emits [`Event::SendFailed`] with [`SendFailReason::NoContact`] for an unknown contact,
    /// [`SendFailReason::NoPath`] for a contact without an `out_path`, or [`SendFailReason::Internal`] when
    /// framing fails.
    SendPathReturn {
        to: [u8; 32],
        path: Path,
        token: Option<u64>,
    },
    /// Broadcast an active node-discovery probe (zero-hop CONTROL).
    /// Each reply within the window is recorded as a direct neighbour (queryable via `GET_NEIGHBOURS`).
    DiscoverNodes,
    /// Query a node (by full public key) for its served regions: sends a DIRECT `ANON_REQ` whose
    /// `RESPONSE` is delivered as [`Event::RegionsReply`]. Requires no prior contact entry.
    RequestRegions { to: [u8; 32] },
    /// Query a node (by full public key) for its advertised public hashtag channels: sends a DIRECT
    /// `ANON_REQ` whose `RESPONSE` is delivered as [`Event::ChannelsReply`].
    /// Requires no prior contact entry.
    RequestChannels { to: [u8; 32] },
    /// Query a contact for its wall-clock time: sends a DIRECT `ANON_REQ` using the caller-provided
    /// random `tag` so recorded replies cannot be replayed across reboots.
    /// The reply is delivered as [`Event::TimeReply`].
    RequestTime { to: [u8; 32], tag: u32 },
    /// Read the direct-neighbour table: delivers a bounded RAM snapshot as
    /// [`Event::Neighbours`] echoing `token`. Emits no wire packet.
    GetNeighbours { token: Option<u64> },
    /// Send a generic `ProtocolRequest` to a contact (`req_type` plus raw payload), subsuming
    /// [`RequestTelemetry`](Self::RequestTelemetry).
    /// Emits [`Event::Sent`] with the tag, and delivers the reply as [`Event::BinaryResponse`] echoing
    /// `token`, or [`Event::SendFailed`] if the contact is unknown.
    SendBinaryReq {
        to: [u8; 32],
        req_type: u8,
        data: Vec<u8>,
        token: Option<u64>,
    },
    /// Log into a room server or repeater (a known contact): sends an `ANON_REQ` with the local node's timestamp
    /// and `password` (plus a sync-since cursor for rooms).
    /// Emits an ACK-less [`Event::Sent`], and delivers the reply as [`Event::LoginResult`] echoing
    /// `token`.
    SendLogin {
        to: [u8; 32],
        password: Vec<u8>,
        token: Option<u64>,
    },
    /// Query a contact for its status stats (`GET_STATUS` request).
    /// Emits [`Event::Sent`] with the reflected tag in `crc`, and delivers the reply as
    /// [`Event::StatusResponse`] echoing `token`.
    SendStatusReq { to: [u8; 32], token: Option<u64> },
    /// Log out from `peer`: local only, clearing the stored login and any pending status, telemetry, and binary
    /// requests for `peer` so stale replies are not matched.
    Logout { peer: [u8; 32] },
    /// Send a TRACE route probe DIRECT along `path_hashes` (flat hop hashes, each
    /// `1 << (flags & 3)` bytes).
    /// The header path starts empty and accumulates one SNR byte per hop, delivered at the endpoint as
    /// [`Event::Trace`].
    /// Emits [`Event::Sent`] echoing `token` with `tag` in `crc`.
    SendTrace {
        tag: u32,
        auth_code: u32,
        flags: u8,
        path_hashes: Vec<u8>,
        token: Option<u64>,
    },
    /// Snapshot the known-contacts list into [`Event::Contacts`] without sending a wire packet.
    /// `since` (Unix seconds) filters to contacts with `lastmod > since` for incremental sync,
    /// while `None` returns all contacts. `token` correlates the resulting [`Event::Contacts`].
    GetContacts { since: Option<u32>, token: Option<u64> },
    /// Add or update a contact from a client-pushed record (the companion form, with no crypto
    /// material).
    /// `out_path` is the return route or `None`, and `lastmod: None` stamps the node clock.
    /// Emits [`Event::ContactOp`].
    AddUpdateContact {
        public_key: [u8; 32],
        adv_type: u8,
        flags: u8,
        out_path: Option<Path>,
        name: Vec<u8>,
        /// Pushed location in 1e-6 degrees, or `None` if omitted, stamped with `last_advert_ts`
        gps_lat: Option<i32>,
        gps_lon: Option<i32>,
        last_advert_ts: u32,
        lastmod: Option<u32>,
        /// Wall-clock timestamp of the local node's last contact with this peer: `Some(ts)` when restoring a
        /// persisted record (`Some(None)` if there was none) or adding from an advert, or `None`
        /// (on companion wire pushes and local edits) to preserve an existing contact's timestamp
        /// and stamp new contacts with the current clock.
        last_active: Option<Option<core::num::NonZeroU32>>,
        token: Option<u64>,
    },
    /// Remove a contact by full public key, producing [`Event::ContactOp`] echoing `token`
    RemoveContact { public_key: [u8; 32], token: Option<u64> },
    /// Clear a contact's cached return path so the next send floods, emitting [`Event::ContactOp`]
    ResetPath { public_key: [u8; 32], token: Option<u64> },
    /// Look up one contact by full public key, producing [`Event::Contact`] echoing `token`
    GetContactByKey { public_key: [u8; 32], token: Option<u64> },
    /// Look up the path over which a contact's advert last arrived.
    /// Produces [`Event::AdvertPath`] echoing `token` (`path` is `None` when no entry is cached for the
    /// key).
    GetAdvertPath { public_key: [u8; 32], token: Option<u64> },
    /// Snapshot this node's runtime config for companion readbacks.
    /// Emits [`Event::SelfInfo`] echoing `token` without sending a wire packet.
    GetSelfInfo { token: Option<u64> },
    /// Read the local node's telemetry with every permission class, without sending a wire packet.
    /// Emits [`Event::Telemetry`] echoing `token`, with the local node's key as `from`.
    /// Without a telemetry source the reply is a voltage record of 0 V.
    GetSelfTelemetry { token: Option<u64> },
    /// Run a frame CLI line (`CMD_RUN_CLI_COMMAND`) through the node CLI at local trust (sender
    /// timestamp 0).
    /// Emits [`Event::CliReply`] echoing `token`, with `handled: false` when unrecognized so the
    /// companion can fall back to its platform layer before returning `Unknown command`.
    RunCli { line: Vec<u8>, token: Option<u64> },
    /// Export a contact's shareable advert, or the local node's fresh self-advert when `public_key` is
    /// `None`. Emits [`Event::ContactExported`] echoing `token`.
    ExportContact {
        public_key: Option<[u8; 32]>,
        token: Option<u64>,
    },
    /// Import a shareable advert packet, verifying and recording it like a received advert.
    /// Emits [`Event::ContactOp`].
    ImportContact { frame: Vec<u8>, token: Option<u64> },
    /// Replace the node keypair with a validated, persisted key (`CMD_IMPORT_PRIVATE_KEY`),
    /// preserving the node name, role, and settings while clearing cached ECDH shared secrets.
    ReplaceIdentity { key: super::identity::SigningKey },
    /// Re-broadcast a contact's stored advert zero-hop so neighbours record it.
    /// Emits [`Event::ContactOp`].
    ShareContact { public_key: [u8; 32], token: Option<u64> },
    /// Resume a share or export that faulted on a missing in-RAM advert (see
    /// [`Event::AdvertBlobFault`]), after the driver fetched the raw advert (`blob`) or found none
    /// stored (`None`).
    /// Emits [`Event::ContactOp`] for a share or [`Event::ContactExported`] for an export.
    ResumeAdvertBlob {
        fault: AdvertBlobFault,
        blob: Option<Vec<u8>>,
    },
    /// Resume a DM that faulted on a sender missing from the in-RAM table (see
    /// [`Event::ContactFault`]), after the driver fetched the sender's stored record(s) by hash
    /// prefix (`records`, empty if none).
    /// Inserts the record that decrypts the buffered frame and re-delivers the frame through the
    /// normal path, dropping it if no record does.
    ResumeContact {
        fault: ContactFault,
        records: Vec<ContactSnapshot>,
    },
    /// Resume a command that faulted on a contact missing from the in-RAM table (see
    /// [`Event::ContactKeyFault`]), after the driver fetched the record by key (`record`, `None` if
    /// absent). Inserts the record and re-runs the suspended command without re-faulting.
    ResumeContactKey {
        fault: ContactKeyFault,
        record: Option<ContactSnapshot>,
    },
    /// Re-process a deferred advert (see [`Event::AdvertKeyFault`]), after the driver fetched the
    /// advertiser's stored record (`record`, `None` if absent).
    /// Inserts the stored record first so the advert updates the existing contact (preserving flags,
    /// route, and replay-guard timestamp) without re-faulting.
    ResumeAdvertKey {
        fault: AdvertKeyFault,
        record: Option<ContactSnapshot>,
    },
    /// Deliver one page of stored contacts for an enumeration past the resident table (see
    /// [`Event::ContactsFault`]).
    /// Emits one [`Event::Contacts`] chunk at `offset`, with `done` marking the final chunk.
    ResumeContacts {
        fault: ContactsFault,
        contacts: Vec<ContactSnapshot>,
        offset: usize,
        done: bool,
    },
    /// Update the node's self-telemetry and record it for rolling stats (`None` clears it)
    UpdateTelemetry(Option<response::SelfTelemetry>),
}

/// Contacts per snapshot chunk (8 x 92 B on 32-bit, ~736 B), sized to succeed on a nearly full heap
/// without allocating a full-table vector.
pub const CONTACTS_CHUNK: usize = 8;

/// Return the contact targeted by `cmd`, either by full public key or by the 6-byte companion wire prefix.
/// Commands that do not target a single contact (or that create or scan contacts themselves) return `None`.
fn command_target(cmd: &Command) -> Option<ContactKeyTarget> {
    let key = match cmd {
        Command::SendText { to, .. }
        | Command::SendTextOnce { to, .. }
        | Command::SendAnonReq { to, .. }
        | Command::RequestTelemetry { to, .. }
        | Command::SendPathDiscovery { to, .. }
        | Command::SendPathReturn { to, .. }
        | Command::SendBinaryReq { to, .. }
        | Command::SendLogin { to, .. }
        | Command::SendStatusReq { to, .. } => *to,
        #[cfg(feature = "voice-call")]
        Command::SendCall { to, .. } => *to,
        Command::RemoveContact { public_key, .. }
        | Command::ResetPath { public_key, .. }
        | Command::GetAdvertPath { public_key, .. }
        | Command::GetContactByKey { public_key, .. }
        | Command::ShareContact { public_key, .. } => *public_key,
        Command::ExportContact { public_key, .. } => (*public_key)?,
        Command::SendTextToPrefix { dest_prefix, .. } => return Some(ContactKeyTarget::Prefix(*dest_prefix)),
        _ => return None,
    };
    Some(ContactKeyTarget::Key(key))
}

/// The correlation token of a text, data, login, request, path discovery, trace or PATH return send, whose frame's
/// transmit outcome is reported.
fn own_send_token(cmd: &Command) -> Option<u64> {
    match cmd {
        Command::SendText { token, .. }
        | Command::SendTextOnce { token, .. }
        | Command::SendTextToPrefix { token, .. }
        | Command::SendGroupText { token, .. }
        | Command::SendGroupData { token, .. }
        | Command::SendLogin { token, .. }
        | Command::SendAnonReq { token, .. }
        | Command::SendStatusReq { token, .. }
        | Command::RequestTelemetry { token, .. }
        | Command::SendBinaryReq { token, .. }
        | Command::SendPathDiscovery { token, .. }
        | Command::SendTrace { token, .. }
        | Command::SendPathReturn { token, .. } => *token,
        #[cfg(feature = "voice-call")]
        Command::SendCall { token, .. } => *token,
        _ => None,
    }
}

impl<F: PacketFilter> MeshCoreProto<F> {
    /// Build `cmd`, and with transmit outcomes enabled, record frames of tracked own sends for their outcome
    pub(super) fn build_command(
        &mut self,
        cmd: Command,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        let token = if self.tx_outcomes { own_send_token(&cmd) } else { None };
        let start = out.len();
        let result = self.build_one(cmd, st, now, out);
        if let Some(token) = token {
            for action in out.get(start..).unwrap_or_default() {
                if let Action::Reply(frame) | Action::Rebroadcast(frame) = action {
                    st.track_own_tx(tx_tag(&frame.bytes), token);
                }
            }
        }
        result
    }

    fn build_one(
        &mut self,
        cmd: Command,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        st.stats.anchor(now);
        // A command naming a missing contact is suspended while the driver reads the record by key
        // from flash, then re-run.
        if let Some(target) = self.cold_command_target(&cmd, st) {
            out.push(Action::Deliver(Event::ContactKeyFault(ContactKeyFault {
                target,
                cmd: Arc::new(cmd),
            })));
            return Ok(());
        }
        match cmd {
            Command::SendText {
                to,
                text,
                token,
                txt_type,
                attempt,
                timestamp,
            } => self.build_send_text_reported(
                to,
                text,
                TextOpts {
                    txt_type,
                    attempt,
                    timestamp,
                    token,
                    once_ms: None,
                },
                st,
                now,
                out,
            ),
            Command::SendTextOnce {
                to,
                text,
                token,
                attempt,
                timestamp,
                ack_wait_ms,
            } => {
                let timestamp = timestamp.unwrap_or_else(|| self.unique_time());
                self.build_send_text_reported(
                    to,
                    text,
                    TextOpts {
                        txt_type: txt::TxtType::Plain,
                        attempt: attempt.min(MAX_TXT_ATTEMPT),
                        timestamp: Some(timestamp),
                        token,
                        once_ms: Some(ack_wait_ms),
                    },
                    st,
                    now,
                    out,
                )
            }
            Command::SendTextToPrefix {
                dest_prefix,
                text,
                token,
                txt_type,
                attempt,
                timestamp,
            } => self.build_send_text_to_prefix(
                dest_prefix,
                text,
                TextOpts {
                    txt_type,
                    attempt,
                    timestamp,
                    token,
                    once_ms: None,
                },
                st,
                now,
                out,
            ),
            Command::SendAnonReq { to, data, token } => self.build_send_anon_req(to, data, token, st, out),
            #[cfg(feature = "voice-call")]
            Command::SendCall { to, msg, token } => {
                let result = self.build_send_call(to, &msg, token, st, now, out);
                if let Err(e) = &result
                    && token.is_some()
                {
                    out.push(Action::Deliver(Event::SendFailed {
                        token,
                        reason: fail_reason(e),
                    }));
                }
                result
            }
            Command::SendGroupText {
                channel_idx,
                text,
                timestamp,
                token,
            } => {
                // As for a keyed DM, an unbuildable post (empty slot, oversized body) reports
                // SendFailed so the app's pending row is resolved.
                let result = self.build_send_group_text(channel_idx, text, timestamp, token, st, out);
                if let Err(e) = &result
                    && token.is_some()
                {
                    out.push(Action::Deliver(Event::SendFailed {
                        token,
                        reason: fail_reason(e),
                    }));
                }
                result
            }
            Command::SendGroupData {
                channel_idx,
                data_type,
                data,
                direct_path,
                token,
            } => self.build_send_group_data(channel_idx, data_type, data, direct_path, token, st, out),
            Command::SetChannel { channel_idx, channel } => Self::build_set_channel(channel_idx, channel, st),
            Command::SetChannelScope { channel_idx, scope } => {
                Self::build_set_channel_scope(channel_idx, scope, st, out)
            }
            Command::Configure(setting) => {
                let lbt = match &setting {
                    NodeSetting::Lbt { mode, rssi_threshold } => Some((*mode, *rssi_threshold)),
                    _ => None,
                };
                let autoadd_bits = match &setting {
                    NodeSetting::AutoAddBits(config) => Some(*config),
                    _ => None,
                };
                self.apply_setting(setting)?;
                // The driver forwards the stored setting to the radio loop, whichever path set it
                if let Some((mode, rssi_threshold)) = lbt {
                    out.push(Action::Deliver(Event::LbtChanged { mode, rssi_threshold }));
                }
                // The driver stores the bits together with the hop ceiling in effect
                if let Some(config) = autoadd_bits {
                    let max_hops = self.cfg.autoadd.max_hops;
                    out.push(Action::Deliver(Event::SettingChanged(NodeSetting::AutoAdd {
                        config,
                        max_hops,
                    })));
                }
                Ok(())
            }
            Command::SetDefaultScope { name, key } => {
                self.set_default_scope(&name, key, out);
                Ok(())
            }
            Command::UpdateTelemetry(t) => {
                let replaced = core::mem::replace(&mut self.cfg.self_telemetry, t);
                st.telemetry_history.retire(replaced.as_ref(), now);
                Ok(())
            }
            Command::SetPerm { pubkey, perms } => Self::build_set_perm(pubkey, perms, st),
            Command::SendRawCustom { path, data } => Self::build_send_raw_custom(path, data, out),
            Command::SendRawPacket { prio, packet } => {
                out.push(Action::Reply(OutFrame::new(packet, prio)));
                Ok(())
            }
            Command::SendControl { payload } => self.build_send_control(payload, out),
            Command::Advertise => self.build_advertise(st, now, out),
            Command::AdvertiseLocal => self.build_advertise_local(st, now, out),
            Command::RequestTelemetry { to, token } => self.build_request_telemetry(to, token, st, now, out),
            Command::SendPathDiscovery { to, token } => self.build_send_path_discovery(to, token, st, now, out),
            Command::SendPathReturn { to, path, token } => {
                self.build_send_path_return(to, &path, token, st, now, out);
                Ok(())
            }
            Command::DiscoverNodes => self.originate_node_discover(st, now, out),
            Command::RequestRegions { to } => self.build_request_regions(to, st, out),
            Command::RequestChannels { to } => self.build_request_channels(to, st, out),
            Command::RequestTime { to, tag } => self.build_request_time(to, tag, st, out),
            Command::GetNeighbours { token } => {
                // A local read of the RAM neighbour table, no wire packet
                out.push(Action::Deliver(Event::Neighbours {
                    neighbours: st.neighbours().to_vec(),
                    token,
                }));
                Ok(())
            }
            Command::SendBinaryReq {
                to,
                req_type,
                data,
                token,
            } => self.build_send_binary_req(to, req_type, data, token, st, now, out),
            Command::SendTrace {
                tag,
                auth_code,
                flags,
                path_hashes,
                token,
            } => self.build_send_trace(tag, auth_code, flags, path_hashes, token, out),
            Command::SendLogin { to, password, token } => self.build_send_login(to, password, token, st, now, out),
            Command::SendStatusReq { to, token } => self.build_send_status_req(to, token, st, now, out),
            Command::Logout { peer } => Self::build_logout(peer, st),
            Command::GetContacts { since, token } => self.build_get_contacts(since, token, st, out),
            Command::AddUpdateContact {
                public_key,
                adv_type,
                flags,
                out_path,
                name,
                gps_lat,
                gps_lon,
                last_advert_ts,
                lastmod,
                last_active,
                token,
            } => self.build_add_update_contact(
                public_key,
                adv_type,
                flags,
                out_path,
                name,
                gps_lat,
                gps_lon,
                last_advert_ts,
                lastmod,
                last_active,
                token,
                st,
                now,
                out,
            ),
            Command::RemoveContact { public_key, token } => Self::build_remove_contact(public_key, token, st, out),
            Command::ResetPath { public_key, token } => self.build_reset_path(public_key, token, st, out),
            Command::GetContactByKey { public_key, token } => {
                Self::build_get_contact_by_key(public_key, token, st, out)
            }
            Command::GetAdvertPath { public_key, token } => Self::build_get_advert_path(public_key, token, st, out),
            Command::GetSelfInfo { token } => self.build_get_self_info(token, out),
            Command::GetSelfTelemetry { token } => {
                self.build_get_self_telemetry(token, out);
                Ok(())
            }
            Command::RunCli { line, token } => {
                self.run_frame_cli(&line, token, st, now, out);
                Ok(())
            }
            Command::ExportContact { public_key, token } => self.build_export_contact(public_key, token, st, out),
            Command::ImportContact { frame, token } => self.build_import_contact(frame, token, st, now, out),
            Command::ReplaceIdentity { key } => {
                self.identity.replace_key(key);
                for contact in &mut st.contacts {
                    contact.shared_secret = None;
                }
                Ok(())
            }
            Command::ShareContact { public_key, token } => self.build_share_contact(public_key, token, st, out),
            Command::ResumeAdvertBlob { fault, blob } => self.build_resume_advert_blob(fault, blob, out),
            Command::ResumeContactKey { fault, record } => self.build_resume_contact_key(fault, record, st, now, out),
            Command::ResumeAdvertKey { fault, record } => self.build_resume_advert_key(fault, record, st, now, out),
            Command::ResumeContacts {
                fault,
                contacts,
                offset,
                done,
            } => {
                out.push(Action::Deliver(Event::Contacts {
                    contacts,
                    offset,
                    done,
                    total: fault.total,
                    token: fault.token,
                }));
                Ok(())
            }
            Command::ResumeContact { fault, records } => self.build_resume_contact(fault, records, st, now, out),
        }
    }

    fn build_send_text(
        &mut self,
        to: [u8; 32],
        mut text: Vec<u8>,
        opts: TextOpts,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        let TextOpts {
            txt_type,
            attempt,
            timestamp,
            token,
            once_ms,
        } = opts;
        // SIGNED_PLAIN is a room-server redistribution format (author prefix in the body,
        // receiver-keyed ACK).
        // A node never composes one, so reject it, because it would be encoded as an unprefixed DM.
        if txt_type == txt::TxtType::SignedPlain {
            return Err(ProtoError::Unsupported);
        }
        let shared = self.shared_cached(st, &to)?;
        // The text is a C string, so the body and the ACK CRC both end at its first NUL
        if let Some(end) = text.iter().position(|&b| b == 0) {
            text.truncate(end);
        }
        let is_cli = matches!(txt_type, txt::TxtType::CliData | txt::TxtType::CliCommand);
        // A CLI text keeps only the attempt's low two bits, while a plain text past attempt 3 gives
        // two bytes of its budget to the extended-attempt tail.
        let attempt = if is_cli { attempt & 0x03 } else { attempt };
        let budget = if attempt > 3 {
            limits::MAX_TEXT_LEN - 2
        } else {
            limits::MAX_TEXT_LEN
        };
        if text.len() > budget {
            return Err(ProtoError::Other("text too long for one message"));
        }
        // CLI_DATA re-timestamps with a unique node clock reading so a stale app timestamp can't trip the
        // replay window and two commands in one second are not treated as a retry.
        // Plain text uses the app's timestamp so its ACK CRC is reproducible across retries.
        // The timestamp of a first attempt is set later than every second already issued, so a room
        // server never treats a new post as a retry of the last one or as a replay of the preceding login.
        let ts = match txt_type {
            txt::TxtType::CliData | txt::TxtType::CliCommand => self.unique_time(),
            // A single attempt uses the timestamp given, which its caller repeats on the next one
            _ if attempt == 0 && once_ms.is_none() => self.unique_after(timestamp.unwrap_or(self.unix_time)),
            _ => timestamp.unwrap_or(self.unix_time),
        };
        // One inner buffer serves as the frame body, and an attempt <= 3 fits the control byte
        // with no extended-attempt tail.
        let inner = txt::build(ts, txt_type, attempt, &text);
        let frame = self.build_dm(st, &to, PayloadType::TxtMsg, &shared, &inner, false)?;
        let bytes = frame.serialize()?;
        // Sending defers a contact's expiry, so an actively-DMed peer keeps its out_path and secret
        st.touch_contact(&to, now, self.unix_time);
        // Scale the ACK wait by this frame's airtime and route
        let is_flood = frame.route.is_flood();
        let timeout = self.est_ack_timeout_ms(bytes.len(), is_flood, frame.path.hop_count());
        let timeout_ms = u32::try_from(timeout).unwrap_or(u32::MAX);
        let tag = tx_tag(&bytes);
        out.push(Action::Reply(OutFrame::new(bytes, TxPriority::Data)));
        // The CLI types are never ACKed, so no CRC and no retransmit tracking.
        // Plain text tracks the CRC until ACKed, and with a full table it is sent best-effort (reported
        // via `retransmitting`).
        let (crc, retransmitting) = if is_cli {
            (None, false)
        } else {
            // The ACK CRC covers the canonical inner: for attempt > 3, `inner` includes a
            // [0x00, attempt] tail the receiver never hashes, so a CRC over it would never match.
            let canonical = txt::canonical_inner(ts, txt_type, attempt, &text);
            let crc = ack::ack_crc(&canonical, &self.identity.public_key());
            let retransmitting = match once_ms {
                // Stored at the last attempt, so the tick drops it at its deadline and the text is not read again.
                // With a full table the ACK is not matched, and the caller's wait for it runs out.
                Some(wait_ms) => {
                    let _ = st.track_pending_ack(to, ts, Vec::new(), MAX_TXT_ATTEMPT, crc, wait_ms, tag, now);
                    false
                }
                None => st.track_pending_ack(to, ts, text, attempt, crc, timeout_ms, tag, now),
            };
            (Some(crc), retransmitting)
        };
        out.push(Action::Deliver(Event::Sent {
            crc,
            retransmitting,
            is_flood,
            // The modeled wait: the pre-anchor estimate, before key-up re-anchors the deadline
            est_timeout_ms: timeout_ms,
            token,
        }));
        Ok(())
    }

    /// Frame a call signalling message as a TXT_MSG DM to the contact `to`, without ACK tracking.
    /// Every fallible step precedes the first `out.push`, so a failure does not emit partial actions.
    #[cfg(feature = "voice-call")]
    fn build_send_call(
        &mut self,
        to: [u8; 32],
        msg: &call::CallMessage,
        token: Option<u64>,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        if st.contact(&to).is_none() {
            return Err(ProtoError::Other("call to a node that is not a contact"));
        }
        let shared = self.shared_cached(st, &to)?;
        // A repeated message has a later timestamp, so its frame is not dropped as a duplicate of the first
        let inner = call::build(self.unique_time(), msg);
        let frame = self.build_dm(st, &to, PayloadType::TxtMsg, &shared, &inner, false)?;
        let bytes = frame.serialize()?;
        st.touch_contact(&to, now, self.unix_time);
        let is_flood = frame.route.is_flood();
        let timeout = self.est_ack_timeout_ms(bytes.len(), is_flood, frame.path.hop_count());
        out.push(Action::Reply(OutFrame::new(bytes, TxPriority::Data)));
        out.push(Action::Deliver(Event::Sent {
            crc: None,
            retransmitting: false,
            is_flood,
            est_timeout_ms: u32::try_from(timeout).unwrap_or(u32::MAX),
            token,
        }));
        Ok(())
    }

    /// [`build_send_text`](Self::build_send_text) with failures reported via [`Event::SendFailed`]
    /// when a correlation `token` is present, so a caller awaiting that token receives an error
    /// event.
    /// Every fallible step precedes the first `out.push`, so a failure emits no partial actions.
    fn build_send_text_reported(
        &mut self,
        to: [u8; 32],
        text: Vec<u8>,
        opts: TextOpts,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        let token = opts.token;
        let result = self.build_send_text(to, text, opts, st, now, out);
        // Return the error to the caller and emit SendFailed with the correlation token
        if let Err(e) = &result
            && token.is_some()
        {
            out.push(Action::Deliver(Event::SendFailed {
                token,
                reason: fail_reason(e),
            }));
        }
        result
    }

    fn build_send_text_to_prefix(
        &mut self,
        dest_prefix: [u8; 6],
        text: Vec<u8>,
        opts: TextOpts,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        let TextOpts { txt_type, token, .. } = opts;
        // Resolve the 6-byte prefix to a contact, then send as keyed text.
        // Failures echo the token, and unoriginatable SIGNED_PLAIN is rejected before building.
        let Some(to) = st.contact_by_prefix(&dest_prefix).map(|c| c.public_key) else {
            out.push(Action::Deliver(Event::SendFailed {
                token,
                reason: SendFailReason::NoContact,
            }));
            return Ok(());
        };
        if txt_type == txt::TxtType::SignedPlain {
            out.push(Action::Deliver(Event::SendFailed {
                token,
                reason: SendFailReason::Unsupported,
            }));
            return Ok(());
        }
        // A build/send failure echoes the token, so the client doesn't hang on a tokenless error
        if self.build_send_text(to, text, opts, st, now, out).is_err() {
            out.push(Action::Deliver(Event::SendFailed {
                token,
                reason: SendFailReason::Internal,
            }));
        }
        Ok(())
    }

    fn build_send_anon_req(
        &mut self,
        to: [u8; 32],
        data: Vec<u8>,
        token: Option<u64>,
        st: &mut State,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        // Divergence: upstream floods an info request to a contact without a path, and servers ignore it.
        // A login body is flooded: it starts with 0 or a printable character, or with the sync cursor for a room.
        let is_info = data.first().is_some_and(|b| (0x01..0x20).contains(b));
        if is_info
            && st
                .contact(&to)
                .is_some_and(|c| c.role != Role::Room && c.out_path.is_none())
        {
            out.push(Action::Deliver(Event::SendFailed {
                token,
                reason: SendFailReason::NoPath,
            }));
            return Ok(());
        }
        let shared = self.shared_cached(st, &to)?;
        // The tag leads the plaintext, the id the peer's RESPONSE reflects (a login server reads it
        // as the request timestamp). The client sends the bare body, the node folds the tag in.
        // `query_tag` steps the tag past those of queries pending to the same peer.
        let tag = st.query_tag(&to, self.unique_time());
        let mut inner = tag.to_le_bytes().to_vec();
        inner.extend_from_slice(&data);
        let payload = anon::build(&to, &self.identity.public_key(), &shared, &inner)?;
        // Info requests are only served on a DIRECT route, so a non-contact is assumed to be in radio range
        let empty = Path::empty(self.identity.path_hash_size())?;
        let (route, path) = match st.contact(&to).map(|c| c.out_path.clone()) {
            Some(Some(p)) => (RouteType::Direct, p),
            Some(None) => (RouteType::Flood, empty),
            None => (RouteType::Direct, empty),
        };
        let mut frame = Frame::originate(route, PayloadType::AnonReq, path, payload);
        self.apply_origin_scope(&mut frame);
        let bytes = frame.serialize()?;
        let is_flood = frame.route.is_flood();
        let est_timeout = self.est_ack_timeout_ms(bytes.len(), is_flood, frame.path.hop_count());
        st.track_pending_query(to, tag, state::QueryKind::App);
        out.push(Action::Reply(OutFrame::new(bytes, TxPriority::Data)));
        out.push(Action::Deliver(Event::Sent {
            crc: Some(tag.to_le_bytes()),
            retransmitting: false,
            is_flood,
            est_timeout_ms: u32::try_from(est_timeout).unwrap_or(u32::MAX),
            token,
        }));
        Ok(())
    }

    /// Originate a regions query: a DIRECT ANON_REQ whose decrypted body is
    /// `[ts:4][subtype][reply path]`.
    /// The peer's RESPONSE reflects `ts` as its tag, resolving the pending entry.
    fn build_request_regions(
        &mut self,
        to: [u8; 32],
        st: &mut State,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        let tag = st.query_tag(&to, self.unix_time);
        self.build_anon_query(to, tag, ANON_REQ_TYPE_REGIONS, st, out)?;
        st.track_pending_regions(to, tag);
        Ok(())
    }

    /// Originate a channels query: a DIRECT ANON_REQ whose decrypted body is
    /// `[ts:4][subtype][reply path]`.
    /// The peer's RESPONSE reflects `ts` as its tag, resolving the pending entry.
    fn build_request_channels(
        &mut self,
        to: [u8; 32],
        st: &mut State,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        let tag = st.query_tag(&to, self.unix_time);
        self.build_anon_query(to, tag, ANON_REQ_TYPE_CHANNELS, st, out)?;
        st.track_pending_channels(to, tag);
        Ok(())
    }

    /// Originate a time query: sends a DIRECT `ANON_REQ` with decrypted body
    /// `[tag:4][subtype][reply path]` using the caller's random `tag` instead of the local wall
    /// clock, because an unseeded clock starts at the same epoch on every boot and would allow a
    /// recorded reply to be replayed.
    fn build_request_time(
        &mut self,
        to: [u8; 32],
        tag: u32,
        st: &mut State,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        self.build_anon_query(to, tag, ANON_REQ_TYPE_TIME, st, out)?;
        st.track_pending_time(to, tag);
        Ok(())
    }

    /// Frame an anonymous query to `to` as a DIRECT `ANON_REQ` whose decrypted body is
    /// `[tag:4][subtype][reply path]`.
    /// Uses the contact's cached `out_path` (or zero-hop if none), and sets the reply path to that
    /// route's hops reversed so the peer replies DIRECT.
    fn build_anon_query(
        &self,
        to: [u8; 32],
        tag: u32,
        subtype: u8,
        st: &State,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        let shared = self.shared_with(st, &to)?;
        let route_path = match st.contact(&to).and_then(|c| c.out_path.clone()) {
            Some(p) => p,
            None => Path::empty(self.identity.path_hash_size())?,
        };
        let hash_size = route_path.hash_size() as usize;
        let reversed: Vec<u8> = route_path.hops().chunks(hash_size).rev().flatten().copied().collect();
        let reply_path = Path::new(route_path.hash_size(), reversed)?;

        let mut inner = Vec::with_capacity(6 + reply_path.hops().len());
        inner.extend_from_slice(&tag.to_le_bytes());
        inner.push(subtype);
        reply_path.encode(&mut inner)?;
        let payload = anon::build(&to, &self.identity.public_key(), &shared, &inner)?;
        let frame = Frame::originate(RouteType::Direct, PayloadType::AnonReq, route_path, payload);
        out.push(Action::Reply(OutFrame::new(frame.serialize()?, TxPriority::Data)));
        Ok(())
    }

    fn build_send_group_text(
        &mut self,
        channel_idx: u8,
        mut text: Vec<u8>,
        timestamp: Option<u32>,
        token: Option<u64>,
        st: &mut State,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        // Seal a FLOOD GRP_TXT on the addressed channel, prepending our identity name into the
        // text (group packets contain no per-sender identity field).
        // A None timestamp uses the node clock.
        let stamp = timestamp.unwrap_or(self.unix_time);
        // Truncate at the first NUL and clamp to the maximum group text length
        let end = text.iter().position(|&b| b == 0).unwrap_or(text.len());
        text.truncate(end);
        let max_len = limits::max_group_text_len(self.identity.name.len());
        text.truncate(crate::text::truncate_utf8(&text, max_len).len());
        let channel_hash = Self::channel_at(st, channel_idx)?.channel_hash();
        let payload =
            Self::channel_at(st, channel_idx)?.build(txt::TxtType::Plain, 0, stamp, &self.identity.name, &text)?;
        let scope = self.channel_flood_scope(Self::channel_at(st, channel_idx)?);
        let path = Path::empty(self.identity.path_hash_size())?;
        let frame = self.originate_group(RouteType::Flood, PayloadType::GrpTxt, path, payload, scope)?;
        // Record the packet's dedup key so hearing a repeater re-flood it counts as a repeat of our
        // post.
        if let Some(token) = token
            && let Some(key) = self.own_flood_dedup_key(&frame.bytes)
        {
            st.note_own_post(key, token);
        }
        out.push(Action::Reply(frame));
        // Deliver the post to local subscribers ourselves: the mesh echo is suppressed, so
        // this loopback is the single local delivery. `token` tags it as the local node's post.
        out.push(Action::Deliver(Event::GroupText {
            channel_idx,
            channel_hash,
            name: self.identity.name.clone(),
            timestamp: stamp,
            text,
            snr: None,
            route: RxRoute::Flood {
                hops: 0,
                hash_size: self.identity.path_hash_size(),
            },
            token,
            scope: transport::RxScope::Unscoped, // the local node's post, never resolved off the air
        }));
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the fields of one group datagram, arriving together"
    )]
    fn build_send_group_data(
        &mut self,
        channel_idx: u8,
        data_type: u16,
        data: Vec<u8>,
        direct_path: Option<Path>,
        token: Option<u64>,
        st: &mut State,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        // GRP_DATA on the addressed channel: flooded, or steered DIRECT over the supplied
        // route (e.g. a peer's learned out_path). GRP_TXT has no DIRECT counterpart.
        let channel_hash = Self::channel_at(st, channel_idx)?.channel_hash();
        let payload = Self::channel_at(st, channel_idx)?.build_data(data_type, &data)?;
        let scope = self.channel_flood_scope(Self::channel_at(st, channel_idx)?);
        let (route, path) = match direct_path {
            Some(path) => (RouteType::Direct, path),
            None => (RouteType::Flood, Path::empty(self.identity.path_hash_size())?),
        };
        let frame = self.originate_group(route, PayloadType::GrpData, path, payload, scope)?;
        out.push(Action::Reply(frame));
        // Deliver the datagram to local subscribers ourselves: the mesh echo is suppressed,
        // so this loopback is the single local delivery. `token` tags it as the local node's post.
        out.push(Action::Deliver(Event::GroupData {
            channel_idx,
            channel_hash,
            data_type,
            data,
            snr: None,
            route: RxRoute::Flood {
                hops: 0,
                hash_size: self.identity.path_hash_size(),
            },
            token,
        }));
        Ok(())
    }

    fn build_set_channel_scope(
        channel_idx: u8,
        scope: FloodScope,
        st: &mut State,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        // In-place on the configured slot, so the key and hash are untouched
        let ch = st
            .channels
            .get_mut(usize::from(channel_idx))
            .and_then(Option::as_mut)
            .ok_or(ProtoError::Other("no configured channel at that index"))?;
        // A region channel's scope is locked to its name, so a scope write leaves it standing
        if matches!(ch.scope, FloodScope::Pinned(_)) {
            return Ok(());
        }
        ch.scope = scope;
        let channel = ch.clone();
        out.push(Action::Deliver(Event::ChannelScopeChanged {
            channel_idx,
            channel: alloc::boxed::Box::new(channel),
        }));
        Ok(())
    }

    fn build_set_channel(channel_idx: u8, mut channel: Option<GroupChannel>, st: &mut State) -> Result<(), ProtoError> {
        // Write `channel` at `channel_idx`: `Some` sets it, `None` clears it (empty slots are not
        // removed, so indices do not shift).
        // A write past the end adds the preceding empty slots, up to `MAX_CHANNELS`.
        let idx = usize::from(channel_idx);
        if idx >= state::MAX_CHANNELS {
            return Err(ProtoError::Other("set-channel index past the table end"));
        }
        if idx >= st.channels.len() {
            if channel.is_none() {
                return Ok(());
            }
            st.channels.resize_with(idx + 1, || None);
        }
        // A scope-less rewrite (a companion write is `Default`) with the same key as the slot gets the
        // slot's current scope, so a phone edit doesn't reset a hand-scoped channel.
        // A scoped write uses its own scope.
        if let Some(incoming) = &mut channel
            && incoming.scope == FloodScope::Default
            && let Some(standing) = &st.channels[idx]
            && standing.secret == incoming.secret
            && standing.key_len == incoming.key_len
        {
            incoming.scope = standing.scope;
        }
        st.channels[idx] = channel;
        Ok(())
    }

    fn build_set_perm(pubkey: [u8; 32], perms: u8, st: &mut State) -> Result<(), ProtoError> {
        st.set_acl(pubkey, perms);
        Ok(())
    }

    fn build_send_raw_custom(path: Path, data: Vec<u8>, out: &mut Vec<Action<Event>>) -> Result<(), ProtoError> {
        // RAW_CUSTOM: opaque bytes, no MeshCore framing, originated DIRECT along the path (never
        // flooded).
        let frame = Frame::originate(RouteType::Direct, PayloadType::RawCustom, path, data);
        out.push(Action::Reply(OutFrame::new(frame.serialize()?, TxPriority::Data)));
        Ok(())
    }

    fn build_send_control(&mut self, payload: Vec<u8>, out: &mut Vec<Action<Event>>) -> Result<(), ProtoError> {
        // Zero-hop DIRECT CONTROL: plaintext bytes for neighbours, never forwarded (empty path, no
        // next hop).
        let frame = Frame::originate(
            RouteType::Direct,
            PayloadType::Control,
            Path::empty(self.identity.path_hash_size())?,
            payload,
        );
        out.push(Action::Reply(OutFrame::new(frame.serialize()?, TxPriority::Data)));
        Ok(())
    }

    fn build_advertise(
        &mut self,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        out.push(Action::Reply(self.build_self_advert()?));
        st.last_self_advert = now; // anchor/reset the periodic self-advert timer
        st.discovery_mod_ts = self.unix_time; // our discovery info just went on the air
        Ok(())
    }

    fn build_advertise_local(
        &mut self,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        out.push(Action::Reply(self.build_local_advert()?));
        st.last_local_advert = now; // anchor/reset the periodic local-advert timer
        Ok(())
    }

    fn build_request_telemetry(
        &mut self,
        to: [u8; 32],
        token: Option<u64>,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        // Inner: [tag][REQ_TYPE_GET_TELEMETRY_DATA][reserved(4)=0][random(4)], matching upstream's
        // typed request format, routed DIRECT if a path is cached or FLOOD otherwise.
        // The peer's RESPONSE is delivered as Event::Telemetry.
        if st.contact(&to).is_none() {
            out.push(Action::Deliver(Event::SendFailed {
                token,
                reason: SendFailReason::NoContact,
            }));
            return Ok(());
        }
        let shared = self.shared_cached(st, &to)?;
        let tag = self.unique_time();
        let mut inner = tag.to_le_bytes().to_vec();
        inner.push(REQ_TYPE_GET_TELEMETRY_DATA);
        inner.extend_from_slice(&[0u8; 4]);
        inner.extend_from_slice(&self.blob_rng.next_u32().to_le_bytes());
        let frame = self.build_dm(st, &to, PayloadType::Req, &shared, &inner, false)?;
        let bytes = frame.serialize()?;
        let is_flood = frame.route.is_flood();
        let timeout = self.est_ack_timeout_ms(bytes.len(), is_flood, frame.path.hop_count());
        st.track_pending_telemetry(to, tag, token);
        st.touch_contact(&to, now, self.unix_time);
        out.push(Action::Reply(OutFrame::new(bytes, TxPriority::Data)));
        out.push(Action::Deliver(Event::Sent {
            crc: Some(tag.to_le_bytes()),
            retransmitting: false,
            is_flood,
            est_timeout_ms: u32::try_from(timeout).unwrap_or(u32::MAX),
            token,
        }));
        Ok(())
    }

    fn build_send_path_discovery(
        &mut self,
        to: [u8; 32],
        token: Option<u64>,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        // Forced-FLOOD telemetry request for BASE telemetry: the peer replies with a PATH frame
        // containing the return route.
        // The request always floods to discover or refresh the route, with a rolling blob for dedup.
        if st.contact(&to).is_none() {
            out.push(Action::Deliver(Event::SendFailed {
                token,
                reason: SendFailReason::NoContact,
            }));
            return Ok(());
        }
        let shared = self.shared_cached(st, &to)?;
        let tag = self.unique_time();
        let blob = self.reply_seq;
        self.reply_seq = self.reply_seq.wrapping_add(1);
        let mut inner = tag.to_le_bytes().to_vec();
        inner.push(REQ_TYPE_GET_TELEMETRY_DATA);
        inner.push(!response::TELEM_PERM_BASE); // inverse mask: BASE telemetry only
        inner.extend_from_slice(&[0u8; 3]); // reserved
        inner.extend_from_slice(&blob.to_le_bytes()); // uniqueness blob (deterministic)
        let frame = self.build_dm(st, &to, PayloadType::Req, &shared, &inner, true)?;
        let bytes = frame.serialize()?;
        let is_flood = frame.route.is_flood();
        let timeout = self.est_ack_timeout_ms(bytes.len(), is_flood, frame.path.hop_count());
        st.track_pending_discovery(to, tag.to_le_bytes(), token);
        st.touch_contact(&to, now, self.unix_time);
        out.push(Action::Reply(OutFrame::new(bytes, TxPriority::Data)));
        out.push(Action::Deliver(Event::Sent {
            crc: Some(tag.to_le_bytes()),
            retransmitting: false,
            is_flood,
            est_timeout_ms: u32::try_from(timeout).unwrap_or(u32::MAX),
            token,
        }));
        Ok(())
    }

    /// Send `to` a PATH return with `path` over its `out_path`, with every failure reported as [`Event::SendFailed`]
    fn build_send_path_return(
        &mut self,
        to: [u8; 32],
        path: &Path,
        token: Option<u64>,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) {
        let route = match st.contact(&to).map(|c| c.out_path.clone()) {
            Some(Some(route)) => Ok(route),
            Some(None) => Err(SendFailReason::NoPath),
            None => Err(SendFailReason::NoContact),
        };
        let built = route.and_then(|route| {
            let hop_count = route.hop_count();
            self.build_path_return(st, &to, path, 0, &[], ReturnRoute::Direct(route))
                .map(|frame| (frame, hop_count))
                .ok_or(SendFailReason::Internal)
        });
        let (frame, hop_count) = match built {
            Ok(built) => built,
            Err(reason) => {
                out.push(Action::Deliver(Event::SendFailed { token, reason }));
                return;
            }
        };
        let timeout = self.est_ack_timeout_ms(frame.bytes.len(), false, hop_count);
        st.touch_contact(&to, now, self.unix_time);
        out.push(Action::Reply(frame));
        out.push(Action::Deliver(Event::Sent {
            crc: None,
            retransmitting: false,
            is_flood: false,
            est_timeout_ms: u32::try_from(timeout).unwrap_or(u32::MAX),
            token,
        }));
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the fields of one binary request, arriving together"
    )]
    fn build_send_binary_req(
        &mut self,
        to: [u8; 32],
        req_type: u8,
        data: Vec<u8>,
        token: Option<u64>,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        // Request inner = [tag(4 LE)][req_type][data], where tag is reflected by the responder to
        // correlate the reply. Routing and correlation match RequestTelemetry, which this subsumes.
        if st.contact(&to).is_none() {
            out.push(Action::Deliver(Event::SendFailed {
                token,
                reason: SendFailReason::NoContact,
            }));
            return Ok(());
        }
        let shared = self.shared_cached(st, &to)?;
        let tag = self.unique_time();
        let mut inner = tag.to_le_bytes().to_vec();
        inner.push(req_type);
        inner.extend_from_slice(&data);
        let frame = self.build_dm(st, &to, PayloadType::Req, &shared, &inner, false)?;
        let bytes = frame.serialize()?;
        let is_flood = frame.route.is_flood();
        let timeout = self.est_ack_timeout_ms(bytes.len(), is_flood, frame.path.hop_count());
        st.track_pending_binary(to, tag, token);
        st.touch_contact(&to, now, self.unix_time);
        out.push(Action::Reply(OutFrame::new(bytes, TxPriority::Data)));
        out.push(Action::Deliver(Event::Sent {
            crc: Some(tag.to_le_bytes()),
            retransmitting: false,
            is_flood,
            est_timeout_ms: u32::try_from(timeout).unwrap_or(u32::MAX),
            token,
        }));
        Ok(())
    }

    fn build_send_trace(
        &mut self,
        tag: u32,
        auth_code: u32,
        flags: u8,
        path_hashes: Vec<u8>,
        token: Option<u64>,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        // TRACE is sent DIRECT with the requested route in the payload.
        // The header path starts empty and accumulates one SNR byte per traversed hop (hash size 1).
        let payload = trace::build(tag, auth_code, flags, &path_hashes);
        let frame = Frame::originate(RouteType::Direct, PayloadType::Trace, Path::empty(1)?, payload);
        let bytes = frame.serialize()?;
        // Report the trace tag in `crc` and a round-trip timeout estimate across the route hops
        let hops = path_hashes.len() / usize::from(trace::hash_width(flags));
        let timeout = self.est_ack_timeout_ms(bytes.len(), false, u8::try_from(hops).unwrap_or(u8::MAX));
        out.push(Action::Reply(OutFrame::new(bytes, TxPriority::Data)));
        out.push(Action::Deliver(Event::Sent {
            crc: Some(tag.to_le_bytes()),
            retransmitting: false,
            is_flood: false,
            est_timeout_ms: u32::try_from(timeout).unwrap_or(u32::MAX),
            token,
        }));
        Ok(())
    }

    fn build_send_login(
        &mut self,
        to: [u8; 32],
        password: Vec<u8>,
        token: Option<u64>,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        // Logging in requires a known contact: its role determines whether the room-only sync-since
        // field is included, and the reply is matched by sender against the pending login.
        let Some((role, cursor)) = st.contact(&to).map(|c| (c.role, c.sync_since)) else {
            out.push(Action::Deliver(Event::SendFailed {
                token,
                reason: SendFailReason::NoContact,
            }));
            return Ok(());
        };
        let shared = self.shared_cached(st, &to)?;
        // Room servers read a sync-since resume cursor after the timestamp (0 requests full recent
        // history).
        let sync_since = (role == Role::Room).then_some(cursor);
        // Advance the timestamp past any previous value so the server does not reject it as a
        // replay.
        let stamp = self.unique_time();
        let inner = login::build_request(stamp, sync_since, &password);
        let payload = anon::build(&to, &self.identity.public_key(), &shared, &inner)?;
        // DIRECT over a learned return path, else flood (the ANON_REQ is not DM-framed, so
        // build_dm does not apply, but the route policy is the same).
        let (route, path) = match st.contact(&to).and_then(|c| c.out_path.clone()) {
            Some(p) => (RouteType::Direct, p),
            None => (RouteType::Flood, Path::empty(self.identity.path_hash_size())?),
        };
        let mut frame = Frame::originate(route, PayloadType::AnonReq, path, payload);
        self.apply_origin_scope(&mut frame);
        let bytes = frame.serialize()?;
        let is_flood = frame.route.is_flood();
        let timeout = self.est_ack_timeout_ms(bytes.len(), is_flood, frame.path.hop_count());
        st.track_pending_login(to, token);
        st.touch_contact(&to, now, self.unix_time);
        out.push(Action::Reply(OutFrame::new(bytes, TxPriority::Data)));
        // A login is answered by a RESPONSE (matched by sender), not an ACK, so no CRC is surfaced
        out.push(Action::Deliver(Event::Sent {
            crc: None,
            retransmitting: false,
            is_flood,
            est_timeout_ms: u32::try_from(timeout).unwrap_or(u32::MAX),
            token,
        }));
        Ok(())
    }

    fn build_send_status_req(
        &mut self,
        to: [u8; 32],
        token: Option<u64>,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        // Request inner = [tag(4 LE)][REQ_TYPE_GET_STATUS][reserved(4)=0][random(4)], the tag (our
        // clock) reflected ahead of the stats block and the random blob keeping the packet hash
        // unique.
        if st.contact(&to).is_none() {
            out.push(Action::Deliver(Event::SendFailed {
                token,
                reason: SendFailReason::NoContact,
            }));
            return Ok(());
        }
        let shared = self.shared_cached(st, &to)?;
        let tag = self.unique_time();
        let mut inner = tag.to_le_bytes().to_vec();
        inner.push(REQ_TYPE_GET_STATUS);
        inner.extend_from_slice(&[0u8; 4]);
        inner.extend_from_slice(&self.blob_rng.next_u32().to_le_bytes());
        let frame = self.build_dm(st, &to, PayloadType::Req, &shared, &inner, false)?;
        let bytes = frame.serialize()?;
        let is_flood = frame.route.is_flood();
        let timeout = self.est_ack_timeout_ms(bytes.len(), is_flood, frame.path.hop_count());
        st.track_pending_status(to, tag, token);
        st.touch_contact(&to, now, self.unix_time);
        out.push(Action::Reply(OutFrame::new(bytes, TxPriority::Data)));
        out.push(Action::Deliver(Event::Sent {
            crc: Some(tag.to_le_bytes()),
            retransmitting: false,
            is_flood,
            est_timeout_ms: u32::try_from(timeout).unwrap_or(u32::MAX),
            token,
        }));
        Ok(())
    }

    fn build_logout(peer: [u8; 32], st: &mut State) -> Result<(), ProtoError> {
        // Local only: drop the login and the pending requests so a stale reply isn't matched, and send nothing
        let _ = st.take_pending_login(&peer);
        st.drop_pending_reqs(&peer);
        Ok(())
    }

    fn build_get_contacts(
        &self,
        since: Option<u32>,
        token: Option<u64>,
        st: &mut State,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        // A local query: snapshot the contacts table into events, no wire packet.
        // `since` filters to contacts modified after it (our lastmod).
        // `total` counts all contacts, so it is the stored count when flash has more than the table.
        let total = st.contacts.len().max(self.stored_contacts);
        let mut chunk: Vec<ContactSnapshot> = Vec::with_capacity(CONTACTS_CHUNK);
        let mut offset = 0;
        for c in st.contacts.iter().filter(|c| since.is_none_or(|s| c.lastmod > s)) {
            chunk.push(ContactSnapshot::from(c));
            if chunk.len() == CONTACTS_CHUNK {
                out.push(Action::Deliver(Event::Contacts {
                    contacts: core::mem::replace(&mut chunk, Vec::with_capacity(CONTACTS_CHUNK)),
                    offset,
                    done: false,
                    total,
                    token,
                }));
                offset += CONTACTS_CHUNK;
            }
        }
        // The driver pages in stored contacts absent from the table, so the enumeration is open
        if self.cold_contacts && self.stored_contacts > st.contacts.len() {
            let served = chunk.len();
            out.push(Action::Deliver(Event::Contacts {
                contacts: chunk,
                offset,
                done: false,
                total,
                token,
            }));
            out.push(Action::Deliver(Event::ContactsFault(ContactsFault {
                since,
                offset: offset + served,
                total,
                token,
            })));
            return Ok(());
        }
        // The final chunk is always emitted, even empty, since its `done` flag ends the enumeration
        out.push(Action::Deliver(Event::Contacts {
            contacts: chunk,
            offset,
            done: true,
            total,
            token,
        }));
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the fields of one wire contact record, arriving together"
    )]
    fn build_add_update_contact(
        &mut self,
        public_key: [u8; 32],
        adv_type: u8,
        flags: u8,
        out_path: Option<Path>,
        name: Vec<u8>,
        gps_lat: Option<i32>,
        gps_lon: Option<i32>,
        last_advert_ts: u32,
        lastmod: Option<u32>,
        last_active: Option<Option<core::num::NonZeroU32>>,
        token: Option<u64>,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        // The pushed path includes its own hash_size (from the wire path_len byte), stored as-is
        // (the companion codec rejects malformed paths).
        // A pushed location uses the record's advert timestamp.
        let gps = match (gps_lat, gps_lon) {
            (Some(lat), Some(lon)) => Some(GpsLocation {
                lat,
                lon,
                updated_ts: last_advert_ts,
            }),
            _ => None,
        };
        // A record without a lastmod is stamped with our clock, like any local modification
        let lastmod = lastmod.unwrap_or(self.unix_time);
        // The peer's LRU position: a restored record includes its own activity, and a push without
        // one is a local edit, so an existing peer keeps its activity and a new one is stamped now.
        let (last_seen, last_active) = match (last_active, st.contact(&public_key)) {
            (Some(ts), _) => (restored_last_seen(ts, self.unix_time, now), ts),
            (None, Some(c)) => (c.last_seen, c.last_active),
            (None, None) => (now, core::num::NonZeroU32::new(self.unix_time)),
        };
        let stored = st.upsert_contact_record(
            public_key,
            Role::from_flags(adv_type),
            flags,
            &name,
            out_path,
            gps,
            last_advert_ts,
            lastmod,
            last_seen,
            last_active,
            // When flash holds non-resident contacts a lost slot is a demotion, so a favourite's
            // slot can be taken.
            if self.cold_contacts {
                WhenFull::TakeAny
            } else {
                WhenFull::TakeStranger
            },
        );
        // A full table evicts oldest-first, most distant on ties, and reports TableFull only when
        // no slot is evictable.
        if let ContactPush::Stored { evicted } = &stored {
            if let Some(evicted) = evicted {
                out.push(Action::Deliver(self.lost_slot(evicted)));
            }
            // Announce the stored contact so a flash-backed driver persists it immediately
            out.push(Action::Deliver(Event::ContactStored { public_key }));
        }
        out.push(Action::Deliver(Event::ContactOp {
            result: if matches!(stored, ContactPush::Full) {
                ContactOpResult::TableFull
            } else {
                ContactOpResult::Ok
            },
            token,
        }));
        Ok(())
    }

    fn build_remove_contact(
        public_key: [u8; 32],
        token: Option<u64>,
        st: &mut State,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        let result = if st.remove_contact(&public_key) {
            // Also report the removal as an eviction (before the op result), so a flash-backed driver
            // deletes the record and clears its persist fingerprint.
            // Otherwise the record is restored from flash on reboot, and a stale fingerprint would
            // suppress a re-persist if re-added.
            out.push(Action::Deliver(Event::ContactEvicted { public_key }));
            ContactOpResult::Ok
        } else {
            ContactOpResult::NotFound
        };
        out.push(Action::Deliver(Event::ContactOp { result, token }));
        Ok(())
    }

    fn build_reset_path(
        &mut self,
        public_key: [u8; 32],
        token: Option<u64>,
        st: &mut State,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        let result = if st.contact(&public_key).is_some() {
            // reset_out_path stamps lastmod on a path reset (the reference leaves it unchanged) so
            // the change re-surfaces on an incremental contact sync.
            st.reset_out_path(&public_key, self.unix_time);
            // Announce the change so the cleared route persists before a reboot restores the old
            // one from flash.
            out.push(Action::Deliver(Event::ContactStored { public_key }));
            ContactOpResult::Ok
        } else {
            ContactOpResult::NotFound
        };
        out.push(Action::Deliver(Event::ContactOp { result, token }));
        Ok(())
    }

    fn build_get_contact_by_key(
        public_key: [u8; 32],
        token: Option<u64>,
        st: &mut State,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        // A local query: one record (or None when unknown), no wire packet
        let contact = st
            .contact(&public_key)
            .map(|c| alloc::boxed::Box::new(ContactSnapshot::from(c)));
        out.push(Action::Deliver(Event::Contact { contact, token }));
        Ok(())
    }

    fn build_get_advert_path(
        public_key: [u8; 32],
        token: Option<u64>,
        st: &mut State,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        // A local query of the advert-path cache: the route + recv time, or None, no wire packet
        let path = st.advert_path(&public_key).map(AdvertPathSnapshot::from);
        out.push(Action::Deliver(Event::AdvertPath { path, token }));
        Ok(())
    }

    fn build_get_self_info(&mut self, token: Option<u64>, out: &mut Vec<Action<Event>>) -> Result<(), ProtoError> {
        // A local read of the local node's config with no wire packet, which the host encodes as the reply
        let info = alloc::boxed::Box::new(self.self_info_snapshot());
        out.push(Action::Deliver(Event::SelfInfo { info, token }));
        Ok(())
    }

    fn build_get_self_telemetry(&self, token: Option<u64>, out: &mut Vec<Action<Event>>) {
        let readings = self.cfg.self_telemetry.as_ref().map_or_else(
            || response::SelfTelemetry::default().records(),
            response::SelfTelemetry::records,
        );
        out.push(Action::Deliver(Event::Telemetry {
            from: self.identity.public_key(),
            reflected_timestamp: 0,
            lpp: alloc::boxed::Box::new(response::encode_records(&readings)),
            readings: alloc::boxed::Box::new(readings),
            token,
        }));
    }

    /// Wrap a contact's raw advert in an export packet (FLOOD, empty path, where the reference
    /// exports the arrival path). Shared by the direct export and its post-fault resume.
    fn export_frame(&self, payload: &[u8]) -> Option<Vec<u8>> {
        let path = Path::empty(self.identity.path_hash_size()).ok()?;
        Frame::originate(RouteType::Flood, PayloadType::Advert, path, Vec::new())
            .serialize_with_payload(payload)
            .ok()
    }

    /// Wrap a contact's raw advert in a zero-hop share frame for immediate neighbours to record:
    /// TRANSPORT_DIRECT with codes {0, 0} and an empty path, which marks the share so a receiving
    /// repeater does not add it to its neighbour table.
    /// Used by the direct share and its post-fault resume.
    fn share_frame(&self, payload: &[u8]) -> Result<OutFrame, ProtoError> {
        let path = Path::empty(self.identity.path_hash_size())?;
        let mut frame = Frame::originate(RouteType::TransportDirect, PayloadType::Advert, path, Vec::new());
        frame.transport_codes = Some([0, 0]);
        Ok(OutFrame::new(
            frame.serialize_with_payload(payload)?,
            TxPriority::Advert,
        ))
    }

    fn build_export_contact(
        &mut self,
        public_key: Option<[u8; 32]>,
        token: Option<u64>,
        st: &mut State,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        // Self export builds a fresh self-advert, and a contact export wraps its stored advert.
        // A known contact whose advert aged out of RAM faults for a flash-tier driver, and an unknown
        // one exports `None`.
        match public_key {
            None => {
                let frame = self.build_export_advert().ok().map(|f| f.bytes);
                out.push(Action::Deliver(Event::ContactExported { frame, token }));
            }
            Some(pk) => match st.contact(&pk).map(|c| c.advert_payload.as_deref()) {
                None => out.push(Action::Deliver(Event::ContactExported { frame: None, token })),
                Some(Some(payload)) => {
                    let frame = self.export_frame(payload);
                    out.push(Action::Deliver(Event::ContactExported { frame, token }));
                }
                Some(None) => out.push(Action::Deliver(Event::AdvertBlobFault(AdvertBlobFault {
                    public_key: pk,
                    op: AdvertBlobOp::Export,
                    token,
                }))),
            },
        }
        Ok(())
    }

    fn build_import_contact(
        &mut self,
        frame: Vec<u8>,
        token: Option<u64>,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        // An import is a locally-injected advert packet, verified and recorded like a received one.
        // Divergence: we verify inline (a forged import errors) rather than at a later loopback.
        let ok = match Frame::parse(&frame) {
            // No `meta`: an import is not an over-the-air reception, so it updates neither the
            // advert-path cache nor the neighbour table.
            Ok(pkt) if pkt.payload_type == (PayloadType::Advert as u8) => self.learn_advert(&pkt, None, st, now, out),
            _ => false,
        };
        out.push(Action::Deliver(Event::ContactOp {
            result: if ok {
                ContactOpResult::Ok
            } else {
                ContactOpResult::IllegalArg
            },
            token,
        }));
        Ok(())
    }

    fn build_share_contact(
        &mut self,
        public_key: [u8; 32],
        token: Option<u64>,
        st: &mut State,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        // Re-broadcast the stored advert zero-hop.
        // An unknown contact is `NotFound`, and a known one whose advert aged out of RAM faults for a
        // flash-tier driver (which resumes here, emitting the `ContactOp`).
        match st.contact(&public_key).map(|c| c.advert_payload.as_deref()) {
            None => out.push(Action::Deliver(Event::ContactOp {
                result: ContactOpResult::NotFound,
                token,
            })),
            Some(Some(payload)) => {
                out.push(Action::Reply(self.share_frame(payload)?));
                out.push(Action::Deliver(Event::ContactOp {
                    result: ContactOpResult::Ok,
                    token,
                }));
            }
            Some(None) => out.push(Action::Deliver(Event::AdvertBlobFault(AdvertBlobFault {
                public_key,
                op: AdvertBlobOp::Share,
                token,
            }))),
        }
        Ok(())
    }

    /// Finish a share/export that faulted on a missing in-RAM advert, after the driver fetched it
    /// (`blob`) or found it unstored (`None`).
    /// Emits the direct path's result events: for a contact with no advert anywhere, a share returns the
    /// unable-to-send error and an export returns an empty frame.
    fn build_resume_advert_blob(
        &mut self,
        fault: AdvertBlobFault,
        blob: Option<Vec<u8>>,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        match fault.op {
            AdvertBlobOp::Export => {
                let frame = blob.and_then(|payload| self.export_frame(&payload));
                out.push(Action::Deliver(Event::ContactExported {
                    frame,
                    token: fault.token,
                }));
            }
            AdvertBlobOp::Share => {
                let result = match blob {
                    Some(payload) => {
                        out.push(Action::Reply(self.share_frame(&payload)?));
                        ContactOpResult::Ok
                    }
                    None => ContactOpResult::TableFull,
                };
                out.push(Action::Deliver(Event::ContactOp {
                    result,
                    token: fault.token,
                }));
            }
        }
        Ok(())
    }

    /// The contact a command targets that is absent from the table, on a node whose flash may have its
    /// record.
    /// Returns `None` when the command does not target a contact, the contact is resident, there is no flash
    /// tier, or a resume is under way (a key missing after one read is treated as absent).
    fn cold_command_target(&self, cmd: &Command, st: &State) -> Option<ContactKeyTarget> {
        if !self.cold_contacts || self.in_contact_resume {
            return None;
        }
        let target = command_target(cmd)?;
        let resident = match &target {
            ContactKeyTarget::Key(public_key) => st.contact(public_key),
            ContactKeyTarget::Prefix(prefix) => st.contact_by_prefix(prefix),
        };
        resident.is_none().then_some(target)
    }

    /// Insert a contact record fetched from flash, with its last activity and its room cursor.
    /// The demotion event of a displaced contact is emitted before the events of the resumed operation.
    fn insert_stored_contact(
        &self,
        rec: ContactSnapshot,
        last_seen: Instant,
        st: &mut State,
        out: &mut Vec<Action<Event>>,
    ) {
        let stored = st.upsert_contact_record(
            rec.public_key,
            Role::from_flags(rec.adv_type),
            rec.flags,
            &rec.name,
            rec.out_path,
            rec.gps,
            rec.last_advert_ts,
            rec.lastmod,
            last_seen,
            rec.last_active,
            // The displaced record is stored in flash, so even a favourite slot can be demoted
            WhenFull::TakeAny,
        );
        st.advance_sync_since(&rec.public_key, rec.sync_since);
        if let ContactPush::Stored { evicted: Some(old) } = &stored {
            out.push(Action::Deliver(self.lost_slot(old)));
        }
    }

    /// Re-run a command after the driver fetched the contact it targeted, inserting the record
    /// first. `in_contact_resume` prevents re-faulting when the record was absent from flash.
    fn build_resume_contact_key(
        &mut self,
        fault: ContactKeyFault,
        record: Option<ContactSnapshot>,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        if let Some(rec) = record {
            // Mark the fetched contact as the most recently used resident entry
            self.insert_stored_contact(rec, now, st, out);
        }
        self.in_contact_resume = true;
        // No runtime path clones a fault in flight, so the suspended command can be moved out
        let result = match Arc::try_unwrap(fault.cmd) {
            Ok(cmd) => self.build_command(cmd, st, now, out),
            Err(_) => Err(ProtoError::Other("suspended command still shared")),
        };
        self.in_contact_resume = false;
        result
    }

    /// Re-process a deferred advert after the driver fetched the contact it names, inserting the
    /// record first so the advert updates the existing contact.
    /// The SNR is stored in the fault so a cold repeater's zero-hop advert updates the neighbour table.
    /// `in_contact_resume` prevents re-faulting when the record is absent.
    fn build_resume_advert_key(
        &mut self,
        fault: AdvertKeyFault,
        record: Option<ContactSnapshot>,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        if let Some(rec) = record {
            let last_seen = restored_last_seen(rec.last_active, self.unix_time, now);
            self.insert_stored_contact(rec, last_seen, st, out);
        }
        // The frame was relayed on first receipt, so this replays only the local advert update
        if let Ok(pkt) = Frame::parse(&fault.frame) {
            let meta = fault.received.then(|| RxMeta {
                rssi_dbm: None,
                snr_db: fault.snr_qdb.map(|q| f32::from(q) / 4.0),
                freq_err_hz: None,
            });
            self.in_contact_resume = true;
            let _ = self.learn_advert(&pkt, meta.as_ref(), st, now, out);
            self.in_contact_resume = false;
        }
        Ok(())
    }

    /// Finish a DM that faulted on a sender missing from the in-RAM table, after the driver fetched
    /// the sender's stored record(s) by hash prefix (`records`, empty if none).
    /// Inserts the one that decrypts the buffered frame and re-delivers the frame through the normal path.
    /// With `in_contact_resume` set, the frame is dropped if the sender is absent.
    fn build_resume_contact(
        &mut self,
        fault: ContactFault,
        records: Vec<ContactSnapshot>,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        let Ok(pkt) = Frame::parse(&fault.frame) else {
            return Ok(());
        };
        // Only the sender is loaded: each insert into a full table takes a slot, so the other candidates would evict
        // residents and each other.
        if let Some((rec, shared)) = self.find_sender(&pkt, records) {
            let public_key = rec.public_key;
            // The full record gives the delivered event and any reply the contact's metadata
            let last_seen = restored_last_seen(rec.last_active, self.unix_time, now);
            self.insert_stored_contact(rec, last_seen, st, out);
            // Cached so the re-delivery does not derive the secret again
            if let Some(c) = st.contacts.iter_mut().find(|c| c.public_key == public_key) {
                c.shared_secret = Some(shared);
            }
        }
        // Re-deliver locally only: the frame was already relayed on first receipt
        let scope = self.rx_scope(&pkt, st);
        self.in_contact_resume = true;
        let _ = self.handle_local(&pkt, None, st, now, out, None, scope);
        self.in_contact_resume = false;
        Ok(())
    }

    /// The record whose key opens the DM-framed `pkt` (`[dest(1)|src(1)|mac(2)|ct]`), with its shared secret
    fn find_sender(&self, pkt: &Frame, records: Vec<ContactSnapshot>) -> Option<(ContactSnapshot, [u8; 32])> {
        let sealed = pkt.payload.get(2..)?;
        let scalar = self.identity.scalar();
        records.into_iter().find_map(|rec| {
            let shared = crypto::shared_secret(&scalar, &rec.public_key).ok()?;
            dm::mac_then_decrypt(&shared, sealed).ok()?;
            Some((rec, shared))
        })
    }
}

/// Map a [`ProtoError`] to the corresponding [`SendFailReason`]
fn fail_reason(e: &ProtoError) -> SendFailReason {
    match e {
        ProtoError::Unsupported => SendFailReason::Unsupported,
        _ => SendFailReason::Internal,
    }
}
