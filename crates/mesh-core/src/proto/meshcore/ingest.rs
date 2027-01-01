//! Inbound packet handling.
//!
//! This module implements [`MeshProtocol::ingest`](crate::proto::traits::MeshProtocol::ingest), locally addressed
//! dispatch, and payload-specific handlers.

use super::requests::ReturnRoute;
use super::*;

impl<F: PacketFilter> MeshCoreProto<F> {
    pub(super) fn ingest_frame(
        &mut self,
        pkt: Frame,
        meta: Option<&RxMeta>,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
        dedup: RxDedup,
    ) -> SeenSet {
        let RxDedup { key, already } = dedup;
        let wire_len = pkt.wire_len();
        let rx_air_us = self.modeled_airtime_us(wire_len);
        #[cfg(feature = "repeater")]
        if rx_air_us > 0 && self.cfg.channel_readback.is_none() {
            self.fallback_air.record(rx_air_us, now);
        }
        // Link stats count each logical packet once on the first copy to reach ingest.
        // A partially-seen copy retrying forwarding is not re-counted.
        if !already.dispatch && !already.forward {
            st.stats.anchor(now);
            st.stats.note_rx(
                pkt.route.is_flood(),
                rx_air_us,
                meta.and_then(|m| m.rssi_dbm),
                meta.and_then(|m| m.snr_db).map(|db| (db * 4.0) as i16),
            );
        }

        // A DIRECT packet with hops left is still in transit, so it is only relayed.
        // A DIRECT TRACE and a marked CONTROL packet follow their own hop rules instead.
        let in_transit = pkt.route.is_direct()
            && pkt.path.hop_count() > 0
            && match pkt.payload_kind() {
                Some(PayloadType::Trace) => false,
                Some(PayloadType::Control) => pkt.payload.first().is_none_or(|&b| b & 0x80 == 0),
                _ => true,
            };

        // The scope resolved by local handling, reused so the relay filter does not hash the
        // regions again.
        let mut resolved_scope = None;
        // Local handling runs once per packet.
        // `None` drops the packet outright, and otherwise `for_us` is whether this node consumed it.
        let for_us = if !pkt.is_decodable() {
            // The payload layout is unknown, so the frame is only a relay candidate
            false
        } else if already.dispatch {
            // An earlier copy handled it locally without consuming it (a consumed packet closes
            // forwarding), so treat it as a relay candidate.
            false
        } else if in_transit {
            // An ACK in transit is matched against our pending sends, so one of ours resolves early
            // and is not relayed.
            pkt.payload_type == PayloadType::Ack as u8
                && self.handle_local(&pkt, meta, st, now, out, Some(key), transport::RxScope::Unscoped) == Some(true)
        } else {
            // Resolving a scope hashes the payload once per region, so it runs only here.
            // A code matching no region of ours is surfaced once per first-seen packet, for a scan or a manual lookup.
            let scope = self.rx_scope(&pkt, st);
            resolved_scope = Some(scope);
            if !already.forward
                && let transport::RxScope::Unknown { code } = scope
            {
                // The code is an HMAC over the packet, so a region name added later is checked by
                // recomputing it.
                out.push(Action::Deliver(Event::UnknownScopeRx {
                    code,
                    payload_type: pkt.payload_type,
                    payload: pkt.payload.clone(),
                }));
            }
            match self.handle_local(&pkt, meta, st, now, out, Some(key), scope) {
                // Dropped outright (forged/echoed advert): consumed for every role, never amplified
                None => {
                    return SeenSet {
                        dispatch: true,
                        forward: true,
                    };
                }
                Some(for_us) => for_us,
            }
        };
        let content = self.filter.take_content();

        // Forward if policy permits and no earlier copy did, but never re-flood a packet consumed
        // by us.
        // Relaying is repeater-only, and elsewhere this step is compiled out with
        // `forwarded` false, as `repeat_enabled: false` gives at runtime.
        #[cfg(feature = "repeater")]
        let mut forwarded = false;
        #[cfg(feature = "repeater")]
        let mut qos_dropped = false;
        #[cfg(not(feature = "repeater"))]
        let forwarded = false;
        #[cfg(not(feature = "repeater"))]
        let qos_dropped = false;
        // Capture hop count before routing::forward mutates the path
        #[cfg(feature = "repeater")]
        let rx_hops = pkt.path.hop_count();
        // Multipart ACK copies arrive 300 ms apart, so an unwrapped one is held until the remaining
        // copies are due.
        #[cfg(feature = "repeater")]
        let ack_hold_ms = match pkt.payload.first() {
            Some(&ctrl) if pkt.is_decodable() && pkt.payload_type == PayloadType::Multipart as u8 => {
                (u16::from(ctrl >> 4) + 1) * 300
            }
            _ => 0,
        };
        // The relay filter runs ahead of the stock checks, returning a flood ADVERT's origin for
        // the limiter to commit once the relay is admitted.
        let (filtered, advert_origin) = if !for_us && !already.forward && self.filter.enabled() {
            let scope = resolved_scope.unwrap_or_else(|| self.rx_scope(&pkt, st));
            self.filter_check(&pkt, meta, scope, key, wire_len, content.as_ref(), now)
        } else {
            (false, None)
        };
        #[cfg(feature = "repeater")]
        if !for_us
            && !already.forward
            && !filtered
            && let Some(fwd) = routing::forward(&self.forward_policy(), pkt, &self.identity.public_key())
            && let Ok(bytes) = fwd.serialize()
        {
            let class = mesh_qos::QosClass::classify(fwd.payload_type, fwd.route.is_flood());
            let flow_key = mesh_qos::extract_flow_key(class, fwd.payload_type, &fwd.payload);
            let relay_air_us = self.modeled_airtime_us(bytes.len());
            let chutil = self.chutil_permille(now);
            let queued_mask = self.channel_readback().map_or(0, |r| r.qos_queued_mask);
            let (decision, should_relay) =
                self.qos
                    .admit(class, flow_key, rx_hops, relay_air_us, chutil, queued_mask, now);
            if !should_relay {
                qos_dropped = true;
            } else {
                let base_qos = crate::types::OutQos {
                    band: mesh_qos::TxBand::from_class(class),
                    hops: rx_hops,
                    hash_size: fwd.path.hash_size(),
                    borrowed: decision.borrowed(),
                    admitted: false,
                };
                // Only one emitted copy carries `admitted = true` so a multipart sequence never refunds one
                // admission multiple times.
                let mut claim_admitted = decision.debited();
                let mut next_qos = || {
                    let mut q = base_qos;
                    q.admitted = claim_admitted;
                    claim_admitted = false;
                    q
                };
                // A DIRECT ACK relay is held for the direct retransmit delay, and an unwrapped MULTIPART ACK also for
                // its remaining copies.
                // Wrapped copies then go 300 ms apart, the plain copy last.
                let direct_ack =
                    fwd.is_decodable() && fwd.route.is_direct() && fwd.payload_type == PayloadType::Ack as u8;
                let mut pacing = TxPacing::Relay {
                    after_ms: if direct_ack { ack_hold_ms } else { 0 },
                };
                if direct_ack {
                    for remaining in (1..=self.cfg.multi_acks).rev() {
                        if let Some(dup) = routing::multipart_ack_duplicate(&fwd, remaining)
                            && let Ok(dup_bytes) = dup.serialize()
                        {
                            out.push(Action::Rebroadcast(
                                OutFrame::new(dup_bytes, TxPriority::Data)
                                    .with_pacing(pacing)
                                    .with_qos(next_qos()),
                            ));
                            pacing = TxPacing::Hold { ms: 300 };
                        }
                    }
                }
                // A flood relay's echo shares this packet's path-independent hash, so the inbound `key` is
                // reused rather than re-hashing.
                // TRACE folds path_len in, but a flood TRACE is never forwarded here.
                let relay = OutFrame::new(bytes, TxPriority::Data)
                    .with_pacing(pacing)
                    .with_qos(next_qos());
                let relay = if fwd.route.is_flood() && fwd.payload_type != PayloadType::Trace as u8 {
                    relay.with_dedup_key(key)
                } else {
                    relay
                };
                out.push(Action::Rebroadcast(relay));
                forwarded = true;
            }
        }
        if forwarded && let Some(origin) = advert_origin {
            self.filter.on_admitted(&origin, now);
        }

        SeenSet {
            // Only the copy that ran local handling records the dispatch role.
            // A copy in transit leaves dispatch open for the copy that reaches us, unless it was relayed or its ACK
            // resolved a pending send, which the later copy would count as a repeated ACK.
            dispatch: if in_transit {
                forwarded || for_us
            } else {
                !already.dispatch
            },
            // Dispatch and forward are recorded separately: a copy released in transit (not the next hop, or a gate
            // blocked the relay) leaves forwarding open, so a later better-pathed copy retries.
            // A relay-filter or QoS drop closes forwarding so duplicate copies do not retry admission.
            forward: forwarded || for_us || filtered || qos_dropped,
        }
    }

    /// Resolve a frame's transport scope against the region table and pinned channel keys.
    /// The full table is checked so both allowed and denied regions are recognized, along with pinned channel scopes.
    pub(super) fn rx_scope(&self, pkt: &Frame, st: &State) -> transport::RxScope {
        let Some(code) = Self::flood_scope_code(pkt) else {
            return transport::RxScope::Unscoped;
        };
        let pinned = |ch: &GroupChannel| match ch.scope {
            FloodScope::Pinned(key) => Some(key),
            _ => None,
        };
        let input = transport::transport_code_input(pkt.payload_type, &pkt.payload);
        let region = self
            .cfg
            .regions
            .iter()
            .position(|r| transport::transport_code_of(&r.key, &input) == code);
        if let Some(i) = region {
            transport::RxScope::Known {
                region: u8::try_from(i).ok(),
            }
        } else if st
            .channels
            .iter()
            .flatten()
            .filter_map(pinned)
            .any(|key| transport::transport_code_of(&key, &input) == code)
        {
            transport::RxScope::Known { region: None }
        } else {
            transport::RxScope::Unknown { code }
        }
    }

    /// Transport scope code of a flood frame, or `None` for a plain flood, any DIRECT frame, or the
    /// wildcard code 0 (which denotes an unscoped flood).
    fn flood_scope_code(pkt: &Frame) -> Option<u16> {
        pkt.transport_codes
            .filter(|_| pkt.route == RouteType::TransportFlood)
            .map(|codes| codes[0])
            .filter(|&code| code != 0)
    }

    /// Region in the local node's table matching the frame's transport code, or `None` when unmatched or
    /// unscoped.
    pub(super) fn matching_region(&self, pkt: &Frame) -> Option<&transport::Region> {
        let code = Self::flood_scope_code(pkt)?;
        let input = transport::transport_code_input(pkt.payload_type, &pkt.payload);
        self.cfg
            .regions
            .iter()
            .find(|r| transport::transport_code_of(&r.key, &input) == code)
    }

    /// Flood scope of a reply to `pkt`.
    /// A server replies to a flood under the served region of the request, or unscoped to an unscoped request.
    /// The scope of a DIRECT request or an unmatched code is unknown, so that reply is sent under
    /// [`Config::flood_scope`], as is every reply of a chat node.
    pub(super) fn reply_scope(&self, pkt: &Frame) -> Option<[u8; 16]> {
        if self.identity.role != Role::Chat && pkt.route.is_flood() {
            Self::flood_scope_code(pkt)?;
            if let Some(region) = self.matching_region(pkt).filter(|r| !r.deny_flood) {
                return Some(region.key);
            }
        }
        self.cfg.flood_scope()
    }

    /// Verify and record an ADVERT payload (received or imported), emitting contact and advert
    /// events.
    /// Returns `false` when the advert is malformed, an echo of a local advert, or forged, so callers
    /// drop it.
    /// A replay-stale advert returns `true` (still relayable) without updating the contact
    /// table.
    pub(super) fn learn_advert(
        &mut self,
        pkt: &Frame,
        meta: Option<&RxMeta>,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> bool {
        // A repeater re-floods an advert only if it parses AND its self-signature verifies:
        // a malformed or forged advert is dropped here, never amplified.
        let Ok(adv) = Advert::parse(&pkt.payload) else {
            return false; // unparseable advert: drop, don't re-flood garbage
        };
        // Our own advert echoed back by a neighbor's re-flood: discard entirely, never record
        // ourselves as a contact (a useless ECDH(self,self)) nor re-flood it.
        if adv.public_key == self.identity.public_key() {
            return false;
        }
        if adv.verify().is_err() {
            return false;
        }
        // A valid signed advert is relayed, but recorded and delivered only when it has a role and a non-empty name
        // (malformed app_data also decodes to an empty name).
        if adv.role() == Role::None || adv.name.first().is_none_or(|&b| b == 0) {
            return true;
        }
        let existing = st.contact_index(&adv.public_key);
        // When cold contacts may reside in flash, defer updating an unresident public key until the
        // driver checks flash, so existing flags, routes, and replay timestamps are preserved.
        if existing.is_none()
            && self.cold_contacts
            && !self.in_contact_resume
            && self.stored_contacts > st.contacts.len()
            && let Ok(frame) = pkt.serialize()
        {
            out.push(Action::Deliver(Event::AdvertKeyFault(AdvertKeyFault {
                public_key: adv.public_key,
                frame,
                received: meta.is_some(),
                snr_qdb: Self::rx_snr_qdb(meta),
            })));
            return true;
        }
        // Replay protection: a known contact's advert timestamp must strictly increase, so an
        // advert with `timestamp <= last_advert_ts` is not applied to the contact table (though it
        // is still relayed).
        let replay = existing.is_some_and(|i| adv.timestamp <= st.contacts[i].last_advert_ts);
        if !replay {
            // `is_new` distinguishes a first-time contact (full-record push) from a refresh of a
            // known one, captured before upsert, which would make every contact "known".
            let is_new = existing.is_none();
            // Cache the arrival path and record zero-hop repeaters as direct neighbours.
            // Only over-the-air adverts update these tables, since imported or re-shared adverts are not first-hand
            // paths.
            if meta.is_some() {
                st.upsert_advert_path(adv.public_key, pkt.path.clone(), self.unix_time);
                if pkt.path.hop_count() == 0 && adv.role() == Role::Repeater && pkt.transport_codes != Some([0, 0]) {
                    st.upsert_neighbour(adv.public_key, adv.timestamp, self.unix_time, Self::rx_snr_qdb(meta));
                }
            }
            // Auto-add filter for a newcomer: an enabled role within the hop limit.
            // A known contact always refreshes, as upstream filters only adverts with no contact.
            // A filtered advert is still surfaced below (the client can add it) but not auto-stored.
            let stored = if !is_new || self.cfg.autoadd.should_store(adv.role().as_u8(), pkt.path.hop_count()) {
                // Reclaiming a slot surfaces ContactEvicted, or ContactDemoted where flash keeps
                // the record. Rejecting keeps nothing and surfaces ContactsFull.
                let when_full = if self.cold_contacts {
                    // Flash holds cold contacts, so demoting the LRU slot keeps the contact
                    WhenFull::TakeAny
                } else if self.cfg.overwrite_oldest_contact_when_full {
                    WhenFull::TakeStranger
                } else {
                    WhenFull::Reject
                };
                // The DM secret is derived at the first DM to or from the contact
                let stored = st.upsert_advert(existing, &adv, None, now, self.unix_time, when_full);
                if let AdvertStore::Overwrote { evicted } = &stored {
                    out.push(Action::Deliver(self.lost_slot(evicted)));
                }
                Some(stored)
            } else {
                None
            };
            // Deliver the advert event for every verified new advert, even if not stored locally, so the client
            // receives it before any ContactsFull notification.
            // Flags and out_path are read from the table after the upsert, and out_path is sent only for a new contact.
            let (flags, out_path) = st.contact(&adv.public_key).map_or((0, None), |c| {
                let route = if is_new { c.out_path.clone() } else { None };
                (c.flags, route.map(alloc::boxed::Box::new))
            });
            out.push(Action::Deliver(Event::Advert {
                public_key: adv.public_key,
                adv_type: adv.role().as_u8(),
                last_advert_ts: adv.timestamp,
                lastmod: self.unix_time,
                is_new,
                position: adv.lat.zip(adv.lon),
                name: alloc::boxed::Box::new(adv.name),
                flags,
                out_path,
                route: Self::rx_route(pkt),
                snr: Self::rx_snr_qdb(meta),
            }));
            if matches!(stored, Some(AdvertStore::Full)) {
                out.push(Action::Deliver(Event::ContactsFull));
            }
        }
        true
    }

    /// Route by which a received frame reached the local node
    fn rx_route(pkt: &Frame) -> RxRoute {
        RxRoute::of(pkt.route, &pkt.path)
    }

    /// Receive SNR of a frame in quarter-dB (dB * 4) saturated to `i8`, `None` when it was not measured.
    /// Out of line, since the saturating float cast is 56 B at each of 11 sites on thumbv7em.
    #[inline(never)]
    pub(super) fn rx_snr_qdb(meta: Option<&RxMeta>) -> Option<i8> {
        meta.and_then(|m| m.snr_db).map(|db| (db * 4.0) as i8)
    }

    /// Receive RSSI of a frame in dBm saturated to `i8`, `None` when it was not measured
    pub(super) fn rx_rssi_dbm(meta: Option<&RxMeta>) -> Option<i8> {
        meta.and_then(|m| m.rssi_dbm)
            .map(|dbm| i8::try_from(dbm).unwrap_or(i8::MIN))
    }

    /// Dispatch a decrypted `RESPONSE` body from `from` (arriving bare or as a `PATH` extra) against pending requests
    /// in priority order: anonymous queries and status, telemetry and binary requests (matched by peer and reflected
    /// tag), the login to `from` (delivered as [`Event::LoginResult`]), and a pending status request matched by peer.
    /// Any unmatched response (such as an unsolicited sensor push) is delivered as an untokened
    /// [`Event::BinaryResponse`].
    pub(super) fn handle_contact_response(from: &[u8; 32], raw: &[u8], st: &mut State, out: &mut Vec<Action<Event>>) {
        // A login reply leads with the server's clock, which can equal the tag of a pending request.
        // A status body is longer than a login reply, so a login reply never resolves a status request by tag.
        // An anonymous or binary body can have the login reply layout, so only a login awaiting its first reply
        // precedes those requests.
        let login_reply = login::is_granted_reply(raw);
        let login_first = login_reply && st.has_pending_login(from);
        // Anonymous replies reflect the request tag in the leading 4 bytes and match peer and tag
        if raw.len() >= 8
            && !login_first
            && let Some(kind) = st.take_pending(from, u32::from_le_bytes(raw[..4].try_into().unwrap()))
        {
            let event = match kind {
                state::QueryKind::Regions => Event::RegionsReply {
                    from: *from,
                    names: transport::parse_region_names(&raw[8..]),
                },
                state::QueryKind::Channels => Event::ChannelsReply {
                    from: *from,
                    names: transport::parse_channel_names(&raw[8..]),
                },
                // The responder's 4-byte Unix timestamp and 1-byte clock tier
                state::QueryKind::Time => {
                    let mut r = Reader::new(&raw[4..]);
                    let (Ok(unix_time), Ok(tier)) = (r.u32_le(), r.u8()) else {
                        return;
                    };
                    Event::TimeReply {
                        from: *from,
                        unix_time,
                        tier: TimeTier::from_u8(tier),
                    }
                }
                state::QueryKind::App => Event::BinaryResponse {
                    from: *from,
                    tag: u32::from_le_bytes(raw[..4].try_into().unwrap()),
                    data: raw[4..].to_vec(),
                    token: None,
                },
            };
            out.push(Action::Deliver(event));
            return;
        }
        // Status, telemetry and binary replies reflect the request tag in the leading 4 bytes and match peer and tag
        let tag = Reader::new(raw).u32_le().ok();
        if let Some(tag) = tag {
            if raw.len() > 4
                && !login_reply
                && let Some(token) = st.take_pending_status(from, Some(tag))
            {
                out.push(Action::Deliver(Event::StatusResponse {
                    from: *from,
                    tag,
                    data: raw[4..].to_vec(),
                    token,
                }));
                return;
            }
            if st.has_pending_telemetry(from, tag)
                && let Ok(t) = response::parse(raw)
            {
                let token = st.take_pending_telemetry(from, tag).flatten();
                out.push(Action::Deliver(Event::Telemetry {
                    from: *from,
                    reflected_timestamp: t.reflected_timestamp,
                    readings: alloc::boxed::Box::new(t.readings),
                    // The raw record bytes verbatim (with the cipher's zero-pad tail), since decoding
                    // stops at an unknown record type and would truncate a forwarded body.
                    lpp: alloc::boxed::Box::new(raw[4..].to_vec()),
                    token,
                }));
                return;
            }
            if raw.len() > 4
                && !login_first
                && let Some(token) = st.take_pending_binary(from, tag)
            {
                out.push(Action::Deliver(Event::BinaryResponse {
                    from: *from,
                    tag,
                    data: raw[4..].to_vec(),
                    token,
                }));
                return;
            }
        }
        // A login reply leads with the server's clock, so it matches the login to `from` by sender.
        // The login entry is retained after its first reply because a server replies to each of two logins.
        if let Some(token) = st.claim_login_reply(from, login_reply) {
            // Treat a malformed login reply body as a failed login
            let reply = login::parse_reply(raw).unwrap_or(login::LoginReply {
                success: false,
                timestamp: 0,
                keepalive_secs: 0,
                is_admin: false,
                admin_byte: 0,
                perms: 0,
                fw_ver: 0,
            });
            out.push(Action::Deliver(Event::LoginResult {
                from: *from,
                success: reply.success,
                is_admin: reply.is_admin,
                admin_byte: reply.admin_byte,
                perms: reply.perms,
                timestamp: reply.timestamp,
                keepalive_secs: reply.keepalive_secs,
                fw_ver: reply.fw_ver,
                token,
            }));
            return;
        }
        let Some(tag) = tag else {
            return;
        };
        // An upstream repeater before v1.6.0 prefixes a status reply with its clock, so a reply with another tag that
        // is not a login reply matches the pending status request by sender.
        if raw.len() > 4
            && !login_reply
            && let Some(token) = st.take_pending_status(from, None)
        {
            out.push(Action::Deliver(Event::StatusResponse {
                from: *from,
                tag,
                data: raw[4..].to_vec(),
                token,
            }));
            return;
        }
        // Unsolicited response: deliver the full body and tag as an untokened BinaryResponse
        out.push(Action::Deliver(Event::BinaryResponse {
            from: *from,
            tag,
            data: raw[4..].to_vec(),
            token: None,
        }));
    }

    /// Handle a `TXT_MSG` DM addressed to the local node: decrypt, send an ACK (or a `PATH` return containing
    /// the ACK when flood-routed), store the message if it is a valid room post, and emit the
    /// corresponding event. Returns `true` if the DM decrypted as addressed to the local node.
    fn handle_txt_msg(
        &mut self,
        pkt: &Frame,
        meta: Option<&RxMeta>,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
        scope: transport::RxScope,
    ) -> bool {
        let (from, raw) = match self.open_dm_raw(pkt, st, now) {
            DmOpen::Opened(from, raw) => (from, raw),
            // If no resident contact decrypted the DM, emit a cold-contact fault so the driver can
            // fetch matching records from flash and re-feed the frame for local delivery.
            DmOpen::Cold(hash_prefix) => {
                Self::fault_cold_contact(pkt, hash_prefix, out);
                return false;
            }
            DmOpen::NotForUs => return false,
        };
        // A call signalling message from a contact is delivered without an ACK or a PATH return
        #[cfg(feature = "voice-call")]
        if raw.get(4).is_some_and(|&control| control >> 2 == txt::TXT_TYPE_CALL) {
            if st.contact(&from).is_some()
                && let Ok((timestamp, msg)) = call::parse(&raw)
            {
                out.push(Action::Deliver(Event::Call { from, timestamp, msg }));
            }
            return true;
        }
        // A DM that decrypts is addressed to the local node, and one with malformed text or padding is dropped unACKed
        let Ok(msg) = txt::parse(&raw) else {
            return true;
        };
        // SIGNED_PLAIN text follows a 4-byte sender prefix
        let text_at = if msg.sender_prefix.is_some() { 9 } else { 5 };
        if !raw.get(text_at..).is_some_and(txt::is_text_and_padding) {
            return true;
        }
        let Ok(line) = core::str::from_utf8(&msg.text) else {
            return true;
        };
        // A CLI_DATA text that matches a CLI reply sent by this node is that reply with its hash bytes swapped
        if msg.txt_type == txt::TxtType::CliData
            && raw
                .get(..5 + msg.text.len())
                .is_some_and(|plain| self.reply_echoes.contains(plain))
        {
            return true;
        }
        // Receiving traffic from a client resumes a session paused by repeated push timeouts.
        // Room-post permissions are evaluated before the ACK so rejected posts are not
        // acknowledged.
        if self.identity.role == Role::Room {
            st.record_client_activity(&from, now);
        }
        let room_post = self.room_post_decision(&from, &msg, st);
        // CLI messages are not ACKed, except that flooded admin CLI commands still receive a PATH
        // return.
        let is_cli = matches!(msg.txt_type, txt::TxtType::CliData | txt::TxtType::CliCommand);
        let admin_cli = is_cli && self.requester_perms(&from, st) & PERM_ACL_ROLE_MASK == PERM_ACL_ADMIN;
        // Admin commands older than the sender's text watermark are ignored as replays, and commands with an equal
        // timestamp are treated as retries (PATH-returned without re-running).
        let mut cli_retry = false;
        if admin_cli {
            if let Some(last) = self.replay_watermark(st, &from, state::ReplayGate::Text) {
                if msg.timestamp < last {
                    return true;
                }
                cli_retry = msg.timestamp == last;
            }
            st.stamp_replay(&from, state::ReplayGate::Text, msg.timestamp, now);
        }
        if room_post != RoomPostDecision::Silent && (!is_cli || admin_cli) {
            let ackp = self.ack_payload(&from, &msg);
            // FLOOD-routed texts receive a PATH return with the ACK so the sender obtains a direct
            // route. DIRECT texts receive a standalone ACK frame.
            if pkt.route.is_flood() {
                let send = ReturnRoute::Flood {
                    scope: self.reply_scope(pkt),
                };
                if let Some(f) = self.build_path_return(
                    st,
                    &from,
                    &pkt.path,
                    PayloadType::Ack as u8,
                    ackp.as_deref().unwrap_or_default(),
                    send,
                ) {
                    out.push(Action::Reply(f));
                }
            } else if let Some(p) = ackp {
                for f in self.build_acks(st, &from, p) {
                    out.push(Action::Reply(f));
                }
            }
        }
        // Received PLAIN/SIGNED text bumps the contact's lastmod (CLI_DATA does not), so an
        // incremental contact sync re-surfaces an actively-messaged peer.
        if matches!(msg.txt_type, txt::TxtType::Plain | txt::TxtType::SignedPlain) {
            st.stamp_lastmod(&from, self.unix_time);
        }
        if msg.txt_type == txt::TxtType::SignedPlain {
            st.advance_sync_since(&from, msg.timestamp);
        }
        // The stored post is synced to the room's other clients
        if room_post == RoomPostDecision::Store {
            st.add_post(from, &msg.text, self.unix_time, now);
        }
        // An admin's CLI DM (CLI_DATA, or its CLI_COMMAND synonym) is a command to this node: parse, apply, and reply,
        // unless it is a retry of the last one.
        // A CLI_COMMAND whose sender's contact flags grant remote CLI runs the node CLI and replies.
        // Any other text, including a non-admin's CLI_DATA, is surfaced as the event its type calls for.
        if admin_cli {
            if !cli_retry {
                self.handle_remote_cli(&from, line, msg.timestamp, self.reply_scope(pkt), st, now, out);
            }
        } else if msg.txt_type == txt::TxtType::CliCommand
            && st
                .contact(&from)
                .is_some_and(|c| c.flags & companion::CONTACT_FLAG_REMOTE_CLI != 0)
        {
            self.handle_remote_cli(&from, line, msg.timestamp, self.reply_scope(pkt), st, now, out);
        } else {
            Self::deliver_txt_event(from, msg, pkt, meta, out, scope);
        }
        true
    }

    /// The event for a matched ACK: the first confirmation surfaces as [`Event::Ack`] (drives delivered state and the
    /// companion's one-shot SEND_CONFIRMED), a later copy as [`Event::AckRepeated`] with the running count.
    /// The reported `crc` is the outcome's announced identity (the send's `Sent` CRC), never the resolving wire copy's
    /// CRC, so a consumer's correlation holds even when the ACK answers a retransmit's later-attempt copy.
    fn ack_event(outcome: AckOutcome) -> Event {
        match outcome {
            AckOutcome::First { announced } => Event::Ack { crc: announced },
            AckOutcome::Repeat { announced, count } => Event::AckRepeated { crc: announced, count },
        }
    }

    /// Match an ACK payload against the room pushes in flight, then the pending text sends, and deliver the event of a
    /// matched text.
    /// The payload arrives as a standalone ACK, a MULTIPART fragment or the extra of a PATH return.
    /// Returns whether it resolved a push or was the first ACK of a text.
    fn accept_ack(payload: &[u8], st: &mut State, out: &mut Vec<Action<Event>>) -> bool {
        let Ok(crc) = ack::parse_payload(payload) else {
            return false;
        };
        if st.resolve_push_ack(&crc) {
            return true;
        }
        let Some(outcome) = st.resolve_ack(&crc) else {
            return false;
        };
        let first = matches!(outcome, AckOutcome::First { .. });
        out.push(Action::Deliver(Self::ack_event(outcome)));
        first
    }

    fn deliver_txt_event(
        from: [u8; 32],
        msg: txt::TxtMsg,
        pkt: &Frame,
        meta: Option<&RxMeta>,
        out: &mut Vec<Action<Event>>,
        scope: transport::RxScope,
    ) {
        let route = Self::rx_route(pkt);
        let snr = Self::rx_snr_qdb(meta);
        match msg.txt_type {
            txt::TxtType::Plain => out.push(Action::Deliver(Event::Text {
                from,
                timestamp: msg.timestamp,
                text: msg.text,
                route,
                snr,
                scope,
            })),
            txt::TxtType::SignedPlain => out.push(Action::Deliver(Event::SignedText {
                from,
                timestamp: msg.timestamp,
                sender_prefix: msg.sender_prefix.unwrap_or_default(),
                text: msg.text,
                route,
                snr,
                scope,
            })),
            // A non-admin sender's CLI_DATA (a bridged app receiving a remote node's CLI reply)
            txt::TxtType::CliData => out.push(Action::Deliver(Event::CommandData {
                from,
                timestamp: msg.timestamp,
                text: msg.text,
                route,
                snr,
            })),
            // A CLI_COMMAND from a sender not permitted to run it, surfaced to the app as type 3
            txt::TxtType::CliCommand => out.push(Action::Deliver(Event::CliCommand {
                from,
                timestamp: msg.timestamp,
                text: msg.text,
                route,
                snr,
            })),
        }
    }

    /// A PATH reply addressed to the local node: decrypt and cache the learned return path.
    /// A path return can include an extra: a RESPONSE holding a request reply (login/status/telemetry), or the ACK for
    /// the flood text that triggered it.
    /// Path vs response is keyed on the payload type, never inferred from the body.
    /// Returns whether the reply was for the local node, determined by decryption alone.
    fn handle_path(&mut self, pkt: &Frame, st: &mut State, now: Instant, out: &mut Vec<Action<Event>>) -> bool {
        let (from, raw) = match self.open_dm_raw(pkt, st, now) {
            DmOpen::Opened(from, raw) => (from, raw),
            DmOpen::Cold(hash_prefix) => {
                Self::fault_cold_contact(pkt, hash_prefix, out);
                return false;
            }
            DmOpen::NotForUs => return false,
        };
        // A PATH reply that decrypts is addressed to the local node
        let Ok(info) = path::parse(&raw) else {
            return true;
        };
        // A pending discovery probe matches its reply first: both paths go to the app and the reply's telemetry is
        // discarded.
        // Divergence: the route is cached for a contact without an out_path, where upstream only reports it.
        // The reply must reflect the probe's tag, so another request's PATH-wrapped reply from the same peer falls
        // through to normal dispatch.
        if info.extra_type == PayloadType::Response as u8
            && let Some((tag, data)) = info.extra.split_first_chunk::<4>()
            && !data.is_empty()
            && let Some(token) = st.take_pending_discovery(&from, tag)
        {
            let uncached = st.contact(&from).is_some_and(|c| c.out_path.is_none());
            if uncached {
                st.set_out_path(&from, info.path.clone(), self.unix_time);
            }
            out.push(Action::Deliver(Event::PathDiscoveryResponse {
                from,
                out_path: alloc::boxed::Box::new(info.path),
                in_path: alloc::boxed::Box::new(pkt.path.clone()),
                token,
            }));
            if uncached {
                out.push(Action::Deliver(Event::PathLearned { peer: from }));
            }
            return true;
        }
        let learned = pkt.route.is_flood().then(|| info.path.clone());
        if st.set_out_path(&from, info.path, self.unix_time) {
            out.push(Action::Deliver(Event::PathLearned { peer: from }));
        }
        if info.extra_type == PayloadType::Response as u8 {
            Self::handle_contact_response(&from, &info.extra, st, out);
        } else if info.extra_type == PayloadType::Ack as u8 {
            Self::accept_ack(&info.extra, st, out);
        }
        // A flood-routed PATH triggers a reciprocal, extra-less PATH return sent DIRECT via the
        // learned route, so the peer obtains a return path without a further exchange.
        // Matching upstream, only the chat role sends this reciprocal PATH.
        if self.identity.role == Role::Chat
            && let Some(via) = learned
            && let Some(f) = self.build_path_return(st, &from, &pkt.path, 0, &[], ReturnRoute::Direct(via))
        {
            out.push(Action::Reply(f));
        }
        true
    }

    /// Queue a PATH return to `peer`, sent DIRECT over the stored `out_path` after [`RETURN_PATH_RETRY_MS`].
    /// Called when `peer` floods a RESPONSE or ACK despite a stored outbound route on this node.
    /// Upstream's chat node sends the PATH again in that case, since `peer` may not have received the reciprocal PATH.
    fn retry_path_return(&mut self, pkt: &Frame, peer: &[u8; 32], st: &State, out: &mut Vec<Action<Event>>) {
        if self.identity.role != Role::Chat || !pkt.route.is_flood() {
            return;
        }
        let Some(via) = st.contact(peer).and_then(|c| c.out_path.clone()) else {
            return;
        };
        if let Some(f) = self.build_path_return(st, peer, &pkt.path, 0, &[], ReturnRoute::Direct(via)) {
            out.push(Action::Reply(f.with_pacing(TxPacing::Hold {
                ms: RETURN_PATH_RETRY_MS,
            })));
        }
    }

    /// Locally process `pkt` by payload kind, pushing Deliver/Reply actions.
    /// `Some(for_us)` marks a packet addressed to and consumed by the local node (so it is not re-flooded), and `None`
    /// drops it outright (a forged or echoed advert) and forbids forwarding.
    /// A completed multipart reassembly re-enters here as its inner type, so per-type handling is never duplicated.
    /// A nested MULTIPART inner is rejected, so dispatch cannot recurse.
    #[expect(
        clippy::too_many_arguments,
        reason = "one received frame plus what ingest already resolved about it"
    )]
    pub(super) fn handle_local(
        &mut self,
        pkt: &Frame,
        meta: Option<&RxMeta>,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
        // `pkt`'s dedup key when the caller already computed it (the RX path), so the own-group-echo check and the
        // TRACE relay reuse it instead of re-hashing.
        // `None` when the caller has a fresh frame (a reassembled inner), in which case the check hashes it on demand.
        echo_key: Option<DedupKey>,
        // The frame's resolved transport scope, stamped on every chat event dispatch delivers
        scope: transport::RxScope,
    ) -> Option<bool> {
        let mut for_us = false;
        match pkt.payload_kind() {
            Some(PayloadType::Advert) => {
                // A malformed, own-echo, or forged advert is dropped here, never amplified
                if !self.learn_advert(pkt, meta, st, now, out) {
                    return None;
                }
            }
            Some(PayloadType::TxtMsg) => {
                for_us = self.handle_txt_msg(pkt, meta, st, now, out, scope);
            }
            Some(PayloadType::Path) => for_us = self.handle_path(pkt, st, now, out),
            Some(PayloadType::Response) => {
                // RESPONSE DM addressed to the local node, replying to a request we sent (a path return arrives as a
                // PATH frame instead).
                // An unmatched body that is not telemetry is consumed here, never re-flooded and never cached as a
                // path.
                match self.open_dm_raw(pkt, st, now) {
                    DmOpen::Opened(from, raw) => {
                        for_us = true; // a RESPONSE that decrypts is addressed to the local node
                        Self::handle_contact_response(&from, &raw, st, out);
                        self.retry_path_return(pkt, &from, st, out);
                    }
                    unopened => {
                        // An anonymous query's reply can come from a peer not in the contact
                        // table, so the pending entry's full key derives the shared secret.
                        // It is tried before the stored contacts, which need a flash scan.
                        if let Some((from, raw)) = self.open_pending_query_response(pkt, st) {
                            for_us = true;
                            Self::handle_contact_response(&from, &raw, st, out);
                        } else if let DmOpen::Cold(hash_prefix) = unopened {
                            Self::fault_cold_contact(pkt, hash_prefix, out);
                        }
                    }
                }
            }
            Some(PayloadType::Req) => {
                // Request DM addressed to the local node: decrypt and reply (PATH for a flooded request,
                // RESPONSE for DIRECT).
                match self.open_dm_raw(pkt, st, now) {
                    DmOpen::Opened(from, raw) => {
                        for_us = true; // a REQ that decrypts is addressed to the local node
                        // A request timestamp at or below the sender's last answered request is a replay.
                        // Divergence: upstream's room answers an equal timestamp and its sensor gates on the text one.
                        let req_ts = Reader::new(&raw).u32_le().ok();
                        let replayed = req_ts
                            .zip(self.replay_watermark(st, &from, state::ReplayGate::Req))
                            .is_some_and(|(ts, last)| ts <= last);
                        if !replayed {
                            // A valid request (such as a keep-alive) resumes a room member
                            if self.identity.role == Role::Room {
                                st.record_client_activity(&from, now);
                            }
                            let reply = if self.identity.role == Role::Room && raw.get(4) == Some(&REQ_TYPE_KEEP_ALIVE)
                            {
                                self.room_keep_alive(pkt, &from, &raw, st, now)
                            } else {
                                self.build_req_reply(pkt, &from, &raw, st, now)
                            };
                            if let Some(reply) = reply {
                                out.push(Action::Reply(reply));
                                // The request watermark advances only when a reply is sent
                                if let Some(ts) = req_ts {
                                    st.stamp_replay(&from, state::ReplayGate::Req, ts, now);
                                }
                            }
                        }
                    }
                    DmOpen::Cold(hash_prefix) => Self::fault_cold_contact(pkt, hash_prefix, out),
                    DmOpen::NotForUs => {}
                }
            }
            Some(PayloadType::AnonReq) => {
                if let Ok((from, data)) = anon::open(&self.identity.scalar(), &self.identity.public_key(), &pkt.payload)
                {
                    for_us = true; // an ANON_REQ that decrypts is addressed to the local node
                    // Room servers treat ANON_REQ as login.
                    // Other roles multiplex on the first inner byte: 0 or >= 0x20 is a login password, while
                    // 0x01..=0x1F is an anonymous info request served without login on a DIRECT request.
                    let subtype = data.get(4).copied().unwrap_or(0);
                    // On a room server, byte 4 of a login request is the low byte of the sync cursor and can match
                    // ANON_REQ_TYPE_TIME.
                    // Distinguish time requests from room logins by checking that the leading 4-byte tag is outside the
                    // login timestamp freshness window.
                    let room_time = self.identity.role == Role::Room
                        && subtype == ANON_REQ_TYPE_TIME
                        && self.cfg.clock_tower
                        && pkt.route.is_direct()
                        && data.get(..4).is_some_and(|tag| {
                            let tag = u32::from_le_bytes([tag[0], tag[1], tag[2], tag[3]]);
                            !login_ts_is_fresh(tag, self.unix_time)
                        });
                    if !room_time && (self.identity.role == Role::Room || subtype == 0 || subtype >= 0x20) {
                        // Act as a login server when a password is configured or the ACL has
                        // provisioned clients (allowing a blank-password login to re-authenticate
                        // an ACL-provisioned pubkey even when no guest or admin password is set).
                        if self.cfg.login.is_enabled(self.identity.role) || !st.acl.is_empty() {
                            self.handle_login(&from, &data, pkt, st, now, out);
                        } else {
                            out.push(Action::Deliver(Event::AnonReq { from, data }));
                            // Emit LoginRejected on server roles when login is not configured
                            if matches!(self.identity.role, Role::Repeater | Role::Room) {
                                out.push(Action::Deliver(Event::LoginRejected {
                                    from,
                                    reason: login::Rejection::NotServing,
                                }));
                            }
                        }
                    } else if pkt.route.is_direct() {
                        // Unauthenticated info request (ignored when non-DIRECT or unknown subtype)
                        if let Some(reply) = self.build_anon_info_reply(subtype, &from, &data, st, now) {
                            out.push(Action::Reply(reply));
                        }
                    }
                }
            }
            Some(PayloadType::Ack) => {
                // Match the ACK against pending room pushes or pending text sends.
                // A matched ACK is marked `for_us` so a repeater does not relay an ACK addressed to itself.
                // The recipient of the pending send is read before the match removes the entry.
                let peer = ack::parse_payload(&pkt.payload)
                    .ok()
                    .and_then(|crc| st.pending_acks.iter().find(|e| e.crcs.contains(&crc)).map(|e| e.to));
                for_us = Self::accept_ack(&pkt.payload, st, out);
                if let Some(peer) = peer.filter(|_| for_us) {
                    self.retry_path_return(pkt, &peer, st, out);
                }
            }
            Some(PayloadType::Multipart) => {
                // A multipart fragment header is payload[0] = (remaining << 4) | inner_type, then
                // the fragment body. The remaining nibble counts down to 0 on the final fragment.
                if let Some((&ctrl, body)) = pkt.payload.split_first() {
                    let remaining = ctrl >> 4;
                    let inner = ctrl & 0x0F;
                    if inner == PayloadType::Ack as u8 {
                        // A multipart ACK is duplicate-ACK reliability: every fragment is a complete, self-contained
                        // ACK.
                        Self::accept_ack(body, st, out);
                    } else if inner != PayloadType::Multipart as u8
                        && let Some(full) = st.accept_multipart_fragment(inner, remaining, body)
                        && let Some(kind) = PayloadType::from_u8(inner)
                    {
                        // Stock MeshCore drops non-ACK MULTIPART fragments unassembled, so our reassembly extension
                        // only completes for direct neighbors.
                        // The inner payload dispatches normally, propagating its `for_us` flag.
                        let inner_frame = Frame::originate(pkt.route, kind, pkt.path.clone(), full);
                        for_us = self
                            // The reassembled inner has its own hash, distinct from `pkt`'s key
                            .handle_local(&inner_frame, meta, st, now, out, None, scope)
                            .unwrap_or(true);
                    }
                }
            }
            // Only DIRECT-routed TRACE frames are processed: repeaters append SNR and forward one
            // hop DIRECT, while FLOOD-routed TRACE frames are ignored.
            Some(PayloadType::Trace) if pkt.route.is_direct() => {
                // A consumed or re-emitted trace counts as handled so it is marked seen (a replayed copy must not
                // re-append SNR).
                // One not addressed to the local node is not recorded, like any other released DIRECT packet.
                let key = echo_key.unwrap_or_else(|| DedupKey(u64::from_le_bytes(pkt.packet_hash8())));
                for_us = self.handle_trace(pkt, meta, key, now, out);
            }
            // Control/discovery packets are processed only when DIRECT-routed with the high marker
            // bit set and an empty path (zero-hop).
            Some(PayloadType::Control)
                if pkt.route.is_direct() && pkt.payload.first().is_some_and(|&b| b & 0x80 != 0) =>
            {
                for_us = true; // a marked control packet is consumed here, never forwarded
                if pkt.path.hop_count() == 0
                    && let Some((&ctrl_type, data)) = pkt.payload.split_first()
                {
                    match ctrl_type & 0xF0 {
                        CTL_TYPE_NODE_DISCOVER_REQ => {
                            self.reply_node_discover(ctrl_type, data, meta, st, now, out);
                        }
                        CTL_TYPE_NODE_DISCOVER_RESP => {
                            self.learn_node_discover_resp(ctrl_type, data, meta, st, now);
                        }
                        _ => {}
                    }
                    out.push(Action::Deliver(Event::Control {
                        ctrl_type,
                        data: data.to_vec(),
                        snr: Self::rx_snr_qdb(meta),
                        rssi: Self::rx_rssi_dbm(meta),
                        path_len: pkt.path.path_len_byte(),
                    }));
                }
            }
            Some(PayloadType::GrpTxt) => {
                // Group floods have no specific destination, so any channel matching payload[0]
                // decrypts.
                // The flood propagates further unless it is an echo of a local flood, recognized by
                // packet hash and consumed without re-surfacing or re-flooding.
                if self.is_own_group_echo(echo_key.map_or_else(|| u64::from_le_bytes(pkt.packet_hash8()), |k| k.0)) {
                    for_us = true; // our own group flood echoed back: drop it
                } else if let Some(&channel_hash) = pkt.payload.first() {
                    // Emit UnknownChannelRx when no configured channel matches channel_hash
                    let mut held = st.channels_by_hash_indexed(channel_hash).peekable();
                    if held.peek().is_none() {
                        out.push(Action::Deliver(Event::UnknownChannelRx { hash: channel_hash }));
                    } else if let Some((idx, msg)) =
                        held.find_map(|(i, ch)| ch.parse(&pkt.payload).ok().map(|m| (i, m)))
                    {
                        // Diverges from upstream, which relays any group text: one with invalid UTF-8, a control
                        // character or non-zero padding is delivered here and not relayed.
                        if !msg.well_formed {
                            for_us = true;
                        }
                        if self.filter.reads_content() {
                            self.filter.hold_content(packet_filter::RxContent {
                                channel_idx: idx,
                                kind: packet_filter::ContentKind::Text {
                                    name: msg.name.clone(),
                                    text: msg.text.clone(),
                                },
                            });
                        }
                        out.push(Action::Deliver(Event::GroupText {
                            channel_idx: idx, // the channel whose MAC verified, not just the hash
                            channel_hash: msg.channel_hash,
                            name: msg.name,
                            timestamp: msg.timestamp,
                            text: msg.text,
                            snr: Self::rx_snr_qdb(meta),
                            route: Self::rx_route(pkt),
                            token: None, // mesh-received, not our own loopback
                            scope,
                        }));
                    }
                }
            }
            Some(PayloadType::GrpData) => {
                // GRP_DATA uses the GRP_TXT envelope for a structured datagram, decrypted
                // with any matching channel hash. Our own echoes are suppressed by packet hash.
                if self.is_own_group_echo(echo_key.map_or_else(|| u64::from_le_bytes(pkt.packet_hash8()), |k| k.0)) {
                    for_us = true; // our own group flood echoed back: drop it
                } else if let Some(&channel_hash) = pkt.payload.first() {
                    // Emit UnknownChannelRx when no configured channel matches channel_hash
                    let mut held = st.channels_by_hash_indexed(channel_hash).peekable();
                    if held.peek().is_none() {
                        out.push(Action::Deliver(Event::UnknownChannelRx { hash: channel_hash }));
                    } else if let Some((idx, data)) =
                        held.find_map(|(i, ch)| ch.parse_data(&pkt.payload).ok().map(|d| (i, d)))
                    {
                        if self.filter.reads_content() {
                            self.filter.hold_content(packet_filter::RxContent {
                                channel_idx: idx,
                                kind: packet_filter::ContentKind::Data,
                            });
                        }
                        out.push(Action::Deliver(Event::GroupData {
                            channel_idx: idx, // the channel whose MAC verified, not just the hash
                            channel_hash: data.channel_hash,
                            data_type: data.data_type,
                            data: data.data,
                            snr: Self::rx_snr_qdb(meta),
                            route: Self::rx_route(pkt),
                            token: None, // mesh-received, not our own loopback
                        }));
                    }
                }
            }
            // A RAW_CUSTOM payload is opaque application bytes (custom encryption/format), passed up without
            // interpretation.
            // Only a DIRECT-routed packet is surfaced, since RAW_CUSTOM is never flood-routed or forwarded, so a flood
            // variant is dropped entirely.
            Some(PayloadType::RawCustom) if pkt.route.is_direct() => {
                for_us = true; // consumed here, never forwarded
                out.push(Action::Deliver(Event::RawCustom {
                    payload: pkt.payload.clone(),
                    snr: Self::rx_snr_qdb(meta),
                    rssi: Self::rx_rssi_dbm(meta),
                }));
            }
            _ => {}
        }
        Some(for_us)
    }
}
