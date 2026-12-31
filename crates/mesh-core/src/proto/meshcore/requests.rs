//! Request serving and discovery: REQ and ANON_REQ replies, logins, PATH returns, and the
//! node-discovery probe and its replies.

use super::*;

/// Routing of a PATH return to its recipient
pub(super) enum ReturnRoute {
    /// Sent DIRECT over the given path
    Direct(Path),
    /// Flooded under the region key `scope`, or unscoped without a key
    Flood { scope: Option<[u8; 16]> },
}

impl<F: PacketFilter> MeshCoreProto<F> {
    pub(super) fn requester_perms(&self, from: &[u8; 32], st: &State) -> u8 {
        // A live login session takes precedence over the standing ACL role from `setperm`, and an
        // unknown requester is a guest.
        st.session_perms(from)
            .or_else(|| st.acl_perms(from))
            .unwrap_or(PERM_ACL_GUEST)
    }

    /// GET_ACCESS_LIST reply body: `pubkey_prefix(6) | permissions(1)` per client with standing access, after the
    /// reflected timestamp.
    /// Sessions and ACL grants both appear, and a session's role takes precedence, so sessions list first and an
    /// already-listed pubkey is skipped.
    /// The alert bits are always those of the ACL entry.
    /// The two reserved query bytes must be zero (else the bare timestamp), and the list is capped to one DM frame.
    pub(super) fn build_access_list(raw: &[u8], st: &State) -> Vec<u8> {
        let mut body = raw[..4].to_vec();
        if raw.get(5).copied().unwrap_or(0) == 0 && raw.get(6).copied().unwrap_or(0) == 0 {
            const MAX_ENTRIES: usize = 20;
            let sessions = st.sessions.iter().filter(|s| s.perms != 0).map(|s| (s.client, s.perms));
            let acl = st.acl.iter().filter(|e| e.perms != 0).map(|e| (e.pubkey, e.perms));
            let mut listed: Vec<[u8; 32]> = Vec::new();
            for (pubkey, perms) in sessions.chain(acl) {
                if listed.len() >= MAX_ENTRIES {
                    break;
                }
                if listed.contains(&pubkey) {
                    continue; // an ACL entry for a pubkey already shown from its live session
                }
                body.extend_from_slice(&pubkey[..6]);
                body.push(st.reported_perms(&pubkey, perms));
                listed.push(pubkey);
            }
        }
        body
    }

    /// `GET_NEIGHBOURS` response body: `reflected_ts(4) | total(2 LE) | page_count(2 LE) | entries`, each
    /// `pubkey_prefix | secs_ago(4 LE) | snr(1)`.
    /// The request selects a page (`count` from `offset`), sort `order`, and prefix length, and a page is also capped
    /// by the fixed results buffer.
    /// An unknown version reflects the timestamp.
    pub(super) fn build_neighbours(raw: &[u8], st: &State, now_unix: u32) -> Vec<u8> {
        let reflected = &raw[..4];
        // request:
        // [ts:4][type:1][version:1][count:1][offset:2 LE][order_by:1][prefix_len:1][blob:4].
        let mut r = Reader::new(raw);
        if r.take(5).is_err() || !matches!(r.u8(), Ok(0)) {
            return reflected.to_vec(); // absent or unknown version: reflect the timestamp only
        }
        // The paging fields are optional: a request that ends before a field reads that field, and
        // every field after it, as 0.
        let count = usize::from(r.u8().unwrap_or(0));
        let (offset, order_by, prefix_len) = match r.u16_le() {
            Ok(offset) => (
                usize::from(offset),
                r.u8().unwrap_or(0),
                usize::from(r.u8().unwrap_or(0)).min(32), // clamp to a pubkey
            ),
            Err(_) => (0, 0, 0),
        };

        // Sort a snapshot of the unordered table per the requested order
        let mut sorted: Vec<&Neighbour> = st.neighbours().iter().collect();
        sort_neighbours(&mut sorted, order_by);
        let total = u16::try_from(sorted.len()).unwrap_or(u16::MAX);

        // A page of `count` entries from `offset`, also capped by the 130-byte reply buffer
        const RESULTS_BUFFER: usize = 130;
        let entry_size = prefix_len + 4 + 1;
        let mut entries = Vec::new();
        let mut page = 0u16;
        for n in sorted.iter().skip(offset).take(count) {
            if entries.len() + entry_size > RESULTS_BUFFER {
                break;
            }
            entries.extend_from_slice(&n.public_key[..prefix_len]);
            entries.extend_from_slice(&now_unix.saturating_sub(n.heard_ts).to_le_bytes());
            // The entry has no unknown value, so an unmeasured SNR is sent as 0
            entries.push(n.snr_qdb.unwrap_or(0).cast_unsigned());
            page += 1;
        }

        let mut body = Vec::with_capacity(8 + entries.len());
        body.extend_from_slice(reflected);
        body.extend_from_slice(&total.to_le_bytes());
        body.extend_from_slice(&page.to_le_bytes());
        body.extend_from_slice(&entries);
        body
    }

    /// Build the reply to a ProtocolRequest.
    /// `raw` is the decrypted inner `[timestamp(4) || req_type(1) || data]`, and the reply reflects its timestamp.
    /// A FLOOD request is answered with a flooded PATH containing the local node's return path and the RESPONSE as
    /// `extra`.
    /// A DIRECT request is answered with a RESPONSE over the cached out_path, or flooded when there is none.
    pub(super) fn build_req_reply(
        &mut self,
        pkt: &Frame,
        from: &[u8; 32],
        raw: &[u8],
        st: &mut State,
        now: Instant,
    ) -> Option<OutFrame> {
        // inner = [timestamp(4 LE)][req_type(1)][data..]
        if raw.len() < 5 {
            return None;
        }
        let secret = self.shared_with(st, from).ok()?; // open_dm_raw cached this on decrypt

        // An unknown request subtype reflects the timestamp, so the requester still discovers a
        // route back.
        let req_type = raw[4];
        let response: Vec<u8> = match req_type {
            REQ_TYPE_GET_TELEMETRY_DATA => {
                let source = self.cfg.self_telemetry.as_ref()?; // no telemetry source: no reply
                let reflected_ts = Reader::new(raw).u32_le().ok()?;
                // The first reserved request data byte is the inverse of the permission mask.
                // A chat node grants each class by its telemetry mode and the requester's contact flags.
                // A repeater, room or sensor grants a guest the BASE class only.
                // A sensor grants a shared login every class but LOCATION.
                // A request without the BASE bit, or addressed to a chat node denying BASE, does not produce a reply.
                let mut perm_mask = raw.get(5).map_or(0xFFu8, |b| !b);
                let role = self.identity.role;
                if role == Role::Chat {
                    let flags = st.contact(from).map_or(0, |c| c.flags);
                    perm_mask &= self.cfg.telemetry_modes.permissions(flags);
                } else if matches!(role, Role::Repeater | Role::Room | Role::Sensor)
                    && self.requester_perms(from, st) & PERM_ACL_ROLE_MASK == PERM_ACL_GUEST
                {
                    perm_mask &= response::TELEM_PERM_BASE;
                } else if role == Role::Sensor && st.is_shared_login(from) {
                    perm_mask &= !response::TELEM_PERM_LOCATION;
                }
                let records = source.records_for(perm_mask)?; // no BASE permission: no reply
                response::build_telemetry(reflected_ts, &records)
            }
            REQ_TYPE_GET_STATUS => {
                // The running link stats: battery from the telemetry source (0 when none), uptime
                // from the monotonic clock, queue, noise floor and receive errors from the radio
                // readback (0 when none), the rest from the counters, ending in our role's tail.
                let reflected_ts = Reader::new(raw).u32_le().ok()?;
                let batt_mv = self.cfg.self_telemetry.as_ref().map_or(0, |t| t.battery_mv);
                let radio = self.channel_readback().unwrap_or_default();
                let tail = status::StatusTail::for_role(
                    self.identity.role,
                    &st.stats,
                    radio.recv_errors,
                    st.n_posted,
                    st.n_post_push,
                );
                status::build_status(
                    reflected_ts,
                    batt_mv,
                    st.stats.uptime_secs(now),
                    radio.tx_queue_len,
                    radio.noise_floor_dbm.unwrap_or(0),
                    &st.stats,
                    tail,
                )
            }
            REQ_TYPE_GET_ACCESS_LIST => {
                // Admin only: an unauthorized request is ignored
                if self.requester_perms(from, st) & PERM_ACL_ROLE_MASK != PERM_ACL_ADMIN {
                    return None;
                }
                Self::build_access_list(raw, st)
            }
            REQ_TYPE_GET_AVG_MIN_MAX => {
                // Permission-gated sensor stats summary from our telemetry history
                if self.requester_perms(from, st) & PERM_ACL_ROLE_MASK < PERM_ACL_READ_ONLY {
                    return None; // unauthorized stats request: no reply
                }
                // Request data: `start_secs_ago(4 LE) | end_secs_ago(4 LE) | res1 | res2`, missing bytes reading as 0
                let mut query = [0u8; 10];
                for (byte, sent) in query.iter_mut().zip(&raw[5..]) {
                    *byte = *sent;
                }
                let mut query = Reader::new(&query);
                let (start_secs_ago, end_secs_ago) = (query.u32_le().ok()?, query.u32_le().ok()?);

                // Reply: reflected timestamp, node clock, then the records, which a nonzero reserved byte leaves out
                let mut resp = raw[..4].to_vec();
                resp.extend_from_slice(&self.unix_time.to_le_bytes());
                if query.rest() == [0, 0] {
                    let summaries = st.telemetry_history.summarize(
                        self.cfg.self_telemetry.as_ref(),
                        now,
                        start_secs_ago,
                        end_secs_ago,
                    );
                    resp.extend_from_slice(&response::encode_mma(&summaries));
                }
                resp
            }
            // Direct-neighbour list, paginated.
            // Not role-gated, so any peer able to send REQ may request it.
            REQ_TYPE_GET_NEIGHBOURS => Self::build_neighbours(raw, st, self.unix_time),
            REQ_TYPE_GET_OWNER_INFO => {
                // Reply: [reflected_ts][ "<firmware>\n<name>\n<owner_info>" ], to any peer
                let mut resp = raw[..4].to_vec();
                resp.extend_from_slice(FIRMWARE_VERSION.as_bytes());
                resp.push(b'\n');
                resp.extend_from_slice(&self.identity.name);
                resp.push(b'\n');
                resp.extend_from_slice(&self.cfg.owner_info);
                resp
            }
            REQ_TYPE_SUBSCRIBE | REQ_TYPE_UNSUBSCRIBE if sensor::serves_subscriptions(self.identity.role) => {
                let perms = self.requester_perms(from, st);
                if perms & PERM_ACL_ROLE_MASK < PERM_ACL_READ_ONLY {
                    return None; // unauthorized subscription request: no reply
                }
                if req_type == REQ_TYPE_SUBSCRIBE {
                    self.subscribe(pkt, from, raw, perms, st, now)?
                } else {
                    let blob = self.next_reply_blob();
                    Self::unsubscribe(from, raw, st, blob)
                }
            }
            _ => raw[..4].to_vec(), // KEEP_ALIVE outside a room, and path discovery: reflect the timestamp
        };

        if pkt.route.is_flood() {
            let send = ReturnRoute::Flood {
                scope: self.reply_scope(pkt),
            };
            self.build_path_return(st, from, &pkt.path, PayloadType::Response as u8, &response, send)
        } else {
            // RESPONSE: build_dm routes DIRECT over a cached out_path, else FLOOD
            self.build_dm(st, from, PayloadType::Response, &secret, &response, false)
                .ok()?
                .serialize()
                .ok()
                .map(|bytes| OutFrame::new(bytes, TxPriority::Data))
        }
    }

    /// As a login server, authenticate an ANON_REQ login and, on success, queue the encrypted RESPONSE plus an
    /// [`Event::Login`].
    /// A wrong password, replayed timestamp, or malformed request is silent on the air, and announced as
    /// [`Event::LoginRejected`] with its reason.
    pub(super) fn handle_login(
        &mut self,
        client: &[u8; 32],
        inner: &[u8],
        req: &Frame,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) {
        // A room login inner has a 4-byte sync_since cursor ahead of the password, which other
        // roles omit.
        let is_room = self.identity.role == Role::Room;
        let reject = |out: &mut Vec<Action<Event>>, reason| {
            out.push(Action::Deliver(Event::LoginRejected { from: *client, reason }));
        };
        let Ok((req_ts, sync_since, password)) = login::parse_request(inner, is_room) else {
            return reject(out, login::Rejection::Malformed);
        };
        // A blank password re-authenticates a known client to its standing role, else the password
        // grants a guest, read-only or admin role. An unmatched password is read-only in open rooms, or ignored.
        // A guest or read-only login on a repeater or sensor is shared unless the client has a standing grant.
        let role = self.identity.role;
        // Divergence: upstream also accepts a blank password from a client listed only by an earlier password login
        let acl_role = password.is_empty().then(|| st.acl_perms(client)).flatten();
        // Permission byte to store in the ACL, for a login with the admin password on a sensor
        let mut acl_entry = None;
        let (perms, shared) = match acl_role {
            Some(perms) => (perms, false),
            None => match self.cfg.login.authenticate(password, role) {
                Some(login::Grant::Guest) if is_room => (PERM_ACL_READ_WRITE, false),
                Some(grant) if !grant.is_admin() && login::has_shared_logins(role) => {
                    st.shared_login_grant(client, grant.perms())
                }
                Some(grant) => {
                    if role == Role::Sensor {
                        acl_entry = st.sensor_admin_perms(client);
                    }
                    (grant.perms(), false)
                }
                None if self.cfg.login.allows_read_only(role) => (PERM_ACL_GUEST, false),
                // Wrong password, and no open room to fall back on
                None => return reject(out, login::Rejection::WrongPassword),
            },
        };
        let perms = acl_entry.unwrap_or_else(|| st.reported_perms(client, perms));
        // The timestamp must be near our wall clock to prevent replay across reboots.
        // With no clock set, all logins are rejected since freshness can't be validated.
        if self.unix_time == 0 {
            return reject(out, login::Rejection::NoClock);
        }
        if !login_ts_is_fresh(req_ts, self.unix_time) {
            return reject(out, login::Rejection::StaleTimestamp);
        }
        // Reject a replay (non-increasing timestamp), and a shared login a full table has no slot for, before framing
        // a reply or advancing the blob counter, so an uncommitted login perturbs no state.
        if !st.session_accepts(client, req_ts) {
            return reject(out, login::Rejection::Replayed);
        }
        if !st.session_admits(client, shared) {
            return reject(out, login::Rejection::TableFull);
        }
        // The secret of a client that is a contact is stored here, so the reply and later pushes do not derive it again
        let _ = self.shared_cached(st, client);
        // Frame the reply before committing: build_login_reply only reads session state, so a
        // framing failure leaves the last-login timestamp untouched and a retransmit still
        // eligible.
        let Some(reply) = self.build_login_reply(client, req, perms, st) else {
            // Commit nothing and let a retransmit succeed
            return reject(out, login::Rejection::NoReply);
        };
        // Commit.
        // The pre-checks guarantee success (single-threaded, table unchanged since it was
        // only read), so the re-check is a defensive no-op.
        if !st.upsert_login(client, perms, shared, req_ts, now) {
            return;
        }
        if let Some(perms) = acl_entry {
            st.set_acl(*client, perms);
        }
        // A flooded login clears the cached out_path, so later replies are flooded until a PATH from the client arrives
        if req.route.is_flood() {
            st.reset_out_path(client, self.unix_time);
        }
        // A room client resumes at the supplied cursor: posts after the cursor are retransmitted.
        // Unlike stock implementations, a blank-password ACL login also accepts the cursor,
        // allowing playback across both authentication paths.
        if let Some(since) = sync_since {
            st.set_room_cursor(client, since, now);
        }
        out.push(Action::Reply(reply));
        out.push(Action::Deliver(Event::Login {
            from: *client,
            is_admin: perms & login::PERM_ROLE_MASK == login::PERM_ADMIN,
        }));
    }

    /// Frame the login reply.
    /// For a FLOOD login, replies with a flooded PATH return containing the client's return path and the reply
    /// payload attached as a RESPONSE, so later transmissions can be DIRECT.
    /// For a DIRECT login, replies with a RESPONSE datagram containing only the 13-byte reply, sent DIRECT over
    /// the client's cached `out_path` or flooded when none is cached.
    fn build_login_reply(&mut self, client: &[u8; 32], req: &Frame, perms: u8, st: &State) -> Option<OutFrame> {
        let secret = self.shared_with(st, client).ok()?;
        let blob = self.next_reply_blob();
        let role = self.identity.role;
        let keep_alive = self.cfg.login.keep_alive_units(role);
        let reply = login::build_reply_perms(self.unix_time, role, perms, keep_alive, blob);

        if req.route.is_flood() {
            let send = ReturnRoute::Flood {
                scope: self.reply_scope(req),
            };
            self.build_path_return(st, client, &req.path, PayloadType::Response as u8, &reply, send)
        } else {
            // An upstream sensor floods the reply to every DIRECT login
            let force_flood = role == Role::Sensor;
            // Divergence: the out_path is stored per contact, so the reply to a client that is not a contact is flooded
            self.build_dm(st, client, PayloadType::Response, &secret, &reply, force_flood)
                .ok()?
                .serialize()
                .ok()
                .map(|bytes| OutFrame::new(bytes, TxPriority::Data))
        }
    }

    /// Build the RESPONSE to an anonymous info request (owner/clock/regions/channels/time),
    /// processed without a login session.
    /// The reply contains the request tag, the local clock, and the subtype payload.
    /// It is rate-limited and sent DIRECT along the reply path that follows the subtype in the request.
    /// Returns `None` for an unknown subtype, and for a time request this node does not serve.
    pub(super) fn build_anon_info_reply(
        &self,
        subtype: u8,
        from: &[u8; 32],
        data: &[u8],
        st: &mut State,
        now: Instant,
    ) -> Option<OutFrame> {
        // Reflect the 4-byte request timestamp as a tag, then our clock (for sync and uniqueness)
        let mut payload = data.get(..4)?.to_vec();
        payload.extend_from_slice(&self.unix_time.to_le_bytes());
        match subtype {
            ANON_REQ_TYPE_OWNER => {
                payload.extend_from_slice(&self.identity.name);
                payload.push(b'\n');
                payload.extend_from_slice(&self.cfg.owner_info);
            }
            // Basic features byte: bit 7 (0x80) = forwarding disabled.
            // The bridge bits (UART/ESP-NOW) are never set, since we are not a bridge.
            ANON_REQ_TYPE_BASIC => {
                payload.push(if self.cfg.forwarding_disabled { 0x80 } else { 0x00 });
            }
            // Comma-separated names of the regions we flood for, '*' first when plain flood is relayed too (empty when
            // neither).
            // A board that never repeats never shows the leading '*'.
            ANON_REQ_TYPE_REGIONS => {
                #[cfg(feature = "repeater")]
                let plain = {
                    let policy = self.forward_policy();
                    policy.repeat_enabled && policy.flood_max_unscoped > 0
                };
                #[cfg(not(feature = "repeater"))]
                let plain = false;
                payload.extend_from_slice(&transport::export_region_names(&self.cfg.regions, plain));
            }
            // Comma-separated names of the public hashtag channels we advertise, empty when none
            ANON_REQ_TYPE_CHANNELS => {
                payload.extend_from_slice(&transport::export_channel_names(&self.cfg.advertised_channels));
            }
            // Clock stratum tier, included only when the clock tower is enabled and the clock source
            // is authoritative (stratum higher than Mesh).
            ANON_REQ_TYPE_TIME => {
                if !self.cfg.clock_tower || self.cfg.clock_tier <= TimeTier::Mesh {
                    return None;
                }
                payload.push(self.cfg.clock_tier as u8);
            }
            _ => return None,
        }
        // Rate-limit replies so an ANON_REQ loop cannot amplify airtime.
        // Time replies use a separate rate-limit window so simultaneous boot-time requests do not starve region scans.
        let admitted = if subtype == ANON_REQ_TYPE_TIME {
            st.allow_time_reply(now)
        } else {
            st.allow_anon_info_reply(now)
        };
        if !admitted {
            return None;
        }
        // Reply DIRECT along the reply-path after the sub-type (`[len][hops]`), where an empty path
        // is zero-hop.
        let path = if st.is_neighbour(from) {
            // Divergence from the reference: a known direct neighbour receives a zero-hop DIRECT
            // reply regardless of the supplied path, minimizing airtime and eliminating dependence
            // on a stale or hostile path.
            Path::empty(self.identity.path_hash_size()).ok()?
        } else {
            Path::read(&mut Reader::new(data.get(5..)?)).ok()?
        };
        let secret = self.shared_with(st, from).ok()?;
        let frame = self
            .dm_frame(from, PayloadType::Response, &secret, &payload, RouteType::Direct, path)
            .ok()?;
        Some(OutFrame::new(frame.serialize().ok()?, TxPriority::Data))
    }

    /// Build a PATH return to `dest`: the body contains the peer's return path (so it can send
    /// DIRECT next), plus an optional piggybacked `extra` (an ACK for a text, a RESPONSE for a
    /// request reply).
    /// With no extra, a reserved type plus a rolling 4-byte blob keeps identical
    /// returns distinct under dedup.
    pub(super) fn build_path_return(
        &mut self,
        st: &State,
        dest: &[u8; 32],
        traversed: &Path,
        extra_type: u8,
        extra: &[u8],
        send: ReturnRoute,
    ) -> Option<OutFrame> {
        let secret = self.shared_with(st, dest).ok()?;
        // PATH body = [path_len || path || extra_type || extra], DM-framed to the peer.
        // A flooded return keeps its outer path empty in the request's hash-size mode.
        let inner = if extra.is_empty() {
            // The reserved 0xFF dummy type is masked to its low nibble on the wire.
            // Receivers mask on read too, so it matches what the firmware (which writes 0xFF raw) decodes.
            path::build(traversed, 0xFF, &self.next_reply_blob()).ok()?
        } else {
            path::build(traversed, extra_type, extra).ok()?
        };
        let mut payload = Vec::with_capacity(DM_HDR + inner.len() + dm::MAC_LEN);
        payload.push(dest[0]); // dest hash = the peer
        payload.push(self.identity.public_key()[0]); // src hash = us
        payload.extend_from_slice(&dm::encrypt_then_mac(&secret, &inner).ok()?);
        let (route, out_path, scope) = match send {
            ReturnRoute::Direct(path) => (RouteType::Direct, path, None),
            ReturnRoute::Flood { scope } => (RouteType::Flood, Path::empty(traversed.hash_size()).ok()?, scope),
        };
        let mut frame = Frame::originate(route, PayloadType::Path, out_path, payload);
        Self::apply_scope(&mut frame, scope);
        // A return with a delivery confirmation uses ACK priority, while other returns use data
        // priority.
        let prio = if extra_type == PayloadType::Ack as u8 {
            TxPriority::Ack
        } else {
            TxPriority::Data
        };
        frame.serialize().ok().map(|bytes| OutFrame::new(bytes, prio))
    }

    /// Next 4-byte uniqueness blob for a reply frame: a deterministic rolling counter so identical
    /// replies don't collide under the packet-hash dedup, while the engine is reproducible.
    fn next_reply_blob(&mut self) -> [u8; 4] {
        let blob = self.reply_seq.to_le_bytes();
        self.reply_seq = self.reply_seq.wrapping_add(1);
        blob
    }

    /// Broadcast an active node-discovery probe: a zero-hop CONTROL request (`control byte | filter=repeaters | tag |
    /// since=0`) that nearby repeaters respond to, with each reply recorded as a neighbour.
    /// The tag is drawn from `blob_rng`, so a reply to an earlier probe or an earlier boot does not match.
    /// A `since` of 0 requests a response from every matching node.
    pub(super) fn originate_node_discover(
        &mut self,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        // A random tag does not repeat after a restart, so a reply to an earlier probe is not accepted
        let tag = self.blob_rng.next_u32().to_le_bytes();
        let mut payload = Vec::with_capacity(10);
        payload.push(CTL_TYPE_NODE_DISCOVER_REQ); // prefix_only bit clear
        payload.push(1 << Role::Repeater.as_u8()); // filter: discover repeaters
        payload.extend_from_slice(&tag);
        payload.extend_from_slice(&0u32.to_le_bytes()); // since = 0
        let frame = Frame::originate(
            RouteType::Direct,
            PayloadType::Control,
            Path::empty(self.identity.path_hash_size())?,
            payload,
        );
        st.set_pending_node_discover(tag, now.saturating_add(NODE_DISCOVER_TIMEOUT_MS));
        out.push(Action::Reply(OutFrame::new(frame.serialize()?, TxPriority::Data)));
        Ok(())
    }

    /// Respond to a received NODE_DISCOVER_REQ with a zero-hop NODE_DISCOVER_RESP containing node
    /// role when selected by the requester filter. `data` contains:
    /// `filter(1) | tag(4 LE) | since(4 LE, optional)`.
    /// Only sensors and repeaters respond, and a repeater responds only when forwarding is enabled and an advert
    /// interval is configured.
    /// The `filter` role mask, the `since` timestamp, and the reply rate limit can suppress the response.
    /// The reply contains the SNR of the received request.
    pub(super) fn reply_node_discover(
        &self,
        ctrl_type: u8,
        data: &[u8],
        meta: Option<&RxMeta>,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) {
        // Discovery-responding roles: repeaters (when forwarding is active and adverts are
        // configured) and sensors. Other roles do not respond.
        let hidden = self.cfg.local_advert_interval.is_none() && self.cfg.self_advert_interval.is_none();
        let role = self.identity.role;
        let answers = match role {
            Role::Repeater => !self.cfg.forwarding_disabled && !hidden,
            Role::Sensor => true,
            _ => false,
        };
        if !answers {
            return;
        }
        let Some((&filter, rest)) = data.split_first() else {
            return;
        };
        if filter & (1 << role.as_u8()) == 0 {
            return; // the request's role filter excludes our role
        }
        // The tag is required (a REQ is control|filter|tag = 6 bytes min). An absent `since` is 0
        let mut r = Reader::new(rest);
        let Ok(tag) = r.array::<4>() else {
            return;
        };
        let since = r.u32_le().unwrap_or(0);
        // Skip when the requester already holds info at least as fresh, and when rate-limited.
        // The reference rate-limits only the repeater, where we cap both roles so neither can be turned into a zero-hop
        // reply amplifier.
        if st.discovery_mod_ts < since || !st.allow_discover_reply(now) {
            return;
        }
        let prefix_only = ctrl_type & CTL_DISCOVER_PREFIX_ONLY != 0;
        let snr = Self::rx_snr_qdb(meta);
        if let Ok(resp) = self.build_discover_resp(prefix_only, snr, tag) {
            out.push(Action::Reply(resp));
        }
    }

    /// Build a NODE_DISCOVER_RESP: `[0x90 | role, inbound_snr, tag(4), pubkey]`, with the pubkey truncated to an 8-byte
    /// prefix when the request sets prefix-only.
    /// Zero-hop DIRECT CONTROL, sent after a [`TxPacing::Contend`] delay because every node in range replies to the
    /// same request.
    /// The wire has no encoding for an unmeasured SNR, so `None` is sent as 0.
    fn build_discover_resp(
        &self,
        prefix_only: bool,
        snr_qdb: Option<i8>,
        tag: [u8; 4],
    ) -> Result<OutFrame, ProtoError> {
        let pubkey = self.identity.public_key();
        let mut payload = Vec::with_capacity(6 + pubkey.len());
        payload.push(CTL_TYPE_NODE_DISCOVER_RESP | self.identity.role.as_u8());
        payload.push(snr_qdb.unwrap_or(0).cast_unsigned());
        payload.extend_from_slice(&tag);
        payload.extend_from_slice(if prefix_only { &pubkey[..8] } else { &pubkey });
        let frame = Frame::originate(
            RouteType::Direct,
            PayloadType::Control,
            Path::empty(self.identity.path_hash_size())?,
            payload,
        );
        Ok(OutFrame::new(frame.serialize()?, TxPriority::Data).with_pacing(TxPacing::Contend))
    }

    /// Record a neighbour from a NODE_DISCOVER_RESP responding to an active probe. `data` contains:
    /// `snr(1) | tag(4) | pubkey(32)`.
    /// Only a repeater reply with a full public key and the tag of an outstanding probe is recorded.
    /// The recorded SNR is the local reception SNR of the reply, not the echoed `snr` byte.
    /// A reply matching the local node public key is ignored.
    pub(super) fn learn_node_discover_resp(
        &self,
        ctrl_type: u8,
        data: &[u8],
        meta: Option<&RxMeta>,
        st: &mut State,
        now: Instant,
    ) {
        if ctrl_type & 0x0F != Role::Repeater.as_u8() {
            return; // only repeaters are tracked as neighbours
        }
        // data = snr(1) | tag(4) | pubkey(32) A prefix-only reply lacks a full key and is not learnable
        let (Some(tag), Some(pubkey)) = (
            data.get(1..5).and_then(|b| b.try_into().ok()),
            data.get(5..5 + 32).and_then(|b| <[u8; 32]>::try_from(b).ok()),
        ) else {
            return;
        };
        if !st.matches_node_discover_probe(tag, now) || pubkey == self.identity.public_key() {
            return;
        }
        // Discovery replies do not include an advert timestamp, so both times are recorded using
        // the local clock. The SNR reflects local reception of the reply.
        st.upsert_neighbour(pubkey, self.unix_time, self.unix_time, Self::rx_snr_qdb(meta));
    }
}

/// The wire's default neighbour order, which an unrecognized `order_by` also falls back to
pub(super) const ORDER_NEWEST_FIRST: u8 = 0;

/// Rank a neighbour ascending under the requested order, so one comparison serves all four orders.
/// The first field is `true` for a neighbour without a measured SNR, which both SNR orders list last.
fn neighbour_rank(n: &Neighbour, order_by: u8) -> (bool, Option<i64>) {
    let snr = n.snr_qdb.map(i64::from);
    match order_by {
        1 => (false, Some(i64::from(n.heard_ts))),  // oldest -> newest
        2 => (snr.is_none(), snr.map(|q| -q)),      // strongest -> weakest
        3 => (snr.is_none(), snr),                  // weakest -> strongest
        _ => (false, Some(-i64::from(n.heard_ts))), // newest -> oldest
    }
}

/// Order a snapshot of the neighbour table, neighbours of equal rank keeping their table position
/// so a paged listing returns each entry exactly once.
pub(super) fn sort_neighbours(list: &mut [&Neighbour], order_by: u8) {
    crate::sort::by_key_asc(list, |n| neighbour_rank(n, order_by));
}
