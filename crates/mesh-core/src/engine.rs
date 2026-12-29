//! Deterministic node engine.
//!
//! The engine consumes an [`Input`] and appends [`Output`]s to a buffer.
//! It performs no I/O, async operations, or clock access, so the same implementation runs under tokio on the host and
//! Embassy on embedded targets.

use alloc::vec::Vec;

use crate::airtime::{AirtimeWindow, Modem};
use crate::proto::traits::MeshProtocol;
use crate::types::{
    Action, ChannelReader, DEDUP_CAPACITY, DedupKey, DedupSeen, GnssReader, Instant, OutFrame, ProtoError, RxDedup,
    RxMeta, SeenRole, SeenSet, SupplyReader, TimeTier, TxFailure, TxTag, TxTarget,
};

/// Things that drive the engine. `'a` borrows the received frame
pub enum Input<'a, P: MeshProtocol> {
    /// A raw post-PHY frame arrived on one of the interface's transports
    RawRx {
        frame: &'a [u8],
        meta: Option<RxMeta>,
        now: Instant,
    },
    /// An application command (from a server / bridge)
    AppCmd { cmd: P::Command, now: Instant },
    /// A timer fired
    Timer { now: Instant },
    /// A transmit completed: `airtime_us` feeds the advisory window, `tx_tag` anchors the retransmit deadline at
    /// key-up, `is_flood` routes the sent totals, and `is_local` debits locally originated airtime from the QoS
    /// surplus pool once the frame actually keys up.
    /// First point at which transmission is confirmed.
    TxDone {
        airtime_us: u32,
        now: Instant,
        tx_tag: Option<TxTag>,
        is_flood: bool,
        is_local: bool,
    },
    /// The frame with content tag `tag` did not key up.
    /// Only a host driver whose transports report failures sends it.
    TxFailed {
        tag: TxTag,
        reason: TxFailure,
        now: Instant,
    },
}

impl<P: MeshProtocol> Input<'_, P> {
    /// Return the engine-monotonic timestamp for this input
    fn now(&self) -> Instant {
        match self {
            Input::RawRx { now, .. }
            | Input::AppCmd { now, .. }
            | Input::Timer { now }
            | Input::TxDone { now, .. }
            | Input::TxFailed { now, .. } => *now,
        }
    }
}

/// Actions emitted by the engine for the driver to execute
pub enum Output<P: MeshProtocol> {
    /// Deliver a decoded event up to the app / API servers
    Deliver(P::Event),
    /// Transmit a frame on the given target transports
    Tx { frame: OutFrame, target: TxTarget },
    /// Arm a single timer to fire at this instant
    ArmTimer(Instant),
    /// An application command failed to build (unknown dest, empty body, …), surfaced to the issuer
    CmdError(ProtoError),
}

/// Dedup time window: a packet hash last seen within this long still counts as a duplicate
const DEDUP_TTL_MS: u64 = 3_600_000;

/// Protocol-generic node engine, one instance per interface.
///
/// It does no I/O and owns only the protocol, the dedup ring and the airtime counter.
/// The caller owns the protocol [`state`](MeshProtocol::State) and passes it by `&mut` on each step.
pub struct NodeEngine<P: MeshProtocol> {
    proto: P,
    dedup: DedupRing,
    /// Rolling transmitted-airtime counter, fed by `Input::TxDone` (advisory)
    airtime: AirtimeWindow,
}

impl<P: MeshProtocol> NodeEngine<P> {
    /// Construct the engine and its initial protocol state.
    /// The radio preset is stored in the protocol, seeded from its config and read back for airtime-scaled timing.
    pub fn new(id: P::Identity, cfg: P::Config) -> (Self, P::State) {
        let (proto, state) = P::new(id, cfg);
        (
            Self {
                proto,
                dedup: DedupRing::new(DEDUP_CAPACITY, DEDUP_TTL_MS),
                airtime: AirtimeWindow::default(),
            },
            state,
        )
    }

    /// Set the radio preset that scales airtime-dependent timing, forwarded into the protocol as the single source of
    /// truth.
    /// Without it timing falls back to the base.
    #[must_use]
    pub fn with_radio(mut self, radio: Modem) -> Self {
        self.proto.set_radio(radio);
        self
    }

    /// The protocol machine, for a driver that reads state the engine does not broker
    #[must_use]
    pub fn protocol(&self) -> &P {
        &self.proto
    }

    /// The protocol machine, for a driver that reaches state the engine does not broker
    pub fn protocol_mut(&mut self) -> &mut P {
        &mut self.proto
    }

    /// The radio preset currently in effect (owned by the protocol), or `None` if none is set
    #[must_use]
    pub fn radio(&self) -> Option<Modem> {
        self.proto.radio()
    }

    /// The engine's configured region names, for seeding the observer's own-node scope join
    pub fn region_names(&self) -> impl Iterator<Item = &[u8]> {
        self.proto.region_names()
    }

    /// Configured location-sharing policy for self-adverts
    #[cfg(feature = "meshcore")]
    pub fn advert_loc_policy(&self) -> crate::proto::meshcore::AdvertLocPolicy {
        self.proto.advert_loc_policy()
    }

    /// See [`MeshProtocol::clock_tower_interval_secs`]: how often the node queries its clock tower
    pub fn clock_tower_interval_secs(&self) -> u32 {
        self.proto.clock_tower_interval_secs()
    }

    /// Reserve capacity for `additional` contacts before replaying a saved table at boot, so the import grows the table
    /// in one allocation rather than by doubling.
    /// A hint, safe to over-count.
    pub fn reserve_contacts(&mut self, state: &mut P::State, additional: usize) {
        self.proto.reserve_contacts(state, additional);
    }

    /// See [`MeshProtocol::resume_without_fetch`]: self-resolve a fault a driver cannot fetch data for
    pub fn resume_without_fetch(&self, ev: P::Event) -> Result<P::Command, P::Event> {
        self.proto.resume_without_fetch(ev)
    }

    /// Rolling transmitted airtime (µs) over the last minute, fed by [`Input::TxDone`]. Advisory
    #[must_use]
    pub fn airtime_used_us(&self) -> u64 {
        self.airtime.used_us()
    }

    /// Set the current wall-clock time (Unix epoch seconds) used to timestamp originated frames
    pub fn set_wall_clock(&mut self, unix_secs: u32) {
        self.proto.set_wall_clock(unix_secs);
    }

    /// See [`MeshProtocol::seed_entropy`]: seed the request blobs from the driver's random source
    pub fn seed_entropy(&mut self, seed: u64) {
        self.proto.seed_entropy(seed);
    }

    /// See [`MeshProtocol::set_cold_contacts`]: whether a contact outside the resident table reads back
    pub fn set_cold_contacts(&mut self, on: bool) {
        self.proto.set_cold_contacts(on);
    }

    /// See [`MeshProtocol::set_tx_outcomes`]: whether the driver reports every frame's transmit outcome
    pub fn set_tx_outcomes(&mut self, on: bool) {
        self.proto.set_tx_outcomes(on);
    }

    /// See [`MeshProtocol::set_stored_contacts`]: how many contacts the store holds, the enumeration total
    pub fn set_stored_contacts(&mut self, n: usize) {
        self.proto.set_stored_contacts(n);
    }

    /// See [`MeshProtocol::set_clock_settable`]: the driver applies a wire-commanded clock set
    pub fn set_clock_settable(&mut self, on: bool) {
        self.proto.set_clock_settable(on);
    }

    /// See [`MeshProtocol::set_clock_tier`]: the source tier of the driver's wall clock
    pub fn set_clock_tier(&mut self, tier: TimeTier) {
        self.proto.set_clock_tier(tier);
    }

    /// See [`MeshProtocol::set_fem_rxgain`]: front-end receive-gain state, `None` where nothing switches
    pub fn set_fem_rxgain(&mut self, state: Option<bool>) {
        self.proto.set_fem_rxgain(state);
    }

    /// See [`MeshProtocol::note_err_events`]: error flags a driver detected in its radio or transmit path
    pub fn note_err_events(&mut self, state: &mut P::State, flags: u16) {
        self.proto.note_err_events(flags, state);
    }

    /// See [`MeshProtocol::note_boot_err_events`]: error flags of the reset into this boot
    pub fn note_boot_err_events(&mut self, state: &mut P::State, flags: u16) {
        self.proto.note_boot_err_events(flags, state);
    }

    /// See [`MeshProtocol::set_channel_readback`]: reader of the radio loop's channel counters
    pub fn set_channel_readback(&mut self, read: Option<ChannelReader>) {
        self.proto.set_channel_readback(read);
    }

    /// See [`MeshProtocol::set_gnss_readback`]: reader of the GNSS receiver's link counters
    pub fn set_gnss_readback(&mut self, read: Option<GnssReader>) {
        self.proto.set_gnss_readback(read);
    }

    /// See [`MeshProtocol::set_gnss_control`]: handler of the receiver hardware subcommands
    pub fn set_gnss_control(&mut self, control: Option<crate::GnssController>) {
        self.proto.set_gnss_control(control);
    }

    /// See [`MeshProtocol::set_supply_readback`]: reader of the board's supply telemetry
    pub fn set_supply_readback(&mut self, read: Option<SupplyReader>) {
        self.proto.set_supply_readback(read);
    }

    /// See [`MeshProtocol::set_board_readback`]: reader of the board's identity line
    pub fn set_board_readback(&mut self, read: Option<fn() -> &'static str>) {
        self.proto.set_board_readback(read);
    }

    /// See [`MeshProtocol::set_identify_readback`]: reader of the board's identify line
    pub fn set_identify_readback(&mut self, read: Option<fn() -> &'static str>) {
        self.proto.set_identify_readback(read);
    }

    /// See [`MeshProtocol::set_reboot_served`]: whether the host resets the node on `reboot`
    pub fn set_reboot_served(&mut self, served: Option<fn() -> bool>) {
        self.proto.set_reboot_served(served);
    }

    /// See [`MeshProtocol::set_power_off_served`]: whether the host powers the node off on `poweroff`
    pub fn set_power_off_served(&mut self, served: Option<fn() -> bool>) {
        self.proto.set_power_off_served(served);
    }

    /// See [`MeshProtocol::set_wake_alarm_ready`]: whether the RTC has a valid time for a wake alarm
    #[cfg(feature = "rtc-wake")]
    pub fn set_wake_alarm_ready(&mut self, ready: Option<fn() -> bool>) {
        self.proto.set_wake_alarm_ready(ready);
    }

    /// See [`MeshProtocol::set_ota_dfu`]: whether the board can reboot into BLE DFU
    pub fn set_ota_dfu(&mut self, check: Option<crate::DfuCheck>) {
        self.proto.set_ota_dfu(check);
    }

    /// See [`MeshProtocol::set_board_settings`]: handler of a remote admin's lines for board settings
    pub fn set_board_settings(&mut self, handler: Option<crate::BoardSettings>) {
        self.proto.set_board_settings(handler);
    }

    /// See [`MeshProtocol::set_start_ota`]: handler of `start ota` on a board that downloads its own firmware
    pub fn set_start_ota(&mut self, start: Option<crate::StartOta>) {
        self.proto.set_start_ota(start);
    }

    /// See [`MeshProtocol::set_login`]: the login passwords, applied live
    #[cfg(feature = "meshcore")]
    pub fn set_login(&mut self, passwords: crate::proto::meshcore::login::LoginPasswords) {
        self.proto.set_login(passwords);
    }

    /// See [`MeshProtocol::config_diff`]: deviates-from-default readback as restoring commands
    #[must_use]
    pub fn config_diff(&self) -> Vec<alloc::string::String> {
        self.proto.config_diff()
    }

    /// The most recently seen dedup slots, newest first, at most `most`.
    /// Ages not timestamps, so a driver writing them to flash and back on another boot need not reconcile two monotonic
    /// clocks.
    #[must_use]
    pub fn dedup_snapshot(&self, now: Instant, most: usize) -> Vec<DedupSeen> {
        let mut slots: Vec<&(DedupKey, Instant, u8)> = self.dedup.entries.iter().collect();
        crate::sort::by_key_desc(&mut slots, |s| s.1);
        slots
            .into_iter()
            .take(most)
            .map(|&(key, seen, roles)| DedupSeen {
                key,
                age_ms: now.saturating_sub(seen),
                roles: SeenSet {
                    dispatch: roles & role_bit(SeenRole::Dispatch) != 0,
                    forward: roles & role_bit(SeenRole::Forward) != 0,
                },
            })
            .collect()
    }

    /// Restore snapshot slots into the ring, each stamped its own age before `now`.
    /// Boot-restore only: it evicts as usual, so mid-run it would displace live keys.
    /// A key older than the ring window is dropped, and one older than uptime dates from boot (a monotonic instant has
    /// no earlier origin).
    pub fn restore_dedup(&mut self, seen: impl IntoIterator<Item = DedupSeen>, now: Instant) {
        for entry in seen {
            if entry.age_ms > self.dedup.ttl_ms {
                continue;
            }
            let at = now.saturating_sub(entry.age_ms);
            if entry.roles.dispatch {
                self.dedup.record(entry.key, SeenRole::Dispatch, at);
            }
            if entry.roles.forward {
                self.dedup.record(entry.key, SeenRole::Forward, at);
            }
        }
    }

    /// Step the state machine once against `state`, appending [`Output`]s to `out`.
    /// The borrow is confined to this synchronous call, so a driver may lend `state` to a reader between steps.
    pub fn handle(&mut self, state: &mut P::State, input: Input<'_, P>, out: &mut Vec<Output<P>>) {
        let out_start = out.len();
        let now = input.now();
        let mut actions: Vec<Action<P::Event>> = Vec::new();
        match input {
            Input::RawRx { frame, meta, now } => {
                // The reception log event precedes parsing and dedup so every copy is counted
                if let Some(ev) = self.proto.rx_log_event(frame, meta.as_ref()) {
                    actions.push(Action::Deliver(ev));
                }
                if let Ok(pkt) = self.proto.parse(frame, meta.as_ref()) {
                    let key = self.proto.dedup_key(&pkt);
                    // Dispatch and forward are deduped independently: a copy already delivered can still be relayed by
                    // a later copy on a better path, and vice versa.
                    let already = SeenSet {
                        dispatch: self.dedup.seen(key, SeenRole::Dispatch, now),
                        forward: self.dedup.seen(key, SeenRole::Forward, now),
                    };
                    // A copy of a packet seen in either role counts as a duplicate
                    if already.dispatch || already.forward {
                        self.proto.note_duplicate(&pkt, state, &mut actions);
                    }
                    // A fully seen packet has nothing left to dispatch or relay
                    if !(already.dispatch && already.forward) {
                        let did =
                            self.proto
                                .ingest(pkt, meta.as_ref(), state, now, &mut actions, RxDedup { key, already });
                        // Record only what this copy did.
                        // A gate-blocked relay leaves forward unset, so a better-pathed copy retries.
                        // The key ignores route and path bytes.
                        if did.dispatch {
                            self.dedup.record(key, SeenRole::Dispatch, now);
                        }
                        if did.forward {
                            self.dedup.record(key, SeenRole::Forward, now);
                        }
                    }
                }
                emit(actions, out);
            }
            Input::AppCmd { cmd, now } => {
                // A partial build keeps its queued actions, which are emitted ahead of the error
                let result = self.proto.build(cmd, state, now, &mut actions);
                emit(actions, out);
                if let Err(e) = result {
                    out.push(Output::CmdError(e));
                }
            }
            Input::Timer { now } => {
                self.proto.tick(state, now, &mut actions);
                emit(actions, out);
            }
            Input::TxDone {
                airtime_us,
                now,
                tx_tag,
                is_flood,
                is_local,
            } => {
                self.airtime.record(airtime_us, now);
                // Sent totals use the airtime the frame took on air, not the modelled figure
                self.proto.note_tx_sent(is_flood, airtime_us, state);
                self.proto.note_tx_airtime(airtime_us, now);
                if is_local {
                    self.proto.note_local_tx(airtime_us, now);
                }
                // A tagged real completion anchors the matching retransmit deadline at key-up
                if let Some(tag) = tx_tag {
                    self.proto.note_tx_done(state, tag, now);
                    self.proto.note_tx_outcome(state, tag, Ok(()), &mut actions);
                }
                emit(actions, out);
            }
            Input::TxFailed { tag, reason, .. } => {
                self.proto.note_tx_outcome(state, tag, Err(reason), &mut actions);
                emit(actions, out);
            }
        }
        // Every outbound frame this step records both its dedup roles.
        // Counting is done at key-up (Input::TxDone), not here, since an emitted frame can still be dropped by a full
        // tx queue.
        for o in &out[out_start..] {
            if let Output::Tx { frame, .. } = o {
                // Own FLOOD sends are marked seen so their echoes are dropped, not re-forwarded.
                // DIRECT sends yield `None` so addressed replies are not pre-suppressed.
                if let Some(key) = frame.dedup_key.or_else(|| self.proto.own_flood_dedup_key(&frame.bytes)) {
                    self.dedup.record(key, SeenRole::Dispatch, now);
                    self.dedup.record(key, SeenRole::Forward, now);
                }
            }
        }
        if let Some(deadline) = self.proto.next_deadline(state) {
            out.push(Output::ArmTimer(deadline));
        }
    }
}

/// Map protocol [`Action`]s to engine [`Output`]s.
/// Rebroadcasts and replies go out on all the interface's transports, including the radio a packet arrived on, since a
/// relay extends range only back out the shared channel.
/// Transmit timing (spread, duty-cycle, CAD) is owned by the transport.
fn emit<P: MeshProtocol>(actions: Vec<Action<P::Event>>, out: &mut Vec<Output<P>>) {
    for action in actions {
        match action {
            Action::Deliver(event) => out.push(Output::Deliver(event)),
            Action::Rebroadcast(frame) | Action::Reply(frame) => out.push(Output::Tx {
                frame,
                target: TxTarget::Broadcast,
            }),
        }
    }
}

/// Total estimated time-on-air (µs) of the [`Output::Tx`] frames in `outputs` under `radio`, for feeding back as
/// [`Input::TxDone`].
/// A frame with no defined time-on-air contributes 0.
#[must_use]
pub fn tx_airtime_us<P: MeshProtocol>(outputs: &[Output<P>], radio: Modem) -> u64 {
    outputs
        .iter()
        .filter_map(|o| match o {
            Output::Tx { frame, .. } => Some(u64::from(radio.airtime_us(frame.bytes.len()).unwrap_or(0))),
            _ => None,
        })
        .sum()
}

/// Small fixed-capacity set of recently-seen dedup keys, bounded by `cap` and a time window.
/// A key last seen over `ttl_ms` ago does not count as a duplicate, and when full the oldest-seen is evicted.
struct DedupRing {
    /// Each slot holds a key, its last-seen timestamp, and a role bitmask (see [`role_bit`]): the dispatch and forward
    /// notions share one slot so eviction and TTL are a single policy.
    entries: Vec<(DedupKey, Instant, u8)>,
    cap: usize,
    ttl_ms: u64,
}

/// Bit position of a seen-notion within a slot's role mask
fn role_bit(role: SeenRole) -> u8 {
    match role {
        SeenRole::Dispatch => 0b01,
        SeenRole::Forward => 0b10,
    }
}

impl DedupRing {
    fn new(cap: usize, ttl_ms: u64) -> Self {
        Self {
            entries: Vec::with_capacity(cap),
            cap,
            ttl_ms,
        }
    }

    /// Whether `key` was seen in `role` within the TTL window.
    /// A live entry refreshes to `now` (last-seen), so TTL and eviction measure from the most recent copy.
    /// A stale one is refreshed only by [`record`](Self::record).
    fn seen(&mut self, key: DedupKey, role: SeenRole, now: Instant) -> bool {
        if let Some(i) = self.entries.iter().position(|(k, ..)| *k == key)
            && now.saturating_sub(self.entries[i].1) <= self.ttl_ms
        {
            self.entries[i].1 = now;
            return self.entries[i].2 & role_bit(role) != 0;
        }
        false
    }

    /// Record `key` as seen in `role` at `now`.
    /// An existing slot is reused with role bit set and timestamp refreshed, otherwise the key takes a free slot or
    /// evicts the least-recently-seen.
    fn record(&mut self, key: DedupKey, role: SeenRole, now: Instant) {
        let bit = role_bit(role);
        if let Some(i) = self.entries.iter().position(|(k, ..)| *k == key) {
            let fresh = now.saturating_sub(self.entries[i].1) <= self.ttl_ms;
            self.entries[i].1 = now;
            // A stale slot's roles have lapsed, so start its mask from this role alone
            self.entries[i].2 = if fresh { self.entries[i].2 | bit } else { bit };
            return;
        }
        if self.entries.len() < self.cap {
            self.entries.push((key, now, bit));
        } else if let Some((oldest, _)) = self.entries.iter().enumerate().min_by_key(|(_, (_, ts, _))| *ts) {
            self.entries[oldest] = (key, now, bit); // evict least-recently-seen
        }
    }
}

#[cfg(test)]
mod tests;
