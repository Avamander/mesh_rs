pub mod ack;
mod admin;
pub mod advert;
pub mod anon;
#[cfg(feature = "voice-call")]
pub mod call;
pub mod cli;
#[cfg(feature = "client-repeat")]
pub mod client_repeat;
mod command;
pub mod companion;
mod config;
pub mod dm;
mod event;
mod filter_host;
pub mod group;
pub mod header;
pub mod identity;
mod ingest;
pub mod limits;
pub mod login;
pub mod neighbours;
pub mod packet_filter;
pub mod path;
pub mod reader;
mod requests;
pub mod response;
pub mod room;
pub mod routing;
pub mod sensor;
pub mod state;
pub mod status;
pub mod trace;
pub mod transport;
pub mod txt;
pub mod vendor;

#[cfg(test)]
mod tests;

use alloc::string::String;
use alloc::vec::Vec;

use crate::airtime::Modem;
use crate::crypto;
use crate::proto::traits::MeshProtocol;
use crate::types::{
    Action, DedupKey, Instant, OutFrame, ProtoError, RxDedup, RxMeta, SeenSet, TxFailure, TxPacing, TxPriority, TxTag,
    tx_tag,
};

use advert::{Advert, Role};
use header::{Frame, Path, PayloadType, RouteType};
use identity::Identity;
use reader::Reader;
use room::RoomPostDecision;

pub use crate::types::TimeTier;
pub use command::{CONTACTS_CHUNK, Command};
pub use config::{
    ADVERT_LOC_NONE, ADVERT_LOC_PREFS, ADVERT_LOC_SHARE, AUTO_ADD_OVERWRITE_OLDEST, AdvertLocPolicy, AutoAddConfig,
    CLOCK_TOWER_INTERVAL_STEPS, Config, DevicePin, FloodScope, LBT_RSSI_MAX_DBM, LBT_RSSI_MIN_DBM,
    LOCAL_ADVERT_INTERVAL_MAX_MINS, LOCAL_ADVERT_INTERVAL_MIN_MINS, LbtMode, NodeSetting, NotSixDigits,
    SELF_ADVERT_INTERVAL_MAX_HOURS, SELF_ADVERT_INTERVAL_MIN_HOURS, TelemetryClass, TelemetryMode, TelemetryModes,
};
pub use event::{
    AdvertBlobFault, AdvertBlobOp, AdvertKeyFault, AdvertPathSnapshot, ContactFault, ContactKeyFault, ContactKeyTarget,
    ContactOpResult, ContactSnapshot, ContactsFault, Event, RadioInfo, RxRoute, SelfInfoSnapshot, SendFailReason,
};
pub use group::{DATA_TYPE_DEV, DATA_TYPE_RESERVED, GroupChannel, GroupData, GroupMsg};
pub use limits::{max_dm_text_len, max_group_text_len};
pub use login::LoginConfig;
pub use packet_filter::{NoFilter, PacketFilter};
pub use state::{
    AckOutcome, AdvertPathEntry, AdvertStore, ContactInfo, ContactName, ContactPush, GpsLocation, Neighbour, RoomPost,
    State, WhenFull, contact_name,
};

/// Default display name for a 4-byte key prefix not matching any contact (lowercase hex)
#[must_use]
pub fn prefix_name(prefix: &[u8; 4]) -> ContactName {
    contact_name(crate::hex::encode(prefix).as_bytes())
}

/// Outer DM framing prefix: `[dest_hash(1)][src_hash(1)]`
const DM_HDR: usize = 2;

/// ProtocolRequest subtype (request inner byte 4) for a repeater or room stats block
const REQ_TYPE_GET_STATUS: u8 = 0x01;
/// ProtocolRequest subtype for a room member's keep-alive, answered by a room with an ACK.
/// Every other role answers it with the bare reflected timestamp.
const REQ_TYPE_KEEP_ALIVE: u8 = 0x02;
pub use companion::{REQ_TYPE_GET_ACCESS_LIST, REQ_TYPE_GET_AVG_MIN_MAX, REQ_TYPE_GET_TELEMETRY_DATA};
/// Paginated request for a node's direct-neighbour list (zero-hop repeaters, not role-gated)
pub const REQ_TYPE_GET_NEIGHBOURS: u8 = 0x06;
/// Request for the local node's owner-info text (firmware version, node name, owner contact, not role-gated)
const REQ_TYPE_GET_OWNER_INFO: u8 = 0x07;
/// Sensor client request for telemetry pushes on change (requires read-only or higher)
const REQ_TYPE_SUBSCRIBE: u8 = 0x08;
/// Ends a sensor client's telemetry pushes (requires read-only or higher)
const REQ_TYPE_UNSUBSCRIBE: u8 = 0x09;

// Anonymous ANON_REQ info subtypes (inner byte 4), served on a DIRECT request without login.
// A login instead starts with inner byte 0 (blank re-auth) or a printable character.
/// `REGIONS` lists the local node's flood regions
const ANON_REQ_TYPE_REGIONS: u8 = 0x01;
/// `OWNER` returns the local node's name and owner text
const ANON_REQ_TYPE_OWNER: u8 = 0x02;
/// `BASIC` returns the clock plus a features byte
const ANON_REQ_TYPE_BASIC: u8 = 0x03;
/// `CHANNELS` lists the public hashtag channels the local node advertises (meshcore-rs extension)
const ANON_REQ_TYPE_CHANNELS: u8 = 0x04;
/// `TIME` queries a clock tower for its Unix time and clock source tier (meshcore-rs extension)
const ANON_REQ_TYPE_TIME: u8 = 0x05;

/// Unified firmware version from this crate's package version
pub const FIRMWARE_VERSION_NUMBER: &str = env!("CARGO_PKG_VERSION");

/// Firmware version string reported in an owner-info reply
const FIRMWARE_VERSION: &str = concat!("meshcore-rs ", env!("CARGO_PKG_VERSION"));

/// Node-discovery subtypes in the upper nibble of a CONTROL byte (REQ shares 0x80 with the CONTROL marker bit).
/// A probe contains `filter | tag | since`, and a matching node replies with its role in the low nibble, the probe's
/// SNR, the echoed tag, and its pubkey.
const CTL_TYPE_NODE_DISCOVER_REQ: u8 = 0x80;
const CTL_TYPE_NODE_DISCOVER_RESP: u8 = 0x90;
/// Low bit of the REQ control byte: requests only an 8-byte pubkey prefix in the reply
const CTL_DISCOVER_PREFIX_ONLY: u8 = 0x01;
/// Duration (monotonic ms) during which a node-discovery probe accepts replies after broadcast
const NODE_DISCOVER_TIMEOUT_MS: u64 = 60_000;

/// ACL permission roles in the lower two bits of a client's permission byte, ordered by
/// privilege (guest < read-only < read-write < admin).
const PERM_ACL_ROLE_MASK: u8 = 0x03;
const PERM_ACL_GUEST: u8 = 0;
const PERM_ACL_READ_ONLY: u8 = 1;
const PERM_ACL_READ_WRITE: u8 = 2;
const PERM_ACL_ADMIN: u8 = 3;

/// ACK-wait floor (milliseconds): every retransmit deadline starts from at least this base
const SEND_TIMEOUT_BASE_MS: Instant = 500;
/// FLOOD ACK-wait airtime multiplier added on top of the base timeout to account for mesh-wide
/// flood and ACK propagation.
const FLOOD_SEND_TIMEOUT_FACTOR: Instant = 16;
/// DIRECT ACK-wait per-hop airtime multiplier, budgeting this much airtime per relayed hop
const DIRECT_SEND_PER_HOP_FACTOR: Instant = 6;
/// DIRECT ACK-wait per-hop fixed slack (milliseconds) added to the scaled airtime for each hop
const DIRECT_SEND_PER_HOP_EXTRA_MS: Instant = 250;

/// Key-up grace (ms) on a pending DM whose transmit completion was never reported: fallback deadline `build + timeout +
/// this`.
/// Covers worst-case time-to-air (LBT force cap alone is 4 s) while remaining finite.
const KEYUP_ANCHOR_FALLBACK_MS: Instant = 5_000;

/// Delay in ms before re-sending a PATH return to a contact that continues to flood, matching upstream
const RETURN_PATH_RETRY_MS: u16 = 3_000;

/// Highest text-DM attempt transmitted: attempt 0 plus retransmits 1..=3 (four total).
/// The control byte encodes only `attempt mod 4`, so a 5th attempt would collide with attempt 0.
const MAX_TXT_ATTEMPT: u8 = 3;

/// Evict contacts silent longer than this, keyed on the local node's monotonic last-seen clock rather than the
/// peer-supplied advert timestamp. 7 days far exceeds the daily advert cadence.
/// Favourites (flags LSB) are exempt.
const CONTACT_EXPIRY_MS: Instant = 7 * 24 * 60 * 60 * 1000;

/// Minimum TTL retained by a restored contact so a flash-restored table does not expire before
/// the mesh can refresh it after boot.
const RESTORE_GRACE_MS: Instant = 24 * 60 * 60 * 1000;

/// Maps a persisted wall-clock activity timestamp onto the monotonic clock for a flash-restored
/// contact (`None` places an unheard contact at the oldest position within the expiry window).
#[must_use]
fn restored_last_seen(last_active: Option<core::num::NonZeroU32>, unix_now: u32, now: Instant) -> Instant {
    let window = CONTACT_EXPIRY_MS.saturating_sub(RESTORE_GRACE_MS);
    let age_ms = last_active.map_or(window, |t| {
        Instant::from(unix_now.saturating_sub(t.get())).saturating_mul(1_000)
    });
    now.max(window).saturating_sub(age_ms.min(window))
}

/// Allowed clock-skew window around the local node's wall clock for login timestamps, bounding replay.
/// The past side accounts for flood propagation, duty-cycle deferral, and a lagging client clock.
const LOGIN_TS_PAST_TOLERANCE_SECS: u32 = 15 * 60;
const LOGIN_TS_FUTURE_TOLERANCE_SECS: u32 = 5 * 60;

/// Whether a login timestamp is fresh relative to the local node's wall clock `now` (see
/// [`LOGIN_TS_PAST_TOLERANCE_SECS`]).
fn login_ts_is_fresh(req_ts: u32, now: u32) -> bool {
    req_ts >= now.saturating_sub(LOGIN_TS_PAST_TOLERANCE_SECS)
        && req_ts <= now.saturating_add(LOGIN_TS_FUTURE_TOLERANCE_SECS)
}

/// MeshCore protocol state machine.
/// `F` is the relay filter consulted ahead of stock forwarding checks ([`NoFilter`] by default).
#[derive(Debug)]
pub struct MeshCoreProto<F: PacketFilter = NoFilter> {
    identity: Identity,
    /// Wall-clock time (Unix epoch seconds) from the driver, stamped onto originated frames
    unix_time: u32,
    /// Rolling counter mixed into each ACK so successive ACKs differ on the wire
    ack_seq: u8,
    /// Rolling value placed in reply uniqueness blobs (login replies, extra-less PATH returns) so
    /// successive identical replies do not collide under packet-hash dedup.
    reply_seq: u32,
    /// PRNG for the uniqueness blob of status and telemetry requests and the discovery probe tag, seeded from the
    /// driver's random source via [`MeshProtocol::seed_entropy`].
    blob_rng: crate::schedule::Rng,
    /// Last timestamp issued to a reply, login, or sent text, so later stamps advance monotonically
    last_unique: u32,
    /// CLI replies sent, checked against received CLI_DATA texts so a reply sent back is not run as a command
    reply_echoes: admin::ReplyEchoes,
    /// Lower bound of every replay watermark: the wall clock when a clock source first set it, less
    /// [`LOGIN_TS_PAST_TOLERANCE_SECS`].
    replay_floor: Option<core::num::NonZeroU32>,
    /// Dedup keys of group floods the local node originated so the local echo is dropped (bounded ring, oldest
    /// first).
    recent_group_sent: Vec<u64>,
    /// Node preferences, embedded whole.
    /// `channels` is drained into [`State`] at construction and left empty here.
    cfg: Config,
    /// True when a DM to the local node's hash that no resident contact can decrypt emits
    /// [`Event::ContactFault`], so a flash-backed driver can fetch the sender and re-feed the frame
    /// instead of dropping it.
    cold_contacts: bool,
    /// Set across a [`Command::ResumeContact`] re-delivery to suppress a second [`Event::ContactFault`] so a
    /// still-absent sender is dropped instead of faulting in a loop.
    in_contact_resume: bool,
    /// Contacts held in the driver's store (`0` without a store)
    stored_contacts: usize,
    /// True when the frames of tracked own sends are recorded in [`State::own_tx`] for their transmit outcome
    tx_outcomes: bool,
    /// Relay filter
    filter: F,
    /// Airtime QoS engine for repeater relay admission and telemetry
    #[cfg(feature = "repeater")]
    qos: mesh_qos::QosEngine,
    /// Fixed-ring 60 s RX + TX airtime window used for ambient `ChUtil` only when no radio channel reader is installed
    #[cfg(feature = "repeater")]
    fallback_air: crate::airtime::ChUtilWindow,
}

impl MeshCoreProto {
    /// Construct a protocol state machine with no relay filter
    pub fn new(id: Identity, cfg: Config) -> (MeshCoreProto, State) {
        <MeshCoreProto as MeshProtocol>::new(id, cfg)
    }
}

/// Recently originated group flood keys retained for echo suppression.
/// Pinned to [`DEDUP_CAPACITY`](crate::types::DEDUP_CAPACITY) so a burst never evicts a key still in the dedup window.
const GROUP_ECHO_CAP: usize = crate::types::DEDUP_CAPACITY;

/// Outcome of attempting to decrypt a DM addressed to the local node's hash
enum DmOpen {
    /// Decrypted by a resident contact: sender public key and plaintext body
    Opened([u8; 32], Vec<u8>),
    /// Not addressed to the local node, or undecrypted with cold faulting disabled
    NotForUs,
    /// Addressed to the local node's hash but undecrypted by any resident contact: 1-byte source hash
    Cold(u8),
}

impl<F: PacketFilter> MeshCoreProto<F> {
    /// Relay filter reference for state restoration or counter inspection
    pub fn filter(&self) -> &F {
        &self.filter
    }

    pub fn filter_mut(&mut self) -> &mut F {
        &mut self.filter
    }

    /// Repeater QoS engine reference for config and telemetry readback
    #[cfg(feature = "repeater")]
    #[must_use]
    pub fn qos(&self) -> &mesh_qos::QosEngine {
        &self.qos
    }

    /// Mutable repeater QoS engine reference
    #[cfg(feature = "repeater")]
    pub fn qos_mut(&mut self) -> &mut mesh_qos::QosEngine {
        &mut self.qos
    }

    /// Compact lock-free QoS telemetry snapshot for observer export
    #[cfg(feature = "repeater")]
    #[must_use]
    pub fn qos_snapshot(&self) -> Option<mesh_qos::QosSnapshot> {
        Some(self.qos.snapshot())
    }

    /// Compact radio-task view of the active QoS configuration
    #[cfg(feature = "repeater")]
    #[must_use]
    pub fn qos_radio_config(&self) -> Option<mesh_qos::QosRadioConfig> {
        Some(self.qos.radio_config())
    }

    /// Configured region table
    #[must_use]
    pub fn regions(&self) -> &[transport::Region] {
        &self.cfg.regions
    }

    /// Key of the default flood scope, `None` for unscoped floods
    #[must_use]
    pub fn origin_scope(&self) -> Option<[u8; 16]> {
        self.cfg.origin_scope
    }

    /// Role and settings for relaying unscoped floods, not capable in a build without the `repeater` feature
    #[must_use]
    pub fn unscoped_relay(&self) -> routing::UnscopedRelay {
        routing::UnscopedRelay {
            capable: cfg!(feature = "repeater") && self.can_relay(),
            repeat: !self.cfg.forwarding_disabled,
            max_hops: self.identity.forward.flood_max_unscoped,
        }
    }

    /// Listen-before-talk mode and RSSI threshold in dBm
    #[must_use]
    pub fn lbt(&self) -> (LbtMode, i16) {
        (self.cfg.lbt_mode, self.cfg.lbt_rssi_threshold)
    }

    /// Update the repeater's transmit duty-cycle budget (ms per minute) used to scale QoS token rates
    pub fn set_qos_budget_ms_per_min(&mut self, budget_ms_per_min: u32) {
        self.cfg.max_airtime_per_minute_ms = budget_ms_per_min;
        #[cfg(feature = "repeater")]
        self.qos.set_budget_ms_per_min(budget_ms_per_min);
    }

    /// Record stale-TTL or drop-head queue expirations reported by the radio loop and refund their tokens
    #[cfg(feature = "repeater")]
    pub fn note_qos_expired(&mut self, class: mesh_qos::QosClass, airtime_us: u32) {
        self.qos.note_expired(class, airtime_us);
    }

    /// Record a batch of queue expirations (`count`, `airtime_us`) reported by a lock-free accumulator
    #[cfg(feature = "repeater")]
    pub fn note_qos_expired_batch(&mut self, class: mesh_qos::QosClass, count: u32, airtime_us: u32) {
        self.qos.note_expired_batch(class, count, airtime_us);
    }

    /// Refund tokens for admitted relays dropped or failed on TX without incrementing the expired counter
    #[cfg(feature = "repeater")]
    pub fn note_qos_refund(&mut self, class: mesh_qos::QosClass, airtime_us: u32) {
        self.qos.refund(class, airtime_us);
    }

    /// Ambient channel utilization (`0..=1000` per-mille) from the radio loop readback when installed,
    /// falling back to the protocol's fixed-ring 60 s RX + TX airtime estimate.
    #[cfg(feature = "repeater")]
    pub(super) fn chutil_permille(&mut self, now: Instant) -> u16 {
        if let Some(readback) = self.channel_readback() {
            return readback.chutil_permille.min(1000);
        }
        self.fallback_air.permille(now)
    }

    /// Set the wall-clock time (Unix epoch seconds, not monotonic uptime) stamped on originated
    /// frames. Updated by the driver, defaulting to 0.
    pub fn set_unix_time(&mut self, t: u32) {
        self.unix_time = t;
        self.latch_replay_floor();
    }

    /// Set the replay floor the first time the wall clock is nonzero under a clock source.
    /// A build-epoch clock sets none, so a client whose clock is also unset can still send `clock sync`.
    fn latch_replay_floor(&mut self) {
        if self.replay_floor.is_none() && self.cfg.clock_tier != TimeTier::Unset {
            self.replay_floor = core::num::NonZeroU32::new(self.unix_time.saturating_sub(LOGIN_TS_PAST_TOLERANCE_SECS));
        }
    }

    // Divergence: upstream's watermarks are 0 after boot, so it accepts a frame captured before the reboot
    /// `client`'s `gate` watermark, at least the replay floor. `None` for a client with no session and no ACL entry
    fn replay_watermark(&self, st: &State, client: &[u8; 32], gate: state::ReplayGate) -> Option<u32> {
        let floor = self.replay_floor.map_or(0, core::num::NonZeroU32::get);
        st.replay_watermark(client, gate).map(|last| last.max(floor))
    }

    /// Unique wall-clock timestamp for an originated reply or login.
    /// Advances past any previously issued second so multiple stamps within the same second are distinct.
    pub(super) fn unique_time(&mut self) -> u32 {
        self.unique_after(self.unix_time)
    }

    /// Returns `t`, or one past the last issued second when `t` is not greater.
    /// Room servers reject logins not newer than the last stamp from the local node and treat a text at the same stamp
    /// as a retry.
    pub(super) fn unique_after(&mut self, t: u32) -> u32 {
        self.last_unique = t.max(self.last_unique.saturating_add(1));
        self.last_unique
    }

    /// Enable cold-contact fault paths: an unresident DM sender emits [`Event::ContactFault`], and
    /// a command targeting a missing contact emits [`Event::ContactKeyFault`], rather than dropping
    /// or returning not-found.
    pub fn set_cold_contacts(&mut self, on: bool) {
        self.cold_contacts = on;
    }

    /// Number of contacts in the driver's store, used for enumeration totals and paging past the
    /// resident table.
    pub fn set_stored_contacts(&mut self, n: usize) {
        self.stored_contacts = n;
    }

    /// Whether the node has forwarding on and is a repeater, or a companion in a band with a repeat carrier
    fn relays(&self) -> bool {
        !self.cfg.forwarding_disabled && self.can_relay()
    }

    /// Whether the node relays with forwarding on, as a repeater or a companion in a band with a repeat carrier
    fn can_relay(&self) -> bool {
        match self.identity.role {
            Role::Repeater => true,
            #[cfg(feature = "client-repeat")]
            Role::Chat => self.has_repeat_carrier(),
            _ => false,
        }
    }

    #[cfg(feature = "client-repeat")]
    fn has_repeat_carrier(&self) -> bool {
        self.cfg
            .radio_freq_khz
            .is_some_and(|khz| client_repeat::carrier_khz(khz.get()).is_some())
    }

    /// Forwarding policy of a node that [`relays`](Self::relays), per the local identity's forward settings
    #[cfg(feature = "repeater")]
    fn forward_policy(&self) -> routing::ForwardPolicy<'_> {
        let fwd = &self.identity.forward;
        routing::ForwardPolicy {
            repeat_enabled: self.relays(),
            // A companion has no served region set, so it repeats every scope as upstream does
            any_scope: self.identity.role == Role::Chat,
            flood_max: fwd.flood_max,
            loop_detect: fwd.loop_detect,
            flood_max_unscoped: fwd.flood_max_unscoped,
            flood_max_advert: fwd.flood_max_advert,
            repeat_unrestricted_hops: fwd.repeat_unrestricted_hops,
            repeat_restrict_path_hash_size: fwd.repeat_restrict_path_hash_size,
            transport_keys: &fwd.transport_keys,
        }
    }

    /// Record a group flood the local node originated (by dedup key) so its echo is dropped (bounded, oldest
    /// evicted).
    fn record_group_echo(&mut self, key: u64) {
        if self.recent_group_sent.len() >= GROUP_ECHO_CAP {
            self.recent_group_sent.remove(0);
        }
        self.recent_group_sent.push(key);
    }

    /// True if `key` is the dedup key of a group flood the local node recently originated (i.e. the local echo)
    fn is_own_group_echo(&self, key: u64) -> bool {
        self.recent_group_sent.contains(&key)
    }

    /// The configured group channel at `idx`, or the error for an index past the table
    fn channel_at(st: &State, idx: u8) -> Result<&GroupChannel, ProtoError> {
        st.channel_at(idx)
            .ok_or(ProtoError::Other("no configured channel at that index"))
    }

    /// Originate a sealed group frame (GRP_TXT / GRP_DATA) on `route`/`path` under `scope`,
    /// recording its echo key so a local flood looping back is dropped, not re-surfaced.
    fn originate_group(
        &mut self,
        route: RouteType,
        payload_type: PayloadType,
        path: Path,
        payload: Vec<u8>,
        scope: Option<[u8; 16]>,
    ) -> Result<OutFrame, ProtoError> {
        let mut frame = Frame::originate(route, payload_type, path, payload);
        Self::apply_scope(&mut frame, scope);
        self.record_group_echo(u64::from_le_bytes(frame.packet_hash8()));
        Ok(OutFrame::new(frame.serialize()?, TxPriority::Data))
    }

    /// Scope a just-originated FLOOD frame to the local node's transport region if [`Config::flood_scope`] resolves to
    /// one.
    /// Group sends use their channel's scope instead ([`Self::channel_flood_scope`]).
    fn apply_origin_scope(&self, frame: &mut Frame) {
        Self::apply_scope(frame, self.cfg.flood_scope());
    }

    /// Set the scope of an originated FLOOD frame, replacing any earlier one.
    /// A frame under `key` is a TRANSPORT_FLOOD with `[calc_transport_code(key, type, payload), 0]` (second code is the
    /// reserved return slot), and a frame without a key is a plain FLOOD.
    /// Ignored for DIRECT frames.
    fn apply_scope(frame: &mut Frame, key: Option<[u8; 16]>) {
        if !frame.route.is_flood() {
            return;
        }
        let code = key.map(|key| transport::calc_transport_code(&key, frame.payload_type, &frame.payload));
        frame.transport_codes = code.map(|code| [code, 0]);
        frame.route = if code.is_some() {
            RouteType::TransportFlood
        } else {
            RouteType::Flood
        };
    }

    /// Flood scope for a group origination on `ch`, in precedence order: a pinned channel key
    /// (locked to its region name), the app's live session override, the channel's own scope, or
    /// the node default.
    fn channel_flood_scope(&self, ch: &GroupChannel) -> Option<[u8; 16]> {
        match (self.cfg.send_scope, ch.scope) {
            (_, FloodScope::Pinned(k)) => Some(k),
            (FloodScope::Key(k) | FloodScope::Pinned(k), _) => Some(k),
            (FloodScope::Unscoped, _) => None,
            (FloodScope::Default, FloodScope::Key(k)) => Some(k),
            (FloodScope::Default, FloodScope::Unscoped) => None,
            (FloodScope::Default, FloodScope::Default) => self.cfg.origin_scope,
        }
    }

    /// For a DM-framed packet (`[dest(1)|src(1)|mac(2)|ct]`) addressed to the local node, try every contact, then every
    /// logged-in or ACL client, matching the 1-byte src hash and verify the MAC to select the sender.
    /// Returns the sender public key and inner plaintext.
    fn open_dm_raw(&self, pkt: &Frame, st: &mut State, now: Instant) -> DmOpen {
        let mut r = Reader::new(&pkt.payload);
        if r.u8().ok() != Some(self.identity.public_key()[0]) {
            return DmOpen::NotForUs; // not addressed to the local node (1-byte dest hash)
        }
        let Ok(src_hash) = r.array::<1>() else {
            return DmOpen::NotForUs;
        };
        let sealed = r.rest();
        if sealed.len() < dm::MIN_SEALED_LEN {
            return DmOpen::NotForUs; // too short for a 2-byte MAC plus one cipher block
        }
        let scalar = self.identity.scalar();
        for contact in st.contacts_by_hash_prefix_mut(&src_hash) {
            let shared = match contact.shared_secret {
                Some(s) => s,
                None => match crypto::shared_secret(&scalar, &contact.public_key) {
                    Ok(s) => s,
                    Err(_) => continue,
                },
            };
            // Cached on derivation, so a contact sharing the hash byte with other senders is derived once
            contact.shared_secret = Some(shared);
            if let Ok(raw) = dm::mac_then_decrypt(&shared, sealed) {
                contact.last_seen = now;
                contact.last_active = core::num::NonZeroU32::new(self.unix_time);
                // Pins the sender resident so their next message does not fault
                contact.last_dm_secs = Some(state::monotonic_secs(now));
                return DmOpen::Opened(contact.public_key, raw);
            }
        }
        // A client that logged in or has an ACL entry need not be a contact, since a login includes its full key and no
        // advert from it may have been heard.
        let clients = st.sessions.iter().map(|s| s.client);
        for client in clients.chain(st.acl.iter().map(|e| e.pubkey)) {
            if client[0] == src_hash[0]
                && st.contact(&client).is_none()
                && let Ok(shared) = crypto::shared_secret(&scalar, &client)
                && let Ok(raw) = dm::mac_then_decrypt(&shared, sealed)
            {
                return DmOpen::Opened(client, raw);
            }
        }
        // No known sender decrypted it.
        // When cold contacts are stored in flash, emit a fault instead of dropping unless already in a resume pass.
        if self.cold_contacts && !self.in_contact_resume {
            DmOpen::Cold(src_hash[0])
        } else {
            DmOpen::NotForUs
        }
    }

    /// Convert a displaced contact slot into an event: evicted on a RAM-only node, or demoted with
    /// its snapshot on a flash-backed node.
    fn lost_slot(&self, c: &ContactInfo) -> Event {
        if self.cold_contacts {
            Event::ContactDemoted {
                contact: alloc::boxed::Box::new(ContactSnapshot::from(c)),
            }
        } else {
            Event::ContactEvicted {
                public_key: c.public_key,
            }
        }
    }

    /// Emit the cold-contact fault for an undecryptable DM: the driver reads the sender by `hash_prefix` and re-feeds
    /// `pkt` via [`Command::ResumeContact`].
    /// The frame still relays, so only delivery defers.
    fn fault_cold_contact(pkt: &Frame, hash_prefix: u8, out: &mut Vec<Action<Event>>) {
        if let Ok(frame) = pkt.serialize() {
            out.push(Action::Deliver(Event::ContactFault(ContactFault {
                hash_prefix,
                frame,
            })));
        }
    }

    /// Shared secret for a destination: cached on the contact, else derived on the fly
    fn shared_with(&self, st: &State, to: &[u8; 32]) -> Result<[u8; 32], ProtoError> {
        if let Some(s) = st.contact(to).and_then(|c| c.shared_secret) {
            return Ok(s);
        }
        crypto::shared_secret(&self.identity.scalar(), to)
    }

    /// Shared secret for the destination of a send, stored on the contact when it is derived
    fn shared_cached(&self, st: &mut State, to: &[u8; 32]) -> Result<[u8; 32], ProtoError> {
        let shared = self.shared_with(st, to)?;
        if let Some(c) = st.contacts.iter_mut().find(|c| c.public_key == *to) {
            c.shared_secret = Some(shared);
        }
        Ok(shared)
    }

    /// Decrypt a RESPONSE DM from a peer no contact could open: a pending name-list query holds the
    /// peer's full key (maybe a neighbour found by discovery, never a contact), so its secret
    /// derives directly.
    fn open_pending_query_response(&self, pkt: &Frame, st: &State) -> Option<([u8; 32], Vec<u8>)> {
        let mut r = Reader::new(&pkt.payload);
        if r.u8().ok()? != self.identity.public_key()[0] {
            return None; // not addressed to the local node (1-byte dest hash)
        }
        let src_hash = r.array::<1>().ok()?;
        let sealed = r.rest();
        if sealed.len() < dm::MIN_SEALED_LEN {
            return None;
        }
        let scalar = self.identity.scalar();
        for e in st.pending_queries.iter() {
            if e.peer[0] != src_hash[0] {
                continue;
            }
            if let Ok(secret) = crypto::shared_secret(&scalar, &e.peer)
                && let Ok(raw) = dm::mac_then_decrypt(&secret, sealed)
            {
                return Some((e.peer, raw));
            }
        }
        None
    }

    /// Handle a DIRECT TRACE: a route-diagnostic packet whose payload lists the requested path as `1 << (flags &
    /// 3)`-byte hop hashes, the header path accumulating one SNR byte (`SNR_dB * 4` as i8) per hop.
    /// `offset = snr_count * entry_size` indexes the next expected hash: past the path end the local node is the
    /// endpoint, else a repeater whose hash comes next appends its SNR and re-emits DIRECT.
    /// Returns whether the trace was consumed, re-emitted, or dropped by the relay filter or QoS, the only copies
    /// marked seen.
    fn handle_trace(
        &mut self,
        pkt: &Frame,
        meta: Option<&RxMeta>,
        key: DedupKey,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> bool {
        let Ok(t) = trace::parse(&pkt.payload) else {
            return false;
        };
        // A non-1 hash_size means a malformed trace path (an SNR count >= 64 mis-encodes path_len)
        if pkt.path.hash_size() != 1 {
            return false;
        }
        let entry_size = trace::hash_width(t.flags) as usize;
        let snrs = pkt.path.hops(); // accumulated SNR bytes, one per traversed hop
        let hash_list = &pkt.payload[trace::TRACE_HEADER_LEN..]; // requested path hop hashes
        let offset = snrs.len() * entry_size;

        if offset >= hash_list.len() {
            // Reached the end of the requested path: we are the trace endpoint
            out.push(Action::Deliver(Event::Trace {
                tag: t.tag,
                auth_code: t.auth_code,
                flags: t.flags,
                hops: t.hops.to_vec(),
                #[expect(clippy::cast_possible_wrap, reason = "SNR bytes are i8 on the wire")]
                path_snrs: snrs.iter().map(|&b| b as i8).collect(),
                snr: Self::rx_snr_qdb(meta),
            }));
            return true;
        }

        // Not the endpoint: forward only if the next expected hop is us, we repeat, and the entry
        // is whole.
        if !self.relays()
            || offset + entry_size > hash_list.len()
            || hash_list[offset..offset + entry_size] != self.identity.public_key()[..entry_size]
        {
            return false;
        }
        // Append our measured SNR (SNR_dB * 4 as one i8 wire byte) and re-emit DIRECT.
        // The wire has no encoding for an unmeasured SNR, so it is sent as 0.
        let snr_byte = Self::rx_snr_qdb(meta).unwrap_or(0).cast_unsigned();
        // SNR bytes share the path limits, so a path already at MAX_HOP_COUNT is not relayed
        if !pkt.path.has_room(1) {
            return false;
        }
        // Run the relay filter before relaying a DIRECT TRACE, since TRACE frames bypass the flood forwarder.
        // A DIRECT frame does not have a region scope.
        let scope = transport::RxScope::Unscoped;
        if self.filter.enabled() && self.filter_check(pkt, meta, scope, key, pkt.wire_len(), None, now).0 {
            return true;
        }
        if let Ok(bytes) = pkt.serialize_extending_path(&[snr_byte]) {
            #[cfg(feature = "repeater")]
            {
                let class = mesh_qos::QosClass::classify(PayloadType::Trace as u8, false);
                let relay_air_us = self.modeled_airtime_us(bytes.len());
                let chutil = self.chutil_permille(now);
                let queued_mask = self.channel_readback().map_or(0, |r| r.qos_queued_mask);
                let hops = pkt.path.hop_count();
                let (decision, should_relay) =
                    self.qos
                        .admit(class, None, hops, relay_air_us, chutil, queued_mask, now);
                if !should_relay {
                    return true;
                }
                let out_qos = crate::types::OutQos {
                    band: mesh_qos::TxBand::from_class(class),
                    hops,
                    hash_size: pkt.path.hash_size(),
                    borrowed: decision.borrowed(),
                    admitted: decision.debited(),
                };
                let relay = OutFrame::new(bytes, TxPriority::Data)
                    .with_pacing(TxPacing::Relay { after_ms: 0 })
                    .with_qos(out_qos);
                out.push(Action::Rebroadcast(relay));
            }
            #[cfg(not(feature = "repeater"))]
            {
                let relay = OutFrame::new(bytes, TxPriority::Data);
                out.push(Action::Rebroadcast(relay.with_pacing(TxPacing::Relay { after_ms: 0 })));
            }
        }
        true
    }

    /// Build the ACK payload for a received text message (ACK CRC = `SHA-256(inner || key)[..4]`), sent in a standalone
    /// ACK frame or a PATH return's extra.
    /// Returns `None` for message types that are not ACKed.
    /// The CRC key is the author pubkey for PLAIN and the local node pubkey for SIGNED_PLAIN, matching each
    /// sender's `expected_ack`.
    /// `inner` is the exact byte slice hashed by the sender, without zero-padding or extended-attempt tail.
    fn ack_payload(&mut self, author: &[u8; 32], msg: &txt::TxtMsg) -> Option<Vec<u8>> {
        // The CLI types are never ACKed: the sender sets no expected_ack, so it expects no ACK
        if matches!(msg.txt_type, txt::TxtType::CliData | txt::TxtType::CliCommand) {
            return None;
        }
        let key = match msg.txt_type {
            txt::TxtType::SignedPlain => self.identity.public_key(),
            _ => *author,
        };
        let crc = ack::ack_crc(&msg.ack_inner(), &key);

        // A SIGNED_PLAIN ACK is just the 4-byte CRC.
        // A PLAIN ACK appends two bytes to keep the packet hash distinct across retransmits, so the mesh doesn't
        // dedup-drop it before the sender receives it.
        if msg.txt_type == txt::TxtType::SignedPlain {
            Some(crc.to_vec())
        } else {
            let attempt = if msg.attempt > 3 { msg.attempt } else { 0 };
            let extra = self.ack_seq;
            self.ack_seq = self.ack_seq.wrapping_add(1);
            Some(ack::build_payload(crc, attempt, extra))
        }
    }

    /// Wrap an ACK payload in standalone ACK frame(s), DIRECT over the cached return path else
    /// flooded.
    /// With `multi_acks`, a MULTIPART-wrapped duplicate precedes it with a distinct packet
    /// hash, and the plain ACK is sent 300 ms after the duplicate.
    fn build_acks(&self, st: &State, to: &[u8; 32], payload: Vec<u8>) -> Vec<OutFrame> {
        let mut frames = Vec::new();
        let mut pacing = TxPacing::Origin;
        let mut push = |frame: Frame| {
            if let Ok(bytes) = frame.serialize() {
                frames.push(OutFrame::new(bytes, TxPriority::Ack).with_pacing(pacing));
                pacing = TxPacing::Hold { ms: 300 };
            }
        };
        let Some(ack) = self.ack_frame(st, to, payload) else {
            return frames;
        };
        if ack.route.is_direct()
            && self.cfg.multi_acks > 0
            && let Some(dup) = routing::multipart_ack_duplicate(&ack, 1)
        {
            push(dup);
        }
        push(ack);
        frames
    }

    /// Wrap an ACK payload in one standalone ACK frame, DIRECT over the cached return path else flooded
    fn ack_frame(&self, st: &State, to: &[u8; 32], payload: Vec<u8>) -> Option<Frame> {
        match st.contact(to).and_then(|c| c.out_path.clone()) {
            Some(path) => Some(Frame::originate(RouteType::Direct, PayloadType::Ack, path, payload)),
            None => {
                let p = Path::empty(self.identity.path_hash_size()).ok()?;
                let mut ack = Frame::originate(RouteType::Flood, PayloadType::Ack, p, payload);
                self.apply_origin_scope(&mut ack);
                Some(ack)
            }
        }
    }

    /// Build a DM frame `[dest(1)|src(1)|encrypt_then_mac(secret, inner)]`, DIRECT if a return path is cached else
    /// FLOOD.
    /// `force_flood` overrides the cached path (the ACK-retransmit fallback, a suspect path).
    fn build_dm(
        &self,
        st: &State,
        to: &[u8; 32],
        payload_type: PayloadType,
        secret: &[u8; 32],
        inner: &[u8],
        force_flood: bool,
    ) -> Result<Frame, ProtoError> {
        let cached = if force_flood {
            None
        } else {
            st.contact(to).and_then(|c| c.out_path.clone())
        };
        let (route, path) = match cached {
            Some(p) => (RouteType::Direct, p),
            None => (RouteType::Flood, Path::empty(self.identity.path_hash_size())?),
        };
        self.dm_frame(to, payload_type, secret, inner, route, path)
    }

    /// Assemble a DM frame over an explicit route and outer path, applying the local node's origin scope.
    /// Shared by [`Self::build_dm`] and the anon-info reply, which choose route and path differently.
    fn dm_frame(
        &self,
        to: &[u8; 32],
        payload_type: PayloadType,
        secret: &[u8; 32],
        inner: &[u8],
        route: RouteType,
        path: Path,
    ) -> Result<Frame, ProtoError> {
        let mut payload = Vec::with_capacity(DM_HDR + inner.len() + dm::MAC_LEN);
        payload.push(to[0]);
        payload.push(self.identity.public_key()[0]);
        payload.extend_from_slice(&dm::encrypt_then_mac(secret, inner)?);
        let mut frame = Frame::originate(route, payload_type, path, payload);
        self.apply_origin_scope(&mut frame);
        Ok(frame)
    }

    /// Estimate the ACK wait before retransmitting a text DM, scaling with the frame's airtime and
    /// route: a FLOOD send a flat multiple of airtime, a DIRECT send per-hop airtime plus slack.
    /// The per-hop term scales by `hop_count + 1`, the route's hops whatever their hash size,
    /// masked to the 6-bit field as upstream masks `path_len & 63`.
    fn est_ack_timeout_ms(&self, frame_len: usize, is_flood: bool, hop_count: u8) -> Instant {
        // No preset (or a zero-param one) has no airtime, so 0 leaves just the base
        let airtime_us = self.modeled_airtime_us(frame_len);
        let airtime_ms = Instant::from(airtime_us / 1000);
        if is_flood {
            SEND_TIMEOUT_BASE_MS + FLOOD_SEND_TIMEOUT_FACTOR * airtime_ms
        } else {
            let hops = Instant::from(hop_count & 63);
            SEND_TIMEOUT_BASE_MS + (airtime_ms * DIRECT_SEND_PER_HOP_FACTOR + DIRECT_SEND_PER_HOP_EXTRA_MS) * (hops + 1)
        }
    }

    /// Modeled time-on-air of a `frame_len`-byte frame under the node's radio preset, microseconds
    /// (0 without a preset). Scales ACK timeouts and accumulates the GET_STATUS airtime totals.
    fn modeled_airtime_us(&self, frame_len: usize) -> u32 {
        self.cfg.radio.and_then(|r| r.airtime_us(frame_len).ok()).unwrap_or(0)
    }

    /// True if the local node's role periodically flood-advertises.
    /// Only Repeater and Room re-flood a self-advert on the interval, other roles advertise only on demand via
    /// [`Command::Advertise`].
    fn advertises_periodically(&self) -> bool {
        matches!(self.identity.role, Role::Repeater | Role::Room)
    }

    /// True if the local node's role periodically sends a zero-hop local advert.
    /// Repeater, Room and Sensor run the timer (a Sensor floods no self-advert but still local-adverts), other roles
    /// only on demand.
    fn advertises_locally(&self) -> bool {
        matches!(self.identity.role, Role::Repeater | Role::Room | Role::Sensor)
    }

    /// Build the local node's signed advert wrapped in a frame with the given route and an empty path whose
    /// `path_len` byte encodes `path_hash_size`.
    fn build_advert(&self, route: RouteType, path_hash_size: u8) -> Result<OutFrame, ProtoError> {
        let mut adv = Advert::from_fields(
            self.identity.public_key(),
            self.unix_time,
            self.identity.role,
            // Select outgoing coordinates according to the configured policy
            self.cfg
                .advert_loc_policy
                .coordinates(self.cfg.sensed_location, self.cfg.advert_location),
            None, // feat1
            None, // feat2
            &self.identity.name,
        );
        adv.signature = self.identity.sign(&adv.signed_region());
        let mut frame = Frame::originate(
            route,
            PayloadType::Advert,
            Path::empty(path_hash_size)?,
            adv.serialize(),
        );
        // A flood self-advert uses the local node's origin scope like any other origination, so peers outside
        // the region do not relay it. The zero-hop local advert is DIRECT and unscoped.
        self.apply_origin_scope(&mut frame);
        Ok(OutFrame::new(frame.serialize()?, TxPriority::Advert))
    }

    /// Build the local node's signed self-advert as a FLOOD frame, re-flooded on the self-advert interval so the
    /// mesh maintains a fresh route to the local node. Also used for on-demand [`Command::Advertise`].
    fn build_self_advert(&self) -> Result<OutFrame, ProtoError> {
        self.build_advert(RouteType::Flood, self.identity.path_hash_size())
    }

    /// Build the local node's signed self-advert for export to the app ([`Command::ExportContact`]).
    /// Unlike the on-air self-advert, `path_len` always encodes 1-byte hashes, matching the reference export because
    /// apps interpret that byte as a plain hop count.
    fn build_export_advert(&self) -> Result<OutFrame, ProtoError> {
        self.build_advert(RouteType::Flood, 1)
    }

    /// Build the local node's signed advert as a ZERO-HOP frame: DIRECT with an empty path.
    /// Immediate neighbours learn the local node's identity, and repeaters do not re-flood it (an empty DIRECT path
    /// matches no next hop).
    fn build_local_advert(&self) -> Result<OutFrame, ProtoError> {
        // Diverges from upstream's `sendZeroHop`, which zeroes path_len so it always reads 1-byte.
        // The empty path preserves the local node's hash width so listeners learn the hash size from a zero-hop
        // advert too.
        self.build_advert(RouteType::Direct, self.identity.path_hash_size())
    }
}

impl<F: PacketFilter> MeshProtocol for MeshCoreProto<F> {
    type Packet = Frame;
    type State = State;
    type Identity = Identity;
    type Config = Config;
    type Command = Command;
    type Event = Event;

    fn new(mut id: Identity, mut cfg: Config) -> (Self, State) {
        let mut state = State::default();
        // When the region table is provisioned, transport keys are always derived from it (the same
        // helper as the runtime apply), and an empty table leaves the seeded keys.
        cfg.regions.truncate(crate::budget::REGIONS_CAP);
        if !cfg.regions.is_empty() {
            id.forward.transport_keys = transport::derived_transport_keys(&cfg.regions);
        }
        // The repeat mode of a companion is off until a stored or received setting turns it on
        #[cfg(feature = "client-repeat")]
        if id.role == Role::Chat {
            cfg.forwarding_disabled = true;
        }
        let advertised = core::mem::take(&mut cfg.advertised_channels);
        cfg.set_advertised_channels(advertised);
        // The contact table (the engine's largest allocation, HOT_CONTACTS x 176 B on 32-bit) and
        // the time reply window are reserved at boot to avoid reallocating on a fragmented heap.
        // A table sized by the config grows by doubling instead.
        state.resident_contacts = cfg.resident_contacts;
        if state.resident_contacts.is_none() {
            state.contacts.reserve(state::HOT_CONTACTS);
        }
        state.time_reply_times.reserve(state::TIME_REPLY_MAX);
        state.channels = core::mem::take(&mut cfg.channels).into_iter().map(Some).collect();
        #[cfg(feature = "repeater")]
        let qos_budget_ms = cfg.max_airtime_per_minute_ms;
        (
            MeshCoreProto {
                identity: id,
                unix_time: 0,
                ack_seq: 0,
                reply_seq: 0,
                blob_rng: crate::schedule::Rng::new(0),
                last_unique: 0,
                reply_echoes: admin::ReplyEchoes::default(),
                replay_floor: None,
                recent_group_sent: Vec::new(),
                cfg,
                // Enable cold-contact faults when the resident capacity is below the contact budget
                cold_contacts: crate::budget::COLD_CONTACTS,
                in_contact_resume: false,
                stored_contacts: 0,
                tx_outcomes: false,
                // Allocate relay filter tables at boot while the heap is unfragmented
                filter: F::new(),
                #[cfg(feature = "repeater")]
                qos: mesh_qos::QosEngine::new(qos_budget_ms),
                #[cfg(feature = "repeater")]
                fallback_air: crate::airtime::ChUtilWindow::default(),
            },
            state,
        )
    }

    /// Keep the local node's wall clock current so originated adverts/DMs are stamped with real Unix seconds
    fn set_wall_clock(&mut self, unix_secs: u32) {
        self.set_unix_time(unix_secs);
    }

    fn set_cold_contacts(&mut self, on: bool) {
        MeshCoreProto::set_cold_contacts(self, on);
    }

    fn set_stored_contacts(&mut self, n: usize) {
        MeshCoreProto::set_stored_contacts(self, n);
    }

    fn set_tx_outcomes(&mut self, on: bool) {
        self.tx_outcomes = on;
    }

    fn seed_entropy(&mut self, seed: u64) {
        self.blob_rng = crate::schedule::Rng::new(seed);
    }

    fn set_clock_settable(&mut self, on: bool) {
        self.cfg.clock_settable = on;
    }

    fn set_clock_tier(&mut self, tier: TimeTier) {
        self.cfg.clock_tier = tier;
        self.latch_replay_floor();
    }

    fn set_fem_rxgain(&mut self, state: Option<bool>) {
        self.cfg.fem_rxgain = state;
    }

    fn set_channel_readback(&mut self, read: Option<crate::ChannelReader>) {
        self.cfg.channel_readback = read;
    }

    fn set_gnss_readback(&mut self, read: Option<crate::GnssReader>) {
        self.cfg.gnss_readback = read;
    }

    fn set_gnss_control(&mut self, control: Option<crate::GnssController>) {
        self.cfg.gnss_control = control;
    }

    fn set_supply_readback(&mut self, read: Option<crate::SupplyReader>) {
        self.cfg.supply_readback = read;
    }

    fn set_board_readback(&mut self, read: Option<fn() -> &'static str>) {
        self.cfg.board_readback = read;
    }

    fn set_identify_readback(&mut self, read: Option<fn() -> &'static str>) {
        self.cfg.identify_readback = read;
    }

    fn set_reboot_served(&mut self, served: Option<fn() -> bool>) {
        self.cfg.reboot_served = served;
    }

    fn set_power_off_served(&mut self, served: Option<fn() -> bool>) {
        self.cfg.power_off_served = served;
    }

    #[cfg(feature = "rtc-wake")]
    fn set_wake_alarm_ready(&mut self, ready: Option<fn() -> bool>) {
        self.cfg.wake_alarm_ready = ready;
    }

    fn set_ota_dfu(&mut self, check: Option<crate::DfuCheck>) {
        self.cfg.ota_dfu = check;
    }

    fn set_board_settings(&mut self, handler: Option<crate::BoardSettings>) {
        self.cfg.board_settings = handler;
    }

    fn set_start_ota(&mut self, start: Option<crate::StartOta>) {
        self.cfg.start_ota = start;
    }

    fn set_login(&mut self, passwords: login::LoginPasswords) {
        self.cfg.login.set_passwords(passwords);
    }

    fn config_diff(&self) -> Vec<String> {
        self.config_diff_lines()
    }

    /// Decode an outbound frame to `<route> <payload-kind> path=<hops>hops <len>B` for dry-run logs
    fn describe_out_frame(bytes: &[u8]) -> alloc::string::String {
        match Frame::parse(bytes) {
            Ok(f) => alloc::format!(
                "{:?} {:?} path={}hops {}B",
                f.route,
                f.payload_kind(),
                u32::from(f.path.hop_count()),
                bytes.len()
            ),
            Err(_) => alloc::format!("{}B (unparsed)", bytes.len()),
        }
    }

    /// Local node's radio preset, `None` for a non-radio interface. Feeds airtime stamps and the ACK timeout
    fn radio(&self) -> Option<Modem> {
        self.cfg.radio
    }

    fn set_radio(&mut self, radio: Modem) {
        self.cfg.radio = Some(radio);
    }

    fn advert_loc_policy(&self) -> AdvertLocPolicy {
        self.cfg.advert_loc_policy
    }

    fn clock_tower_interval_secs(&self) -> u32 {
        self.cfg.clock_tower_interval_secs
    }

    fn parse(&self, frame: &[u8], _meta: Option<&RxMeta>) -> Result<Frame, ProtoError> {
        let pkt = Frame::parse(frame)?;
        // Drop empty-payload packets: no MeshCore payload type is valid with a zero-length body
        if pkt.payload.is_empty() {
            return Err(ProtoError::Truncated);
        }
        Ok(pkt)
    }

    fn dedup_key(&self, pkt: &Frame) -> DedupKey {
        DedupKey(pkt.seen_key())
    }

    // A copy of a packet seen before counts toward the GET_STATUS duplicate totals, split by route
    fn note_duplicate(&mut self, pkt: &Frame, st: &mut State, out: &mut Vec<Action<Event>>) {
        st.stats.note_dup(pkt.route.is_flood());
        // Our own flood's echo is a duplicate by construction (we record our key at transmit), so
        // this is the one place a repeat of the local node's post is counted, since it never reaches ingest.
        if let Some((token, repeats)) = st.note_own_post_repeat(self.dedup_key(pkt)) {
            out.push(Action::Deliver(Event::PostRepeated { token, repeats }));
        }
    }

    // Every received frame is surfaced raw before parse and dedup, regardless of length, giving
    // RF monitors and the companion a physical-reception feed.
    fn rx_log_event(&self, frame: &[u8], meta: Option<&RxMeta>) -> Option<Event> {
        Some(Event::RawRxLog {
            frame: frame.to_vec().into(),
            snr: Self::rx_snr_qdb(meta),
            rssi: Self::rx_rssi_dbm(meta),
            freq_err_hz: meta.and_then(|m| m.freq_err_hz),
        })
    }

    // Every keyed-up frame counts toward the GET_STATUS sent totals, against the airtime the driver
    // measured rather than one modelled from the wire length.
    fn note_tx_sent(&mut self, is_flood: bool, airtime_us: u32, st: &mut State) {
        st.stats.note_tx(is_flood, airtime_us);
    }

    #[cfg(feature = "repeater")]
    fn note_tx_airtime(&mut self, airtime_us: u32, now: Instant) {
        if self.cfg.channel_readback.is_none() {
            self.fallback_air.record(airtime_us, now);
        }
    }

    #[cfg(feature = "repeater")]
    fn note_local_tx(&mut self, airtime_us: u32, now: Instant) {
        self.qos.note_local_tx(airtime_us, now);
    }

    // The flags are reported in GET_STATUS `err_events` and `stats-core` until `clear stats`
    fn note_err_events(&mut self, flags: u16, st: &mut State) {
        st.stats.err_flags |= flags;
    }

    fn note_boot_err_events(&mut self, flags: u16, st: &mut State) {
        st.stats.boot_flags |= flags;
    }

    fn reserve_contacts(&self, st: &mut State, additional: usize) {
        // Clamp reservation to the contact cap so a full table never triggers a doubling allocation
        let want = st.contacts.len().saturating_add(additional).min(st.contact_cap());
        st.contacts.reserve(want.saturating_sub(st.contacts.len()));
    }

    // Mark an own FLOOD send seen so its echo is deduped, not re-forwarded.
    // DIRECT sends aren't marked, since they don't echo and suppressing them could drop legitimate copies addressed to
    // us.
    fn own_flood_dedup_key(&self, frame: &[u8]) -> Option<DedupKey> {
        let pkt = self.parse(frame, None).ok()?;
        pkt.route.is_flood().then(|| self.dedup_key(&pkt))
    }

    // A reported key-up anchors the matching pending DM's retransmit deadline at real air time
    fn note_tx_done(&mut self, st: &mut State, tag: TxTag, now: Instant) {
        st.arm_pending_tx(tag, now);
    }

    // A failure counts toward the stats whoever built the frame, as upstream's `logTxFail`.
    // A frame of an own send ends that send: a key-up reports it transmitted, and a failure reports it failed and
    // drops its retransmits.
    fn note_tx_outcome(
        &mut self,
        st: &mut State,
        tag: TxTag,
        result: Result<(), TxFailure>,
        out: &mut Vec<Action<Event>>,
    ) {
        if let Err(reason) = result
            && reason != TxFailure::NotTransmitting
        {
            st.stats.tx_failed = st.stats.tx_failed.saturating_add(1);
        }
        if !self.tx_outcomes {
            return;
        }
        let Some(token) = st.take_own_tx(tag) else {
            return;
        };
        match result {
            Ok(()) => out.push(Action::Deliver(Event::Transmitted {
                token,
                post_hash: st.own_post_key(token).map(|key| key.0.to_le_bytes()),
            })),
            Err(reason) => {
                st.drop_pending_tx(tag);
                out.push(Action::Deliver(Event::SendFailed {
                    token: Some(token),
                    reason: SendFailReason::Transmit(reason),
                }));
            }
        }
    }

    fn ingest(
        &mut self,
        pkt: Frame,
        meta: Option<&RxMeta>,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
        dedup: RxDedup,
    ) -> SeenSet {
        self.ingest_frame(pkt, meta, st, now, out, dedup)
    }

    fn build(
        &mut self,
        cmd: Command,
        st: &mut State,
        now: Instant,
        out: &mut Vec<Action<Event>>,
    ) -> Result<(), ProtoError> {
        self.build_command(cmd, st, now, out)
    }

    /// Fire time-based work: re-flood the self-advert, send a zero-hop local advert, retransmit unACKed text DMs, and
    /// evict long-silent contacts.
    /// All schedules are deterministic, without jitter.
    fn tick(&mut self, st: &mut State, now: Instant, out: &mut Vec<Action<Event>>) {
        st.stats.anchor(now);
        // Periodic self-advert: advance the anchor unconditionally so a transient build failure
        // reschedules.
        if self.advertises_periodically()
            && let Some(interval) = self.cfg.self_advert_interval
            && now.saturating_sub(st.last_self_advert) >= interval
        {
            st.last_self_advert = now;
            st.discovery_mod_ts = self.unix_time; // our discovery info just went on the air
            if let Ok(advert) = self.build_self_advert() {
                out.push(Action::Reply(advert));
            }
        }

        // Periodic local advert (zero-hop), independent of the flood timer.
        // The anchor advances even if the build fails.
        if self.advertises_locally()
            && let Some(interval) = self.cfg.local_advert_interval
            && now.saturating_sub(st.last_local_advert) >= interval
        {
            st.last_local_advert = now;
            if let Ok(advert) = self.build_local_advert() {
                out.push(Action::Reply(advert));
            }
        }

        // Room post sync: on the push schedule, fail any push whose ACK never came, poll one client, then re-arm only
        // while posts are left to sync.
        // A round that pushed nothing polls sooner, so no idle member blocks others.
        if self.identity.role == Role::Room && st.next_push.is_some_and(|due| now >= due) {
            st.expire_pushes(now);
            let pushed = self.push_room_posts(st, now, out);
            let more = st.sessions.iter().any(|s| match s.push {
                state::RoomPush::InFlight { .. } => true,
                state::RoomPush::Idle { .. } => st.next_unsynced_post(&s.client).is_some(),
                state::RoomPush::Paused => false,
            });
            st.next_push = more.then(|| {
                now.saturating_add(if pushed {
                    state::SYNC_PUSH_INTERVAL_MS
                } else {
                    state::SYNC_PUSH_INTERVAL_MS / 8
                })
            });
        }

        // Telemetry subscription pushes, checked once per read interval
        if sensor::serves_subscriptions(self.identity.role)
            && now.saturating_sub(st.last_sensor_read) >= sensor::SENSOR_READ_INTERVAL_MS
        {
            st.last_sensor_read = now;
            self.push_sensor_telemetry(st, out);
        }

        // Retransmit due ACK entries, bumping the attempt for a distinct packet hash.
        // The first retry uses a cached DIRECT path, later ones escalate to FLOOD and clear the suspect out_path.
        // Each re-enters unarmed.
        let mut pending = core::mem::take(&mut st.pending_acks);
        pending.retain_mut(|e| {
            if now < e.deadline {
                return true;
            }
            if e.attempt >= MAX_TXT_ATTEMPT {
                return false;
            }
            let attempt = e.attempt + 1;
            // attempt 1..=3 still fits the control byte, so the wire inner is the canonical inner
            let inner = txt::build(e.timestamp, txt::TxtType::Plain, attempt, &e.text);
            let force_flood = attempt > 1;
            if force_flood {
                st.reset_out_path(&e.to, self.unix_time);
            }
            // The next deadline uses the rebuilt frame's route and out_path byte length, falling
            // back to the base and the prior attempt's tag if the rebuild fails.
            let mut timeout = SEND_TIMEOUT_BASE_MS;
            if let Ok(secret) = self.shared_with(st, &e.to)
                && let Ok(frame) = self.build_dm(st, &e.to, PayloadType::TxtMsg, &secret, &inner, force_flood)
                && let Ok(bytes) = frame.serialize()
            {
                timeout = self.est_ack_timeout_ms(bytes.len(), frame.route.is_flood(), frame.path.hop_count());
                e.tx_tag = tx_tag(&bytes);
                out.push(Action::Reply(OutFrame::new(bytes, TxPriority::Data)));
                e.crcs.push(ack::ack_crc(&inner, &self.identity.public_key()));
            }
            e.attempt = attempt;
            e.timeout_ms = u32::try_from(timeout).unwrap_or(u32::MAX);
            e.armed = false;
            e.deadline = state::fallback_deadline(now, e.timeout_ms);
            true
        });
        st.pending_acks = pending;

        // Contact expiry: drop peers unheard within the TTL, by the local node's monotonic clock over advert/DM
        // traffic.
        // A favourite is exempt.
        // The drop is a lost slot, so a flash-backed contact demotes, a RAM-only evicts.
        st.contacts.retain(|c| {
            let favourite = c.flags & 1 != 0;
            let live = favourite || now.saturating_sub(c.last_seen) < CONTACT_EXPIRY_MS;
            if !live {
                out.push(Action::Deliver(self.lost_slot(c)));
            }
            live
        });
    }

    /// Earliest deadline at which [`tick`](Self::tick) should run: the soonest flood self-advert, local advert,
    /// pending-ACK retransmit, or contact expiry.
    /// Returns `None` when no timer is active.
    fn next_deadline(&self, st: &State) -> Option<Instant> {
        let self_adv = self
            .advertises_periodically()
            .then(|| {
                self.cfg
                    .self_advert_interval
                    .map(|interval| st.last_self_advert.saturating_add(interval))
            })
            .flatten();

        let local_adv = self
            .advertises_locally()
            .then(|| {
                self.cfg
                    .local_advert_interval
                    .map(|interval| st.last_local_advert.saturating_add(interval))
            })
            .flatten();

        let mut next = self_adv;
        if let Some(local) = local_adv {
            next = Some(next.map_or(local, |n| n.min(local)));
        }
        for e in &st.pending_acks {
            next = Some(next.map_or(e.deadline, |n| n.min(e.deadline)));
        }
        // A room wakes to push its next post, and to time out a push whose ACK never arrived
        if self.identity.role == Role::Room {
            if let Some(due) = st.next_push {
                next = Some(next.map_or(due, |n| n.min(due)));
            }
            for s in &st.sessions {
                if let state::RoomPush::InFlight { deadline, .. } = s.push {
                    next = Some(next.map_or(deadline, |n| n.min(deadline)));
                }
            }
        }
        // A sensor or repeater wakes on its read interval only while a subscription can still push
        if sensor::serves_subscriptions(self.identity.role)
            && st.sessions.iter().any(|s| self.live_subscription_scope(s).is_some())
        {
            let due = st.last_sensor_read.saturating_add(sensor::SENSOR_READ_INTERVAL_MS);
            next = Some(next.map_or(due, |n| n.min(due)));
        }
        for c in st.contacts.iter().filter(|c| c.flags & 1 == 0) {
            let expiry = c.last_seen.saturating_add(CONTACT_EXPIRY_MS);
            next = Some(next.map_or(expiry, |n| n.min(expiry)));
        }
        next
    }

    fn resume_without_fetch(&self, ev: Event) -> Result<Command, Event> {
        // A share/export faulted on a missing in-RAM advert.
        // A RAM-only driver has no flash, so it resumes with no blob and reports the same not-available a client-pushed
        // or evicted-advert contact gets.
        match ev {
            Event::AdvertBlobFault(fault) => Ok(Command::ResumeAdvertBlob { fault, blob: None }),
            // Same for a cold-contact fault: no flash means no records, and the DM drops
            Event::ContactFault(fault) => Ok(Command::ResumeContact {
                fault,
                records: Vec::new(),
            }),
            // A command naming a flash-only contact, with none to read, runs again and reports
            // not-found.
            Event::ContactKeyFault(fault) => Ok(Command::ResumeContactKey { fault, record: None }),
            // An enumeration with no store behind it closes on what the table held
            Event::ContactsFault(fault) => {
                let offset = fault.offset;
                Ok(Command::ResumeContacts {
                    fault,
                    contacts: Vec::new(),
                    offset,
                    done: true,
                })
            }
            ev => Err(ev),
        }
    }
}
