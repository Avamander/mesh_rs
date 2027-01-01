//! Retained state: known contacts (+ cached DM secret and learned return path), text DMs awaiting
//! an ACK, and the periodic advert anchors (flood self-advert and zero-hop local advert).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::num::NonZeroU32;

use crate::types::{DedupKey, TxTag};

use super::advert::{Advert, Role};
use super::group::GroupChannel;
use super::header::Path;
use super::login::{PERM_ADMIN, PERM_ALERTS_HIGH, PERM_ALERTS_LOW, PERM_ROLE_MASK};
use super::status::LinkStats;
use crate::types::Instant;

/// Bound on the contacts table.
/// Past this cap a new contact is dropped rather than evicting one.
/// Without it, anyone can generate unlimited keypairs and flood signed adverts (each ~100B + a cached secret) to
/// allocator exhaustion, a listen-only DoS.
/// Eviction never keys on the attacker-controlled advert timestamp: a full table rejects by default, and the opt-in
/// overwrite drops the least-recently-seen by the local node's clock.
pub use crate::budget::{HOT_CONTACTS, MAX_CONTACTS};

/// Time in seconds after a DM during which a peer is pinned in the hot set, long enough for a reply to a
/// message read minutes ago and short enough that an inactive conversation frees its slot.
pub const DM_PIN_SECS: u32 = 30 * 60;

/// Converts a monotonic `Instant` in milliseconds to non-zero seconds for [`ContactInfo::last_dm_secs`] (clamping the
/// first second of uptime to `1`).
#[must_use]
pub fn monotonic_secs(now: Instant) -> NonZeroU32 {
    NonZeroU32::new(u32::try_from(now / 1000).unwrap_or(u32::MAX)).unwrap_or(NonZeroU32::MIN)
}

/// Bound on the login-session store.
/// Like the contacts table, a cap prevents an attacker generating unlimited authenticated keypairs from exhausting
/// memory on a login server.
pub const MAX_SESSIONS: usize = 100;

/// Cap on the device-lifetime client ACL (per-pubkey provisioned permissions)
pub const MAX_ACL: usize = 20;

/// Bound on a room server's post ring: the newest posts are retained for clients to sync, the
/// oldest overwritten. One ring for the whole room, not one per client.
pub const MAX_ROOM_POSTS: usize = 32;

/// Longest post text retained and pushed.
/// A pushed post's inner is `timestamp(4) | control(1) | author_prefix(4) | text`, so 9 bytes of the text budget are
/// header.
pub const MAX_POST_TEXT_LEN: usize = super::limits::MAX_TEXT_LEN - 9;

/// Consecutive unacknowledged post pushes before a silent room client is skipped until a frame
/// arrives from it, preventing one silent client from stalling the push loop.
pub const MAX_PUSH_FAILURES: u8 = 3;

/// Delay before the first room push following a post or login, allowing ACK or login reply
/// transmission to complete.
pub const PUSH_NOTIFY_DELAY_MS: Instant = 2_000;
/// Interval between the room's push rounds while posts remain to sync
pub const SYNC_PUSH_INTERVAL_MS: Instant = 1_200;
/// Settling duration (wall-clock seconds) before a post is pushed, avoiding collision with burst
/// traffic and ACKs.
pub const POST_SYNC_DELAY_SECS: u32 = 6;
/// Timeout for unacknowledged flooded post pushes before counting as failed
pub const PUSH_ACK_TIMEOUT_FLOOD_MS: Instant = 12_000;
/// Base and per-hop terms of the timeout when a post is sent DIRECT over a known path
pub const PUSH_ACK_TIMEOUT_BASE_MS: Instant = 4_000;
pub const PUSH_ACK_TIMEOUT_PER_HOP_MS: Instant = 2_000;

/// Bound on the direct-neighbour table (GET_NEIGHBOURS), capping growth from an advert flood
pub const MAX_NEIGHBOURS: usize = 50;

/// Bound on the advert-path cache (served for CMD_GET_ADVERT_PATH). Small, RAM-only
pub const MAX_ADVERT_PATHS: usize = 16;

/// Bound on raw adverts retained in RAM for contact export/re-share (LRU by last-seen).
/// The ~132 B blob cannot be reconstructed, so it is stored verbatim for only the most-recent [`MAX_ADVERT_PAYLOADS`]
/// contacts.
/// A flash-backed board pages the rest in on a fault, and a node without flash shares the others as client-pushed
/// contacts.
/// The value is per-profile ([`budget`](crate::budget)).
pub use crate::budget::MAX_ADVERT_PAYLOADS;

/// Bound on the configured group channels.
/// Channels are operator-provisioned (not learned from the air), so the cap is a sanity ceiling on memory.
pub const MAX_CHANNELS: usize = 32;

/// Bound on concurrent multipart reassemblies.
/// A fragment header contains only `(remaining, inner_type)`, with no message or sender id, so the implementation
/// tracks one reassembly per inner type.
/// A flood over the limit evicts the least-recently-updated partial, so partials cannot grow memory without bound.
pub const MAX_MULTIPART_PARTIALS: usize = 4;

/// Bound on bytes per reassembly.
/// A fragment pushing a partial past this drops it, so a runaway sequence can't grow without bound.
/// With [`MAX_MULTIPART_PARTIALS`], caps reassembly memory at a few KiB.
pub const MAX_MULTIPART_BYTES: usize = 1024;

/// Bound on the pending-ACK table (text DMs awaiting an ACK).
/// A full table leaves a new send untracked (sent once, not retransmitted) rather than evicting an in-flight message
/// whose ACK could never match.
pub const MAX_PENDING_ACKS: usize = 16;

/// Bound on each pending-request table (logins / status requests awaiting their RESPONSE).
/// A full table admits a new request by evicting the oldest entry, whose late reply then goes unmatched.
pub const MAX_PENDING_REQS: usize = 8;

/// Bound on the name-list query table: a scan queries each neighbour for both regions and
/// channels, so a wave of queries consumes two entries per peer and a second wave must not evict
/// the first.
pub const MAX_PENDING_QUERIES: usize = 2 * MAX_PENDING_REQS;

/// Maximum node-discovery replies per [`DISCOVER_REPLY_WINDOW_MS`] on a repeater, preventing a
/// discovery flood from causing zero-hop reply amplification.
pub const DISCOVER_REPLY_MAX: usize = 4;
/// Sliding window for [`DISCOVER_REPLY_MAX`] (2 minutes), in the monotonic clock's milliseconds
pub const DISCOVER_REPLY_WINDOW_MS: u64 = 120_000;

/// Maximum anonymous info replies (owner, clock, regions) per [`ANON_INFO_REPLY_WINDOW_MS`],
/// preventing ANON_REQ floods from causing airtime amplification.
pub const ANON_INFO_REPLY_MAX: usize = 4;
/// Sliding window for [`ANON_INFO_REPLY_MAX`] (3 minutes), in the monotonic clock's milliseconds
pub const ANON_INFO_REPLY_WINDOW_MS: u64 = 180_000;
/// Maximum number of time requests a clock tower responds to per [`ANON_INFO_REPLY_WINDOW_MS`],
/// tracked in a separate rate-limit window from other anonymous info queries.
pub const TIME_REPLY_MAX: usize = 16;

/// Outbound status, telemetry or binary request awaiting an async RESPONSE, stored so the reply is recognized by its
/// sender and reflected tag and correlated back to the caller's token.
#[derive(Debug)]
pub struct PendingReq {
    /// Target peer of the request (one pending request per peer and table)
    pub peer: [u8; 32],
    /// Request tag that the responder reflects as the leading 4 bytes of the reply
    pub tag: u32,
    /// Opaque correlation id echoed back in the resulting event, `None` when uncorrelated
    pub token: Option<u64>,
}

/// Login sent to a server, stored so its RESPONSE is recognized by its sender and correlated back to the caller's
/// token.
/// A login reply leads with the server's clock and does not reflect a tag.
#[derive(Debug)]
pub struct PendingLogin {
    /// Server of the login (one entry per server)
    pub peer: [u8; 32],
    /// Whether a reply was delivered, after which the entry matches only a RESPONSE with a login reply body
    pub answered: bool,
    /// Opaque correlation id echoed back in the resulting event, `None` when uncorrelated
    pub token: Option<u64>,
}

/// A path-discovery probe awaiting its PATH-wrapped RESPONSE.
/// Matched by the reflected tag and the peer, so another request's reply from the same peer cannot claim the probe.
#[derive(Debug)]
pub struct PendingDiscovery {
    /// Target peer of the probe (one pending probe per peer)
    pub peer: [u8; 32],
    /// The request tag the responder reflects as the reply's leading 4 bytes
    pub tag: [u8; 4],
    /// Opaque correlation id echoed back in the resulting event, `None` when uncorrelated
    pub token: Option<u64>,
}

/// The data an anonymous query requests from a peer
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryKind {
    /// The transport regions the peer floods for
    Regions,
    /// The public hashtag channels the peer advertises
    Channels,
    /// The peer's clock and the tier it came from
    Time,
    /// An opaque app request ([`Command::SendAnonReq`](super::Command::SendAnonReq))
    App,
}

/// An anonymous query awaiting its RESPONSE.
/// Matched by peer and the reflected tag, so a concurrent login/status reply from the same peer can't match it.
/// Stores the full key: the target may be a neighbour found by discovery with no contact entry, whose reply decrypts
/// only from this entry.
#[derive(Debug)]
pub struct PendingQuery {
    /// Target peer of the query (one pending query per peer and kind)
    pub peer: [u8; 32],
    /// The request tag the responder reflects as the reply's leading 4 bytes
    pub tag: u32,
    /// The requested data, which selects the reply's parser and event
    pub kind: QueryKind,
}

/// A node-discovery probe the local node broadcast, awaiting replies.
/// A reply is matched by its tag alone, because every selected node responds to the one probe.
/// Each matching reply within `until` is recorded as a neighbour.
/// Only one probe is outstanding at a time.
#[derive(Debug)]
pub struct PendingNodeDiscover {
    /// The echo tag included in the request, which a reply must contain to match the local node
    pub tag: [u8; 4],
    /// Monotonic deadline after which replies to this probe are ignored
    pub until: Instant,
}

/// A channel post sent by the local node, kept so a repeater's re-flood of it can be recognised and counted.
/// Keyed by the path-independent packet hash (a repeater grows the path by a hop, the hash does not move), the same key
/// the engine records at transmit.
/// Never ACKed, so a re-flood is the only delivery evidence.
#[derive(Clone, Copy, Debug)]
pub struct OwnPost {
    /// Packet hash of the post sent by the local node
    pub key: DedupKey,
    /// The caller's correlation token, so a count reaches the row the app is showing
    pub token: u64,
    /// Copies of it received so far
    pub repeats: u32,
}

/// Number of recent posts whose re-floods are counted.
/// Echoes arrive within seconds of transmission, so few slots are needed.
/// The bound is for memory, not policy.
const MAX_OWN_POSTS: usize = 8;

/// The first frame of a text, data, login, request, path discovery, trace, or PATH return send originated by the local
/// node, awaiting its transmit outcome.
#[derive(Debug, Clone, Copy)]
pub struct OwnTx {
    /// Content tag of the frame
    pub tag: TxTag,
    /// The send command's correlation token
    pub token: u64,
}

/// Number of own send frames awaiting a transmit outcome, the oldest evicted past it
pub const MAX_OWN_TX: usize = 64;

/// A text DM the local node originated awaiting an ACK, retained so the timer retransmits it until ACKed or the
/// attempts run out.
/// Each retransmit increments the attempt, which changes the control byte, ACK CRC and packet hash.
/// Every transmitted CRC is stored, and an ACK with any of them completes the message.
/// The ACK wait is anchored at real key-up: an entry starts unarmed at a fallback deadline, and the
/// driver's tagged completion ([`arm_pending_tx`](State::arm_pending_tx)) re-anchors it to
/// `key_up + timeout_ms`.
#[derive(Debug)]
pub struct PendingAck {
    /// Recipient public key (to re-derive the DM secret and re-route the retransmit)
    pub to: [u8; 32],
    /// Original message timestamp, fixed across retransmits (the same logical message)
    pub timestamp: u32,
    /// Message text (the rebuild input)
    pub text: Vec<u8>,
    /// Attempt number last transmitted (0 for the original send, bumped by each retransmit)
    pub attempt: u8,
    /// Monotonic time after which the next retransmit is due: the fallback while unarmed, the
    /// key-up anchor once scheduled.
    pub deadline: Instant,
    /// Modeled ACK wait (ms) of the latest attempt's frame, applied from that frame's key-up
    pub timeout_ms: u32,
    /// Whether `deadline` is anchored at the latest attempt's reported key-up.
    /// False while the frame is still queued (or its completion was lost), leaving the fallback in charge.
    pub armed: bool,
    /// Content tag of the latest attempt's frame (each retransmit replaces it, so a stale echo of
    /// an earlier attempt can never re-anchor the entry).
    pub tx_tag: TxTag,
    /// ACK CRCs already on the wire, one per attempt, any one resolving the message.
    /// `crcs[0]` is the attempt-0 CRC `Event::Sent` announced, the stable identity `resolve_ack` reports so correlation
    /// survives a retransmit.
    /// Retransmits only append, so index 0 never moves.
    pub crcs: Vec<[u8; 4]>,
}

/// Retransmit deadline for an attempt whose key-up is unreported: the modeled wait plus the key-up grace from build
/// time.
/// A reported key-up replaces it with the tighter `key_up + timeout_ms` anchor.
pub(crate) fn fallback_deadline(now: Instant, timeout_ms: u32) -> Instant {
    now.saturating_add(Instant::from(timeout_ms))
        .saturating_add(super::KEYUP_ANCHOR_FALLBACK_MS)
}

/// A DM from the local node already resolved by its first ACK, kept only to count further ACKs (a multi-acks
/// duplicate, a multi-path echo, a retransmit's ACK). The addressed-message sibling of [`OwnPost`].
#[derive(Debug)]
pub struct OwnDmAck {
    /// Every attempt's ACK CRC (moved wholesale from the resolved [`PendingAck`]), so any copy counts against the one
    /// message.
    /// `crcs[0]` is the announced identity a repeat-ACK outcome reports.
    pub crcs: Vec<[u8; 4]>,
    /// ACKs received so far, starting at 1 for the resolving ACK
    pub acks: u32,
}

/// Match of a received ACK against one of the local node's sends: the first confirmation, or a repeat that is only
/// counted.
/// Both hold `announced`, the CRC reported in the send's [`Event::Sent`](super::event::Event::Sent), always `crcs[0]`
/// (the attempt-0 CRC), never the wire-copy CRC, which after a retransmit may be a later attempt that no
/// consumer has received.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum AckOutcome {
    /// The first ACK for a pending send: it resolved (and stopped retransmitting) the message.
    /// `announced` is the CRC from that send's `Sent` event.
    First { announced: [u8; 4] },
    /// A further ACK for an already-resolved message. `count` is the running total (>= 2).
    /// `announced` is the CRC from the original send's `Sent` event.
    Repeat { announced: [u8; 4], count: u32 },
}

/// Number of recently-confirmed DMs that still count repeat ACKs.
/// Like [`MAX_OWN_POSTS`], the extra copies arrive within seconds of the first, so a few slots cover every count.
const MAX_OWN_DM_ACKS: usize = 8;

/// One retained room-server post: a client's text, stamped with the local node's clock for syncing.
/// `timestamp` strictly increases, since the sync cursor compares with `>` and same-second posts must not collide.
#[derive(Debug)]
pub struct RoomPost {
    /// Full public key of the client that posted, whose first 4 bytes go in the pushed frame
    pub author: [u8; 32],
    /// Local node's clock when the post was accepted: the value a client's sync cursor advances to
    pub timestamp: u32,
    /// Post text, truncated to [`MAX_POST_TEXT_LEN`]
    pub text: Vec<u8>,
}

/// A client that authenticated to the local node as a login server: its granted perms and the replay watermarks.
/// On a room server also the post-sync cursor and the in-flight push state.
#[derive(Debug, Default)]
pub struct Session {
    pub client: [u8; 32],
    pub perms: u8,
    /// Set for a login with the guest or read-only password on a repeater or sensor.
    /// Such a session is evicted before saved grants, and on a sensor it receives no location.
    pub shared_login: bool,
    /// Client-clock timestamp of its last accepted login or CLI text, the [`ReplayGate::Text`] watermark
    pub last_ts: u32,
    /// Client-clock timestamp of its last answered request, the [`ReplayGate::Req`] watermark
    pub last_req_ts: u32,
    /// Monotonic time of this client's last accepted login, request or CLI text, keying least-recently-active eviction.
    /// Distinct from `last_ts`, the client-supplied wire timestamp used only for replay gating.
    pub last_activity: Instant,
    /// Newest post timestamp (the client's clock) the local node accepted, so a retransmit isn't stored twice
    pub last_msg_ts: u32,
    /// Room sync cursor (local clock): the client already received every post at or before this
    /// timestamp. Supplied by the client at login and advanced only when it ACKs a post the local node pushed.
    pub sync_since: u32,
    /// Room post-push state for this client
    pub push: RoomPush,
    /// Monotonically wrapping attempt nonce included in each pushed post so retries produce
    /// distinct packet hashes and are not dropped by deduplication.
    pub push_attempt: u8,
    /// Telemetry subscription state for sensor and repeater clients
    pub subscription: Option<Box<super::sensor::Subscription>>,
    /// Return path for DIRECT routing to this client, used when its contact has none, see [`State::out_path`]
    pub out_path: Option<Path>,
}

impl Session {
    /// Whether this session has a standing grant: nonzero perms from a login other than a shared one
    #[must_use]
    pub fn is_standing(&self) -> bool {
        !self.shared_login && self.perms != 0
    }
}

/// Room post-push state for a client (`failures` counts consecutive unacknowledged pushes)
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum RoomPush {
    /// Ready to accept the next post push
    Idle { failures: u8 },
    /// Post push in flight awaiting `crc` until `deadline`, advancing `sync_since` to `post_ts` on
    /// ACK.
    InFlight {
        crc: [u8; 4],
        post_ts: u32,
        deadline: Instant,
        failures: u8,
    },
    /// Paused after [`MAX_PUSH_FAILURES`] consecutive timeouts until a frame from it arrives
    Paused,
}

impl Default for RoomPush {
    fn default() -> RoomPush {
        RoomPush::Idle { failures: 0 }
    }
}

/// Handling of a member's inbound plain text by a room server, decided by its timestamp
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum PostAccept {
    /// Newer than anything held from this client: retain it, and ACK it
    New,
    /// The timestamp already held (a retransmit whose ACK was lost): ACK it, don't store it twice
    Retransmit,
    /// Older than what is held (the client's clock moved back): drop it and send no reply
    Stale,
}

/// A device-lifetime ACL entry: a pubkey provisioned via `setperm` with a standing permission byte, so it
/// re-authenticates to that role with a blank password.
/// The driver persists `pubkey` and `perms`, and the replay watermarks are RAM-only.
#[derive(Debug, Default)]
pub struct AclEntry {
    pub pubkey: [u8; 32],
    pub perms: u8,
    /// Client-clock timestamp of its last accepted CLI text, the [`ReplayGate::Text`] watermark
    pub last_ts: u32,
    /// Client-clock timestamp of its last answered request, the [`ReplayGate::Req`] watermark
    pub last_req_ts: u32,
}

/// The replay watermark a client timestamp is checked against.
/// A client's session and its ACL entry each store both, so a client with only an ACL entry is gated too.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum ReplayGate {
    /// Logins and CLI texts
    Text,
    /// Requests
    Req,
}

/// An advertised location and its age.
/// `lat`/`lon` are 1e-6 degrees, and `updated_ts` is the timestamp (peer clock) of the advert that contained it, so a
/// fresh position is distinguishable from a stale one (a bare refresh never bumps it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpsLocation {
    pub lat: i32,
    pub lon: i32,
    pub updated_ts: u32,
}

fn advert_location(adv: &Advert) -> Option<GpsLocation> {
    match (adv.lat, adv.lon) {
        (Some(lat), Some(lon)) => Some(GpsLocation {
            lat,
            lon,
            updated_ts: adv.timestamp,
        }),
        _ => None,
    }
}

/// A contact display name, inlined.
/// Names are wire-bounded to the 32-byte field, so a fixed buffer holds any without a per-contact heap allocation or a
/// `Vec`'s clone churn on every advert.
pub type ContactName = heapless::Vec<u8, 32>;

/// Inline `bytes` as a [`ContactName`], truncated on a codepoint boundary.
/// The local Rename path is not wire-bounded, so an over-long name drops its last whole character, not cut
/// mid-codepoint.
#[must_use]
pub fn contact_name(bytes: &[u8]) -> ContactName {
    let mut name = ContactName::new();
    let fitted = crate::text::truncate_utf8(bytes, name.capacity());
    // extend_from_slice fails only when exceeding capacity, which truncate_utf8 has already ruled out
    let _ = name.extend_from_slice(fitted);
    name
}

/// A known peer
#[derive(Debug)]
pub struct ContactInfo {
    pub public_key: [u8; 32],
    pub name: ContactName,
    pub role: Role,
    /// Client-managed byte round-tripped through the companion contact record: LSB the favourite bit, upper bits
    /// per-contact telemetry permissions and the remote-CLI grant.
    /// Adverts never include it, so an advert refresh leaves it untouched.
    pub flags: u8,
    pub last_advert_ts: u32,
    /// Advertised location (with its age), `None` if never advertised.
    /// A locationless advert leaves it untouched, so a once-known position survives a refresh.
    /// See [`GpsLocation`].
    pub gps: Option<GpsLocation>,
    /// Local node's wall-clock time (Unix seconds) the local node last modified this contact (learned it, or updated
    /// its advert or path).
    /// From the local node's RTC, not the peer's advert timestamp, so a coherent sync cursor (`CMD_GET_CONTACTS
    /// since`): a client re-syncs only contacts whose `lastmod` exceeds its cursor.
    pub lastmod: u32,
    /// Monotonic time the local node last had contact: refreshed on a received advert and DM traffic, so an active peer
    /// that stops advertising is not evicted.
    /// Contact expiry uses this value on the local node's clock, unlike the attacker-controlled `last_advert_ts` used
    /// for replay gating.
    pub last_seen: Instant,
    /// Wall-clock timestamp (Unix seconds) of the local node's last contact with this peer, updated alongside
    /// `last_seen` and persisted across reboots (`None` until a contact with the clock set).
    /// Distinct from `lastmod`, which tracks advert content and local edits.
    pub last_active: Option<NonZeroU32>,
    /// Monotonic timestamp in seconds of the most recent DM with this peer (`None` for advert-only
    /// contacts), used to pin active conversations in RAM for [`DM_PIN_SECS`].
    pub last_dm_secs: Option<NonZeroU32>,
    /// The room resume cursor: newest SIGNED_PLAIN post timestamp received from this peer, sent in
    /// the next room login so the room resumes its push there instead of replaying its history.
    pub sync_since: u32,
    /// Cached ECDH shared secret for DMs
    pub shared_secret: Option<[u8; 32]>,
    /// Learned return path for DIRECT routing (stores its own hash size)
    pub out_path: Option<Path>,
    /// Raw ADVERT payload as last received or imported (`pubkey | ts | signature | app_data`),
    /// kept so the contact can be exported or re-shared. `None` for client-pushed records.
    pub advert_payload: Option<Vec<u8>>,
}

/// A direct-neighbour repeater, known from a zero-hop advert. RAM-only, never persisted
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Neighbour {
    pub public_key: [u8; 32],
    /// The neighbour's own advert clock
    pub advert_ts: u32,
    /// Local node's wall clock (Unix seconds) at its last advert: the eviction key and the basis for the
    /// "seconds ago" a GET_NEIGHBOURS reply reports.
    pub heard_ts: u32,
    /// Receive SNR in quarter-dB (SNR * 4), `None` when it was not measured
    pub snr_qdb: Option<i8>,
}

/// The path a contact's advert last arrived over, cached for CMD_GET_ADVERT_PATH. RAM-only
#[derive(Debug)]
pub struct AdvertPathEntry {
    pub public_key: [u8; 32],
    /// Local node's wall clock (Unix seconds) when that advert arrived: the eviction key and the reply's
    /// recv-timestamp field.
    pub recv_ts: u32,
    /// Path traversed by the advert to reach the local node (stores its own hash size)
    pub path: Path,
}

/// An in-progress multipart reassembly.
/// Fragments have a `remaining` nibble counting down to 0 on the last.
/// `next_remaining` is the value the next fragment must have to continue in order, `touch` orders partials for
/// least-recently-updated eviction.
#[derive(Debug)]
struct MultipartPartial {
    inner_type: u8,
    next_remaining: u8,
    buf: Vec<u8>,
    touch: u64,
}

/// All retained MeshCore state
#[derive(Default, Debug)]
pub struct State {
    pub contacts: Vec<ContactInfo>,
    /// Contact table and raw advert limit from the config, or `None` for the budget default, set at creation
    pub resident_contacts: Option<usize>,
    /// Running link counters answered to a GET_STATUS request (see [`LinkStats`])
    pub stats: LinkStats,
    /// Clients that authenticated to the local node as a login server (empty unless the local node runs one)
    pub sessions: Vec<Session>,
    /// Room-server posts awaiting client sync, oldest first, bounded by [`MAX_ROOM_POSTS`].
    /// Empty unless the local node runs a room.
    pub posts: Vec<RoomPost>,
    /// Local node's clock stamped on the newest post, so post timestamps strictly increase even when
    /// several posts occur within one clock second.
    last_post_ts: u32,
    /// Monotonic time the room should next consider pushing a post, or `None` when there is nothing
    /// to sync.
    /// A new post and a client login both schedule a push.
    pub next_push: Option<Instant>,
    /// Posts the room has stored since boot, reported in its status block
    pub n_posted: u16,
    /// Post pushes the room has sent to members since boot, reported in its status block
    pub n_post_push: u16,
    /// Monotonic time a sensor or repeater last checked its subscribers for a telemetry push
    pub last_sensor_read: Instant,
    /// Round-robin cursor over `sessions`: each push round polls one client, so a busy or paused
    /// member defers to the next without blocking remaining sessions.
    next_client_idx: usize,
    /// Device-lifetime client ACL: pubkeys provisioned with standing permissions via `setperm`
    pub acl: Vec<AclEntry>,
    /// Configured group channels (pre-shared keys).
    /// Index-aligned: a `None` slot is an empty/deleted channel, kept so a client's `channel_idx` does not shift across
    /// deletions.
    /// Absent rather than a placeholder key, so it can never decrypt.
    pub channels: Vec<Option<GroupChannel>>,
    /// Channel posts the local node originated, keyed by the packet hash of a re-flood of them (see
    /// [`OwnPost`]). Bounded by [`MAX_OWN_POSTS`], with the oldest evicted.
    pub own_posts: Vec<OwnPost>,
    /// Frames of tracked own sends whose transmit outcome is not yet reported, oldest first.
    /// Bounded by [`MAX_OWN_TX`], and empty unless the driver reports transmit outcomes.
    pub own_tx: Vec<OwnTx>,
    /// Text DMs the local node originated that are awaiting an ACK (see [`PendingAck`])
    pub pending_acks: Vec<PendingAck>,
    /// DMs from the local node already confirmed once, retained briefly to count repeat ACKs (see
    /// [`OwnDmAck`]). Bounded by [`MAX_OWN_DM_ACKS`], with the oldest evicted.
    pub own_dm_acks: Vec<OwnDmAck>,
    /// Outbound logins, keyed by server and retained after the first reply until logout or eviction (see
    /// [`PendingLogin`]).
    pub pending_logins: Vec<PendingLogin>,
    /// Outbound status requests awaiting their RESPONSE, keyed by peer and reflected tag (see [`PendingReq`])
    pub pending_statuses: Vec<PendingReq>,
    /// Outbound telemetry requests awaiting their RESPONSE, keyed by peer and reflected tag (see [`PendingReq`])
    pub pending_telemetry: Vec<PendingReq>,
    /// Outbound binary requests awaiting their RESPONSE, keyed by peer and reflected tag (see [`PendingReq`])
    pub pending_binary: Vec<PendingReq>,
    /// Path-discovery probes the local node sent that await their PATH return, keyed by peer and the reflected
    /// request tag (see [`PendingDiscovery`]).
    pub pending_discovery: Vec<PendingDiscovery>,
    /// Anonymous queries the local node sent that await their RESPONSE, keyed by peer and the reflected
    /// request tag (see [`PendingQuery`]).
    pub pending_queries: Vec<PendingQuery>,
    /// The node-discovery probe the local node last broadcast, if one is still outstanding (see
    /// [`PendingNodeDiscover`]).
    /// Replies with its tag are learned as neighbours until it expires.
    pub pending_node_discover: Option<PendingNodeDiscover>,
    /// Monotonic time of the local node's last self-advert (command- or timer-driven), anchoring the periodic
    /// one. Defaults to 0 so the first timer-driven advert fires one interval after start.
    pub last_self_advert: Instant,
    /// Monotonic time of the local node's last zero-hop local advert.
    /// Anchors the periodic local-advert timer (run by Repeater/Room/Sensor), defaulting to 0 so the first fires one
    /// interval after start.
    pub last_local_advert: Instant,
    /// Wall-clock (Unix seconds) the local node last published discovery info, stamped on each self-advert, `0` until
    /// the first.
    /// A request with `since > this` is not processed.
    /// Divergence: the reference stamps it on config changes.
    /// This implementation uses the last self-advert time, when the local node's info goes on the air.
    pub discovery_mod_ts: u32,
    /// Monotonic times of the local node's recent node-discovery replies, for rate limiting (see
    /// [`State::allow_discover_reply`]), bounded by [`DISCOVER_REPLY_MAX`].
    discover_reply_times: Vec<Instant>,
    /// Monotonic times of the local node's recent anon-info replies, for rate limiting (see
    /// [`State::allow_anon_info_reply`]), bounded by [`ANON_INFO_REPLY_MAX`].
    anon_info_reply_times: Vec<Instant>,
    /// Monotonic times of the local node's recent time replies, for rate limiting (see
    /// [`State::allow_time_reply`]), bounded by [`TIME_REPLY_MAX`] and claimed at that cap at boot.
    pub(super) time_reply_times: Vec<Instant>,
    /// Direct-neighbour repeaters known from zero-hop adverts, bounded by [`MAX_NEIGHBOURS`].
    /// The list is stored in RAM only and is returned in response to a GET_NEIGHBOURS request.
    neighbours: Vec<Neighbour>,
    /// Recent advert-arrival paths, bounded by [`MAX_ADVERT_PATHS`].
    /// The list is stored in RAM only and is returned in response to CMD_GET_ADVERT_PATH.
    advert_paths: Vec<AdvertPathEntry>,
    /// In-progress multipart reassemblies, bounded by [`MAX_MULTIPART_PARTIALS`]
    partials: Vec<MultipartPartial>,
    /// Local telemetry readings older than the current one in `Config::self_telemetry`, which
    /// together serve GET_AVG_MIN_MAX.
    pub(super) telemetry_history: super::response::TelemetryHistory,
    /// Monotonic counter stamped onto a partial each time it is touched, for oldest-first eviction
    multipart_touch: u64,
}

/// Handling of a new contact when the contact table is full
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhenFull {
    /// Keep every resident, so the newcomer is rejected
    Reject,
    /// Evict the least recently seen non-favourite, rejecting when every slot holds a favourite
    TakeStranger,
    /// Evict the least recently seen non-favourite, or a favourite when every other slot is in an active conversation
    TakeAny,
}

/// Outcome of [`State::upsert_advert`]: whether the contact was updated, added, took a reclaimed
/// slot, or was dropped because the table was full.
#[derive(Debug)]
pub enum AdvertStore {
    /// An existing contact was updated in place
    Updated,
    /// A new contact was added into free space
    Added,
    /// A new contact took the least-recently-seen one's slot, and `evicted` is the entry that held
    /// it, returned whole so a caller can report the full record rather than only its key.
    Overwrote { evicted: Box<ContactInfo> },
    /// The table was full and [`WhenFull`] allowed no eviction, so the new contact was dropped
    Full,
}

/// Result of storing a client-pushed contact record
#[derive(Debug)]
pub enum ContactPush {
    /// The record was stored, and `evicted` is the entry whose slot it took if the table was full
    Stored { evicted: Option<Box<ContactInfo>> },
    /// The table was full and [`WhenFull`] allowed no eviction, so nothing is stored
    Full,
}

impl AdvertStore {
    /// True unless the advert was dropped for a full table
    #[must_use]
    pub fn is_stored(&self) -> bool {
        !matches!(self, AdvertStore::Full)
    }
}

impl State {
    /// Number of contacts the table holds before an add evicts or is refused
    #[must_use]
    pub fn contact_cap(&self) -> usize {
        self.resident_contacts.unwrap_or(HOT_CONTACTS)
    }

    /// Number of contacts whose raw advert is kept
    #[must_use]
    pub fn advert_payload_cap(&self) -> usize {
        self.resident_contacts.unwrap_or(MAX_ADVERT_PAYLOADS)
    }

    /// Record a channel post the local node just sent, so a repeater's re-flood of it can be counted against
    /// it.
    /// The oldest entry is evicted first, since a post's echoes arrive within seconds and an
    /// old entry matches none.
    pub fn note_own_post(&mut self, key: DedupKey, token: u64) {
        if self.own_posts.len() >= MAX_OWN_POSTS {
            self.own_posts.remove(0);
        }
        self.own_posts.push(OwnPost { key, token, repeats: 0 });
    }

    /// The packet hash of the newest channel post sent with `token`
    #[must_use]
    pub fn own_post_key(&self, token: u64) -> Option<DedupKey> {
        self.own_posts.iter().rev().find(|p| p.token == token).map(|p| p.key)
    }

    /// Count a received copy of one of the local node's posts, if `key` is one.
    /// Returns the post's token and its running count, for the caller to report.
    pub fn note_own_post_repeat(&mut self, key: DedupKey) -> Option<(u64, u32)> {
        let post = self.own_posts.iter_mut().find(|p| p.key == key)?;
        post.repeats = post.repeats.saturating_add(1);
        Some((post.token, post.repeats))
    }

    /// Insert or update a contact from a verified advert, caching `shared` if given.
    /// `lastmod` (the local node's wall clock) stamps the contact so sync tracks the local node's modification time.
    /// An existing contact updates, and a new one takes free space or the slot `when_full` reclaims, or is dropped
    /// ([`AdvertStore::Full`]) when there is none.
    /// The caller passes [`WhenFull::TakeAny`] where flash holds the rest, so only the slot is lost and not the
    /// contact.
    ///
    /// `existing_idx` is the contact's index if known (from a prior [`contact_index`]), to skip a
    /// scan. `None` looks it up here.
    ///
    /// [`contact_index`]: Self::contact_index
    #[must_use]
    pub fn upsert_advert(
        &mut self,
        existing_idx: Option<usize>,
        adv: &Advert,
        shared: Option<[u8; 32]>,
        now: Instant,
        lastmod: u32,
        when_full: WhenFull,
    ) -> AdvertStore {
        let store = if let Some(c) = existing_idx.map(|i| &mut self.contacts[i]) {
            c.name = contact_name(&adv.name);
            c.role = adv.role();
            // Only an advert with a location updates it, keeping a prior position and its age
            if let Some(gps) = advert_location(adv) {
                c.gps = Some(gps);
            }
            c.last_advert_ts = adv.timestamp;
            c.lastmod = lastmod;
            c.last_seen = now;
            // A received advert is both the modification and the contact, so one stamp serves both
            c.last_active = NonZeroU32::new(lastmod);
            c.advert_payload = Some(adv.serialize());
            if shared.is_some() {
                c.shared_secret = shared;
            }
            AdvertStore::Updated
        } else if self.contacts.len() < self.contact_cap() {
            self.contacts.push(ContactInfo {
                public_key: adv.public_key,
                name: contact_name(&adv.name),
                role: adv.role(),
                flags: 0,
                last_advert_ts: adv.timestamp,
                gps: advert_location(adv),
                lastmod,
                last_seen: now,
                last_active: NonZeroU32::new(lastmod),
                // An advert is not an exchange, so a newcomer is unpinned until we DM them
                last_dm_secs: None,
                sync_since: 0,
                shared_secret: shared,
                out_path: None,
                advert_payload: Some(adv.serialize()),
            });
            AdvertStore::Added
        } else {
            // Table full: reclaim a slot by the local node's clock, never the attacker-controlled advert
            // timestamp, so a newcomer is not lost while pinned contacts are kept.
            let Some(idx) = self.evict_candidate(now, when_full) else {
                return AdvertStore::Full;
            };
            let entry = ContactInfo {
                public_key: adv.public_key,
                name: contact_name(&adv.name),
                role: adv.role(),
                flags: 0,
                last_advert_ts: adv.timestamp,
                gps: advert_location(adv),
                lastmod,
                last_seen: now,
                last_active: NonZeroU32::new(lastmod),
                // An advert is not an exchange, so a newcomer is unpinned until we DM them
                last_dm_secs: None,
                sync_since: 0,
                shared_secret: shared,
                out_path: None,
                advert_payload: Some(adv.serialize()),
            };
            AdvertStore::Overwrote {
                evicted: Box::new(core::mem::replace(&mut self.contacts[idx], entry)),
            }
        };
        self.enforce_advert_payload_cap();
        store
    }

    /// Keep at most [`State::advert_payload_cap`] contacts' raw adverts: over the count, the least-recently-seen
    /// holder's blob is dropped.
    /// Called after each stored advert, so it clears at most one.
    fn enforce_advert_payload_cap(&mut self) {
        if self.contacts.iter().filter(|c| c.advert_payload.is_some()).count() <= self.advert_payload_cap() {
            return;
        }
        if let Some(idx) = self
            .contacts
            .iter()
            .enumerate()
            .filter(|(_, c)| c.advert_payload.is_some())
            .min_by_key(|(_, c)| c.last_seen)
            .map(|(i, _)| i)
        {
            self.contacts[idx].advert_payload = None;
        }
    }

    /// The slot to reclaim when the table is full, or `None` when `when_full` allows none.
    /// The slot is the least-recently-seen contact, and of two seen at the same time the one with the longer route
    /// (a contact without a route counts as farthest).
    /// A peer DMed within [`DM_PIN_SECS`] is evicted only when every other candidate was also DMed within it, so
    /// high-volume advert traffic cannot evict an active conversation.
    /// A favourite is a candidate only under [`WhenFull::TakeAny`], ranked after the non-favourites but before a peer
    /// in an active conversation, whose reply decrypts only from a resident contact.
    #[must_use]
    fn evict_candidate(&self, now: Instant, when_full: WhenFull) -> Option<usize> {
        let least = |favourites: bool| {
            self.contacts
                .iter()
                .enumerate()
                .filter(|(_, c)| favourites || c.flags & 1 == 0)
                .min_by_key(|(_, c)| {
                    let distance = c.out_path.as_ref().map_or(usize::MAX, |p| p.hops().len());
                    let in_conversation = c
                        .last_dm_secs
                        .is_some_and(|dm| monotonic_secs(now).get().saturating_sub(dm.get()) < DM_PIN_SECS);
                    (
                        in_conversation,
                        c.flags & 1 != 0,
                        c.last_seen,
                        core::cmp::Reverse(distance),
                    )
                })
                .map(|(i, _)| i)
        };
        match when_full {
            WhenFull::Reject => None,
            WhenFull::TakeStranger => least(false),
            WhenFull::TakeAny => least(true),
        }
    }

    /// Insert or update a contact from a client-pushed record (no advert, so no crypto or blob).
    /// An existing contact updates in place, keeping its secret and stored advert.
    /// A new one takes free space or the slot `when_full` reclaims, or is rejected ([`ContactPush::Full`]) when there
    /// is none.
    /// `last_seen`/`last_active` set its LRU position, and a local-edit push passes the current values to leave it
    /// unchanged.
    #[expect(
        clippy::too_many_arguments,
        reason = "the fields of one wire contact record, arriving together"
    )]
    pub fn upsert_contact_record(
        &mut self,
        public_key: [u8; 32],
        role: Role,
        flags: u8,
        name: &[u8],
        out_path: Option<Path>,
        gps: Option<GpsLocation>,
        last_advert_ts: u32,
        lastmod: u32,
        last_seen: Instant,
        last_active: Option<NonZeroU32>,
        when_full: WhenFull,
    ) -> ContactPush {
        // The record's route replaces the session path, including a record without a route
        if let Some(s) = self.session_mut(&public_key) {
            s.out_path = None;
        }
        if let Some(c) = self.contacts.iter_mut().find(|c| c.public_key == public_key) {
            c.name = contact_name(name);
            c.role = role;
            c.flags = flags;
            c.last_advert_ts = last_advert_ts;
            c.out_path = out_path;
            // Only a pushed record with a location updates it, preserving any existing one
            if let Some(gps) = gps {
                c.gps = Some(gps);
            }
            c.lastmod = lastmod;
            c.last_seen = last_seen;
            c.last_active = last_active;
            return ContactPush::Stored { evicted: None };
        }
        // A full table applies the same eviction as the advert path, so a pushed add replaces a
        // stale non-favourite.
        let slot = if self.contacts.len() < self.contact_cap() {
            None
        // The push's own `last_seen` is on this boot's clock, which the DM pin compares against.
        // A replayed record has its mapped stamp, and no peer is DM-pinned after a reboot.
        } else if let Some(idx) = self.evict_candidate(last_seen, when_full) {
            Some(idx)
        } else {
            return ContactPush::Full;
        };
        let entry = ContactInfo {
            public_key,
            name: contact_name(name),
            role,
            flags,
            last_advert_ts,
            gps,
            lastmod,
            last_seen,
            last_active,
            // A pushed record is a client's address book, not a conversation
            last_dm_secs: None,
            sync_since: 0,
            shared_secret: None,
            out_path,
            advert_payload: None,
        };
        match slot {
            Some(idx) => ContactPush::Stored {
                evicted: Some(Box::new(core::mem::replace(&mut self.contacts[idx], entry))),
            },
            None => {
                self.contacts.push(entry);
                ContactPush::Stored { evicted: None }
            }
        }
    }

    pub fn remove_contact(&mut self, public_key: &[u8; 32]) -> bool {
        if let Some(i) = self.contacts.iter().position(|c| &c.public_key == public_key) {
            self.contacts.remove(i);
            true
        } else {
            false
        }
    }

    /// Record a text DM awaiting an ACK.
    /// `attempt` is the retry number just transmitted, `crc` that transmission's ACK CRC, `timeout_ms` its modeled
    /// wait, `tx_tag` its content tag.
    /// The entry starts unarmed at the [`fallback_deadline`], and the tagged key-up report
    /// ([`arm_pending_tx`](Self::arm_pending_tx)) re-anchors it to `key_up + timeout_ms`.
    /// Returns `false` when the table is full ([`MAX_PENDING_ACKS`]), leaving the send untracked rather than dropping
    /// an in-flight one.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "the flat fields of one just-transmitted send, arriving together"
    )]
    pub fn track_pending_ack(
        &mut self,
        to: [u8; 32],
        timestamp: u32,
        text: Vec<u8>,
        attempt: u8,
        crc: [u8; 4],
        timeout_ms: u32,
        tx_tag: TxTag,
        now: Instant,
    ) -> bool {
        if self.pending_acks.len() >= MAX_PENDING_ACKS {
            return false;
        }
        self.pending_acks.push(PendingAck {
            to,
            timestamp,
            text,
            attempt,
            deadline: fallback_deadline(now, timeout_ms),
            timeout_ms,
            armed: false,
            tx_tag,
            crcs: alloc::vec![crc],
        });
        true
    }

    /// Arm the unarmed pending DM whose latest attempt just keyed up (`tag` matches its stored
    /// content tag): the deadline becomes `key_up + timeout_ms`, the modeled wait measured from air
    /// time.
    /// An already-armed entry or unknown tag arms nothing, since a retransmit replaced the
    /// earlier tag.
    pub fn arm_pending_tx(&mut self, tag: TxTag, key_up: Instant) {
        if let Some(e) = self.pending_acks.iter_mut().find(|e| !e.armed && e.tx_tag == tag) {
            e.deadline = key_up.saturating_add(Instant::from(e.timeout_ms));
            e.armed = true;
        }
    }

    /// Record the frame with `tag` of the own send with `token`, evicting the oldest past [`MAX_OWN_TX`]
    pub fn track_own_tx(&mut self, tag: TxTag, token: u64) {
        if self.own_tx.len() >= MAX_OWN_TX {
            self.own_tx.remove(0);
        }
        self.own_tx.push(OwnTx { tag, token });
    }

    /// Remove and return the token of the own send whose frame has `tag`
    pub fn take_own_tx(&mut self, tag: TxTag) -> Option<u64> {
        let i = self.own_tx.iter().position(|e| e.tag == tag)?;
        Some(self.own_tx.remove(i).token)
    }

    /// Remove the unarmed pending DM whose latest attempt has `tag`, so a frame that never keyed up is not
    /// retransmitted.
    pub fn drop_pending_tx(&mut self, tag: TxTag) {
        self.pending_acks.retain(|e| e.armed || e.tx_tag != tag);
    }

    /// Match a received ACK against the local node's sends.
    /// The first ACK for a pending DM resolves it (stopping retransmits) and moves its CRCs to
    /// [`own_dm_acks`](Self::own_dm_acks) so later copies count.
    /// A further ACK only bumps that count.
    /// `None` if the CRC matches no send.
    /// The outcome's `announced` CRC always identifies the message: `crcs[0]` of the matched entry (what `Sent`
    /// announced), not the wire copy, so it is the same across a retransmit chain.
    pub fn resolve_ack(&mut self, crc: &[u8; 4]) -> Option<AckOutcome> {
        if let Some(i) = self.pending_acks.iter().position(|e| e.crcs.contains(crc)) {
            let resolved = self.pending_acks.remove(i);
            // The identity CRC is the attempt-0 one Sent announced, falling back to the wire copy
            // if empty.
            let announced = resolved.crcs.first().copied().unwrap_or(*crc);
            if self.own_dm_acks.len() >= MAX_OWN_DM_ACKS {
                self.own_dm_acks.remove(0);
            }
            self.own_dm_acks.push(OwnDmAck {
                crcs: resolved.crcs,
                acks: 1,
            });
            return Some(AckOutcome::First { announced });
        }
        // Already confirmed: a duplicate ACK we only count.
        // `crcs[0]` is still the announced identity.
        if let Some(e) = self.own_dm_acks.iter_mut().find(|e| e.crcs.contains(crc)) {
            e.acks = e.acks.saturating_add(1);
            let announced = e.crcs.first().copied().unwrap_or(*crc);
            return Some(AckOutcome::Repeat {
                announced,
                count: e.acks,
            });
        }
        None
    }

    /// All contacts whose public key starts with `prefix` (the 1-byte DM src hash collides, so the
    /// MAC disambiguates on decrypt). Mutable so a freshly-derived DM secret can be cached back.
    pub fn contacts_by_hash_prefix_mut<'a>(
        &'a mut self,
        prefix: &'a [u8],
    ) -> impl Iterator<Item = &'a mut ContactInfo> {
        self.contacts
            .iter_mut()
            .filter(move |c| c.public_key.starts_with(prefix))
    }

    /// Heap bytes the contact table holds beyond its fixed slots: each contact's stored advert and
    /// route hops. The census figure on top of `contacts.capacity() * size_of::<ContactInfo>()`.
    #[must_use]
    pub fn contact_heap_bytes(&self) -> usize {
        self.contacts
            .iter()
            .map(|c| c.advert_payload.as_ref().map_or(0, Vec::len) + c.out_path.as_ref().map_or(0, |p| p.hops().len()))
            .sum()
    }

    #[must_use]
    pub fn contact(&self, public_key: &[u8; 32]) -> Option<&ContactInfo> {
        self.contacts.iter().find(|c| &c.public_key == public_key)
    }

    /// Index of a contact by pubkey, for a caller making several lookups on one packet to scan once
    /// (e.g. `learn_advert` reusing it across the replay/secret/upsert checks).
    pub fn contact_index(&self, public_key: &[u8; 32]) -> Option<usize> {
        self.contacts.iter().position(|c| &c.public_key == public_key)
    }

    /// Record a direct neighbour (a received zero-hop repeater advert): refresh the existing entry,
    /// else take a free slot, else evict the one with the oldest advert when the table is full.
    pub fn upsert_neighbour(&mut self, public_key: [u8; 32], advert_ts: u32, heard_ts: u32, snr_qdb: Option<i8>) {
        let entry = Neighbour {
            public_key,
            advert_ts,
            heard_ts,
            snr_qdb,
        };
        if let Some(n) = self.neighbours.iter_mut().find(|n| n.public_key == public_key) {
            *n = entry;
        } else if self.neighbours.len() < MAX_NEIGHBOURS {
            self.neighbours.push(entry);
        } else if let Some(oldest) = self.neighbours.iter_mut().min_by_key(|n| n.heard_ts) {
            *oldest = entry;
        }
    }

    /// The direct-neighbour table (unordered), as a GET_NEIGHBOURS reply sorts its own snapshot
    #[must_use]
    pub fn neighbours(&self) -> &[Neighbour] {
        &self.neighbours
    }

    /// Drop every neighbour whose public key starts with `prefix` (`neighbor.remove`), returning
    /// how many were removed.
    pub fn remove_neighbour_prefix(&mut self, prefix: &[u8]) -> usize {
        let before = self.neighbours.len();
        self.neighbours.retain(|n| !n.public_key[..].starts_with(prefix));
        before - self.neighbours.len()
    }

    /// True if `key` is a direct neighbour (known from a zero-hop advert), so the local node can reply to it
    /// zero-hop DIRECT instead of flooding.
    #[must_use]
    pub fn is_neighbour(&self, key: &[u8; 32]) -> bool {
        self.neighbours.iter().any(|n| &n.public_key == key)
    }

    /// Cache the path a contact's advert arrived over: refresh the existing entry, else take a free
    /// slot, else evict the entry with the oldest recv timestamp.
    pub fn upsert_advert_path(&mut self, public_key: [u8; 32], path: Path, recv_ts: u32) {
        if let Some(e) = self.advert_paths.iter_mut().find(|e| e.public_key == public_key) {
            e.path = path;
            e.recv_ts = recv_ts;
        } else {
            let entry = AdvertPathEntry {
                public_key,
                recv_ts,
                path,
            };
            if self.advert_paths.len() < MAX_ADVERT_PATHS {
                self.advert_paths.push(entry);
            } else if let Some(oldest) = self.advert_paths.iter_mut().min_by_key(|e| e.recv_ts) {
                *oldest = entry;
            }
        }
    }

    #[must_use]
    pub fn advert_path(&self, public_key: &[u8; 32]) -> Option<&AdvertPathEntry> {
        self.advert_paths.iter().find(|e| &e.public_key == public_key)
    }

    /// Contact whose public key starts with `prefix` (first match), the node-global resolution the
    /// companion wire relies on: a client addresses contacts by a 6-byte pubkey prefix.
    #[must_use]
    pub fn contact_by_prefix(&self, prefix: &[u8]) -> Option<&ContactInfo> {
        self.contacts.iter().find(|c| c.public_key.starts_with(prefix))
    }

    /// Set or clear the `bits` of the client-managed flags byte on the first contact whose public key starts with
    /// `prefix`, stamping `lastmod` since the record changed.
    /// `None` when no contact matches.
    pub fn set_contact_flag(&mut self, prefix: &[u8], bits: u8, on: bool, lastmod: u32) -> Option<&ContactInfo> {
        let c = self.contacts.iter_mut().find(|c| c.public_key.starts_with(prefix))?;
        if on {
            c.flags |= bits;
        } else {
            c.flags &= !bits;
        }
        c.lastmod = lastmod;
        Some(&*c)
    }

    /// Cached return path for DIRECT routing to `peer`: its contact's path, else its session's
    #[must_use]
    pub fn out_path(&self, peer: &[u8; 32]) -> Option<&Path> {
        self.contact(peer).and_then(|c| c.out_path.as_ref()).or_else(|| {
            self.sessions
                .iter()
                .find(|s| &s.client == peer)
                .and_then(|s| s.out_path.as_ref())
        })
    }

    /// Cache a learned return path for DIRECT routing to `peer` on its contact, or on its session without a contact.
    /// Returns whether a contact was updated, which also stamps its `lastmod` (the local node's wall clock).
    /// No-op if the peer is unknown.
    pub fn set_out_path(&mut self, peer: &[u8; 32], path: Path, lastmod: u32) -> bool {
        let contact = self.contacts.iter_mut().find(|c| &c.public_key == peer);
        let session = self.sessions.iter_mut().find(|s| &s.client == peer);
        if let Some(c) = contact {
            c.out_path = Some(path);
            c.lastmod = lastmod;
            // Drop the session's older path, which would be used again after the contact is evicted
            if let Some(s) = session {
                s.out_path = None;
            }
            return true;
        }
        if let Some(s) = session {
            s.out_path = Some(path);
        }
        false
    }

    /// Clear the cached return path to `peer` (e.g. after DIRECT retransmits received no ACK), so the next DM floods
    /// and learns it again.
    /// Stamps the contact's `lastmod` if it had a path.
    /// No-op if the peer is unknown or has no cached path.
    pub fn reset_out_path(&mut self, peer: &[u8; 32], lastmod: u32) {
        if let Some(s) = self.session_mut(peer) {
            s.out_path = None;
        }
        if let Some(c) = self.contacts.iter_mut().find(|c| &c.public_key == peer)
            && c.out_path.is_some()
        {
            c.out_path = None;
            c.lastmod = lastmod;
        }
    }

    /// Refresh a contact's activity so DM traffic keeps a non-advertising peer from expiring: `now` for the expiry
    /// clock, `unix_now` for the stamp persisted across reboots.
    /// No-op if the peer is unknown.
    pub fn touch_contact(&mut self, peer: &[u8; 32], now: Instant, unix_now: u32) {
        if let Some(c) = self.contacts.iter_mut().find(|c| &c.public_key == peer) {
            c.last_seen = now;
            c.last_active = NonZeroU32::new(unix_now);
            // Every caller is a DM exchange, which pins the peer resident
            c.last_dm_secs = Some(monotonic_secs(now));
        }
    }

    /// Stamp a contact's `lastmod` (the local node's wall clock) so the change re-surfaces on the next incremental sync
    /// (`GetContacts` filters on `lastmod` past the cursor).
    /// No-op if the peer is unknown.
    pub fn stamp_lastmod(&mut self, peer: &[u8; 32], lastmod: u32) {
        if let Some(c) = self.contacts.iter_mut().find(|c| &c.public_key == peer) {
            c.lastmod = lastmod;
        }
    }

    /// Advance a peer's room resume cursor to a pushed post's timestamp.
    /// Forward-only, so a re-pushed post never rewinds a cursor a later post already advanced.
    /// No-op if the peer is unknown.
    pub fn advance_sync_since(&mut self, peer: &[u8; 32], timestamp: u32) {
        if let Some(c) = self.contacts.iter_mut().find(|c| &c.public_key == peer)
            && timestamp > c.sync_since
        {
            c.sync_since = timestamp;
        }
    }

    /// Whether [`upsert_session`](Self::upsert_session) would accept a login for `client` at `timestamp`: a
    /// timestamp above the client's [`ReplayGate::Text`] watermark, and any timestamp for a client without one.
    /// Read-only, so a caller can reject a replay before changing state for a login not yet committed.
    #[must_use]
    pub fn session_accepts(&self, client: &[u8; 32], timestamp: u32) -> bool {
        // Strictly increasing, else a replay. A new client is admitted by evicting when full
        self.replay_watermark(client, ReplayGate::Text)
            .is_none_or(|last| timestamp > last)
    }

    /// `client`'s `gate` watermark, the larger of its session's and its ACL entry's.
    /// `None` for a client with neither.
    #[must_use]
    pub fn replay_watermark(&self, client: &[u8; 32], gate: ReplayGate) -> Option<u32> {
        let pick = |text: u32, req: u32| if gate == ReplayGate::Text { text } else { req };
        let session = self.sessions.iter().find(|s| &s.client == client);
        let entry = self.acl.iter().find(|e| &e.pubkey == client);
        session
            .map(|s| pick(s.last_ts, s.last_req_ts))
            .max(entry.map(|e| pick(e.last_ts, e.last_req_ts)))
    }

    /// Set `client`'s `gate` watermark to an accepted `timestamp` in its session and its ACL entry, and stamp `now` as
    /// the session's activity.
    pub fn stamp_replay(&mut self, client: &[u8; 32], gate: ReplayGate, timestamp: u32, now: Instant) {
        let text = gate == ReplayGate::Text;
        if let Some(s) = self.sessions.iter_mut().find(|s| &s.client == client) {
            *(if text { &mut s.last_ts } else { &mut s.last_req_ts }) = timestamp;
            s.last_activity = now;
        }
        if let Some(e) = self.acl.iter_mut().find(|e| &e.pubkey == client) {
            *(if text { &mut e.last_ts } else { &mut e.last_req_ts }) = timestamp;
        }
    }

    /// Record a successful login for `client` that is not a shared login, see [`upsert_login`](Self::upsert_login)
    #[must_use]
    pub fn upsert_session(&mut self, client: &[u8; 32], perms: u8, timestamp: u32, now: Instant) -> bool {
        self.upsert_login(client, perms, false, timestamp, now)
    }

    /// Record a successful login for `client`, granting `perms` with the `shared` flag and stamping `now`.
    /// Returns `false` (the caller sends no reply) on a replayed timestamp, see
    /// [`session_accepts`](Self::session_accepts), and when a full table has no session this login may evict, see
    /// [`session_admits`](Self::session_admits).
    /// Eviction keys on the local node's clock, never the wire timestamp.
    #[must_use]
    pub fn upsert_login(&mut self, client: &[u8; 32], perms: u8, shared: bool, timestamp: u32, now: Instant) -> bool {
        if !self.session_accepts(client, timestamp) {
            return false;
        }
        if let Some(s) = self.sessions.iter_mut().find(|s| &s.client == client) {
            s.perms = perms;
            s.shared_login = shared;
            s.last_ts = timestamp;
            s.last_activity = now;
            return true;
        }
        if self.sessions.len() >= MAX_SESSIONS {
            let Some(i) = self.session_victim(shared) else {
                return false;
            };
            self.sessions.remove(i);
        }
        self.sessions.push(Session {
            client: *client,
            perms,
            shared_login: shared,
            last_ts: timestamp,
            last_activity: now,
            ..Session::default()
        });
        true
    }

    /// Whether a login for `client` finds a session slot: its own session, a free slot, or a session it may evict
    #[must_use]
    pub fn session_admits(&self, client: &[u8; 32], shared: bool) -> bool {
        self.sessions.len() < MAX_SESSIONS
            || self.sessions.iter().any(|s| &s.client == client)
            || self.session_victim(shared).is_some()
    }

    /// The session a new login evicts from a full table.
    /// Admins are spared, and the least-recently-active session without a standing grant goes first, so
    /// throwaway-keypair holders cannot lock new clients out.
    /// A shared login evicts nothing else, while any other login falls back to the least-recently-active non-admin.
    fn session_victim(&self, shared: bool) -> Option<usize> {
        let lru = |standing_too: bool| {
            self.sessions
                .iter()
                .enumerate()
                .filter(|(_, s)| s.perms & PERM_ROLE_MASK != PERM_ADMIN && (standing_too || !s.is_standing()))
                .min_by_key(|(_, s)| s.last_activity)
                .map(|(i, _)| i)
        };
        if shared {
            return lru(false);
        }
        // Divergence: an all-admin table evicts its least-recently-active admin, where upstream refuses the login
        lru(false).or_else(|| lru(true)).or_else(|| {
            self.sessions
                .iter()
                .enumerate()
                .min_by_key(|(_, s)| s.last_activity)
                .map(|(i, _)| i)
        })
    }

    /// The grant for a guest or read-only password login of `client` on a repeater or sensor, as `(perms, shared)`.
    /// A client with a standing grant (a non-shared session with nonzero perms, or an ACL entry) logs in with that
    /// grant as a non-shared login, and any other client receives `perms` as a shared login.
    #[must_use]
    pub fn shared_login_grant(&self, client: &[u8; 32], perms: u8) -> (u8, bool) {
        self.sessions
            .iter()
            .find(|s| &s.client == client && s.is_standing())
            .map(|s| s.perms)
            .or_else(|| self.acl_perms(client).filter(|&p| p != 0))
            .map_or((perms, true), |standing| (standing, false))
    }

    /// Whether `client` has a session from a guest or read-only password login on a repeater or sensor
    #[must_use]
    pub fn is_shared_login(&self, client: &[u8; 32]) -> bool {
        self.sessions.iter().any(|s| &s.client == client && s.shared_login)
    }

    // Record an outbound request awaiting a RESPONSE: one pending entry per peer (a re-send
    // replaces the tag and token). A full table evicts its oldest entry to admit the new request.
    fn track_pending_req(table: &mut Vec<PendingReq>, peer: [u8; 32], tag: u32, token: Option<u64>) {
        if let Some(e) = table.iter_mut().find(|e| e.peer == peer) {
            e.tag = tag;
            e.token = token;
            return;
        }
        if table.len() >= MAX_PENDING_REQS {
            table.remove(0); // evict the oldest pending request
        }
        table.push(PendingReq { peer, tag, token });
    }

    // Resolve (remove) the pending request to `peer`, returning its correlation token.
    // With `tag`, only a request with that tag matches.
    fn take_pending_req(table: &mut Vec<PendingReq>, peer: &[u8; 32], tag: Option<u32>) -> Option<Option<u64>> {
        let i = table
            .iter()
            .position(|e| &e.peer == peer && tag.is_none_or(|tag| e.tag == tag))?;
        Some(table.remove(i).token)
    }

    /// Record a login sent to `peer` so its RESPONSE is parsed as a login reply and correlated back to `token`.
    /// Stores one entry per peer at the newest position.
    /// A full table evicts its oldest answered entry, or its oldest entry when every login awaits its first reply.
    pub fn track_pending_login(&mut self, peer: [u8; 32], token: Option<u64>) {
        self.pending_logins.retain(|e| e.peer != peer);
        if self.pending_logins.len() >= MAX_PENDING_REQS {
            let evict = self.pending_logins.iter().position(|e| e.answered).unwrap_or(0);
            self.pending_logins.remove(evict);
        }
        self.pending_logins.push(PendingLogin {
            peer,
            answered: false,
            token,
        });
    }

    /// Remove the login entry for `peer` on logout, returning the correlation token if one was stored
    pub fn take_pending_login(&mut self, peer: &[u8; 32]) -> Option<Option<u64>> {
        let i = self.pending_logins.iter().position(|e| &e.peer == peer)?;
        Some(self.pending_logins.remove(i).token)
    }

    /// Return the correlation token for a login to `peer` on receipt of a RESPONSE, and mark the login as replied.
    /// An unreplied login matches any RESPONSE, while a replied login matches only when `is_login_reply` is true.
    pub fn claim_login_reply(&mut self, peer: &[u8; 32], is_login_reply: bool) -> Option<Option<u64>> {
        let e = self.pending_logins.iter_mut().find(|e| &e.peer == peer)?;
        if e.answered && !is_login_reply {
            return None;
        }
        e.answered = true;
        Some(e.token)
    }

    /// Whether a login to `peer` is awaiting its first reply
    #[must_use]
    pub fn has_pending_login(&self, peer: &[u8; 32]) -> bool {
        self.pending_logins.iter().any(|e| &e.peer == peer && !e.answered)
    }

    /// Record a status request with `tag` sent to `peer` so its RESPONSE is correlated back to `token`.
    /// Stores one pending request per peer, evicting the oldest entry when the table is full.
    pub fn track_pending_status(&mut self, peer: [u8; 32], tag: u32, token: Option<u64>) {
        Self::track_pending_req(&mut self.pending_statuses, peer, tag, token);
    }

    /// Resolve the pending status request to `peer`, returning the correlation token if one was pending.
    /// With `tag`, only a request with that tag is resolved.
    pub fn take_pending_status(&mut self, peer: &[u8; 32], tag: Option<u32>) -> Option<Option<u64>> {
        Self::take_pending_req(&mut self.pending_statuses, peer, tag)
    }

    #[must_use]
    pub fn has_pending_status(&self, peer: &[u8; 32]) -> bool {
        self.pending_statuses.iter().any(|e| &e.peer == peer)
    }

    /// Record a telemetry request with `tag` sent to `peer`, like [`track_pending_status`](Self::track_pending_status)
    pub fn track_pending_telemetry(&mut self, peer: [u8; 32], tag: u32, token: Option<u64>) {
        Self::track_pending_req(&mut self.pending_telemetry, peer, tag, token);
    }

    /// Resolve the pending telemetry request with `tag` to `peer`, returning the correlation token if one was
    /// pending.
    pub fn take_pending_telemetry(&mut self, peer: &[u8; 32], tag: u32) -> Option<Option<u64>> {
        Self::take_pending_req(&mut self.pending_telemetry, peer, Some(tag))
    }

    /// Whether a telemetry request with `tag` to `peer` is pending
    #[must_use]
    pub fn has_pending_telemetry(&self, peer: &[u8; 32], tag: u32) -> bool {
        self.pending_telemetry.iter().any(|e| &e.peer == peer && e.tag == tag)
    }

    /// Record a binary request with `tag` sent to `peer`, like [`track_pending_status`](Self::track_pending_status)
    pub fn track_pending_binary(&mut self, peer: [u8; 32], tag: u32, token: Option<u64>) {
        Self::track_pending_req(&mut self.pending_binary, peer, tag, token);
    }

    /// Resolve the pending binary request with `tag` to `peer`, returning the correlation token if one was
    /// pending.
    pub fn take_pending_binary(&mut self, peer: &[u8; 32], tag: u32) -> Option<Option<u64>> {
        Self::take_pending_req(&mut self.pending_binary, peer, Some(tag))
    }

    /// Drop the pending status, telemetry and binary requests to `peer`
    pub fn drop_pending_reqs(&mut self, peer: &[u8; 32]) {
        for table in [
            &mut self.pending_statuses,
            &mut self.pending_telemetry,
            &mut self.pending_binary,
        ] {
            table.retain(|e| &e.peer != peer);
        }
    }

    /// Record a path-discovery probe the local node sent to `peer`, keyed by the request `tag` its reply
    /// reflects.
    /// A repeat probe replaces the old entry (so its stale reply goes unmatched), and a
    /// full table evicts the oldest.
    pub fn track_pending_discovery(&mut self, peer: [u8; 32], tag: [u8; 4], token: Option<u64>) {
        if let Some(e) = self.pending_discovery.iter_mut().find(|e| e.peer == peer) {
            e.tag = tag;
            e.token = token;
            return;
        }
        if self.pending_discovery.len() >= MAX_PENDING_REQS {
            self.pending_discovery.remove(0); // evict the oldest pending probe
        }
        self.pending_discovery.push(PendingDiscovery { peer, tag, token });
    }

    /// Record an anonymous query the local node sent to `peer`, keyed by the request tag its reply reflects.
    /// A repeat query of the same kind replaces the old entry, and a full table evicts the oldest.
    pub fn track_pending_query(&mut self, peer: [u8; 32], tag: u32, kind: QueryKind) {
        if let Some(e) = self
            .pending_queries
            .iter_mut()
            .find(|e| e.peer == peer && e.kind == kind)
        {
            e.tag = tag;
            return;
        }
        if self.pending_queries.len() >= MAX_PENDING_QUERIES {
            self.pending_queries.remove(0); // evict the oldest pending query
        }
        self.pending_queries.push(PendingQuery { peer, tag, kind });
    }

    /// Record a regions query the local node sent to `peer`, keyed by the timestamp its reply reflects
    pub fn track_pending_regions(&mut self, peer: [u8; 32], tag: u32) {
        self.track_pending_query(peer, tag, QueryKind::Regions);
    }

    /// Record a channels query the local node sent to `peer`, keyed by the timestamp its reply reflects
    pub fn track_pending_channels(&mut self, peer: [u8; 32], tag: u32) {
        self.track_pending_query(peer, tag, QueryKind::Channels);
    }

    /// Record a time query the local node sent to `peer`, keyed by the drawn tag its reply reflects
    pub fn track_pending_time(&mut self, peer: [u8; 32], tag: u32) {
        self.track_pending_query(peer, tag, QueryKind::Time);
    }

    /// A request tag for a new query to `peer`: the clock, stepped past any tag a query to that
    /// peer still has pending, so replies to two queries sent within one second are distinguished.
    #[must_use]
    pub fn query_tag(&self, peer: &[u8; 32], unix_time: u32) -> u32 {
        let mut tag = unix_time;
        while self.pending_queries.iter().any(|e| &e.peer == peer && e.tag == tag) {
            tag = tag.wrapping_add(1);
        }
        tag
    }

    /// Resolve the oldest pending query to `peer` whose request tag the reply reflects, returning
    /// its [`QueryKind`]. A reply from the right peer under another request's tag does not match.
    pub fn take_pending(&mut self, peer: &[u8; 32], tag: u32) -> Option<QueryKind> {
        let i = self
            .pending_queries
            .iter()
            .position(|e| &e.peer == peer && e.tag == tag)?;
        Some(self.pending_queries.remove(i).kind)
    }

    /// Resolve the pending probe to `peer` whose request `tag` the reply reflects, returning the
    /// token if one matched. A reply from the right peer with another request's tag does not match.
    pub fn take_pending_discovery(&mut self, peer: &[u8; 32], tag: &[u8; 4]) -> Option<Option<u64>> {
        let i = self
            .pending_discovery
            .iter()
            .position(|e| &e.peer == peer && &e.tag == tag)?;
        Some(self.pending_discovery.remove(i).token)
    }

    #[must_use]
    pub fn has_pending_discovery(&self, peer: &[u8; 32]) -> bool {
        self.pending_discovery.iter().any(|e| &e.peer == peer)
    }

    /// The granted permission byte for an authenticated `client`, if it has a live session
    #[must_use]
    pub fn session_perms(&self, client: &[u8; 32]) -> Option<u8> {
        self.sessions.iter().find(|s| &s.client == client).map(|s| s.perms)
    }

    fn session_mut(&mut self, client: &[u8; 32]) -> Option<&mut Session> {
        self.sessions.iter_mut().find(|s| &s.client == client)
    }

    /// Classify a post timestamp (the client's own clock) from `client`
    pub fn accept_post_ts(&mut self, client: &[u8; 32], msg_ts: u32) -> PostAccept {
        match self.session_mut(client) {
            Some(s) if msg_ts > s.last_msg_ts => {
                s.last_msg_ts = msg_ts;
                PostAccept::New
            }
            Some(s) if msg_ts == s.last_msg_ts => PostAccept::Retransmit,
            _ => PostAccept::Stale,
        }
    }

    /// Advances the round-robin client cursor by one slot and returns `(client, push_attempt)` if
    /// that session is [`RoomPush::Idle`].
    pub fn next_push_client(&mut self) -> Option<([u8; 32], u8)> {
        let n = self.sessions.len();
        if n == 0 {
            return None;
        }
        let idx = self.next_client_idx % n;
        self.next_client_idx = (idx + 1) % n;
        let s = &self.sessions[idx];
        matches!(s.push, RoomPush::Idle { .. }).then_some((s.client, s.push_attempt))
    }

    /// Stamp and retain a post, evicting the oldest when the ring is full, and schedule a push.
    /// The stamp strictly increases so the `>` sync cursor never skips a same-second post.
    /// Returns the timestamp.
    pub fn add_post(&mut self, author: [u8; 32], text: &[u8], unix_time: u32, now: Instant) -> u32 {
        let timestamp = unix_time.max(self.last_post_ts.saturating_add(1));
        self.last_post_ts = timestamp;
        if self.posts.len() >= MAX_ROOM_POSTS {
            self.posts.remove(0); // the oldest post is evicted
        }
        // The receiver re-parses a pushed post as a C string and ACKs the truncated text, so bytes
        // past a NUL would make its ACK never match the CRC stored for the push.
        let end = text.iter().position(|&b| b == 0).unwrap_or(text.len());
        let text = crate::text::truncate_utf8(&text[..end], MAX_POST_TEXT_LEN);
        self.posts.push(RoomPost {
            author,
            timestamp,
            text: text.to_vec(),
        });
        self.n_posted = self.n_posted.wrapping_add(1);
        self.next_push = Some(now.saturating_add(PUSH_NOTIFY_DELAY_MS));
        timestamp
    }

    /// Oldest unsynced post for `client`: newer than its cursor and not authored by `client` (the
    /// author already has it, and its own ACK confirmed the post).
    #[must_use]
    pub fn next_unsynced_post(&self, client: &[u8; 32]) -> Option<&RoomPost> {
        let since = self.sessions.iter().find(|s| &s.client == client)?.sync_since;
        self.posts.iter().find(|p| p.timestamp > since && &p.author != client)
    }

    /// Number of retained posts after `client`'s sync cursor and not authored by `client`
    #[must_use]
    pub fn unsynced_count(&self, client: &[u8; 32]) -> u8 {
        let Some(since) = self.sessions.iter().find(|s| &s.client == client).map(|s| s.sync_since) else {
            return 0;
        };
        let n = self
            .posts
            .iter()
            .filter(|p| p.timestamp > since && &p.author != client)
            .count();
        u8::try_from(n).unwrap_or(u8::MAX)
    }

    /// Apply a `KEEP_ALIVE` from a room member: move the sync cursor to `since` when nonzero, clear any in-flight
    /// push with its failure count, and schedule a push of whatever the member has missed.
    /// A zero `since` is absent or padding.
    pub fn keep_alive_cursor(&mut self, client: &[u8; 32], since: u32, now: Instant) {
        let Some(s) = self.session_mut(client) else {
            return;
        };
        if since != 0 {
            s.sync_since = since;
        }
        s.push = RoomPush::default();
        self.next_push = Some(now.saturating_add(PUSH_NOTIFY_DELAY_MS));
    }

    /// Start a client's room session at the cursor it supplied, clearing any push left in flight
    /// from a previous session and scheduling a push of whatever it has missed.
    pub fn set_room_cursor(&mut self, client: &[u8; 32], sync_since: u32, now: Instant) {
        if let Some(s) = self.session_mut(client) {
            s.sync_since = sync_since;
            s.push = RoomPush::default();
            // Re-baseline the post-dedup clock: a client whose own clock moved backwards would
            // otherwise have every post silently dropped as a stale retransmit.
            s.last_msg_ts = 0;
        }
        self.next_push = Some(now.saturating_add(PUSH_NOTIFY_DELAY_MS));
    }

    /// Clears accumulated push failures (or resumes `client`) when traffic is received from that
    /// member, scheduling a push if any failures were cleared.
    pub fn record_client_activity(&mut self, client: &[u8; 32], now: Instant) {
        let Some(s) = self.session_mut(client) else {
            return;
        };
        let revived = match &mut s.push {
            RoomPush::Idle { failures } | RoomPush::InFlight { failures, .. } => core::mem::replace(failures, 0) > 0,
            RoomPush::Paused => {
                s.push = RoomPush::default();
                true
            }
        };
        if revived {
            self.next_push = Some(now.saturating_add(PUSH_NOTIFY_DELAY_MS));
        }
    }

    /// Marks a post push in flight to `client` with expected ACK `crc`, target sync cursor
    /// `post_ts`, and timeout `deadline`, and increments `push_attempt`.
    pub fn note_push(&mut self, client: &[u8; 32], crc: [u8; 4], post_ts: u32, deadline: Instant) {
        if let Some(s) = self.session_mut(client)
            && let RoomPush::Idle { failures } = s.push
        {
            s.push = RoomPush::InFlight {
                crc,
                post_ts,
                deadline,
                failures,
            };
            s.push_attempt = s.push_attempt.wrapping_add(1);
        }
    }

    /// Resolves an in-flight post push matching `crc`, clearing the failure counter and advancing
    /// `sync_since` to `post_ts`.
    pub fn resolve_push_ack(&mut self, crc: &[u8; 4]) -> bool {
        for s in &mut self.sessions {
            if let RoomPush::InFlight { crc: want, post_ts, .. } = s.push
                && want == *crc
            {
                s.push = RoomPush::default();
                s.sync_since = post_ts;
                return true;
            }
        }
        false
    }

    /// Expires in-flight pushes at or past `now`, incrementing each session's failure count and
    /// pausing sessions that reach [`MAX_PUSH_FAILURES`].
    pub fn expire_pushes(&mut self, now: Instant) {
        for s in &mut self.sessions {
            if let RoomPush::InFlight { deadline, failures, .. } = s.push
                && now >= deadline
            {
                let failures = failures.saturating_add(1);
                s.push = if failures >= MAX_PUSH_FAILURES {
                    RoomPush::Paused
                } else {
                    RoomPush::Idle { failures }
                };
            }
        }
    }

    /// The standing permission byte provisioned for `pubkey` in the ACL, if any
    #[must_use]
    pub fn acl_perms(&self, pubkey: &[u8; 32]) -> Option<u8> {
        self.acl.iter().find(|e| &e.pubkey == pubkey).map(|e| e.perms)
    }

    /// Permission byte for `client`: the role bits from `perms` combined with the non-role bits from the client's ACL
    /// entry.
    /// A guest role has no ACL entry and no non-role bits.
    #[must_use]
    pub fn reported_perms(&self, client: &[u8; 32], perms: u8) -> u8 {
        let role = perms & PERM_ROLE_MASK;
        if role == 0 {
            return perms;
        }
        role | self.acl_perms(client).unwrap_or(0) & !PERM_ROLE_MASK
    }

    /// The ACL permission byte to store when `client` logs in to a sensor with the admin password.
    /// A client with an entry keeps its alert bits, so a bit cleared with `setperm` is not set again, and any other
    /// client receives both.
    /// Returns `None` if the ACL is full of admins and does not have a slot for the entry.
    #[must_use]
    pub fn sensor_admin_perms(&self, client: &[u8; 32]) -> Option<u8> {
        if let Some(stored) = self.acl_perms(client) {
            return Some(stored | PERM_ADMIN);
        }
        // Divergence: with an ACL full of admins the login succeeds without an entry, where upstream refuses it
        let has_slot = self.acl.len() < MAX_ACL || self.acl.iter().any(|e| e.perms & PERM_ROLE_MASK != PERM_ADMIN);
        has_slot.then_some(PERM_ADMIN | PERM_ALERTS_LOW | PERM_ALERTS_HIGH)
    }

    /// Provision or update `pubkey`'s ACL permissions, applied to its live session too.
    /// A guest-role byte removes the entry (the default, not persisted) and ends the session.
    /// A full table evicts the oldest non-admin and ends its session, and an all-admin table drops the newcomer.
    pub fn set_acl(&mut self, pubkey: [u8; 32], perms: u8) {
        if perms & PERM_ROLE_MASK == 0 {
            self.acl.retain(|e| e.pubkey != pubkey);
            self.sessions.retain(|s| s.client != pubkey);
            return;
        }
        if let Some(e) = self.acl.iter_mut().find(|e| e.pubkey == pubkey) {
            e.perms = perms;
        } else {
            if self.acl.len() >= MAX_ACL {
                // Evict the first non-admin to make room, and a table full of admins drops the newcomer
                let Some(pos) = self.acl.iter().position(|e| e.perms & PERM_ROLE_MASK != PERM_ADMIN) else {
                    return;
                };
                let evicted = self.acl.remove(pos);
                self.sessions.retain(|s| s.client != evicted.pubkey);
            }
            self.acl.push(AclEntry {
                pubkey,
                perms,
                ..AclEntry::default()
            });
        }
        if let Some(session) = self.session_mut(&pubkey) {
            session.perms = perms;
            session.shared_login = false;
        }
    }

    /// Configure a group channel (pre-shared key).
    /// Returns `false` if the same secret is already configured or the channel table is full (see [`MAX_CHANNELS`]).
    pub fn add_channel(&mut self, channel: GroupChannel) -> bool {
        if self
            .channels
            .iter()
            .flatten()
            .any(|c| c.key_len == channel.key_len && c.secret == channel.secret)
        {
            return false; // already configured
        }
        if self.channels.iter().flatten().count() >= MAX_CHANNELS {
            return false; // table full
        }
        self.channels.push(Some(channel));
        true
    }

    /// The configured group channel at `idx`, the index that group-send commands and companion
    /// clients address by (the 1-byte wire hash can collide, the index cannot).
    #[must_use]
    pub fn channel_at(&self, idx: u8) -> Option<&GroupChannel> {
        self.channels.get(usize::from(idx)).and_then(Option::as_ref)
    }

    /// All configured channels whose 1-byte hash matches `hash`, paired with their table index.
    /// The hash collides (~0.4% per pair), so a group packet is tried against each until the MAC validates, and the
    /// receiver reports the verified channel's index rather than the ambiguous hash.
    pub fn channels_by_hash_indexed(&self, hash: u8) -> impl Iterator<Item = (u8, &GroupChannel)> {
        self.channels
            .iter()
            .enumerate()
            .filter_map(|(i, c)| c.as_ref().map(|c| (i, c))) // skip empty/deleted slots
            .filter(move |(_, c)| c.channel_hash() == hash)
            .map(|(i, c)| (u8::try_from(i).unwrap_or(u8::MAX), c))
    }

    /// Accept one multipart fragment into the bounded reassembly buffer, returning the reassembled
    /// inner payload once the final fragment (remaining == 0) completes the sequence.
    ///
    /// Divergence: stock MeshCore reassembles only multipart ACKs and its repeaters relay neither,
    /// so a reassembled non-ACK inner interoperates only with a direct neighbour, never across a
    /// hop.
    ///
    /// Fragments have a strictly decreasing `remaining` nibble (N, N-1, ..., 0) keyed by `inner_type`.
    /// A fragment matching the expected next value is appended, and any other non-final one starts a fresh sequence
    /// (discarding a stale partial), so out-of-order/missing/duplicate fragments reset rather than mis-assemble.
    /// A final fragment is the whole payload only when nothing is buffered for its type, and otherwise an out-of-order
    /// tail that resets the partial.
    /// Bounded by [`MAX_MULTIPART_PARTIALS`]/[`MAX_MULTIPART_BYTES`].
    pub fn accept_multipart_fragment(&mut self, inner_type: u8, remaining: u8, body: &[u8]) -> Option<Vec<u8>> {
        self.multipart_touch = self.multipart_touch.wrapping_add(1);
        let touch = self.multipart_touch;

        // Continue the in-progress sequence whose next expected fragment is this one
        if let Some(i) = self
            .partials
            .iter()
            .position(|p| p.inner_type == inner_type && p.next_remaining == remaining)
        {
            if self.partials[i].buf.len() + body.len() > MAX_MULTIPART_BYTES {
                self.partials.remove(i); // overflow: drop the runaway partial
                return None;
            }
            self.partials[i].buf.extend_from_slice(body);
            if remaining == 0 {
                return Some(self.partials.remove(i).buf); // final fragment completes the sequence
            }
            self.partials[i].next_remaining = remaining - 1;
            self.partials[i].touch = touch;
            return None;
        }

        // Does not continue any sequence: this fragment (re)starts one for its inner type
        if remaining == 0 {
            // A final fragment continuing no sequence is a lone single-fragment payload only when nothing is buffered
            // for its type.
            // A lingering partial means it arrived out of order, so reset rather than dispatch.
            if self.partials.iter().any(|p| p.inner_type == inner_type) {
                self.partials.retain(|p| p.inner_type != inner_type);
                return None;
            }
            return Some(body.to_vec()); // lone final fragment is the whole payload
        }
        self.partials.retain(|p| p.inner_type != inner_type); // drop a stale partial for this type
        if self.partials.len() >= MAX_MULTIPART_PARTIALS
            && let Some(i) = self
                .partials
                .iter()
                .enumerate()
                .min_by_key(|(_, p)| p.touch)
                .map(|(i, _)| i)
        {
            self.partials.remove(i); // evict the least-recently-updated partial
        }
        if body.len() <= MAX_MULTIPART_BYTES {
            self.partials.push(MultipartPartial {
                inner_type,
                next_remaining: remaining - 1,
                buf: body.to_vec(),
                touch,
            });
        }
        None
    }

    /// Number of in-progress multipart reassemblies currently buffered (for tests / introspection)
    #[must_use]
    pub fn multipart_len(&self) -> usize {
        self.partials.len()
    }

    // A sliding reply window: drop the times older than `window_ms`, then admit (recording `now`)
    // only while fewer than `max` remain, so a request loop can't turn replies into an amplifier.
    fn admit_reply(times: &mut Vec<Instant>, now: Instant, max: usize, window_ms: u64) -> bool {
        times.retain(|&t| now.saturating_sub(t) < window_ms);
        if times.len() >= max {
            return false;
        }
        times.push(now);
        true
    }

    /// Rate-gate an outgoing node-discovery reply, [`DISCOVER_REPLY_MAX`] per [`DISCOVER_REPLY_WINDOW_MS`]
    pub fn allow_discover_reply(&mut self, now: Instant) -> bool {
        Self::admit_reply(
            &mut self.discover_reply_times,
            now,
            DISCOVER_REPLY_MAX,
            DISCOVER_REPLY_WINDOW_MS,
        )
    }

    /// Rate-gate an outgoing anon-info reply, [`ANON_INFO_REPLY_MAX`] per [`ANON_INFO_REPLY_WINDOW_MS`]
    pub fn allow_anon_info_reply(&mut self, now: Instant) -> bool {
        Self::admit_reply(
            &mut self.anon_info_reply_times,
            now,
            ANON_INFO_REPLY_MAX,
            ANON_INFO_REPLY_WINDOW_MS,
        )
    }

    /// Rate-gate an outgoing time reply to at most [`TIME_REPLY_MAX`] per [`ANON_INFO_REPLY_WINDOW_MS`] in a dedicated
    /// rate-limit window.
    pub fn allow_time_reply(&mut self, now: Instant) -> bool {
        Self::admit_reply(
            &mut self.time_reply_times,
            now,
            TIME_REPLY_MAX,
            ANON_INFO_REPLY_WINDOW_MS,
        )
    }

    /// Record the node-discovery probe the local node just broadcast, whose replies are recorded until `until`.
    /// A new probe supersedes any prior one (only the latest is tracked).
    pub fn set_pending_node_discover(&mut self, tag: [u8; 4], until: Instant) {
        self.pending_node_discover = Some(PendingNodeDiscover { tag, until });
    }

    /// Whether `tag` matches the local node's outstanding node-discovery probe and it has not expired at `now`,
    /// so a reply with it is recorded as a neighbour.
    #[must_use]
    pub fn matches_node_discover_probe(&self, tag: [u8; 4], now: Instant) -> bool {
        self.pending_node_discover
            .as_ref()
            .is_some_and(|p| p.tag == tag && now < p.until)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn located_advert(pk: [u8; 32], ts: u32, loc: Option<(i32, i32)>) -> Advert {
        Advert::from_fields(pk, ts, Role::Chat, loc, None, None, b"n")
    }

    // ContactInfo is size-bounded so growth multiplied by the resident cap fails here, and the 32-byte inline name
    // replaces a per-contact allocation.
    // The bound is 208 B, `last_dm_secs` takes 128 B across the 32-contact hot set, and `sync_since` occupies its tail
    // padding.
    #[test]
    fn contact_info_size() {
        assert!(
            core::mem::size_of::<ContactInfo>() <= 208,
            "ContactInfo = {}",
            core::mem::size_of::<ContactInfo>()
        );
    }

    // An advert's location is copied onto the contact with the advert clock as its age.
    // A later locationless advert refreshes last_advert_ts but leaves the position and age untouched.
    #[test]
    fn location_kept_on_bare_advert() {
        let pk = [0x11; 32];
        let mut st = State::default();

        let located = located_advert(pk, 1_000, Some((12_345_678, -98_765_432)));
        let idx = st.contact_index(&pk);
        assert!(matches!(
            st.upsert_advert(idx, &located, None, 0, 5_000, WhenFull::Reject),
            AdvertStore::Added
        ));
        assert_eq!(
            st.contact(&pk).unwrap().gps,
            Some(GpsLocation {
                lat: 12_345_678,
                lon: -98_765_432,
                updated_ts: 1_000,
            })
        );

        let bare = located_advert(pk, 2_000, None);
        let idx = st.contact_index(&pk);
        assert!(matches!(
            st.upsert_advert(idx, &bare, None, 0, 6_000, WhenFull::Reject),
            AdvertStore::Updated
        ));
        let c = st.contact(&pk).unwrap();
        assert_eq!(c.last_advert_ts, 2_000, "the refresh advanced the advert clock");
        assert_eq!(
            c.gps,
            Some(GpsLocation {
                lat: 12_345_678,
                lon: -98_765_432,
                updated_ts: 1_000,
            }),
            "the position and its age are preserved, not bumped to the locationless advert"
        );
    }
}
