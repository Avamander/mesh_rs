//! App-facing outputs: the [`Event`] stream from mesh to app and the read-only snapshots
//! ([`ContactSnapshot`], [`AdvertPathSnapshot`], [`SelfInfoSnapshot`]) delivered by local-query
//! events.

use alloc::boxed::Box;

use super::config::{AdvertLocPolicy, TelemetryModes};
use super::*;
use crate::sync::Arc;

/// Read-only projection of a known contact for app-facing snapshots (no secret material).
/// Built from [`ContactInfo`](state::ContactInfo) in response to [`Command::GetContacts`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactSnapshot {
    /// Contact's Ed25519 public key
    pub public_key: [u8; 32],
    /// Contact's advertised display name
    pub name: Vec<u8>,
    /// Advert type byte (role low-nibble, `ADV_TYPE_*`)
    pub adv_type: u8,
    /// Client-managed flags byte (LSB favourite, upper bits telemetry permissions), echoed by the
    /// node.
    pub flags: u8,
    /// Peer's last advert timestamp (their clock)
    pub last_advert_ts: u32,
    /// Local wall-clock time when the local node last modified this contact, used as the sync cursor
    /// (`CMD_GET_CONTACTS since`).
    pub lastmod: u32,
    /// Learned DIRECT return route (including its `hash_size`), or `None` when unknown
    pub out_path: Option<Path>,
    /// Peer's advertised location with its age, or `None` if never advertised.
    /// The companion contact frame includes lat/lon without the age field.
    pub gps: Option<GpsLocation>,
    /// Local wall-clock time of the last frame from or message to this peer (the LRU axis), or
    /// `None` if there was neither.
    pub last_active: Option<core::num::NonZeroU32>,
    /// Timestamp of the newest post received from this room, or `0` for non-room roles
    pub sync_since: u32,
    /// Whether the ECDH shared secret for this peer is cached
    pub has_shared_secret: bool,
    /// Whether the peer's raw advert is retained (used by Share and Export).
    /// `false` for client-pushed records.
    pub has_advert: bool,
}

impl From<&ContactInfo> for ContactSnapshot {
    fn from(c: &ContactInfo) -> ContactSnapshot {
        ContactSnapshot {
            public_key: c.public_key,
            name: c.name.to_vec(),
            adv_type: c.role.as_u8(),
            flags: c.flags,
            last_advert_ts: c.last_advert_ts,
            lastmod: c.lastmod,
            out_path: c.out_path.clone(),
            gps: c.gps,
            last_active: c.last_active,
            sync_since: c.sync_since,
            has_shared_secret: c.shared_secret.is_some(),
            has_advert: c.advert_payload.is_some(),
        }
    }
}

/// Read-only projection of a cached advert path for an app-facing snapshot.
/// Built from [`AdvertPathEntry`](state::AdvertPathEntry) in response to [`Command::GetAdvertPath`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvertPathSnapshot {
    /// Route the advert traversed to reach the local node (including its hash size)
    pub path: Path,
    /// Local wall-clock time (Unix seconds) when that advert arrived
    pub recv_ts: u32,
}

impl From<&AdvertPathEntry> for AdvertPathSnapshot {
    fn from(e: &AdvertPathEntry) -> AdvertPathSnapshot {
        AdvertPathSnapshot {
            path: e.path.clone(),
            recv_ts: e.recv_ts,
        }
    }
}

/// Read-only projection of this node's runtime config for companion self-info, auto-add, and flood-scope readbacks
/// ([`Command::GetSelfInfo`]).
/// Contains engine-owned fields, which the host merges with platform fields (such as the hardware power ceiling) before
/// encoding `SELF_INFO`.
#[derive(Debug, PartialEq, Eq)]
pub struct SelfInfoSnapshot {
    /// Local node's Ed25519 public key
    pub public_key: [u8; 32],
    /// Local node's advert type byte (role low-nibble)
    pub adv_type: u8,
    /// Local node's advertised display name
    pub name: Vec<u8>,
    /// Extra DIRECT-ACK redundancy copies
    pub multi_acks: u8,
    /// Auto-add master switch (`true` gates storage by role/hops)
    pub manual_add: bool,
    /// Live radio settings, or `None` when radio-less
    pub radio: Option<RadioInfo>,
    /// Radio transmit power in dBm (config-of-record)
    pub tx_power_dbm: i8,
    pub lbt_mode: crate::proto::meshcore::config::LbtMode,
    pub lbt_rssi_threshold: i16,
    pub autoadd_role_mask: u8,
    pub autoadd_max_hops: u8,
    /// Overwrite-oldest-when-full contact policy
    pub autoadd_overwrite: bool,
    /// Default flood scope as `(region name, transport key)`, or `None` when unscoped.
    /// The name is empty when the key matches no named region (a raw key with no recoverable name).
    pub origin_scope: Option<(Vec<u8>, [u8; 16])>,
    /// The region table as `(bare name, deny_flood)` per entry, so a scope picker can list known
    /// names.
    pub regions: Vec<(Vec<u8>, bool)>,
    /// Advertised location in 1e-6 degrees, `None` when unset, reported back regardless of the
    /// share policy.
    pub advert_location: Option<(i32, i32)>,
    /// Whether originated adverts include `advert_location`, reported back verbatim
    pub advert_loc_policy: AdvertLocPolicy,
    /// Telemetry classes that a chat node serves to requesters
    pub telemetry_modes: TelemetryModes,
    /// Periodic zero-hop advert interval in ms (`None` = off), reported back for the on-device UI
    pub local_advert_interval: Option<crate::types::Instant>,
    /// Periodic flood advert interval in ms (`None` = off)
    pub self_advert_interval: Option<crate::types::Instant>,
    /// Whether this node serves time requests as a clock tower
    pub clock_tower: bool,
    /// Interval in seconds between outgoing time requests while the local clock ranks below `Mesh`
    pub clock_tower_interval_secs: u32,
    /// Whether this companion repeats, on the repeat carrier for `radio.freq_khz`
    #[cfg(feature = "client-repeat")]
    pub client_repeat: bool,
}

/// Out of line so the field-wise clone is emitted once rather than at each caller (0.4 KB per copy
/// on thumbv7em). Manual impl because `#[derive(Clone)]` does not support `#[inline(never)]`.
impl Clone for SelfInfoSnapshot {
    #[inline(never)]
    fn clone(&self) -> Self {
        SelfInfoSnapshot {
            public_key: self.public_key,
            adv_type: self.adv_type,
            name: self.name.clone(),
            multi_acks: self.multi_acks,
            manual_add: self.manual_add,
            radio: self.radio,
            tx_power_dbm: self.tx_power_dbm,
            lbt_mode: self.lbt_mode,
            lbt_rssi_threshold: self.lbt_rssi_threshold,
            autoadd_role_mask: self.autoadd_role_mask,
            autoadd_max_hops: self.autoadd_max_hops,
            autoadd_overwrite: self.autoadd_overwrite,
            origin_scope: self.origin_scope.clone(),
            regions: self.regions.clone(),
            advert_location: self.advert_location,
            advert_loc_policy: self.advert_loc_policy,
            telemetry_modes: self.telemetry_modes,
            local_advert_interval: self.local_advert_interval,
            self_advert_interval: self.self_advert_interval,
            clock_tower: self.clock_tower,
            clock_tower_interval_secs: self.clock_tower_interval_secs,
            #[cfg(feature = "client-repeat")]
            client_repeat: self.client_repeat,
        }
    }
}

/// Live LoRa settings reported by [`SelfInfoSnapshot`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RadioInfo {
    /// Centre frequency in kHz (config-of-record), or `None` when unset
    pub freq_khz: Option<core::num::NonZeroU32>,
    pub sf: u8,
    pub bw_hz: u32,
    pub cr_denom: u8,
}

/// Companion `path_len` wire byte indicating a `DIRECT` delivery
const PATH_LEN_DIRECT: u8 = 0xFF;

/// Delivery route of a received message
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxRoute {
    /// Flooded across `hops` repeaters (`0` for a zero-hop reception or local loopback), each
    /// recorded in the path as a `hash_size`-byte hash.
    Flood { hops: u8, hash_size: u8 },
    /// Routed `DIRECT` along a sender-specified path
    Direct,
}

impl RxRoute {
    /// Build the receive route for a frame, recording its path hash size for the companion byte
    #[must_use]
    pub fn of(route: header::RouteType, path: &header::Path) -> RxRoute {
        if route.is_flood() {
            RxRoute::Flood {
                hops: path.hop_count(),
                hash_size: path.hash_size(),
            }
        } else {
            RxRoute::Direct
        }
    }

    /// Encodes the route as the companion `path_len` byte: the received path's own wire byte for a
    /// flood, or `0xFF` for `DIRECT`.
    #[must_use]
    pub const fn path_len_byte(self) -> u8 {
        match self {
            RxRoute::Flood { hops, hash_size } => header::pack_path_len(hops, hash_size),
            RxRoute::Direct => PATH_LEN_DIRECT,
        }
    }

    /// Decodes a companion `path_len` byte, with reserved hash-size bits read as 1-byte hashes
    #[must_use]
    pub fn from_path_len_byte(b: u8) -> RxRoute {
        match b {
            PATH_LEN_DIRECT => RxRoute::Direct,
            b => RxRoute::Flood {
                hops: b & 0x3F,
                hash_size: header::decode_path_len(b).map_or(1, |(_, hash_size)| hash_size),
            },
        }
    }

    /// Returns the flood hop count, or `0` for `DIRECT` delivery
    #[must_use]
    pub const fn hops(self) -> u8 {
        match self {
            RxRoute::Flood { hops, .. } => hops,
            RxRoute::Direct => 0,
        }
    }
}

/// Raw frame bytes whose `Debug` form is contiguous lowercase hex, to read against captures
#[derive(Clone, PartialEq, Eq)]
pub struct HexBytes(Vec<u8>);

impl HexBytes {
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

impl From<Vec<u8>> for HexBytes {
    fn from(v: Vec<u8>) -> Self {
        Self(v)
    }
}

impl core::ops::Deref for HexBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl core::fmt::Debug for HexBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for b in &self.0 {
            write!(f, "{:02x}", u32::from(*b))?;
        }
        Ok(())
    }
}

/// Events from the mesh to the app
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A verified ADVERT arrived.
    /// `is_new` is `true` for an unknown contact (vs a refresh), so a companion pushes the full record
    /// (`PUSH_CODE_NEW_ADVERT`) rather than a refresh.
    /// Emitted even on a full-table drop.
    Advert {
        public_key: [u8; 32],
        // Boxed off the enum's size ceiling, inlined inside the box as one fixed-size block
        name: Box<ContactName>,
        adv_type: u8,
        last_advert_ts: u32,
        lastmod: u32,
        is_new: bool,
        /// Advertised latitude and longitude in 1e-6 degrees, `None` if none declared.
        /// The age of the position is `last_advert_ts`.
        position: Option<(i32, i32)>,
        /// The table's client-set flag byte for this contact, `0` where none is stored
        flags: u8,
        /// The cached DIRECT return path after this advert, `None` when unknown.
        /// Boxed like `name`.
        out_path: Option<Box<Path>>,
        /// Receive route of the advert frame
        route: RxRoute,
        /// Receive SNR in quarter-dB, `None` when it was not measured
        snr: Option<i8>,
    },
    /// The contact table is full and a new advert was dropped (overwrite-oldest off).
    /// Follows the dropped contact's [`Event::Advert`], so a client can add the peer itself.
    ContactsFull,
    /// A contact was removed: either by an explicit remove or by a RAM-only node evicting the slot due to capacity or
    /// expiry TTL.
    /// The driver deletes the record and its persist fingerprint, and the client drops it.
    ContactEvicted { public_key: [u8; 32] },
    /// Contacts deleted from flash by the driver to free space, which the client drops.
    /// Their records are already gone, so nothing is persisted.
    ContactsDeleted { public_keys: Vec<[u8; 32]> },
    /// A contact lost its resident RAM slot due to capacity or TTL, but is still stored in flash
    /// (unlike [`ContactEvicted`](Self::ContactEvicted)). A subsequent DM faults it back in.
    /// Internal.
    ContactDemoted { contact: Box<ContactSnapshot> },
    /// A contact-table command modified a contact (add/push, rename, path reset).
    /// Signals the driver to persist the contact immediately without waiting for a later advert.
    /// Internal signal.
    ContactStored { public_key: [u8; 32] },
    /// The region table changed via the admin CLI (`region allowf/denyf/remove`).
    /// Signals the driver to persist the updated table (`NodeSetting::Regions`).
    /// Internal signal.
    RegionsChanged(Vec<transport::Region>),
    /// The advertised public channel list changed via the admin CLI.
    /// Signals the driver to persist the updated list (`NodeSetting::AdvertisedChannels`).
    /// Internal signal.
    AdvertisedChannelsChanged(Vec<Vec<u8>>),
    /// A channel's flood scope changed ([`Command::SetChannelScope`]).
    /// Signals the driver to persist the updated channel.
    /// Internal signal.
    ChannelScopeChanged {
        channel_idx: u8,
        channel: Box<GroupChannel>,
    },
    /// The default flood scope changed via the admin CLI (`region default <name>` / `<null>`).
    /// Signals the driver to persist the scope key.
    OriginScopeChanged(Option<[u8; 16]>),
    /// The home region changed via the admin CLI (`region home <name>` / `*`).
    /// Signals the driver to persist the home region key.
    HomeRegionChanged(Option<[u8; 16]>),
    /// The admin CLI updated the wall clock (`time <secs>` / `clock sync`, gated by
    /// [`Config::clock_settable`](super::Config::clock_settable)).
    /// Contains the new Unix timestamp.
    /// Internal signal.
    ClockSet(u32),
    /// The admin CLI requested a clock reset to the firmware build time (`clkreboot`, gated
    /// like [`ClockSet`](Self::ClockSet)), emitted immediately before [`Reboot`](Self::Reboot).
    /// Internal signal.
    ClockReset,
    /// The admin CLI requested a power-off (`poweroff`), emitted only when
    /// [`Config::power_off_served`](super::Config::power_off_served) returned `true`.
    /// The host persists state and powers down. Internal signal.
    PowerOff,
    /// The admin CLI requested a power-off with a wake alarm, set in minutes from now (`poweroff <minutes>`).
    /// Emitted only when [`Config::wake_alarm_ready`](super::Config::wake_alarm_ready) also returned `true`.
    /// Internal signal.
    #[cfg(feature = "rtc-wake")]
    PowerOffFor(core::num::NonZeroU16),
    /// The admin CLI requested a reboot (`reboot`), emitted only when
    /// [`Config::reboot_served`](super::Config::reboot_served) returned `true`. Internal signal.
    Reboot,
    /// The admin CLI requested a reboot into BLE DFU (`start ota` or `ota coded`), emitted only when
    /// [`Config::ota_dfu`](super::Config::ota_dfu) returned `Ok`. Internal signal.
    OtaDfu(crate::DfuPhy),
    /// The admin CLI toggled the front-end receive-path gain (`set radio.fem.rxgain`, gated by
    /// [`Config::fem_rxgain`](super::Config::fem_rxgain)). The driver applies and persists it.
    /// Internal signal.
    FemRxGainChanged(bool),
    /// The admin CLI updated a setting (`set <param> <value>`, `set lat`/`lon`, `gps setloc`).
    /// Signals the driver to persist the setting and retune the radio for `radio`, `freq`, and
    /// `tx`. Internal signal.
    SettingChanged(NodeSetting),
    /// The admin CLI updated a login password (`password <pw>`, `set guest.password <pw>`,
    /// `set ro.password <pw>`).
    /// Contains all three passwords for the driver to persist. Internal signal.
    LoginPasswordsChanged(Box<login::LoginPasswords>),
    /// The admin CLI updated state owned by the relay filter.
    /// Contains the filter's opaque change descriptor for the driver to persist.
    /// Internal signal.
    Extension(packet_filter::Opaque),
    /// The listen-before-talk setting changed (admin CLI `set lbt`/`set cad on|off`/`set int.thresh`, or
    /// [`Command::Configure`]).
    /// The driver forwards it to the radio loop and persists it.
    /// Internal signal.
    LbtChanged { mode: LbtMode, rssi_threshold: i16 },
    /// The admin CLI updated ambient CAD calibration (`set cad.offset`/`cad.auto`/`cad.probe`/`cad.reset`).
    /// The driver forwards it to the radio loop and persists any pinned offset.
    /// Internal signal.
    CadTune(cli::CadTune),
    /// QoS mode, flags, or class quotas changed via the admin CLI (`qos ...`).
    /// The driver forwards the radio-side subset to the radio loop.
    /// Internal signal.
    #[cfg(feature = "repeater")]
    QosRadioChanged(mesh_qos::QosRadioConfig),
    /// A `TRANSPORT_FLOOD` packet whose transport code matches no known region (excluding the
    /// wildcard 0). Emitted once per first-seen packet.
    UnknownScopeRx {
        code: u16,
        payload_type: u8,
        payload: Vec<u8>,
    },
    /// A group frame whose 1-byte channel hash (`SHA-256(secret)[0]`) matches no configured
    /// channel. Emitted once per first-seen packet.
    UnknownChannelRx { hash: u8 },
    /// A decrypted plain text DM (`TXT_TYPE_PLAIN`) addressed to the local node.
    /// `snr` is the receive SNR in quarter-dB, `None` when unmeasured.
    Text {
        from: [u8; 32],
        timestamp: u32,
        text: Vec<u8>,
        route: RxRoute,
        snr: Option<i8>,
        /// Resolved transport scope of the frame
        scope: transport::RxScope,
    },
    /// A decrypted CLI command DM (`TXT_TYPE_CLI_DATA`) addressed to the local node, never ACKed
    CommandData {
        from: [u8; 32],
        timestamp: u32,
        text: Vec<u8>,
        /// Receive SNR in quarter-dB, `None` when it was not measured
        snr: Option<i8>,
        route: RxRoute,
    },
    /// A decrypted CLI command DM (`TXT_TYPE_CLI_COMMAND`) delivered when the sender is not authorized to execute
    /// remote CLI commands.
    /// Same layout and no ACK as [`CommandData`](Self::CommandData).
    CliCommand {
        from: [u8; 32],
        timestamp: u32,
        text: Vec<u8>,
        /// Receive SNR in quarter-dB, `None` when it was not measured
        snr: Option<i8>,
        route: RxRoute,
    },
    /// UnACKed call signalling message from contact `from` with its DM timestamp
    #[cfg(feature = "voice-call")]
    Call {
        from: [u8; 32],
        timestamp: u32,
        msg: super::call::CallMessage,
    },
    /// A decrypted signed message (`TXT_TYPE_SIGNED_PLAIN`, e.g. a room-server post push).
    /// `from` is the DM sender, `sender_prefix` is the first 4 bytes of the author's pubkey, and `snr` is in
    /// quarter-dB.
    SignedText {
        from: [u8; 32],
        timestamp: u32,
        sender_prefix: [u8; 4],
        text: Vec<u8>,
        route: RxRoute,
        snr: Option<i8>,
        /// Resolved transport scope of the frame (see [`Text`](Self::Text))
        scope: transport::RxScope,
    },
    /// An originated message was framed for transmission.
    /// `crc` is the 4-byte ACK CRC expected from the recipient, `None` when no ACK is expected (`CLI_DATA`, a path
    /// return, or a sender-matched login), or the reflected tag for a tagged request (status, telemetry, binary, or
    /// path discovery).
    /// `retransmitting` is `true` when tracked for retransmit, `is_flood` indicates the route, and `est_timeout_ms` is
    /// the estimated ACK wait.
    Sent {
        crc: Option<[u8; 4]>,
        retransmitting: bool,
        is_flood: bool,
        est_timeout_ms: u32,
        token: Option<u64>,
    },
    /// First ACK received for a message sent by the local node (match `crc` against [`Sent`](Self::Sent), always the
    /// attempt-0 CRC).
    /// Subsequent copies are reported via [`AckRepeated`](Self::AckRepeated).
    Ack { crc: [u8; 4] },
    /// Repeat ACK received for a message already confirmed by [`Ack`](Self::Ack).
    /// `crc` is the attempt-0 `Sent` CRC, and `count` is the cumulative ACK count (2, 3, ...).
    AckRepeated { crc: [u8; 4], count: u32 },
    /// A DIRECT return path to the contact `peer` was learned and cached as its `out_path`
    PathLearned { peer: [u8; 32] },
    /// Reply to a [`SendPathDiscovery`](Command::SendPathDiscovery) probe: `out_path` is the forward route to the peer,
    /// and `in_path` is the return route.
    /// `out_path` is cached only for a contact without one, followed by [`PathLearned`](Self::PathLearned).
    /// `token` echoes the probe.
    PathDiscoveryResponse {
        from: [u8; 32],
        out_path: Box<Path>,
        in_path: Box<Path>,
        token: Option<u64>,
    },
    /// Decoded `ProtocolResponse` telemetry body (CayenneLPP) from `from`.
    /// `readings` contains the decoded records, and `lpp` contains the raw bytes verbatim.
    /// `reflected_timestamp` and `token` echo the request.
    /// A [`Command::GetSelfTelemetry`] reply has the local node's key as `from` and a zero `reflected_timestamp`.
    Telemetry {
        from: [u8; 32],
        reflected_timestamp: u32,
        // Boxed off the enum's size ceiling
        readings: Box<Vec<response::Record>>,
        lpp: Box<Vec<u8>>,
        token: Option<u64>,
    },
    /// `ProtocolResponse` replying to [`SendBinaryReq`](Command::SendBinaryReq): `tag` is the
    /// reflected request tag, `data` is the raw reply body following it (including cipher
    /// zero-padding), and `token` echoes the request.
    BinaryResponse {
        from: [u8; 32],
        tag: u32,
        data: Vec<u8>,
        token: Option<u64>,
    },
    /// Reply to a regions query ([`Command::RequestRegions`]) containing the bare region names
    /// served by `from`.
    /// Invalid entries (including the `*` wildcard) are filtered out and the list
    /// is capped.
    RegionsReply { from: [u8; 32], names: Vec<Vec<u8>> },
    /// Reply to a channels query ([`Command::RequestChannels`]) containing the public hashtag channel names advertised
    /// by `from` (preserving `#` and case).
    /// Non-hashtag names are filtered out and the list is capped.
    ChannelsReply { from: [u8; 32], names: Vec<Vec<u8>> },
    /// Reply to a time query ([`Command::RequestTime`]), containing the responder's Unix timestamp
    /// and clock source tier, matched by sender public key and reflected request tag.
    TimeReply {
        from: [u8; 32],
        unix_time: u32,
        tier: TimeTier,
    },
    /// Snapshot of the direct-neighbour table ([`Command::GetNeighbours`])
    Neighbours {
        neighbours: Vec<state::Neighbour>,
        token: Option<u64>,
    },
    /// Decrypted `ANON_REQ` (sender's full public key and raw inner bytes)
    AnonReq { from: [u8; 32], data: Vec<u8> },
    /// A client authenticated to the local node as a login server.
    /// `is_admin` indicates whether admin privileges were granted.
    /// The encrypted login `RESPONSE` has already been queued as a `Reply`.
    Login { from: [u8; 32], is_admin: bool },
    /// A client's login request to the local node was rejected, with the rejection `reason` for logging
    LoginRejected { from: [u8; 32], reason: login::Rejection },
    /// Reply to an outgoing [`Command::SendLogin`], matched by sender (on both bare `RESPONSE` and
    /// `PATH`-piggybacked replies).
    /// Delivered for the first `RESPONSE` after the login, and again for each later granted login reply until
    /// [`Command::Logout`].
    /// `token` echoes the last login to that peer.
    LoginResult {
        from: [u8; 32],
        success: bool,
        is_admin: bool,
        /// Raw role byte from the reply (`2` indicates a room guest)
        admin_byte: u8,
        perms: u8,
        timestamp: u32,
        keepalive_secs: u16,
        fw_ver: u8,
        token: Option<u64>,
    },
    /// Reply to [`Command::SendStatusReq`]: the raw status block after the leading 4 bytes, which are `tag`.
    /// `tag` equals the request tag in [`Event::Sent`], except in a reply matched by sender alone, where it is the
    /// clock of an upstream repeater before v1.6.0.
    StatusResponse {
        from: [u8; 32],
        tag: u32,
        data: Vec<u8>,
        token: Option<u64>,
    },
    /// Decrypted group text (`GRP_TXT`) on a configured channel, with `"name: text"` split into
    /// `name` and `text`. `snr` is in quarter-dB, and `token` is `Some` for local loopback.
    GroupText {
        /// Index in the configured-channel table of the channel whose MAC verified (disambiguating
        /// 1-byte `channel_hash` collisions).
        channel_idx: u8,
        channel_hash: u8,
        name: Vec<u8>,
        timestamp: u32,
        text: Vec<u8>,
        snr: Option<i8>,
        route: RxRoute,
        token: Option<u64>,
        /// Resolved transport scope of the frame (see [`Text`](Self::Text)), or unscoped for
        /// loopback.
        scope: transport::RxScope,
    },
    /// Decrypted group binary datagram (`GRP_DATA`) on a configured channel.
    /// `snr` is in quarter-dB, and `token` is `Some` for local loopback.
    GroupData {
        /// Index in the configured-channel table of the channel whose MAC verified (see
        /// [`GroupText`](Self::GroupText)).
        channel_idx: u8,
        channel_hash: u8,
        data_type: u16,
        data: Vec<u8>,
        snr: Option<i8>,
        route: RxRoute,
        token: Option<u64>,
    },
    /// `TRACE` route-diagnostic packet that reached the local node as its endpoint.
    /// `tag` and `auth_code` identify the trace, `hops` holds the requested hop hashes back to back (each `1 << (flags
    /// & 3)` bytes), `path_snrs` contains per-hop SNR values (`SNR_dB * 4` as `i8`), and `snr` is the local node's
    /// receive SNR, `None` when unmeasured.
    Trace {
        tag: u32,
        auth_code: u32,
        flags: u8,
        hops: Vec<u8>,
        path_snrs: Vec<i8>,
        snr: Option<i8>,
    },
    /// Zero-hop `CONTROL`/discovery packet that reached the local node (DIRECT, high marker bit set, empty path,
    /// plaintext).
    /// `ctrl_type` is `payload[0]`, `data` is the remainder, and `path_len` is the wire path-length byte.
    /// `snr` is in quarter-dB and `rssi` is in dBm, each `None` when unmeasured.
    Control {
        ctrl_type: u8,
        data: Vec<u8>,
        snr: Option<i8>,
        rssi: Option<i8>,
        path_len: u8,
    },
    /// `RAW_CUSTOM` packet received via DIRECT routing: opaque application bytes delivered
    /// uninterpreted and never forwarded.
    /// `snr` is in quarter-dB and `rssi` is in dBm, each `None` when unmeasured.
    RawCustom {
        payload: Vec<u8>,
        snr: Option<i8>,
        rssi: Option<i8>,
    },
    /// Raw diagnostic copy of every received frame before parsing and deduplication (`PUSH_CODE_LOG_RX_DATA`).
    /// `snr` is in quarter-dB, `rssi` is in dBm, and `freq_err_hz` is the carrier frequency error in Hz, each `None`
    /// when unmeasured.
    RawRxLog {
        frame: HexBytes,
        snr: Option<i8>,
        rssi: Option<i8>,
        freq_err_hz: Option<i32>,
    },
    /// Observed repeater rebroadcast of a local channel post.
    /// `token` matches the originating [`SendGroupText`](crate::proto::meshcore::Command::SendGroupText), and `repeats`
    /// is the cumulative count.
    PostRepeated { token: u64, repeats: u32 },
    /// Chunk of the known-contacts snapshot ([`Command::GetContacts`]), delivered in bounded chunks
    /// starting at `offset == 0` and ending when `done` is `true`.
    Contacts {
        contacts: Vec<ContactSnapshot>,
        /// Index of this chunk's first entry within the (filtered) enumeration (`0` for the first
        /// chunk).
        offset: usize,
        /// `true` on the final chunk of the enumeration (even when empty)
        done: bool,
        /// Full contact-table count, independent of any `since` filter
        total: usize,
        token: Option<u64>,
    },
    /// Send command failure notification with `reason` and the echoed `token`
    SendFailed { token: Option<u64>, reason: SendFailReason },
    /// The first frame of the local node's text, data, login, request, path discovery, trace or PATH return send with
    /// `token` keyed up.
    /// Emitted only when the driver reports transmit outcomes
    /// ([`set_tx_outcomes`](crate::proto::traits::MeshProtocol::set_tx_outcomes)).
    /// `post_hash` is the [`packet_hash8`](header::Frame::packet_hash8) of a channel post, and `None` for any other
    /// send.
    Transmitted { token: u64, post_hash: Option<[u8; 8]> },
    /// Outcome of a contact-table command (add/update, remove, reset-path, import, share), with
    /// `token` echoing the request.
    ContactOp {
        result: ContactOpResult,
        token: Option<u64>,
    },
    /// Contact lookup result ([`Command::GetContactByKey`]), or `None` when not found
    Contact {
        contact: Option<Box<ContactSnapshot>>,
        token: Option<u64>,
    },
    /// Cached advert path lookup result ([`Command::GetAdvertPath`]), or `None` when not cached
    AdvertPath {
        path: Option<AdvertPathSnapshot>,
        token: Option<u64>,
    },
    /// Shareable advert packet for a contact or ourself ([`Command::ExportContact`]), or `None`
    /// when no advert is stored.
    ContactExported { frame: Option<Vec<u8>>, token: Option<u64> },
    /// Runtime config snapshot ([`Command::GetSelfInfo`]) for companion `SELF_INFO`, auto-add, and
    /// flood-scope readbacks.
    SelfInfo {
        info: Box<SelfInfoSnapshot>,
        token: Option<u64>,
    },
    /// Reply to [`Command::RunCli`].
    /// `handled` indicates whether the node CLI recognized the command (allowing the companion to fall back to its
    /// platform layer when `false`).
    CliReply {
        token: Option<u64>,
        handled: bool,
        text: Vec<u8>,
    },
    /// Share or export fault for a known contact whose raw advert is not in the RAM cache.
    /// The flash-backed driver fetches the blob and resumes via [`Command::ResumeAdvertBlob`].
    AdvertBlobFault(AdvertBlobFault),
    /// Undecryptable DM fault when cold contacts may reside in flash.
    /// The driver fetches stored contact record(s) matching the 1-byte source hash prefix and resumes via
    /// [`Command::ResumeContact`].
    ContactFault(ContactFault),
    /// Command targeting a contact absent from the resident table when cold contacts are enabled.
    /// The driver fetches the contact by its [`ContactKeyTarget`] and resumes via [`Command::ResumeContactKey`].
    ContactKeyFault(ContactKeyFault),
    /// Contact enumeration fault after exhausting the resident table when additional contacts reside in flash.
    /// The driver pages stored contacts and resumes via [`Command::ResumeContacts`].
    ContactsFault(ContactsFault),
    /// Verified advert from a public key absent from the resident table when cold contacts are enabled.
    /// The driver fetches any stored contact record and resumes via [`Command::ResumeAdvertKey`] so the advert updates
    /// the existing record rather than inserting a fresh entry.
    AdvertKeyFault(AdvertKeyFault),
}

impl Event {
    /// Out-of-line clone helper to avoid duplicating the large derived `Clone` implementation
    /// across downstream call sites.
    #[inline(never)]
    #[must_use]
    pub fn duplicate(&self) -> Event {
        self.clone()
    }
}

/// Suspended state of a contact enumeration that reached the end of the resident table with additional records in
/// flash.
/// Emitted via [`Event::ContactsFault`] and resumed via [`Command::ResumeContacts`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactsFault {
    /// Optional incremental sync filter (`lastmod > since`)
    pub since: Option<u32>,
    /// Enumeration offset where the first stored page continues
    pub offset: usize,
    /// Total contact count reported on every chunk
    pub total: usize,
    /// Correlation token echoed on every chunk
    pub token: Option<u64>,
}

/// Contact targeted by a suspended command
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContactKeyTarget {
    /// Full public key
    Key([u8; 32]),
    /// First 6 bytes of the public key, the companion wire address of a contact
    Prefix([u8; 6]),
}

/// Suspended state of a command that faulted on a contact absent from the in-RAM table.
/// Emitted via [`Event::ContactKeyFault`] and resumed via [`Command::ResumeContactKey`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactKeyFault {
    pub target: ContactKeyTarget,
    /// Suspended command to re-run once the record is fetched
    pub cmd: Arc<Command>,
}

impl ContactKeyFault {
    /// Replace a suspended [`Command::SendTextToPrefix`] with a [`Command::SendText`] to the public key of `record`,
    /// which is the contact read for this fault.
    /// Returns whether the command was replaced.
    pub fn resolve_prefix(&mut self, record: &ContactSnapshot) -> bool {
        let Some(cmd) = Arc::get_mut(&mut self.cmd) else {
            return false;
        };
        let Command::SendTextToPrefix {
            text,
            token,
            txt_type,
            attempt,
            timestamp,
            ..
        } = cmd
        else {
            return false;
        };
        *cmd = Command::SendText {
            to: record.public_key,
            text: core::mem::take(text),
            token: *token,
            txt_type: *txt_type,
            attempt: *attempt,
            timestamp: *timestamp,
        };
        self.target = ContactKeyTarget::Key(record.public_key);
        true
    }
}

/// Suspended state of a verified advert whose sender is absent from the in-RAM table.
/// Emitted via [`Event::AdvertKeyFault`] and resumed via [`Command::ResumeAdvertKey`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvertKeyFault {
    /// Advertiser public key
    pub public_key: [u8; 32],
    /// Original frame bytes to re-process once the record is fetched
    pub frame: Vec<u8>,
    /// Whether the advert was received over the air rather than imported
    pub received: bool,
    /// Receive SNR in quarter-dB, `None` when it was not measured
    pub snr_qdb: Option<i8>,
}

/// Deferred operation awaiting a contact's raw advert in [`Event::AdvertBlobFault`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvertBlobOp {
    /// Re-broadcast the advert zero-hop ([`Command::ShareContact`])
    Share,
    /// Wrap the advert in an export packet for the app ([`Command::ExportContact`])
    Export,
}

/// Suspended state of a share or export that faulted on a missing in-RAM advert.
/// Emitted via [`Event::AdvertBlobFault`] and resumed via [`Command::ResumeAdvertBlob`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvertBlobFault {
    /// Target contact public key
    pub public_key: [u8; 32],
    /// Operation to perform once the advert blob is fetched
    pub op: AdvertBlobOp,
    /// Correlation token echoed on the result event
    pub token: Option<u64>,
}

/// Suspended state of a DM that faulted on a sender absent from the in-RAM contact table.
/// Emitted via [`Event::ContactFault`] and resumed via [`Command::ResumeContact`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactFault {
    /// Sender's 1-byte public-key hash prefix
    pub hash_prefix: u8,
    /// Original frame bytes to re-ingest once matching contact records are fetched
    pub frame: Vec<u8>,
}

/// Reason a send command failed (see [`Event::SendFailed`](Event::SendFailed))
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendFailReason {
    /// The destination resolves to no known contact
    NoContact,
    /// The packet is only sent over a DIRECT route, and the contact has no cached path
    NoPath,
    /// The content type cannot be originated (`SIGNED_PLAIN` is for room-server redistribution)
    Unsupported,
    /// The send could not be completed internally (queue/table full, or the frame could not be
    /// built), surfaced as `ERR_CODE_TABLE_FULL`.
    Internal,
    /// The send's frame did not key up
    Transmit(crate::types::TxFailure),
}

/// Outcome of a contact-table command (see [`Event::ContactOp`])
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContactOpResult {
    /// The command was applied (and any share broadcast queued)
    Ok,
    /// No contact matches the given key
    NotFound,
    /// The contact table is full, or the contact has no stored advert to share
    TableFull,
    /// The supplied record or packet is malformed
    IllegalArg,
}

impl<F: PacketFilter> MeshCoreProto<F> {
    /// Snapshot local runtime config for the companion self-info / auto-add / flood-scope
    /// read-backs (see [`Command::GetSelfInfo`]).
    pub(super) fn self_info_snapshot(&self) -> SelfInfoSnapshot {
        let radio = self.cfg.radio.as_ref().map(|Modem::Lora(rc)| RadioInfo {
            freq_khz: self.cfg.radio_freq_khz,
            sf: rc.sf,
            bw_hz: rc.bw_hz,
            cr_denom: rc.cr_denom,
        });
        // Recover the scope's region name: region_key is a one-way hash, so the stored key is
        // matched against the named regions. A raw key with no match reports an empty name.
        let origin_scope = self.cfg.origin_scope.map(|key| {
            let name = self
                .cfg
                .regions
                .iter()
                .find(|r| r.key == key)
                .map(|r| r.name.clone())
                .unwrap_or_default();
            (name, key)
        });
        SelfInfoSnapshot {
            public_key: self.identity.public_key(),
            adv_type: self.identity.role.as_u8(),
            name: self.identity.name.clone(),
            multi_acks: self.cfg.multi_acks,
            manual_add: self.cfg.autoadd.manual_add,
            radio,
            tx_power_dbm: self.cfg.tx_power_dbm,
            lbt_mode: self.cfg.lbt_mode,
            lbt_rssi_threshold: self.cfg.lbt_rssi_threshold,
            autoadd_role_mask: self.cfg.autoadd.role_mask,
            autoadd_max_hops: self.cfg.autoadd.max_hops,
            autoadd_overwrite: self.cfg.overwrite_oldest_contact_when_full,
            origin_scope,
            regions: self
                .cfg
                .regions
                .iter()
                .map(|r| (r.name.clone(), r.deny_flood))
                .collect(),
            advert_location: self.cfg.advert_location,
            advert_loc_policy: self.cfg.advert_loc_policy,
            telemetry_modes: self.cfg.telemetry_modes,
            local_advert_interval: self.cfg.local_advert_interval,
            self_advert_interval: self.cfg.self_advert_interval,
            clock_tower: self.cfg.clock_tower,
            clock_tower_interval_secs: self.cfg.clock_tower_interval_secs,
            #[cfg(feature = "client-repeat")]
            client_repeat: self.identity.role == super::advert::Role::Chat && self.relays(),
        }
    }
}

#[cfg(test)]
mod size_budget {
    use super::*;
    use core::mem::size_of;

    // Large Event payloads are boxed to hold the enum under its per-queue-slot size budget:
    // unboxing would exceed ~80 bytes, so box payloads instead of raising the bound.
    #[test]
    fn event_size() {
        assert!(size_of::<Event>() <= 80, "Event grew to {} bytes", size_of::<Event>());
    }
}
