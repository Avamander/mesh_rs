//! MeshCore companion message codec, usable from either side of the link.
//!
//! Over a companion link (serial, TCP or BLE) the node is the server and the app is the client.
//! Frames have a 1-byte opcode and then a typed payload.
//! The client sends `CMD_*` and receives `RESP_CODE_*` (replies) and `PUSH_CODE_*` (async notifications).
//! The client half encodes commands and decodes inbound frames into a [`CompanionEvent`].
//! Contacts are addressed by 6-byte pubkey prefixes, and the node performs the crypto.
//!
//! The server half is [`decode_command`], which parses inbound `CMD_*` into a [`CompanionCommand`],
//! and `encode_resp_*`/`encode_push_*`, which encode the replies.
//! `CMD_SYNC_NEXT_MESSAGE` and `RESP_CODE_NO_MORE_MESSAGES` share opcode 10, distinguished by direction.
//!
//! Unrecognized opcodes decode to [`CompanionEvent::Other`] or [`CompanionCommand::Other`].
//! The byte-stream framing (`0x3C`/`0x3E` sync byte and u16 LE length) is in
//! [`mesh_core::proto::meshcore::companion::framing`], which is also re-exported as [`framing`].

#![no_std]

extern crate alloc;

pub use mesh_core::proto::meshcore::companion::framing;

use alloc::vec::Vec;

use mesh_core::proto::meshcore::header::{Path, decode_path_len};
use mesh_core::proto::meshcore::reader::Reader;
use mesh_core::types::ProtoError;

pub use mesh_core::proto::meshcore::companion::{
    CHANNEL_NAME_SIZE, CMD_RUN_CLI_COMMAND, CONTACT_FLAG_FAVOURITE, CONTACT_FLAG_REMOTE_CLI, CONTACT_FLAG_TIME_TOWER,
    ERR_CODE_UNSUPPORTED_CMD, MAX_FRAME_SIZE, MAX_REPLY_FRAME_SIZE, NODE_NAME_MAX, REQ_TYPE_GET_ACCESS_LIST,
    REQ_TYPE_GET_AVG_MIN_MAX, REQ_TYPE_GET_TELEMETRY_DATA, RESP_CODE_CLI_REPLY, RESP_CODE_ERR,
};
pub use mesh_core::proto::meshcore::{
    ADVERT_LOC_NONE, ADVERT_LOC_PREFS, ADVERT_LOC_SHARE, AdvertLocPolicy, FloodScope,
};

// Commands we send (app -> radio)
pub const CMD_APP_START: u8 = 1;
pub const CMD_SEND_TXT_MSG: u8 = 2;
pub const CMD_SEND_CHANNEL_TXT_MSG: u8 = 3;
pub const CMD_GET_CONTACTS: u8 = 4;
pub const CMD_GET_DEVICE_TIME: u8 = 5;
pub const CMD_SET_DEVICE_TIME: u8 = 6;
pub const CMD_SEND_SELF_ADVERT: u8 = 7;
pub const CMD_ADD_UPDATE_CONTACT: u8 = 9;
pub const CMD_SYNC_NEXT_MESSAGE: u8 = 10;
pub const CMD_RESET_PATH: u8 = 13;
pub const CMD_REMOVE_CONTACT: u8 = 15;
pub const CMD_SHARE_CONTACT: u8 = 16;
pub const CMD_EXPORT_CONTACT: u8 = 17;
pub const CMD_IMPORT_CONTACT: u8 = 18;
pub const CMD_GET_BATT_AND_STORAGE: u8 = 20;
pub const CMD_DEVICE_QUERY: u8 = 22;
pub const CMD_SEND_RAW_DATA: u8 = 25;
pub const CMD_GET_STATS: u8 = 56;
pub const CMD_SEND_CONTROL_DATA: u8 = 55;
pub const CMD_SEND_ANON_REQ: u8 = 57;
pub const CMD_SEND_LOGIN: u8 = 26;
pub const CMD_SEND_STATUS_REQ: u8 = 27;
pub const CMD_LOGOUT: u8 = 29;
pub const CMD_GET_CONTACT_BY_KEY: u8 = 30;
pub const CMD_GET_CHANNEL: u8 = 31;
pub const CMD_SET_CHANNEL: u8 = 32;
pub const CMD_SEND_TRACE_PATH: u8 = 36;
pub const CMD_SEND_TELEMETRY_REQ: u8 = 39;
/// Contains one of the `REQ_TYPE_GET_*` request types
pub const CMD_SEND_BINARY_REQ: u8 = 50;
/// The protocol version that brought `CMD_SEND_BINARY_REQ` and its tagged `PUSH_CODE_BINARY_RESPONSE`
pub const BINARY_REQ_MIN_VER: u8 = 7;
pub const CMD_SEND_PATH_DISCOVERY_REQ: u8 = 52;
pub const CMD_SEND_CHANNEL_DATA: u8 = 62;

// Device-admin commands (app -> radio): node settings, key management, signing, sessions
pub const CMD_SET_ADVERT_NAME: u8 = 8;
pub const CMD_SET_RADIO_PARAMS: u8 = 11;
pub const CMD_SET_RADIO_TX_POWER: u8 = 12;
pub const CMD_SET_ADVERT_LATLON: u8 = 14;
pub const CMD_REBOOT: u8 = 19;
pub const CMD_SET_TUNING_PARAMS: u8 = 21;
pub const CMD_EXPORT_PRIVATE_KEY: u8 = 23;
pub const CMD_IMPORT_PRIVATE_KEY: u8 = 24;
pub const CMD_HAS_CONNECTION: u8 = 28;
pub const CMD_SIGN_START: u8 = 33;
pub const CMD_SIGN_DATA: u8 = 34;
pub const CMD_SIGN_FINISH: u8 = 35;
/// Largest total data the node buffers for a remote-sign session, advertised in the
/// `RESP_CODE_SIGN_START` reply and enforced on each `CMD_SIGN_DATA` append.
pub const MAX_SIGN_DATA_LEN: usize = 8 * 1024;
pub const CMD_SET_DEVICE_PIN: u8 = 37;
pub const CMD_SET_OTHER_PARAMS: u8 = 38;
pub const CMD_GET_CUSTOM_VARS: u8 = 40;
pub const CMD_SET_CUSTOM_VAR: u8 = 41;
pub const CMD_GET_ADVERT_PATH: u8 = 42;
pub const CMD_GET_TUNING_PARAMS: u8 = 43;
pub const CMD_FACTORY_RESET: u8 = 51;
pub const CMD_SET_FLOOD_SCOPE_KEY: u8 = 54;
pub const CMD_SET_AUTOADD_CONFIG: u8 = 58;
pub const CMD_GET_AUTOADD_CONFIG: u8 = 59;
pub const CMD_GET_ALLOWED_REPEAT_FREQ: u8 = 60;
pub const CMD_SET_PATH_HASH_MODE: u8 = 61;
pub const CMD_SET_DEFAULT_FLOOD_SCOPE: u8 = 63;
pub const CMD_GET_DEFAULT_FLOOD_SCOPE: u8 = 64;
pub const CMD_SEND_RAW_PACKET: u8 = 65;

/// `AUTOADD_CONFIG` policy bits: overwrite-oldest-when-full, plus one auto-add bit per advert role
pub const AUTO_ADD_OVERWRITE_OLDEST: u8 = 1 << 0;
pub const AUTO_ADD_CHAT: u8 = 1 << 1;
pub const AUTO_ADD_REPEATER: u8 = 1 << 2;
pub const AUTO_ADD_ROOM_SERVER: u8 = 1 << 3;
pub const AUTO_ADD_SENSOR: u8 = 1 << 4;

// Responses / pushes we receive (radio -> app)
pub const RESP_CODE_OK: u8 = 0;
pub const RESP_CODE_CONTACTS_START: u8 = 2;
pub const RESP_CODE_CONTACT: u8 = 3;
pub const RESP_CODE_END_OF_CONTACTS: u8 = 4;
pub const RESP_CODE_SELF_INFO: u8 = 5;
pub const RESP_CODE_SENT: u8 = 6;
pub const RESP_CODE_CONTACT_MSG_RECV: u8 = 7;
pub const RESP_CODE_CHANNEL_MSG_RECV: u8 = 8;
pub const RESP_CODE_CURR_TIME: u8 = 9;
pub const RESP_CODE_NO_MORE_MESSAGES: u8 = 10;
/// Reply to `CMD_EXPORT_CONTACT`: the shareable raw advert packet for a contact (or ourself)
pub const RESP_CODE_EXPORT_CONTACT: u8 = 11;
/// Reply to `CMD_GET_BATT_AND_STORAGE`: battery millivolts + storage used/total KB
pub const RESP_CODE_BATT_AND_STORAGE: u8 = 12;
pub const RESP_CODE_DEVICE_INFO: u8 = 13;
/// Reply to `CMD_EXPORT_PRIVATE_KEY`: the node's expanded Ed25519 private key (`code | key(64)`)
pub const RESP_CODE_PRIVATE_KEY: u8 = 14;
/// The command is recognized but its capability is turned off on this node
pub const RESP_CODE_DISABLED: u8 = 15;
/// v3+ variant of `RESP_CODE_CONTACT_MSG_RECV`, prefixing an SNR + 2 reserved bytes
pub const RESP_CODE_CONTACT_MSG_RECV_V3: u8 = 16;
/// v3+ variant of `RESP_CODE_CHANNEL_MSG_RECV`, prefixing an SNR + 2 reserved bytes
pub const RESP_CODE_CHANNEL_MSG_RECV_V3: u8 = 17;
/// Reply to `CMD_GET_CHANNEL`: the configured group channel at an index (name + 128-bit key)
pub const RESP_CODE_CHANNEL_INFO: u8 = 18;
/// Reply to `CMD_SIGN_START`: acknowledges a sign session, with the max data length the node
/// will buffer (`code | reserved(0) | max_len(4 LE)`).
pub const RESP_CODE_SIGN_START: u8 = 19;
/// Reply to `CMD_SIGN_FINISH`: the node's signature over the buffered data (`code | sig(64)`)
pub const RESP_CODE_SIGNATURE: u8 = 20;
/// Reply to `CMD_GET_CUSTOM_VARS`: `"name:value"` pairs joined with `,` (empty when none exist)
pub const RESP_CODE_CUSTOM_VARS: u8 = 21;
/// Reply to `CMD_GET_ADVERT_PATH`: recv timestamp + the path a contact's advert last arrived over
pub const RESP_CODE_ADVERT_PATH: u8 = 22;
/// Reply to `CMD_GET_TUNING_PARAMS`: rx delay base + airtime factor, in milli-units
pub const RESP_CODE_TUNING_PARAMS: u8 = 23;
/// Reply to `CMD_GET_STATS`, with the `STATS_TYPE_*` sub-type in its second byte
pub const RESP_CODE_STATS: u8 = 24;
/// `CMD_GET_STATS` sub-types: core device stats, radio stats (incl. airtime), packet counters
pub const STATS_TYPE_CORE: u8 = 0;
pub const STATS_TYPE_RADIO: u8 = 1;
pub const STATS_TYPE_PACKETS: u8 = 2;
/// Reply to `CMD_GET_AUTOADD_CONFIG`: the `AUTO_ADD_*` policy bitmask + auto-add max hops
pub const RESP_CODE_AUTOADD_CONFIG: u8 = 25;
/// Reply to `CMD_GET_ALLOWED_REPEAT_FREQ`: `(lower, upper)` u32 pairs of permitted repeat ranges
pub const RESP_CODE_ALLOWED_REPEAT_FREQ: u8 = 26;
/// Reply to `CMD_GET_DEFAULT_FLOOD_SCOPE`: scope name (31 bytes, NUL-padded) + 16-byte key, or
/// the bare code when no default scope is configured.
pub const RESP_CODE_DEFAULT_FLOOD_SCOPE: u8 = 28;
/// A structured channel datagram (GRP_DATA) delivered to the client, always with the SNR header
pub const RESP_CODE_CHANNEL_DATA_RECV: u8 = 27;
pub const PUSH_CODE_ADVERT: u8 = 0x80;
/// A DIRECT return path to a contact was learned, with its 32-byte pubkey
pub const PUSH_CODE_PATH_UPDATED: u8 = 0x81;
pub const PUSH_CODE_SEND_CONFIRMED: u8 = 0x82;
pub const PUSH_CODE_MSG_WAITING: u8 = 0x83;
/// A received RAW_CUSTOM packet's opaque payload, forwarded verbatim with its receive SNR/RSSI
pub const PUSH_CODE_RAW_DATA: u8 = 0x84;
/// A received CONTROL/discovery packet's payload, forwarded verbatim with its receive SNR/RSSI
pub const PUSH_CODE_CONTROL_DATA: u8 = 0x8E;
/// A server granted our login (reply to `CMD_SEND_LOGIN`): the role byte, the server's pubkey
/// prefix, its clock, the ACL permission byte, and its firmware level.
pub const PUSH_CODE_LOGIN_SUCCESS: u8 = 0x85;
/// A server rejected our login, with its pubkey prefix
pub const PUSH_CODE_LOGIN_FAIL: u8 = 0x86;
/// A peer's raw status stats block answering `CMD_SEND_STATUS_REQ`
pub const PUSH_CODE_STATUS_RESPONSE: u8 = 0x87;
/// `PUSH_CODE_LOG_RX_DATA`: a raw copy of every over-the-air frame received, `snr(1, quarter-dB) |
/// rssi(1) | raw frame`.
/// The app uses it as a mesh monitor.
/// It also counts the repeats of a sent channel message by matching these frames against its own send.
pub const PUSH_CODE_LOG_RX_DATA: u8 = 0x88;
/// A completed TRACE returned to its originator: the probed route plus per-hop SNR readings
pub const PUSH_CODE_TRACE_DATA: u8 = 0x89;
/// A newly-discovered contact (not known before): contains the full contact record so the client
/// can auto-add it, unlike `PUSH_CODE_ADVERT` which is a pubkey-only refresh of a known contact.
pub const PUSH_CODE_NEW_ADVERT: u8 = 0x8A;
/// A contact's telemetry (CayenneLPP records) answering `CMD_SEND_TELEMETRY_REQ`
pub const PUSH_CODE_TELEMETRY_RESPONSE: u8 = 0x8B;
/// A generic request's reply: the reflected tag (matched against `RESP_CODE_SENT`'s ack slot) and
/// the raw response body, answering `CMD_SEND_BINARY_REQ`.
pub const PUSH_CODE_BINARY_RESPONSE: u8 = 0x8C;
/// Both directions' routes from a completed path-discovery probe, answering
/// `CMD_SEND_PATH_DISCOVERY_REQ`.
pub const PUSH_CODE_PATH_DISCOVERY_RESPONSE: u8 = 0x8D;
/// A contact was deleted to make room for a new one (overwrite-oldest opt-in), with its
/// 32-byte pubkey so the client removes it from its list.
pub const PUSH_CODE_CONTACT_DELETED: u8 = 0x8F;
/// Contact storage is full and a new advert was dropped (overwrite-oldest off), no payload
pub const PUSH_CODE_CONTACTS_FULL: u8 = 0x90;
/// One chunk of an oversized node->app frame, reassembled by an app past
/// [`APP_TARGET_VER_FRAME_FRAGMENTS`] (see [`fragment_frame`]).
/// Tracks pending upstream PR #2888, so reconcile the opcode and layout if that PR changes.
pub const PUSH_CODE_FRAME_FRAGMENT: u8 = 0x91;

// Reason codes in the second byte of a RESP_CODE_ERR reply
pub const ERR_CODE_NOT_FOUND: u8 = 2;
pub const ERR_CODE_TABLE_FULL: u8 = 3;
pub const ERR_CODE_BAD_STATE: u8 = 4;
pub const ERR_CODE_FILE_IO_ERROR: u8 = 5;
pub const ERR_CODE_ILLEGAL_ARG: u8 = 6;

/// Text type byte inside a companion text message
pub const TXT_TYPE_PLAIN: u8 = 0;
/// A CLI command datagram (matches [`TxtType::CliData`]), delivered to the client as a CONTACT_MSG
/// like a plain text, but never ACKed.
///
/// [`TxtType::CliData`]: mesh_core::proto::meshcore::txt::TxtType::CliData
pub const TXT_TYPE_CLI_DATA: u8 = 1;
/// A signed text: the message body is prefixed with the 4-byte author pubkey prefix (matches
/// [`TxtType::SignedPlain`]).
///
/// [`TxtType::SignedPlain`]: mesh_core::proto::meshcore::txt::TxtType::SignedPlain
pub const TXT_TYPE_SIGNED_PLAIN: u8 = 2;
/// A CLI command that a v14 app runs on a contact (matches [`TxtType::CliCommand`]), sent like
/// CLI_DATA and never ACKed.
///
/// [`TxtType::CliCommand`]: mesh_core::proto::meshcore::txt::TxtType::CliCommand
pub const TXT_TYPE_CLI_COMMAND: u8 = 3;

/// Sizes inside a CONTACT record: a full pubkey, the fixed path field, and the padded name
pub const PUB_KEY_SIZE: usize = 32;
pub const MAX_PATH_SIZE: usize = 64;
pub const CONTACT_NAME_SIZE: usize = 32;
/// The 128-bit channel key inside a CHANNEL_INFO record, beside the [`CHANNEL_NAME_SIZE`] name
pub const CHANNEL_SECRET_SIZE: usize = 16;
/// `out_path_len` sentinel meaning "no path known"
pub const OUT_PATH_UNKNOWN: u8 = 0xFF;

/// Firmware identity reported in `RESP_CODE_DEVICE_INFO`.
/// `FIRMWARE_VER_CODE` is the protocol version a client parses to gate features (9+ owner/anon flows,
/// 13+ non-contact requests, 14+ run-CLI).
/// The version string is shown to the user for the device.
/// The manufacturer field is the board name, supplied by the host.
pub const FIRMWARE_VER_CODE: u8 = 14;
pub const FIRMWARE_VERSION: &str = concat!("mesh-rs-", env!("CARGO_PKG_VERSION"));

/// Companion frame fragmentation (node->app), for apps advertising `app_target_ver` >= this.
/// The value is one above the newest stock `FIRMWARE_VER_CODE`.
/// No stock app reassembles fragments (upstream PR #2888 closed unmerged), so a stock app must never reach it.
/// Raise it when stock reaches this value.
pub const APP_TARGET_VER_FRAME_FRAGMENTS: u8 = 15;
/// Fragment header width: `code(1) | frag_id(2 LE) | index(1) | count(1) | orig_type(1) |
/// orig_len(2 LE) | chunk_offset(2 LE)`.
pub const FRAME_FRAGMENT_HEADER_LEN: usize = 10;
/// Max chunk bytes per fragment, keeping each fragment frame within `MAX_FRAME_SIZE`
pub const FRAME_FRAGMENT_CHUNK_LEN: usize = MAX_FRAME_SIZE - FRAME_FRAGMENT_HEADER_LEN;
/// Maximum original frame length in bytes that is reassembled.
/// The buffer is sized by the `orig_len` field of the fragment header, which comes off the wire.
pub const MAX_REASSEMBLED_LEN: usize = 4096;
/// Bit 0 of the `CMD_SYNC_NEXT_MESSAGE` flags byte: a fragment ack (`frag_id`, index) follows
pub const SYNC_FLAG_FRAGMENT_ACK: u8 = 0x01;

/// Fixed-size fields of `RESP_CODE_SELF_INFO`, all but the trailing variable-length node name
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SelfInfoFields {
    pub public_key: [u8; 32],
    pub adv_type: u8,
    pub tx_power_dbm: i8,
    pub max_tx_power_dbm: i8,
    /// Advertised latitude, degrees * 1e6 (0 when location sharing is off)
    pub adv_lat: i32,
    /// Advertised longitude, degrees * 1e6 (0 when location sharing is off)
    pub adv_lon: i32,
    pub multi_acks: u8,
    pub adv_loc_policy: u8,
    /// Bitfield: env telemetry (bits 4-5), location telemetry (bits 2-3), base telemetry (bits 0-1)
    pub telemetry_mode: u8,
    pub manual_add_contacts: bool,
    /// Radio frequency in kHz (the wire encodes MHz * 1000)
    pub radio_freq_khz: u32,
    /// Radio bandwidth in Hz (the wire encodes kHz * 1000)
    pub radio_bw_hz: u32,
    pub radio_sf: u8,
    pub radio_cr: u8,
}

/// A decoded companion frame. Contacts are identified by the first 6 bytes of their pubkey
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompanionEvent {
    /// Reply to `CMD_APP_START`: the device's own identity, location/telemetry prefs, and radio
    /// settings, followed by its node name.
    SelfInfo { info: SelfInfoFields, node_name: Vec<u8> },
    /// A text message received by the firmware and delivered to us after `CMD_SYNC_NEXT_MESSAGE`.
    /// `path_len` is the wire route byte (`0xFF` for direct, packed hop count and hash size for
    /// flood).
    /// `snr` is the receive SNR in quarter-dB from the v3 frame.
    /// It is `None` for the pre-v3 frame, which has no SNR header.
    ContactMessage {
        from_prefix: [u8; 6],
        path_len: u8,
        txt_type: u8,
        /// A room post (`TXT_TYPE_SIGNED_PLAIN`) has the author's 4-byte pubkey prefix ahead of
        /// the text, split off here so `text` is clean. `None` for every other message kind.
        author_prefix: Option<[u8; 4]>,
        timestamp: u32,
        snr: Option<i8>,
        text: Vec<u8>,
    },
    /// A group text received by the firmware on a channel (after `CMD_SYNC_NEXT_MESSAGE`), keeping
    /// the sender's `"name: message"` folding.
    /// `path_len` is the wire route byte, and `snr` is quarter-dB from the v3 frame (`None` from
    /// pre-v3).
    ChannelMessage {
        channel: u8,
        path_len: u8,
        txt_type: u8,
        timestamp: u32,
        snr: Option<i8>,
        text: Vec<u8>,
    },
    /// A structured group datagram (GRP_DATA) received by the firmware on a channel.
    /// `path_len` is the wire route byte, `data_type` is the app kind, `data` the raw blob, and
    /// `snr` the receive SNR in quarter-dB.
    /// This frame always has the SNR header.
    ChannelData {
        channel: u8,
        path_len: u8,
        data_type: u16,
        snr: i8,
        data: Vec<u8>,
    },
    /// A refresh advert for a contact already in the firmware's table (pubkey only)
    Advert { public_key: [u8; 32] },
    /// `PUSH_CODE_NEW_ADVERT`: the full record of a newly-discovered contact, with the fields of
    /// [`Contact`](Self::Contact).
    NewAdvert {
        public_key: [u8; 32],
        adv_type: u8,
        flags: u8,
        out_path: Option<Path>,
        name: Vec<u8>,
        gps_lat: Option<i32>,
        gps_lon: Option<i32>,
        last_advert_ts: u32,
        lastmod: u32,
    },
    /// A message we sent was accepted for transmission.
    /// `is_flood` is the chosen route, `expected_ack` the CRC to match against a later `SendConfirmed`,
    /// and `est_timeout_ms` the ACK wait estimate.
    Sent {
        is_flood: bool,
        expected_ack: [u8; 4],
        est_timeout_ms: u32,
    },
    /// The remote confirmed delivery of one of our messages: `ack` is the CRC to match against the
    /// `expected_ack` we stashed when sending, `trip_time_ms` is the measured round trip.
    SendConfirmed { ack: [u8; 4], trip_time_ms: u32 },
    /// The firmware has a queued message, pulled with `CMD_SYNC_NEXT_MESSAGE`
    MessageWaiting,
    /// `PUSH_CODE_RAW_DATA`: a received RAW_CUSTOM packet's opaque application bytes, forwarded
    /// verbatim. `snr` is the receive SNR in quarter-dB, `rssi` the receive RSSI in dBm.
    RawData { snr: i8, rssi: i8, payload: Vec<u8> },
    /// `PUSH_CODE_LOG_RX_DATA`: a raw copy of a physically received frame (the mesh monitor feed).
    /// `snr` is the receive SNR in quarter-dB, `rssi` the RSSI in dBm, `frame` the raw bytes.
    LogRxData { snr: i8, rssi: i8, frame: Vec<u8> },
    /// `PUSH_CODE_CONTROL_DATA`: a received CONTROL/discovery packet's payload, forwarded verbatim.
    /// `snr` is in quarter-dB, `rssi` in dBm, and `path_len` is the flood hop count.
    /// Only zero-hop packets are delivered, so `path_len` is 0.
    ControlData {
        snr: i8,
        rssi: i8,
        path_len: u8,
        payload: Vec<u8>,
    },
    /// `CMD_SYNC_NEXT_MESSAGE` drained the queue
    NoMoreMessages,
    /// `RESP_CODE_CONTACTS_START`: a contacts enumeration begins.
    /// `total` is the size of the device's full contact table, not the filtered count of the records that follow.
    ContactsStart { total: u32 },
    /// `RESP_CODE_CONTACT`: one streamed contact record.
    /// `out_path` is the learned DIRECT route, with its `hash_size` from the `path_len` byte, and `None` when unknown.
    /// `lastmod` is the value of the client's `since` cursor.
    Contact {
        public_key: [u8; 32],
        adv_type: u8,
        flags: u8,
        out_path: Option<Path>,
        name: Vec<u8>,
        /// Advertised location in 1e-6 degrees, or `None` when the contact has no location (lat/lon
        /// are set together).
        gps_lat: Option<i32>,
        gps_lon: Option<i32>,
        last_advert_ts: u32,
        lastmod: u32,
    },
    /// `RESP_CODE_END_OF_CONTACTS`: the enumeration finished.
    /// `most_recent_lastmod` is the cursor for the next incremental sync.
    EndOfContacts { most_recent_lastmod: u32 },
    /// `RESP_CODE_DEVICE_INFO`: the device descriptor.
    /// `max_contacts` is the real table size, and the wire byte stores half of it.
    /// A `ble_pin` of `0` means the node's default PIN.
    /// `client_repeat` is whether the companion node also forwards packets.
    /// `path_hash_mode` is the originating path-hash width minus one.
    DeviceInfo {
        fw_ver: u8,
        max_contacts: u16,
        max_channels: u8,
        ble_pin: u32,
        build_date: Vec<u8>,
        model: Vec<u8>,
        version: Vec<u8>,
        client_repeat: bool,
        path_hash_mode: u8,
    },
    /// `RESP_CODE_EXPORT_CONTACT`: the shareable advert packet for a contact or this node.
    /// `CMD_IMPORT_CONTACT` accepts it on another node.
    ContactExported { advert: Vec<u8> },
    /// `RESP_CODE_CURR_TIME`: the device's wall clock, Unix seconds
    CurrTime { epoch: u32 },
    /// `RESP_CODE_BATT_AND_STORAGE`: battery voltage in millivolts and storage used/total in kB.
    /// This implementation appends a power-source byte, and a stock 11-byte response decodes with
    /// `None` for that field.
    BattAndStorage {
        battery_mv: u16,
        used_kb: u32,
        total_kb: u32,
        power_source: Option<mesh_core::power::PowerSource>,
    },
    /// `RESP_CODE_CHANNEL_INFO`: the group channel at a slot.
    /// An all-zero name and secret is an empty slot.
    /// An out-of-range slot returns ERR.
    ChannelInfo { index: u8, name: Vec<u8>, secret: [u8; 16] },
    /// `RESP_CODE_TUNING_PARAMS`: forwarding tuning, milli-units (e.g. 1000 = factor 1.0)
    TuningParams {
        rx_delay_base_milli: u32,
        airtime_factor_milli: u32,
    },
    /// `RESP_CODE_ADVERT_PATH`: the route a contact's advert last arrived over and the our-clock
    /// time it arrived. A miss instead answers `RESP_CODE_ERR` with `ERR_CODE_NOT_FOUND`.
    AdvertPath { recv_ts: u32, path: Path },
    /// `RESP_CODE_AUTOADD_CONFIG`: the contact auto-add policy bits and hop ceiling
    AutoAddInfo { config: u8, max_hops: u8 },
    /// `RESP_CODE_ALLOWED_REPEAT_FREQ`: client-repeat frequency ranges, kHz pairs (lower, upper)
    AllowedRepeatFreq { ranges_khz: Vec<(u32, u32)> },
    /// `RESP_CODE_DEFAULT_FLOOD_SCOPE`: the persisted default scope (name + key).
    /// `None` when the node floods unscoped by default.
    DefaultFloodScope { scope: Option<(Vec<u8>, [u8; 16])> },
    /// Contact storage is full, so a new contact was dropped (overwrite-oldest off)
    ContactsFull,
    /// A contact was deleted to make room for a new one (overwrite-oldest opt-in)
    ContactDeleted { public_key: [u8; 32] },
    /// A bare OK reply (no payload)
    Ok,
    /// `PUSH_CODE_PATH_UPDATED`: a DIRECT return path to this contact was learned
    PathUpdated { public_key: [u8; 32] },
    /// `PUSH_CODE_TELEMETRY_RESPONSE`: a contact's telemetry, identified by its 6-byte pubkey
    /// prefix, with `lpp` the raw CayenneLPP record bytes.
    TelemetryResponse { from_prefix: [u8; 6], lpp: Vec<u8> },
    /// `PUSH_CODE_BINARY_RESPONSE`: a generic request's reply.
    /// `tag` matches the ack slot of the `RESP_CODE_SENT` that answered the request.
    /// `data` is the raw reply body.
    BinaryResponse { tag: u32, data: Vec<u8> },
    /// `PUSH_CODE_PATH_DISCOVERY_RESPONSE`: both routes from a completed probe (`out_path` to the
    /// contact, `in_path` back), identified by the contact's 6-byte pubkey prefix.
    PathDiscoveryResponse {
        from_prefix: [u8; 6],
        out_path: Path,
        in_path: Path,
    },
    /// `PUSH_CODE_LOGIN_SUCCESS`: the server at `pubkey_prefix` granted our login.
    /// `timestamp` is the server's clock, `perms` the ACL byte, and `fw_ver` the server's firmware level.
    /// All three are zero on the legacy 8-byte frame.
    LoginSuccess {
        is_admin: u8,
        pubkey_prefix: [u8; 6],
        timestamp: u32,
        perms: u8,
        fw_ver: u8,
    },
    /// `PUSH_CODE_LOGIN_FAIL`: the server at `pubkey_prefix` rejected our login
    LoginFail { pubkey_prefix: [u8; 6] },
    /// `PUSH_CODE_STATUS_RESPONSE`: the raw status stats block from the peer at `pubkey_prefix`
    StatusResponse { pubkey_prefix: [u8; 6], data: Vec<u8> },
    /// `RESP_CODE_STATS`: a stats block answering `CMD_GET_STATS`.
    /// `stats_type` is the `STATS_TYPE_*` sub-type and selects the layout of `data`.
    /// `data` is the block body after the type byte.
    Stats { stats_type: u8, data: Vec<u8> },
    /// `PUSH_CODE_TRACE_DATA`: a completed TRACE returned to its originator.
    /// `path_hashes` is the flat route, with `1 << (flags & 3)` bytes per hop.
    /// `path_snrs` has one quarter-dB reading per hop, and `final_snr` is our receive SNR.
    TraceData {
        tag: u32,
        auth_code: u32,
        flags: u8,
        path_hashes: Vec<u8>,
        path_snrs: Vec<i8>,
        final_snr: i8,
    },
    /// A command failed.
    /// `reason` is the `ERR_CODE_*` byte that the firmware always appends.
    /// It is `None` only for a legacy 1-byte ERR frame.
    Err { reason: Option<u8> },
    /// `RESP_CODE_CLI_REPLY`: the reply text answering a `CMD_RUN_CLI_COMMAND`.
    /// When the command had a correlation prefix, the reply begins with it.
    CliReply { text: Vec<u8> },
    /// `RESP_CODE_CUSTOM_VARS`: `"name:value"` pairs joined with `,`, empty when the node has none
    CustomVars { vars: Vec<u8> },
    /// `RESP_CODE_PRIVATE_KEY`: the node's private key
    PrivateKey {
        key: mesh_core::proto::meshcore::identity::ExpandedKey,
    },
    /// `RESP_CODE_SIGN_START`: a sign session is open for up to `max_len` bytes of data
    SignStarted { max_len: u32 },
    /// `RESP_CODE_SIGNATURE`: the node's signature over the data of the sign session
    Signature { sig: [u8; 64] },
    /// `RESP_CODE_DISABLED`: the command's capability is turned off on this node
    Disabled,
    /// Any opcode we don't model yet (kept so callers can log/ignore it)
    Other(u8),
}

/// A decoded inbound command from a client app (the server direction): the `CMD_*` opcodes a
/// client sends. Contacts are 6-byte pubkey prefixes.
#[derive(Debug, PartialEq, Eq)]
pub enum CompanionCommand {
    /// `CMD_APP_START`: the client announces itself by name, answered with `RESP_CODE_SELF_INFO`.
    /// The 7 bytes after the opcode are reserved.
    /// The protocol version is negotiated separately by `CMD_DEVICE_QUERY`.
    AppStart {
        app_name: Vec<u8>,
    },
    /// `CMD_DEVICE_QUERY`: the client reports the protocol version it targets and requests the
    /// device descriptor. The server latches the version and replies with `RESP_CODE_DEVICE_INFO`.
    DeviceQuery {
        app_target_ver: u8,
    },
    /// `CMD_SEND_TXT_MSG`: the client requests a text to a contact prefix
    SendText {
        txt_type: u8,
        attempt: u8,
        timestamp: u32,
        dest_prefix: [u8; 6],
        text: Vec<u8>,
    },
    /// `CMD_RUN_CLI_COMMAND`: run `text` through the node CLI and answer one `RESP_CODE_CLI_REPLY`
    RunCli {
        text: Vec<u8>,
    },
    /// `CMD_SEND_CHANNEL_TXT_MSG`: post a text on the configured group channel at `channel_idx`
    SendChannelText {
        txt_type: u8,
        channel_idx: u8,
        timestamp: u32,
        text: Vec<u8>,
    },
    /// `CMD_SEND_CHANNEL_DATA`: post a binary datagram on the channel at `channel_idx`.
    /// `direct_path` is `None` for a flood (`path_len` 0xFF on the wire) or the route to steer the
    /// datagram DIRECT along.
    SendChannelData {
        channel_idx: u8,
        direct_path: Option<Path>,
        data_type: u16,
        data: Vec<u8>,
    },
    /// `CMD_SEND_RAW_DATA`: originate a RAW_CUSTOM packet with opaque application bytes,
    /// routed DIRECT along `direct_path`.
    /// RAW_CUSTOM is DIRECT-only, so the server rejects a flood request (`direct_path` `None`).
    SendRawData {
        direct_path: Option<Path>,
        payload: Vec<u8>,
    },
    /// `CMD_SEND_RAW_PACKET`: transmit `packet`, a complete mesh packet built by the app, unchanged.
    /// `priority` is upstream's transmit priority, where 0 is sent first.
    SendRawPacket {
        priority: u8,
        packet: Vec<u8>,
    },
    /// `CMD_SEND_ANON_REQ`: send an ANON_REQ to the node at `pubkey`, with opaque `data` such
    /// as a room-server login.
    SendAnonReq {
        pubkey: [u8; 32],
        data: Vec<u8>,
    },
    /// `CMD_SEND_CONTROL_DATA`: originate a zero-hop CONTROL/discovery packet.
    /// `payload` is the plaintext control bytes, starting with the control byte.
    /// The `0x80` marker bit of the control byte must be set.
    SendControlData {
        payload: Vec<u8>,
    },
    /// `CMD_GET_STATS`: read a stats block, with `stats_type` selecting the `STATS_TYPE_*` sub-type
    GetStats {
        stats_type: u8,
    },
    /// `CMD_GET_CONTACTS`: enumerate contacts, optionally only those modified after `since`
    GetContacts {
        since: Option<u32>,
    },
    /// `CMD_GET_DEVICE_TIME`: request the node's current epoch, answered with `RESP_CODE_CURR_TIME`
    GetDeviceTime,
    /// `CMD_SET_DEVICE_TIME`: set the node's clock to `epoch` (Unix seconds)
    SetDeviceTime {
        epoch: u32,
    },
    /// `CMD_GET_BATT_AND_STORAGE`: request battery + storage stats (`RESP_CODE_BATT_AND_STORAGE`)
    GetBattAndStorage,
    /// `CMD_GET_CHANNEL`: request a group channel.
    /// `Some(index)` reads one slot.
    /// `None` (no index byte) reads the full list, with one `CHANNEL_INFO` per slot.
    /// The full list is for batch clients, because the stock app polls per slot.
    GetChannel {
        index: Option<u8>,
    },
    /// `CMD_SET_CHANNEL`: write a group channel at `channel_idx`: its `name` (zero-padding stripped) and
    /// 128-bit `secret`. Only the 128-bit key is supported, so a 256-bit frame decodes as unsupported.
    SetChannel {
        channel_idx: u8,
        name: Vec<u8>,
        secret: [u8; 16],
    },
    /// `CMD_SYNC_NEXT_MESSAGE`: pull the next queued inbound message.
    /// `frag_ack` acks an earlier fragment `(frag_id, index)`, so the server sends the next one.
    /// It is `None` on the plain 1-byte form.
    SyncNextMessage {
        frag_ack: Option<(u16, u8)>,
    },
    /// `CMD_SEND_SELF_ADVERT`: broadcast our signed self-advert, flooded (`flood`) or zero-hop
    SendSelfAdvert {
        flood: bool,
    },
    /// `CMD_SEND_TRACE_PATH`: send a TRACE route probe DIRECT along `path` (flat hop hashes, each
    /// `1 << (flags & 3)` bytes). The completed trace returns as `PUSH_CODE_TRACE_DATA`.
    SendTracePath {
        tag: u32,
        auth_code: u32,
        flags: u8,
        path: Vec<u8>,
    },
    /// `CMD_SEND_TELEMETRY_REQ`: request telemetry from a contact (by full pubkey), or local node
    /// telemetry when `None`.
    /// Answered via `PUSH_CODE_TELEMETRY_RESPONSE`.
    SendTelemetryReq {
        to: Option<[u8; 32]>,
    },
    /// `CMD_SEND_PATH_DISCOVERY_REQ`: probe both directions of the route to a contact (by full
    /// pubkey) via a forced-flood telemetry request whose reply is a PATH-return.
    /// Answered via `PUSH_CODE_PATH_DISCOVERY_RESPONSE`.
    SendPathDiscovery {
        public_key: [u8; 32],
    },
    /// `CMD_SEND_BINARY_REQ`: send a generic request (`req_type` + raw payload) to a contact.
    /// The reply arrives as `PUSH_CODE_BINARY_RESPONSE`, matched by the `RESP_CODE_SENT` tag.
    SendBinaryReq {
        to: [u8; 32],
        req_type: u8,
        data: Vec<u8>,
    },
    /// `CMD_SEND_LOGIN`: log into the server at `public_key` with `password` (the C string up to
    /// the first NUL or end of frame). The async reply is `PUSH_CODE_LOGIN_SUCCESS`/`_FAIL`.
    SendLogin {
        public_key: [u8; 32],
        password: Vec<u8>,
    },
    /// `CMD_SEND_STATUS_REQ`: request status stats from the peer at `public_key`.
    /// The reply arrives as `PUSH_CODE_STATUS_RESPONSE`.
    SendStatusReq {
        public_key: [u8; 32],
    },
    /// `CMD_LOGOUT`: disconnect from the server at `public_key` (a local forget, answered OK)
    Logout {
        public_key: [u8; 32],
    },
    /// `CMD_GET_TUNING_PARAMS`: read rx delay base + airtime factor (`RESP_CODE_TUNING_PARAMS`)
    GetTuningParams,
    /// `CMD_GET_CUSTOM_VARS`: list the node's custom variables (`RESP_CODE_CUSTOM_VARS`)
    GetCustomVars,
    /// `CMD_GET_AUTOADD_CONFIG`: read the contact auto-add policy (`RESP_CODE_AUTOADD_CONFIG`)
    GetAutoaddConfig,
    /// `CMD_GET_DEFAULT_FLOOD_SCOPE`: read the default flood-scope name + key
    /// (`RESP_CODE_DEFAULT_FLOOD_SCOPE`).
    GetDefaultFloodScope,
    /// `CMD_GET_ALLOWED_REPEAT_FREQ`: read the frequency ranges a client repeater may use
    /// (`RESP_CODE_ALLOWED_REPEAT_FREQ`).
    GetAllowedRepeatFreq,
    /// `CMD_GET_ADVERT_PATH`: read the path `public_key`'s advert last arrived over
    /// (`RESP_CODE_ADVERT_PATH`, or `ERR_CODE_NOT_FOUND` when untracked).
    /// The wire layout is a reserved byte and then the 32-byte key.
    GetAdvertPath {
        public_key: [u8; 32],
    },
    /// `CMD_HAS_CONNECTION`: query whether a keep-alive login session to this server is active
    /// (OK when it is, `ERR_CODE_NOT_FOUND` when not).
    HasConnection {
        public_key: [u8; 32],
    },
    /// `CMD_SET_ADVERT_NAME`: set the node's display name (the whole payload is the UTF-8 name)
    SetAdvertName {
        name: Vec<u8>,
    },
    /// `CMD_SET_ADVERT_LATLON`: set the advertised location (lat/lon in 1e-6 degrees).
    /// `(0, 0)` is the "not sharing" sentinel that clears the location.
    SetAdvertLatLon {
        lat: i32,
        lon: i32,
    },
    /// `CMD_SET_RADIO_PARAMS`: set the radio params (`freq` in kHz, `bandwidth` in Hz, SF, CR) and the
    /// repeat mode, which a frame without the byte turns off.
    SetRadioParams {
        freq_khz: u32,
        bandwidth_hz: u32,
        spreading_factor: u8,
        coding_rate: u8,
        client_repeat: bool,
    },
    /// `CMD_SET_RADIO_TX_POWER`: set the radio TX power (dBm)
    SetRadioTxPower {
        dbm: i8,
    },
    /// `CMD_SET_TUNING_PARAMS`: set rx delay base and airtime factor (both in milli-units)
    SetTuningParams {
        rx_delay_base_milli: u32,
        airtime_factor_milli: u32,
    },
    /// `CMD_SET_OTHER_PARAMS`: contact/telemetry/location prefs.
    /// `manual_add` is required.
    /// The telemetry mode, advert location policy, and `multi_acks` bytes are optional trailing bytes.
    SetOtherParams {
        manual_add: u8,
        telemetry_modes: Option<u8>,
        advert_loc_policy: Option<u8>,
        multi_acks: Option<u8>,
    },
    /// `CMD_SET_CUSTOM_VAR`: set a named custom variable (`name:value` on the wire)
    SetCustomVar {
        name: Vec<u8>,
        value: Vec<u8>,
    },
    /// `CMD_SET_DEVICE_PIN`: a new BLE pairing PIN, or `0` to fall back to the node's default
    SetDevicePin {
        pin: u32,
    },
    /// `CMD_SET_AUTOADD_CONFIG`: auto-add policy bits, with an optional trailing max-hops byte
    SetAutoaddConfig {
        config: u8,
        max_hops: Option<u8>,
    },
    /// `CMD_SET_DEFAULT_FLOOD_SCOPE`: set (or clear) the default flood scope.
    /// A NUL-terminated name plus a 16-byte key sets it, and an empty payload clears it (unscoped).
    /// `name` is empty when clearing, or when the client sent a payload shorter than the fixed width.
    SetDefaultFloodScope {
        name: Vec<u8>,
        key: Option<[u8; 16]>,
    },
    /// `CMD_SET_FLOOD_SCOPE_KEY`: override the send scope for this session, or send unscoped
    SetFloodScopeKey {
        scope: FloodScope,
    },
    /// `CMD_SET_PATH_HASH_MODE`: originating path-hash width, payload `[reserved:u8][mode:u8]`
    SetPathHashMode {
        mode: u8,
    },
    /// `CMD_REBOOT`: reboot the device (guarded by a `"reboot"` magic payload)
    Reboot,
    /// `CMD_FACTORY_RESET`: wipe device storage and reboot (guarded by a `"reset"` magic payload)
    FactoryReset,
    /// `CMD_EXPORT_PRIVATE_KEY`: read the node's private key back over the link
    ExportPrivateKey,
    /// `CMD_IMPORT_PRIVATE_KEY`: replace the node's keypair with a 64-byte expanded Ed25519 private
    /// key (`clamped_scalar(32) || prefix(32)`). A shorter frame fails the decode.
    ImportPrivateKey {
        key: mesh_core::proto::meshcore::identity::ExpandedKey,
    },
    /// `CMD_SIGN_START`: begin buffering client data to sign with the node key
    SignStart,
    SignData {
        chunk: Vec<u8>,
    },
    /// `CMD_SIGN_FINISH`: sign the buffered data, answered with `RESP_CODE_SIGNATURE`
    SignFinish,
    /// `CMD_ADD_UPDATE_CONTACT`: the client pushes a full contact record (the `RESP_CODE_CONTACT`
    /// layout) to add or update.
    /// GPS and the trailing `lastmod` are optional, and the node uses its own clock for a missing `lastmod`.
    AddUpdateContact {
        public_key: [u8; 32],
        adv_type: u8,
        flags: u8,
        out_path: Option<Path>,
        name: Vec<u8>,
        /// The pushed location in 1e-6 degrees, or `None` when the record omitted the optional GPS
        /// block (lat/lon are set together).
        gps_lat: Option<i32>,
        gps_lon: Option<i32>,
        last_advert_ts: u32,
        lastmod: Option<u32>,
    },
    /// `CMD_RESET_PATH`: forget the cached return path to a contact so the next send re-floods
    /// and re-learns the route.
    ResetPath {
        public_key: [u8; 32],
    },
    /// `CMD_REMOVE_CONTACT`: drop a contact by full public key
    RemoveContact {
        public_key: [u8; 32],
    },
    /// `CMD_SHARE_CONTACT`: re-broadcast a contact's stored advert zero-hop over the mesh
    ShareContact {
        public_key: [u8; 32],
    },
    /// `CMD_EXPORT_CONTACT`: export the shareable advert packet for a contact, or for this node
    /// when no key is given. Answered with `RESP_CODE_EXPORT_CONTACT`.
    ExportContact {
        public_key: Option<[u8; 32]>,
    },
    /// `CMD_IMPORT_CONTACT`: import a shareable advert packet (as produced by an export)
    ImportContact {
        advert: Vec<u8>,
    },
    /// `CMD_GET_CONTACT_BY_KEY`: look up one contact by full public key, answered with a single
    /// `RESP_CODE_CONTACT` record.
    GetContactByKey {
        public_key: [u8; 32],
    },
    /// Any command opcode we don't model yet (kept so the server can answer `RESP_CODE_ERR`)
    Other(u8),
}

/// The common core of a 148-byte contact record: `pubkey(32) | type(1) | flags(1) | out_path_len(1)
/// | out_path(64) | name(32, NUL-padded) | last_advert(4 LE)`. Any trailing GPS/lastmod is read at
/// the call site, since it differs per opcode.
struct ContactRecord<'a> {
    public_key: [u8; PUB_KEY_SIZE],
    adv_type: u8,
    /// Client-managed flags byte (LSB favourite, upper bits telemetry permissions)
    flags: u8,
    /// The learned DIRECT return route, or `None` when no path is known (`OUT_PATH_UNKNOWN`)
    out_path: Option<Path>,
    /// The name field with its zero padding trimmed
    name: &'a [u8],
    last_advert_ts: u32,
}

/// Decode a contact-record `out_path` field: the encoded `path_len` byte (top two bits are
/// `hash_size - 1`) then a fixed [`MAX_PATH_SIZE`] buffer whose leading `hop_count * hash_size` bytes
/// are the route. `OUT_PATH_UNKNOWN` yields `None`, an overrun or reserved hash-size is [`ProtoError::BadHeader`].
fn decode_contact_out_path(len_byte: u8, buf: &[u8]) -> Result<Option<Path>, ProtoError> {
    if len_byte == OUT_PATH_UNKNOWN {
        return Ok(None);
    }
    let (hop_count, hash_size) = decode_path_len(len_byte)?;
    let path_bytes = hop_count * usize::from(hash_size);
    let hops = buf.get(..path_bytes).ok_or(ProtoError::BadHeader)?.to_vec();
    Ok(Some(Path::new(hash_size, hops)?))
}

/// Read a variable `path_len(1) | hop bytes` field where `OUT_PATH_UNKNOWN` means flood (no route).
/// The length byte encodes `hash_size` in its top bits, so decode through [`Path`].
fn read_direct_path(r: &mut Reader) -> Result<Option<Path>, ProtoError> {
    let len_byte = r.u8()?;
    if len_byte == OUT_PATH_UNKNOWN {
        return Ok(None);
    }
    Ok(Some(Path::read_len_and_hops(len_byte, r)?))
}

/// Read the common contact-record core, leaving any trailing GPS/lastmod for the caller
fn decode_contact_record<'a>(r: &mut Reader<'a>) -> Result<ContactRecord<'a>, ProtoError> {
    let public_key = r.array32()?;
    let adv_type = r.u8()?;
    let flags = r.u8()?;
    let out_path_len = r.u8()?;
    let out_path = decode_contact_out_path(out_path_len, r.take(MAX_PATH_SIZE)?)?;
    let name = r.c_str(CONTACT_NAME_SIZE)?;
    let last_advert_ts = r.u32_le()?;
    Ok(ContactRecord {
        public_key,
        adv_type,
        flags,
        out_path,
        name,
        last_advert_ts,
    })
}

/// Read the `gps_lat(4 LE) | gps_lon(4 LE)` of a contact record.
/// `(0, 0)` is the wire sentinel for "no location", so it is returned as `None`.
fn read_contact_gps(r: &mut Reader) -> Result<(Option<i32>, Option<i32>), ProtoError> {
    Ok(match (r.i32_le()?, r.i32_le()?) {
        (0, 0) => (None, None),
        (lat, lon) => (Some(lat), Some(lon)),
    })
}

/// Split a received text body into its author prefix and clean text.
/// A room post (`TXT_TYPE_SIGNED_PLAIN`) starts with the author's 4-byte pubkey prefix.
/// A body shorter than the prefix is returned as text.
fn split_author_prefix(txt_type: u8, body: &[u8]) -> (Option<[u8; 4]>, Vec<u8>) {
    if txt_type == TXT_TYPE_SIGNED_PLAIN
        && let Some((prefix, text)) = body.split_first_chunk::<4>()
    {
        (Some(*prefix), text.to_vec())
    } else {
        (None, body.to_vec())
    }
}

/// Decode one companion frame (opcode byte + payload) into a [`CompanionEvent`].
///
/// # Errors
/// [`ProtoError::Truncated`] if a modeled frame is too short for its fixed fields.
pub fn decode(frame: &[u8]) -> Result<CompanionEvent, ProtoError> {
    let mut r = Reader::new(frame);
    let code = r.u8()?;
    Ok(match code {
        RESP_CODE_OK => CompanionEvent::Ok,
        RESP_CODE_ERR => {
            // second byte is the ERR_CODE_* reason, a legacy 1-byte ERR has none
            let reason = (r.remaining() > 0).then(|| r.u8()).transpose()?;
            CompanionEvent::Err { reason }
        }
        RESP_CODE_SELF_INFO => {
            // adv_type(1) | tx_power(i8) | max_tx_power(i8) | pubkey(32) | adv_lat(4 LE) |
            // adv_lon(4 LE) | multi_acks(1) | adv_loc_policy(1) | telemetry_mode(1) |
            // manual_add(1) | freq(4 LE, kHz) | bw(4 LE, Hz) | sf(1) | cr(1) | node_name.
            let adv_type = r.u8()?;
            let tx_power_dbm = r.i8()?;
            let max_tx_power_dbm = r.i8()?;
            let public_key = r.array32()?;
            let adv_lat = r.i32_le()?;
            let adv_lon = r.i32_le()?;
            let multi_acks = r.u8()?;
            let adv_loc_policy = r.u8()?;
            let telemetry_mode = r.u8()?;
            let manual_add_contacts = r.u8()? != 0;
            let radio_freq_khz = r.u32_le()?;
            let radio_bw_hz = r.u32_le()?;
            let radio_sf = r.u8()?;
            let radio_cr = r.u8()?;
            CompanionEvent::SelfInfo {
                info: SelfInfoFields {
                    public_key,
                    adv_type,
                    tx_power_dbm,
                    max_tx_power_dbm,
                    adv_lat,
                    adv_lon,
                    multi_acks,
                    adv_loc_policy,
                    telemetry_mode,
                    manual_add_contacts,
                    radio_freq_khz,
                    radio_bw_hz,
                    radio_sf,
                    radio_cr,
                },
                node_name: r.rest().to_vec(),
            }
        }
        RESP_CODE_SENT => {
            // route_flag(1) | expected_ack(4) | est_timeout_ms(4 LE)
            let is_flood = r.u8()? != 0;
            let expected_ack = r.array::<4>()?;
            let est_timeout_ms = r.u32_le()?;
            CompanionEvent::Sent {
                is_flood,
                expected_ack,
                est_timeout_ms,
            }
        }
        RESP_CODE_CONTACT_MSG_RECV => {
            // prefix(6) | path_len(1) | txt_type(1) | timestamp(4 LE) | [author(4) when signed] | text
            let from_prefix = r.array::<6>()?;
            let path_len = r.u8()?;
            let txt_type = r.u8()?;
            let timestamp = r.u32_le()?;
            let (author_prefix, text) = split_author_prefix(txt_type, r.rest());
            CompanionEvent::ContactMessage {
                from_prefix,
                path_len,
                txt_type,
                author_prefix,
                timestamp,
                snr: None,
                text,
            }
        }
        RESP_CODE_CONTACT_MSG_RECV_V3 => {
            // snr(i8) | reserved(2) | prefix(6) | path_len(1) | txt_type(1) | timestamp(4 LE) |
            // [author(4) when signed] | text.
            let snr = r.i8()?;
            let _reserved = r.array::<2>()?;
            let from_prefix = r.array::<6>()?;
            let path_len = r.u8()?;
            let txt_type = r.u8()?;
            let timestamp = r.u32_le()?;
            let (author_prefix, text) = split_author_prefix(txt_type, r.rest());
            CompanionEvent::ContactMessage {
                from_prefix,
                path_len,
                txt_type,
                author_prefix,
                timestamp,
                snr: Some(snr),
                text,
            }
        }
        RESP_CODE_CHANNEL_MSG_RECV => {
            // channel(1) | path_len(1) | txt_type(1) | timestamp(4 LE) | text
            let channel = r.u8()?;
            let path_len = r.u8()?;
            let txt_type = r.u8()?;
            let timestamp = r.u32_le()?;
            CompanionEvent::ChannelMessage {
                channel,
                path_len,
                txt_type,
                timestamp,
                snr: None,
                text: r.rest().to_vec(),
            }
        }
        RESP_CODE_CHANNEL_MSG_RECV_V3 => {
            // snr(i8) | reserved(2) | channel(1) | path_len(1) | txt_type(1) | timestamp(4 LE) | text
            let snr = r.i8()?;
            let _reserved = r.array::<2>()?;
            let channel = r.u8()?;
            let path_len = r.u8()?;
            let txt_type = r.u8()?;
            let timestamp = r.u32_le()?;
            CompanionEvent::ChannelMessage {
                channel,
                path_len,
                txt_type,
                timestamp,
                snr: Some(snr),
                text: r.rest().to_vec(),
            }
        }
        RESP_CODE_CHANNEL_DATA_RECV => {
            // snr(i8) | reserved(2) | channel(1) | path_len(1) | data_type(2 LE) | data_len(1) | data
            let snr = r.i8()?;
            let _reserved = r.array::<2>()?;
            let channel = r.u8()?;
            let path_len = r.u8()?;
            let data_type = r.u16_le()?;
            let data_len = usize::from(r.u8()?);
            CompanionEvent::ChannelData {
                channel,
                path_len,
                data_type,
                snr,
                data: r.take(data_len)?.to_vec(),
            }
        }
        RESP_CODE_NO_MORE_MESSAGES => CompanionEvent::NoMoreMessages,
        RESP_CODE_CONTACTS_START => CompanionEvent::ContactsStart { total: r.u32_le()? },
        RESP_CODE_CONTACT => {
            // full contact record, then gps(8) | lastmod(4 LE)
            let rec = decode_contact_record(&mut r)?;
            let (gps_lat, gps_lon) = read_contact_gps(&mut r)?;
            let lastmod = r.u32_le()?;
            CompanionEvent::Contact {
                public_key: rec.public_key,
                adv_type: rec.adv_type,
                flags: rec.flags,
                out_path: rec.out_path,
                name: rec.name.to_vec(),
                gps_lat,
                gps_lon,
                last_advert_ts: rec.last_advert_ts,
                lastmod,
            }
        }
        RESP_CODE_END_OF_CONTACTS => CompanionEvent::EndOfContacts {
            most_recent_lastmod: r.u32_le()?,
        },
        RESP_CODE_DEVICE_INFO => {
            // fw_ver(1) | max_contacts/2(1) | max_channels(1) | ble_pin(4) | build_date(12) |
            // model(40, NUL-padded) | version(20, NUL-padded) | client_repeat(1, v9+) |
            // path_hash_mode(1, v10+).
            let fw_ver = r.u8()?;
            let max_contacts = u16::from(r.u8()?) * 2;
            let max_channels = r.u8()?;
            let ble_pin = r.u32_le()?;
            let build_date = r.c_str(12)?.to_vec();
            let model = r.c_str(40)?.to_vec();
            let version = r.c_str(20)?.to_vec();
            // Firmware without these fields does not repeat and originates 1-byte path hashes
            let client_repeat = r.u8().unwrap_or(0) != 0;
            let path_hash_mode = r.u8().unwrap_or(0);
            CompanionEvent::DeviceInfo {
                fw_ver,
                max_contacts,
                max_channels,
                ble_pin,
                build_date,
                model,
                version,
                client_repeat,
                path_hash_mode,
            }
        }
        PUSH_CODE_ADVERT => CompanionEvent::Advert {
            public_key: r.array32()?,
        },
        PUSH_CODE_NEW_ADVERT => {
            // full contact record, then gps(8) | lastmod(4 LE)
            let rec = decode_contact_record(&mut r)?;
            let (gps_lat, gps_lon) = read_contact_gps(&mut r)?;
            CompanionEvent::NewAdvert {
                public_key: rec.public_key,
                adv_type: rec.adv_type,
                flags: rec.flags,
                out_path: rec.out_path,
                name: rec.name.to_vec(),
                gps_lat,
                gps_lon,
                last_advert_ts: rec.last_advert_ts,
                lastmod: r.u32_le()?,
            }
        }
        PUSH_CODE_SEND_CONFIRMED => {
            // ack(4) | trip_time_ms(4 LE)
            let ack = r.array::<4>()?;
            let trip_time_ms = r.u32_le()?;
            CompanionEvent::SendConfirmed { ack, trip_time_ms }
        }
        PUSH_CODE_MSG_WAITING => CompanionEvent::MessageWaiting,
        PUSH_CODE_RAW_DATA => {
            // snr(1, quarter-dB) | rssi(1) | reserved(1) | payload
            let snr = r.u8()?.cast_signed();
            let rssi = r.u8()?.cast_signed();
            let _reserved = r.u8()?;
            CompanionEvent::RawData {
                snr,
                rssi,
                payload: r.rest().to_vec(),
            }
        }
        PUSH_CODE_CONTROL_DATA => {
            // snr(1, quarter-dB) | rssi(1) | path_len(1) | payload
            let snr = r.u8()?.cast_signed();
            let rssi = r.u8()?.cast_signed();
            let path_len = r.u8()?;
            CompanionEvent::ControlData {
                snr,
                rssi,
                path_len,
                payload: r.rest().to_vec(),
            }
        }
        PUSH_CODE_PATH_UPDATED => CompanionEvent::PathUpdated {
            public_key: r.array32()?,
        },
        PUSH_CODE_TELEMETRY_RESPONSE => {
            // reserved(1) | pubkey_prefix(6) | CayenneLPP records
            let _reserved = r.u8()?;
            let from_prefix = r.array::<6>()?;
            CompanionEvent::TelemetryResponse {
                from_prefix,
                lpp: r.rest().to_vec(),
            }
        }
        PUSH_CODE_BINARY_RESPONSE => {
            // reserved(1) | tag(4 LE) | reply body
            let _reserved = r.u8()?;
            CompanionEvent::BinaryResponse {
                tag: r.u32_le()?,
                data: r.rest().to_vec(),
            }
        }
        PUSH_CODE_PATH_DISCOVERY_RESPONSE => {
            // reserved(1) | pubkey_prefix(6) | out_path(path_len + hops) | in_path(path_len +
            // hops). Each path_len byte encodes hash_size in its top bits.
            let _reserved = r.u8()?;
            let from_prefix = r.array::<6>()?;
            let out_path = Path::read(&mut r)?;
            let in_path = Path::read(&mut r)?;
            CompanionEvent::PathDiscoveryResponse {
                from_prefix,
                out_path,
                in_path,
            }
        }
        PUSH_CODE_LOGIN_SUCCESS => {
            // is_admin(1) | pubkey_prefix(6) | [timestamp(4 LE) | perms(1) | fw_ver(1)].
            // The bracketed fields are absent on the legacy 8-byte frame and are decoded as zeros.
            let is_admin = r.u8()?;
            let pubkey_prefix = r.array::<6>()?;
            let (timestamp, perms, fw_ver) = if r.remaining() >= 6 {
                (r.u32_le()?, r.u8()?, r.u8()?)
            } else {
                (0, 0, 0)
            };
            CompanionEvent::LoginSuccess {
                is_admin,
                pubkey_prefix,
                timestamp,
                perms,
                fw_ver,
            }
        }
        PUSH_CODE_LOGIN_FAIL => {
            // reserved(1) | pubkey_prefix(6)
            let _reserved = r.u8()?;
            CompanionEvent::LoginFail {
                pubkey_prefix: r.array::<6>()?,
            }
        }
        PUSH_CODE_STATUS_RESPONSE => {
            // reserved(1) | pubkey_prefix(6) | status stats block
            let _reserved = r.u8()?;
            let pubkey_prefix = r.array::<6>()?;
            CompanionEvent::StatusResponse {
                pubkey_prefix,
                data: r.rest().to_vec(),
            }
        }
        RESP_CODE_EXPORT_CONTACT => CompanionEvent::ContactExported {
            advert: r.rest().to_vec(),
        },
        RESP_CODE_CURR_TIME => CompanionEvent::CurrTime { epoch: r.u32_le()? },
        RESP_CODE_BATT_AND_STORAGE => CompanionEvent::BattAndStorage {
            battery_mv: r.u16_le()?,
            used_kb: r.u32_le()?,
            total_kb: r.u32_le()?,
            power_source: r.u8().ok().map(mesh_core::power::PowerSource::from_u8),
        },
        RESP_CODE_CHANNEL_INFO => CompanionEvent::ChannelInfo {
            index: r.u8()?,
            name: r.c_str(CHANNEL_NAME_SIZE)?.to_vec(),
            secret: r.array::<CHANNEL_SECRET_SIZE>()?,
        },
        RESP_CODE_TUNING_PARAMS => CompanionEvent::TuningParams {
            rx_delay_base_milli: r.u32_le()?,
            airtime_factor_milli: r.u32_le()?,
        },
        RESP_CODE_ADVERT_PATH => {
            // recv_ts(4 LE) | path_len(1) | path bytes, where the path_len byte encodes hash_size
            let recv_ts = r.u32_le()?;
            CompanionEvent::AdvertPath {
                recv_ts,
                path: Path::read(&mut r)?,
            }
        }
        RESP_CODE_AUTOADD_CONFIG => CompanionEvent::AutoAddInfo {
            config: r.u8()?,
            max_hops: r.u8()?,
        },
        RESP_CODE_ALLOWED_REPEAT_FREQ => {
            let mut ranges_khz = Vec::new();
            while r.remaining() >= 8 {
                ranges_khz.push((r.u32_le()?, r.u32_le()?));
            }
            CompanionEvent::AllowedRepeatFreq { ranges_khz }
        }
        RESP_CODE_DEFAULT_FLOOD_SCOPE => CompanionEvent::DefaultFloodScope {
            // a bare frame means no default scope, a full one has name(31) + key(16)
            scope: (r.remaining() >= 31 + 16)
                .then(|| Ok::<_, ProtoError>((r.c_str(31)?.to_vec(), r.array::<16>()?)))
                .transpose()?,
        },
        RESP_CODE_STATS => {
            // stats_type(1) | block body (layout per sub-type)
            let stats_type = r.u8()?;
            CompanionEvent::Stats {
                stats_type,
                data: r.rest().to_vec(),
            }
        }
        PUSH_CODE_TRACE_DATA => {
            // reserved(1) | path_len(1) | flags(1) | tag(4 LE) | auth_code(4 LE) |
            // hashes(path_len) | snrs(path_len >> (flags & 3)) | final_snr(1).
            let _reserved = r.u8()?;
            let path_len = r.u8()?;
            let flags = r.u8()?;
            let tag = r.u32_le()?;
            let auth_code = r.u32_le()?;
            let path_hashes = r.take(usize::from(path_len))?.to_vec();
            let snr_count = usize::from(path_len) >> (flags & 0x03);
            let path_snrs = r.take(snr_count)?.iter().map(|&b| b.cast_signed()).collect();
            CompanionEvent::TraceData {
                tag,
                auth_code,
                flags,
                path_hashes,
                path_snrs,
                final_snr: r.i8()?,
            }
        }
        PUSH_CODE_CONTACTS_FULL => CompanionEvent::ContactsFull,
        PUSH_CODE_CONTACT_DELETED => CompanionEvent::ContactDeleted {
            public_key: r.array32()?,
        },
        PUSH_CODE_LOG_RX_DATA => {
            // snr(1, quarter-dB) | rssi(1) | raw frame
            let snr = r.u8()?.cast_signed();
            let rssi = r.u8()?.cast_signed();
            CompanionEvent::LogRxData {
                snr,
                rssi,
                frame: r.rest().to_vec(),
            }
        }
        RESP_CODE_CLI_REPLY => CompanionEvent::CliReply {
            text: r.rest().to_vec(),
        },
        RESP_CODE_CUSTOM_VARS => CompanionEvent::CustomVars {
            vars: r.rest().to_vec(),
        },
        RESP_CODE_PRIVATE_KEY => CompanionEvent::PrivateKey {
            key: mesh_core::proto::meshcore::identity::ExpandedKey(r.array::<64>()?),
        },
        RESP_CODE_SIGN_START => {
            // reserved(1) | max_len(4 LE)
            let _reserved = r.u8()?;
            CompanionEvent::SignStarted { max_len: r.u32_le()? }
        }
        RESP_CODE_SIGNATURE => CompanionEvent::Signature { sig: r.array::<64>()? },
        RESP_CODE_DISABLED => CompanionEvent::Disabled,
        other => CompanionEvent::Other(other),
    })
}

/// Decode one inbound `CMD_*` frame (opcode byte + payload) into a [`CompanionCommand`].
///
/// This is the server counterpart to [`decode`]: it only interprets command opcodes, so opcode 10
/// is `CMD_SYNC_NEXT_MESSAGE` here (never `RESP_CODE_NO_MORE_MESSAGES`).
///
/// # Errors
/// [`ProtoError::Truncated`] if a modeled command is too short for its fixed fields.
pub fn decode_command(frame: &[u8]) -> Result<CompanionCommand, ProtoError> {
    let mut r = Reader::new(frame);
    let code = r.u8()?;
    Ok(match code {
        CMD_APP_START => {
            // reserved(7) | app_name
            let _reserved = r.array::<7>()?;
            CompanionCommand::AppStart {
                app_name: r.rest().to_vec(),
            }
        }
        CMD_SEND_TXT_MSG => {
            // txt_type(1) | attempt(1) | timestamp(4 LE) | dest_prefix(6) | text
            let txt_type = r.u8()?;
            let attempt = r.u8()?;
            let timestamp = r.u32_le()?;
            let dest_prefix = r.array::<6>()?;
            CompanionCommand::SendText {
                txt_type,
                attempt,
                timestamp,
                dest_prefix,
                text: r.rest().to_vec(),
            }
        }
        CMD_RUN_CLI_COMMAND => CompanionCommand::RunCli {
            // the whole payload past the opcode is the command text
            text: r.rest().to_vec(),
        },
        CMD_SEND_CHANNEL_TXT_MSG => {
            // txt_type(1) | channel_idx(1) | timestamp(4 LE) | text
            let txt_type = r.u8()?;
            let channel_idx = r.u8()?;
            let timestamp = r.u32_le()?;
            CompanionCommand::SendChannelText {
                txt_type,
                channel_idx,
                timestamp,
                text: r.rest().to_vec(),
            }
        }
        CMD_SEND_CHANNEL_DATA => {
            // channel_idx(1) | path_len(1) | [hop bytes unless 0xFF = flood] | data_type(2 LE) | data
            let channel_idx = r.u8()?;
            let direct_path = read_direct_path(&mut r)?;
            let data_type = r.u16_le()?;
            CompanionCommand::SendChannelData {
                channel_idx,
                direct_path,
                data_type,
                data: r.rest().to_vec(),
            }
        }
        CMD_SEND_RAW_DATA => {
            // path_len(1) | [hop bytes unless 0xFF = flood] | payload
            let direct_path = read_direct_path(&mut r)?;
            CompanionCommand::SendRawData {
                direct_path,
                payload: r.rest().to_vec(),
            }
        }
        CMD_SEND_RAW_PACKET => {
            // Frame layout is priority(1) | packet, and upstream accepts frames of at least 4 bytes
            let priority = r.u8()?;
            let packet = r.rest();
            if packet.len() < 2 {
                return Err(ProtoError::Truncated);
            }
            CompanionCommand::SendRawPacket {
                priority,
                packet: packet.to_vec(),
            }
        }
        CMD_SEND_ANON_REQ => {
            // pubkey(32) | data
            let pubkey = r.array32()?;
            CompanionCommand::SendAnonReq {
                pubkey,
                data: r.rest().to_vec(),
            }
        }
        CMD_SEND_CONTROL_DATA => {
            // control byte (marker bit 0x80 set) then the control body
            CompanionCommand::SendControlData {
                payload: r.rest().to_vec(),
            }
        }
        CMD_GET_STATS => {
            // stats_type(1)
            CompanionCommand::GetStats { stats_type: r.u8()? }
        }
        CMD_GET_CONTACTS => {
            // optional 4-byte 'since' cursor (only contacts whose lastmod is newer)
            let since = if frame.len() >= 5 { Some(r.u32_le()?) } else { None };
            CompanionCommand::GetContacts { since }
        }
        CMD_DEVICE_QUERY => CompanionCommand::DeviceQuery {
            // app_target_ver(1): the protocol version the client understands
            app_target_ver: r.u8()?,
        },
        CMD_GET_DEVICE_TIME => CompanionCommand::GetDeviceTime,
        // epoch(4 LE), where a short frame is Truncated and surfaced as a malformed command
        CMD_SET_DEVICE_TIME => CompanionCommand::SetDeviceTime { epoch: r.u32_le()? },
        CMD_GET_BATT_AND_STORAGE => CompanionCommand::GetBattAndStorage,
        // A bare frame (no index byte) is the full-list request, an index byte selects one slot
        CMD_GET_CHANNEL => CompanionCommand::GetChannel {
            index: if r.remaining() >= 1 { Some(r.u8()?) } else { None },
        },
        CMD_SET_CHANNEL => {
            // channel_idx(1) | name(32, NUL padded) | secret(16, 128-bit key).
            // A frame long enough for a 256-bit secret is rejected as unsupported, because a channel with the key
            // truncated to 128 bits never decrypts the group.
            let channel_idx = r.u8()?;
            let name = r.c_str(CHANNEL_NAME_SIZE)?.to_vec();
            if r.remaining() >= 32 {
                CompanionCommand::Other(CMD_SET_CHANNEL)
            } else {
                CompanionCommand::SetChannel {
                    channel_idx,
                    name,
                    secret: r.array::<CHANNEL_SECRET_SIZE>()?,
                }
            }
        }
        CMD_SYNC_NEXT_MESSAGE => CompanionCommand::SyncNextMessage {
            // An app past APP_TARGET_VER_FRAME_FRAGMENTS may append flags(1) | ack_id(2 LE) | ack_index(1) to
            // acknowledge a fragment.
            frag_ack: if frame.len() >= 5 && (r.u8()? & SYNC_FLAG_FRAGMENT_ACK) != 0 {
                Some((r.u16_le()?, r.u8()?))
            } else {
                None
            },
        },
        CMD_SEND_SELF_ADVERT => CompanionCommand::SendSelfAdvert {
            // optional param byte: 1 = flood, absent or 0 = zero hop
            flood: (r.remaining() > 0).then(|| r.u8()).transpose()? == Some(1),
        },
        CMD_SEND_TRACE_PATH => {
            // tag(4 LE) | auth_code(4 LE) | flags(1) | path bytes
            let tag = r.u32_le()?;
            let auth_code = r.u32_le()?;
            let flags = r.u8()?;
            CompanionCommand::SendTracePath {
                tag,
                auth_code,
                flags,
                path: r.rest().to_vec(),
            }
        }
        CMD_SEND_TELEMETRY_REQ => {
            // reserved(3) | pubkey(32), or reserved(3) alone for local node telemetry
            let _reserved = r.array::<3>()?;
            let to = (r.remaining() > 0).then(|| r.array32()).transpose()?;
            CompanionCommand::SendTelemetryReq { to }
        }
        CMD_SEND_BINARY_REQ => {
            // pubkey(32) | req_type(1) | request payload
            let to = r.array32()?;
            let req_type = r.u8()?;
            CompanionCommand::SendBinaryReq {
                to,
                req_type,
                data: r.rest().to_vec(),
            }
        }
        CMD_SEND_PATH_DISCOVERY_REQ => {
            // version(1) | pubkey(32).
            // Only version 0 is defined, and any other version is rejected as an unsupported command.
            if r.u8()? != 0 {
                CompanionCommand::Other(CMD_SEND_PATH_DISCOVERY_REQ)
            } else {
                CompanionCommand::SendPathDiscovery {
                    public_key: r.array32()?,
                }
            }
        }
        CMD_SEND_LOGIN => {
            // pubkey(32) | password (a C string: bytes to the first NUL or end of frame)
            let public_key = r.array32()?;
            let rest = r.rest();
            let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
            CompanionCommand::SendLogin {
                public_key,
                password: rest[..end].to_vec(),
            }
        }
        // full 32-byte pubkey of the peer whose status is requested
        CMD_SEND_STATUS_REQ => CompanionCommand::SendStatusReq {
            public_key: r.array32()?,
        },
        // full 32-byte pubkey of the server to disconnect from
        CMD_LOGOUT => CompanionCommand::Logout {
            public_key: r.array32()?,
        },
        CMD_GET_TUNING_PARAMS => CompanionCommand::GetTuningParams,
        CMD_GET_CUSTOM_VARS => CompanionCommand::GetCustomVars,
        CMD_GET_AUTOADD_CONFIG => CompanionCommand::GetAutoaddConfig,
        CMD_GET_DEFAULT_FLOOD_SCOPE => CompanionCommand::GetDefaultFloodScope,
        CMD_GET_ALLOWED_REPEAT_FREQ => CompanionCommand::GetAllowedRepeatFreq,
        // reserved(1) then the full 32-byte pubkey whose advert path is queried
        CMD_GET_ADVERT_PATH => {
            let _reserved = r.u8()?;
            CompanionCommand::GetAdvertPath {
                public_key: r.array32()?,
            }
        }
        // full 32-byte pubkey of the server whose session is queried
        CMD_HAS_CONNECTION => CompanionCommand::HasConnection {
            public_key: r.array32()?,
        },
        // whole payload is the name
        CMD_SET_ADVERT_NAME => CompanionCommand::SetAdvertName {
            name: r.rest().to_vec(),
        },
        // [lat:i32 LE][lon:i32 LE] in 1e-6 degrees, then a reserved altitude field that is ignored
        CMD_SET_ADVERT_LATLON => CompanionCommand::SetAdvertLatLon {
            lat: r.i32_le()?,
            lon: r.i32_le()?,
        },
        // [freq:u32 kHz][bandwidth:u32 Hz][sf:u8][cr:u8], then an optional client-repeat byte (v9+)
        CMD_SET_RADIO_PARAMS => CompanionCommand::SetRadioParams {
            freq_khz: r.u32_le()?,
            bandwidth_hz: r.u32_le()?,
            spreading_factor: r.u8()?,
            coding_rate: r.u8()?,
            client_repeat: r.u8().unwrap_or(0) != 0,
        },
        CMD_SET_RADIO_TX_POWER => CompanionCommand::SetRadioTxPower { dbm: r.i8()? },
        CMD_SET_TUNING_PARAMS => CompanionCommand::SetTuningParams {
            rx_delay_base_milli: r.u32_le()?,
            airtime_factor_milli: r.u32_le()?,
        },
        // manual_add is required, telemetry-mode / advert-loc-policy / multi_acks are optional
        CMD_SET_OTHER_PARAMS => CompanionCommand::SetOtherParams {
            manual_add: r.u8()?,
            telemetry_modes: r.u8().ok(),
            advert_loc_policy: r.u8().ok(),
            multi_acks: r.u8().ok(),
        },
        CMD_SET_CUSTOM_VAR => {
            // `name:value`, split at the first `:`
            let rest = r.rest();
            let Some(sep) = rest.iter().position(|&b| b == b':') else {
                return Err(ProtoError::Other("custom var missing ':'"));
            };
            CompanionCommand::SetCustomVar {
                name: rest[..sep].to_vec(),
                value: rest[sep + 1..].to_vec(),
            }
        }
        CMD_SET_DEVICE_PIN => CompanionCommand::SetDevicePin { pin: r.u32_le()? },
        // config byte, optional trailing max-hops byte
        CMD_SET_AUTOADD_CONFIG => CompanionCommand::SetAutoaddConfig {
            config: r.u8()?,
            max_hops: r.u8().ok(),
        },
        // an empty payload clears the scope, otherwise [name NUL][key:16] sets it
        CMD_SET_DEFAULT_FLOOD_SCOPE => {
            // The payload is `name(31) | key(16)`.
            // A full 47-byte payload sets the scope.
            // A shorter payload, including an empty one, clears it, because name and key are then zeroed.
            let (name, key) = if r.remaining() >= 31 + 16 {
                (r.c_str(31)?.to_vec(), Some(r.array::<16>()?))
            } else {
                (Vec::new(), None) // short payload: clear the default scope
            };
            CompanionCommand::SetDefaultFloodScope { name, key }
        }
        CMD_SET_FLOOD_SCOPE_KEY => {
            // `subtype(1) | [key(16)]`: subtype 0 overrides the key, and an absent or all-zero key
            // (the null key) clears it to default. Subtype 1 sends unscoped, any other is rejected.
            let scope = match r.u8()? {
                0 if r.remaining() >= 16 => match r.array::<16>()? {
                    key if key == [0; 16] => FloodScope::Default,
                    key => FloodScope::Key(key),
                },
                0 => FloodScope::Default,
                1 => FloodScope::Unscoped,
                _ => return Err(ProtoError::Other("unknown flood-scope subtype")),
            };
            CompanionCommand::SetFloodScopeKey { scope }
        }
        // payload is [reserved:u8][mode:u8]
        CMD_SET_PATH_HASH_MODE => {
            let _reserved = r.u8()?;
            CompanionCommand::SetPathHashMode { mode: r.u8()? }
        }
        CMD_REBOOT if frame[1..].starts_with(b"reboot") => CompanionCommand::Reboot,
        CMD_FACTORY_RESET if frame[1..].starts_with(b"reset") => CompanionCommand::FactoryReset,
        CMD_EXPORT_PRIVATE_KEY => CompanionCommand::ExportPrivateKey,
        CMD_IMPORT_PRIVATE_KEY => CompanionCommand::ImportPrivateKey {
            key: mesh_core::proto::meshcore::identity::ExpandedKey(r.array::<64>()?),
        },
        CMD_SIGN_START => CompanionCommand::SignStart,
        CMD_SIGN_DATA => CompanionCommand::SignData {
            chunk: r.rest().to_vec(),
        },
        CMD_SIGN_FINISH => CompanionCommand::SignFinish,
        CMD_ADD_UPDATE_CONTACT => {
            // contact record then optional gps_lat(4 LE) gps_lon(4 LE) | optional lastmod(4 LE)
            let rec = decode_contact_record(&mut r)?;
            // A lastmod only ever trails a full GPS block (firmware reads it nested there), so read it
            // there: a short 4..7-byte trailer with no GPS block is ignored, not consumed as lastmod.
            let (gps_lat, gps_lon, lastmod) = if r.remaining() >= 8 {
                let (gps_lat, gps_lon) = read_contact_gps(&mut r)?;
                let lastmod = (r.remaining() >= 4).then(|| r.u32_le()).transpose()?;
                (gps_lat, gps_lon, lastmod)
            } else {
                (None, None, None)
            };
            CompanionCommand::AddUpdateContact {
                public_key: rec.public_key,
                adv_type: rec.adv_type,
                flags: rec.flags,
                out_path: rec.out_path,
                name: rec.name.to_vec(),
                gps_lat,
                gps_lon,
                last_advert_ts: rec.last_advert_ts,
                lastmod,
            }
        }
        CMD_RESET_PATH => CompanionCommand::ResetPath {
            public_key: r.array32()?,
        },
        CMD_REMOVE_CONTACT => CompanionCommand::RemoveContact {
            public_key: r.array32()?,
        },
        CMD_SHARE_CONTACT => CompanionCommand::ShareContact {
            public_key: r.array32()?,
        },
        CMD_EXPORT_CONTACT => CompanionCommand::ExportContact {
            // Omitting the key exports the local node advert
            public_key: (r.remaining() > 0).then(|| r.array32()).transpose()?,
        },
        CMD_IMPORT_CONTACT => CompanionCommand::ImportContact {
            advert: r.rest().to_vec(),
        },
        CMD_GET_CONTACT_BY_KEY => CompanionCommand::GetContactByKey {
            public_key: r.array32()?,
        },
        other => CompanionCommand::Other(other),
    })
}

/// Encode `CMD_APP_START`: `reserved(7) | app_name`, answered with `RESP_CODE_SELF_INFO`
#[must_use]
pub fn encode_app_start(app_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + app_name.len());
    out.push(CMD_APP_START);
    out.extend_from_slice(&[0u8; 7]); // reserved
    out.extend_from_slice(app_name);
    out
}

/// Encode `CMD_RUN_CLI_COMMAND`: opcode then the command text.
/// The node answers one `RESP_CODE_CLI_REPLY`, decoded as [`CompanionEvent::CliReply`].
#[must_use]
pub fn encode_run_cli(line: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + line.len());
    out.push(CMD_RUN_CLI_COMMAND);
    out.extend_from_slice(line);
    out
}

/// Encode `CMD_SEND_TXT_MSG`: `txt_type(1) | attempt(1) | timestamp(4 LE) | dest_prefix(6) | text`
#[must_use]
pub fn encode_send_txt(txt_type: u8, attempt: u8, timestamp: u32, dest_prefix: &[u8; 6], text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(13 + text.len());
    out.push(CMD_SEND_TXT_MSG);
    out.push(txt_type);
    out.push(attempt);
    out.extend_from_slice(&timestamp.to_le_bytes());
    out.extend_from_slice(dest_prefix);
    out.extend_from_slice(text);
    out
}

/// Encode `CMD_SEND_CHANNEL_TXT_MSG`: `txt_type(1) | channel_idx(1) | timestamp(4 LE) | text`
#[must_use]
pub fn encode_send_channel_txt(txt_type: u8, channel_idx: u8, timestamp: u32, text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + text.len());
    out.push(CMD_SEND_CHANNEL_TXT_MSG);
    out.push(txt_type);
    out.push(channel_idx);
    out.extend_from_slice(&timestamp.to_le_bytes());
    out.extend_from_slice(text);
    out
}

/// Encode `CMD_SEND_CHANNEL_DATA`: `channel_idx(1) | path_len(1) | [path bytes] | data_type(2 LE) |
/// data`. `direct_path` `None` writes the flood sentinel (`path_len` 0xFF, no path bytes).
#[must_use]
pub fn encode_send_channel_data(channel_idx: u8, direct_path: Option<&Path>, data_type: u16, data: &[u8]) -> Vec<u8> {
    let path_bytes = direct_path.map_or(0, |p| p.hops().len());
    let mut out = Vec::with_capacity(5 + path_bytes + data.len());
    out.push(CMD_SEND_CHANNEL_DATA);
    out.push(channel_idx);
    push_path_or_flood(&mut out, direct_path);
    out.extend_from_slice(&data_type.to_le_bytes());
    out.extend_from_slice(data);
    out
}

/// Encode `CMD_SET_CHANNEL`: `channel_idx(1) | name(32, null-padded) | secret(16)`.
/// `name` is truncated/zero-padded to 32 bytes, and only the 128-bit key is sent on the companion wire.
#[must_use]
pub fn encode_set_channel(channel_idx: u8, name: &[u8], secret: &[u8; CHANNEL_SECRET_SIZE]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + CHANNEL_NAME_SIZE + CHANNEL_SECRET_SIZE);
    out.push(CMD_SET_CHANNEL);
    out.push(channel_idx);
    push_fixed(&mut out, name, CHANNEL_NAME_SIZE);
    out.extend_from_slice(secret);
    out
}

/// Encode `CMD_GET_CONTACTS`: enumerate contacts, optionally only those with `lastmod` newer than
/// `since` (a cursor from a prior `RESP_CODE_END_OF_CONTACTS`). `None` omits it for a full snapshot.
#[must_use]
pub fn encode_get_contacts(since: Option<u32>) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    out.push(CMD_GET_CONTACTS);
    if let Some(since) = since {
        out.extend_from_slice(&since.to_le_bytes());
    }
    out
}

/// Encode `CMD_SYNC_NEXT_MESSAGE` (pull the next queued message after `MSG_WAITING`)
#[must_use]
pub fn encode_sync_next_message() -> Vec<u8> {
    alloc::vec![CMD_SYNC_NEXT_MESSAGE]
}

/// Encode `CMD_SYNC_NEXT_MESSAGE` with a fragment ack: `flags(bit0 set) | frag_id(2 LE) |
/// index(1)`, reporting to the server that the app received that fragment so it releases the next.
#[must_use]
pub fn encode_sync_next_message_ack(frag_id: u16, frag_index: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    out.push(CMD_SYNC_NEXT_MESSAGE);
    out.push(SYNC_FLAG_FRAGMENT_ACK);
    out.extend_from_slice(&frag_id.to_le_bytes());
    out.push(frag_index);
    out
}

/// Encode `CMD_DEVICE_QUERY`: `app_target_ver(1)`, the protocol version this client understands.
/// The device replies with `RESP_CODE_DEVICE_INFO`, and advertising >=
/// [`APP_TARGET_VER_FRAME_FRAGMENTS`] opts into fragmentation.
#[must_use]
pub fn encode_device_query(app_target_ver: u8) -> Vec<u8> {
    alloc::vec![CMD_DEVICE_QUERY, app_target_ver]
}

/// Split an oversized node->app `frame` into [`PUSH_CODE_FRAME_FRAGMENT`] chunks, which an app at or above
/// [`APP_TARGET_VER_FRAME_FRAGMENTS`] reassembles (see [`FrameReassembler`]).
/// Each fragment is `header(10) | chunk` of at most `max_len` bytes, and at most [`MAX_FRAME_SIZE`].
/// The fragments of one frame share `frag_id`.
/// Callers pass only frames that the link cannot deliver whole.
#[must_use]
pub fn fragment_frame(frame: &[u8], frag_id: u16, max_len: usize) -> Vec<Vec<u8>> {
    let orig_len = frame.len();
    let chunk_len = max_len
        .saturating_sub(FRAME_FRAGMENT_HEADER_LEN)
        .max(1)
        .min(FRAME_FRAGMENT_CHUNK_LEN);
    let count = orig_len.div_ceil(chunk_len).max(1);
    let orig_type = frame.first().copied().unwrap_or(0);
    (0..count)
        .map(|index| {
            let offset = index * chunk_len;
            let chunk = &frame[offset..(offset + chunk_len).min(orig_len)];
            let mut out = Vec::with_capacity(FRAME_FRAGMENT_HEADER_LEN + chunk.len());
            out.push(PUSH_CODE_FRAME_FRAGMENT);
            out.extend_from_slice(&frag_id.to_le_bytes());
            out.push(u8::try_from(index).unwrap_or(u8::MAX));
            out.push(u8::try_from(count).unwrap_or(u8::MAX));
            out.push(orig_type);
            out.extend_from_slice(&u16::try_from(orig_len).unwrap_or(u16::MAX).to_le_bytes());
            out.extend_from_slice(&u16::try_from(offset).unwrap_or(u16::MAX).to_le_bytes());
            out.extend_from_slice(chunk);
            out
        })
        .collect()
}

/// Max frames reassembling at once: a live-push fragment burst and a queued per-fragment delivery
/// can interleave on one link, so more than one `frag_id` may be in flight.
pub const FRAME_REASSEMBLY_SLOTS: usize = 4;

/// Reassembles [`PUSH_CODE_FRAME_FRAGMENT`] chunks into original node->app frames.
/// Partial frames are keyed by `frag_id`, so interleaved messages do not corrupt each other.
/// There are up to [`FRAME_REASSEMBLY_SLOTS`] partial frames, and a new `frag_id` past that evicts the oldest.
/// A repeated fragment, resent by the ack path, is idempotent.
#[derive(Debug, Default)]
pub struct FrameReassembler {
    slots: Vec<FramePartial>,
}

#[derive(Debug)]
struct FramePartial {
    frag_id: u16,
    orig_len: usize,
    filled: usize,
    buf: Vec<u8>,
}

impl FramePartial {
    fn new(frag_id: u16, orig_len: usize) -> Self {
        Self {
            frag_id,
            orig_len,
            filled: 0,
            buf: alloc::vec![0u8; orig_len],
        }
    }
}

impl FrameReassembler {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one fragment frame.
    /// Returns the reconstructed frame once every chunk of its `frag_id` has arrived, else `None`.
    /// A malformed fragment returns `None` without affecting other partial frames.
    pub fn push(&mut self, fragment: &[u8]) -> Option<Vec<u8>> {
        if fragment.len() < FRAME_FRAGMENT_HEADER_LEN || fragment[0] != PUSH_CODE_FRAME_FRAGMENT {
            return None;
        }
        let frag_id = u16::from_le_bytes([fragment[1], fragment[2]]);
        let orig_len = usize::from(u16::from_le_bytes([fragment[6], fragment[7]]));
        let offset = usize::from(u16::from_le_bytes([fragment[8], fragment[9]]));
        let chunk = &fragment[FRAME_FRAGMENT_HEADER_LEN..];
        // The advertised length is wire-controlled and sizes the reassembly buffer, so cap it lest a
        // corrupt header demand an arbitrary allocation. The cap clears every fragmenter-produced frame.
        if orig_len > MAX_REASSEMBLED_LEN || offset + chunk.len() > orig_len {
            return None;
        }

        let idx = match self.slots.iter().position(|s| s.frag_id == frag_id) {
            // A length disagreement for the same id restarts that partial
            Some(i) if self.slots[i].orig_len != orig_len => {
                self.slots[i] = FramePartial::new(frag_id, orig_len);
                i
            }
            Some(i) => i,
            None => {
                if self.slots.len() >= FRAME_REASSEMBLY_SLOTS {
                    self.slots.remove(0);
                }
                self.slots.push(FramePartial::new(frag_id, orig_len));
                self.slots.len() - 1
            }
        };

        let slot = &mut self.slots[idx];
        // Only the next contiguous chunk advances the fill, a replayed earlier chunk is ignored
        if offset == slot.filled {
            slot.buf[offset..offset + chunk.len()].copy_from_slice(chunk);
            slot.filled += chunk.len();
        }
        if slot.filled >= slot.orig_len {
            return Some(self.slots.remove(idx).buf);
        }
        None
    }
}

/// Encode `CMD_SEND_LOGIN`: `pubkey(32) | password` (the async reply arrives as
/// `PUSH_CODE_LOGIN_SUCCESS`/`_FAIL`).
#[must_use]
pub fn encode_send_login(public_key: &[u8; 32], password: &[u8]) -> Vec<u8> {
    let mut out = encode_pubkey_frame(CMD_SEND_LOGIN, public_key, password.len());
    out.extend_from_slice(password);
    out
}

/// Encode `CMD_SEND_STATUS_REQ`: `pubkey(32)` (the reply arrives as `PUSH_CODE_STATUS_RESPONSE`)
#[must_use]
pub fn encode_send_status_req(public_key: &[u8; 32]) -> Vec<u8> {
    encode_pubkey_frame(CMD_SEND_STATUS_REQ, public_key, 0)
}

/// Encode `CMD_LOGOUT`: `pubkey(32)`, disconnecting from that server. Answered OK
#[must_use]
pub fn encode_logout(public_key: &[u8; 32]) -> Vec<u8> {
    encode_pubkey_frame(CMD_LOGOUT, public_key, 0)
}

/// Encode `CMD_REMOVE_CONTACT`: `pubkey(32)`, which removes that contact.
/// Answered OK/ERR (NOT_FOUND for an unknown key).
/// A device with overwrite-oldest may also push `PUSH_CODE_CONTACT_DELETED` on its own.
#[must_use]
pub fn encode_remove_contact(public_key: &[u8; 32]) -> Vec<u8> {
    encode_pubkey_frame(CMD_REMOVE_CONTACT, public_key, 0)
}

/// Encode `CMD_SHARE_CONTACT`: `pubkey(32)`, re-broadcasting that contact's stored advert zero-hop
/// so immediate neighbors learn it. Answered OK/ERR.
#[must_use]
pub fn encode_share_contact(public_key: &[u8; 32]) -> Vec<u8> {
    encode_pubkey_frame(CMD_SHARE_CONTACT, public_key, 0)
}

/// Encode `CMD_EXPORT_CONTACT`: `[pubkey(32)]`, where `None` exports the local node advert.
/// Answered with `RESP_CODE_EXPORT_CONTACT` containing the shareable advert packet.
#[must_use]
pub fn encode_export_contact(public_key: Option<&[u8; 32]>) -> Vec<u8> {
    match public_key {
        Some(pk) => encode_pubkey_frame(CMD_EXPORT_CONTACT, pk, 0),
        None => alloc::vec![CMD_EXPORT_CONTACT],
    }
}

/// Encode `CMD_IMPORT_CONTACT`: the advert packet bytes an export produced. Answered OK/ERR
#[must_use]
pub fn encode_import_contact(advert: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + advert.len());
    out.push(CMD_IMPORT_CONTACT);
    out.extend_from_slice(advert);
    out
}

/// Encode `CMD_SET_ADVERT_NAME`: the node's display name (at most [`NODE_NAME_MAX`] bytes)
#[must_use]
pub fn encode_set_advert_name(name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + name.len());
    out.push(CMD_SET_ADVERT_NAME);
    out.extend_from_slice(name);
    out
}

/// Encode `CMD_SET_DEVICE_TIME`: `epoch(u32 LE)`. The device rejects a backward set
#[must_use]
pub fn encode_set_device_time(epoch: u32) -> Vec<u8> {
    encode_u32_frame(CMD_SET_DEVICE_TIME, epoch)
}

/// Encode `CMD_SET_RADIO_TX_POWER`: `dbm(i8)`
#[must_use]
pub fn encode_set_radio_tx_power(dbm: i8) -> Vec<u8> {
    alloc::vec![CMD_SET_RADIO_TX_POWER, dbm.cast_unsigned()]
}

/// Encode `CMD_SET_RADIO_PARAMS`: `freq(u32 LE, kHz) | bandwidth(u32 LE, Hz) | sf(1) | cr(1) |
/// client_repeat(1)`.
/// The command also sets `client_repeat` (v9+), so a caller changing only the radio passes the
/// value from `DEVICE_INFO`. Stock firmware rejects `true` on a frequency outside `ALLOWED_REPEAT_FREQ`.
#[must_use]
pub fn encode_set_radio_params(
    freq_khz: u32,
    bandwidth_hz: u32,
    spreading_factor: u8,
    coding_rate: u8,
    client_repeat: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.push(CMD_SET_RADIO_PARAMS);
    out.extend_from_slice(&freq_khz.to_le_bytes());
    out.extend_from_slice(&bandwidth_hz.to_le_bytes());
    out.push(spreading_factor);
    out.push(coding_rate);
    out.push(u8::from(client_repeat));
    out
}

/// Encode `CMD_SET_TUNING_PARAMS`: `rx_delay_base(u32 LE, ms) | airtime_factor(u32 LE, milli)`.
/// The device divides both by 1000.
#[must_use]
pub fn encode_set_tuning_params(rx_delay_base_milli: u32, airtime_factor_milli: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    out.push(CMD_SET_TUNING_PARAMS);
    out.extend_from_slice(&rx_delay_base_milli.to_le_bytes());
    out.extend_from_slice(&airtime_factor_milli.to_le_bytes());
    out
}

/// Encode `CMD_SET_ADVERT_LATLON`: `lat(i32 LE) | lon(i32 LE)`, both degrees * 1e6
#[must_use]
pub fn encode_set_advert_latlon(lat_e6: i32, lon_e6: i32) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    out.push(CMD_SET_ADVERT_LATLON);
    out.extend_from_slice(&lat_e6.to_le_bytes());
    out.extend_from_slice(&lon_e6.to_le_bytes());
    out
}

/// Encode `CMD_SET_DEVICE_PIN`: `pin(u32 LE)`, a 6-digit BLE pairing PIN, or 0 to clear it
#[must_use]
pub fn encode_set_device_pin(pin: u32) -> Vec<u8> {
    encode_u32_frame(CMD_SET_DEVICE_PIN, pin)
}

/// Encode `CMD_SET_PATH_HASH_MODE`: `reserved(1)=0 | mode(1)` (0..=2, i.e. hash_size - 1)
#[must_use]
pub fn encode_set_path_hash_mode(mode: u8) -> Vec<u8> {
    alloc::vec![CMD_SET_PATH_HASH_MODE, 0, mode]
}

/// Encode `CMD_SET_AUTOADD_CONFIG`: `config(1) | max_hops(1)`.
/// Without `max_hops` the frame ends after `config`, and the node keeps its stored hop limit.
#[must_use]
pub fn encode_set_autoadd_config(config: u8, max_hops: Option<u8>) -> Vec<u8> {
    let mut frame = alloc::vec![CMD_SET_AUTOADD_CONFIG, config];
    frame.extend(max_hops);
    frame
}

/// Encode `CMD_SET_OTHER_PARAMS`: `manual_add(1) | telemetry_modes(1) | advert_loc_policy(1) |
/// multi_acks(1)`. All four prefs pack together, so a caller changing one reads SELF_INFO and rewrites the rest.
#[must_use]
pub fn encode_set_other_params(
    manual_add: bool,
    telemetry_modes: u8,
    advert_loc_policy: u8,
    multi_acks: u8,
) -> Vec<u8> {
    alloc::vec![
        CMD_SET_OTHER_PARAMS,
        u8::from(manual_add),
        telemetry_modes,
        advert_loc_policy,
        multi_acks,
    ]
}

/// Encode `CMD_SET_FLOOD_SCOPE_KEY`: `subtype(1) | [key(16)]`.
/// Subtype 0 with a key overrides the session scope, and subtype 0 without a key resets it to the default.
/// Subtype 1 (v12+) originates unscoped floods.
#[must_use]
pub fn encode_set_flood_scope_key(scope: FloodScope) -> Vec<u8> {
    match scope {
        FloodScope::Key(key) | FloodScope::Pinned(key) => {
            let mut out = Vec::with_capacity(18);
            out.push(CMD_SET_FLOOD_SCOPE_KEY);
            out.push(0);
            out.extend_from_slice(&key);
            out
        }
        FloodScope::Default => alloc::vec![CMD_SET_FLOOD_SCOPE_KEY, 0],
        FloodScope::Unscoped => alloc::vec![CMD_SET_FLOOD_SCOPE_KEY, 1],
    }
}

/// Encode `CMD_SET_DEFAULT_FLOOD_SCOPE`: `name(31, NUL-padded) | key(16)` sets the persisted
/// default scope, and an empty payload clears it. The device requires a 1..=30 byte name.
#[must_use]
pub fn encode_set_default_flood_scope(scope: Option<(&[u8], &[u8; 16])>) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + scope.map_or(0, |_| 31 + 16));
    out.push(CMD_SET_DEFAULT_FLOOD_SCOPE);
    if let Some((name, key)) = scope {
        push_fixed(&mut out, name, 31);
        out.extend_from_slice(key);
    }
    out
}

/// Encode `CMD_GET_DEVICE_TIME`: no payload, answered with `RESP_CODE_CURR_TIME`
#[must_use]
pub fn encode_get_device_time() -> Vec<u8> {
    alloc::vec![CMD_GET_DEVICE_TIME]
}

/// Encode `CMD_GET_BATT_AND_STORAGE`: no payload, answered with `RESP_CODE_BATT_AND_STORAGE`
#[must_use]
pub fn encode_get_batt_and_storage() -> Vec<u8> {
    alloc::vec![CMD_GET_BATT_AND_STORAGE]
}

/// Encode `CMD_GET_CHANNEL`: `index(1)`.
/// The device replies with `RESP_CODE_CHANNEL_INFO`, or ERR for an index beyond its channel table.
#[must_use]
pub fn encode_get_channel(index: u8) -> Vec<u8> {
    alloc::vec![CMD_GET_CHANNEL, index]
}

/// Encode `CMD_GET_AUTOADD_CONFIG`: no payload, answered with `RESP_CODE_AUTOADD_CONFIG`
#[must_use]
pub fn encode_get_autoadd_config() -> Vec<u8> {
    alloc::vec![CMD_GET_AUTOADD_CONFIG]
}

/// Encode `CMD_GET_DEFAULT_FLOOD_SCOPE`: no payload, answered `RESP_CODE_DEFAULT_FLOOD_SCOPE`
#[must_use]
pub fn encode_get_default_flood_scope() -> Vec<u8> {
    alloc::vec![CMD_GET_DEFAULT_FLOOD_SCOPE]
}

/// Encode `CMD_GET_TUNING_PARAMS`: no payload, answered with `RESP_CODE_TUNING_PARAMS`
#[must_use]
pub fn encode_get_tuning_params() -> Vec<u8> {
    alloc::vec![CMD_GET_TUNING_PARAMS]
}

/// Encode `CMD_GET_ADVERT_PATH`: `reserved(1, 0) | pubkey(32)`, the route `public_key`'s advert last
/// arrived over. Answered with `RESP_CODE_ADVERT_PATH`, or `ERR_CODE_NOT_FOUND` when uncached.
#[must_use]
pub fn encode_get_advert_path(public_key: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(34);
    out.push(CMD_GET_ADVERT_PATH);
    out.push(0); // reserved for future query params
    out.extend_from_slice(public_key);
    out
}

/// Encode `CMD_GET_ALLOWED_REPEAT_FREQ`: no payload, answered `RESP_CODE_ALLOWED_REPEAT_FREQ`
#[must_use]
pub fn encode_get_allowed_repeat_freq() -> Vec<u8> {
    alloc::vec![CMD_GET_ALLOWED_REPEAT_FREQ]
}

/// Encode `CMD_GET_STATS`: `stats_type(1)` selecting the `STATS_TYPE_*` block (v8+)
#[must_use]
pub fn encode_get_stats(stats_type: u8) -> Vec<u8> {
    alloc::vec![CMD_GET_STATS, stats_type]
}

/// Encode `CMD_SEND_SELF_ADVERT`: `flood(1)` (1 = flood, 0 = zero hop)
#[must_use]
pub fn encode_send_self_advert(flood: bool) -> Vec<u8> {
    alloc::vec![CMD_SEND_SELF_ADVERT, u8::from(flood)]
}

/// Encode `CMD_SEND_TRACE_PATH`: `tag(4 LE) | auth_code(4 LE) | flags(1) | path` (flat hop hashes,
/// each `1 << (flags & 3)` bytes).
#[must_use]
pub fn encode_send_trace_path(tag: u32, auth_code: u32, flags: u8, path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + path.len());
    out.push(CMD_SEND_TRACE_PATH);
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(&auth_code.to_le_bytes());
    out.push(flags);
    out.extend_from_slice(path);
    out
}

/// Encode `CMD_SEND_TELEMETRY_REQ`: `reserved(3) | [pubkey(32)]` (`None` requests local node telemetry)
#[must_use]
pub fn encode_send_telemetry_req(to: Option<&[u8; 32]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + to.map_or(0, |_| 32));
    out.push(CMD_SEND_TELEMETRY_REQ);
    out.extend_from_slice(&[0u8; 3]); // reserved
    if let Some(pk) = to {
        out.extend_from_slice(pk);
    }
    out
}

/// Encode `CMD_SEND_PATH_DISCOVERY_REQ`: `version(1)=0 | pubkey(32)`
#[must_use]
pub fn encode_send_path_discovery_req(to: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(34);
    out.push(CMD_SEND_PATH_DISCOVERY_REQ);
    out.push(0); // version 0, the only defined form
    out.extend_from_slice(to);
    out
}

/// Encode `CMD_SEND_BINARY_REQ`: `pubkey(32) | req_type(1) | request payload`
#[must_use]
pub fn encode_send_binary_req(to: &[u8; 32], req_type: u8, data: &[u8]) -> Vec<u8> {
    let mut out = encode_pubkey_frame(CMD_SEND_BINARY_REQ, to, 1 + data.len());
    out.push(req_type);
    out.extend_from_slice(data);
    out
}

/// Encode `CMD_SEND_RAW_DATA`: `path_len(1) | [path bytes] | payload`.
/// `direct_path` `None` writes the flood sentinel (`path_len` 0xFF, no path bytes), which the node rejects.
#[must_use]
pub fn encode_send_raw_data(direct_path: Option<&Path>, payload: &[u8]) -> Vec<u8> {
    let path_bytes = direct_path.map_or(0, |p| p.hops().len());
    let mut out = Vec::with_capacity(2 + path_bytes + payload.len());
    out.push(CMD_SEND_RAW_DATA);
    push_path_or_flood(&mut out, direct_path);
    out.extend_from_slice(payload);
    out
}

/// Encode `CMD_SEND_RAW_PACKET`: `priority(1) | packet`
#[must_use]
pub fn encode_send_raw_packet(priority: u8, packet: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + packet.len());
    out.push(CMD_SEND_RAW_PACKET);
    out.push(priority);
    out.extend_from_slice(packet);
    out
}

/// Encode `CMD_SEND_ANON_REQ`: `pubkey(32) | data`
#[must_use]
pub fn encode_send_anon_req(pubkey: &[u8; 32], data: &[u8]) -> Vec<u8> {
    let mut out = encode_pubkey_frame(CMD_SEND_ANON_REQ, pubkey, data.len());
    out.extend_from_slice(data);
    out
}

/// Encode `CMD_SEND_CONTROL_DATA`: `payload` verbatim (the control byte, marker bit set, plus body)
#[must_use]
pub fn encode_send_control_data(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + payload.len());
    out.push(CMD_SEND_CONTROL_DATA);
    out.extend_from_slice(payload);
    out
}

/// Encode `CMD_ADD_UPDATE_CONTACT`: a contact record in the `RESP_CODE_CONTACT` layout, which adds
/// or updates that contact. Answered OK/ERR.
/// `gps_lat`/`gps_lon` are 1e-6 degrees (0 when unset).
/// The node uses its own clock when `lastmod` is `None`.
#[must_use]
#[allow(clippy::too_many_arguments)] // flat pass-through of the wire contact-record fields
pub fn encode_add_update_contact(
    public_key: &[u8; 32],
    adv_type: u8,
    flags: u8,
    out_path: Option<&Path>,
    name: &[u8],
    gps_lat: i32,
    gps_lon: i32,
    last_advert_ts: u32,
    lastmod: Option<u32>,
) -> Vec<u8> {
    let mut out = encode_contact_record(
        CMD_ADD_UPDATE_CONTACT,
        public_key,
        adv_type,
        flags,
        out_path,
        name,
        gps_lat,
        gps_lon,
        last_advert_ts,
        lastmod.unwrap_or(0),
    );
    if lastmod.is_none() {
        out.truncate(CONTACT_FRAME_LEN - 4); // omit the optional lastmod
    }
    out
}

/// Encode `CMD_RESET_PATH`: `pubkey(32)`, which clears the contact's return path. Answered OK/ERR
#[must_use]
pub fn encode_reset_path(public_key: &[u8; 32]) -> Vec<u8> {
    encode_pubkey_frame(CMD_RESET_PATH, public_key, 0)
}

/// Encode `CMD_GET_CONTACT_BY_KEY`: `pubkey(32)`, answered with one `RESP_CODE_CONTACT` or ERR
#[must_use]
pub fn encode_get_contact_by_key(public_key: &[u8; 32]) -> Vec<u8> {
    encode_pubkey_frame(CMD_GET_CONTACT_BY_KEY, public_key, 0)
}

/// Encode `CMD_HAS_CONNECTION`: `pubkey(32)`, answered OK while a keep-alive login session to that
/// server is active, otherwise `ERR_CODE_NOT_FOUND`.
#[must_use]
pub fn encode_has_connection(public_key: &[u8; 32]) -> Vec<u8> {
    encode_pubkey_frame(CMD_HAS_CONNECTION, public_key, 0)
}

/// Encode `CMD_REBOOT`: the magic `"reboot"`. A node that reboots sends no reply
#[must_use]
pub fn encode_reboot() -> Vec<u8> {
    encode_bytes_frame(CMD_REBOOT, b"reboot")
}

/// Encode `CMD_FACTORY_RESET`: the magic `"reset"`, which erases the node's storage and reboots it
#[must_use]
pub fn encode_factory_reset() -> Vec<u8> {
    encode_bytes_frame(CMD_FACTORY_RESET, b"reset")
}

/// Encode `CMD_GET_CUSTOM_VARS`: no payload, answered with `RESP_CODE_CUSTOM_VARS`
#[must_use]
pub fn encode_get_custom_vars() -> Vec<u8> {
    alloc::vec![CMD_GET_CUSTOM_VARS]
}

/// Encode `CMD_SET_CUSTOM_VAR`: `name:value`, split by the node at the first `:`. Answered OK/ERR
#[must_use]
pub fn encode_set_custom_var(name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + name.len() + value.len());
    out.push(CMD_SET_CUSTOM_VAR);
    out.extend_from_slice(name);
    out.push(b':');
    out.extend_from_slice(value);
    out
}

/// Encode `CMD_EXPORT_PRIVATE_KEY`: no payload, answered with `RESP_CODE_PRIVATE_KEY`, or
/// `RESP_CODE_DISABLED` when the node does not allow the export.
#[must_use]
pub fn encode_export_private_key() -> Vec<u8> {
    alloc::vec![CMD_EXPORT_PRIVATE_KEY]
}

/// Encode `CMD_IMPORT_PRIVATE_KEY`: `key(64)`, which replaces the node's keypair.
/// Answered OK/ERR, or `RESP_CODE_DISABLED` when the node does not allow the import.
#[must_use]
pub fn encode_import_private_key(key: &mesh_core::proto::meshcore::identity::ExpandedKey) -> Vec<u8> {
    encode_bytes_frame(CMD_IMPORT_PRIVATE_KEY, &key.0)
}

/// Encode `CMD_SIGN_START`: no payload, answered with `RESP_CODE_SIGN_START`
#[must_use]
pub fn encode_sign_start() -> Vec<u8> {
    alloc::vec![CMD_SIGN_START]
}

/// Encode `CMD_SIGN_DATA`: the next `chunk` of the data to sign. Answered OK/ERR
#[must_use]
pub fn encode_sign_data(chunk: &[u8]) -> Vec<u8> {
    encode_bytes_frame(CMD_SIGN_DATA, chunk)
}

/// Encode `CMD_SIGN_FINISH`: no payload, answered with `RESP_CODE_SIGNATURE`
#[must_use]
pub fn encode_sign_finish() -> Vec<u8> {
    alloc::vec![CMD_SIGN_FINISH]
}

// Server-direction replies/pushes (radio -> app). Layouts are the inverse of [`decode`]

// Append `src` truncated or zero-padded to exactly `width` bytes
fn push_fixed(out: &mut Vec<u8>, src: &[u8], width: usize) {
    let n = src.len().min(width);
    out.extend_from_slice(&src[..n]);
    out.resize(out.len() + width - n, 0);
}

/// Like [`push_fixed`] but reserves the final byte as a NUL terminator: `src` is truncated to
/// `width - 1` bytes, so byte `width-1` is always 0. Use for C-string fields read with `strlen`.
fn push_strz(out: &mut Vec<u8>, src: &[u8], width: usize) {
    push_fixed(out, &src[..src.len().min(width.saturating_sub(1))], width);
}

// Append a variable path field: encoded `path_len` byte then the hop bytes
fn push_path(out: &mut Vec<u8>, p: &Path) {
    out.push(p.path_len_byte());
    out.extend_from_slice(p.hops());
}

// Append a DIRECT route as `path_len(1) | hop bytes`, or the 0xFF flood sentinel with no bytes
fn push_path_or_flood(out: &mut Vec<u8>, direct_path: Option<&Path>) {
    match direct_path {
        Some(p) => push_path(out, p),
        None => out.push(OUT_PATH_UNKNOWN), // flood
    }
}

// Append a contact-record `out_path` field: encoded `path_len` byte then the hop bytes zero-padded
// to the fixed MAX_PATH_SIZE buffer. `None` writes the OUT_PATH_UNKNOWN sentinel + a zero buffer.
fn push_contact_out_path(out: &mut Vec<u8>, out_path: Option<&Path>) {
    match out_path {
        Some(p) => {
            out.push(p.path_len_byte());
            push_fixed(out, p.hops(), MAX_PATH_SIZE);
        }
        None => {
            out.push(OUT_PATH_UNKNOWN);
            push_fixed(out, &[], MAX_PATH_SIZE);
        }
    }
}

/// Wire length of a `RESP_CODE_DEVICE_INFO` frame
pub const DEVICE_INFO_FRAME_LEN: usize = 82;
/// Wire length of a contact-record frame (`RESP_CODE_CONTACT` / `PUSH_CODE_NEW_ADVERT`)
pub const CONTACT_FRAME_LEN: usize = 148;

// A peer-prefixed push: `code(1) | reserved(1) | pubkey_prefix(6) | body`
fn encode_prefixed_push(code: u8, prefix: &[u8; 6], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + body.len());
    out.push(code);
    out.push(0); // reserved
    out.extend_from_slice(prefix);
    out.extend_from_slice(body);
    out
}

// Start a `code(1) | pubkey(32)` frame with room for `tail` more bytes the caller appends
fn encode_pubkey_frame(code: u8, public_key: &[u8; PUB_KEY_SIZE], tail: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + PUB_KEY_SIZE + tail);
    out.push(code);
    out.extend_from_slice(public_key);
    out
}

// A frame with an opaque payload: `code(1) | payload`
fn encode_bytes_frame(code: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + payload.len());
    out.push(code);
    out.extend_from_slice(payload);
    out
}

// A single-field frame: `code(1) | value(4 LE)`
fn encode_u32_frame(code: u8, value: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    out.push(code);
    out.extend_from_slice(&value.to_le_bytes());
    out
}

/// Encode `RESP_CODE_ERR`: `code(1) | err_code(1)`, a command failed for that `ERR_CODE_*` reason.
/// The reason byte is always present, so a client reading it never runs off the end of the frame.
#[must_use]
pub fn encode_resp_err(err_code: u8) -> Vec<u8> {
    alloc::vec![RESP_CODE_ERR, err_code]
}

/// Encode `RESP_CODE_OK`: a bare success ack (used for commands that have no return payload)
#[must_use]
pub fn encode_resp_ok() -> Vec<u8> {
    alloc::vec![RESP_CODE_OK]
}

/// Encode `RESP_CODE_CLI_REPLY`: `code(1) | reply text`.
/// The text already includes any reflected correlation prefix, and the caller has cut it to a single frame.
#[must_use]
pub fn encode_resp_cli_reply(text: &[u8]) -> Vec<u8> {
    let mut out = alloc::vec![RESP_CODE_CLI_REPLY];
    out.extend_from_slice(text);
    out
}

/// Encode `RESP_CODE_SIGN_START`: acknowledge a sign session and advertise `max_len`, the largest
/// total data the node will buffer, as `code | reserved(0) | max_len(4 LE)`.
#[must_use]
pub fn encode_resp_sign_start(max_len: u32) -> Vec<u8> {
    let mut out = alloc::vec![RESP_CODE_SIGN_START, 0];
    out.extend_from_slice(&max_len.to_le_bytes());
    out
}

/// Encode `RESP_CODE_SIGNATURE`: the node's signature over the buffered data, `code | sig(64)`
#[must_use]
pub fn encode_resp_signature(sig: &[u8; 64]) -> Vec<u8> {
    let mut out = alloc::vec![RESP_CODE_SIGNATURE];
    out.extend_from_slice(sig);
    out
}

/// Encode `RESP_CODE_DISABLED` (no payload): the command is recognized but its capability is
/// turned off on this node (e.g. private-key export/import).
#[must_use]
pub fn encode_resp_disabled() -> Vec<u8> {
    alloc::vec![RESP_CODE_DISABLED]
}

/// Encode `RESP_CODE_TUNING_PARAMS`: `code(1) | rx_delay_base(4 LE) | airtime_factor(4 LE)`, both
/// in milli-units (value * 1000), the reply to `CMD_GET_TUNING_PARAMS`.
#[must_use]
pub fn encode_resp_tuning_params(rx_delay_base_milli: u32, airtime_factor_milli: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    out.push(RESP_CODE_TUNING_PARAMS);
    out.extend_from_slice(&rx_delay_base_milli.to_le_bytes());
    out.extend_from_slice(&airtime_factor_milli.to_le_bytes());
    out
}

/// Encode `RESP_CODE_AUTOADD_CONFIG`: `code(1) | autoadd_config(1) | autoadd_max_hops(1)`, the
/// `AUTO_ADD_*` policy bitmask and the hop cap past which adverts are not auto-added.
#[must_use]
pub fn encode_resp_autoadd_config(config: u8, max_hops: u8) -> Vec<u8> {
    alloc::vec![RESP_CODE_AUTOADD_CONFIG, config, max_hops]
}

/// Encode `RESP_CODE_ALLOWED_REPEAT_FREQ`: `code(1) | (lower(4 LE) | upper(4 LE))*`, one pair per
/// permitted repeat frequency range in kHz. No pairs means the node publishes no repeat policy.
#[must_use]
pub fn encode_resp_allowed_repeat_freq(ranges_khz: &[(u32, u32)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + ranges_khz.len() * 8);
    out.push(RESP_CODE_ALLOWED_REPEAT_FREQ);
    for (lower, upper) in ranges_khz {
        out.extend_from_slice(&lower.to_le_bytes());
        out.extend_from_slice(&upper.to_le_bytes());
    }
    out
}

/// Encode `RESP_CODE_ADVERT_PATH`: `code(1) | recv_ts(4 LE) | path_len(1) | path bytes`.
/// `recv_ts` is the arrival time by our clock, and `path` is the route, with the hash size encoded in `path_len`.
/// It answers a successful `CMD_GET_ADVERT_PATH`, and a miss returns `ERR_CODE_NOT_FOUND`.
#[must_use]
pub fn encode_resp_advert_path(recv_ts: u32, path: &Path) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + path.hops().len());
    out.push(RESP_CODE_ADVERT_PATH);
    out.extend_from_slice(&recv_ts.to_le_bytes());
    push_path(&mut out, path);
    out
}

/// Encode `RESP_CODE_DEFAULT_FLOOD_SCOPE`: `code(1) | name(31, NUL-padded) | key(16)`, or the bare code
/// when no default scope is configured. An over-long name is truncated to the 31-byte field.
#[must_use]
pub fn encode_resp_default_flood_scope(scope: Option<(&[u8], &[u8; 16])>) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 31 + 16);
    out.push(RESP_CODE_DEFAULT_FLOOD_SCOPE);
    if let Some((name, key)) = scope {
        out.extend_from_slice(mesh_core::text::truncate_utf8(name, 31));
        out.resize(1 + 31, 0);
        out.extend_from_slice(key);
    }
    out
}

/// Encode `RESP_CODE_CUSTOM_VARS`: `code(1) | vars`, where `vars` is `"name:value"` pairs joined
/// with `,`, empty when the node has no custom variables.
#[must_use]
pub fn encode_resp_custom_vars(vars: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + vars.len());
    out.push(RESP_CODE_CUSTOM_VARS);
    out.extend_from_slice(vars);
    out
}

/// Encode `RESP_CODE_CURR_TIME`: `code(1) | epoch(4 LE)`, the node's current Unix time
#[must_use]
pub fn encode_resp_curr_time(epoch: u32) -> Vec<u8> {
    encode_u32_frame(RESP_CODE_CURR_TIME, epoch)
}

/// Encode `RESP_CODE_BATT_AND_STORAGE`: `code(1) | battery_mv(2 LE) | used_kb(4 LE) | total_kb(4 LE)
/// | power_source(1)`. Divergence: the trailing supply byte ([`mesh_core::power::PowerSource`]) is ours,
/// stock writes 11 bytes and offset-reading apps ignore the tail.
#[must_use]
pub fn encode_resp_batt_and_storage(
    battery_mv: u16,
    used_kb: u32,
    total_kb: u32,
    power_source: mesh_core::power::PowerSource,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.push(RESP_CODE_BATT_AND_STORAGE);
    out.extend_from_slice(&battery_mv.to_le_bytes());
    out.extend_from_slice(&used_kb.to_le_bytes());
    out.extend_from_slice(&total_kb.to_le_bytes());
    out.push(power_source.as_u8());
    out
}

/// Encode `RESP_CODE_CHANNEL_INFO`: `code(1) | index(1) | name(32, null-padded) | secret(16)`, the
/// reply to `CMD_GET_CHANNEL`.
/// `name` is truncated/zero-padded to 32 bytes.
/// Only the 128-bit key is sent on the companion wire, so `secret` is truncated/zero-padded to 16 bytes.
#[must_use]
pub fn encode_resp_channel_info(index: u8, name: &[u8], secret: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + CHANNEL_NAME_SIZE + CHANNEL_SECRET_SIZE);
    out.push(RESP_CODE_CHANNEL_INFO);
    out.push(index);
    push_fixed(&mut out, name, CHANNEL_NAME_SIZE);
    push_fixed(&mut out, secret, CHANNEL_SECRET_SIZE);
    out
}

/// Encode `RESP_CODE_SELF_INFO`, the reply to `CMD_APP_START` announcing this node's identity, prefs,
/// radio settings, and node name.
///
/// Layout: `code(1) | adv_type(1) | tx_power(i8) | max_tx_power(i8) | pubkey(32) | adv_lat(4 LE) |
/// adv_lon(4 LE) | multi_acks(1) | adv_loc_policy(1) | telemetry_mode(1) | manual_add(1) |
/// freq(4 LE, kHz) | bw(4 LE, Hz) | sf(1) | cr(1) | node_name`. `node_name` is truncated to
/// [`NODE_NAME_MAX`] so an over-long operator name can't push the frame past the device frame cap.
#[must_use]
pub fn encode_resp_self_info(info: &SelfInfoFields, node_name: &[u8]) -> Vec<u8> {
    let name = mesh_core::text::truncate_utf8(node_name, NODE_NAME_MAX);
    let mut out = Vec::with_capacity(58 + name.len());
    out.push(RESP_CODE_SELF_INFO);
    out.push(info.adv_type);
    out.push(info.tx_power_dbm.cast_unsigned());
    out.push(info.max_tx_power_dbm.cast_unsigned());
    out.extend_from_slice(&info.public_key);
    out.extend_from_slice(&info.adv_lat.to_le_bytes());
    out.extend_from_slice(&info.adv_lon.to_le_bytes());
    out.push(info.multi_acks);
    out.push(info.adv_loc_policy);
    out.push(info.telemetry_mode);
    out.push(u8::from(info.manual_add_contacts));
    out.extend_from_slice(&info.radio_freq_khz.to_le_bytes());
    out.extend_from_slice(&info.radio_bw_hz.to_le_bytes());
    out.push(info.radio_sf);
    out.push(info.radio_cr);
    out.extend_from_slice(name);
    out
}

/// Encode `RESP_CODE_DEVICE_INFO`, the reply to `CMD_DEVICE_QUERY`: a fixed 82-byte descriptor a client
/// reads to negotiate features and show device details.
///
/// Layout: `code(1) | firmware_ver(1) | max_contacts/2(1) | max_channels(1) | ble_pin(4 LE) |
/// build_date(12) | manufacturer(40) | version(20) | client_repeat(1) | path_hash_mode(1)`.
/// String fields are truncated/zero-padded.
/// A `ble_pin` of `0` means the default PIN of the node.
/// `path_hash_mode` is the originating hash width minus one.
/// `max_channels` is the number of slots to scan (occupied plus headroom), not the hard cap.
/// `manufacturer` is the board name, as upstream's `getManufacturerName` returns it.
#[must_use]
pub fn encode_resp_device_info(
    max_contacts: usize,
    path_hash_mode: u8,
    max_channels: u8,
    ble_pin: u32,
    build_date: &[u8],
    manufacturer: &str,
    client_repeat: bool,
) -> Vec<u8> {
    // The field holds half the count, so a table above 510 contacts reports 255
    let max_contacts = u8::try_from(max_contacts / 2).unwrap_or(u8::MAX);

    let mut out = Vec::with_capacity(DEVICE_INFO_FRAME_LEN);
    out.push(RESP_CODE_DEVICE_INFO);
    out.push(FIRMWARE_VER_CODE);
    out.push(max_contacts);
    out.push(max_channels);
    out.extend_from_slice(&ble_pin.to_le_bytes());
    push_fixed(&mut out, build_date, 12);
    // NUL-terminated within their slots, as upstream's `strzcpy` writes them
    push_strz(&mut out, manufacturer.as_bytes(), 40);
    push_strz(&mut out, FIRMWARE_VERSION.as_bytes(), 20);
    out.push(u8::from(client_repeat));
    // v10+: the originating path-hash width of the node as a mode (hash_size - 1).
    // A client splits path bytes by this value, so it is the width the node originates with.
    out.push(path_hash_mode);
    out
}

/// The `DEVICE_INFO` build date, `"YYYY-MM-DD"` from a build's Unix seconds (UTC)
#[must_use]
pub fn build_date_utc(epoch: u32) -> [u8; 10] {
    let (y, m, d) = mesh_core::civil::civil_from_days(i64::from(epoch / 86_400));
    let mut out = [b'-'; 10];
    let digit = |n: u32, div: u32| b'0' + ((n / div) % 10) as u8;
    for (i, div) in [1_000, 100, 10, 1].iter().enumerate() {
        out[i] = digit(y.cast_unsigned(), *div);
    }
    out[5] = digit(m, 10);
    out[6] = digit(m, 1);
    out[8] = digit(d, 10);
    out[9] = digit(d, 1);
    out
}

/// Encode `RESP_CODE_SENT`: `route_flag(1) | expected_ack(4) | est_timeout_ms(4 LE)`.
/// It reports that a text was accepted for transmission.
/// `expected_ack` is the CRC that the client matches against a later `PUSH_CODE_SEND_CONFIRMED`.
#[must_use]
pub fn encode_resp_sent(is_flood: bool, expected_ack: [u8; 4], est_timeout_ms: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    out.push(RESP_CODE_SENT);
    out.push(u8::from(is_flood));
    out.extend_from_slice(&expected_ack);
    out.extend_from_slice(&est_timeout_ms.to_le_bytes());
    out
}

/// Build a received-message frame: `code(1) | [snr(i8) | reserved(2) when v3] | lead | path_len(1) |
/// txt_type(1) | timestamp(4 LE) | text`. `snr` (quarter-dB) is `Some` for v3 opcodes, `None` for pre-v3,
/// `lead` the per-kind address prefix (6-byte contact or 1-byte channel).
fn encode_msg_recv(
    code: u8,
    snr: Option<i8>,
    lead: &[u8],
    path_len: u8,
    txt_type: u8,
    timestamp: u32,
    text: &[u8],
) -> Vec<u8> {
    let header = if snr.is_some() { 3 } else { 0 };
    let mut out = Vec::with_capacity(1 + header + lead.len() + 6 + text.len());
    out.push(code);
    if let Some(snr) = snr {
        out.push(snr.cast_unsigned());
        out.extend_from_slice(&[0u8, 0u8]); // reserved
    }
    out.extend_from_slice(lead);
    out.push(path_len);
    out.push(txt_type);
    out.extend_from_slice(&timestamp.to_le_bytes());
    out.extend_from_slice(text);
    out
}

/// Protocol version from which received-message frames have the `snr(i8) | reserved(2)` header
const MSG_RECV_SNR_MIN_VER: u8 = 3;

/// Encode a received contact text for `app_target_ver`: v3+ gets `RESP_CODE_CONTACT_MSG_RECV_V3` behind
/// an `snr(i8) | reserved(2)` header, older gets `RESP_CODE_CONTACT_MSG_RECV` with no SNR. Body:
/// `prefix(6) | path_len(1) | txt_type(1) | timestamp(4 LE) | text`. `snr` is quarter-dB.
#[must_use]
pub fn encode_resp_contact_msg(
    app_target_ver: u8,
    snr: i8,
    from_prefix: &[u8; 6],
    path_len: u8,
    txt_type: u8,
    timestamp: u32,
    text: &[u8],
) -> Vec<u8> {
    let (code, snr) = if app_target_ver >= MSG_RECV_SNR_MIN_VER {
        (RESP_CODE_CONTACT_MSG_RECV_V3, Some(snr))
    } else {
        (RESP_CODE_CONTACT_MSG_RECV, None)
    };
    encode_msg_recv(code, snr, from_prefix, path_len, txt_type, timestamp, text)
}

/// Encode a received group text for `app_target_ver`: v3+ gets `RESP_CODE_CHANNEL_MSG_RECV_V3` behind an
/// `snr(i8) | reserved(2)` header, older gets `RESP_CODE_CHANNEL_MSG_RECV` with no SNR.
/// Body: `channel(1) | path_len(1) | txt_type(1) | timestamp(4 LE) | text`, keeping the `"name: message"` format.
#[must_use]
pub fn encode_resp_channel_msg(
    app_target_ver: u8,
    snr: i8,
    channel: u8,
    path_len: u8,
    txt_type: u8,
    timestamp: u32,
    text: &[u8],
) -> Vec<u8> {
    let (code, snr) = if app_target_ver >= MSG_RECV_SNR_MIN_VER {
        (RESP_CODE_CHANNEL_MSG_RECV_V3, Some(snr))
    } else {
        (RESP_CODE_CHANNEL_MSG_RECV, None)
    };
    encode_msg_recv(code, snr, &[channel], path_len, txt_type, timestamp, text)
}

/// Fixed header bytes of a `CHANNEL_DATA_RECV` frame (code, snr, reserved x2, channel, path_len,
/// data_type x2, data_len), so senders can cap the payload to what fits a device frame.
pub const CHANNEL_DATA_HEADER_LEN: usize = 9;

/// Encode `RESP_CODE_CHANNEL_DATA_RECV`: `snr(i8) | reserved(2) | channel(1) | path_len(1) |
/// data_type(2 LE) | data_len(1) | data`.
/// `snr` is in quarter-dB, and `data` is truncated to 255 bytes, the limit of the 1-byte length field.
/// Unlike the text frames, channel data is not version-gated, so every client version receives the SNR header.
#[must_use]
pub fn encode_resp_channel_data(snr: i8, channel: u8, path_len: u8, data_type: u16, data: &[u8]) -> Vec<u8> {
    let n = u8::try_from(data.len()).unwrap_or(u8::MAX);
    let mut out = Vec::with_capacity(CHANNEL_DATA_HEADER_LEN + usize::from(n));
    out.push(RESP_CODE_CHANNEL_DATA_RECV);
    out.push(snr.cast_unsigned());
    out.extend_from_slice(&[0u8, 0u8]); // reserved
    out.push(channel);
    out.push(path_len);
    out.extend_from_slice(&data_type.to_le_bytes());
    out.push(n);
    out.extend_from_slice(&data[..usize::from(n)]);
    out
}

/// Encode `RESP_CODE_NO_MORE_MESSAGES` (the inbound queue is drained)
#[must_use]
pub fn encode_resp_no_more_messages() -> Vec<u8> {
    alloc::vec![RESP_CODE_NO_MORE_MESSAGES]
}

/// Encode `PUSH_CODE_ADVERT`: `pubkey(32)` (a contact advert the node learned)
#[must_use]
pub fn encode_push_advert(public_key: &[u8; 32]) -> Vec<u8> {
    encode_pubkey_frame(PUSH_CODE_ADVERT, public_key, 0)
}

/// Encode `PUSH_CODE_PATH_UPDATED`: `pubkey(32)` (a DIRECT return path to this contact was learned)
#[must_use]
pub fn encode_push_path_updated(public_key: &[u8; 32]) -> Vec<u8> {
    encode_pubkey_frame(PUSH_CODE_PATH_UPDATED, public_key, 0)
}

/// Encode `PUSH_CODE_TELEMETRY_RESPONSE`: `reserved(1) | pubkey_prefix(6) | CayenneLPP records`
#[must_use]
pub fn encode_push_telemetry_response(from_prefix: &[u8; 6], lpp: &[u8]) -> Vec<u8> {
    encode_prefixed_push(PUSH_CODE_TELEMETRY_RESPONSE, from_prefix, lpp)
}

/// Encode `PUSH_CODE_BINARY_RESPONSE`: `reserved(1) | tag(4 LE) | reply body` (`tag` matches the
/// ack slot of the `RESP_CODE_SENT` that answered the request).
#[must_use]
pub fn encode_push_binary_response(tag: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + data.len());
    out.push(PUSH_CODE_BINARY_RESPONSE);
    out.push(0); // reserved
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(data);
    out
}

/// Encode `PUSH_CODE_PATH_DISCOVERY_RESPONSE`:
/// `reserved(1) | pubkey_prefix(6) | out_path_len(1) | out_path | in_path_len(1) | in_path`
/// (out = the route to the contact, in = the route its reply traveled back).
#[must_use]
pub fn encode_push_path_discovery_response(from_prefix: &[u8; 6], out_path: &Path, in_path: &Path) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + out_path.hops().len() + in_path.hops().len());
    out.push(PUSH_CODE_PATH_DISCOVERY_RESPONSE);
    out.push(0); // reserved
    out.extend_from_slice(from_prefix);
    push_path(&mut out, out_path);
    push_path(&mut out, in_path);
    out
}

/// Encode `PUSH_CODE_LOGIN_SUCCESS` reporting a granted login:
/// `admin_byte(1) | pubkey_prefix(6) | timestamp(4 LE) | perms(1) | fw_ver(1)`.
/// `timestamp` is the server's clock, `perms` the granted ACL permission byte, and `fw_ver` its firmware level.
/// `admin_byte` is the role byte of the reply verbatim, so the app receives all three room values (0 read/write,
/// 1 admin, 2 guest).
#[must_use]
pub fn encode_push_login_success(
    admin_byte: u8,
    pubkey_prefix: &[u8; 6],
    timestamp: u32,
    perms: u8,
    fw_ver: u8,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(14);
    out.push(PUSH_CODE_LOGIN_SUCCESS);
    out.push(admin_byte);
    out.extend_from_slice(pubkey_prefix);
    out.extend_from_slice(&timestamp.to_le_bytes());
    out.push(perms);
    out.push(fw_ver);
    out
}

/// Encode `PUSH_CODE_LOGIN_FAIL` reporting a rejected login: `reserved(1) | pubkey_prefix(6)`
#[must_use]
pub fn encode_push_login_fail(pubkey_prefix: &[u8; 6]) -> Vec<u8> {
    encode_prefixed_push(PUSH_CODE_LOGIN_FAIL, pubkey_prefix, &[])
}

/// Encode `PUSH_CODE_RAW_DATA`: `snr(1, quarter-dB) | rssi(1) | reserved(1) | payload` (a received
/// RAW_CUSTOM packet's opaque bytes, forwarded verbatim).
#[must_use]
pub fn encode_push_raw_data(snr: i8, rssi: i8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.push(PUSH_CODE_RAW_DATA);
    out.push(snr.cast_unsigned());
    out.push(rssi.cast_unsigned());
    out.push(0xFF); // reserved (possibly path_len in future)
    out.extend_from_slice(payload);
    out
}

/// Encode `PUSH_CODE_LOG_RX_DATA`: `snr(1, quarter-dB) | rssi(1) | raw frame`.
/// `raw` is a verbatim copy of a physically received frame.
#[must_use]
pub fn encode_push_log_rx_data(snr: i8, rssi: i8, raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + raw.len());
    out.push(PUSH_CODE_LOG_RX_DATA);
    out.push(snr as u8);
    out.push(rssi as u8);
    out.extend_from_slice(raw);
    out
}

/// Encode `PUSH_CODE_CONTROL_DATA`: `snr(1, quarter-dB) | rssi(1) | path_len(1) | payload` (a
/// received CONTROL/discovery packet's payload, forwarded verbatim).
#[must_use]
pub fn encode_push_control_data(snr: i8, rssi: i8, path_len: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.push(PUSH_CODE_CONTROL_DATA);
    out.push(snr.cast_unsigned());
    out.push(rssi.cast_unsigned());
    out.push(path_len);
    out.extend_from_slice(payload);
    out
}

/// Encode `RESP_CODE_STATS` STATS_TYPE_CORE: `battery_mv(2 LE) | uptime_secs(4 LE) |
/// err_flags(2 LE) | queue_len(1)`.
#[must_use]
pub fn encode_resp_stats_core(battery_mv: u16, uptime_secs: u32, err_flags: u16, queue_len: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(11);
    out.push(RESP_CODE_STATS);
    out.push(STATS_TYPE_CORE);
    out.extend_from_slice(&battery_mv.to_le_bytes());
    out.extend_from_slice(&uptime_secs.to_le_bytes());
    out.extend_from_slice(&err_flags.to_le_bytes());
    out.push(queue_len);
    out
}

/// Encode `RESP_CODE_STATS` STATS_TYPE_RADIO: `noise_floor(2 LE) | last_rssi(1) | last_snr(1) |
/// tx_air_secs(4 LE) | rx_air_secs(4 LE)`. `last_snr` is quarter-dB (dB * 4).
#[must_use]
pub fn encode_resp_stats_radio(
    noise_floor: i16,
    last_rssi: i8,
    last_snr: i8,
    tx_air_secs: u32,
    rx_air_secs: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(14);
    out.push(RESP_CODE_STATS);
    out.push(STATS_TYPE_RADIO);
    out.extend_from_slice(&noise_floor.to_le_bytes());
    out.push(last_rssi.cast_unsigned());
    out.push(last_snr.cast_unsigned());
    out.extend_from_slice(&tx_air_secs.to_le_bytes());
    out.extend_from_slice(&rx_air_secs.to_le_bytes());
    out
}

/// Encode `RESP_CODE_STATS` STATS_TYPE_PACKETS: seven `u32 LE` counters (recv, sent, sent_flood,
/// sent_direct, recv_flood, recv_direct, recv_errors).
#[must_use]
pub fn encode_resp_stats_packets(counters: [u32; 7]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 28);
    out.push(RESP_CODE_STATS);
    out.push(STATS_TYPE_PACKETS);
    for c in counters {
        out.extend_from_slice(&c.to_le_bytes());
    }
    out
}

/// Encode `PUSH_CODE_STATUS_RESPONSE`: `reserved(1) | pubkey_prefix(6) | status stats block` (the
/// reply body past its reflected tag, forwarded verbatim).
#[must_use]
pub fn encode_push_status_response(pubkey_prefix: &[u8; 6], data: &[u8]) -> Vec<u8> {
    encode_prefixed_push(PUSH_CODE_STATUS_RESPONSE, pubkey_prefix, data)
}

/// Encode `PUSH_CODE_TRACE_DATA`:
/// `reserved(1) | path_len(1) | flags(1) | tag(4 LE) | auth_code(4 LE) | hashes(path_len) | snrs | final_snr(1)`.
/// `snrs` has one quarter-dB reading per hop, and `final_snr` is the receive SNR at the reporting node.
/// Readings in `path_snrs` past the last hop are omitted, since the decoder derives their count from `path_len`.
#[must_use]
pub fn encode_push_trace_data(
    tag: u32,
    auth_code: u32,
    flags: u8,
    path_hashes: &[u8],
    path_snrs: &[i8],
    final_snr: i8,
) -> Vec<u8> {
    let n = u8::try_from(path_hashes.len()).unwrap_or(u8::MAX);
    let hop_count = usize::from(n) >> (flags & 0x03);
    let mut out = Vec::with_capacity(13 + usize::from(n) + hop_count);
    out.push(PUSH_CODE_TRACE_DATA);
    out.push(0); // reserved
    out.push(n);
    out.push(flags);
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(&auth_code.to_le_bytes());
    out.extend_from_slice(&path_hashes[..usize::from(n)]);
    out.extend(path_snrs.iter().take(hop_count).map(|s| s.cast_unsigned()));
    out.push(final_snr.cast_unsigned());
    out
}

/// Encode `PUSH_CODE_SEND_CONFIRMED` reporting delivery confirmation from a remote node:
/// `ack(4) | trip_time_ms(4 LE)`.
/// `ack` matches the `expected_ack` recorded when the message was sent.
#[must_use]
pub fn encode_push_send_confirmed(ack: &[u8; 4], trip_time_ms: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    out.push(PUSH_CODE_SEND_CONFIRMED);
    out.extend_from_slice(ack);
    out.extend_from_slice(&trip_time_ms.to_le_bytes());
    out
}

/// Encode `PUSH_CODE_MSG_WAITING`, telling the client an inbound message is queued to sync
#[must_use]
pub fn encode_push_msg_waiting() -> Vec<u8> {
    alloc::vec![PUSH_CODE_MSG_WAITING]
}

/// Encode `RESP_CODE_CONTACTS_START`: `count(4 LE)`, the device's total contact-table size (not
/// the number of CONTACT frames that follow, which a `since` filter can make smaller).
#[must_use]
pub fn encode_resp_contacts_start(count: u32) -> Vec<u8> {
    encode_u32_frame(RESP_CODE_CONTACTS_START, count)
}

/// Encode `RESP_CODE_END_OF_CONTACTS`: `most_recent_lastmod(4 LE)`, the cursor a sync resumes from
#[must_use]
pub fn encode_resp_end_of_contacts(most_recent_lastmod: u32) -> Vec<u8> {
    encode_u32_frame(RESP_CODE_END_OF_CONTACTS, most_recent_lastmod)
}

/// Build one 148-byte contact record under the given leading opcode.
///
/// Layout: `code(1) | pubkey(32) | type(1) | flags(1) | out_path_len(1) | out_path(64) | name(32) |
/// last_advert(4 LE) | gps_lat(4 LE) | gps_lon(4 LE) | lastmod(4 LE)`.
/// `out_path` is `None` when no path is known (`out_path_len = OUT_PATH_UNKNOWN`), otherwise `out_path_len` is the
/// encoded `path_len` byte (hash_size in its top bits).
/// `name` is truncated to 31 bytes, NUL-terminated and zero-padded to 32.
/// `gps_lat`/`gps_lon` are 1e-6 degrees (0 when unset).
/// `last_advert_ts` is the advert time by the peer's clock.
/// `lastmod` is the modification time by the node clock, which a client sends back as the `since` cursor.
#[allow(clippy::too_many_arguments)] // one flat wire record, grouping the fields would not help
fn encode_contact_record(
    code: u8,
    public_key: &[u8; PUB_KEY_SIZE],
    adv_type: u8,
    flags: u8,
    out_path: Option<&Path>,
    name: &[u8],
    gps_lat: i32,
    gps_lon: i32,
    last_advert_ts: u32,
    lastmod: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(CONTACT_FRAME_LEN);
    out.push(code);
    out.extend_from_slice(public_key);
    out.push(adv_type);
    out.push(flags);
    push_contact_out_path(&mut out, out_path);
    // Write `name` NUL-terminated because clients read it with `strlen`, so byte 31 is always 0
    push_strz(&mut out, name, CONTACT_NAME_SIZE);
    out.extend_from_slice(&last_advert_ts.to_le_bytes());
    out.extend_from_slice(&gps_lat.to_le_bytes());
    out.extend_from_slice(&gps_lon.to_le_bytes());
    out.extend_from_slice(&lastmod.to_le_bytes()); // our-clock modification time (the sync cursor)
    out
}

/// Encode `RESP_CODE_CONTACT`: one 148-byte contact record streamed during a contacts enumeration
#[must_use]
#[allow(clippy::too_many_arguments)] // flat pass-through of the wire contact-record fields
pub fn encode_resp_contact(
    public_key: &[u8; PUB_KEY_SIZE],
    adv_type: u8,
    flags: u8,
    out_path: Option<&Path>,
    name: &[u8],
    gps_lat: i32,
    gps_lon: i32,
    last_advert_ts: u32,
    lastmod: u32,
) -> Vec<u8> {
    encode_contact_record(
        RESP_CODE_CONTACT,
        public_key,
        adv_type,
        flags,
        out_path,
        name,
        gps_lat,
        gps_lon,
        last_advert_ts,
        lastmod,
    )
}

/// Encode `PUSH_CODE_NEW_ADVERT`: the 148-byte contact record for a newly-discovered contact, so a
/// client can auto-add it. Same layout as `RESP_CODE_CONTACT`, different opcode.
#[must_use]
#[allow(clippy::too_many_arguments)] // flat pass-through of the wire contact-record fields
pub fn encode_push_new_advert(
    public_key: &[u8; PUB_KEY_SIZE],
    adv_type: u8,
    flags: u8,
    out_path: Option<&Path>,
    name: &[u8],
    gps_lat: i32,
    gps_lon: i32,
    last_advert_ts: u32,
    lastmod: u32,
) -> Vec<u8> {
    encode_contact_record(
        PUSH_CODE_NEW_ADVERT,
        public_key,
        adv_type,
        flags,
        out_path,
        name,
        gps_lat,
        gps_lon,
        last_advert_ts,
        lastmod,
    )
}

/// Encode `PUSH_CODE_CONTACTS_FULL` (no payload): the contact table is full and a new advert was
/// dropped, so a client can prompt the user to prune contacts.
#[must_use]
pub fn encode_push_contacts_full() -> Vec<u8> {
    alloc::vec![PUSH_CODE_CONTACTS_FULL]
}

/// Encode `RESP_CODE_EXPORT_CONTACT`: `code(1) | advert packet bytes`, the shareable advert form
/// of a contact (or of this node), importable elsewhere via `CMD_IMPORT_CONTACT`.
#[must_use]
pub fn encode_resp_export_contact(advert: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + advert.len());
    out.push(RESP_CODE_EXPORT_CONTACT);
    out.extend_from_slice(advert);
    out
}

/// Encode `PUSH_CODE_CONTACT_DELETED`: `pubkey(32)` (a contact was evicted to admit a newer one, so
/// the client removes it from its own list).
#[must_use]
pub fn encode_push_contact_deleted(public_key: &[u8; PUB_KEY_SIZE]) -> Vec<u8> {
    encode_pubkey_frame(PUSH_CODE_CONTACT_DELETED, public_key, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::proto::meshcore::identity::ExpandedKey;

    // Every command a client encodes round-trips through the server's decoder: scope forms, the
    // advert-path request, contact share/export/import, and every parameter set.
    #[test]
    fn command_frames_round_trip() {
        let key = [0x5A; 16];
        let pk = [0xAB; 32];
        for (frame, want) in [
            (
                encode_set_flood_scope_key(FloodScope::Key(key)),
                CompanionCommand::SetFloodScopeKey {
                    scope: FloodScope::Key(key),
                },
            ),
            (
                encode_set_flood_scope_key(FloodScope::Default),
                CompanionCommand::SetFloodScopeKey {
                    scope: FloodScope::Default,
                },
            ),
            (
                encode_set_flood_scope_key(FloodScope::Unscoped),
                CompanionCommand::SetFloodScopeKey {
                    scope: FloodScope::Unscoped,
                },
            ),
            (
                encode_set_default_flood_scope(Some((b"#nl-li", &key))),
                CompanionCommand::SetDefaultFloodScope {
                    name: b"#nl-li".to_vec(),
                    key: Some(key),
                },
            ),
            (
                encode_set_default_flood_scope(None),
                CompanionCommand::SetDefaultFloodScope {
                    name: Vec::new(),
                    key: None,
                },
            ),
            (
                encode_get_advert_path(&pk),
                CompanionCommand::GetAdvertPath { public_key: pk },
            ),
            (
                encode_remove_contact(&pk),
                CompanionCommand::RemoveContact { public_key: pk },
            ),
            (
                encode_share_contact(&pk),
                CompanionCommand::ShareContact { public_key: pk },
            ),
            (
                encode_export_contact(Some(&pk)),
                CompanionCommand::ExportContact { public_key: Some(pk) },
            ),
            (
                encode_export_contact(None),
                CompanionCommand::ExportContact { public_key: None },
            ),
            (
                encode_import_contact(&[1, 2, 3]),
                CompanionCommand::ImportContact {
                    advert: alloc::vec![1, 2, 3],
                },
            ),
            (
                encode_set_advert_name(b"tower"),
                CompanionCommand::SetAdvertName {
                    name: b"tower".to_vec(),
                },
            ),
            (
                encode_set_device_time(1_760_000_000),
                CompanionCommand::SetDeviceTime { epoch: 1_760_000_000 },
            ),
            (
                encode_set_radio_tx_power(-9),
                CompanionCommand::SetRadioTxPower { dbm: -9 },
            ),
            (
                encode_set_radio_params(869_525, 250_000, 11, 5, true),
                CompanionCommand::SetRadioParams {
                    freq_khz: 869_525,
                    bandwidth_hz: 250_000,
                    spreading_factor: 11,
                    coding_rate: 5,
                    client_repeat: true,
                },
            ),
            (
                encode_set_tuning_params(10_000, 1_500),
                CompanionCommand::SetTuningParams {
                    rx_delay_base_milli: 10_000,
                    airtime_factor_milli: 1_500,
                },
            ),
            (
                encode_set_custom_var(b"gps", b"1"),
                CompanionCommand::SetCustomVar {
                    name: b"gps".to_vec(),
                    value: b"1".to_vec(),
                },
            ),
            (
                encode_set_advert_latlon(59_437_000, 24_745_400),
                CompanionCommand::SetAdvertLatLon {
                    lat: 59_437_000,
                    lon: 24_745_400,
                },
            ),
            (
                encode_set_device_pin(123_456),
                CompanionCommand::SetDevicePin { pin: 123_456 },
            ),
            (
                encode_set_path_hash_mode(1),
                CompanionCommand::SetPathHashMode { mode: 1 },
            ),
            (
                encode_set_autoadd_config(0x05, Some(3)),
                CompanionCommand::SetAutoaddConfig {
                    config: 0x05,
                    max_hops: Some(3),
                },
            ),
            (
                encode_set_other_params(true, 0b01_10_10, 1, 3),
                CompanionCommand::SetOtherParams {
                    manual_add: 1,
                    telemetry_modes: Some(0b01_10_10),
                    advert_loc_policy: Some(1),
                    multi_acks: Some(3),
                },
            ),
            (encode_reset_path(&pk), CompanionCommand::ResetPath { public_key: pk }),
            (
                encode_get_contact_by_key(&pk),
                CompanionCommand::GetContactByKey { public_key: pk },
            ),
            (
                encode_has_connection(&pk),
                CompanionCommand::HasConnection { public_key: pk },
            ),
            (encode_get_custom_vars(), CompanionCommand::GetCustomVars),
            (encode_export_private_key(), CompanionCommand::ExportPrivateKey),
            (
                encode_import_private_key(&ExpandedKey([0x6B; 64])),
                CompanionCommand::ImportPrivateKey {
                    key: ExpandedKey([0x6B; 64]),
                },
            ),
            (encode_sign_start(), CompanionCommand::SignStart),
            (
                encode_sign_data(b"payload"),
                CompanionCommand::SignData {
                    chunk: b"payload".to_vec(),
                },
            ),
            (encode_sign_finish(), CompanionCommand::SignFinish),
        ] {
            assert_eq!(decode_command(&frame).unwrap(), want);
        }

        // The decoder drops these payloads, so compare them with the bytes upstream firmware reads
        for (frame, code, payload) in [
            (encode_reboot(), CMD_REBOOT, b"reboot".as_slice()),
            (encode_factory_reset(), CMD_FACTORY_RESET, b"reset".as_slice()),
            (
                encode_set_custom_var(b"gps", b"1"),
                CMD_SET_CUSTOM_VAR,
                b"gps:1".as_slice(),
            ),
        ] {
            assert_eq!((frame[0], &frame[1..]), (code, payload));
        }
    }

    // A contact's location survives every frame that has one.
    // The distinct, opposite-signed coordinates detect a swap, (0, 0) is no location, and a single zero coordinate is
    // valid.
    #[test]
    fn contact_location_round_trips() {
        let pk = [0xAB; 32];
        let path = Path::new(2, alloc::vec![0x11, 0x22, 0x33, 0x44]).unwrap();
        for (lat, lon, want) in [
            (59_437_000, -24_745_400, (Some(59_437_000), Some(-24_745_400))),
            (0, -78_500_000, (Some(0), Some(-78_500_000))),
            (51_477_900, 0, (Some(51_477_900), Some(0))),
            (0, 0, (None, None)),
        ] {
            let contact = encode_resp_contact(&pk, 2, 0x81, Some(&path), b"r", lat, lon, 7, 9);
            // The offsets upstream's writeContactRespFrame uses
            assert_eq!(contact[136..140], lat.to_le_bytes());
            assert_eq!(contact[140..144], lon.to_le_bytes());
            assert_eq!(
                decode(&contact).unwrap(),
                CompanionEvent::Contact {
                    public_key: pk,
                    adv_type: 2,
                    flags: 0x81,
                    out_path: Some(path.clone()),
                    name: b"r".to_vec(),
                    gps_lat: want.0,
                    gps_lon: want.1,
                    last_advert_ts: 7,
                    lastmod: 9,
                }
            );

            let advert = encode_push_new_advert(&pk, 2, 0x81, Some(&path), b"r", lat, lon, 7, 9);
            assert_eq!(
                decode(&advert).unwrap(),
                CompanionEvent::NewAdvert {
                    public_key: pk,
                    adv_type: 2,
                    flags: 0x81,
                    out_path: Some(path.clone()),
                    name: b"r".to_vec(),
                    gps_lat: want.0,
                    gps_lon: want.1,
                    last_advert_ts: 7,
                    lastmod: 9,
                }
            );

            for lastmod in [Some(9), None] {
                let update = encode_add_update_contact(&pk, 2, 0x81, Some(&path), b"r", lat, lon, 7, lastmod);
                assert_eq!(
                    decode_command(&update).unwrap(),
                    CompanionCommand::AddUpdateContact {
                        public_key: pk,
                        adv_type: 2,
                        flags: 0x81,
                        out_path: Some(path.clone()),
                        name: b"r".to_vec(),
                        gps_lat: want.0,
                        gps_lon: want.1,
                        last_advert_ts: 7,
                        lastmod,
                    }
                );
            }
        }
    }

    // Every reply a server encodes decodes to its client event, across the read-back families
    #[test]
    fn reply_frames_round_trip() {
        let key = [0x5A; 16];
        let path = Path::new(1, alloc::vec![0x11, 0x22, 0x33]).unwrap();
        for (frame, want) in [
            (
                encode_resp_advert_path(0xDEAD_BEEF, &path),
                CompanionEvent::AdvertPath {
                    recv_ts: 0xDEAD_BEEF,
                    path,
                },
            ),
            (
                encode_resp_curr_time(1_760_000_000),
                CompanionEvent::CurrTime { epoch: 1_760_000_000 },
            ),
            (
                encode_resp_batt_and_storage(3_700, 120, 4_096, mesh_core::power::PowerSource::Charging),
                CompanionEvent::BattAndStorage {
                    battery_mv: 3_700,
                    used_kb: 120,
                    total_kb: 4_096,
                    power_source: Some(mesh_core::power::PowerSource::Charging),
                },
            ),
            // A stock 11-byte response has no power-source field
            (
                encode_resp_batt_and_storage(3_700, 120, 4_096, mesh_core::power::PowerSource::Unknown)[..11].to_vec(),
                CompanionEvent::BattAndStorage {
                    battery_mv: 3_700,
                    used_kb: 120,
                    total_kb: 4_096,
                    power_source: None,
                },
            ),
            (
                encode_resp_channel_info(2, b"#bot", &key),
                CompanionEvent::ChannelInfo {
                    index: 2,
                    name: b"#bot".to_vec(),
                    secret: key,
                },
            ),
            (
                encode_resp_tuning_params(10_000, 1_500),
                CompanionEvent::TuningParams {
                    rx_delay_base_milli: 10_000,
                    airtime_factor_milli: 1_500,
                },
            ),
            (
                encode_resp_autoadd_config(0x05, 3),
                CompanionEvent::AutoAddInfo {
                    config: 0x05,
                    max_hops: 3,
                },
            ),
            (
                encode_resp_allowed_repeat_freq(&[(869_400, 869_650)]),
                CompanionEvent::AllowedRepeatFreq {
                    ranges_khz: alloc::vec![(869_400, 869_650)],
                },
            ),
            (
                encode_resp_default_flood_scope(Some((b"#nl-li", &key))),
                CompanionEvent::DefaultFloodScope {
                    scope: Some((b"#nl-li".to_vec(), key)),
                },
            ),
            (
                encode_resp_default_flood_scope(None),
                CompanionEvent::DefaultFloodScope { scope: None },
            ),
            (
                encode_resp_custom_vars(b"gps:1,gps_interval:60"),
                CompanionEvent::CustomVars {
                    vars: b"gps:1,gps_interval:60".to_vec(),
                },
            ),
            (
                [&[RESP_CODE_PRIVATE_KEY], [0x6B; 64].as_slice()].concat(),
                CompanionEvent::PrivateKey {
                    key: ExpandedKey([0x6B; 64]),
                },
            ),
            (
                encode_resp_sign_start(8_192),
                CompanionEvent::SignStarted { max_len: 8_192 },
            ),
            (
                encode_resp_signature(&[0xC3; 64]),
                CompanionEvent::Signature { sig: [0xC3; 64] },
            ),
            (encode_resp_disabled(), CompanionEvent::Disabled),
        ] {
            assert_eq!(decode(&frame).unwrap(), want);
        }
    }
}
