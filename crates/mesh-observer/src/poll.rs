//! Repeater-poller messages (`telemetry` reading, `polling` claim, `pollkey` binding, `fwinfo` firmware version) and
//! poll reply decoders.
//!
//! A reading contains one poll result for a repeater and is signed by the publisher's node key.
//! A claim lists the repeaters polled by the publisher and is signed by the publisher's node key.
//! A binding associates the polling key with the publisher and is signed by both the node key and the polling key.
//! A `fwinfo` message contains the firmware version text for a repeater and is signed by the publisher's node key.
//! The signatures are Ed25519 over the signed line of the message, an ASCII text built from its fields.
//! The caller writes the signed line, signs it, and passes the signatures to the JSON writer.
//!
//! A number with decimals is written from an integer, because a verifier counts the decimals of the number text.

use core::fmt::{self, Write};

use mesh_core::proto::meshcore::reader::Reader;
use mesh_core::types::ProtoError;

use crate::Origin;
use crate::json::{write_hex_lower, write_hex_upper, write_str};
use crate::time::Timestamp;

/// Maximum `lpp` length of a reading in bytes
pub const LPP_MAX: usize = 160;
/// Maximum published length of a `telemetry` message in bytes
pub const READING_JSON_MAX: usize = 1800;
/// Maximum published length of a `pollkey` message in bytes
pub const BINDING_JSON_MAX: usize = 1184;
/// Maximum number of nodes in a claim accepted by a Beacon server
pub const CLAIM_NODES_MAX: usize = 32;
/// Maximum length of a `polling` message in bytes accepted by a Beacon server
pub const CLAIM_JSON_MAX: usize = 16 * 1024;
/// `v` of a `polling` message
const CLAIM_VERSION: u8 = 2;
/// `v` of a `telemetry` message
const READING_VERSION: u8 = 2;
/// Maximum length of the `firmware` text of a `fwinfo` message in bytes
pub const FIRMWARE_MAX: usize = 40;
/// Maximum published length of a `fwinfo` message in bytes
pub const FWINFO_JSON_MAX: usize = 1024;
/// `v` of a `fwinfo` message
const FWINFO_VERSION: u8 = 1;

/// Channel of the records that describe the repeater
const LPP_CHANNEL_SELF: u8 = 1;
/// Cayenne LPP type of a temperature in tenths of a degree C
const LPP_TEMPERATURE: u8 = 103;
/// Cayenne LPP type of a voltage in units of 10 mV
const LPP_VOLTAGE: u8 = 116;
/// Cayenne LPP type of a GPS position
const LPP_GPS: u8 = 136;
/// Temperature range of a sensor reading in tenths of a degree C
const TEMPERATURE_RANGE: core::ops::RangeInclusive<i16> = -600..=1250;

/// Whether `poll_key` is usable as a polling key by the node with `node_key`.
///
/// The first byte of `poll_key` addresses datagrams, so it must not be `0x00`, `0xFF`, or `node_key[0]`.
#[must_use]
pub fn is_usable_poll_key(poll_key: &[u8; 32], node_key: &[u8; 32]) -> bool {
    !matches!(poll_key[0], 0x00 | 0xFF) && poll_key[0] != node_key[0]
}

/// Convert quarter-dB to tenths of a dB, limited to ±30 dB and rounding half to even
#[must_use]
pub fn snr_tenths(quarter_db: i16) -> i16 {
    let n = quarter_db.max(-120).min(120);
    if n % 2 == 0 {
        return n * 5 / 2;
    }
    // An odd quarter-dB value is exactly halfway between two tenths
    let floor = (n * 5 - 1) / 2;
    if floor % 2 == 0 { floor } else { floor + 1 }
}

/// Rights granted by the repeater to the last guest login
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Guest,
    ReadOnly,
    ReadWrite,
}

impl Access {
    /// Value of the `access` field
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Access::Guest => "guest",
            Access::ReadOnly => "read_only",
            Access::ReadWrite => "read_write",
        }
    }
}

/// Kind of password sent in the last guest login
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// Empty password or `hello`
    Own,
    /// Password set by the operator for the repeater
    Password,
}

impl KeyKind {
    /// Value of the `key` field
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            KeyKind::Own => "own",
            KeyKind::Password => "password",
        }
    }
}

/// Last guest login accepted by the repeater, written as `access` and `key`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Login {
    pub access: Access,
    pub key: KeyKind,
}

/// Statistics of a status reply.
/// A field is `Some` when all its bytes are in the reply.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StatusReply {
    /// Battery voltage in mV, which is a field of the reading and not of `stats`
    pub battery_mv: u16,
    pub tx_queue: Option<u16>,
    /// Noise floor in dBm
    pub noise_floor: Option<i16>,
    /// RSSI of the last received frame in dBm
    pub last_rssi: Option<i16>,
    pub packets_recv: Option<u32>,
    pub packets_sent: Option<u32>,
    pub tx_air_secs: Option<u32>,
    pub uptime_secs: Option<u32>,
    pub sent_flood: Option<u32>,
    pub sent_direct: Option<u32>,
    pub recv_flood: Option<u32>,
    pub recv_direct: Option<u32>,
    pub err_events: Option<u16>,
    /// SNR of the last received frame in quarter-dB
    pub last_snr: Option<i16>,
    pub direct_dups: Option<u16>,
    pub flood_dups: Option<u16>,
    pub rx_air_secs: Option<u32>,
    pub recv_errors: Option<u32>,
}

impl StatusReply {
    /// Decode the data of a status reply, the little-endian prefix of the repeater statistics.
    /// Returns `None` for data shorter than 2 bytes (`battery_mv`).
    #[must_use]
    pub fn parse(data: &[u8]) -> Option<StatusReply> {
        let mut r = Reader::new(data);
        let mut status = StatusReply {
            battery_mv: r.u16_le().ok()?,
            ..StatusReply::default()
        };
        // Decoding ends at the first field with missing bytes, so every later field is absent
        let _ = status.read_after_battery(&mut r);
        Some(status)
    }

    /// Read the fields after `battery_mv` in wire order
    fn read_after_battery(&mut self, r: &mut Reader<'_>) -> Result<(), ProtoError> {
        self.tx_queue = Some(r.u16_le()?);
        self.noise_floor = Some(r.i16_le()?);
        self.last_rssi = Some(r.i16_le()?);
        self.packets_recv = Some(r.u32_le()?);
        self.packets_sent = Some(r.u32_le()?);
        self.tx_air_secs = Some(r.u32_le()?);
        self.uptime_secs = Some(r.u32_le()?);
        self.sent_flood = Some(r.u32_le()?);
        self.sent_direct = Some(r.u32_le()?);
        self.recv_flood = Some(r.u32_le()?);
        self.recv_direct = Some(r.u32_le()?);
        self.err_events = Some(r.u16_le()?);
        self.last_snr = Some(r.i16_le()?);
        self.direct_dups = Some(r.u16_le()?);
        self.flood_dups = Some(r.u16_le()?);
        self.rx_air_secs = Some(r.u32_le()?);
        self.recv_errors = Some(r.u32_le()?);
        Ok(())
    }

    /// Fields of the `stats` object in the order of the JSON, with `last_snr` in hundredths of a dB.
    /// `battery_mv` is a field of the reading and is not in `stats`.
    fn stats(&self) -> [(&'static str, Option<i64>); 17] {
        [
            ("uptime_secs", self.uptime_secs.map(i64::from)),
            ("noise_floor", self.noise_floor.map(i64::from)),
            ("last_rssi", self.last_rssi.map(i64::from)),
            (LAST_SNR, self.last_snr.map(|qdb| i64::from(qdb) * 25)),
            ("tx_queue", self.tx_queue.map(i64::from)),
            ("packets_recv", self.packets_recv.map(i64::from)),
            ("packets_sent", self.packets_sent.map(i64::from)),
            ("recv_flood", self.recv_flood.map(i64::from)),
            ("recv_direct", self.recv_direct.map(i64::from)),
            ("sent_flood", self.sent_flood.map(i64::from)),
            ("sent_direct", self.sent_direct.map(i64::from)),
            ("tx_air_secs", self.tx_air_secs.map(i64::from)),
            ("rx_air_secs", self.rx_air_secs.map(i64::from)),
            ("flood_dups", self.flood_dups.map(i64::from)),
            ("direct_dups", self.direct_dups.map(i64::from)),
            ("recv_errors", self.recv_errors.map(i64::from)),
            ("err_events", self.err_events.map(i64::from)),
        ]
    }
}

/// Name of the `stats` field that is written with two decimals
const LAST_SNR: &str = "last_snr";

/// Value size in bytes of a Cayenne LPP type, `None` for an unknown type
fn lpp_value_size(ty: u8) -> Option<usize> {
    Some(match ty {
        0 | 1 | 102 | 104 | 120 | 142 => 1,
        2 | 3 | 101 | 103 | 115 | 116 | 117 | 121 | 125 | 128 | 132 => 2,
        135 => 3,
        100 | 118 | 130 | 131 | 133 => 4,
        113 | 134 => 6,
        LPP_GPS => 9,
        _ => return None,
    })
}

/// Content of a telemetry reply, which is a sequence of Cayenne LPP records
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Telemetry {
    /// First voltage record of channel 1 in mV, absent above 65535 mV
    pub battery_mv: Option<u16>,
    /// First temperature record of channel 1 in tenths of a degree C, absent outside -60.0 to 125.0
    pub temperature_tenths_c: Option<i16>,
    /// Whether the reply has a record other than the voltage and the temperature of channel 1
    pub other_records: bool,
    /// Whole records of the reply without GPS records, up to the first record that exceeds [`LPP_MAX`]
    pub lpp: heapless::Vec<u8, LPP_MAX>,
}

impl Telemetry {
    /// Decode the data of a telemetry reply.
    ///
    /// Decoding ends at a channel 0 byte, at an unknown type and at a record longer than the remaining data.
    #[must_use]
    pub fn parse(data: &[u8]) -> Telemetry {
        let mut out = Telemetry::default();
        let (mut voltage_read, mut temperature_read, mut lpp_full) = (false, false, false);
        let mut rest = data;
        while let [channel, ty, ..] = *rest {
            if channel == 0 {
                break;
            }
            let own_voltage = channel == LPP_CHANNEL_SELF && ty == LPP_VOLTAGE;
            let own_temperature = channel == LPP_CHANNEL_SELF && ty == LPP_TEMPERATURE;
            out.other_records |= !own_voltage && !own_temperature;
            let Some((record, after)) = lpp_value_size(ty).and_then(|size| rest.split_at_checked(2 + size)) else {
                break;
            };
            // Both record types have a big-endian two-byte value
            if let [_, _, hi, lo] = *record {
                if own_voltage && !voltage_read {
                    voltage_read = true;
                    out.battery_mv = u16::from_be_bytes([hi, lo]).checked_mul(10);
                } else if own_temperature && !temperature_read {
                    temperature_read = true;
                    let tenths = i16::from_be_bytes([hi, lo]);
                    out.temperature_tenths_c = TEMPERATURE_RANGE.contains(&tenths).then_some(tenths);
                }
            }
            if ty != LPP_GPS && !lpp_full {
                lpp_full = out.lpp.extend_from_slice(record).is_err();
            }
            rest = after;
        }
        out
    }
}

/// Reply data of a reading
#[derive(Debug, Clone, Copy)]
pub enum Reply<'a> {
    /// Content of a telemetry reply, with its records written as `lpp`
    Telemetry(&'a Telemetry),
    /// Statistics of a status reply, written as `stats`
    Status(&'a StatusReply),
}

impl Reply<'_> {
    /// Value of the `method` field
    #[must_use]
    pub fn method(&self) -> &'static str {
        match self {
            Reply::Telemetry(_) => "telemetry",
            Reply::Status(_) => "status",
        }
    }

    /// Value of the `battery_mv` field
    fn battery_mv(&self) -> Option<u16> {
        match self {
            Reply::Telemetry(telemetry) => telemetry.battery_mv,
            Reply::Status(status) => Some(status.battery_mv),
        }
    }

    /// Value of the `temperature_c` field in tenths of a degree C
    fn temperature_tenths_c(&self) -> Option<i16> {
        match self {
            Reply::Telemetry(telemetry) => telemetry.temperature_tenths_c,
            Reply::Status(_) => None,
        }
    }
}

/// Content of a `telemetry` message
#[derive(Debug, Clone, Copy)]
pub struct Reading<'a> {
    /// Publisher, whose node key signs the reading
    pub origin: Origin<'a>,
    /// Time of publication
    pub at: Timestamp,
    /// Name and version of the poller software
    pub plugin: &'a str,
    /// Public key of the polled repeater
    pub node_id: &'a [u8; 32],
    /// Hop count of the path of the reply
    pub reply_hops: u8,
    /// Time of reception of the reply
    pub sampled_at: Timestamp,
    /// SNR of the reply frame in quarter-dB
    pub snr_quarter_db: Option<i16>,
    /// RSSI of the reply frame
    pub rssi_dbm: Option<i16>,
    pub reply: Reply<'a>,
    /// Tag of the request
    pub tag: u32,
    /// MeshCore packet hash of the reply frame
    pub packet_hash: [u8; 8],
    /// Public key of the polling identity
    pub poll_key: &'a [u8; 32],
    pub login: Option<Login>,
    /// Whether an analyzer requested the target
    pub requested: bool,
}

/// Write the signed line of a reading.
///
/// The part of an absent field is empty, `temperature_c` and `snr` are in tenths, and `stats` is `name=value`
/// sorted by name.
///
/// # Errors
/// Returns the error of the sink.
pub fn write_reading_signed_line<W: Write>(w: &mut W, r: &Reading<'_>) -> fmt::Result {
    write!(w, "corescope-reading/v2|{READING_VERSION}|")?;
    write_hex(w, r.origin.public_key)?;
    w.write_char('|')?;
    r.at.write_iso8601(w)?;
    w.write_char('|')?;
    write_hex(w, r.node_id)?;
    write!(w, "|{}|", r.reply.method())?;
    r.sampled_at.write_iso8601(w)?;
    w.write_char('|')?;
    write_part(w, r.reply.battery_mv())?;
    write_part(w, r.reply.temperature_tenths_c())?;
    write_part(w, r.snr_quarter_db.map(snr_tenths))?;
    write_part(w, r.rssi_dbm)?;
    write!(w, "{}|{}|", r.reply_hops, r.tag)?;
    write_hex(w, &r.packet_hash)?;
    w.write_char('|')?;
    match r.reply {
        Reply::Telemetry(telemetry) => {
            write_hex(w, &telemetry.lpp)?;
            w.write_char('|')?;
        }
        Reply::Status(status) => {
            w.write_char('|')?;
            write_signed_stats(w, status)?;
        }
    }
    write!(w, "|{}|", u8::from(r.requested))?;
    write_hex(w, r.poll_key)?;
    match r.login {
        Some(login) => write!(w, "|{}|{}", login.access.as_str(), login.key.as_str()),
        None => w.write_str("||"),
    }
}

/// Write a `telemetry` message with `sig`, the signature of the signed line by the node key.
///
/// # Errors
/// Returns the error of the sink, including when a fixed-capacity sink is full.
pub fn write_reading<W: Write>(w: &mut W, r: &Reading<'_>, sig: &[u8; 64]) -> fmt::Result {
    write!(w, "{{\"v\":{READING_VERSION}")?;
    write_envelope(w, r.origin, r.at, r.plugin)?;
    w.write_str(",\"readings\":[{\"node_id\":")?;
    write_hex_lower(w, r.node_id)?;
    if let Some(battery_mv) = r.reply.battery_mv() {
        write!(w, ",\"battery_mv\":{battery_mv}")?;
    }
    write!(w, ",\"source\":\"poll\",\"reply_hops\":{}", r.reply_hops)?;
    write!(w, ",\"method\":\"{}\",\"sampled_at\":\"", r.reply.method())?;
    r.sampled_at.write_iso8601(w)?;
    w.write_char('"')?;
    if let Some(snr) = r.snr_quarter_db {
        w.write_str(",\"snr\":")?;
        write_scaled(w, i64::from(snr_tenths(snr)), 1)?;
    }
    if let Some(rssi) = r.rssi_dbm {
        write!(w, ",\"rssi\":{rssi}")?;
    }
    if let Some(tenths) = r.reply.temperature_tenths_c() {
        w.write_str(",\"temperature_c\":")?;
        write_scaled(w, i64::from(tenths), 1)?;
    }
    match r.reply {
        Reply::Telemetry(telemetry) => {
            w.write_str(",\"lpp\":")?;
            write_hex_lower(w, &telemetry.lpp)?;
        }
        Reply::Status(status) => write_stats(w, status)?,
    }
    write!(w, ",\"tag\":{},\"packet_hash\":", r.tag)?;
    write_hex_upper(w, &r.packet_hash)?;
    w.write_str(",\"poll_key\":")?;
    write_hex_lower(w, r.poll_key)?;
    if let Some(login) = r.login {
        write!(
            w,
            ",\"access\":\"{}\",\"key\":\"{}\"",
            login.access.as_str(),
            login.key.as_str()
        )?;
    }
    write!(w, ",\"requested\":{}}}],\"sig\":", r.requested)?;
    write_hex_lower(w, sig)?;
    w.write_char('}')
}

/// Content of a `pollkey` message, which is published retained
#[derive(Debug, Clone, Copy)]
pub struct Binding<'a> {
    /// Publisher, whose node key signs the binding
    pub origin: Origin<'a>,
    /// Time of publication
    pub at: Timestamp,
    /// Name and version of the poller software
    pub plugin: &'a str,
    /// Public key of the polling identity, which also signs the binding
    pub poll_key: &'a [u8; 32],
}

/// Write the signed line of a binding.
///
/// # Errors
/// Returns the error of the sink.
pub fn write_binding_signed_line<W: Write>(w: &mut W, b: &Binding<'_>) -> fmt::Result {
    w.write_str("corescope-poll-key/v1|")?;
    write_hex(w, b.origin.public_key)?;
    w.write_char('|')?;
    write_hex(w, b.poll_key)?;
    w.write_char('|')?;
    b.at.write_iso8601(w)
}

/// Write a `pollkey` message with the signatures of the signed line by the node key and by the polling key.
///
/// # Errors
/// Returns the error of the sink, including when a fixed-capacity sink is full.
pub fn write_binding<W: Write>(
    w: &mut W,
    b: &Binding<'_>,
    node_sig: &[u8; 64],
    poll_key_sig: &[u8; 64],
) -> fmt::Result {
    w.write_str("{\"v\":1")?;
    write_envelope(w, b.origin, b.at, b.plugin)?;
    w.write_str(",\"poll_key\":")?;
    write_hex_lower(w, b.poll_key)?;
    w.write_str(",\"poll_key_sig\":")?;
    write_hex_lower(w, poll_key_sig)?;
    w.write_str(",\"sig\":")?;
    write_hex_lower(w, node_sig)?;
    w.write_char('}')
}

/// Lowercase `host[:port]` of the server that coordinates the poller, with only bytes of `[a-z0-9.:\[\]-]`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PollHost<'a>(&'a str);

impl<'a> PollHost<'a> {
    /// Returns `None` when `host` is empty or contains a disallowed byte
    #[must_use]
    pub fn parse(host: &'a str) -> Option<PollHost<'a>> {
        let allowed = |byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b':' | b'[' | b']' | b'-');
        (!host.is_empty() && host.bytes().all(allowed)).then_some(PollHost(host))
    }

    #[must_use]
    pub fn as_str(self) -> &'a str {
        self.0
    }
}

/// Poll state of a repeater in a claim
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimState {
    /// Not polled yet
    Pending,
    /// The last poll received a reply
    Ok,
    /// The last poll did not receive a reply
    NoReply,
    /// Logins with the repeater's password did not receive a reply
    LoginFailed,
    /// Polling ended after a login reply with admin rights
    AdminStop,
    /// The repeater does not have a direct route
    NotDirect,
}

impl ClaimState {
    /// Value of the `state` field
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ClaimState::Pending => "pending",
            ClaimState::Ok => "ok",
            ClaimState::NoReply => "no_reply",
            ClaimState::LoginFailed => "login_failed",
            ClaimState::AdminStop => "admin_stop",
            ClaimState::NotDirect => "not_direct",
        }
    }
}

/// Repeater listed in a claim, which the poller reaches without a hop
#[derive(Debug, Clone, Copy)]
pub struct ClaimNode<'a> {
    /// Public key of the repeater
    pub node_id: &'a [u8; 32],
    /// Kind of password sent in a login
    pub key: KeyKind,
    /// SNR of the repeater's adverts in quarter-dB
    pub snr_quarter_db: Option<i16>,
    /// Whether an analyzer requested the repeater
    pub requested: bool,
    pub state: ClaimState,
    /// Rights granted by the last accepted login
    pub access: Option<Access>,
    /// Consecutive polls without a reply
    pub misses: u8,
    /// Time of the last poll
    pub last_attempt: Option<Timestamp>,
    /// Time of the last reply
    pub last_ok: Option<Timestamp>,
}

/// Content of a `polling` message
#[derive(Debug, Clone, Copy)]
pub struct Claim<'a> {
    /// Publisher, whose node key signs the claim
    pub origin: Origin<'a>,
    /// Time of publication
    pub at: Timestamp,
    /// Name and version of the poller software
    pub plugin: &'a str,
    /// Version text of the server policy in use
    pub policy_version: &'a str,
    /// Whether the server may coordinate the listed repeaters with other pollers
    pub community: bool,
    /// Whether the server may assign repeaters requested by its users
    pub accepts_requests: bool,
    /// Number of further requested repeaters that the poller accepts
    pub request_slots: u8,
    /// Maximum number of repeaters in a claim of the poller
    pub max_slots: u8,
    /// Poll interval in minutes
    pub poll_interval_min: u32,
    pub poll_host: PollHost<'a>,
    /// Public key of the polling identity
    pub poll_key: &'a [u8; 32],
    /// At most [`CLAIM_NODES_MAX`] repeaters with distinct `node_id`, or none to withdraw the previous claim
    pub nodes: &'a [ClaimNode<'a>],
}

/// Write the signed line of a claim, with its nodes sorted by `node_id`.
///
/// # Errors
/// Returns the error of the sink.
pub fn write_claim_signed_line<W: Write>(w: &mut W, c: &Claim<'_>) -> fmt::Result {
    write!(w, "corescope-claim/v{CLAIM_VERSION}|")?;
    write_hex(w, c.origin.public_key)?;
    write!(w, "|{}|", c.poll_host.as_str())?;
    c.at.write_iso8601(w)?;
    write!(
        w,
        "|{}|{}|{}|{}|",
        c.community, c.accepts_requests, c.request_slots, c.max_slots
    )?;
    write_hex(w, c.poll_key)?;
    w.write_char('|')?;
    let mut previous: Option<&[u8; 32]> = None;
    loop {
        // Next node in key order after `previous`
        let next = c
            .nodes
            .iter()
            .filter(|node| previous.is_none_or(|key| node.node_id > key))
            .min_by_key(|node| node.node_id);
        let Some(node) = next else {
            return Ok(());
        };
        if previous.is_some() {
            w.write_char(',')?;
        }
        write_hex(w, node.node_id)?;
        write!(
            w,
            ":{}:{}:{}:{}:{}",
            node.state.as_str(),
            node.misses,
            u8::from(node.requested),
            node.key.as_str(),
            node.access.map_or("", Access::as_str)
        )?;
        previous = Some(node.node_id);
    }
}

/// Write a `polling` message with `sig`, the signature of the signed line by the node key.
///
/// # Errors
/// Returns the error of the sink, including when a fixed-capacity sink is full.
pub fn write_claim<W: Write>(w: &mut W, c: &Claim<'_>, sig: &[u8; 64]) -> fmt::Result {
    write!(w, "{{\"v\":{CLAIM_VERSION}")?;
    write_envelope(w, c.origin, c.at, c.plugin)?;
    w.write_str(",\"policy_version\":")?;
    write_str(w, c.policy_version)?;
    write!(
        w,
        ",\"community\":{},\"accepts_requests\":{},\"request_slots\":{},\"max_slots\":{}",
        c.community, c.accepts_requests, c.request_slots, c.max_slots
    )?;
    write!(
        w,
        ",\"poll_interval\":{},\"poll_url\":\"{}\",\"poll_key\":",
        c.poll_interval_min,
        c.poll_host.as_str()
    )?;
    write_hex_lower(w, c.poll_key)?;
    w.write_str(",\"nodes\":[")?;
    let mut sep = "";
    for node in c.nodes {
        w.write_str(sep)?;
        write_claim_node(w, node)?;
        sep = ",";
    }
    w.write_str("],\"sig\":")?;
    write_hex_lower(w, sig)?;
    w.write_char('}')
}

/// Write one element of the `nodes` array of a claim
fn write_claim_node<W: Write>(w: &mut W, node: &ClaimNode<'_>) -> fmt::Result {
    w.write_str("{\"node_id\":")?;
    write_hex_lower(w, node.node_id)?;
    write!(
        w,
        ",\"reply_hops\":0,\"via\":null,\"key\":\"{}\",\"snr\":",
        node.key.as_str()
    )?;
    match node.snr_quarter_db {
        Some(snr) => write_scaled(w, i64::from(snr_tenths(snr)), 1)?,
        None => w.write_str("null")?,
    }
    if node.requested {
        w.write_str(",\"requested\":true")?;
    }
    write!(w, ",\"state\":\"{}\"", node.state.as_str())?;
    if let Some(access) = node.access {
        write!(w, ",\"access\":\"{}\"", access.as_str())?;
    }
    write!(w, ",\"misses\":{}", node.misses)?;
    for (name, at) in [("last_attempt", node.last_attempt), ("last_ok", node.last_ok)] {
        write!(w, ",\"{name}\":")?;
        match at {
            Some(at) => {
                w.write_char('"')?;
                at.write_iso8601(w)?;
                w.write_char('"')?;
            }
            None => w.write_str("null")?,
        }
    }
    w.write_char('}')
}

/// Firmware version text of a `fwinfo` message: 1 to [`FIRMWARE_MAX`] bytes of `0x20..=0x7E` without `|`, `"` and `\`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirmwareText<'a>(&'a str);

impl<'a> FirmwareText<'a> {
    /// First line of `reply`, the data of a firmware version reply.
    /// Returns `None` when the first line is empty, exceeds [`FIRMWARE_MAX`] bytes, or contains a disallowed byte.
    #[must_use]
    pub fn parse(reply: &'a [u8]) -> Option<FirmwareText<'a>> {
        let line = reply.split(|byte| *byte == b'\n').next()?;
        let valid = (1..=FIRMWARE_MAX).contains(&line.len())
            && line
                .iter()
                .all(|byte| matches!(byte, 0x20..=0x7E) && !matches!(byte, b'|' | b'"' | b'\\'));
        // The accepted bytes are ASCII, so the conversion succeeds
        valid
            .then(|| core::str::from_utf8(line).ok())
            .flatten()
            .map(FirmwareText)
    }

    #[must_use]
    pub fn as_str(self) -> &'a str {
        self.0
    }
}

/// Content of a `fwinfo` message
#[derive(Debug, Clone, Copy)]
pub struct FirmwareInfo<'a> {
    /// Publisher, whose node key signs the message
    pub origin: Origin<'a>,
    /// Time of publication
    pub at: Timestamp,
    /// Name and version of the poller software
    pub plugin: &'a str,
    /// Public key of the polled repeater
    pub node_id: &'a [u8; 32],
    pub firmware: FirmwareText<'a>,
    /// Firmware level byte from the repeater's login reply
    pub fw_level: u8,
    /// Time of reception of the reply
    pub sampled_at: Timestamp,
    /// Hop count of the reply path, in `0..=64`
    pub reply_hops: u8,
    /// Tag of the request
    pub tag: u32,
    /// MeshCore packet hash of the reply frame
    pub packet_hash: [u8; 8],
    /// Public key of the polling identity
    pub poll_key: &'a [u8; 32],
}

/// Write the signed line of a `fwinfo` message.
///
/// # Errors
/// Returns the error of the sink.
pub fn write_fwinfo_signed_line<W: Write>(w: &mut W, f: &FirmwareInfo<'_>) -> fmt::Result {
    write!(w, "meshcore-rs-fwinfo/v1|{FWINFO_VERSION}|")?;
    write_hex(w, f.origin.public_key)?;
    w.write_char('|')?;
    f.at.write_iso8601(w)?;
    w.write_char('|')?;
    write_hex(w, f.node_id)?;
    w.write_char('|')?;
    f.sampled_at.write_iso8601(w)?;
    write!(w, "|{}|{}|{}|{}|", f.firmware.as_str(), f.fw_level, f.reply_hops, f.tag)?;
    write_hex(w, &f.packet_hash)?;
    w.write_char('|')?;
    write_hex(w, f.poll_key)
}

/// Write a `fwinfo` message with `sig`, the signature of the signed line by the node key.
///
/// # Errors
/// Returns the error of the sink, including when a fixed-capacity sink is full.
pub fn write_fwinfo<W: Write>(w: &mut W, f: &FirmwareInfo<'_>, sig: &[u8; 64]) -> fmt::Result {
    write!(w, "{{\"v\":{FWINFO_VERSION}")?;
    write_envelope(w, f.origin, f.at, f.plugin)?;
    w.write_str(",\"fwinfo\":[{\"node_id\":")?;
    write_hex_lower(w, f.node_id)?;
    write!(
        w,
        ",\"firmware\":\"{}\",\"fw_level\":{}",
        f.firmware.as_str(),
        f.fw_level
    )?;
    w.write_str(",\"sampled_at\":\"")?;
    f.sampled_at.write_iso8601(w)?;
    write!(
        w,
        "\",\"reply_hops\":{},\"tag\":{},\"packet_hash\":",
        f.reply_hops, f.tag
    )?;
    write_hex_upper(w, &f.packet_hash)?;
    w.write_str(",\"poll_key\":")?;
    write_hex_lower(w, f.poll_key)?;
    w.write_str("}],\"sig\":")?;
    write_hex_lower(w, sig)?;
    w.write_char('}')
}

/// Write the `origin`, `origin_id`, `timestamp` and `plugin` fields, each after a comma
fn write_envelope<W: Write>(w: &mut W, origin: Origin<'_>, at: Timestamp, plugin: &str) -> fmt::Result {
    // Non-ASCII text is written as raw UTF-8, whereas the observer firmware writes `\u` escapes
    w.write_str(",\"origin\":")?;
    write_str(w, origin.name)?;
    w.write_str(",\"origin_id\":")?;
    write_hex_upper(w, origin.public_key)?;
    w.write_str(",\"timestamp\":\"")?;
    at.write_iso8601(w)?;
    w.write_str("\",\"plugin\":")?;
    write_str(w, plugin)
}

/// Write the `stats` object with every present field of `status`
fn write_stats<W: Write>(w: &mut W, status: &StatusReply) -> fmt::Result {
    w.write_str(",\"stats\":{")?;
    let mut sep = "";
    for (name, value) in status.stats() {
        let Some(value) = value else { continue };
        write!(w, "{sep}\"{name}\":")?;
        if name == LAST_SNR {
            write_scaled(w, value, 2)?;
        } else {
            write!(w, "{value}")?;
        }
        sep = ",";
    }
    w.write_char('}')
}

/// Write every present field of `status` as comma-separated `name=value` pairs sorted by name
fn write_signed_stats<W: Write>(w: &mut W, status: &StatusReply) -> fmt::Result {
    let stats = status.stats();
    let mut previous = "";
    loop {
        // Next present field in name order after `previous`
        let next = stats
            .iter()
            .filter_map(|(name, value)| value.map(|value| (*name, value)))
            .filter(|(name, _)| *name > previous)
            .min_by_key(|(name, _)| *name);
        let Some((name, value)) = next else {
            return Ok(());
        };
        let sep = if previous.is_empty() { "" } else { "," };
        write!(w, "{sep}{name}={value}")?;
        previous = name;
    }
}

/// Write `value / 10^decimals` as a JSON number with exactly `decimals` decimal places, for `decimals` 1 or 2
fn write_scaled<W: Write>(w: &mut W, value: i64, decimals: usize) -> fmt::Result {
    let scale = if decimals == 1 { 10 } else { 100 };
    let sign = if value < 0 { "-" } else { "" };
    let abs = value.unsigned_abs();
    write!(w, "{sign}{}.{:0decimals$}", abs / scale, abs % scale)
}

/// Write one `|`-terminated field of a signed line, leaving it empty when `value` is `None`
fn write_part<W: Write, T: fmt::Display>(w: &mut W, value: Option<T>) -> fmt::Result {
    match value {
        Some(value) => write!(w, "{value}|"),
        None => w.write_char('|'),
    }
}

/// Write `bytes` as lowercase hex without quotes
fn write_hex<W: Write>(w: &mut W, bytes: &[u8]) -> fmt::Result {
    bytes.iter().try_for_each(|b| write!(w, "{b:02x}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec::Vec;

    use mesh_core::proto::meshcore::advert::Role;
    use mesh_core::proto::meshcore::identity::Identity;

    extern crate alloc;

    fn s(f: impl Fn(&mut String) -> fmt::Result) -> String {
        let mut out = String::new();
        f(&mut out).unwrap();
        out
    }

    fn identity(seed: u8) -> Identity {
        Identity::from_seed(&[seed; 32], Role::Chat, Vec::new(), 1).unwrap()
    }

    const POLL_KEY_HEX: &str = "22fc297792f0b6ffc0bfcfdb7edb0c0aa14e025a365ec0e342e86e3829cb74b6";

    const TELEMETRY_LINE: &str = concat!(
        "corescope-reading/v2|2|2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12|",
        "2025-11-28T14:26:43.000000+00:00|cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd|",
        "telemetry|2025-11-28T14:26:40.000000+00:00|3940|165|92|-87|0|1764339990|1021324354657687|",
        "0174018a016700a5||1|22fc297792f0b6ffc0bfcfdb7edb0c0aa14e025a365ec0e342e86e3829cb74b6|read_only|password",
    );
    const TELEMETRY_JSON: &str = concat!(
        r#"{"v":2,"origin":"Bench","#,
        r#""origin_id":"2152F8D19B791D24453242E15F2EAB6CB7CFFA7B6A5ED30097960E069881DB12","#,
        r#""timestamp":"2025-11-28T14:26:43.000000+00:00","plugin":"meshcore.observer_fw/test","#,
        r#""readings":[{"node_id":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd","#,
        r#""battery_mv":3940,"source":"poll","reply_hops":0,"method":"telemetry","#,
        r#""sampled_at":"2025-11-28T14:26:40.000000+00:00","snr":9.2,"rssi":-87,"temperature_c":16.5,"#,
        r#""lpp":"0174018a016700a5","tag":1764339990,"packet_hash":"1021324354657687","#,
        r#""poll_key":"22fc297792f0b6ffc0bfcfdb7edb0c0aa14e025a365ec0e342e86e3829cb74b6","#,
        r#""access":"read_only","key":"password","requested":true}],"#,
        r#""sig":"ec6eaf01839d4bb6d97bac2fee7f2b358a670bed6e2ef1bd19ba8ab65c1bde6d"#,
        r#"b417e9a434184b15b345837baa41429889bd80dba75e9d6c24d26f4056333709"}"#,
    );
    const POLLKEY_LINE: &str = concat!(
        "corescope-poll-key/v1|2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12|",
        "22fc297792f0b6ffc0bfcfdb7edb0c0aa14e025a365ec0e342e86e3829cb74b6|2025-11-28T14:26:40.000000+00:00",
    );
    const POLLKEY_JSON: &str = concat!(
        r#"{"v":1,"origin":"Bench","#,
        r#""origin_id":"2152F8D19B791D24453242E15F2EAB6CB7CFFA7B6A5ED30097960E069881DB12","#,
        r#""timestamp":"2025-11-28T14:26:40.000000+00:00","plugin":"meshcore.observer_fw/test","#,
        r#""poll_key":"22fc297792f0b6ffc0bfcfdb7edb0c0aa14e025a365ec0e342e86e3829cb74b6","#,
        r#""poll_key_sig":"6a99547566335ee9a57506f3c0a8dfff3cd6cac7f71989c8b9ea11ee68d2c047"#,
        r#"2f3db69db14e6dd97020bbb2042f5794ef2a4d7c20e09ee453ee0f58c3255b06","#,
        r#""sig":"9988bd02f81e9ad1ea53e86b66f49f5fa9bcb4490702f246f582289117aa8c6a"#,
        r#"8373ea5382060dbfc23e4c36cf8c5f956455c714be3f7cb82973651c77daed08"}"#,
    );

    /// The reading and binding vectors are reproduced byte for byte: the signed line, the signatures from the
    /// `0x42` node key and `0x43` polling key seeds, and the JSON.
    #[test]
    fn upstream_vectors_reproduced() {
        let (node, poller) = (identity(0x42), identity(0x43));
        let (node_key, poll_key) = (node.public_key(), poller.public_key());
        assert_eq!(mesh_core::hex::encode(&poll_key), POLL_KEY_HEX);
        let origin = Origin {
            name: "Bench",
            public_key: &node_key,
        };
        let plugin = "meshcore.observer_fw/test";
        let sampled_at = Timestamp::from_unix(1_764_340_000, 0);

        let reading = Reading {
            origin,
            at: Timestamp::from_unix(1_764_340_003, 0),
            plugin,
            node_id: &[0xcd; 32],
            reply_hops: 0,
            sampled_at,
            snr_quarter_db: Some(37),
            rssi_dbm: Some(-87),
            reply: Reply::Telemetry(&Telemetry::parse(&[0x01, 0x74, 0x01, 0x8a, 0x01, 0x67, 0x00, 0xa5])),
            tag: 1_764_339_990,
            packet_hash: [0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87],
            poll_key: &poll_key,
            login: Some(Login {
                access: Access::ReadOnly,
                key: KeyKind::Password,
            }),
            requested: true,
        };
        let line = s(|w| write_reading_signed_line(w, &reading));
        assert_eq!(line, TELEMETRY_LINE);
        let json = s(|w| write_reading(w, &reading, &node.sign(line.as_bytes())));
        assert_eq!(json, TELEMETRY_JSON);
        assert_eq!(json.len(), 784);

        let binding = Binding {
            origin,
            at: sampled_at,
            plugin,
            poll_key: &poll_key,
        };
        let line = s(|w| write_binding_signed_line(w, &binding));
        assert_eq!(line, POLLKEY_LINE);
        let (node_sig, poll_key_sig) = (node.sign(line.as_bytes()), poller.sign(line.as_bytes()));
        let json = s(|w| write_binding(w, &binding, &node_sig, &poll_key_sig));
        assert_eq!(json, POLLKEY_JSON);
        assert_eq!(json.len(), 548);
    }

    const CLAIM_LINE: &str = concat!(
        "corescope-claim/v2|2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12|live.meshcore.ca|",
        "2025-11-28T14:26:40.000000+00:00|true|true|3|6|",
        "22fc297792f0b6ffc0bfcfdb7edb0c0aa14e025a365ec0e342e86e3829cb74b6|",
        "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a:ok:3:1:password:read_only,",
        "abababababababababababababababababababababababababababababababab:admin_stop:12:0:own:,",
        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd:ok:0:0:own:guest",
    );
    const CLAIM_JSON: &str = concat!(
        r#"{"v":2,"origin":"Bench","#,
        r#""origin_id":"2152F8D19B791D24453242E15F2EAB6CB7CFFA7B6A5ED30097960E069881DB12","#,
        r#""timestamp":"2025-11-28T14:26:40.000000+00:00","plugin":"meshcore.observer_fw/test","#,
        r#""policy_version":"p1","community":true,"accepts_requests":true,"request_slots":3,"max_slots":6,"#,
        r#""poll_interval":60,"poll_url":"live.meshcore.ca","#,
        r#""poll_key":"22fc297792f0b6ffc0bfcfdb7edb0c0aa14e025a365ec0e342e86e3829cb74b6","nodes":["#,
        r#"{"node_id":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd","reply_hops":0,"#,
        r#""via":null,"key":"own","snr":null,"state":"ok","access":"guest","misses":0,"#,
        r#""last_attempt":null,"last_ok":null},"#,
        r#"{"node_id":"0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a","reply_hops":0,"#,
        r#""via":null,"key":"password","snr":null,"requested":true,"state":"ok","access":"read_only","#,
        r#""misses":3,"last_attempt":null,"last_ok":null},"#,
        r#"{"node_id":"abababababababababababababababababababababababababababababababab","reply_hops":0,"#,
        r#""via":null,"key":"own","snr":null,"state":"admin_stop","misses":12,"#,
        r#""last_attempt":null,"last_ok":null}],"#,
        r#""sig":"8b07345ae07cbf3eb4769ba22366a24ac4905b60a2d691c438cd6e1a22a097cf"#,
        r#"45f8edadbefb5d02f65a17f15eb2ed46516bcacc957b7e3b46ab1cd9eeebbe06"}"#,
    );

    /// The signed line and the signature of the claim vector are reproduced.
    /// The JSON is the vector without spaces and with `poll_interval`, neither of which the signature covers.
    #[test]
    fn claim_vector_reproduced() {
        let (node, poller) = (identity(0x42), identity(0x43));
        let (node_key, poll_key) = (node.public_key(), poller.public_key());
        let target = |node_id, key, state, access, misses| ClaimNode {
            node_id,
            key,
            snr_quarter_db: None,
            requested: false,
            state,
            access,
            misses,
            last_attempt: None,
            last_ok: None,
        };
        let nodes = [
            target(&[0xcd; 32], KeyKind::Own, ClaimState::Ok, Some(Access::Guest), 0),
            ClaimNode {
                requested: true,
                ..target(
                    &[0x0a; 32],
                    KeyKind::Password,
                    ClaimState::Ok,
                    Some(Access::ReadOnly),
                    3,
                )
            },
            target(&[0xab; 32], KeyKind::Own, ClaimState::AdminStop, None, 12),
        ];
        let claim = Claim {
            origin: Origin {
                name: "Bench",
                public_key: &node_key,
            },
            at: Timestamp::from_unix(1_764_340_000, 0),
            plugin: "meshcore.observer_fw/test",
            policy_version: "p1",
            community: true,
            accepts_requests: true,
            request_slots: 3,
            max_slots: 6,
            poll_interval_min: 60,
            poll_host: PollHost::parse("live.meshcore.ca").unwrap(),
            poll_key: &poll_key,
            nodes: &nodes,
        };
        let line = s(|w| write_claim_signed_line(w, &claim));
        assert_eq!(line, CLAIM_LINE);
        let json = s(|w| write_claim(w, &claim, &node.sign(line.as_bytes())));
        assert_eq!(json, CLAIM_JSON);
    }

    const FWINFO_LINE: &str = concat!(
        "meshcore-rs-fwinfo/v1|1|2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12|",
        "2025-11-28T14:26:50.000000+00:00|cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd|",
        "2025-11-28T14:26:47.000000+00:00|v1.12.0 (Build: 29-Jan-2026)|2|2|1764339997|8796a5b4c3d2e1f0|",
        "22fc297792f0b6ffc0bfcfdb7edb0c0aa14e025a365ec0e342e86e3829cb74b6",
    );
    const FWINFO_JSON: &str = concat!(
        r#"{"v":1,"origin":"Bench","#,
        r#""origin_id":"2152F8D19B791D24453242E15F2EAB6CB7CFFA7B6A5ED30097960E069881DB12","#,
        r#""timestamp":"2025-11-28T14:26:50.000000+00:00","plugin":"meshcore-rs.daemon/test","#,
        r#""fwinfo":[{"node_id":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd","#,
        r#""firmware":"v1.12.0 (Build: 29-Jan-2026)","fw_level":2,"#,
        r#""sampled_at":"2025-11-28T14:26:47.000000+00:00","reply_hops":2,"tag":1764339997,"#,
        r#""packet_hash":"8796A5B4C3D2E1F0","#,
        r#""poll_key":"22fc297792f0b6ffc0bfcfdb7edb0c0aa14e025a365ec0e342e86e3829cb74b6"}],"#,
        r#""sig":"c66d43cc48d142df0234ff870137304abde50f50556882339ee48b81d1749a1f"#,
        r#"0a4a1e858cf94035e02a5288d846a0c7d8b9aa42eed2ce51f9d29c4b001bf50a"}"#,
    );

    /// The `fwinfo` vector is reproduced byte for byte: the signed line, the signature by the node key of seed
    /// `0x42`, and the JSON. The version text is the first line of a reply with a node name and owner info.
    #[test]
    fn fwinfo_vector_reproduced() {
        let (node, poller) = (identity(0x42), identity(0x43));
        let (node_key, poll_key) = (node.public_key(), poller.public_key());
        let info = FirmwareInfo {
            origin: Origin {
                name: "Bench",
                public_key: &node_key,
            },
            at: Timestamp::from_unix(1_764_340_010, 0),
            plugin: "meshcore-rs.daemon/test",
            node_id: &[0xcd; 32],
            firmware: FirmwareText::parse(b"v1.12.0 (Build: 29-Jan-2026)\nNode name\nOwner info").unwrap(),
            fw_level: 2,
            sampled_at: Timestamp::from_unix(1_764_340_007, 0),
            reply_hops: 2,
            tag: 1_764_339_997,
            packet_hash: [0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0],
            poll_key: &poll_key,
        };
        let line = s(|w| write_fwinfo_signed_line(w, &info));
        assert_eq!(line, FWINFO_LINE);
        let json = s(|w| write_fwinfo(w, &info, &node.sign(line.as_bytes())));
        assert_eq!(json, FWINFO_JSON);
        assert_eq!(json.len(), 658);
    }

    /// A first line of 1 to 40 printable ASCII bytes without `|`, `"` and `\` is the version text, and any other
    /// first line is rejected.
    #[test]
    fn firmware_text_rule() {
        let cases: [(&[u8], Option<&str>); 12] = [
            (b"v1.12.0", Some("v1.12.0")),
            (b"v1.12.0\nname|\x01\nowner", Some("v1.12.0")),
            (&[b'a'; 40], Some(core::str::from_utf8(&[b'a'; 40]).unwrap())),
            (b" ~", Some(" ~")),
            (&[b'a'; 41], None),
            (b"", None),
            (b"\nv1.12.0", None),
            (b"v1.12.0\x07", None),
            (b"v1.12.0\r\nname", None),
            (b"v1.12.0\x7f", None),
            (b"v1|12", None),
            (b"v1\"12\\", None),
        ];
        for (reply, want) in cases {
            let got = FirmwareText::parse(reply).map(FirmwareText::as_str);
            assert_eq!(got, want, "{reply:?}");
        }
        assert_eq!(FirmwareText::parse("v1.12.0\u{e4}".as_bytes()), None);
    }

    /// A status reply cut at any length has exactly the fields that end at or before the cut
    #[test]
    fn truncated_status_omits_partial_fields() {
        // End offsets of the fields after `battery_mv`, in the order of `stats`
        const ENDS: [usize; 17] = [24, 6, 8, 44, 4, 12, 16, 36, 40, 28, 32, 20, 52, 48, 46, 56, 42];
        let data: Vec<u8> = (1..=56).collect();
        assert_eq!(StatusReply::parse(&data[..1]), None);
        for len in 2..=data.len() {
            let status = StatusReply::parse(&data[..len]).unwrap();
            assert_eq!(status.battery_mv, 0x0201);
            for ((name, value), end) in status.stats().into_iter().zip(ENDS) {
                assert_eq!(value.is_some(), end <= len, "{name} at length {len}");
            }
        }

        // A cut inside `last_snr` omits it from the JSON and from the signed line
        let cut = StatusReply::parse(&data[..43]).unwrap();
        let json = s(|w| write_stats(w, &cut));
        assert!(json.ends_with(",\"err_events\":10793}"), "{json}");
        assert!(!json.contains(LAST_SNR), "{json}");
        let signed = s(|w| write_signed_stats(w, &cut));
        assert!(
            signed.starts_with("err_events=10793,last_rssi=2055,noise_floor=1541,"),
            "{signed}"
        );
    }

    /// The copied records end at channel 0, at an unknown type, at a record longer than the data and at the first
    /// record that exceeds 160 bytes, and have no GPS record.
    #[test]
    fn lpp_records_bounded_and_without_gps() {
        const VOLTAGE: [u8; 4] = [1, 116, 0x01, 0x8a];
        const TEMPERATURE: [u8; 4] = [1, 103, 0x00, 0xa5];
        const GPS: [u8; 11] = [1, 136, 0, 0, 1, 0, 0, 2, 0, 0, 3];
        // A six-byte value after 39 four-byte records ends at byte 164
        let long_tail = [[2u8, 113, 9, 9, 9, 9, 9, 9].as_slice(), &TEMPERATURE].concat();
        let filled = [VOLTAGE.repeat(39), long_tail].concat();

        // (data, copied records, battery_mv, temperature in tenths, other records)
        let cases = [
            (
                [VOLTAGE, TEMPERATURE].concat(),
                [VOLTAGE, TEMPERATURE].concat(),
                Some(3940),
                Some(165),
                false,
            ),
            // Channel 0 ends the records, so the temperature after it is not read
            (
                [VOLTAGE.as_slice(), &[0, 0], &TEMPERATURE].concat(),
                VOLTAGE.to_vec(),
                Some(3940),
                None,
                false,
            ),
            // Type 200 has no known size
            (
                [VOLTAGE.as_slice(), &[2, 200, 1], &TEMPERATURE].concat(),
                VOLTAGE.to_vec(),
                Some(3940),
                None,
                true,
            ),
            // The temperature value is cut after one byte
            (
                [VOLTAGE.as_slice(), &TEMPERATURE[..3]].concat(),
                VOLTAGE.to_vec(),
                Some(3940),
                None,
                false,
            ),
            // The GPS record is skipped and the records around it are copied
            (
                [VOLTAGE.as_slice(), &GPS, &TEMPERATURE].concat(),
                [VOLTAGE, TEMPERATURE].concat(),
                Some(3940),
                Some(165),
                true,
            ),
            // Relative humidity (type 104) has a one-byte value
            (
                [VOLTAGE.as_slice(), &[1, 104, 90], &TEMPERATURE].concat(),
                [VOLTAGE.as_slice(), &[1, 104, 90], &TEMPERATURE].concat(),
                Some(3940),
                Some(165),
                true,
            ),
            // No record is copied after the record that exceeds 160 bytes, and later records are decoded
            (filled, VOLTAGE.repeat(39), Some(3940), Some(165), true),
        ];
        for (data, lpp, battery_mv, temperature, other_records) in cases {
            let got = Telemetry::parse(&data);
            assert_eq!(got.lpp.as_slice(), lpp.as_slice(), "records of {data:?}");
            assert_eq!(
                (got.battery_mv, got.temperature_tenths_c, got.other_records),
                (battery_mv, temperature, other_records),
                "fields of {data:?}"
            );
        }
    }

    /// Every quarter-dB value from -30 to 30 dB is rounded half to even, and values outside are limited to ±30 dB
    #[test]
    fn snr_tenths_round_half_to_even() {
        for quarter_db in -120i16..=120 {
            // Tenths are `quarter_db * 2.5`, which is exact in binary floating point
            let want = (f64::from(quarter_db) * 2.5).round_ties_even();
            assert_eq!(f64::from(snr_tenths(quarter_db)), want, "quarter-dB {quarter_db}");
        }
        assert_eq!(snr_tenths(121), 300);
        assert_eq!(snr_tenths(i16::MIN), -300);
    }
}
