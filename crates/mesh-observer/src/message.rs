//! Messages published by an observer, with fields in the order of the observer firmware

use core::fmt::{self, Write};

use mesh_core::proto::meshcore::header::Frame;

use crate::json::{write_hex_lower, write_hex_upper, write_micros, write_qdb_number, write_qdb_tenths, write_str};
use crate::time::Timestamp;
use crate::{Direction, Origin, route_letter};

/// Content of a `packets` message
pub struct Packet<'a> {
    /// Frame bytes as sent on the air, written as `raw` with their count as `len`
    pub frame: &'a [u8],
    /// `frame` parsed, the source of the header fields
    pub header: &'a Frame,
    pub origin: Origin<'a>,
    pub at: Timestamp,
    pub direction: Direction,
    /// SNR in quarter-dB, for received frames only
    pub snr_quarter_db: Option<i16>,
    /// For received frames only
    pub rssi_dbm: Option<i16>,
    /// Rebroadcast score from 0.0 to 1.0, written multiplied by 1000.
    /// For received frames only, absent when the spreading factor is unknown.
    pub score: Option<f32>,
    /// Measured carrier frequency error in Hz, for received frames only
    pub freq_error_hz: Option<i32>,
}

/// Write a `packets` message.
///
/// `SNR`, `RSSI`, `score` and `freq_err` are written only for [`Direction::Rx`], even if set for a transmitted frame.
/// `path` is written only for a direct route with at least one hop.
///
/// # Errors
/// Returns the error of the sink.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the score is clamped to 0..=1000 before the cast"
)]
pub fn write_packet<W: Write>(w: &mut W, p: &Packet<'_>) -> fmt::Result {
    w.write_str("{\"timestamp\":\"")?;
    p.at.write_iso8601(w)?;
    w.write_str("\",\"hash\":")?;
    write_hex_upper(w, &p.header.packet_hash8())?;
    w.write_str(",\"origin\":")?;
    write_str(w, p.origin.name)?;
    w.write_str(",\"type\":\"PACKET\",\"direction\":\"")?;
    w.write_str(p.direction.as_str())?;
    w.write_str("\",\"time\":\"")?;
    p.at.write_time(w)?;
    w.write_str("\",\"date\":\"")?;
    p.at.write_date(w)?;
    // Numeric fields of this message are JSON strings
    write!(w, "\",\"len\":\"{}\"", p.frame.len())?;
    write!(w, ",\"packet_type\":\"{}\"", p.header.payload_type)?;
    write!(w, ",\"route\":\"{}\"", route_letter(p.header.route))?;
    write!(w, ",\"payload_len\":\"{}\"", p.header.payload.len())?;
    w.write_str(",\"raw\":")?;
    write_hex_upper(w, p.frame)?;
    w.write_str(",\"origin_id\":")?;
    write_hex_upper(w, p.origin.public_key)?;

    if p.direction == Direction::Rx {
        if let Some(snr) = p.snr_quarter_db {
            w.write_str(",\"SNR\":")?;
            write_qdb_tenths(w, snr)?;
        }
        if let Some(rssi) = p.rssi_dbm {
            write!(w, ",\"RSSI\":\"{rssi}\"")?;
        }
        // The fraction is truncated
        if let Some(score) = p.score {
            let per_mille = (score * 1000.0).clamp(0.0, 1000.0) as u32;
            write!(w, ",\"score\":\"{per_mille}\"")?;
        }
        if let Some(freq_err) = p.freq_error_hz {
            write!(w, ",\"freq_err\":\"{freq_err}\"")?;
        }
    }

    if p.header.route.is_direct() && p.header.path.hop_count() > 0 {
        w.write_str(",\"path\":[")?;
        let width = usize::from(p.header.path.hash_size().max(1));
        for (i, hop) in p.header.path.hops().chunks(width).enumerate() {
            if i > 0 {
                w.write_char(',')?;
            }
            write_hex_lower(w, hop)?;
        }
        w.write_char(']')?;
    }
    w.write_char('}')
}

/// Position in micro-degrees
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub lat_micros: i32,
    pub lon_micros: i32,
}

/// Counters of a `status` message.
/// A field without a value is omitted, so an unmeasured counter differs from a zero counter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub battery_mv: Option<u32>,
    pub uptime_secs: Option<u64>,
    pub packets_sent: Option<u64>,
    pub packets_received: Option<u64>,
    /// Frames queued for the uplink and not delivered to the broker
    pub errors: Option<u64>,
    pub queue_len: Option<u32>,
    /// Noise floor in dBm, `RSSI - SNR` of the last received frame
    pub noise_floor: Option<i32>,
    pub tx_air_secs: Option<u64>,
    pub rx_air_secs: Option<u64>,
    /// Received frames that failed to parse
    pub recv_errors: Option<u64>,
    pub internal_heap: Option<u32>,
}

impl Stats {
    /// Whether every field is absent, in which case the message has no `stats` object
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Stats::default()
    }
}

/// Listen-before-talk counters since boot
#[cfg(feature = "repeater")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LbtStats {
    /// Transmit consults held by a busy CAD scan
    pub cad_busy: u32,
    /// Transmit consults held by an active preamble or header wait
    pub preamble_busy: u32,
    /// Transmit consults held by high RSSI
    pub rssi_busy: u32,
    /// Transmits forced past the LBT force cap
    pub forced: u32,
    /// Receiver cold-recoveries performed at the LBT force cap before forcing
    pub recoveries: u32,
}

/// Radio-loop pacing, listen-before-talk, and CRC-drop counters exported inside `"qos"."pacing"`
#[cfg(feature = "repeater")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PacingStats {
    /// Current closed-loop AIMD contention multiplier in per-mille (`600..=2500`, where `1000` is `1.0x`)
    pub alpha_pm: u16,
    /// Listen-before-talk counters, written as `lbt_*` fields and omitted when the radio transmits without LBT
    pub lbt: Option<LbtStats>,
    /// Whole received frames dropped due to a CRC or header error
    pub crc_drops: u32,
    /// Frames deferred because the rolling duty-cycle budget was full
    pub budget_deferred: u32,
    /// Flood frames dropped because their airtime exceeded the flood budget cap
    pub oversized_drops: u32,
}

/// Content of a `status` message
pub struct Status<'a> {
    pub origin: Origin<'a>,
    pub at: Timestamp,
    /// False in the last will, which the broker publishes when the connection drops, and in the final message of a node
    /// that turns off its network.
    pub online: bool,
    pub model: &'a str,
    pub firmware_version: &'a str,
    /// Radio parameters used for reception, as `freq_mhz,bw_khz,sf,cr`
    pub radio: &'a str,
    pub client_version: &'a str,
    /// Whether the node rebroadcasts received frames, absent if unknown
    pub repeat: Option<bool>,
    pub stats: Stats,
    /// Observer position, written as `lat` and `lon` in degrees, which the observer firmware does not send
    pub position: Option<Position>,
    /// Power source of the node, such as `battery`, which the observer firmware does not send
    pub power_source: Option<&'a str>,
    /// Repeater QoS telemetry snapshot, included only when enabled for this observer slot
    #[cfg(feature = "repeater")]
    pub qos: Option<mesh_core::mesh_qos::QosSnapshot>,
    /// Radio-loop pacing and LBT counters, written as `"pacing"` inside `"qos"` when both are present
    #[cfg(feature = "repeater")]
    pub pacing: Option<PacingStats>,
}

/// Write a `status` message.
///
/// # Errors
/// Returns the error of the sink.
pub fn write_status<W: Write>(w: &mut W, s: &Status<'_>) -> fmt::Result {
    w.write_str("{\"status\":\"")?;
    w.write_str(if s.online { "online" } else { "offline" })?;
    w.write_str("\",\"timestamp\":\"")?;
    s.at.write_iso8601(w)?;
    w.write_str("\",\"origin\":")?;
    write_str(w, s.origin.name)?;
    w.write_str(",\"origin_id\":")?;
    write_hex_upper(w, s.origin.public_key)?;
    w.write_str(",\"model\":")?;
    write_str(w, s.model)?;
    w.write_str(",\"firmware_version\":")?;
    write_str(w, s.firmware_version)?;
    w.write_str(",\"radio\":")?;
    write_str(w, s.radio)?;
    w.write_str(",\"client_version\":")?;
    write_str(w, s.client_version)?;
    if let Some(repeat) = s.repeat {
        w.write_str(",\"repeat\":\"")?;
        w.write_str(if repeat { "on" } else { "off" })?;
        w.write_char('"')?;
    }

    if !s.stats.is_empty() {
        w.write_str(",\"stats\":{")?;
        let mut sep = "";
        let st = &s.stats;
        // Field order of the observer firmware
        write_stat(w, &mut sep, "battery_mv", st.battery_mv)?;
        write_stat(w, &mut sep, "uptime_secs", st.uptime_secs)?;
        write_stat(w, &mut sep, "packets_sent", st.packets_sent)?;
        write_stat(w, &mut sep, "packets_received", st.packets_received)?;
        write_stat(w, &mut sep, "errors", st.errors)?;
        write_stat(w, &mut sep, "queue_len", st.queue_len)?;
        write_stat(w, &mut sep, "noise_floor", st.noise_floor)?;
        write_stat(w, &mut sep, "tx_air_secs", st.tx_air_secs)?;
        write_stat(w, &mut sep, "rx_air_secs", st.rx_air_secs)?;
        write_stat(w, &mut sep, "recv_errors", st.recv_errors)?;
        write_stat(w, &mut sep, "internal_heap", st.internal_heap)?;
        w.write_char('}')?;
    }

    if let Some(pos) = s.position {
        w.write_str(",\"lat\":")?;
        write_micros(w, pos.lat_micros)?;
        w.write_str(",\"lon\":")?;
        write_micros(w, pos.lon_micros)?;
    }
    if let Some(source) = s.power_source {
        w.write_str(",\"power_source\":")?;
        write_str(w, source)?;
    }
    #[cfg(feature = "repeater")]
    if let Some(qos) = &s.qos {
        write_qos(w, qos, s.pacing.as_ref())?;
    }
    w.write_char('}')
}

/// Write the optional `"qos":{...}` telemetry block without allocating
#[cfg(feature = "repeater")]
fn write_qos<W: Write>(w: &mut W, q: &mesh_core::mesh_qos::QosSnapshot, pacing: Option<&PacingStats>) -> fmt::Result {
    write!(
        w,
        ",\"qos\":{{\"mode\":\"{}\",\"flags\":{},\"profile\":{},\"budget_ms\":{},\"chutil_pm\":{}",
        q.mode.as_str(),
        q.flags.bits(),
        q.profile_version,
        q.budget_ms_per_min,
        q.chutil_permille,
    )?;
    if let Some(p) = pacing {
        write!(w, ",\"pacing\":{{\"alpha_pm\":{}", p.alpha_pm)?;
        if let Some(lbt) = &p.lbt {
            write!(
                w,
                ",\"lbt_cad_busy\":{},\"lbt_preamble_busy\":{},\"lbt_rssi_busy\":{},\"lbt_forced\":{},\"lbt_recoveries\":{}",
                lbt.cad_busy, lbt.preamble_busy, lbt.rssi_busy, lbt.forced, lbt.recoveries,
            )?;
        }
        write!(
            w,
            ",\"crc_drops\":{},\"budget_deferred\":{},\"oversized_drops\":{}}}",
            p.crc_drops, p.budget_deferred, p.oversized_drops,
        )?;
    }
    w.write_str(",\"classes\":{")?;
    for (i, class) in mesh_core::mesh_qos::QosClass::ALL.iter().enumerate() {
        if i > 0 {
            w.write_char(',')?;
        }
        let c = &q.classes[class.index()];
        write!(
            w,
            "\"{}\":{{\"adm\":{},\"brw_ms\":{},\"sc\":{},\"sg\":{},\"sf\":{},\"su\":{},\"exp\":{},\"adm_ms\":{},\"shd_ms\":{}}}",
            class.as_str(),
            c.admitted,
            c.borrowed_ms,
            c.shed_ceil,
            c.shed_cong,
            c.shed_fair,
            c.shed_chutil,
            c.expired,
            c.admitted_air_ms,
            c.shed_air_ms,
        )?;
    }
    w.write_str("}}")
}

/// Write one `stats` field when `value` is `Some`, prefixing it with `sep`
fn write_stat<W: Write, T: fmt::Display>(
    w: &mut W,
    sep: &mut &'static str,
    name: &str,
    value: Option<T>,
) -> fmt::Result {
    let Some(value) = value else { return Ok(()) };
    write!(w, "{sep}\"{name}\":{value}")?;
    *sep = ",";
    Ok(())
}

/// Result of the scope query to a neighbour
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeighborStatus {
    /// The neighbour replied, so `scopes` is current
    Responded,
    /// No reply arrived, so `scopes` has the names of the last reply, if any
    Timeout,
    /// The query was not transmitted, because of a full queue or a radio that did not transmit
    SendFailed,
}

impl NeighborStatus {
    /// Value of the `status` field
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            NeighborStatus::Responded => "responded",
            NeighborStatus::Timeout => "timeout",
            NeighborStatus::SendFailed => "send_failed",
        }
    }
}

/// Repeater received at zero hops
#[derive(Debug, Clone, Copy)]
pub struct Neighbor<'a> {
    pub public_key: &'a [u8],
    /// SNR in quarter-dB, `None` when it was not measured
    pub snr_quarter_db: Option<i16>,
    /// Seconds between the neighbour's last reception and message publication
    pub heard_secs_ago: u32,
    /// Comma-separated region scopes for the neighbour's floods, empty if unknown
    pub scopes: &'a str,
    pub status: NeighborStatus,
}

/// Number of neighbours known, queried and left out of a `neighbors` message
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Coverage {
    /// Neighbours in the node's neighbour table, including those not reported yet
    pub total: usize,
    /// Neighbours to which a scope query was transmitted
    pub queried: usize,
    /// Whether the neighbour table has more rows than the survey can store
    pub truncated: bool,
}

/// Content of a `neighbors` message apart from the neighbours, which [`write_neighbors`] takes as an iterator
pub struct Neighbors<'a> {
    pub origin: Origin<'a>,
    pub at: Timestamp,
    pub coverage: Coverage,
    /// Comma-separated region scopes that this node relays, with `*` first if it relays unscoped floods
    pub self_scopes: &'a str,
    /// Region name of this node's default flood scope, `*` without a default scope and `None` if the name is unknown
    pub default_scope: Option<&'a str>,
}

/// Write a `neighbors` message.
///
/// **`snr` is a JSON number**, unlike the `SNR` string of a `packets` message.
/// It is omitted for a neighbour without a measured SNR.
///
/// List the neighbours newest first, then strongest first, because consumers may keep only the start of the list.
/// Every neighbour is written, whereas the observer firmware drops the last entries that do not fit its buffer.
///
/// # Errors
/// Returns the error of the sink, including when a fixed-capacity sink is full.
pub fn write_neighbors<'a, W: Write>(
    w: &mut W,
    n: &Neighbors<'a>,
    neighbors: impl IntoIterator<Item = Neighbor<'a>>,
) -> fmt::Result {
    w.write_str("{\"timestamp\":\"")?;
    n.at.write_iso8601(w)?;
    w.write_str("\",\"origin\":")?;
    write_str(w, n.origin.name)?;
    w.write_str(",\"origin_id\":")?;
    write_hex_upper(w, n.origin.public_key)?;
    write!(
        w,
        ",\"total_neighbors\":{},\"queried_neighbors\":{},\"truncated\":{}",
        n.coverage.total, n.coverage.queried, n.coverage.truncated
    )?;
    w.write_str(",\"self\":{\"scopes\":")?;
    write_str(w, n.self_scopes)?;
    if let Some(scope) = n.default_scope {
        w.write_str(",\"default_scope\":")?;
        write_str(w, scope)?;
    }
    w.write_str("},\"neighbors\":[")?;
    for (i, neighbor) in neighbors.into_iter().enumerate() {
        if i > 0 {
            w.write_char(',')?;
        }
        w.write_str("{\"pubkey\":")?;
        write_hex_upper(w, neighbor.public_key)?;
        if let Some(snr) = neighbor.snr_quarter_db {
            w.write_str(",\"snr\":")?;
            write_qdb_number(w, snr)?;
        }
        write!(w, ",\"heard_secs_ago\":{}", neighbor.heard_secs_ago)?;
        w.write_str(",\"scopes\":")?;
        write_str(w, neighbor.scopes)?;
        w.write_str(",\"status\":\"")?;
        w.write_str(neighbor.status.as_str())?;
        w.write_str("\"}")?;
    }
    w.write_str("]}")
}
