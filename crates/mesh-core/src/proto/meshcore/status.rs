//! GET_STATUS reply body: the node stats block a repeater/room returns in response to a status
//! request.
//!
//! Wire layout after the reflected timestamp, all little-endian: `batt_mv(u16) | tx_queue_len(u16) | noise_floor(i16) |
//! last_rssi(i16) | n_recv(u32) | n_sent(u32) | airtime_secs(u32) | uptime_secs(u32) | sent_flood(u32) |
//! sent_direct(u32) | recv_flood(u32) | recv_direct(u32) | err_events(u16) | last_snr_q4(i16) | direct_dups(u16) |
//! flood_dups(u16)`, then a tail that depends on the node's role.
//! A repeater (and any other non-room node) ends with `rx_airtime_secs(u32) | recv_errors(u32)` for 56 bytes, a room
//! server with `n_posted(u16) | n_post_push(u16)` for 52.
//! Clients read a prefix of this block, so the field order is fixed.

use alloc::vec::Vec;

use super::advert::Role;
use super::reader::Reader;
use crate::types::{Instant, ProtoError};

/// `err_events` bit: an outbound packet was dropped because a transmit queue was full
pub const ERR_EVENT_FULL: u16 = 1 << 0;
/// `err_events` bit: the channel was busy past [`crate::lbt::LBT_FORCE_AFTER_MS`] and a packet was transmitted into it
pub const ERR_EVENT_CAD_TIMEOUT: u16 = 1 << 1;
/// `err_events` bit: the radio was out of receive mode for more than 8 s
pub const ERR_EVENT_STARTRX_TIMEOUT: u16 = 1 << 2;
/// `err_events` bit: the hardware watchdog reset the node into this boot
pub const ERR_EVENT_WATCHDOG_RESET: u16 = 1 << 3;

/// Running link counters a node keeps for GET_STATUS.
/// Updated by the engine as frames flow, with airtime the modeled time-on-air of each counted frame under the node's
/// radio preset.
#[derive(Debug, Default)]
pub struct LinkStats {
    pub n_recv: u32,
    pub n_sent: u32,
    pub recv_flood: u32,
    pub recv_direct: u32,
    pub sent_flood: u32,
    pub sent_direct: u32,
    pub direct_dups: u16,
    pub flood_dups: u16,
    /// Accumulated modeled time-on-air of transmitted frames, microseconds
    pub tx_airtime_us: u64,
    /// Accumulated modeled time-on-air of received frames, microseconds
    pub rx_airtime_us: u64,
    /// Receive RSSI of the most recent frame, dBm (0 until a frame has link metadata)
    pub last_rssi: i16,
    /// Receive SNR of the most recent frame, quarter-dB (dB * 4)
    pub last_snr_q4: i16,
    /// `ERR_EVENT_*` bits raised since boot or the last `clear stats`
    pub err_flags: u16,
    /// `ERR_EVENT_*` bits of the reset into this boot, reported in every GET_STATUS reply and kept by `clear stats`
    pub boot_flags: u16,
    /// Frames the driver reported not keyed up after a radio error, a timeout or a deferral past its limit, forwarded
    /// frames and own sends alike.
    pub tx_failed: u32,
    /// Monotonic time of the first engine step, anchoring the reported uptime
    pub started_at: Option<Instant>,
}

impl LinkStats {
    /// Anchor the uptime clock on the first engine step
    pub fn anchor(&mut self, now: Instant) {
        self.started_at.get_or_insert(now);
    }

    /// Zero the frame counters, airtime and error flags (`clear stats`).
    /// The uptime anchor and the boot flags are kept, so the uptime counts from boot and every reply reports the boot
    /// flags.
    pub fn reset(&mut self) {
        *self = LinkStats {
            started_at: self.started_at,
            boot_flags: self.boot_flags,
            ..LinkStats::default()
        };
    }

    /// Count one received frame and its modeled airtime, keeping the last link quality readings
    pub fn note_rx(&mut self, is_flood: bool, airtime_us: u32, rssi_dbm: Option<i16>, snr_q4: Option<i16>) {
        self.n_recv = self.n_recv.saturating_add(1);
        if is_flood {
            self.recv_flood = self.recv_flood.saturating_add(1);
        } else {
            self.recv_direct = self.recv_direct.saturating_add(1);
        }
        self.rx_airtime_us = self.rx_airtime_us.saturating_add(u64::from(airtime_us));
        if let Some(r) = rssi_dbm {
            self.last_rssi = r;
        }
        if let Some(s) = snr_q4 {
            self.last_snr_q4 = s;
        }
    }

    pub fn note_tx(&mut self, is_flood: bool, airtime_us: u32) {
        self.n_sent = self.n_sent.saturating_add(1);
        if is_flood {
            self.sent_flood = self.sent_flood.saturating_add(1);
        } else {
            self.sent_direct = self.sent_direct.saturating_add(1);
        }
        self.tx_airtime_us = self.tx_airtime_us.saturating_add(u64::from(airtime_us));
    }

    pub fn note_dup(&mut self, is_flood: bool) {
        if is_flood {
            self.flood_dups = self.flood_dups.saturating_add(1);
        } else {
            self.direct_dups = self.direct_dups.saturating_add(1);
        }
    }

    /// Seconds since the first engine step (0 before any step)
    #[must_use]
    pub fn uptime_secs(&self, now: Instant) -> u32 {
        let ms = self.started_at.map_or(0, |start| now.saturating_sub(start));
        u32::try_from(ms / 1000).unwrap_or(u32::MAX)
    }
}

/// The role dependent end of the stats block
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusTail {
    /// Non-room roles: receive airtime and packet receptions rejected by the radio
    Repeater { rx_airtime_secs: u32, recv_errors: u32 },
    /// A room server: posts it has stored and pushes of them to members
    Room { n_posted: u16, n_post_push: u16 },
}

impl StatusTail {
    /// The tail a node in `role` reports.
    /// `recv_errors` is the radio's tally, 0 where the engine has no radio readback.
    #[must_use]
    pub fn for_role(role: Role, stats: &LinkStats, recv_errors: u32, n_posted: u16, n_post_push: u16) -> Self {
        match role {
            Role::Room => StatusTail::Room { n_posted, n_post_push },
            _ => StatusTail::Repeater {
                rx_airtime_secs: airtime_secs(stats.rx_airtime_us),
                recv_errors,
            },
        }
    }
}

/// Build the GET_STATUS reply body: the reflected request timestamp then the stats block, its tail as `tail` gives it.
/// `batt_mv` and `uptime_secs` come from the node (battery source, monotonic clock), `tx_queue_len` and `noise_floor`
/// from the radio (0 where the engine has no radio readback), the counters from `stats`.
#[must_use]
pub fn build_status(
    reflected_ts: u32,
    batt_mv: u16,
    uptime_secs: u32,
    tx_queue_len: u16,
    noise_floor: i16,
    stats: &LinkStats,
    tail: StatusTail,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(60);
    out.extend_from_slice(&reflected_ts.to_le_bytes());
    out.extend_from_slice(&batt_mv.to_le_bytes());
    out.extend_from_slice(&tx_queue_len.to_le_bytes());
    out.extend_from_slice(&noise_floor.to_le_bytes());
    out.extend_from_slice(&stats.last_rssi.to_le_bytes());
    out.extend_from_slice(&stats.n_recv.to_le_bytes());
    out.extend_from_slice(&stats.n_sent.to_le_bytes());
    out.extend_from_slice(&airtime_secs(stats.tx_airtime_us).to_le_bytes());
    out.extend_from_slice(&uptime_secs.to_le_bytes());
    out.extend_from_slice(&stats.sent_flood.to_le_bytes());
    out.extend_from_slice(&stats.sent_direct.to_le_bytes());
    out.extend_from_slice(&stats.recv_flood.to_le_bytes());
    out.extend_from_slice(&stats.recv_direct.to_le_bytes());
    out.extend_from_slice(&(stats.err_flags | stats.boot_flags).to_le_bytes());
    out.extend_from_slice(&stats.last_snr_q4.to_le_bytes());
    out.extend_from_slice(&stats.direct_dups.to_le_bytes());
    out.extend_from_slice(&stats.flood_dups.to_le_bytes());
    match tail {
        StatusTail::Repeater {
            rx_airtime_secs,
            recv_errors,
        } => {
            out.extend_from_slice(&rx_airtime_secs.to_le_bytes());
            out.extend_from_slice(&recv_errors.to_le_bytes());
        }
        StatusTail::Room { n_posted, n_post_push } => {
            out.extend_from_slice(&n_posted.to_le_bytes());
            out.extend_from_slice(&n_post_push.to_le_bytes());
        }
    }
    out
}

// Accumulated microseconds as whole seconds, saturating
fn airtime_secs(us: u64) -> u32 {
    u32::try_from(us / 1_000_000).unwrap_or(u32::MAX)
}

/// The decoded stats block of a status reply (the module-level wire layout, past the reflected
/// timestamp), as a client reads it back.
#[derive(Debug, PartialEq, Eq)]
pub struct StatusFields {
    pub batt_mv: u16,
    pub tx_queue_len: u16,
    pub noise_floor: i16,
    pub last_rssi: i16,
    pub n_recv: u32,
    pub n_sent: u32,
    pub tx_airtime_secs: u32,
    pub uptime_secs: u32,
    pub sent_flood: u32,
    pub sent_direct: u32,
    pub recv_flood: u32,
    pub recv_direct: u32,
    pub err_events: u16,
    pub last_snr_q4: i16,
    pub direct_dups: u16,
    pub flood_dups: u16,
    pub tail: StatusTail,
}

/// Parse a status stats block (without the reflected timestamp, as `PUSH_CODE_STATUS_RESPONSE`
/// contains it), reading the tail a node in `role` sends.
///
/// # Errors
/// [`ProtoError::Truncated`] if the block is shorter than its layout, 52 bytes for a room and 56
/// for any other role.
pub fn parse_status(data: &[u8], role: Role) -> Result<StatusFields, ProtoError> {
    let mut r = Reader::new(data);
    Ok(StatusFields {
        batt_mv: r.u16_le()?,
        tx_queue_len: r.u16_le()?,
        noise_floor: r.i16_le()?,
        last_rssi: r.i16_le()?,
        n_recv: r.u32_le()?,
        n_sent: r.u32_le()?,
        tx_airtime_secs: r.u32_le()?,
        uptime_secs: r.u32_le()?,
        sent_flood: r.u32_le()?,
        sent_direct: r.u32_le()?,
        recv_flood: r.u32_le()?,
        recv_direct: r.u32_le()?,
        err_events: r.u16_le()?,
        last_snr_q4: r.i16_le()?,
        direct_dups: r.u16_le()?,
        flood_dups: r.u16_le()?,
        tail: match role {
            Role::Room => StatusTail::Room {
                n_posted: r.u16_le()?,
                n_post_push: r.u16_le()?,
            },
            _ => StatusTail::Repeater {
                rx_airtime_secs: r.u32_le()?,
                recv_errors: r.u32_le()?,
            },
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // The status body pins every field to its wire offset (timestamp, then the 56-byte LE stats
    // block), matching the layout status clients parse.
    #[test]
    fn status_body_layout() {
        let stats = LinkStats {
            n_recv: 0x0403_0201,
            n_sent: 0x0807_0605,
            recv_flood: 7,
            recv_direct: 3,
            sent_flood: 5,
            sent_direct: 2,
            direct_dups: 0x1112,
            flood_dups: 0x1314,
            tx_airtime_us: 12_000_000, // 12 s
            rx_airtime_us: 34_000_000, // 34 s
            last_rssi: -87,
            last_snr_q4: -22, // -5.5 dB
            err_flags: 0x1516,
            boot_flags: 0,
            tx_failed: 0,
            started_at: Some(0),
        };
        let tail = StatusTail::for_role(Role::Repeater, &stats, 0x2122_2324, 0, 0);
        let body = build_status(0xAABB_CCDD, 3_700, 99, 0x0A0B, -112, &stats, tail);
        assert_eq!(body.len(), 60, "timestamp + 56-byte stats block");
        assert_eq!(&body[0..4], &0xAABB_CCDDu32.to_le_bytes()); // reflected timestamp
        assert_eq!(&body[4..6], &3_700u16.to_le_bytes()); // batt_mv
        assert_eq!(&body[6..8], &0x0A0Bu16.to_le_bytes()); // tx_queue_len
        assert_eq!(&body[8..10], &(-112i16).to_le_bytes()); // noise_floor
        assert_eq!(&body[10..12], &(-87i16).to_le_bytes()); // last_rssi
        assert_eq!(&body[12..16], &0x0403_0201u32.to_le_bytes()); // n_recv
        assert_eq!(&body[16..20], &0x0807_0605u32.to_le_bytes()); // n_sent
        assert_eq!(&body[20..24], &12u32.to_le_bytes()); // tx airtime secs
        assert_eq!(&body[24..28], &99u32.to_le_bytes()); // uptime secs
        assert_eq!(&body[28..32], &5u32.to_le_bytes()); // sent_flood
        assert_eq!(&body[32..36], &2u32.to_le_bytes()); // sent_direct
        assert_eq!(&body[36..40], &7u32.to_le_bytes()); // recv_flood
        assert_eq!(&body[40..44], &3u32.to_le_bytes()); // recv_direct
        assert_eq!(&body[44..46], &0x1516u16.to_le_bytes()); // err_events
        assert_eq!(&body[46..48], &(-22i16).to_le_bytes()); // last_snr_q4
        assert_eq!(&body[48..50], &0x1112u16.to_le_bytes()); // direct_dups
        assert_eq!(&body[50..52], &0x1314u16.to_le_bytes()); // flood_dups
        assert_eq!(&body[52..56], &34u32.to_le_bytes()); // rx airtime secs
        assert_eq!(&body[56..60], &0x2122_2324u32.to_le_bytes()); // recv_errors
    }

    // Uptime anchors on the first step and reports whole elapsed seconds
    #[test]
    fn uptime_anchors_once() {
        let mut stats = LinkStats::default();
        assert_eq!(stats.uptime_secs(5_000), 0, "no step yet");
        stats.anchor(2_000);
        stats.anchor(9_000); // later anchors do not move the start
        assert_eq!(stats.uptime_secs(62_000), 60);
    }

    // A client's parse reads back exactly what build_status wrote (past the reflected timestamp,
    // the layout of STATUS_RESPONSE pushes).
    #[test]
    fn parse_roundtrip() {
        let stats = LinkStats {
            n_recv: 123,
            n_sent: 45,
            recv_flood: 100,
            recv_direct: 23,
            sent_flood: 40,
            sent_direct: 5,
            direct_dups: 2,
            flood_dups: 9,
            tx_airtime_us: 12_000_000,
            rx_airtime_us: 34_000_000,
            last_rssi: -87,
            last_snr_q4: 21,
            err_flags: 5,
            boot_flags: 0,
            tx_failed: 0,
            started_at: Some(0),
        };
        let tail = StatusTail::for_role(Role::Repeater, &stats, 0, 0, 0);
        let body = build_status(0xAABB_CCDD, 3_700, 99, 0, 0, &stats, tail);
        let fields = parse_status(&body[4..], Role::Repeater).unwrap();
        assert_eq!(
            fields,
            StatusFields {
                batt_mv: 3_700,
                tx_queue_len: 0,
                noise_floor: 0,
                last_rssi: -87,
                n_recv: 123,
                n_sent: 45,
                tx_airtime_secs: 12,
                uptime_secs: 99,
                sent_flood: 40,
                sent_direct: 5,
                recv_flood: 100,
                recv_direct: 23,
                err_events: 5,
                last_snr_q4: 21,
                direct_dups: 2,
                flood_dups: 9,
                tail: StatusTail::Repeater {
                    rx_airtime_secs: 34,
                    recv_errors: 0,
                },
            }
        );
        assert!(
            parse_status(&body[4..40], Role::Repeater).is_err(),
            "a truncated block is rejected"
        );
    }
}
