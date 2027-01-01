#![cfg_attr(not(test), no_std)]
//! MeshCore observer feed: the MQTT topics and JSON messages a node publishes about the frames it receives.
//!
//! Each frame is published as a [`message::Packet`] on the `packets` topic, the state of the node as a
//! [`message::Status`] on `status`, and its zero-hop neighbours as [`message::Neighbors`] on `neighbors`.
//! Field names and order follow the MeshCore observer firmware.
//!
//! Topics and messages are written to a [`core::fmt::Write`] sink without allocation, in these encodings:
//!
//! - numeric fields of a `packets` message are JSON **strings**
//! - hex is **uppercase**, except the hop path, which is lowercase
//! - timestamps are UTC with six sub-second digits and an explicit `+00:00`
//! - an optional field without a value is **omitted**
//!
//! The `{device}` level of a topic and the `origin_id` of a message are the same uppercase hex public key.
//!
//! [`survey`] schedules the queries that collect the region scopes of each neighbour.
//! [`poll`] defines the signed `telemetry`, `polling`, `pollkey` and `fwinfo` messages of a repeater poller and decodes
//! poll replies.

// Entry storage of `survey` is a `Vec` passed in at construction and never grown
extern crate alloc;

pub mod json;
pub mod message;
#[cfg(feature = "mqtt")]
pub mod mqtt;
pub mod policy;
pub mod poll;
pub mod settings;
pub mod survey;
pub mod time;
pub mod topic;

/// Value for the `client_version` field of `status` messages, with the version of this crate
pub const CLIENT_VERSION: &str = concat!("mesh-rs/", env!("CARGO_PKG_VERSION"));

pub use message::{
    Coverage, Neighbor, NeighborStatus, Neighbors, Packet, Position, Stats, Status, write_neighbors, write_packet,
    write_status,
};
#[cfg(feature = "repeater")]
pub use message::{LbtStats, PacingStats};
pub use policy::{PublishPolicy, TxPublish, is_marked_name};
pub use settings::Settings;
pub use survey::{Entry, SCOPES_MAX, SelfScopes, Survey, Tick, join_scopes};
pub use time::Timestamp;
pub use topic::{DEFAULT_TEMPLATE, MessageType, TopicVars, is_topic_level, write_topic};

use mesh_core::proto::meshcore::header::RouteType;

/// Direction of a frame relative to the node
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Received by the radio
    Rx,
    /// Transmitted by the node
    Tx,
}

impl Direction {
    /// Value of the `direction` field
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Direction::Rx => "rx",
            Direction::Tx => "tx",
        }
    }
}

/// Publisher of a message
#[derive(Debug, Clone, Copy)]
pub struct Origin<'a> {
    /// Node name set by the operator
    pub name: &'a str,
    /// Public key of the node, written as uppercase hex
    pub public_key: &'a [u8],
}

/// Value of the `route` field: `F` for flood and `D` for direct, each including its transport variant.
///
/// The observer firmware also defines `T` for transport-direct and `U` for unknown, but never sends either.
#[must_use]
pub fn route_letter(route: RouteType) -> &'static str {
    if route.is_direct() { "D" } else { "F" }
}

/// Score of a received frame from 0.0 to 1.0, which estimates its chance of surviving a rebroadcast.
///
/// The score is 0 below the demodulation floor of spreading factor `sf`, and for an `sf` outside 7 to 12.
/// Above the floor it is the SNR margin divided by 10 dB, times `1 - len / 256` as a collision penalty, up to 1.
#[must_use]
pub fn packet_score(snr_db: f32, sf: u8, len: usize) -> f32 {
    const FLOOR_DB: [f32; 6] = [-7.5, -10.0, -12.5, -15.0, -17.5, -20.0];
    let Some(&floor) = sf.checked_sub(7).and_then(|i| FLOOR_DB.get(usize::from(i))) else {
        return 0.0;
    };
    if snr_db < floor {
        return 0.0;
    }
    let margin = (snr_db - floor) / 10.0;
    let collision_penalty = 1.0 - len as f32 / 256.0;
    (margin * collision_penalty).clamp(0.0, 1.0)
}

/// [`packet_score`] for an SNR in quarter-dB
#[must_use]
pub fn packet_score_qdb(snr_quarter_db: i16, sf: u8, len: usize) -> f32 {
    packet_score(f32::from(snr_quarter_db) / 4.0, sf, len)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each spreading factor uses its own demodulation floor, and the length penalty scales the margin
    #[test]
    fn packet_score_snr_floor() {
        // (snr_db, sf, len, expected)
        let cases = [
            (-7.6, 7, 0, 0.0),   // below the SF7 floor
            (-7.5, 7, 0, 0.0),   // at the floor, so no margin
            (2.5, 7, 0, 1.0),    // 10 dB of margin, no length penalty
            (2.5, 7, 128, 0.5),  // half the maximum length halves the score
            (-20.0, 12, 0, 0.0), // at the SF12 floor
            (-10.0, 12, 0, 1.0), // 10 dB above the SF12 floor
            (-10.0, 8, 0, 0.0),  // at the SF8 floor
            (30.0, 7, 256, 0.0), // a 256-byte frame has the full length penalty
            (30.0, 6, 0, 0.0),   // no floor is defined below SF7
            (30.0, 13, 0, 0.0),  // no floor is defined above SF12
        ];
        for (snr, sf, len, want) in cases {
            let got = packet_score(snr, sf, len);
            assert!(
                (got - want).abs() < 1e-6,
                "score({snr}, sf{sf}, {len}) = {got}, want {want}"
            );
        }
    }

    /// Transport-direct has the same letter as direct, and transport-flood the same letter as flood
    #[test]
    fn route_letter_direct_forms() {
        assert_eq!(route_letter(RouteType::Flood), "F");
        assert_eq!(route_letter(RouteType::TransportFlood), "F");
        assert_eq!(route_letter(RouteType::Direct), "D");
        assert_eq!(route_letter(RouteType::TransportDirect), "D");
    }
}
