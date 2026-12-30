#![cfg_attr(not(test), no_std)]
//! `no_std` protocol logic for a native MeshCore node.
//!
//! The crate provides synchronous logic using `alloc`, with no async code or I/O.
//! The host process
//! or firmware supplies all I/O.

extern crate alloc;
// `derive(RecordDecode)` expands to `::mesh_core::records::cbor` paths, which resolve here too
#[cfg(feature = "records")]
extern crate self as mesh_core;

pub mod airtime;
pub mod battery;
pub mod budget;
pub mod civil;
pub mod crypto;
pub mod engine;
pub mod hex;
/// Listen-before-talk gating and ambient CAD calibration, on `LbtMode` from the MeshCore protocol
#[cfg(feature = "meshcore")]
pub mod lbt;
pub mod map;
pub mod math;
pub mod power;
pub mod proto;
/// Stored record schemas and their mappings to engine state, shared by firmware flash and the host daemon
#[cfg(feature = "records")]
pub mod records;
pub mod reset;
pub mod schedule;
pub mod sniff;
pub mod sort;
pub mod sync;
pub mod text;
pub mod types;
pub mod tz;
/// Call signalling, voice packets, voice presets and the call state machine of half-duplex voice calls
#[cfg(feature = "voice-call")]
pub mod voice;
pub mod wifi;

pub use airtime::{AirtimeWindow, ChUtilWindow, MAX_DELAY_MS, Modem, RadioConfig, WINDOW_MS, lora_airtime_us};
pub use engine::{Input, NodeEngine, Output, tx_airtime_us};
#[cfg(feature = "repeater")]
pub use mesh_qos;
pub use proto::traits::MeshProtocol;
pub use sniff::SniffPlan;
#[cfg(feature = "repeater")]
pub use types::OutQos;
pub use types::{
    Action, BoardSettings, CadReadback, Caps, ChannelReadback, ChannelReader, DedupKey, DedupSeen, DfuCheck, DfuPhy,
    GnssController, GnssDuration, GnssHwCommand, GnssModel, GnssReadback, GnssReader, Instant, Millis, NodeMode,
    OutFrame, ProtoError, RxDedup, RxMeta, SeenSet, StartOta, SupplyReadback, SupplyReader, TransportId, TxFailure,
    TxPacing, TxPriority, TxTag, TxTarget, tx_tag,
};
