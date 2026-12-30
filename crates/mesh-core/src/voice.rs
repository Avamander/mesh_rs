//! Half-duplex voice calls between two nodes on a separate LoRa channel.
//!
//! A call is set up with [`CallMessage`] DMs over the mesh and continues with voice packets on a [`Preset`] channel.
//! [`Call`] is the state machine for one node, and [`VoiceTx`] and [`VoiceRx`] build and verify voice packets.
//! The module does not perform I/O.

pub mod packet;
pub mod preset;
pub mod session;

#[cfg(test)]
mod tests;

pub use crate::proto::meshcore::call::{CALL_VERSION, CallMessage, DeclineReason, SessionId};
pub use packet::{
    ConfigStep, HEADER_LEN, LinkId, MAX_BODY, MAX_PACKET, OVERHEAD, PacketKind, Role, SIGNAL_BODY_MAX, TAG_LEN,
    VoiceError, VoicePacket, VoiceRx, VoiceTx,
};
#[cfg(feature = "voice-trial")]
pub use preset::PRESET_MAX_RANGE;
pub use preset::{
    BANDS, Bandwidth, CodecMode, ConfigField, MAX_AUDIO_BODY, PRESET_BEST_VOICE, PRESET_EXTENDED, PRESET_FAR,
    PRESET_MAX_TALK_TIME, PRESET_STANDARD, PRESET_VERY_FAR, Preset, VoiceBand, VoiceConfig, band_for,
};
pub use session::{
    Action, Call, CallState, ChannelState, ConfigFailure, DialError, EndReason, Fault, Heard, Input, Notice, Signal,
    TalkStop,
};
