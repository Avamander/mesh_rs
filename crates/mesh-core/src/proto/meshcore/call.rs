//! Call signalling message: the inner plaintext of a TXT_MSG DM with type [`TXT_TYPE_CALL`](super::txt::TXT_TYPE_CALL).
//!
//! Layout: `timestamp(u32 LE) || control(1) || kind(1) || fields`, where `control = TXT_TYPE_CALL << 2`.
//! The fields have a fixed length for every kind, so trailing cipher zero-padding is not read.
//!
//! - Invite: `version(1) || session(u32 LE) || preset(1)`
//! - Accept: `session(u32 LE) || nonce(u32 LE)`
//! - Decline: `session(u32 LE) || reason(1)`
//! - Cancel: `session(u32 LE)`
//!
//! Upstream MeshCore drops a TXT_MSG with this type and does not send an ACK.

use alloc::vec::Vec;

use super::reader::Reader;
use super::txt::TXT_TYPE_CALL;
use crate::types::ProtoError;

/// Version of the call protocol sent in an invite
pub const CALL_VERSION: u8 = 1;

/// Length in bytes of the longest call message plaintext (`CallMessage::Accept`)
pub const CALL_INNER_MAX: usize = 5 + 1 + 8;

const KIND_INVITE: u8 = 1;
const KIND_ACCEPT: u8 = 2;
const KIND_DECLINE: u8 = 3;
const KIND_CANCEL: u8 = 4;

/// Random identifier of one call, chosen by the caller
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionId(pub u32);

/// Reason sent by a callee that declines an invite
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeclineReason {
    /// The user declined the call
    Declined = 0,
    /// The callee is in another call
    Busy = 1,
    /// The callee does not support the version or the preset of the invite
    UnsupportedPreset = 2,
}

impl DeclineReason {
    fn from_wire(v: u8) -> Option<DeclineReason> {
        match v {
            0 => Some(DeclineReason::Declined),
            1 => Some(DeclineReason::Busy),
            2 => Some(DeclineReason::UnsupportedPreset),
            _ => None,
        }
    }
}

/// Call signalling message
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallMessage {
    /// Request for a call on the voice preset `preset`, sent by the caller.
    /// `version` and `preset` are the wire bytes, which a callee may not support.
    Invite {
        version: u8,
        session: SessionId,
        preset: u8,
    },
    /// Reply sent by a callee that switches to the voice channel.
    /// `nonce` is the callee's random number used to derive the session voice keys.
    Accept { session: SessionId, nonce: u32 },
    /// Reply sent by a callee that does not join the call
    Decline { session: SessionId, reason: DeclineReason },
    /// Withdrawal of an invite by the caller
    Cancel { session: SessionId },
}

/// Build the inner plaintext of `msg` under the DM timestamp `timestamp`
#[must_use]
pub fn build(timestamp: u32, msg: &CallMessage) -> Vec<u8> {
    let mut out = Vec::with_capacity(CALL_INNER_MAX);
    out.extend_from_slice(&timestamp.to_le_bytes());
    out.push(TXT_TYPE_CALL << 2);
    match *msg {
        CallMessage::Invite {
            version,
            session,
            preset,
        } => {
            out.push(KIND_INVITE);
            out.push(version);
            out.extend_from_slice(&session.0.to_le_bytes());
            out.push(preset);
        }
        CallMessage::Accept { session, nonce } => {
            out.push(KIND_ACCEPT);
            out.extend_from_slice(&session.0.to_le_bytes());
            out.extend_from_slice(&nonce.to_le_bytes());
        }
        CallMessage::Decline { session, reason } => {
            out.push(KIND_DECLINE);
            out.extend_from_slice(&session.0.to_le_bytes());
            out.push(reason as u8);
        }
        CallMessage::Cancel { session } => {
            out.push(KIND_CANCEL);
            out.extend_from_slice(&session.0.to_le_bytes());
        }
    }
    out
}

/// Parse a zero-padded call message plaintext into its DM timestamp and message.
///
/// # Errors
/// [`ProtoError::Truncated`] if a field is missing.
/// [`ProtoError::Unsupported`] if the type is not `TXT_TYPE_CALL`, or the kind or the decline reason is unknown.
pub fn parse(plaintext: &[u8]) -> Result<(u32, CallMessage), ProtoError> {
    let mut r = Reader::new(plaintext);
    let timestamp = r.u32_le()?;
    if r.u8()? >> 2 != TXT_TYPE_CALL {
        return Err(ProtoError::Unsupported);
    }
    let msg = match r.u8()? {
        KIND_INVITE => CallMessage::Invite {
            version: r.u8()?,
            session: SessionId(r.u32_le()?),
            preset: r.u8()?,
        },
        KIND_ACCEPT => CallMessage::Accept {
            session: SessionId(r.u32_le()?),
            nonce: r.u32_le()?,
        },
        KIND_DECLINE => CallMessage::Decline {
            session: SessionId(r.u32_le()?),
            reason: DeclineReason::from_wire(r.u8()?).ok_or(ProtoError::Unsupported)?,
        },
        KIND_CANCEL => CallMessage::Cancel {
            session: SessionId(r.u32_le()?),
        },
        _ => return Err(ProtoError::Unsupported),
    };
    Ok((timestamp, msg))
}
