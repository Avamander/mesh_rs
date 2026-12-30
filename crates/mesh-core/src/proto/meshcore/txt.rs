//! TXT_MSG inner plaintext: the application-layer message *inside* the generic [`super::dm`] encrypt-then-MAC envelope
//! (DMs, and the same layout for group texts).
//!
//! Layout: `timestamp(u32 LE) || control(1) || text(..)`, where `control = (txt_type << 2) | (attempt & 3)`.
//! The text has no length prefix: it is a NUL-terminated C string [`super::dm`] zero-pads to a block multiple, so the
//! receiver reads up to the first NUL (interior NULs and trailing zero-pad alike end it).
//! An attempt `> 3` does not fit in the control byte's low two bits, so the sender appends it past the NUL as an
//! extended-attempt tail `[0x00, attempt]`.
//!
//! `SIGNED_PLAIN` inserts a 4-byte sender prefix (the author's pubkey prefix) between the control
//! byte and the text (`timestamp || control || sender_prefix(4) || text`) and never has the
//! extended-attempt tail.

use alloc::vec::Vec;

use super::reader::Reader;
use crate::types::ProtoError;

/// TXT_MSG content type (`TXT_TYPE_*`), stored in the top six bits of the control byte
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub enum TxtType {
    /// `TXT_TYPE_PLAIN`: a plain text message
    Plain = 0,
    /// `TXT_TYPE_CLI_DATA`: a CLI command
    CliData = 1,
    /// `TXT_TYPE_SIGNED_PLAIN`: plain text, signed by the sender
    SignedPlain = 2,
    /// `TXT_TYPE_CLI_COMMAND`: a CLI command a v14 app runs on a contact, same wire layout as
    /// CLI_DATA and never ACKed.
    CliCommand = 3,
}

/// Type field for a call signalling message, whose body is defined in [`super::call`].
/// Kept outside [`TxtType`] because the body is binary, is not ACKed, and is dropped by upstream as unknown.
#[cfg(feature = "voice-call")]
pub const TXT_TYPE_CALL: u8 = 62;

impl TxtType {
    /// Map a control byte's 6-bit type field back to a [`TxtType`], with `None` for unknown values
    #[must_use]
    pub fn from_u8(v: u8) -> Option<TxtType> {
        match v {
            0 => Some(TxtType::Plain),
            1 => Some(TxtType::CliData),
            2 => Some(TxtType::SignedPlain),
            3 => Some(TxtType::CliCommand),
            _ => None,
        }
    }
}

/// A decoded TXT_MSG inner plaintext
#[derive(Eq, PartialEq, Debug)]
pub struct TxtMsg {
    pub timestamp: u32,
    pub txt_type: TxtType,
    pub attempt: u8,
    /// SIGNED_PLAIN's 4-byte sender prefix (first bytes of the original author's pubkey),
    /// positioned between the control byte and the text. `None` for plain/CLI messages.
    pub sender_prefix: Option<[u8; 4]>,
    /// Message text, read as a C string: NUL-free, ending at the first NUL on the wire
    pub text: Vec<u8>,
}

impl TxtMsg {
    /// The exact inner byte string the ACK CRC hashes, i.e. what the sender's `expected_ack`
    /// covers: `timestamp || control || [sender_prefix] || text`, with no zero-padding or
    /// extended-attempt tail. SIGNED_PLAIN includes the 4-byte sender prefix and plain/CLI do not.
    #[must_use]
    pub fn ack_inner(&self) -> Vec<u8> {
        let mut inner = canonical_inner(self.timestamp, self.txt_type, self.attempt, &[]);
        if let Some(prefix) = self.sender_prefix {
            inner.extend_from_slice(&prefix);
        }
        inner.extend_from_slice(&self.text);
        inner
    }
}

/// The canonical TXT_MSG inner `timestamp(u32 LE) || control(1) || text`, where `control = (txt_type << 2) | (attempt &
/// 3)`.
/// `text` is treated as a C string: it is truncated at the first NUL so the wire frame and expected ACK match the bytes
/// validated by the receiver.
/// This is the base of [`build`] and of the ACK inner ([`TxtMsg::ack_inner`], which adds SIGNED_PLAIN's sender prefix).
#[must_use]
pub fn canonical_inner(timestamp: u32, txt_type: TxtType, attempt: u8, text: &[u8]) -> Vec<u8> {
    let text = &text[..c_str_len(text)];
    let control = ((txt_type as u8) << 2) | (attempt & 0x03);
    let mut out = Vec::with_capacity(5 + text.len());
    out.extend_from_slice(&timestamp.to_le_bytes());
    out.push(control);
    out.extend_from_slice(text);
    out
}

/// Build the TXT_MSG inner plaintext `timestamp || control || text [|| 0x00, attempt]`.
///
/// Extends [`canonical_inner`].
/// When `attempt > 3` the full value does not fit in the control byte, so it is appended after the text as `[0x00,
/// attempt]`.
/// The result is not padded, and [`super::dm::encrypt_then_mac`] zero-pads it to a block multiple.
#[must_use]
pub fn build(timestamp: u32, txt_type: TxtType, attempt: u8, text: &[u8]) -> Vec<u8> {
    let mut out = canonical_inner(timestamp, txt_type, attempt, text);
    if attempt > 3 {
        out.push(0x00); // separator before the extended attempt
        out.push(attempt); // full attempt number
    }
    out
}

/// Parse a (zero-padded) TXT_MSG inner plaintext as returned by [`super::dm::mac_then_decrypt`].
///
/// The text follows the header (offset 5 for plain/CLI, 9 for SIGNED_PLAIN past its sender prefix)
/// and is read as a C string ending at the first NUL, dropping both the trailing zero-pad and any
/// interior NULs.
/// For plain/CLI an extended attempt `> 3` is recovered from the byte just past that
/// NUL. SIGNED_PLAIN never has the tail.
///
/// # Errors
/// [`ProtoError::Truncated`] if shorter than the header plus one body byte (5+1 for plain/CLI, 9+1
/// for SIGNED_PLAIN). [`ProtoError::Unsupported`] if the type field is unknown.
pub fn parse(plaintext: &[u8]) -> Result<TxtMsg, ProtoError> {
    if plaintext.len() <= 5 {
        return Err(ProtoError::Truncated);
    }
    let mut r = Reader::new(plaintext);
    let timestamp = r.u32_le()?;
    let control = r.u8()?;
    let txt_type = TxtType::from_u8(control >> 2).ok_or(ProtoError::Unsupported)?;
    let mut attempt = control & 0x03;

    // SIGNED_PLAIN has a 4-byte sender prefix between the control byte and the text, and
    // plain/CLI put text directly after the control byte.
    let (sender_prefix, body) = if txt_type == TxtType::SignedPlain {
        if plaintext.len() <= 9 {
            return Err(ProtoError::Truncated);
        }
        (Some(r.array::<4>()?), r.rest())
    } else {
        (None, r.rest())
    };

    // Text is a C string: interior NULs and the cipher's zero-pad both end it
    let text_end = c_str_len(body);
    let text = body[..text_end].to_vec();
    let past_nul = body.get(text_end + 1..).unwrap_or(&[]);
    // Recover the extended attempt from the byte just past the NUL terminator: a value > 3 means the real attempt
    // didn't fit in the control byte's low two bits.
    // Only the plain/CLI layout has the tail, never SIGNED_PLAIN.
    if sender_prefix.is_none()
        && let Some(&extended) = past_nul.first()
        && extended > 3
    {
        attempt = extended;
    }

    Ok(TxtMsg {
        timestamp,
        txt_type,
        attempt,
        sender_prefix,
        text,
    })
}

/// Whether `body`, the bytes after the header, is text followed by padding as [`build`] and the cipher produce them.
/// The text up to the first NUL is UTF-8 with no control character other than tab, line feed and carriage return.
/// Every byte after the NUL is zero, except that the first may be an extended attempt of 4 to 254.
#[must_use]
pub fn is_text_and_padding(body: &[u8]) -> bool {
    let (text, padding) = body.split_at(c_str_len(body));
    core::str::from_utf8(text).is_ok()
        && !text.iter().any(|&b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r'))
        && padding
            .iter()
            .enumerate()
            .all(|(i, &b)| b == 0 || (i == 1 && b > 3 && b != 0xFF))
}

/// Length of `b` up to the first `0x00`.
/// TXT_MSG text is a NUL-terminated C string, so the text and the ACK CRC region both end at the first NUL, dropping
/// interior NULs and the block cipher's trailing zero-pad together.
fn c_str_len(b: &[u8]) -> usize {
    b.iter().position(|&x| x == 0).unwrap_or(b.len())
}
