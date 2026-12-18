//! The binary protocol that writes Flash EPO data to the receiver's flash (AGNSS application note
//! §2.2.1 and §2.2.2).
//! The alternative, `$PAIR471` Host EPO, stores one six-hour set in RAM until reboot.
//!
//! Frame layout: `04 24` preamble, message ID (u16 LE), payload length (u16 LE), payload, checksum
//! (XOR of the message ID, length and payload bytes), `AA 44` tail.
//! Frames are sent on the same port as NMEA with no mode switch.
//! The note's example (§5.1) sends them directly after `$PAIR472`.
//! The receiver acknowledges each frame with a frame that contains its message ID.
//!
//! Each system's records are sent separately: a start frame with the system's type byte, one data
//! frame per record in file order, and an end frame with the same type byte.
//! A GPS+GLONASS file is sent as GPS first, then GLONASS.

use crate::Error;
use crate::epo::{self, EpoFile, RECORD};
use crate::pair::GnssSystem;

pub const PREAMBLE: [u8; 2] = [0x04, 0x24];
pub const TAIL: [u8; 2] = [0xAA, 0x44];
/// Length of the message ID and payload length fields
const HEADER_LEN: usize = 4;
/// Length of the checksum and tail
const TRAILER_LEN: usize = 3;
/// Frame length without the payload
pub const OVERHEAD: usize = PREAMBLE.len() + HEADER_LEN + TRAILER_LEN;
/// Largest payload. The note's sample code limits a frame to 512 B
pub const MAX_PAYLOAD: usize = 512 - OVERHEAD;
/// Length of an EPO data frame, the longest frame that this module builds
pub const MAX_FRAME: usize = OVERHEAD + RECORD;

/// Message IDs (Tables 8 to 11)
pub mod msg {
    /// Start of one system's records. The payload is the system's type byte
    pub const EPO_START: u16 = 1200;
    /// One 72 B EPO record
    pub const EPO_DATA: u16 = 1201;
    /// End of one system's records. The payload is the same type byte as in the start frame
    pub const EPO_END: u16 = 1202;
    /// The receiver's acknowledgement of one frame
    pub const ACK: u16 = 1000;
}

/// Hours of EPO the receiver stores in flash per system (Table 2 note 1).
/// From a file that covers more, it stores only the earliest hours.
#[must_use]
pub fn retention_hours(system: GnssSystem) -> u32 {
    let days = match system {
        GnssSystem::Gps | GnssSystem::Glonass => 14,
        GnssSystem::Galileo => 7,
        GnssSystem::Beidou => 3,
    };
    days * 24
}

/// The system `record` is sent under, or `None` for an unused record.
/// The header record of a Galileo or BDS file is sent under that file's system.
#[must_use]
pub fn run_of(file: EpoFile, record: &[u8; RECORD]) -> Option<GnssSystem> {
    if epo::is_header(file, record) {
        return file.header().map(|(system, _)| system);
    }
    epo::classify_svid(epo::svid(record)).map(|(system, _)| system)
}

/// The type byte in the start and end frames for `system`
fn type_byte(system: GnssSystem) -> u8 {
    match system {
        GnssSystem::Gps => b'G',
        GnssSystem::Glonass => b'R',
        GnssSystem::Galileo => b'E',
        GnssSystem::Beidou => b'C',
    }
}

/// Build the start frame for `system` in `out`
pub fn epo_start(system: GnssSystem, out: &mut [u8]) -> Result<usize, Error> {
    frame(msg::EPO_START, &[type_byte(system)], out)
}

/// Build a data frame in `out` with one EPO record, unchanged from the file
pub fn epo_data(record: &[u8; RECORD], out: &mut [u8]) -> Result<usize, Error> {
    frame(msg::EPO_DATA, record, out)
}

/// Build the end frame for `system` in `out`
pub fn epo_end(system: GnssSystem, out: &mut [u8]) -> Result<usize, Error> {
    frame(msg::EPO_END, &[type_byte(system)], out)
}

/// XOR of the message ID, the length and the payload
fn checksum(header: &[u8; HEADER_LEN], payload: &[u8]) -> u8 {
    header.iter().chain(payload).fold(0, |sum, &b| sum ^ b)
}

fn frame(message_id: u16, payload: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    if payload.len() > MAX_PAYLOAD {
        return Err(Error::Unsupported);
    }
    let mut header = [0u8; HEADER_LEN];
    header[..2].copy_from_slice(&message_id.to_le_bytes());
    // In range since MAX_PAYLOAD is under 512
    header[2..].copy_from_slice(&(payload.len() as u16).to_le_bytes());
    nmea::frame(
        &PREAMBLE,
        HEADER_LEN,
        payload,
        TRAILER_LEN,
        out,
        |head| head.copy_from_slice(&header),
        |trailer| {
            trailer[0] = checksum(&header, payload);
            trailer[1..].copy_from_slice(&TAIL);
        },
    )
    .ok_or(Error::BufferTooSmall)
}

/// Result of [`decode`] at the start of a receive buffer
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decoded<'a> {
    /// A complete frame with a valid checksum and tail, in the first `len` bytes of the buffer
    Frame {
        message_id: u16,
        payload: &'a [u8],
        len: usize,
    },
    /// The buffer begins with a frame and ends before the frame's last byte
    Incomplete,
    /// The buffer does not begin with a frame
    Invalid,
}

#[must_use]
pub fn decode(buf: &[u8]) -> Decoded<'_> {
    let opened = PREAMBLE.len().min(buf.len());
    if buf[..opened] != PREAMBLE[..opened] {
        return Decoded::Invalid;
    }
    let Some(header) = buf
        .get(PREAMBLE.len()..PREAMBLE.len() + HEADER_LEN)
        .and_then(|h| <&[u8; HEADER_LEN]>::try_from(h).ok())
    else {
        return Decoded::Incomplete;
    };
    let length = usize::from(u16::from_le_bytes([header[2], header[3]]));
    // A length over the maximum cannot be a frame, so do not wait for more bytes
    if length > MAX_PAYLOAD {
        return Decoded::Invalid;
    }
    let len = OVERHEAD + length;
    let Some(whole) = buf.get(..len) else {
        return Decoded::Incomplete;
    };
    let start = PREAMBLE.len() + HEADER_LEN;
    let payload = &whole[start..start + length];
    let trailer = &whole[start + length..];
    if trailer[0] != checksum(header, payload) || trailer[1..] != TAIL {
        return Decoded::Invalid;
    }
    Decoded::Frame {
        message_id: u16::from_le_bytes([header[0], header[1]]),
        payload,
        len,
    }
}

/// The acknowledged message ID if this frame is an acknowledgement (Table 12).
/// The reserved bytes after the ID number two in the note and three from AG3335M firmware V3.3.0.
#[must_use]
pub fn acknowledged(message_id: u16, payload: &[u8]) -> Option<u16> {
    match payload {
        [low, high, _, _, ..] if message_id == msg::ACK => Some(u16::from_le_bytes([*low, *high])),
        _ => None,
    }
}
