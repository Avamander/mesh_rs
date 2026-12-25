//! AIS VHF data link receive chain from ITU-R M.1371-5 Annex 2: NRZI decoding, HDLC flags, bit destuffing, the
//! frame check sequence and the fields of base station reports and position reports.
//!
//! The input is the raw demodulated bit stream from the syncword onwards, so the decoder runs on any 9600 bit/s GMSK
//! receiver that captures a fixed number of bits after a syncword match.

use mesh_core::civil::{civil_from_days, days_from_civil};

/// AIS 1 (channel 87B) in Hz
pub const AIS1_HZ: u32 = 161_975_000;
/// AIS 2 (channel 88B) in Hz
pub const AIS2_HZ: u32 = 162_025_000;
/// GMSK bit rate in bit/s
pub const BIT_RATE: u32 = 9_600;
/// Peak frequency deviation in Hz for a modulation index of 0.5 at 9600 bit/s
pub const DEVIATION_HZ: u32 = 2_400;
/// TDMA slots per UTC minute
pub const SLOTS_PER_MINUTE: u32 = 2_250;
/// Training sequence (24 bits of 0101...) and start flag after NRZI encoding from level 0, first bit in the MSB
pub const PREAMBLE_ON_AIR: u32 = 0xCCCC_CCFE;
/// Training sequence alone after NRZI encoding, identical for both start levels up to a 2-bit shift
pub const TRAINING_ON_AIR: u32 = 0xCCCC_CCCC;
/// Longest frame in bytes: 1008 data bits of a five-slot message plus the 16-bit FCS
pub const MAX_FRAME_BYTES: usize = 128;

/// Frame buffer size in bytes, with room for the 0 and five 1s of the closing flag, which are collected before the
/// flag is recognised.
const BUFFER_BYTES: usize = MAX_FRAME_BYTES + 1;

/// Closing flag bits collected into the buffer before the sixth 1
const FLAG_PREFIX_BITS: usize = 6;
/// Length in bits of a one-slot message (types 1 to 4, 11 and 18) plus its FCS
pub const SHORT_FRAME_BITS: usize = 168 + 16;

const FLAG: u8 = 0x7E;
/// CRC-16/X-25 residue over the data followed by its FCS
const FCS_RESIDUE: u16 = 0xF0B8;
/// Longitude in 1/10000 minute for 181°, the not-available value
const LON_NA: i32 = 181 * 600_000;
/// Latitude in 1/10000 minute for 91°, the not-available value
const LAT_NA: i32 = 91 * 600_000;

/// Raw demodulated bits: the `sync_bits` least significant bits of `sync` MSB first, followed by `raw`
pub struct AirBits<'a> {
    pub sync: u64,
    pub sync_bits: u8,
    pub raw: &'a [u8],
    /// Bit order of each byte in `raw`
    pub lsb_first: bool,
}

impl AirBits<'_> {
    pub fn len(&self) -> usize {
        usize::from(self.sync_bits.min(64)) + self.raw.len() * 8
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn get(&self, i: usize) -> bool {
        let sync_bits = usize::from(self.sync_bits.min(64));
        if i < sync_bits {
            return self.sync >> (sync_bits - 1 - i) & 1 != 0;
        }
        let i = i - sync_bits;
        let byte = self.raw.get(i / 8).copied().unwrap_or(0);
        let shift = if self.lsb_first { i % 8 } else { 7 - i % 8 };
        byte >> shift & 1 != 0
    }
}

/// Last decode stage reached by a capture that does not contain a valid frame
#[derive(Clone, Copy, Debug, PartialEq, Eq, defmt::Format)]
pub enum Stage {
    /// No start flag in the NRZI-decoded bits
    NoStartFlag,
    /// Start flag found, but the capture ends before the end flag and the first 184 bits fail the FCS
    NoEndFlag { bits: u16 },
    /// Destuffed length between the flags is not whole bytes, under 3 bytes or over `MAX_FRAME_BYTES`
    Length { bits: u16 },
    /// Whole-byte frame between the flags with a mismatched FCS
    Fcs { bits: u16 },
    /// Seven or more consecutive 1s after the start flag, an HDLC abort
    Abort { bits: u16 },
}

/// Destuffed HDLC frame with a valid FCS
pub struct Frame {
    /// Message bytes with the first field bit in the MSB of byte 0, FCS removed.
    /// Each byte is sent LSB first, so storing the bits in arrival order from bit 0 up rebuilds the byte.
    bytes: [u8; BUFFER_BYTES],
    len: usize,
    /// Index in the air bits of the first bit after the start flag
    pub start_bit: u16,
    /// Bit stuffing removed between the flags
    pub stuffed: u8,
    /// End flag present, or the frame was accepted as a 184-bit frame at the end of the capture
    pub end_flag: bool,
}

/// CRC-16/X-25 register over `data` without the final inversion, LSB first
fn fcs_register(data: &[u8]) -> u16 {
    let mut crc = 0xFFFFu16;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0x8408 } else { crc >> 1 };
        }
    }
    crc
}

/// Decode the first HDLC frame in `air`
pub fn decode(air: &AirBits<'_>) -> Result<Frame, Stage> {
    let n = air.len();
    // NRZI: a 0 is a level change and a 1 is no change
    let bit = |i: usize| air.get(i) == air.get(i - 1);
    let mut i = 1;
    let mut shift = 0u8;
    let mut seen = 0;
    while i < n {
        shift = shift << 1 | u8::from(bit(i));
        seen += 1;
        i += 1;
        if seen >= 8 && shift == FLAG {
            break;
        }
    }
    if seen < 8 || shift != FLAG {
        return Err(Stage::NoStartFlag);
    }
    let mut frame = Frame {
        bytes: [0; BUFFER_BYTES],
        len: 0,
        start_bit: i as u16,
        stuffed: 0,
        end_flag: false,
    };
    let mut bits = 0usize;
    let mut ones = 0u8;
    while i < n {
        let b = bit(i);
        i += 1;
        if ones == 5 {
            ones = 0;
            if !b {
                frame.stuffed = frame.stuffed.saturating_add(1);
                continue;
            }
            // A sixth 1 followed by a 0 is a flag, and a seventh 1 aborts the frame.
            // A capture that ends after the sixth 1 is taken as ending on a flag.
            if i < n && bit(i) {
                return Err(Stage::Abort { bits: bits as u16 });
            }
            i += 1;
            // The 0 and five 1s collected before the sixth 1 belong to the flag
            bits = bits.saturating_sub(FLAG_PREFIX_BITS);
            if bits == 0 {
                // Back-to-back flags, so a frame starts after this flag
                frame.bytes = [0; BUFFER_BYTES];
                frame.stuffed = 0;
                frame.start_bit = i as u16;
                continue;
            }
            frame.end_flag = true;
            break;
        }
        if bits >= MAX_FRAME_BYTES * 8 + FLAG_PREFIX_BITS {
            return Err(Stage::Length { bits: bits as u16 });
        }
        if b {
            frame.bytes[bits / 8] |= 1 << (bits % 8);
            ones += 1;
        } else {
            ones = 0;
        }
        bits += 1;
    }
    if !frame.end_flag {
        if bits < SHORT_FRAME_BITS || fcs_register(&frame.bytes[..SHORT_FRAME_BITS / 8]) != FCS_RESIDUE {
            return Err(Stage::NoEndFlag { bits: bits as u16 });
        }
        bits = SHORT_FRAME_BITS;
    } else if bits % 8 != 0 || bits < 24 {
        return Err(Stage::Length { bits: bits as u16 });
    } else if fcs_register(&frame.bytes[..bits / 8]) != FCS_RESIDUE {
        return Err(Stage::Fcs { bits: bits as u16 });
    }
    frame.len = bits / 8 - 2;
    frame.bytes[frame.len..].fill(0);
    Ok(frame)
}

impl Frame {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    pub fn bit_len(&self) -> usize {
        self.len * 8
    }

    /// Unsigned field of `width` bits (at most 32) at bit `start`, MSB first. Bits past the message read as 0
    pub fn field(&self, start: usize, width: usize) -> u32 {
        (start..start + width.min(32)).fold(0, |acc, i| {
            let bit = self.bytes.get(i / 8).map_or(0, |b| b >> (7 - i % 8) & 1);
            acc << 1 | u32::from(bit)
        })
    }

    /// Two's complement field of `width` bits (1 to 32) at bit `start`
    pub fn signed(&self, start: usize, width: usize) -> i32 {
        let width = width.max(1).min(32);
        let shift = 32 - width as u32;
        ((self.field(start, width) << shift) as i32) >> shift
    }

    pub fn message_type(&self) -> u8 {
        self.field(0, 6) as u8
    }

    pub fn mmsi(&self) -> u32 {
        self.field(8, 30)
    }

    /// Message fields for types 1, 2, 3, 4, 11 and 18, `None` for other types or a frame under 168 bits
    pub fn message(&self) -> Option<Message> {
        if self.bit_len() < 168 {
            return None;
        }
        let kind = self.message_type();
        let position = |lon_at: usize, lat_at: usize| {
            let lon = self.signed(lon_at, 28);
            let lat = self.signed(lat_at, 27);
            (lon != LON_NA && lat != LAT_NA).then_some((lat, lon))
        };
        let optional = |value: u32, na: u32| (value != na).then_some(value as u16);
        match kind {
            4 | 11 => Some(Message::BaseStation(BaseStation {
                message_type: kind,
                mmsi: self.mmsi(),
                year: self.field(38, 14) as u16,
                month: self.field(52, 4) as u8,
                day: self.field(56, 5) as u8,
                hour: self.field(61, 5) as u8,
                minute: self.field(66, 6) as u8,
                second: self.field(72, 6) as u8,
                position: position(79, 107),
                epfd: self.field(134, 4) as u8,
                raim: self.field(148, 1) != 0,
                sync_state: self.field(149, 2) as u8,
                slot_timeout: self.field(151, 3) as u8,
                sub_message: self.field(154, 14) as u16,
            })),
            1..=3 => Some(Message::Position(Position {
                message_type: kind,
                mmsi: self.mmsi(),
                position: position(61, 89),
                speed: optional(self.field(50, 10), 1023),
                course: optional(self.field(116, 12), 3600),
                heading: optional(self.field(128, 9), 511),
                second: self.field(137, 6) as u8,
            })),
            18 => Some(Message::Position(Position {
                message_type: kind,
                mmsi: self.mmsi(),
                position: position(57, 85),
                speed: optional(self.field(46, 10), 1023),
                course: optional(self.field(112, 12), 3600),
                heading: optional(self.field(124, 9), 511),
                second: self.field(133, 6) as u8,
            })),
            _ => None,
        }
    }
}

pub enum Message {
    BaseStation(BaseStation),
    Position(Position),
}

/// Base station report (message 4) or UTC and date response (message 11)
pub struct BaseStation {
    pub message_type: u8,
    pub mmsi: u32,
    /// UTC year, 0 when not available
    pub year: u16,
    /// UTC month, 0 when not available
    pub month: u8,
    /// UTC day, 0 when not available
    pub day: u8,
    /// UTC hour, 24 when not available
    pub hour: u8,
    /// UTC minute, 60 when not available
    pub minute: u8,
    /// UTC second, 60 when not available
    pub second: u8,
    /// Latitude and longitude in 1/10000 minute
    pub position: Option<(i32, i32)>,
    /// Electronic position fixing device type, 7 for surveyed and 15 for an internal GNSS
    pub epfd: u8,
    pub raim: bool,
    /// SOTDMA sync state: 0 UTC direct, 1 UTC indirect, 2 synchronised to a base station, 3 to another station
    pub sync_state: u8,
    /// SOTDMA slot timeout, which selects the meaning of `sub_message`
    pub slot_timeout: u8,
    pub sub_message: u16,
}

impl BaseStation {
    /// UTC time in Unix seconds, `None` when a field holds its not-available value or the date does not exist
    pub fn unix(&self) -> Option<i64> {
        if !(1..=9999).contains(&self.year) || self.hour > 23 || self.minute > 59 || self.second > 59 {
            return None;
        }
        let (y, m, d) = (i32::from(self.year), u32::from(self.month), u32::from(self.day));
        if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
            return None;
        }
        let days = days_from_civil(y, m, d);
        if civil_from_days(days) != (y, m, d) {
            return None;
        }
        Some(days * 86_400 + i64::from(self.hour) * 3_600 + i64::from(self.minute) * 60 + i64::from(self.second))
    }

    /// Slot number of this transmission in the UTC minute, sent in the sub message for slot timeouts 2, 4 and 6
    pub fn slot(&self) -> Option<u16> {
        (matches!(self.slot_timeout, 2 | 4 | 6) && u32::from(self.sub_message) < SLOTS_PER_MINUTE)
            .then_some(self.sub_message)
    }
}

/// Position report: class A (messages 1 to 3) or class B (message 18)
pub struct Position {
    pub message_type: u8,
    pub mmsi: u32,
    /// Latitude and longitude in 1/10000 minute
    pub position: Option<(i32, i32)>,
    /// Speed over ground in 0.1 knot
    pub speed: Option<u16>,
    /// Course over ground in 0.1°
    pub course: Option<u16>,
    /// True heading in degrees
    pub heading: Option<u16>,
    /// UTC second of the position fix, 60 and above when not available
    pub second: u8,
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::vec::Vec;

    use super::*;

    /// CRC-16/X-25 FCS of `data` as sent after it, low byte first
    fn fcs(data: &[u8]) -> [u8; 2] {
        let crc = !fcs_register(data);
        crc.to_le_bytes()
    }

    /// Air bits of the training sequence, start flag, `body` sent LSB first per byte with bit stuffing, and end flag.
    /// The bits are NRZI coded and packed MSB first.
    fn on_air(body: &[u8], abort: bool) -> Vec<u8> {
        let mut bits: Vec<bool> = (0..24).map(|k| k % 2 == 1).collect();
        let flag = [false, true, true, true, true, true, true, false];
        bits.extend(flag);
        if abort {
            bits.extend([true; 7]);
        } else {
            let mut ones = 0;
            for byte in body {
                for k in 0..8 {
                    let b = byte >> k & 1 != 0;
                    bits.push(b);
                    ones = if b { ones + 1 } else { 0 };
                    if ones == 5 {
                        bits.push(false);
                        ones = 0;
                    }
                }
            }
            bits.extend(flag);
        }
        bits.extend([false; 16]);
        // NRZI from level 0: a 0 changes the level and a 1 keeps it
        let mut level = false;
        let mut air = Vec::from([level]);
        for b in bits {
            level ^= !b;
            air.push(level);
        }
        air.chunks(8)
            .map(|chunk| {
                chunk
                    .iter()
                    .enumerate()
                    .fold(0u8, |acc, (k, &b)| acc | u8::from(b) << (7 - k))
            })
            .collect()
    }

    /// Message 1 from the gpsd AIVDM documentation, `!AIVDM,1,1,,B,177KQJ5000G?tO`K>RA1wUbN0TKH,0*5C`.
    /// It decodes to MMSI 477553000 at 47.582833 N 122.345832 W, speed 0 and heading 181.
    /// The second capture is the same start followed by seven 1s, an HDLC abort.
    #[test]
    fn known_message_and_abort() {
        let mut logical = Vec::new();
        let (mut acc, mut n) = (0u32, 0);
        for c in "177KQJ5000G?tO`K>RA1wUbN0TKH".bytes() {
            let v = c - 48;
            acc = acc << 6 | u32::from(if v > 40 { v - 8 } else { v });
            n += 6;
            while n >= 8 {
                n -= 8;
                logical.push((acc >> n) as u8);
            }
        }
        let mut body = logical.clone();
        body.extend(fcs(&logical));
        let raw = on_air(&body, false);
        let air = AirBits {
            sync: 0,
            sync_bits: 0,
            raw: &raw,
            lsb_first: false,
        };
        let frame = decode(&air).ok().expect("valid frame");
        assert_eq!(frame.bytes(), &logical[..]);
        assert_eq!(frame.message_type(), 1);
        assert_eq!(frame.mmsi(), 477_553_000);
        let Some(Message::Position(position)) = frame.message() else {
            panic!("position report");
        };
        let (lat, lon) = position.position.expect("position");
        assert!((lat - 28_549_700).abs() <= 1, "latitude {lat}");
        assert!((lon + 73_407_499).abs() <= 1, "longitude {lon}");
        assert_eq!(position.speed, Some(0));
        assert_eq!(position.heading, Some(181));

        let raw = on_air(&[], true);
        let air = AirBits {
            sync: 0,
            sync_bits: 0,
            raw: &raw,
            lsb_first: false,
        };
        assert!(matches!(decode(&air), Err(Stage::Abort { .. })));
    }
}
