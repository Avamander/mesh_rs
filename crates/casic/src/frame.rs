//! CASIC frame codec: `BA CE | len:u16 | class | id | payload | checksum:u32`, all little-endian.
//!
//! Length is a multiple of 4, and the checksum is a 32-bit word sum seeded with the header.

use crate::Error;

/// Frame header, fixed
pub const SYNC: [u8; 2] = [0xBA, 0xCE];
/// Sync (2) + length (2) + class (1) + id (1)
pub const HEADER_LEN: usize = 6;
pub const CHECKSUM_LEN: usize = 4;
/// Longest payload assembled: `NAV-GPSINFO`'s `8 + 12 * 32` for a full constellation
pub const MAX_PAYLOAD: usize = 392;
/// A whole frame at [`MAX_PAYLOAD`]
pub const MAX_FRAME: usize = HEADER_LEN + MAX_PAYLOAD + CHECKSUM_LEN;

/// Checksum over a frame's header and payload, wrapping addition seeded with the packed header
#[must_use]
pub fn checksum(class: u8, id: u8, payload: &[u8]) -> u32 {
    let mut sum = (u32::from(id) << 24)
        .wrapping_add(u32::from(class) << 16)
        .wrapping_add(payload.len() as u32);
    for word in payload.as_chunks::<4>().0 {
        sum = sum.wrapping_add(u32::from_le_bytes(*word));
    }
    sum
}

/// One decoded frame, borrowing the parser's buffer
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    pub class: u8,
    pub id: u8,
    pub payload: &'a [u8],
}

/// Serialize a frame into `out`, returning the number of bytes written.
/// The payload must be a
/// multiple of 4 bytes and at most [`MAX_PAYLOAD`], otherwise [`Error::BadLength`] is returned.
pub fn encode(class: u8, id: u8, payload: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    if !payload.len().is_multiple_of(4) || payload.len() > MAX_PAYLOAD {
        return Err(Error::BadLength);
    }
    let len = (payload.len() as u16).to_le_bytes();
    nmea::frame(
        &SYNC,
        HEADER_LEN - SYNC.len(),
        payload,
        CHECKSUM_LEN,
        out,
        |head| {
            head[0..2].copy_from_slice(&len);
            head[2] = class;
            head[3] = id;
        },
        |ck| ck.copy_from_slice(&checksum(class, id, payload).to_le_bytes()),
    )
    .ok_or(Error::BufferTooSmall)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// Hunting for the first sync byte
    Sync0,
    Sync1,
    /// Collecting len/class/id, then the payload and checksum
    Header,
    Body,
}

/// Byte-fed frame parser over a fixed buffer
pub struct Parser {
    buf: [u8; MAX_FRAME],
    /// Bytes held in `buf`, including the sync pair
    n: usize,
    state: State,
    /// Payload length from the header, once known
    payload_len: usize,
}

impl Default for Parser {
    fn default() -> Parser {
        Parser::new()
    }
}

impl Parser {
    #[must_use]
    pub fn new() -> Parser {
        Parser {
            buf: [0; MAX_FRAME],
            n: 0,
            state: State::Sync0,
            payload_len: 0,
        }
    }

    fn reset(&mut self) {
        self.n = 0;
        self.state = State::Sync0;
        self.payload_len = 0;
    }

    /// True from a frame's first sync byte until the frame ends or the parser resynchronizes
    #[must_use]
    pub fn in_frame(&self) -> bool {
        self.state != State::Sync0
    }

    /// True after a first sync byte that the second sync byte has not followed yet
    #[must_use]
    pub fn awaiting_sync(&self) -> bool {
        self.state == State::Sync1
    }

    /// Feed one byte. Returns the frame that ends at this byte, if one does and its checksum holds.
    ///
    /// A frame whose checksum or length is corrupt is dropped and the parser resynchronizes.
    pub fn push(&mut self, byte: u8) -> Option<Frame<'_>> {
        match self.state {
            State::Sync0 => {
                if byte == SYNC[0] {
                    self.buf[0] = byte;
                    self.n = 1;
                    self.state = State::Sync1;
                }
            }
            State::Sync1 => {
                if byte == SYNC[1] {
                    self.buf[1] = byte;
                    self.n = 2;
                    self.state = State::Header;
                } else if byte == SYNC[0] {
                    // `BA BA CE ...`: the second byte starts the real frame
                    self.n = 1;
                } else {
                    self.reset();
                }
            }
            State::Header => {
                self.buf[self.n] = byte;
                self.n += 1;
                if self.n == HEADER_LEN {
                    let len = u16::from_le_bytes([self.buf[2], self.buf[3]]) as usize;
                    // Rescan swallowed bytes on invalid length (false sync pair)
                    if !len.is_multiple_of(4) || len > MAX_PAYLOAD {
                        let stale = [self.buf[2], self.buf[3], self.buf[4], self.buf[5]];
                        self.reset();
                        for b in stale {
                            let _ = self.push(b);
                        }
                        return None;
                    }
                    self.payload_len = len;
                    self.state = State::Body;
                }
            }
            State::Body => {
                self.buf[self.n] = byte;
                self.n += 1;
                if self.n == HEADER_LEN + self.payload_len + CHECKSUM_LEN {
                    let end = HEADER_LEN + self.payload_len;
                    let class = self.buf[4];
                    let id = self.buf[5];
                    let want = checksum(class, id, &self.buf[HEADER_LEN..end]);
                    let got =
                        u32::from_le_bytes([self.buf[end], self.buf[end + 1], self.buf[end + 2], self.buf[end + 3]]);
                    let len = self.payload_len;
                    self.reset();
                    if want == got {
                        return Some(Frame {
                            class,
                            id,
                            payload: &self.buf[HEADER_LEN..HEADER_LEN + len],
                        });
                    }
                }
            }
        }
        None
    }

    /// Feed a slice, calling `on_frame` for each complete frame in it
    pub fn feed(&mut self, bytes: &[u8], mut on_frame: impl FnMut(Frame<'_>)) {
        for &b in bytes {
            if let Some(frame) = self.push(b) {
                on_frame(frame);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The worked example in the L76K spec: CFG-RST clearing the battery-backed RAM
    const CFG_RST: &[u8] = &[
        0xBA, 0xCE, 0x04, 0x00, 0x06, 0x02, 0xFF, 0x01, 0x00, 0x00, 0x03, 0x02, 0x06, 0x02,
    ];
    /// The worked example for CFG-MSG: set the GGA sentence to output every fix
    const CFG_MSG: &[u8] = &[
        0xBA, 0xCE, 0x04, 0x00, 0x06, 0x01, 0x4E, 0x00, 0x01, 0x00, 0x52, 0x00, 0x07, 0x01,
    ];
    /// The worked example for a poll: CFG-MSG with an empty payload
    const CFG_MSG_POLL: &[u8] = &[0xBA, 0xCE, 0x00, 0x00, 0x06, 0x01, 0x00, 0x00, 0x06, 0x01];
    /// The worked example for the ACK of that CFG-MSG
    const ACK_ACK: &[u8] = &[
        0xBA, 0xCE, 0x04, 0x00, 0x05, 0x01, 0x06, 0x01, 0x00, 0x00, 0x0A, 0x01, 0x05, 0x01,
    ];
    fn encoded(class: u8, id: u8, payload: &[u8]) -> ([u8; MAX_FRAME], usize) {
        let mut out = [0u8; MAX_FRAME];
        let n = encode(class, id, payload, &mut out).expect("encode");
        (out, n)
    }

    #[test]
    fn encode_datasheet_examples() {
        for (class, id, payload, want) in [
            (0x06u8, 0x02u8, &[0xFF, 0x01, 0x00, 0x00][..], CFG_RST),
            (0x06, 0x01, &[0x4E, 0x00, 0x01, 0x00][..], CFG_MSG),
            (0x06, 0x01, &[][..], CFG_MSG_POLL),
            (0x05, 0x01, &[0x06, 0x01, 0x00, 0x00][..], ACK_ACK),
        ] {
            let (out, n) = encoded(class, id, payload);
            assert_eq!(&out[..n], want, "class {class:#04x} id {id:#04x}");
        }
    }

    #[test]
    fn parse_datasheet_examples() {
        // An empty payload is what makes CFG-MSG a poll.
        // Columns are input bytes, expected (class, id), expected payload.
        type Case<'a> = (&'a [u8], (u8, u8), &'a [u8]);
        let cases: [Case; 2] = [
            (CFG_RST, (0x06, 0x02), &[0xFF, 0x01, 0x00, 0x00]),
            (CFG_MSG_POLL, (0x06, 0x01), &[]),
        ];
        for (bytes, class_id, payload) in cases {
            let mut p = Parser::new();
            let mut seen = 0;
            p.feed(bytes, |f| {
                seen += 1;
                assert_eq!((f.class, f.id), class_id);
                assert_eq!(f.payload, payload);
            });
            assert_eq!(seen, 1, "class {:#04x}", class_id.0);
        }
    }

    #[test]
    fn frame_between_nmea_lines() {
        let mut stream = alloc_stream(b"$GNRMC,,V,,,,,,,,,,N*4D\r\n");
        stream.extend_from_slice(CFG_MSG);
        stream.extend_from_slice(b"$GPTXT,01,01,02,MA=CASIC*27\r\n");
        let mut p = Parser::new();
        let mut seen = 0;
        p.feed(&stream, |f| {
            seen += 1;
            assert_eq!((f.class, f.id), (0x06, 0x01));
        });
        assert_eq!(seen, 1, "Exactly one binary frame found, text ignored");
    }

    #[test]
    fn corrupt_checksum_dropped() {
        let mut bad = CFG_MSG.to_vec();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        bad.extend_from_slice(CFG_RST);

        let mut p = Parser::new();
        let mut classes = alloc::vec::Vec::new();
        p.feed(&bad, |f| classes.push((f.class, f.id)));
        assert_eq!(classes, [(0x06, 0x02)], "Corrupt dropped, parser resynchronizes");
    }

    /// Bytes consumed by a false sync pair are rescanned
    #[test]
    fn false_sync_keeps_next_frame() {
        let mut stream = alloc::vec![0xBA, 0xCE, 0xFF, 0xFF];
        stream.extend_from_slice(CFG_RST);

        let mut p = Parser::new();
        let mut seen = alloc::vec::Vec::new();
        p.feed(&stream, |f| seen.push((f.class, f.id)));
        assert_eq!(seen, [(0x06, 0x02)], "Real frame kept after false sync");
    }

    /// `BA BA CE ...`: second 0xBA starts the frame
    #[test]
    fn repeated_sync_byte() {
        let mut stream = alloc::vec![0xBA];
        stream.extend_from_slice(CFG_RST);

        let mut p = Parser::new();
        let mut seen = 0;
        p.feed(&stream, |f| {
            seen += 1;
            assert_eq!(f.id, 0x02);
        });
        assert_eq!(seen, 1);
    }

    #[test]
    fn encode_rejects_invalid() {
        // Payloads are whole words, and not fitting is reported rather than truncated
        let mut out = [0u8; MAX_FRAME];
        assert!(matches!(
            encode(0x06, 0x01, &[1, 2, 3], &mut out),
            Err(Error::BadLength)
        ));
        assert!(matches!(
            encode(0x06, 0x01, &[1, 2, 3, 4], &mut [0u8; 4]),
            Err(Error::BufferTooSmall)
        ));
    }

    extern crate alloc;
    fn alloc_stream(head: &[u8]) -> alloc::vec::Vec<u8> {
        head.to_vec()
    }
}
