//! WebSocket server codec (RFC 6455) for the companion byte stream.
//!
//! Binary messages contain the byte stream of [`framing`](super::framing) including its headers, so a companion frame
//! may span several messages.
//! The parsers accept one byte at a time and store all parser state, without transport or HAL dependencies.

/// Length of a `Sec-WebSocket-Key` value in bytes
pub const KEY_LEN: usize = 24;

/// Largest control frame payload in bytes (RFC 6455 section 5.5)
pub const CONTROL_MAX: usize = 125;

/// Largest frame header length in bytes returned by [`header`]
pub const HEADER_MAX: usize = 4;

// Frame opcodes (RFC 6455 section 5.2)
const OP_CONTINUATION: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
pub const OP_BINARY: u8 = 0x2;
pub const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
pub const OP_PONG: u8 = 0xA;

// Close status codes (RFC 6455 section 7.4.1)
pub const CLOSE_NORMAL: u16 = 1000;
pub const CLOSE_PROTOCOL_ERROR: u16 = 1002;
pub const CLOSE_UNSUPPORTED_DATA: u16 = 1003;
pub const CLOSE_INVALID_PAYLOAD: u16 = 1007;

/// Upgrade response up to the `Sec-WebSocket-Accept` value, which an empty line follows
pub const SWITCHING_PROTOCOLS: &[u8] =
    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ";

/// Response to [`Refusal::Invalid`], up to the end of its last header line
pub const BAD_REQUEST: &[u8] = b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0";

/// Response to [`Refusal::Origin`], up to the end of its last header line
pub const FORBIDDEN: &[u8] = b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0";

/// Stored length of a request header line in bytes, after which the rest of the line is skipped
const LINE_MAX: usize = 128;

/// Maximum length in bytes of the request header, including the request line
const REQUEST_MAX: usize = 8192;

/// Reason for rejecting an upgrade request
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The request is not a WebSocket upgrade, its request line exceeds 128 bytes, or its header exceeds 8192 bytes
    Invalid,
    /// The request specifies an origin outside the allowed list, or contains more than one `Origin` header
    Origin,
}

/// State of an upgrade request after one more byte
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Upgrade {
    /// The request header is incomplete
    Pending,
    /// The request header is complete and valid, with the `Sec-WebSocket-Key` value
    Accepted([u8; KEY_LEN]),
    Refused(Refusal),
}

/// Parser of one upgrade request.
/// A request without an `Origin` header is accepted, since only browsers send the header.
pub struct Handshake {
    origins: &'static [&'static str],
    /// Current line without its line ending, truncated to [`LINE_MAX`] bytes
    line: heapless::Vec<u8, LINE_MAX>,
    truncated: bool,
    /// Whether the last byte was a CR, which only an LF may follow
    after_cr: bool,
    /// Received bytes of the request header
    total: usize,
    has_request_line: bool,
    has_host: bool,
    has_origin: bool,
    has_upgrade: bool,
    has_connection: bool,
    has_version: bool,
    key: Option<[u8; KEY_LEN]>,
}

impl Handshake {
    /// Parser that admits browser requests from `origins` only.
    /// Each origin is compared whole, as `scheme://host` with a port only where it is not the default of the scheme.
    #[must_use]
    pub const fn new(origins: &'static [&'static str]) -> Self {
        Handshake {
            origins,
            line: heapless::Vec::new(),
            truncated: false,
            after_cr: false,
            total: 0,
            has_request_line: false,
            has_host: false,
            has_origin: false,
            has_upgrade: false,
            has_connection: false,
            has_version: false,
            key: None,
        }
    }

    /// Parse the next byte of the request.
    /// After [`Upgrade::Accepted`] or [`Upgrade::Refused`] the parser must not be fed again.
    pub fn feed(&mut self, byte: u8) -> Upgrade {
        self.total += 1;
        if self.total > REQUEST_MAX {
            return Upgrade::Refused(Refusal::Invalid);
        }
        // A CR without an LF is invalid (RFC 9112 section 2.2)
        if core::mem::replace(&mut self.after_cr, byte == b'\r') && byte != b'\n' {
            return Upgrade::Refused(Refusal::Invalid);
        }
        match byte {
            b'\n' => {}
            b'\r' => return Upgrade::Pending,
            _ => {
                self.truncated |= self.line.push(byte).is_err();
                return Upgrade::Pending;
            }
        }
        let state = self.end_line();
        if state == Upgrade::Pending {
            self.line.clear();
            self.truncated = false;
        }
        state
    }

    /// `Origin` header line that caused [`Refusal::Origin`], truncated to 128 bytes
    #[must_use]
    pub fn refused_line(&self) -> &[u8] {
        &self.line
    }

    fn end_line(&mut self) -> Upgrade {
        let line = self.line.as_slice();
        if !self.has_request_line {
            let valid_target = !self.truncated
                && line
                    .strip_prefix(b"GET ")
                    .and_then(|rest| rest.strip_suffix(b" HTTP/1.1"))
                    .is_some_and(|target| !target.is_empty() && !target.contains(&b' '));
            if !valid_target {
                return Upgrade::Refused(Refusal::Invalid);
            }
            self.has_request_line = true;
            return Upgrade::Pending;
        }
        if line.is_empty() {
            return match self.key {
                Some(key) if self.has_host && self.has_upgrade && self.has_connection && self.has_version => {
                    Upgrade::Accepted(key)
                }
                _ => Upgrade::Refused(Refusal::Invalid),
            };
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return Upgrade::Refused(Refusal::Invalid);
        };
        let (name, rest) = line.split_at(colon);
        let value = rest.get(1..).unwrap_or_default().trim_ascii();
        // Reject an empty name and a space before the colon (RFC 9112 section 5.1), so ` Origin :` is not skipped as
        // another header.
        if name.is_empty() || name.iter().any(u8::is_ascii_whitespace) {
            return Upgrade::Refused(Refusal::Invalid);
        }
        if name.eq_ignore_ascii_case(b"host") {
            // A second Host header is invalid (RFC 9112 section 3.2)
            if self.has_host || value.is_empty() {
                return Upgrade::Refused(Refusal::Invalid);
            }
            self.has_host = true;
        } else if name.eq_ignore_ascii_case(b"origin") {
            let allowed = self.origins.iter().any(|origin| origin.as_bytes() == value);
            if self.has_origin || self.truncated || !allowed {
                return Upgrade::Refused(Refusal::Origin);
            }
            self.has_origin = true;
        } else if name.eq_ignore_ascii_case(b"upgrade") {
            self.has_upgrade |= has_token(value, b"websocket");
        } else if name.eq_ignore_ascii_case(b"connection") {
            self.has_connection |= has_token(value, b"upgrade");
        } else if name.eq_ignore_ascii_case(b"sec-websocket-version") {
            if self.has_version || self.truncated || value != b"13" {
                return Upgrade::Refused(Refusal::Invalid);
            }
            self.has_version = true;
        } else if name.eq_ignore_ascii_case(b"sec-websocket-key") {
            let Ok(key) = value.try_into() else {
                return Upgrade::Refused(Refusal::Invalid);
            };
            if self.key.is_some() || self.truncated || !is_nonce(&key) {
                return Upgrade::Refused(Refusal::Invalid);
            }
            self.key = Some(key);
        }
        Upgrade::Pending
    }
}

/// Whether the comma-separated list `value` contains `token`, ignoring case
fn has_token(value: &[u8], token: &[u8]) -> bool {
    value
        .split(|&b| b == b',')
        .any(|part| part.trim_ascii().eq_ignore_ascii_case(token))
}

/// Whether `key` is the base64 form of 16 bytes: 22 characters and two padding characters
fn is_nonce(key: &[u8; KEY_LEN]) -> bool {
    key.strip_suffix(b"==").is_some_and(|digits| {
        digits
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    })
}

/// Status code of the reply to a close frame with `payload`: 1000, or the code of the violation in it.
/// A payload is empty, or a 2-byte status code and a UTF-8 reason (RFC 6455 section 5.5.1).
fn close_reply(payload: &[u8]) -> u16 {
    let Some((code, reason)) = payload.split_first_chunk() else {
        return if payload.is_empty() {
            CLOSE_NORMAL
        } else {
            CLOSE_PROTOCOL_ERROR
        };
    };
    // Codes 1004 to 1006 and 1015 are not sent in a frame, and 1016 to 2999 are unassigned (RFC 6455 section 7.4)
    if !matches!(u16::from_be_bytes(*code), 1000..=1003 | 1007..=1014 | 3000..=4999) {
        return CLOSE_PROTOCOL_ERROR;
    }
    if core::str::from_utf8(reason).is_err() {
        return CLOSE_INVALID_PAYLOAD;
    }
    CLOSE_NORMAL
}

/// Result of decoding one received byte
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decoded {
    /// The byte belongs to a header, a mask or an incomplete control frame
    Pending,
    /// Unmasked byte of a binary message
    Data(u8),
    /// A ping is complete, and a pong must return the payload in [`Decoder::control`]
    Ping,
    /// Close status code: 1000 after a valid close frame, or the code of a protocol violation
    Close(u16),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Opcode,
    Length,
    /// Extended length, with `left` bytes remaining and `min` as the smallest length that the form encodes
    ExtendedLength {
        left: u8,
        min: u32,
    },
    /// Masking key, with the number of its bytes received
    Mask(u8),
    Payload,
}

/// Decoder of the frames sent by one client
pub struct Decoder {
    state: State,
    /// Opcode of the current frame
    opcode: u8,
    /// Whether a fragmented binary message is in progress
    fragmented: bool,
    /// Payload bytes of the current frame not yet received
    remaining: u64,
    mask: [u8; 4],
    /// Index of the next byte in `mask`
    mask_at: u8,
    control: heapless::Vec<u8, CONTROL_MAX>,
}

impl Default for Decoder {
    fn default() -> Self {
        Decoder::new()
    }
}

impl Decoder {
    #[must_use]
    pub const fn new() -> Self {
        Decoder {
            state: State::Opcode,
            opcode: 0,
            fragmented: false,
            remaining: 0,
            mask: [0; 4],
            mask_at: 0,
            control: heapless::Vec::new(),
        }
    }

    /// Payload of the last control frame, valid until the next byte is fed
    #[must_use]
    pub fn control(&self) -> &[u8] {
        &self.control
    }

    /// Decode the next received byte.
    /// After [`Decoded::Close`] the decoder must not be fed again.
    pub fn feed(&mut self, byte: u8) -> Decoded {
        match self.state {
            State::Opcode => self.start(byte),
            State::Length => {
                // Frames from a client are masked (RFC 6455 section 5.1)
                if byte & 0x80 == 0 {
                    return Decoded::Close(CLOSE_PROTOCOL_ERROR);
                }
                let len = byte & 0x7F;
                if self.is_control() && usize::from(len) > CONTROL_MAX {
                    return Decoded::Close(CLOSE_PROTOCOL_ERROR);
                }
                self.remaining = 0;
                self.state = match len {
                    126 => State::ExtendedLength { left: 2, min: 126 },
                    127 => State::ExtendedLength { left: 8, min: 0x1_0000 },
                    _ => {
                        self.remaining = u64::from(len);
                        State::Mask(0)
                    }
                };
                Decoded::Pending
            }
            State::ExtendedLength { left, min } => {
                // The top bit of a 64-bit length is zero (RFC 6455 section 5.2)
                if left == 8 && byte & 0x80 != 0 {
                    return Decoded::Close(CLOSE_PROTOCOL_ERROR);
                }
                self.remaining = (self.remaining << 8) | u64::from(byte);
                if left > 1 {
                    self.state = State::ExtendedLength { left: left - 1, min };
                    return Decoded::Pending;
                }
                // A length is sent in its shortest form (RFC 6455 section 5.2)
                if self.remaining < u64::from(min) {
                    return Decoded::Close(CLOSE_PROTOCOL_ERROR);
                }
                self.state = State::Mask(0);
                Decoded::Pending
            }
            State::Mask(at) => {
                if let Some(slot) = self.mask.get_mut(usize::from(at)) {
                    *slot = byte;
                }
                if at < 3 {
                    self.state = State::Mask(at + 1);
                    return Decoded::Pending;
                }
                self.mask_at = 0;
                if self.remaining == 0 {
                    return self.finish();
                }
                self.state = State::Payload;
                Decoded::Pending
            }
            State::Payload => {
                let data = byte ^ self.mask.get(usize::from(self.mask_at)).copied().unwrap_or_default();
                self.mask_at = (self.mask_at + 1) % 4;
                self.remaining -= 1;
                if self.is_control() {
                    // `Length` limits a control frame to the capacity
                    let _ = self.control.push(data);
                    if self.remaining == 0 {
                        return self.finish();
                    }
                    return Decoded::Pending;
                }
                if self.remaining == 0 {
                    self.state = State::Opcode;
                }
                Decoded::Data(data)
            }
        }
    }

    /// Validate the first byte of a frame: the final-fragment bit, three reserved bits and the opcode
    fn start(&mut self, byte: u8) -> Decoded {
        let last = byte & 0x80 != 0;
        self.opcode = byte & 0x0F;
        let valid = byte & 0x70 == 0
            && match self.opcode {
                OP_CONTINUATION => self.fragmented,
                OP_BINARY | OP_TEXT => !self.fragmented,
                OP_CLOSE | OP_PING | OP_PONG => last,
                _ => false,
            };
        if !valid {
            return Decoded::Close(CLOSE_PROTOCOL_ERROR);
        }
        if self.opcode == OP_TEXT {
            return Decoded::Close(CLOSE_UNSUPPORTED_DATA);
        }
        // A control frame may arrive between the fragments of a message
        if self.is_control() {
            self.control.clear();
        } else {
            self.fragmented = !last;
        }
        self.state = State::Length;
        Decoded::Pending
    }

    /// End a control frame or an empty data frame
    fn finish(&mut self) -> Decoded {
        self.state = State::Opcode;
        match self.opcode {
            OP_PING => Decoded::Ping,
            OP_CLOSE => Decoded::Close(close_reply(&self.control)),
            _ => Decoded::Pending,
        }
    }

    fn is_control(&self) -> bool {
        self.opcode & 0x08 != 0
    }
}

/// Header of an unfragmented and unmasked frame with `opcode` and a payload of `len` bytes
#[must_use]
pub fn header(opcode: u8, len: u16) -> heapless::Vec<u8, HEADER_MAX> {
    let mut out = heapless::Vec::new();
    let [high, low] = len.to_be_bytes();
    // The capacity is the longer of the two headers, so neither push nor extend can fail
    let _ = out.push(0x80 | opcode);
    if usize::from(len) <= CONTROL_MAX {
        let _ = out.push(low);
    } else {
        let _ = out.extend_from_slice(&[126, high, low]);
    }
    out
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec::Vec;

    use super::*;

    const ORIGINS: &[&str] = &["https://kn0.app"];
    const START: &str = "GET / HTTP/1.1\r\nHost: 192.0.2.1:5000\r\n";
    const UPGRADE: &str = "Upgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n";
    const VERSION: &str = "Sec-WebSocket-Version: 13\r\n";
    const KEY: &str = "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";

    /// Result of the first byte that completes or rejects `request`
    fn handshake(request: &str) -> Upgrade {
        let mut handshake = Handshake::new(ORIGINS);
        request
            .bytes()
            .map(|byte| handshake.feed(byte))
            .find(|state| *state != Upgrade::Pending)
            .unwrap_or(Upgrade::Pending)
    }

    /// Client frame from its first byte, second byte without the mask bit, extended length and payload
    fn frame(first: u8, len: u8, extended: &[u8], payload: &[u8]) -> Vec<u8> {
        const MASK: [u8; 4] = [0x11, 0x22, 0x33, 0x44];
        let mut out = Vec::from([first, 0x80 | len]);
        out.extend_from_slice(extended);
        out.extend_from_slice(&MASK);
        out.extend(payload.iter().zip(MASK.iter().cycle()).map(|(byte, mask)| byte ^ mask));
        out
    }

    #[test]
    fn upgrade_requires_an_allowed_origin_and_unambiguous_headers() {
        const ACCEPTED: Upgrade = Upgrade::Accepted(*b"dGhlIHNhbXBsZSBub25jZQ==");
        const INVALID: Upgrade = Upgrade::Refused(Refusal::Invalid);
        const ORIGIN: Upgrade = Upgrade::Refused(Refusal::Origin);
        let valid = [START, UPGRADE, VERSION, KEY].concat();
        let with = |header: &str| [&valid, header, "\r\n\r\n"].concat();
        let spaces = " ".repeat(LINE_MAX);
        let truncated = |line: &str| [line.trim_end(), &spaces, "x\r\n"].concat();
        let cases = [
            ("no origin", [&valid, "\r\n"].concat(), ACCEPTED),
            ("allowed origin", with("Origin: https://kn0.app"), ACCEPTED),
            (
                "long unrelated header",
                with(&["Cookie: ", &"a".repeat(500)].concat()),
                ACCEPTED,
            ),
            ("null origin", with("Origin: null"), ORIGIN),
            ("other scheme", with("Origin: http://kn0.app"), ORIGIN),
            ("other port", with("Origin: https://kn0.app:8443"), ORIGIN),
            (
                "allowed origin as a prefix",
                with("Origin: https://kn0.app.example.com"),
                ORIGIN,
            ),
            ("truncated origin", with(&truncated("Origin: https://kn0.app")), ORIGIN),
            (
                "second origin",
                with("Origin: https://kn0.app\r\nOrigin: https://kn0.app"),
                ORIGIN,
            ),
            ("space before the colon", with("Origin : https://example.com"), INVALID),
            ("CR inside a line", with("Ori\rgin: https://example.com"), INVALID),
            ("second key", with(KEY.trim_end()), INVALID),
            ("second version", with(VERSION.trim_end()), INVALID),
            (
                "truncated key",
                [START, UPGRADE, VERSION, &truncated(KEY)].concat(),
                INVALID,
            ),
            (
                "truncated version",
                [START, UPGRADE, &truncated(VERSION), KEY].concat(),
                INVALID,
            ),
            ("no key", [START, UPGRADE, VERSION, "\r\n"].concat(), INVALID),
            ("no upgrade", [START, VERSION, KEY, "\r\n"].concat(), INVALID),
            (
                "long request line",
                ["GET /", &spaces, " HTTP/1.0\r\n"].concat(),
                INVALID,
            ),
            (
                "missing request target overlap",
                "GET HTTP/1.1\r\n".to_string(),
                INVALID,
            ),
            ("other method", "POST / HTTP/1.1\r\n".to_string(), INVALID),
            (
                "oversized header",
                [START, &"a: b\r\n".repeat(REQUEST_MAX / 6)].concat(),
                INVALID,
            ),
        ];
        for (name, request, expected) in cases {
            assert_eq!(handshake(&request), expected, "{name}");
        }
    }

    #[test]
    fn protocol_violations_close_with_their_status_code() {
        let fragment = frame(OP_BINARY, 1, &[], b"a");
        let after_fragment = |first: u8| [&fragment[..], &[first]].concat();
        let cases = [
            ("unmasked", Vec::from([0x82, 0x01]), CLOSE_PROTOCOL_ERROR),
            ("reserved bit", Vec::from([0xC2]), CLOSE_PROTOCOL_ERROR),
            ("text with a reserved bit", Vec::from([0xC1]), CLOSE_PROTOCOL_ERROR),
            ("unknown opcode", Vec::from([0x83]), CLOSE_PROTOCOL_ERROR),
            ("continuation of nothing", Vec::from([0x80]), CLOSE_PROTOCOL_ERROR),
            ("binary inside a message", after_fragment(0x82), CLOSE_PROTOCOL_ERROR),
            ("text inside a message", after_fragment(0x81), CLOSE_PROTOCOL_ERROR),
            ("fragmented ping", Vec::from([OP_PING]), CLOSE_PROTOCOL_ERROR),
            ("long ping", Vec::from([0x89, 0xFE]), CLOSE_PROTOCOL_ERROR),
            (
                "64-bit length with its top bit set",
                Vec::from([0x82, 0xFF, 0x80]),
                CLOSE_PROTOCOL_ERROR,
            ),
            ("1-byte close payload", frame(0x88, 1, &[], &[3]), CLOSE_PROTOCOL_ERROR),
            ("text", Vec::from([0x81]), CLOSE_UNSUPPORTED_DATA),
            ("empty close", frame(0x88, 0, &[], &[]), CLOSE_NORMAL),
            ("close with a status", frame(0x88, 2, &[], &[3, 0xE8]), CLOSE_NORMAL),
        ];
        for (name, bytes, expected) in cases {
            let mut decoder = Decoder::new();
            let closed = bytes
                .iter()
                .position(|&byte| decoder.feed(byte) == Decoded::Close(expected));
            assert_eq!(closed, Some(bytes.len() - 1), "{name}");
        }
    }

    #[test]
    fn ping_between_fragments_leaves_the_message_intact() {
        let long: Vec<u8> = (0..300u16).map(|n| n as u8).collect();
        let stream = [
            frame(OP_BINARY, 126, &300u16.to_be_bytes(), &long),
            frame(0x89, 2, &[], b"hi"),
            frame(OP_CONTINUATION, 0, &[], &[]),
            frame(0x80, 3, &[], b"end"),
            frame(0x82, 4, &[], b"next"),
        ]
        .concat();
        let mut decoder = Decoder::new();
        let (mut data, mut pings) = (Vec::new(), Vec::new());
        for byte in stream {
            match decoder.feed(byte) {
                Decoded::Pending => {}
                Decoded::Data(byte) => data.push(byte),
                Decoded::Ping => pings.push((data.len(), decoder.control().to_vec())),
                Decoded::Close(status) => panic!("closed with {status}"),
            }
        }
        assert_eq!(data, [&long[..], b"endnext"].concat());
        assert_eq!(pings, [(300, b"hi".to_vec())]);
    }
}
