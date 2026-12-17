//! MQTT 3.1.1 packet encoders and decoders for a publish-only client.
//!
//! Encoders write into a caller's buffer and decoders read from a slice, without I/O.
//! Section numbers refer to the MQTT 3.1.1 specification.
//!
//! Supported packets are CONNECT, CONNACK, PUBLISH, PUBACK, PINGREQ, PINGRESP and DISCONNECT.

/// Packet types, the high nibble of the first fixed header byte (§2.2.1)
pub mod packet_type {
    pub const CONNECT: u8 = 1;
    pub const CONNACK: u8 = 2;
    pub const PUBLISH: u8 = 3;
    pub const PUBACK: u8 = 4;
    pub const PINGREQ: u8 = 12;
    pub const PINGRESP: u8 = 13;
    pub const DISCONNECT: u8 = 14;
}

/// Delivery guarantee of a publish
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QoS {
    /// QoS 0, sent without acknowledgement, for `packets` messages
    AtMostOnce = 0,
    /// QoS 1, acknowledged with a PUBACK, for retained `status` messages
    AtLeastOnce = 1,
}

/// CONNACK return codes (§3.2.2.3)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectReturnCode {
    Accepted,
    /// The broker does not support the requested protocol level
    UnacceptableProtocolVersion,
    IdentifierRejected,
    ServerUnavailable,
    BadCredentials,
    NotAuthorized,
    /// Return code reserved in MQTT 3.1.1
    Other(u8),
}

impl ConnectReturnCode {
    #[must_use]
    fn from_byte(b: u8) -> ConnectReturnCode {
        match b {
            0 => ConnectReturnCode::Accepted,
            1 => ConnectReturnCode::UnacceptableProtocolVersion,
            2 => ConnectReturnCode::IdentifierRejected,
            3 => ConnectReturnCode::ServerUnavailable,
            4 => ConnectReturnCode::BadCredentials,
            5 => ConnectReturnCode::NotAuthorized,
            other => ConnectReturnCode::Other(other),
        }
    }
}

/// Encoding or decoding failure
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    /// The output buffer is too short for the packet
    BufferTooSmall,
    /// A field or packet is longer than its length field can encode
    FieldTooLong,
    /// The remaining length continues past its fourth byte
    MalformedLength,
    /// The input ends inside the remaining length
    Truncated,
    /// The packet body does not match the packet type
    Malformed,
}

/// Largest remaining length of a packet in bytes (§2.2.3)
pub const MAX_REMAINING_LEN: usize = 268_435_455;

/// Encode `value` as a remaining length of 1 to 4 bytes, returning the number of bytes written.
///
/// # Errors
/// Returns [`CodecError::BufferTooSmall`] if `out` is shorter than the encoding, or [`CodecError::FieldTooLong`] if
/// `value` exceeds [`MAX_REMAINING_LEN`].
pub fn encode_remaining_len(mut value: usize, out: &mut [u8]) -> Result<usize, CodecError> {
    if value > MAX_REMAINING_LEN {
        return Err(CodecError::FieldTooLong);
    }
    let mut n = 0;
    loop {
        let mut byte = (value % 128) as u8;
        value /= 128;
        // The top bit marks that another byte follows
        if value > 0 {
            byte |= 0x80;
        }
        *out.get_mut(n).ok_or(CodecError::BufferTooSmall)? = byte;
        n += 1;
        if value == 0 {
            return Ok(n);
        }
    }
}

/// Decode a remaining length, returning its value and the number of bytes read.
///
/// # Errors
/// Returns [`CodecError::Truncated`] if `bytes` ends before the last byte of the field, or
/// [`CodecError::MalformedLength`] if the fourth byte has the continuation bit set.
pub fn decode_remaining_len(bytes: &[u8]) -> Result<(usize, usize), CodecError> {
    let mut value = 0usize;
    let mut multiplier = 1usize;
    for (i, &byte) in bytes.iter().take(4).enumerate() {
        value += usize::from(byte & 0x7F) * multiplier;
        if byte & 0x80 == 0 {
            return Ok((value, i + 1));
        }
        multiplier *= 128;
    }
    if bytes.len() < 4 {
        Err(CodecError::Truncated)
    } else {
        Err(CodecError::MalformedLength)
    }
}

/// Number of bytes [`encode_remaining_len`] writes for `value`
#[must_use]
pub fn remaining_len_size(value: usize) -> usize {
    match value {
        0..=127 => 1,
        128..=16_383 => 2,
        16_384..=2_097_151 => 3,
        _ => 4,
    }
}

/// Writer over a fixed buffer that returns [`CodecError::BufferTooSmall`] at its end
struct Cursor<'a> {
    buf: &'a mut [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a mut [u8]) -> Cursor<'a> {
        Cursor { buf, at: 0 }
    }

    fn byte(&mut self, b: u8) -> Result<(), CodecError> {
        *self.buf.get_mut(self.at).ok_or(CodecError::BufferTooSmall)? = b;
        self.at += 1;
        Ok(())
    }

    fn bytes(&mut self, src: &[u8]) -> Result<(), CodecError> {
        let end = self.at + src.len();
        self.buf
            .get_mut(self.at..end)
            .ok_or(CodecError::BufferTooSmall)?
            .copy_from_slice(src);
        self.at = end;
        Ok(())
    }

    /// Write a length-prefixed field: the length as a big-endian `u16`, then the bytes (§1.5.3)
    fn prefixed(&mut self, src: &[u8]) -> Result<(), CodecError> {
        let len = u16::try_from(src.len()).map_err(|_| CodecError::FieldTooLong)?;
        self.bytes(&len.to_be_bytes())?;
        self.bytes(src)
    }
}

/// Last will, published by the broker when the connection ends without a DISCONNECT
pub struct Will<'a> {
    pub topic: &'a str,
    pub payload: &'a [u8],
    pub qos: QoS,
    pub retain: bool,
}

/// Content of a CONNECT packet
pub struct ConnectOptions<'a> {
    /// Client identifier, unique per broker.
    /// A broker closes the existing connection of a client when another connects with the same identifier.
    pub client_id: &'a str,
    /// Keepalive interval in seconds, `0` to disable it
    pub keepalive_secs: u16,
    /// Discard any session stored by the broker instead of resuming it
    pub clean_session: bool,
    pub username: Option<&'a str>,
    /// Password, defined as binary data in MQTT
    pub password: Option<&'a [u8]>,
    pub will: Option<Will<'a>>,
}

/// Buffer size in bytes for the fixed header and the 10-byte variable header of a CONNECT
pub const CONNECT_HEADER_MAX: usize = 1 + 4 + 10;

/// Payload fields of a CONNECT in wire order: client identifier, will topic, will payload, username and password.
/// Each present field is sent with a 16-bit length prefix (§3.1.3).
#[must_use]
pub fn connect_fields<'a>(opts: &ConnectOptions<'a>) -> [Option<&'a [u8]>; 5] {
    [
        Some(opts.client_id.as_bytes()),
        opts.will.as_ref().map(|w| w.topic.as_bytes()),
        opts.will.as_ref().map(|w| w.payload),
        opts.username.map(str::as_bytes),
        opts.password,
    ]
}

/// Encode the fixed and variable headers of a CONNECT into `out`, returning their length.
/// The caller sends the [`connect_fields`] after them, each with its length prefix.
///
/// # Errors
/// Returns [`CodecError::BufferTooSmall`] if `out` is too short for the headers, or [`CodecError::FieldTooLong`] if a
/// field exceeds 65,535 bytes.
pub fn encode_connect_header(opts: &ConnectOptions<'_>, out: &mut [u8]) -> Result<usize, CodecError> {
    // The variable header is 10 bytes: protocol name, protocol level, flags and keepalive
    let mut remaining = 10;
    for field in connect_fields(opts).into_iter().flatten() {
        if u16::try_from(field.len()).is_err() {
            return Err(CodecError::FieldTooLong);
        }
        remaining += 2 + field.len();
    }

    let mut flags = 0u8;
    if opts.clean_session {
        flags |= 0x02;
    }
    if let Some(will) = &opts.will {
        flags |= 0x04 | ((will.qos as u8) << 3);
        if will.retain {
            flags |= 0x20;
        }
    }
    if opts.password.is_some() {
        flags |= 0x40;
    }
    if opts.username.is_some() {
        flags |= 0x80;
    }

    let mut c = Cursor::new(out);
    c.byte(packet_type::CONNECT << 4)?;
    let mut len_buf = [0u8; 4];
    let len_n = encode_remaining_len(remaining, &mut len_buf)?;
    c.bytes(&len_buf[..len_n])?;
    c.prefixed(b"MQTT")?;
    c.byte(0x04)?; // protocol level 4, MQTT 3.1.1
    c.byte(flags)?;
    c.bytes(&opts.keepalive_secs.to_be_bytes())?;
    Ok(c.at)
}

/// Encode the header of a PUBLISH up to its payload into `out`, returning its length.
/// The caller sends the payload of `payload_len` bytes after it.
/// `packet_id` is not written at [`QoS::AtMostOnce`].
///
/// # Errors
/// Returns [`CodecError::BufferTooSmall`] if `out` is too short for the header, or [`CodecError::FieldTooLong`] if the
/// topic exceeds 65,535 bytes or the packet exceeds [`MAX_REMAINING_LEN`].
pub fn encode_publish_header(
    topic: &str,
    payload_len: usize,
    qos: QoS,
    retain: bool,
    packet_id: u16,
    out: &mut [u8],
) -> Result<usize, CodecError> {
    let id_len = if qos == QoS::AtMostOnce { 0 } else { 2 };
    let remaining = 2 + topic.len() + id_len + payload_len;
    let mut first = (packet_type::PUBLISH << 4) | ((qos as u8) << 1);
    if retain {
        first |= 0x01;
    }
    let mut c = Cursor::new(out);
    c.byte(first)?;
    let mut len_buf = [0u8; 4];
    let len_n = encode_remaining_len(remaining, &mut len_buf)?;
    c.bytes(&len_buf[..len_n])?;
    c.prefixed(topic.as_bytes())?;
    // Only QoS 1 and 2 publishes have a packet identifier (§2.3.1)
    if qos != QoS::AtMostOnce {
        c.bytes(&packet_id.to_be_bytes())?;
    }
    Ok(c.at)
}

/// Encode a packet without a body, such as PINGREQ or DISCONNECT, returning its length.
///
/// # Errors
/// Returns [`CodecError::BufferTooSmall`] if `out` is shorter than two bytes.
pub fn encode_empty(packet_type: u8, out: &mut [u8]) -> Result<usize, CodecError> {
    let mut c = Cursor::new(out);
    c.byte(packet_type << 4)?;
    c.byte(0)?;
    Ok(c.at)
}

/// Packet received from the broker
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Incoming {
    ConnAck {
        session_present: bool,
        code: ConnectReturnCode,
    },
    PubAck {
        packet_id: u16,
    },
    PingResp,
    /// Packet type unused by the client
    Other {
        packet_type: u8,
    },
}

/// Decode a packet from the first byte of its fixed header and its body.
///
/// # Errors
/// Returns [`CodecError::Malformed`] if the length of the body does not match the packet type.
pub fn decode_incoming(first_byte: u8, body: &[u8]) -> Result<Incoming, CodecError> {
    let packet_type = first_byte >> 4;
    match packet_type {
        packet_type::CONNACK => {
            let [flags, code] = *body else {
                return Err(CodecError::Malformed);
            };
            Ok(Incoming::ConnAck {
                session_present: flags & 0x01 != 0,
                code: ConnectReturnCode::from_byte(code),
            })
        }
        packet_type::PUBACK => {
            let [hi, lo] = *body else {
                return Err(CodecError::Malformed);
            };
            Ok(Incoming::PubAck {
                packet_id: u16::from_be_bytes([hi, lo]),
            })
        }
        packet_type::PINGRESP => {
            if body.is_empty() {
                Ok(Incoming::PingResp)
            } else {
                Err(CodecError::Malformed)
            }
        }
        other => Ok(Incoming::Other { packet_type: other }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The encoded size increases at each boundary of the remaining length, and malformed lengths are rejected
    #[test]
    fn remaining_length_round_trips() {
        // (value, encoded bytes), from the table in §2.2.3
        let cases: &[(usize, &[u8])] = &[
            (0, &[0x00]),
            (127, &[0x7F]),
            (128, &[0x80, 0x01]),
            (16_383, &[0xFF, 0x7F]),
            (16_384, &[0x80, 0x80, 0x01]),
            (2_097_151, &[0xFF, 0xFF, 0x7F]),
            (2_097_152, &[0x80, 0x80, 0x80, 0x01]),
            (MAX_REMAINING_LEN, &[0xFF, 0xFF, 0xFF, 0x7F]),
        ];
        for (value, want) in cases {
            let mut buf = [0u8; 4];
            let n = encode_remaining_len(*value, &mut buf).unwrap();
            assert_eq!(&buf[..n], *want, "encoding {value}");
            assert_eq!(n, remaining_len_size(*value), "size of {value}");
            assert_eq!(decode_remaining_len(want).unwrap(), (*value, want.len()));
        }
        assert_eq!(
            encode_remaining_len(MAX_REMAINING_LEN + 1, &mut [0u8; 4]),
            Err(CodecError::FieldTooLong)
        );
        // The fourth byte has the continuation bit set
        assert_eq!(
            decode_remaining_len(&[0xFF, 0xFF, 0xFF, 0xFF, 0x7F]),
            Err(CodecError::MalformedLength)
        );
        assert_eq!(decode_remaining_len(&[0x80, 0x80]), Err(CodecError::Truncated));
    }

    /// Only a QoS 1 publish has a packet identifier between the topic and the payload
    #[test]
    fn packet_id_only_above_qos0() {
        let mut buf = [0u8; 32];

        let n = encode_publish_header("t", 5, QoS::AtMostOnce, false, 0x1234, &mut buf).unwrap();
        assert_eq!(&buf[..n], &[0x30, 0x08, 0x00, 0x01, b't']);

        let n = encode_publish_header("t", 5, QoS::AtLeastOnce, true, 0x1234, &mut buf).unwrap();
        assert_eq!(&buf[..n], &[0x33, 0x0A, 0x00, 0x01, b't', 0x12, 0x34]);
    }

    /// A payload of 1,200 bytes needs a two-byte remaining length
    #[test]
    fn long_payload_widens_length() {
        let mut buf = [0u8; 32];
        let n = encode_publish_header("topic", 1_200, QoS::AtMostOnce, false, 0, &mut buf).unwrap();
        // 2 + 5 + 1200 = 1207, which takes two bytes
        assert_eq!(&buf[..2], &[0x30, 0xB7]);
        assert_eq!(buf[2], 0x09);
        assert_eq!(n, 1 + 2 + 2 + 5);
    }

    /// Every CONNACK return code decodes to a distinct value
    #[test]
    fn connack_codes_decode_distinctly() {
        let cases = [
            (0, ConnectReturnCode::Accepted),
            (1, ConnectReturnCode::UnacceptableProtocolVersion),
            (2, ConnectReturnCode::IdentifierRejected),
            (3, ConnectReturnCode::ServerUnavailable),
            (4, ConnectReturnCode::BadCredentials),
            (5, ConnectReturnCode::NotAuthorized),
            (9, ConnectReturnCode::Other(9)),
        ];
        for (byte, want) in cases {
            assert_eq!(
                decode_incoming(packet_type::CONNACK << 4, &[0x00, byte]).unwrap(),
                Incoming::ConnAck {
                    session_present: false,
                    code: want
                }
            );
        }
        assert_eq!(
            decode_incoming(packet_type::CONNACK << 4, &[0x01, 0x00]).unwrap(),
            Incoming::ConnAck {
                session_present: true,
                code: ConnectReturnCode::Accepted
            }
        );
        assert_eq!(
            decode_incoming(packet_type::CONNACK << 4, &[0x00]),
            Err(CodecError::Malformed)
        );
    }

    /// An unused packet type decodes as `Other` rather than as an error
    #[test]
    fn unknown_packets_skipped() {
        assert_eq!(
            decode_incoming(packet_type::PUBACK << 4, &[0x12, 0x34]).unwrap(),
            Incoming::PubAck { packet_id: 0x1234 }
        );
        assert_eq!(
            decode_incoming(packet_type::PINGRESP << 4, &[]).unwrap(),
            Incoming::PingResp
        );
        assert_eq!(
            decode_incoming(packet_type::PUBLISH << 4, &[1, 2, 3]).unwrap(),
            Incoming::Other {
                packet_type: packet_type::PUBLISH
            }
        );
    }
}
