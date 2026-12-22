//! Publish-only MQTT 3.1.1 client.
//!
//! The client sends QoS 0 and QoS 1 messages over a connected byte stream, and does not subscribe.
//! It does not reconnect: [`Backoff`] returns the delay after which the caller opens a new connection.
//!
//! Methods take the current time as `now_ms`, in milliseconds of any monotonic clock.

pub mod backoff;
pub mod codec;
pub mod stream;
pub mod token;
#[cfg(feature = "ws")]
pub mod ws;

pub use backoff::Backoff;
pub use codec::{ConnectOptions, ConnectReturnCode, QoS, Will};
pub use stream::{CountingSink, WINDOW};
pub use token::{Claims, Login, TOKEN_MAX, TOKEN_TTL_SECS, USERNAME_MAX, login, mint, owner_token, write_username};

use core::fmt;

use embedded_io_async::{Read, Write};

use codec::{
    CONNECT_HEADER_MAX, CodecError, Incoming, connect_fields, decode_incoming, encode_connect_header, encode_empty,
    encode_publish_header, packet_type,
};
use stream::WindowSink;

/// Whether `port` is a TLS port: 443 (HTTPS) or 8883 (IANA `secure-mqtt`)
#[must_use]
pub fn is_tls_port(port: u16) -> bool {
    matches!(port, 443 | 8883)
}

/// Whether `port` is a WebSocket port.
/// Observer brokers accept only MQTT over WebSocket inside TLS on port 443.
#[must_use]
pub fn is_websocket_port(port: u16) -> bool {
    port == 443
}

/// Request path of the WebSocket upgrade on observer brokers
pub const WEBSOCKET_PATH: &str = "/mqtt";

/// Buffer size in bytes for the fixed header, topic and packet identifier of a PUBLISH
const PUBLISH_HEADER_BUF: usize = 2 + 4 + 2 + 256;

/// Connection or publish failure
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MqttError<E> {
    /// The stream failed
    Transport(E),
    /// The broker closed the connection
    Closed,
    /// The received bytes are not a valid packet
    Codec(CodecError),
    /// The broker rejected the CONNECT with this return code
    Rejected(ConnectReturnCode),
    /// The broker replied to CONNECT with a packet other than CONNACK
    UnexpectedPacket,
    /// PUBACK packet identifier does not match the in-flight QoS 1 publish
    WrongPacketId,
    /// A field exceeds its MQTT length limit or the header buffer
    TooLarge,
    /// The payload writer failed or produced an unexpected length.
    /// Before the header, no bytes were sent.
    /// After it, the PUBLISH is incomplete and the connection must be closed.
    BodyMismatch,
}

impl<E> From<CodecError> for MqttError<E> {
    fn from(e: CodecError) -> MqttError<E> {
        match e {
            CodecError::BufferTooSmall | CodecError::FieldTooLong => MqttError::TooLarge,
            other => MqttError::Codec(other),
        }
    }
}

/// Connected client.
/// Dropping it drops the stream without a DISCONNECT, so the broker publishes the will.
/// Call [`Client::disconnect`] to close the session without publishing it.
pub struct Client<T> {
    io: T,
    next_packet_id: u16,
    keepalive_ms: u64,
    /// Time of the last write, the start of the keepalive interval
    last_tx_ms: u64,
}

impl<T: Read + Write> Client<T> {
    /// Send a CONNECT and wait for the broker to accept it.
    ///
    /// # Errors
    /// Returns [`MqttError::Rejected`] with the broker's return code, or a transport or codec failure.
    pub async fn connect(mut io: T, opts: &ConnectOptions<'_>, now_ms: u64) -> Result<Client<T>, MqttError<T::Error>> {
        let mut header = [0u8; CONNECT_HEADER_MAX];
        let n = encode_connect_header(opts, &mut header)?;
        io.write_all(&header[..n]).await.map_err(MqttError::Transport)?;
        // `encode_connect_header` checked that every field length fits its 16-bit prefix
        for field in connect_fields(opts).into_iter().flatten() {
            io.write_all(&(field.len() as u16).to_be_bytes())
                .await
                .map_err(MqttError::Transport)?;
            io.write_all(field).await.map_err(MqttError::Transport)?;
        }
        io.flush().await.map_err(MqttError::Transport)?;

        let mut client = Client {
            io,
            next_packet_id: 1,
            // The broker closes the connection after 1.5 times the interval without a packet.
            // Pinging at half of it leaves time for one lost round trip.
            keepalive_ms: u64::from(opts.keepalive_secs) * 500,
            last_tx_ms: now_ms,
        };
        match client.read_packet().await? {
            Incoming::ConnAck { code, .. } => {
                if code == ConnectReturnCode::Accepted {
                    Ok(client)
                } else {
                    Err(MqttError::Rejected(code))
                }
            }
            _ => Err(MqttError::UnexpectedPacket),
        }
    }

    /// Publish `payload` to `topic`.
    ///
    /// Returns once the bytes are written at [`QoS::AtMostOnce`], and once the broker's PUBACK arrives at
    /// [`QoS::AtLeastOnce`].
    ///
    /// # Errors
    /// Returns [`MqttError::TooLarge`] for an overlong topic or payload, [`MqttError::WrongPacketId`] for a mismatched
    /// acknowledgement, or a transport or codec failure.
    pub async fn publish(
        &mut self,
        topic: &str,
        payload: &[u8],
        qos: QoS,
        retain: bool,
        now_ms: u64,
    ) -> Result<(), MqttError<T::Error>> {
        let packet_id = self.take_packet_id();
        let mut header = [0u8; PUBLISH_HEADER_BUF];
        let n = encode_publish_header(topic, payload.len(), qos, retain, packet_id, &mut header)?;
        self.io.write_all(&header[..n]).await.map_err(MqttError::Transport)?;
        self.io.write_all(payload).await.map_err(MqttError::Transport)?;
        self.io.flush().await.map_err(MqttError::Transport)?;
        self.last_tx_ms = now_ms;

        if qos == QoS::AtMostOnce {
            return Ok(());
        }
        self.await_puback(packet_id).await
    }

    /// Publish a formatted payload of `len` bytes without buffering it in full.
    ///
    /// `write` runs once to check `len` before the header is sent, then once per [`WINDOW`] bytes of payload.
    /// It must produce identical bytes on every call.
    /// Measure `len` with a [`CountingSink`].
    ///
    /// # Errors
    /// Returns [`MqttError::BodyMismatch`] if `write` fails or does not produce `len` bytes, before any byte is sent if
    /// the first call does so.
    /// Also returns the errors of [`Client::publish`].
    pub async fn publish_with(
        &mut self,
        topic: &str,
        qos: QoS,
        retain: bool,
        len: usize,
        mut write: impl FnMut(&mut dyn fmt::Write) -> fmt::Result,
        now_ms: u64,
    ) -> Result<(), MqttError<T::Error>> {
        let mut count = CountingSink::default();
        if write(&mut count).is_err() || count.len() != len {
            return Err(MqttError::BodyMismatch);
        }

        let packet_id = self.take_packet_id();
        let mut header = [0u8; PUBLISH_HEADER_BUF];
        let n = encode_publish_header(topic, len, qos, retain, packet_id, &mut header)?;
        self.io.write_all(&header[..n]).await.map_err(MqttError::Transport)?;

        let mut at = 0;
        while at < len {
            let mut window = WindowSink::new(at);
            if write(&mut window).is_err() || window.total() != len || window.captured().is_empty() {
                return Err(MqttError::BodyMismatch);
            }
            self.io
                .write_all(window.captured())
                .await
                .map_err(MqttError::Transport)?;
            at += window.captured().len();
        }
        self.io.flush().await.map_err(MqttError::Transport)?;
        self.last_tx_ms = now_ms;

        if qos == QoS::AtMostOnce {
            return Ok(());
        }
        self.await_puback(packet_id).await
    }

    /// Wait for the PUBACK of `packet_id`, skipping other packet types
    async fn await_puback(&mut self, packet_id: u16) -> Result<(), MqttError<T::Error>> {
        loop {
            match self.read_packet().await? {
                Incoming::PubAck { packet_id: got } if got == packet_id => return Ok(()),
                Incoming::PubAck { .. } => return Err(MqttError::WrongPacketId),
                _ => {}
            }
        }
    }

    /// Whether a ping is due, after half the keepalive interval without a write
    #[must_use]
    pub fn keepalive_due(&self, now_ms: u64) -> bool {
        self.keepalive_ms > 0 && now_ms.saturating_sub(self.last_tx_ms) >= self.keepalive_ms
    }

    /// Send a PINGREQ and wait for its PINGRESP, skipping other packets.
    ///
    /// Reading the response drains the receive buffer during a QoS 0 feed.
    /// The wait has no timeout, so the stream has to fail a read from a broker that does not respond.
    ///
    /// # Errors
    /// Returns [`MqttError::Closed`] if the broker closes the connection first, or a transport or codec failure.
    pub async fn ping(&mut self, now_ms: u64) -> Result<(), MqttError<T::Error>> {
        let mut buf = [0u8; 2];
        let n = encode_empty(packet_type::PINGREQ, &mut buf)?;
        self.io.write_all(&buf[..n]).await.map_err(MqttError::Transport)?;
        self.io.flush().await.map_err(MqttError::Transport)?;
        self.last_tx_ms = now_ms;
        loop {
            if self.read_packet().await? == Incoming::PingResp {
                return Ok(());
            }
        }
    }

    /// Send a DISCONNECT, after which the broker discards the will, and return the stream.
    ///
    /// # Errors
    /// Returns a transport failure.
    pub async fn disconnect(mut self) -> Result<T, MqttError<T::Error>> {
        let mut buf = [0u8; 2];
        let n = encode_empty(packet_type::DISCONNECT, &mut buf)?;
        self.io.write_all(&buf[..n]).await.map_err(MqttError::Transport)?;
        self.io.flush().await.map_err(MqttError::Transport)?;
        Ok(self.io)
    }

    /// Return the next packet identifier, cycling through 1..=65535 because MQTT reserves zero.
    /// At most one publish is in flight, so a reused identifier is never outstanding.
    fn take_packet_id(&mut self) -> u16 {
        let id = self.next_packet_id;
        self.next_packet_id = self.next_packet_id.checked_add(1).unwrap_or(1);
        id
    }

    /// Read one whole packet, discarding the body of any unused packet type
    async fn read_packet(&mut self) -> Result<Incoming, MqttError<T::Error>> {
        let first = self.read_byte().await?;
        let mut len_bytes = [0u8; 4];
        let mut n = 0;
        let remaining = loop {
            len_bytes[n] = self.read_byte().await?;
            n += 1;
            match codec::decode_remaining_len(&len_bytes[..n]) {
                Ok((value, _)) => break value,
                Err(CodecError::Truncated) if n < 4 => {}
                Err(e) => return Err(e.into()),
            }
        };

        // Every packet type the client uses has a body of at most two bytes, so discard a longer body
        let mut body = [0u8; 2];
        if remaining <= body.len() {
            self.read_exact(&mut body[..remaining]).await?;
            return Ok(decode_incoming(first, &body[..remaining])?);
        }
        let mut left = remaining;
        let mut scratch = [0u8; 64];
        while left > 0 {
            let take = left.min(scratch.len());
            self.read_exact(&mut scratch[..take]).await?;
            left -= take;
        }
        Ok(Incoming::Other {
            packet_type: first >> 4,
        })
    }

    async fn read_byte(&mut self) -> Result<u8, MqttError<T::Error>> {
        let mut b = [0u8; 1];
        self.read_exact(&mut b).await?;
        Ok(b[0])
    }

    /// Fill `buf`, since one `Read::read` may return fewer bytes than requested
    async fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), MqttError<T::Error>> {
        let mut at = 0;
        while at < buf.len() {
            match self.io.read(&mut buf[at..]).await {
                Ok(0) => return Err(MqttError::Closed),
                Ok(n) => at += n,
                Err(e) => return Err(MqttError::Transport(e)),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// Mock stream returning scripted input bytes and recording all writes
    struct Pipe {
        to_read: Vec<u8>,
        read_at: usize,
        written: Vec<u8>,
        /// Maximum bytes returned per read
        chunk: usize,
    }

    impl Pipe {
        fn new(to_read: &[u8], chunk: usize) -> Pipe {
            Pipe {
                to_read: to_read.to_vec(),
                read_at: 0,
                written: Vec::new(),
                chunk,
            }
        }
    }

    impl embedded_io_async::ErrorType for Pipe {
        type Error = embedded_io_async::ErrorKind;
    }

    impl Read for Pipe {
        async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
            let left = self.to_read.len() - self.read_at;
            let n = left.min(buf.len()).min(self.chunk);
            buf[..n].copy_from_slice(&self.to_read[self.read_at..self.read_at + n]);
            self.read_at += n;
            Ok(n)
        }
    }

    impl Write for Pipe {
        async fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }

        async fn flush(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    /// Error of a rejected connection, since `expect_err` requires `Debug` on [`Client`]
    fn connect_err(pipe: Pipe) -> MqttError<embedded_io_async::ErrorKind> {
        match block_on(Client::connect(pipe, &opts(), 0)) {
            Err(e) => e,
            Ok(_) => panic!("the broker was supposed to reject this"),
        }
    }

    // `Pipe` never returns pending, so a busy-polling executor completes every future
    use embassy_futures::block_on;

    const CONNACK_OK: [u8; 4] = [0x20, 0x02, 0x00, 0x00];

    fn opts<'a>() -> ConnectOptions<'a> {
        ConnectOptions {
            client_id: "obs",
            keepalive_secs: 75,
            clean_session: true,
            username: None,
            password: None,
            will: None,
        }
    }

    /// The minimal CONNECT is sent byte for byte, and exactly the CONNACK is read
    #[test]
    fn connect_consumes_connack() {
        let pipe = Pipe::new(&CONNACK_OK, 64);
        let client = block_on(Client::connect(pipe, &opts(), 0)).expect("accepted");
        assert_eq!(
            client.io.written,
            [
                0x10, 0x0F, // CONNECT, 15 bytes to follow
                0x00, 0x04, b'M', b'Q', b'T', b'T', // protocol name
                0x04, // protocol level 4, MQTT 3.1.1
                0x02, // flags: clean session
                0x00, 0x4B, // keepalive 75 s
                0x00, 0x03, b'o', b'b', b's', // client id
            ]
        );
        assert_eq!(client.io.read_at, CONNACK_OK.len(), "the CONNACK was read");
    }

    /// The connect flags match the payload fields and their order.
    ///
    /// A 700-byte will and a 420-byte password are sent whole, with a two-byte remaining length.
    #[test]
    fn full_connect_field_order() {
        let full = |payload: &'static [u8], password: &'static [u8]| ConnectOptions {
            client_id: "o",
            keepalive_secs: 0,
            clean_session: true,
            username: Some("u"),
            password: Some(password),
            will: Some(Will {
                topic: "w",
                payload,
                qos: QoS::AtLeastOnce,
                retain: true,
            }),
        };
        let client = block_on(Client::connect(Pipe::new(&CONNACK_OK, 64), &full(b"bye", b"p"), 0)).unwrap();
        assert_eq!(
            client.io.written,
            [
                0x10, 0x1B, // CONNECT, 27 bytes
                0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04,
                // clean(0x02) | will(0x04) | will QoS 1(0x08) | will retain(0x20)
                // | password(0x40) | username(0x80)
                0xEE, 0x00, 0x00, // keepalive off
                0x00, 0x01, b'o', // client id
                0x00, 0x01, b'w', // will topic
                0x00, 0x03, b'b', b'y', b'e', // will payload
                0x00, 0x01, b'u', // username
                0x00, 0x01, b'p', // password
            ]
        );

        static WILL: [u8; 700] = [b's'; 700];
        static TOKEN: [u8; 420] = [b't'; 420];
        let client = block_on(Client::connect(Pipe::new(&CONNACK_OK, 64), &full(&WILL, &TOKEN), 0)).unwrap();
        let sent = &client.io.written;
        // 10 header bytes and five 2-byte prefixes around 1 + 1 + 700 + 1 + 420 field bytes
        let remaining = 10 + 2 * 5 + 1 + 1 + WILL.len() + 1 + TOKEN.len();
        let (len, len_bytes) = codec::decode_remaining_len(&sent[1..]).unwrap();
        assert_eq!(len, remaining);
        assert_eq!(sent.len(), 1 + len_bytes + remaining, "nothing cut short");
        assert_eq!(
            &sent[sent.len() - TOKEN.len() - 2..][..2],
            &[0x01, 0xA4],
            "420 prefixed"
        );
        assert!(sent.ends_with(&TOKEN));
    }

    /// A rejected connection reports the return code of the broker
    #[test]
    fn rejected_connect_reports_code() {
        let err = connect_err(Pipe::new(&[0x20, 0x02, 0x00, 0x04], 64));
        assert_eq!(err, MqttError::Rejected(ConnectReturnCode::BadCredentials));
    }

    /// A connection closed during the handshake is reported as closed rather than as a parse failure
    #[test]
    fn closed_socket_not_codec_error() {
        assert_eq!(connect_err(Pipe::new(&[], 64)), MqttError::Closed);
    }

    /// A QoS 0 publish writes the header and the payload, and returns without reading
    #[test]
    fn qos0_publish_does_not_wait() {
        let pipe = Pipe::new(&CONNACK_OK, 64);
        let mut client = block_on(Client::connect(pipe, &opts(), 0)).unwrap();
        let before = client.io.written.len();
        block_on(client.publish("t", b"hello", QoS::AtMostOnce, false, 100)).unwrap();
        assert_eq!(
            &client.io.written[before..],
            &[0x30, 0x08, 0x00, 0x01, b't', b'h', b'e', b'l', b'l', b'o']
        );
    }

    /// A QoS 1 publish skips other packets and returns on the PUBACK with its identifier
    #[test]
    fn qos1_waits_for_own_puback() {
        // A PINGRESP arrives before the PUBACK for packet 1
        let script = [
            0x20, 0x02, 0x00, 0x00, // CONNACK
            0xD0, 0x00, // PINGRESP
            0x40, 0x02, 0x00, 0x01, // PUBACK id 1
        ];
        // One byte per read, so every field spans several reads
        let pipe = Pipe::new(&script, 1);
        let mut client = block_on(Client::connect(pipe, &opts(), 0)).unwrap();
        block_on(client.publish("t", b"x", QoS::AtLeastOnce, true, 100)).expect("acknowledged");
        assert_eq!(client.io.read_at, script.len(), "everything was consumed");
    }

    /// A PUBACK with another identifier is an error
    #[test]
    fn a_mismatched_puback_is_an_error() {
        let script = [0x20, 0x02, 0x00, 0x00, 0x40, 0x02, 0x00, 0x09];
        let pipe = Pipe::new(&script, 64);
        let mut client = block_on(Client::connect(pipe, &opts(), 0)).unwrap();
        let err = block_on(client.publish("t", b"x", QoS::AtLeastOnce, false, 0)).expect_err("id 9");
        assert_eq!(err, MqttError::WrongPacketId);
    }

    /// A packet longer than the body buffer is skipped whole, so the next fixed header is read correctly
    #[test]
    fn oversized_packet_skipped() {
        // CONNACK, a 200-byte PUBLISH from the broker with a two-byte remaining length, then the PUBACK
        let mut script = std::vec![0x20, 0x02, 0x00, 0x00, 0x30, 0xC8, 0x01];
        script.extend(core::iter::repeat_n(0xAB, 200));
        script.extend_from_slice(&[0x40, 0x02, 0x00, 0x01]);
        let pipe = Pipe::new(&script, 7);
        let mut client = block_on(Client::connect(pipe, &opts(), 0)).unwrap();
        block_on(client.publish("t", b"x", QoS::AtLeastOnce, false, 0)).expect("acknowledged");
        assert_eq!(client.io.read_at, script.len());
    }

    /// A ping is due after half the keepalive interval without a write.
    ///
    /// The client reads the PINGRESP and skips any packet that arrives before that reply.
    #[test]
    fn keepalive_at_half_interval() {
        let script = [
            0x20, 0x02, 0x00, 0x00, // CONNACK
            0x30, 0x03, 0x00, 0x01, b't', // PUBLISH from the broker before the response
            0xD0, 0x00, // PINGRESP
        ];
        let pipe = Pipe::new(&script, 1);
        let mut client = block_on(Client::connect(pipe, &opts(), 0)).unwrap();
        assert!(!client.keepalive_due(37_000), "under half of 75 s");
        assert!(client.keepalive_due(37_500));

        // A publish restarts the interval
        block_on(client.publish("t", b"x", QoS::AtMostOnce, false, 40_000)).unwrap();
        assert!(!client.keepalive_due(70_000));
        assert!(client.keepalive_due(77_500));

        block_on(client.ping(80_000)).unwrap();
        assert_eq!(client.io.written[client.io.written.len() - 2..], [0xC0, 0x00]);
        assert_eq!(client.io.read_at, script.len(), "the PINGRESP was consumed");
        assert!(!client.keepalive_due(100_000));

        // The broker closes the connection instead of responding
        assert_eq!(block_on(client.ping(120_000)), Err(MqttError::Closed));
    }

    /// A keepalive of zero disables pings
    #[test]
    fn a_zero_keepalive_never_falls_due() {
        let pipe = Pipe::new(&CONNACK_OK, 64);
        let client = block_on(Client::connect(
            pipe,
            &ConnectOptions {
                keepalive_secs: 0,
                ..opts()
            },
            0,
        ))
        .unwrap();
        assert!(!client.keepalive_due(u64::MAX));
    }

    /// Write a payload of several windows, with writes that span window boundaries
    fn long_body<W: fmt::Write>(w: &mut W) -> fmt::Result {
        for i in 0..100u32 {
            write!(w, "{{\"n\":{i},\"pad\":\"")?;
            for j in 0..i % 7 {
                w.write_str(&"abcdefghijklmnop"[..(j as usize + 3)])?;
            }
            w.write_str("\"},")?;
        }
        Ok(())
    }

    /// Streamed and buffered publishes send identical bytes, and both wait for the PUBACK at QoS 1
    #[test]
    fn streamed_publish_matches() {
        let mut body = std::string::String::new();
        long_body(&mut body).unwrap();
        assert!(body.len() > 2 * WINDOW, "at least three windows, the last partial");

        // `long_body` needs a sized writer, so pass a reference to the trait object
        let write = |w: &mut dyn fmt::Write| {
            let mut w = w;
            long_body(&mut w)
        };

        let mut whole = block_on(Client::connect(Pipe::new(&CONNACK_OK, 64), &opts(), 0)).unwrap();
        let mut streamed = block_on(Client::connect(Pipe::new(&CONNACK_OK, 64), &opts(), 0)).unwrap();
        block_on(whole.publish("t/x", body.as_bytes(), QoS::AtMostOnce, true, 100)).unwrap();
        block_on(streamed.publish_with("t/x", QoS::AtMostOnce, true, body.len(), write, 100)).unwrap();
        assert_eq!(streamed.io.written, whole.io.written);
        assert!(streamed.keepalive_due(37_600), "the write reset the keepalive");

        let script = [0x20, 0x02, 0x00, 0x00, 0x40, 0x02, 0x00, 0x01];
        let mut acked = block_on(Client::connect(Pipe::new(&script, 3), &opts(), 0)).unwrap();
        block_on(acked.publish_with("t", QoS::AtLeastOnce, true, body.len(), write, 0)).expect("acknowledged");
        assert_eq!(acked.io.read_at, script.len());
    }

    /// A writer failure or a wrong length is reported before any byte is sent
    #[test]
    fn bad_body_rejected_unsent() {
        let mut body = std::string::String::new();
        long_body(&mut body).unwrap();
        let mut client = block_on(Client::connect(Pipe::new(&CONNACK_OK, 64), &opts(), 0)).unwrap();
        let before = client.io.written.len();
        // Declared length, writer
        type Case<'a> = (usize, &'a dyn Fn(&mut dyn fmt::Write) -> fmt::Result);
        let failing = |_: &mut dyn fmt::Write| Err(fmt::Error);
        let write = |w: &mut dyn fmt::Write| {
            let mut w = w;
            long_body(&mut w)
        };
        let cases: [Case; 3] = [
            (body.len(), &failing),
            (body.len() + 1, &write),
            (body.len() - 1, &write),
        ];
        for (len, write) in cases {
            let err = block_on(client.publish_with("t", QoS::AtLeastOnce, true, len, write, 0)).expect_err("rejected");
            assert_eq!(err, MqttError::BodyMismatch);
            assert_eq!(client.io.written.len(), before, "nothing went out");
            assert_eq!(client.next_packet_id, 1, "packet id not incremented");
        }
    }

    /// `disconnect` sends a DISCONNECT, which makes the broker discard the will
    #[test]
    fn disconnect_suppresses_the_will() {
        let pipe = Pipe::new(&CONNACK_OK, 64);
        let client = block_on(Client::connect(pipe, &opts(), 0)).unwrap();
        let io = block_on(client.disconnect()).unwrap();
        assert_eq!(io.written[io.written.len() - 2..], [0xE0, 0x00]);
    }
}
