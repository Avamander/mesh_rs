//! WebSocket client (RFC 6455) for MQTT over any byte stream.
//!
//! MQTT bytes are sent in binary frames with the `mqtt` subprotocol (MQTT 3.1.1 section 6).
//! A frame may contain part of a packet or several packets, so [`WebSocket`] reads and writes frame payloads as one
//! byte stream.

use embedded_io_async::{Error as _, ErrorKind, ErrorType, Read, Write};
use sha1::{Digest, Sha1};

/// GUID appended to the key to compute `Sec-WebSocket-Accept` (RFC 6455 section 1.3)
const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Stored length of a response header line in bytes, after which the rest of the line is skipped
const LINE_MAX: usize = 128;

/// Maximum length in bytes of the response header, including the status line
const HEADERS_MAX: usize = 8192;

/// Largest control frame payload in bytes (RFC 6455 section 5.5)
const CONTROL_MAX: usize = 125;

/// Size in bytes of the buffer used to mask payloads
const CHUNK: usize = 256;

// Frame opcodes (RFC 6455 section 5.2)
const OP_CONTINUATION: u8 = 0x0;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

/// Opening handshake failure
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeError {
    /// The stream failed
    Io(ErrorKind),
    /// HTTP status code returned by the server when it is not 101
    Status(u16),
    /// The response is not HTTP/1.1, its header exceeds 8192 bytes, or it selects a subprotocol other than `mqtt`.
    /// Also returned for a 101 response without `Upgrade: websocket`, `Connection: Upgrade` or the correct
    /// `Sec-WebSocket-Accept`.
    Invalid,
}

/// Client WebSocket connection after the opening handshake.
/// `random` fills the handshake key and the masking key of each frame.
pub struct WebSocket<S, R> {
    io: S,
    random: R,
    /// Payload bytes of the current data frame not yet returned by `read`
    remaining: u64,
}

impl<S: Read + Write, R: FnMut(&mut [u8])> WebSocket<S, R> {
    /// Send the opening handshake for `path` on `host` and validate the server's 101 response.
    ///
    /// # Errors
    /// Returns a [`HandshakeError`] if the stream fails or the server does not accept the upgrade.
    pub async fn connect(mut io: S, host: &str, path: &str, mut random: R) -> Result<Self, HandshakeError> {
        let mut nonce = [0u8; 16];
        random(&mut nonce);
        let mut key = [0u8; 24];
        base64(&nonce, &mut key);

        let request: [&[u8]; 7] = [
            b"GET ",
            path.as_bytes(),
            b" HTTP/1.1\r\nHost: ",
            host.as_bytes(),
            b"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ",
            &key,
            b"\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: mqtt\r\n\r\n",
        ];
        for part in request {
            io.write_all(part).await.map_err(|e| HandshakeError::Io(e.kind()))?;
        }
        io.flush().await.map_err(|e| HandshakeError::Io(e.kind()))?;

        let accept = accept_key(&key);

        let mut line = Line::default();
        let mut total = 0usize;
        let mut status = None;
        let (mut upgrade, mut connection, mut accepted) = (false, false, false);
        loop {
            line.read(&mut io, &mut total).await?;
            let text = line.text();
            if status.is_none() {
                status = Some(status_code(text).ok_or(HandshakeError::Invalid)?);
                continue;
            }
            if text.is_empty() {
                break;
            }
            let Some((name, value)) = header(text) else {
                continue;
            };
            if name.eq_ignore_ascii_case(b"upgrade") {
                upgrade = value.eq_ignore_ascii_case(b"websocket");
            } else if name.eq_ignore_ascii_case(b"connection") {
                connection = value
                    .split(|&b| b == b',')
                    .any(|t| trim(t).eq_ignore_ascii_case(b"upgrade"));
            } else if name.eq_ignore_ascii_case(b"sec-websocket-accept") {
                accepted = value == accept;
            } else if name.eq_ignore_ascii_case(b"sec-websocket-protocol") && value != b"mqtt" {
                return Err(HandshakeError::Invalid);
            }
        }
        match status {
            Some(101) if upgrade && connection && accepted => Ok(Self {
                io,
                random,
                remaining: 0,
            }),
            Some(101) | None => Err(HandshakeError::Invalid),
            Some(code) => Err(HandshakeError::Status(code)),
        }
    }

    /// Write one frame with `opcode`, masked with a fresh key (RFC 6455 section 5.3)
    async fn send(&mut self, opcode: u8, payload: &[u8]) -> Result<(), ErrorKind> {
        let mut head = [0u8; 14];
        head[0] = 0x80 | opcode;
        let len = payload.len();
        let mut at = 2;
        if len < 126 {
            head[1] = 0x80 | len as u8;
        } else if let Ok(len) = u16::try_from(len) {
            head[1] = 0x80 | 126;
            head[2..4].copy_from_slice(&len.to_be_bytes());
            at = 4;
        } else {
            head[1] = 0x80 | 127;
            head[2..10].copy_from_slice(&(len as u64).to_be_bytes());
            at = 10;
        }
        let mut mask = [0u8; 4];
        (self.random)(&mut mask);
        head[at..at + 4].copy_from_slice(&mask);
        self.io.write_all(&head[..at + 4]).await.map_err(|e| e.kind())?;

        let mut chunk = [0u8; CHUNK];
        for (n, piece) in payload.chunks(CHUNK).enumerate() {
            let offset = n * CHUNK;
            for (i, (out, byte)) in chunk.iter_mut().zip(piece).enumerate() {
                *out = byte ^ mask[(offset + i) % 4];
            }
            self.io.write_all(&chunk[..piece.len()]).await.map_err(|e| e.kind())?;
        }
        Ok(())
    }

    /// Read frame headers until a data frame with a payload starts, handling the control frames before it
    async fn next_data_frame(&mut self) -> Result<(), ErrorKind> {
        loop {
            let mut head = [0u8; 2];
            read_exact(&mut self.io, &mut head).await?;
            let opcode = head[0] & 0x0F;
            // Frames from a server are unmasked (RFC 6455 section 5.1)
            if head[1] & 0x80 != 0 {
                return Err(ErrorKind::InvalidData);
            }
            let len = match head[1] & 0x7F {
                126 => {
                    let mut ext = [0u8; 2];
                    read_exact(&mut self.io, &mut ext).await?;
                    u64::from(u16::from_be_bytes(ext))
                }
                127 => {
                    let mut ext = [0u8; 8];
                    read_exact(&mut self.io, &mut ext).await?;
                    u64::from_be_bytes(ext)
                }
                short => u64::from(short),
            };
            match opcode {
                // MQTT allows only binary data frames (MQTT 3.1.1 section 6.0)
                OP_CONTINUATION | OP_BINARY => {
                    if len > 0 {
                        self.remaining = len;
                        return Ok(());
                    }
                }
                OP_CLOSE | OP_PING | OP_PONG => {
                    let len = usize::try_from(len)
                        .ok()
                        .filter(|&n| n <= CONTROL_MAX)
                        .ok_or(ErrorKind::InvalidData)?;
                    let mut payload = [0u8; CONTROL_MAX];
                    read_exact(&mut self.io, &mut payload[..len]).await?;
                    match opcode {
                        // Echo the close status code, then return an error (RFC 6455 section 5.5.1)
                        OP_CLOSE => {
                            let _ = self.send(OP_CLOSE, &payload[..len.min(2)]).await;
                            let _ = self.io.flush().await;
                            return Err(ErrorKind::ConnectionAborted);
                        }
                        OP_PING => {
                            self.send(OP_PONG, &payload[..len]).await?;
                            self.io.flush().await.map_err(|e| e.kind())?;
                        }
                        _ => {}
                    }
                }
                _ => return Err(ErrorKind::InvalidData),
            }
        }
    }
}

impl<S, R> ErrorType for WebSocket<S, R> {
    type Error = ErrorKind;
}

impl<S: Read + Write, R: FnMut(&mut [u8])> Read for WebSocket<S, R> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, ErrorKind> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            self.next_data_frame().await?;
        }
        let want = buf.len().min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        let got = self.io.read(&mut buf[..want]).await.map_err(|e| e.kind())?;
        if got == 0 {
            return Err(ErrorKind::ConnectionReset);
        }
        self.remaining -= got as u64;
        Ok(got)
    }
}

impl<S: Read + Write, R: FnMut(&mut [u8])> Write for WebSocket<S, R> {
    /// Send `buf` as one binary frame
    async fn write(&mut self, buf: &[u8]) -> Result<usize, ErrorKind> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.send(OP_BINARY, buf).await?;
        Ok(buf.len())
    }

    async fn flush(&mut self) -> Result<(), ErrorKind> {
        self.io.flush().await.map_err(|e| e.kind())
    }
}

async fn read_exact<S: Read>(io: &mut S, buf: &mut [u8]) -> Result<(), ErrorKind> {
    let mut at = 0;
    while at < buf.len() {
        match io.read(&mut buf[at..]).await {
            Ok(0) => return Err(ErrorKind::ConnectionReset),
            Ok(n) => at += n,
            Err(e) => return Err(e.kind()),
        }
    }
    Ok(())
}

/// Response header line without its line ending, truncated to [`LINE_MAX`] bytes
#[derive(Default)]
struct Line {
    buf: heapless::Vec<u8, LINE_MAX>,
}

impl Line {
    /// Read up to and including the next LF, one byte per read so that no byte after the header is consumed
    async fn read<S: Read>(&mut self, io: &mut S, total: &mut usize) -> Result<(), HandshakeError> {
        self.buf.clear();
        loop {
            let mut byte = [0u8; 1];
            read_exact(io, &mut byte).await.map_err(HandshakeError::Io)?;
            *total += 1;
            if *total > HEADERS_MAX {
                return Err(HandshakeError::Invalid);
            }
            match byte[0] {
                b'\n' => return Ok(()),
                b'\r' => {}
                b => {
                    let _ = self.buf.push(b);
                }
            }
        }
    }

    fn text(&self) -> &[u8] {
        &self.buf
    }
}

/// Status code of an `HTTP/1.1` status line
fn status_code(line: &[u8]) -> Option<u16> {
    let rest = line.strip_prefix(b"HTTP/1.1 ")?;
    let digits = rest.get(..3)?;
    digits
        .iter()
        .try_fold(0u16, |n, &d| d.is_ascii_digit().then(|| n * 10 + u16::from(d - b'0')))
}

/// Split a `name: value` header line and trim the value
fn header(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = line.iter().position(|&b| b == b':')?;
    let (name, value) = line.split_at(colon);
    Some((name, trim(value.get(1..)?)))
}

fn trim(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |e| e + 1);
    bytes.get(start..end).unwrap_or(&[])
}

/// `Sec-WebSocket-Accept` value for the `Sec-WebSocket-Key` value `key` (RFC 6455 section 4.2.2)
#[must_use]
pub fn accept_key(key: &[u8; 24]) -> [u8; 28] {
    let mut digest = Sha1::new();
    digest.update(key);
    digest.update(GUID);
    let mut accept = [0u8; 28];
    base64(&digest.finalize(), &mut accept);
    accept
}

/// Encode `input` as padded base64 (RFC 4648 section 4) into `out`, whose length must be `4 * ceil(input.len() / 3)`
fn base64(input: &[u8], out: &mut [u8]) {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (group, quad) in input.chunks(3).zip(out.chunks_mut(4)) {
        let b = [group[0], *group.get(1).unwrap_or(&0), *group.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, slot) in quad.iter_mut().enumerate() {
            *slot = if i <= group.len() {
                ALPHABET[(n >> (18 - 6 * i)) as usize & 0x3F]
            } else {
                b'='
            };
        }
    }
}
