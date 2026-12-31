//! Over-the-air frame format: 1-byte header, optional transport codes, multi-byte path, and
//! payload, plus the [`Path`] type and `path_length` codec.
//!
//! Multi-byte (1/2/3-byte) path hashes are supported throughout.
//! `hash_size` is encoded in `path_length` bits 6-7 (`0b11` is reserved and rejected).

use alloc::vec::Vec;

use super::reader::Reader;
use crate::types::ProtoError;

pub const MAX_PACKET: usize = 255;
pub const MAX_PAYLOAD: usize = 184;
pub const MAX_PATH_SIZE: usize = 64;
/// Max hop count: encoded in the low 6 bits (0..=5) of `path_length`, allowing 0..=63
pub const MAX_HOP_COUNT: usize = 63;
/// Highest payload-format version this implementation accepts.
/// v0 is the only format it decodes (1-byte hashes, 2-byte MAC), and v2-v3 are rejected.
/// Divergence: upstream drops the reserved v1 at parse, where a repeater here relays it without decoding the payload.
pub const MAX_PAYLOAD_VERSION: u8 = 1;

/// Routing mode (header bits 0-1, `ROUTE_TYPE_*` `0x00..=0x03`).
/// `Transport*` variants additionally include 4 transport-code bytes (two LE `u16`s).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum RouteType {
    TransportFlood = 0,
    Flood = 1,
    Direct = 2,
    TransportDirect = 3,
}

impl RouteType {
    #[must_use]
    pub fn from_bits(b: u8) -> RouteType {
        match b & 0b11 {
            0 => RouteType::TransportFlood,
            1 => RouteType::Flood,
            2 => RouteType::Direct,
            _ => RouteType::TransportDirect,
        }
    }
    #[must_use]
    pub fn has_transport_codes(self) -> bool {
        matches!(self, RouteType::TransportFlood | RouteType::TransportDirect)
    }
    #[must_use]
    pub fn is_direct(self) -> bool {
        matches!(self, RouteType::Direct | RouteType::TransportDirect)
    }
    #[must_use]
    pub fn is_flood(self) -> bool {
        matches!(self, RouteType::Flood | RouteType::TransportFlood)
    }
}

/// Payload type (header bits 2-5)
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum PayloadType {
    Req = 0x0,
    Response = 0x1,
    TxtMsg = 0x2,
    Ack = 0x3,
    Advert = 0x4,
    GrpTxt = 0x5,
    GrpData = 0x6,
    AnonReq = 0x7,
    Path = 0x8,
    Trace = 0x9,
    Multipart = 0xA,
    Control = 0xB,
    RawCustom = 0xF,
}

impl PayloadType {
    /// Recognize a payload-type nibble. `None` for unknown values, which a node can still route
    #[must_use]
    pub fn from_u8(v: u8) -> Option<PayloadType> {
        Some(match v {
            0x0 => PayloadType::Req,
            0x1 => PayloadType::Response,
            0x2 => PayloadType::TxtMsg,
            0x3 => PayloadType::Ack,
            0x4 => PayloadType::Advert,
            0x5 => PayloadType::GrpTxt,
            0x6 => PayloadType::GrpData,
            0x7 => PayloadType::AnonReq,
            0x8 => PayloadType::Path,
            0x9 => PayloadType::Trace,
            0xA => PayloadType::Multipart,
            0xB => PayloadType::Control,
            0xF => PayloadType::RawCustom,
            _ => return None,
        })
    }

    /// Extract the payload type from a frame's header byte (bits 2-5), the counterpart of
    /// [`RouteType::from_bits`]. Allows classifying a raw frame without decoding it.
    #[must_use]
    pub fn from_header(hdr: u8) -> Option<PayloadType> {
        PayloadType::from_u8((hdr >> 2) & 0x0F)
    }
}

/// Error returned when appending to a [`Path`] would exceed [`MAX_HOP_COUNT`] or [`MAX_PATH_SIZE`]
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub struct PathFull;

/// Ordered list of repeater path hashes of uniform byte width (`hash_size` in `1..=3`), bounded by
/// [`MAX_HOP_COUNT`] hops and [`MAX_PATH_SIZE`] bytes.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct Path {
    /// Per-hop hash width (`1..=3`)
    hash_size: u8,
    /// `hop_count * hash_size` bytes in packet order
    hops: Vec<u8>,
}

/// Returns whether `len` path bytes of `hash_size`-byte hashes fit the hop count and path buffer
fn fits(len: usize, hash_size: u8) -> bool {
    len <= MAX_PATH_SIZE && len / usize::from(hash_size) <= MAX_HOP_COUNT
}

impl Path {
    /// Creates a path of the given hash width containing `hops`.
    ///
    /// # Errors
    /// Returns [`ProtoError::BadHeader`] if `hash_size` is outside `1..=3` (only widths 1, 2, and 3
    /// are representable in the two-bit wire field) or if `hops` exceeds [`MAX_HOP_COUNT`] hashes
    /// or [`MAX_PATH_SIZE`] bytes.
    pub fn new(hash_size: u8, hops: Vec<u8>) -> Result<Path, ProtoError> {
        if !(1..=3).contains(&hash_size) || !fits(hops.len(), hash_size) {
            return Err(ProtoError::BadHeader);
        }
        Ok(Path { hash_size, hops })
    }

    /// An empty path with the given hash width
    ///
    /// # Errors
    /// [`ProtoError::BadHeader`] if `hash_size ∉ 1..=3` (see [`Path::new`]).
    pub fn empty(hash_size: u8) -> Result<Path, ProtoError> {
        Self::new(hash_size, Vec::new())
    }

    /// Per-hop hash width (`1..=3`)
    #[must_use]
    pub fn hash_size(&self) -> u8 {
        self.hash_size
    }

    /// Hop hash bytes in packet order
    #[must_use]
    pub fn hops(&self) -> &[u8] {
        &self.hops
    }

    /// Number of hops in the path (at most [`MAX_HOP_COUNT`])
    #[must_use]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "constructors and append methods bound the hop count to MAX_HOP_COUNT"
    )]
    pub fn hop_count(&self) -> u8 {
        (self.hops.len() / usize::from(self.hash_size)) as u8
    }
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hops.is_empty()
    }
    /// The next (leading) hop hash, if any
    #[must_use]
    pub fn first(&self) -> Option<&[u8]> {
        self.hops.get(..self.hash_size as usize)
    }
    /// True if the next hop equals the first `hash_size` bytes of `pubkey`
    #[must_use]
    pub fn matches_self(&self, pubkey: &[u8; 32]) -> bool {
        matches!(self.first(), Some(h) if h == &pubkey[..self.hash_size as usize])
    }
    /// Drop the leading hop (DIRECT forwarding, after a self-match)
    pub fn remove_self(&mut self) {
        let n = self.hash_size as usize;
        if self.hops.len() >= n {
            self.hops.drain(..n);
        }
    }
    /// Append the local node's hash (FLOOD forwarding records the traversed repeaters)
    ///
    /// # Errors
    /// [`PathFull`] when the path has no room for another hop, leaving it unchanged.
    pub fn append_self(&mut self, pubkey: &[u8; 32]) -> Result<(), PathFull> {
        if !self.has_room(usize::from(self.hash_size)) {
            return Err(PathFull);
        }
        self.hops.extend_from_slice(&pubkey[..usize::from(self.hash_size)]);
        Ok(())
    }

    /// Whether `n` more path bytes fit the hop count and path buffer
    #[must_use]
    pub fn has_room(&self, n: usize) -> bool {
        fits(self.hops.len() + n, self.hash_size)
    }

    /// Append the path-on-wire encoding (`path_len` byte then the hop bytes) to `out`
    ///
    /// # Errors
    /// [`ProtoError::BadHeader`] if `hops` isn't a whole number of `hash_size`-byte entries
    /// (otherwise the declared `hop_count` and the written bytes diverge).
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), ProtoError> {
        self.encode_extended(&[], out)
    }

    /// Like [`encode`](Path::encode), with `extra` bytes following the hops on the wire and counted
    /// in the `path_len` byte, as a TRACE relay records its SNR.
    ///
    /// # Errors
    /// [`ProtoError::BadHeader`] if the bytes aren't a whole number of `hash_size`-byte entries or
    /// take the path past its limits.
    pub fn encode_extended(&self, extra: &[u8], out: &mut Vec<u8>) -> Result<(), ProtoError> {
        let len = self.hops.len() + extra.len();
        if !len.is_multiple_of(usize::from(self.hash_size)) || !fits(len, self.hash_size) {
            return Err(ProtoError::BadHeader);
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "fits bounds the hop count to MAX_HOP_COUNT"
        )]
        let hop_count = (len / usize::from(self.hash_size)) as u8;
        out.push(pack_path_len(hop_count, self.hash_size));
        out.extend_from_slice(&self.hops);
        out.extend_from_slice(extra);
        Ok(())
    }

    /// Encode the `path_len` wire byte (`(hash_size - 1) << 6 | hop_count`)
    #[must_use]
    pub fn path_len_byte(&self) -> u8 {
        pack_path_len(self.hop_count(), self.hash_size)
    }

    /// Decode the path-on-wire encoding at the front of `bytes` (starting at the `path_len` byte).
    /// Returns the [`Path`] and the byte count consumed (`1 + hop bytes`).
    ///
    /// # Errors
    /// [`ProtoError::Truncated`] if `bytes` runs short.
    /// [`ProtoError::BadHeader`] for the reserved
    /// hash-size or a path over [`MAX_PATH_SIZE`] (never decode/cache an over-spec path).
    pub fn decode(bytes: &[u8]) -> Result<(Path, usize), ProtoError> {
        let mut r = Reader::new(bytes);
        let path = Path::read(&mut r)?;
        Ok((path, bytes.len() - r.remaining()))
    }

    /// Read the path-on-wire encoding (the `path_len` byte then the hop bytes) from `r`, advancing
    /// it. The single reader-based entry point every wire path field decodes through.
    ///
    /// # Errors
    /// [`ProtoError::Truncated`] if `r` runs short.
    /// [`ProtoError::BadHeader`] for the reserved
    /// hash-size or a path over [`MAX_PATH_SIZE`] (never decode/cache an over-spec path).
    pub fn read(r: &mut Reader) -> Result<Path, ProtoError> {
        Path::read_len_and_hops(r.u8()?, r)
    }

    /// Decode a path from its already-read `path_len` byte, taking the hop bytes from `r`.
    /// For fields whose length byte is inspected before decoding (e.g. a flood/unknown sentinel check).
    ///
    /// # Errors
    /// Same as [`Path::read`].
    pub fn read_len_and_hops(len_byte: u8, r: &mut Reader) -> Result<Path, ProtoError> {
        let (hop_count, hash_size) = decode_path_len(len_byte)?;
        let path_bytes = hop_count * hash_size as usize;
        if path_bytes > MAX_PATH_SIZE {
            return Err(ProtoError::BadHeader);
        }
        Ok(Path {
            hash_size,
            hops: r.take(path_bytes)?.to_vec(),
        })
    }
}

/// Decode the `path_length` byte into `(hop_count, hash_size)`, rejecting the reserved `0b11` size
///
/// # Errors
/// [`ProtoError::BadHeader`] if the hash-size bits are the reserved `0b11`.
pub fn decode_path_len(b: u8) -> Result<(usize, u8), ProtoError> {
    let hs_bits = b >> 6;
    if hs_bits == 3 {
        return Err(ProtoError::BadHeader); // reserved
    }
    Ok(((b & 0x3F) as usize, hs_bits + 1))
}

/// Encode `(hop_count, hash_size)` into the `path_length` byte
///
/// # Errors
/// [`ProtoError::BadHeader`] if `hop_count > MAX_HOP_COUNT` or `hash_size ∉ 1..=3`.
pub fn encode_path_len(hop_count: usize, hash_size: u8) -> Result<u8, ProtoError> {
    if hop_count > MAX_HOP_COUNT || !(1..=3).contains(&hash_size) {
        return Err(ProtoError::BadHeader);
    }
    Ok(pack_path_len(hop_count as u8, hash_size))
}

/// Pack a validated `(hop_count, hash_size)` into the `path_length` byte, the one encoding every
/// writer of the byte shares.
#[must_use]
pub const fn pack_path_len(hop_count: u8, hash_size: u8) -> u8 {
    ((hash_size - 1) << 6) | hop_count
}

/// A parsed MeshCore frame (pre-decrypt).
/// `payload` is raw: ciphertext+MAC for DMs, or the
/// plaintext signed blob for ADVERT.
#[derive(Eq, PartialEq, Debug)]
pub struct Frame {
    pub route: RouteType,
    /// Raw payload-type nibble. [`Frame::payload_kind`] gives the typed form
    pub payload_type: u8,
    pub version: u8,
    pub transport_codes: Option<[u16; 2]>,
    pub path: Path,
    pub payload: Vec<u8>,
}

impl Frame {
    /// Build a frame originated by this node, filling in the constant header defaults
    /// (`version: 0`, no transport codes). Caller supplies `route`, `path`, and `payload`.
    #[must_use]
    #[inline(never)]
    pub fn originate(route: RouteType, payload_type: PayloadType, path: Path, payload: Vec<u8>) -> Frame {
        Frame {
            route,
            payload_type: payload_type as u8,
            version: 0,
            transport_codes: None,
            path,
            payload,
        }
    }

    #[must_use]
    pub fn payload_kind(&self) -> Option<PayloadType> {
        PayloadType::from_u8(self.payload_type)
    }

    /// Serialized length in bytes
    #[must_use]
    pub fn wire_len(&self) -> usize {
        let codes_len = if self.transport_codes.is_some() { 4 } else { 0 };
        2 + codes_len + self.path.hops().len() + self.payload.len()
    }

    /// Whether the payload is in the v0 format, the only one decoded
    #[must_use]
    pub fn is_decodable(&self) -> bool {
        self.version == 0
    }

    /// Packet hash truncated to 8 bytes, as reported by observers.
    ///
    /// SHA-256 over: the payload-type byte, then (TRACE only, since those revisit nodes on the
    /// return path) the 2-byte little-endian `path_len`, then the payload.
    /// Path bytes are otherwise excluded so forwarders that mutate the path don't change the hash.
    #[must_use]
    pub fn packet_hash8(&self) -> [u8; 8] {
        self.hash8(&self.payload)
    }

    /// Key of the frame in the seen table.
    ///
    /// The [`packet_hash8`](Self::packet_hash8), except that a MULTIPART ACK is hashed without its control byte, so all
    /// wrapped copies of an ACK share a key that differs from the key of the plain ACK.
    /// The version is mixed in, so an undecoded v1 frame does not mark a v0 packet with the same payload as seen.
    #[must_use]
    pub fn seen_key(&self) -> u64 {
        let payload = match self.payload.split_first() {
            Some((&ctrl, inner))
                if self.is_decodable()
                    && self.payload_type == PayloadType::Multipart as u8
                    && ctrl & 0x0F == PayloadType::Ack as u8
                    && inner.len() >= 4 =>
            {
                inner
            }
            _ => self.payload.as_slice(),
        };
        u64::from_le_bytes(self.hash8(payload)) ^ u64::from(self.version)
    }

    fn hash8(&self, payload: &[u8]) -> [u8; 8] {
        let t = self.payload_type & 0x0F;
        // `path_len` is hashed as 2 LE bytes though the value fits one
        let path_len = if t == PayloadType::Trace as u8 {
            [self.path.path_len_byte(), 0]
        } else {
            [0, 0]
        };
        let trace = usize::from(t == PayloadType::Trace as u8);
        let frags: [&[u8]; 3] = [&[t], &path_len[..2 * trace], payload];
        let digest = crate::crypto::sha256(&frags);
        let mut out = [0u8; 8];
        out.copy_from_slice(&digest[..8]);
        out
    }

    /// Parse a complete over-the-air MeshCore frame.
    ///
    /// # Errors
    /// [`ProtoError::Truncated`] if bytes run out.
    /// [`ProtoError::BadHeader`] for the reserved
    /// hash-size, a payload version above [`MAX_PAYLOAD_VERSION`], an over-long path/payload, or an
    /// over-long packet.
    pub fn parse(bytes: &[u8]) -> Result<Frame, ProtoError> {
        if bytes.len() > MAX_PACKET {
            return Err(ProtoError::BadHeader);
        }
        let mut r = Reader::new(bytes);
        let hdr = r.u8()?;
        let route = RouteType::from_bits(hdr);
        let payload_type = (hdr >> 2) & 0x0F;
        let version = (hdr >> 6) & 0x03;
        if version > MAX_PAYLOAD_VERSION {
            return Err(ProtoError::BadHeader);
        }

        // 4 bytes = two LE u16, right after the header and before path_len (present only for the
        // Transport* route types).
        let transport_codes = if route.has_transport_codes() {
            Some([r.u16_le()?, r.u16_le()?])
        } else {
            None
        };

        // The path and payload share the remaining bytes, and Path::decode reports how many it took
        let tail = r.rest();
        let (path, consumed) = Path::decode(tail)?;
        let payload = tail.get(consumed..).unwrap_or(&[]).to_vec();
        if payload.len() > MAX_PAYLOAD {
            return Err(ProtoError::BadHeader);
        }

        Ok(Frame {
            route,
            payload_type,
            version,
            transport_codes,
            path,
            payload,
        })
    }

    /// Serialize back to wire bytes.
    ///
    /// # Errors
    /// [`ProtoError::BadHeader`] if fields exceed limits or transport-codes presence disagrees with
    /// the route type.
    pub fn serialize(&self) -> Result<Vec<u8>, ProtoError> {
        self.serialize_extending_path(&[])
    }

    /// Serialize with `extra` bytes appended to the path, so a relay records its hop without
    /// copying the frame.
    ///
    /// # Errors
    /// Same as [`serialize`](Frame::serialize), and [`Path::encode_extended`] for the extended path.
    pub fn serialize_extending_path(&self, extra: &[u8]) -> Result<Vec<u8>, ProtoError> {
        self.encode(extra, &self.payload)
    }

    /// Serialize using `payload` in place of the frame's own `payload` field, avoiding an
    /// intermediate copy when wrapping an existing buffer (such as a stored advert).
    ///
    /// # Errors
    /// Same as [`serialize`](Frame::serialize).
    pub fn serialize_with_payload(&self, payload: &[u8]) -> Result<Vec<u8>, ProtoError> {
        self.encode(&[], payload)
    }

    fn encode(&self, extra: &[u8], payload: &[u8]) -> Result<Vec<u8>, ProtoError> {
        if self.payload_type > 0x0F || self.version > 0x03 {
            return Err(ProtoError::BadHeader);
        }
        if self.route.has_transport_codes() != self.transport_codes.is_some() {
            return Err(ProtoError::BadHeader);
        }
        let codes_len = if self.transport_codes.is_some() { 4 } else { 0 };
        let mut out = Vec::with_capacity(2 + codes_len + self.path.hops().len() + extra.len() + payload.len());
        let hdr = (self.version << 6) | (self.payload_type << 2) | (self.route as u8);
        out.push(hdr);
        if let Some(tc) = self.transport_codes {
            out.extend_from_slice(&tc[0].to_le_bytes());
            out.extend_from_slice(&tc[1].to_le_bytes());
        }
        self.path.encode_extended(extra, &mut out)?;
        out.extend_from_slice(payload);
        if out.len() > MAX_PACKET || payload.len() > MAX_PAYLOAD {
            return Err(ProtoError::BadHeader);
        }
        Ok(out)
    }
}
