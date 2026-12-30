//! Voice channel packet: `kind(1) || codec(1) || session(u32 LE) || sequence(u16 LE) || body || tag(4)`.
//!
//! Each direction of a session has an encryption key and an authentication key.
//! A key is `HMAC-SHA256(secret, "meshcore-rs voice v1" || session(u32 LE) || nonce(u32 LE) || sender || purpose)`.
//! `secret` is the shared secret of the two contacts, `session` is the caller's random ID from `Invite`, and
//! `nonce` is the callee's random number from `Accept`.
//! `sender` is 1 for packets of the caller and 2 for packets of the callee, and `purpose` is 1 for encryption and 2
//! for authentication.
//! The caller is the node whose invite was accepted.
//! The encryption key is the first 16 bytes of the HMAC.
//!
//! The body is encrypted with AES-128-CTR.
//! The counter block is `kind(1) || session(u32 LE) || sequence(u16 LE) || 0(5) || block(u32 BE)`.
//! The sequence number starts at 0, increases by 1 for every packet of a direction and is not reused, so a sender
//! stops after 65,536 packets.
//! The tag is the first 4 bytes of HMAC-SHA256 over the header and the encrypted body.
//!
//! A key is reused only by a later call with the same contact, the same session ID and the same nonce.

use subtle::ConstantTimeEq;

use super::preset::CodecMode;
use crate::crypto::{aes_ecb, mac};
use crate::proto::meshcore::call::SessionId;
use crate::proto::meshcore::reader::Reader;

/// Length in bytes of the fields before the body
pub const HEADER_LEN: usize = 8;
/// Length in bytes of the truncated HMAC after the body
pub const TAG_LEN: usize = 4;
/// Length in bytes of a packet without its body
pub const OVERHEAD: usize = HEADER_LEN + TAG_LEN;
/// Length in bytes of the longest body of a packet without audio, [`PacketKind::Config`]
pub const SIGNAL_BODY_MAX: usize = 3;
/// Length in bytes of the longest LoRa packet
pub const MAX_PACKET: usize = 255;
/// Length in bytes of the longest body
pub const MAX_BODY: usize = MAX_PACKET - OVERHEAD;

const AES_BLOCK: usize = 16;
/// Keystream length in bytes for the longest body, a whole number of AES blocks
const KEYSTREAM_MAX: usize = MAX_BODY.div_ceil(AES_BLOCK) * AES_BLOCK;

const KEY_LABEL: &[u8; 20] = b"meshcore-rs voice v1";
const PURPOSE_ENCRYPT: u8 = 1;
const PURPOSE_AUTHENTICATE: u8 = 2;

/// Kind byte of a voice packet
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketKind {
    /// Presence of the sender on the voice channel, with a 1-byte body: 1 after receiving a session packet, 0 before
    Ready = 1,
    /// Codec frames of a transmission
    Audio = 2,
    /// End of a transmission
    TalkEnd = 3,
    /// End of the call
    HangUp = 4,
    /// Configuration change during the call.
    /// The body is the [`VoiceConfig::code`](super::VoiceConfig::code) as u16 LE and the [`ConfigStep`].
    Config = 5,
}

/// Last body byte of a [`PacketKind::Config`] packet
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigStep {
    /// The sender requests a change to the configuration
    Request = 0,
    /// The sender changes to the configuration
    Accepted = 1,
    /// The sender does not support the configuration
    Refused = 2,
}

impl ConfigStep {
    pub(super) fn from_wire(v: u8) -> Option<ConfigStep> {
        match v {
            0 => Some(ConfigStep::Request),
            1 => Some(ConfigStep::Accepted),
            2 => Some(ConfigStep::Refused),
            _ => None,
        }
    }
}

impl PacketKind {
    fn from_wire(v: u8) -> Option<PacketKind> {
        match v {
            1 => Some(PacketKind::Ready),
            2 => Some(PacketKind::Audio),
            3 => Some(PacketKind::TalkEnd),
            4 => Some(PacketKind::HangUp),
            5 => Some(PacketKind::Config),
            _ => None,
        }
    }
}

/// Side of a call (the caller is the node whose invite was accepted)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Caller,
    Callee,
}

impl Role {
    /// Role of the peer in the call
    #[must_use]
    pub const fn peer(self) -> Role {
        match self {
            Role::Caller => Role::Callee,
            Role::Callee => Role::Caller,
        }
    }

    /// Sender byte of the key derivation for packets sent by this role
    const fn sender(self) -> u8 {
        match self {
            Role::Caller => 1,
            Role::Callee => 2,
        }
    }
}

/// Reason a voice packet was not built or not accepted
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoiceError {
    /// The packet is shorter than a header and a tag, or longer than a LoRa packet
    Truncated,
    /// The body is longer than [`MAX_BODY`]
    BodyTooLong,
    /// The output buffer is shorter than the packet
    BufferTooSmall,
    /// The sender has used all 65,536 sequence numbers of the session
    SequenceExhausted,
    /// The session ID is not the ID of this call
    WrongSession,
    /// The tag does not match the header and body
    BadTag,
    /// The kind byte is not a [`PacketKind`]
    UnknownKind,
    /// The codec byte is not the codec of this call
    WrongCodec,
    /// The sequence number is not above the last accepted sequence number
    Replayed,
    /// The AES backend failed
    Cipher,
}

/// Random values from both nodes used to derive the session voice keys
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkId {
    /// Session ID from `CallMessage::Invite`, drawn by the caller
    pub session: SessionId,
    /// Nonce from `CallMessage::Accept`, drawn by the callee
    pub nonce: u32,
}

/// Keys for packets from one sender in a call
struct Keys {
    encrypt: [u8; 16],
    authenticate: [u8; 32],
}

impl Keys {
    fn derive(secret: &[u8; 32], link: LinkId, sender: Role) -> Keys {
        let full = derive_key(secret, link, sender, PURPOSE_ENCRYPT);
        let mut encrypt = [0u8; 16];
        encrypt.copy_from_slice(&full[..16]);
        Keys {
            encrypt,
            authenticate: derive_key(secret, link, sender, PURPOSE_AUTHENTICATE),
        }
    }
}

fn derive_key(secret: &[u8; 32], link: LinkId, sender: Role, purpose: u8) -> [u8; 32] {
    let mut info = [0u8; KEY_LABEL.len() + 10];
    info[..KEY_LABEL.len()].copy_from_slice(KEY_LABEL);
    info[KEY_LABEL.len()..KEY_LABEL.len() + 4].copy_from_slice(&link.session.0.to_le_bytes());
    info[KEY_LABEL.len() + 4..KEY_LABEL.len() + 8].copy_from_slice(&link.nonce.to_le_bytes());
    info[KEY_LABEL.len() + 8] = sender.sender();
    info[KEY_LABEL.len() + 9] = purpose;
    mac::hmac_sha256(secret, &info)
}

/// XOR `body` with the AES-128-CTR keystream of the packet `kind`, `session` and `sequence`
fn apply_keystream(
    key: &[u8; 16],
    kind: u8,
    session: SessionId,
    sequence: u16,
    body: &mut [u8],
) -> Result<(), VoiceError> {
    if body.is_empty() {
        return Ok(());
    }
    let mut keystream = [0u8; KEYSTREAM_MAX];
    let used = keystream
        .get_mut(..body.len().div_ceil(AES_BLOCK) * AES_BLOCK)
        .ok_or(VoiceError::BodyTooLong)?;
    for (block, counter) in used.as_chunks_mut::<AES_BLOCK>().0.iter_mut().enumerate() {
        counter[0] = kind;
        counter[1..5].copy_from_slice(&session.0.to_le_bytes());
        counter[5..7].copy_from_slice(&sequence.to_le_bytes());
        // A body has at most 16 blocks
        counter[12..].copy_from_slice(&(block as u32).to_be_bytes());
    }
    aes_ecb::encrypt_blocks_in_place(key, used).map_err(|_| VoiceError::Cipher)?;
    for (b, k) in body.iter_mut().zip(used.iter()) {
        *b ^= k;
    }
    Ok(())
}

/// Sender for voice packets from the local node in one session
pub struct VoiceTx {
    keys: Keys,
    session: SessionId,
    codec: CodecMode,
    /// Sequence number of the next packet, `None` after the last sequence number was used
    next: Option<u16>,
}

impl VoiceTx {
    /// Create a sender for `local` in `link` using the shared secret of the two contacts
    #[must_use]
    pub fn new(secret: &[u8; 32], link: LinkId, local: Role, codec: CodecMode) -> VoiceTx {
        VoiceTx {
            keys: Keys::derive(secret, link, local),
            session: link.session,
            codec,
            next: Some(0),
        }
    }

    /// Set the codec byte of the next packets.
    /// The sequence numbers continue, because the keys are the same.
    pub fn set_codec(&mut self, codec: CodecMode) {
        self.codec = codec;
    }

    /// Build the packet of `kind` with `body` at the start of `out` and return its length.
    /// A failed call does not consume a sequence number.
    ///
    /// # Errors
    /// [`VoiceError::BodyTooLong`], [`VoiceError::BufferTooSmall`], [`VoiceError::SequenceExhausted`] or
    /// [`VoiceError::Cipher`].
    pub fn seal(&mut self, kind: PacketKind, body: &[u8], out: &mut [u8]) -> Result<usize, VoiceError> {
        if body.len() > MAX_BODY {
            return Err(VoiceError::BodyTooLong);
        }
        let signed_len = HEADER_LEN + body.len();
        let packet = out.get_mut(..signed_len + TAG_LEN).ok_or(VoiceError::BufferTooSmall)?;
        let sequence = self.next.ok_or(VoiceError::SequenceExhausted)?;
        let (signed, tag) = packet.split_at_mut(signed_len);
        let (header, cipher) = signed.split_at_mut(HEADER_LEN);
        header[0] = kind as u8;
        header[1] = self.codec.wire();
        header[2..6].copy_from_slice(&self.session.0.to_le_bytes());
        header[6..8].copy_from_slice(&sequence.to_le_bytes());
        cipher.copy_from_slice(body);
        apply_keystream(&self.keys.encrypt, kind as u8, self.session, sequence, cipher)?;
        let full = mac::hmac_sha256(&self.keys.authenticate, signed);
        tag.copy_from_slice(&full[..TAG_LEN]);
        self.next = sequence.checked_add(1);
        Ok(signed_len + TAG_LEN)
    }
}

/// An accepted voice packet with its decrypted body
#[derive(Debug, PartialEq, Eq)]
pub struct VoicePacket<'a> {
    pub kind: PacketKind,
    pub sequence: u16,
    pub body: &'a [u8],
}

/// Receiver for voice packets from the peer in one session
pub struct VoiceRx {
    keys: Keys,
    session: SessionId,
    codec: CodecMode,
    /// Sequence number of the last accepted packet, `None` before the first
    last: Option<u16>,
}

impl VoiceRx {
    /// Create a receiver for `local` in `link` using the shared secret of the two contacts
    #[must_use]
    pub fn new(secret: &[u8; 32], link: LinkId, local: Role, codec: CodecMode) -> VoiceRx {
        VoiceRx {
            keys: Keys::derive(secret, link, local.peer()),
            session: link.session,
            codec,
            last: None,
        }
    }

    /// Set the codec byte of the packets that are accepted from now on
    pub fn set_codec(&mut self, codec: CodecMode) {
        self.codec = codec;
    }

    /// Check a received packet and decrypt its body in place.
    /// A packet is accepted only with a sequence number above the last accepted number, so a repeated packet and a
    /// packet that arrives after a later packet are dropped.
    ///
    /// # Errors
    /// [`VoiceError::Truncated`], [`VoiceError::WrongSession`], [`VoiceError::BadTag`], [`VoiceError::UnknownKind`],
    /// [`VoiceError::WrongCodec`], [`VoiceError::Replayed`] or [`VoiceError::Cipher`].
    pub fn open<'a>(&mut self, packet: &'a mut [u8]) -> Result<VoicePacket<'a>, VoiceError> {
        if packet.len() < OVERHEAD || packet.len() > MAX_PACKET {
            return Err(VoiceError::Truncated);
        }
        let (signed, tag) = packet.split_at_mut(packet.len() - TAG_LEN);
        let mut r = Reader::new(signed);
        let (Ok(kind_byte), Ok(codec), Ok(session), Ok(sequence)) = (r.u8(), r.u8(), r.u32_le(), r.u16_le()) else {
            return Err(VoiceError::Truncated);
        };
        if SessionId(session) != self.session {
            return Err(VoiceError::WrongSession);
        }
        let full = mac::hmac_sha256(&self.keys.authenticate, signed);
        if !bool::from(full[..TAG_LEN].ct_eq(tag)) {
            return Err(VoiceError::BadTag);
        }
        let kind = PacketKind::from_wire(kind_byte).ok_or(VoiceError::UnknownKind)?;
        if codec != self.codec.wire() {
            return Err(VoiceError::WrongCodec);
        }
        if self.last.is_some_and(|last| sequence <= last) {
            return Err(VoiceError::Replayed);
        }
        let (_, body) = signed.split_at_mut(HEADER_LEN);
        apply_keystream(&self.keys.encrypt, kind_byte, self.session, sequence, body)?;
        self.last = Some(sequence);
        Ok(VoicePacket { kind, sequence, body })
    }
}
