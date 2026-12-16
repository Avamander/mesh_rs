//! Group channels (GRP_TXT = 0x05 / GRP_DATA = 0x06).
//!
//! Wire layout: `[ channel_hash(1) || mac(2) || ciphertext ]`, the same encrypt-then-MAC primitive as DMs, but keyed by
//! the channel PSK instead of an ECDH secret: AES-128 key = `secret[..16]`, and the HMAC is keyed over the 16-byte PSK
//! (`secret[..16]`), not the whole buffer.
//! A 128-bit channel's upper 16 bytes are zero, so this tags identically to keying over all 32.
//! A 256-bit PSK keys the HMAC over its lower half only, so the two differ.
//! `channel_hash = SHA-256(secret[..key_len])[0]`.
//!
//! `GRP_TXT` plaintext mirrors `TXT_MSG` (`ts || control || text`) and prepends the sender name
//! into the text as `"name: message"` because the packet contains no per-sender identity field.
//! Only `TXT_TYPE_PLAIN` is used, and the inner format reuses [`super::txt`].
//!
//! `GRP_DATA` shares the same channel envelope, with a binary datagram inner payload `data_type(2 LE) || data_len(1) ||
//! blob(data_len)` rather than text.
//! `data_type` selects an application kind and `blob` is its opaque payload.
//! The protocol defines no per-type blob layout, reserving only `data_type == 0` ([`DATA_TYPE_RESERVED`], rejected on
//! send) and `0xFFFF` ([`DATA_TYPE_DEV`], the developer/experimental namespace).
//! See [`GroupChannel::parse_data`] and [`GroupChannel::build_data`].

use alloc::vec::Vec;

use super::limits::max_group_text_len;
use super::reader::Reader;
use super::txt::TxtType;
use super::{dm, txt};
use crate::types::ProtoError;

/// Largest locally originated GRP_DATA blob.
/// The inner `data_type(2) || data_len(1) || blob` plus the channel-hash byte and the cipher's block padding must fit
/// one 184-byte packet payload, capping the blob at `184 - 16 - 3 = 165` bytes, and `data_len` is a single byte.
pub const MAX_GROUP_DATA_LEN: usize = 165;

/// Reserved `GRP_DATA` `data_type` (`0`): rejected on send.
/// Values in `1..=0xFFFF` are application-defined datagram types with opaque payload blobs.
pub const DATA_TYPE_RESERVED: u16 = 0x0000;

/// Developer/experimental GRP_DATA `data_type` namespace, for prototyping channel-datagram apps
pub const DATA_TYPE_DEV: u16 = 0xFFFF;

/// A configured group channel (pre-shared key)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupChannel {
    /// 32-byte secret buffer. For a 128-bit channel the PSK occupies `[..16]` and `[16..]` is zero
    pub secret: [u8; 32],
    /// Significant PSK length (16 for 128-bit, 32 for 256-bit), used for the channel hash
    pub key_len: usize,
    /// Flood scope for originations on this channel: `Default` uses the node's scope resolution,
    /// `Key` and `Unscoped` override it per channel, and `Pinned` locks the scope to the channel's
    /// region name (outranking even a live session override). Local config only.
    pub scope: super::FloodScope,
    /// Cached `SHA-256(secret[..key_len])[0]`, the on-wire channel id.
    /// The secret is immutable after construction, so this is computed once at construction, and the group RX path
    /// filters channels by it per inbound packet.
    /// Private to keep it in sync with `secret`/`key_len`.
    hash: u8,
}

impl GroupChannel {
    /// Construct from a 16- or 32-byte PSK, zero-extending to 32.
    /// Any other length is rejected: a truncated or padded key yields a channel hash no peer agrees on.
    pub fn from_psk(psk: &[u8]) -> Result<GroupChannel, ProtoError> {
        if psk.len() != 16 && psk.len() != 32 {
            return Err(ProtoError::Other("group PSK must be 16 or 32 bytes"));
        }
        let mut secret = [0u8; 32];
        secret[..psk.len()].copy_from_slice(psk);
        Ok(GroupChannel::from_secret(secret))
    }

    /// Construct from a 128-bit PSK, the built-in channels' form, with no error path to format
    pub fn from_psk16(psk: &[u8; 16]) -> GroupChannel {
        let mut secret = [0u8; 32];
        secret[..16].copy_from_slice(psk);
        GroupChannel::from_secret(secret)
    }

    /// Significant key length follows the stored secret, not the input length: an all-zero upper half marks a 128-bit
    /// key (hash 16 bytes), otherwise 256-bit (hash 32).
    /// A 128-bit channel pasted in its 32-byte canonical form still hashes 16 bytes, matching peers.
    fn from_secret(secret: [u8; 32]) -> GroupChannel {
        let key_len = if secret[16..] == [0u8; 16] { 16 } else { 32 };
        let hash = crate::crypto::sha256(&[&secret[..key_len]])[0];
        GroupChannel {
            secret,
            key_len,
            scope: super::FloodScope::Default,
            hash,
        }
    }

    /// The well-known "Public" channel that nodes ship pre-configured (base64 PSK
    /// `izOH6cXN6mrJ5e26oRXNcg==`).
    pub fn public() -> GroupChannel {
        const PUBLIC_PSK: [u8; 16] = [
            0x8B, 0x33, 0x87, 0xE9, 0xC5, 0xCD, 0xEA, 0x6A, 0xC9, 0xE5, 0xED, 0xBA, 0xA1, 0x15, 0xCD, 0x72,
        ];
        GroupChannel::from_psk16(&PUBLIC_PSK)
    }

    /// A public hashtag channel keyed by name: the 128-bit PSK is `SHA-256(name)[..16]`, where
    /// `name` keeps its leading '#', so anyone with the name can read the channel.
    pub fn from_hashtag(name: &str) -> GroupChannel {
        let digest = crate::crypto::sha256(&[name.as_bytes()]);
        let mut psk = [0u8; 16];
        psk.copy_from_slice(&digest[..16]);
        GroupChannel::from_psk16(&psk)
    }

    /// On-wire 1-byte channel identifier = first byte of `SHA-256(secret[..key_len])`, cached at
    /// construction.
    #[must_use]
    pub fn channel_hash(&self) -> u8 {
        self.hash
    }

    /// Build a group payload `channel_hash(1) || mac(2) || ciphertext` for this channel.
    ///
    /// The inner plaintext uses the `TXT_MSG` layout `ts || control || "name: text"`.
    /// The sender name is prepended into the text because a group packet has no separate sender field, and the text is
    /// truncated so the combined payload fits [`MAX_TEXT_LEN`](super::limits::MAX_TEXT_LEN).
    /// It is sealed with the channel PSK via encrypt-then-MAC, with the MAC keyed over the 16-byte PSK.
    ///
    /// # Errors
    /// [`ProtoError::Decrypt`] if the cipher layer rejects the (block-aligned) inner.
    pub fn build(
        &self,
        txt_type: TxtType,
        attempt: u8,
        timestamp: u32,
        name: &[u8],
        text: &[u8],
    ) -> Result<Vec<u8>, ProtoError> {
        let text = text.get(..max_group_text_len(name.len())).unwrap_or(text);
        let folded = fold_name(name, text);
        let inner = txt::build(timestamp, txt_type, attempt, &folded);
        let sealed = dm::encrypt_then_mac_group(&self.secret, &inner)?;
        let mut payload = Vec::with_capacity(1 + sealed.len());
        payload.push(self.channel_hash());
        payload.extend_from_slice(&sealed);
        Ok(payload)
    }

    /// Parse a group payload `channel_hash(1) || mac(2) || ciphertext` for this channel.
    ///
    /// Checks the leading channel hash, MAC-verifies and decrypts with the channel secret, parses the TXT_MSG inner,
    /// and recovers `(name, text)` from the `"name: text"` folding.
    /// Only `TXT_TYPE_PLAIN` is accepted on the wire.
    ///
    /// # Errors
    /// [`ProtoError::Other`] if the channel hash does not match.
    /// [`ProtoError::Truncated`] / [`ProtoError::BadMac`] / [`ProtoError::Decrypt`] from the cipher layer (a wrong key
    /// fails the MAC).
    /// [`ProtoError::Unsupported`] if the inner is not a plain text message.
    pub fn parse(&self, payload: &[u8]) -> Result<GroupMsg, ProtoError> {
        let (&hash, sealed) = payload.split_first().ok_or(ProtoError::Truncated)?;
        if hash != self.channel_hash() {
            return Err(ProtoError::Other("group channel hash mismatch"));
        }
        let raw = dm::mac_then_decrypt_group(&self.secret, sealed)?;
        let inner = txt::parse(&raw)?;
        // Group text is only ever TXT_TYPE_PLAIN.
        // Any other inner type is rejected, e.g. a SIGNED_PLAIN whose 4-byte sender prefix would be mistaken for
        // message text.
        if inner.txt_type != TxtType::Plain {
            return Err(ProtoError::Unsupported);
        }
        let well_formed = raw.get(5..).is_some_and(txt::is_text_and_padding);
        let (name, text) = split_name(inner.text);
        Ok(GroupMsg {
            channel_hash: hash,
            timestamp: inner.timestamp,
            name,
            text,
            well_formed,
        })
    }

    /// Build a `GRP_DATA` payload `channel_hash(1) || mac(2) || ciphertext` for this channel.
    ///
    /// The inner payload is the binary datagram `data_type(2 LE) || data_len(1) || blob`, sealed with the channel PSK
    /// via encrypt-then-MAC.
    /// Unlike `GRP_TXT`, the inner payload has no timestamp.
    /// The `blob` layout is application-defined and is not inspected here.
    ///
    /// # Errors
    /// [`ProtoError::Other`] if `data_type` is [`DATA_TYPE_RESERVED`] (0) or `data` exceeds
    /// [`MAX_GROUP_DATA_LEN`]. [`ProtoError::Decrypt`] if the cipher layer rejects the inner.
    pub fn build_data(&self, data_type: u16, data: &[u8]) -> Result<Vec<u8>, ProtoError> {
        // data_type 0 is reserved for future use and is never originated
        if data_type == DATA_TYPE_RESERVED {
            return Err(ProtoError::Other("group data_type 0 is reserved"));
        }
        if data.len() > MAX_GROUP_DATA_LEN {
            return Err(ProtoError::Other("group data blob too long"));
        }
        let mut inner = Vec::with_capacity(3 + data.len());
        inner.extend_from_slice(&data_type.to_le_bytes());
        #[expect(
            clippy::cast_possible_truncation,
            reason = "data.len() is capped at MAX_GROUP_DATA_LEN (165) < 256, so it fits the u8 length"
        )]
        inner.push(data.len() as u8);
        inner.extend_from_slice(data);
        let sealed = dm::encrypt_then_mac_group(&self.secret, &inner)?;
        let mut payload = Vec::with_capacity(1 + sealed.len());
        payload.push(self.channel_hash());
        payload.extend_from_slice(&sealed);
        Ok(payload)
    }

    /// Parse a GRP_DATA payload `channel_hash(1) || mac(2) || ciphertext` for this channel.
    ///
    /// Same channel envelope as GRP_TXT, but the decrypted inner is a structured binary datagram `data_type(2 LE) ||
    /// data_len(1) || blob(data_len)` rather than text.
    /// The cipher zero-pads the inner to a block boundary, so `data_len` gives the true blob length and the trailing
    /// pad is dropped.
    ///
    /// # Errors
    /// [`ProtoError::Other`] if the channel hash does not match.
    /// [`ProtoError::BadMac`] / [`ProtoError::Decrypt`] from the cipher layer (a wrong key fails the MAC).
    /// [`ProtoError::Truncated`] if the inner is shorter than its declared `data_len`.
    pub fn parse_data(&self, payload: &[u8]) -> Result<GroupData, ProtoError> {
        let (&hash, sealed) = payload.split_first().ok_or(ProtoError::Truncated)?;
        if hash != self.channel_hash() {
            return Err(ProtoError::Other("group channel hash mismatch"));
        }
        let mut raw = dm::mac_then_decrypt_group(&self.secret, sealed)?;
        let mut r = Reader::new(&raw);
        let data_type = r.u16_le()?;
        let data_len = usize::from(r.u8()?);
        // The blob must fit the decrypted inner, so a declared length past the cipher pad is junk
        r.take(data_len)?;
        // Reuse the decrypted buffer as the blob, dropping the 3-byte header and the cipher pad
        raw.drain(..3);
        raw.truncate(data_len);
        Ok(GroupData {
            channel_hash: hash,
            data_type,
            data: raw,
        })
    }
}

/// Whether a channel name starts with a reserved prefix (`#` public hashtag, `+` region channel,
/// `$` private region).
#[must_use]
pub fn reserved_channel_prefix(name: &[u8]) -> bool {
    matches!(name.first(), Some(b'#' | b'+' | b'$'))
}

/// Locked flood scope of a region channel, or `None` for any other slot.
///
/// A channel named `+` followed by 1..=29 bytes of lowercase alphanumerics and hyphens (with no `#`), whose PSK is the
/// 16-byte hashtag derivation of the full name, always floods under the region its name specifies (upstream proposal
/// meshcore-dev/MeshCore#2908).
/// The lock is re-derived from the name and secret on construction.
/// If any condition is not met (for example, a `+` name paired with a custom key), the channel is treated as an
/// ordinary private channel.
#[must_use]
pub fn region_channel_scope(name: &[u8], secret: &[u8; 32], key_len: usize) -> Option<[u8; 16]> {
    let scope = region_name_scope(name)?;
    key_derives_from_name(name, secret, key_len).then_some(scope)
}

/// Region scope for a `+name` channel name, or `None` for any other name.
/// The caller verifies that the channel's key derives from the name before locking the slot to it.
#[must_use]
pub fn region_name_scope(name: &[u8]) -> Option<[u8; 16]> {
    let bare = name.strip_prefix(b"+")?;
    // Reject `#` after `+` so a region has only one canonical channel key
    if bare.first() == Some(&b'#') {
        return None;
    }
    let bare = super::transport::normalize_region_name(core::str::from_utf8(bare).ok()?)?;
    Some(super::transport::derive_region_key(bare))
}

/// Whether `secret[..key_len]` is the 16-byte hashtag derivation of the channel's full name
/// (prefix included).
#[must_use]
pub fn key_derives_from_name(name: &[u8], secret: &[u8; 32], key_len: usize) -> bool {
    key_len == 16 && secret[..16] == crate::crypto::sha256(&[name])[..16]
}

/// Decoded group text message: channel hash, sender name extracted from the text,
/// inner timestamp, and message body.
#[derive(Eq, PartialEq, Debug)]
pub struct GroupMsg {
    /// 1-byte channel identifier the message was decrypted under
    pub channel_hash: u8,
    pub timestamp: u32,
    /// Sender display name: the part before the first `": "`, or empty if the body has no delimiter
    pub name: Vec<u8>,
    /// Message body: the part after the first `": "`, or the whole body if there is no delimiter
    pub text: Vec<u8>,
    /// Whether the decrypted body passed [`txt::is_text_and_padding`]
    pub well_formed: bool,
}

/// Decoded `GRP_DATA` binary datagram: a structured channel broadcast (e.g. position or telemetry).
/// Unlike [`GroupMsg`], the inner payload has no timestamp, only an application `data_type` and raw
/// payload bytes.
#[derive(Eq, PartialEq, Debug)]
pub struct GroupData {
    /// 1-byte channel identifier the datagram was decrypted under
    pub channel_hash: u8,
    /// Application data-type discriminant (u16 LE).
    /// Application-defined: the protocol fixes no blob layout per type, reserving only 0 ([`DATA_TYPE_RESERVED`]) and
    /// 0xFFFF ([`DATA_TYPE_DEV`]).
    pub data_type: u16,
    /// The opaque payload blob, exactly `data_len` bytes (the trailing cipher zero-pad is
    /// stripped). Its structure is application-defined and is never decoded here.
    pub data: Vec<u8>,
}

/// Format `"name: text"` for the wire: the display name is placed in the message body because a group packet has no
/// separate sender field.
/// The `": "` delimiter is emitted even for an empty name.
#[must_use]
pub fn fold_name(name: &[u8], text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + 2 + text.len());
    out.extend_from_slice(name);
    out.extend_from_slice(b": ");
    out.extend_from_slice(text);
    out
}

/// Recover `(name, text)` from a `"name: text"` body, splitting on the first `": "`.
/// A body with no delimiter has an empty name and is taken verbatim as the text.
fn split_name(mut content: Vec<u8>) -> (Vec<u8>, Vec<u8>) {
    if let Some(i) = content.windows(2).position(|w| w == b": ") {
        let text = content.split_off(i + 2);
        content.truncate(i);
        (content, text)
    } else {
        (Vec::new(), content)
    }
}
