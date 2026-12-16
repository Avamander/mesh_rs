//! ADVERT payload: an Ed25519-signed, unencrypted self-announcement.
//!
//! Wire layout: `public_key[32] | timestamp[u32 LE] | signature[64] | app_data[..]`.
//!
//! `app_data` (the bytes after the signature, clamped to [`MAX_ADVERT_DATA_SIZE`]) is itself
//! `flags[1] | [lat i32 LE, lon i32 LE if ADV_LATLON_MASK] | [feat1 u16 LE if ADV_FEAT1_MASK] |
//! [feat2 u16 LE if ADV_FEAT2_MASK] | [name bytes if ADV_NAME_MASK]`. The low nibble of `flags` is
//! the node role/type, and the high bits flag which optional fields follow.
//! The name has no on-wire NUL.
//!
//! The signature covers `public_key || timestamp || app_data` (raw, clamped to 32).
//! The decoded fields below are conveniences derived from that raw blob.

use alloc::vec::Vec;

use super::reader::Reader;
use super::state::{ContactName, contact_name};
use crate::crypto::sig;
use crate::types::ProtoError;

/// Node role / type: the advert flags-byte low nibble (`ADV_TYPE_*`).
/// [`Identity`](super::identity::Identity) originates one and [`Advert::role`] decodes one.
/// `Unknown` preserves any unmodelled nibble.
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
pub enum Role {
    /// `ADV_TYPE_NONE`
    None,
    /// `ADV_TYPE_CHAT`: companion / chat client, never repeats
    Chat,
    /// `ADV_TYPE_REPEATER`: infrastructure repeater that forwards packets
    Repeater,
    /// `ADV_TYPE_ROOM`: room server
    Room,
    /// `ADV_TYPE_SENSOR`: sensor node
    Sensor,
    /// Any other low-nibble value (holds the raw `0..=15` nibble)
    Unknown(u8),
}

impl Role {
    /// Decode from an advert flags byte (only the low nibble is the role)
    #[must_use]
    pub fn from_flags(flags: u8) -> Role {
        match flags & 0x0F {
            0 => Role::None,
            1 => Role::Chat,
            2 => Role::Repeater,
            3 => Role::Room,
            4 => Role::Sensor,
            other => Role::Unknown(other),
        }
    }

    /// The on-wire low-nibble value (`ADV_TYPE_*`), always in `0..=15`
    #[must_use]
    pub fn as_u8(self) -> u8 {
        match self {
            Role::None => 0,
            Role::Chat => 1,
            Role::Repeater => 2,
            Role::Room => 3,
            Role::Sensor => 4,
            Role::Unknown(v) => v & 0x0F,
        }
    }

    /// The role as `get role` names it, upstream's firmware role words where upstream has one
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Role::None => "none",
            Role::Chat => "companion",
            Role::Repeater => "repeater",
            Role::Room => "room_server",
            Role::Sensor => "sensor",
            Role::Unknown(_) => "unknown",
        }
    }
}

/// `flags` presence masks
pub const ADV_LATLON_MASK: u8 = 0x10;
pub const ADV_FEAT1_MASK: u8 = 0x20;
pub const ADV_FEAT2_MASK: u8 = 0x40;
pub const ADV_NAME_MASK: u8 = 0x80;

pub const MAX_ADVERT_DATA_SIZE: usize = 32;

const PUB_KEY_SIZE: usize = 32;
const TIMESTAMP_SIZE: usize = 4;
const SIGNATURE_SIZE: usize = 64;
/// Fixed region length: `pubkey + timestamp + signature` (app_data follows)
const FIXED_LEN: usize = PUB_KEY_SIZE + TIMESTAMP_SIZE + SIGNATURE_SIZE; // 100

#[derive(Eq, PartialEq, Debug)]
pub struct Advert {
    pub public_key: [u8; 32],
    pub timestamp: u32,
    pub signature: [u8; 64],
    /// Raw, on-wire `app_data` (clamped to [`MAX_ADVERT_DATA_SIZE`]).
    /// `app_data[0]` is the flags byte: low nibble = role, high bits = presence.
    pub app_data: Vec<u8>,
    /// Latitude / longitude in 1e-6 degrees (`Some` only when [`ADV_LATLON_MASK`] is set and
    /// present).
    pub lat: Option<i32>,
    pub lon: Option<i32>,
    /// Reserved feature words (`Some` only when [`ADV_FEAT1_MASK`] / [`ADV_FEAT2_MASK`] is set)
    pub feat1: Option<u16>,
    pub feat2: Option<u16>,
    /// Node name, non-empty when [`ADV_NAME_MASK`] is set (UTF-8, no on-wire NUL).
    /// Inlined because `app_data` is clamped to 32 bytes.
    pub name: ContactName,
}

struct AppFields {
    lat: Option<i32>,
    lon: Option<i32>,
    feat1: Option<u16>,
    feat2: Option<u16>,
    name: ContactName,
}

impl AppFields {
    fn empty() -> AppFields {
        AppFields {
            lat: None,
            lon: None,
            feat1: None,
            feat2: None,
            name: ContactName::new(),
        }
    }
}

/// Decode raw `app_data`, reporting a field truncated by the blob length as absent
fn decode_app_data(app_data: &[u8]) -> AppFields {
    let mut r = Reader::new(app_data);
    let Ok(flags) = r.u8() else {
        return AppFields::empty();
    };

    // Optional fields are positional, so a present-but-short field desyncs every later offset, and
    // parsing stops there.
    let mut fields = AppFields::empty();
    if flags & ADV_LATLON_MASK != 0 {
        // lat+lon are one 8-byte slot: set both or neither, never a half-read pair
        let (Ok(lat), Ok(lon)) = (r.i32_le(), r.i32_le()) else {
            return fields;
        };
        fields.lat = Some(lat);
        fields.lon = Some(lon);
    }
    if flags & ADV_FEAT1_MASK != 0 {
        let Ok(v) = r.u16_le() else {
            return fields;
        };
        fields.feat1 = Some(v);
    }
    if flags & ADV_FEAT2_MASK != 0 {
        let Ok(v) = r.u16_le() else {
            return fields;
        };
        fields.feat2 = Some(v);
    }
    if flags & ADV_NAME_MASK != 0 {
        fields.name = contact_name(r.rest());
    }

    fields
}

/// Encode raw `app_data` from fields (clamped to [`MAX_ADVERT_DATA_SIZE`]), returning the wire
/// bytes and the decoded view a fresh parse would yield.
/// A presence bit is set iff the field is supplied, a one-sided location writes both halves,
/// and only the trailing `name` clamps, cut on a codepoint boundary.
fn encode_app_data(
    role: Role,
    lat: Option<i32>,
    lon: Option<i32>,
    feat1: Option<u16>,
    feat2: Option<u16>,
    name: &[u8],
) -> (Vec<u8>, AppFields) {
    // A zero feature word is "absent" on the wire, so normalize Some(0) to None before presence
    // checks.
    let feat1 = feat1.filter(|&v| v != 0);
    let feat2 = feat2.filter(|&v| v != 0);
    let has_latlon = lat.is_some() || lon.is_some();
    let mut flags = role.as_u8();
    if has_latlon {
        flags |= ADV_LATLON_MASK;
    }
    if feat1.is_some() {
        flags |= ADV_FEAT1_MASK;
    }
    if feat2.is_some() {
        flags |= ADV_FEAT2_MASK;
    }
    // Whatever the fixed fields leave is the name's budget
    let fixed_len =
        1 + if has_latlon { 8 } else { 0 } + if feat1.is_some() { 2 } else { 0 } + if feat2.is_some() { 2 } else { 0 };
    let name = crate::text::truncate_utf8(name, MAX_ADVERT_DATA_SIZE.saturating_sub(fixed_len));
    if !name.is_empty() {
        flags |= ADV_NAME_MASK;
    }

    let mut out = Vec::with_capacity(fixed_len + name.len());
    out.push(flags);
    if has_latlon {
        out.extend_from_slice(&lat.unwrap_or(0).to_le_bytes());
        out.extend_from_slice(&lon.unwrap_or(0).to_le_bytes());
    }
    if let Some(f) = feat1 {
        out.extend_from_slice(&f.to_le_bytes());
    }
    if let Some(f) = feat2 {
        out.extend_from_slice(&f.to_le_bytes());
    }
    out.extend_from_slice(name);

    // lat/lon decode as both-or-neither (one-sided wrote 0 for the missing half)
    let fields = AppFields {
        lat: has_latlon.then(|| lat.unwrap_or(0)),
        lon: has_latlon.then(|| lon.unwrap_or(0)),
        feat1,
        feat2,
        name: contact_name(name),
    };
    (out, fields)
}

impl Advert {
    /// Build an unsigned (`signature == [0; 64]`) advert from decoded fields (`loc` is `(lat, lon)`
    /// in 1e-6 degrees). Sign by setting [`Advert::signature`] over [`Advert::signed_region`].
    #[must_use]
    pub fn from_fields(
        public_key: [u8; 32],
        timestamp: u32,
        role: Role,
        loc: Option<(i32, i32)>,
        feat1: Option<u16>,
        feat2: Option<u16>,
        name: &[u8],
    ) -> Advert {
        let (lat, lon) = loc.unzip();
        // Fields come back already matching a re-parse of `app_data`, no decode round-trip needed
        let (app_data, f) = encode_app_data(role, lat, lon, feat1, feat2, name);
        Advert {
            public_key,
            timestamp,
            signature: [0u8; 64],
            app_data,
            lat: f.lat,
            lon: f.lon,
            feat1: f.feat1,
            feat2: f.feat2,
            name: f.name,
        }
    }

    /// Node role / type, the low nibble of the `app_data` flags byte (empty `app_data` reads as 0)
    #[must_use]
    pub fn role(&self) -> Role {
        Role::from_flags(self.app_data.first().copied().unwrap_or(0))
    }

    /// Parse an ADVERT payload. `app_data` is the clamped remainder after the fixed region
    ///
    /// # Errors
    /// [`ProtoError::Truncated`] if shorter than the fixed `pubkey || ts || signature` region.
    pub fn parse(payload: &[u8]) -> Result<Advert, ProtoError> {
        let mut r = Reader::new(payload);
        let public_key = r.array32()?;
        let timestamp = r.u32_le()?;
        let signature = r.array::<SIGNATURE_SIZE>()?;

        let mut app_data = r.rest().to_vec();
        app_data.truncate(MAX_ADVERT_DATA_SIZE);
        let f = decode_app_data(&app_data);

        Ok(Advert {
            public_key,
            timestamp,
            signature,
            app_data,
            lat: f.lat,
            lon: f.lon,
            feat1: f.feat1,
            feat2: f.feat2,
            name: f.name,
        })
    }

    /// Serialize back to wire bytes: `pubkey || ts || signature || app_data`
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FIXED_LEN + self.app_data.len());
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&self.app_data);
        out
    }

    /// Bytes covered by the signature: `pubkey || ts (LE) || app_data` (signature field excluded)
    #[must_use]
    pub fn signed_region(&self) -> Vec<u8> {
        let mut m = Vec::with_capacity(PUB_KEY_SIZE + TIMESTAMP_SIZE + self.app_data.len());
        m.extend_from_slice(&self.public_key);
        m.extend_from_slice(&self.timestamp.to_le_bytes());
        m.extend_from_slice(&self.app_data);
        m
    }

    /// Verify the ADVERT's self-signature (the public key signs its own announcement).
    ///
    /// # Errors
    /// [`ProtoError::BadHeader`] for a bad key. [`ProtoError::BadMac`] if the signature is invalid.
    pub fn verify(&self) -> Result<(), ProtoError> {
        sig::verify(&self.public_key, &self.signed_region(), &self.signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use ed25519_dalek::{Signer, SigningKey};

    // Parse<->serialize round-trip, and verify() covers the raw-app_data signed region
    #[test]
    fn roundtrip_and_verify() {
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let mut a = Advert::from_fields(
            sk.verifying_key().to_bytes(),
            0x0102_0304,
            Role::Repeater,               // role 2
            Some((51_500_000, -100_000)), // lat / lon
            Some(0xBEEF),                 // feat1
            None,                         // feat2
            b"node-1",
        );
        a.signature = sk.sign(&a.signed_region()).to_bytes();

        let bytes = a.serialize();
        let parsed = Advert::parse(&bytes).unwrap();
        assert_eq!(parsed, a);
        assert_eq!(parsed.role(), Role::Repeater);
        assert_eq!(parsed.lat, Some(51_500_000));
        assert_eq!(parsed.lon, Some(-100_000));
        assert_eq!(parsed.feat1, Some(0xBEEF));
        assert_eq!(parsed.feat2, None);
        assert_eq!(parsed.name.as_slice(), b"node-1");
        assert!(parsed.verify().is_ok());

        // Tampering with a signed byte (raw app_data) must break verification
        let mut tampered = parsed;
        tampered.app_data[0] ^= 0x01;
        assert_eq!(tampered.verify(), Err(ProtoError::BadMac));
    }

    // High bits flag which optional fields follow: no options is the bare role byte, and a name
    // appends bytes.
    #[test]
    fn name_mask_no_nul() {
        let bare = Advert::from_fields([1u8; 32], 7, Role::Chat, None, None, None, b"");
        let parsed = Advert::parse(&bare.serialize()).unwrap();
        assert_eq!(parsed, bare);
        assert_eq!(parsed.app_data, vec![Role::Chat.as_u8()]);
        assert!(parsed.lat.is_none());
        assert!(parsed.name.is_empty());

        let named = Advert::from_fields([2u8; 32], 1, Role::Chat, None, None, None, b"hi");
        assert_eq!(named.app_data, vec![Role::Chat.as_u8() | ADV_NAME_MASK, b'h', b'i']);
        assert_eq!(named.name.as_slice(), b"hi");
    }

    // app_data clamps to 32 bytes by truncating the name alone, on a codepoint boundary
    #[test]
    fn name_budget_codepoint_cut() {
        /// (location, feat1, feat2, bytes the fixed fields consume after the flags byte)
        type BudgetCase = (Option<(i32, i32)>, Option<u16>, Option<u16>, usize);

        let big = [b'x'; 64];
        let cases: [BudgetCase; 4] = [
            (None, None, None, 0),
            (Some((1, 2)), None, None, 8),         // lat + lon, 4 bytes each
            (None, Some(0xBEEF), Some(0xF00D), 4), // two u16 feature words
            (Some((1, 2)), Some(0xBEEF), None, 10),
        ];
        for (loc, feat1, feat2, fixed) in cases {
            let a = Advert::from_fields([3u8; 32], 1, Role::Chat, loc, feat1, feat2, &big);
            assert_eq!(a.app_data.len(), MAX_ADVERT_DATA_SIZE);
            assert_eq!(
                a.name.as_slice(),
                vec![b'x'; MAX_ADVERT_DATA_SIZE - 1 - fixed].as_slice(),
                "name budget with {fixed} fixed bytes"
            );
            assert_eq!(Advert::parse(&a.serialize()).unwrap(), a);
        }

        // "é" is 2 bytes, so 16 copies exceed the 31-byte budget and truncate on a codepoint
        // boundary.
        let name = "é".repeat(16);
        let a = Advert::from_fields([3u8; 32], 1, Role::Chat, None, None, None, name.as_bytes());
        assert_eq!(a.name.len(), 30, "the straddling char is dropped whole");
    }

    // A present-but-short optional field halts decode rather than shifting a later field onto it
    #[test]
    fn short_field_stops_decode() {
        assert_eq!(Advert::parse(&[0u8; 10]), Err(ProtoError::Truncated));

        // LATLON + FEAT1 set, but only 2 trailing bytes, too short for the 8-byte lat/lon slot
        let flags = Role::Chat.as_u8() | ADV_LATLON_MASK | ADV_FEAT1_MASK;
        let f = decode_app_data(&[flags, 0xAA, 0xBB]);
        assert_eq!(f.lat, None);
        assert_eq!(f.lon, None);
        // feat1 must not be Some(0xBBAA) read from the lat slot
        assert_eq!(f.feat1, None);
        assert_eq!(f.feat2, None);
        assert!(f.name.is_empty());
    }
}
