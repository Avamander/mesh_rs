//! Transport codes: per-region keyed tags scoping TRANSPORT_FLOOD/DIRECT packets.
//!
//! A region has a 16-byte key derived from its name.
//! Transport-routed packets have a 2-byte code = `HMAC-SHA256(region_key, payload_type || payload)[0..2]`.
//! Repeaters forward TRANSPORT_FLOOD only if the code matches a configured region.

use alloc::vec::Vec;

use crate::crypto::mac;

/// Derive a region's 16-byte transport key from its name (e.g. `"#nl-li"`): `SHA-256(name)[..16]`.
/// The string is hashed as given.
/// Region-table code goes through [`derive_region_key`] so that a
/// bare and a `#`-prefixed spelling of one region can never yield two keys.
#[must_use]
pub fn region_key(name: &str) -> [u8; 16] {
    let digest = crate::crypto::sha256(&[name.as_bytes()]);
    digest[..16].try_into().unwrap()
}

/// Longest bare region name in bytes: names go on the wire in a 31-byte NUL-terminated field
/// that also holds the `#` prefix.
pub const MAX_REGION_NAME_LEN: usize = 29;

/// Reduce a region-name spelling to its canonical bare form: one leading `#` stripped, then
/// 1..=29 bytes of lowercase alphanumerics and hyphens.
/// Anything else (including `$`-prefixed
/// private regions, which have non-derivable keys) is rejected.
#[must_use]
pub fn normalize_region_name(input: &str) -> Option<&str> {
    let bare = input.strip_prefix('#').unwrap_or(input);
    let valid = (1..=MAX_REGION_NAME_LEN).contains(&bare.len())
        && bare
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    valid.then_some(bare)
}

/// The one region-key derivation: hash the `#`-prefixed form of a bare name, so every input path
/// produces the key used for mesh flood routing.
#[must_use]
pub fn derive_region_key(bare: &str) -> [u8; 16] {
    let digest = crate::crypto::sha256(&[b"#", bare.as_bytes()]);
    digest[..16].try_into().unwrap()
}

/// The transport keys a node relays TRANSPORT_FLOOD for, derived from its region table: the keys of
/// the entries not deny-flagged. The forward filter never holds keys the table cannot name.
#[must_use]
pub fn derived_transport_keys(regions: &[Region]) -> Vec<[u8; 16]> {
    regions.iter().filter(|r| !r.deny_flood).map(|r| r.key).collect()
}

/// Compute the 2-byte transport code for a packet under `key`: first two LE bytes of
/// HMAC-SHA256. `0x0000`/`0xFFFF` are remapped to `0x0001`/`0xFFFE`.
#[must_use]
pub fn calc_transport_code(key: &[u8; 16], payload_type: u8, payload: &[u8]) -> u16 {
    transport_code_of(key, &transport_code_input(payload_type, payload))
}

/// HMAC input of a packet's transport code: the payload type byte followed by the payload.
/// Built once for a packet that is checked against several keys.
#[must_use]
pub fn transport_code_input(payload_type: u8, payload: &[u8]) -> alloc::vec::Vec<u8> {
    let mut data = alloc::vec::Vec::with_capacity(1 + payload.len());
    data.push(payload_type);
    data.extend_from_slice(payload);
    data
}

/// Transport code under `key` for `input` from [`transport_code_input`]
#[must_use]
pub fn transport_code_of(key: &[u8; 16], input: &[u8]) -> u16 {
    let digest = mac::hmac_sha256(key, input);
    match u16::from_le_bytes(digest[..2].try_into().unwrap()) {
        0 => 1,
        0xFFFF => 0xFFFE,
        code => code,
    }
}

/// Region that a received frame's transport scope matched in the region table, stamped on the chat events delivered
/// by the frame.
/// A code is a one-way tag, so an unmatched code has no region and the raw value is all a client has to identify the
/// scope a message arrived under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxScope {
    /// No code was resolved: a plain flood, a TRANSPORT_FLOOD under the wildcard code 0 (which no
    /// region key ever yields), or a DIRECT frame.
    /// Scope detection is flood-only, so a
    /// TRANSPORT_DIRECT code reads as unscoped too.
    Unscoped,
    /// The code matched a region in the table, known or served, or a channel's pinned scope
    Known {
        /// The matched entry's index in the region table, `None` for a pinned channel scope
        region: Option<u8>,
    },
    /// The code matched nothing in the table
    Unknown { code: u16 },
}

/// Largest region-name list (bytes) exported in an anonymous regions reply, bounding the response
/// to one packet payload.
pub const MAX_REGION_NAMES_LEN: usize = 160;

/// A transport region in this node's table: bare name, 16-byte key, and whether flooding is denied
/// Deny-flagged entries are a companion's known regions, never exported or relayed.
/// The rest are served.
/// The bounded set resides in node config and is enumerated in anonymous regions replies.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Region {
    pub name: Vec<u8>,
    pub key: [u8; 16],
    pub deny_flood: bool,
}

impl Region {
    /// Build a served region from any spelling of its name (`"nl-li"` or `"#nl-li"`): the bare form
    /// is stored and the key derived from the `#`-prefixed form. `None` for an invalid name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Region> {
        let bare = normalize_region_name(name)?;
        Some(Region {
            name: bare.as_bytes().to_vec(),
            key: derive_region_key(bare),
            deny_flood: false,
        })
    }
}

/// Parse a regions reply's comma-separated name list (untrusted input): the list ends at the first
/// NUL (the cipher's zero pad), each entry is normalized to its canonical bare form, entries
/// failing bare-name rules (including the `*` plain-flood wildcard) are dropped, a name repeated in
/// the same reply counts once (a reporter's own repeats must not inflate its count once folded into
/// the region table), and the result is capped at the region-table budget.
#[must_use]
pub fn parse_region_names(bytes: &[u8]) -> Vec<Vec<u8>> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let mut names: Vec<Vec<u8>> = Vec::new();
    for part in bytes[..end].split(|&b| b == b',') {
        let Ok(s) = core::str::from_utf8(part) else {
            continue;
        };
        let Some(bare) = normalize_region_name(s) else {
            continue;
        };
        if names.iter().any(|n| n.as_slice() == bare.as_bytes()) {
            continue;
        }
        if names.len() >= crate::budget::REGIONS_CAP {
            break;
        }
        names.push(bare.as_bytes().to_vec());
    }
    names
}

/// Comma-separated names of the local node's flood regions, led by `*` when plain (unscoped) flood
/// is also relayed, bounded to `MAX_REGION_NAMES_LEN`. Used for anonymous regions replies.
#[must_use]
pub fn export_region_names(regions: &[Region], plain_flood_relayed: bool) -> Vec<u8> {
    let mut served = regions.iter().filter(|r| !r.deny_flood).map(|r| r.name.as_slice());
    export_names(&mut served, plain_flood_relayed)
}

/// Join names with commas, `*` first if requested, cut on a name boundary at `MAX_REGION_NAMES_LEN`
fn export_names(names: &mut dyn Iterator<Item = &[u8]>, lead_wildcard: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if lead_wildcard {
        out.push(b'*');
    }
    for name in names {
        let sep = usize::from(!out.is_empty());
        if out.len() + sep + name.len() > MAX_REGION_NAMES_LEN {
            break;
        }
        if sep == 1 {
            out.push(b',');
        }
        out.extend_from_slice(name);
    }
    out
}

/// Longest hashtag channel name in bytes after the `#`, which fits the NUL-terminated channel name field
pub const MAX_HASHTAG_NAME_LEN: usize = super::companion::CHANNEL_NAME_SIZE - 2;

/// Whether `name` is a discoverable public hashtag channel: a leading `#` and then 1..=30 bytes of
/// UTF-8 with no control, space or `,` byte, hashed verbatim (case included) into the channel key.
/// `#$` names are reserved and rejected, as is anything a `+` region or bare name spells.
#[must_use]
pub fn is_hashtag_channel_name(name: &[u8]) -> bool {
    let Some(rest) = name.strip_prefix(b"#") else {
        return false;
    };
    (1..=MAX_HASHTAG_NAME_LEN).contains(&rest.len())
        && rest[0] != b'$'
        && core::str::from_utf8(rest).is_ok()
        && !rest.iter().any(|&b| b <= b' ' || b == 0x7F || b == b',')
}

/// Parse a channels reply's comma-separated name list (untrusted input): the list ends at the first
/// NUL (the cipher's zero pad), each entry must be a hashtag channel name and is kept verbatim, a
/// name repeated in the same reply counts once, and the result is capped at the discovered budget.
#[must_use]
pub fn parse_channel_names(bytes: &[u8]) -> Vec<Vec<u8>> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let mut names: Vec<Vec<u8>> = Vec::new();
    for part in bytes[..end].split(|&b| b == b',') {
        if !is_hashtag_channel_name(part) || names.iter().any(|n| n.as_slice() == part) {
            continue;
        }
        if names.len() >= crate::budget::DISCOVERED_CHANNELS_CAP {
            break;
        }
        names.push(part.to_vec());
    }
    names
}

/// Comma-separated names of the public hashtag channels this node advertises, bounded to
/// `MAX_REGION_NAMES_LEN`. Used for anonymous channels replies, empty when none is advertised.
#[must_use]
pub fn export_channel_names(names: &[Vec<u8>]) -> Vec<u8> {
    export_names(&mut names.iter().map(Vec::as_slice), false)
}

#[cfg(test)]
mod tests {
    use super::super::header::{Frame, PayloadType, RouteType};
    use super::*;

    // Golden vector: a GRP_TXT on a made-up channel, scoped to a made-up region.
    // The pinned key and code come from an independent HMAC-SHA256 reference.
    // The code is encoded LE right after the header, and a parse of the wire recovers it.
    #[test]
    fn code_golden_vector() {
        use super::super::group::GroupChannel;
        use super::super::header::Path;
        use super::super::txt::TxtType;

        let key = region_key("#test-region");
        assert_eq!(key[0], 0xA4, "region_key is SHA-256(name)[..16]");

        let payload = GroupChannel::from_psk16(&[0x5C; 16])
            .build(TxtType::Plain, 0, 1_750_000_000, b"tester", b"scoped hello")
            .unwrap();
        let code = calc_transport_code(&key, PayloadType::GrpTxt as u8, &payload);
        assert_eq!(code, 0x8ADC, "HMAC-SHA256(key, type || payload)[..2] read LE");

        let frame = Frame {
            route: RouteType::TransportFlood,
            payload_type: PayloadType::GrpTxt as u8,
            version: 0,
            transport_codes: Some([code, 0]),
            path: Path::empty(1).unwrap(),
            payload,
        };
        let wire = frame.serialize().unwrap();
        assert_eq!(
            wire[..6],
            [0x14, 0xDC, 0x8A, 0x00, 0x00, 0x00],
            "header, codes, path_len"
        );

        let parsed = Frame::parse(&wire).unwrap();
        assert_eq!(parsed.route, RouteType::TransportFlood);
        assert_eq!(parsed.payload_type, PayloadType::GrpTxt as u8);
        assert_eq!(parsed.transport_codes, Some([0x8ADC, 0]));
        assert_eq!(
            calc_transport_code(&key, parsed.payload_type, &parsed.payload),
            0x8ADC,
            "the receiver recomputes the code from the parsed payload"
        );
    }

    // Every accepted spelling of a region name reduces to one bare form and one key, the hash of
    // the '#'-prefixed form. Anything outside bare-name rules is rejected rather than hashed as-is.
    #[test]
    fn region_name_normalized() {
        let long29 = core::str::from_utf8(&[b'x'; 29]).unwrap();
        let long30 = core::str::from_utf8(&[b'x'; 30]).unwrap();
        let cases: &[(&str, Option<&str>)] = &[
            ("nl-li", Some("nl-li")),
            ("#nl-li", Some("nl-li")),
            ("0-9a", Some("0-9a")),
            (long29, Some(long29)),
            (long30, None),
            ("", None),
            ("#", None),
            ("NL-LI", None),
            ("nl li", None),
            ("nl_li", None),
            ("$private", None),
            ("##nl", None),
        ];
        for (input, bare) in cases {
            assert_eq!(normalize_region_name(input), *bare, "{input:?}");
        }

        assert_eq!(
            derive_region_key("nl-li"),
            region_key("#nl-li"),
            "the derive helper hashes the '#'-prefixed form"
        );
        let bare = Region::from_name("nl-li").unwrap();
        let prefixed = Region::from_name("#nl-li").unwrap();
        assert_eq!(bare, prefixed, "both spellings build the identical region");
        assert_eq!(bare.name, b"nl-li", "the bare form is what is stored");
        assert!(Region::from_name("#NL-LI").is_none());
    }

    // The regions reply enumerates served (non-denied) names, and leads with the '*' wildcard when
    // plain unscoped flood is relayed too, matching the firmware's exportNamesTo.
    #[test]
    fn export_wildcard_first() {
        let served = Region::from_name("nl-li").unwrap();
        let mut known = Region::from_name("usa").unwrap();
        known.deny_flood = true;

        assert_eq!(export_region_names(&[], false), b"");
        assert_eq!(export_region_names(&[], true), b"*");
        assert_eq!(export_region_names(&[served.clone(), known.clone()], true), b"*,nl-li");
        assert_eq!(
            export_region_names(&[served, known], false),
            b"nl-li",
            "denied regions are never exported"
        );
    }

    // Table-multiplied struct: a new field must consciously re-budget the region table
    // (`budget::REGIONS_CAP` entries per node).
    #[test]
    fn region_size_tripwire() {
        assert!(
            core::mem::size_of::<Region>() <= 48,
            "Region = {}",
            core::mem::size_of::<Region>()
        );
    }
}
