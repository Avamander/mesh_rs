//! Group channel unit tests: PSK hashing and GRP_TXT/GRP_DATA seal/parse round-trips

use mesh_core::proto::meshcore::dm;
use mesh_core::proto::meshcore::group::*;
use mesh_core::proto::meshcore::txt::{self, TxtType};
use mesh_core::types::ProtoError;

// A 128-bit key padded to 32 bytes hashes like its 16-byte form (length depends on significant
// bytes, not slice length), while a real 256-bit key hashes all 32.
#[test]
fn padded_psk_hash() {
    let bare = GroupChannel::from_psk(&[0xABu8; 16]).unwrap();
    let mut padded32 = [0u8; 32];
    padded32[..16].copy_from_slice(&[0xABu8; 16]);
    let padded = GroupChannel::from_psk(&padded32).unwrap();
    assert_eq!(padded.key_len, 16, "zero upper half is a 128-bit key");
    assert_eq!(padded.channel_hash(), bare.channel_hash());

    let full = GroupChannel::from_psk(&[0xABu8; 32]).unwrap();
    assert_eq!(full.key_len, 32, "nonzero upper half is a 256-bit key");
    assert_ne!(full.channel_hash(), bare.channel_hash());
}

#[test]
fn wrong_length_psk_rejected() {
    assert!(GroupChannel::from_psk(&[0u8; 32]).is_ok());
    for len in [0, 15, 17, 20, 24, 33, 64] {
        assert!(GroupChannel::from_psk(&vec![0u8; len]).is_err());
    }
}

// build then parse composes to identity under a 128- and a 256-bit key: the payload leads with the
// channel hash, decrypts under the secret, and recovers the folded name and a multi-block body.
#[test]
fn text_roundtrip() {
    let channels = [
        GroupChannel::from_psk(&[0x42u8; 16]).unwrap(),
        GroupChannel::from_psk(&[0x7Eu8; 32]).unwrap(),
    ];
    let text = b"hello group, a body long enough to span two cipher blocks";
    for ch in channels {
        let payload = ch.build(TxtType::Plain, 0, 0x1122_3344, b"alice", text).unwrap();
        assert_eq!(payload[0], ch.channel_hash(), "payload leads with channel hash");

        assert_eq!(
            ch.parse(&payload).unwrap(),
            GroupMsg {
                channel_hash: ch.channel_hash(),
                timestamp: 0x1122_3344,
                name: b"alice".to_vec(),
                text: text.to_vec(),
                well_formed: true,
            },
            "{}-bit channel",
            ch.key_len * 8
        );
    }

    // Golden vector for a 256-bit key, whose MAC is keyed over all 32 bytes
    let wire = [
        0x3a, 0x9c, 0x82, 0x59, 0x7f, 0xa8, 0x3c, 0xa8, 0xfe, 0x1c, 0x44, 0x42, 0xb2, 0x31, 0x43, 0x8c, 0xbb, 0xe1,
        0x43,
    ];
    let ch = GroupChannel::from_psk(&[0x7Eu8; 32]).unwrap();
    assert_eq!(ch.build(TxtType::Plain, 0, 0x1122_3344, b"alice", b"hi").unwrap(), wire);
}

// A payload for one channel must not parse under a different channel: a differing 1-byte hash is
// rejected outright, and a colliding hash still fails the MAC under the wrong key.
#[test]
fn wrong_channel_rejected() {
    let a = GroupChannel::from_psk(&[1u8; 16]).unwrap();
    let b = GroupChannel::from_psk(&[2u8; 16]).unwrap();
    // These two PSKs hash to different bytes, so a foreign payload is rejected on the hash alone
    assert_ne!(a.channel_hash(), b.channel_hash());

    type Parse = fn(&GroupChannel, &[u8]) -> Result<(), ProtoError>;
    let text: Parse = |ch, payload| ch.parse(payload).map(|_| ());
    let data: Parse = |ch, payload| ch.parse_data(payload).map(|_| ());
    let cases: [(&str, Vec<u8>, Parse); 2] = [
        (
            "a text post",
            a.build(TxtType::Plain, 0, 1, b"a", b"secret").unwrap(),
            text,
        ),
        ("a data post", a.build_data(0x10, b"\x01\x02\x03").unwrap(), data),
    ];

    for (label, payload, parse) in cases {
        assert_eq!(
            parse(&b, &payload),
            Err(ProtoError::Other("group channel hash mismatch")),
            "{label}"
        );
        // Same hash, wrong key: a payload whose leading byte matches b's hash but whose body a
        // sealed fails the MAC under b's secret.
        let mut forged = payload.clone();
        forged[0] = b.channel_hash();
        assert_eq!(parse(&b, &forged), Err(ProtoError::BadMac), "{label}");
    }
}

// A body with no `": "` delimiter yields an empty name and the whole body as text.
// The split is at the first delimiter, so a name is recovered when the message body contains `": "`.
#[test]
fn name_split_edge_cases() {
    let ch = GroupChannel::from_psk(&[3u8; 16]).unwrap();

    // No delimiter at all: seal an inner whose body was never name-folded
    let inner = txt::build(1, TxtType::Plain, 0, b"nodelim");
    let mut bare = Vec::new();
    bare.push(ch.channel_hash());
    bare.extend_from_slice(&dm::encrypt_then_mac(&ch.secret, &inner).unwrap());
    let msg = ch.parse(&bare).unwrap();
    assert_eq!(msg.name, b"");
    assert_eq!(msg.text, b"nodelim");

    // Delimiter inside the body: split on the first occurrence keeps the rest intact
    let p = ch.build(TxtType::Plain, 0, 1, b"carol", b"ratio 3: 1 win").unwrap();
    let m = ch.parse(&p).unwrap();
    assert_eq!(m.name, b"carol");
    assert_eq!(m.text, b"ratio 3: 1 win");

    // An empty sender name folds the delimiter too, and the wire body ": text" splits back to an
    // empty name with the text intact.
    assert_eq!(fold_name(b"", b"hi"), b": hi");
    let p = ch.build(TxtType::Plain, 0, 2, b"", b"hi").unwrap();
    let m = ch.parse(&p).unwrap();
    assert_eq!(m.name, b"");
    assert_eq!(m.text, b"hi");
}

// GRP_DATA build then parse composes to identity: the payload leads with the channel hash,
// decrypts under the secret, recovers the data-type and blob, zero-pad stripped at declared length.
#[test]
fn data_roundtrip() {
    // A realistic position-style blob: lat/lon as two LE i32 plus an altitude i16
    let mut position = Vec::new();
    position.extend_from_slice(&59_437_000_i32.to_le_bytes());
    position.extend_from_slice(&24_745_000_i32.to_le_bytes());
    position.extend_from_slice(&30_i16.to_le_bytes());

    // (channel, data_type, blob)
    let cases = [
        (GroupChannel::from_psk(&[0x42u8; 16]).unwrap(), 0x0123u16, position),
        (GroupChannel::from_psk(&[0x7Eu8; 32]).unwrap(), 0xBEEF, Vec::new()),
    ];
    for (ch, data_type, blob) in cases {
        let payload = ch.build_data(data_type, &blob).unwrap();
        assert_eq!(payload[0], ch.channel_hash(), "payload leads with channel hash");

        assert_eq!(
            ch.parse_data(&payload).unwrap(),
            GroupData {
                channel_hash: ch.channel_hash(),
                data_type,
                data: blob,
            }
        );
    }
}

// A blob past the per-frame cap is rejected before sealing. data_type 0 is reserved and never
// originated, while 0xFFFF (developer) and any other non-zero kind are accepted.
#[test]
fn build_data_limits() {
    let ch = GroupChannel::from_psk(&[1u8; 16]).unwrap();
    // (data_type, blob, expected error)
    let cases = [
        (1u16, vec![0u8; MAX_GROUP_DATA_LEN], None, "blob at the cap"),
        (
            1,
            vec![0u8; MAX_GROUP_DATA_LEN + 1],
            Some(ProtoError::Other("group data blob too long")),
            "blob past the cap",
        ),
        (
            DATA_TYPE_RESERVED,
            b"x".to_vec(),
            Some(ProtoError::Other("group data_type 0 is reserved")),
            "reserved type",
        ),
        (DATA_TYPE_DEV, b"x".to_vec(), None, "developer namespace"),
        (1, b"x".to_vec(), None, "ordinary type"),
    ];
    for (data_type, blob, want, why) in cases {
        assert_eq!(ch.build_data(data_type, &blob).err(), want, "{why}");
    }
}

// A declared data_len longer than the decrypted inner is rejected, not read past the buffer
#[test]
fn data_len_past_inner() {
    let ch = GroupChannel::from_psk(&[9u8; 16]).unwrap();
    // Inner declares 200 blob bytes but the sealed inner only holds a single cipher block
    let inner = [0x34u8, 0x12, 200];
    let mut payload = Vec::new();
    payload.push(ch.channel_hash());
    payload.extend_from_slice(&dm::encrypt_then_mac(&ch.secret, &inner).unwrap());
    assert_eq!(ch.parse_data(&payload), Err(ProtoError::Truncated));
}
