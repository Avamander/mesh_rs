//! Text-message codec tests: control byte, extended-attempt tail, and C-string truncation

use mesh_core::proto::meshcore::txt::*;
use mesh_core::types::ProtoError;

// Our build/parse compose to identity for every type whose attempt fits in the control byte
#[test]
fn roundtrip_every_type() {
    // (type, timestamp, attempt, text)
    let cases = [
        (TxtType::Plain, 0x1234_5678u32, 2u8, &b"hello mesh"[..]),
        (TxtType::CliData, 0xDEAD_BEEF, 0, &b"ping"[..]),
        (TxtType::CliCommand, 0x0BAD_F00D, 1, &b"get config"[..]),
    ];
    for (txt_type, timestamp, attempt, text) in cases {
        let wire = build(timestamp, txt_type, attempt, text);
        assert_eq!(
            parse(&wire).unwrap(),
            TxtMsg {
                timestamp,
                txt_type,
                attempt,
                sender_prefix: None,
                text: text.to_vec(),
            },
            "{txt_type:?}"
        );
    }
}

// The control byte at offset 4 is `(txt_type << 2) | (attempt & 3)`, so plain vs CLI-data of the
// same attempt differ only there, giving different ACK CRC input.
#[test]
fn control_byte_type_bits() {
    let plain = build(7, TxtType::Plain, 1, b"hi");
    let cli = build(7, TxtType::CliData, 1, b"hi");
    assert_eq!(plain[4], 0x01, "plain, attempt 1");
    assert_eq!(cli[4], 0x05, "CLI-data, attempt 1 = (1<<2)|1");
    assert_ne!(
        canonical_inner(7, TxtType::Plain, 1, b"hi"),
        canonical_inner(7, TxtType::CliData, 1, b"hi")
    );
}

// An attempt > 3 is sent past the 2-bit control field as a wire-only [0x00, attempt] tail,
// recovered after the cipher's zero-padding.
#[test]
fn high_attempt_roundtrip() {
    // attempt fits in the control byte: the wire bytes are the canonical inner
    let base = canonical_inner(7, TxtType::Plain, 2, b"hi");
    assert_eq!(build(7, TxtType::Plain, 2, b"hi"), base);

    // attempt > 3: canonical inner unchanged, wire appends the extended-attempt tail
    let hi_base = canonical_inner(7, TxtType::Plain, 5, b"hi");
    let hi_wire = build(7, TxtType::Plain, 5, b"hi");
    assert_eq!(&hi_wire[..hi_base.len()], &hi_base[..]);
    assert_eq!(&hi_wire[hi_base.len()..], &[0x00, 5]);

    let mut wire = build(1, TxtType::Plain, 5, b"hi");
    wire.resize(16, 0); // simulate dm::encrypt_then_mac's zero-padding to a block multiple
    let got = parse(&wire).unwrap();
    assert_eq!(got.attempt, 5);
    assert_eq!(got.text, b"hi");
}

// SIGNED_PLAIN has a 4-byte sender prefix at bytes 5..9, text from offset 9, and never reads an
// extended attempt even if the body ends in `[0x00, >3]`.
#[test]
fn signed_plain_prefix() {
    let mut inner = Vec::new();
    inner.extend_from_slice(&7u32.to_le_bytes());
    inner.push((TxtType::SignedPlain as u8) << 2); // attempt 0
    inner.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]); // author pubkey prefix
    inner.extend_from_slice(b"room post");
    inner.resize(32, 0); // dm zero-padding to a block multiple

    assert_eq!(
        parse(&inner).unwrap(),
        TxtMsg {
            timestamp: 7,
            txt_type: TxtType::SignedPlain,
            attempt: 0,
            sender_prefix: Some([0xAA, 0xBB, 0xCC, 0xDD]),
            text: b"room post".to_vec(),
        }
    );
}

// Malformed inners are rejected: an unknown type field, and a buffer too short for header + a body
// byte.
#[test]
fn parse_reject_table() {
    // SIGNED_PLAIN needs the 9-byte header plus a text byte
    let mut signed_no_text = 9u32.to_le_bytes().to_vec();
    signed_no_text.push((TxtType::SignedPlain as u8) << 2);
    signed_no_text.extend_from_slice(&[1, 2, 3, 4]); // prefix only, no text
    // Type field = 4, which is undefined
    let mut unknown_type = build(0, TxtType::Plain, 0, b"x");
    unknown_type[4] = 4u8 << 2;
    let cases = [
        (signed_no_text, ProtoError::Truncated, "SIGNED_PLAIN without text"),
        (unknown_type, ProtoError::Unsupported, "undefined type field"),
        (vec![0u8; 5], ProtoError::Truncated, "short buffer"),
    ];
    for (inner, want, why) in cases {
        assert_eq!(parse(&inner), Err(want), "{why}");
    }
}

// ack_inner reconstructs what the sender hashed: Plain is canonical_inner, SIGNED_PLAIN splices the
// prefix between control and text and never has the extended-attempt tail.
#[test]
fn ack_inner_matches_sender() {
    let plain = TxtMsg {
        timestamp: 7,
        txt_type: TxtType::Plain,
        attempt: 2,
        sender_prefix: None,
        text: b"hi".to_vec(),
    };
    assert_eq!(plain.ack_inner(), canonical_inner(7, TxtType::Plain, 2, b"hi"));

    let signed = TxtMsg {
        timestamp: 7,
        txt_type: TxtType::SignedPlain,
        attempt: 0,
        sender_prefix: Some([1, 2, 3, 4]),
        text: b"post".to_vec(),
    };
    let mut expected = canonical_inner(7, TxtType::SignedPlain, 0, &[]);
    expected.extend_from_slice(&[1, 2, 3, 4]);
    expected.extend_from_slice(b"post");
    assert_eq!(signed.ack_inner(), expected);
}

// Text is a C string: parse and canonical_inner both end at the first NUL, so both sides hash the
// same region.
#[test]
fn interior_nul_truncates() {
    let mut wire = 1u32.to_le_bytes().to_vec();
    wire.push((TxtType::Plain as u8) << 2); // attempt 0
    wire.extend_from_slice(b"ab\0\x01rest"); // interior NUL, 0x01 (<=3) is no extended attempt
    wire.resize(16, 0); // dm zero-padding to a block multiple

    let got = parse(&wire).unwrap();
    assert_eq!(got.text, b"ab");
    assert_eq!(got.attempt, 0);
    assert_eq!(got.ack_inner(), canonical_inner(1, TxtType::Plain, 0, b"ab"));
    assert_eq!(
        canonical_inner(1, TxtType::Plain, 0, b"ab\0cd"),
        canonical_inner(1, TxtType::Plain, 0, b"ab"),
    );
    // build inherits the truncation from its canonical_inner base
    assert_eq!(
        build(1, TxtType::Plain, 0, b"ab\0cd"),
        canonical_inner(1, TxtType::Plain, 0, b"ab"),
    );
}
