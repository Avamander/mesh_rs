//! Region-channel tests: the `+name` key and scope derivation, with its reject table

use super::*;

// The upstream proposal's vector: `+test` keys as SHA-256("+test")[..16] and locks to region
// "test", the key the mesh floods "#test" under.
#[test]
fn upstream_vector() {
    let ch = GroupChannel::from_hashtag("+test");
    assert_eq!(
        ch.secret[..16],
        [
            0x08, 0x00, 0xA3, 0x52, 0xC8, 0xF9, 0xE7, 0xF9, 0x30, 0xCE, 0xD5, 0x4F, 0x4C, 0xAF, 0x31, 0xB8
        ],
    );
    assert_eq!(
        group::region_channel_scope(b"+test", &ch.secret, ch.key_len),
        Some(transport::derive_region_key("test")),
    );
}

// The lock needs the `+` prefix, a valid bare region name, and the 16-byte hashtag key together.
// Anything else is an ordinary slot, so a `+` name over a foreign key is a private channel.
#[test]
fn reject_table() {
    let full_digest = crate::crypto::sha256(&[b"+test".as_slice()]);
    let cases: &[(&[u8], GroupChannel)] = &[
        (b"#test", GroupChannel::from_hashtag("#test")),
        (b"+BC", GroupChannel::from_hashtag("+BC")),
        (b"+#test", GroupChannel::from_hashtag("+#test")),
        (b"+", GroupChannel::from_hashtag("+")),
        (b"+test", GroupChannel::from_psk(&[7u8; 16]).unwrap()),
        // The right leading bytes under a 256-bit key miss, since peers key 16 bytes
        (b"+test", GroupChannel::from_psk(&full_digest).unwrap()),
    ];
    for (name, ch) in cases {
        assert_eq!(
            group::region_channel_scope(name, &ch.secret, ch.key_len),
            None,
            "{:?}",
            core::str::from_utf8(name)
        );
    }
}
