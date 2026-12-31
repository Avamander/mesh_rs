//! The generic encrypt-then-MAC payload cipher: AES-128-ECB + a 2-byte truncated HMAC-SHA256
//! over the ciphertext. Shared by DM, group and request payloads.
//!
//! - AES key = `secret[..16]`, HMAC key = all 32 bytes of `secret`.
//!   A 128-bit channel PSK is zero-extended to 32 bytes.
//! - Plaintext is zero-padded to a 16-byte multiple.
//!   Padding is not stripped on decrypt because
//!   only the inner format (see [`super::txt`]) determines whether trailing zeros are data or
//!   padding.
//! - Wire form = `[mac(2) || ciphertext]`.
//!   The MAC covers the ciphertext only and is verified in
//!   constant time before decryption.
//!
//! The outer DM framing (dest/src key-hash prefixes, route header, path) is handled by the caller
//! in [`super`].

use alloc::vec::Vec;

use crate::crypto::{aes_ecb, mac};
use crate::types::ProtoError;

pub const MAC_LEN: usize = 2;

/// Cipher block size. Ciphertext is always a positive multiple of this
pub const BLOCK_LEN: usize = 16;

/// Smallest valid sealed envelope `[mac(2) || ciphertext]`: the MAC plus one cipher block.
/// A shorter buffer cannot contain an encrypted block, so it can never decrypt (see
/// [`mac_then_decrypt`]).
pub const MIN_SEALED_LEN: usize = MAC_LEN + BLOCK_LEN;

/// AES-128 key = the first 16 bytes of the 32-byte shared secret
fn aes_key(secret: &[u8; 32]) -> &[u8; 16] {
    secret.first_chunk::<16>().expect("secret is 32 bytes")
}

/// Encrypt `plaintext`, then prepend a 2-byte MAC keyed over `secret`, yielding `[mac(2) || ciphertext]`.
///
/// AES-128-ECB encrypts the plaintext zero-padded to a 16-byte multiple, then a 2-byte
/// truncated HMAC-SHA256 over the ciphertext is prepended.
/// Empty plaintext yields empty ciphertext, so the output is the bare 2-byte MAC over an empty buffer.
/// A zero-length body cannot round-trip (see [`mac_then_decrypt`], which rejects inputs containing only a MAC).
///
/// # Errors
/// [`ProtoError::Decrypt`] if the AES layer rejects the (always block-aligned) buffer.
pub fn encrypt_then_mac(secret: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, ProtoError> {
    // The ciphertext is encrypted in the output buffer, after the bytes reserved for the MAC
    let ct_len = plaintext.len().next_multiple_of(BLOCK_LEN);
    let mut out = Vec::with_capacity(MAC_LEN + ct_len);
    out.extend_from_slice(&[0; MAC_LEN]);
    out.extend_from_slice(plaintext);
    out.resize(MAC_LEN + ct_len, 0); // zero-pad to a block multiple
    let (tag, ct) = out.split_at_mut(MAC_LEN);
    if !ct.is_empty() {
        aes_ecb::encrypt_blocks_in_place(aes_key(secret), ct)?;
    }
    tag.copy_from_slice(&mac::tag2(secret, ct));
    Ok(out)
}

/// Verify the 2-byte MAC in constant time and AES-128-ECB decrypt, returning the zero-padded plaintext.
/// Inverse of [`encrypt_then_mac`].
///
/// Padding is intentionally not stripped here.
/// The inner format (e.g. [`super::txt`])
/// determines how to separate trailing zeros from payload data.
///
/// # Errors
/// [`ProtoError::Truncated`] if `input.len() <= MAC_LEN`.
/// [`ProtoError::BadMac`] if the tag mismatches.
/// [`ProtoError::Decrypt`] if the ciphertext is not a positive multiple of 16.
pub fn mac_then_decrypt(secret: &[u8; 32], input: &[u8]) -> Result<Vec<u8>, ProtoError> {
    if input.len() <= MAC_LEN {
        return Err(ProtoError::Truncated);
    }
    let (tag, ct) = input.split_at(MAC_LEN);
    let tag = [tag[0], tag[1]];
    if !mac::verify_tag2(secret, ct, &tag) {
        return Err(ProtoError::BadMac);
    }
    aes_ecb::decrypt_blocks(aes_key(secret), ct)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Our encrypt-then-MAC composition is invertible: decrypt yields the plaintext back, modulo
    // the cipher's trailing zero-padding (which this layer deliberately leaves in place).
    // A plaintext that is already block-aligned must not gain an extra padding block.
    #[test]
    fn roundtrip_keeps_padding() {
        // (secret, plaintext, expected raw decrypt)
        let cases: [([u8; 32], &[u8], &[u8]); 2] = [
            // 10 bytes -> one 16-byte block, zero padding preserved, not stripped
            ([0x5au8; 32], b"hello mesh", b"hello mesh\x00\x00\x00\x00\x00\x00"),
            // already block-aligned, so no extra padding block
            ([7u8; 32], &[0xABu8; 16], &[0xABu8; 16]),
        ];
        for (secret, pt, want) in cases {
            let wire = encrypt_then_mac(&secret, pt).unwrap();
            assert_eq!(wire.len(), MIN_SEALED_LEN, "sealed len for {pt:02X?}");
            assert_eq!(mac_then_decrypt(&secret, &wire).unwrap(), want, "{pt:02X?}");
        }
    }

    // Tampering with the MAC, or using the wrong secret, is caught before decryption
    #[test]
    fn bad_mac_or_secret_rejected() {
        let secret = [1u8; 32];
        let wire = encrypt_then_mac(&secret, b"x").unwrap();

        let mut corrupt = wire.clone();
        corrupt[0] ^= 0xFF;
        assert_eq!(mac_then_decrypt(&secret, &corrupt), Err(ProtoError::BadMac));

        assert_eq!(mac_then_decrypt(&[2u8; 32], &wire), Err(ProtoError::BadMac));
    }

    // Inputs too short to hold a MAC are reported as truncated
    #[test]
    fn short_input_truncated() {
        let secret = [9u8; 32];
        assert_eq!(mac_then_decrypt(&secret, b""), Err(ProtoError::Truncated));
        assert_eq!(mac_then_decrypt(&secret, &[0u8; MAC_LEN]), Err(ProtoError::Truncated));
    }
}
