//! HMAC-SHA256, plus the 2-byte truncated tag with constant-time comparison

use subtle::ConstantTimeEq;

use crate::crypto::backend;

/// Full HMAC-SHA256 of `data` under `key`
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    backend::active().hmac_sha256(key, data)
}

/// SHA-256 block size in bytes, used as the HMAC key padding length
const HMAC_BLOCK: usize = 64;

/// HMAC-SHA256 assembled from a SHA-256 primitive: the two padded-key digests RFC 2104 defines.
///
/// Used by hardware backends that accelerate SHA-256 without a dedicated HMAC mode.
/// Kept next to the software HMAC so host tests can verify bit-for-bit agreement across key lengths.
#[must_use]
pub fn hmac_sha256_with(mut sha256: impl FnMut(&[&[u8]]) -> [u8; 32], key: &[u8], data: &[u8]) -> [u8; 32] {
    // A key longer than the block is replaced by its digest, and shorter keys are zero-padded
    let mut block_key = [0u8; HMAC_BLOCK];
    if key.len() > HMAC_BLOCK {
        block_key[..32].copy_from_slice(&sha256(&[key]));
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut inner_pad = [0x36u8; HMAC_BLOCK];
    let mut outer_pad = [0x5cu8; HMAC_BLOCK];
    for (i, k) in block_key.iter().enumerate() {
        inner_pad[i] ^= k;
        outer_pad[i] ^= k;
    }

    let inner = sha256(&[&inner_pad, data]);
    sha256(&[&outer_pad, &inner])
}

/// 2-byte truncated tag = the first two bytes of HMAC-SHA256
#[must_use]
pub fn tag2(key: &[u8], data: &[u8]) -> [u8; 2] {
    let full = hmac_sha256(key, data);
    [full[0], full[1]]
}

/// Constant-time check that `expected` equals the 2-byte tag of `data` under `key`
#[must_use]
pub fn verify_tag2(key: &[u8], data: &[u8], expected: &[u8; 2]) -> bool {
    tag2(key, data).ct_eq(expected).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Key lengths cover shorter than, equal to, and longer than a SHA-256 block
    #[test]
    fn hmac_every_key_length() {
        let sha = |frags: &[&[u8]]| crate::crypto::sha256(frags);
        for key_len in [0usize, 1, 32, 63, 64, 65, 100, 200] {
            let key: Vec<u8> = (0..key_len).map(|i| i as u8).collect();
            for data in [&b""[..], &b"x"[..], &b"ciphertext bytes"[..], &[0xAB; 300][..]] {
                assert_eq!(
                    hmac_sha256_with(sha, &key, data),
                    hmac_sha256(&key, data),
                    "key {key_len} B, data {} B",
                    data.len()
                );
            }
        }
    }

    // verify_tag2 accepts the tag of the data it was computed over and rejects a mismatched tag or
    // mismatched data.
    #[test]
    fn tag2_verify() {
        let key = b"shared-secret";
        let data = b"ciphertext bytes";
        let full = hmac_sha256(key, data);
        assert!(verify_tag2(key, data, &[full[0], full[1]]));
        assert!(!verify_tag2(key, data, &[full[0] ^ 0xFF, full[1]]));
        assert!(!verify_tag2(key, b"other", &[full[0], full[1]]));
    }
}
