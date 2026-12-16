//! AES-128-ECB block operations: the DM and group-channel cipher.
//!
//! ECB encrypts each block independently, so identical plaintext blocks yield identical ciphertext
//! blocks.
//! These operate on whole 16-byte blocks, and callers in `proto::meshcore` zero-pad
//! plaintext to a block multiple.

use alloc::vec::Vec;

use crate::crypto::backend::{self, Direction};
use crate::types::ProtoError;

/// AES-128-ECB decrypt `data` (length must be a non-zero multiple of 16).
///
/// # Errors
/// [`ProtoError::Decrypt`] if the length is not a positive multiple of 16.
pub fn decrypt_blocks(key16: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, ProtoError> {
    transform_blocks(key16, data, Direction::Decrypt)
}

/// AES-128-ECB encrypt `data` (length must be a non-zero multiple of 16).
///
/// # Errors
/// [`ProtoError::Decrypt`] if the length is not a positive multiple of 16.
pub fn encrypt_blocks(key16: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, ProtoError> {
    transform_blocks(key16, data, Direction::Encrypt)
}

/// AES-128-ECB encrypt `data` in place (length must be a non-zero multiple of 16).
///
/// # Errors
/// [`ProtoError::Decrypt`] if the length is not a positive multiple of 16.
pub fn encrypt_blocks_in_place(key16: &[u8; 16], data: &mut [u8]) -> Result<(), ProtoError> {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return Err(ProtoError::Decrypt);
    }
    backend::active().aes128_ecb(key16, data, Direction::Encrypt)
}

/// Validate the block length, then run the active backend's AES-128 op over a copy of `data`
fn transform_blocks(key16: &[u8; 16], data: &[u8], dir: Direction) -> Result<Vec<u8>, ProtoError> {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return Err(ProtoError::Decrypt);
    }
    let mut out = data.to_vec();
    backend::active().aes128_ecb(key16, &mut out, dir)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_block_length_rejected() {
        assert!(decrypt_blocks(&[0u8; 16], &[0u8; 15]).is_err());
        assert!(encrypt_blocks(&[0u8; 16], &[]).is_err());
    }
}
