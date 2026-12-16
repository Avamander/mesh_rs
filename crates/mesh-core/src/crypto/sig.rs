//! Ed25519 signature verification and signing (for ADVERT signatures)

use crate::crypto::backend;
use crate::types::ProtoError;

/// Verify an Ed25519 signature over `msg` with a 32-byte public key (strict / RFC 8032).
///
/// # Errors
/// [`ProtoError::BadHeader`] if `pubkey` is not a valid point, or [`ProtoError::BadMac`] if the
/// signature does not verify.
pub fn verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), ProtoError> {
    backend::active().ed25519_verify(pubkey, msg, sig)
}

/// Sign `msg` with an identity's 64-byte expanded key (`clamped_scalar || prefix`) and its public
/// key. Deterministic per RFC 8032.
#[must_use]
pub fn sign(expanded: &[u8; 64], pubkey: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    backend::active().ed25519_sign(expanded, pubkey, msg)
}
