//! ECDH shared secret from an Ed25519 identity and an Ed25519 peer key converted to X25519.
//!
//! The identity holds a pre-clamped Ed25519 scalar (not a 32-byte seed), fed straight into the
//! active backend's X25519 Montgomery ladder.
//! X25519 clamping is idempotent, so an already-clamped scalar passes through unchanged.
//! The scalar must not be reduced mod L, which would corrupt a clamped scalar.

use crate::crypto::backend;
use crate::types::ProtoError;

/// Derive the 32-byte X25519 shared secret from the local node's clamped Ed25519 scalar and a peer's Ed25519
/// public key.
///
/// # Errors
/// [`ProtoError::BadHeader`] if `peer_pub` is invalid or low-order (an all-zero / non-contributory
/// X25519 output per RFC 7748, which matters because ANON_REQ passes an unauthenticated peer key).
pub fn shared_secret(my_scalar: &[u8; 32], peer_pub: &[u8; 32]) -> Result<[u8; 32], ProtoError> {
    let peer_u = backend::active()
        .ed25519_to_montgomery(peer_pub)
        .ok_or(ProtoError::BadHeader)?;
    let secret = backend::active().x25519(my_scalar, &peer_u);
    if secret == [0u8; 32] {
        return Err(ProtoError::BadHeader); // reject low-order peer key
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    // A low-order peer key (Edwards identity -> Montgomery u=0) yields an all-zero,
    // non-contributory secret and must be rejected.
    #[test]
    fn low_order_key_rejected() {
        let mut identity = [0u8; 32];
        identity[0] = 1; // compressed Edwards point (0, 1)
        assert!(shared_secret(&[7u8; 32], &identity).is_err());
    }
}
