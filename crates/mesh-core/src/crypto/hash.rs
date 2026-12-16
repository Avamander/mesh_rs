//! SHA-256, through the active crypto backend.
//!
//! Callers pass the fragments they would otherwise have fed to a streaming hasher, so a backend
//! that hashes in hardware receives one call per digest rather than one per update.

use crate::crypto::backend;

/// SHA-256 over the concatenation of `frags`
#[must_use]
pub fn sha256(frags: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    backend::active().sha256(frags, &mut out);
    out
}
