//! Pluggable cryptography backend.
//!
//! Every primitive defaults to a software implementation.
//! A board may register a hardware backend
//! once at boot, before the engine starts. The backend interface is chip-agnostic.

// A single global "active backend" pointer is the point of this module, so `crypto::*` free
// functions route through it without threading a value through every call site.
// Storing a `&'static dyn CryptoBackend` behind a flag needs a raw cell, which the crate's workspace lints
// otherwise deny.
#![allow(unsafe_code)]

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(not(feature = "crypto-hw-only"))]
use aes::Aes128;
#[cfg(not(feature = "crypto-hw-only"))]
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit as _};
#[cfg(not(feature = "crypto-hw-only"))]
use ed25519_dalek::hazmat::{ExpandedSecretKey, raw_sign};
#[cfg(not(feature = "crypto-hw-only"))]
use ed25519_dalek::{Sha512, Signature, VerifyingKey};
#[cfg(not(feature = "crypto-hw-only"))]
use hmac::{Hmac, Mac};
#[cfg(not(feature = "crypto-hw-only"))]
use sha2::{Digest, Sha256};

use crate::types::ProtoError;

/// A primitive whose software body was compiled out by `crypto-hw-only` and whose backend never
/// overrode it: the board's registration is incomplete, and there is nothing to fall back to.
#[cfg(feature = "crypto-hw-only")]
fn missing(primitive: &str) -> ! {
    panic!("crypto-hw-only: no backend registered for {primitive}");
}

/// Direction of the block cipher in [`CryptoBackend::aes128_ecb`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Encrypt,
    Decrypt,
}

/// The primitives mesh-core needs, each defaulting to a software implementation.
/// A backend overrides only the primitives its hardware offloads.
pub trait CryptoBackend: Sync {
    /// Strict (RFC 8032) Ed25519 verification: canonical encodings, small-order rejection,
    /// `s < L`.
    /// An override must replicate every check, not just the point multiply, to keep the
    /// `BadHeader`/`BadMac` split and the accepted-signature set identical to this default.
    ///
    /// # Errors
    /// [`ProtoError::BadHeader`] if `pubkey` is not a valid point, [`ProtoError::BadMac`] if the
    /// signature does not verify.
    fn ed25519_verify(&self, pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), ProtoError> {
        #[cfg(feature = "crypto-hw-only")]
        {
            let _ = (pubkey, msg, sig);
            missing("ed25519_verify")
        }
        #[cfg(not(feature = "crypto-hw-only"))]
        {
            let vk = VerifyingKey::from_bytes(pubkey).map_err(|_| ProtoError::BadHeader)?;
            let signature = Signature::from_bytes(sig);
            vk.verify_strict(msg, &signature).map_err(|_| ProtoError::BadMac)
        }
    }

    /// Ed25519 signature over `msg` from the 64-byte expanded key (`clamped_scalar || prefix`) an
    /// identity persists, with `pubkey` its verifying key.
    /// Deterministic: one right answer per key and message, so an override either matches this or is wrong.
    fn ed25519_sign(&self, expanded: &[u8; 64], pubkey: &[u8; 32], msg: &[u8]) -> [u8; 64] {
        #[cfg(feature = "crypto-hw-only")]
        {
            let _ = (expanded, pubkey, msg);
            missing("ed25519_sign")
        }
        #[cfg(not(feature = "crypto-hw-only"))]
        {
            // The caller's own verifying key, so decompression cannot fail in practice.
            // An all-zero signature is returned if it ever does, avoiding error formatting.
            match VerifyingKey::from_bytes(pubkey) {
                Ok(vk) => raw_sign::<Sha512>(&ExpandedSecretKey::from_bytes(expanded), msg, &vk).to_bytes(),
                Err(_) => [0u8; 64],
            }
        }
    }

    /// The Ed25519 public key an expanded key signs under: `A = [s]B` compressed, where `s` is the
    /// clamped scalar half.
    /// Derived rather than stored, so an identity built from a seed never
    /// needs a software base-point multiplication.
    fn ed25519_public_key(&self, expanded: &[u8; 64]) -> [u8; 32] {
        #[cfg(feature = "crypto-hw-only")]
        {
            let _ = expanded;
            missing("ed25519_public_key")
        }
        #[cfg(not(feature = "crypto-hw-only"))]
        {
            VerifyingKey::from(&ExpandedSecretKey::from_bytes(expanded)).to_bytes()
        }
    }

    /// The Montgomery u-coordinate of an Ed25519 public key, or `None` if it is not a curve point.
    /// The conversion X25519 needs, and the only decompression the protocol does outside
    /// verification, so it is also how a stored public key is checked for validity.
    fn ed25519_to_montgomery(&self, pubkey: &[u8; 32]) -> Option<[u8; 32]> {
        #[cfg(feature = "crypto-hw-only")]
        {
            let _ = pubkey;
            missing("ed25519_to_montgomery")
        }
        #[cfg(not(feature = "crypto-hw-only"))]
        {
            Some(VerifyingKey::from_bytes(pubkey).ok()?.to_montgomery().to_bytes())
        }
    }

    /// SHA-256 over the concatenation of `frags`, without requiring the caller to concatenate
    fn sha256(&self, frags: &[&[u8]], out: &mut [u8; 32]) {
        #[cfg(feature = "crypto-hw-only")]
        {
            let _ = (frags, out);
            missing("sha256")
        }
        #[cfg(not(feature = "crypto-hw-only"))]
        {
            let mut hasher = Sha256::new();
            for frag in frags {
                hasher.update(frag);
            }
            out.copy_from_slice(&hasher.finalize());
        }
    }

    /// Full HMAC-SHA256 of `data` under `key`
    fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> [u8; 32] {
        #[cfg(feature = "crypto-hw-only")]
        {
            let _ = (key, data);
            missing("hmac_sha256")
        }
        #[cfg(not(feature = "crypto-hw-only"))]
        {
            let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(data);
            let out = mac.finalize().into_bytes();
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(&out);
            bytes
        }
    }

    /// AES-128-ECB, block by block, in place.
    /// Callers validate `data.len()` is a positive
    /// multiple of 16 before reaching here.
    fn aes128_ecb(&self, key: &[u8; 16], data: &mut [u8], dir: Direction) -> Result<(), ProtoError> {
        #[cfg(feature = "crypto-hw-only")]
        {
            let _ = (key, data, dir);
            missing("aes128_ecb")
        }
        #[cfg(not(feature = "crypto-hw-only"))]
        {
            let cipher = Aes128::new(key.into());
            let (blocks, _rem) = data.as_chunks_mut::<16>();
            for block in blocks {
                match dir {
                    Direction::Encrypt => cipher.encrypt_block(block.into()),
                    Direction::Decrypt => cipher.decrypt_block(block.into()),
                }
            }
            Ok(())
        }
    }

    /// The raw X25519 Montgomery-ladder multiply, with both inputs already clamped and converted
    fn x25519(&self, scalar: &[u8; 32], peer_u: &[u8; 32]) -> [u8; 32] {
        #[cfg(feature = "crypto-hw-only")]
        {
            let _ = (scalar, peer_u);
            missing("x25519")
        }
        #[cfg(not(feature = "crypto-hw-only"))]
        {
            x25519_dalek::x25519(*scalar, *peer_u)
        }
    }
}

struct Software;
impl CryptoBackend for Software {}
static SOFTWARE: Software = Software;

struct BackendCell(UnsafeCell<&'static dyn CryptoBackend>);
// SAFETY: the cell is only written by `set_backend` (before `BACKEND_SET` is published) and only
// read by `active` after observing `BACKEND_SET`, so access is never concurrent with a write.
unsafe impl Sync for BackendCell {}

static BACKEND: BackendCell = BackendCell(UnsafeCell::new(&SOFTWARE));
static BACKEND_SET: AtomicBool = AtomicBool::new(false);

/// Registers the active crypto backend.
/// Call once at boot, before the engine starts and before any other task can read it.
/// A call after the first registration is ignored.
pub fn set_backend(backend: &'static dyn CryptoBackend) {
    if BACKEND_SET.load(Ordering::Relaxed) {
        return;
    }
    // SAFETY: the boot-time, single-registration contract above means this write has no
    // concurrent reader.
    // `active` only dereferences the cell after the Release store below is
    // visible to it, so the write happens-before every read that reaches the cell.
    unsafe {
        *BACKEND.0.get() = backend;
    }
    BACKEND_SET.store(true, Ordering::Release);
}

/// The public key an expanded key signs under, through the active backend
pub(crate) fn public_key(expanded: &[u8; 64]) -> [u8; 32] {
    active().ed25519_public_key(expanded)
}

/// The active backend: the registered one if [`set_backend`] has run, else the software default
pub(crate) fn active() -> &'static dyn CryptoBackend {
    if BACKEND_SET.load(Ordering::Acquire) {
        // SAFETY: see `set_backend`
        unsafe { *BACKEND.0.get() }
    } else {
        &SOFTWARE
    }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::AtomicUsize;

    use super::*;

    static CALLS: AtomicUsize = AtomicUsize::new(0);

    /// Delegates to the same computation as the default while counting calls, so routing reaches
    /// the registered backend without diverging from software results and registering globally
    /// cannot corrupt any other crypto assertion.
    struct Spy;
    impl CryptoBackend for Spy {
        fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> [u8; 32] {
            CALLS.fetch_add(1, Ordering::Relaxed);
            SOFTWARE.hmac_sha256(key, data)
        }
    }
    static SPY: Spy = Spy;

    // `set_backend` has a single-caller contract, so every registration is made from this one test
    #[test]
    fn first_backend_kept() {
        struct Other;
        impl CryptoBackend for Other {}
        static OTHER: Other = Other;

        let expected = SOFTWARE.hmac_sha256(b"key", b"data");
        set_backend(&SPY);
        assert_eq!(active().hmac_sha256(b"key", b"data"), expected);
        assert!(
            CALLS.load(Ordering::Relaxed) >= 1,
            "the registered backend served the call"
        );

        let calls_before = CALLS.load(Ordering::Relaxed);
        set_backend(&OTHER); // ignored: SPY registered first
        active().hmac_sha256(b"k", b"d");
        assert!(
            CALLS.load(Ordering::Relaxed) > calls_before,
            "the first-registered backend, not the second, is still active"
        );
    }
}
