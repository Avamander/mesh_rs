//! CC310 hardware-cryptography backend for mesh-core.
//!
//! X25519 and Ed25519 signing and verification use the PKA engine.
//! SHA-256 and HMAC use the HASH engine.
//! Because the cell is single-user, claiming it can fail.
//! By default, software computes the
//! result instead.
//! With `hwcrypto`, no software implementation is included, so the claim is retried
//! until it succeeds.
//! Retry terminates because the cell is held only for one short synchronous
//! operation and never across an `.await`.
//!
//! Every call also checks the engine's fault latch and resets a faulted engine before returning.
//! This is necessary because a latched engine returns stale register contents rather than an error.
//! Recovery prevents one transient fault from disabling cryptography for the rest of the boot.

use mesh_core::crypto::{CryptoBackend, Direction};
use mesh_core::types::ProtoError;
use nrf_cc310::aes::Direction as AesDirection;
use nrf_cc310::ed25519::VerifyError;
use nrf_cc310::{Cc310, Engine};

struct Cc310Backend;

/// The trait's default methods are the software implementations
#[cfg(not(feature = "hwcrypto"))]
struct Sw;
#[cfg(not(feature = "hwcrypto"))]
impl CryptoBackend for Sw {}

/// Claim the cell for one operation, spinning until it is free since there is no software fallback
#[cfg(feature = "hwcrypto")]
fn claim() -> Cc310 {
    loop {
        if let Some(cc) = Cc310::claim() {
            return cc;
        }
    }
}

#[cfg(not(feature = "hwcrypto"))]
fn claim() -> Option<Cc310> {
    Cc310::claim()
}

/// Run the software fallback for `$sw`, or mark the arm unreachable under `hwcrypto` where
/// `offload` never uses software.
macro_rules! fallback {
    ($sw:expr) => {{
        #[cfg(not(feature = "hwcrypto"))]
        {
            $sw
        }
        #[cfg(feature = "hwcrypto")]
        {
            unreachable!()
        }
    }};
}

/// Run one operation on the cell, falling back to software if it is busy or the engine faults.
///
/// An engine that latches a timeout stops accessing hardware and returns stale register contents,
/// so the latch is checked after every call.
/// Recovery resets that engine to clear the latch so subsequent calls start clean.
#[cfg(not(feature = "hwcrypto"))]
fn offload<T>(engine: Engine, hw: impl Fn(&mut Cc310) -> T, sw: impl Fn() -> T) -> T {
    let Some(mut cc) = claim() else { return sw() };
    let out = hw(&mut cc);
    if cc.faulted(engine) {
        cc.recover(engine);
        return sw();
    }
    out
}

/// Run one operation on the cell without a software fallback: reset and retry once on fault, then
/// panic naming the engine rather than returning stale register contents as key material.
#[cfg(feature = "hwcrypto")]
fn offload<T>(engine: Engine, hw: impl Fn(&mut Cc310) -> T, _sw: impl Fn() -> T) -> T {
    for _ in 0..2 {
        let mut cc = claim();
        let out = hw(&mut cc);
        if !cc.faulted(engine) {
            return out;
        }
        cc.recover(engine);
    }
    // Literals rather than a formatted engine name, so no formatting machinery links
    match engine {
        Engine::Pka => panic!("cc310 pka fault"),
        Engine::Hash => panic!("cc310 hash fault"),
        Engine::Aes => panic!("cc310 aes fault"),
    }
}

impl CryptoBackend for Cc310Backend {
    fn x25519(&self, scalar: &[u8; 32], peer_u: &[u8; 32]) -> [u8; 32] {
        offload(
            Engine::Pka,
            |cc| nrf_cc310::algo::x25519(cc, scalar, peer_u),
            || fallback!(Sw.x25519(scalar, peer_u)),
        )
    }

    /// The engine's verifier implements the same strict rules as the software default, and its
    /// two rejection reasons are the two the caller splits on: a key that is not a point is a bad
    /// header, anything else about the signature is a bad MAC.
    fn ed25519_verify(&self, pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), ProtoError> {
        offload(
            Engine::Pka,
            |cc| {
                nrf_cc310::ed25519::verify(cc, pubkey, msg, sig).map_err(|e| match e {
                    VerifyError::BadKey => ProtoError::BadHeader,
                    VerifyError::BadSignature => ProtoError::BadMac,
                })
            },
            || fallback!(Sw.ed25519_verify(pubkey, msg, sig)),
        )
    }

    fn ed25519_sign(&self, expanded: &[u8; 64], pubkey: &[u8; 32], msg: &[u8]) -> [u8; 64] {
        offload(
            Engine::Pka,
            |cc| nrf_cc310::ed25519::sign(cc, expanded, pubkey, msg),
            || fallback!(Sw.ed25519_sign(expanded, pubkey, msg)),
        )
    }

    fn ed25519_public_key(&self, expanded: &[u8; 64]) -> [u8; 32] {
        offload(
            Engine::Pka,
            |cc| nrf_cc310::ed25519::public_key(cc, expanded),
            || fallback!(Sw.ed25519_public_key(expanded)),
        )
    }

    fn ed25519_to_montgomery(&self, pubkey: &[u8; 32]) -> Option<[u8; 32]> {
        offload(
            Engine::Pka,
            |cc| nrf_cc310::ed25519::to_montgomery(cc, pubkey),
            || fallback!(Sw.ed25519_to_montgomery(pubkey)),
        )
    }

    /// ECB has no chaining, so the whole buffer is one transfer however many blocks it holds.
    /// This one does not go through `offload`: the DMA writes over the caller's buffer in place,
    /// so a mid-transfer fault does not leave untouched input to retry or pass to software.
    /// The engine is still reset so the fault does not persist, and the call returns a decryption error.
    fn aes128_ecb(&self, key: &[u8; 16], data: &mut [u8], dir: Direction) -> Result<(), ProtoError> {
        #[cfg(not(feature = "hwcrypto"))]
        let Some(mut cc) = claim() else {
            return Sw.aes128_ecb(key, data, dir);
        };
        #[cfg(feature = "hwcrypto")]
        let mut cc = claim();
        let engine_dir = match dir {
            Direction::Encrypt => AesDirection::Encrypt,
            Direction::Decrypt => AesDirection::Decrypt,
        };
        let ran = cc.aes().ecb(key, data, engine_dir);
        if cc.faulted(Engine::Aes) {
            cc.recover(Engine::Aes);
            return Err(ProtoError::Decrypt);
        }
        ran.map_err(|_| ProtoError::Decrypt)
    }

    fn sha256(&self, frags: &[&[u8]], out: &mut [u8; 32]) {
        *out = offload(
            Engine::Hash,
            |cc| cc.hash().sha256(frags),
            || {
                fallback!({
                    let mut sw = [0u8; 32];
                    Sw.sha256(frags, &mut sw);
                    sw
                })
            },
        );
    }

    fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> [u8; 32] {
        offload(
            Engine::Hash,
            |cc| cc.hash().hmac_sha256(key, data),
            || fallback!(Sw.hmac_sha256(key, data)),
        )
    }
}

static BACKEND: Cc310Backend = Cc310Backend;

/// Register the CC310 offload, once at boot before the engine starts
pub fn install() {
    mesh_core::crypto::set_backend(&BACKEND);
}
