//! Hardware AES and SHA-256 acceleration for `mesh_core::crypto::CryptoBackend`.
//!
//! Accelerates packet hashing, channel and direct-message HMACs, and AES-128-ECB payload encryption.
//! X25519 and Ed25519 run at full CPU speed and use `mesh-core`'s software implementations because
//! the ESP32-S3 and ESP32-P4 public-key accelerators do not support Curve25519.
//!
//! Both hardware engines are single-user.
//! If an engine is already in use when another task calls into the backend,
//! the call falls back to the software implementation instead of blocking.

use core::cell::RefCell;
use core::convert::Infallible;

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use esp_hal::aes::Aes;
use esp_hal::peripherals::{AES, SHA};
use esp_hal::sha::{Sha, Sha256};
use firmware_common::power::hold_cpu_speed;
use mesh_core::crypto::{CryptoBackend, Direction};
use mesh_core::types::ProtoError;

/// Both engines under one claim, since no operation needs both at once.
/// A single flag cannot deadlock against itself the way two flags could.
struct Engines {
    aes: Aes<'static>,
    sha: Sha<'static>,
}

static ENGINES: Mutex<CriticalSectionRawMutex, RefCell<Option<Engines>>> = Mutex::new(RefCell::new(None));

/// Run `f` with the engines, or `None` while another caller holds them.
///
/// They are moved out and back rather than borrowed in place, so the critical section covers the
/// handover only and the transfer runs with interrupts enabled.
/// A 256-byte digest is short, but not short enough to hold off the radio's timers.
fn with_engines<R>(f: impl FnOnce(&mut Engines) -> R) -> Option<R> {
    let mut engines = ENGINES.lock(|cell| cell.borrow_mut().take())?;
    let out = f(&mut engines);
    ENGINES.lock(|cell| cell.borrow_mut().replace(engines));
    Some(out)
}

/// The engine reports no errors, so its `Infallible` results have no case to handle
fn never_fails<T>(result: Result<T, Infallible>) -> T {
    match result {
        Ok(value) => value,
        Err(never) => match never {},
    }
}

/// SHA-256 over the fragments, on the engine.
/// `update` consumes what fits in the message buffer and returns the rest,
/// so each fragment is fed until it is consumed.
fn sha256(engines: &mut Engines, frags: &[&[u8]]) -> [u8; 32] {
    let mut digest = engines.sha.start::<Sha256>();
    for frag in frags {
        let mut rest: &[u8] = frag;
        while !rest.is_empty() {
            rest = never_fails(nb::block!(digest.update(rest)));
        }
    }
    let mut out = [0u8; 32];
    never_fails(nb::block!(digest.finish(&mut out)));
    out
}

/// AES-128-ECB in place, block by block.
/// The engine transfers one block together with the key,
/// so a long buffer repeats the key write for every block.
/// The DMA work queue is async and cannot serve this synchronous interface.
fn aes128_ecb(engines: &mut Engines, key: &[u8; 16], data: &mut [u8], dir: Direction) {
    let (blocks, _rem) = data.as_chunks_mut::<16>();
    for block in blocks {
        match dir {
            Direction::Encrypt => engines.aes.encrypt(block, *key),
            Direction::Decrypt => engines.aes.decrypt(block, *key),
        }
    }
}

/// Fallback software implementation used when the hardware engines are busy
struct Sw;
impl CryptoBackend for Sw {}

struct EspBackend;

impl CryptoBackend for EspBackend {
    fn ed25519_verify(&self, pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), ProtoError> {
        let _full = hold_cpu_speed();
        Sw.ed25519_verify(pubkey, msg, sig)
    }

    fn ed25519_sign(&self, expanded: &[u8; 64], pubkey: &[u8; 32], msg: &[u8]) -> [u8; 64] {
        let _full = hold_cpu_speed();
        Sw.ed25519_sign(expanded, pubkey, msg)
    }

    fn x25519(&self, scalar: &[u8; 32], peer_u: &[u8; 32]) -> [u8; 32] {
        let _full = hold_cpu_speed();
        Sw.x25519(scalar, peer_u)
    }

    fn sha256(&self, frags: &[&[u8]], out: &mut [u8; 32]) {
        match with_engines(|engines| sha256(engines, frags)) {
            Some(digest) => *out = digest,
            None => Sw.sha256(frags, out),
        }
    }

    /// The SHA engine has no hardware HMAC mode, so HMAC is computed as two SHA-256 digests under
    /// a single engine claim using `mesh-core`'s HMAC construction.
    fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> [u8; 32] {
        with_engines(|engines| mesh_core::crypto::mac::hmac_sha256_with(|frags| sha256(engines, frags), key, data))
            .unwrap_or_else(|| Sw.hmac_sha256(key, data))
    }

    fn aes128_ecb(&self, key: &[u8; 16], data: &mut [u8], dir: Direction) -> Result<(), ProtoError> {
        match with_engines(|engines| aes128_ecb(engines, key, data, dir)) {
            Some(()) => Ok(()),
            None => Sw.aes128_ecb(key, data, dir),
        }
    }
}

static BACKEND: EspBackend = EspBackend;

/// Take ownership of the accelerators and register the offload
pub fn install(aes: AES<'static>, sha: SHA<'static>) {
    let engines = Engines {
        aes: Aes::new(aes),
        sha: Sha::new(sha),
    };
    ENGINES.lock(|cell| cell.borrow_mut().replace(engines));
    mesh_core::crypto::set_backend(&BACKEND);
    defmt::info!("hwcrypto: AES-128 and SHA-256 accelerated");
}
