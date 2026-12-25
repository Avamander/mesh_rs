//! Hardware AES and SHA-256 acceleration for `mesh_core::crypto::CryptoBackend`.
//!
//! Accelerates packet hashing, channel and direct-message HMACs, and AES-128-ECB payload encryption.
//! X25519 and Ed25519 run at full CPU speed and use `mesh-core`'s software implementations because
//! the ESP32-S3 and ESP32-P4 public-key accelerators do not support Curve25519.
//!
//! Each hardware engine is single-user and is claimed separately, since no operation needs both.
//! If an engine is already in use when another task calls into the backend,
//! the call falls back to the software implementation instead of blocking.

use core::cell::RefCell;
use core::convert::Infallible;
use core::mem;

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use esp_hal::aes::Aes;
use esp_hal::peripherals::{AES, SHA};
#[cfg(feature = "psram")]
use esp_hal::sha::Context;
use esp_hal::sha::{Sha, Sha256, ShaDigest};
#[cfg(feature = "psram")]
use esp_hal::time::Duration;
use firmware_common::power::hold_cpu_speed;
use mesh_core::crypto::{CryptoBackend, Direction};
use mesh_core::types::ProtoError;

/// A SHA-256 digest in progress on the engine
type EngineSha<'a> = ShaDigest<'static, Sha256, &'a mut Sha<'static>>;

enum Slot<T> {
    /// Before [`install`]
    Uninstalled,
    Idle(T),
    /// Claimed by a caller
    Busy,
}

/// Exclusive slot for a hardware crypto engine.
///
/// Callers move the peripheral out of the mutex so transfers run with interrupts enabled,
/// avoiding delays to radio timers during a 256-byte digest.
struct Engine<T>(Mutex<CriticalSectionRawMutex, RefCell<Slot<T>>>);

static AES_ENGINE: Engine<Aes<'static>> = Engine::uninstalled();
static SHA_ENGINE: Engine<Sha<'static>> = Engine::uninstalled();

impl<T> Engine<T> {
    const fn uninstalled() -> Engine<T> {
        Engine(Mutex::new(RefCell::new(Slot::Uninstalled)))
    }

    /// Claim the engine if it is idle, marking the slot busy until [`put`](Engine::put)
    fn take(&self) -> Slot<T> {
        self.0.lock(|cell| {
            let mut slot = cell.borrow_mut();
            match *slot {
                Slot::Uninstalled => Slot::Uninstalled,
                Slot::Idle(_) | Slot::Busy => mem::replace(&mut *slot, Slot::Busy),
            }
        })
    }

    fn put(&self, engine: T) {
        self.0.lock(|cell| cell.replace(Slot::Idle(engine)));
    }

    /// Run `f` with the engine, or return `None` while the engine is busy or before [`install`]
    fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        let Slot::Idle(mut engine) = self.take() else {
            return None;
        };
        let out = f(&mut engine);
        self.put(engine);
        Some(out)
    }

    /// Wait until the engine is idle and claim it.
    /// Sleeping yields the CPU so a lower-priority thread using the engine can finish.
    ///
    /// # Panics
    /// Before [`install`], since the engine never becomes idle.
    #[cfg(feature = "psram")]
    fn wait(&self) -> T {
        loop {
            match self.take() {
                Slot::Idle(engine) => return engine,
                Slot::Busy => esp_rtos::CurrentThreadHandle::get().delay(Duration::from_micros(100)),
                Slot::Uninstalled => panic!("hwcrypto is not installed"),
            }
        }
    }
}

/// Unwrap an `Infallible` result from the SHA engine
fn never_fails<T>(result: Result<T, Infallible>) -> T {
    match result {
        Ok(value) => value,
        Err(never) => match never {},
    }
}

/// Compute SHA-256 over `frags` on the hardware engine
fn sha256(sha: &mut Sha<'static>, frags: &[&[u8]]) -> [u8; 32] {
    let mut digest = sha.start::<Sha256>();
    for frag in frags {
        feed(&mut digest, frag);
    }
    finished(&mut digest)
}

/// Feed all of `bytes` to `digest`, repeating `update` until the slice is empty
fn feed(digest: &mut EngineSha<'_>, bytes: &[u8]) {
    let mut rest = bytes;
    while !rest.is_empty() {
        rest = never_fails(nb::block!(digest.update(rest)));
    }
}

fn finished(digest: &mut EngineSha<'_>) -> [u8; 32] {
    let mut out = [0u8; 32];
    never_fails(nb::block!(digest.finish(&mut out)));
    out
}

/// Streaming SHA-256 on the hardware engine.
/// The digest context is saved after each update so other callers can use the SHA engine between updates.
/// Requires [`install`] and a running `esp-rtos` scheduler because contention sleeps the calling thread.
#[cfg(feature = "psram")]
#[derive(Default)]
pub struct Sha256Stream(Context<Sha256>);

#[cfg(feature = "psram")]
impl Sha256Stream {
    /// # Panics
    /// Before [`install`].
    pub fn update(&mut self, bytes: &[u8]) {
        let mut sha = SHA_ENGINE.wait();
        let mut digest = ShaDigest::restore(&mut sha, &mut self.0);
        feed(&mut digest, bytes);
        never_fails(nb::block!(digest.save(&mut self.0)));
        SHA_ENGINE.put(sha);
    }

    /// # Panics
    /// Before [`install`].
    #[must_use]
    pub fn finish(mut self) -> [u8; 32] {
        let mut sha = SHA_ENGINE.wait();
        let out = finished(&mut ShaDigest::restore(&mut sha, &mut self.0));
        SHA_ENGINE.put(sha);
        out
    }
}

/// AES-128-ECB in place, block by block.
/// The engine transfers one block together with the key,
/// so a long buffer repeats the key write for every block.
/// The DMA work queue is async and cannot serve this synchronous interface.
fn aes128_ecb(aes: &mut Aes<'static>, key: &[u8; 16], data: &mut [u8], dir: Direction) {
    let (blocks, _rem) = data.as_chunks_mut::<16>();
    for block in blocks {
        match dir {
            Direction::Encrypt => aes.encrypt(block, *key),
            Direction::Decrypt => aes.decrypt(block, *key),
        }
    }
}

/// Encrypt every block in place under `key` without chaining.
/// Returns `false` without changing `blocks` while the AES engine is in use.
#[must_use]
pub fn aes128_encrypt(key: &[u8; 16], blocks: &mut [[u8; 16]]) -> bool {
    AES_ENGINE
        .with(|aes| {
            for block in blocks {
                aes.encrypt(block, *key);
            }
        })
        .is_some()
}

/// Fallback software implementation used when a hardware engine is busy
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
        match SHA_ENGINE.with(|sha| sha256(sha, frags)) {
            Some(digest) => *out = digest,
            None => Sw.sha256(frags, out),
        }
    }

    /// The SHA engine has no hardware HMAC mode, so HMAC is computed as two SHA-256 digests under
    /// a single engine claim using `mesh-core`'s HMAC construction.
    fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> [u8; 32] {
        SHA_ENGINE
            .with(|sha| mesh_core::crypto::mac::hmac_sha256_with(|frags| sha256(sha, frags), key, data))
            .unwrap_or_else(|| Sw.hmac_sha256(key, data))
    }

    fn aes128_ecb(&self, key: &[u8; 16], data: &mut [u8], dir: Direction) -> Result<(), ProtoError> {
        match AES_ENGINE.with(|aes| aes128_ecb(aes, key, data, dir)) {
            Some(()) => Ok(()),
            None => Sw.aes128_ecb(key, data, dir),
        }
    }
}

static BACKEND: EspBackend = EspBackend;

/// Claim the AES and SHA accelerators and register the crypto backend
pub fn install(aes: AES<'static>, sha: SHA<'static>) {
    AES_ENGINE.put(Aes::new(aes));
    SHA_ENGINE.put(Sha::new(sha));
    mesh_core::crypto::set_backend(&BACKEND);
    defmt::info!("hwcrypto: AES-128 and SHA-256 accelerated");
}
