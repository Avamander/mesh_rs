//! Stored node identity keys and runtime replacement by a connected app.
//!
//! The `key.import` setting accepts an imported key, and the maintenance interface writes it to the
//! identity page. Companion hosts share one signing copy of the active key.

use core::cell::RefCell;
use core::sync::atomic::{AtomicBool, Ordering};

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use mesh_core::proto::meshcore::NodeSetting;
use mesh_core::proto::meshcore::identity::Identity;
pub use mesh_core::proto::meshcore::identity::SigningKey;

/// Contents of the identity record, and the part of it a card backup stores
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StoredKey {
    /// The seed a first boot drew, expanded to the key by SHA-512 and the clamp
    Seed([u8; 32]),
    /// An expanded key an app imported, `clamped_scalar(32) || prefix(32)`
    Expanded([u8; 64]),
}

impl StoredKey {
    /// The key material as the record and a backup entry store it
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            StoredKey::Seed(seed) => seed,
            StoredKey::Expanded(expanded) => expanded,
        }
    }

    /// Decode key material from a record or backup entry into a key, returning `None` for an
    /// unsupported length.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<StoredKey> {
        if let Ok(seed) = <[u8; 32]>::try_from(bytes) {
            return Some(StoredKey::Seed(seed));
        }
        <[u8; 64]>::try_from(bytes).ok().map(StoredKey::Expanded)
    }
}

impl core::fmt::Debug for StoredKey {
    // Never print the key material
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            StoredKey::Seed(_) => "StoredKey::Seed",
            StoredKey::Expanded(_) => "StoredKey::Expanded",
        })
    }
}

/// Whether a connected app may replace this node's key, the board's copy of the `key.import`
/// setting. On until the store holds otherwise, seeded at boot and updated by a settings change.
static IMPORT_ALLOWED: AtomicBool = AtomicBool::new(true);

#[must_use]
pub fn import_allowed() -> bool {
    IMPORT_ALLOWED.load(Ordering::Relaxed)
}

pub fn set_import_allowed(on: bool) {
    IMPORT_ALLOWED.store(on, Ordering::Relaxed);
}

/// The `key.import` setting among a board's restored settings, on when none was stored
#[must_use]
pub fn import_allowed_from_settings(settings: &[NodeSetting]) -> bool {
    settings
        .iter()
        .find_map(|s| match s {
            NodeSetting::KeyImport(on) => Some(*on),
            _ => None,
        })
        .unwrap_or(true)
}

/// An imported key to write as the record, raised by the companion and taken by the one task whose
/// board reaches the identity page.
static WRITE_REQUEST: Signal<CriticalSectionRawMutex, [u8; 64]> = Signal::new();
/// Whether that write succeeded
static WRITE_DONE: Signal<CriticalSectionRawMutex, bool> = Signal::new();
/// Set once a task waits on write requests, so a board with no route to its page declines an
/// import instead of leaving the companion waiting for a reply no task will send.
static WRITE_SERVED: AtomicBool = AtomicBool::new(false);

/// Wait for an imported key to write.
/// `owner` is whether this task's board has access to the identity page, and a task without access never wakes here,
/// so the two loops that could serve the request never both do.
pub async fn wait_write_request(owner: bool) -> [u8; 64] {
    if !owner {
        core::future::pending::<()>().await;
    }
    WRITE_SERVED.store(true, Ordering::Relaxed);
    WRITE_REQUEST.wait().await
}

/// Report the outcome of the identity write performed by the storage or maintenance task
pub fn written(ok: bool) {
    WRITE_DONE.signal(ok);
}

/// Write `expanded` as the identity record through the maintenance task.
/// Returns whether the write succeeded, or `None` when no maintenance task can access the page.
pub async fn replace(expanded: [u8; 64]) -> Option<bool> {
    if !WRITE_SERVED.load(Ordering::Relaxed) {
        return None;
    }
    WRITE_DONE.reset();
    WRITE_REQUEST.signal(expanded);
    Some(WRITE_DONE.wait().await)
}

/// The one signing copy every companion host shares, seated at boot and moved by an import
static SIGNING_KEY: Mutex<CriticalSectionRawMutex, RefCell<Option<SigningKey>>> = Mutex::new(RefCell::new(None));

/// Seat the boot identity's key pair, before any companion host can sign
pub fn seat_signing_key(identity: &Identity) {
    let key = identity.signing_key();
    SIGNING_KEY.lock(|cell| *cell.borrow_mut() = Some(key));
}

/// Publish an import once its record is written, so every companion host signs with it at once
pub fn publish_imported(key: SigningKey) {
    SIGNING_KEY.lock(|cell| *cell.borrow_mut() = Some(key));
}

/// The key pair in force, copied out so a signature never runs inside the critical section.
///
/// # Panics
/// Before [`seat_signing_key`], which the boot runs ahead of every companion host.
#[must_use]
pub fn signing_key() -> SigningKey {
    SIGNING_KEY
        .lock(|cell| *cell.borrow())
        .expect("the signing key is seated at boot")
}
