//! Public-channel discovery setting shared between the UI loop and companion handler
//!
//! One boolean stored here for the UI loop and the companion handler to read, rewritten whole when an
//! operator toggles it over the companion link.
//! A node ships with the feature off, so a node with nothing stored keeps it hidden until an operator turns it on.

use core::cell::RefCell;
use core::sync::atomic::{AtomicU32, Ordering};

use embassy_sync::blocking_mutex::Mutex as BlockingMutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;

use crate::records::{DiscoveryRecord, RECORD_VERSION};

/// Cached discovery setting, initialized from flash or [`defaults`]
static CONFIG: BlockingMutex<CriticalSectionRawMutex, RefCell<Option<DiscoveryRecord>>> =
    BlockingMutex::new(RefCell::new(None));

/// Bumped on every change, so a reader that copied the setting can detect a stale copy
static GENERATION: AtomicU32 = AtomicU32::new(0);

/// Fires on every change, so a waiter learns of one without polling
static CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// The current setting generation
#[must_use]
pub fn generation() -> u32 {
    GENERATION.load(Ordering::Relaxed)
}

/// Wait for the setting to change.
/// The signal latches, so a change made while the caller is not waiting is still pending on the next call.
pub fn wait_changed() -> impl Future<Output = ()> {
    CHANGED.wait()
}

/// Record that the setting changed
fn note_change() {
    GENERATION.fetch_add(1, Ordering::Relaxed);
    CHANGED.signal(());
}

/// Default discovery record (disabled)
#[must_use]
pub fn defaults() -> DiscoveryRecord {
    DiscoveryRecord {
        version: RECORD_VERSION,
        enabled: false,
    }
}

/// Initialize the discovery setting from flash at boot, or fall back to [`defaults`]
pub fn restore(record: Option<DiscoveryRecord>) {
    CONFIG.lock(|cell| *cell.borrow_mut() = Some(record.unwrap_or_else(defaults)));
    note_change();
}

/// Whether public channel discovery is enabled
#[must_use]
pub fn enabled() -> bool {
    CONFIG.lock(|cell| cell.borrow_mut().get_or_insert_with(defaults).enabled)
}

/// Whether a setting written now will still be set after a reboot
#[must_use]
pub fn settings_persist() -> bool {
    crate::flash_store::store_mounted()
}

/// Set whether discovery is enabled, store the record, and signal the change.
/// The record is rewritten whole, so the stored copy always matches this one.
pub fn set(enable: bool) {
    let record = CONFIG.lock(|cell| {
        let mut borrow = cell.borrow_mut();
        let config = borrow.get_or_insert_with(defaults);
        config.enabled = enable;
        config.clone()
    });
    persist(record);
    // After the write, so a waiter that wakes on this and re-reads gets what was stored
    note_change();
}

/// File the record, if this board has a store to file it in
fn persist(record: DiscoveryRecord) {
    if !crate::flash_store::store_mounted() {
        return;
    }
    crate::flash_store::persist(crate::flash_store::StorageWrite::Discovery(record));
}
