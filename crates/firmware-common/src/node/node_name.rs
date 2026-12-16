//! Current node name shared with tasks outside the engine.
//!
//! The engine stores the name in its identity and uses it for every advert, so renames are
//! transmitted without additional action.
//! Boot initializes this shared cell, and every `set name`
//! command updates it, preventing the observer and status panel from retaining the boot-time name.
//! The panel reads the name on each draw.
//! Tasks that react to renames, such as the observer when it
//! reconnects under a new origin, wait on a [`Watcher`].

use core::cell::RefCell;

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::watch::{DynReceiver, Watch};
use mesh_core::proto::meshcore::companion::NODE_NAME_MAX;

/// The name, at most [`NODE_NAME_MAX`] bytes, as the engine holds it
pub type Name = heapless::String<{ NODE_NAME_MAX + 1 }>;

static NAME: Mutex<CriticalSectionRawMutex, RefCell<Name>> = Mutex::new(RefCell::new(Name::new()));

/// Tasks that may wait on a rename at once, the observer uplink with room to spare
const WATCHERS: usize = 4;

/// A counter bumped on each rename, so a watcher wakes on every change, not only on a new value
static CHANGED: Watch<CriticalSectionRawMutex, u32, WATCHERS> = Watch::new();

/// The current node name
#[must_use]
pub fn get() -> Name {
    NAME.lock(|cell| cell.borrow().clone())
}

/// Record the node's name, at boot and on every rename, waking the watchers when it changed.
/// Bytes past [`NODE_NAME_MAX`] or that are not UTF-8 are dropped, as the engine rejects them.
pub fn set(name: &[u8]) {
    let text = mesh_core::text::truncate_utf8(name, NODE_NAME_MAX);
    let text = core::str::from_utf8(text).unwrap_or_default();
    let moved = NAME.lock(|cell| {
        let mut cell = cell.borrow_mut();
        if cell.as_str() == text {
            return false;
        }
        cell.clear();
        let _ = cell.push_str(text);
        true
    });
    if moved {
        let next = CHANGED.try_get().unwrap_or(0).wrapping_add(1);
        CHANGED.sender().send(next);
    }
}

/// One task's view of renames
pub struct Watcher(Option<DynReceiver<'static, u32>>);

impl Watcher {
    /// A watcher that wakes on renames from now on.
    /// Past [`WATCHERS`] it never wakes, so that task shows a rename only at its next periodic refresh.
    #[must_use]
    pub fn new() -> Watcher {
        let mut receiver = CHANGED.dyn_receiver();
        if let Some(receiver) = &mut receiver {
            // Mark the rename count so far as seen, so only a later rename wakes this watcher
            let _ = receiver.try_changed();
        } else {
            defmt::warn!("node name: no watcher slot left");
        }
        Watcher(receiver)
    }

    /// Wait for the next rename
    pub async fn changed(&mut self) {
        match &mut self.0 {
            Some(receiver) => {
                receiver.changed().await;
            }
            None => core::future::pending().await,
        }
    }
}

impl Default for Watcher {
    fn default() -> Self {
        Self::new()
    }
}
