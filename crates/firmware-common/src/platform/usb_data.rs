//! A board's USB data switch: whether USB reaches the MCU, on by default.
//!
//! The board installs the function that drives its switch at boot, before the USB driver starts.
//! The stored setting is applied once the config store is read, and [`store`] applies and persists a change.
//! On a board with the switch, the link pump serves the USB console.
//! While the pump serves it, an off request waits until the pump has sent every queued reply and push, so the reply to
//! the request reaches the host before USB disconnects.

use core::cell::Cell;
use core::sync::atomic::{AtomicBool, Ordering};

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use mesh_core::proto::meshcore::NodeSetting;

/// The switch state, which the installed driver was last called with
static ON: AtomicBool = AtomicBool::new(true);

/// An off request waiting for the link pump to send its queued output
static PENDING_OFF: AtomicBool = AtomicBool::new(false);

/// Raised when an off request starts waiting, so an idle link pump checks its queues
static PENDING: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Whether a link pump is serving an attached USB session
static LINK_SERVING: AtomicBool = AtomicBool::new(false);

/// Slot for the board's switch driver, empty until [`install`]
type DriveSlot = Mutex<CriticalSectionRawMutex, Cell<Option<fn(bool)>>>;

/// Drives the board's switch, high for connected
static DRIVE: DriveSlot = Mutex::new(Cell::new(None));

/// Install the board's switch driver and drive the switch to the current state
pub fn install(drive: fn(bool)) {
    DRIVE.lock(|cell| cell.set(Some(drive)));
    drive(ON.load(Ordering::Relaxed));
}

/// Whether a board installed a switch driver
#[must_use]
pub fn present() -> bool {
    DRIVE.lock(Cell::get).is_some()
}

/// Whether the switch connects USB to the MCU, false once an off request is waiting
#[must_use]
pub fn on() -> bool {
    ON.load(Ordering::Relaxed) && !PENDING_OFF.load(Ordering::Relaxed)
}

/// Drive the switch without persisting the state
pub fn set(on: bool) {
    ON.store(on, Ordering::Relaxed);
    if let Some(drive) = DRIVE.lock(Cell::get) {
        drive(on);
    }
}

/// Persist the state and drive the switch, returning whether the config store took the write.
/// An off request waits for the link pump while it serves a USB session, and applies at once otherwise.
pub fn store(on: bool) -> bool {
    if on || !LINK_SERVING.load(Ordering::Relaxed) {
        PENDING_OFF.store(false, Ordering::Relaxed);
        set(on);
    } else {
        PENDING_OFF.store(true, Ordering::Relaxed);
        PENDING.signal(());
    }
    let mounted = crate::flash_store::store_mounted();
    if mounted && let Some(record) = crate::records::ConfigRecord::from_setting(&NodeSetting::UsbData(on)) {
        crate::flash_store::persist_config(record);
    }
    mounted
}

/// Record whether the link pump serves an attached USB session.
/// A waiting off request applies when the pump stops serving, since no reply can reach the host then.
pub fn note_link_serving(serving: bool) {
    LINK_SERVING.store(serving, Ordering::Relaxed);
    if !serving {
        apply_pending();
    }
}

/// Whether an off request is waiting for the link pump
#[must_use]
pub fn pending_off() -> bool {
    PENDING_OFF.load(Ordering::Relaxed)
}

/// Resolves when an off request starts waiting
pub fn wait_pending() -> impl Future<Output = ()> {
    PENDING.wait()
}

/// Drive the switch off if an off request is waiting.
/// The link pump calls this once its reply and push queues are empty.
pub fn apply_pending() {
    if PENDING_OFF.swap(false, Ordering::Relaxed) {
        set(false);
    }
}

/// Apply the stored state at boot
pub fn restore(settings: &[NodeSetting]) {
    let stored = settings.iter().rev().find_map(|setting| match setting {
        NodeSetting::UsbData(on) => Some(*on),
        _ => None,
    });
    if let Some(on) = stored {
        set(on);
    }
}
