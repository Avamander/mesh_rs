//! Coordination of transient heap use by the panel and windowed network link.
//!
//! Both consumers require large internal-RAM allocations and signal when the shared memory is available.
//! The panel raises a hold while a screen with a radio-sized working set is on the stack.
//! During the hold, the network link neither opens a window nor serves a scan.
//! The link reports that it is down while no controller exists and throughout the hold, which prevents new work
//! until release.
//! Boards that never window the link leave it down, so the panel's claim is granted immediately.

use core::sync::atomic::{AtomicBool, Ordering};

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;

/// Raised while a screen holds RAM the link's controller would need
static HELD: AtomicBool = AtomicBool::new(false);

/// Woken on every change of the hold. One waiter, which is the windowed link's task
static HOLD_CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// The same wake for the card's pack server, since a signal wakes one waiter
static PACKS_CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// True while no controller exists, and permanently on a board that never windows its link
static LINK_DOWN: AtomicBool = AtomicBool::new(true);

/// Raise or release the panel's hold.
/// Only a change wakes the link, so this can be published every tick.
pub fn set_hold(held: bool) {
    if HELD.swap(held, Ordering::Release) != held {
        HOLD_CHANGED.signal(());
        PACKS_CHANGED.signal(());
    }
}

/// Whether the panel's hold keeps the link down
#[must_use]
pub fn held() -> bool {
    HELD.load(Ordering::Acquire)
}

/// Wait for the hold to change.
/// A change that occurs while nobody waits is retained, so the caller
/// re-reads [`held`] after the wake rather than trusting it.
pub fn hold_changed() -> impl Future<Output = ()> {
    HOLD_CHANGED.wait()
}

/// Same as [`hold_changed`], on the pack server's own waiter slot
pub fn hold_changed_packs() -> impl Future<Output = ()> {
    PACKS_CHANGED.wait()
}

/// Raised while a screen whose own work runs on the link is showing
static LINK_CLAIMED: AtomicBool = AtomicBool::new(false);

/// Woken on every change of that, waited on by a window with nothing left to run
static CLAIM_CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Raise or release the panel's claim that keeps the link up.
///
/// The opposite of the hold: on a screen that reads the network, dropping the link between two presses is more
/// expensive than keeping it up, since each press would need its own association and, on one antenna, would drop
/// the phone link again.
/// Published every tick, and only a change wakes the window.
pub fn set_link_claimed(claimed: bool) {
    if LINK_CLAIMED.swap(claimed, Ordering::Release) != claimed {
        CLAIM_CHANGED.signal(());
    }
}

/// Whether a screen is working on the link
#[must_use]
pub fn link_claimed() -> bool {
    LINK_CLAIMED.load(Ordering::Acquire)
}

/// Wait for that to change.
/// A change made while nobody is waiting is stored, so the caller re-reads [`link_claimed`] after the wake.
pub fn link_claim_changed() -> impl Future<Output = ()> {
    CLAIM_CHANGED.wait()
}

/// Publish whether the link's controller is down.
/// A change wakes the pack server, whose block claims are granted by this state.
/// The transition to down is when teardown has released the most heap.
pub fn set_link_down(down: bool) {
    if LINK_DOWN.swap(down, Ordering::Release) != down {
        PACKS_CHANGED.signal(());
    }
}

/// Whether the link is down.
/// Under a hold this is the grant: no controller exists and none starts until the release.
#[must_use]
pub fn link_down() -> bool {
    LINK_DOWN.load(Ordering::Acquire)
}
