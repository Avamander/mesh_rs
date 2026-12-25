//! Factory reset and reboot handling shared by all boards.
//!
//! Requests come from the console's `wipe-identity`, the companion's `REBOOT`, the admin
//! `reboot` and `ota coded` from either.
//! A factory reset erases the store (name, owner info, contacts, messages) and the identity page
//! (the node's keypair).
//! [`ResetScope`] describes which of the two this task erases on a given board.
//!
//! The store is erased first, and the identity page only if that succeeded.
//! Generating a new keypair while retaining the old store would advertise the previous owner's
//! name and expose their contacts and messages.

use core::sync::atomic::{AtomicBool, Ordering};

use embassy_futures::join::join;
use embassy_futures::select::{Either3, Either4, select3, select4};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, Timer, with_timeout};

use crate::identity_key::{self, StoredKey};

/// Delay before a reset, so the last console line reaches the host
const DRAIN: Duration = Duration::from_millis(250);
/// Longest wait before a reset for queued frames to leave the radio and the console.
/// A busy channel delays a frame by up to 4 s, and a full frame at SF12/BW125 is on air for 9 s.
const SETTLE_BOUND: Duration = Duration::from_secs(15);

/// Signalled by `wipe-identity`
static WIPE_IDENTITY: Signal<CriticalSectionRawMutex, ()> = Signal::new();
/// Signalled by a companion `REBOOT` or an admin `reboot`
static REBOOT: Signal<CriticalSectionRawMutex, ()> = Signal::new();
/// The bootloader entry to reset through, signalled by `start ota`, `ota coded` and by a `dfu` line from the frame CLI
static DFU: Signal<CriticalSectionRawMutex, fn() -> !> = Signal::new();
/// Signalled by the console's `set prv.key` with a validated expanded key to write as the identity
static KEY_IMPORT: Signal<CriticalSectionRawMutex, [u8; 64]> = Signal::new();
/// Set once a board task waits on these signals.
/// Without one, the reboot and factory-reset commands are rejected.
static ATTACHED: AtomicBool = AtomicBool::new(false);

pub fn wait_wipe_identity() -> impl Future<Output = ()> {
    WIPE_IDENTITY.wait()
}

pub fn wait_reboot() -> impl Future<Output = ()> {
    REBOOT.wait()
}

/// Signal a factory reset without checking that a board task is attached
pub fn signal_factory_reset() {
    WIPE_IDENTITY.signal(());
}

/// Whether a board task is attached to handle a reboot request
#[must_use]
pub fn reboot_served() -> bool {
    ATTACHED.load(Ordering::Relaxed)
}

/// Request a reboot. Returns `false` if no board task is attached
pub fn request_reboot() -> bool {
    let attached = ATTACHED.load(Ordering::Relaxed);
    if attached {
        REBOOT.signal(());
    }
    attached
}

/// Request a reset into the bootloader through `enter`. Returns `false` if no board task is attached
pub fn request_dfu(enter: fn() -> !) -> bool {
    let attached = ATTACHED.load(Ordering::Relaxed);
    if attached {
        DFU.signal(enter);
    }
    attached
}

/// Request that `expanded` be written as the identity record, followed by a reboot.
/// Returns `false` if no board task is attached.
pub fn request_key_import(expanded: [u8; 64]) -> bool {
    let attached = ATTACHED.load(Ordering::Relaxed);
    if attached {
        KEY_IMPORT.signal(expanded);
    }
    attached
}

/// Request a factory reset: store erase, identity erase, reboot.
/// Returns `false` if no board task is attached.
pub fn request_factory_reset() -> bool {
    let attached = ATTACHED.load(Ordering::Relaxed);
    if attached {
        signal_factory_reset();
    }
    attached
}

/// Parts of a factory reset that [`serve`] performs on a board
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ResetScope {
    /// The identity page is on the store's flash part and is erased with the store by the storage task.
    /// This task only resets.
    SharedFlash,
    /// The store and the identity page are on different parts.
    /// The storage task erases the store, then this task erases the page.
    StoreThenIdentity,
    /// The board has no store, so this task erases only the identity page
    IdentityOnly,
    /// The board has no store and this task cannot erase the identity page.
    /// A wipe is rejected and a reboot works.
    RebootOnly,
}

impl ResetScope {
    /// Whether a wipe erases a store first
    #[must_use]
    fn clears_store(self) -> bool {
        matches!(self, ResetScope::SharedFlash | ResetScope::StoreThenIdentity)
    }

    /// Whether [`serve`] erases the identity page
    #[must_use]
    fn erases_identity(self) -> bool {
        matches!(self, ResetScope::StoreThenIdentity | ResetScope::IdentityOnly)
    }
}

/// Outcome of a maintenance request after its store erase
#[derive(Clone, Copy)]
pub enum Maintenance {
    /// Reset without erasing anything
    Reboot,
    /// Reset into the bootloader through this entry without erasing anything
    Dfu(fn() -> !),
    /// The store is erased, or the board has none. The identity erase and the reset follow
    Wiped,
    /// Nothing was erased, so the identity must not be erased either
    WipeRejected,
}

/// Wait for the next maintenance request and run its store erase.
///
/// A scope with no store returns `Wiped` without waiting on the storage task, and `RebootOnly`
/// returns `WipeRejected`.
pub async fn next(reset_scope: ResetScope) -> Maintenance {
    resolve(request().await, reset_scope).await
}

/// A maintenance request before any of its steps have run
#[derive(Clone, Copy)]
enum Request {
    Wipe,
    Reboot,
    Dfu(fn() -> !),
}

/// Wait for a wipe, reboot or DFU request. Cancelling this future loses no request
async fn request() -> Request {
    match select3(wait_wipe_identity(), wait_reboot(), DFU.wait()).await {
        Either3::First(()) => Request::Wipe,
        Either3::Second(()) => Request::Reboot,
        Either3::Third(enter) => Request::Dfu(enter),
    }
}

/// Run the store erase for `request`.
/// Must not be cancelled: the signal is already consumed, so dropping this future would lose the
/// request.
async fn resolve(request: Request, reset_scope: ResetScope) -> Maintenance {
    match request {
        Request::Reboot => Maintenance::Reboot,
        Request::Dfu(enter) => Maintenance::Dfu(enter),
        Request::Wipe if !reset_scope.clears_store() => {
            if reset_scope.erases_identity() {
                Maintenance::Wiped
            } else {
                Maintenance::WipeRejected
            }
        }
        Request::Wipe => {
            use crate::flash_store::{Erase, EraseStatus, erase_stores};
            if erase_stores(Erase::Wipe).await == EraseStatus::Done {
                Maintenance::Wiped
            } else {
                Maintenance::WipeRejected
            }
        }
    }
}

/// Board interface for [`serve`]: the reset scope, access to the identity page, and the reset
#[allow(async_fn_in_trait, reason = "one implementor per board, never boxed")]
pub trait WipeBoard {
    /// Reset scope of the board, read once per request, so it may depend on state found at boot
    fn reset_scope(&self) -> ResetScope;

    /// Erase the identity page and return whether it succeeded.
    /// Called only in scopes where this task erases the page.
    async fn erase_identity(&mut self) -> bool {
        false
    }

    /// Write an imported key as the identity record and return whether it succeeded.
    /// Called only in scopes where this task erases the page.
    async fn write_identity(&mut self, _key: &StoredKey) -> bool {
        false
    }

    /// Reset settings that are stored outside the store, such as in a peripheral's own
    /// non-volatile memory.
    /// Called before the reset that ends a wipe, and not on a reboot or a rejected wipe.
    async fn clear_beyond_store(&mut self) {}

    /// Wait for other work this task handles.
    /// On a board with no store this task owns the flash, so other flash writes arrive here.
    /// The default never completes.
    fn wait_extra(&mut self) -> impl Future<Output = ()> {
        core::future::pending()
    }

    /// Handle the work [`wait_extra`](WipeBoard::wait_extra) completed for
    async fn serve_extra(&mut self) {}

    /// Reset the board
    fn reset() -> !;
}

/// Handle maintenance requests until one resets the board.
/// In scopes where this task erases the identity page, it also writes imported keys.
pub async fn serve<B: WipeBoard>(board: &mut B) -> ! {
    ATTACHED.store(true, Ordering::Relaxed);
    loop {
        let reset_scope = board.reset_scope();
        // `event` is a local so the borrow of `board` by `wait_extra` ends before the match below.
        // Only the waits are raced, and a received request runs below without cancellation.
        let event = select4(
            request(),
            board.wait_extra(),
            identity_key::wait_write_request(reset_scope.erases_identity()),
            KEY_IMPORT.wait(),
        )
        .await;
        let request = match event {
            Either4::First(request) => request,
            Either4::Second(()) => {
                board.serve_extra().await;
                continue;
            }
            Either4::Fourth(expanded) => {
                // In a scope where this task writes the page, write it directly, since
                // `identity_key::replace` would wait on this loop.
                // Otherwise the storage task writes it.
                let written = if reset_scope.erases_identity() {
                    Some(board.write_identity(&StoredKey::Expanded(expanded)).await)
                } else {
                    identity_key::replace(expanded).await
                };
                match written {
                    // The key is read only at boot, so a reset applies it
                    Some(true) => {
                        crate::vendor::log("OK - identity replaced, rebooting");
                        store_settings().await;
                        reset::<B>().await
                    }
                    Some(false) => {
                        crate::vendor::log("Error: key write failed");
                    }
                    None => {
                        crate::vendor::log(crate::vendor::UNSUPPORTED);
                    }
                }
                continue;
            }
            Either4::Third(expanded) => {
                let written = board.write_identity(&StoredKey::Expanded(expanded)).await;
                if !written {
                    defmt::warn!("the imported identity could not be written");
                }
                identity_key::written(written);
                continue;
            }
        };
        match resolve(request, reset_scope).await {
            Maintenance::Reboot => {
                store_settings().await;
                reset::<B>().await
            }
            Maintenance::Dfu(enter) => {
                store_settings().await;
                settle().await;
                enter()
            }
            Maintenance::Wiped => {
                let erased = if reset_scope.erases_identity() {
                    board.erase_identity().await
                } else {
                    true
                };
                // Both resetting branches below also reset the settings stored outside the store
                if erased || reset_scope.clears_store() {
                    board.clear_beyond_store().await;
                }
                if erased {
                    if reset_scope.clears_store() {
                        defmt::info!("identity and store erased, rebooting into onboarding");
                    } else {
                        defmt::info!("identity erased, rebooting as a new node");
                    }
                    reset::<B>().await
                } else if reset_scope.clears_store() {
                    // The store is erased and RAM no longer matches it, so the board resets even
                    // though the identity erase failed.
                    defmt::warn!(
                        "wipe-identity: settings, contacts and messages erased, identity erase \
                         failed, rebooting"
                    );
                    reset::<B>().await
                } else {
                    // Nothing was erased, so the command can be retried
                    defmt::warn!("wipe-identity failed: identity erase failed. Try again.");
                }
            }
            Maintenance::WipeRejected if reset_scope == ResetScope::RebootOnly => {
                defmt::warn!("wipe-identity: not supported on this board");
            }
            Maintenance::WipeRejected => {
                defmt::warn!("wipe-identity failed: store erase failed. Power-cycle and try again.")
            }
        }
    }
}

/// Flush pending settings and queued records to flash before the settle delay expires
async fn store_settings() {
    crate::flash_store::drain_writes(crate::flash_store::DRAIN_TIMEOUT).await;
}

/// Reset after queued replies have been sent.
/// An admin `reboot` queues its `OK` before the request, and an immediate reset would drop it.
async fn reset<B: WipeBoard>() -> ! {
    settle().await;
    B::reset()
}

/// Wait for queued frames to leave the radio and the console, then for the last console line to reach the host
async fn settle() {
    let settled = join(crate::transport::wait_tx_idle(), crate::vendor::flushed());
    if with_timeout(SETTLE_BOUND, settled).await.is_err() {
        defmt::warn!("reset: queued frames had not left, resetting anyway");
    }
    Timer::after(DRAIN).await;
}
