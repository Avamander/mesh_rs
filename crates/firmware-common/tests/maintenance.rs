//! Host tests of what a factory reset erases in each reset scope, on boards with a store beside the
//! identity page and on boards without a store.

extern crate alloc;

/// The module logs, and a `defmt` macro needs a global logger at link time, so this binary
/// declares its own.
/// A `defmt-serial` build links the library's logger instead.
#[cfg(not(feature = "defmt-serial"))]
#[defmt::global_logger]
struct HostSink;

// SAFETY: the sink does not store state and writes nothing, so there is no buffer to race over and
// no acquire/release pairing to get wrong.
#[cfg(not(feature = "defmt-serial"))]
#[allow(unsafe_code)]
unsafe impl defmt::Logger for HostSink {
    fn acquire() {}
    unsafe fn flush() {}
    unsafe fn release() {}
    unsafe fn write(_bytes: &[u8]) {}
}

defmt::timestamp!("{=u32}", 0);

#[path = "../src/store/records/mod.rs"]
#[allow(dead_code)]
mod records;

#[path = "../src/store/flash_store/mod.rs"]
#[allow(dead_code)]
mod flash_store;

#[path = "../src/lora/transport.rs"]
#[allow(dead_code)]
mod transport;

// The identity record's key and the route an imported one is written through
#[path = "../src/node/identity_key.rs"]
#[allow(dead_code)]
mod identity_key;

/// Stub console push queue awaited by reset, never filled by a link in tests
mod vendor {
    pub const UNSUPPORTED: &str = "";
    pub async fn flushed() {}
    pub fn log(_line: &str) {}
}

#[path = "../src/node/maintenance.rs"]
#[allow(dead_code)]
mod maintenance;

#[path = "../src/companion/dfu.rs"]
#[allow(dead_code)]
mod dfu;

use core::future::Future;
use core::pin::pin;
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll, Waker};
use std::panic::{self, AssertUnwindSafe};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use maintenance::{ResetScope, WipeBoard};

/// Steps a wipe performed, in order
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Storage format completed
    StoreFormatted,
    /// Identity page erased
    IdentityErased,
    /// Cleared board state stored outside the flash store
    BeyondStoreCleared,
}

static STEPS: Mutex<Vec<Step>> = Mutex::new(Vec::new());

fn note(step: Step) {
    STEPS.lock().expect("steps").push(step);
}

fn steps() -> Vec<Step> {
    STEPS.lock().expect("steps").clone()
}

/// Set on the way into the reset a real board never returns from
static RESET: AtomicBool = AtomicBool::new(false);

/// Test board with the reset scope under test
struct Board {
    reset_scope: ResetScope,
}

impl WipeBoard for Board {
    fn reset_scope(&self) -> ResetScope {
        self.reset_scope
    }

    async fn erase_identity(&mut self) -> bool {
        note(Step::IdentityErased);
        true
    }

    async fn clear_beyond_store(&mut self) {
        note(Step::BeyondStoreCleared);
    }

    fn reset() -> ! {
        RESET.store(true, Ordering::Release);
        // A real board is gone from here, so unwinding is how a case stops stepping the server
        panic!("the board reset");
    }
}

/// The server with a finite output, since `serve` itself never returns and a case has to step it
async fn server(board: &mut Board) {
    maintenance::serve(board).await
}

/// Step a future once
fn step<F: Future>(mut fut: core::pin::Pin<&mut F>) -> Poll<F::Output> {
    let mut cx = Context::from_waker(Waker::noop());
    fut.as_mut().poll(&mut cx)
}

/// Step the server until it resets, matching where a real board stops.
/// The drain ahead of that reset is a real wait, so this polls until the clock advances and does not count polls.
fn until_reset<F: Future>(mut fut: core::pin::Pin<&mut F>) {
    let hushed = panic::take_hook();
    panic::set_hook(Box::new(|_| {}));
    let deadline = Instant::now() + Duration::from_secs(5);
    let _ = panic::catch_unwind(AssertUnwindSafe(|| {
        while Instant::now() < deadline {
            if step(fut.as_mut()).is_ready() {
                return;
            }
        }
    }));
    panic::set_hook(hushed);
    assert!(RESET.load(Ordering::Acquire), "the server reset the board");
}

/// Serialize tests that share process-global signals
static LOCKED: AtomicBool = AtomicBool::new(false);

/// Frees the lock on drop, so a panicking case never wedges the other
struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        LOCKED.store(false, Ordering::Release);
    }
}

/// Take the lock, then clear what a previous case recorded
fn guard() -> Guard {
    while LOCKED
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    STEPS.lock().expect("steps").clear();
    RESET.store(false, Ordering::Release);
    Guard
}

#[test]
fn storeless_wipe_erases_page() {
    let _guard = guard();
    let mut board = Board {
        reset_scope: ResetScope::IdentityOnly,
    };
    maintenance::signal_factory_reset();

    let mut running = pin!(server(&mut board));
    until_reset(running.as_mut());

    assert_eq!(
        steps(),
        [Step::IdentityErased, Step::BeyondStoreCleared],
        "without a flash store, the wipe erases the identity page directly"
    );
}

#[test]
fn format_before_identity_erase() {
    let _guard = guard();
    let mut board = Board {
        reset_scope: ResetScope::StoreThenIdentity,
    };
    maintenance::signal_factory_reset();

    let mut running = pin!(server(&mut board));
    assert!(step(running.as_mut()).is_pending());
    assert!(
        steps().is_empty(),
        "the page is untouched while the format is outstanding"
    );

    // Simulate storage wipe completion so the identity page erase can proceed
    note(Step::StoreFormatted);
    flash_store::erase_finished(flash_store::Erase::Wipe, flash_store::EraseStatus::Done);
    until_reset(running.as_mut());

    assert_eq!(
        steps(),
        [Step::StoreFormatted, Step::IdentityErased, Step::BeyondStoreCleared]
    );
}

#[test]
fn beyond_store_cleared_on_wipe() {
    let _guard = guard();
    let mut board = Board {
        // The identity page is on the store's flash, so formatting the store erases it
        reset_scope: ResetScope::SharedFlash,
    };
    maintenance::signal_factory_reset();

    // Scoped so the pinned server releases the board before the reboot half borrows it again
    {
        let mut running = pin!(server(&mut board));
        assert!(step(running.as_mut()).is_pending());
        note(Step::StoreFormatted);
        flash_store::erase_finished(flash_store::Erase::Wipe, flash_store::EraseStatus::Done);
        until_reset(running.as_mut());
    }

    assert_eq!(
        steps(),
        [Step::StoreFormatted, Step::BeyondStoreCleared],
        "the wipe reaches beyond the store once the store is clear"
    );

    // The same board on a plain reboot, over cleared recorders
    STEPS.lock().expect("steps").clear();
    RESET.store(false, Ordering::Release);
    {
        let mut running = pin!(server(&mut board));
        assert!(step(running.as_mut()).is_pending(), "serving, so attached");
        assert!(
            maintenance::request_reboot(),
            "a served board accepts the reboot request"
        );
        until_reset(running.as_mut());
    }

    assert!(
        steps().is_empty(),
        "a reboot erases nothing, so it must not touch what sits beyond the store either"
    );
}
