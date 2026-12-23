//! Host tests for the shared storage task over a mock flash chip

extern crate alloc;

#[path = "../src/store/records/mod.rs"]
#[allow(dead_code)]
mod records;

#[path = "../src/store/flash_store/mod.rs"]
#[allow(dead_code)]
mod flash_store;

#[path = "../src/store/flash_window.rs"]
#[allow(dead_code)]
mod flash_window;

// The mount line the boot scan logs is worded here
#[path = "../src/store/store_words.rs"]
#[allow(dead_code)]
mod store_words;

// The identity record's key and the route an imported one is written through
#[path = "../src/node/identity_key.rs"]
#[allow(dead_code)]
mod identity_key;

#[path = "../src/store/store_task/mod.rs"]
// The boot record's re-exports are for the board crates, which are not compiled here
#[allow(dead_code, unused_imports)]
mod store_task;

use core::convert::Infallible;
use core::future::Future;
use core::pin::{Pin, pin};
use core::sync::atomic::{AtomicBool, Ordering};
use core::task::{Context, Poll, Waker};

use alloc::vec::Vec;
use embedded_storage_async::nor_flash::{
    ErrorType, MultiwriteNorFlash, NorFlash, NorFlashError, NorFlashErrorKind, ReadNorFlash,
};
use flash_store::{MountState, Quarantine, Stores, contact_key};
use flash_window::{Health, Snapshot};
use records::{ContactRecord, RECORD_VERSION};
use store_task::StoreBoard;

const CHIP: usize = 2 * 1024 * 1024;

/// The board's chip, in RAM: byte reads, word writes that only clear bits, 4 KiB sector erases
struct MockFlash {
    cells: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MockError;

impl NorFlashError for MockError {
    fn kind(&self) -> NorFlashErrorKind {
        NorFlashErrorKind::Other
    }
}

impl ErrorType for MockFlash {
    type Error = MockError;
}

impl ReadNorFlash for MockFlash {
    const READ_SIZE: usize = 1;

    async fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), MockError> {
        let at = offset as usize;
        bytes.copy_from_slice(&self.cells[at..at + bytes.len()]);
        Ok(())
    }

    fn capacity(&self) -> usize {
        CHIP
    }
}

impl NorFlash for MockFlash {
    const WRITE_SIZE: usize = 4;
    const ERASE_SIZE: usize = 4096;

    async fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), MockError> {
        let at = offset as usize;
        for (cell, byte) in self.cells[at..at + bytes.len()].iter_mut().zip(bytes) {
            *cell &= byte;
        }
        Ok(())
    }

    async fn erase(&mut self, from: u32, to: u32) -> Result<(), MockError> {
        self.cells[from as usize..to as usize].fill(0xFF);
        Ok(())
    }
}

impl MultiwriteNorFlash for MockFlash {}

/// The mock has no clock, and the health timings are not what these cases read
fn now_us() -> u64 {
    0
}

/// A board over the mock chip, where `ERASES` is true when the store erases the identity page
struct Board<const ERASES: bool> {
    flash: MockFlash,
    /// Set by a case and consumed once by the loop's extra pass
    armed: bool,
    /// The store state the extra arm was served with, once per firing
    served: Vec<MountState>,
    /// Whether the loop called `wipe_identity` on this board
    identity_erased: bool,
}

impl<const ERASES: bool> Board<ERASES> {
    /// Create a board with a formatted and mounted flash store
    fn mounted() -> (Board<ERASES>, Stores) {
        let mut flash = MockFlash {
            cells: alloc::vec![0xFF; CHIP],
        };
        let mut stores = block_on(Stores::mount(&mut flash)).expect("mounts");
        block_on(stores.format(&mut flash)).expect("formats");
        let board = Board {
            flash,
            armed: false,
            served: Vec::new(),
            identity_erased: false,
        };
        (board, stores)
    }
}

impl<const ERASES: bool> StoreBoard for Board<ERASES> {
    type Session<'a> = &'a mut MockFlash;
    type FlashError = MockError;
    type OpenError = Infallible;
    type Extra = ();
    type Hooks = ();

    const ERASES_IDENTITY: bool = ERASES;

    fn open_session(&mut self) -> Result<Health<&mut MockFlash>, Infallible> {
        Ok(Health::new(&mut self.flash, now_us))
    }

    fn reset() -> ! {
        panic!("the loop reset the board");
    }

    fn flash_error_name(_err: &MockError) -> &'static str {
        "mock error"
    }

    async fn wipe_identity(&mut self) -> bool {
        self.identity_erased = true;
        true
    }

    async fn wait_extra(&mut self) {
        if self.armed {
            self.armed = false;
            return;
        }
        core::future::pending().await
    }

    async fn serve_extra(&mut self, _extra: (), stores: &Result<Stores, ()>, _health: &Snapshot) {
        if let Ok(stores) = stores {
            self.served.push(stores.state());
        }
    }
}

/// Wrapper around `store_task::run` with a finite return type so test cases can step it
async fn owner<B: StoreBoard>(board: &mut B, stores: Result<Stores, ()>) {
    store_task::run(board, stores, Snapshot::default()).await
}

/// Poll to completion, since nothing in the mock ever actually waits
fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    loop {
        if let Poll::Ready(v) = step(&mut fut) {
            return v;
        }
    }
}

/// Poll one step of a waiting future such as `store_task::run`
fn step<F: Future>(fut: &mut Pin<&mut F>) -> Poll<F::Output> {
    let mut cx = Context::from_waker(Waker::noop());
    fut.as_mut().poll(&mut cx)
}

/// Serialize tests that share process-global storage channels
static LOCKED: AtomicBool = AtomicBool::new(false);

/// Frees the lock on drop, so a panicking case never wedges the others
struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        LOCKED.store(false, Ordering::Release);
    }
}

/// Take the lock, then clear anything a previous case left queued
fn guard() -> Guard {
    while LOCKED
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    while let Some(write) = flash_store::try_next_write() {
        flash_store::settle_write(write, flash_store::WriteOutcome::Discard);
    }
    Guard
}

/// A stored contact keyed on `prefix`, ranked by `lastmod` alone
fn sample_contact(prefix: u8, lastmod: u32) -> ContactRecord {
    ContactRecord {
        version: RECORD_VERSION,
        public_key: [prefix; 32],
        name: alloc::vec![b'p'],
        adv_type: 1,
        favourite: false,
        last_advert_ts: 0,
        lastmod,
        position: None,
        path_hops: None,
        path: None,
        last_active: None,
        flags: None,
        sync_since: None,
    }
}

fn store_contact(stores: &mut Stores, flash: &mut MockFlash, record: &ContactRecord) {
    let mut buf = [0u8; 512];
    let n = records::to_slice(record, &mut buf).expect("the record encodes");
    let key = contact_key(records::record_prefix(record));
    block_on(stores.contact_set(flash, key, &buf[..n])).expect("stores");
}

/// The prefix bytes of every contact record on the partition
fn stored_prefixes(stores: &mut Stores, flash: &mut MockFlash) -> Vec<u8> {
    let mut seen = Vec::new();
    block_on(stores.contacts_for_each(flash, |key, _| {
        if let Some(prefix) = flash_store::contact_prefix(key) {
            seen.push(prefix[0]);
        }
    }))
    .expect("the partition scan succeeds");
    seen.sort_unstable();
    seen.dedup();
    seen
}

/// The resident set the boot scan publishes selects what the sweep frees and what an enumeration
/// skips. Both share one case because the set is process-global.
#[test]
fn boot_publishes_residents() {
    let _guard = guard();
    let (mut board, mut stores) = Board::<false>::mounted();
    // Ranked by lastmod, and the restore set below has room for two, so 0xA3 and 0xA4 go resident
    for prefix in [0xA1u8, 0xA2, 0xA3, 0xA4] {
        store_contact(
            &mut stores,
            &mut board.flash,
            &sample_contact(prefix, u32::from(prefix)),
        );
    }

    let boot: store_task::Boot = block_on(store_task::open(
        Health::new(&mut board.flash, now_us),
        Vec::with_capacity(2),
    ));
    let mut stores = boot.stores.expect("the scan mounted the store");

    let mut served = Vec::new();
    block_on(
        stores.contacts_paged(&mut board.flash, None, false, 8, async |records, _done| {
            served.extend(records.iter().map(|r: &ContactRecord| r.public_key[0]));
            true
        }),
    )
    .expect("the enumeration scans");
    served.sort_unstable();
    assert_eq!(
        served,
        [0xA1, 0xA2],
        "a restored contact is served by the table, so the scan behind it leaves it out"
    );

    let freed = block_on(stores.sweep_contacts(&mut board.flash, 4)).expect("the sweep runs");
    assert_eq!(freed, 2, "the two cold records are all the sweep may take");
    assert_eq!(
        stored_prefixes(&mut stores, &mut board.flash),
        [0xA3, 0xA4],
        "the restored pair is spared without a contact write having happened"
    );
}

/// A half-erased page has its start marker blank and its end marker programmed, the same
/// signature foreign data or marker bit rot leaves.
/// Mounting quarantines the store and leaves the page as found, because a repair could destroy data the user has not
/// chosen to format.
#[test]
fn half_erased_page_quarantines() {
    let _guard = guard();
    let (mut board, _stores) = Board::<false>::mounted();

    let page = flash_store::CONFIG.start as usize;
    let sector = <MockFlash as NorFlash>::ERASE_SIZE;
    // The layout record is on the first config page.
    // Copy it up one page, then leave the first page in the interrupted-erase state: its start marker blank and its
    // end marker programmed.
    board.flash.cells.copy_within(page..page + sector, page + sector);
    board.flash.cells[page..page + sector].fill(0xFF);
    board.flash.cells[page + sector - 1] = 0x00;

    // A subsequent mount reads the layout record through the same view that the boot scan uses
    let stores = block_on(Stores::mount(&mut board.flash)).expect("mount reads the chip");
    assert_eq!(
        stores.state(),
        MountState::Quarantined(Quarantine::Corrupt),
        "the half-erased page reads as corrupt and quarantines the store"
    );
    assert_eq!(
        board.flash.cells[page + sector - 1],
        0x00,
        "the page is left as found, no repair re-erased its end marker"
    );
}

#[test]
fn extra_arm_served() {
    let _guard = guard();
    let (mut board, stores) = Board::<false>::mounted();
    board.armed = true;

    {
        let mut loop_fut = pin!(owner(&mut board, Ok(stores)));
        assert!(step(&mut loop_fut).is_pending(), "the loop waits, it never ends");
    }

    assert_eq!(
        board.served,
        [MountState::Mounted],
        "the extra arm runs once per request with the current store state"
    );
}

/// A wipe erases the identity page on a board where the store erases it, and leaves it alone on one whose
/// page is managed elsewhere.
/// In both cases the caller waiting on the wipe is notified.
fn wipe<const ERASES: bool>() {
    let _guard = guard();
    let (mut board, stores) = Board::<ERASES>::mounted();

    let mut wipe = pin!(flash_store::erase_stores(flash_store::Erase::Wipe));
    assert!(step(&mut wipe).is_pending(), "the request is queued, unanswered");

    {
        let mut loop_fut = pin!(owner(&mut board, Ok(stores)));
        assert!(step(&mut loop_fut).is_pending());
    }

    assert_eq!(board.identity_erased, ERASES);
    assert_eq!(
        step(&mut wipe),
        Poll::Ready(flash_store::EraseStatus::Done),
        "the wipe caller is notified"
    );
}

#[test]
fn wipe_claimed_identity() {
    wipe::<true>();
    wipe::<false>();
}
