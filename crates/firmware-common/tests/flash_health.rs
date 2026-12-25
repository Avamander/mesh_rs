//! Host-run checks for the flash-health wrapper over a mock flash that can be set to fail a write,
//! erase, or read.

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

use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};

use flash_store::StoreStats;
use flash_window::{Health, flash_health_reading, set_flash_health};

/// Enough sectors for a range erase to span more than one
const SECTOR: usize = 4096;
const SECTORS: usize = 4;

/// Erase time of one sector, where a real P25Q16H takes tens of milliseconds
const SECTOR_ERASE_US: u64 = 45_000;

/// A byte-addressable flash held entirely in memory, with switches to make a write, erase, or read
/// return an error without touching the cells.
struct MockFlash {
    cells: [u8; SECTOR * SECTORS],
    fail_write: bool,
    fail_erase: bool,
    fail_read: bool,
    /// When set, an erase advances this clock by [`SECTOR_ERASE_US`] per sector it clears
    clock: Option<&'static AtomicU64>,
}

impl MockFlash {
    fn new() -> MockFlash {
        MockFlash {
            cells: [0xFF; SECTOR * SECTORS],
            fail_write: false,
            fail_erase: false,
            fail_read: false,
            clock: None,
        }
    }

    /// Advance the clock by the sectors this erase clears
    fn advance_erase_clock(&self, from: u32, to: u32) {
        if let Some(clock) = self.clock {
            let sectors = u64::from(to.saturating_sub(from)) / SECTOR as u64;
            clock.fetch_add(SECTOR_ERASE_US * sectors, Ordering::Relaxed);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MockError;

// `embedded-storage-async` re-exports the sync crate's `ErrorType`/`NorFlashError` rather than
// defining its own, so these are implemented once for both flavours below.
impl embedded_storage::nor_flash::NorFlashError for MockError {
    fn kind(&self) -> embedded_storage::nor_flash::NorFlashErrorKind {
        embedded_storage::nor_flash::NorFlashErrorKind::Other
    }
}

impl embedded_storage::nor_flash::ErrorType for MockFlash {
    type Error = MockError;
}

/// A clock stepping a fixed amount per call, so latency is nonzero and deterministic
fn fake_clock() -> u64 {
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(37, Ordering::Relaxed)
}

/// A clock that only advances when the flash under it does work.
/// There is one static per test, since the runner is threaded.
static ASYNC_ERASE_CLOCK: AtomicU64 = AtomicU64::new(0);

fn async_erase_clock() -> u64 {
    ASYNC_ERASE_CLOCK.load(Ordering::Relaxed)
}

/// Poll a future to completion. Every future here resolves on its first poll
fn block_on<F: core::future::Future>(fut: F) -> F::Output {
    let mut fut = core::pin::pin!(fut);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

mod async_tests {
    use embedded_storage_async::nor_flash::{MultiwriteNorFlash, NorFlash, ReadNorFlash};

    use super::{MockError, MockFlash};

    impl ReadNorFlash for MockFlash {
        const READ_SIZE: usize = 1;

        async fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), MockError> {
            if self.fail_read {
                return Err(MockError);
            }
            let at = offset as usize;
            bytes.copy_from_slice(&self.cells[at..at + bytes.len()]);
            Ok(())
        }

        fn capacity(&self) -> usize {
            self.cells.len()
        }
    }

    impl NorFlash for MockFlash {
        const WRITE_SIZE: usize = 1;
        const ERASE_SIZE: usize = 4096;

        async fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), MockError> {
            if self.fail_write {
                return Err(MockError);
            }
            let at = offset as usize;
            self.cells[at..at + bytes.len()].copy_from_slice(bytes);
            Ok(())
        }

        async fn erase(&mut self, from: u32, to: u32) -> Result<(), MockError> {
            if self.fail_erase {
                return Err(MockError);
            }
            self.advance_erase_clock(from, to);
            self.cells[from as usize..to as usize].fill(0xFF);
            Ok(())
        }
    }

    impl MultiwriteNorFlash for MockFlash {}

    use super::{Health, SECTOR, SECTOR_ERASE_US, SECTORS, async_erase_clock, block_on, fake_clock};

    /// A count of erase calls is not a count of sectors: one call can clear a whole partition
    #[test]
    fn range_erase_per_sector() {
        let mut inner = MockFlash::new();
        inner.clock = Some(&super::ASYNC_ERASE_CLOCK);
        let mut flash = Health::new(inner, async_erase_clock);

        block_on(flash.erase(0, SECTOR as u32)).unwrap();
        let one = flash.snapshot();
        assert_eq!(one.erases, 1);
        assert_eq!(one.max_erase_us, SECTOR_ERASE_US as u32);

        block_on(flash.erase(0, (SECTOR * SECTORS) as u32)).unwrap();

        let s = flash.snapshot();
        assert_eq!(s.erases, 1 + SECTORS as u32);
        assert_eq!(s.max_erase_us, SECTOR_ERASE_US as u32);
    }

    /// The operation under test
    #[derive(Debug, Clone, Copy)]
    enum Op {
        Read,
        Write,
        Erase,
    }

    /// A failed write counts a write, and a failed erase cleared no sectors so counts none
    #[test]
    fn op_tallies_and_errors() {
        // (operation, failed by the driver, then reads/writes/erases and their error tallies)
        for (op, fail, want, want_errors) in [
            (Op::Read, false, (1, 0, 0), (0, 0, 0)),
            (Op::Write, false, (0, 1, 0), (0, 0, 0)),
            (Op::Write, true, (0, 1, 0), (0, 1, 0)),
            (Op::Erase, false, (0, 0, 1), (0, 0, 0)),
            (Op::Erase, true, (0, 0, 0), (0, 0, 1)),
        ] {
            let mut inner = MockFlash::new();
            inner.fail_write = fail;
            inner.fail_erase = fail;
            let mut flash = Health::new(inner, fake_clock);
            let mut buf = [0u8; 8];
            let outcome = match op {
                Op::Read => block_on(flash.read(0, &mut buf)),
                Op::Write => block_on(flash.write(0, b"hello")),
                Op::Erase => block_on(flash.erase(0, SECTOR as u32)),
            };
            assert_eq!(outcome.is_err(), fail, "{op:?} failed {fail}");
            let s = flash.snapshot();
            assert_eq!((s.reads, s.writes, s.erases), want, "{op:?} failed {fail}");
            assert_eq!(
                (s.read_errors, s.write_errors, s.erase_errors),
                want_errors,
                "{op:?} failed {fail}"
            );
            if matches!(op, Op::Write) {
                assert!(s.max_write_us > 0, "a write is timed either way");
            }
        }
    }
}

// One test, not two: the publish/take channel is a global `Signal`, and two `#[test]`s would race
#[test]
fn reading_taken_once() {
    assert_eq!(flash_health_reading(), None);
    let snapshot = flash_window::Snapshot {
        writes: 3,
        ..Default::default()
    };
    // Driver counters and store stats are published together
    let stats = StoreStats {
        crc_errors: 2,
        full_events: 1,
    };
    set_flash_health(snapshot, stats);
    assert_eq!(flash_health_reading(), Some((snapshot, stats)));
    assert_eq!(flash_health_reading(), None);
}
