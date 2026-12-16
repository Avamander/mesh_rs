//! The store's window over a larger flash, on the host: the address a windowed access reaches, and
//! that an access past the window reaches nothing.

extern crate alloc;

// The flash-health module shares this module and names the store's stats.
// The store stack it publishes beside is therefore compiled here too.
#[path = "../src/store/records/mod.rs"]
#[allow(dead_code)]
mod records;

#[path = "../src/store/flash_store/mod.rs"]
#[allow(dead_code)]
mod flash_store;

#[path = "../src/store/flash_window.rs"]
#[allow(dead_code)]
mod flash_window;

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use embedded_storage_async::nor_flash::{ErrorType, NorFlash, NorFlashError, NorFlashErrorKind, ReadNorFlash};
use flash_window::{Session, WindowError};

/// Window position in the part, and the size of the region the store may address
const BASE: u32 = 0x0004_1000;
const LEN: u32 = 0x0000_8000;

/// Recorded read, write and erase calls passed to the underlying flash driver
#[derive(Default)]
struct Spy {
    reads: Vec<(u32, usize)>,
    writes: Vec<(u32, usize)>,
    erases: Vec<(u32, u32)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SpyError;

impl NorFlashError for SpyError {
    fn kind(&self) -> NorFlashErrorKind {
        NorFlashErrorKind::Other
    }
}

impl ErrorType for Spy {
    type Error = SpyError;
}

impl ReadNorFlash for Spy {
    const READ_SIZE: usize = 1;

    async fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), SpyError> {
        self.reads.push((offset, bytes.len()));
        Ok(())
    }

    /// The whole part, which is exactly what a window must not report as its own
    fn capacity(&self) -> usize {
        2 * 1024 * 1024
    }
}

impl NorFlash for Spy {
    const WRITE_SIZE: usize = 4;
    const ERASE_SIZE: usize = 4096;

    async fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), SpyError> {
        self.writes.push((offset, bytes.len()));
        Ok(())
    }

    async fn erase(&mut self, from: u32, to: u32) -> Result<(), SpyError> {
        self.erases.push((from, to));
        Ok(())
    }
}

/// Poll to completion, since nothing in the spy ever actually waits
fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

#[test]
fn maps_edges_rejects_past_end() {
    let mut spy = Spy::default();
    {
        let mut session = Session::new(&mut spy, BASE, LEN);
        let mut byte = [0u8; 1];

        assert_eq!(block_on(session.read(0, &mut byte)), Ok(()));
        assert_eq!(block_on(session.read(LEN - 1, &mut byte)), Ok(()));
        assert_eq!(block_on(session.read(LEN, &mut byte)), Err(WindowError::OutOfBounds));

        assert_eq!(block_on(session.write(0, &byte)), Ok(()));
        assert_eq!(block_on(session.write(LEN - 1, &byte)), Ok(()));
        assert_eq!(block_on(session.write(LEN, &byte)), Err(WindowError::OutOfBounds));

        assert_eq!(block_on(session.erase(0, 1)), Ok(()));
        assert_eq!(block_on(session.erase(LEN - 1, LEN)), Ok(()));
        assert_eq!(block_on(session.erase(LEN, LEN + 1)), Err(WindowError::OutOfBounds));
    }

    assert_eq!(
        spy.reads,
        [(BASE, 1), (BASE + LEN - 1, 1)],
        "the in-window bytes land at base plus offset, and the rejected one never reached the part"
    );
    assert_eq!(spy.writes, [(BASE, 1), (BASE + LEN - 1, 1)]);
    assert_eq!(spy.erases, [(BASE, BASE + 1), (BASE + LEN - 1, BASE + LEN)]);
}
