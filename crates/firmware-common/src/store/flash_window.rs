//! Flash windowing, blocking-to-async adaptation, and operation and timing counters.
//!
//! [`Session`] offsets each access by the window's base and rejects accesses past its length, so
//! the store cannot access the app image, identity record or bootloader outside the window, and
//! reports that length as its capacity.
//! [`Health`] wraps the async flash session and records operation counts and worst-case timings
//! for [`set_flash_health`].

use core::cell::Cell;

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embedded_storage::nor_flash::{NorFlash as BlockingNorFlash, ReadNorFlash as BlockingReadNorFlash};
use embedded_storage_async::nor_flash::{
    ErrorType, MultiwriteNorFlash, NorFlash, NorFlashError, NorFlashErrorKind, ReadNorFlash,
};

use crate::flash_store::StoreStats;

/// Error of a windowed access
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowError<E> {
    /// The flash driver under the window failed
    Inner(E),
    /// The range runs past the end of the window, so it belongs to whatever the board keeps there
    OutOfBounds,
}

impl<E> WindowError<E> {
    /// The variant's plain name for a log line, the inner error named by its own driver
    pub fn name(&self, inner: fn(&E) -> &'static str) -> &'static str {
        match self {
            WindowError::Inner(err) => inner(err),
            WindowError::OutOfBounds => "past the store window",
        }
    }
}

impl<E: NorFlashError> NorFlashError for WindowError<E> {
    fn kind(&self) -> NorFlashErrorKind {
        match self {
            WindowError::Inner(err) => err.kind(),
            WindowError::OutOfBounds => NorFlashErrorKind::OutOfBounds,
        }
    }
}

/// A flash confined to the store's window, addressed from zero.
/// The inner flash is owned rather than borrowed,
/// so a board whose driver is blocking can place [`Blocking`] underneath the window rather than around it.
pub struct Session<F> {
    inner: F,
    base: u32,
    len: u32,
}

impl<F> Session<F> {
    /// `base` and `len` are absolute, in the inner flash's own address space
    #[must_use]
    pub const fn new(inner: F, base: u32, len: u32) -> Session<F> {
        Session { inner, base, len }
    }
}

impl<F: ErrorType> Session<F> {
    /// Absolute address of an in-window range, rejecting any range that extends past the window
    fn at(&self, offset: u32, span: u32) -> Result<u32, WindowError<F::Error>> {
        let end = offset.checked_add(span).ok_or(WindowError::OutOfBounds)?;
        if end > self.len {
            return Err(WindowError::OutOfBounds);
        }
        self.base.checked_add(offset).ok_or(WindowError::OutOfBounds)
    }

    /// The same, for a range given as a byte count
    fn at_bytes(&self, offset: u32, bytes: usize) -> Result<u32, WindowError<F::Error>> {
        let span = u32::try_from(bytes).map_err(|_| WindowError::OutOfBounds)?;
        self.at(offset, span)
    }
}

impl<F: ErrorType> ErrorType for Session<F> {
    type Error = WindowError<F::Error>;
}

impl<F: ReadNorFlash> ReadNorFlash for Session<F> {
    const READ_SIZE: usize = F::READ_SIZE;

    async fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        let at = self.at_bytes(offset, bytes.len())?;
        self.inner.read(at, bytes).await.map_err(WindowError::Inner)
    }

    /// Window length in bytes, used by the store to size its partition map
    fn capacity(&self) -> usize {
        self.len as usize
    }
}

impl<F: NorFlash> NorFlash for Session<F> {
    const WRITE_SIZE: usize = F::WRITE_SIZE;
    const ERASE_SIZE: usize = F::ERASE_SIZE;

    async fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        let at = self.at_bytes(offset, bytes.len())?;
        self.inner.write(at, bytes).await.map_err(WindowError::Inner)
    }

    async fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
        let span = to.checked_sub(from).ok_or(WindowError::OutOfBounds)?;
        let at = self.at(from, span)?;
        self.inner.erase(at, at + span).await.map_err(WindowError::Inner)
    }
}

/// NOR can clear further bits in a written word, so a partly-used page still takes appends.
/// Every part a store window covers is NOR.
impl<F: NorFlash> MultiwriteNorFlash for Session<F> {}

/// Adapts a blocking flash to the async traits by calling straight through.
/// Every future it returns is ready on first poll, so driving it with `embassy_futures::block_on` never blocks.
/// The blocking drivers are the ESP boards' `FlashStorage` and, on an nRF52 without the stack, `Nvmc`.
pub struct Blocking<'a, F>(&'a mut F);

impl<'a, F> Blocking<'a, F> {
    #[must_use]
    pub fn new(inner: &'a mut F) -> Blocking<'a, F> {
        Blocking(inner)
    }
}

impl<F: ErrorType> ErrorType for Blocking<'_, F> {
    type Error = F::Error;
}

impl<F: BlockingReadNorFlash> ReadNorFlash for Blocking<'_, F> {
    const READ_SIZE: usize = F::READ_SIZE;

    async fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        self.0.read(offset, bytes)
    }

    fn capacity(&self) -> usize {
        self.0.capacity()
    }
}

impl<F: BlockingNorFlash> NorFlash for Blocking<'_, F> {
    const WRITE_SIZE: usize = F::WRITE_SIZE;
    const ERASE_SIZE: usize = F::ERASE_SIZE;

    async fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        self.0.write(offset, bytes)
    }

    async fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
        self.0.erase(from, to)
    }
}

/// Driver-side flash health counters and worst-case timings, published via `set_flash_health`
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Sectors erased, not erase calls: this is the wear figure, and wear is per sector.
    /// One call clears a whole range, since the store erases entire partitions in single calls.
    pub erases: u32,
    /// The driver itself rejected the erase (out of bounds, misaligned). Per call, not per sector:
    /// a rejected call erased nothing.
    pub erase_errors: u32,
    /// Longest single-sector erase duration in microseconds.
    /// Per sector, so a whole-partition erase and a one-page erase measure the same,
    /// and a chip slowing as it wears shows where a per-call number would not.
    pub max_erase_us: u32,
    /// Write attempts, counted whether they succeeded or not.
    /// Unlike `erases`, which counts only sectors a call cleared,
    /// there is no smaller unit a rejected write partially completed.
    pub writes: u32,
    /// The driver itself rejected the write (out of bounds, misaligned)
    pub write_errors: u32,
    /// Longest single write duration in microseconds, timed whether it succeeded or not, since a
    /// failing write takes bus time.
    /// `max_erase_us` cannot, since a rejected erase has no sectors to divide its duration by.
    pub max_write_us: u32,
    pub reads: u32,
    pub read_errors: u32,
}

/// A flash wrapped for health tracking.
/// `F` is the async `NorFlash` implemented by this board's session,
/// either the QSPI flash or the internal flash adapted onto the same traits.
pub struct Health<F> {
    inner: F,
    now_us: fn() -> u64,
    snapshot: Snapshot,
}

impl<F> Health<F> {
    /// `now_us` reads whatever monotonic clock the board has, in microseconds
    pub fn new(inner: F, now_us: fn() -> u64) -> Health<F> {
        Health {
            inner,
            now_us,
            snapshot: Snapshot::default(),
        }
    }

    /// Return a copy of the current counters
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        self.snapshot
    }
}

impl Snapshot {
    /// Fold an erase's duration in, per sector.
    /// An erase call covering 511 sectors takes ~511 times as long as one covering a single sector,
    /// so its raw duration reflects size more than wear.
    fn record_erase_time(&mut self, elapsed_us: u32, sectors: u32) {
        if sectors == 0 {
            return;
        }
        self.max_erase_us = self.max_erase_us.max(elapsed_us / sectors);
    }
}

fn elapsed_us(started: u64, now: u64) -> u32 {
    u32::try_from(now.saturating_sub(started)).unwrap_or(u32::MAX)
}

/// Count of sectors that a `from..to` erase clears, since a range may cover several
fn sectors(from: u32, to: u32, erase_size: usize) -> u32 {
    let size = u32::try_from(erase_size).unwrap_or(u32::MAX).max(1);
    to.saturating_sub(from) / size
}

impl<F: ErrorType> ErrorType for Health<F> {
    type Error = F::Error;
}

impl<F: ReadNorFlash> ReadNorFlash for Health<F> {
    const READ_SIZE: usize = F::READ_SIZE;

    async fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        self.snapshot.reads = self.snapshot.reads.saturating_add(1);
        let result = self.inner.read(offset, bytes).await;
        if result.is_err() {
            self.snapshot.read_errors = self.snapshot.read_errors.saturating_add(1);
        }
        result
    }

    fn capacity(&self) -> usize {
        self.inner.capacity()
    }
}

impl<F: NorFlash> NorFlash for Health<F> {
    const WRITE_SIZE: usize = F::WRITE_SIZE;
    const ERASE_SIZE: usize = F::ERASE_SIZE;

    async fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        self.snapshot.writes = self.snapshot.writes.saturating_add(1);
        let started = (self.now_us)();
        let result = self.inner.write(offset, bytes).await;
        self.snapshot.max_write_us = self.snapshot.max_write_us.max(elapsed_us(started, (self.now_us)()));
        if result.is_err() {
            self.snapshot.write_errors = self.snapshot.write_errors.saturating_add(1);
        }
        result
    }

    async fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
        let sectors = sectors(from, to, F::ERASE_SIZE);
        let started = (self.now_us)();
        let result = self.inner.erase(from, to).await;
        // Wear and latency are only real if the erase happened, since a rejected call cleared none
        if result.is_ok() {
            self.snapshot.erases = self.snapshot.erases.saturating_add(sectors);
            self.snapshot
                .record_erase_time(elapsed_us(started, (self.now_us)()), sectors);
        } else {
            self.snapshot.erase_errors = self.snapshot.erase_errors.saturating_add(1);
        }
        result
    }
}

impl<F: MultiwriteNorFlash> MultiwriteNorFlash for Health<F> {}

/// Combined flash counters and store stats, or `None` until published
static FLASH_HEALTH: Signal<CriticalSectionRawMutex, (Snapshot, StoreStats)> = Signal::new();

/// The latest publish, stored beside the take-based signal so a poller (the companion's `err_flags`)
/// can read it without consuming the UI's next tick.
static FLASH_HEALTH_LATEST: Mutex<CriticalSectionRawMutex, Cell<Option<(Snapshot, StoreStats)>>> =
    Mutex::new(Cell::new(None));

/// Publish what the flash and the store above it have counted, for the UI's next tick to pick up
pub fn set_flash_health(snapshot: Snapshot, store: StoreStats) {
    FLASH_HEALTH_LATEST.lock(|cell| cell.set(Some((snapshot, store))));
    FLASH_HEALTH.signal((snapshot, store));
}

/// Take the reading published since the last call, if any
pub fn flash_health_reading() -> Option<(Snapshot, StoreStats)> {
    FLASH_HEALTH.try_take()
}

/// The latest reading, without consuming anything
#[must_use]
pub fn flash_health_latest() -> Option<(Snapshot, StoreStats)> {
    FLASH_HEALTH_LATEST.lock(Cell::get)
}
