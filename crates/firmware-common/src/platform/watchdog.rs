//! Hardware watchdog feed loop and the watchdog reset count.
//!
//! The chip crates start the watchdog and run [`feed_loop`] in a task on the main executor, so the watchdog resets
//! the chip when the main executor stops.
//! The count of watchdog resets is kept in retained RAM and is lost at every power loss.

use core::cell::Cell;

use embassy_sync::blocking_mutex::{Mutex as BlockingMutex, raw::CriticalSectionRawMutex};
use embassy_time::{Duration, Timer};
use mesh_core::reset::ResetCause;

/// Feed interval of the hardware watchdog
#[cfg(not(feature = "watchdog-bench"))]
pub const FEED_PERIOD: Duration = Duration::from_secs(300);
/// Feed interval of the hardware watchdog in a `watchdog-bench` build
#[cfg(feature = "watchdog-bench")]
pub const FEED_PERIOD: Duration = Duration::from_secs(20);

/// Hardware watchdog timeout in seconds in a `watchdog-bench` build
#[cfg(feature = "watchdog-bench")]
pub const BENCH_TIMEOUT_SECS: u32 = 180;

/// Watchdog resets since the last power loss, `None` until the chip crate restores the count at boot
static RESETS: BlockingMutex<CriticalSectionRawMutex, Cell<Option<u16>>> = BlockingMutex::new(Cell::new(None));

/// Call `feed` every [`FEED_PERIOD`], starting at once
pub async fn feed_loop(mut feed: impl FnMut()) -> ! {
    loop {
        feed();
        #[cfg(not(feature = "watchdog-bench"))]
        Timer::after(FEED_PERIOD).await;
        #[cfg(feature = "watchdog-bench")]
        if let embassy_futures::select::Either::Second(stall) =
            embassy_futures::select::select(Timer::after(FEED_PERIOD), WEDGE.wait()).await
        {
            // Leave time for the console reply to leave before the executor stops
            Timer::after(Duration::from_millis(500)).await;
            wedge(stall);
        }
    }
}

/// Retained count record length in bytes: magic (1) + count (2, little-endian) + check (1)
pub const COUNT_LEN: usize = 4;

const COUNT_MAGIC: u8 = b'W';

/// Check byte of a count record, the complement of the XOR of the other bytes
const fn count_check(lo: u8, hi: u8) -> u8 {
    !(COUNT_MAGIC ^ lo ^ hi)
}

/// Encode the watchdog reset count as a retained record
#[must_use]
pub const fn encode_count(count: u16) -> [u8; COUNT_LEN] {
    let [lo, hi] = count.to_le_bytes();
    [COUNT_MAGIC, lo, hi, count_check(lo, hi)]
}

/// Decode a retained count record, `None` when its magic or check byte does not match
#[must_use]
pub const fn decode_count(bytes: &[u8; COUNT_LEN]) -> Option<u16> {
    let [magic, lo, hi, check] = *bytes;
    if magic == COUNT_MAGIC && check == count_check(lo, hi) {
        Some(u16::from_le_bytes([lo, hi]))
    } else {
        None
    }
}

/// Count the reset into this boot from the retained record, publish the count and return the record to store.
/// A record that fails its check starts the count at zero.
/// Called once at boot by the chip crate after it decodes the reset cause.
pub fn restore_count(stored: &[u8; COUNT_LEN], cause: ResetCause) -> [u8; COUNT_LEN] {
    let count = decode_count(stored).unwrap_or(0);
    let count = if cause == ResetCause::Watchdog {
        count.saturating_add(1)
    } else {
        count
    };
    RESETS.lock(|cell| cell.set(Some(count)));
    if cause == ResetCause::Watchdog {
        defmt::warn!("watchdog: watchdog reset, {=u16} since the last power loss", count);
    }
    encode_count(count)
}

/// Watchdog resets since the last power loss, `None` on a board that does not restore the count
#[must_use]
pub fn resets() -> Option<u16> {
    RESETS.lock(Cell::get)
}

/// Stall of the main executor requested by the `wedge` console command
#[cfg(feature = "watchdog-bench")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, defmt::Format)]
pub enum Wedge {
    /// Spin in the feed task without awaiting
    Executor,
    /// Disable interrupts and spin in the feed task
    Irq,
}

/// Stall requested from the console, performed by [`feed_loop`]
#[cfg(feature = "watchdog-bench")]
static WEDGE: embassy_sync::signal::Signal<CriticalSectionRawMutex, Wedge> = embassy_sync::signal::Signal::new();

/// Request a stall of the main executor, performed in the feed task so the main executor stops
#[cfg(feature = "watchdog-bench")]
pub fn request_wedge(stall: Wedge) {
    WEDGE.signal(stall);
}

/// Stop the main executor until the watchdog resets the chip
#[cfg(feature = "watchdog-bench")]
#[allow(unsafe_code, reason = "the critical section is entered and never left")]
fn wedge(stall: Wedge) -> ! {
    defmt::warn!("watchdog: wedge {=?}, waiting for the watchdog reset", stall);
    if stall == Wedge::Irq {
        // SAFETY: the critical section is never released, and the watchdog reset ends it
        let _restore = unsafe { critical_section::acquire() };
    }
    loop {
        core::hint::spin_loop();
    }
}
