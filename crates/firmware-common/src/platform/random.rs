//! Random number source used for values that must be unpredictable on the wire, such as mesh time
//! request tags.
//!
//! Each chip crate registers its hardware random number generator during bring-up so values are
//! never derived from the node identity or key seed.
//! If no generator is registered, callers receive `None` instead of falling back to a predictable value.

use core::cell::Cell;

use embassy_sync::blocking_mutex::Mutex as BlockingMutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;

/// Fills `buf` with random bytes and returns whether the buffer was populated
pub type Source = fn(&mut [u8]) -> bool;

/// Hardware random number generator registered during board bring-up
static SOURCE: BlockingMutex<CriticalSectionRawMutex, Cell<Option<Source>>> = BlockingMutex::new(Cell::new(None));

/// Registers the board's random number generator if one is not already installed
pub fn install(source: Source) {
    SOURCE.lock(|cell| {
        if cell.get().is_none() {
            cell.set(Some(source));
        }
    });
}

/// Returns whether a random number generator is installed
#[must_use]
pub fn installed() -> bool {
    SOURCE.lock(Cell::get).is_some()
}

/// Fills `buf` with key or nonce material.
/// `other` is a draw of the same length from another chip's generator, where the board has one.
/// Returns false with `buf` zeroed when any draw fails.
#[must_use]
pub fn fill_secret(buf: &mut [u8], other: Option<&[u8]>) -> bool {
    // Copy the function pointer before calling it so the generator does not run inside the lock
    let source = SOURCE.lock(Cell::get);
    let drawn = source.is_some_and(|source| source(buf));
    if !drawn || other.is_some_and(|other| other.len() != buf.len()) {
        buf.fill(0);
        return false;
    }
    for (byte, theirs) in buf.iter_mut().zip(other.unwrap_or(&[])) {
        *byte ^= theirs;
    }
    true
}

/// Draws a random `u32`, or returns `None` if no generator is installed or ready
#[must_use]
pub fn draw_u32() -> Option<u32> {
    // Copy the function pointer before calling it so the generator does not run inside the lock
    let source = SOURCE.lock(Cell::get)?;
    let mut bytes = [0u8; 4];
    source(&mut bytes).then(|| u32::from_le_bytes(bytes))
}
