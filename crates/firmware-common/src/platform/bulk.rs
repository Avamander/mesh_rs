//! Bulk allocations through a board-registered allocator that places large buffers outside the internal heap filled
//! first by the global allocator.

// A `Vec` over a block from the registered allocator is built from its raw parts
#![allow(unsafe_code)]

use alloc::alloc::Layout;
use alloc::vec::Vec;
use core::cell::Cell;
use core::ptr::NonNull;

use embassy_sync::blocking_mutex::Mutex as BlockingMutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;

/// Allocator returning a block freed by the global allocator, or null when full
pub type Claim = fn(Layout) -> *mut u8;

/// Allocator for non-DMA bulk buffers, registered during board bring-up
static BULK_ALLOC: BlockingMutex<CriticalSectionRawMutex, Cell<Option<Claim>>> = BlockingMutex::new(Cell::new(None));

/// Register the bulk allocator used by [`bulk_vec`] on boards with external memory
pub fn install_bulk_alloc(claim: Claim) {
    BULK_ALLOC.lock(|cell| cell.set(Some(claim)));
}

/// An empty `Vec` with room for `capacity` elements from the allocator registered via [`install_bulk_alloc`].
/// Falls back to reserving from the global allocator (or returns empty if that also fails).
#[must_use]
pub fn bulk_vec<T>(capacity: usize) -> Vec<T> {
    let claimed = Layout::array::<T>(capacity)
        .ok()
        .filter(|layout| layout.size() > 0)
        .and_then(|layout| BULK_ALLOC.lock(Cell::get).map(|claim| claim(layout)))
        .and_then(|ptr| NonNull::new(ptr.cast::<T>()));
    if let Some(ptr) = claimed {
        // SAFETY: `ptr` was allocated with `Layout::array::<T>(capacity)` from the global allocator's
        // heap, matching how `Vec` frees it, and length 0 requires no initialized elements.
        return unsafe { Vec::from_raw_parts(ptr.as_ptr(), 0, capacity) };
    }
    let mut fallback = Vec::new();
    let _ = fallback.try_reserve_exact(capacity);
    fallback
}
