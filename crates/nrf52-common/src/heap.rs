//! Global heap allocator for nRF52 binaries.
//!
//! The allocator is defined here because each binary can have only one.
//! Each board declares its own
//! memory because application memory layouts differ.
//! Shared capacity limits target the most
//! constrained board, so increasing one board's heap does not affect another's.

// Passing the allocator its arena requires the caller to guarantee exclusive, 'static memory
#![allow(unsafe_code)]

use core::mem::MaybeUninit;

use embedded_alloc::LlffHeap;

#[global_allocator]
static HEAP: LlffHeap = LlffHeap::empty();

/// Initialize the allocator over its arena. Call once, before anything allocates.
///
/// # Safety
/// `mem` must be unaliased for the rest of the program: it is the heap from here on.
pub unsafe fn init(mem: &'static mut [MaybeUninit<u8>]) {
    let (base, len) = (mem.as_mut_ptr() as usize, mem.len());
    // SAFETY: the caller's contract, forwarded: exclusive and 'static
    unsafe { HEAP.init(base, len) }
}

/// `(used, total)` bytes, for the diag heartbeat and the `mem` census
#[must_use]
pub fn stats() -> (usize, usize) {
    let used = HEAP.used();
    (used, used + HEAP.free())
}

/// Declare this board's heap arena and the `init_heap` / `heap_stats` entry points over it.
/// `$bytes` is the arena size, a separate array on each board so raising one board's heap does not raise another's.
/// Invoke once at the crate root.
#[macro_export]
macro_rules! arena {
    ($bytes:expr) => {
        static mut HEAP_MEM: [::core::mem::MaybeUninit<u8>; $bytes] = [::core::mem::MaybeUninit::uninit(); $bytes];

        /// Initialize the shared allocator over its arena.
        /// Call once, before any allocation.
        #[allow(unsafe_code)]
        // The allocator takes a `&mut` to the static heap array
        pub fn init_heap() {
            // SAFETY: called once at startup before any allocation, and HEAP_MEM is not aliased
            unsafe { $crate::heap::init(&mut *::core::ptr::addr_of_mut!(HEAP_MEM)) }
        }

        /// Heap probe for the diag heartbeat: (used, total) bytes
        pub use $crate::heap::stats as heap_stats;
    };
}

pub use crate::arena;
