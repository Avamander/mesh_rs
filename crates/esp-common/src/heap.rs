//! Global heap allocator wrapping [`esp_alloc::HEAP`] with optional live-block tracking.
//!
//! When `firmware-debug` is enabled, allocations of at least [`TRACKED_MIN`] bytes are recorded in
//! a fixed-size table so [`snapshot`] can report the largest live allocations.

// Implementing `GlobalAlloc` requires `unsafe` and forwards directly to `esp_alloc::HEAP`
#![allow(unsafe_code)]

use core::alloc::{GlobalAlloc, Layout};

/// Minimum allocation size in bytes recorded in the live-block tracking table
#[cfg(feature = "firmware-debug")]
pub const TRACKED_MIN: usize = 512;
/// Maximum number of live allocations held in the tracking table
#[cfg(feature = "firmware-debug")]
pub const ENTRIES: usize = 48;

struct Census;

#[global_allocator]
static ALLOCATOR: Census = Census;

unsafe impl GlobalAlloc for Census {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwards `layout` unchanged to `esp_alloc::HEAP`
        let ptr = unsafe { GlobalAlloc::alloc(&esp_alloc::HEAP, layout) };
        track(ptr, layout.size());
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        untrack(ptr);
        // SAFETY: `ptr` and `layout` come from a prior `alloc` call on `esp_alloc::HEAP`
        unsafe { GlobalAlloc::dealloc(&esp_alloc::HEAP, ptr, layout) }
    }
}

/// Record a newly allocated block if its size is at least [`TRACKED_MIN`] bytes
#[cfg(feature = "firmware-debug")]
pub fn track(ptr: *mut u8, size: usize) {
    if ptr.is_null() || size < TRACKED_MIN {
        return;
    }
    let block = Block {
        addr: ptr as usize as u32,
        size: size as u32,
    };
    critical_section::with(|cs| {
        let mut table = TABLE.borrow_ref_mut(cs);
        if table.len < ENTRIES {
            let at = table.len;
            table.blocks[at] = block;
            table.len += 1;
            return;
        }
        // Table is full: evict the smallest tracked block if the new block is larger
        table.not_held = table.not_held.saturating_add(1);
        let (at, smallest) = table
            .blocks
            .iter()
            .enumerate()
            .min_by_key(|(_, b)| b.size)
            .map(|(i, b)| (i, b.size))
            .unwrap_or((0, u32::MAX));
        if block.size > smallest {
            table.blocks[at] = block;
        }
    });
}

#[cfg(not(feature = "firmware-debug"))]
pub fn track(_ptr: *mut u8, _size: usize) {}

/// Remove a deallocated block from the tracking table
#[cfg(feature = "firmware-debug")]
fn untrack(ptr: *mut u8) {
    let addr = ptr as usize as u32;
    critical_section::with(|cs| {
        let mut table = TABLE.borrow_ref_mut(cs);
        let held = &table.blocks[..table.len];
        if let Some(at) = held.iter().position(|b| b.addr == addr) {
            table.len -= 1;
            let last = table.blocks[table.len];
            table.blocks[at] = last;
        }
    });
}

#[cfg(not(feature = "firmware-debug"))]
fn untrack(_ptr: *mut u8) {}

/// Tracked live heap allocation
#[cfg(feature = "firmware-debug")]
#[derive(Clone, Copy)]
pub struct Block {
    pub addr: u32,
    pub size: u32,
}

#[cfg(feature = "firmware-debug")]
struct Table {
    blocks: [Block; ENTRIES],
    len: usize,
    /// Number of allocations of at least [`TRACKED_MIN`] bytes that overflowed the table since boot
    not_held: u32,
}

#[cfg(feature = "firmware-debug")]
static TABLE: critical_section::Mutex<core::cell::RefCell<Table>> =
    critical_section::Mutex::new(core::cell::RefCell::new(Table {
        blocks: [Block { addr: 0, size: 0 }; ENTRIES],
        len: 0,
        not_held: 0,
    }));

/// Return a snapshot of tracked live allocations sorted from largest to smallest, along with the
/// active entry count and cumulative overflow count.
#[cfg(feature = "firmware-debug")]
pub fn snapshot() -> ([Block; ENTRIES], usize, u32) {
    let (mut blocks, len, not_held) = critical_section::with(|cs| {
        let table = TABLE.borrow_ref(cs);
        (table.blocks, table.len, table.not_held)
    });
    mesh_core::sort::by_key_desc(&mut blocks[..len], |b| b.size);
    (blocks, len, not_held)
}
