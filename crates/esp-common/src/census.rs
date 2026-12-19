//! Heap and stack usage telemetry and memory-region initialization.
//!
//! [`paint_stack`] fills unused main-stack memory with a known pattern at boot.
//! [`stack_peak`]
//! scans for the lowest overwritten address to measure the stack's high-water mark.

// Stack watermark painting and scanning access raw addresses between `_stack_end` and `_stack_start`
#![allow(unsafe_code)]

#[cfg(feature = "esp32p4")]
use core::sync::atomic::{AtomicUsize, Ordering};

use embassy_time::{Duration, Instant};
use firmware_common::power::{Beat, Cadence};

unsafe extern "C" {
    static _stack_start: u8;
    static _stack_end: u8;
}

/// Size in bytes of the reclaimed ROM bootloader RAM heap region on ESP32-S3
#[cfg(feature = "esp32s3")]
pub const RECLAIMED_HEAP: usize = 73_744;
/// Size in bytes of the reclaimed L2MEM region below the ROM stack (`0x4FF00000..0x4FF3AFC0`) on
/// ESP32-P4 silicon prior to v3.0.
#[cfg(feature = "esp32p4")]
pub const RECLAIMED_HEAP: usize = 0x3AFC0;
/// Size in bytes of the primary internal DRAM heap region on ESP32-S3 boards with a display
#[cfg(feature = "esp32s3")]
pub const MAIN_HEAP: usize = 162 * 1024;
/// Size in bytes of the primary internal L2MEM heap region on ESP32-P4
#[cfg(feature = "esp32p4")]
pub const MAIN_HEAP: usize = 72 * 1024;
/// Size in bytes of the heap region reclaimed by halving the ESP32-S3 data cache
#[cfg(feature = "esp32s3")]
pub const DCACHE_HEAP: usize = 32 * 1024;
/// Size in bytes of the unallocated guard band at the top of the reclaimed heap on ESP32-P4,
/// monitored by a hardware watchpoint trigger.
#[cfg(feature = "esp32p4")]
pub const HEAP_GUARD: usize = 64;

/// Start address of the reclaimed heap guard band once initialized
#[cfg(feature = "esp32p4")]
static HEAP_GUARD_AT: AtomicUsize = AtomicUsize::new(0);

#[cfg(feature = "esp32p4")]
#[doc(hidden)]
pub fn note_heap_guard(at: usize) {
    HEAP_GUARD_AT.store(at, Ordering::Relaxed);
}

/// Return the start address of the reclaimed heap guard band if initialized
#[cfg(feature = "esp32p4")]
#[must_use]
pub fn heap_guard() -> Option<usize> {
    match HEAP_GUARD_AT.load(Ordering::Relaxed) {
        0 => None,
        at => Some(at),
    }
}

/// Minimum expected main stack size in bytes before [`require_stack`] logs a warning
pub const STACK_FLOOR: usize = 16 * 1024;

/// Register internal heap regions with `esp-alloc` in first-fit order (reclaimed spill regions
/// before the primary contiguous heap region).
///
/// ```ignore
/// esp_common::claim_heap!(main: esp_common::census::MAIN_HEAP);
/// esp_common::claim_heap!(main: esp_common::census::MAIN_HEAP, dcache);
/// esp_common::claim_heap!(main: esp_common::census::MAIN_HEAP, guarded);
/// ```
///
/// - `dcache` adds the 32 KB region freed when `ESP_HAL_CONFIG_DATA_CACHE_SIZE` is halved.
/// - `guarded` reserves [`HEAP_GUARD`] bytes at the top of the reclaimed region for a hardware
///   watchpoint trigger on ESP32-P4.
#[macro_export]
macro_rules! claim_heap {
    (main: $main:expr) => {
        ::esp_alloc::heap_allocator!(#[::esp_hal::ram(reclaimed)] size: $crate::census::RECLAIMED_HEAP);
        ::esp_alloc::heap_allocator!(size: $main);
    };
    (main: $main:expr, guarded) => {
        {
            // Align to 64 bytes for the hardware watchpoint trigger
            #[repr(C, align(64))]
            struct Reclaimed([u8; $crate::census::RECLAIMED_HEAP]);
            #[::esp_hal::ram(reclaimed)]
            static mut RECLAIMED: core::mem::MaybeUninit<Reclaimed> =
                core::mem::MaybeUninit::uninit();
            let usable = $crate::census::RECLAIMED_HEAP - $crate::census::HEAP_GUARD;
            let base = (&raw mut RECLAIMED).cast::<u8>();
            // SAFETY: `RECLAIMED` is registered once and the top `HEAP_GUARD` bytes are excluded
            unsafe {
                ::esp_alloc::HEAP.add_region(::esp_alloc::HeapRegion::new(
                    base,
                    usable,
                    ::esp_alloc::MemoryCapability::Internal.into(),
                ));
            }
            $crate::census::note_heap_guard(base as usize + usable);
        }
        ::esp_alloc::heap_allocator!(size: $main);
    };
    (main: $main:expr, dcache) => {
        ::esp_alloc::heap_allocator!(#[::esp_hal::ram(reclaimed)] size: $crate::census::RECLAIMED_HEAP);
        ::esp_alloc::heap_allocator!(#[::esp_hal::ram(unstable(dcache_reclaimed))] size: $crate::census::DCACHE_HEAP);
        ::esp_alloc::heap_allocator!(size: $main);
    };
}

/// Sentinel word written by [`paint_stack`] and scanned by [`stack_peak`]
const STACK_PAINT: u32 = 0xA5A5_5A5A;
/// Bytes skipped above `_stack_end` to avoid overwriting the stack guard word
pub(crate) const STACK_FLOOR_SKIP: usize = 256;
/// Sampling cadence for heap and stack telemetry
const SAMPLE: Cadence = Cadence::new(500, 2_000, 5_000);
/// Interval between periodic `defmt` memory summary logs
const LOG_INTERVAL: Duration = Duration::from_secs(60);

/// Return `(used, total)` bytes across all internal RAM heap regions
#[must_use]
pub fn heap_stats() -> (usize, usize) {
    tally(false)
}

/// Return `(used, total)` bytes across all external PSRAM heap regions (`(0, 0)` if none)
#[must_use]
pub fn external_heap_stats() -> (usize, usize) {
    tally(true)
}

/// Sum `(used, size)` across heap regions matching `external`
fn tally(external: bool) -> (usize, usize) {
    let stats = esp_alloc::HEAP.stats();
    let mut total = (0, 0);
    for region in stats.region_stats.iter().flatten() {
        if region.capabilities.contains(esp_alloc::MemoryCapability::External) == external {
            total.0 += region.used;
            total.1 += region.size;
        }
    }
    total
}

/// Fill unused stack memory with [`STACK_PAINT`] so [`stack_peak`] can measure stack usage.
///
/// Call at the start of `main` before deep call chains execute.
#[inline(never)]
pub fn paint_stack() {
    let here: u32 = 0;
    let sp = core::ptr::addr_of!(here) as usize;
    let floor = core::ptr::addr_of!(_stack_end) as usize + STACK_FLOOR_SKIP;
    let top = sp.saturating_sub(1024);
    let mut p = (floor + 3) & !3;
    while p < top {
        // SAFETY: `floor..top` lies within unused stack memory below the active stack frame
        unsafe { core::ptr::write_volatile(p as *mut u32, STACK_PAINT) };
        p += 4;
    }
}

/// Total main stack size in bytes (`_stack_start - _stack_end`)
#[must_use]
pub fn stack_size() -> usize {
    core::ptr::addr_of!(_stack_start) as usize - core::ptr::addr_of!(_stack_end) as usize
}

/// Log an error if the linker-allocated main stack is smaller than [`STACK_FLOOR`]
pub fn require_stack() {
    let size = stack_size();
    if size < STACK_FLOOR {
        defmt::error!(
            "main stack is {=usize} bytes, below the {=usize} byte floor",
            size,
            STACK_FLOOR,
        );
    }
}

/// Return `(peak_used_bytes, total_bytes)` on the main stack since [`paint_stack`]
#[must_use]
pub fn stack_peak() -> (usize, usize) {
    (scanned_peak(), stack_size())
}

/// Main stack bytes from `_stack_start` down to the lowest word that differs from [`STACK_PAINT`]
pub(crate) fn scanned_peak() -> usize {
    let start = core::ptr::addr_of!(_stack_start) as usize;
    let floor = core::ptr::addr_of!(_stack_end) as usize + STACK_FLOOR_SKIP;
    let mut p = (floor + 3) & !3;
    while p < start {
        // SAFETY: `p` is 4-byte aligned within the main stack region `floor..start`
        if unsafe { core::ptr::read_volatile(p as *const u32) } != STACK_PAINT {
            break;
        }
        p += 4;
    }
    start - p
}

/// Fill `words` words from `base` with [`STACK_PAINT`] after a capture into the main stack has been copied out.
///
/// # Safety
/// `base..base + 4 * words` must lie in painted main stack memory below the deepest frame, and no live frame may use
/// it.
#[cfg(feature = "cell-time")]
pub(crate) unsafe fn repaint_stack(base: usize, words: usize) {
    let first = base as *mut u32;
    for k in 0..words {
        // SAFETY: inside the unused stack range given by the caller
        unsafe { first.add(k).write_volatile(STACK_PAINT) };
    }
}

/// Sample and publish heap and stack usage on [`SAMPLE`] cadence and log a summary every minute
#[embassy_executor::task]
pub async fn heartbeat(publish_heap: fn(u32, u32), publish_external: fn(u32, u32), publish_stack: fn(usize, usize)) {
    heartbeat_run(publish_heap, publish_external, publish_stack).await
}

/// Run the periodic memory summary log loop for headless boards without UI telemetry sinks
#[embassy_executor::task]
pub async fn heartbeat_silent() {
    fn discard_pair(_used: u32, _total: u32) {}
    fn discard_stack(_peak: usize, _total: usize) {}
    heartbeat_run(discard_pair, discard_pair, discard_stack).await
}

/// Shared sampling and logging loop for [`heartbeat`] and [`heartbeat_silent`]
async fn heartbeat_run(publish_heap: fn(u32, u32), publish_external: fn(u32, u32), publish_stack: fn(usize, usize)) {
    let mut beat = Beat::new(SAMPLE);
    // Log immediately on the first iteration
    let mut log_at = Instant::now();
    loop {
        let (used, total) = heap_stats();
        publish_heap(used as u32, total as u32);
        let (external_used, external_total) = external_heap_stats();
        publish_external(external_used as u32, external_total as u32);
        let (peak, stack_total) = stack_peak();
        publish_stack(peak, stack_total);

        if Instant::now() >= log_at {
            log_at = Instant::now() + LOG_INTERVAL;
            defmt::info!(
                "heartbeat: up {=u64}s, heap used {=usize} free {=usize}",
                Instant::now().as_secs(),
                used,
                total - used,
            );
            let stats = esp_alloc::HEAP.stats();
            for (i, region) in stats.region_stats.iter().enumerate() {
                if let Some(r) = region {
                    defmt::info!(
                        "  heap region {=usize}: used {=usize} free {=usize} of {=usize}",
                        i,
                        r.used,
                        r.free,
                        r.size,
                    );
                }
            }
            defmt::info!("  main stack peak {=usize} of {=usize}", peak, stack_total);
            #[cfg(feature = "firmware-debug")]
            log_blocks();
        }
        beat.next().await;
    }
}

/// Log PSRAM boxed claim totals and the largest tracked heap allocations
#[cfg(feature = "firmware-debug")]
fn log_blocks() {
    let (count, bytes) = crate::psram::boxed_claims();
    defmt::info!("  boxed claims so far {=usize}, {=usize} B", count, bytes);
    let (blocks, held, not_held) = crate::heap::snapshot();
    let total: u32 = blocks[..held].iter().map(|b| b.size).sum();
    defmt::info!(
        "  blocks of {=usize} B or more: {=usize} held, {=u32} B, {=u32} not held",
        crate::heap::TRACKED_MIN,
        held,
        total,
        not_held
    );
    for block in &blocks[..held] {
        defmt::info!("  block {=u32:#x} {=u32} B", block.addr, block.size);
    }
}
