//! PSRAM initialization and capability-filtered allocation.
//!
//! `init` registers installed PSRAM as a heap overflow region.
//! Allocation helpers select internal or external memory according to each buffer's requirements.
//! `internal_box_with` and `internal_vec` are available on every board for peripheral DMA buffers and buffers accessed
//! during flash operations.
//!
//! The overflow region is registered after `claim_heap!`'s internal regions.
//! Because `esp-alloc` uses first-fit allocation in registration order, allocations reach PSRAM only after the internal
//! regions are full.
//! On ESP32-S3, atomic instructions cannot access PSRAM, so values containing an `Atomic*` must be allocated in
//! internal memory.

// `HEAP.add_region` requires exclusive `'static` ownership of the mapped window, which only the caller can promise.
// The capability-filtered allocations below have their own per-call SAFETY comments.
#![allow(unsafe_code)]

use core::sync::atomic::{AtomicUsize, Ordering};

use esp_alloc::export::enumset::EnumSet;
use esp_alloc::{HeapRegion, MemoryCapability};
use esp_hal::peripherals::PSRAM;
pub use esp_hal::psram::PsramMode;
use esp_hal::psram::{Psram, PsramConfig};

/// Start address of the mapped PSRAM window, or 0 if uninitialized
static MAPPED_START: AtomicUsize = AtomicUsize::new(0);
/// Size in bytes of the mapped PSRAM window, or 0 if uninitialized
static MAPPED_SIZE: AtomicUsize = AtomicUsize::new(0);

/// Boxed claims since boot, as a count and a byte sum, for the heartbeat census
#[cfg(feature = "firmware-debug")]
static BOXED_COUNT: AtomicUsize = AtomicUsize::new(0);
#[cfg(feature = "firmware-debug")]
static BOXED_BYTES: AtomicUsize = AtomicUsize::new(0);

/// Returns the cumulative count and byte total of tracked boxed allocations since boot.
/// Deallocations are not tracked, so these values do not describe current heap use.
/// They can be compared with debug allocation logs, which may be incomplete.
#[cfg(feature = "firmware-debug")]
#[must_use]
pub fn boxed_claims() -> (usize, usize) {
    (BOXED_COUNT.load(Ordering::Relaxed), BOXED_BYTES.load(Ordering::Relaxed))
}

/// Map the board's PSRAM in as a heap overflow region.
///
/// Call once, after `claim_heap!`, so the internal regions are already registered and this one is last in `esp-alloc`'s
/// first-fit order.
/// `mode` must match the board's PSRAM configuration.
/// Probing modes in the wrong order can produce incorrect timing rather than a detection failure.
pub fn init(psram: PSRAM<'static>, mode: PsramMode) {
    let psram = Psram::new(
        psram,
        PsramConfig {
            mode,
            ..PsramConfig::default()
        },
    );
    let (start, size) = psram.raw_parts();
    if size == 0 {
        defmt::error!("PSRAM not detected");
        return;
    }
    defmt::info!("psram: mapped {=usize} B as heap overflow", size);
    MAPPED_START.store(start as usize, Ordering::Relaxed);
    MAPPED_SIZE.store(size, Ordering::Release);
    // SAFETY: the mapped PSRAM window is 'static, non-empty and nothing else holds it
    unsafe {
        esp_alloc::HEAP.add_region(HeapRegion::new(start, size, MemoryCapability::External.into()));
    }

    #[cfg(feature = "firmware-debug")]
    probe(start, size);
}

/// The mapped PSRAM window as `(start_addr, size)`, or `None` if PSRAM is not initialized
#[must_use]
pub fn mapped_range() -> Option<(usize, usize)> {
    let size = MAPPED_SIZE.load(Ordering::Acquire);
    if size == 0 {
        return None;
    }
    Some((MAPPED_START.load(Ordering::Relaxed), size))
}

/// Reserve `capacity` elements of `T` in the mapped PSRAM region, as an otherwise ordinary (empty) `Vec`, or `None`
/// where no PSRAM is mapped or the region has no room.
///
/// The allocation still comes from the global allocator (`esp_alloc::HEAP`), just requested with the `External`
/// capability instead of left unfiltered, so the `Vec` frees normally through the same allocator and downstream code is
/// independent of its placement.
/// Available without the `psram` feature for a transfer buffer on a board that maps PSRAM as heap overflow only.
#[must_use]
pub fn external_vec<T>(capacity: usize) -> Option<alloc::vec::Vec<T>> {
    vec_with_caps(MemoryCapability::External.into(), capacity)
}

/// A `Vec` with `capacity` reserved in internal memory, or `None` where no internal region has room, for a buffer a
/// peripheral's DMA or a flash operation reads: the flash operation's cache-off window cannot reach external memory.
#[must_use]
pub fn internal_vec<T>(capacity: usize) -> Option<alloc::vec::Vec<T>> {
    vec_with_caps(MemoryCapability::Internal.into(), capacity)
}

/// A `Vec` with `capacity` reserved in a region matching `caps`, or `None` where none has room
fn vec_with_caps<T>(caps: EnumSet<MemoryCapability>, capacity: usize) -> Option<alloc::vec::Vec<T>> {
    if capacity == 0 {
        return Some(alloc::vec::Vec::new());
    }
    let layout = core::alloc::Layout::array::<T>(capacity).ok()?;
    // SAFETY: `alloc_caps` is the same global allocator a plain `Vec` allocation would reach, just filtered to the
    // requested capability, and a null return is checked below.
    let ptr = unsafe { esp_alloc::HEAP.alloc_caps(caps, layout) };
    let ptr = core::ptr::NonNull::new(ptr)?.cast::<T>();
    crate::heap::track(ptr.as_ptr().cast(), layout.size());
    #[cfg(feature = "firmware-debug")]
    defmt::info!(
        "psram: vec_with_caps reserved {=usize} elements at {=usize:#x}",
        capacity,
        ptr.as_ptr() as usize
    );
    // SAFETY: `ptr` came from the global allocator via a `Layout::array::<T>(capacity)` request, exactly what `Vec`'s
    // own growth would use, so `from_raw_parts` can reclaim it like any other allocation.
    // Length 0 is always in bounds of a `capacity`-sized buffer.
    Some(unsafe { alloc::vec::Vec::from_raw_parts(ptr.as_ptr(), 0, capacity) })
}

/// `value` in the mapped PSRAM region as an otherwise ordinary `Box`, or `None` where the region has no room.
///
/// The value crosses the caller's frame on its way in, so this suits state that is built small or already built.
/// A large value built inside the call goes through [`external_box_with`].
#[cfg(feature = "psram")]
#[must_use]
pub fn external_box<T>(value: T) -> Option<alloc::boxed::Box<T>> {
    external_box_with(move || value)
}

/// The closure's value in the mapped PSRAM region, or `None` where the region has no room.
///
/// A future that drives a peripheral goes to [`internal_box_with`] instead: its DMA descriptors must be allocated in
/// internal memory.
/// Available without the `psram` feature for a board that maps PSRAM as heap overflow only.
#[must_use]
pub fn external_box_with<T>(make: impl FnOnce() -> T) -> Option<alloc::boxed::Box<T>> {
    box_with_caps(MemoryCapability::External.into(), make)
}

/// A zeroed `T` in the mapped PSRAM region as a leaked `&'static mut`, allocated and cleared in place so a large value
/// is never built on the caller's stack first.
/// `None` where the region has no room.
///
/// # Safety
/// The all-zero bit pattern must be a valid value of `T`.
#[cfg(feature = "psram")]
pub unsafe fn external_zeroed<T>() -> Option<&'static mut T> {
    let layout = core::alloc::Layout::new::<T>();
    if layout.size() == 0 {
        // SAFETY: a zero-sized T is valid at any aligned address, and its dangling pointer is aligned
        return Some(unsafe { &mut *core::ptr::NonNull::<T>::dangling().as_ptr() });
    }
    // SAFETY: `alloc_caps` is the same global allocator a plain allocation would reach, filtered to the External
    // region, and a null return is checked below.
    let ptr = unsafe { esp_alloc::HEAP.alloc_caps(MemoryCapability::External.into(), layout) };
    let ptr = core::ptr::NonNull::new(ptr)?.cast::<T>();
    crate::heap::track(ptr.as_ptr().cast(), layout.size());
    // SAFETY: `ptr` is a fresh, uniquely owned, aligned allocation of `size_of::<T>()` bytes, and by this function's
    // contract the zero pattern it is filled with is a valid `T`.
    unsafe {
        ptr.as_ptr().write_bytes(0, 1);
        Some(&mut *ptr.as_ptr())
    }
}

/// The closure's value in internal memory, or `None` where no internal region has room.
///
/// For a future that drives a peripheral: esp-hal builds a DMA transfer's descriptors as a local of whichever future
/// started it, and this chip's DMA reads descriptors from internal memory only.
#[must_use]
pub fn internal_box_with<T>(make: impl FnOnce() -> T) -> Option<alloc::boxed::Box<T>> {
    box_with_caps(MemoryCapability::Internal.into(), make)
}

/// Claim `layout` in external memory, returning null where the external region has no room.
/// The block is freed through the global allocator.
#[cfg(feature = "psram")]
#[must_use]
pub fn external_alloc(layout: core::alloc::Layout) -> *mut u8 {
    // SAFETY: `alloc_caps` is the global allocator filtered to the External region, and callers check the null return
    let ptr = unsafe { esp_alloc::HEAP.alloc_caps(MemoryCapability::External.into(), layout) };
    crate::heap::track(ptr, layout.size());
    ptr
}

/// Boxes `make`'s future in internal memory and erases its type for use by a non-generic `#[inline(never)]` board
/// function.
/// This avoids generating a separate poll function in every firmware binary.
/// The allocation is internal for the same DMA-descriptor reason as [`internal_box_with`].
pub fn internal_dyn<'a, F: core::future::Future + 'a>(
    make: impl FnOnce() -> F,
) -> core::pin::Pin<alloc::boxed::Box<dyn core::future::Future<Output = F::Output> + 'a>> {
    let boxed: alloc::boxed::Box<dyn core::future::Future<Output = F::Output> + 'a> =
        internal_box_with(make).expect("a boot future did not fit in internal heap");
    alloc::boxed::Box::into_pin(boxed)
}

/// Free a box that [`internal_box_with`] made and the caller leaked for a `'static` borrow, once the operation that
/// held the borrow is over.
///
/// # Safety
/// `ptr` must be the pointer `Box::leak` returned for a box [`internal_box_with`] made, unchanged, and nothing may
/// still hold the borrow it was leaked for.
pub unsafe fn reclaim_leaked<T>(ptr: *mut T) {
    // SAFETY: by this function's contract `ptr` is a leaked box's pointer from the global allocator with `T`'s layout,
    // and its borrow has ended, so the box is dropped exactly once.
    drop(unsafe { alloc::boxed::Box::from_raw(ptr) });
}

/// A thread whose `SIZE`-byte stack is allocated in the mapped PSRAM region, or `None` where the region has no room.
/// A call chain deeper than the main stack allows runs here instead of growing below it.
#[cfg(feature = "psram")]
#[must_use]
pub fn external_thread<const SIZE: usize>(name: &'static str) -> Option<esp_rtos::thread::ThreadSpawner> {
    let stack = external_box_with(esp_rtos::thread::Stack::<SIZE>::new)?;
    let spawner = esp_rtos::thread::ThreadSpawner::from_static(alloc::boxed::Box::leak(stack));
    Some(spawner.with_name(name))
}

/// Await a boot-time boxed task body in PSRAM when available or internal RAM otherwise, keeping the static arena
/// small.
///
/// A future whose own locals a DMA transfer or a flash operation reads takes [`offloaded_internal`] instead.
/// esp-hal builds a transfer's descriptors as locals of the future that starts it, and the DMA reads descriptors from
/// internal memory only.
/// A flash operation runs with the cache off, which leaves external memory unreadable.
/// A future that starts these operations only from futures boxed in a placement meeting these rules may take this one.
pub async fn offloaded<F: core::future::Future>(make: impl FnOnce() -> F) -> F::Output {
    #[cfg(feature = "psram")]
    let boxed = external_box_with(make);
    #[cfg(not(feature = "psram"))]
    let boxed = internal_box_with(make);
    let boxed = boxed.expect("task claim failed at boot");
    alloc::boxed::Box::into_pin(boxed).await
}

/// Box a closure result at boot in PSRAM when available or internal RAM otherwise, keeping large state off the boot
/// stack.
pub fn boot_box<T>(make: impl FnOnce() -> T) -> alloc::boxed::Box<T> {
    #[cfg(feature = "psram")]
    let boxed = external_box_with(make);
    #[cfg(not(feature = "psram"))]
    let boxed = internal_box_with(make);
    boxed.expect("boot claim failed")
}

/// Same as [`offloaded`], claimed in internal heap on every board: off the arena, where DMA descriptors and a
/// cache-off flash window can access it.
pub async fn offloaded_internal<F: core::future::Future>(make: impl FnOnce() -> F) -> F::Output {
    let boxed = internal_box_with(make).expect("task claim failed at boot");
    alloc::boxed::Box::into_pin(boxed).await
}

/// The closure's value in a region matching `caps`, or `None` where no such region has room.
///
/// The compiler may construct the return value directly in the allocation, avoiding a temporary on this stack frame.
/// This optimization is not guaranteed, so measure stack usage on hardware when boxing large values.
/// This function is not inlined, so any temporary is allocated in its stack frame rather than the caller frame.
#[inline(never)]
fn box_with_caps<T>(caps: EnumSet<MemoryCapability>, make: impl FnOnce() -> T) -> Option<alloc::boxed::Box<T>> {
    let layout = core::alloc::Layout::new::<T>();
    if layout.size() == 0 {
        return Some(alloc::boxed::Box::new(make()));
    }
    // SAFETY: `alloc_caps` is the same global allocator a plain `Box` allocation would reach, just filtered to the
    // requested capability, and a null return is checked below.
    let ptr = unsafe { esp_alloc::HEAP.alloc_caps(caps, layout) };
    let ptr = core::ptr::NonNull::new(ptr)?.cast::<T>();
    crate::heap::track(ptr.as_ptr().cast(), layout.size());

    // The size line makes a boxed future's growth visible without a debugger, and the address is asserted against the
    // mapped window per `caps`: External inside it, Internal outside.
    // The sequence number is the running count of boxed allocations, one per line.
    #[cfg(feature = "firmware-debug")]
    {
        let addr = ptr.as_ptr() as usize;
        let external = caps.contains(MemoryCapability::External);
        let seq = BOXED_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
        BOXED_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        defmt::info!(
            "psram: box {=usize}: {=usize} B at {=usize:#x}, external={=bool}, {=str}",
            seq,
            layout.size(),
            addr,
            external,
            core::any::type_name::<T>()
        );
        let inside = mapped_range().is_some_and(|(start, size)| addr >= start && addr < start + size);
        assert!(
            inside == external,
            "psram: box allocated in the wrong region for its capability"
        );
    }

    // SAFETY: `ptr` came from the global allocator via `Layout::new::<T>()`, exactly what `Box`'s own allocation would
    // use, so `from_raw` can free it like any other allocation once the write has made it a valid `T`.
    unsafe {
        ptr.as_ptr().write(make());
        Some(alloc::boxed::Box::from_raw(ptr.as_ptr()))
    }
}

/// Allocates a buffer too large for internal memory, writes and verifies a test pattern, and asserts that its address
/// lies within the mapped PSRAM window.
#[cfg(feature = "firmware-debug")]
fn probe(start: *mut u8, size: usize) {
    use alloc::vec::Vec;

    const PROBE_LEN: usize = 300 * 1024;
    if size < PROBE_LEN {
        defmt::warn!("psram: mapped region too small for the probe, skipping");
        return;
    }

    let mut buf: Vec<u8> = Vec::with_capacity(PROBE_LEN);
    buf.extend((0..PROBE_LEN).map(|i| (i & 0xff) as u8));

    let addr = buf.as_ptr() as usize;
    assert!(
        addr >= start as usize && addr + buf.len() <= start as usize + size,
        "psram: probe allocation did not land in the mapped window"
    );
    assert!(
        buf.iter().enumerate().all(|(i, &b)| b == (i & 0xff) as u8),
        "psram: probe readback mismatch"
    );
    defmt::info!("psram: {=usize} B probe allocated in mapped PSRAM and read back intact", PROBE_LEN);
}
