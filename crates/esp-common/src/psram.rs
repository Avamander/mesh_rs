//! PSRAM initialization and capability-filtered allocation.
//!
//! `init` registers installed PSRAM as a heap overflow region.
//! Allocation helpers select internal or external memory according to each buffer's requirements.
//! `internal_box_with` and `internal_vec` are available on every board for peripheral DMA buffers and buffers accessed
//! during flash operations.
//!
//! The overflow region is registered after `claim_heap!`'s internal regions.
//! Because `esp-alloc` uses first-fit allocation in registration order, allocations use PSRAM only after the internal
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
/// Probing modes in the wrong order can silently configure incorrect timing without failing detection.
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

/// Reserve `capacity` elements of `T` in the mapped PSRAM region as an empty `Vec`, or return `None` when no PSRAM is
/// mapped or the region cannot fit the allocation.
///
/// The allocation comes from the global allocator (`esp_alloc::HEAP`) with the `External` capability filter, so the
/// `Vec` frees through the same allocator and downstream code is independent of its placement.
/// Available without the `psram` feature for a transfer buffer on a board that maps PSRAM as heap overflow only.
#[must_use]
pub fn external_vec<T>(capacity: usize) -> Option<alloc::vec::Vec<T>> {
    vec_with_caps(MemoryCapability::External.into(), capacity)
}

/// Return a `Vec` with `capacity` reserved in internal memory, or `None` when no internal region can fit the buffer.
/// Peripheral DMA and cache-off flash operations cannot access external memory, so buffers that they read must reside
/// in internal memory.
#[must_use]
pub fn internal_vec<T>(capacity: usize) -> Option<alloc::vec::Vec<T>> {
    vec_with_caps(MemoryCapability::Internal.into(), capacity)
}

/// Return a `Vec` with `capacity` reserved in a region matching `caps`, or `None` when no matching region can fit it
fn vec_with_caps<T>(caps: EnumSet<MemoryCapability>, capacity: usize) -> Option<alloc::vec::Vec<T>> {
    let layout = core::alloc::Layout::array::<T>(capacity).ok()?;
    // The allocator requires a nonzero size, which a capacity of 0 or a zero-sized `T` does not have
    if layout.size() == 0 {
        return Some(alloc::vec::Vec::new());
    }
    // SAFETY: `alloc_caps` calls the same global allocator that a plain `Vec` allocation uses, filtered to `caps`, and
    // a null return is checked below.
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

/// Return a `Vec` with `capacity` reserved in PSRAM with the `psram` feature and from the global allocator without it,
/// or `None` when the allocation does not fit.
/// The global allocator fills internal memory first, then PSRAM on a board that maps it as heap overflow.
#[must_use]
pub fn placed_vec<T>(capacity: usize) -> Option<alloc::vec::Vec<T>> {
    if cfg!(feature = "psram") {
        return external_vec(capacity);
    }
    let mut buf = alloc::vec::Vec::new();
    buf.try_reserve_exact(capacity).ok()?;
    Some(buf)
}

/// Same as [`placed_vec`], initialized with `len` zero bytes
#[must_use]
pub fn placed_zeroed(len: usize) -> Option<alloc::vec::Vec<u8>> {
    let mut buf = placed_vec(len)?;
    buf.resize(len, 0);
    Some(buf)
}

/// Box the result of `make` in PSRAM with the `psram` feature and in internal memory without it, or return `None` when
/// that region cannot fit the allocation.
#[must_use]
pub fn placed_box_with<T>(make: impl FnOnce() -> T) -> Option<alloc::boxed::Box<T>> {
    if cfg!(feature = "psram") {
        external_box_with(make)
    } else {
        internal_box_with(make)
    }
}

/// Box the result of `make` in the mapped PSRAM region, or return `None` when the region cannot fit the allocation.
///
/// A future that drives a peripheral must use [`internal_box_with`], because its DMA descriptors must reside in
/// internal memory.
/// Available without the `psram` feature for a board that maps PSRAM as heap overflow only.
#[must_use]
pub fn external_box_with<T>(make: impl FnOnce() -> T) -> Option<alloc::boxed::Box<T>> {
    box_with_caps(MemoryCapability::External.into(), make)
}

/// Allocate and zero a `T` in the mapped PSRAM region as a leaked `&'static mut`, avoiding stack construction of large
/// values.
/// Returns `None` when the region cannot fit the allocation.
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
    // SAFETY: `alloc_caps` calls the same global allocator that a plain allocation uses, filtered to the External
    // region, and a null return is checked below.
    let ptr = unsafe { esp_alloc::HEAP.alloc_caps(MemoryCapability::External.into(), layout) };
    let ptr = core::ptr::NonNull::new(ptr)?.cast::<T>();
    crate::heap::track(ptr.as_ptr().cast(), layout.size());
    // SAFETY: `ptr` is a fresh, uniquely owned, aligned allocation of `size_of::<T>()` bytes, and by the contract of
    // `external_zeroed` the all-zero bit pattern is a valid `T`.
    unsafe {
        ptr.as_ptr().write_bytes(0, 1);
        Some(&mut *ptr.as_ptr())
    }
}

/// Box the result of `make` in internal memory, or return `None` when no internal region can fit the allocation.
///
/// For a future that drives a peripheral, esp-hal stores DMA transfer descriptors as locals of the future that starts
/// the transfer, and the chip DMA reads descriptors from internal memory only.
#[must_use]
pub fn internal_box_with<T>(make: impl FnOnce() -> T) -> Option<alloc::boxed::Box<T>> {
    box_with_caps(MemoryCapability::Internal.into(), make)
}

/// Allocate `layout` in external memory, returning null for a zero size or when the external region cannot fit it.
/// The block is freed through the global allocator.
#[cfg(feature = "psram")]
#[must_use]
pub fn external_alloc(layout: core::alloc::Layout) -> *mut u8 {
    if layout.size() == 0 {
        return core::ptr::null_mut();
    }
    // SAFETY: `layout` is not zero-sized, and `alloc_caps` is the global allocator filtered to the External region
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

/// Free a box that [`internal_box_with`] allocated and the caller leaked for a `'static` borrow after the operation
/// using that borrow ends.
///
/// # Safety
/// `ptr` must be the exact pointer that `Box::leak` returned for a box that [`internal_box_with`] allocated, and no
/// reference derived from that leaked borrow may be active.
pub unsafe fn reclaim_leaked<T>(ptr: *mut T) {
    // SAFETY: by the contract of `reclaim_leaked`, `ptr` is a leaked box pointer from the global allocator with the
    // layout of `T`, and its borrow has ended, so the box is dropped once.
    drop(unsafe { alloc::boxed::Box::from_raw(ptr) });
}

/// Create a thread with a `SIZE`-byte stack in the mapped PSRAM region, or return `None` when the stack does not fit.
/// Deep call chains run on this dedicated stack when the main stack is too small.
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
/// A future whose locals are read by a DMA transfer or a flash operation must call [`offloaded_internal`].
/// esp-hal stores transfer descriptors as locals of the future that starts the transfer, and the DMA reads descriptors
/// from internal memory only.
/// A flash operation runs with the cache off, which makes external memory unreadable.
/// A future that invokes those operations only inside child futures boxed in internal memory can call `offloaded`.
pub async fn offloaded<F: core::future::Future>(make: impl FnOnce() -> F) -> F::Output {
    let boxed = placed_box_with(make).expect("task claim failed at boot");
    alloc::boxed::Box::into_pin(boxed).await
}

/// Box a closure result at boot in PSRAM when available or internal RAM otherwise, keeping large state off the boot
/// stack.
pub fn boot_box<T>(make: impl FnOnce() -> T) -> alloc::boxed::Box<T> {
    placed_box_with(make).expect("boot claim failed")
}

/// Same as [`offloaded`], allocated in internal heap on every board so DMA descriptors and cache-off flash operations
/// can access the future's locals.
pub async fn offloaded_internal<F: core::future::Future>(make: impl FnOnce() -> F) -> F::Output {
    let boxed = internal_box_with(make).expect("task claim failed at boot");
    alloc::boxed::Box::into_pin(boxed).await
}

/// Box the result of `make` in a region matching `caps`, or return `None` when no matching region can fit it.
///
/// The compiler may construct the return value directly in the allocation, avoiding a temporary on the stack.
/// That optimization is not guaranteed, so measure stack usage on hardware when boxing large values.
/// `box_with_caps` is marked `#[inline(never)]` so any temporary is confined to its own stack frame and freed on
/// return.
#[inline(never)]
fn box_with_caps<T>(caps: EnumSet<MemoryCapability>, make: impl FnOnce() -> T) -> Option<alloc::boxed::Box<T>> {
    let layout = core::alloc::Layout::new::<T>();
    if layout.size() == 0 {
        return Some(alloc::boxed::Box::new(make()));
    }
    // SAFETY: `alloc_caps` calls the same global allocator that a plain `Box` allocation uses, filtered to `caps`, and
    // a null return is checked below.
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
        "psram: probe allocation is outside the mapped window"
    );
    assert!(
        buf.iter().enumerate().all(|(i, &b)| b == (i & 0xff) as u8),
        "psram: probe readback mismatch"
    );
    defmt::info!("psram: {=usize} B probe allocated in mapped PSRAM and read back intact", PROBE_LEN);
}
