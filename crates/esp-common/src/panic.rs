//! Panic-message retention across resets.
//!
//! The panic handler writes to an `rtc_fast` region preserved by [`crate::reset`].
//! Each binary must use only one panic handler.
//! On ESP32-S3 and ESP32-P4, `panic-stash` also retains the call chain, and boards that halt under a debugger leave
//! this feature disabled.
//! Classic ESP32 retains only the message, and every board using that chip uses this handler.
//!
//! After the reset, console boards report the message through [`last`] or [`take`].
//! Boards with a panel display the message and call chain once the panel is initialized.

// The stash is a raw persistent region, read and written through pointers
#![allow(unsafe_code)]

use core::fmt::Arguments;

use firmware_common::panic_stash::PanicBuf;

#[cfg(all(any(feature = "esp32s3", feature = "esp32p4"), feature = "panic-stash"))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    stash_and_reset(format_args!("{info}"))
}

/// `defmt::panic!` and the assert/unwrap macros over it log their real message through defmt and
/// then raise a bare `core::panic!`, whose info contains only "explicit panic" at defmt's source.
/// Implementing defmt's panic handler records a clear fallback message while the captured
/// backtrace identifies the call site.
#[cfg(all(any(feature = "esp32s3", feature = "esp32p4"), feature = "panic-stash"))]
#[defmt::panic_handler]
fn defmt_panic() -> ! {
    stash_and_reset(format_args!("panic details unavailable after restart"))
}

/// Stash the message and the call chain in retained RAM, then reboot, leaving the next boot's
/// console or panel to report them.
///
/// A stash that still contains the previous message means that boot panicked before the message was reported,
/// so this halts rather than resetting the board out of reach.
/// The call-chain PCs are stashed with the message, since `addr2line` turns them into the fault
/// whether or not the board has a screen.
///
/// Inlined into both handlers so the captured chain starts at the panic site rather than spending
/// stashed slots on this function.
#[cfg(all(any(feature = "esp32s3", feature = "esp32p4"), feature = "panic-stash"))]
#[inline(always)]
fn stash_and_reset(args: Arguments<'_>) -> ! {
    let looping = record(args);

    // Report once.
    // The console logger panics through defmt when it is entered twice,
    // so a panic raised while this handler runs would recurse until the stack is exhausted.
    // The stash is written above in both cases, so the second pass logs nothing and restarts the board.
    if IN_PANIC.swap(true, core::sync::atomic::Ordering::Relaxed) {
        crate::reset::full_system_reset()
    }

    defmt::error!("panic: {}", defmt::Display2Format(&args));
    let backtrace = esp_backtrace::Backtrace::capture();
    for frame in backtrace.frames() {
        defmt::error!("  {:#x}", frame.program_counter());
    }
    // A first message kept over this one keeps its chain too, so the stashed pair matches the first panic
    if !looping {
        record_backtrace(&backtrace);
    }

    halt_if_looping(looping);
    crate::reset::full_system_reset()
}

/// Raised on the way into the handler and never lowered, this boot being over either way
#[cfg(all(any(feature = "esp32s3", feature = "esp32p4"), feature = "panic-stash"))]
static IN_PANIC: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Stash the message and reboot, so the next boot's console reports it.
/// The classic ESP32 retains no call chain, so only the message is stashed.
#[cfg(feature = "esp32")]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    let looping = record(format_args!("{info}"));
    defmt::error!("panic: {}", defmt::Display2Format(&info));
    halt_if_looping(looping);
    crate::reset::full_system_reset()
}

/// The reset-surviving panic message stash.
/// A `#[repr(transparent)]` newtype provides the `Persistable` implementation `ram(persistent)` needs,
/// and the buffer's magic marks a live stash so a stale one is dropped.
const PANIC_CAP: usize = 256;

#[repr(transparent)]
struct PersistentPanic(PanicBuf<PANIC_CAP>);
// SAFETY: every field of PanicBuf (u32, u32, [u8; CAP]) is valid for any bit pattern, so the
// buffer tolerates a reset mid-write or an interrupted zero-init, exactly what `Persistable`
// promises.
unsafe impl esp_hal::Persistable for PersistentPanic {}

#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut PANIC: PersistentPanic = PersistentPanic(PanicBuf::new());

/// Raw pointer to the stash inside the persistent newtype (transparent, so the address is shared)
fn panic_ptr() -> *mut PanicBuf<PANIC_CAP> {
    core::ptr::addr_of_mut!(PANIC).cast()
}

/// Stash a panic message for the next boot to read.
/// Returns whether a previous stash was still unconsumed,
/// meaning the board panicked in early boot before the last message could be reported.
pub fn record(args: Arguments<'_>) -> bool {
    // SAFETY: single-core, nothing else runs after a panic
    unsafe { PanicBuf::record(panic_ptr(), args) }
}

/// Spin forever, interrupts off, if `looping`.
/// Rebooting on a recursive early-boot panic would loop the board out of reach, and halting keeps it reflashable.
pub fn halt_if_looping(looping: bool) {
    if looping {
        critical_section::with(|_| {
            loop {
                core::hint::spin_loop();
            }
        })
    }
}

/// The previous boot's panic, clearing the stash so it is reported exactly once.
/// Consuming resets the recursive-panic guard.
/// A peek leaves the magic set, so any later panic is treated as an early-boot loop and halts the board.
#[must_use]
pub fn take() -> Option<&'static str> {
    // SAFETY: single-core, and the buffer is written only by the panic handler
    unsafe { PanicBuf::take(panic_ptr()) }
}

/// Board-facing name for [`take`]
pub use take as take_panic;

/// The previous boot's panic without consuming it.
///
/// A board that reports the message twice takes it once and keeps it, since a pending stash is how
/// a later panic detects that it happened during boot.
#[must_use]
pub fn last() -> Option<&'static str> {
    // SAFETY: single-core, read-only peek at a buffer written only by the panic handler
    unsafe { PanicBuf::last(panic_ptr()) }
}

/// Panic call-chain PCs for addr2line, beside the message stash and surviving the same reset
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
pub const PC_CAP: usize = 16;

#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
#[esp_hal::ram(unstable(rtc_fast, persistent))]
static mut PANIC_PCS: [u32; PC_CAP] = [0; PC_CAP];

/// Keep the call chain across the reboot, so it can be read again once USB is back.
///
/// Every slot is rewritten rather than only the frames that exist, or a shorter chain would leave
/// the tail of a longer one behind it looking like part of this panic.
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
pub fn record_backtrace(backtrace: &esp_backtrace::Backtrace) {
    let pcs = core::ptr::addr_of_mut!(PANIC_PCS).cast::<u32>();
    for i in 0..PC_CAP {
        let pc = backtrace.frames().get(i).map_or(0, |f| f.program_counter() as u32);
        // SAFETY: single-core, nothing else runs after a panic, and i < PC_CAP is in bounds
        unsafe { core::ptr::write_volatile(pcs.add(i), pc) };
    }
}

/// The previous boot's call-chain PCs, innermost frame first, and how many slots are filled.
/// Valid only together with a pending message, since a boot that never stashed one leaves the slots stale.
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
#[must_use]
pub fn last_pcs() -> ([u32; PC_CAP], usize) {
    let pcs = core::ptr::addr_of!(PANIC_PCS).cast::<u32>();
    let mut out = [0u32; PC_CAP];
    let mut n = 0;
    while n < PC_CAP {
        // SAFETY: single-core, written only by the panic handler of a previous boot, n < PC_CAP
        let pc = unsafe { core::ptr::read_volatile(pcs.add(n)) };
        if pc == 0 {
            break;
        }
        out[n] = pc;
        n += 1;
    }
    (out, n)
}

/// Re-log the previous boot's return addresses, once the console exists to print them
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
pub fn log_last_backtrace() {
    let (pcs, chain) = last_pcs();
    for pc in &pcs[..chain] {
        defmt::warn!("  pc {=u32:#x}", pc);
    }
}
