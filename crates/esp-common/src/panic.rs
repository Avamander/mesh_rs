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

#[cfg(any(
    feature = "esp32",
    all(any(feature = "esp32s3", feature = "esp32p4"), feature = "panic-stash")
))]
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
/// The classic ESP32 does not retain a call chain, so only the message is stashed.
///
/// Inlined into the panic handlers so the captured chain starts at the panic site rather than spending
/// stashed slots on this function.
#[cfg(any(
    feature = "esp32",
    all(any(feature = "esp32s3", feature = "esp32p4"), feature = "panic-stash")
))]
#[inline(always)]
fn stash_and_reset(args: Arguments<'_>) -> ! {
    // Mask interrupts until the reset, so no other thread or handler runs while the stash is written and no exception
    // frame overwrites a spilled register window during the call chain walk
    // SAFETY: the restore state is never released, since this function ends in a reset.
    let _masked = unsafe { critical_section::acquire() };
    let looping = record(args);

    // Report once.
    // The console logger panics through defmt when it is entered twice,
    // so a panic raised while this handler runs would recurse until the stack is exhausted.
    // The second pass logs nothing and halts or restarts the board as the first pass would.
    // Its own `looping` is always true, since the first pass wrote the stash.
    if IN_PANIC.swap(true, core::sync::atomic::Ordering::Relaxed) {
        halt_if_looping(LOOPING.load(core::sync::atomic::Ordering::Relaxed));
        crate::reset::full_system_reset()
    }
    LOOPING.store(looping, core::sync::atomic::Ordering::Relaxed);

    // Stash the call chain before the first log, since a panic in the logger resets the board.
    // A first message kept over this one keeps its chain too, so the stashed pair matches the first panic.
    #[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
    let (pcs, chain) = call_chain();
    #[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
    if !looping {
        record_backtrace(pcs.get(..chain).unwrap_or(&[]));
    }

    firmware_common::devlog::discard_open();
    // Empty the queue first, since a full one drops the panic message
    send_logs();
    defmt::error!("panic: {}", defmt::Display2Format(&args));
    #[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
    for &pc in pcs.iter().take(chain) {
        defmt::error!("  {=u32:#x}", pc);
    }
    send_logs();

    halt_if_looping(looping);
    crate::reset::full_system_reset()
}

/// Send the queued logs over the console port, since the link task does not run again before the reset.
/// Before a link has claimed the logs, the ESP32-S3 and ESP32-P4 send them over USB Serial/JTAG.
#[cfg(any(
    feature = "esp32",
    all(any(feature = "esp32s3", feature = "esp32p4"), feature = "panic-stash")
))]
fn send_logs() {
    use firmware_common::devlog;

    if crate::uart::sends_logs() {
        crate::uart::reopen_blocking();
        devlog::flush_blocking(crate::uart::write_blocking);
        crate::uart::flush_blocking();
    } else {
        #[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
        {
            devlog::flush_blocking(crate::usb::write_blocking);
            crate::usb::flush_blocking();
        }
    }
    // The reset discards the byte in the UART shift register and any USB packet still in the FIFO
    esp_hal::delay::Delay::new().delay_millis(10);
}

/// Call-chain PCs of the panicking thread, innermost frame first, and how many slots are filled.
///
/// A stack pointer inside the mapped PSRAM window selects [`walk_psram_stack`], since esp-backtrace accepts only
/// frame pointers in internal DRAM and returns no frames there.
/// Every other stack is walked by esp-backtrace.
/// Inlined into `stash_and_reset` so both walks start at the caller of the panic handler.
#[cfg(all(any(feature = "esp32s3", feature = "esp32p4"), feature = "panic-stash"))]
#[inline(always)]
fn call_chain() -> ([u32; PC_CAP], usize) {
    #[cfg(feature = "psram")]
    if let Some(psram) = psram_stack() {
        return walk_psram_stack(psram);
    }
    let backtrace = esp_backtrace::Backtrace::capture();
    let mut pcs = [0u32; PC_CAP];
    let mut chain = 0;
    for (slot, frame) in pcs.iter_mut().zip(backtrace.frames()) {
        *slot = frame.program_counter() as u32;
        chain += 1;
    }
    (pcs, chain)
}

/// Mapped PSRAM window as an address range, if the stack pointer lies inside it
#[cfg(all(
    any(feature = "esp32s3", feature = "esp32p4"),
    feature = "psram",
    feature = "panic-stash"
))]
#[inline(always)]
fn psram_stack() -> Option<core::ops::Range<usize>> {
    #[cfg(feature = "esp32s3")]
    let sp = esp_hal::xtensa_lx::get_stack_pointer() as usize;
    #[cfg(feature = "esp32p4")]
    let sp: usize;
    // SAFETY: copies the stack pointer register and touches no memory
    #[cfg(feature = "esp32p4")]
    unsafe {
        core::arch::asm!("mv {0}, sp", out(reg) sp, options(nomem, nostack));
    }
    let (start, size) = crate::psram::mapped_range()?;
    let window = start..start + size;
    window.contains(&sp).then_some(window)
}

/// ESP32-S3 internal DRAM, the frame pointer range accepted by esp-backtrace
#[cfg(all(feature = "esp32s3", feature = "psram", feature = "panic-stash"))]
const DRAM: core::ops::Range<usize> = 0x3FC8_8000..0x3FD0_0000;

/// Windowed-ABI base save area size in bytes, below a callee's stack pointer
#[cfg(all(feature = "esp32s3", feature = "psram", feature = "panic-stash"))]
const BASE_SAVE: usize = 16;

/// Length in bytes of a windowed `call` instruction, subtracted from a return address as esp-backtrace does
#[cfg(all(feature = "esp32s3", feature = "psram", feature = "panic-stash"))]
const CALL_LEN: u32 = 3;

/// Walk the Xtensa windowed-ABI frames of a stack in the mapped PSRAM window `psram`, as esp-backtrace walks a stack
/// in internal DRAM.
///
/// The base save area 16 bytes below a callee's stack pointer holds the caller's a0 (return address) and a1 (stack
/// pointer).
/// The walk accepts frame pointers inside `psram` or internal DRAM and reads memory only, with no heap or lock.
/// Not inlined, so the first base save area belongs to the panic handler and the first PC is in its caller.
#[cfg(all(feature = "esp32s3", feature = "psram", feature = "panic-stash"))]
#[inline(never)]
fn walk_psram_stack(psram: core::ops::Range<usize>) -> ([u32; PC_CAP], usize) {
    // Spill every live register window of the callers to its base save area
    let _spilled = esp_backtrace::Backtrace::capture();

    let valid = |fp: usize| {
        fp.is_multiple_of(4)
            && [&psram, &DRAM]
                .into_iter()
                .any(|r| fp >= r.start + BASE_SAVE && fp <= r.end)
    };
    let mut pcs = [0u32; PC_CAP];
    let mut chain = 0;
    let mut fp = esp_hal::xtensa_lx::get_stack_pointer() as usize;
    if valid(fp) {
        for slot in &mut pcs {
            // SAFETY: `fp` is word aligned and fp - 16 .. fp lies inside the mapped PSRAM window or internal DRAM, both
            // readable, `stash_and_reset` masked interrupts, and the caller frames stay spilled until this function
            // returns.
            let (ra, next) = unsafe {
                (
                    core::ptr::read_volatile((fp - BASE_SAVE) as *const u32),
                    core::ptr::read_volatile((fp - BASE_SAVE + 4) as *const u32),
                )
            };
            // Bits 31:30 of a return address hold the caller's window increment, so restore the code region bits
            let pc = (ra & 0x3FFF_FFFF) | 0x4000_0000;
            if pc == 0x4000_0000 {
                break;
            }
            fp = next as usize;
            if !valid(fp) {
                break;
            }
            *slot = pc - CALL_LEN;
            chain += 1;
        }
    }
    (pcs, chain)
}

/// ESP32-P4 internal DRAM, the frame pointer range accepted by esp-backtrace
#[cfg(all(feature = "esp32p4", feature = "psram", feature = "panic-stash"))]
const DRAM: core::ops::Range<usize> = 0x4FF4_0000..0x4FFA_DFC0;

/// Length in bytes of a `jal` or `jalr`, subtracted from a return address as esp-backtrace does
#[cfg(all(feature = "esp32p4", feature = "psram", feature = "panic-stash"))]
const RA_OFFSET: u32 = 4;

/// Walk the RISC-V frame pointer chain of a stack in the mapped PSRAM window `psram`, as esp-backtrace walks a stack
/// in internal DRAM.
///
/// With `force-frame-pointers` a frame stores the return address at `fp - 4` and the caller's `fp` at `fp - 8`.
/// The walk accepts frame pointers inside `psram` or internal DRAM and reads memory only, with no heap or lock.
/// Not inlined, so the first frame belongs to the panic handler and the first PC is in its caller.
#[cfg(all(feature = "esp32p4", feature = "psram", feature = "panic-stash"))]
#[inline(never)]
fn walk_psram_stack(psram: core::ops::Range<usize>) -> ([u32; PC_CAP], usize) {
    let valid =
        |fp: usize| fp.is_multiple_of(4) && [&psram, &DRAM].into_iter().any(|r| fp >= r.start + 8 && fp <= r.end);
    let mut pcs = [0u32; PC_CAP];
    let mut chain = 0;
    let mut fp: usize;
    // SAFETY: copies the frame pointer register s0 and touches no memory
    unsafe {
        core::arch::asm!("mv {0}, s0", out(reg) fp, options(nomem, nostack));
    }
    if valid(fp) {
        for slot in &mut pcs {
            // SAFETY: `fp` is word aligned and fp - 8 .. fp lies inside the mapped PSRAM window or internal DRAM, both
            // readable, and `stash_and_reset` masked interrupts.
            let (ra, next) = unsafe {
                (
                    core::ptr::read_volatile((fp - 4) as *const u32),
                    core::ptr::read_volatile((fp - 8) as *const u32),
                )
            };
            if ra == 0 {
                break;
            }
            fp = next as usize;
            if !valid(fp) {
                break;
            }
            *slot = ra.wrapping_sub(RA_OFFSET);
            chain += 1;
        }
    }
    (pcs, chain)
}

/// Raised on the way into the handler and never lowered, this boot being over either way
#[cfg(any(
    feature = "esp32",
    all(any(feature = "esp32s3", feature = "esp32p4"), feature = "panic-stash")
))]
static IN_PANIC: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Whether the first panic of this boot found the previous message unreported
#[cfg(any(
    feature = "esp32",
    all(any(feature = "esp32s3", feature = "esp32p4"), feature = "panic-stash")
))]
static LOOPING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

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
        // A running RWDT would reset the halted board into the panic loop again
        crate::watchdog::disarm();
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
pub fn record_backtrace(chain: &[u32]) {
    let pcs = core::ptr::addr_of_mut!(PANIC_PCS).cast::<u32>();
    for i in 0..PC_CAP {
        let pc = chain.get(i).copied().unwrap_or(0);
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
