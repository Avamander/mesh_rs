//! Shared reset-surviving panic stash: [`PanicBuf`].
//!
//! A board places one `PanicBuf` in RAM that outlives a reset (an nRF `.retained` link section, an
//! ESP32 rtc_fast-persistent region) and drives it from its own `#[panic_handler]`.
//! [`PanicBuf::record`] stashes the panic message and the board reboots, and the next boot renders
//! or logs it via [`PanicBuf::take`] / [`PanicBuf::last`].
//! The buffer stores only the message.
//! A board layers its own extras (backtrace PCs, the reboot-vs-halt policy) on top.
//! firmware-common compiles for host tests, so it cannot own the `#[panic_handler]` itself.
//!
//! Every accessor is an `unsafe` associated function taking a raw pointer, never `&self`.
//! The buffer is a `static mut` in uninitialized RAM written on a *previous* boot, so each field access
//! is volatile (a plain read would fold against this boot's zero initializer) and no reference to
//! the static is ever formed.

// Persistent-RAM volatile access is inherently unsafe, and this whole module is that access.
// The crate otherwise denies unsafe (workspace lints).
#![allow(unsafe_code)]

/// Magic gating a live stash.
/// The stash layout is not kept stable across firmware versions,
/// so a stash in another layout has another magic, fails the gate and is dropped rather than rendered as garbage.
const MAGIC: u32 = u32::from_be_bytes(*b"PNC2");

/// The largest `CAP` any board may pick.
/// Take/last snapshot into one shared normal-RAM scratch of this size,
/// so a `PanicBuf<CAP>` must keep `CAP <= MAX_MSG` (enforced in [`PanicBuf::new`]).
pub const MAX_MSG: usize = 256;

/// Normal-RAM snapshot buffer the returned `&str` borrows.
/// Refilled from the retained bytes with volatile reads on every take/last,
/// so it has no magic field and need not survive a reset.
static mut SCRATCH: [u8; MAX_MSG] = [0; MAX_MSG];

/// A reset-surviving panic stash: a magic gate, the message length, and the message bytes
#[repr(C)]
pub struct PanicBuf<const CAP: usize> {
    magic: u32,
    len: u32,
    msg: [u8; CAP],
}

impl<const CAP: usize> Default for PanicBuf<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> PanicBuf<CAP> {
    /// A cleared buffer (magic absent), for the board's `static` initializer
    #[must_use]
    pub const fn new() -> Self {
        assert!(CAP <= MAX_MSG, "PanicBuf CAP must not exceed MAX_MSG");
        PanicBuf {
            magic: 0,
            len: 0,
            msg: [0; CAP],
        }
    }

    /// Stash `args` (truncated to `CAP` bytes) and arm the magic.
    /// Returns whether a stash was already pending,
    /// which a board treats as a second panic before the last one was consumed, an early-boot loop,
    /// and escalates (reboot to DFU, or halt in place).
    ///
    /// **The first message of a boot wins.**
    /// A second panic before the first was reported is usually a consequence of the first,
    /// and the logger's reentrancy guard is one such panic,
    /// so storing the newer message would report the symptom and discard the cause.
    ///
    /// # Safety
    /// `this` must point to a live `PanicBuf<CAP>`. Single-core panic context: nothing else runs.
    pub unsafe fn record(this: *mut Self, args: core::fmt::Arguments<'_>) -> bool {
        // Read the old magic before overwriting it to check whether a stash was already pending
        let pending = unsafe { Self::pending(this) };
        if pending {
            return true;
        }

        struct Sink {
            base: *mut u8,
            n: usize,
            cap: usize,
        }
        impl core::fmt::Write for Sink {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                for &b in s.as_bytes() {
                    if self.n < self.cap {
                        // SAFETY: n < cap == CAP, in bounds of msg, single-core panic context
                        unsafe { core::ptr::write_volatile(self.base.add(self.n), b) };
                        self.n += 1;
                    }
                }
                Ok(())
            }
        }
        let mut sink = Sink {
            base: unsafe { core::ptr::addr_of_mut!((*this).msg).cast::<u8>() },
            n: 0,
            cap: CAP,
        };
        let _ = core::fmt::write(&mut sink, args);

        unsafe {
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*this).len), sink.n as u32);
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*this).magic), MAGIC);
        }
        pending
    }

    /// Whether a stash is pending and unconsumed.
    ///
    /// # Safety
    /// `this` must point to a live `PanicBuf<CAP>`.
    #[must_use]
    pub unsafe fn pending(this: *const Self) -> bool {
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*this).magic)) == MAGIC }
    }

    /// The pending message, clearing the magic so it is returned exactly once.
    /// `None` when no stash is pending (a cold boot's RAM garbage fails the magic gate).
    ///
    /// # Safety
    /// `this` must point to a live `PanicBuf<CAP>`.
    /// The returned `&str` borrows a shared scratch and is invalidated by the next take/last,
    /// so the single-core caller must use it before calling again.
    #[must_use]
    pub unsafe fn take(this: *mut Self) -> Option<&'static str> {
        if !unsafe { Self::pending(this) } {
            return None;
        }
        unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!((*this).magic), 0) };
        unsafe { Self::snapshot(this) }
    }

    /// The pending message without consuming it (a later [`take`](Self::take) still returns it
    /// once). Same borrow rules as [`take`](Self::take).
    ///
    /// # Safety
    /// `this` must point to a live `PanicBuf<CAP>`.
    #[must_use]
    pub unsafe fn last(this: *const Self) -> Option<&'static str> {
        if !unsafe { Self::pending(this) } {
            return None;
        }
        unsafe { Self::snapshot(this) }
    }

    /// Copy the message into the shared scratch with volatile reads and borrow it as `&str`
    unsafe fn snapshot(this: *const Self) -> Option<&'static str> {
        let len = (unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*this).len)) } as usize)
            .min(CAP)
            .min(MAX_MSG);
        let msg = unsafe { core::ptr::addr_of!((*this).msg).cast::<u8>() };
        let out = core::ptr::addr_of_mut!(SCRATCH).cast::<u8>();
        for i in 0..len {
            // SAFETY: i < len <= CAP and <= MAX_MSG, so both pointers are in bounds.
            // Volatile because the source bytes were written on a previous boot.
            let b = unsafe { core::ptr::read_volatile(msg.add(i)) };
            unsafe { core::ptr::write_volatile(out.add(i), b) };
        }
        // SAFETY: `out` is SCRATCH, valid for `len <= MAX_MSG` bytes, freshly written just above
        let bytes = unsafe { core::slice::from_raw_parts(out, len) };
        core::str::from_utf8(bytes).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The whole lifecycle: a cold buffer is empty, record arms it and flags a loop on a second
    /// unconsumed record, last peeks, take consumes exactly once, and an oversize message
    /// truncates. One function, because `SCRATCH` is a process-global the runner would race on.
    #[test]
    fn buf_lifecycle() {
        let mut buf = PanicBuf::<16>::new();
        let p = core::ptr::addr_of_mut!(buf);

        // SAFETY: `p` points to a live local `PanicBuf` for the whole test
        unsafe {
            // Cold buffer: magic absent, nothing to take
            assert!(!PanicBuf::pending(p), "a fresh buffer is not pending");
            assert_eq!(PanicBuf::take(p), None, "a cold buffer has nothing to take");

            // Record arms it and reports that nothing was pending before
            assert!(
                !PanicBuf::record(p, format_args!("boom")),
                "the first record reports nothing pending"
            );
            assert!(PanicBuf::pending(p), "a recorded stash is pending");

            // `last` peeks without consuming, and `take` then consumes exactly once
            assert_eq!(PanicBuf::last(p), Some("boom"), "last reads the message");
            assert!(PanicBuf::pending(p), "last does not consume");
            assert_eq!(PanicBuf::take(p), Some("boom"), "take reads the message");
            assert!(!PanicBuf::pending(p), "take consumed the stash");
            assert_eq!(PanicBuf::take(p), None, "a consumed stash is empty");

            // A second record over a still-pending stash reports the loop and keeps the first
            // message, the second panic being a consequence of the first.
            assert!(!PanicBuf::record(p, format_args!("first")), "nothing pending yet");
            assert!(
                PanicBuf::record(p, format_args!("second")),
                "a record over a pending stash reports the loop"
            );
            assert_eq!(PanicBuf::take(p), Some("first"), "the first panic's message is kept");

            // A message longer than CAP truncates to CAP bytes (20 chars to 16)
            assert!(!PanicBuf::record(p, format_args!("{}", "0123456789abcdefGHIJ")));
            assert_eq!(
                PanicBuf::take(p),
                Some("0123456789abcdef"),
                "the message truncates to CAP = 16 bytes"
            );
        }
    }
}
