//! Serial `defmt` logger multiplexed onto the companion serial link.
//!
//! defmt's logger runs in a critical section and cannot wait for the port, so a log is encoded into a byte ring here
//! and [`crate::link::pump`] sends the ring as `SUB_DEFMT` frames between its other frames.
//! Each log starts with the marker `0xFF 0x00`, followed by the rzCOBS bytes, and can continue in the next frame.
//!
//! Without the `defmt-serial` feature nothing is queued, so the pump compiles on every board.

use core::sync::atomic::{AtomicBool, Ordering};

use mesh_core::proto::meshcore::companion::MAX_FRAME_SIZE;
use mesh_core::proto::meshcore::companion::framing::{HEADER_LEN, SYNC_FROM_NODE, header};
use mesh_core::proto::meshcore::vendor::{DEFMT_HEAD_LEN, defmt_head};

/// Length in bytes of a full log frame on the wire
pub const FRAME_LEN: usize = HEADER_LEN + MAX_FRAME_SIZE;

static CLAIMED: AtomicBool = AtomicBool::new(false);

/// Claim the logs for a link, true for the first caller only.
/// [`wait`] wakes one task, so a board with several links sends its logs over one of them.
#[must_use]
pub fn claim() -> bool {
    !CLAIMED.swap(true, Ordering::Relaxed)
}

/// Move waiting log bytes into a `SUB_DEFMT` frame in `out`, returning its length, or 0 when none are waiting
#[must_use]
pub fn next_frame(out: &mut [u8; FRAME_LEN]) -> usize {
    const BODY: usize = HEADER_LEN + DEFMT_HEAD_LEN;
    let waiting = drain(&mut out[BODY..]);
    if waiting == 0 {
        return 0;
    }
    let end = BODY + waiting;
    let head = defmt_head(&out[BODY..end]);
    out[HEADER_LEN..BODY].copy_from_slice(&head);
    let sync = header(SYNC_FROM_NODE, &out[HEADER_LEN..end]);
    out[..HEADER_LEN].copy_from_slice(&sync);
    end
}

/// Send every waiting log through `write`, for a panic handler, after which the link task does not run.
/// `write` blocks, and returns false when the port does not accept more bytes.
pub fn flush_blocking(mut write: impl FnMut(&[u8]) -> bool) {
    let mut frame = [0u8; FRAME_LEN];
    loop {
        let len = next_frame(&mut frame);
        if len == 0 || !write(&frame[..len]) {
            return;
        }
    }
}

#[cfg(not(feature = "defmt-serial"))]
mod inert {
    /// Never resolves, since a board with no serial defmt logger has nothing to drain
    pub fn wait() -> impl Future<Output = ()> {
        core::future::pending::<()>()
    }

    /// No ring, so no bytes for the pump
    #[must_use]
    pub fn drain(_out: &mut [u8]) -> usize {
        0
    }

    /// No logger, so no open log
    pub fn discard_open() {}
}

#[cfg(not(feature = "defmt-serial"))]
use inert::drain;
#[cfg(not(feature = "defmt-serial"))]
pub use inert::{discard_open, wait};

#[cfg(feature = "defmt-serial")]
mod serial {
    use core::cell::RefCell;
    use core::sync::atomic::{AtomicBool, Ordering};

    use critical_section::{Mutex, RestoreState};
    use defmt::Encoder;
    use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
    use embassy_sync::signal::Signal;

    /// Room for a burst of frames while the pump serves companion traffic.
    /// A frame that does not fit is dropped whole, so a stalled host never blocks the task that logged it.
    const RING: usize = 2048;

    /// The byte ring the logger fills and the pump empties.
    /// Each access runs in a critical section, which serializes the producer and the consumer.
    struct Ring {
        buf: [u8; RING],
        head: usize,
        tail: usize,
        /// Start offset of the frame being written, so a frame that does not fit is removed whole
        frame_start: usize,
        /// Whether the current frame ran out of space in the ring
        overflowed: bool,
        /// Frames removed since the last report
        dropped: u32,
    }

    impl Ring {
        const fn new() -> Self {
            Ring {
                buf: [0; RING],
                head: 0,
                tail: 0,
                frame_start: 0,
                overflowed: false,
                dropped: 0,
            }
        }

        fn step(index: usize) -> usize {
            if index + 1 == RING { 0 } else { index + 1 }
        }

        fn begin_frame(&mut self) {
            self.frame_start = self.tail;
            self.overflowed = false;
        }

        /// Append bytes to the ring, setting `overflowed` if the buffer fills
        fn push(&mut self, bytes: &[u8]) {
            if self.overflowed {
                return;
            }
            for &b in bytes {
                let next = Self::step(self.tail);
                if next == self.head {
                    self.overflowed = true;
                    return;
                }
                self.buf[self.tail] = b;
                self.tail = next;
            }
        }

        /// Close the frame, removing any truncated frame so a partial frame is never sent
        fn end_frame(&mut self) {
            if self.overflowed {
                self.tail = self.frame_start;
                self.overflowed = false;
                self.dropped = self.dropped.saturating_add(1);
            }
        }

        /// Move waiting bytes into `out`, returning how many
        fn drain(&mut self, out: &mut [u8]) -> usize {
            let mut n = 0;
            while self.head != self.tail && n < out.len() {
                out[n] = self.buf[self.head];
                self.head = Self::step(self.head);
                n += 1;
            }
            n
        }
    }

    static BUF: Mutex<RefCell<Ring>> = Mutex::new(RefCell::new(Ring::new()));
    static ENCODER: Mutex<RefCell<Encoder>> = Mutex::new(RefCell::new(Encoder::new()));
    static RESTORE: Mutex<RefCell<Option<RestoreState>>> = Mutex::new(RefCell::new(None));
    static WAKE: Signal<CriticalSectionRawMutex, ()> = Signal::new();

    /// Guards against a defmt call reached from inside the logger, which cannot be encoded twice
    static TAKEN: AtomicBool = AtomicBool::new(false);

    /// Append to the ring, used as the encoder's write sink.
    /// The section nests inside the one the logger already holds, so a whole frame reaches the ring with interrupts
    /// off.
    fn push(bytes: &[u8]) {
        critical_section::with(|cs| BUF.borrow(cs).borrow_mut().push(bytes));
    }

    /// Move waiting bytes into `out`, returning how many.
    /// Once the ring has emptied, the count of dropped frames is logged as a warning.
    #[must_use]
    pub fn drain(out: &mut [u8]) -> usize {
        let (n, dropped) = critical_section::with(|cs| {
            let mut ring = BUF.borrow(cs).borrow_mut();
            let n = ring.drain(out);
            let emptied = ring.head == ring.tail;
            (n, if emptied { core::mem::take(&mut ring.dropped) } else { 0 })
        });
        if dropped > 0 {
            defmt::warn!("log: {=u32} lines dropped while the console was behind", dropped);
        }
        n
    }

    /// Discard the log that a panic interrupted and release the logger, for a panic handler.
    /// A panic while a value is formatted leaves the logger taken, and the next log would then panic as well.
    /// The critical section of the discarded log is not released, since the handler ends in a reset.
    pub fn discard_open() {
        critical_section::with(|cs| {
            if TAKEN.swap(false, Ordering::Relaxed) {
                let mut ring = BUF.borrow(cs).borrow_mut();
                ring.tail = ring.frame_start;
                ring.overflowed = false;
                // The encoder clears its run state only at the end of a frame
                *ENCODER.borrow(cs).borrow_mut() = Encoder::new();
            }
        });
    }

    /// Resolves when a frame has been queued since the last drain
    pub fn wait() -> impl Future<Output = ()> {
        WAKE.wait()
    }

    #[defmt::global_logger]
    struct Logger;

    // `defmt::Logger` is an unsafe trait whose contract this impl upholds.
    // One frame spans the separate acquire and release calls, so the raw critical section is acquired and released
    // by hand.
    // This is the only unsafe code in the module, so the allow is scoped to the impl.
    #[allow(unsafe_code)]
    unsafe impl defmt::Logger for Logger {
        fn acquire() {
            let restore = unsafe { critical_section::acquire() };
            if TAKEN.load(Ordering::Relaxed) {
                unsafe { critical_section::release(restore) };
                panic!("defmt logger reentered");
            }
            TAKEN.store(true, Ordering::Relaxed);
            critical_section::with(|cs| *RESTORE.borrow(cs).borrow_mut() = Some(restore));
            critical_section::with(|cs| BUF.borrow(cs).borrow_mut().begin_frame());
            // The hosts find the start of a log by this marker
            push(&[0xff, 0x00]);
            critical_section::with(|cs| ENCODER.borrow(cs).borrow_mut().start_frame(push));
        }

        unsafe fn write(bytes: &[u8]) {
            critical_section::with(|cs| ENCODER.borrow(cs).borrow_mut().write(bytes, push));
        }

        unsafe fn flush() {}

        unsafe fn release() {
            critical_section::with(|cs| {
                ENCODER.borrow(cs).borrow_mut().end_frame(push);
                BUF.borrow(cs).borrow_mut().end_frame();
            });
            TAKEN.store(false, Ordering::Relaxed);
            let restore = critical_section::with(|cs| RESTORE.borrow(cs).borrow_mut().take());
            if let Some(restore) = restore {
                unsafe { critical_section::release(restore) };
            }
            // Wake the pump after leaving the section, so the drain does not run nested inside it
            WAKE.signal(());
        }
    }
}

#[cfg(feature = "defmt-serial")]
use serial::drain;
#[cfg(feature = "defmt-serial")]
pub use serial::{discard_open, wait};
