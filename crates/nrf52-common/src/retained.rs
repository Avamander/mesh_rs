//! Retained wall-clock, clock-rate, panic and radio service records in uninitialized RAM.
//!
//! The records occupy pinned `.retained` sections that startup code does not zero, so they survive
//! resets other than power loss.
//! All accesses are volatile, and independent magic values validate each record.

// Volatile access to the retained-RAM statics, and the link_section that pins them
#![allow(unsafe_code)]

use firmware_common::wall_clock::{Checkpoint, LEN, RATE_LEN};

/// Aligned for atomic epoch updates
#[used]
#[unsafe(link_section = ".retained.clock")]
static mut CLOCK: Record = Record { bytes: [0; LEN] };

#[repr(C, align(4))]
struct Record {
    bytes: [u8; LEN],
}

/// Read the retained record, `None` if magic is missing
#[must_use]
pub(crate) fn load() -> Option<Checkpoint> {
    // SAFETY: single-core, and this static is the sole owner of the region
    let bytes = unsafe { core::ptr::read_volatile(&raw const CLOCK.bytes) };
    Checkpoint::decode(&bytes)
}

/// Write the entire checkpoint record
pub(crate) fn save(cp: &Checkpoint) {
    let bytes = cp.encode();
    // SAFETY: as above
    unsafe { core::ptr::write_volatile(&raw mut CLOCK.bytes, bytes) };
}

/// Refresh only the epoch
pub(crate) fn checkpoint_epoch(epoch: u32) {
    // SAFETY: as above. The epoch is the aligned word at offset 4
    unsafe {
        let epoch_ptr = (&raw mut CLOCK.bytes).cast::<u8>().add(4).cast::<u32>();
        core::ptr::write_volatile(epoch_ptr, epoch);
    }
}

/// Rate estimate of the uptime timebase, validated by its magic and check byte
#[used]
#[unsafe(link_section = ".retained.rate")]
static mut RATE: RateRecord = RateRecord { bytes: [0; RATE_LEN] };

#[repr(C, align(4))]
struct RateRecord {
    bytes: [u8; RATE_LEN],
}

/// Read the retained rate record
#[must_use]
pub(crate) fn load_rate() -> [u8; RATE_LEN] {
    // SAFETY: single-core, and this static is the sole owner of the region
    unsafe { core::ptr::read_volatile(&raw const RATE.bytes) }
}

/// Write the retained rate record
pub(crate) fn save_rate(bytes: &[u8; RATE_LEN]) {
    // SAFETY: as above
    unsafe { core::ptr::write_volatile(&raw mut RATE.bytes, *bytes) };
}

#[cfg(feature = "radio-update")]
pub(crate) use radio::{load_radio, save_radio};

#[cfg(feature = "radio-update")]
mod radio {
    use firmware_common::lora::radio_service::RECORD_LEN;

    /// LR11xx radio service request and outcome, validated by its magic and check byte
    #[used]
    #[unsafe(link_section = ".retained.radio")]
    static mut RADIO: RadioRecord = RadioRecord { bytes: [0; RECORD_LEN] };

    #[repr(C, align(4))]
    struct RadioRecord {
        bytes: [u8; RECORD_LEN],
    }

    /// Read the retained radio service record
    #[must_use]
    pub(crate) fn load_radio() -> [u8; RECORD_LEN] {
        // SAFETY: single-core, and this static is the sole owner of the region
        unsafe { core::ptr::read_volatile(&raw const RADIO.bytes) }
    }

    /// Write the retained radio service record
    pub(crate) fn save_radio(bytes: &[u8; RECORD_LEN]) {
        // SAFETY: as above
        unsafe { core::ptr::write_volatile(&raw mut RADIO.bytes, *bytes) };
    }
}

#[cfg(feature = "panic-stash")]
pub(crate) use panic::record_panic;
#[cfg(feature = "panic-stash")]
pub use panic::take_panic;

#[cfg(feature = "panic-stash")]
mod panic {
    use firmware_common::panic_stash::PanicBuf;

    const PANIC_CAP: usize = 240;

    /// `#[used]` and volatile access prevent the compiler from removing a buffer that only the panic handler
    /// writes.
    #[used]
    #[unsafe(link_section = ".retained.panic")]
    static mut PANIC: PanicBuf<PANIC_CAP> = PanicBuf::new();

    /// Stash a panic message.
    /// Returns true when one was already pending, meaning a boot panicked before the last one could be shown.
    pub fn record_panic(args: core::fmt::Arguments) -> bool {
        // SAFETY: single-core panic context, and PANIC owns this region
        unsafe { PanicBuf::record(core::ptr::addr_of_mut!(PANIC), args) }
    }

    /// The message from the panic that caused the last reset, cleared on read.
    /// A message that is not consumed makes the next panic read as a loop, since the read also re-arms the guard.
    #[must_use]
    pub fn take_panic() -> Option<&'static str> {
        // SAFETY: as above
        unsafe { PanicBuf::take(core::ptr::addr_of_mut!(PANIC)) }
    }
}
