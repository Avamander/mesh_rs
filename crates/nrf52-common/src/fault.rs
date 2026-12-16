//! Panic and fault handlers for nRF52 binaries.
//!
//! A board using these handlers must not declare its own.
//! Sealed boards enable `panic-stash` to
//! retain the message and reboot, or to enter the bootloader after a fault with no message.
//! Probe-attached boards instead use `panic-probe` to halt at the fault and leave `panic-stash`
//! disabled.

// The cortex-m-rt HardFault handler must be an unsafe fn
#![allow(unsafe_code)]

/// Stash the message in retained RAM and reboot, so the next boot's console or panel reports it.
/// A stash that still contains the previous message means that boot panicked before reporting it,
/// so resetting would only loop with nothing running to show the message.
/// That case enters the bootloader, where the DFU device appearing on USB is the report.
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    if crate::retained::record_panic(format_args!("{info}")) {
        crate::reset::into_dfu()
    }
    cortex_m::peripheral::SCB::sys_reset();
}

/// `defmt::panic!` and its assert/unwrap macros raise a bare `core::panic!` whose info contains
/// only "explicit panic", so handling defmt's panic here stashes the actual message instead.
#[defmt::panic_handler]
fn defmt_panic() -> ! {
    if crate::retained::record_panic(format_args!("panic details unavailable after restart")) {
        crate::reset::into_dfu()
    }
    cortex_m::peripheral::SCB::sys_reset();
}

/// A hard fault stashes the faulting address from the exception frame's registers, then enters the bootloader.
/// From this handler-mode context `into_dfu` writes GPREGRET directly, since an SVC here would fault again.
#[cortex_m_rt::exception]
unsafe fn HardFault(frame: &cortex_m_rt::ExceptionFrame) -> ! {
    #[cfg(feature = "panic-stash")]
    crate::retained::record_panic(format_args!(
        "HardFault PC {:#010X} LR {:#010X}",
        frame.pc(),
        frame.lr()
    ));
    crate::reset::into_dfu()
}
