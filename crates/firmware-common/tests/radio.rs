//! Runs the radio loop's pure decisions on the host: the calibration a stored offset seeds, the
//! sniff arm and its wait pacing, and the guard streak.
//! The module's `crate::` paths resolve against the built library, except for the two modules the library does not
//! export.
//! A `defmt` macro needs a global logger at link time, so this binary declares its own.

extern crate alloc;

/// Discards every log line, so a test can call code that logs.
/// A `defmt-serial` build links the library's logger instead.
#[cfg(not(feature = "defmt-serial"))]
#[defmt::global_logger]
struct HostSink;

// SAFETY: the sink does not store state and writes nothing, so there is no buffer to race over and
// no acquire/release pairing to get wrong.
#[cfg(not(feature = "defmt-serial"))]
#[allow(unsafe_code)]
unsafe impl defmt::Logger for HostSink {
    fn acquire() {}
    unsafe fn flush() {}
    unsafe fn release() {}
    unsafe fn write(_bytes: &[u8]) {}
}

defmt::timestamp!("{=u32}", 0);

/// Bring-up diagnostics, off here as on a board that does not enable them
#[allow(unused_macros)]
macro_rules! diag {
    ($($arg:tt)*) => {{}};
}

/// The radio statistics of a diagnostics build
#[cfg(feature = "firmware-debug")]
pub mod diag {
    pub use firmware_common::diag::RadioDiag;
}

pub use firmware_common::{
    BoardConfig, CadTune, EgressReceiver, EgressSender, IngressSender, MAX_FRAME, RadioControl, RadioCtrlReceiver,
    RxFrame, TxComplete, TxDoneSender, engine, flash_store, freqcal, noise, power, radiodiag, records, sx1262,
    telemetry,
};

// The library does not export the per-radio counters and the fan-out to each radio.
// The modules used by the loop are compiled here instead.
#[path = "../src/lora/transport.rs"]
#[allow(dead_code)]
pub mod transport;

#[path = "../src/node/fanout.rs"]
#[allow(dead_code)]
pub mod fanout;

#[path = "../src/lora/radio/mod.rs"]
// The loop and the chip under it run on a board, and its decisions run here
#[allow(dead_code)]
pub mod radio;
