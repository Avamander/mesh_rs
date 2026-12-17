//! Runs the identity record's tests on the host.
//!
//! The module's boot sequence logs, and a `defmt` logging macro needs a global logger at link
//! time, so this binary declares a sink that resolves `_defmt_acquire` and the related symbols.

extern crate alloc;

// Type aliases and re-exports to make crate paths resolve in the included test module
pub type BoardConfig = firmware_common::BoardConfig;
pub type PathHashSize = firmware_common::PathHashSize;
pub use firmware_common::flash_window;
pub use firmware_common::identity_key;
pub use firmware_common::vendor;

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

#[path = "../src/node/identity.rs"]
#[allow(dead_code)] // the board-facing entry points are exercised by the module's own tests
mod identity;
