//! Beacon time parsing and agreement on the host, compiling the module and its `#[cfg(test)]` tests directly since
//! `[lib] test = false`.
//! `defmt`'s logging macros need a global logger at link time, which this binary declares.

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

/// A defmt panic in a dependency fails the test like any other
#[defmt::panic_handler]
fn defmt_panic() -> ! {
    panic!("defmt panic")
}

#[cfg(feature = "battery-assume")]
use firmware_common::power;
use firmware_common::{addr_fmt, ambient, netcfg, tz, wall_clock};

#[path = "../src/clock/wifi_time.rs"]
#[allow(dead_code)]
mod wifi_time;
