//! Host tests for console command dispatch without a vendor hook installed.
//! `defmt`'s macros need a global logger at link time, which this binary declares.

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

// Login state accessed by `login` commands and the `config` report
#[cfg(feature = "login")]
pub use firmware_common::login;
// Low-battery limits accessed by `battery floor` and the `config` report
#[cfg(feature = "battery-floor")]
pub use firmware_common::battery_floor;
pub use firmware_common::{
    addr_fmt, battery, console, dfu, flash_store, flash_window, identity_key, link, maintenance, power, radiodiag,
    records, store_words, tz, watchdog,
};
// Network configuration and SNTP state accessed by `wifi` and `time` commands
#[cfg(feature = "net")]
pub use firmware_common::{netcfg, sntp};

/// Public-channel discovery setting read and written by dispatch.
/// This stub stores nothing, so it reads as off and is never persisted.
#[allow(dead_code)]
mod discovery {
    pub fn enabled() -> bool {
        false
    }

    pub fn set(_enable: bool) {}

    pub fn settings_persist() -> bool {
        false
    }
}

/// Stub channel-scan module for standalone console dispatch tests
#[allow(dead_code)]
mod channel_scan {
    pub fn start() {}

    pub fn add(_name: &[u8]) -> bool {
        false
    }
}

// The per-radio counters and wall clock are compiled here beside the dispatch because the library does not export them
#[path = "../src/lora/transport.rs"]
#[allow(dead_code)]
pub mod transport;

#[path = "../src/clock/wall_clock.rs"]
#[allow(dead_code)]
pub mod wall_clock;

#[path = "../src/companion/vendor/mod.rs"]
// The link pump that drains the push queue runs on a board, and the config helpers a build's hook
// reuses have no reader here.
#[allow(dead_code, unused_imports)]
mod vendor;
