//! The records kept across a reboot, on the host: lifetime totals, the room's access list, the
//! dedup snapshot.
//! Compiled directly since `[lib] test = false`, together with the counters and wall clock that the library
//! does not export.

extern crate alloc;

#[allow(unused_imports, reason = "used by durable.rs")]
pub use firmware_common::{flash_store, records};

#[path = "../src/lora/transport.rs"]
#[allow(dead_code)]
pub mod transport;

#[path = "../src/clock/wall_clock.rs"]
#[allow(dead_code)]
pub mod wall_clock;

/// The engine loop's two totals, beside the clock it re-exports.
/// Every figure these tests add is passed in.
#[allow(dead_code)]
mod engine {
    #[allow(unused_imports, reason = "used by durable.rs")]
    pub use crate::wall_clock::{ClockSource, clock_source, seeded_wall_clock_unix, set_wall_clock_unix};

    #[must_use]
    pub fn tx_airtime_us() -> u64 {
        0
    }

    #[must_use]
    pub fn rx_airtime_us() -> u64 {
        0
    }
}

#[path = "../src/node/durable.rs"]
// The capture rendezvous with the engine loop is driven on a board, not here
#[allow(dead_code)]
mod durable;
