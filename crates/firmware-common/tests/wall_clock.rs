//! The wall-clock seeding matrix on the host, compiling the module and its `#[cfg(test)]` tests
//! directly since `[lib] test = false`, with embassy-time's `std` driver supplying uptime.
#[path = "../src/clock/wall_clock.rs"]
// `wait_clock_changed` has no caller in this standalone compile
#[allow(dead_code)]
mod wall_clock;
