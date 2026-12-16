//! The clock-persist policy on the host, compiling `wall_clock` and `clock_persist` directly since
//! `[lib] test = false`.
//! Both share the process-global clock statics, so they serialize on one guard.
//!
//! The policy reads the boot's reset cause from the power module, which a host never fills, so a
//! stub replaces it below.

#[path = "../src/clock/wall_clock.rs"]
#[allow(dead_code)]
mod wall_clock;

/// Stub power module returning no reset cause on the host
mod power {
    pub use mesh_core::reset::ResetCause;

    pub fn reset_cause() -> Option<ResetCause> {
        None
    }
}

#[path = "../src/clock/clock_persist.rs"]
#[allow(dead_code)]
mod clock_persist;
