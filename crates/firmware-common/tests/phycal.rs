//! The PHY calibration record's codec over a mock flash on the host, compiling the module and its
//! `#[cfg(test)]` tests directly since `[lib] test = false`.
#[path = "../src/lora/phycal.rs"]
#[allow(dead_code)] // the board-facing entry points are exercised by the module's own tests
mod phycal;
