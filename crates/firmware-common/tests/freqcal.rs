//! The frequency-calibration math on the host, compiling the module and its `#[cfg(test)]` tests
//! directly since `[lib] test = false`.
#[path = "../src/lora/freqcal/mod.rs"]
#[allow(dead_code)] // only the math is exercised here, not the SPI-facing types
mod freqcal;
