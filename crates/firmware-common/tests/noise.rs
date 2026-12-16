//! The noise-floor cadence and range logic on the host, compiling the module and its
//! `#[cfg(test)]` tests directly since `[lib] test = false`.
#[path = "../src/lora/noise.rs"]
#[allow(dead_code, unused_imports)]
// Only the tracker is tested here, not the SPI-facing sources
mod noise;
