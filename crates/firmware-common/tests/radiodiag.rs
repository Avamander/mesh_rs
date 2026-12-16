//! The radio-diagnostics decoders on the host, compiling the module and its `#[cfg(test)]` tests
//! directly since `[lib] test = false`.
#[path = "../src/lora/radiodiag.rs"]
#[allow(dead_code)] // only the decoders are exercised here, not the SPI-facing source
mod radiodiag;
