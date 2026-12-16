#![no_std]
//! MeshCore cross-band bridge firmware for the LilyGo T-Lora Dual (two LR1121 transceivers)
//!
//! Board support crate connecting LilyGo T-Lora Dual peripherals to the shared engine logic.
//!
//! The cross-band bridge runs one engine across two radio transports, transmitting on both bands.

extern crate alloc;

// Force rustc to link `esp-backtrace` and `esp-println` (an unused `use ... as _` import can be omitted)
const _: fn() -> esp_backtrace::Backtrace = esp_backtrace::Backtrace::capture;
const _: esp_println::Printer = esp_println::Printer;

pub mod bridge;
pub mod extension;
pub mod identity;
pub mod led;
pub mod node_config;
pub mod radio;
pub mod tasks;

pub use esp_common::{clock, panic};
