#![no_std]
//! MeshCore repeater firmware for the Heltec LoRa32 V2
//!
//! Board support crate connecting Heltec LoRa32 V2 peripherals to the shared engine logic

extern crate alloc;

// Force rustc to link `esp-backtrace` and `esp-println` (an unused `use ... as _` import can be omitted)
const _: fn() -> esp_backtrace::Backtrace = esp_backtrace::Backtrace::capture;
const _: esp_println::Printer = esp_println::Printer;

pub mod extension;
pub mod flash;
pub mod identity;
pub mod node_config;
pub mod radio;
pub mod repeater;
pub mod tasks;

pub use esp_common::{clock, panic};
