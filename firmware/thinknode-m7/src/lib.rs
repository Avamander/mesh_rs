#![no_std]
//! Board support crate for the Elecrow ThinkNode M7 (ESP32-S3 + LR1110 + CH390D Ethernet).
//!
//! The board is mains-powered, screenless and headless, with one button, two LEDs and a wired
//! network link, and the USB console as the only local interface.

extern crate alloc;

use esp_hal::peripherals::PSRAM;
use esp_hal::psram::PsramMode;

// Force rustc to link `esp-backtrace` (an unused `use ... as _` import can be omitted)
const _: fn() -> esp_backtrace::Backtrace = esp_backtrace::Backtrace::capture;

pub mod board;
pub mod extension;
pub mod flash;
pub mod identity;
pub mod led;
pub mod net;
pub mod node;
pub mod node_config;
pub mod radio;
pub mod tasks;

// Shared ESP32-S3 modules re-exported from `esp_common`
pub use esp_common::clock;
pub use esp_common::panic;
pub use esp_common::reset::full_system_reset;
pub use esp_common::storage;

/// The main internal region, which holds the engine's working set, the network stack's buffers and anything containing
/// an atomic.
/// Undersizing it pushes those allocations out to PSRAM, which cannot hold atomics.
const DRAM_HEAP: usize = 160 * 1024;

/// Claim the heap. Call once, before any allocation.
///
/// PSRAM is registered last, after the two internal regions `claim_heap!` registers, so external memory only takes
/// overflow.
/// This matters beyond locality, since the S3's atomic instructions do not work against PSRAM and an `Atomic*`
/// allocated there would fault.
pub fn init_heap(psram: PSRAM<'static>) {
    esp_common::claim_heap!(main: DRAM_HEAP);

    // Octal, per Elecrow's board definition.
    // Auto-detection would try both widths, but a part that responds to the wrong probe order is set up with wrong
    // timing rather than reported absent.
    esp_common::psram::init(psram, PsramMode::OctalSpi);
}
