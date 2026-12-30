#![no_std]
//! nRF52840 chip-level support shared by nRF52 boards.
//!
//! Board crates supply schematic-dependent parameters and the peripherals required by each enabled
//! feature.
//! This crate parallels `esp-common` and remains separate from `firmware-common`, which
//! has no HAL dependency.

extern crate alloc;

/// A board step a shared sequence awaits at a fixed point, boxed so one task body serves every board
pub type Hook = fn() -> core::pin::Pin<alloc::boxed::Box<dyn core::future::Future<Output = ()>>>;

/// Battery voltage sampling through a resistor divider and its background monitor task
pub mod battery;
pub mod boot;
/// Low-battery hold at boot, ended by the wake voltage, bus power or the wake button
#[cfg(feature = "battery-floor")]
pub mod boot_lock;
pub mod clock;
pub mod config;
pub mod entropy;
#[cfg(feature = "panic-stash")]
mod fault;
pub mod flash;
pub mod gpio_early;
pub mod hardware;
pub mod heap;
/// Storage task over internal flash, below the identity page
#[cfg(feature = "internal-store")]
pub mod internal_store;
pub mod led;
pub mod maintenance;
pub mod power_off;
/// An external QSPI NOR part, in deep power-down between sessions
#[cfg(feature = "qspi-store")]
pub mod qspi_nor;
/// Headless SX1262 repeater shared by nRF52 repeater boards
#[cfg(feature = "repeater")]
pub mod repeater;
pub mod reset;
pub mod retained;
pub mod softdevice;
/// Shared SPIM bus setup for nRF52 boards
pub mod spim;
/// Storage task over an external QSPI NOR flash chip
#[cfg(feature = "qspi-store")]
pub mod storage;
/// External power supply detection from VBUS and optional charger status lines
pub mod supply;
/// SX1262 board support over SPIM
#[cfg(feature = "sx1262")]
pub mod sx1262;
pub mod tasks;
pub mod usb;
pub mod usb_enable;
pub mod watchdog;
/// The XIAO nRF52840 module's cell divider, shared by every board built on the module
pub mod xiao_cell;
