#![no_std]
//! Board-agnostic firmware logic shared by the meshcore-rs board crates (ESP32, nRF52840, ...).
//!
//! It provides the task bodies as plain `async fn`s, among them [`engine::engine_loop`] and
//! [`radio::radio_loop`], plus flash-persisted [`identity`] and the [`BoardConfig`] a board fills
//! in.
//! Each board supplies the HAL bring-up, the concrete radio, flash and pins, and a
//! `#[embassy_executor::task]` wrapper around each loop, since the executor macro needs concrete
//! types.
//!
//! Modules are grouped by domain: [`node`] (engine, boot, identity), [`lora`] (radio loop and
//! chip support), [`store`] (flash store and records), [`companion`] (console link and vendor
//! frames), [`location`] (position), [`clock`], [`platform`] (power, battery, panic stash),
//! [`net`] and [`panel`] (status pages).
//! Each group's modules are also re-exported here, so
//! `firmware_common::flash_store` and `firmware_common::store::flash_store` name the same module.

extern crate alloc;

/// Bring-up diagnostics macro (`defmt::info!` or no-op)
#[cfg(feature = "firmware-debug")]
#[macro_export]
macro_rules! diag {
    ($($arg:tt)*) => { ::defmt::info!($($arg)*) };
}
/// Bring-up diagnostics macro (`defmt::info!` or no-op)
#[cfg(not(feature = "firmware-debug"))]
#[macro_export]
macro_rules! diag {
    ($($arg:tt)*) => {{}};
}

#[cfg(feature = "ais")]
pub mod ais;
#[cfg(feature = "beacon")]
pub mod beacon;
#[cfg(feature = "cell-time")]
pub mod cell;
pub mod clock;
pub use clock::*;
pub mod companion;
pub use companion::*;
pub mod location;
pub use location::*;
pub mod lora;
pub use lora::*;
pub mod net;
pub use net::*;
pub mod node;
pub use node::*;
pub mod panel;
// A group whose every module is compiled out re-exports nothing, so its glob is gated to match
#[cfg(feature = "status-pages")]
pub use panel::*;
pub mod platform;
pub use platform::*;
pub mod store;
pub use store::*;

mod channels;
pub use channels::*;

pub use config::{BoardConfig, DEVELOPMENT_PSK, PathHashSize, parse_build_epoch, parse_u32_env};
pub use fanout::{CompanionSinks, UiSender};
pub use freqcal::{FreqCal, FreqErrorSource, NoFreqError, Sx1276Fei};
pub use radiodiag::{DiagCadence, DiagDue, RadioInterest, radio_interest, set_radio_interest};
pub use transport::TRANSPORTS;
