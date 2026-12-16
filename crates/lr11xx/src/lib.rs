#![no_std]
#![doc = include_str!("../README.md")]
// Lints the vendored upstream sources trip, left as-is to hold the vendoring diff minimal
#![allow(
    clippy::if_same_then_else,
    clippy::needless_question_mark,
    clippy::doc_lazy_continuation
)]

mod error;
pub use error::*;

pub mod ops;

mod device;
pub use device::*;

mod system;

mod radio;

mod lora;
pub use lora::{Config, Lr11xxRadio, RfSwitchTable, Tcxo};

pub mod cad;
