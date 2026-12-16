//! Register-level polling driver for the nRF52840's CryptoCell CC310.
//!
//! The driver uses neither Nordic's binary library nor interrupts.
//! It claims the cell, enables each
//! engine's clock, polls operations to completion, and powers the cell down afterward.

#![no_std]

#[cfg(test)]
extern crate std;

pub mod aes;
pub mod algo;
mod ctl;
pub mod ed25519;
pub mod fault;
pub mod hash;
#[cfg(any(test, feature = "probes"))]
mod model;
/// P-256 for LE Secure Connections pairing, the only curve here that is not a Curve25519 one
pub mod p256;
pub mod pka;
#[cfg(feature = "trng")]
pub mod rng;

pub use ctl::Cc310;
pub use fault::Engine;
