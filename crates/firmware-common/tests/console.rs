//! The console grammar on the host: the line accumulator and what each line parses to, compiled
//! directly since `[lib] test = false`.
//! It runs only without `net`, which depends on record types not included in this test target.
//! The `wifi` grammar is tested in `netcfg`.
#![cfg(not(feature = "net"))]

extern crate alloc;

// Credential names used by the `login` commands
#[cfg(feature = "login")]
pub use firmware_common::login;

#[path = "../src/companion/console.rs"]
// The command set is wider than any one board dispatches, so most variants are unused here
#[allow(dead_code)]
mod console;
