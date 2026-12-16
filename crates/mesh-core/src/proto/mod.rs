//! Protocol contract (`traits`) and native implementations.
//! Outside its tests, a `proto::<name>` subtree does not depend on the engine or on another protocol.

pub mod traits;

#[cfg(feature = "meshcore")]
pub mod meshcore;
