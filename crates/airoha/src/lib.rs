#![no_std]
//! Codec for the `$PAIR` command set of Airoha AG33xx GNSS receivers.
//!
//! The navigation stream is plain NMEA, and control commands are `$PAIR` sentences on the same
//! stream.
//! The receiver answers each command with a `$PAIR001` acknowledgement that contains the command
//! number, so a reply can be matched to its command.
//! Flash EPO data uses its own binary framing on the same port.

pub mod binary;
pub mod epo;
pub mod pair;

pub use nmea::Error;
