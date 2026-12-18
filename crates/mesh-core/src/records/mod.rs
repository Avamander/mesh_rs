//! Stored record schemas shared by firmware flash and the host daemon.
//! Records are CBOR with indexed fields and explicit versions for forwards and backwards compatibility.
//! The record types are separate from the in-RAM types, so changing a RAM type does not change the stored format.
//!
//! Beside the schemas are the mappings between engine state and records: the records a command or event writes, the
//! contact write gate, and the replay of stored records into a fresh engine.

use alloc::vec::Vec;

use minicbor::encode::write::Cursor;
use minicbor::{Decode, Encode};

pub use mesh_record_derive::RecordDecode;

pub mod cbor;
mod channels;
mod config;
mod contacts;
mod fold;
pub mod keys;
mod node;
mod persist;
mod replay;
// A build that names none of one file's records leaves that file's glob unused
#[allow(unused_imports)]
pub use self::{channels::*, config::*, contacts::*, fold::*, node::*, persist::*, replay::*};

/// The version every record is written with, and the only one this build reads
pub const RECORD_VERSION: u8 = 1;

/// The partition layout version, compared at mount to quarantine incompatible layout offsets.
/// A layout whose bounds differ from the base ones takes a number above this.
pub const LAYOUT_VERSION: u16 = 1;

/// Record decoding error
#[derive(Debug)]
pub enum Error {
    /// The bytes are not the record they were read as
    Cbor(minicbor::decode::Error),
    /// Written by an unknown build, rejected by the version check
    Version { found: u8, expected: u8 },
    /// The record did not fit the buffer it was being written into
    TooLong,
}

impl From<minicbor::decode::Error> for Error {
    fn from(err: minicbor::decode::Error) -> Error {
        Error::Cbor(err)
    }
}

/// A record that provides its version for compatibility checks
pub trait Record {
    /// The version this build writes and reads, [`RECORD_VERSION`] unless the record's own layout
    /// has a separate version.
    const CURRENT: u8 = RECORD_VERSION;

    fn version(&self) -> u8;
}

/// Write `record` into `into`, returning how many bytes it took
pub fn to_slice<T: Encode<()>>(record: &T, into: &mut [u8]) -> Result<usize, Error> {
    let mut cursor = Cursor::new(into);
    minicbor::encode(record, &mut cursor).map_err(|_| Error::TooLong)?;
    Ok(cursor.position())
}

/// [`to_slice`] for a config record, out of line and not generic so the store and the settings
/// fingerprint share one encoder over every [`ConfigValue`] variant.
#[inline(never)]
pub fn config_to_slice(record: &ConfigRecord, into: &mut [u8]) -> Result<usize, Error> {
    to_slice(record, into)
}

/// Reads a record, returning an error if the version is not the record's current one
pub fn from_slice<'b, T: Decode<'b, ()> + Record>(bytes: &'b [u8]) -> Result<T, Error> {
    let record: T = minicbor::decode(bytes)?;
    if record.version() != T::CURRENT {
        return Err(Error::Version {
            found: record.version(),
            expected: T::CURRENT,
        });
    }
    Ok(record)
}

/// The partition layout marker, written when the chip is formatted
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, RecordDecode)]
pub struct LayoutRecord {
    #[n(0)]
    pub version: u8,
    #[n(1)]
    pub layout: u16,
}


impl LayoutRecord {
    #[must_use]
    pub fn new() -> LayoutRecord {
        LayoutRecord {
            version: RECORD_VERSION,
            layout: LAYOUT_VERSION,
        }
    }
}

impl Default for LayoutRecord {
    fn default() -> LayoutRecord {
        LayoutRecord::new()
    }
}

impl Record for LayoutRecord {
    fn version(&self) -> u8 {
        self.version
    }
}
