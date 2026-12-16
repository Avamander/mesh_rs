//! MediaTek EPO file format for AG3335 receivers.
//!
//! A file is a sequence of 72-byte records.
//! A record has one satellite's orbit data for one six-hour window, and a set is the 32 records for one window.
//! Windows start at 00, 06, 12 and 18 UTC.
//!
//! Record layout: window start as a GPS hour (24 bits LE), SVID (1 byte, 0 in an unused record),
//! 64 bytes of vendor orbit data, checksum (XOR of the seventeen 32-bit words before it).
//! The orbit data is sent to the receiver unmodified, one record per `$PAIR471`.
//!
//! Galileo and BDS files start with a header record.
//! Its SVID byte is the file's SYSID, its first three bytes are not a GPS hour, and its payload is
//! the available-SV bitmask.
//! `EPO_EXTRA.DAT` is a BDS file followed by a Galileo file.

use crate::pair::GnssSystem;

/// Record size in bytes
pub const RECORD: usize = 72;
/// Records per set, including unused ones
pub const SET_RECORDS: usize = 32;
/// Set size in bytes
pub const SET: usize = RECORD * SET_RECORDS;
/// Hours covered by one set
pub const SET_HOURS: u32 = 6;
/// Unix time of the GPS epoch, 6 January 1980 00:00 UTC, which GPS hours count from
pub const GPS_EPOCH_UNIX: u32 = 315_964_800;

/// Iterate the whole records in `data`, skipping a trailing partial record
pub fn records(data: &[u8]) -> impl Iterator<Item = &[u8; RECORD]> {
    data.as_chunks::<RECORD>().0.iter()
}

/// Whether the record's checksum is valid
#[must_use]
pub fn checks(record: &[u8; RECORD]) -> bool {
    let mut sum = 0u32;
    for word in record[..RECORD - 4].as_chunks::<4>().0 {
        sum ^= u32::from_le_bytes(*word);
    }
    sum == u32::from_le_bytes(record[RECORD - 4..].try_into().unwrap())
}

/// The start of the record's window, in hours since the GPS epoch
#[must_use]
pub fn gps_hour(record: &[u8; RECORD]) -> u32 {
    u32::from(record[0]) | u32::from(record[1]) << 8 | u32::from(record[2]) << 16
}

/// The record's SVID byte, 0 in an unused record
#[must_use]
pub fn svid(record: &[u8; RECORD]) -> u8 {
    record[3]
}

/// Header SYSID of a Galileo file, and the `$PAIR471` SV_ID used for its ionospheric data
pub const SYSID_GALILEO: u8 = 0xFE;
/// Header SYSID of a BDS file, and the `$PAIR471` SV_ID used for its ionospheric data
pub const SYSID_BDS: u8 = 0xFF;

/// The kind of EPO file a record is from.
/// SVID 254 depends on it: BDS PRN 54 in a file without a header, and the header's SYSID in a
/// Galileo file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum EpoFile {
    /// `EPO.DAT`: GPS and GLONASS records with no header, plus any BDS sets the server merged in
    GpsGlonass,
    /// A Galileo file such as `EPO_GAL_7.DAT`, which starts with an `FE` header record
    Galileo,
    /// A BDS file such as `EPO_BDS_3.DAT`, which starts with an `FF` header record
    Beidou,
}

impl EpoFile {
    /// The system and SYSID of this kind's header record, or `None` if it has no header
    #[must_use]
    pub fn header(self) -> Option<(GnssSystem, u8)> {
        match self {
            EpoFile::GpsGlonass => None,
            EpoFile::Galileo => Some((GnssSystem::Galileo, SYSID_GALILEO)),
            EpoFile::Beidou => Some((GnssSystem::Beidou, SYSID_BDS)),
        }
    }
}

/// Whether `record` is the header record of `file`
#[must_use]
pub fn is_header(file: EpoFile, record: &[u8; RECORD]) -> bool {
    file.header().is_some_and(|(_, sysid)| svid(record) == sysid)
}

/// The system for an SVID (application note Table 5) and its `$PAIR471` SV_ID, if it has one.
/// Returns `None` for an unused or unknown SVID.
pub(crate) fn classify_svid(svid: u8) -> Option<(GnssSystem, Option<u8>)> {
    match svid {
        1..=32 => Some((GnssSystem::Gps, Some(svid))),
        65..=88 => Some((GnssSystem::Glonass, Some(svid - 64))),
        101..=136 => Some((GnssSystem::Galileo, Some(svid - 100))),
        // BDS PRN 55 to 63 are written by Flash EPO but have no `$PAIR471` SV_ID for Host EPO
        190..=198 => Some((GnssSystem::Beidou, None)),
        201..=254 => Some((GnssSystem::Beidou, Some(svid - 200))),
        _ => None,
    }
}

/// The system and `$PAIR471` SV_ID to send `record` with, or `None` if it is not sent.
/// A header record is sent with its SYSID, which `$PAIR471` uses for the system's ionospheric
/// data.
#[must_use]
pub fn satellite(file: EpoFile, record: &[u8; RECORD]) -> Option<(GnssSystem, u8)> {
    // The note's sample code also checks SVID 255 for Galileo, but the Galileo header is `FE`
    match file.header() {
        Some(header) if svid(record) == header.1 => Some(header),
        _ => classify_svid(svid(record)).and_then(|(system, sv_id)| sv_id.map(|sv_id| (system, sv_id))),
    }
}

/// The system of the header record at the start of `data`, if there is one.
/// The first record must have a valid checksum and a SYSID, and the second must be from the same
/// system, since SVID 254 is also BDS PRN 54.
#[must_use]
pub fn header(data: &[u8]) -> Option<GnssSystem> {
    let mut iter = records(data);
    let (first, next) = (iter.next()?, iter.next()?);
    let system = match svid(first) {
        SYSID_GALILEO => GnssSystem::Galileo,
        SYSID_BDS => GnssSystem::Beidou,
        _ => return None,
    };
    let next_system = classify_svid(svid(next)).map(|(system, _)| system);
    (checks(first) && next_system == Some(system)).then_some(system)
}

/// Split `data` at each header record and return the blocks with their [`EpoFile`] kind.
/// Records before the first header are one block without a header.
/// A trailing partial record is dropped.
#[must_use]
pub fn blocks(data: &[u8]) -> Blocks<'_> {
    Blocks {
        rest: &data[..data.len() / RECORD * RECORD],
    }
}

/// The iterator [`blocks`] returns
pub struct Blocks<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Blocks<'a> {
    type Item = (EpoFile, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let file = match header(self.rest) {
            Some(GnssSystem::Galileo) => EpoFile::Galileo,
            Some(GnssSystem::Beidou) => EpoFile::Beidou,
            _ => EpoFile::GpsGlonass,
        };
        // The block ends at the next header record
        let end = (RECORD..self.rest.len())
            .step_by(RECORD)
            .find(|&at| header(&self.rest[at..]).is_some())
            .unwrap_or(self.rest.len());
        let (block, rest) = self.rest.split_at(end);
        self.rest = rest;
        Some((file, block))
    }
}

/// The GPS hour at which the six-hour window containing `now_unix` starts
#[must_use]
pub fn hour_of(now_unix: u32) -> u32 {
    now_unix.saturating_sub(GPS_EPOCH_UNIX) / 3600 / SET_HOURS * SET_HOURS
}

/// The stored window to send: the one containing `now_unix`, else the newest earlier one, else
/// the oldest.
/// A time outside the file's range therefore selects the nearest window.
#[must_use]
pub fn replay_hour<I: IntoIterator<Item = u32>>(hours: I, now_unix: u32) -> Option<u32> {
    let current = hour_of(now_unix);
    let mut best_before: Option<u32> = None;
    let mut oldest: Option<u32> = None;
    for hour in hours {
        if hour <= current && best_before.is_none_or(|held| hour > held) {
            best_before = Some(hour);
        }
        if oldest.is_none_or(|held| hour < held) {
            oldest = Some(hour);
        }
    }
    best_before.or(oldest)
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;

    /// Build a record with a valid checksum and a distinct payload marker byte
    fn record(hour: u32, slot: u8, marker: u8) -> [u8; RECORD] {
        let mut out = [0u8; RECORD];
        out[0] = (hour & 0xFF) as u8;
        out[1] = (hour >> 8 & 0xFF) as u8;
        out[2] = (hour >> 16 & 0xFF) as u8;
        out[3] = slot;
        out[4] = marker;
        let mut sum = 0u32;
        for word in out[..RECORD - 4].as_chunks::<4>().0 {
            sum ^= u32::from_le_bytes(*word);
        }
        out[RECORD - 4..].copy_from_slice(&sum.to_le_bytes());
        out
    }

    /// Three sets across a day boundary, each with two satellites and one unused record
    fn fixture(hours: [u32; 3]) -> Vec<u8> {
        let mut out = Vec::new();
        for hour in hours {
            for (slot, marker) in [(7u8, 1u8), (0, 0), (23, 2)] {
                out.extend_from_slice(&record(hour, slot, marker));
            }
        }
        out
    }

    #[test]
    fn replay_hour_day_boundary() {
        // 18:00, then midnight and 06:00 of the next day
        let hours = [384_018u32, 384_024, 384_030];
        let file = fixture(hours);
        let stored = || records(&file).map(gps_hour);
        let at = |hour: u32, seconds: u32| GPS_EPOCH_UNIX + hour * 3600 + seconds;

        // 23:30 is in the 18:00 set, and 00:01 is in the next set
        assert_eq!(replay_hour(stored(), at(384_023, 1800)), Some(384_018));
        assert_eq!(replay_hour(stored(), at(384_024, 60)), Some(384_024));
        // A time after the file's range selects the newest set, and a time before it the oldest
        assert_eq!(replay_hour(stored(), at(384_048, 0)), Some(384_030));
        assert_eq!(replay_hour(stored(), at(384_000, 0)), Some(384_018));
        assert_eq!(replay_hour([], 0), None);

        // Only the selected set's used records are sent
        let picked = replay_hour(stored(), at(384_024, 60)).unwrap();
        let sendable: Vec<u8> = records(&file)
            .filter(|r| gps_hour(r) == picked && checks(r) && satellite(EpoFile::GpsGlonass, r).is_some())
            .map(svid)
            .collect();
        assert_eq!(sendable, [7, 23], "an unused record is not sent");
        assert_eq!(satellite(EpoFile::GpsGlonass, &record(0, 0, 0)), None);
    }
}
