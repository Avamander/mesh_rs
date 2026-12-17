//! Timestamp encodings of the feed.
//!
//! The `timestamp` field is UTC with six sub-second digits and an explicit `+00:00` offset, the format of Python's
//! `datetime.isoformat(timespec="microseconds")`.
//! Strict parsers of that format reject a `Z` suffix.

use core::fmt::{self, Write};

use mesh_core::civil::utc_fields_from_unix;

/// UTC instant with microsecond resolution
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timestamp {
    secs: i64,
    micros: u32,
}

impl Timestamp {
    /// Timestamp from whole Unix seconds and a sub-second part.
    /// `micros` is limited to 999,999, so the sub-second field is always six digits.
    #[must_use]
    pub fn from_unix(secs: i64, micros: u32) -> Timestamp {
        Timestamp {
            secs,
            micros: micros.min(999_999),
        }
    }

    /// Timestamp from signed microseconds since the Unix epoch
    #[must_use]
    pub fn from_unix_micros(micros: i64) -> Timestamp {
        Timestamp {
            secs: micros.div_euclid(1_000_000),
            micros: micros.rem_euclid(1_000_000) as u32,
        }
    }

    /// Whole seconds since the Unix epoch, rounded down
    #[must_use]
    pub fn unix_secs(self) -> i64 {
        self.secs
    }

    /// Write `YYYY-MM-DDTHH:MM:SS.ffffff+00:00`, the `timestamp` field of every message.
    ///
    /// # Errors
    /// Returns the error of the sink.
    pub fn write_iso8601<W: Write>(self, w: &mut W) -> fmt::Result {
        let (y, mo, d, h, mi, s) = utc_fields_from_unix(self.secs);
        let us = self.micros;
        write!(w, "{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{us:06}+00:00")
    }

    /// Write `HH:MM:SS`, the `time` field of a `packets` message.
    ///
    /// # Errors
    /// Returns the error of the sink.
    pub fn write_time<W: Write>(self, w: &mut W) -> fmt::Result {
        let (_, _, _, h, mi, s) = utc_fields_from_unix(self.secs);
        write!(w, "{h:02}:{mi:02}:{s:02}")
    }

    /// Write `DD/MM/YYYY`, the `date` field of a `packets` message.
    /// The day is first, unlike in the `timestamp` field.
    ///
    /// # Errors
    /// Returns the error of the sink.
    pub fn write_date<W: Write>(self, w: &mut W) -> fmt::Result {
        let (y, mo, d, ..) = utc_fields_from_unix(self.secs);
        write!(w, "{d:02}/{mo:02}/{y:04}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    extern crate alloc;

    fn s(f: impl Fn(&mut String) -> fmt::Result) -> String {
        let mut out = String::new();
        f(&mut out).unwrap();
        out
    }

    /// Small sub-second values are padded to six digits, and values above 999,999 are clamped to 999,999
    #[test]
    fn sub_second_six_digits() {
        let t = Timestamp::from_unix(0, 7);
        assert_eq!(s(|w| t.write_iso8601(w)), "1970-01-01T00:00:00.000007+00:00");
        let clamped = Timestamp::from_unix(0, 9_999_999);
        assert_eq!(s(|w| clamped.write_iso8601(w)), "1970-01-01T00:00:00.999999+00:00");
    }

    /// Microseconds before the epoch round down to the earlier second and keep a positive fraction
    #[test]
    fn micros_split_seconds() {
        let t = Timestamp::from_unix_micros(1_767_323_045_678_901);
        assert_eq!(t.unix_secs(), 1_767_323_045);
        assert_eq!(s(|w| t.write_iso8601(w)), "2026-01-02T03:04:05.678901+00:00");

        let before = Timestamp::from_unix_micros(-1);
        assert_eq!(before.unix_secs(), -1);
        assert_eq!(s(|w| before.write_iso8601(w)), "1969-12-31T23:59:59.999999+00:00");
    }
}
