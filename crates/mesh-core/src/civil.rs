//! Proleptic-Gregorian calendar arithmetic: Unix days to a civil date and back.
//!
//! Howard Hinnant's `days_from_civil`/`civil_from_days` (<https://howardhinnant.github.io/date_algorithms.html>, public
//! domain), which are exact for any year representable in `i64` and branch-free enough to run on a Cortex-M.

/// Days since the Unix epoch (1970-01-01) for a civil date.
/// `m`/`d` are taken as given, with no validation.
#[must_use]
pub fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y = i64::from(y) - i64::from(m <= 2);
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = (y - era * 400) as u64; // [0, 399]
    let mp = (m + 9) % 12; // [0, 11]: Mar=0 .. Feb=11
    let doy = (153 * mp + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + u64::from(doy); // [0, 146096]
    era * 146_097 + doe as i64 - 719_468
}

/// The inverse of [`days_from_civil`]: the civil date `days` days after the Unix epoch, as
/// `(year, month, day)`.
#[must_use]
pub fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]: Mar=0 .. Feb=11
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32; // [1, 12]
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m, d)
}

/// A Unix instant split into UTC calendar fields: `(year, month, day, hour, minute, second)`.
///
/// Negative seconds (a clock set before 1970) floor rather than truncate, so the time of day is
/// in `0..86_400` either side of the epoch.
#[must_use]
pub fn utc_fields_from_unix(unix_secs: i64) -> (i32, u32, u32, u32, u32, u32) {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = (secs_of_day / 3600) as u32;
    let minute = ((secs_of_day % 3600) / 60) as u32;
    let second = (secs_of_day % 60) as u32;
    (year, month, day, hour, minute, second)
}

/// Three-letter English weekday of a day count since the Unix epoch, which began on a Thursday
#[must_use]
pub fn weekday_abbr(days: i64) -> &'static str {
    match days.rem_euclid(7) {
        0 => "Thu",
        1 => "Fri",
        2 => "Sat",
        3 => "Sun",
        4 => "Mon",
        5 => "Tue",
        _ => "Wed",
    }
}

/// Three-letter English name of month `m` in `1..=12`
#[must_use]
pub fn month_abbr(m: u32) -> &'static str {
    match m {
        1 => "Jan",
        2 => "Feb",
        3 => "Mar",
        4 => "Apr",
        5 => "May",
        6 => "Jun",
        7 => "Jul",
        8 => "Aug",
        9 => "Sep",
        10 => "Oct",
        11 => "Nov",
        _ => "Dec",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two directions have to agree across era boundaries and either side of the epoch, since
    /// one converts a stored date to a stamp and the other renders that stamp back.
    #[test]
    fn days_roundtrip() {
        for days in [-719_162_i64, -1, 0, 1, 18_262, 47_482, 65_000] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days, "y={y} m={m} d={d}");
        }
    }

    /// Leap days map to the correct date: 2000 is a leap year (the /400 rule), 1900 is not (the /100
    /// rule), and both are inside the range a node's clock can hold.
    #[test]
    fn leap_rules() {
        let cases = [
            (2000, 2, 29), // divisible by 400: a leap day
            (2024, 2, 29), // divisible by 4
            (1900, 3, 1),  // divisible by 100, not 400: no Feb 29 to land on
            (2026, 12, 31),
            (1970, 1, 1),
        ];
        for (y, m, d) in cases {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m, d));
        }
        assert_eq!(days_from_civil(1970, 1, 1), 0, "the epoch is day zero");
    }

    /// A clock set before 1970 must not roll the time of day backwards into the previous date:
    /// truncating division would put 1969-12-31T23:59:00 on the 1970-01-01 side.
    #[test]
    fn utc_fields_floor_below_epoch() {
        assert_eq!(utc_fields_from_unix(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(utc_fields_from_unix(-60), (1969, 12, 31, 23, 59, 0));
        assert_eq!(utc_fields_from_unix(1_767_323_045), (2026, 1, 2, 3, 4, 5));
    }
}
