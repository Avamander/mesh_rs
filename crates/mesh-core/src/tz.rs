//! POSIX `TZ` rules (`EET-2EEST,M3.5.0/3,M10.5.0/4`) defining a timezone's standard and daylight
//! saving offsets and its yearly transition dates.
//!
//! [`TzRule`] represents local time across the node.
//! Only the console, DHCP option 100 strings, and stored config records use the text representation.
//! Local timestamps are formatted using the offset in effect at the timestamp's own instant rather than the current
//! wall-clock offset.
//! The parser implements the IEEE Std 1003.1 `TZ` grammar along with the tzdata extensions for
//! transition times outside `00:00..24:00` and angle-bracketed numeric abbreviations.

use core::fmt;

use crate::civil::{civil_from_days, days_from_civil};

/// Maximum rule length in bytes, covering all tzdata footers and `hh:mm:ss` offsets.
/// Bounds both the parser input and the canonical text, so every [`TzRule`] formats within it.
pub const TZ_RULE_MAX: usize = 64;

const ABBREV_MIN: usize = 3;
const ABBREV_MAX: usize = 6;
/// Maximum UTC offset magnitude in seconds (±24 hours per POSIX)
const OFFSET_MAX_SECS: i32 = 24 * 3600;
/// Maximum transition time magnitude in seconds (±167 hours for tzdata rules like `M3.5.0/-1` and
/// `M4.1.6/24`).
const TIME_MAX_SECS: i32 = 167 * 3600;
/// Default transition time in seconds (02:00 local time) when omitted from a rule
const DEFAULT_TIME_SECS: i32 = 2 * 3600;
const DAY_SECS: i64 = 86_400;

/// Timezone abbreviation: three to six ASCII letters, or an angle-bracketed alphanumeric/sign
/// string used by tzdata for unnamed zones (`<+0545>`), stored without angle brackets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Abbrev {
    bytes: [u8; ABBREV_MAX],
    len: u8,
}

impl Abbrev {
    fn as_str(&self) -> &str {
        // Every byte was validated as ASCII during parsing
        core::str::from_utf8(&self.bytes[..usize::from(self.len)]).unwrap_or("")
    }

    /// Whether the abbreviation contains non-alphabetic characters and requires `<...>` quoting
    fn needs_quotes(&self) -> bool {
        !self.bytes[..usize::from(self.len)].iter().all(u8::is_ascii_alphabetic)
    }
}

/// Transition day specification in one of the three POSIX formats
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Day {
    /// `Mm.w.d`: weekday `d` (0 = Sunday) of week `w` of month `m`, where week 5 means the last
    /// occurrence.
    MonthWeek { month: u8, week: u8, weekday: u8 },
    /// `Jn`: 1-based day of the year excluding February 29, so March 1 is always day 60
    Julian1(u16),
    /// `n`: 0-based day of the year including February 29 in leap years
    Julian0(u16),
}

impl Day {
    /// Return the number of days since the Unix epoch for this transition day in `year`
    fn days_from_epoch(self, year: i32) -> i64 {
        match self {
            Day::MonthWeek { month, week, weekday } => {
                let first = days_from_civil(year, u32::from(month), 1);
                // 1970-01-01 was a Thursday (weekday 4 in Sunday-based numbering)
                let first_weekday = (first + 4).rem_euclid(7);
                let mut day = first + (i64::from(weekday) - first_weekday).rem_euclid(7) + 7 * (i64::from(week) - 1);
                if week == 5 {
                    let next_month = if month == 12 {
                        days_from_civil(year + 1, 1, 1)
                    } else {
                        days_from_civil(year, u32::from(month) + 1, 1)
                    };
                    if day >= next_month {
                        day -= 7;
                    }
                }
                day
            }
            Day::Julian1(n) => {
                let leap_skipped = i64::from(is_leap(year) && n >= 60);
                days_from_civil(year, 1, 1) + i64::from(n) - 1 + leap_skipped
            }
            Day::Julian0(n) => days_from_civil(year, 1, 1) + i64::from(n),
        }
    }
}

fn is_leap(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Transition {
    day: Day,
    /// Local wall-clock time of the transition in seconds, which may extend outside `0..86_400` in
    /// tzdata rules.
    time_secs: i32,
}

impl Transition {
    /// Compute the UTC timestamp of this transition in `year`, given the `offset_secs` in effect
    /// immediately before the transition.
    fn utc_instant(&self, year: i32, offset_secs: i32) -> i64 {
        self.day.days_from_epoch(year) * DAY_SECS + i64::from(self.time_secs) - i64::from(offset_secs)
    }
}

/// Default US daylight saving transition rules (`M3.2.0,M11.1.0`) used when a rule specifies a DST
/// abbreviation without transition dates.
const US_START: Transition = Transition {
    day: Day::MonthWeek {
        month: 3,
        week: 2,
        weekday: 0,
    },
    time_secs: DEFAULT_TIME_SECS,
};
const US_END: Transition = Transition {
    day: Day::MonthWeek {
        month: 11,
        week: 1,
        weekday: 0,
    },
    time_secs: DEFAULT_TIME_SECS,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Dst {
    abbrev: Abbrev,
    /// Offset in seconds east of UTC during daylight saving time
    offset_secs: i32,
    start: Transition,
    end: Transition,
}

/// Parsed POSIX timezone rule containing the standard offset and optional daylight saving offset
/// and transition dates.
/// Equality compares the parsed representation, and
/// [`format`](TzRule::format) writes a canonical string that round-trips through
/// [`parse`](TzRule::parse).
#[derive(Debug, Clone, Copy, Eq)]
pub struct TzRule {
    std: Abbrev,
    /// Standard-time offset in seconds east of UTC (negated from the POSIX west-positive sign)
    std_offset_secs: i32,
    dst: Option<Dst>,
}

impl PartialEq for TzRule {
    /// Out of line because each inlined copy is about 125 bytes
    #[inline(never)]
    fn eq(&self, other: &TzRule) -> bool {
        self.std == other.std && self.std_offset_secs == other.std_offset_secs && self.dst == other.dst
    }
}

/// UTC offset and daylight saving state at a specific instant
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalOffset {
    /// Offset in seconds east of UTC
    pub secs: i32,
    /// Whether daylight saving time is in effect at this instant
    pub dst: bool,
}

/// Source that configured the active timezone rule, persisted alongside the rule
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TzSource {
    /// No timezone rule has been configured (defaults to UTC)
    #[default]
    Unset,
    /// Configured manually via a preset, the fixed-offset stepper, or the console
    Manual,
    /// Configured from a DHCP timezone offer
    Network,
}

impl TzSource {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            TzSource::Unset => 0,
            TzSource::Manual => 1,
            TzSource::Network => 2,
        }
    }

    /// Decode a stored [`TzSource`] byte, mapping unknown values to [`TzSource::Unset`]
    #[must_use]
    pub const fn from_u8(byte: u8) -> TzSource {
        match byte {
            1 => TzSource::Manual,
            2 => TzSource::Network,
            _ => TzSource::Unset,
        }
    }
}

/// Component of a POSIX `TZ` string that failed to parse
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TzError {
    /// Zone abbreviation shorter than 3 characters, longer than 6 characters, or missing `>`
    Abbreviation,
    /// Missing or out-of-range `[+-]hh[:mm[:ss]]` offset following a zone abbreviation
    Offset,
    /// Missing or out-of-range `Mm.w.d`, `Jn`, or `n` transition date
    Transition,
    /// Transition time outside `-167..=167` hours or with a malformed field
    Time,
    /// Rule string longer than [`TZ_RULE_MAX`]
    Length,
    /// Unexpected trailing bytes after a complete rule
    Trailing,
}

impl TzError {
    /// Short name for the invalid rule component, used in console error messages
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            TzError::Abbreviation => "abbreviation",
            TzError::Offset => "offset",
            TzError::Transition => "transition",
            TzError::Time => "time",
            TzError::Length => "length",
            TzError::Trailing => "trailing text",
        }
    }
}

impl TzRule {
    /// Default `UTC0` rule used when no timezone is configured
    pub const UTC: TzRule = TzRule {
        std: Abbrev {
            bytes: *b"UTC\0\0\0",
            len: 3,
        },
        std_offset_secs: 0,
        dst: None,
    };

    /// Build a fixed-offset rule (`<+0545>-5:45`) for `offset_secs` east of UTC, clamping to
    /// ±24 hours. Sub-minute seconds are preserved in the offset and omitted from the abbreviation.
    #[must_use]
    pub fn fixed(offset_secs: i32) -> TzRule {
        let offset_secs = offset_secs.clamp(-OFFSET_MAX_SECS, OFFSET_MAX_SECS);
        if offset_secs == 0 {
            return TzRule::UTC;
        }
        let magnitude = offset_secs.unsigned_abs();
        let (hours, minutes) = (magnitude / 3600, magnitude % 3600 / 60);
        let mut bytes = [0u8; ABBREV_MAX];
        bytes[0] = if offset_secs < 0 { b'-' } else { b'+' };
        bytes[1] = b'0' + (hours / 10) as u8;
        bytes[2] = b'0' + (hours % 10) as u8;
        let mut len = 3;
        if minutes != 0 {
            bytes[3] = b'0' + (minutes / 10) as u8;
            bytes[4] = b'0' + (minutes % 10) as u8;
            len = 5;
        }
        TzRule {
            std: Abbrev { bytes, len },
            std_offset_secs: offset_secs,
            dst: None,
        }
    }

    /// Parse a POSIX `TZ` rule string.
    /// A DST abbreviation without an explicit offset defaults to
    /// standard time plus one hour, and a DST abbreviation without transition dates defaults to
    /// the US transition rule (`M3.2.0,M11.1.0`).
    pub fn parse(text: &[u8]) -> Result<TzRule, TzError> {
        if text.len() > TZ_RULE_MAX {
            return Err(TzError::Length);
        }
        let mut cur = Cursor { text, at: 0 };
        let std = abbrev(&mut cur)?;
        if !starts_offset(&cur) {
            return Err(TzError::Offset);
        }
        let std_offset_secs = -hms(&mut cur, OFFSET_MAX_SECS, TzError::Offset)?;
        let dst = if starts_abbrev(&cur) {
            let abbrev = abbrev(&mut cur)?;
            let offset_secs = if starts_offset(&cur) {
                -hms(&mut cur, OFFSET_MAX_SECS, TzError::Offset)?
            } else {
                std_offset_secs + 3600
            };
            let (start, end) = if cur.eat(b',') {
                let start = transition(&mut cur)?;
                if !cur.eat(b',') {
                    return Err(TzError::Transition);
                }
                (start, transition(&mut cur)?)
            } else {
                (US_START, US_END)
            };
            Some(Dst {
                abbrev,
                offset_secs,
                start,
                end,
            })
        } else {
            None
        };
        // Reject transition dates when no DST abbreviation was specified
        if cur.peek() == Some(b',') {
            return Err(TzError::Transition);
        }
        if !cur.done() {
            return Err(TzError::Trailing);
        }
        let rule = TzRule {
            std,
            std_offset_secs,
            dst,
        };
        // Canonical text can outgrow the input (`-1:1:1` widens to `-1:01:01`)
        let mut len = Measure(0);
        let _ = rule.format(&mut len);
        if len.0 > TZ_RULE_MAX {
            return Err(TzError::Length);
        }
        Ok(rule)
    }

    /// Format the rule in canonical POSIX `TZ` form: minimal offsets, the DST offset omitted when
    /// it equals standard time plus one hour, explicit transition dates, and transition times
    /// omitted when equal to `02:00`.
    /// Every sink shares one copy of the writers through `dyn Write`.
    pub fn format(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        write_abbrev(out, &self.std)?;
        write_hms(out, -self.std_offset_secs)?;
        let Some(dst) = &self.dst else {
            return Ok(());
        };
        write_abbrev(out, &dst.abbrev)?;
        if dst.offset_secs != self.std_offset_secs + 3600 {
            write_hms(out, -dst.offset_secs)?;
        }
        out.write_char(',')?;
        write_transition(out, &dst.start)?;
        out.write_char(',')?;
        write_transition(out, &dst.end)
    }

    /// Return the local offset in effect at `unix` seconds.
    /// Daylight saving time holds when the
    /// latest transition at or before `unix`, across the surrounding three years, is a start.
    /// This covers transitions that cross New Year and southern hemisphere rules alike.
    #[must_use]
    pub fn offset_at(&self, unix: i64) -> LocalOffset {
        let standard = LocalOffset {
            secs: self.std_offset_secs,
            dst: false,
        };
        let Some(dst) = &self.dst else {
            return standard;
        };
        let (year, _, _) = civil_from_days((unix + i64::from(self.std_offset_secs)).div_euclid(DAY_SECS));
        // Latest transition at or before `unix` as (instant, is_start)
        let mut latest: Option<(i64, bool)> = None;
        for y in [year - 1, year, year + 1] {
            let start = dst.start.utc_instant(y, self.std_offset_secs);
            let end = dst.end.utc_instant(y, dst.offset_secs);
            for (at, is_start) in [(start, true), (end, false)] {
                if at <= unix && latest.is_none_or(|(prev, _)| at > prev) {
                    latest = Some((at, is_start));
                }
            }
        }
        if latest.is_some_and(|(_, is_start)| is_start) {
            LocalOffset {
                secs: dst.offset_secs,
                dst: true,
            }
        } else {
            standard
        }
    }

    /// Convert a local wall-clock timestamp (`local_secs`) to UTC seconds.
    /// Between the standard and daylight candidates, this selects the one whose offset is in effect at the
    /// resulting UTC instant.
    /// During a fall-back repeated hour both candidates match and the earlier (daylight) instant is chosen.
    /// During a spring-forward skipped hour neither matches and the standard candidate is chosen,
    /// advancing one hour into daylight time.
    #[must_use]
    pub fn to_utc(&self, local_secs: i64) -> i64 {
        let standard = local_secs - i64::from(self.std_offset_secs);
        let Some(dst) = &self.dst else {
            return standard;
        };
        let daylight = local_secs - i64::from(dst.offset_secs);
        let standard_holds = self.offset_at(standard).secs == self.std_offset_secs;
        let daylight_holds = self.offset_at(daylight).secs == dst.offset_secs;
        match (standard_holds, daylight_holds) {
            (true, true) => standard.min(daylight),
            (false, true) => daylight,
            _ => standard,
        }
    }

    /// Standard-time offset in seconds east of UTC
    #[must_use]
    pub fn std_offset_secs(&self) -> i32 {
        self.std_offset_secs
    }

    #[must_use]
    pub fn has_dst(&self) -> bool {
        self.dst.is_some()
    }

    /// Return the zone abbreviation in effect at `unix` seconds, without angle brackets
    #[must_use]
    pub fn abbrev_at(&self, unix: i64) -> &str {
        match &self.dst {
            Some(dst) if self.offset_at(unix).dst => dst.abbrev.as_str(),
            _ => self.std.as_str(),
        }
    }
}

impl Default for TzRule {
    fn default() -> TzRule {
        TzRule::UTC
    }
}

impl fmt::Display for TzRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.format(f)
    }
}

/// Counts formatted bytes without storing them
struct Measure(usize);

impl fmt::Write for Measure {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0 += s.len();
        Ok(())
    }
}

/// Byte cursor over a rule string
struct Cursor<'a> {
    text: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn bump(&mut self) {
        self.at += 1;
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn done(&self) -> bool {
        self.at >= self.text.len()
    }

    /// Parse up to `max_digits` ASCII decimal digits, returning `None` if no digits follow
    fn number(&mut self, max_digits: usize) -> Option<u32> {
        let mut value = 0u32;
        let mut count = 0;
        while count < max_digits {
            let Some(digit @ b'0'..=b'9') = self.peek() else {
                break;
            };
            value = value * 10 + u32::from(digit - b'0');
            self.at += 1;
            count += 1;
        }
        (count > 0).then_some(value)
    }
}

fn starts_offset(cur: &Cursor<'_>) -> bool {
    matches!(cur.peek(), Some(b'0'..=b'9' | b'+' | b'-'))
}

fn starts_abbrev(cur: &Cursor<'_>) -> bool {
    cur.peek()
        .is_some_and(|byte| byte == b'<' || byte.is_ascii_alphabetic())
}

/// Parse an unquoted alphabetic abbreviation or an angle-bracketed alphanumeric/sign abbreviation
fn abbrev(cur: &mut Cursor<'_>) -> Result<Abbrev, TzError> {
    let quoted = cur.eat(b'<');
    let mut bytes = [0u8; ABBREV_MAX];
    let mut len = 0usize;
    while let Some(byte) = cur.peek() {
        let accepted = if quoted {
            byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'-'
        } else {
            byte.is_ascii_alphabetic()
        };
        if !accepted {
            break;
        }
        if len == ABBREV_MAX {
            return Err(TzError::Abbreviation);
        }
        bytes[len] = byte;
        len += 1;
        cur.bump();
    }
    if (quoted && !cur.eat(b'>')) || len < ABBREV_MIN {
        return Err(TzError::Abbreviation);
    }
    Ok(Abbrev { bytes, len: len as u8 })
}

/// Parse `[+-]hh[:mm[:ss]]` as signed seconds within `±max_secs`, returning `error` on failure
fn hms(cur: &mut Cursor<'_>, max_secs: i32, error: TzError) -> Result<i32, TzError> {
    let negative = cur.eat(b'-');
    if !negative {
        cur.eat(b'+');
    }
    let mut secs = cur.number(3).ok_or(error)? * 3600;
    if cur.eat(b':') {
        let minutes = cur.number(2).ok_or(error)?;
        if minutes > 59 {
            return Err(error);
        }
        secs += minutes * 60;
        if cur.eat(b':') {
            let seconds = cur.number(2).ok_or(error)?;
            if seconds > 59 {
                return Err(error);
            }
            secs += seconds;
        }
    }
    let secs = i32::try_from(secs).map_err(|_| error)?;
    if secs > max_secs {
        return Err(error);
    }
    Ok(if negative { -secs } else { secs })
}

fn transition(cur: &mut Cursor<'_>) -> Result<Transition, TzError> {
    let day = match cur.peek() {
        Some(b'M') => {
            cur.bump();
            let month = cur.number(2).ok_or(TzError::Transition)?;
            if !cur.eat(b'.') {
                return Err(TzError::Transition);
            }
            let week = cur.number(1).ok_or(TzError::Transition)?;
            if !cur.eat(b'.') {
                return Err(TzError::Transition);
            }
            let weekday = cur.number(1).ok_or(TzError::Transition)?;
            if !(1..=12).contains(&month) || !(1..=5).contains(&week) || weekday > 6 {
                return Err(TzError::Transition);
            }
            Day::MonthWeek {
                month: month as u8,
                week: week as u8,
                weekday: weekday as u8,
            }
        }
        Some(b'J') => {
            cur.bump();
            let n = cur.number(3).ok_or(TzError::Transition)?;
            if !(1..=365).contains(&n) {
                return Err(TzError::Transition);
            }
            Day::Julian1(n as u16)
        }
        Some(b'0'..=b'9') => {
            let n = cur.number(3).ok_or(TzError::Transition)?;
            if n > 365 {
                return Err(TzError::Transition);
            }
            Day::Julian0(n as u16)
        }
        _ => return Err(TzError::Transition),
    };
    let time_secs = if cur.eat(b'/') {
        hms(cur, TIME_MAX_SECS, TzError::Time)?
    } else {
        DEFAULT_TIME_SECS
    };
    Ok(Transition { day, time_secs })
}

fn write_abbrev(out: &mut dyn fmt::Write, abbrev: &Abbrev) -> fmt::Result {
    if abbrev.needs_quotes() {
        write!(out, "<{}>", abbrev.as_str())
    } else {
        out.write_str(abbrev.as_str())
    }
}

/// Format signed seconds as `[-]h[:mm[:ss]]`, omitting trailing zero minutes and seconds
fn write_hms(out: &mut dyn fmt::Write, secs: i32) -> fmt::Result {
    if secs < 0 {
        out.write_char('-')?;
    }
    let magnitude = secs.unsigned_abs();
    let (hours, minutes, seconds) = (magnitude / 3600, magnitude % 3600 / 60, magnitude % 60);
    write!(out, "{hours}")?;
    if minutes != 0 || seconds != 0 {
        write!(out, ":{minutes:02}")?;
    }
    if seconds != 0 {
        write!(out, ":{seconds:02}")?;
    }
    Ok(())
}

fn write_transition(out: &mut dyn fmt::Write, transition: &Transition) -> fmt::Result {
    match transition.day {
        Day::MonthWeek { month, week, weekday } => write!(
            out,
            "M{}.{}.{}",
            u32::from(month),
            u32::from(week),
            u32::from(weekday)
        )?,
        Day::Julian1(n) => write!(out, "J{}", u32::from(n))?,
        Day::Julian0(n) => write!(out, "{}", u32::from(n))?,
    }
    if transition.time_secs != DEFAULT_TIME_SECS {
        out.write_char('/')?;
        write_hms(out, transition.time_secs)?;
    }
    Ok(())
}
