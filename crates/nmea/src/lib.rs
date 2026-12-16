#![no_std]
//! NMEA 0183 fix sentences, UART stream assembly, and checksummed framing for vendor command sets.
//!
//! [`Line`] extracts complete sentences from UART chunks.
//! The `$PCAS` and `$PAIR` command sets build
//! on this framing. Fixed-point arithmetic is used throughout to avoid `f64` emulation on Cortex-M4.

use core::fmt::{self, Write};

/// Constellation or talker ID prefix for an NMEA sentence.
/// A multi-constellation fix reports `GN`,
/// while per-system sentences (GSV, and one GSA per system) use their own talker ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Talker {
    /// GPS (legacy SBAS and QZSS satellites are also reported under this talker)
    Gp,
    /// GLONASS
    Gl,
    /// Galileo
    Ga,
    /// BeiDou
    Bd,
    /// QZSS
    Gq,
    /// NavIC (IRNSS)
    Gi,
    /// A combination of systems
    Gn,
    Other,
}

impl Talker {
    fn parse(id: &str) -> Talker {
        match id {
            "GP" => Talker::Gp,
            "GL" => Talker::Gl,
            "GA" => Talker::Ga,
            // NMEA 4.10 spells BeiDou "GB", while older receivers and the CASIC spec use "BD"
            "BD" | "GB" => Talker::Bd,
            "GQ" => Talker::Gq,
            "GI" => Talker::Gi,
            "GN" => Talker::Gn,
            _ => Talker::Other,
        }
    }
}

/// Recommended minimum navigation data (`RMC`), the only parsed sentence with a date
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rmc {
    /// `A` (autonomous) or `D` (differential), and `V` marks an invalid/warning fix
    pub valid: bool,
    /// Seconds since the Unix epoch, from the date and time fields together.
    /// `None` until the receiver has decoded both off the satellites, which is not the same as having a fix.
    pub unix_secs: Option<u32>,
}

/// Fix data: position, and the satellites that produced it
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Gga {
    /// 0 means no fix. Anything else is one (1 = autonomous, 2 = differential, 6 = estimated)
    pub quality: u8,
    /// Satellites actually used in the solution, which is never more than are in view
    pub sats_used: u8,
    /// Degrees scaled by 1e6. `None` when there is no fix, since the receiver empties the field
    pub lat_e6: Option<i32>,
    pub lon_e6: Option<i32>,
    pub altitude_m: Option<i32>,
    /// Horizontal dilution of precision, scaled by 100
    pub hdop_e2: Option<u16>,
}

/// Active satellites and the dimensionality of the fix.
///
/// A multi-constellation receiver emits one *per system*, so a system with nothing in view reports
/// `fix_mode` 1 alongside a good 3D fix from another, so folding these must take the best of a
/// burst, not the last.
/// [`Gga::quality`] is the global fix state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Gsa {
    /// 1 = this system has no fix, 2 = 2D, 3 = 3D
    pub fix_mode: u8,
    pub hdop_e2: Option<u16>,
    /// The PRNs used in this system's solution, across its twelve satellite slots
    used: [u16; 12],
    used_len: u8,
    /// Raw NMEA 4.11 System ID field, see [`Gsa::system_id`]
    system_id: Option<u8>,
}

impl Gsa {
    /// The populated PRNs, without the unused trailing slots
    #[must_use]
    pub fn used(&self) -> &[u16] {
        &self.used[..self.used_len as usize]
    }

    /// The NMEA 4.11 GNSS System ID in this GSA (1 GPS, 2 GLONASS, 3 Galileo, 4 BeiDou,
    /// 5 QZSS, 6 NavIC), or `None` when the sentence omits it.
    /// The only thing that places a
    /// combined-talker (GN) GSA, so a sky view can scope its used-in-fix marks to one system.
    #[must_use]
    pub fn system_id(&self) -> Option<u8> {
        self.system_id
    }
}

/// One satellite as a GSV row reports it.
/// Elevation, azimuth and SNR are `None` for a satellite the
/// receiver lists as in view but is not yet tracking (it leaves those fields blank).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SvInView {
    pub prn: u16,
    pub elevation_deg: Option<u8>,
    pub azimuth_deg: Option<u16>,
    /// Carrier-to-noise density in dB-Hz, the receiver's signal-strength measure
    pub cno_dbhz: Option<u8>,
}

/// Satellites in view for this talker's system, one GSV sentence's worth.
/// A full sky for a system takes every sentence of its cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Gsv {
    pub msg_total: u8,
    pub msg_num: u8,
    pub in_view: u8,
    /// The up-to-four satellites in this sentence, with trailing slots left `None`
    pub sats: [Option<SvInView>; 4],
}

/// Parsed NMEA sentences with fix, date/time, and satellite visibility data
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sentence {
    Rmc(Rmc),
    Gga(Gga),
    Gsa(Gsa),
    Gsv(Gsv),
}

/// Parses one complete NMEA sentence, including checksum verification.
/// Returns `None` for malformed, corrupted, or unsupported sentences.
/// Checksum validation occurs before fields are parsed.
#[must_use]
pub fn parse(sentence: &str) -> Option<(Talker, Sentence)> {
    let body = verify(sentence)?;
    // `$GNRMC` -> talker `GN`, type `RMC`
    let (id, kind) = (body.get(..2)?, body.get(2..5)?);
    let talker = Talker::parse(id);

    // Type and checksum stripped, leaving fields numbered as the spec numbers them (field 1 is
    // the first after the sentence type).
    let field_str = body.split_once(',')?.1;
    // Counted once so GSV can bound its satellite loop to whole four-field blocks, ignoring the
    // trailing signalId NMEA 4.10+ appends.
    let field_count = field_str.split(',').count();
    let mut fields = field_str.split(',');
    let mut field = move |n: usize| -> &str {
        // Called with strictly increasing `n`, so a single forward pass serves them all
        fields.nth(n).unwrap_or("")
    };

    let parsed = match kind {
        "RMC" => {
            let time = field(0);
            let status = field(0);
            // Skip the RMC position fields (3-6), which GGA also supplies along with altitude and
            // HDOP. Read the date from RMC because GGA does not include it.
            let date = field(6);
            Sentence::Rmc(Rmc {
                valid: matches!(status, "A" | "D"),
                unix_secs: unix_secs(date, time),
            })
        }
        "GGA" => {
            let lat = (field(1), field(0));
            let lon = (field(0), field(0));
            Sentence::Gga(Gga {
                quality: parse_u8(field(0))?,
                sats_used: parse_u8(field(0)).unwrap_or(0),
                hdop_e2: scaled(field(0), 2).and_then(|v| u16::try_from(v).ok()),
                altitude_m: scaled(field(0), 0).and_then(|v| i32::try_from(v).ok()),
                lat_e6: coord_e6(lat.0, lat.1),
                lon_e6: coord_e6(lon.0, lon.1),
            })
        }
        "GSA" => {
            // Field 2, past the manual/automatic mode flag
            let fix_mode = parse_u8(field(1)).unwrap_or(0);
            // The twelve satellite slots: blanks for the ones not used in this system's solution
            let mut used = [0u16; 12];
            let mut used_len = 0usize;
            for _ in 0..12 {
                if let Some(prn) = parse_u16(field(0)) {
                    used[used_len] = prn;
                    used_len += 1;
                }
            }
            // The PDOP sits between the last slot and the HDOP
            let hdop_e2 = scaled(field(1), 2).and_then(|v| u16::try_from(v).ok());
            // The System ID trails VDOP in NMEA 4.11.
            // Older sentences end at VDOP, so `field`
            // yields "".
            let system_id = parse_u8(field(1).trim_ascii()).filter(|&id| id != 0);
            Sentence::Gsa(Gsa {
                fix_mode,
                hdop_e2,
                used,
                used_len: used_len as u8,
                system_id,
            })
        }
        "GSV" => {
            let msg_total = parse_u8(field(0)).unwrap_or(0);
            let msg_num = parse_u8(field(0)).unwrap_or(0);
            let in_view = parse_u8(field(0)).unwrap_or(0);
            let mut sats = [None; 4];
            let sv_blocks = field_count.saturating_sub(3) / 4;
            for slot in sats.iter_mut().take(sv_blocks) {
                let (prn, elevation, azimuth, cno) = (field(0), field(0), field(0), field(0));
                *slot = parse_u16(prn).map(|prn| SvInView {
                    prn,
                    elevation_deg: parse_u8(elevation),
                    azimuth_deg: parse_u16(azimuth),
                    cno_dbhz: parse_u8(cno),
                });
            }
            Sentence::Gsv(Gsv {
                msg_total,
                msg_num,
                in_view,
                sats,
            })
        }
        _ => return None,
    };
    Some((talker, parsed))
}

/// Line assembler: takes UART bytes in and returns whole sentences
pub struct Line {
    buf: [u8; Line::MAX],
    n: usize,
    /// True while parsing bytes after a `$`
    in_sentence: bool,
}

impl Line {
    /// Maximum NMEA sentence length in bytes emitted by a receiver, with margin
    const MAX: usize = 128;

    #[must_use]
    pub fn new() -> Line {
        Line {
            buf: [0; Line::MAX],
            n: 0,
            in_sentence: false,
        }
    }

    /// Feed one byte, calling `on_line` with each complete sentence
    pub fn push(&mut self, byte: u8, mut on_line: impl FnMut(&str)) {
        match byte {
            b'$' => {
                self.buf[0] = byte;
                self.n = 1;
                self.in_sentence = true;
            }
            b'\r' | b'\n' if self.in_sentence => {
                if let Ok(s) = core::str::from_utf8(&self.buf[..self.n]) {
                    on_line(s);
                }
                self.n = 0;
                self.in_sentence = false;
            }
            _ if self.in_sentence => {
                if self.n < Line::MAX {
                    self.buf[self.n] = byte;
                    self.n += 1;
                } else {
                    // Drop overlong lines to avoid wedging
                    self.n = 0;
                    self.in_sentence = false;
                }
            }
            _ => {}
        }
    }
}

impl Default for Line {
    fn default() -> Line {
        Line::new()
    }
}

/// Degrees scaled by 1e6, rendered for a log line.
/// A separate type avoids the obvious `{}.{:06}` of
/// `deg / 1_000_000` and `(deg % 1_000_000).abs()`, which loses the sign between -1 and 0 degrees:
/// integer division truncates toward zero, so -0.5 deg would print as `0.500000`.
pub struct DegE6(pub i32);

impl fmt::Display for DegE6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let deg = self.0;
        // Sign is written explicitly, so a zero whole-degree part still has it
        if deg.is_negative() {
            f.write_str("-")?;
        }
        let magnitude = deg.unsigned_abs();
        write!(f, "{}.{:06}", magnitude / 1_000_000, magnitude % 1_000_000)
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for DegE6 {
    fn format(&self, f: defmt::Formatter<'_>) {
        let sign = if self.0.is_negative() { "-" } else { "" };
        let magnitude = self.0.unsigned_abs();
        defmt::write!(
            f,
            "{=str}{=u32}.{=u32:06}",
            sign,
            magnitude / 1_000_000,
            magnitude % 1_000_000
        );
    }
}

/// The NMEA checksum: an XOR of everything between the `$` and the `*`, exclusive
#[must_use]
pub fn checksum(body: &[u8]) -> u8 {
    body.iter().fold(0, |sum, &b| sum ^ b)
}

/// The sentence body between `$` and `*`, once its checksum agrees
#[must_use]
pub fn verify(sentence: &str) -> Option<&str> {
    let body = sentence.strip_prefix('$')?;
    let (body, sum) = body.split_once('*')?;
    let stated = u8::from_str_radix(sum.get(..2)?, 16).ok()?;
    (checksum(body.as_bytes()) == stated).then_some(body)
}

/// Assemble a binary frame into `out`: a fixed `sync` preamble, the `header` naming the message,
/// the `payload`, then the checksum.
/// `header` fills the `header_len` bytes between the preamble and
/// the payload, and `checksum` fills the `checksum_len` bytes after it, each writing its slice
/// whole.
/// `None` when `out` cannot hold the frame, the only way this fails.
/// The binary vendor codecs order their header fields and size their checksum differently,
/// so the caller supplies both.
#[must_use]
pub fn frame(
    sync: &[u8],
    header_len: usize,
    payload: &[u8],
    checksum_len: usize,
    out: &mut [u8],
    header: impl FnOnce(&mut [u8]),
    checksum: impl FnOnce(&mut [u8]),
) -> Option<usize> {
    let total = sync.len() + header_len + payload.len() + checksum_len;
    if out.len() < total {
        return None;
    }
    let (preamble, rest) = out.split_at_mut(sync.len());
    preamble.copy_from_slice(sync);
    let (head, rest) = rest.split_at_mut(header_len);
    header(head);
    let (body, tail) = rest.split_at_mut(payload.len());
    body.copy_from_slice(payload);
    checksum(&mut tail[..checksum_len]);
    Some(total)
}

/// Error returned by a binary GNSS codec when it cannot build a frame.
/// `BadLength` is the CASIC
/// framing rule that a payload is a whole number of 4-byte words, so only that codec raises it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Error {
    BadLength,
    BufferTooSmall,
    /// The command has no field for the requested content
    Unsupported,
}

/// A receiver's accept or reject of one configuration message, naming the message it answers
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ack {
    /// The class and id being acknowledged
    pub class: u8,
    pub id: u8,
    /// Whether the receiver accepted it
    pub accepted: bool,
}

/// Approximate receiver position for assistance injection
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CoarsePosition {
    pub lat_deg: f64,
    pub lon_deg: f64,
    pub alt_m: f64,
    /// One-sigma uncertainty in metres.
    /// Too small is worse than no position at all, since the
    /// receiver then weights a wrong hint as accurate.
    pub accuracy_m: f32,
}

/// Builds `$<body>*<checksum><CR><LF>` into `out`, returning bytes written, or `None` when it does
/// not fit, which is the only way this fails. Vendor command sets build their sentences here.
pub fn sentence(body: fmt::Arguments<'_>, out: &mut [u8]) -> Option<usize> {
    if out.is_empty() {
        return None;
    }
    out[0] = b'$';
    let mut w = SliceWriter {
        buf: &mut out[1..],
        n: 0,
    };
    w.write_fmt(body).ok()?;
    let body_len = w.n;
    let ck = checksum(&out[1..1 + body_len]);

    let tail = 1 + body_len;
    if out.len() < tail + 5 {
        return None;
    }
    out[tail] = b'*';
    out[tail + 1] = hex_upper(ck >> 4);
    out[tail + 2] = hex_upper(ck & 0x0F);
    out[tail + 3] = b'\r';
    out[tail + 4] = b'\n';
    Some(tail + 5)
}

/// Writes into a fixed slice, reporting an overrun rather than truncating
struct SliceWriter<'a> {
    buf: &'a mut [u8],
    n: usize,
}

impl Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if self.n + bytes.len() > self.buf.len() {
            return Err(fmt::Error);
        }
        self.buf[self.n..self.n + bytes.len()].copy_from_slice(bytes);
        self.n += bytes.len();
        Ok(())
    }
}

fn hex_upper(nibble: u8) -> u8 {
    match nibble {
        0..=9 => b'0' + nibble,
        _ => b'A' + (nibble - 10),
    }
}

/// A `ddmm.mmmmm` coordinate as degrees scaled by 1e6: the degrees are the two digits before the
/// minutes, unlike a plain decimal value.
fn coord_e6(value: &str, hemisphere: &str) -> Option<i32> {
    // The receiver empties this field rather than zeroing it when it has no fix, and zero is a
    // real place, so empty must never read as one.
    if value.is_empty() {
        return None;
    }
    let point = value.find('.').unwrap_or(value.len());
    let split = point.checked_sub(2)?;
    let degrees = parse_u32(value.get(..split)?)?;

    // Minutes scaled by 1e5, matching the receiver's reported precision: 1e-6 degrees is
    // minutes_e5 / 6.
    let minutes_e5 = u32::try_from(scaled(value.get(split..)?, 5)?).ok()?;
    if degrees > 180 || minutes_e5 >= 60 * 100_000 {
        return None;
    }
    let deg_e6 = i32::try_from(degrees * 1_000_000 + (minutes_e5 + 3) / 6).ok()?;

    match hemisphere {
        "N" | "E" => Some(deg_e6),
        "S" | "W" => Some(-deg_e6),
        _ => None,
    }
}

/// Parse a decimal `u32` with an optional leading `+`, out of line so every caller shares one copy
#[inline(never)]
fn parse_u32(s: &str) -> Option<u32> {
    s.parse().ok()
}

/// Parse a decimal `u16` with an optional leading `+` through [`parse_u32`]
fn parse_u16(s: &str) -> Option<u16> {
    parse_u32(s).and_then(|v| u16::try_from(v).ok())
}

/// Parse a decimal `u8` with an optional leading `+` through [`parse_u32`]
fn parse_u8(s: &str) -> Option<u8> {
    parse_u32(s).and_then(|v| u8::try_from(v).ok())
}

/// A decimal string as an integer scaled by `10^decimals`, rounding the digits that do not fit
fn scaled(s: &str, decimals: u32) -> Option<i64> {
    let (negative, digits) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    if digits.is_empty() {
        return None;
    }
    let (int_part, frac_part) = match digits.split_once('.') {
        // A decimal point needs a digit on each side, so ".5" and "5." are not numbers
        Some((int, frac)) if int.is_empty() || frac.is_empty() => return None,
        Some(parts) => parts,
        None => (digits, ""),
    };

    let units: i64 = int_part.parse().ok()?;

    // Fraction accumulated separately, then added once: folding it into an already-scaled running
    // total would scale the integer part twice.
    let mut fraction: i64 = 0;
    let mut kept = 0;
    let mut round_up = false;
    for c in frac_part.chars() {
        let digit = i64::from(c.to_digit(10)?);
        if kept < decimals {
            fraction = fraction * 10 + digit;
            kept += 1;
        } else {
            // Only the first dropped digit determines the rounding, and the rest cannot change it
            round_up = digit >= 5;
            break;
        }
    }
    for _ in kept..decimals {
        fraction *= 10;
    }

    let value = units
        .checked_mul(10i64.checked_pow(decimals)?)?
        .checked_add(fraction)?
        .checked_add(i64::from(round_up))?;
    Some(if negative { -value } else { value })
}

/// `ddmmyy` and `hhmmss.sss` as Unix seconds. Requires both fields populated
fn unix_secs(date: &str, time: &str) -> Option<u32> {
    let two = |s: &str, at: usize| -> Option<u32> { parse_u32(s.get(at..at + 2)?) };
    let (day, month, year) = (two(date, 0)?, two(date, 2)?, two(date, 4)?);
    let (hour, minute, second) = (two(time, 0)?, two(time, 2)?, two(time, 4)?);

    // Two-digit years belong to the 2000s: a receiver reporting 19xx is faulting, not dating
    let year = 2000 + i32::try_from(year).ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // A leap second really can be reported as :60
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    let days = days_from_civil(year, month, day);
    let secs = days.checked_mul(86_400)? + i64::from(hour * 3600 + minute * 60 + second);
    u32::try_from(secs).ok()
}

/// Days between the Unix epoch and a civil date, by Howard Hinnant's `days_from_civil`
/// (<https://howardhinnant.github.io/date_algorithms.html>, public domain), used by vendor codecs
/// to seed a receiver's clock.
#[must_use]
pub fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    // March-based years put the leap day at the end of the year, where it perturbs nothing
    let year = i64::from(year) - i64::from(month <= 2);
    let era = (if year >= 0 { year } else { year - 399 }) / 400;
    let yoe = (year - era * 400) as u64; // [0, 399]
    let doy = (153 * u64::from(if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + u64::from(day) - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe as i64 - 719_468
}

/// The civil date `days` days after the Unix epoch, as `(year, month, day)`, the inverse of
/// [`days_from_civil`] and from the same source.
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

#[cfg(test)]
mod tests;
