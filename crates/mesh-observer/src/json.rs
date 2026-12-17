//! JSON value writers for a [`fmt::Write`] sink, without allocation

use core::fmt::{self, Write};

/// Write `s` as a quoted JSON string, escaping quotes, backslashes and C0 control characters.
/// Other characters are written as raw UTF-8.
pub fn write_str<W: Write>(w: &mut W, s: &str) -> fmt::Result {
    w.write_char('"')?;
    // Characters between escapes are written in one call
    let mut start = 0;
    for (i, c) in s.char_indices() {
        let escape = match c {
            '"' => "\\\"",
            '\\' => "\\\\",
            '\n' => "\\n",
            '\r' => "\\r",
            '\t' => "\\t",
            '\u{8}' => "\\b",
            '\u{c}' => "\\f",
            // C0 characters without a short escape
            c if (c as u32) < 0x20 => {
                w.write_str(&s[start..i])?;
                write!(w, "\\u{:04x}", c as u32)?;
                start = i + c.len_utf8();
                continue;
            }
            _ => continue,
        };
        w.write_str(&s[start..i])?;
        w.write_str(escape)?;
        start = i + c.len_utf8();
    }
    w.write_str(&s[start..])?;
    w.write_char('"')
}

/// Write `bytes` as a quoted uppercase hex string
pub fn write_hex_upper<W: Write>(w: &mut W, bytes: &[u8]) -> fmt::Result {
    write_hex(w, bytes, b"0123456789ABCDEF")
}

/// Write `bytes` as a quoted lowercase hex string
pub fn write_hex_lower<W: Write>(w: &mut W, bytes: &[u8]) -> fmt::Result {
    write_hex(w, bytes, b"0123456789abcdef")
}

fn write_hex<W: Write>(w: &mut W, bytes: &[u8], digits: &[u8; 16]) -> fmt::Result {
    w.write_char('"')?;
    for &b in bytes {
        w.write_char(char::from(digits[usize::from(b >> 4)]))?;
        w.write_char(char::from(digits[usize::from(b & 0x0F)]))?;
    }
    w.write_char('"')
}

/// Convert quarter-dB to tenths of a dB, rounding half away from zero.
///
/// An odd quarter-dB value is exactly halfway between two tenths.
/// Integer arithmetic keeps floating-point formatting out of a firmware image.
fn qdb_tenths(quarter_db: i16) -> i32 {
    // Tenths are `quarter_db * 2.5`, computed as `quarter_db * 5 / 2`
    let doubled = i32::from(quarter_db) * 5;
    if doubled >= 0 {
        (doubled + 1) / 2
    } else {
        (doubled - 1) / 2
    }
}

/// Write a quarter-dB value as a quoted decimal in dB with one decimal place, the `SNR` encoding of a `packets` message
pub fn write_qdb_tenths<W: Write>(w: &mut W, quarter_db: i16) -> fmt::Result {
    w.write_char('"')?;
    write_qdb_number(w, quarter_db)?;
    w.write_char('"')
}

/// Write a quarter-dB value as a JSON number in dB with one decimal place, the `snr` encoding of a `neighbors` message
pub fn write_qdb_number<W: Write>(w: &mut W, quarter_db: i16) -> fmt::Result {
    let tenths = qdb_tenths(quarter_db);
    let sign = if tenths < 0 { "-" } else { "" };
    let abs = tenths.unsigned_abs();
    write!(w, "{sign}{}.{}", abs / 10, abs % 10)
}

/// Write a value in millionths as a JSON number with six decimal places, for positions in micro-degrees
pub fn write_micros<W: Write>(w: &mut W, millionths: i32) -> fmt::Result {
    let sign = if millionths < 0 { "-" } else { "" };
    let abs = millionths.unsigned_abs();
    write!(w, "{sign}{}.{:06}", abs / 1_000_000, abs % 1_000_000)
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

    /// Quotes, backslashes and control characters are escaped
    #[test]
    fn strings_escape_breakers() {
        let cases = [
            ("plain", "\"plain\""),
            ("say \"hi\"", "\"say \\\"hi\\\"\""),
            ("back\\slash", "\"back\\\\slash\""),
            ("line\nbreak", "\"line\\nbreak\""),
            ("tab\there", "\"tab\\there\""),
            ("bell\u{7}", "\"bell\\u0007\""),
            ("\u{8}\u{c}\r", "\"\\b\\f\\r\""),
            ("", "\"\""),
            // Non-ASCII characters are valid in JSON as raw UTF-8
            ("Tallinn ø 日", "\"Tallinn ø 日\""),
        ];
        for (input, want) in cases {
            assert_eq!(s(|w| write_str(w, input)), want, "input {input:?}");
        }
    }

    /// Halves round away from zero, and a value between -1 and 0 dB has a minus sign
    #[test]
    fn snr_one_decimal() {
        let cases = [
            (0, "0.0"),
            (50, "12.5"),
            (-20, "-5.0"),
            (-2, "-0.5"),
            (-1, "-0.3"), // -0.25 dB
            (1, "0.3"),   // 0.25 dB
            (3, "0.8"),   // 0.75 dB
            (-3, "-0.8"),
            (-81, "-20.3"),
        ];
        for (qdb, want) in cases {
            assert_eq!(
                s(|w| write_qdb_tenths(w, qdb)),
                alloc::format!("\"{want}\""),
                "quarter-dB {qdb}"
            );
        }
    }

    /// A position is an unquoted number, and a value between -1 and 0 degrees has a minus sign
    #[test]
    fn microdegrees_signed_decimal() {
        assert_eq!(s(|w| write_micros(w, 59_437_000)), "59.437000");
        assert_eq!(s(|w| write_micros(w, -24_753_600)), "-24.753600");
        assert_eq!(s(|w| write_micros(w, -1)), "-0.000001");
        assert_eq!(s(|w| write_micros(w, 0)), "0.000000");
    }
}
