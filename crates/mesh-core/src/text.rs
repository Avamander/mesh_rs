//! Boundary-safe truncation for the wire's fixed-width text fields, and the shared decimal parser

/// Parse a decimal `u32` with an optional leading `+`, out of line so every caller shares one copy
#[must_use]
#[inline(never)]
pub fn parse_u32(s: &str) -> Option<u32> {
    s.parse().ok()
}

/// Parse a decimal `u8` with an optional leading `+` through [`parse_u32`]
#[must_use]
pub fn parse_u8(s: &str) -> Option<u8> {
    parse_u32(s).and_then(|v| u8::try_from(v).ok())
}

/// Truncate `bytes` to at most `max_len`, never splitting a UTF-8 codepoint.
///
/// A wire text field (node name, scope name) is a fixed-width byte buffer, so an over-long name is
/// clamped to fit.
/// Cutting on a byte boundary can fall inside a multi-byte codepoint, leaving a
/// trailing fragment that renders as a replacement character.
/// Cut on the codepoint boundary at or below `max_len` instead, dropping the whole character.
///
/// Because wire fields are raw bytes rather than validated UTF-8, non-UTF-8 input is cut at
/// `max_len`.
#[must_use]
pub fn truncate_utf8(bytes: &[u8], max_len: usize) -> &[u8] {
    if bytes.len() <= max_len {
        return bytes;
    }
    // A codepoint boundary is any byte that is not a continuation byte (0b10xx_xxxx).
    // `bytes[max_len]` is the first byte dropped, so the cut is a boundary exactly when it is not a
    // continuation byte.
    // A UTF-8 sequence spans at most 4 bytes, so a boundary lies at most 3 steps back.
    let boundary = (max_len.saturating_sub(3)..=max_len)
        .rev()
        .find(|&i| bytes[i] & 0xC0 != 0x80)
        .unwrap_or(max_len);
    &bytes[..boundary]
}

#[cfg(test)]
mod tests {
    use super::truncate_utf8;

    // ASCII cuts exactly at the limit and a zero limit yields nothing, while cutting inside a
    // multi-byte codepoint drops the whole character rather than leaving a fragment.
    #[test]
    fn codepoint_dropped_whole() {
        assert_eq!(truncate_utf8(b"abcdef", 3), b"abc");
        assert_eq!(truncate_utf8(b"abc", 0), b"");

        // "aé" is 3 bytes: 'a', then 0xC3 0xA9
        let s = "aé".as_bytes();
        assert_eq!(s.len(), 3);
        assert_eq!(truncate_utf8(s, 2), b"a", "cut inside 'é' drops it");
        assert_eq!(truncate_utf8(s, 3), s, "a fitting name is untouched");

        // "€" is 3 bytes, "😀" is 4: cutting anywhere inside either drops it entirely
        let euro = "a€".as_bytes();
        for max in 1..=3 {
            assert_eq!(truncate_utf8(euro, max), b"a", "cut at {max} inside '€'");
        }
        let emoji = "a😀".as_bytes();
        for max in 1..=4 {
            assert_eq!(truncate_utf8(emoji, max), b"a", "cut at {max} inside emoji");
        }
        assert_eq!(truncate_utf8(emoji, 5), emoji);
    }

    // Every truncation of a valid UTF-8 string is valid UTF-8, at every limit
    #[test]
    fn truncation_stays_valid() {
        let s = "aé€😀z";
        for max in 0..=s.len() + 2 {
            let cut = truncate_utf8(s.as_bytes(), max);
            assert!(core::str::from_utf8(cut).is_ok(), "cut at {max} is not valid UTF-8");
            assert!(cut.len() <= max.min(s.len()), "cut at {max} exceeds it");
        }
    }

    // Bytes that are not UTF-8 have no boundary to find, so the limit itself is the cut
    #[test]
    fn non_utf8_cut_at_limit() {
        let garbage = [0x80u8, 0x80, 0x80, 0x80, 0x80, 0x80];
        assert_eq!(truncate_utf8(&garbage, 4), &garbage[..4]);
    }
}
