//! Minimal hex encoding/decoding shared across the crate and its dependents

use alloc::string::String;
use alloc::vec::Vec;

/// Lowercase hex-encode bytes
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0x0F)]));
    }
    s
}

/// Decode two hex digits (either case) per byte of `out`, returning `None` on a length mismatch or non-hex digit
#[must_use]
pub fn decode_into(hex: &[u8], out: &mut [u8]) -> Option<()> {
    if hex.len() != 2 * out.len() {
        return None;
    }
    for (byte, pair) in out.iter_mut().zip(hex.as_chunks::<2>().0) {
        let nibble = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
        *byte = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(())
}

/// Decode an even-length hex string into bytes, or `None` if empty, odd-length, or non-hex.
/// Leading and trailing ASCII whitespace is trimmed first.
#[must_use]
pub fn decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_ascii();
    if s.is_empty() || !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| (hexval(p[0]) << 4) | hexval(p[1]))
            .collect(),
    )
}

/// Value of a single hex digit. Callers must pre-validate with `is_ascii_hexdigit`
fn hexval(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::{decode, encode};
    use alloc::vec;

    #[test]
    fn decode_case_and_bounds() {
        assert_eq!(decode("dEaD"), Some(vec![0xDE, 0xAD]));
        assert_eq!(decode(" dead "), Some(vec![0xDE, 0xAD]));
        assert_eq!(decode("de.."), None);
        assert_eq!(decode("abc"), None);
        assert_eq!(decode(""), None);
    }

    #[test]
    fn encode_lowercase_padded() {
        assert_eq!(encode(&[0xDE, 0xAD]), "dead");
        assert_eq!(encode(&[0x00, 0x0F]), "000f", "each byte is two digits");
        assert_eq!(encode(&[]), "");
    }
}
