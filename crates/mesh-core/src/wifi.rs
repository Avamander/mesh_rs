//! 802.11 length and format rules for stored Wi-Fi network credentials, shared by credential input
//! validation and credential storage.

/// Maximum length of an SSID in bytes
pub const SSID_MAX: usize = 32;

/// Maximum length of a network secret in bytes (63-byte passphrase or 64-digit hex PSK)
pub const SECRET_MAX: usize = 64;

/// Shortest passphrase WPA2 accepts
pub const SECRET_MIN: usize = 8;

/// Returns `true` if `secret` is valid for an open or WPA2 network: empty (open), a passphrase of
/// [`SECRET_MIN`] to 63 characters, or the 64 hex digits of a raw PSK.
#[must_use]
pub fn secret_usable(secret: &[u8]) -> bool {
    match secret.len() {
        0 => true,
        SECRET_MAX => secret.iter().all(u8::is_ascii_hexdigit),
        len => (SECRET_MIN..SECRET_MAX).contains(&len),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Length boundaries and hex validation at [`SECRET_MAX`]
    #[test]
    fn secret_usable_bounds() {
        assert!(secret_usable(b""), "an open network has an empty secret");
        assert!(!secret_usable(&[b'x'; SECRET_MIN - 1]));
        assert!(secret_usable(&[b'x'; SECRET_MIN]));
        assert!(secret_usable(&[b'x'; SECRET_MAX - 1]));
        assert!(
            !secret_usable(&[b'x'; SECRET_MAX]),
            "at the key's length a passphrase is one character too long"
        );
        assert!(secret_usable(&[b'a'; SECRET_MAX]));
    }
}
