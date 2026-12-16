//! Text formatting for MAC and IPv4 addresses in log and console output.
//!
//! Without these wrappers, defmt formats `[u8; 4]` and `[u8; 6]` as byte arrays.
//! Both `defmt::Format` and `Display` are implemented on each type, and `Debug` delegates to `Display`
//! so addresses nested inside other types format identically.

use core::fmt;

/// A 48-bit hardware address: a station's own, or the BSSID of an access point.
/// Formatted as lower-case colon-separated hex bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    /// Construct from a 6-byte slice returned by a HAL or driver.
    /// Shorter or longer slices are zero-padded or truncated rather than failing diagnostic formatting.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Mac {
        let mut addr = [0u8; 6];
        let taken = bytes.len().min(addr.len());
        addr[..taken].copy_from_slice(&bytes[..taken]);
        Mac(addr)
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            u32::from(a),
            u32::from(b),
            u32::from(c),
            u32::from(d),
            u32::from(e),
            u32::from(g)
        )
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl defmt::Format for Mac {
    fn format(&self, f: defmt::Formatter<'_>) {
        let [a, b, c, d, e, g] = self.0;
        defmt::write!(
            f,
            "{=u8:02x}:{=u8:02x}:{=u8:02x}:{=u8:02x}:{=u8:02x}:{=u8:02x}",
            a,
            b,
            c,
            d,
            e,
            g
        );
    }
}

/// An IPv4 address in dotted-quad
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ipv4(pub [u8; 4]);

impl fmt::Display for Ipv4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d] = self.0;
        write!(
            f,
            "{}.{}.{}.{}",
            u32::from(a),
            u32::from(b),
            u32::from(c),
            u32::from(d)
        )
    }
}

impl fmt::Debug for Ipv4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl defmt::Format for Ipv4 {
    fn format(&self, f: defmt::Formatter<'_>) {
        let [a, b, c, d] = self.0;
        defmt::write!(f, "{=u8}.{=u8}.{=u8}.{=u8}", a, b, c, d);
    }
}
