//! The `Display` adapters console lines in several files share

/// Suffix noting when a setting is not persisted across reboots
pub struct Persisted(pub bool);

impl core::fmt::Display for Persisted {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.0 {
            return Ok(());
        }
        f.write_str(" (not saved, this board has no flash storage)")
    }
}

/// Format a byte slice as UTF-8 text, or a fallback label when empty or invalid
pub struct Text<'a>(pub &'a [u8], pub &'a str);

impl core::fmt::Display for Text<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match core::str::from_utf8(self.0) {
            Ok("") | Err(_) => f.write_str(self.1),
            Ok(text) => f.write_str(text),
        }
    }
}

/// A toggle as the operator typed it
pub struct OnOff(pub bool);

impl core::fmt::Display for OnOff {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(if self.0 { "on" } else { "off" })
    }
}

/// Suffix noting when a power setting is not persisted across reboots
pub struct UntilReboot(pub bool);

impl UntilReboot {
    /// The suffix, empty when nothing was retained or the setting was persisted
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        if self.0 && !crate::power::settings_persist() {
            " (not saved, this board has no flash storage)"
        } else {
            ""
        }
    }
}

impl core::fmt::Display for UntilReboot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}
