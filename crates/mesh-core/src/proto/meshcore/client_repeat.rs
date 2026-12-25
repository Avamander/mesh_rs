//! Repeat mode of a companion node.
//!
//! A repeating companion transmits on the repeat carrier of its band instead of its preset's carrier.
//! The stored radio settings contain the preset's carrier in both modes.

/// Carriers in kHz on which stock firmware allows a companion to repeat
pub const CARRIERS_KHZ: [u32; 3] = [433_000, 869_495, 918_000];

/// Repeat carrier in kHz for a preset on `preset_khz`, or `None` for a band without one
#[must_use]
pub fn carrier_khz(preset_khz: u32) -> Option<u32> {
    let [eu433, eu868, us915] = CARRIERS_KHZ;
    match preset_khz {
        430_000..=440_000 => Some(eu433),
        863_000..=870_000 => Some(eu868),
        902_000..=928_000 => Some(us915),
        _ => None,
    }
}

/// Preset carrier to store for a client that sends `requested_khz` while the repeat mode is on or changing.
/// A client reads the carrier in use and sends it back, so the repeat carrier of `stored_khz` selects `stored_khz`.
#[must_use]
pub fn preset_khz(stored_khz: u32, requested_khz: u32) -> u32 {
    if carrier_khz(stored_khz) == Some(requested_khz) {
        stored_khz
    } else {
        requested_khz
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Switching the mode on and off restores each preset's own carrier, though presets share a repeat carrier
    #[test]
    fn preset_survives_repeat() {
        for (preset, carrier) in [
            (433_650, 433_000),
            (869_618, 869_495),
            (869_525, 869_495),
            (910_525, 918_000),
            (927_875, 918_000),
        ] {
            assert_eq!(carrier_khz(preset), Some(carrier));
            assert_eq!(carrier_khz(carrier), Some(carrier), "a repeat carrier maps to itself");
            assert_eq!(preset_khz(preset, carrier), preset);
        }
        assert_eq!(
            preset_khz(869_618, 869_525),
            869_525,
            "a new preset replaces the stored one"
        );
        assert_eq!(preset_khz(869_618, 918_000), 918_000, "another band's repeat carrier");
        assert_eq!(carrier_khz(2_425_000), None);
    }
}
