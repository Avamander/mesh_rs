//! Estimate single-cell charge from resting open-circuit voltage.
//!
//! Each chemistry has a voltage table with a plateau through the middle of its capacity
//! and a steeper decline near empty.
//! Board-specific full and cutoff voltages define the
//! usable portion of that curve.

/// Resting voltages in millivolts for a 4.2 V lithium cobalt oxide cell.
/// Entries decrease from 100% to 0% charge in five-percentage-point steps.
pub const OCV_4V2_MV: [u16; 21] = [
    4200, 4150, 4110, 4080, 4020, 3980, 3950, 3910, 3870, 3850, 3840, 3820, 3800, 3790, 3770, 3750, 3730, 3710, 3690,
    3610, 3270,
];

/// Resting voltages in millivolts for a 4.4 V lithium cobalt oxide cell.
/// Entries decrease from 100% to 0% charge in five-percentage-point steps.
/// The table estimates about 83% charge at 4.2 V.
pub const OCV_4V4_MV: [u16; 21] = [
    4400, 4330, 4270, 4220, 4170, 4120, 4070, 4020, 3980, 3940, 3900, 3860, 3830, 3810, 3790, 3770, 3740, 3710, 3680,
    3600, 3400,
];

/// Fixed-point units per percentage point, preserving precision during rescaling
const SOC_STEP: i32 = 1_000;
const SOC_FULL: i32 = 100 * SOC_STEP;

/// Interpolate charge in thousandths of a percent between adjacent voltage-table entries.
/// Clamp voltages above the table to full charge and below it to zero.
fn soc(table: &[u16; 21], mv: i32) -> i32 {
    // Find the first table entry at or below the measured voltage
    let mut i = 0;
    while i < table.len() && mv < i32::from(table[i]) {
        i += 1;
    }
    if i == 0 {
        return SOC_FULL;
    }
    if i == table.len() {
        return 0;
    }
    let v_lo = i32::from(table[i]);
    let v_hi = i32::from(table[i - 1]);
    let pct_lo = (table.len() - 1 - i) as i32 * 5;
    pct_lo * SOC_STEP + (mv - v_lo) * (5 * SOC_STEP) / (v_hi - v_lo)
}

/// Supported cell chemistries and their resting-voltage tables
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Chemistry {
    /// Lithium cobalt oxide charged to 4.2 V
    LithiumCobaltOxide4V2 = 0,
    /// Lithium cobalt oxide charged to 4.4 V
    LithiumCobaltOxide4V4 = 1,
}

impl Chemistry {
    /// Resting-voltage table for this chemistry
    #[must_use]
    pub const fn table(self) -> &'static [u16; 21] {
        match self {
            Chemistry::LithiumCobaltOxide4V2 => &OCV_4V2_MV,
            Chemistry::LithiumCobaltOxide4V4 => &OCV_4V4_MV,
        }
    }

    /// Decode a chemistry identifier, returning `None` for unsupported values
    #[must_use]
    pub const fn from_u8(id: u8) -> Option<Chemistry> {
        match id {
            0 => Some(Chemistry::LithiumCobaltOxide4V2),
            1 => Some(Chemistry::LithiumCobaltOxide4V4),
            _ => None,
        }
    }
}

/// Cell chemistry and board-specific voltage limits for usable-charge estimation
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Curve {
    /// Chemistry used for voltage-to-charge interpolation
    pub chemistry: Chemistry,
    /// Resting voltage of a fully charged cell, in millivolts
    pub full_mv: u16,
    /// Empty voltage in millivolts, accounting for regulator dropout and cell protection cutoff
    pub empty_mv: u16,
}

impl Curve {
    /// Default 4.2 V-3.3 V usable range for boards without a more specific curve
    pub const GENERIC: Curve = Curve {
        chemistry: Chemistry::LithiumCobaltOxide4V2,
        full_mv: 4200,
        empty_mv: 3300,
    };

    /// The 4.4 V-3.4 V usable range for a lithium cobalt oxide cell charged to 4.4 V
    pub const LITHIUM_COBALT_OXIDE_4V4: Curve = Curve {
        chemistry: Chemistry::LithiumCobaltOxide4V4,
        full_mv: 4400,
        empty_mv: 3400,
    };

    /// Estimate usable charge, rescaled to 0% at `empty_mv` and 100% at `full_mv`.
    /// Clamp the result to 0..=100, returning zero if the configured range has no usable capacity.
    #[must_use]
    pub fn percent(self, mv: i32) -> u8 {
        let table = self.chemistry.table();
        let empty = soc(table, i32::from(self.empty_mv));
        let usable = soc(table, i32::from(self.full_mv)) - empty;
        if usable <= 0 {
            return 0;
        }
        let pct = ((soc(table, mv) - empty) * 100 + usable / 2) / usable;
        pct.clamp(0, 100) as u8
    }
}

/// Cell voltage limits of the low-battery hold in millivolts
#[cfg(feature = "battery-floor")]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Cell voltage under which the node does not boot without bus power
    pub floor_mv: u16,
    /// Cell voltage that ends the hold
    pub wake_mv: u16,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_clamps() {
        let c = Curve::GENERIC;
        assert_eq!(c.percent(4200), 100);
        assert_eq!(c.percent(3300), 0);
        assert_eq!(c.percent(5000), 100, "above the top clamps full");
        assert_eq!(c.percent(3000), 0, "below the floor clamps empty");
    }

    /// Interpolation across the plateau and knee, including the range above 4.2 V
    #[test]
    fn curve_interpolation() {
        for (curve, mv, want) in [
            (Curve::GENERIC, 4000, 78),
            (Curve::GENERIC, 3900, 64),
            (Curve::GENERIC, 3750, 25),
            (Curve::GENERIC, 3690, 10),
            (Curve::GENERIC, 3610, 5),
            (Curve::LITHIUM_COBALT_OXIDE_4V4, 4200, 83),
        ] {
            let p = i32::from(curve.percent(mv));
            assert!((p - want).abs() <= 2, "{mv} mV read {p}%, expected ~{want}%");
        }
    }

    /// Raising the cutoff must rescale the curve so the new empty voltage reports zero
    #[test]
    fn raised_floor_rescales() {
        let floored = Curve {
            empty_mv: 3400,
            ..Curve::GENERIC
        };
        assert_eq!(floored.percent(3400), 0, "at its own floor");
        let generic = Curve::GENERIC.percent(3400);
        assert!((1..5).contains(&generic), "3400 mV on the 3300 floor read {generic}%");
    }
}
