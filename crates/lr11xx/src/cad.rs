//! Channel-activity-detection tuning and parameter construction.
//!
//! The LR11xx correlator's `det_peak` uses an unsigned 5.3 fixed-point ratio, with the default 50
//! encoding 6.25. Its scale differs from the SX126x detPeak.
//! The radio path applies the resulting parameters before each CAD.

use arbitrary_int::u24;

use crate::ops::{CadExit, CadParams, LoRaBandwidth, SpreadingFactor};

/// Correlator floor recommended alongside the table: low enough to detect at sensitivity, high enough not to correlate
/// on noise.
/// It is fixed, since the calibration turns the peak, and moving the floor too would shift detection and rejection
/// together rather than the threshold.
pub const DET_MIN: u8 = 10;

/// Table units per ambient-calibration step on this chip.
///
/// A step is one unit on the SX126x scale, where the base at SF8, 62.5 kHz and 8 symbols is 21.
/// This chip's base for the same configuration is 49, so two units here are about the same
/// fraction of the base as one unit on the SX126x.
const STEP_UNITS: u8 = 2;

/// Range of the programmed detection peak after the offset is added
const DET_PEAK_MIN: u8 = 40;
const DET_PEAK_MAX: u8 = 100;

const DET_PEAK: [[u8; 8]; 4] = [
    [49, 45, 45, 51, 51, 55, 59, 61],
    [56, 52, 52, 58, 58, 62, 66, 68],
    [60, 61, 64, 72, 63, 71, 73, 75],
    [65, 70, 77, 85, 78, 80, 79, 82],
];

// A 2.4 GHz width uses the row of the next narrower sub-GHz width
fn bw_index(bw: LoRaBandwidth) -> usize {
    match bw {
        LoRaBandwidth::KHz62 => 0,
        LoRaBandwidth::KHz125 | LoRaBandwidth::KHz203 => 1,
        LoRaBandwidth::KHz250 | LoRaBandwidth::KHz406 => 2,
        LoRaBandwidth::KHz500 | LoRaBandwidth::KHz812 => 3,
    }
}

// The table value is 1 lower for 4 symbols and 2 lower for 8 or 16 symbols
fn symbol_correction(symbols: u8) -> Option<u8> {
    match symbols {
        1 | 2 => Some(0),
        4 => Some(1),
        8 | 16 => Some(2),
        _ => None,
    }
}

fn sf_index(sf: SpreadingFactor) -> usize {
    match sf {
        SpreadingFactor::SF5 => 0,
        SpreadingFactor::SF6 => 1,
        SpreadingFactor::SF7 => 2,
        SpreadingFactor::SF8 => 3,
        SpreadingFactor::SF9 => 4,
        SpreadingFactor::SF10 => 5,
        SpreadingFactor::SF11 => 6,
        SpreadingFactor::SF12 => 7,
    }
}

/// The detection peak for this configuration before the offset, `None` for a symbol count other
/// than 1, 2, 4, 8 or 16.
#[must_use]
pub fn tuned_det_peak(symbols: u8, bw: LoRaBandwidth, sf: SpreadingFactor) -> Option<u8> {
    Some(DET_PEAK[bw_index(bw)][sf_index(sf)] - symbol_correction(symbols)?)
}

/// Ready-to-apply CAD parameters for this configuration.
/// `exit` selects what follows the probe: [`CadExit::Only`] for a plain detection result,
/// [`CadExit::Rx`] to receive what was detected, or [`CadExit::Lbt`] to transmit the preloaded payload only when
/// the channel is clear, which is the hardware listen-before-talk the SX-series lacks.
/// `timeout` is in 31.25 us RTC steps and bounds the follow-on RX or TX.
/// `det_peak_steps` raises the correlator's detection peak above the table value to desensitize CAD in noisy
/// environments, [`STEP_UNITS`] table units per step, up to [`DET_PEAK_MAX`].
#[must_use]
pub fn tuned_cad_params(
    symbols: u8,
    bw: LoRaBandwidth,
    sf: SpreadingFactor,
    exit: CadExit,
    timeout: u24,
    det_peak_steps: u8,
) -> Option<CadParams> {
    let det_peak = tuned_det_peak(symbols, bw, sf)?
        .saturating_add(det_peak_steps.saturating_mul(STEP_UNITS))
        .max(DET_PEAK_MIN)
        .min(DET_PEAK_MAX);
    Some(
        CadParams::builder()
            .with_symbols(symbols)
            .with_det_peak(det_peak)
            .with_det_min(DET_MIN)
            .with_cad_exit(exit)
            .with_timeout(timeout)
            .build(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Spot-checks across every row of the table and each symbol correction.
    /// The 62.5 kHz SF8 8-symbol cell is this repo's default preset.
    #[test]
    fn tuned_det_peaks() {
        let cases = [
            (8, LoRaBandwidth::KHz62, SpreadingFactor::SF8, Some(49)),
            (2, LoRaBandwidth::KHz62, SpreadingFactor::SF5, Some(49)),
            (4, LoRaBandwidth::KHz125, SpreadingFactor::SF12, Some(67)),
            (16, LoRaBandwidth::KHz250, SpreadingFactor::SF9, Some(61)),
            (2, LoRaBandwidth::KHz500, SpreadingFactor::SF11, Some(79)),
            // An unsupported symbol count returns `None`
            (3, LoRaBandwidth::KHz125, SpreadingFactor::SF8, None),
            // A 2.4 GHz width uses the row of the next narrower sub-GHz width
            (8, LoRaBandwidth::KHz203, SpreadingFactor::SF10, Some(60)),
        ];
        for (symbols, bw, sf, want) in cases {
            assert_eq!(
                tuned_det_peak(symbols, bw, sf),
                want,
                "{symbols} symbols, bw {}, sf {}",
                bw.raw_value(),
                sf.raw_value(),
            );
        }
    }

    /// The parameter builder packs the wire order the chip expects: symbols, peak, min, exit,
    /// then the 24-bit timeout.
    #[test]
    fn params_pack_in_wire_order() {
        let params = tuned_cad_params(
            8,
            LoRaBandwidth::KHz62,
            SpreadingFactor::SF8,
            CadExit::Lbt,
            u24::new(0x000123),
            0,
        )
        .unwrap();
        assert_eq!(
            params.raw_value().to_be_bytes(),
            [8, 49, DET_MIN, 0x10, 0x00, 0x01, 0x23]
        );
    }

    /// A nonzero offset raises the packed detection peak above the table value up to
    /// [`DET_PEAK_MAX`].
    #[test]
    fn det_peak_step_clamps() {
        let peak = |steps| {
            tuned_cad_params(
                8,
                LoRaBandwidth::KHz62,
                SpreadingFactor::SF8,
                CadExit::Only,
                u24::new(0),
                steps,
            )
            .unwrap()
            .raw_value()
            .to_be_bytes()[1]
        };
        // A step is defined on the SX126x's scale and this chip's base is over twice as large, so
        // a step adds two units here.
        assert_eq!(peak(0), 49, "no steps gives the table value");
        assert_eq!(peak(7), 49 + 14);
        // The calibration's own ceiling, below the clamp
        assert_eq!(peak(10), 49 + 20);
        assert_eq!(peak(255), DET_PEAK_MAX, "the scaled add clamps, never wraps");
    }
}
