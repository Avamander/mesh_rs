//! Optional EDCA uniform adaptive contention pacing with closed-loop LBT/CRC AIMD (default off).
//!
//! Combines class-differentiated arbitration inter-frame space (`AIFS`), continuous uniform draws
//! over the contention window, pre-draw clamping for slow presets, 2-byte AIMD backoff scaling,
//! post-RX CANL jitter, and post-budget wake jitter.

use crate::{CLASS_COUNT, TxBand};

/// Hard cap matching `mesh_core::airtime::MAX_DELAY_MS`
pub const MAX_DELAY_MS: u64 = 5_000;
/// Turnaround guard (ms) for Direct relays with 2- or 3-byte hop hashes
pub const DIRECT_FAST_GUARD_MS: u64 = 40;
/// Minimum CAD-resolvable slot width (ms): covers 4-symbol CAD plus RX/TX turnaround
const MIN_SLOT_MS: u64 = 40;
/// Radio turnaround slack (ms) added to modeled CAD duration for slot scaling
const CAD_TURNAROUND_MS: u64 = 25;
/// Contention-window stretch in per-mille applied when HTB admitted a frame via borrowing (`1.5x`)
const BORROW_STRETCH_PERMILLE: u64 = 1_500;
/// Upper bound (ms) on micro-jitter applied after a rolling duty-cycle deferral clears
const POST_BUDGET_JITTER_CAP_MS: u64 = 1_500;

/// Lower bound of the closed-loop AIMD contention multiplier in per-mille (`0.6x`)
pub const ALPHA_MIN_PERMILLE: u16 = 600;
/// Initial closed-loop AIMD contention multiplier in per-mille (`1.0x`)
pub const ALPHA_DEFAULT_PERMILLE: u16 = 1_000;
/// Upper bound of the closed-loop AIMD contention multiplier in per-mille (`2.5x`)
pub const ALPHA_MAX_PERMILLE: u16 = 2_500;
/// Multiplicative increase in per-mille on `LbtDecision::Busy` (`1.35x`)
const AIMD_BUSY_MULT_PERMILLE: u32 = 1_350;
/// Multiplicative increase in per-mille on `RxOutcome::CrcDropped` (`1.25x`)
const AIMD_CRC_MULT_PERMILLE: u32 = 1_250;
/// Additive decrease in per-mille on each committed transmit (`-0.08`)
const AIMD_TX_DECAY_PERMILLE: u16 = 80;

/// Per-class `(aifs_quarters, cw_quarters)` in quarter-multiples of frame Time-on-Air
const EDCA_QUARTERS: [(u64, u64); CLASS_COUNT] = [
    (0, 2),  // dctrl
    (0, 4),  // ddata
    (1, 8),  // fint
    (2, 10), // fgrp
    (4, 14), // fadv
    (5, 16), // bulk
];

/// Closed-loop 2-byte AIMD backoff multiplier driven by LBT busy deferrals, payload CRC drops, and transmits
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct PacingLoop {
    aimd_alpha_pm: u16,
}

impl Default for PacingLoop {
    fn default() -> PacingLoop {
        PacingLoop::new()
    }
}

impl PacingLoop {
    /// Default contention multiplier in per-mille (`1.0x`)
    pub const DEFAULT: u16 = ALPHA_DEFAULT_PERMILLE;

    /// Initialize the multiplier at `1.0x` (`1000` per-mille)
    #[must_use]
    pub const fn new() -> PacingLoop {
        PacingLoop {
            aimd_alpha_pm: Self::DEFAULT,
        }
    }

    /// Raise the contention multiplier by `1.35x` after a channel-busy deferral
    pub fn on_lbt_busy(&mut self) {
        let next = (u32::from(self.aimd_alpha_pm) * AIMD_BUSY_MULT_PERMILLE) / 1_000;
        self.aimd_alpha_pm = (next as u16).max(ALPHA_MIN_PERMILLE).min(ALPHA_MAX_PERMILLE);
    }

    /// Raise the contention multiplier by `1.25x` after a payload CRC drop
    pub fn on_crc_drop(&mut self) {
        let next = (u32::from(self.aimd_alpha_pm) * AIMD_CRC_MULT_PERMILLE) / 1_000;
        self.aimd_alpha_pm = (next as u16).max(ALPHA_MIN_PERMILLE).min(ALPHA_MAX_PERMILLE);
    }

    /// Decay the contention multiplier by `-80` per-mille toward `600` after a committed transmit
    pub fn on_tx_committed(&mut self) {
        self.aimd_alpha_pm = self
            .aimd_alpha_pm
            .saturating_sub(AIMD_TX_DECAY_PERMILLE)
            .max(ALPHA_MIN_PERMILLE);
    }

    /// Current contention multiplier in per-mille (`600..=2500`)
    #[must_use]
    pub const fn alpha_pm(self) -> u16 {
        self.aimd_alpha_pm
    }

    /// Restore the default `1.0x` multiplier after a retune or pacing toggle
    pub fn reset(&mut self) {
        self.aimd_alpha_pm = ALPHA_DEFAULT_PERMILLE;
    }
}

/// CAD-resolvable slot width (ms) for a preset's modeled 4-symbol CAD duration
#[must_use]
pub const fn slot_width_ms(cad_ms: u32) -> u64 {
    let base = (cad_ms as u64).saturating_add(CAD_TURNAROUND_MS);
    if base > MIN_SLOT_MS { base } else { MIN_SLOT_MS }
}

/// Uniform integer in `0..=max_val` scaled from 32-bit entropy without division
#[must_use]
fn uniform_inclusive(max_val: u64, rand_u32: u32) -> u64 {
    if max_val == 0 {
        return 0;
    }
    let span = max_val.saturating_add(1);
    let scaled = (u64::from(rand_u32).saturating_mul(span)) >> 32;
    scaled.min(max_val)
}

/// Compute adaptive contention delay (ms) for an outbound frame when `QosFlags::PACING` is active.
///
/// `alpha_permille` is the closed-loop multiplier from [`PacingLoop::alpha_pm`] (`600..=2500`).
/// `cad_ms` is the preset's modeled 4-symbol CAD duration in milliseconds.
/// `rand_u32` supplies uniform entropy from the scheduler PRNG.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn pacing_delay_ms(
    band: TxBand,
    airtime_us: u32,
    hash_size: u8,
    borrowed: bool,
    cad_ms: u32,
    alpha_permille: u16,
    rand_u32: u32,
) -> u64 {
    let Some(class) = band.class() else {
        // Locally originated frames do not wait on relay backoff
        return 0;
    };
    let slot_ms = slot_width_ms(cad_ms);
    let toa_ms = u64::from(airtime_us) / 1_000;

    // Direct relays with 2- or 3-byte hop hashes have a single next hop, so skip random flood jitter
    if !class.is_flood_class() {
        if hash_size >= 2 {
            return DIRECT_FAST_GUARD_MS;
        }
        let jitter = uniform_inclusive(slot_ms.saturating_mul(2), rand_u32);
        return DIRECT_FAST_GUARD_MS.saturating_add(jitter).min(MAX_DELAY_MS);
    }

    let (aifs_q, cw_q) = EDCA_QUARTERS[class.index()];
    let aifs_raw = (toa_ms * aifs_q) / 4;
    let cw_base = (toa_ms * cw_q) / 4;
    let alpha_pm = u64::from(alpha_permille.max(ALPHA_MIN_PERMILLE).min(ALPHA_MAX_PERMILLE));
    let beta_pm: u64 = if borrowed { BORROW_STRETCH_PERMILLE } else { 1_000 };
    let cw_raw = ((cw_base * alpha_pm) / 1_000 * beta_pm) / 1_000;

    // Clamp AIFS and CW before drawing so slow presets keep spread below MAX_DELAY_MS
    let aifs = aifs_raw.min(MAX_DELAY_MS / 3);
    let max_cw = MAX_DELAY_MS.saturating_sub(aifs);
    let min_cw = slot_ms.saturating_mul(2).min(max_cw);
    let cw = cw_raw.max(min_cw).min(max_cw);
    let draw = uniform_inclusive(cw, rand_u32);
    aifs.saturating_add(draw).min(MAX_DELAY_MS)
}

/// Class-weighted post-RX jitter (ms) applied after a CANL passive reception completes
#[must_use]
pub fn lbt_post_rx_delay_ms(band: TxBand, cad_ms: u32, rand_u32: u32) -> u64 {
    let slot_ms = slot_width_ms(cad_ms);
    let lo = slot_ms / 2;
    let hi = match band {
        TxBand::Local | TxBand::DirectControl | TxBand::DirectData => slot_ms.saturating_mul(2),
        TxBand::FloodInteractive | TxBand::FloodGroup => slot_ms.saturating_mul(4),
        TxBand::FloodAdvert | TxBand::Bulk => slot_ms.saturating_mul(7),
    };
    let draw = uniform_inclusive(hi.saturating_sub(lo), rand_u32);
    lo.saturating_add(draw).min(MAX_DELAY_MS)
}

/// Micro-jitter (ms) applied once when a frame clears a rolling duty-cycle deferral
#[must_use]
pub fn post_budget_jitter_ms(band: TxBand, cad_ms: u32, rand_u32: u32) -> u64 {
    let slot_ms = slot_width_ms(cad_ms);
    let span = match band {
        TxBand::Local | TxBand::DirectControl | TxBand::DirectData => {
            slot_ms.saturating_mul(2).min(POST_BUDGET_JITTER_CAP_MS)
        }
        TxBand::FloodInteractive | TxBand::FloodGroup | TxBand::FloodAdvert | TxBand::Bulk => {
            slot_ms.saturating_mul(6).min(POST_BUDGET_JITTER_CAP_MS)
        }
    };
    uniform_inclusive(span, rand_u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pacing_loop_aimd_bounds_decay_and_reset() {
        assert_eq!(core::mem::size_of::<PacingLoop>(), 2);
        let mut lp = PacingLoop::new();
        assert_eq!(lp.alpha_pm(), ALPHA_DEFAULT_PERMILLE);
        lp.on_lbt_busy();
        assert_eq!(lp.alpha_pm(), 1_350);
        lp.on_crc_drop();
        assert_eq!(lp.alpha_pm(), 1_687);
        for _ in 0..8 {
            lp.on_lbt_busy();
        }
        assert_eq!(lp.alpha_pm(), ALPHA_MAX_PERMILLE);
        for _ in 0..40 {
            lp.on_tx_committed();
        }
        assert_eq!(lp.alpha_pm(), ALPHA_MIN_PERMILLE);
        lp.reset();
        assert_eq!(lp.alpha_pm(), ALPHA_DEFAULT_PERMILLE);
    }

    #[test]
    fn pacing_delay_uniform_draw_and_clamps() {
        assert_eq!(
            pacing_delay_ms(TxBand::Local, 500_000, 1, false, 16, 2_500, u32::MAX),
            0
        );
        assert_eq!(
            pacing_delay_ms(TxBand::DirectData, 500_000, 2, false, 16, 1_000, 12_345),
            DIRECT_FAST_GUARD_MS
        );
        let d1_lo = pacing_delay_ms(TxBand::DirectData, 500_000, 1, false, 16, 1_000, 0);
        let d1_hi = pacing_delay_ms(TxBand::DirectData, 500_000, 1, false, 16, 1_000, u32::MAX);
        assert_eq!(d1_lo, DIRECT_FAST_GUARD_MS);
        assert_eq!(d1_hi, DIRECT_FAST_GUARD_MS + 2 * slot_width_ms(16));

        // Slow SF12 advert (~3000 ms ToA): pre-draw clamping keeps continuous spread below MAX_DELAY_MS
        let lo = pacing_delay_ms(TxBand::FloodAdvert, 3_000_000, 2, false, 200, 2_500, 0);
        let mid = pacing_delay_ms(TxBand::FloodAdvert, 3_000_000, 2, false, 200, 2_500, u32::MAX / 2);
        let hi = pacing_delay_ms(TxBand::FloodAdvert, 3_000_000, 2, false, 200, 2_500, u32::MAX);
        assert!(lo < mid && mid < hi && hi <= MAX_DELAY_MS, "lo={lo} mid={mid} hi={hi}");

        // At roll 0, FloodInteractive AIFS is strictly below FloodAdvert AIFS
        let fint = pacing_delay_ms(TxBand::FloodInteractive, 500_000, 2, false, 16, 1_000, 0);
        let fadv = pacing_delay_ms(TxBand::FloodAdvert, 500_000, 2, false, 16, 1_000, 0);
        assert!(fint < fadv, "fint={fint} fadv={fadv}");

        // Continuous draw spans the contention window between slot multiples
        let v = pacing_delay_ms(TxBand::FloodInteractive, 460_000, 2, false, 18, 2_500, 0x1234_5678);
        assert!(v > 115 && v < 2_415, "v={v}");
    }

    #[test]
    fn lbt_post_rx_delay_scales_by_band() {
        let slot = slot_width_ms(18);
        let d_hi = lbt_post_rx_delay_ms(TxBand::DirectControl, 18, u32::MAX);
        let fi_hi = lbt_post_rx_delay_ms(TxBand::FloodInteractive, 18, u32::MAX);
        let fa_hi = lbt_post_rx_delay_ms(TxBand::FloodAdvert, 18, u32::MAX);
        assert_eq!(d_hi, slot * 2);
        assert_eq!(fi_hi, slot * 4);
        assert_eq!(fa_hi, slot * 7);
        assert_eq!(lbt_post_rx_delay_ms(TxBand::Local, 18, 0), slot / 2);
    }

    #[test]
    fn post_budget_jitter_bounded() {
        let slot = slot_width_ms(18);
        assert_eq!(post_budget_jitter_ms(TxBand::Local, 18, 0), 0);
        assert_eq!(post_budget_jitter_ms(TxBand::Local, 18, u32::MAX), slot * 2);
        assert_eq!(post_budget_jitter_ms(TxBand::FloodInteractive, 18, u32::MAX), slot * 6);
        // Slow preset CAD caps at 1500 ms
        assert_eq!(
            post_budget_jitter_ms(TxBand::FloodAdvert, 500, u32::MAX),
            POST_BUDGET_JITTER_CAP_MS
        );
    }
}
