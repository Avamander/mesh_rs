//! Optional EDCA and CAD-slotted Sift adaptive contention pacing (default off until field-tested).
//!
//! Combines class-differentiated arbitration inter-frame space (`AIFS`), CAD-resolvable discrete
//! slot spacing, pre-draw window clamping for slow presets, density scaling from ambient channel
//! utilization, and a Sift truncated-geometric slot draw (Tay, Jamieson & Balakrishnan, INFOCOM 2004).

use crate::{CLASS_COUNT, TxBand};

/// Hard cap matching `mesh_core::airtime::MAX_DELAY_MS`
pub const MAX_DELAY_MS: u64 = 5_000;
/// Turnaround guard (ms) for Direct relays with 2- or 3-byte hop hashes
pub const DIRECT_FAST_GUARD_MS: u64 = 40;
/// Minimum CAD-resolvable slot width (ms): covers 4-symbol CAD plus RX/TX turnaround
const MIN_SLOT_MS: u64 = 40;
/// Radio turnaround slack (ms) added to modeled CAD duration for slot quantization
const CAD_TURNAROUND_MS: u64 = 25;

/// Per-class `(aifs_quarters, cw_quarters)` in quarter-multiples of frame Time-on-Air
const EDCA_QUARTERS: [(u64, u64); CLASS_COUNT] = [
    (0, 2),  // dctrl
    (0, 4),  // ddata
    (1, 8),  // fint
    (2, 10), // fgrp
    (4, 14), // fadv
    (5, 16), // bulk
];

/// Truncated-geometric Sift cumulative weights (16 bins, `alpha = 0.85`, rising probability in later slots)
const SIFT_CDF_16: [u16; 16] = [
    14, 30, 49, 71, 97, 128, 164, 207, 257, 316, 386, 468, 565, 679, 813, 1000,
];

/// Compute adaptive contention delay (ms) for an outbound frame when `QosFlags::PACING` is active.
///
/// `rand_u32` supplies uniform entropy from the scheduler PRNG.
/// `cad_ms` is the preset's modeled 4-symbol CAD duration in milliseconds.
/// `chutil_permille` is the recent 60 s ambient `RX + TX` utilization (`0..=1000`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn pacing_delay_ms(
    band: TxBand,
    airtime_us: u32,
    hash_size: u8,
    borrowed: bool,
    cad_ms: u32,
    chutil_permille: u16,
    rand_u32: u32,
) -> u64 {
    let Some(class) = band.class() else {
        // Locally originated frames do not wait on relay backoff
        return 0;
    };
    let slot_ms = (u64::from(cad_ms) + CAD_TURNAROUND_MS).max(MIN_SLOT_MS);
    let toa_ms = u64::from(airtime_us) / 1000;

    // Direct relays with 2- or 3-byte hop hashes have a single next hop, so skip random flood jitter
    if !class.is_flood_class() {
        if hash_size >= 2 {
            return DIRECT_FAST_GUARD_MS;
        }
        // 1-byte hop hashes keep a narrow CAD-slotted jitter window for prefix collisions
        let slots = 3u64;
        let pick = u64::from(rand_u32) % slots;
        return (DIRECT_FAST_GUARD_MS + pick * slot_ms).min(MAX_DELAY_MS);
    }

    let (aifs_q, cw_q) = EDCA_QUARTERS[class.index()];
    let aifs_raw = (toa_ms * aifs_q) / 4;
    let cw_base = (toa_ms * cw_q) / 4;
    let alpha_pm = density_alpha_permille(chutil_permille);
    let beta_pm: u64 = if borrowed { 1500 } else { 1000 };
    let cw_raw = ((cw_base * alpha_pm) / 1000 * beta_pm) / 1000;

    // Clamp AIFS and CW before drawing so slow SF11/SF12 frames never collapse onto MAX_DELAY_MS
    let aifs = aifs_raw.min(MAX_DELAY_MS / 3);
    let cw = cw_raw.min(MAX_DELAY_MS.saturating_sub(aifs));
    let slots = (cw / slot_ms).max(2);
    let slot = sift_slot(slots, rand_u32);
    (aifs + slot * slot_ms).min(MAX_DELAY_MS)
}

/// Piecewise linear density multiplier in per-mille (`600..=2500`, i.e., `0.6x..=2.5x`)
#[must_use]
pub const fn density_alpha_permille(chutil_permille: u16) -> u64 {
    let u = chutil_permille as u64;
    if u <= 30 {
        600
    } else if u <= 100 {
        // Interpolate 600 -> 1000 across 3%..=10%
        600 + ((u - 30) * 400) / 70
    } else if u <= 250 {
        // Interpolate 1000 -> 2500 across 10%..=25%
        1000 + ((u - 100) * 1500) / 150
    } else {
        2500
    }
}

/// Draw a slot index in `0..slots` from the Sift truncated-geometric distribution
#[must_use]
fn sift_slot(slots: u64, rand_u32: u32) -> u64 {
    if slots <= 1 {
        return 0;
    }
    let roll = (rand_u32 % 1000) as u16;
    let mut bin = 15u64;
    let mut i = 0usize;
    while i < SIFT_CDF_16.len() {
        if roll < SIFT_CDF_16[i] {
            bin = i as u64;
            break;
        }
        i += 1;
    }
    ((bin * slots) / 16).min(slots - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_wide_hash_uses_fast_guard() {
        let d = pacing_delay_ms(TxBand::DirectData, 500_000, 2, false, 16, 100, 12345);
        assert_eq!(d, DIRECT_FAST_GUARD_MS);
        let d1 = pacing_delay_ms(TxBand::DirectData, 500_000, 1, false, 16, 100, 2);
        assert!(d1 > DIRECT_FAST_GUARD_MS);
    }

    #[test]
    fn aifs_orders_flood_classes_and_never_collapses_slow_sf() {
        // Slow SF12 advert (~3000 ms ToA): pre-draw clamping keeps distinct slots across entropy
        let lo = pacing_delay_ms(TxBand::FloodAdvert, 3_000_000, 2, false, 200, 200, 0);
        let hi = pacing_delay_ms(TxBand::FloodAdvert, 3_000_000, 2, false, 200, 200, 999);
        assert!(lo < hi && hi <= MAX_DELAY_MS, "lo={lo} hi={hi}");
        // At roll 0, FloodInteractive AIFS is strictly below FloodAdvert AIFS
        let fint = pacing_delay_ms(TxBand::FloodInteractive, 500_000, 2, false, 16, 100, 0);
        let fadv = pacing_delay_ms(TxBand::FloodAdvert, 500_000, 2, false, 16, 100, 0);
        assert!(fint < fadv, "fint={fint} fadv={fadv}");
    }

    #[test]
    fn density_scaling_bounds() {
        assert_eq!(density_alpha_permille(0), 600);
        assert_eq!(density_alpha_permille(100), 1000);
        assert_eq!(density_alpha_permille(250), 2500);
        assert_eq!(density_alpha_permille(900), 2500);
    }
}
