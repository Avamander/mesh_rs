//! Integer arithmetic for distances and magnitudes.
//!
//! `u64::isqrt` refines a 512-byte lookup table.
//! A single call site keeps one copy of the table and refinement code in the image.
//! The digit-by-digit implementation requires only a few dozen instructions, which is sufficient for the small number
//! of rows redrawn at once.

/// Floor of the square root of `n`
#[must_use]
pub fn isqrt(n: u64) -> u64 {
    let mut rem = n;
    let mut root = 0u64;
    // The highest power of four at or below `n`, so the first digit lands at the right place
    let mut bit = 1u64 << (62 - (n | 1).leading_zeros() / 2 * 2);
    while bit != 0 {
        if rem >= root + bit {
            rem -= root + bit;
            root = (root >> 1) + bit;
        } else {
            root >>= 1;
        }
        bit >>= 2;
    }
    root
}

/// Return the quotient `a / b` rounded toward zero for a non-zero `b`.
/// On 32-bit targets, the compiler inlines each `i128` division as roughly 1 KB of code.
/// This out-of-line binary long division emits a single copy roughly a quarter as large.
#[inline(never)]
#[must_use]
pub fn div_i128(a: i128, b: i128) -> i128 {
    let (mut quotient, divisor) = (a.unsigned_abs(), b.unsigned_abs());
    let mut rem = 0u128;
    for _ in 0..u128::BITS {
        rem = rem << 1 | quotient >> 127;
        quotient <<= 1;
        if rem >= divisor {
            rem -= divisor;
            quotient |= 1;
        }
    }
    let quotient = quotient as i128;
    if (a < 0) == (b < 0) {
        quotient
    } else {
        quotient.wrapping_neg()
    }
}

/// Approximate distance in whole metres between two positions as `(lat, lon)` in 1e-6 degrees.
/// An equirectangular projection on an R = 6,371,000 m sphere, within ~0.5% of the great-circle distance over
/// mesh ranges and needing no f64 trig: the M4F has no double FPU, so an f64 haversine pulls in software double
/// kernels.
/// Integer throughout, scaled through decimetres so truncation loses under a metre.
#[must_use]
pub fn distance_m(a: (i32, i32), b: (i32, i32)) -> u32 {
    // Metres per 1e6 microdegrees of latitude
    const M_PER_DEG: i64 = 111_195;
    const HALF_TURN: i64 = 180_000_000;
    let cos = cos_q15((i64::from(a.0) + i64::from(b.0)) / 2);
    // The shorter way round, so positions either side of the antimeridian are close
    let mut dlon = i64::from(b.1) - i64::from(a.1);
    if dlon > HALF_TURN {
        dlon -= 2 * HALF_TURN;
    } else if dlon < -HALF_TURN {
        dlon += 2 * HALF_TURN;
    }
    // Decimetres on each axis, where a degree of longitude shrinks by cos(latitude)
    let dy = (i64::from(b.0) - i64::from(a.0)) * M_PER_DEG / 100_000;
    let dx = dlon * M_PER_DEG / 100_000 * cos / 32_768;
    let decimetres = isqrt((dx * dx + dy * dy) as u64);
    // Round the last place rather than truncate, so a 100 m gap reads 100 m, not 99 m
    ((decimetres + 5) / 10) as u32
}

/// cos(latitude) as a Q15 fraction (0..=32768) for a latitude in 1e-6 degrees.
/// Bhaskara I's rational cosine, within ~0.2% over a quarter turn and all integer.
/// Latitude is clamped to +-90 degrees, where the formula holds and cosine is non-negative.
fn cos_q15(lat_ud: i64) -> i64 {
    // |latitude| in milliradians (0..=1571): microdegrees * (pi / 180) / 1000, pi as 31416/1e4
    let x = lat_ud.abs().min(90_000_000) * 31_416 / 1_800_000_000;
    const PI_MR: i64 = 3142; // pi in milliradians
    let num = PI_MR * PI_MR - 4 * x * x;
    let den = PI_MR * PI_MR + x * x;
    (32_768 * num / den).max(0)
}
