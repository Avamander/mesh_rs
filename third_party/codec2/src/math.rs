//! Single-precision `sin_cos` replacement for `libm` and base-10 exponential helper via `libm::expf`

use core::f32::consts::{FRAC_2_PI, LN_10};

/// Sine and cosine of `x` in radians, with an absolute error below 2e-7 for magnitudes up to 1000.
///
/// `libm::sinf` and `libm::cosf` use double precision, which the ESP32-S3 emulates in software.
pub fn sin_cos(x: f32) -> (f32, f32) {
    // π/2 as a sum of three parts.
    // The first two have at most 11 significant bits, so their products with `q` are exact.
    const PIO2_1: f32 = 1.570_312_5;
    const PIO2_2: f32 = f32::from_bits(0x39fd_a000);
    const PIO2_3: f32 = 7.549_79e-8;

    let q = libm::floorf(x * FRAC_2_PI + 0.5);
    let r = x - q * PIO2_1 - q * PIO2_2 - q * PIO2_3;

    // Taylor series, whose truncation errors at π/4 are 2e-9 and 3e-8
    let r2 = r * r;
    let sin = r + r * r2 * (-1.0 / 6.0 + r2 * (1.0 / 120.0 + r2 * (-1.0 / 5040.0 + r2 * (1.0 / 362_880.0))));
    let cos = 1.0 + r2 * (-0.5 + r2 * (1.0 / 24.0 + r2 * (-1.0 / 720.0 + r2 * (1.0 / 40_320.0))));

    match q as i32 & 3 {
        0 => (sin, cos),
        1 => (cos, -sin),
        2 => (-sin, -cos),
        _ => (-cos, sin),
    }
}

/// 10 to the power of `x`
pub fn exp10(x: f32) -> f32 {
    libm::expf(LN_10 * x)
}
