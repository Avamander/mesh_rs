//! Rational resampling of a 16 MS/s capture to the 1.92 MS/s rate of a 128-point LTE grid

use alloc::vec::Vec;
use core::f32::consts::PI;

use super::{Cplx, Samples, unpack};

/// Capture rate of the dump engine in its 16 MS/s mode
pub const CAPTURE_RATE_HZ: u32 = 16_000_000;

/// Sample rate of a 128-point FFT at 15 kHz subcarrier spacing
pub const SEARCH_RATE_HZ: u32 = 1_920_000;

/// Interpolation factor, 1.92 MS/s = 16 MS/s * 3 / 25
const UP: usize = 3;
/// Decimation factor
const DOWN: usize = 25;
/// Taps per polyphase branch
const BRANCH: usize = 57;
/// Prototype filter length at 48 MS/s
const TAPS: usize = UP * BRANCH;
/// Cutoff between the 0.47 MHz sync signal edge and 1.44 MHz, where aliased energy folds back after decimation
const CUTOFF_HZ: f32 = 970_000.0;

/// Polyphase lowpass resampler from [`CAPTURE_RATE_HZ`] to [`SEARCH_RATE_HZ`]
pub struct Resampler {
    /// Branch taps, `branches[phase * BRANCH + j]` is prototype tap `phase + UP * j`
    branches: Vec<f32>,
}

/// Hamming-windowed sinc of `taps` taps with cutoff `fc` as a fraction of the sample rate
pub(super) fn windowed_sinc(taps: usize, fc: f32) -> Vec<f32> {
    let mid = (taps - 1) as f32 / 2.0;
    (0..taps)
        .map(|n| {
            let x = n as f32 - mid;
            let sinc = if x == 0.0 {
                2.0 * fc
            } else {
                libm::sinf(2.0 * PI * fc * x) / (PI * x)
            };
            sinc * (0.54 - 0.46 * libm::cosf(2.0 * PI * n as f32 / (taps - 1) as f32))
        })
        .collect()
}

/// Compute polyphase resampler branches where entry `[phase * branch + j]` is prototype tap `phase + up * j`.
/// The prototype is a [`windowed_sinc`] with cutoff `fc` and a passband gain of `up`.
pub(super) fn polyphase_branches(up: usize, branch: usize, fc: f32) -> Vec<f32> {
    let prototype = windowed_sinc(up * branch, fc);
    let sum: f32 = prototype.iter().sum();
    let gain = up as f32 / sum;
    let mut branches = Vec::with_capacity(up * branch);
    for phase in 0..up {
        for j in 0..branch {
            branches.push(prototype.get(phase + up * j).copied().unwrap_or(0.0) * gain);
        }
    }
    branches
}

impl Default for Resampler {
    fn default() -> Self {
        Self::new()
    }
}

impl Resampler {
    /// Hamming-windowed sinc prototype with a passband gain of `UP`
    #[must_use]
    pub fn new() -> Self {
        let rate = (CAPTURE_RATE_HZ as usize * UP) as f32;
        let branches = polyphase_branches(UP, BRANCH, CUTOFF_HZ / rate);
        Self { branches }
    }

    /// Number of output samples for `input` capture words
    #[must_use]
    pub fn output_len(input: usize) -> usize {
        let first = Self::first_output();
        (input * UP / DOWN).saturating_sub(first)
    }

    /// Capture sample time, in [`CAPTURE_RATE_HZ`] samples, of output sample `index`
    #[must_use]
    pub fn input_time(index: f32) -> f32 {
        let delay = (TAPS - 1) as f32 / 2.0 / UP as f32;
        (index + Self::first_output() as f32) * DOWN as f32 / UP as f32 - delay
    }

    /// Output sample index at capture sample time `time`, the inverse of [`Self::input_time`]
    #[must_use]
    pub fn output_index(time: f32) -> f32 {
        let delay = (TAPS - 1) as f32 / 2.0 / UP as f32;
        (time + delay) * UP as f32 / DOWN as f32 - Self::first_output() as f32
    }

    /// Output index of the first sample with a full filter history
    fn first_output() -> usize {
        (BRANCH * UP).div_ceil(DOWN)
    }

    /// Resample `src` into `out` with the capture mean removed, replacing the contents of `out`.
    /// The mean is the receiver's DC offset, which correlates with itself at every lag.
    pub fn run(&self, src: &impl Samples, out: &mut Vec<Cplx>) {
        out.clear();
        let len = src.len();
        let mut sum = (0i32, 0i32);
        for index in 0..len {
            let (i, q) = unpack(src.word(index));
            sum.0 += i32::from(i);
            sum.1 += i32::from(q);
        }
        let count = len.max(1) as f32;
        let (dc_i, dc_q) = (sum.0 as f32 / count, sum.1 as f32 / count);
        let mut m = Self::first_output();
        loop {
            let p = m * DOWN;
            let newest = p / UP;
            if newest >= len {
                break;
            }
            let phase = p % UP;
            let taps = self.branches.get(phase * BRANCH..(phase + 1) * BRANCH).unwrap_or(&[]);
            let mut acc = Cplx::default();
            for (j, h) in taps.iter().enumerate() {
                let (i, q) = unpack(src.word(newest - j));
                acc.re += h * (f32::from(i) - dc_i);
                acc.im += h * (f32::from(q) - dc_q);
            }
            out.push(acc);
            m += 1;
        }
    }
}
