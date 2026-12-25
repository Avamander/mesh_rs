//! LTE and 5G NR downlink receive chains and broadcast time acquisition from raw I/Q captures
//! without attaching to a network.

pub mod acquire;
pub mod dl;
pub mod fec;
mod fft;
pub mod gold;
pub mod ldpc;
pub mod nr;
pub mod nr_dl;
pub mod nr_rrc;
mod pbch;
pub mod polar;
mod resample;
pub mod request;
pub mod rrc;
mod sync;
pub mod turbo;

use core::ops::{Add, AddAssign, Mul, Sub};

pub use fft::Fft;
pub use pbch::{Mib, Pbch};
pub use resample::{CAPTURE_RATE_HZ, Resampler, SEARCH_RATE_HZ};
pub use sync::{CellHit, PSS_SEGMENTS, PssHit, Searcher, cp_timing};

/// Complex baseband sample
#[derive(Clone, Copy, Default, Debug, PartialEq)]
pub struct Cplx {
    pub re: f32,
    pub im: f32,
}

impl Cplx {
    #[must_use]
    pub const fn new(re: f32, im: f32) -> Self {
        Self { re, im }
    }

    /// Unit phasor at `angle` radians
    #[must_use]
    pub fn expj(angle: f32) -> Self {
        Self::new(libm::cosf(angle), libm::sinf(angle))
    }

    #[must_use]
    pub fn conj(self) -> Self {
        Self::new(self.re, -self.im)
    }

    #[must_use]
    pub fn norm_sqr(self) -> f32 {
        self.re * self.re + self.im * self.im
    }

    #[must_use]
    pub fn arg(self) -> f32 {
        libm::atan2f(self.im, self.re)
    }

    #[must_use]
    pub fn scale(self, k: f32) -> Self {
        Self::new(self.re * k, self.im * k)
    }
}

/// Multiply `samples` by `exp(j step (first + n))`, with the phasor advanced by one multiplication
/// per sample.
pub(crate) fn rotate(samples: &mut [Cplx], step: f32, first: isize) {
    let turn = Cplx::expj(step);
    let mut phasor = Cplx::expj(step * first as f32);
    for value in samples {
        *value = *value * phasor;
        phasor = phasor * turn;
    }
}

impl Add for Cplx {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self::new(self.re + rhs.re, self.im + rhs.im)
    }
}

impl AddAssign for Cplx {
    fn add_assign(&mut self, rhs: Self) {
        self.re += rhs.re;
        self.im += rhs.im;
    }
}

impl Sub for Cplx {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        Self::new(self.re - rhs.re, self.im - rhs.im)
    }
}

impl Mul for Cplx {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        Self::new(
            self.re * rhs.re - self.im * rhs.im,
            self.re * rhs.im + self.im * rhs.re,
        )
    }
}

/// Raw capture words read one at a time, so a capture held in hardware-written memory is read
/// with volatile loads.
pub trait Samples {
    fn len(&self) -> usize;
    fn word(&self, index: usize) -> u32;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Samples for &[u32] {
    fn len(&self) -> usize {
        <[u32]>::len(self)
    }

    fn word(&self, index: usize) -> u32 {
        self.get(index).copied().unwrap_or(0)
    }
}

/// Signed I and Q of a capture word, with Q in bits 9:0 and I in bits 19:10
#[must_use]
pub fn unpack(word: u32) -> (i16, i16) {
    let i = ((word << 12) as i32 >> 22) as i16;
    let q = ((word << 22) as i32 >> 22) as i16;
    (i, q)
}

/// Mean power and the count of words at the 10-bit limit, over a capture
#[must_use]
pub fn capture_stats(samples: &impl Samples) -> (f32, usize) {
    let mut power = 0.0f32;
    let mut clipped = 0usize;
    for index in 0..samples.len() {
        let (i, q) = unpack(samples.word(index));
        power += f32::from(i) * f32::from(i) + f32::from(q) * f32::from(q);
        if i <= -511 || i >= 510 || q <= -511 || q >= 510 {
            clipped += 1;
        }
    }
    (power / samples.len().max(1) as f32, clipped)
}

#[cfg(test)]
mod tests;
