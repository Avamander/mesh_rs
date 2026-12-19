//! Radix-2 complex FFT for the short transforms of the synchronisation signals

use alloc::vec::Vec;
use core::f32::consts::PI;

use super::Cplx;

/// In-place iterative radix-2 FFT of a fixed power-of-two length
pub struct Fft {
    len: usize,
    /// `exp(-j 2 pi k / len)` for `k < len / 2`
    twiddles: Vec<Cplx>,
}

impl Fft {
    /// Twiddles for a transform of `len` points, a power of two
    #[must_use]
    pub fn new(len: usize) -> Self {
        assert!(len.is_power_of_two(), "FFT length must be a power of two");
        let twiddles = (0..len / 2)
            .map(|k| Cplx::expj(-2.0 * PI * k as f32 / len as f32))
            .collect();
        Self { len, twiddles }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Forward transform of the first `len` samples of `buf`, unscaled
    pub fn forward(&self, buf: &mut [Cplx]) {
        self.run(buf, false);
    }

    /// Inverse transform of the first `len` samples of `buf`, unscaled
    pub fn inverse(&self, buf: &mut [Cplx]) {
        self.run(buf, true);
    }

    fn run(&self, buf: &mut [Cplx], inverse: bool) {
        let n = self.len;
        let Some(buf) = buf.get_mut(..n) else {
            return;
        };
        let bits = n.trailing_zeros();
        if bits == 0 {
            return;
        }
        for i in 0..n {
            let j = i.reverse_bits() >> (usize::BITS - bits);
            if j > i {
                buf.swap(i, j);
            }
        }
        let mut half = 1;
        while half < n {
            let step = n / (2 * half);
            for start in (0..n).step_by(2 * half) {
                for k in 0..half {
                    let w = self.twiddles[k * step];
                    let w = if inverse { w.conj() } else { w };
                    let a = buf[start + k];
                    let b = buf[start + k + half] * w;
                    buf[start + k] = a + b;
                    buf[start + k + half] = a - b;
                }
            }
            half *= 2;
        }
    }
}
