/*
Copyright (c) 2003-2010, Mark Borgerding

All rights reserved.

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

    * Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
    * Neither the author nor the names of any contributors may be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/
// Modified on 2026-12-30: radix 4 and 2 only, one twiddle table for every transform, and buffers passed by the caller

use core::f32::consts::PI;

use crate::math::sin_cos;

/// Length of the longest transform
pub const FFT_SIZE: usize = 512;
/// Length of the complex transform behind a real transform of `FFT_SIZE` samples
const NCFFT: usize = FFT_SIZE / 2;

#[derive(Clone, Copy)]
pub struct COMP {
    pub r: f32,
    pub i: f32,
}

impl COMP {
    pub const ZERO: Self = Self { r: 0.0, i: 0.0 };

    pub fn conj(self) -> Self {
        Self { r: self.r, i: -self.i }
    }

    /// Squared magnitude
    pub fn power(self) -> f32 {
        self.r * self.r + self.i * self.i
    }
}

fn C_MUL(a: COMP, b: COMP) -> COMP {
    COMP {
        r: a.r * b.r - a.i * b.i,
        i: a.r * b.i + a.i * b.r,
    }
}

fn C_ADD(a: COMP, b: COMP) -> COMP {
    COMP {
        r: a.r + b.r,
        i: a.i + b.i,
    }
}

fn C_SUB(a: COMP, b: COMP) -> COMP {
    COMP {
        r: a.r - b.r,
        i: a.i - b.i,
    }
}

/// Fill `twiddles` with `exp(-2πi * k / FFT_SIZE)`
pub fn make_twiddles(twiddles: &mut [COMP; FFT_SIZE]) {
    for (k, twiddle) in twiddles.iter_mut().enumerate() {
        let (sin, cos) = sin_cos(-2.0 * PI * k as f32 / FFT_SIZE as f32);
        *twiddle = COMP { r: cos, i: sin };
    }
}

/// Combine two transforms of half the length of `Fout`. `step` is the twiddle index step.
fn kf_bfly2(Fout: &mut [COMP], step: usize, twiddles: &[COMP; FFT_SIZE]) {
    let m = Fout.len() / 2;
    let (Fout0, Fout1) = Fout.split_at_mut(m);
    for k in 0..m {
        let t = C_MUL(Fout1[k], twiddles[k * step]);
        Fout1[k] = C_SUB(Fout0[k], t);
        Fout0[k] = C_ADD(Fout0[k], t);
    }
}

/// Combine four transforms of a quarter of the length of `Fout`. `step` is the twiddle index step.
fn kf_bfly4(Fout: &mut [COMP], step: usize, twiddles: &[COMP; FFT_SIZE]) {
    let m = Fout.len() / 4;
    let (Fout0, rest) = Fout.split_at_mut(m);
    let (Fout1, rest) = rest.split_at_mut(m);
    let (Fout2, Fout3) = rest.split_at_mut(m);
    for k in 0..m {
        let t1 = C_MUL(Fout1[k], twiddles[k * step]);
        let t2 = C_MUL(Fout2[k], twiddles[2 * k * step]);
        let t3 = C_MUL(Fout3[k], twiddles[3 * k * step]);

        let even_sum = C_ADD(Fout0[k], t2);
        let even_diff = C_SUB(Fout0[k], t2);
        let odd_sum = C_ADD(t1, t3);
        let odd_diff = C_SUB(t1, t3);

        Fout0[k] = C_ADD(even_sum, odd_sum);
        Fout1[k] = COMP {
            r: even_diff.r + odd_diff.i,
            i: even_diff.i - odd_diff.r,
        };
        Fout2[k] = C_SUB(even_sum, odd_sum);
        Fout3[k] = COMP {
            r: even_diff.r - odd_diff.i,
            i: even_diff.i + odd_diff.r,
        };
    }
}

/// Forward transform of every `fstride`-th element of `f`, starting with the first, into `Fout`
fn kf_work(Fout: &mut [COMP], f: &[COMP], fstride: usize, twiddles: &[COMP; FFT_SIZE]) {
    let p = if Fout.len().is_multiple_of(4) { 4 } else { 2 };
    let m = Fout.len() / p;
    if m == 1 {
        for (q, out) in Fout.iter_mut().enumerate() {
            *out = f[q * fstride];
        }
    } else {
        for (q, out) in Fout.chunks_exact_mut(m).enumerate() {
            kf_work(out, &f[q * fstride..], fstride * p, twiddles);
        }
    }

    let step = FFT_SIZE / Fout.len();
    if p == 4 {
        kf_bfly4(Fout, step, twiddles);
    } else {
        kf_bfly2(Fout, step, twiddles);
    }
}

/// Forward transform of `fin` into `fout`. Both have the same length, which is a power of 2 from 4 to `FFT_SIZE`.
pub fn kiss_fft(twiddles: &[COMP; FFT_SIZE], fin: &[COMP], fout: &mut [COMP]) {
    kf_work(fout, fin, 1, twiddles);
}

/// Forward transform of `FFT_SIZE` real samples, which are `timedata` followed by zeros.
///
/// The bins from 0 to `FFT_SIZE / 2` are written to `freqdata`, and the rest of it is undefined.
pub fn kiss_fftr(twiddles: &[COMP; FFT_SIZE], timedata: &[f32], freqdata: &mut [COMP], tmpbuf: &mut [COMP]) {
    // Two real sequences are transformed at once as the real and imaginary parts
    let packed = &mut freqdata[..NCFFT];
    packed.fill(COMP::ZERO);
    for (pair, out) in timedata.chunks(2).zip(packed.iter_mut()) {
        out.r = pair[0];
        out.i = pair.get(1).copied().unwrap_or(0.0);
    }
    let tmpbuf = &mut tmpbuf[..NCFFT];
    kiss_fft(twiddles, packed, tmpbuf);

    let tdc = tmpbuf[0];
    freqdata[0] = COMP {
        r: tdc.r + tdc.i,
        i: 0.0,
    };
    freqdata[NCFFT] = COMP {
        r: tdc.r - tdc.i,
        i: 0.0,
    };
    for k in 1..=NCFFT / 2 {
        let fpk = tmpbuf[k];
        let fpnk = tmpbuf[NCFFT - k].conj();
        let f1k = C_ADD(fpk, fpnk);
        // The factor is `twiddles[k]` times -i
        let tw = C_MUL(
            C_SUB(fpk, fpnk),
            COMP {
                r: twiddles[k].i,
                i: -twiddles[k].r,
            },
        );

        freqdata[k] = COMP {
            r: (f1k.r + tw.r) / 2.0,
            i: (f1k.i + tw.i) / 2.0,
        };
        freqdata[NCFFT - k] = COMP {
            r: (f1k.r - tw.r) / 2.0,
            i: (tw.i - f1k.i) / 2.0,
        };
    }
}

/// Unscaled inverse transform of the bins from 0 to `FFT_SIZE / 2` in `freqdata` to `FFT_SIZE` real samples.
///
/// The samples replace the bins. Sample `2 * n` is the real part of `freqdata[n]`, and sample `2 * n + 1` is the
/// imaginary part.
pub fn kiss_fftri(twiddles: &[COMP; FFT_SIZE], freqdata: &mut [COMP], tmpbuf: &mut [COMP]) {
    let tmpbuf = &mut tmpbuf[..NCFFT];
    tmpbuf[0] = COMP {
        r: freqdata[0].r + freqdata[NCFFT].r,
        i: freqdata[0].r - freqdata[NCFFT].r,
    };
    for k in 1..=NCFFT / 2 {
        let fk = freqdata[k];
        let fnkc = freqdata[NCFFT - k].conj();
        let fek = C_ADD(fk, fnkc);
        // The factor is the conjugate of `twiddles[k]` times i
        let fok = C_MUL(
            C_SUB(fk, fnkc),
            COMP {
                r: twiddles[k].i,
                i: twiddles[k].r,
            },
        );
        tmpbuf[k] = C_ADD(fek, fok);
        tmpbuf[NCFFT - k] = C_SUB(fek, fok).conj();
    }

    // A forward transform gives element n of the inverse transform at index (NCFFT - n) % NCFFT
    let samples = &mut freqdata[..NCFFT];
    kiss_fft(twiddles, tmpbuf, samples);
    samples[1..].reverse();
}
