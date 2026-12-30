// Modified on 2026-12-30: 8 kHz only, buffers passed by the caller, and the submultiple search of the C version

use crate::kiss_fft::{COMP, FFT_SIZE, kiss_fft};
use crate::math::sin_cos;
use crate::{FS, M_PITCH, N_SAMP, P_MAX, P_MIN, TWO_PI};

/* 48 tap 600Hz low pass FIR filter coefficients */
#[rustfmt::skip]
static nlp_fir: [f32; NLP_NTAP] = [
    -1.0818124e-03, -1.1008344e-03, -9.2768838e-04, -4.2289438e-04,
    5.5034190e-04, 2.0029849e-03, 3.7058509e-03, 5.1449415e-03,
    5.5924666e-03, 4.3036754e-03, 8.0284511e-04, -4.8204610e-03,
    -1.1705810e-02, -1.8199275e-02, -2.2065282e-02, -2.0920610e-02,
    -1.2808831e-02, 3.2204775e-03, 2.6683811e-02, 5.5520624e-02,
    8.6305944e-02, 1.1480192e-01, 1.3674206e-01, 1.4867556e-01,
    1.4867556e-01, 1.3674206e-01, 1.1480192e-01, 8.6305944e-02,
    5.5520624e-02, 2.6683811e-02, 3.2204775e-03, -1.2808831e-02,
    -2.0920610e-02, -2.2065282e-02, -1.8199275e-02, -1.1705810e-02,
    -4.8204610e-03, 8.0284511e-04, 4.3036754e-03, 5.5924666e-03,
    5.1449415e-03, 3.7058509e-03, 2.0029849e-03, 5.5034190e-04,
    -4.2289438e-04, -9.2768838e-04, -1.1008344e-03, -1.0818124e-03,
];

const COEFF: f32 = 0.95; /* notch filter parameter               */
const PE_FFT_SIZE: usize = FFT_SIZE; /* DFT size for pitch estimation        */
const DEC: usize = 5; /* decimation factor                    */
const CNLP: f32 = 0.3; /* post processor constant              */
const NLP_NTAP: usize = 48; /* Decimation LPF order */

/// DFT bins of the longest and the shortest pitch period
const MIN_BIN: usize = PE_FFT_SIZE * DEC / P_MAX;
const MAX_BIN: usize = PE_FFT_SIZE * DEC / P_MIN;

/// State of the pitch estimator
pub struct NLP {
    w: [f32; M_PITCH / DEC], //  DFT window
    sq: [f32; M_PITCH],      //  squared speech samples
    mem_x: f32,
    mem_y: f32,               //  memory for notch filter
    mem_fir: [f32; NLP_NTAP], //  decimation FIR filter memory
    prev_f0: f32,             //  previous pitch f0 in Hz, memory for pitch tracking
}

impl NLP {
    pub const EMPTY: Self = Self {
        w: [0.0; M_PITCH / DEC],
        sq: [0.0; M_PITCH],
        mem_x: 0.0,
        mem_y: 0.0,
        mem_fir: [0.0; NLP_NTAP],
        prev_f0: 0.0,
    };

    pub fn start(&mut self) {
        let last = (self.w.len() - 1) as f32;
        for (i, w) in self.w.iter_mut().enumerate() {
            *w = 0.5 - 0.5 * sin_cos(TWO_PI * i as f32 / last).1;
        }
        self.sq.fill(0.0);
        self.mem_x = 0.0;
        self.mem_y = 0.0;
        self.mem_fir.fill(0.0);
        self.prev_f0 = FS as f32 / P_MAX as f32;
    }

    /*---------------------------------------------------------------------------*\

      nlp()

      Determines the pitch in samples using the Non Linear Pitch (NLP)
      algorithm [1].  Note that the actual
      pitch estimate is for the centre of the M sample Sn[] vector, not
      the current N sample input vector.  This is (I think) a delay of 2.5
      frames with N=80 samples.  You should align further analysis using
      this pitch estimate to be centred on the middle of Sn[].

      Two post processors have been tried, the MBE version (as discussed
      in [1]), and a post processor that checks sub-multiples.  Both
      suffer occasional gross pitch errors (i.e. neither are perfect).  In
      the presence of background noise the sub-multiple algorithm tends
      towards low F0 which leads to better sounding background noise than
      the MBE post processor.

      A good way to test and develop the NLP pitch estimator is using the
      tnlp (codec2/unittest) and the codec2/octave/plnlp.m Octave script.

      A pitch tracker searching a few frames forward and backward in time
      would be a useful addition.

      References:

        [1] http://rowetel.com/downloads/1997_rowe_phd_thesis.pdf Chapter 4

    \*---------------------------------------------------------------------------*/

    /// Estimate the pitch period in samples of `Sn`, whose last `N_SAMP` samples are new.
    ///
    /// The contents of `fft_in` and `Fw` are overwritten.
    pub fn nlp(
        &mut self,
        twiddles: &[COMP; FFT_SIZE],
        Sn: &[f32; M_PITCH],
        fft_in: &mut [COMP; FFT_SIZE],
        Fw: &mut [COMP; FFT_SIZE],
    ) -> f32 {
        /* Square, notch filter at DC, and LP filter vector */

        for i in M_PITCH - N_SAMP..M_PITCH {
            let squared = Sn[i] * Sn[i];
            let notch = squared - self.mem_x + COEFF * self.mem_y;
            self.mem_x = squared;
            self.mem_y = notch;

            self.mem_fir.copy_within(1.., 0);
            // The offset avoids slow denormal arithmetic when the input is silent
            self.mem_fir[NLP_NTAP - 1] = notch + 1.0;

            let mut filtered = 0.0;
            for (sample, coeff) in self.mem_fir.iter().zip(&nlp_fir) {
                filtered += sample * coeff;
            }
            self.sq[i] = filtered;
        }

        /* Decimate and DFT */

        fft_in.fill(COMP::ZERO);
        for (i, w) in self.w.iter().enumerate() {
            fft_in[i].r = self.sq[i * DEC] * w;
        }
        kiss_fft(twiddles, fft_in, Fw);

        // Peak searches only read bins up to MAX_BIN
        for bin in &mut Fw[..=MAX_BIN] {
            bin.r = bin.power();
        }

        /* find global peak */

        let mut gmax = 0.0;
        let mut gmax_bin = MIN_BIN;
        for i in MIN_BIN..=MAX_BIN {
            if Fw[i].r > gmax {
                gmax = Fw[i].r;
                gmax_bin = i;
            }
        }

        let best_f0 = post_process_sub_multiples(Fw, gmax, gmax_bin, self.prev_f0);

        /* Shift samples in buffer to make room for new samples */

        self.sq.copy_within(N_SAMP.., 0);

        self.prev_f0 = best_f0;
        FS as f32 / best_f0
    }
}

/*---------------------------------------------------------------------------*\

  post_process_sub_multiples()

  Given the global maximma of Fw[] we search integer submultiples for
  local maxima.  If local maxima exist and they are above an
  experimentally derived threshold (OK a magic number I pulled out of
  the air) we choose the submultiple as the F0 estimate.

  The rational for this is that the lowest frequency peak of Fw[]
  should be F0, as Fw[] can be considered the autocorrelation function
  of Sw[] (the speech spectrum).  However sometimes due to phase
  effects the lowest frequency maxima may not be the global maxima.

  This works OK in practice and favours low F0 values in the presence
  of background noise which means the sinusoidal codec does an OK job
  of synthesising the background noise.  High F0 in background noise
  tends to sound more periodic introducing annoying artifacts.

\*---------------------------------------------------------------------------*/

/// Return the fundamental frequency in Hz
fn post_process_sub_multiples(Fw: &[COMP; FFT_SIZE], gmax: f32, gmax_bin: usize, prev_f0: f32) -> f32 {
    let mut mult = 2;
    let mut cmax_bin = gmax_bin;
    let prev_f0_bin = (prev_f0 * (PE_FFT_SIZE * DEC) as f32 / FS as f32) as usize;

    while gmax_bin / mult >= MIN_BIN {
        let b = gmax_bin / mult; /* determine search interval */
        let bmin = ((0.8 * b as f32) as usize).max(MIN_BIN);
        let bmax = (1.2 * b as f32) as usize;

        /* lower threshold to favour previous frames pitch estimate,
        this is a form of pitch tracking */

        let thresh = if prev_f0_bin > bmin && prev_f0_bin < bmax {
            CNLP * 0.5 * gmax
        } else {
            CNLP * gmax
        };

        /* look for maximum in interval */
        let mut lmax = 0.0;
        let mut lmax_bin = bmin;
        for i in bmin..=bmax {
            if Fw[i].r > lmax {
                lmax = Fw[i].r;
                lmax_bin = i;
            }
        }

        if lmax > thresh && lmax > Fw[lmax_bin - 1].r && lmax > Fw[lmax_bin + 1].r {
            cmax_bin = lmax_bin;
        }
        mult += 1;
    }

    (cmax_bin * FS) as f32 / (PE_FFT_SIZE * DEC) as f32
}
