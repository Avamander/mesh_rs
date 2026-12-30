// Modified on 2026-12-30: 1200 and 3200 bit/s only, fixed LPC order, no allocation, and corrections to the conversion
// from C, which `third_party/PATCHES.md` lists.

use core::f32::consts::PI;

use libm::{acosf, atan2f, floorf, log10f, powf, sqrtf};

use crate::codebookd::lsp_cbd;
use crate::codebookge::gecb;
use crate::codebookjvm::{lspjvm1, lspjvm2, lspjvm3};
use crate::kiss_fft::{COMP, FFT_SIZE, kiss_fftr, kiss_fftri};
use crate::math::{exp10, sin_cos};
use crate::{
    E_BITS, FFT_DEC, FFT_ENC, LPC_ORD, LSP_PRED_VQ_INDEXES, M_PITCH, MODEL, N_SAMP, Scratch, TWO_PI, WO_BITS, WO_MAX,
    WO_MIN,
};

const LSP_DELTA1: f32 = 0.01;
const E_MIN_DB: f32 = -10.0;
const E_MAX_DB: f32 = 40.0;
const LPCPF_BETA: f32 = 0.2; //  LPC post filter parameters
const LPCPF_GAMMA: f32 = 0.5;
/// Order of the polynomials P'(z) and Q'(z)
const LPC_HALF: usize = LPC_ORD / 2;
/// Radians per bin of the FFTs
const RADS_PER_BIN: f32 = TWO_PI / FFT_ENC as f32;

/*---------------------------------------------------------------------------*\

  autocorrelate()

  Finds the first P autocorrelation values of an array of windowed speech
  samples Sn[].

\*---------------------------------------------------------------------------*/
fn autocorrelate(Sn: &[f32; M_PITCH]) -> [f32; LPC_ORD + 1] {
    let mut Rn = [0.0; LPC_ORD + 1];
    for (j, sum) in Rn.iter_mut().enumerate() {
        for (a, b) in Sn.iter().zip(&Sn[j..]) {
            *sum += a * b;
        }
    }
    Rn
}

/*---------------------------------------------------------------------------*\

  levinson_durbin()

  Given P+1 autocorrelation coefficients, finds P Linear Prediction Coeff.
  (LPCs) where P is the order of the LPC all-pole model. The Levinson-Durbin
  algorithm is used, and is described in:

    J. Makhoul
    "Linear prediction, a tutorial review"
    Proceedings of the IEEE
    Vol-63, No. 4, April 1975

\*---------------------------------------------------------------------------*/
fn levinson_durbin(R: &[f32; LPC_ORD + 1]) -> [f32; LPC_ORD + 1] {
    let mut a = [0.0_f32; LPC_ORD + 1];
    let mut e = R[0]; //  Equation 38a, Makhoul

    for i in 1..=LPC_ORD {
        let prev = a;
        let mut sum = 0.0_f32;
        for j in 1..i {
            sum += prev[j] * R[i - j];
        }
        let k = -(R[i] + sum) / e; //  Equation 38b, Makhoul
        // A coefficient of exactly 1 would make the error zero and the next coefficient NaN, which is also replaced
        let k = if k.abs() < 1.0 { k } else { 0.0 };
        a[i] = k;

        for j in 1..i {
            a[j] = prev[j] + k * prev[i - j]; //  Equation 38c, Makhoul
        }
        e *= 1.0 - k * k; //  Equation 38d, Makhoul
    }

    a[0] = 1.0;
    a
}

/*---------------------------------------------------------------------------*\

  FUNCTION....: cheb_poly_eva()
  AUTHOR......: David Rowe, conversion by Matt Weeks
  DATE CREATED: 24/2/93

  This function evalutes a series of chebyshev polynomials

\*---------------------------------------------------------------------------*/
fn cheb_poly_eva(
    coef: &[f32; LPC_HALF + 1], //  coefficients of the polynomial to be evaluated
    x: f32,                     //  the point where polynomial is to be evaluated
) -> f32 {
    let mut T = [0.0; LPC_HALF + 1];
    T[0] = 1.0;
    T[1] = x;

    //  Evaluate chebyshev series formulation using iterative approach

    for i in 2..=LPC_HALF {
        T[i] = (2.0 * x) * T[i - 1] - T[i - 2];
    }

    let mut sum = 0.0;
    for (c, t) in coef.iter().rev().zip(&T) {
        sum += c * t;
    }
    sum
}

/*---------------------------------------------------------------------------*\

  FUNCTION....: lpc_to_lsp()
  AUTHOR......: David Rowe, conversion by Matt Weeks
  DATE CREATED: 24/2/93

  This function converts LPC coefficients to LSP coefficients.

\*---------------------------------------------------------------------------*/

/// Return the LSPs in radians, or `None` when fewer than `LPC_ORD` roots are found
fn lpc_to_lsp(
    a: &[f32; LPC_ORD + 1], //  lpc coefficients
    nb: usize,              //  number of sub-intervals (4)
    delta: f32,             //  grid spacing interval (0.02)
) -> Option<[f32; LPC_ORD]> {
    let mut freq = [0.0; LPC_ORD];
    let mut roots = 0; //  number of roots found
    let mut Q = [0.0; LPC_HALF + 1];
    let mut P = [0.0; LPC_HALF + 1];

    //  determine P'(z)'s and Q'(z)'s coefficients where
    // P'(z) = P(z)/(1 + z^(-1)) and Q'(z) = Q(z)/(1-z^(-1))
    P[0] = 1.0;
    Q[0] = 1.0;
    for i in 1..=LPC_HALF {
        P[i] = a[i] + a[LPC_ORD + 1 - i] - P[i - 1];
        Q[i] = a[i] - a[LPC_ORD + 1 - i] + Q[i - 1];
    }
    for i in 0..LPC_HALF {
        P[i] *= 2.0;
        Q[i] *= 2.0;
    }

    //  Search for a zero in P'(z) polynomial first and then alternate to Q'(z).
    //Keep alternating between the two polynomials as each zero is found

    let mut xr = 0.0; //  initialise xr to zero
    let mut xl = 1.0; //  start at point xl = 1

    for (j, root) in freq.iter_mut().enumerate() {
        //  determines whether P' or Q' is eval.
        let pt = if j.is_multiple_of(2) { &P } else { &Q };
        let mut psuml = cheb_poly_eva(pt, xl); //  evals poly. at xl
        while xr >= -1.0 {
            xr = xl - delta; //  interval spacing
            let psumr = cheb_poly_eva(pt, xr); //  poly(xl-delta_x)

            //  if no sign change increment xr and re-evaluate
            // poly(xr). Repeat til sign change.  if a sign change has
            // occurred the interval is bisected and then checked again
            // for a sign change which determines in which interval the
            // zero lies in.  If there is no sign change between poly(xm)
            // and poly(xl) set interval between xm and xr else set
            // interval between xl and xr and repeat till root is located
            // within the specified limits

            if psumr * psuml < 0.0 || psumr == 0.0 {
                roots += 1;

                let mut xm = 0.0;
                for _ in 0..=nb {
                    xm = (xl + xr) / 2.0; //  bisect the interval
                    let psumm = cheb_poly_eva(pt, xm);
                    if psumm * psuml > 0.0 {
                        psuml = psumm;
                        xl = xm;
                    } else {
                        xr = xm;
                    }
                }

                //  once zero is found, reset initial interval to xr
                *root = xm;
                xl = xm;
                break;
            }
            psuml = psumr;
            xl = xr;
        }
    }

    //  convert from x domain to radians
    for value in &mut freq {
        *value = acosf(*value);
    }

    (roots == LPC_ORD).then_some(freq)
}

/*---------------------------------------------------------------------------*\

  FUNCTION....: encode_Wo()
  AUTHOR......: David Rowe, conversion by Matt Weeks
  DATE CREATED: 22/8/2010

  Encodes Wo using a WO_LEVELS quantiser.

\*---------------------------------------------------------------------------*/
pub fn encode_Wo(Wo: f32) -> u32 {
    quantise_uniform((Wo - WO_MIN) / (WO_MAX - WO_MIN), WO_BITS)
}

/// Index of the nearest of `1 << bits` levels that start at 0 and are spaced evenly below 1
fn quantise_uniform(norm: f32, bits: u32) -> u32 {
    let levels = 1 << bits;
    let index = floorf(levels as f32 * norm + 0.5) as i32;
    index.max(0).min(levels - 1) as u32
}

/// Prediction coefficients of the pitch and the energy
const ge_coeff: [f32; 2] = [0.8, 0.9];
/// Energy range in dB of the decoder.
/// Full-scale speech is below 64 dB, and the encoder's lowest value is -40 dB.
const ENERGY_DB_MIN: f32 = -50.0;
const ENERGY_DB_MAX: f32 = 80.0;

/*---------------------------------------------------------------------------*\

  FUNCTION....: encode_WoE()
  AUTHOR......: Jean-Marc Valin & David Rowe, conversion by Matt Weeks
  DATE CREATED: 11 May 2012

  Joint Wo and LPC energy vector quantiser developed my Jean-Marc
  Valin.  Returns index, and updated states xq[].

\*---------------------------------------------------------------------------*/
pub fn encode_WoE(Wo: f32, e: f32, xq: &mut [f32; 2]) -> u32 {
    let e = e.max(0.0); /* occasional small negative energies due LPC round off I guess */
    let x = [
        log10f((Wo / PI) * 4000.0 / 50.0) / core::f32::consts::LOG10_2,
        10.0 * log10f(1e-4 + e),
    ];

    let w = compute_weights2(&x, xq);
    let err = [x[0] - ge_coeff[0] * xq[0], x[1] - ge_coeff[1] * xq[1]];
    let n1 = find_nearest_weighted(&gecb, &err, &w);
    update_WoE(xq, n1);
    n1 as u32
}

/// Advance the pitch and energy predictor by the codebook entry `n1`
fn update_WoE(xq: &mut [f32; 2], n1: usize) {
    for i in 0..2 {
        xq[i] = ge_coeff[i] * xq[i] + gecb[2 * n1 + i];
    }
}

fn compute_weights2(x: &[f32; 2], xp: &[f32; 2]) -> [f32; 2] {
    let mut w = [30.0, 1.0];
    if x[1] < 0.0 {
        w[0] *= 0.6;
        w[1] *= 0.3;
    }
    if x[1] < -10.0 {
        w[0] *= 0.3;
        w[1] *= 0.3;
    }
    /* Higher weight if pitch is stable */
    if (x[0] - xp[0]).abs() < 0.2 {
        w[0] *= 2.0;
        w[1] *= 1.5;
    } else if (x[0] - xp[0]).abs() > 0.5 {
        /* Lower if not stable */
        w[0] *= 0.5;
    }

    /* Lower weight for low energy */
    if x[1] < xp[1] - 10.0 {
        w[1] *= 0.5;
    }
    if x[1] < xp[1] - 20.0 {
        w[1] *= 0.5;
    }

    /* Square the weights because it's applied on the squared error */
    w[0] *= w[0];
    w[1] *= w[1];
    w
}

fn compute_weights(x: &[f32; LPC_ORD]) -> [f32; LPC_ORD] {
    let mut w = [0.0; LPC_ORD];
    for i in 0..LPC_ORD {
        let below = if i == 0 { x[0] } else { x[i] - x[i - 1] };
        let above = if i == LPC_ORD - 1 { PI - x[i] } else { x[i + 1] - x[i] };
        w[i] = 1.0 / (0.01 + below.min(above));
    }
    w
}

/// Index of the vector in `codebook` with the smallest weighted squared distance from `x`
fn find_nearest_weighted(codebook: &[f32], x: &[f32], w: &[f32]) -> usize {
    let mut min_dist = 1e15;
    let mut nearest = 0;

    for (i, entry) in codebook.chunks_exact(x.len()).enumerate() {
        let mut dist = 0.0;
        for ((c, x), w) in entry.iter().zip(x).zip(w) {
            dist += w * (x - c) * (x - c);
        }
        if dist < min_dist {
            min_dist = dist;
            nearest = i;
        }
    }
    nearest
}

/*---------------------------------------------------------------------------*\

  FUNCTION....: decode_Wo()
  AUTHOR......: David Rowe, conversion by Matt Weeks
  DATE CREATED: 22/8/2010

  Decodes Wo using a WO_LEVELS quantiser.

\*---------------------------------------------------------------------------*/
pub fn decode_Wo(index: u32) -> f32 {
    let step = (WO_MAX - WO_MIN) / (1 << WO_BITS) as f32;
    WO_MIN + step * index as f32
}

/*---------------------------------------------------------------------------*\

  FUNCTION....: speech_to_uq_lsps()
  AUTHOR......: David Rowe, conversion by Matt Weeks
  DATE CREATED: 22/8/2010

  Analyse a windowed frame of time domain speech to determine LPCs
  which are the converted to LSPs for quantisation and transmission
  over the channel.

\*---------------------------------------------------------------------------*/

/// Return the LSPs and the LPC energy. The contents of `Wn` are overwritten.
pub fn speech_to_uq_lsps(Sn: &[f32; M_PITCH], w: &[f32; M_PITCH], Wn: &mut [f32; M_PITCH]) -> ([f32; LPC_ORD], f32) {
    let mut e = 0.0;
    for i in 0..M_PITCH {
        Wn[i] = Sn[i] * w[i];
        e += Wn[i] * Wn[i];
    }

    //  trap 0 energy case as LPC analysis will fail

    if e == 0.0 {
        return (benign_lsps(), 0.0);
    }

    let R = autocorrelate(Wn);
    let mut ak = levinson_durbin(&R);

    let mut E = 0.0;
    for i in 0..=LPC_ORD {
        E += ak[i] * R[i];
    }

    //  15 Hz BW expansion as I can't hear the difference and it may help
    //   help occasional fails in the LSP root finding.  Important to do this
    //   after energy calculation to avoid -ve energy values.

    for (i, a) in ak.iter_mut().enumerate() {
        *a *= powf(0.994, i as f32);
    }

    //  if root finding fails use some benign LSP values instead
    (lpc_to_lsp(&ak, 5, LSP_DELTA1).unwrap_or_else(benign_lsps), E)
}

/// Evenly spaced LSPs
fn benign_lsps() -> [f32; LPC_ORD] {
    core::array::from_fn(|i| (PI / LPC_ORD as f32) * i as f32)
}

/*---------------------------------------------------------------------------*\

  FUNCTION....: encode_energy()
  AUTHOR......: David Rowe, conversion by Matt Weeks
  DATE CREATED: 22/8/2010

  Encodes LPC energy using an E_LEVELS quantiser.

\*---------------------------------------------------------------------------*/
pub fn encode_energy(e: f32) -> u32 {
    let e = 10.0 * log10f(e);
    quantise_uniform((e - E_MIN_DB) / (E_MAX_DB - E_MIN_DB), E_BITS)
}

/*---------------------------------------------------------------------------*\

  FUNCTION....: decode_energy()
  AUTHOR......: David Rowe, conversion by Matt Weeks
  DATE CREATED: 22/8/2010

  Decodes energy using a E_LEVELS quantiser.

\*---------------------------------------------------------------------------*/
pub fn decode_energy(index: u32) -> f32 {
    let step = (E_MAX_DB - E_MIN_DB) / (1 << E_BITS) as f32;
    exp10((E_MIN_DB + step * index as f32) / 10.0)
}

/*---------------------------------------------------------------------------*\

  encode_lspds_scalar()

  Scalar/VQ LSP difference quantiser.

\*---------------------------------------------------------------------------*/
pub fn encode_lspds_scalar(lsp: &[f32; LPC_ORD]) -> [u32; LPC_ORD] {
    let mut indexes = [0; LPC_ORD];
    let mut lsp__hz = 0.0; //  previous quantised lsp
    for i in 0..LPC_ORD {
        //  convert from radians to Hz so we can use human readable frequencies,
        //  and find difference from previous quantised lsp
        let dlsp = (4000.0 / PI) * lsp[i] - lsp__hz;
        let index = find_nearest_weighted(lsp_cbd[i], &[dlsp], &[1.0]);
        lsp__hz += lsp_cbd[i][index];
        indexes[i] = index as u32;
    }
    indexes
}

pub fn decode_lspds_scalar(indexes: &[u32; LPC_ORD]) -> [f32; LPC_ORD] {
    let mut lsp_ = [0.0; LPC_ORD];
    let mut lsp__hz = 0.0;
    for i in 0..LPC_ORD {
        lsp__hz += lsp_cbd[i][indexes[i] as usize];
        lsp_[i] = (PI / 4000.0) * lsp__hz;
    }
    lsp_
}

/*---------------------------------------------------------------------------*\

  FUNCTION....: interp_energy()
  AUTHOR......: David Rowe, conversion by Matt Weeks
  DATE CREATED: 22 May 2012

  Interpolates centre 10ms sample of energy given two samples 20ms
  apart.

\*---------------------------------------------------------------------------*/
pub fn interp_energy(prev_e: f32, next_e: f32) -> f32 {
    //return powf(10.0, (log10f(prev_e) + log10f(next_e))/2.0);
    sqrtf(prev_e * next_e) //looks better is math. identical and faster math
}

/*---------------------------------------------------------------------------*\

   aks_to_M2()

   Transforms the linear prediction coefficients to spectral amplitude
   samples.  This function determines A(m) from the average energy per
   band using an FFT.

\*---------------------------------------------------------------------------*/

/// Write the harmonic amplitudes to `scratch.A` and the spectrum of `ak` to `scratch.spectrum`
pub fn aks_to_M2(
    twiddles: &[COMP; FFT_SIZE],
    ak: &[f32; LPC_ORD + 1], //  LPC's
    model: MODEL,            //  sinusoidal model parameters for this frame
    E: f32,                  //  energy term
    scratch: &mut Scratch,
) {
    let Scratch {
        fft_in,
        spectrum: Aw,
        fft_out,
        real,
        A,
        ..
    } = scratch;

    //  Determine DFT of A(exp(jw)) --------------------------------------------

    kiss_fftr(twiddles, ak, Aw, fft_out);

    //  Determine power spectrum P(w) = E/(A(exp(jw))^2 ------------------------

    let Pw = &mut real[..FFT_ENC / 2];
    for (P, bin) in Pw.iter_mut().zip(Aw.iter()) {
        *P = 1.0 / (bin.power() + 1E-6);
    }

    lpc_post_filter(twiddles, Pw, ak, E, fft_in, fft_out);

    //  Determine magnitudes from P(w) ----------------------------------------

    for m in 1..=model.L {
        //limits of current band
        let am = ((m as f32 - 0.5) * model.Wo / RADS_PER_BIN + 0.5) as usize;
        let bm = (((m as f32 + 0.5) * model.Wo / RADS_PER_BIN + 0.5) as usize).min(FFT_ENC / 2);

        let mut Em = 0.0; // energy in band
        for i in am..bm {
            Em += Pw[i];
        }
        A[m] = sqrtf(Em); //  spectral amplitude sample
    }
}

/*---------------------------------------------------------------------------*\

   phase_synth_zero_order()

   Synthesises phases based on SNR and a rule based approach.  No phase
   parameters are required apart from the SNR (which can be reduced to a
   1 bit V/UV decision per frame).

   The phase of each harmonic is modelled as the phase of a synthesis
   filter excited by an impulse.  In many Codec 2 modes the synthesis
   filter is a LPC filter. Unlike the first order model the position
   of the impulse is not transmitted, so we create an excitation pulse
   train using a rule based approach.

   Consider a pulse train with a pulse starting time n=0, with pulses
   repeated at a rate of Wo, the fundamental frequency.  A pulse train
   in the time domain is equivalent to harmonics in the frequency
   domain.  We can make an excitation pulse train using a sum of
   sinsusoids:

     for m in 1..L
       ex[n] = cos(m*Wo*n)

   Note: the Octave script ../octave/phase.m is an example of this if
   you would like to try making a pulse train.

   The phase of each excitation harmonic is:

     arg(E[m]) = mWo

   where E[m] are the complex excitation (freq domain) samples,
   arg(x), just returns the phase of a complex sample x.

   As we don't transmit the pulse position for this model, we need to
   synthesise it.  Now the excitation pulses occur at a rate of Wo.
   This means the phase of the first harmonic advances by N_SAMP samples
   over a synthesis frame of N_SAMP samples.  For example if Wo is pi/20
   (200 Hz), then over a 10ms frame (N_SAMP=80 samples), the phase of the
   first harmonic would advance (pi/20)*80 = 4*pi or two complete
   cycles.

   We generate the excitation phase of the fundamental (first
   harmonic):

     arg[E[1]] = Wo*N_SAMP;

   We then relate the phase of the m-th excitation harmonic to the
   phase of the fundamental as:

     arg(E[m]) = m*arg(E[1])

   This E[m] then gets passed through the LPC synthesis filter to
   determine the final harmonic phase.

   Comparing to speech synthesised using original phases:

   - Through headphones speech synthesised with this model is not as
     good. Through a loudspeaker it is very close to original phases.

   - If there are voicing errors, the speech can sound clicky or
     staticy.  If V speech is mistakenly declared UV, this model tends to
     synthesise impulses or clicks, as there is usually very little shift or
     dispersion through the LPC synthesis filter.

   - When combined with LPC amplitude modelling there is an additional
     drop in quality.  I am not sure why, theory is interformant energy
     is raised making any phase errors more obvious.

   NOTES:

     1/ This synthesis model is effectively the same as a simple LPC-10
     vocoders, and yet sounds much better.  Why? Conventional wisdom
     (AMBE, MELP) says mixed voicing is required for high quality
     speech.

     2/ I am pretty sure the Lincoln Lab sinusoidal coding guys (like xMBE
     also from MIT) first described this zero phase model, I need to look
     up the paper.

     3/ Note that this approach could cause some discontinuities in
     the phase at the edge of synthesis frames, as no attempt is made
     to make sure that the phase tracks are continuous (the excitation
     phases are continuous, but not the final phases after filtering
     by the LPC spectra).  Technically this is a bad thing.  However
     this may actually be a good thing, disturbing the phase tracks a
     bit.  More research needed, e.g. test a synthesis model that adds
     a small delta-W to make phase tracks line up for voiced
     harmonics.

\*---------------------------------------------------------------------------*/
pub fn phase_synth_zero_order(
    model: MODEL,
    ex_phase: &mut f32, //  excitation phase of fundamental
    next_rand: &mut u32,
    Aw: &[COMP; FFT_SIZE], //  LPC analysis filter in freq domain
    phi: &mut [f32],       //  phase of each harmonic
) {
    /*
       Update excitation fundamental phase track, this sets the position
       of each pitch pulse during voiced speech.  After much experiment
       I found that using just this frame's Wo improved quality for UV
       sounds compared to interpolating two frames Wo like this:

       *ex_phase += (*prev_Wo+model.Wo)*N_SAMP/2;
    */

    *ex_phase += model.Wo * N_SAMP as f32;
    *ex_phase -= TWO_PI * floorf(*ex_phase / TWO_PI + 0.5);

    for m in 1..=model.L {
        //  Sample phase at harmonics

        let b = (m as f32 * model.Wo / RADS_PER_BIN + 0.5) as usize;
        let H = Aw[b].conj(); //  synth filter 1/A is opposite phase to analysis filter

        //  generate excitation

        let angle = if model.voiced {
            *ex_phase * m as f32
        } else {
            //  When a few samples were tested I found that LPC filter
            //   phase is not needed in the unvoiced case, but no harm in
            //   keeping it.

            TWO_PI * codec2_rand(next_rand) / CODEC2_RAND_MAX
        };
        let (sin, cos) = sin_cos(angle);

        //  filter using LPC filter

        let A_ = COMP {
            r: H.r * cos - H.i * sin,
            i: H.i * cos + H.r * sin,
        };

        //  modify sinusoidal phase

        phi[m] = atan2f(A_.i, A_.r + 1E-12);
    }
}

const CODEC2_RAND_MAX: f32 = 32767.0;

fn codec2_rand(next: &mut u32) -> f32 {
    *next = next.wrapping_mul(1103515245).wrapping_add(12345);
    ((*next / 65536) % 32768) as f32
}

/*---------------------------------------------------------------------------*\

   lpc_post_filter()

   Applies a post filter to the LPC synthesis filter power spectrum
   Pw, which supresses the inter-formant energy.

   The algorithm is from p267 (Section 8.6) of "Digital Speech",
   edited by A.M. Kondoz, 1994 published by Wiley and Sons.  Chapter 8
   of this text is on the MBE vocoder, and this is a freq domain
   adaptation of post filtering commonly used in CELP.

   I used the Octave simulation lpcpf.m to get an understanding of the
   algorithm.

   Requires two more FFTs which is significantly more MIPs.  However
   it should be possible to implement this more efficiently in the
   time domain.  Just not sure how to handle relative time delays
   between the synthesis stage and updating these coeffs.  A smaller
   FFT size might also be accetable to save CPU.

   TODO:
   [ ] sync var names between Octave and C version
   [ ] doc gain normalisation
   [ ] I think the first FFT is not rqd as we do the same
       thing in aks_to_M2().

\*---------------------------------------------------------------------------*/
fn lpc_post_filter(
    twiddles: &[COMP; FFT_SIZE],
    Pw: &mut [f32],
    ak: &[f32; LPC_ORD + 1],
    E: f32,
    Ww: &mut [COMP; FFT_SIZE],
    tmpbuf: &mut [COMP; FFT_SIZE],
) {
    //  Determine weighting filter spectrum W(exp(jw)) ---------------

    let mut x = *ak;
    let mut coeff = LPCPF_GAMMA;
    for value in &mut x[1..] {
        *value *= coeff;
        coeff *= LPCPF_GAMMA;
    }
    kiss_fftr(twiddles, &x, Ww, tmpbuf);

    //  apply post filter and measure energy before and after it

    let mut e_before = 1E-4;
    let mut e_after = 1E-4;
    for (P, bin) in Pw.iter_mut().zip(Ww.iter()) {
        e_before += *P;
        // The combined filter is sqrt(W * P), and its gain sqrt(W * P)^BETA is applied to a power
        *P *= powf(bin.power() * *P, LPCPF_BETA);
        e_after += *P;
    }

    //  apply gain factor to normalise energy, and LPC Energy

    let gain = e_before / e_after * E;
    for P in Pw.iter_mut() {
        *P *= gain;
    }

    //  add 3dB to first 1 kHz to account for LP effect of PF

    for P in &mut Pw[..FFT_ENC / 8] {
        *P *= 1.4 * 1.4;
    }
}

/*---------------------------------------------------------------------------*\

  FUNCTION....: interp_Wo()
  AUTHOR......: David Rowe, conversion by Matt Weeks
  DATE CREATED: 22 May 2012

  Interpolates centre 10ms sample of Wo and L samples given two
  samples 20ms apart. Assumes voicing is available for centre
  (interpolated) frame.

\*---------------------------------------------------------------------------*/

/// Return the model of a frame whose voicing bit is `voiced`
pub fn interp_Wo(
    mut voiced: bool,
    prev: MODEL, //  previous frames model params
    next: MODEL, //  next frames model params
) -> MODEL {
    //  trap corner case where voicing est is probably wrong

    if !prev.voiced && !next.voiced {
        voiced = false;
    }

    //  Wo depends on voicing of this and adjacent frames

    let Wo = match (voiced, prev.voiced, next.voiced) {
        (false, ..) => WO_MIN,
        (true, true, true) => 0.5 * prev.Wo + 0.5 * next.Wo,
        (true, true, false) => prev.Wo,
        (true, false, _) => next.Wo,
    };
    MODEL::new(Wo, voiced)
}

/*---------------------------------------------------------------------------*\

  FUNCTION....: interpolate_lsp_ver2()
  AUTHOR......: David Rowe, conversion by Matt Weeks
  DATE CREATED: 22 May 2012

  Weighted interpolation of LSPs.

\*---------------------------------------------------------------------------*/
pub fn interpolate_lsp_ver2(prev: &[f32; LPC_ORD], next: &[f32; LPC_ORD], weight: f32) -> [f32; LPC_ORD] {
    core::array::from_fn(|i| (1.0 - weight) * prev[i] + weight * next[i])
}

/*---------------------------------------------------------------------------*\

  FUNCTION....: apply_lpc_correction()
  AUTHOR......: David Rowe, conversion by Matt Weeks
  DATE CREATED: 22/8/2010

  Apply first harmonic LPC correction at decoder.  This helps improve
  low pitch males after LPC modelling, like hts1a and morig.

\*---------------------------------------------------------------------------*/
pub fn apply_lpc_correction(model: MODEL, A: &mut [f32]) {
    if model.Wo < (PI * 150.0 / 4000.0) {
        A[1] *= 0.032;
    }
}

/*---------------------------------------------------------------------------*\

  FUNCTION....: lsp_to_lpc()
  AUTHOR......: David Rowe, conversion by Matt Weeks
  DATE CREATED: 24/2/93

  This function converts LSP coefficients to LPC coefficients.  In the
  Speex code we worked out a way to simplify this significantly.

\*---------------------------------------------------------------------------*/
pub fn lsp_to_lpc(lsp: &[f32; LPC_ORD]) -> [f32; LPC_ORD + 1] {
    //  convert from radians to the x=cos(w) domain
    let freq = lsp.map(|w| sin_cos(w).1);

    let mut ak = [0.0; LPC_ORD + 1];
    let mut Wp = [[0.0; 4]; LPC_HALF];
    let mut last = [0.0; 2];
    let mut xin1 = 1.0;
    let mut xin2 = 1.0;

    //  reconstruct P(z) and Q(z) by cascading second order polynomials
    // in form 1 - 2xz(-1) +z(-2), where x is the LSP coefficient

    for a in &mut ak {
        for (i, n) in Wp.iter_mut().enumerate() {
            let xout1 = xin1 - 2.0 * freq[2 * i] * n[0] + n[1];
            let xout2 = xin2 - 2.0 * freq[2 * i + 1] * n[2] + n[3];
            *n = [xin1, n[0], xin2, n[2]];
            xin1 = xout1;
            xin2 = xout2;
        }
        let xout1 = xin1 + last[0];
        let xout2 = xin2 - last[1];
        *a = (xout1 + xout2) * 0.5;
        last = [xin1, xin2];

        xin1 = 0.0;
        xin2 = 0.0;
    }
    ak
}

/*---------------------------------------------------------------------------*\

  FUNCTION....: synthesise
  AUTHOR......: David Rowe, conversion by Matt Weeks
  DATE CREATED: 20/2/95

  Synthesise a speech signal in the frequency domain from the
  sinusodal model parameters.  Uses overlap-add with a trapezoidal
  window to smoothly interpolate betwen frames.

\*---------------------------------------------------------------------------*/

/// Advance `Sn_` by `N_SAMP` samples and add the harmonics in `scratch.A` and `scratch.phi`
pub fn synthesise(
    twiddles: &[COMP; FFT_SIZE],
    Sn_: &mut [f32; 2 * N_SAMP], //  time domain synthesised signal
    model: MODEL,                //  model parameters for this frame
    Pn: &[f32; 2 * N_SAMP],      //  time domain Parzen window
    scratch: &mut Scratch,
) {
    let Scratch {
        fft_in: Sw_,
        fft_out,
        A,
        phi,
        ..
    } = scratch;

    //  Update memories
    Sn_.copy_within(N_SAMP.., 0);

    //  Now set up frequency domain synthesised speech
    Sw_[..=FFT_DEC / 2].fill(COMP::ZERO);
    for l in 1..=model.L {
        let b = ((l as f32 * model.Wo * FFT_DEC as f32 / TWO_PI + 0.5) as usize).min(FFT_DEC / 2 - 1);
        let (sin, cos) = sin_cos(phi[l]);
        Sw_[b] = COMP {
            r: A[l] * cos,
            i: A[l] * sin,
        };
    }

    //  Perform inverse DFT
    kiss_fftri(twiddles, Sw_, fft_out);
    let sw_ = |j: usize| {
        if j.is_multiple_of(2) {
            Sw_[j / 2].r
        } else {
            Sw_[j / 2].i
        }
    };

    //  Overlap add to previous samples

    for i in 0..N_SAMP - 1 {
        Sn_[i] += sw_(FFT_DEC - N_SAMP + 1 + i) * Pn[i];
    }
    Sn_[N_SAMP - 1] += sw_(0) * Pn[N_SAMP - 1];
    for i in N_SAMP..2 * N_SAMP {
        Sn_[i] = sw_(i - N_SAMP + 1) * Pn[i];
    }
}

const BG_THRESH: f32 = 40.0; //  only consider low levels signals for bg_est
const BG_BETA: f32 = 0.1; //  averaging filter constant
const BG_MARGIN: f32 = 6.0; //  harmonics this far above BG noise are
//   randomised.  Helped make bg noise less
//   spikey (impulsive) for mmt1, but speech was
//               perhaps a little rougher.

/*---------------------------------------------------------------------------*\

  postfilter()

  The post filter is designed to help with speech corrupted by
  background noise.  The zero phase model tends to make speech with
  background noise sound "clicky".  With high levels of background
  noise the low level inter-formant parts of the spectrum will contain
  noise rather than speech harmonics, so modelling them as voiced
  (i.e. a continuous, non-random phase track) is inaccurate.

  Some codecs (like MBE) have a mixed voicing model that breaks the
  spectrum into voiced and unvoiced regions.  Several bits/frame
  (5-12) are required to transmit the frequency selective voicing
  information.  Mixed excitation also requires accurate voicing
  estimation (parameter estimators always break occasionally under
  exceptional conditions).

  In our case we use a post filter approach which requires no
  additional bits to be transmitted.  The decoder measures the average
  level of the background noise during unvoiced frames.  If a harmonic
  is less than this level it is made unvoiced by randomising it's
  phases.

  This idea is rather experimental.  Some potential problems that may
  happen:

  1/ If someone says "aaaaaaaahhhhhhhhh" will background estimator track
     up to speech level?  This would be a bad thing.

  2/ If background noise suddenly dissapears from the source speech does
     estimate drop quickly?  What is noise suddenly re-appears?

  3/ Background noise with a non-flat sepctrum.  Current algorithm just
     comsiders scpetrum as a whole, but this could be broken up into
     bands, each with their own estimator.

  4/ Males and females with the same level of background noise.  Check
     performance the same.  Changing Wo affects width of each band, may
     affect bg energy estimates.

  5/ Not sure what happens during long periods of voiced speech
     e.g. "sshhhhhhh"

\*---------------------------------------------------------------------------*/
pub fn postfilter(model: MODEL, bg_est: &mut f32, next_rand: &mut u32, A: &[f32], phi: &mut [f32]) {
    //  determine average energy across spectrum

    let mut e = 1E-12;
    for amplitude in &A[1..=model.L] {
        e += amplitude * amplitude;
    }
    e = 10.0 * log10f(e / model.L as f32);

    //  If beneath threhold, update bg estimate.  The idea
    // of the threshold is to prevent updating during high level
    // speech.

    if e < BG_THRESH && !model.voiced {
        *bg_est = *bg_est * (1.0 - BG_BETA) + e * BG_BETA;
    }

    //  now mess with phases during voiced frames to make any harmonics
    //  less then our background estimate unvoiced.

    if model.voiced {
        let thresh = exp10((*bg_est + BG_MARGIN) / 20.0);
        for m in 1..=model.L {
            if A[m] < thresh {
                phi[m] = (TWO_PI / CODEC2_RAND_MAX) * codec2_rand(next_rand);
            }
        }
    }
}

/*---------------------------------------------------------------------------*\

  FUNCTION....: bw_expand_lsps()
  AUTHOR......: David Rowe
  DATE CREATED: 22/8/2010

  Applies Bandwidth Expansion (BW) to a vector of LSPs.  Prevents any
  two LSPs getting too close together after quantisation.  We know
  from experiment that LSP quantisation errors < 12.5Hz (25Hz step
  size) are inaudible so we use that as the minimum LSP separation.

\*---------------------------------------------------------------------------*/

pub fn bw_expand_lsps(lsp: &mut [f32; LPC_ORD], min_sep_low: f32, min_sep_high: f32) {
    /* As quantiser gaps increased, larger BW expansion was required
       to prevent twinkly noises.  This may need more experiment for
       different quanstisers.
    */

    for i in 1..LPC_ORD {
        let min_sep_hz = if i < 4 { min_sep_low } else { min_sep_high };
        let min_sep = min_sep_hz * (PI / 4000.0);
        if lsp[i] - lsp[i - 1] < min_sep {
            lsp[i] = lsp[i - 1] + min_sep;
        }
    }
}

pub fn check_lsp_order(lsp: &mut [f32; LPC_ORD]) {
    let mut i = 1;
    while i < LPC_ORD {
        if lsp[i] < lsp[i - 1] {
            let tmp = lsp[i - 1];
            lsp[i - 1] = lsp[i] - 0.1;
            lsp[i] = tmp + 0.1;
            // The check restarts at the second pair, as in the C version
            i = 1;
        }
        i += 1;
    }
}

/*---------------------------------------------------------------------------*\
  FUNCTION....: encode_lsps_vq()
  AUTHOR......: David Rowe
  DATE CREATED: 15 Feb 2012
  Multi-stage VQ LSP quantiser developed by Jean-Marc Valin.
\*---------------------------------------------------------------------------*/

pub fn encode_lsps_vq(x: &[f32; LPC_ORD]) -> [u32; LSP_PRED_VQ_INDEXES] {
    let w = compute_weights(x);
    let n1 = find_nearest_weighted(&lspjvm1, x, &[1.0; LPC_ORD]);

    let first = &lspjvm1.as_chunks::<LPC_ORD>().0[n1];

    let mut err2 = [0.0; LPC_HALF];
    let mut err3 = [0.0; LPC_HALF];
    let mut w2 = [0.0; LPC_HALF];
    let mut w3 = [0.0; LPC_HALF];
    for i in 0..LPC_HALF {
        err2[i] = x[2 * i] - first[2 * i];
        err3[i] = x[2 * i + 1] - first[2 * i + 1];
        w2[i] = w[2 * i];
        w3[i] = w[2 * i + 1];
    }
    let n2 = find_nearest_weighted(&lspjvm2, &err2, &w2);
    let n3 = find_nearest_weighted(&lspjvm3, &err3, &w3);

    [n1 as u32, n2 as u32, n3 as u32]
}

/*---------------------------------------------------------------------------*\
  FUNCTION....: decode_lsps_vq()
  AUTHOR......: David Rowe
  DATE CREATED: 15 Feb 2012
\*---------------------------------------------------------------------------*/
pub fn decode_lsps_vq(indexes: &[u32; LSP_PRED_VQ_INDEXES]) -> [f32; LPC_ORD] {
    let [n1, n2, n3] = indexes.map(|index| index as usize);
    // The Xtensa LLVM backend fails on a bounds check of `lspjvm1` per element, so select the vectors before the loop
    let first = &lspjvm1.as_chunks::<LPC_ORD>().0[n1];
    let even = &lspjvm2.as_chunks::<LPC_HALF>().0[n2];
    let odd = &lspjvm3.as_chunks::<LPC_HALF>().0[n3];
    core::array::from_fn(|i| {
        let second = if i.is_multiple_of(2) { even } else { odd };
        first[i] + second[i / 2]
    })
}

/*---------------------------------------------------------------------------*\

  FUNCTION....: decode_WoE()
  AUTHOR......: Jean-Marc Valin & David Rowe
  DATE CREATED: 11 May 2012

  Joint Wo and LPC energy vector quantiser developed my Jean-Marc
  Valin.  Given index and states xq[], returns Wo & E, and updates
  states xq[].

\*---------------------------------------------------------------------------*/
pub fn decode_WoE(xq: &mut [f32; 2], n1: u32) -> (f32, f32) {
    update_WoE(xq, n1 as usize);
    // Repeated corrupt frames would overflow the energy to infinity
    xq[1] = xq[1].max(ENERGY_DB_MIN).min(ENERGY_DB_MAX);

    /* bit errors can make us go out of range leading to all sorts of
    probs like seg faults */

    let Wo = (powf(2.0, xq[0]) * (PI * 50.0) / 4000.0).min(WO_MAX).max(WO_MIN);
    (Wo, exp10(xq[1] / 10.0))
}
