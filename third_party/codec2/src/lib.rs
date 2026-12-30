// SPDX-License-Identifier: LGPL-2.1-only
// Modified on 2026-12-30: 1200 and 3200 bit/s only, and every buffer is part of `Codec2`

//! Codec 2 is an open source (LGPL 2.1) low bit rate speech codec.
//!
//! This is a pure rust port of the 1200 and 3200 bit/s modes of the original
//! [http://rowetel.com/codec2.html](http://rowetel.com/codec2.html) without allocation.
//!
//! # Basic Usage
//!
//! Write [`Codec2::EMPTY`] to static or heap memory and call [`Codec2::start`] with the mode, then repeatedly obtain
//! raw 8khz 16-bit audio samples and call `encode` to encode blocks of `samples_per_frame()` samples into
//! `bytes_per_frame()` bytes, in order. On the receiving end, start a Codec2 object and
//! repeatedly call `decode` to decompress each chunk of received bytes into the next samples.
//!
//! [`Codec2`] is about 26 KB, which is too large for the stack of most embedded targets.

#![no_std]
#![forbid(unsafe_code)]
#![allow(non_snake_case)]
#![allow(non_camel_case_types)]
#![allow(non_upper_case_globals)]
#![allow(clippy::approx_constant, clippy::excessive_precision)]
#![allow(clippy::manual_clamp, clippy::needless_range_loop, clippy::upper_case_acronyms)]

mod codebookd;
mod codebookge;
mod codebookjvm;
mod kiss_fft;
mod math;
mod nlp;
mod quantise;

use core::f32::consts::PI;

use kiss_fft::{COMP, FFT_SIZE, kiss_fft, make_twiddles};
use libm::{ceilf, log10f, sqrtf};
use math::sin_cos;
use nlp::NLP;
use quantise::*;

const WO_BITS: u32 = 7;
const WO_E_BITS: u32 = 8;
const E_BITS: u32 = 5;
const LSPD_BITS: u32 = 5;
const LSP_PRED_VQ_INDEXES: usize = 3;
const LSP_PRED_VQ_BITS: u32 = 9;

const TWO_PI: f32 = 2.0 * PI; //  mathematical constant
const MAX_AMP: usize = P_MAX / 2; //  maximum number of harmonics
const FFT_ENC: usize = FFT_SIZE; //  size of FFT used for encoder
const FFT_DEC: usize = FFT_SIZE; //  size of FFT used in decoder
const V_THRESH: f32 = 6.0; //  voicing threshold in dB
const LPC_ORD: usize = 10; //  LPC order

const FS: usize = 8000; //  sample rate
const N_SAMP: usize = 80; //  number of samples per 10ms frame
const M_PITCH: usize = 320; //  pitch estimation window size in samples
const P_MIN: usize = 20; //  minimum pitch period in samples
const P_MAX: usize = 160; //  maximum pitch period in samples
const WO_MIN: f32 = TWO_PI / P_MAX as f32;
const WO_MAX: f32 = TWO_PI / P_MIN as f32;
const NW: usize = 279; //  analysis window size in samples
const TW: usize = 40; //  trapezoidal synthesis window overlap

/// Codec mode (bitrate)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec2Mode {
    MODE_3200,
    MODE_1200,
}
use Codec2Mode::*;

impl Codec2Mode {
    /// The number of bytes in an encoded (compressed) frame
    pub const fn bytes_per_frame(self) -> usize {
        match self {
            MODE_3200 => 8,
            MODE_1200 => 6,
        }
    }

    /// Number of samples represented by an encoded (compressed) frame
    pub const fn samples_per_frame(self) -> usize {
        match self {
            MODE_3200 => 2 * N_SAMP,
            MODE_1200 => 4 * N_SAMP,
        }
    }
}

/// Sinusoidal model parameters of a 10 ms frame, whose amplitudes and phases are in [`Scratch`]
#[derive(Clone, Copy)]
struct MODEL {
    Wo: f32,      //  fundamental frequency estimate in radians
    L: usize,     //  number of harmonics
    voiced: bool, //  true if this frame is voiced
}

impl MODEL {
    /// Model without harmonics
    const EMPTY: Self = Self {
        Wo: 0.0,
        L: 0,
        voiced: false,
    };

    fn new(Wo: f32, voiced: bool) -> Self {
        Self {
            Wo,
            L: harmonics(Wo),
            voiced,
        }
    }
}

/// Number of harmonics of `Wo` below half of the sample rate, which is 79 for `WO_MIN`
fn harmonics(Wo: f32) -> usize {
    let L = (PI / Wo) as usize;
    if L as f32 * Wo >= PI { L - 1 } else { L }
}

/// Values computed once by `Codec2::start`
struct Tables {
    twiddles: [COMP; FFT_SIZE],
    w: [f32; M_PITCH],     //  time domain hamming window
    W: [f32; FFT_ENC],     //  DFT of w[]
    Pn: [f32; 2 * N_SAMP], //  trapezoidal synthesis window
}

struct Encoder {
    Sn: [f32; M_PITCH], //  input speech
    nlp: NLP,           //  pitch predictor states
    xq: [f32; 2],       //  joint pitch and energy VQ states
}

struct Decoder {
    Sn_: [f32; 2 * N_SAMP],    //  synthesised output speech
    ex_phase: f32,             //  excitation model phase track
    bg_est: f32,               //  background noise estimate for post filter
    next_rand: u32,            //  state of the generator for random phases
    prev_model: MODEL,         //  previous frame's model parameters
    prev_lsps: [f32; LPC_ORD], //  previous frame's LSPs
    prev_e: f32,               //  previous frame's LPC energy
    xq: [f32; 2],              //  joint pitch and energy VQ states
}

/// Buffers whose contents are undefined between frames
struct Scratch {
    fft_in: [COMP; FFT_SIZE],
    fft_out: [COMP; FFT_SIZE],
    spectrum: [COMP; FFT_SIZE],
    real: [f32; M_PITCH],
    A: [f32; MAX_AMP + 1],   //  amplitude of each harmonic
    phi: [f32; MAX_AMP + 1], //  phase of each harmonic
}

/// A Codec2 object for encoding or decoding audio
pub struct Codec2 {
    mode: Codec2Mode,
    tables: Tables,
    encoder: Encoder,
    decoder: Decoder,
    scratch: Scratch,
}

impl Codec2 {
    /// State that [`Codec2::start`] must initialise before the first frame.
    ///
    /// Every byte of it is zero, so an optimised build writes it with a memory fill.
    pub const EMPTY: Self = Self {
        mode: MODE_3200,
        tables: Tables {
            twiddles: [COMP::ZERO; FFT_SIZE],
            w: [0.0; M_PITCH],
            W: [0.0; FFT_ENC],
            Pn: [0.0; 2 * N_SAMP],
        },
        encoder: Encoder {
            Sn: [0.0; M_PITCH],
            nlp: NLP::EMPTY,
            xq: [0.0; 2],
        },
        decoder: Decoder {
            Sn_: [0.0; 2 * N_SAMP],
            ex_phase: 0.0,
            bg_est: 0.0,
            next_rand: 0,
            prev_model: MODEL::EMPTY,
            prev_lsps: [0.0; LPC_ORD],
            prev_e: 0.0,
            xq: [0.0; 2],
        },
        scratch: Scratch {
            fft_in: [COMP::ZERO; FFT_SIZE],
            fft_out: [COMP::ZERO; FFT_SIZE],
            spectrum: [COMP::ZERO; FFT_SIZE],
            real: [0.0; M_PITCH],
            A: [0.0; MAX_AMP + 1],
            phi: [0.0; MAX_AMP + 1],
        },
    };

    /// Start a new stream in `mode`, discarding the state of the previous one
    pub fn start(&mut self, mode: Codec2Mode) {
        self.mode = mode;

        make_twiddles(&mut self.tables.twiddles);
        make_analysis_window(&mut self.tables, &mut self.scratch);
        make_synthesis_window(&mut self.tables.Pn);

        self.encoder.Sn.fill(1.0);
        self.encoder.nlp.start();
        self.encoder.xq = [0.0; 2];

        self.decoder.Sn_.fill(0.0);
        self.decoder.ex_phase = 0.0;
        self.decoder.bg_est = 0.0;
        self.decoder.next_rand = 1;
        self.decoder.prev_model = MODEL::new(WO_MIN, false);
        for (i, lsp) in self.decoder.prev_lsps.iter_mut().enumerate() {
            *lsp = i as f32 * PI / (LPC_ORD as f32 + 1.0);
        }
        self.decoder.prev_e = 1.0;
        self.decoder.xq = [0.0; 2];
    }

    /// Reset the 1200 bit/s pitch and energy predictor (`xq`) before encoding the next frame.
    /// The decoder must call [`restart_decoder_prediction`](Self::restart_decoder_prediction) before the same frame.
    pub fn restart_encoder_prediction(&mut self) {
        self.encoder.xq = [0.0; 2];
    }

    /// Reset the 1200 bit/s pitch and energy predictor (`xq`) before decoding the next frame
    pub fn restart_decoder_prediction(&mut self) {
        self.decoder.xq = [0.0; 2];
    }

    /// Encodes `samples_per_frame()` speech samples at 8 kHz into `bytes_per_frame()` bytes.
    ///
    /// Panics if either slice is shorter.
    pub fn encode(&mut self, bits: &mut [u8], speech: &[i16]) {
        let bits = &mut bits[..self.mode.bytes_per_frame()];
        bits.fill(0);
        match self.mode {
            MODE_3200 => self.codec2_encode_3200(bits, speech),
            MODE_1200 => self.codec2_encode_1200(bits, speech),
        }
    }

    /// Decodes `bytes_per_frame()` bytes into `samples_per_frame()` speech samples at 8 kHz.
    ///
    /// Panics if either slice is shorter.
    pub fn decode(&mut self, speech: &mut [i16], bits: &[u8]) {
        match self.mode {
            MODE_3200 => self.codec2_decode_3200(speech, bits),
            MODE_1200 => self.codec2_decode_1200(speech, bits),
        }
    }

    /*---------------------------------------------------------------------------*\

      FUNCTION....: codec2_encode_3200
      AUTHOR......: David Rowe, conversion by Matt Weeks
      DATE CREATED: 13 Sep 2012

      Encodes 160 speech samples (20ms of speech) into 64 bits.

      The codec2 algorithm actually operates internally on 10ms (80
      sample) frames, so we run the encoding algorithm twice.  On the
      first frame we just send the voicing bits.  On the second frame we
      send all model parameters.  Compared to 2400 we use a larger number
      of bits for the LSPs and non-VQ pitch and energy.

      The bit allocation is:

        Parameter                      bits/frame
        --------------------------------------
        Harmonic magnitudes (LSPs)     50
        Pitch (Wo)                      7
        Energy                          5
        Voicing (10ms update)           2
        TOTAL                          64

    \*---------------------------------------------------------------------------*/
    fn codec2_encode_3200(&mut self, bits: &mut [u8], speech: &[i16]) {
        let mut nbit = 0;

        //  first 10ms analysis frame - we just want voicing
        let model = self.analyse_one_frame(speech);
        pack(bits, &mut nbit, model.voiced.into(), 1);

        //  second 10ms analysis frame
        let model = self.analyse_one_frame(&speech[N_SAMP..]);
        pack(bits, &mut nbit, model.voiced.into(), 1);
        pack(bits, &mut nbit, encode_Wo(model.Wo), WO_BITS);

        let (lsps, e) = speech_to_uq_lsps(&self.encoder.Sn, &self.tables.w, &mut self.scratch.real);
        pack(bits, &mut nbit, encode_energy(e), E_BITS);
        for index in encode_lspds_scalar(&lsps) {
            pack(bits, &mut nbit, index, LSPD_BITS);
        }
    }

    /*---------------------------------------------------------------------------*\

      FUNCTION....: codec2_decode_3200
      AUTHOR......: David Rowe, conversion by Matt Weeks
      DATE CREATED: 13 Sep 2012

      Decodes a frame of 64 bits into 160 samples (20ms) of speech.

    \*---------------------------------------------------------------------------*/
    fn codec2_decode_3200(&mut self, speech: &mut [i16], bits: &[u8]) {
        let mut nbit = 0;

        //  unpack bits from channel ------------------------------------

        let voiced: [bool; 2] = core::array::from_fn(|_| unpack(bits, &mut nbit, 1) != 0);
        let next_model = MODEL::new(decode_Wo(unpack(bits, &mut nbit, WO_BITS)), voiced[1]);
        let next_e = decode_energy(unpack(bits, &mut nbit, E_BITS));
        let lspd_indexes = core::array::from_fn(|_| unpack(bits, &mut nbit, LSPD_BITS));
        let next_lsps = decode_lspds_scalar(&lspd_indexes);

        //  interpolate ------------------------------------------------

        /* Wo, energy and LSPs are sampled every 20ms, so we interpolate just 1
        10ms frame between 20ms samples */

        let Decoder {
            prev_model,
            prev_lsps,
            prev_e,
            ..
        } = &self.decoder;
        let model = interp_Wo(voiced[0], *prev_model, next_model);
        let e = interp_energy(*prev_e, next_e);
        let lsps = interpolate_lsp_ver2(prev_lsps, &next_lsps, 0.5);

        self.synthesise_one_frame(&mut speech[..N_SAMP], model, &lsps, e);
        self.synthesise_one_frame(&mut speech[N_SAMP..2 * N_SAMP], next_model, &next_lsps, next_e);

        //  update memories for next frame ----------------------------

        self.decoder.prev_model = next_model;
        self.decoder.prev_e = next_e;
        self.decoder.prev_lsps = next_lsps;
    }

    /*---------------------------------------------------------------------------*\
      FUNCTION....: codec2_encode_1200
      AUTHOR......: David Rowe, conversion by Raphael Peters
      DATE CREATED: Nov 14 2011
      Encodes 320 speech samples (40ms of speech) into 48 bits.
      The codec2 algorithm actually operates internally on 10ms (80
      sample) frames, so we run the encoding algorithm four times:
      frame 0: voicing bit
      frame 1: voicing bit, joint VQ of Wo and E
      frame 2: voicing bit
      frame 3: voicing bit, joint VQ of Wo and E, VQ LSPs
      The bit allocation is:
        Parameter                      frame 2  frame 4   Total
        -------------------------------------------------------
        Harmonic magnitudes (LSPs)      0       27        27
        Energy+Wo                       8        8        16
        Voicing (10ms update)           2        2         4
        Spare                           0        1         1
        TOTAL                          10       38        48
    \*---------------------------------------------------------------------------*/
    fn codec2_encode_1200(&mut self, bits: &mut [u8], speech: &[i16]) {
        let mut nbit = 0;

        // frame 1: - voicing

        let model = self.analyse_one_frame(speech);
        pack(bits, &mut nbit, model.voiced.into(), 1);

        // frame 2: - voicing, joint Wo & E

        let model = self.analyse_one_frame(&speech[N_SAMP..]);
        pack(bits, &mut nbit, model.voiced.into(), 1);

        // need to run this just to get LPC energy
        let (_, e) = speech_to_uq_lsps(&self.encoder.Sn, &self.tables.w, &mut self.scratch.real);
        pack(
            bits,
            &mut nbit,
            encode_WoE(model.Wo, e, &mut self.encoder.xq),
            WO_E_BITS,
        );

        // frame 3: - voicing

        let model = self.analyse_one_frame(&speech[2 * N_SAMP..]);
        pack(bits, &mut nbit, model.voiced.into(), 1);

        // frame 4: - voicing, joint Wo & E, VQ LSPs

        let model = self.analyse_one_frame(&speech[3 * N_SAMP..]);
        pack(bits, &mut nbit, model.voiced.into(), 1);

        let (lsps, e) = speech_to_uq_lsps(&self.encoder.Sn, &self.tables.w, &mut self.scratch.real);
        pack(
            bits,
            &mut nbit,
            encode_WoE(model.Wo, e, &mut self.encoder.xq),
            WO_E_BITS,
        );
        for index in encode_lsps_vq(&lsps) {
            pack(bits, &mut nbit, index, LSP_PRED_VQ_BITS);
        }
        // The last bit is spare
    }

    /*---------------------------------------------------------------------------*\
      FUNCTION....: codec2_decode_1200
      AUTHOR......: David Rowe, conversion by Raphael Peters
      DATE CREATED: 14 Feb 2012
      Decodes frames of 48 bits into 320 samples (40ms) of speech.
    \*---------------------------------------------------------------------------*/
    fn codec2_decode_1200(&mut self, speech: &mut [i16], bits: &[u8]) {
        let mut nbit = 0;

        /* unpack bits from channel ------------------------------------*/

        let mut model = [MODEL::EMPTY; 4];
        let mut e = [0.0; 4];
        for i in [1, 3] {
            // The voicing bit of the frame before
            model[i - 1].voiced = unpack(bits, &mut nbit, 1) != 0;

            let voiced = unpack(bits, &mut nbit, 1) != 0;
            let (Wo, energy) = decode_WoE(&mut self.decoder.xq, unpack(bits, &mut nbit, WO_E_BITS));
            model[i] = MODEL::new(Wo, voiced);
            e[i] = energy;
        }

        let lsp_indexes = core::array::from_fn(|_| unpack(bits, &mut nbit, LSP_PRED_VQ_BITS));
        let mut next_lsps = decode_lsps_vq(&lsp_indexes);
        check_lsp_order(&mut next_lsps);
        bw_expand_lsps(&mut next_lsps, 50.0, 100.0);

        // interpolate

        /* Wo and energy are sampled every 20ms, so we interpolate just 1
        10ms frame between 20ms samples */

        model[0] = interp_Wo(model[0].voiced, self.decoder.prev_model, model[1]);
        e[0] = interp_energy(self.decoder.prev_e, e[1]);
        model[2] = interp_Wo(model[2].voiced, model[1], model[3]);
        e[2] = interp_energy(e[1], e[3]);

        /* LSPs are sampled every 40ms so we interpolate the 3 frames in
        between, then recover spectral amplitudes */

        for i in 0..4 {
            let lsps = if i == 3 {
                next_lsps
            } else {
                interpolate_lsp_ver2(&self.decoder.prev_lsps, &next_lsps, 0.25 + i as f32 * 0.25)
            };
            self.synthesise_one_frame(&mut speech[N_SAMP * i..N_SAMP * (i + 1)], model[i], &lsps, e[i]);
        }

        /* update memories for next frame ----------------------------*/

        self.decoder.prev_model = model[3];
        self.decoder.prev_e = e[3];
        self.decoder.prev_lsps = next_lsps;
    }

    /*---------------------------------------------------------------------------* \

      FUNCTION....: analyse_one_frame()
      AUTHOR......: David Rowe, conversion by Matt Weeks
      DATE CREATED: 23/8/2010

      Extract sinusoidal model parameters from 80 speech samples (10ms of
      speech).

    \*---------------------------------------------------------------------------*/

    /// Return the model of the first `N_SAMP` samples of `speech` and write its amplitudes to `scratch.A`
    fn analyse_one_frame(&mut self, speech: &[i16]) -> MODEL {
        let Self {
            tables,
            encoder: Encoder { Sn, nlp, .. },
            scratch,
            ..
        } = self;
        let Scratch {
            fft_in,
            fft_out,
            spectrum: Sw,
            A,
            ..
        } = scratch;

        //  Read input speech
        Sn.copy_within(N_SAMP.., 0);
        for (sample, input) in Sn[M_PITCH - N_SAMP..].iter_mut().zip(&speech[..N_SAMP]) {
            *sample = f32::from(*input);
        }
        dft_speech(tables, Sn, fft_in, Sw);

        //  Estimate pitch
        let pitch = nlp.nlp(&tables.twiddles, Sn, fft_in, fft_out);

        //  estimate model parameters
        let mut model = two_stage_pitch_refinement(TWO_PI / pitch, Sw);
        estimate_amplitudes(model, Sw, A);
        model.voiced = est_voicing_mbe(model, Sw, &tables.W, A);
        model
    }

    /*---------------------------------------------------------------------------* \

      FUNCTION....: synthesise_one_frame()
      AUTHOR......: David Rowe, conversion by Matt Weeks
      DATE CREATED: 23/8/2010

      Synthesise 80 speech samples (10ms) from model parameters.

    \*---------------------------------------------------------------------------*/
    fn synthesise_one_frame(&mut self, speech: &mut [i16], model: MODEL, lsps: &[f32; LPC_ORD], e: f32) {
        let Self {
            tables,
            decoder,
            scratch,
            ..
        } = self;

        //  recover spectral amplitudes
        let ak = lsp_to_lpc(lsps);
        aks_to_M2(&tables.twiddles, &ak, model, e, scratch);
        apply_lpc_correction(model, &mut scratch.A);

        //  LPC based phase synthesis
        phase_synth_zero_order(
            model,
            &mut decoder.ex_phase,
            &mut decoder.next_rand,
            &scratch.spectrum,
            &mut scratch.phi,
        );

        postfilter(
            model,
            &mut decoder.bg_est,
            &mut decoder.next_rand,
            &scratch.A,
            &mut scratch.phi,
        );
        synthesise(&tables.twiddles, &mut decoder.Sn_, model, &tables.Pn, scratch);

        let output = &mut decoder.Sn_[..N_SAMP];
        ear_protection(output);

        for (sample, &value) in speech.iter_mut().zip(output.iter()) {
            *sample = value.max(-32767.0).min(32767.0) as i16;
        }
    }
}

/*---------------------------------------------------------------------------*\

  FUNCTION....: make_synthesis_window
  AUTHOR......: David Rowe, conversion by Matt Weeks
  DATE CREATED: 11/5/94

  Init function that generates the trapezoidal (Parzen) sythesis window.

\*---------------------------------------------------------------------------*/
fn make_synthesis_window(Pn: &mut [f32; 2 * N_SAMP]) {
    //  Generate Parzen window in time domain
    Pn.fill(0.0);
    let step = 1.0 / (2 * TW) as f32;
    let mut win = 0.0;
    for value in &mut Pn[N_SAMP / 2 - TW..N_SAMP / 2 + TW] {
        *value = win;
        win += step;
    }
    Pn[N_SAMP / 2 + TW..3 * N_SAMP / 2 - TW].fill(1.0);
    win = 1.0;
    for value in &mut Pn[3 * N_SAMP / 2 - TW..3 * N_SAMP / 2 + TW] {
        *value = win;
        win -= step;
    }
}

/// Compute `w` and `W` from `twiddles`
fn make_analysis_window(tables: &mut Tables, scratch: &mut Scratch) {
    let Tables { twiddles, w, W, .. } = tables;

    /*
       Generate Hamming window centered on M-sample pitch analysis window

    0            M/2           M-1
    |-------------|-------------|
          |-------|-------|
              nw samples

       All our analysis/synthsis is centred on the M/2 sample.
    */

    w.fill(0.0);
    let mut m = 0.0;
    for (j, value) in w[M_PITCH / 2 - NW / 2..M_PITCH / 2 + NW / 2].iter_mut().enumerate() {
        *value = 0.5 - 0.5 * sin_cos(TWO_PI * j as f32 / (NW as f32 - 1.0)).1;
        m += *value * *value;
    }

    /* Normalise - makes freq domain amplitude estimation straight
    forward */

    m = 1.0 / sqrtf(m * FFT_ENC as f32);
    for value in w.iter_mut() {
        *value *= m;
    }

    /*
       Generate DFT of analysis window, used for later processing.  Note
       we modulo FFT_ENC shift the time domain window w[], this makes the
       imaginary part of the DFT W[] equal to zero as the shifted w[] is
       even about the n=0 time axis if nw is odd.  Having the imag part
       of the DFT W[] makes computation easier.

       0                      FFT_ENC-1
       |-------------------------|

        ----\               /----
             \             /
              \           /          <- shifted version of window w[n]
               \         /
                \       /
                 -------

       |---------|     |---------|
         nw/2              nw/2
    */

    let wshift = &mut scratch.fft_in;
    wshift.fill(COMP::ZERO);
    for i in 0..NW / 2 {
        wshift[i].r = w[i + M_PITCH / 2];
        wshift[FFT_ENC - NW / 2 + i].r = w[M_PITCH / 2 - NW / 2 + i];
    }

    let temp = &mut scratch.fft_out;
    kiss_fft(twiddles, wshift, temp);

    /*
        Re-arrange W[] to be symmetrical about FFT_ENC/2.  Makes later
        analysis convenient.

     Before:


       0                 FFT_ENC-1
       |----------|---------|
       __                   _
         \                 /
          \_______________/

     After:

       0                 FFT_ENC-1
       |----------|---------|
                 ___
                /   \
       ________/     \_______

    */

    for i in 0..FFT_ENC / 2 {
        W[i] = temp[i + FFT_ENC / 2].r;
        W[i + FFT_ENC / 2] = temp[i].r;
    }
}

/*---------------------------------------------------------------------------*\

  FUNCTION....: dft_speech
  AUTHOR......: David Rowe, conversion by Matt Weeks
  DATE CREATED: 27/5/94

  Finds the DFT of the current speech input speech frame.

\*---------------------------------------------------------------------------*/
fn dft_speech(tables: &Tables, Sn: &[f32; M_PITCH], fft_in: &mut [COMP; FFT_SIZE], Sw: &mut [COMP; FFT_SIZE]) {
    /* Centre analysis window on time axis, we need to arrange input
    to FFT this way to make FFT phases correct */

    fft_in.fill(COMP::ZERO);
    for i in 0..NW / 2 {
        //  move 2nd half to start of FFT input vector
        let second = i + M_PITCH / 2;
        fft_in[i].r = Sn[second] * tables.w[second];

        //  move 1st half to end of FFT input vector
        let first = i + M_PITCH / 2 - NW / 2;
        fft_in[FFT_ENC - NW / 2 + i].r = Sn[first] * tables.w[first];
    }

    kiss_fft(&tables.twiddles, fft_in, Sw);
}

const WordSize: u32 = 8;
const IndexMask: u32 = 0x7;
const ShiftRight: u32 = 3;

/** Pack a bit field into a bit string, encoding the field in Gray code.
 *
 * The output is an array of unsigned char data. The fields are efficiently
 * packed into the bit string. The Gray coding is a naive attempt to reduce
 * the effect of single-bit errors, we expect to do a better job as the
 * codec develops.
 *
 * This code would be simpler if it just set one bit at a time in the string,
 * but would hit the same cache line more often. I'm not sure the complexity
 * gains us anything here.
 */
fn pack(
    bitArray: &mut [u8], //  The output bit string.
    bitIndex: &mut u32,  //  Index into the string in BITS, not bytes.
    field: u32,          //  The bit field to be packed.
    mut fieldWidth: u32, //  Width of the field in BITS, not bytes.
) {
    //  Convert the field to Gray code
    let field = (field >> 1) ^ field;

    while fieldWidth != 0 {
        let bI = *bitIndex;
        let bitsLeft = WordSize - (bI & IndexMask);
        let sliceWidth = bitsLeft.min(fieldWidth);
        let wordIndex = (bI >> ShiftRight) as usize;

        bitArray[wordIndex] |= ((field >> (fieldWidth - sliceWidth)) << (bitsLeft - sliceWidth)) as u8;

        *bitIndex = bI + sliceWidth;
        fieldWidth -= sliceWidth;
    }
}

/** Unpack a field from a bit string, converting from Gray code to binary.
 *
 */
fn unpack(
    bitArray: &[u8],     //  The input bit string.
    bitIndex: &mut u32,  //  Index into the string in BITS, not bytes.
    mut fieldWidth: u32, //  Width of the field in BITS, not bytes.
) -> u32 {
    let mut field = 0;
    while fieldWidth != 0 {
        let bI = *bitIndex;
        let bitsLeft = WordSize - (bI & IndexMask);
        let sliceWidth = bitsLeft.min(fieldWidth);
        let word = u32::from(bitArray[(bI >> ShiftRight) as usize]);

        field |= ((word >> (bitsLeft - sliceWidth)) & ((1 << sliceWidth) - 1)) << (fieldWidth - sliceWidth);

        *bitIndex = bI + sliceWidth;
        fieldWidth -= sliceWidth;
    }

    //  Convert from Gray code to binary. Works for maximum 16-bit fields.
    let mut t = field ^ (field >> 8);
    t ^= t >> 4;
    t ^= t >> 2;
    t ^= t >> 1;
    t
}

/*---------------------------------------------------------------------------* \

  FUNCTION....: ear_protection()
  AUTHOR......: David Rowe, conversion by Matt Weeks
  DATE CREATED: Nov 7 2012

  Limits output level to protect ears when there are bit errors or the input
  is overdriven.  This doesn't correct or mask bit errors, just reduces the
  worst of their damage.

\*---------------------------------------------------------------------------*/
fn ear_protection(in_out: &mut [f32]) {
    //  find maximum sample in frame

    let mut max_sample = 0.0;
    for &sample in in_out.iter() {
        if sample > max_sample {
            max_sample = sample;
        }
    }

    //  determine how far above set point

    let over = max_sample / 30000.0;

    /* If we are x dB over set point we reduce level by 2x dB, this
    attenuates major excursions in amplitude (likely to be caused
    by bit errors) more than smaller ones */

    if over > 1.0 {
        let gain = 1.0 / (over * over);
        for sample in in_out {
            *sample *= gain;
        }
    }
}

/*---------------------------------------------------------------------------*\

  est_voicing_mbe()

  Returns true if the frame is voiced, from the error of the MBE cost
  function for a fiven F0.

  Note: I think a lot of the operations below can be simplified as
  W[].i = 0 and has been normalised such that den always equals 1.

\*---------------------------------------------------------------------------*/
fn est_voicing_mbe(model: MODEL, Sw: &[COMP; FFT_SIZE], W: &[f32; FFT_ENC], A: &[f32]) -> bool {
    /// Energy of the harmonics in `A`
    fn energy(A: &[f32]) -> f32 {
        let mut sum = 1E-4;
        for amplitude in A {
            sum += amplitude * amplitude;
        }
        sum
    }

    let l_1000hz = model.L * 1000 / (FS / 2);
    let sig = energy(&A[1..=l_1000hz]);

    let Wo = model.Wo;
    let mut error = 1E-4; //accumulated error between original and synthesised

    //  Just test across the harmonics in the first 1000 Hz

    for l in 1..=l_1000hz {
        let al = ceilf((l as f32 - 0.5) * Wo * FFT_ENC as f32 / TWO_PI) as usize;
        let bl = ceilf((l as f32 + 0.5) * Wo * FFT_ENC as f32 / TWO_PI) as usize;

        // centers Hw[] about current harmonic
        let offset = (FFT_ENC as f32 / 2.0 - l as f32 * Wo * FFT_ENC as f32 / TWO_PI + 0.5) as usize;

        //  Estimate amplitude of harmonic assuming harmonic is totally voiced

        let mut Am = COMP::ZERO; // amplitude sample for this band
        let mut den = 0.0; //denominator of Am expression
        for m in al..bl {
            let window = W[offset + m];
            Am.r += Sw[m].r * window;
            Am.i += Sw[m].i * window;
            den += window * window;
        }
        Am.r /= den;
        Am.i /= den;

        //  Determine error between estimated harmonic and original

        for m in al..bl {
            let window = W[offset + m];
            let Ew = COMP {
                r: Sw[m].r - Am.r * window,
                i: Sw[m].i - Am.i * window,
            };
            error += Ew.power();
        }
    }

    let mut voiced = 10.0 * log10f(sig / error) > V_THRESH;

    //  post processing, helps clean up some voicing errors ------------------

    /*
       Determine the ratio of low freqency to high frequency energy,
       voiced speech tends to be dominated by low frequency energy,
       unvoiced by high frequency. This measure can be used to
       determine if we have made any gross errors.
    */

    let l_2000hz = model.L * 2000 / (FS / 2);
    let elow = energy(&A[1..=l_2000hz]);
    let ehigh = energy(&A[l_2000hz..=model.L]);
    let eratio = 10.0 * log10f(elow / ehigh);

    /* Look for Type 1 errors, strongly V speech that has been
    accidentally declared UV */

    if eratio > 10.0 {
        voiced = true;
    }

    /* Look for Type 2 errors, strongly UV speech that has been
    accidentally declared V */

    if eratio < -10.0 {
        voiced = false;
    }

    /* A common source of Type 2 errors is the pitch estimator
    gives a low (50Hz) estimate for UV speech, which gives a
    good match with noise due to the close harmoonic spacing.
    These errors are much more common than people with 50Hz3
    pitch, so we have just a small eratio threshold. */

    let sixty = 60.0 * TWO_PI / FS as f32;
    if eratio < -4.0 && Wo <= sixty {
        voiced = false;
    }

    voiced
}

/*---------------------------------------------------------------------------*\

  FUNCTION....: estimate_amplitudes
  AUTHOR......: David Rowe, conversion by Matt Weeks
  DATE CREATED: 27/5/94

  Estimates the complex amplitudes of the harmonics.

\*---------------------------------------------------------------------------*/
fn estimate_amplitudes(model: MODEL, Sw: &[COMP; FFT_SIZE], A: &mut [f32]) {
    let one_on_r = FFT_ENC as f32 / TWO_PI;

    for m in 1..=model.L {
        // bounds of current harmonic
        let am = ((m as f32 - 0.5) * model.Wo * one_on_r + 0.5) as usize;
        let bm = ((m as f32 + 0.5) * model.Wo * one_on_r + 0.5) as usize;

        //  Estimate ampltude of harmonic

        let mut den = 0.0; // denominator of amplitude expression
        for bin in &Sw[am..bm] {
            den += bin.power();
        }
        A[m] = sqrtf(den);
    }
}

/*---------------------------------------------------------------------------*\

  FUNCTION....: two_stage_pitch_refinement
  AUTHOR......: David Rowe, conversion by Matt Weeks
  DATE CREATED: 27/5/94

  Refines the current pitch estimate using the harmonic sum pitch
  estimation technique.

\*---------------------------------------------------------------------------*/

/// Return an unvoiced model with the pitch refined from the estimate `Wo`
fn two_stage_pitch_refinement(Wo: f32, Sw: &[COMP; FFT_SIZE]) -> MODEL {
    //  Coarse refinement
    let pitch = TWO_PI / Wo;
    let Wo = hs_pitch_refinement(Wo, Sw, pitch - 5.0, pitch + 5.0, 1.0);

    //  Fine refinement
    let pitch = TWO_PI / Wo;
    let Wo = hs_pitch_refinement(Wo, Sw, pitch - 1.0, pitch + 1.0, 0.25);

    //  Limit range
    let Wo = Wo.max(WO_MIN).min(WO_MAX);
    let mut model = MODEL::new(Wo, false);

    //  trap occasional round off issues with floorf()
    if Wo * model.L as f32 >= 0.95 * PI {
        model.L -= 1;
    }
    model
}

/*---------------------------------------------------------------------------*\

 FUNCTION....: hs_pitch_refinement
 AUTHOR......: David Rowe, conversion by Matt Weeks
 DATE CREATED: 27/5/94

 Harmonic sum pitch refinement function.

 pmin   pitch search range minimum
 pmax	pitch search range maximum
 step   pitch search step size
 Wo	current pitch estimate

\*---------------------------------------------------------------------------*/

/// Return the refined pitch estimate
fn hs_pitch_refinement(Wo: f32, Sw: &[COMP; FFT_SIZE], pmin: f32, pmax: f32, pstep: f32) -> f32 {
    //  Initialisation

    let L = harmonics(Wo); //  use initial pitch est. for L
    let mut Wom = Wo; // Wo that maximises E
    let mut Em = 0.0; // mamimum energy
    let one_on_r = FFT_ENC as f32 / TWO_PI; // number of bins/rad

    //  Determine harmonic sum for a range of Wo values
    let mut p = pmin; // current pitch
    while p <= pmax {
        let mut E = 0.0; //energy for current pitch
        let Wo = TWO_PI / p; // current "test" fundamental freq.

        //  Sum harmonic magnitudes
        let bFloat = Wo * one_on_r;
        let mut currentBFloat = bFloat;
        for _ in 0..L {
            // bin for current harmonic centre
            let b = (currentBFloat + 0.5) as usize;
            E += Sw[b].power();
            currentBFloat += bFloat;
        }

        //  Compare to see if this is a maximum
        if E > Em {
            Em = E;
            Wom = Wo;
        }
        p += pstep;
    }

    Wom
}
