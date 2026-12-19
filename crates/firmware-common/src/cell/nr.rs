//! NR synchronisation signal block reception at 15 kHz subcarrier spacing: PSS and SSS
//! (38.211 7.4.2), PBCH DMRS (38.211 7.4.1.4), PBCH demodulation (38.211 7.3.3) and MIB decoding
//! (38.212 7.1, 38.331 6.2.2) for a burst of at most 4 blocks.
//!
//! The SSB is received through the 15.36 MS/s resampler and 1024-point FFT of the LTE downlink,
//! which share the 15 kHz numerology, with the SSB centre on the LO.

use alloc::vec;
use alloc::vec::Vec;
use core::f32::consts::{FRAC_1_SQRT_2, PI};

use super::dl::{WIDE_RATE_HZ, WideResampler, capture_mean};
use super::fec::{CRC24C, bits_value, crc};
use super::fft::Fft;
use super::gold::Gold;
use super::polar::PolarCode;
use super::{Cplx, Samples};

/// Subcarriers of an SSB
pub const SSB_SUBCARRIERS: usize = 240;
/// OFDM symbols of an SSB
const SSB_SYMBOLS: usize = 4;
/// FFT length at [`WIDE_RATE_HZ`] for 15 kHz subcarriers
const FFT: usize = 1024;
/// Cyclic prefix of the symbols inside an SSB, in samples at [`WIDE_RATE_HZ`]
const CP: usize = 72;
/// Samples taken from the cyclic prefix before each useful part
const ADVANCE: usize = 8;
/// First subcarrier of the PSS and SSS in the SSB
const SYNC_FIRST: usize = 56;
/// PBCH bits of an SSB, `M_bit`
const PBCH_BITS: usize = 864;
/// PBCH payload bits `A`
const PAYLOAD_BITS: usize = 32;
/// PBCH payload interleaver pattern `G(j)` (38.212 Table 7.1.1-1)
const PAYLOAD_INTERLEAVER: [u8; 32] = [
    16, 23, 18, 17, 8, 30, 10, 6, 24, 7, 0, 5, 3, 2, 1, 4, 9, 11, 12, 13, 14, 15, 19, 20, 21, 22, 25, 26, 27, 28,
    29, 31,
];

/// NR PSS `d(n)` for `nid2` (38.211 7.4.2.2.1)
#[must_use]
pub fn pss(nid2: u16) -> [i8; 127] {
    let x = m_sequence([0, 1, 1, 0, 1, 1, 1], |x, i| x[i + 4] ^ x[i]);
    let mut d = [0i8; 127];
    for (n, value) in d.iter_mut().enumerate() {
        *value = 1 - 2 * x[(n + 43 * usize::from(nid2)) % 127] as i8;
    }
    d
}

/// NR SSS `d(n)` for `nid1` and `nid2` (38.211 7.4.2.3.1)
#[must_use]
pub fn sss(nid1: u16, nid2: u16) -> [i8; 127] {
    let x0 = m_sequence([1, 0, 0, 0, 0, 0, 0], |x, i| x[i + 4] ^ x[i]);
    let x1 = m_sequence([1, 0, 0, 0, 0, 0, 0], |x, i| x[i + 1] ^ x[i]);
    let m0 = 15 * usize::from(nid1 / 112) + 5 * usize::from(nid2);
    let m1 = usize::from(nid1 % 112);
    let mut d = [0i8; 127];
    for (n, value) in d.iter_mut().enumerate() {
        *value = (1 - 2 * x0[(n + m0) % 127] as i8) * (1 - 2 * x1[(n + m1) % 127] as i8);
    }
    d
}

/// Length-127 m-sequence from 7 initial values and the recursion `x(i + 7) = step(x, i)`
fn m_sequence(init: [u8; 7], step: impl Fn(&[u8], usize) -> u8) -> [u8; 127] {
    let mut x = [0u8; 134];
    x[..7].copy_from_slice(&init);
    for i in 0..127 {
        x[i + 7] = step(&x, i);
    }
    let mut out = [0u8; 127];
    out.copy_from_slice(&x[..127]);
    out
}

/// Master information block fields (38.331 6.2.2) and the PBCH timing bits (38.212 7.1.1)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NrMib {
    pub sfn: u16,
    pub half_frame: bool,
    /// SSB index from the PBCH DMRS
    pub ssb_index: u8,
    /// `subCarrierSpacingCommon` is 30 kHz rather than 15 kHz
    pub scs_common_30khz: bool,
    /// `k_SSB` with its fifth bit from the PBCH payload
    pub k_ssb: u8,
    /// `dmrs-TypeA-Position` is 3 rather than 2
    pub dmrs_type_a_pos3: bool,
    /// `controlResourceSetZero`
    pub coreset_zero: u8,
    /// `searchSpaceZero`
    pub search_space_zero: u8,
    pub cell_barred: bool,
}

/// Physical cell identity from the SSS and the ratio of its metric to the next strongest
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NrCell {
    pub pci: u16,
    pub sss_ratio: f32,
}

/// SSB receiver holding the resource grid of the last received block
pub struct SsbReceiver {
    resampler: WideResampler,
    fft: Fft,
    buf: Vec<Cplx>,
    /// `SSB_SYMBOLS` rows of [`SSB_SUBCARRIERS`]
    grid: Vec<Cplx>,
}

impl Default for SsbReceiver {
    fn default() -> Self {
        Self::new()
    }
}

impl SsbReceiver {
    #[must_use]
    pub fn new() -> Self {
        Self {
            resampler: WideResampler::new(),
            fft: Fft::new(FFT),
            buf: vec![Cplx::default(); FFT],
            grid: vec![Cplx::default(); SSB_SYMBOLS * SSB_SUBCARRIERS],
        }
    }

    /// Demodulate the first `symbols` symbols of the SSB whose PSS useful part starts at capture time
    /// `pss_start` in 16 MS/s samples, with the carrier offset `cfo_hz` removed.
    /// Returns the residual carrier offset measured on the cyclic prefixes, `None` when a symbol
    /// leaves the capture.
    pub fn receive(&mut self, src: &impl Samples, pss_start: f32, cfo_hz: f32, symbols: usize) -> Option<f32> {
        let dc = capture_mean(src);
        let origin = WideResampler::output_at(pss_start);
        let step = -2.0 * PI * cfo_hz / WIDE_RATE_HZ as f32;
        let mut prefix = Cplx::default();
        let mut cp = vec![Cplx::default(); CP + FFT];
        for l in 0..symbols.min(SSB_SYMBOLS) {
            let useful = origin + (l * (FFT + CP)) as isize;
            let first = useful - CP as isize;
            if !self.resampler.run(src, dc, first, &mut cp) {
                return None;
            }
            rotate(&mut cp, step, first);
            for i in 0..CP {
                prefix += cp[i + FFT] * cp[i].conj();
            }
            self.buf.copy_from_slice(&cp[CP - ADVANCE..CP - ADVANCE + FFT]);
            self.fft.forward(&mut self.buf);
            let row = &mut self.grid[l * SSB_SUBCARRIERS..(l + 1) * SSB_SUBCARRIERS];
            for (k, value) in row.iter_mut().enumerate() {
                let offset = k as isize - (SSB_SUBCARRIERS / 2) as isize;
                *value = self.buf[offset.rem_euclid(FFT as isize) as usize];
            }
        }
        Some(prefix.arg() * WIDE_RATE_HZ as f32 / (2.0 * PI * FFT as f32))
    }

    /// Resource element `k` of SSB symbol `l`
    #[must_use]
    pub fn re(&self, l: usize, k: usize) -> Cplx {
        self.grid[l * SSB_SUBCARRIERS + k]
    }

    /// Coherent correlation of SSB symbol 0 with the PSS of `nid2`, relative to the symbol power
    #[must_use]
    pub fn pss_metric(&self, nid2: u16) -> f32 {
        let d = pss(nid2);
        let mut sum = Cplx::default();
        let mut power = 0.0;
        for (n, &value) in d.iter().enumerate() {
            let y = self.re(0, SYNC_FIRST + n);
            sum += y.scale(f32::from(value));
            power += y.norm_sqr();
        }
        sum.norm_sqr() / (127.0 * power.max(1e-12))
    }

    /// Cell identity from the SSS of symbol 2, equalised by the PSS of `nid2` in symbol 0
    #[must_use]
    pub fn cell(&self, nid2: u16) -> NrCell {
        let p = pss(nid2);
        let h: Vec<Cplx> = (0..127).map(|n| self.re(0, SYNC_FIRST + n).scale(f32::from(p[n]))).collect();
        let z: Vec<Cplx> = (0..127).map(|n| self.re(2, SYNC_FIRST + n) * h[n].conj()).collect();
        let mut best = (0.0f32, 0u16);
        let mut second = 0.0f32;
        for nid1 in 0..336 {
            let d = sss(nid1, nid2);
            // The magnitude allows a common phase rotation between symbols 0 and 2
            let sum = z.iter().zip(&d).fold(Cplx::default(), |acc, (v, &s)| acc + v.scale(f32::from(s)));
            let metric = sum.norm_sqr();
            if metric > best.0 {
                second = best.0;
                best = (metric, nid1);
            } else if metric > second {
                second = metric;
            }
        }
        NrCell { pci: 3 * best.1 + nid2, sss_ratio: best.0 / second.max(1e-12) }
    }

    /// MIB of the SSB of cell `pci`, `None` when the PBCH CRC fails
    pub fn mib(&self, pci: u16) -> Option<NrMib> {
        let v = usize::from(pci % 4);
        let (dmrs, data) = pbch_positions(v);
        let mut best = (0.0f32, 0u32);
        for hypothesis in 0..8u32 {
            let reference = dmrs_sequence(pci, hypothesis);
            let mut metric = 0.0;
            for group in dmrs.chunks(12).zip(reference.chunks(12)) {
                let sum = group.0.iter().zip(group.1).fold(Cplx::default(), |acc, (&(l, k), &r)| acc + self.re(l, k) * r.conj());
                metric += libm::sqrtf(sum.norm_sqr());
            }
            if metric > best.0 {
                best = (metric, hypothesis);
            }
        }
        let hypothesis = best.1;
        let reference = dmrs_sequence(pci, hypothesis);
        let mut channel = vec![Cplx::default(); SSB_SYMBOLS * SSB_SUBCARRIERS];
        for l in 1..SSB_SYMBOLS {
            let pilots: Vec<(usize, Cplx)> = dmrs
                .iter()
                .zip(&reference)
                .filter(|((pl, _), _)| *pl == l)
                .map(|(&(_, k), &r)| (k, self.re(l, k) * r.conj()))
                .collect();
            interpolate(&pilots, &mut channel[l * SSB_SUBCARRIERS..(l + 1) * SSB_SUBCARRIERS]);
        }
        let ssb_index = (hypothesis % 4) as u8;
        let mut soft = Vec::with_capacity(PBCH_BITS);
        for &(l, k) in &data {
            let z = self.re(l, k) * channel[l * SSB_SUBCARRIERS + k].conj();
            soft.push(z.re);
            soft.push(z.im);
        }
        let mut gold = Gold::new(u32::from(pci));
        gold.skip(usize::from(ssb_index) * PBCH_BITS);
        for value in &mut soft {
            if gold.next_bit() == 1 {
                *value = -*value;
            }
        }
        let code = PolarCode::new(PAYLOAD_BITS + 24, PBCH_BITS)?;
        let bits = code.decode(&soft);
        let (payload, parity) = bits.split_at(PAYLOAD_BITS);
        if crc(payload, CRC24C, 24) != bits_value(parity) {
            return None;
        }
        let mib = parse_payload(payload, pci, ssb_index)?;
        // With at most 4 SSBs the DMRS hypothesis carries the half frame (38.211 7.4.1.4.1)
        (mib.half_frame == (hypothesis >= 4)).then_some(mib)
    }
}

impl SsbReceiver {
    /// Residual carrier offset in Hz of cell `pci`, from the PBCH DMRS phase step between SSB
    /// symbols 1 and 3 received at LO frequency `lo_hz`, after removing the carrier phase step of
    /// 38.211 5.4 between the symbols.
    /// The DMRS of other cells on the carrier do not correlate with the reference, so a co-channel
    /// cell does not bias the estimate as it does the cyclic prefix estimate.
    #[must_use]
    pub fn pbch_cfo(&self, pci: u16, lo_hz: u64) -> f32 {
        let v = usize::from(pci % 4);
        let (dmrs, _) = pbch_positions(v);
        let mut best = (0.0f32, Cplx::default());
        for hypothesis in 0..8u32 {
            let reference = dmrs_sequence(pci, hypothesis);
            let pilot = |l: usize| {
                dmrs.iter().zip(&reference).filter(move |((pl, _), _)| *pl == l).map(|(&(l, k), &r)| self.re(l, k) * r.conj())
            };
            let step = pilot(3).zip(pilot(1)).fold(Cplx::default(), |acc, (b, a)| acc + b * a.conj());
            let metric = step.norm_sqr();
            if metric > best.0 {
                best = (metric, step);
            }
        }
        let spacing = 2 * (CP + FFT) as u64;
        let carrier = (lo_hz * spacing % WIDE_RATE_HZ as u64) as f32 / WIDE_RATE_HZ as f32;
        let step = best.1 * Cplx::expj(2.0 * PI * carrier);
        step.arg() * WIDE_RATE_HZ as f32 / (2.0 * PI * spacing as f32)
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

/// PBCH DMRS and data resource elements as `(symbol, subcarrier)` in mapping order, first by
/// subcarrier and then by symbol (38.211 7.4.3.1).
fn pbch_positions(v: usize) -> (Vec<(usize, usize)>, Vec<(usize, usize)>) {
    let mut dmrs = Vec::with_capacity(144);
    let mut data = Vec::with_capacity(PBCH_BITS / 2);
    for l in 1..SSB_SYMBOLS {
        for k in 0..SSB_SUBCARRIERS {
            if l == 2 && (48..192).contains(&k) {
                continue;
            }
            if k % 4 == v {
                dmrs.push((l, k));
            } else {
                data.push((l, k));
            }
        }
    }
    (dmrs, data)
}

/// PBCH DMRS `r(m)` for cell `pci` and `ī_SSB` (38.211 7.4.1.4.1)
fn dmrs_sequence(pci: u16, i_ssb: u32) -> Vec<Cplx> {
    let pci = u32::from(pci);
    let c_init = (1 << 11) * (i_ssb + 1) * (pci / 4 + 1) + (1 << 6) * (i_ssb + 1) + pci % 4;
    let mut gold = Gold::new(c_init);
    (0..144)
        .map(|_| {
            let re = 1.0 - 2.0 * f32::from(gold.next_bit());
            let im = 1.0 - 2.0 * f32::from(gold.next_bit());
            Cplx::new(re * FRAC_1_SQRT_2, im * FRAC_1_SQRT_2)
        })
        .collect()
}

/// Channel of every subcarrier of a row from pilot estimates in ascending subcarrier order,
/// linear between pilots of one block and held beyond the outermost pilots.
fn interpolate(pilots: &[(usize, Cplx)], row: &mut [Cplx]) {
    for (k, slot) in row.iter_mut().enumerate() {
        let after = pilots.iter().position(|&(pk, _)| pk >= k);
        *slot = match after {
            Some(0) => pilots[0].1,
            None => pilots.last().map_or(Cplx::default(), |p| p.1),
            Some(i) => {
                let (k0, h0) = pilots[i - 1];
                let (k1, h1) = pilots[i];
                if k1 - k0 > 4 {
                    if k - k0 < k1 - k { h0 } else { h1 }
                } else {
                    h0 + (h1 - h0).scale((k - k0) as f32 / (k1 - k0) as f32)
                }
            }
        };
    }
}

/// Payload position `G(j)` of each bit `ā_i` of the PBCH payload (38.212 7.1.1)
fn payload_positions() -> [usize; PAYLOAD_BITS] {
    let mut positions = [0usize; PAYLOAD_BITS];
    let (mut j_sfn, mut j_ssb, mut j_other) = (0, 11, 14);
    for (i, slot) in positions.iter_mut().enumerate() {
        let j = match i {
            1..=6 | 24..=27 => {
                j_sfn += 1;
                j_sfn - 1
            }
            28 => 10,
            29..=31 => {
                j_ssb += 1;
                j_ssb - 1
            }
            _ => {
                j_other += 1;
                j_other - 1
            }
        };
        *slot = usize::from(PAYLOAD_INTERLEAVER[j]);
    }
    positions
}

/// MIB and timing bits of the descrambled, deinterleaved PBCH payload `scrambled` (38.212 7.1.2)
fn parse_payload(scrambled: &[u8], pci: u16, ssb_index: u8) -> Option<NrMib> {
    let positions = payload_positions();
    // SFN bits 2 and 1 and the half-frame bit are sent unscrambled
    let clear = [positions[25], positions[26], positions[28]];
    let v = 2 * usize::from(scrambled[positions[25]]) + usize::from(scrambled[positions[26]]);
    let mut gold = Gold::new(u32::from(pci));
    gold.skip(v * (PAYLOAD_BITS - 3));
    let mut a = [0u8; PAYLOAD_BITS];
    a.copy_from_slice(scrambled);
    for (i, bit) in a.iter_mut().enumerate() {
        if !clear.contains(&i) {
            *bit ^= gold.next_bit();
        }
    }
    let mut bits = [0u8; PAYLOAD_BITS];
    for (i, slot) in bits.iter_mut().enumerate() {
        *slot = a[positions[i]];
    }
    // BCCH-BCH-Message choice `mib`
    if bits[0] != 0 {
        return None;
    }
    let field = |range: core::ops::Range<usize>| bits_value(&bits[range]);
    Some(NrMib {
        sfn: ((field(1..7) << 4) | field(24..28)) as u16,
        half_frame: bits[28] == 1,
        ssb_index,
        scs_common_30khz: bits[7] == 1,
        k_ssb: (field(8..12) | (u32::from(bits[29]) << 4)) as u8,
        dmrs_type_a_pos3: bits[12] == 1,
        coreset_zero: field(13..17) as u8,
        search_space_zero: field(17..21) as u8,
        cell_barred: bits[21] == 0,
    })
}
