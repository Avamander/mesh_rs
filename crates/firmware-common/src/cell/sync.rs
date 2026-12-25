//! LTE primary and secondary synchronisation signal search (36.211 6.11) at 1.92 MS/s

use alloc::vec;
use alloc::vec::Vec;
use core::f32::consts::PI;

use super::{Cplx, Fft, SEARCH_RATE_HZ, rotate};
use crate::platform::bulk::bulk_vec;

/// FFT size at 1.92 MS/s
const N: usize = 128;
/// Synchronisation sequence length in subcarriers
const LEN: usize = 62;
/// PSS Zadoff-Chu roots for `N_ID2` 0, 1 and 2
const ROOTS: [u32; 3] = [25, 29, 34];
/// Samples from the SSS useful part to the PSS useful part (128-sample symbol plus 9-sample CP)
const SSS_TO_PSS: usize = N + 9;
/// Timing step of the first PSS pass, refined around its best position
const COARSE_STEP: usize = 2;
/// Correlation segments combined non-coherently so a CFO up to ~30 kHz rotates each by <1 radian
pub const PSS_SEGMENTS: usize = 8;
const SEG: usize = N / PSS_SEGMENTS;

/// Best PSS correlation in a capture
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PssHit {
    /// `N_ID2`
    pub root: u8,
    /// Index of the first sample of the PSS useful part
    pub at: usize,
    /// Normalised segment correlation, 1.0 for a noiseless PSS
    pub metric: f32,
    /// Carrier offset from the phase advance between segments
    pub cfo_hz: f32,
}

/// Cell identified from a PSS and the SSS before it
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CellHit {
    pub pss: PssHit,
    /// Physical cell identity, `3 * N_ID1 + N_ID2`
    pub pci: u16,
    /// Subframe of the SSS, 0 or 5
    pub subframe: u8,
    /// Best SSS hypothesis magnitude over the second best
    pub sss_ratio: f32,
}

/// Samples of one 1.024 ms capture at [`SEARCH_RATE_HZ`], the room claimed for the search buffers
pub const SEARCH_SAMPLES: usize = 1966;
/// Subcarrier spacing, the ambiguity of the cyclic prefix carrier offset estimate
const SUBCARRIER_HZ: f32 = 15_000.0;
/// Largest distance between the PSS and refined carrier offsets
const CFO_SPREAD_HZ: f32 = 11_000.0;
/// PSS position search span around the first estimate after the carrier offset is refined
const RETIME_SPAN: usize = 4;
/// Samples from slot start to the PSS useful part, six symbols and the cyclic prefix of the seventh
const SLOT_TO_PSS: usize = N + 10 + 5 * (N + 9) + 9;
/// Samples per slot
const SLOT: usize = 7 * N + 10 + 6 * 9;
/// Trailing cyclic prefix samples correlated per symbol (capped to the shortest prefix)
const CP_USED: usize = 6;

/// Estimate carrier offset (modulo [`SUBCARRIER_HZ`]) by correlating cyclic prefixes across whole
/// symbols in `x`, using the slot timing from `pss_at`.
fn cp_offset_hz(x: &[Cplx], pss_at: usize) -> Option<f32> {
    let mut slot = (pss_at + SLOT - SLOT_TO_PSS % SLOT) % SLOT;
    let mut acc = Cplx::default();
    while slot < x.len() {
        let mut symbol = slot;
        for l in 0..7 {
            let useful = symbol + if l == 0 { 10 } else { 9 };
            if useful + N > x.len() {
                break;
            }
            for n in useful - CP_USED..useful {
                acc += x[n + N] * x[n].conj();
            }
            symbol = useful + N;
        }
        slot += SLOT;
    }
    (acc.norm_sqr() > 0.0).then(|| acc.arg() * SEARCH_RATE_HZ as f32 / (2.0 * PI * N as f32))
}

/// Find the slot start within `span` samples of `approx` with the highest cyclic-prefix correlation
/// over the symbols inside `x` (sampled at [`SEARCH_RATE_HZ`]), for subframes without a PSS.
#[must_use]
pub fn cp_timing(x: &[Cplx], approx: usize, span: usize) -> Option<usize> {
    let mut best: Option<(f32, usize)> = None;
    for start in approx.saturating_sub(span)..=approx + span {
        let mut acc = Cplx::default();
        let mut energy = 0.0f32;
        let mut slot = start;
        'slots: while slot < x.len() {
            let mut symbol = slot;
            for l in 0..7 {
                let useful = symbol + if l == 0 { 10 } else { 9 };
                if useful + N > x.len() {
                    break 'slots;
                }
                for n in useful - CP_USED..useful {
                    acc += x[n + N] * x[n].conj();
                    energy += x[n].norm_sqr() + x[n + N].norm_sqr();
                }
                symbol = useful + N;
            }
            slot += SLOT;
        }
        if energy > 0.0 {
            let metric = 2.0 * libm::sqrtf(acc.norm_sqr()) / energy;
            if best.is_none_or(|(m, _)| metric > m) {
                best = Some((metric, start));
            }
        }
    }
    best.map(|(_, start)| start)
}

/// PSS and SSS references and the scratch buffers for one search
pub struct Searcher {
    fft: Fft,
    /// PSS sequences in subcarrier order, per root
    pss_freq: Vec<[Cplx; LEN]>,
    /// PSS useful parts in time, conjugated, per root
    pss_time: Vec<[Cplx; N]>,
    /// Energy of each [`SEG`]-sample part of each time reference
    pss_seg_energy: Vec<[f32; PSS_SEGMENTS]>,
    /// The m-sequences behind `s~`, `c~` and `z~` as +1 or -1
    s_tilde: [i8; 31],
    c_tilde: [i8; 31],
    z_tilde: [i8; 31],
    prefix: Vec<f32>,
    /// The input with a carrier offset hypothesis removed
    shifted: Vec<Cplx>,
    pss_bins: Vec<Cplx>,
    sss_bins: Vec<Cplx>,
}

impl Default for Searcher {
    fn default() -> Self {
        Self::new()
    }
}

/// FFT bin of synchronisation subcarrier `n`, which skips the DC subcarrier
fn bin(n: usize) -> usize {
    if n < 31 { N + n - 31 } else { n - 30 }
}

/// `1 - 2 x(i)` for the 31-chip m-sequence with recurrence taps `taps` added to `x(i)`
fn m_sequence(taps: &[usize]) -> [i8; 31] {
    let mut x = [0u8; 31];
    x[4] = 1;
    for i in 0..26 {
        let mut bit = x[i];
        for &tap in taps {
            bit ^= x[i + tap];
        }
        x[i + 5] = bit;
    }
    let mut out = [0i8; 31];
    for (o, bit) in out.iter_mut().zip(x) {
        *o = 1 - 2 * bit as i8;
    }
    out
}

impl Searcher {
    #[must_use]
    pub fn new() -> Self {
        let fft = Fft::new(N);
        let mut pss_freq = Vec::with_capacity(3);
        let mut pss_time = Vec::with_capacity(3);
        let mut pss_seg_energy = Vec::with_capacity(3);
        for u in ROOTS {
            let mut d = [Cplx::default(); LEN];
            for (n, value) in d.iter_mut().enumerate() {
                let n = n as u32;
                let phase = if n < 31 {
                    u * n * (n + 1)
                } else {
                    u * (n + 1) * (n + 2)
                };
                *value = Cplx::expj(-PI * (phase % 126) as f32 / 63.0);
            }
            let mut grid = vec![Cplx::default(); N];
            for (n, value) in d.iter().enumerate() {
                grid[bin(n)] = *value;
            }
            fft.inverse(&mut grid);
            let mut time = [Cplx::default(); N];
            for (t, g) in time.iter_mut().zip(&grid) {
                *t = g.conj();
            }
            let mut energy = [0.0f32; PSS_SEGMENTS];
            for (s, e) in energy.iter_mut().enumerate() {
                *e = time[s * SEG..(s + 1) * SEG].iter().map(|c| c.norm_sqr()).sum();
            }
            pss_freq.push(d);
            pss_time.push(time);
            pss_seg_energy.push(energy);
        }
        Self {
            fft,
            pss_freq,
            pss_time,
            pss_seg_energy,
            s_tilde: m_sequence(&[2]),
            c_tilde: m_sequence(&[3]),
            z_tilde: m_sequence(&[1, 2, 4]),
            prefix: bulk_vec(SEARCH_SAMPLES + 1),
            shifted: bulk_vec(SEARCH_SAMPLES),
            pss_bins: vec![Cplx::default(); N],
            sss_bins: vec![Cplx::default(); N],
        }
    }

    /// Find the best PSS position and root in `x` (at [`SEARCH_RATE_HZ`]) across `offsets_hz`.
    /// A PSS more than about one subcarrier from a hypothesis correlates at a shifted time.
    pub fn search(&mut self, x: &[Cplx], offsets_hz: &[f32]) -> Option<PssHit> {
        let mut shifted = core::mem::take(&mut self.shifted);
        let mut best: Option<PssHit> = None;
        for &offset in offsets_hz {
            shifted.clear();
            let step = Cplx::expj(-2.0 * PI * offset / SEARCH_RATE_HZ as f32);
            let mut rotor = Cplx::new(1.0, 0.0);
            for c in x {
                shifted.push(*c * rotor);
                rotor = rotor * step;
            }
            if let Some(mut hit) = self.search_at(&shifted) {
                hit.cfo_hz += offset;
                if best.is_none_or(|b| hit.metric > b.metric) {
                    best = Some(hit);
                }
            }
        }
        self.shifted = shifted;
        best
    }

    fn search_at(&mut self, x: &[Cplx]) -> Option<PssHit> {
        if x.len() < N {
            return None;
        }
        self.prefix.clear();
        self.prefix.push(0.0);
        let mut total = 0.0f32;
        for c in x {
            total += c.norm_sqr();
            self.prefix.push(total);
        }
        let last = x.len() - N;
        let mut best: Option<(PssHit, [Cplx; PSS_SEGMENTS])> = None;
        let consider = |root: usize, t: usize, best: &mut Option<(PssHit, [Cplx; PSS_SEGMENTS])>| {
            if let Some((metric, segments)) = self.metric_at(x, root, t)
                && best.as_ref().is_none_or(|(hit, _)| metric > hit.metric)
            {
                *best = Some((
                    PssHit {
                        root: root as u8,
                        at: t,
                        metric,
                        cfo_hz: 0.0,
                    },
                    segments,
                ));
            }
        };
        for root in 0..ROOTS.len() {
            for t in (0..=last).step_by(COARSE_STEP) {
                consider(root, t, &mut best);
            }
        }
        let (coarse, _) = best?;
        let root = usize::from(coarse.root);
        for t in coarse.at.saturating_sub(COARSE_STEP - 1)..=(coarse.at + COARSE_STEP - 1).min(last) {
            consider(root, t, &mut best);
        }
        let (mut hit, segments) = best?;
        let mut advance = Cplx::default();
        for pair in segments.windows(2) {
            advance += pair[1] * pair[0].conj();
        }
        hit.cfo_hz = advance.arg() / (2.0 * PI * SEG as f32 / SEARCH_RATE_HZ as f32);
        Some(hit)
    }

    /// Normalised segment correlation of PSS `root` with `x` from sample `t`, and the segment sums
    fn metric_at(&self, x: &[Cplx], root: usize, t: usize) -> Option<(f32, [Cplx; PSS_SEGMENTS])> {
        let reference = self.pss_time.get(root)?;
        let ref_energy = self.pss_seg_energy.get(root)?;
        let window = x.get(t..t + N)?;
        let mut segments = [Cplx::default(); PSS_SEGMENTS];
        let mut num = 0.0f32;
        let mut den = 0.0f32;
        for (s, seg) in segments.iter_mut().enumerate() {
            let mut acc = Cplx::default();
            for (a, b) in window[s * SEG..(s + 1) * SEG].iter().zip(&reference[s * SEG..(s + 1) * SEG]) {
                acc += *a * *b;
            }
            *seg = acc;
            num += acc.norm_sqr();
            let start = t + s * SEG;
            den += (self.prefix[start + SEG] - self.prefix[start]) * ref_energy[s];
        }
        (den > 0.0).then_some((num / den, segments))
    }

    /// Identify `cell` from the SSS before `hit`, refining CFO and PSS timing (`None` if SSS precedes `x`).
    ///
    /// Cyclic-prefix correlation resolves CFO modulo one subcarrier, and the integer subcarrier step within
    /// [`CFO_SPREAD_HZ`] of the PSS estimate is chosen by maximising differential SSS correlation.
    pub fn identify(&mut self, x: &[Cplx], hit: &PssHit) -> Option<CellHit> {
        let Some(cp) = cp_offset_hz(x, hit.at) else {
            return self.identify_at(x, hit);
        };
        let base = libm::roundf((hit.cfo_hz - cp) / SUBCARRIER_HZ);
        let mut best: Option<(f32, CellHit)> = None;
        for step in [base - 1.0, base, base + 1.0] {
            let cfo_hz = cp + step * SUBCARRIER_HZ;
            if libm::fabsf(cfo_hz - hit.cfo_hz) > CFO_SPREAD_HZ {
                continue;
            }
            let Some(at) = self.retime(x, hit, cfo_hz) else {
                continue;
            };
            let Some(cell) = self.identify_at(x, &PssHit { at, cfo_hz, ..*hit }) else {
                continue;
            };
            let metric = self.sss_differential(&cell);
            if best.is_none_or(|(m, _)| metric > m) {
                best = Some((metric, cell));
            }
        }
        best.map(|(_, cell)| cell).or_else(|| self.identify_at(x, hit))
    }

    /// Best PSS position within [`RETIME_SPAN`] samples of `hit` with `cfo_hz` removed
    fn retime(&mut self, x: &[Cplx], hit: &PssHit, cfo_hz: f32) -> Option<usize> {
        let first = hit.at.saturating_sub(RETIME_SPAN);
        let end = (hit.at + RETIME_SPAN + N).min(x.len());
        let window = x.get(first..end)?;
        if window.len() < N {
            return None;
        }
        let step = Cplx::expj(-2.0 * PI * cfo_hz / SEARCH_RATE_HZ as f32);
        let mut rotor = Cplx::new(1.0, 0.0);
        self.shifted.clear();
        for c in window {
            self.shifted.push(*c * rotor);
            rotor = rotor * step;
        }
        self.prefix.clear();
        self.prefix.push(0.0);
        let mut total = 0.0f32;
        for c in &self.shifted {
            total += c.norm_sqr();
            self.prefix.push(total);
        }
        let root = usize::from(hit.root);
        let mut best = (0.0f32, hit.at);
        for t in 0..=window.len() - N {
            if let Some((metric, _)) = self.metric_at(&self.shifted, root, t)
                && metric > best.0
            {
                best = (metric, first + t);
            }
        }
        Some(best.1)
    }

    fn identify_at(&mut self, x: &[Cplx], hit: &PssHit) -> Option<CellHit> {
        let sss_at = hit.at.checked_sub(SSS_TO_PSS)?;
        if hit.at + N > x.len() {
            return None;
        }
        let step = -2.0 * PI * hit.cfo_hz / SEARCH_RATE_HZ as f32;
        self.pss_bins.copy_from_slice(&x[hit.at..hit.at + N]);
        self.sss_bins.copy_from_slice(&x[sss_at..sss_at + N]);
        rotate(&mut self.pss_bins, step, hit.at as isize);
        rotate(&mut self.sss_bins, step, sss_at as isize);
        self.fft.forward(&mut self.pss_bins);
        self.fft.forward(&mut self.sss_bins);
        let pss = self.pss_freq.get(usize::from(hit.root))?;
        // SSS subcarriers weighted by the conjugate channel from the PSS
        let mut z = [Cplx::default(); LEN];
        for (n, value) in z.iter_mut().enumerate() {
            let channel = self.pss_bins[bin(n)] * pss[n].conj();
            *value = self.sss_bins[bin(n)] * channel.conj();
        }
        let n2 = usize::from(hit.root);
        let mut best = (0.0f32, 0u16, 0u8);
        let mut second = 0.0f32;
        for n1 in 0..168usize {
            for subframe in [0u8, 5] {
                let sequence = self.sss_sequence(n1, n2, subframe);
                let mut acc = Cplx::default();
                for (value, chip) in z.iter().zip(sequence) {
                    acc += value.scale(f32::from(chip));
                }
                let magnitude = acc.norm_sqr();
                if magnitude > best.0 {
                    second = best.0;
                    best = (magnitude, (3 * n1 + n2) as u16, subframe);
                } else if magnitude > second {
                    second = magnitude;
                }
            }
        }
        let sss_ratio = if second > 0.0 {
            libm::sqrtf(best.0 / second)
        } else {
            0.0
        };
        Some(CellHit {
            pss: *hit,
            pci: best.1,
            subframe: best.2,
            sss_ratio,
        })
    }

    /// SSS chips `d(0)` to `d(61)` of 36.211 6.11.2.1 as +1 or -1
    fn sss_sequence(&self, n1: usize, n2: usize, subframe: u8) -> [i8; LEN] {
        let q1 = n1 / 30;
        let q = (n1 + q1 * (q1 + 1) / 2) / 30;
        let m_prime = n1 + q * (q + 1) / 2;
        let m0 = m_prime % 31;
        let m1 = (m0 + m_prime / 31 + 1) % 31;
        let mut out = [0i8; LEN];
        for n in 0..31 {
            let s0 = self.s_tilde[(n + m0) % 31];
            let s1 = self.s_tilde[(n + m1) % 31];
            let c0 = self.c_tilde[(n + n2) % 31];
            let c1 = self.c_tilde[(n + n2 + 3) % 31];
            let z0 = self.z_tilde[(n + m0 % 8) % 31];
            let z1 = self.z_tilde[(n + m1 % 8) % 31];
            let (even, odd) = if subframe == 0 {
                (s0 * c0, s1 * c1 * z0)
            } else {
                (s1 * c0, s0 * c1 * z1)
            };
            out[2 * n] = even;
            out[2 * n + 1] = odd;
        }
        out
    }

    /// Normalised adjacent-subcarrier correlation of `cell`'s despread SSS from the last [`Self::identify_at`].
    /// High only when the identification CFO is within half a subcarrier.
    fn sss_differential(&self, cell: &CellHit) -> f32 {
        let n1 = usize::from(cell.pci / 3);
        let n2 = usize::from(cell.pci % 3);
        let sequence = self.sss_sequence(n1, n2, cell.subframe);
        let mut z = [Cplx::default(); LEN];
        for (n, value) in z.iter_mut().enumerate() {
            *value = self.sss_bins[bin(n)].scale(f32::from(sequence[n]));
        }
        let mut acc = Cplx::default();
        for pair in z.windows(2) {
            acc += pair[1] * pair[0].conj();
        }
        let energy: f32 = z.iter().map(|c| c.norm_sqr()).sum();
        if energy > 0.0 {
            libm::sqrtf(acc.norm_sqr()) / energy
        } else {
            0.0
        }
    }
}
