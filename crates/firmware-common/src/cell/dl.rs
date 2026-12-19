//! LTE downlink subframe reception at 15.36 MS/s with a 1024-point FFT: CRS channel estimation
//! (36.211 6.10.1), transmit diversity combining (36.211 6.3.4.3), the PCFICH (6.7), the PDCCH
//! common search space with DCI formats 1A and 1C (36.211 6.8, 36.212 5.3.3, 36.213 9.1.1) and
//! the PDSCH of a localized or distributed assignment (36.211 6.2.3, 6.4, 36.212 5.1, 36.213 7.1.7).
//!
//! A 16 MS/s capture receives about 7.2 MHz either side of the LO, so subcarriers of a 15 or 20 MHz
//! cell outside that span are treated as erased.
//! An LO offset from the carrier shifts the span toward one band edge.

use alloc::vec;
use alloc::vec::Vec;
use core::f32::consts::{FRAC_1_SQRT_2, PI};

use super::fec::{CRC16, Viterbi, bits_value, conv_buffer_map, conv_dematch, crc};
use super::gold::Gold;
use super::turbo::{CodeBlock, TurboDecoder, TurboInput, turbo_dematch};
use super::{Cplx, Fft, Samples, unpack};
use crate::platform::bulk::bulk_vec;

/// Sample rate of the 1024-point grid
pub const WIDE_RATE_HZ: u32 = 15_360_000;
const FFT: usize = 1024;
/// Interpolation factor, 15.36 MS/s = 16 MS/s * 24 / 25
const UP: usize = 24;
const DOWN: usize = 25;
const BRANCH: usize = 64;
const TAPS: usize = UP * BRANCH;
/// Cutoff between the highest received subcarrier and 8 MHz, above which aliased energy folds into
/// the passband after decimation.
const CUTOFF_HZ: f32 = 7_600_000.0;
/// Highest received subcarrier offset from the LO, 7.2 MHz
const VISIBLE: usize = 480;
/// Highest subcarrier offset from the LO decoded at full SNR (5.4 MHz), inside the front-end and
/// resampler roll-off.
const FLAT: usize = 360;
/// Subcarrier spacing
const SUBCARRIER_HZ: f32 = 15_000.0;
/// Samples per slot
const SLOT: usize = 7680;
/// Cyclic prefix of symbol 0 of a slot and of the others
const CP0: usize = 80;
const CP: usize = 72;
/// FFT window advance into the cyclic prefix
const ADVANCE: usize = 16;
/// Symbols per subframe
const SYMBOLS: usize = 14;
/// Symbols of a subframe as bits, bit `l` for symbol `l`
pub const ALL_SYMBOLS: u16 = (1 << SYMBOLS) - 1;
/// Largest downlink bandwidth in resource blocks
const MAX_RB: usize = 110;
/// SI-RNTI
pub const SI_RNTI: u16 = 0xffff;
/// DCI format 1A payload bits per bandwidth: larger of formats 0 and 1A with padding (36.212 5.3.3.1.3)
const DCI_1A_BITS: [(u8, usize); 6] = [(6, 21), (15, 22), (25, 25), (50, 27), (75, 27), (100, 28)];

/// Cell parameters from synchronisation and the MIB
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CellConfig {
    pub pci: u16,
    pub prb: u8,
    pub ports: u8,
    /// `phich-Resource` as `Ng` in sixths
    pub phich_ng6: u8,
    pub phich_extended: bool,
}

/// DCI formats searched in the common search space
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DciFormat {
    /// Format 1A (36.212 5.3.3.1.3)
    Format1a,
    /// Format 1C for SI-, P- and RA-RNTI (36.212 5.3.3.1.4): distributed, without a redundancy version field
    Format1c,
}

/// Downlink assignment of DCI format 1A or 1C for a common RNTI
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dci {
    pub format: DciFormat,
    /// Distributed virtual resource blocks (36.211 6.2.3.2)
    pub distributed: bool,
    /// `N_gap,2` in place of `N_gap,1` for a distributed assignment
    pub gap2: bool,
    pub first_vrb: u8,
    pub vrbs: u8,
    /// MCS of format 1A, `I_TBS` of format 1C
    pub mcs: u8,
    /// Redundancy version, 0 for format 1C, which leaves it to the scheduling rule of the RNTI
    pub rv: u8,
    /// `N_PRB^1A` from the TPC field of format 1A, 2 or 3
    pub tbs_prbs: u8,
    /// First CCE and aggregation level
    pub cce: u8,
    pub level: u8,
}

impl Dci {
    /// Transport block size in bits, QPSK (36.213 7.1.7.2.1 for format 1A, 7.1.7.2.3 for format 1C)
    #[must_use]
    pub fn tbs(&self) -> Option<usize> {
        let column: &[u16] = match self.format {
            DciFormat::Format1c => &TBS_1C,
            DciFormat::Format1a if self.tbs_prbs == 2 => &TBS_2PRB,
            DciFormat::Format1a => &TBS_3PRB,
        };
        column.get(usize::from(self.mcs)).map(|&t| usize::from(t))
    }

    /// `other` assigns the same resource blocks and transport block size
    #[must_use]
    pub fn same_assignment(&self, other: &Self) -> bool {
        let fields = |dci: &Self| {
            (dci.format, dci.distributed, dci.gap2, dci.first_vrb, dci.vrbs, dci.mcs, dci.tbs_prbs)
        };
        fields(self) == fields(other)
    }
}

/// Transport block sizes of format 1C for `I_TBS` 0 to 31 (36.213 Table 7.1.7.2.3-1)
const TBS_1C: [u16; 32] = [
    40, 56, 72, 120, 136, 144, 176, 208, 224, 256, 280, 296, 328, 336, 392, 488, 552, 600, 632, 696, 776, 840,
    904, 1000, 1064, 1128, 1224, 1288, 1384, 1480, 1608, 1736,
];

/// `N_gap,1` and `N_gap,2` for `n_rb` resource blocks (36.211 Table 6.2.3.2-1)
fn gaps(n_rb: usize) -> Option<(usize, Option<usize>)> {
    Some(match n_rb {
        6..=10 => (n_rb.div_ceil(2), None),
        11 => (4, None),
        12..=19 => (8, None),
        20..=26 => (12, None),
        27..=44 => (18, None),
        45..=49 => (27, None),
        50..=63 => (27, Some(9)),
        64..=79 => (32, Some(16)),
        80..=110 => (48, Some(16)),
        _ => return None,
    })
}

/// Resource block group size `P` for `n_rb` resource blocks (36.213 Table 7.1.6.1-1)
fn rbg_size(n_rb: usize) -> usize {
    match n_rb {
        0..=10 => 1,
        11..=26 => 2,
        27..=63 => 3,
        _ => 4,
    }
}

/// Physical resource blocks of an assignment in slots 0 and 1 (36.211 6.2.3.1, 6.2.3.2), `None`
/// if it exceeds the bandwidth.
fn assignment_prbs(dci: &Dci, n_rb: usize) -> Option<[[bool; MAX_RB]; 2]> {
    let mut prbs = [[false; MAX_RB]; 2];
    let vrbs = usize::from(dci.first_vrb)..usize::from(dci.first_vrb) + usize::from(dci.vrbs);
    if !dci.distributed {
        if vrbs.end > n_rb {
            return None;
        }
        for slot in &mut prbs {
            slot[vrbs.clone()].iter_mut().for_each(|prb| *prb = true);
        }
        return Some(prbs);
    }
    let (gap1, gap2) = gaps(n_rb)?;
    let (gap, n_vrb, tilde) = if dci.gap2 {
        let gap = gap2?;
        (gap, n_rb / (2 * gap) * 2 * gap, 2 * gap)
    } else {
        let n_vrb = 2 * gap1.min(n_rb - gap1);
        (gap1, n_vrb, n_vrb)
    };
    let p = rbg_size(n_rb);
    let rows = tilde.div_ceil(4 * p) * p;
    let nulls = 4 * rows - tilde;
    if vrbs.end > n_vrb {
        return None;
    }
    // The interleaver writes VRBs row by row into 4 columns, with nulls in the last `nulls / 2`
    // rows of columns 1 and 3, and reads PRBs column by column without the nulls.
    let is_null = |row: usize, column: usize| column % 2 == 1 && row >= rows - nulls / 2;
    for n in vrbs {
        let t = n % tilde;
        let base = tilde * (n / tilde);
        let mut cell = 0;
        let (mut row, mut column) = (0, 0);
        for r in 0..rows {
            for c in 0..4 {
                if is_null(r, c) {
                    continue;
                }
                if cell == t {
                    (row, column) = (r, c);
                }
                cell += 1;
            }
        }
        let even = (0..column).map(|c| (0..rows).filter(|&r| !is_null(r, c)).count()).sum::<usize>() + row;
        let odd = (even + tilde / 2) % tilde;
        for (slot, interleaved) in [(0, even), (1, odd)] {
            let index = base + interleaved;
            let prb = if index < tilde / 2 { index } else { index + gap - tilde / 2 };
            *prbs[slot].get_mut(prb)? = true;
        }
    }
    Some(prbs)
}

/// Transport block sizes for `I_TBS` 0 to 26 at 2 resource blocks (36.213 Table 7.1.7.2.1-1)
const TBS_2PRB: [u16; 27] = [
    32, 56, 72, 104, 120, 144, 176, 224, 256, 296, 328, 376, 440, 488, 552, 600, 632, 696, 776, 840, 904, 1000,
    1064, 1128, 1192, 1256, 1480,
];
/// Transport block sizes for `I_TBS` 0 to 26 at 3 resource blocks
const TBS_3PRB: [u16; 27] = [
    56, 88, 144, 176, 208, 224, 256, 328, 392, 456, 504, 584, 680, 744, 840, 904, 968, 1064, 1160, 1288, 1384,
    1480, 1608, 1736, 1800, 1864, 2216,
];

/// Polyphase resampler from 16 MS/s to [`WIDE_RATE_HZ`]
pub(crate) struct WideResampler {
    /// `branches[phase * BRANCH + j]` is prototype tap `phase + UP * j`
    branches: Vec<f32>,
}

impl WideResampler {
    pub(crate) fn new() -> Self {
        let rate = (16_000_000 * UP) as f32;
        let fc = CUTOFF_HZ / rate;
        let mid = (TAPS - 1) as f32 / 2.0;
        let mut prototype = Vec::with_capacity(TAPS);
        for n in 0..TAPS {
            let x = n as f32 - mid;
            let sinc = if x == 0.0 {
                2.0 * fc
            } else {
                libm::sinf(2.0 * PI * fc * x) / (PI * x)
            };
            let window = 0.54 - 0.46 * libm::cosf(2.0 * PI * n as f32 / (TAPS - 1) as f32);
            prototype.push(sinc * window);
        }
        let sum: f32 = prototype.iter().sum();
        let gain = UP as f32 / sum;
        let mut branches = Vec::with_capacity(TAPS);
        for phase in 0..UP {
            for j in 0..BRANCH {
                branches.push(prototype.get(phase + UP * j).copied().unwrap_or(0.0) * gain);
            }
        }
        Self { branches }
    }

    /// Output index nearest to capture sample time `t`
    pub(crate) fn output_at(t: f32) -> isize {
        let delay = (TAPS - 1) as f32 / 2.0 / UP as f32;
        libm::roundf((t + delay) * UP as f32 / DOWN as f32) as isize
    }

    /// Write outputs `first..first + out.len()` with `dc` removed from the input.
    /// Returns `false` if a filter window extends past the capture.
    pub(crate) fn run(&self, src: &impl Samples, dc: Cplx, first: isize, out: &mut [Cplx]) -> bool {
        for (n, slot) in out.iter_mut().enumerate() {
            let Ok(m) = usize::try_from(first + n as isize) else {
                return false;
            };
            let p = m * DOWN;
            let newest = p / UP;
            if newest < BRANCH - 1 || newest >= src.len() {
                return false;
            }
            let phase = p % UP;
            let taps = &self.branches[phase * BRANCH..(phase + 1) * BRANCH];
            let mut acc = Cplx::default();
            for (j, h) in taps.iter().enumerate() {
                let (i, q) = unpack(src.word(newest - j));
                acc.re += h * (f32::from(i) - dc.re);
                acc.im += h * (f32::from(q) - dc.im);
            }
            *slot = acc;
        }
        true
    }
}

/// Mean of a capture, the receiver's DC offset
#[must_use]
pub fn capture_mean(src: &impl Samples) -> Cplx {
    let mut sum = (0i32, 0i32);
    for index in 0..src.len() {
        let (i, q) = unpack(src.word(index));
        sum.0 += i32::from(i);
        sum.1 += i32::from(q);
    }
    let count = src.len().max(1) as f32;
    Cplx::new(sum.0 as f32 / count, sum.1 as f32 / count)
}

/// Resource element of a subframe as (symbol, subcarrier from the lowest)
type Re = (u8, u16);

/// Received subframe with its channel estimates
pub struct Downlink {
    resampler: WideResampler,
    fft: Fft,
    buf: Vec<Cplx>,
    cell: CellConfig,
    subframe: u8,
    /// Symbols demodulated by the last [`Downlink::receive`] as bits
    present: u16,
    /// Subcarriers, `12 * prb`
    n_sc: usize,
    /// Equalised grid of [`SYMBOLS`] rows of `n_sc` subcarriers
    grid: Vec<Cplx>,
    /// Channel estimate rows of `n_sc` subcarriers, per port and CRS symbol
    channel: Vec<Cplx>,
    /// Receiver LO above the carrier in subcarrier spacings
    lo_offset: i16,
    /// Summed soft bits of the transmissions of one transport block that failed to decode
    combined: Option<(CodeBlock, TurboInput)>,
    /// PDSCH resource elements and their soft bits
    res: Vec<Re>,
    soft: Vec<f32>,
    viterbi: Viterbi,
    turbo: TurboDecoder,
}

/// CRS symbols of ports 0 and 1 in a subframe
const CRS_01: [usize; 4] = [0, 4, 7, 11];
/// CRS symbols of ports 2 and 3 in a subframe
const CRS_23: [usize; 2] = [1, 8];

/// `v` of 36.211 6.10.1.2 for `port` in subframe symbol `l`
fn crs_v(port: usize, l: usize) -> usize {
    let slot_odd = l / 7;
    match (port, l % 7) {
        (0, 0) | (1, 4) => 0,
        (0, _) | (1, _) => 3,
        (2, _) => 3 * slot_odd,
        _ => 3 + 3 * slot_odd,
    }
}

impl Downlink {
    /// Receiver for `cell`, its grid, channel estimates and decoder state claimed as bulk data
    #[must_use]
    pub fn new(cell: CellConfig) -> Self {
        let n_sc = 12 * usize::from(cell.prb);
        let rows = 4 * CRS_01.len();
        let zeroed = |len: usize| {
            let mut values = bulk_vec(len);
            values.resize(len, Cplx::default());
            values
        };
        Self {
            resampler: WideResampler::new(),
            fft: Fft::new(FFT),
            buf: zeroed(FFT),
            cell,
            subframe: 0,
            present: 0,
            n_sc,
            grid: zeroed(SYMBOLS * n_sc),
            channel: zeroed(rows * n_sc),
            lo_offset: 0,
            combined: None,
            res: bulk_vec(SYMBOLS * n_sc),
            soft: bulk_vec(2 * SYMBOLS * n_sc),
            viterbi: Viterbi::new(),
            turbo: TurboDecoder::new(),
        }
    }

    #[must_use]
    pub fn cell(&self) -> &CellConfig {
        &self.cell
    }

    /// Set the receiver LO `subcarriers` subcarrier spacings above the carrier for the next
    /// [`Downlink::receive`], shifting the received band by the same amount.
    pub fn set_lo_offset(&mut self, subcarriers: i16) {
        self.lo_offset = subcarriers;
    }

    /// Subcarriers inside the received bandwidth
    fn visible(&self) -> core::ops::Range<usize> {
        let center = (self.n_sc / 2) as isize + isize::from(self.lo_offset);
        let high = (center + VISIBLE as isize).max(0).min(self.n_sc as isize) as usize;
        let low = ((center - VISIBLE as isize).max(0) as usize).min(high);
        low..high
    }

    /// LO offset in subcarriers that puts the localized assignment `dci` within [`FLAT`] of the LO,
    /// with its centre at half [`VISIBLE`] from the LO.
    /// Zero for a distributed assignment and for one within [`FLAT`] of the carrier.
    #[must_use]
    pub fn lo_offset_for(&self, dci: &Dci) -> i16 {
        if dci.distributed {
            return 0;
        }
        let half = (self.n_sc / 2) as isize;
        let low = 12 * isize::from(dci.first_vrb) - half;
        let high = 12 * (isize::from(dci.first_vrb) + isize::from(dci.vrbs)) - half;
        let flat = FLAT as isize;
        if low >= -flat && high <= flat {
            return 0;
        }
        let centre = (low + high) / 2;
        let toward = if centre < 0 { VISIBLE as isize / 2 } else { -(VISIBLE as isize) / 2 };
        (centre + toward) as i16
    }

    /// Demodulate the symbols inside the capture of `subframe`, which starts at capture time `start`
    /// (16 MS/s samples, negative for a start before the capture), with `cfo_hz` removed.
    /// Returns the demodulated symbols as bits, and the other symbols are erased in the soft bits.
    /// Rotates by the LO offset so the carrier lands on bin 0 (wrapped band edges land on unused bins).
    pub fn receive(&mut self, src: &impl Samples, start: f32, subframe: u8, cfo_hz: f32) -> u16 {
        self.subframe = subframe;
        self.present = 0;
        let dc = capture_mean(src);
        let origin = WideResampler::output_at(start);
        let lo_hz = f32::from(self.lo_offset) * SUBCARRIER_HZ;
        let step = -2.0 * PI * (cfo_hz - lo_hz) / WIDE_RATE_HZ as f32;
        let half = self.n_sc / 2;
        for l in 0..SYMBOLS {
            let useful = origin + ((l / 7) * SLOT + CP0 + (l % 7) * (FFT + CP)) as isize;
            let first = useful - ADVANCE as isize;
            if !self.resampler.run(src, dc, first, &mut self.buf) {
                continue;
            }
            self.present |= 1 << l;
            for (n, value) in self.buf.iter_mut().enumerate() {
                *value = *value * Cplx::expj(step * (first + n as isize) as f32);
            }
            self.fft.forward(&mut self.buf);
            let row = &mut self.grid[l * self.n_sc..(l + 1) * self.n_sc];
            for (k, value) in row.iter_mut().enumerate() {
                let bin = if k < half { FFT + k - half } else { k - half + 1 };
                *value = self.buf[bin % FFT];
            }
        }
        self.estimate();
        self.present
    }

    /// Estimate CRS channels per port on the demodulated CRS symbols, linearly interpolated across
    /// received pilots and held flat beyond the outermost pilots.
    fn estimate(&mut self) {
        let n_rb = usize::from(self.cell.prb);
        let shift = usize::from(self.cell.pci % 6);
        let visible = self.visible();
        let pci = u32::from(self.cell.pci);
        for port in 0..usize::from(self.cell.ports).min(4) {
            let symbols: &[usize] = if port < 2 { &CRS_01 } else { &CRS_23 };
            for (index, &l) in symbols.iter().enumerate() {
                if self.present >> l & 1 == 0 {
                    continue;
                }
                let slot = 2 * u32::from(self.subframe) + (l / 7) as u32;
                let c_init = 1024 * (7 * (slot + 1) + (l % 7) as u32 + 1) * (2 * pci + 1) + 2 * pci + 1;
                let mut gold = Gold::new(c_init);
                gold.skip(2 * (MAX_RB - n_rb));
                let offset = (crs_v(port, l) + shift) % 6;
                let row_at = (port * CRS_01.len() + index) * self.n_sc;
                let mut last: Option<(usize, Cplx)> = None;
                for m in 0..2 * n_rb {
                    let re = 1.0 - 2.0 * f32::from(gold.next_bit());
                    let im = 1.0 - 2.0 * f32::from(gold.next_bit());
                    let k = 6 * m + offset;
                    if !visible.contains(&k) {
                        continue;
                    }
                    let value = Cplx::new(re * FRAC_1_SQRT_2, im * FRAC_1_SQRT_2);
                    let h = self.grid[l * self.n_sc + k] * value.conj();
                    match last {
                        None => {
                            for slot in &mut self.channel[row_at..row_at + k + 1] {
                                *slot = h;
                            }
                        }
                        Some((k0, h0)) => {
                            for kk in k0 + 1..=k {
                                let frac = (kk - k0) as f32 / (k - k0) as f32;
                                self.channel[row_at + kk] = h0 + (h - h0).scale(frac);
                            }
                        }
                    }
                    last = Some((k, h));
                }
                if let Some((k0, h0)) = last {
                    for slot in &mut self.channel[row_at + k0 + 1..row_at + self.n_sc] {
                        *slot = h0;
                    }
                }
            }
        }
    }

    /// Channel of `port` at resource element `(l, k)`, linearly interpolated between the demodulated
    /// CRS symbols and held flat beyond the first and last of them.
    /// Zero when no CRS symbol of `port` was demodulated.
    fn channel_at(&self, port: usize, l: usize, k: usize) -> Cplx {
        let symbols: &[usize] = if port < 2 { &CRS_01 } else { &CRS_23 };
        let row = |index: usize| self.channel[(port * CRS_01.len() + index) * self.n_sc + k];
        let demodulated = |index: &usize| self.present >> symbols[*index] & 1 == 1;
        let before = (0..symbols.len()).rev().filter(demodulated).find(|&i| symbols[i] < l);
        let after = (0..symbols.len()).filter(demodulated).find(|&i| symbols[i] >= l);
        match (before, after) {
            (Some(i0), Some(i1)) => {
                let (l0, l1) = (symbols[i0], symbols[i1]);
                let t = (l - l0) as f32 / (l1 - l0) as f32;
                row(i0) + (row(i1) - row(i0)).scale(t)
            }
            (Some(i), None) | (None, Some(i)) => row(i),
            (None, None) => Cplx::default(),
        }
    }

    /// Soft bits of QPSK symbols on `res` with transmit diversity (two per resource element, zero for
    /// groups containing an erased resource element).
    /// A resource element is erased outside the received band and in a symbol that was not demodulated.
    fn soft_bits(&self, res: &[Re], out: &mut Vec<f32>) {
        let visible = self.visible();
        let ports = usize::from(self.cell.ports);
        let group = match ports {
            1 => 1,
            2 => 2,
            _ => 4,
        };
        let received = |&(l, k): &Re| self.present >> l & 1 == 1 && visible.contains(&usize::from(k));
        for chunk in res.chunks(group) {
            let ok = chunk.len() == group && chunk.iter().all(received);
            if !ok {
                out.extend(core::iter::repeat_n(0.0, 2 * chunk.len()));
                continue;
            }
            let y = |i: usize| {
                let (l, k) = chunk[i];
                self.grid[usize::from(l) * self.n_sc + usize::from(k)]
            };
            let h = |port: usize, i: usize, j: usize| {
                let (li, ki) = chunk[i];
                let (lj, kj) = chunk[j];
                (self.channel_at(port, usize::from(li), usize::from(ki))
                    + self.channel_at(port, usize::from(lj), usize::from(kj)))
                .scale(0.5)
            };
            let mut push = |x: Cplx| {
                out.push(x.re);
                out.push(x.im);
            };
            match ports {
                1 => {
                    let (l, k) = chunk[0];
                    push(y(0) * self.channel_at(0, usize::from(l), usize::from(k)).conj());
                }
                2 => {
                    let [a, b] = alamouti(y(0), y(1), h(0, 0, 1), h(1, 0, 1));
                    push(a);
                    push(b);
                }
                _ => {
                    let [a, b] = alamouti(y(0), y(1), h(0, 0, 1), h(2, 0, 1));
                    let [c, d] = alamouti(y(2), y(3), h(1, 2, 3), h(3, 2, 3));
                    push(a);
                    push(b);
                    push(c);
                    push(d);
                }
            }
        }
    }

    /// Subcarriers of a REG starting at `k` in symbol `l`, and its width
    fn reg_res(&self, l: usize, k: usize) -> ([u16; 4], usize) {
        let crs = l == 0 || (l == 1 && self.cell.ports == 4);
        let mut out = [0u16; 4];
        if crs {
            let shift = usize::from(self.cell.pci % 3);
            let mut n = 0;
            for kk in k..k + 6 {
                if kk % 3 != shift && n < 4 {
                    out[n] = kk as u16;
                    n += 1;
                }
            }
            (out, 6)
        } else {
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = (k + i) as u16;
            }
            (out, 4)
        }
    }

    /// REGs of the first `symbols` symbols as `(symbol, first_subcarrier)`, ordered by subcarrier then
    /// symbol (36.211 6.8.5).
    fn regs(&self, symbols: usize) -> Vec<(u8, u16)> {
        let mut out = Vec::new();
        for k in 0..self.n_sc {
            for l in 0..symbols {
                let width = self.reg_res(l, k).1;
                if k % width == 0 {
                    out.push((l as u8, k as u16));
                }
            }
        }
        out
    }

    /// First subcarriers of the four PCFICH REGs (36.211 6.7.4)
    fn pcfich_regs(&self) -> [u16; 4] {
        let n_rb = usize::from(self.cell.prb);
        let k_bar = 6 * (usize::from(self.cell.pci) % (2 * n_rb));
        let mut out = [0u16; 4];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = ((k_bar + (i * n_rb / 2) * 6) % self.n_sc) as u16;
        }
        out
    }

    /// Control format indicator from the PCFICH, with the normalised codeword correlation
    pub fn cfi(&self) -> (u8, f32) {
        let mut res = Vec::with_capacity(16);
        for k in self.pcfich_regs() {
            let (reg, _) = self.reg_res(0, usize::from(k));
            res.extend(reg.iter().map(|&kk| (0u8, kk)));
        }
        let mut soft = Vec::with_capacity(32);
        self.soft_bits(&res, &mut soft);
        let pci = u32::from(self.cell.pci);
        let mut gold = Gold::new(((u32::from(self.subframe) + 1) * (2 * pci + 1) << 9) + pci);
        for value in &mut soft {
            if gold.next_bit() == 1 {
                *value = -*value;
            }
        }
        // Codewords of 36.212 Table 5.3.4-1, most significant bit first
        const CODES: [u32; 3] = [0x6db6_db6d, 0xb6db_6db6, 0xdb6d_b6db];
        let total: f32 = soft.iter().map(|v| libm::fabsf(*v)).sum();
        let mut best = (0u8, f32::NEG_INFINITY);
        for (c, code) in CODES.iter().enumerate() {
            let sum: f32 = soft
                .iter()
                .enumerate()
                .map(|(i, v)| if code >> (31 - i) & 1 == 1 { -v } else { *v })
                .sum();
            if sum > best.1 {
                best = (c as u8 + 1, sum);
            }
        }
        (best.0, if total > 0.0 { best.1 / total } else { 0.0 })
    }

    /// OFDM symbols of the control region for control format indicator `cfi`, one more than `cfi`
    /// at 10 resource blocks or fewer (36.211 Table 6.7-1).
    fn control_symbols(&self, cfi: u8) -> usize {
        usize::from(cfi) + usize::from(self.cell.prb <= 10)
    }

    /// Soft bits of the PDCCH for control format indicator `cfi`, descrambled, in CCE order
    fn pdcch_bits(&self, cfi: u8) -> Vec<f32> {
        let symbols = self.control_symbols(cfi);
        let regs = self.regs(symbols);
        let pcfich = self.pcfich_regs();
        let mut taken = vec![false; regs.len()];
        for (r, &(l, k)) in regs.iter().enumerate() {
            taken[r] = l == 0 && pcfich.contains(&k);
        }
        // PHICH REGs (36.211 6.9.3), normal cyclic prefix
        let n_rb = usize::from(self.cell.prb);
        let groups = (usize::from(self.cell.phich_ng6) * n_rb).div_ceil(48);
        let mut free: [Vec<usize>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        for (r, &(l, _)) in regs.iter().enumerate() {
            if !taken[r]
                && let Some(list) = free.get_mut(usize::from(l))
            {
                list.push(r);
            }
        }
        let n0 = free[0].len().max(1);
        for m in 0..groups {
            for i in 0..3 {
                let l = if self.cell.phich_extended { i } else { 0 };
                let list = &free[l];
                let nl = list.len();
                if nl == 0 {
                    continue;
                }
                let at = (usize::from(self.cell.pci) * nl / n0 + m + i * nl / 3) % nl;
                taken[list[at]] = true;
            }
        }
        let pdcch: Vec<(u8, u16)> = regs.iter().zip(&taken).filter(|(_, t)| !**t).map(|(r, _)| *r).collect();
        let quads = pdcch.len();
        // Quadruplet `q` of the PDCCH stream is carried by REG `reg_of[q]`
        let rows = quads.div_ceil(32);
        let dummies = 32 * rows - quads;
        let mut reg_of = vec![0usize; quads];
        let shift = usize::from(self.cell.pci) % quads.max(1);
        let mut n = 0;
        for &column in &CONV_COLUMNS {
            for row in 0..rows {
                let index = row * 32 + column;
                if index >= dummies {
                    reg_of[index - dummies] = (n + quads - shift) % quads;
                    n += 1;
                }
            }
        }
        let mut soft = bulk_vec(8 * quads);
        let mut res = Vec::with_capacity(4);
        for &reg in &reg_of {
            let (l, k) = pdcch[reg];
            let (subcarriers, _) = self.reg_res(usize::from(l), usize::from(k));
            res.clear();
            res.extend(subcarriers.iter().map(|&kk| (l, kk)));
            self.soft_bits(&res, &mut soft);
        }
        let mut gold = Gold::new(u32::from(self.subframe) * 512 + u32::from(self.cell.pci));
        for value in &mut soft {
            if gold.next_bit() == 1 {
                *value = -*value;
            }
        }
        soft
    }

    /// Search the common search space for DCI format 1A or 1C addressed to `rnti` (36.213 9.1.1)
    pub fn find_dci(&mut self, cfi: u8, rnti: u16) -> Option<Dci> {
        let soft = self.pdcch_bits(cfi);
        let n_cce = soft.len() / 72;
        let n_rb = usize::from(self.cell.prb);
        let bits_1a = DCI_1A_BITS
            .iter()
            .find(|(prb, _)| *prb == self.cell.prb)
            .map(|(_, bits)| *bits)?;
        let formats = [(DciFormat::Format1a, bits_1a), (DciFormat::Format1c, format_1c_bits(n_rb)?)];
        for (format, bits_len) in formats {
            let k = bits_len + 16;
            let map = conv_buffer_map(k);
            let mut d = vec![0.0f32; 3 * k];
            let mut bits = vec![0u8; k];
            for level in [4usize, 8] {
                let candidates = (16 / level).min(n_cce / level);
                for m in 0..candidates {
                    let first = level * m;
                    let Some(e) = soft.get(72 * first..72 * (first + level)) else {
                        continue;
                    };
                    d.iter_mut().for_each(|v| *v = 0.0);
                    conv_dematch(e, &map, &mut d);
                    self.viterbi.decode(&d, &mut bits);
                    let (payload, parity) = bits.split_at(bits_len);
                    if crc(payload, CRC16, 16) ^ u32::from(rnti) != bits_value(parity) {
                        continue;
                    }
                    return match format {
                        DciFormat::Format1a => parse_1a(payload, n_rb, first, level),
                        DciFormat::Format1c => parse_1c(payload, n_rb, first, level),
                    };
                }
            }
        }
        None
    }

    /// PDSCH resource elements on `prbs` per slot after `cfi` control symbols, in mapping order (36.211 6.3.5, 6.4)
    fn pdsch_res(&self, cfi: u8, prbs: &[[bool; MAX_RB]; 2], out: &mut Vec<Re>) {
        out.clear();
        let shift3 = usize::from(self.cell.pci % 3);
        let shift6 = usize::from(self.cell.pci % 6);
        let center = self.n_sc / 2 - 36..self.n_sc / 2 + 36;
        for l in self.control_symbols(cfi)..SYMBOLS {
            let crs = match self.cell.ports {
                1 | 2 => l % 7 == 0 || l % 7 == 4,
                _ => l % 7 == 0 || l % 7 == 1 || l % 7 == 4,
            };
            let sync = (self.subframe == 0 || self.subframe == 5) && (l == 5 || l == 6);
            let pbch = self.subframe == 0 && (7..11).contains(&l);
            let slot = &prbs[l / 7];
            for k in (0..self.n_sc).filter(|k| slot[k / 12]) {
                if crs {
                    let reserved = if self.cell.ports == 1 {
                        k % 6 == (crs_v(0, l) + shift6) % 6
                    } else {
                        k % 3 == shift3
                    };
                    if reserved {
                        continue;
                    }
                }
                if (sync || pbch) && center.contains(&k) {
                    continue;
                }
                out.push((l as u8, k as u16));
            }
        }
    }

    /// Decode the transport block for `dci` and `rnti` into bytes.
    /// Returns `None` for out-of-band assignments, CRC failures, or all-zero blocks.
    /// With `combine`, soft bits accumulate across retransmissions of the same size until a decode
    /// succeeds or [`Downlink::clear_combined`] is called.
    /// Transmissions received in part add their demodulated symbols under their redundancy versions.
    pub fn decode_pdsch(
        &mut self,
        cfi: u8,
        dci: &Dci,
        rnti: u16,
        combine: bool,
        out: &mut Vec<u8>,
    ) -> Option<usize> {
        let prbs = assignment_prbs(dci, usize::from(self.cell.prb))?;
        let block = CodeBlock::new(dci.tbs()?)?;
        let mut combined = match self.combined.take() {
            Some((kept, input)) if combine && kept == block => input,
            _ => TurboInput::new(&block),
        };
        let mut res = core::mem::take(&mut self.res);
        let mut soft = core::mem::take(&mut self.soft);
        self.pdsch_res(cfi, &prbs, &mut res);
        soft.clear();
        self.soft_bits(&res, &mut soft);
        let c_init = (u32::from(rnti) << 14) + u32::from(self.subframe) * 512 + u32::from(self.cell.pci);
        let mut gold = Gold::new(c_init);
        for value in &mut soft {
            if gold.next_bit() == 1 {
                *value = -*value;
            }
        }
        turbo_dematch(&soft, &block, dci.rv, &mut combined);
        self.res = res;
        self.soft = soft;
        let mut bits = Vec::new();
        let decoded = self
            .turbo
            .decode(&block, &combined, &mut bits)
            // An all-zero block passes the zero-initialised CRC24A and is what an erased allocation decodes to
            .filter(|_| bits.iter().any(|&bit| bit != 0));
        match decoded {
            Some(iterations) => {
                out.clear();
                out.extend(bits.chunks(8).map(|byte| bits_value(byte) as u8));
                Some(iterations)
            }
            None => {
                if combine {
                    self.combined = Some((block, combined));
                }
                None
            }
        }
    }

    /// Drop the soft bits summed by [`Downlink::decode_pdsch`]
    pub fn clear_combined(&mut self) {
        self.combined = None;
    }
}

/// Inter-column permutation of the sub-block interleaver applied to PDCCH quadruplets
const CONV_COLUMNS: [usize; 32] = [
    1, 17, 9, 25, 5, 21, 13, 29, 3, 19, 11, 27, 7, 23, 15, 31, 0, 16, 8, 24, 4, 20, 12, 28, 2, 18, 10, 26, 6, 22,
    14, 30,
];

/// Space-frequency block code pair (`x0`, `x1`) from `r0`, `r1` through `ha`, `hb`, weighted by channel power
fn alamouti(r0: Cplx, r1: Cplx, ha: Cplx, hb: Cplx) -> [Cplx; 2] {
    [ha.conj() * r0 + hb * r1.conj(), ha.conj() * r1 - hb * r0.conj()]
}

/// DCI format 1A fields for a CRC scrambled by SI-, P- or RA-RNTI (36.212 5.3.3.1.3)
fn parse_1a(bits: &[u8], n_rb: usize, cce: usize, level: usize) -> Option<Dci> {
    if bits.first() != Some(&1) {
        return None;
    }
    let distributed = bits.get(1) == Some(&1);
    let riv_bits = ceil_log2(n_rb * (n_rb + 1) / 2);
    let mut at = 2;
    let mut field = |len: usize| {
        let value = bits_value(bits.get(at..at + len).unwrap_or(&[]));
        at += len;
        value
    };
    let riv = field(riv_bits) as usize;
    let mcs = field(5) as u8;
    let _harq = field(3);
    // The new data indicator bit carries `N_gap` of a distributed assignment from 50 resource blocks
    let gap2 = field(1) == 1 && distributed && n_rb >= 50;
    let rv = field(2) as u8;
    let tpc = field(2);
    let (first, len) = riv_to_rb(riv, n_rb)?;
    Some(Dci {
        format: DciFormat::Format1a,
        distributed,
        gap2,
        first_vrb: first as u8,
        vrbs: len as u8,
        mcs,
        rv,
        tbs_prbs: if tpc & 1 == 0 { 2 } else { 3 },
        cce: cce as u8,
        level: level as u8,
    })
}

/// Resource block step `N_RB^step` and assignable steps `N'_VRB` for format 1C with `N_gap,2` when
/// `gap2` (36.213 7.1.6.3).
fn format_1c_steps(n_rb: usize, gap2: bool) -> Option<(usize, usize)> {
    let (gap1, gap2_value) = gaps(n_rb)?;
    let step = if n_rb < 50 { 2 } else { 4 };
    let n_vrb = if gap2 {
        let gap = gap2_value?;
        n_rb / (2 * gap) * 2 * gap
    } else {
        2 * gap1.min(n_rb - gap1)
    };
    Some((step, n_vrb / step))
}

/// DCI format 1C payload length for `n_rb` resource blocks: gap bit (from 50 PRB), RIV, and 5-bit `I_TBS`
fn format_1c_bits(n_rb: usize) -> Option<usize> {
    let (_, steps) = format_1c_steps(n_rb, false)?;
    Some(usize::from(n_rb >= 50) + ceil_log2(steps * (steps + 1) / 2) + 5)
}

/// DCI format 1C fields for a CRC scrambled by SI-, P- or RA-RNTI (36.212 5.3.3.1.4)
fn parse_1c(bits: &[u8], n_rb: usize, cce: usize, level: usize) -> Option<Dci> {
    // The RIV field width follows `N_gap,1` (36.212 5.3.3.1.4)
    let (_, width_steps) = format_1c_steps(n_rb, false)?;
    let mut at = 0;
    let mut field = |len: usize| {
        let value = bits_value(bits.get(at..at + len).unwrap_or(&[]));
        at += len;
        value
    };
    let gap2 = n_rb >= 50 && field(1) == 1;
    let riv = field(ceil_log2(width_steps * (width_steps + 1) / 2)) as usize;
    let tbs_index = field(5) as u8;
    let (step, steps) = format_1c_steps(n_rb, gap2)?;
    let (first, len) = riv_to_rb(riv, steps)?;
    Some(Dci {
        format: DciFormat::Format1c,
        distributed: true,
        gap2,
        first_vrb: (first * step) as u8,
        vrbs: (len * step) as u8,
        mcs: tbs_index,
        rv: 0,
        tbs_prbs: 0,
        cce: cce as u8,
        level: level as u8,
    })
}

/// Smallest `b` with `2^b` at least `n`
fn ceil_log2(n: usize) -> usize {
    n.next_power_of_two().trailing_zeros() as usize
}

/// First resource block and length of resource indication value `riv` (36.213 7.1.6.3)
fn riv_to_rb(riv: usize, n_rb: usize) -> Option<(usize, usize)> {
    if riv >= n_rb * (n_rb + 1) / 2 {
        return None;
    }
    let mut len = riv / n_rb + 1;
    let mut start = riv % n_rb;
    if start + len > n_rb {
        len = n_rb + 2 - len;
        start = n_rb - 1 - start;
    }
    Some((start, len))
}
