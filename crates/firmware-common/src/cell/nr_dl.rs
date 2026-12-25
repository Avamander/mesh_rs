//! NR downlink slot reception at 15 kHz subcarrier spacing and the Type0 common search space of
//! CORESET#0: PDCCH DMRS (38.211 7.4.1.3), CCE-to-REG mapping (38.211 7.3.2.2) and DCI format 1_0
//! for SI-RNTI (38.212 7.3.1.2.1, 7.3.2).

use alloc::vec;
use alloc::vec::Vec;
use core::f32::consts::{FRAC_1_SQRT_2, PI};

use super::dl::{SI_RNTI, WIDE_RATE_HZ, WideResampler, capture_mean};
use super::fec::{CRC16, CRC24C, bits_value, crc};
use super::fft::Fft;
use super::gold::Gold;
use super::ldpc::{Ldpc, LdpcInput};
use super::nr_rrc::PdschAllocation;
use super::polar::PolarCode;
use super::{Cplx, Samples, rotate};
use crate::platform::bulk::bulk_vec;

/// Symbols of a slot
pub const SLOT_SYMBOLS: usize = 14;
/// FFT length at [`WIDE_RATE_HZ`] for 15 kHz subcarriers
const FFT: usize = 1024;
/// Cyclic prefix of symbols 0 and 7 of a slot and of the others, at [`WIDE_RATE_HZ`]
const CP_LONG: usize = 80;
const CP: usize = 72;
/// Samples taken from the cyclic prefix before each useful part
const ADVANCE: usize = 8;
/// Subcarriers of a resource block
const RB: usize = 12;
/// DCI format 1_0 payload bits for SI-RNTI in a 48-RB CORESET#0
const DCI_1_0_BITS_48: usize = 39;
/// Start symbol and length of PDSCH mapping type A rows of the default table A for
/// `dmrs-TypeA-Position` 2 and 3, `None` for mapping type B (38.214 Table 5.1.2.1.1-2).
const DEFAULT_A: [Option<[(usize, usize); 2]>; 16] = [
    Some([(2, 12), (3, 11)]),
    Some([(2, 10), (3, 9)]),
    Some([(2, 9), (3, 8)]),
    Some([(2, 7), (3, 6)]),
    Some([(2, 5), (3, 4)]),
    None,
    None,
    None,
    None,
    None,
    None,
    Some([(1, 13), (1, 13)]),
    Some([(1, 6), (1, 6)]),
    Some([(2, 4), (2, 4)]),
    None,
    None,
];
/// Code rate times 1024 of the QPSK rows of MCS index table 1 (38.214 Table 5.1.3.1-1)
const QPSK_RATES: [u16; 10] = [120, 157, 193, 251, 308, 379, 449, 526, 602, 679];
/// Transport block sizes up to 3824 bits (38.214 Table 5.1.3.2-1)
const TBS_TABLE: [u16; 93] = [
    24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128, 136, 144, 152, 160, 168, 176, 184, 192, 208, 224, 240,
    256, 272, 288, 304, 320, 336, 352, 368, 384, 408, 432, 456, 480, 504, 528, 552, 576, 608, 640, 672, 704, 736, 768,
    808, 848, 888, 928, 984, 1032, 1064, 1128, 1160, 1192, 1224, 1256, 1288, 1320, 1352, 1416, 1480, 1544, 1608, 1672,
    1736, 1800, 1864, 1928, 2024, 2088, 2152, 2216, 2280, 2408, 2472, 2536, 2600, 2664, 2728, 2792, 2856, 2976, 3104,
    3240, 3368, 3496, 3624, 3752, 3824,
];

/// CORESET#0 of `controlResourceSetZero` for a 15 kHz SSB and PDCCH (38.213 Table 13-1): resource
/// blocks, symbols and offset in resource blocks, `None` for the reserved index.
#[must_use]
pub fn coreset_zero(index: u8) -> Option<(usize, usize, usize)> {
    Some(match index {
        0..=2 => (24, 2, 2 * usize::from(index)),
        3..=5 => (24, 3, 2 * usize::from(index - 3)),
        6..=11 => (
            48,
            usize::from((index - 6) / 2 + 1),
            if index % 2 == 0 { 12 } else { 16 },
        ),
        12..=14 => (96, usize::from(index - 11), 38),
        _ => return None,
    })
}

/// Monitoring of `searchSpaceZero` for multiplexing pattern 1 in FR1 (38.213 Table 13-11): `O` in
/// slots, search space sets per slot, `M` in halves and the first symbol of the first set.
#[must_use]
pub fn search_space_zero(index: u8) -> Option<(usize, usize, usize, usize)> {
    const TABLE: [(usize, usize, usize, usize); 16] = [
        (0, 1, 2, 0),
        (0, 2, 1, 0),
        (2, 1, 2, 0),
        (2, 2, 1, 0),
        (5, 1, 2, 0),
        (5, 2, 1, 0),
        (7, 1, 2, 0),
        (7, 2, 1, 0),
        (0, 1, 4, 0),
        (5, 1, 4, 0),
        (0, 1, 2, 1),
        (0, 1, 2, 2),
        (2, 1, 2, 1),
        (2, 1, 2, 2),
        (5, 1, 2, 1),
        (5, 1, 2, 2),
    ];
    TABLE.get(usize::from(index)).copied()
}

/// Downlink assignment of DCI format 1_0 for SI-RNTI
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dci10 {
    /// First resource block and count relative to CORESET#0
    pub first_rb: u16,
    pub rbs: u16,
    /// Row of the default time domain allocation table minus 1
    pub time_alloc: u8,
    pub interleaved: bool,
    pub mcs: u8,
    pub rv: u8,
    /// System information indicator, set for SI messages other than SIB1
    pub other_si: bool,
    pub cce: u8,
    pub level: u8,
}

/// Resource grid of one slot over the resource blocks of CORESET#0
pub struct NrSlot {
    resampler: WideResampler,
    fft: Fft,
    buf: Vec<Cplx>,
    /// Subcarrier of the grid's first column relative to the LO
    first: isize,
    width: usize,
    grid: Vec<Cplx>,
    pci: u16,
    slot: u32,
    /// Symbols demodulated by the last [`NrSlot::receive`] as bits
    present: u16,
    /// LO frequency in Hz, the reference of the per-symbol carrier phase
    lo_hz: u64,
}

impl NrSlot {
    /// Grid of `rbs` resource blocks whose first subcarrier is `first` subcarriers from the LO at
    /// `lo_hz`, for cell `pci`.
    #[must_use]
    pub fn new(first: isize, rbs: usize, pci: u16, lo_hz: u64) -> Self {
        let width = rbs * RB;
        Self {
            resampler: WideResampler::new(),
            fft: Fft::new(FFT),
            buf: vec![Cplx::default(); FFT],
            first,
            width,
            grid: vec![Cplx::default(); SLOT_SYMBOLS * width],
            pci,
            slot: 0,
            present: 0,
            lo_hz,
        }
    }

    /// Demodulate the symbols inside the capture among `0..symbols` of `slot`, which starts at
    /// `start` (16 MS/s samples, negative for a start before the capture), removing carrier offset
    /// `cfo_hz`.
    /// Returns the demodulated symbols as bits, bit `l` for symbol `l`.
    pub fn receive(&mut self, src: &impl Samples, start: f32, slot: u32, cfo_hz: f32, symbols: usize) -> u16 {
        self.slot = slot;
        self.present = 0;
        let dc = capture_mean(src);
        let origin = WideResampler::output_at(start);
        let step = -2.0 * PI * cfo_hz / WIDE_RATE_HZ as f32;
        let mut useful = origin;
        for l in 0..symbols.min(SLOT_SYMBOLS) {
            let cp = if l % 7 == 0 { CP_LONG } else { CP };
            useful += cp as isize;
            let first = useful - ADVANCE as isize;
            if self.resampler.run(src, dc, first, &mut self.buf) {
                rotate(&mut self.buf, step, first);
                self.fft.forward(&mut self.buf);
                // Undo the carrier phase `-2 pi f0 (t_start,l + N_CP,l T_c)` of each symbol (38.211 5.4)
                let cycles = (self.lo_hz * (useful - origin) as u64) % u64::from(WIDE_RATE_HZ);
                let phase = Cplx::expj(2.0 * PI * cycles as f32 / WIDE_RATE_HZ as f32);
                let row = &mut self.grid[l * self.width..(l + 1) * self.width];
                for (k, value) in row.iter_mut().enumerate() {
                    let offset = self.first + k as isize;
                    *value = self.buf[offset.rem_euclid(FFT as isize) as usize] * phase;
                }
                self.present |= 1 << l;
            }
            useful += FFT as isize;
        }
        self.present
    }

    /// Resource element `k` of symbol `l`, counted from the grid's first column
    #[must_use]
    pub fn re(&self, l: usize, k: usize) -> Cplx {
        self.grid[l * self.width + k]
    }

    /// DMRS `r_l(m)` of symbol `l` for the PDCCH (38.211 7.4.1.3.1) and for the PDSCH with
    /// `n_SCID` 0 (38.211 7.4.1.1.1), both with `N_ID` set to the cell identity.
    #[must_use]
    pub fn dmrs(&self, l: usize, count: usize) -> Vec<Cplx> {
        let n_id = u64::from(self.pci);
        let c_init =
            ((1u64 << 17) * (14 * u64::from(self.slot) + l as u64 + 1) * (2 * n_id + 1) + 2 * n_id) % (1 << 31);
        let mut gold = Gold::new(c_init as u32);
        (0..count)
            .map(|_| {
                let re = 1.0 - 2.0 * f32::from(gold.next_bit());
                let im = 1.0 - 2.0 * f32::from(gold.next_bit());
                Cplx::new(re * FRAC_1_SQRT_2, im * FRAC_1_SQRT_2)
            })
            .collect()
    }

    /// Mean PDCCH DMRS correlation per resource block of a CORESET of `rbs` resource blocks on
    /// symbol `l`, relative to the received power, for timing checks.
    #[must_use]
    pub fn dmrs_metric(&self, l: usize, rbs: usize) -> f32 {
        let reference = self.dmrs(l, 3 * rbs);
        let mut sum = 0.0;
        let mut power = 0.0;
        for rb in 0..rbs {
            let mut acc = Cplx::default();
            for kk in 0..3 {
                let y = self.re(l, rb * RB + 4 * kk + 1);
                acc += y * reference[3 * rb + kk].conj();
                power += y.norm_sqr();
            }
            sum += acc.norm_sqr();
        }
        sum / (3.0 * power.max(1e-12))
    }

    /// Correction in 16 MS/s samples to the slot start of the last [`Self::receive`], from the phase
    /// step between PDCCH DMRS 4 subcarriers apart on symbol `l` of a CORESET of `rbs` resource
    /// blocks.
    /// The step is unambiguous for errors within 128 samples at [`WIDE_RATE_HZ`].
    #[must_use]
    pub fn pdcch_timing(&self, l: usize, rbs: usize) -> f32 {
        let reference = self.dmrs(l, 3 * rbs);
        let mut turn = Cplx::default();
        let mut previous: Option<Cplx> = None;
        for m in 0..3 * rbs {
            let z = self.re(l, 4 * m + 1) * reference[m].conj();
            if let Some(p) = previous {
                turn += z * p.conj();
            }
            previous = Some(z);
        }
        // A zero phase step puts the FFT window on the useful part, `ADVANCE` samples after its target
        (-turn.arg() * FFT as f32 / (2.0 * PI * 4.0) - ADVANCE as f32) * 16.0e6 / WIDE_RATE_HZ as f32
    }

    /// Channel of a REG bundle of consecutive resource blocks `rbs` on symbol `l`
    fn bundle_channel(&self, l: usize, rbs: &[usize], reference: &[Cplx]) -> ChannelFit {
        let pilots: Vec<(usize, Cplx)> = rbs
            .iter()
            .flat_map(|&rb| (0..3).map(move |kk| (rb, kk)))
            .map(|(rb, kk)| {
                (
                    rb * RB + 4 * kk + 1,
                    self.re(l, rb * RB + 4 * kk + 1) * reference[3 * rb + kk].conj(),
                )
            })
            .collect();
        fit_channel(&pilots)
    }

    /// DCI format 1_0 for `rnti` in the Type0 common search space of a one-symbol CORESET#0 of
    /// `rbs` resource blocks starting at the grid's first column on symbol `l`.
    pub fn find_dci(&self, l: usize, rbs: usize, rnti: u16) -> Option<Dci10> {
        if rbs != 48 {
            return None;
        }
        let bundles = rbs / 6;
        let reference = self.dmrs(l, 3 * rbs);
        // CCE j occupies REG bundle f(j) of the interleaver with R = 2 and n_shift = PCI
        let columns = bundles / 2;
        let bundle_of = |j: usize| ((j % 2) * columns + j / 2 + usize::from(self.pci)) % bundles;
        for (level, starts) in [(4usize, [0usize, 4].as_slice()), (8, [0].as_slice())] {
            for &first in starts {
                let mut rb_list: Vec<usize> = (first..first + level)
                    .flat_map(|j| (0..6).map(move |r| 6 * bundle_of(j) + r))
                    .collect();
                rb_list.sort_unstable();
                let mut soft = Vec::with_capacity(level * 108);
                for bundle in rb_list.chunks(6) {
                    let fit = self.bundle_channel(l, bundle, &reference);
                    for &rb in bundle {
                        for (k, channel) in fit.block(rb).into_iter().enumerate() {
                            if k % 4 == 1 {
                                continue;
                            }
                            let z = self.re(l, rb * RB + k) * channel.conj();
                            soft.push(z.re);
                            soft.push(z.im);
                        }
                    }
                }
                let mut gold = Gold::new(u32::from(self.pci));
                for value in &mut soft {
                    if gold.next_bit() == 1 {
                        *value = -*value;
                    }
                }
                let code = PolarCode::new(DCI_1_0_BITS_48 + 24, soft.len())?;
                let bits = code.decode(&soft);
                let (payload, parity) = bits.split_at(DCI_1_0_BITS_48);
                let mut padded = vec![1u8; 24];
                padded.extend_from_slice(payload);
                if crc(&padded, CRC24C, 24) != bits_value(parity) ^ u32::from(rnti) {
                    continue;
                }
                return parse_1_0(payload, rbs, first, level);
            }
        }
        None
    }
}

/// Transport block size of one layer up to 3824 bits for `n_re` resource elements, code rate
/// `rate_1024 / 1024` and modulation order `qm` (38.214 5.1.3.2).
fn tbs(n_re: usize, rate_1024: usize, qm: usize) -> Option<usize> {
    let n_info = n_re * rate_1024 * qm / 1024;
    if n_info > 3824 {
        return None;
    }
    let n = (usize::BITS - 1 - n_info.max(1).leading_zeros())
        .saturating_sub(6)
        .max(3);
    let n_info = (n_info >> n << n).max(24);
    TBS_TABLE.iter().map(|&v| usize::from(v)).find(|&v| v >= n_info)
}

/// First DMRS symbol and the additional DMRS symbols of PDSCH mapping type A with single-symbol
/// DMRS and `dmrs-AdditionalPosition` `pos2` for a PDSCH ending before symbol `l_d`
/// (38.211 Table 7.4.1.1.2-3).
fn dmrs_symbols(l0: usize, l_d: usize) -> &'static [usize] {
    match (l0, l_d) {
        (2, ..=7) => &[2],
        (3, ..=7) => &[3],
        (2, 8..=9) => &[2, 7],
        (3, 8..=9) => &[3, 7],
        (2, 10..=12) => &[2, 6, 9],
        (3, 10..=12) => &[3, 6, 9],
        (2, _) => &[2, 7, 11],
        _ => &[3, 7, 11],
    }
}

/// Channel over the subcarriers as a mean with a linear phase
struct ChannelFit {
    mean: Cplx,
    /// Phase advance per subcarrier in radians
    slope: f32,
    /// Subcarrier where the phase is that of `mean`
    centre: f32,
}

impl ChannelFit {
    fn at(&self, k: usize) -> Cplx {
        self.mean * Cplx::expj(self.slope * (k as f32 - self.centre))
    }

    /// Channel of the subcarriers of resource block `rb`
    fn block(&self, rb: usize) -> [Cplx; RB] {
        let turn = Cplx::expj(self.slope);
        let mut value = self.at(rb * RB);
        [(); RB].map(|()| {
            let channel = value;
            value = value * turn;
            channel
        })
    }
}

/// Channel fitted to estimates at equally spaced pilot subcarriers in ascending order
fn fit_channel(pilots: &[(usize, Cplx)]) -> ChannelFit {
    let spacing = pilots.get(1).zip(pilots.first()).map_or(1, |(b, a)| b.0 - a.0) as f32;
    let turn = pilots
        .windows(2)
        .fold(Cplx::default(), |acc, pair| acc + pair[1].1 * pair[0].1.conj());
    let slope = turn.arg() / spacing;
    let count = pilots.len().max(1) as f32;
    let centre = pilots.iter().map(|p| p.0 as f32).sum::<f32>() / count;
    let mean = pilots.iter().fold(Cplx::default(), |acc, &(k, h)| {
        acc + h * Cplx::expj(-slope * (k as f32 - centre))
    });
    ChannelFit {
        mean: mean.scale(1.0 / count),
        slope,
        centre,
    }
}

/// PDSCH of one transport block for SI-RNTI: its resource elements, its code and the soft bits
/// summed over the captures added to it.
pub struct SibBlock {
    /// Assignment of the block
    pub dci: Dci10,
    /// Resource blocks in the order of the virtual resource blocks
    prbs: Vec<usize>,
    dmrs: &'static [usize],
    /// Symbols carrying data
    data: Vec<usize>,
    tbs: usize,
    code: Ldpc,
    input: LdpcInput,
    soft: Vec<f32>,
}

impl SibBlock {
    /// A DMRS symbol of the block is among `symbols`, given as bits
    #[must_use]
    pub fn dmrs_in(&self, symbols: u16) -> bool {
        self.dmrs.iter().any(|&l| symbols >> l & 1 == 1)
    }

    /// `dci` assigns the resource blocks, symbols and transport block size of this block
    #[must_use]
    pub fn assigned_by(&self, dci: &Dci10) -> bool {
        let fields = |dci: &Dci10| {
            (
                dci.first_rb,
                dci.rbs,
                dci.time_alloc,
                dci.interleaved,
                dci.mcs,
                dci.other_si,
            )
        };
        fields(&self.dci) == fields(dci)
    }

    /// Add the symbols of the block demodulated in `slot` under redundancy version `rv` and decode
    /// the sum.
    /// Returns the transport block, `None` without a demodulated DMRS symbol or on a failed CRC.
    pub fn add(&mut self, slot: &NrSlot, rv: u8) -> Option<Vec<u8>> {
        let mut soft = core::mem::take(&mut self.soft);
        let added = slot.sib_soft(self, &mut soft) && self.code.dematch(&soft, 2, rv, &mut self.input);
        self.soft = soft;
        if !added {
            return None;
        }
        self.code.decode(&self.input, CRC16, 16).map(|bits| self.bytes(&bits))
    }

    /// Decode the sum with the symbols of the block demodulated in `slot` under each redundancy
    /// version in turn, for a capture without the DCI of its transmission.
    /// Returns the transport block of the first redundancy version that passes the CRC.
    /// The symbols are not added to the sum.
    pub fn add_any_rv(&mut self, slot: &NrSlot) -> Option<Vec<u8>> {
        let mut soft = core::mem::take(&mut self.soft);
        let bits = if slot.sib_soft(self, &mut soft) {
            self.code.decode_any_rv(&self.input, &soft, 2, CRC16, 16)
        } else {
            None
        };
        self.soft = soft;
        bits.map(|bits| self.bytes(&bits))
    }

    /// Transport block bytes of the decoded code block `bits`
    fn bytes(&self, bits: &[u8]) -> Vec<u8> {
        bits[..self.tbs].chunks(8).map(|byte| bits_value(byte) as u8).collect()
    }
}

impl NrSlot {
    /// PDSCH assigned by `dci` for SI-RNTI without a capture added, `None` for mapping type B, a
    /// slot offset, modulation other than QPSK or more than one code block.
    /// The time allocation is row `dci.time_alloc` of `allocations`, or of default table A when
    /// `allocations` is empty, which applies to SIB1 (38.214 5.1.2.1.1).
    /// SS/PBCH block resource elements are not excluded, which matches SIB1 and SI messages in slots
    /// without an SS/PBCH block (38.214 5.1.4).
    pub fn sib_block(&self, dci: &Dci10, dmrs_type_a_pos3: bool, allocations: &[PdschAllocation]) -> Option<SibBlock> {
        let (start, length) = if allocations.is_empty() {
            DEFAULT_A.get(usize::from(dci.time_alloc)).copied()??[usize::from(dmrs_type_a_pos3)]
        } else {
            let row = allocations.get(usize::from(dci.time_alloc))?;
            if row.k0 != 0 || row.type_b {
                return None;
            }
            (usize::from(row.start), usize::from(row.length))
        };
        let rate = usize::from(*QPSK_RATES.get(usize::from(dci.mcs))?);
        let grid_rbs = self.width / RB;
        let vrbs = usize::from(dci.first_rb)..usize::from(dci.first_rb) + usize::from(dci.rbs);
        if vrbs.end > grid_rbs || start + length > SLOT_SYMBOLS {
            return None;
        }
        let prbs: Vec<usize> = vrbs
            .map(|vrb| {
                if dci.interleaved {
                    interleaved_prb(vrb, grid_rbs)
                } else {
                    vrb
                }
            })
            .collect();
        let dmrs = dmrs_symbols(if dmrs_type_a_pos3 { 3 } else { 2 }, start + length);
        let data: Vec<usize> = (start..start + length).filter(|l| !dmrs.contains(l)).collect();
        if data.is_empty() {
            return None;
        }
        let n_re = (RB * data.len()).min(156) * usize::from(dci.rbs);
        let tbs = tbs(n_re, rate, 2)?;
        // Blocks up to 3824 bits carry CRC16 (38.212 7.2.1)
        let code = Ldpc::bg2(tbs + 16)?;
        let input = code.input()?;
        let soft = bulk_vec(2 * data.len() * prbs.len() * RB);
        Some(SibBlock {
            dci: *dci,
            prbs,
            dmrs,
            data,
            tbs,
            code,
            input,
            soft,
        })
    }

    /// Soft bits of the PDSCH of `block` in transmission order, with 0 for the data symbols that
    /// were not demodulated.
    /// Returns false without a demodulated DMRS symbol of `block`.
    fn sib_soft(&self, block: &SibBlock, soft: &mut Vec<f32>) -> bool {
        let SibBlock { prbs, data, .. } = block;
        let demodulated = |l: &usize| self.present >> l & 1 == 1;
        let grid_rbs = self.width / RB;
        let bundles = grid_rbs.div_ceil(2);
        let mut allocated = vec![false; bundles];
        for &prb in prbs {
            allocated[prb / 2] = true;
        }
        // One channel estimate for each allocated PRB bundle of 2 resource blocks
        let mut channels = Vec::with_capacity(block.dmrs.len());
        for &l in block.dmrs.iter().filter(|l| demodulated(l)) {
            let reference = self.dmrs(l, self.width / 2);
            let mut fits = Vec::with_capacity(bundles);
            for (bundle, &used) in allocated.iter().enumerate() {
                let pilots: Vec<(usize, Cplx)> = (2 * bundle..(2 * bundle + 2).min(grid_rbs))
                    .filter(|prb| prbs.contains(prb))
                    .flat_map(|prb| (prb * RB..(prb + 1) * RB).step_by(2))
                    .map(|k| (k, self.re(l, k) * reference[k / 2].conj()))
                    .collect();
                fits.push(used.then(|| fit_channel(&pilots)));
            }
            channels.push((l, fits));
        }
        if channels.is_empty() {
            return false;
        }
        // Phase advance per symbol from a residual carrier offset, measured between DMRS symbols
        let mut turn = Cplx::default();
        for pair in channels.windows(2) {
            let ((l0, fits0), (l1, fits1)) = (&pair[0], &pair[1]);
            let mut sum = Cplx::default();
            for &prb in prbs {
                let k = prb * RB + RB / 2;
                sum += channel_at(fits1, k) * channel_at(fits0, k).conj();
            }
            turn += Cplx::expj(sum.arg() / (l1 - l0) as f32);
        }
        let per_symbol = if channels.len() > 1 { turn.arg() } else { 0.0 };
        // Data fills the VRBs in increasing order, then maps to PRBs (38.211 7.3.1.5, 7.3.1.6)
        soft.clear();
        for &l in data {
            let nearest = channels
                .iter()
                .min_by_key(|(dl, _)| dl.abs_diff(l))
                .filter(|_| demodulated(&l));
            let Some((dl, fits)) = nearest else {
                soft.extend(core::iter::repeat_n(0.0, 2 * prbs.len() * RB));
                continue;
            };
            let drift = Cplx::expj(per_symbol * (l as f32 - *dl as f32));
            for &prb in prbs {
                let channels = fits[prb / 2]
                    .as_ref()
                    .map_or([Cplx::default(); RB], |fit| fit.block(prb));
                for (k, channel) in channels.into_iter().enumerate() {
                    let z = self.re(l, prb * RB + k) * (channel * drift).conj();
                    soft.push(z.re);
                    soft.push(z.im);
                }
            }
        }
        let mut gold = Gold::new((u32::from(SI_RNTI) << 15) + u32::from(self.pci));
        for value in soft.iter_mut() {
            if gold.next_bit() == 1 {
                *value = -*value;
            }
        }
        true
    }

    /// Correction in 16 MS/s samples to the slot start of the last [`Self::receive`], from the phase
    /// step between PDSCH DMRS 2 subcarriers apart on the demodulated DMRS symbols of `block`.
    /// `None` without a demodulated DMRS symbol of `block`.
    /// The step is unambiguous for errors within 256 samples at [`WIDE_RATE_HZ`].
    #[must_use]
    pub fn sib_timing(&self, block: &SibBlock) -> Option<f32> {
        let mut turn = Cplx::default();
        for &l in block.dmrs.iter().filter(|&&l| self.present >> l & 1 == 1) {
            let reference = self.dmrs(l, self.width / 2);
            for &prb in &block.prbs {
                let pilot = |k: usize| self.re(l, k) * reference[k / 2].conj();
                for k in (prb * RB + 2..(prb + 1) * RB).step_by(2) {
                    turn += pilot(k) * pilot(k - 2).conj();
                }
            }
        }
        // A zero phase step puts the FFT window on the useful part, `ADVANCE` samples after its target
        (turn.norm_sqr() > 0.0)
            .then(|| (-turn.arg() * FFT as f32 / (2.0 * PI * 2.0) - ADVANCE as f32) * 16.0e6 / WIDE_RATE_HZ as f32)
    }
}

/// Channel at grid subcarrier `k` from the estimates of the PRB bundles of 2 resource blocks
fn channel_at(fits: &[Option<ChannelFit>], k: usize) -> Cplx {
    fits[k / (2 * RB)].as_ref().map_or(Cplx::default(), |fit| fit.at(k))
}

/// PRB of `vrb` under the interleaved VRB-to-PRB mapping with bundles of 2 resource blocks over a
/// CORESET#0 of `rbs` resource blocks (38.211 7.3.1.6).
fn interleaved_prb(vrb: usize, rbs: usize) -> usize {
    let bundles = rbs.div_ceil(2);
    let j = vrb / 2;
    let f = if j + 1 == bundles {
        j
    } else {
        (j % 2) * (bundles / 2) + j / 2
    };
    2 * f + vrb % 2
}

/// DCI format 1_0 fields for SI-RNTI in a CORESET#0 of `rbs` resource blocks
fn parse_1_0(bits: &[u8], rbs: usize, cce: usize, level: usize) -> Option<Dci10> {
    let riv_bits = (rbs * (rbs + 1) / 2).next_power_of_two().trailing_zeros() as usize;
    let mut at = 0;
    let mut field = |len: usize| {
        let value = bits_value(bits.get(at..at + len).unwrap_or(&[]));
        at += len;
        value
    };
    let riv = field(riv_bits) as usize;
    if riv >= rbs * (rbs + 1) / 2 {
        return None;
    }
    let time_alloc = field(4) as u8;
    let interleaved = field(1) == 1;
    let mcs = field(5) as u8;
    let rv = field(2) as u8;
    let other_si = field(1) == 1;
    let mut len = riv / rbs + 1;
    let mut start = riv % rbs;
    if start + len > rbs {
        len = rbs + 2 - len;
        start = rbs - 1 - start;
    }
    if start + len > rbs {
        return None;
    }
    Some(Dci10 {
        first_rb: start as u16,
        rbs: len as u16,
        time_alloc,
        interleaved,
        mcs,
        rv,
        other_si,
        cce: cce as u8,
        level: level as u8,
    })
}
