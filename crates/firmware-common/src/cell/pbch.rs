//! Physical broadcast channel (36.211 6.6) and master information block (36.331 6.2.2) decoding
//! from the 72 central subcarriers at 1.92 MS/s.

use alloc::vec;
use alloc::vec::Vec;
use core::f32::consts::{FRAC_1_SQRT_2, PI};

use super::fec::{CRC16, Viterbi, bits_value, conv_buffer_map, conv_dematch, crc};
use super::gold::Gold;
use super::{CellHit, Cplx, Fft, SEARCH_RATE_HZ, rotate};

/// FFT size at 1.92 MS/s
const N: usize = 128;
/// Central subcarriers of the PBCH, six resource blocks
const WIDTH: usize = 72;
/// Samples from the PSS useful part to slot 1 symbol 0 (the PSS symbol plus symbol 0's 10-sample CP)
const PSS_TO_SLOT1: usize = N + 10;
/// Symbol period after symbol 0 of a slot
const SYMBOL: usize = N + 9;
/// Samples from the useful part of slot 0 symbol 4 to the PSS useful part
const SLOT0_CRS_TO_PSS: usize = 2 * SYMBOL;
/// FFT window advance into the cyclic prefix to keep a late timing estimate clear of the next symbol
const ADVANCE: usize = 3;
/// PBCH resource elements in one frame
const RES: usize = 240;
/// MIB bits with the CRC
const BLOCK: usize = 40;
/// Scrambled PBCH bits per 40 ms period
const PERIOD_BITS: usize = 4 * 2 * RES;

/// CRC mask per CRS port count (36.212 Table 5.3.1.1-1)
const PORT_MASKS: [(u8, u32); 3] = [(1, 0x0000), (2, 0xffff), (4, 0x5555)];

/// Downlink bandwidths of `dl-Bandwidth` in resource blocks
const BANDWIDTHS: [u8; 6] = [6, 15, 25, 50, 75, 100];

/// Decoded master information block
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mib {
    /// Downlink resource blocks
    pub prb: u8,
    /// `phich-Duration` is extended
    pub phich_extended: bool,
    /// `phich-Resource` as `Ng` in sixths: 1, 3, 6 or 12
    pub phich_ng6: u8,
    /// System frame number of the decoded frame
    pub sfn: u16,
    /// CRS antenna ports from the CRC mask
    pub ports: u8,
    /// `schedulingInfoSIB1-BR-r13`, 0 when SIB1-BR is not scheduled
    pub sib1_br: u8,
}

/// Channel estimates of one CRS symbol for ports 0 and 1 on the [`WIDTH`] subcarriers
type PortEstimate = [[Cplx; WIDTH]; 2];

/// MIB decoder with its FFT and scratch buffers
pub struct Pbch {
    fft: Fft,
    buf: Vec<Cplx>,
    /// Scrambling bits of one 40 ms period for cell `scrambling_pci`
    scrambling: Vec<u8>,
    scrambling_pci: Option<u16>,
    map: Vec<u16>,
    viterbi: Viterbi,
}

/// FFT bin of central subcarrier `k`, counted from the lowest, which skips the DC subcarrier
fn bin(k: usize) -> usize {
    if k < WIDTH / 2 {
        N + k - WIDTH / 2
    } else {
        k - WIDTH / 2 + 1
    }
}

/// Space-frequency block code pair (`x0`, `x1`) from `r0`, `r1` through `ha`, `hb` (36.211 6.3.4.3),
/// weighted by channel power.
pub(super) fn alamouti(r0: Cplx, r1: Cplx, ha: Cplx, hb: Cplx) -> [Cplx; 2] {
    [ha.conj() * r0 + hb * r1.conj(), ha.conj() * r1 - hb * r0.conj()]
}

/// CRS values `r(m')` for `m'` 104 to 115, the pilots of the central six resource blocks
fn crs_values(pci: u16, slot: u32, symbol: u32) -> [Cplx; 12] {
    let id = u32::from(pci);
    let c_init = 1024 * (7 * (slot + 1) + symbol + 1) * (2 * id + 1) + 2 * id + 1;
    let mut gold = Gold::new(c_init);
    gold.skip(2 * 104);
    let mut out = [Cplx::default(); 12];
    for value in &mut out {
        let re = 1.0 - 2.0 * f32::from(gold.next_bit());
        let im = 1.0 - 2.0 * f32::from(gold.next_bit());
        *value = Cplx::new(re * FRAC_1_SQRT_2, im * FRAC_1_SQRT_2);
    }
    out
}

impl Default for Pbch {
    fn default() -> Self {
        Self::new()
    }
}

impl Pbch {
    #[must_use]
    pub fn new() -> Self {
        Self {
            fft: Fft::new(N),
            buf: vec![Cplx::default(); N],
            scrambling: Vec::with_capacity(PERIOD_BITS),
            scrambling_pci: None,
            map: conv_buffer_map(BLOCK),
            viterbi: Viterbi::new(),
        }
    }

    /// Demodulate the [`WIDTH`] central subcarriers starting at `at` with carrier offset `cfo_hz` removed
    fn demodulate(&mut self, x: &[Cplx], at: usize, cfo_hz: f32) -> Option<[Cplx; WIDTH]> {
        let start = at.checked_sub(ADVANCE)?;
        let window = x.get(start..start + N)?;
        let step = -2.0 * PI * cfo_hz / SEARCH_RATE_HZ as f32;
        self.buf.copy_from_slice(window);
        rotate(&mut self.buf, step, start as isize);
        self.fft.forward(&mut self.buf);
        let mut out = [Cplx::default(); WIDTH];
        for (k, value) in out.iter_mut().enumerate() {
            *value = self.buf[bin(k)];
        }
        Some(out)
    }

    /// Two-port channel estimates from CRS in `(slot, symbol)` with port shift `v` (36.211 6.10.1.2),
    /// linearly interpolated across subcarriers and held flat beyond the outermost pilots.
    fn estimate(grid: &[Cplx; WIDTH], pci: u16, slot: u32, symbol: u32, v: [usize; 2]) -> PortEstimate {
        let values = crs_values(pci, slot, symbol);
        let shift = usize::from(pci % 6);
        let mut out = [[Cplx::default(); WIDTH]; 2];
        for (row, v) in out.iter_mut().zip(v) {
            let offset = (v + shift) % 6;
            let mut pilots = [Cplx::default(); 12];
            for (j, pilot) in pilots.iter_mut().enumerate() {
                *pilot = grid[6 * j + offset] * values[j].conj();
            }
            for (k, value) in row.iter_mut().enumerate() {
                *value = if k <= offset {
                    pilots[0]
                } else if k >= 6 * 11 + offset {
                    pilots[11]
                } else {
                    let j = (k - offset) / 6;
                    let frac = ((k - offset) % 6) as f32 / 6.0;
                    pilots[j] + (pilots[j + 1] - pilots[j]).scale(frac)
                };
            }
        }
        out
    }

    /// The PCI and MIB of `cell` or of a cell sharing its SSS group, tried in that order.
    /// Co-site sectors share the SSS group and the frame timing, and the sector with the strongest
    /// PSS is not always the sector whose PBCH decodes.
    pub fn decode_group(&mut self, x: &[Cplx], cell: &CellHit) -> Option<(u16, Mib)> {
        let group = cell.pci - cell.pci % 3;
        let others = (group..group + 3).filter(|&pci| pci != cell.pci);
        core::iter::once(cell.pci)
            .chain(others)
            .find_map(|pci| self.decode(x, &CellHit { pci, ..*cell }).map(|mib| (pci, mib)))
    }

    /// Decode the MIB for subframe 0 PSS `cell` from `x` at [`SEARCH_RATE_HZ`].
    /// Returns `None` if a PBCH symbol falls outside `x` or no hypothesis passes CRC.
    pub fn decode(&mut self, x: &[Cplx], cell: &CellHit) -> Option<Mib> {
        if cell.subframe != 0 {
            return None;
        }
        let pci = cell.pci;
        let cfo = cell.pss.cfo_hz;
        let slot1 = cell.pss.at + PSS_TO_SLOT1;
        let mut grid = [[Cplx::default(); WIDTH]; 4];
        for (l, row) in grid.iter_mut().enumerate() {
            *row = self.demodulate(x, slot1 + l * SYMBOL, cfo)?;
        }
        // Ports 0 and 1 at two CRS symbols as `(symbol offset from slot 1 symbol 0, estimate)`, preferring symbol 4
        let first = (0.0f32, Self::estimate(&grid[0], pci, 1, 0, [0, 3]));
        let second = if let Some(row) = self.demodulate(x, slot1 + 4 * SYMBOL, cfo) {
            (4.0f32, Self::estimate(&row, pci, 1, 4, [3, 0]))
        } else if let Some(row) = cell
            .pss
            .at
            .checked_sub(SLOT0_CRS_TO_PSS)
            .and_then(|at| self.demodulate(x, at, cfo))
        {
            (-3.0f32, Self::estimate(&row, pci, 0, 4, [3, 0]))
        } else {
            // A 0.5 ms capture holds neither symbol, so the estimate of slot 1 symbol 0 covers the PBCH
            (1.0f32, first.1)
        };
        // Ports 2 and 3 from slot 1 symbol 1 only
        let upper = Self::estimate(&grid[1], pci, 1, 1, [3, 0]);
        let shift = usize::from(pci % 3);
        let mut best = None;
        for (ports, mask) in PORT_MASKS {
            let mut symbols = Vec::with_capacity(RES);
            for (l, row) in grid.iter().enumerate() {
                let t = (l as f32 - first.0) / (second.0 - first.0);
                let channel = |port: usize, k: usize| match port {
                    0 | 1 => first.1[port][k] + (second.1[port][k] - first.1[port][k]).scale(t),
                    _ => upper[port - 2][k],
                };
                // Channel of `port` over two resource elements
                let pair = |port: usize, k0: usize, k1: usize| (channel(port, k0) + channel(port, k1)).scale(0.5);
                let mut data = [0usize; WIDTH];
                let mut n_data = 0;
                for k in 0..WIDTH {
                    if l >= 2 || k % 3 != shift {
                        data[n_data] = k;
                        n_data += 1;
                    }
                }
                let data = &data[..n_data];
                match ports {
                    1 => {
                        for &k in data {
                            symbols.push(row[k] * channel(0, k).conj());
                        }
                    }
                    2 => {
                        for res in data.chunks_exact(2) {
                            let (k0, k1) = (res[0], res[1]);
                            symbols.extend(alamouti(row[k0], row[k1], pair(0, k0, k1), pair(1, k0, k1)));
                        }
                    }
                    _ => {
                        for res in data.chunks_exact(4) {
                            let (k0, k1, k2, k3) = (res[0], res[1], res[2], res[3]);
                            symbols.extend(alamouti(row[k0], row[k1], pair(0, k0, k1), pair(2, k0, k1)));
                            symbols.extend(alamouti(row[k2], row[k3], pair(1, k2, k3), pair(3, k2, k3)));
                        }
                    }
                }
            }
            if let Some(mib) = self.decode_bits(&symbols, pci, ports, mask) {
                best = Some(mib);
                break;
            }
        }
        best
    }

    /// Try the four positions of the frame in the 40 ms scrambling period against `mask`
    fn decode_bits(&mut self, symbols: &[Cplx], pci: u16, ports: u8, mask: u32) -> Option<Mib> {
        if self.scrambling_pci != Some(pci) {
            let mut gold = Gold::new(u32::from(pci));
            self.scrambling.clear();
            self.scrambling.extend((0..PERIOD_BITS).map(|_| gold.next_bit()));
            self.scrambling_pci = Some(pci);
        }
        let mut soft = [0.0f32; 2 * RES];
        for (pair, symbol) in soft.chunks_exact_mut(2).zip(symbols) {
            pair[0] = symbol.re;
            pair[1] = symbol.im;
        }
        let mut bits = [0u8; BLOCK];
        for frame in 0..4usize {
            let scrambling = self.scrambling.get(frame * 2 * RES..(frame + 1) * 2 * RES)?;
            let mut e = [0.0f32; 2 * RES];
            for ((out, value), c) in e.iter_mut().zip(&soft).zip(scrambling) {
                *out = if *c == 0 { *value } else { -*value };
            }
            let mut d = [0.0f32; 3 * BLOCK];
            conv_dematch(&e, &self.map, &mut d);
            self.viterbi.decode(&d, &mut bits);
            if crc(&bits[..24], CRC16, 16) ^ mask != bits_value(&bits[24..]) {
                continue;
            }
            let bandwidth = bits_value(&bits[0..3]) as usize;
            return Some(Mib {
                prb: *BANDWIDTHS.get(bandwidth)?,
                phich_extended: bits[3] != 0,
                phich_ng6: [1, 3, 6, 12][bits_value(&bits[4..6]) as usize],
                sfn: ((bits_value(&bits[6..14]) << 2) | frame as u32) as u16,
                ports,
                sib1_br: bits_value(&bits[14..19]) as u8,
            });
        }
        None
    }
}
