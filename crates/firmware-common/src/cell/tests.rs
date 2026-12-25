//! Decoder round trips against reference encoders, SI window scheduling and the scan bands of the cell band presets

use alloc::vec;
use alloc::vec::Vec;

use super::acquire::{lte, nr, scan};
use super::fec::{CRC16, CRC24A, CRC24C, Viterbi, crc};
use super::ldpc::{BG2_EDGES, BG2_ROWS, Ldpc};
use super::polar::{INPUT_INTERLEAVER, PolarCode, RELIABILITY, SUBBLOCK_INTERLEAVER};
use super::turbo::{CodeBlock, TurboDecoder, TurboInput, turbo_dematch};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn bits(&mut self, count: usize) -> Vec<u8> {
        (0..count).map(|_| (self.next() & 1) as u8).collect()
    }
}

/// `bits` followed by their CRC of `len` bits, with `ones` leading ones prepended for the CRC only
fn with_crc(bits: &[u8], poly: u32, len: u32, ones: usize) -> Vec<u8> {
    let mut padded = vec![1u8; ones];
    padded.extend_from_slice(bits);
    let parity = crc(&padded, poly, len);
    let mut out = bits.to_vec();
    out.extend((0..len).rev().map(|i| (parity >> i & 1) as u8));
    out
}

/// Soft bits of unit magnitude for `bits`, with `flips` of them inverted at distinct positions
fn soft(bits: &[u8], flips: usize, rng: &mut Rng) -> Vec<f32> {
    let mut out: Vec<f32> = bits.iter().map(|&bit| 1.0 - 2.0 * f32::from(bit)).collect();
    let mut flipped = vec![false; bits.len()];
    let mut left = flips;
    while left > 0 {
        let at = (rng.next() % bits.len() as u64) as usize;
        if !flipped[at] {
            flipped[at] = true;
            out[at] = -out[at];
            left -= 1;
        }
    }
    out
}

/// Tail-biting rate 1/3 convolutional code with generators 133, 171 and 165 octal (36.212 5.1.3.1)
fn conv_encode(c: &[u8]) -> Vec<u8> {
    const TAPS: [[usize; 5]; 3] = [[0, 2, 3, 5, 6], [0, 1, 2, 3, 6], [0, 1, 2, 4, 6]];
    let len = c.len();
    let mut out = Vec::with_capacity(3 * len);
    for k in 0..len {
        for taps in &TAPS {
            out.push(taps.iter().fold(0, |acc, &j| acc ^ c[(k + len - j) % len]));
        }
    }
    out
}

/// Recursive systematic constituent encoder of the turbo code: parity, then the systematic and
/// parity tail bits (36.212 5.1.3.2.1 and 5.1.3.2.2).
fn rsc(c: &[u8]) -> (Vec<u8>, [u8; 3], [u8; 3]) {
    let (mut r1, mut r2, mut r3) = (0u8, 0u8, 0u8);
    let mut z = Vec::with_capacity(c.len());
    for &bit in c {
        let a = bit ^ r2 ^ r3;
        z.push(a ^ r1 ^ r3);
        (r1, r2, r3) = (a, r1, r2);
    }
    let (mut xt, mut zt) = ([0u8; 3], [0u8; 3]);
    for i in 0..3 {
        xt[i] = r2 ^ r3;
        zt[i] = r1 ^ r3;
        (r1, r2, r3) = (0, r1, r2);
    }
    (z, xt, zt)
}

/// Turbo encoding and rate matching of `data` to `e_len` bits for `rv` (36.212 5.1.3.2, 5.1.4.1)
fn turbo_encode(data: &[u8], block: &CodeBlock, rv: u8, e_len: usize) -> Vec<u8> {
    const PERMUTATION: [usize; 32] = [
        0, 16, 8, 24, 4, 20, 12, 28, 2, 18, 10, 26, 6, 22, 14, 30, 1, 17, 9, 25, 5, 21, 13, 29, 3, 19, 11, 27, 7, 23,
        15, 31,
    ];
    let (k, f) = (block.k, block.filler);
    let mut c = vec![0u8; f];
    c.extend(with_crc(data, CRC24A, 24, 0));
    let interleaved: Vec<u8> = (0..k).map(|i| c[block.interleave(i)]).collect();
    let (z, xt, zt) = rsc(&c);
    let (zp, xpt, zpt) = rsc(&interleaved);
    // Filler bits are NULL in the systematic and first parity streams
    let mut d: [Vec<Option<u8>>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for i in 0..k {
        d[0].push((i >= f).then_some(c[i]));
        d[1].push((i >= f).then_some(z[i]));
        d[2].push(Some(zp[i]));
    }
    d[0].extend([xt[0], zt[1], xpt[0], zpt[1]].map(Some));
    d[1].extend([zt[0], xt[2], zpt[0], xpt[2]].map(Some));
    d[2].extend([xt[1], zt[2], xpt[1], zpt[2]].map(Some));
    let rows = (k + 4).div_ceil(32);
    let size = 32 * rows;
    let dummies = size - (k + 4);
    let mut v: [Vec<Option<u8>>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    for (s, stream) in d.iter().enumerate() {
        let mut y = vec![None; size];
        y[dummies..].copy_from_slice(stream);
        if s < 2 {
            for column in PERMUTATION {
                v[s].extend((0..rows).map(|row| y[row * 32 + column]));
            }
        } else {
            v[s].extend((0..size).map(|n| y[(PERMUTATION[n / rows] + 32 * (n % rows) + 1) % size]));
        }
    }
    let mut w = v[0].clone();
    for n in 0..size {
        w.push(v[1][n]);
        w.push(v[2][n]);
    }
    let k0 = rows * (2 * w.len().div_ceil(8 * rows) * usize::from(rv) + 2);
    (0..).filter_map(|j| w[(k0 + j) % w.len()]).take(e_len).collect()
}

/// Polar encoding and rate matching of `payload` and its CRC24C to `e` bits (38.212 5.3.1, 5.4.1)
fn polar_encode(payload: &[u8], e: usize) -> Vec<u8> {
    let k = payload.len() + 24;
    let ceil_log2 = |v: usize| v.next_power_of_two().trailing_zeros() as usize;
    let log_e = ceil_log2(e);
    let n1 = if 8 * e <= 9 << (log_e - 1) && 16 * k < 9 * e {
        log_e - 1
    } else {
        log_e
    };
    let n = 1 << n1.min(ceil_log2(8 * k)).min(9).max(5);
    let subblock = |out: usize| usize::from(SUBBLOCK_INTERLEAVER[out / (n / 32)]) * (n / 32) + out % (n / 32);
    let puncture = 16 * k <= 7 * e;
    let mut excluded = vec![false; n];
    if e < n {
        for out in 0..n {
            if (puncture && out < n - e) || (!puncture && out >= e) {
                excluded[subblock(out)] = true;
            }
        }
        if puncture {
            let low = if 4 * e >= 3 * n {
                (3 * n - 2 * e).div_ceil(4)
            } else {
                (9 * n - 4 * e).div_ceil(16)
            };
            excluded[..low].fill(true);
        }
    }
    let mut frozen = vec![true; n];
    for &i in RELIABILITY
        .iter()
        .rev()
        .filter(|&&i| usize::from(i) < n && !excluded[usize::from(i)])
        .take(k)
    {
        frozen[usize::from(i)] = false;
    }
    let offset = INPUT_INTERLEAVER.len() - k;
    let interleaver = INPUT_INTERLEAVER
        .iter()
        .filter_map(|&v| usize::from(v).checked_sub(offset));
    let c = with_crc(payload, CRC24C, 24, 24);
    let mut interleaved = interleaver.map(|i| c[i]);
    let mut x: Vec<u8> = frozen
        .iter()
        .map(|&f| if f { 0 } else { interleaved.next().unwrap_or(0) })
        .collect();
    let mut half = 1;
    while half < n {
        for i in (0..n).filter(|i| i & half == 0) {
            x[i] ^= x[i + half];
        }
        half <<= 1;
    }
    let y: Vec<u8> = (0..n).map(|out| x[subblock(out)]).collect();
    (0..e)
        .map(|j| {
            if e >= n {
                y[j % n]
            } else if puncture {
                y[j + n - e]
            } else {
                y[j]
            }
        })
        .collect()
}

/// LDPC base graph 2 encoding of `payload` and its CRC16 by elimination on the parity check matrix,
/// rate matched to `e_len` bits for redundancy version `rv` and QPSK (38.212 5.3.2, 5.4.2).
fn ldpc_encode(payload: &[u8], z: usize, rv: u8, e_len: usize) -> Vec<u8> {
    let b = payload.len() + 16;
    let set = [2usize, 3, 5, 7, 9, 11, 13, 15]
        .iter()
        .position(|&a| (z / a).is_power_of_two() && z % a == 0);
    let set = set.unwrap_or(0);
    let (columns, rows, k) = (52 * z, 42 * z, 10 * z);
    let words = columns.div_ceil(64);
    let bit = |row: &[u64], column: usize| row[column / 64] >> (column % 64) & 1 == 1;
    let mut h = vec![vec![0u64; words]; rows];
    for row in 0..42 {
        for &(column, shifts) in &BG2_EDGES[usize::from(BG2_ROWS[row])..usize::from(BG2_ROWS[row + 1])] {
            let shift = usize::from(shifts[set]) % z;
            for r in 0..z {
                let at = usize::from(column) * z + (r + shift) % z;
                h[row * z + r][at / 64] ^= 1 << (at % 64);
            }
        }
    }
    let mut c = with_crc(payload, CRC16, 16, 0);
    c.resize(k, 0);
    // Solve for the parity columns with the systematic part moved to the right-hand side
    let mut system: Vec<(Vec<u64>, u8)> = h
        .into_iter()
        .map(|row| {
            let rhs = (0..k)
                .filter(|&column| bit(&row, column))
                .fold(0, |acc, column| acc ^ c[column]);
            (row, rhs)
        })
        .collect();
    let mut codeword = c.clone();
    codeword.resize(columns, 0);
    let mut pivots = Vec::with_capacity(rows);
    for column in k..columns {
        let done = pivots.len();
        let Some(found) = (done..rows).find(|&i| bit(&system[i].0, column)) else {
            continue;
        };
        system.swap(done, found);
        let (pivot, pivot_rhs) = system[done].clone();
        for (i, (row, rhs)) in system.iter_mut().enumerate() {
            if i != done && bit(row, column) {
                row.iter_mut().zip(&pivot).for_each(|(a, b)| *a ^= b);
                *rhs ^= pivot_rhs;
            }
        }
        pivots.push(column);
    }
    for (row, &column) in pivots.iter().enumerate() {
        codeword[column] = system[row].1;
    }
    // Circular buffer from column 2 Z without the filler bits, then the QPSK bit interleaver
    let n = 50 * z;
    let k0 = [0, 13, 25, 43][usize::from(rv)] * z;
    let e: Vec<u8> = (k0..)
        .map(|j| j % n + 2 * z)
        .filter(|at| !(b..k).contains(at))
        .map(|at| codeword[at])
        .take(e_len)
        .collect();
    let half = e_len / 2;
    (0..e_len).map(|i| e[(i % 2) * half + i / 2]).collect()
}

enum Code {
    /// Tail-biting convolutional code of `bits` bits
    Viterbi {
        bits: usize,
    },
    Turbo {
        tbs: usize,
        rv: u8,
        e: usize,
    },
    /// Polar code of `a` payload bits and CRC24C rate matched to `e` bits
    Polar {
        a: usize,
        e: usize,
    },
    /// LDPC base graph 2 of `tbs` payload bits and CRC16 rate matched to `e` bits
    Ldpc {
        tbs: usize,
        e: usize,
    },
}

/// Encode a random payload with the reference encoder of `code`, invert `flips` code bits and
/// decode, returning whether the payload is recovered.
fn round_trip(code: &Code, flips: usize, seed: u64) -> bool {
    let mut rng = Rng(seed);
    match *code {
        Code::Viterbi { bits } => {
            let payload = rng.bits(bits);
            let llr = soft(&conv_encode(&payload), flips, &mut rng);
            let mut out = vec![0u8; bits];
            Viterbi::new().decode(&llr, &mut out);
            out == payload
        }
        Code::Turbo { tbs, rv, e } => {
            let payload = rng.bits(tbs);
            let Some(block) = CodeBlock::new(tbs) else {
                return false;
            };
            let llr = soft(&turbo_encode(&payload, &block, rv, e), flips, &mut rng);
            let mut input = TurboInput::new(&block);
            turbo_dematch(&llr, &block, rv, &mut input);
            let mut out = Vec::new();
            TurboDecoder::new().decode(&block, &input, &mut out).is_some() && out == payload
        }
        Code::Polar { a, e } => {
            let payload = rng.bits(a);
            let llr = soft(&polar_encode(&payload, e), flips, &mut rng);
            PolarCode::new(a + 24, e).is_some_and(|polar| polar.decode(&llr)[..a] == payload[..])
        }
        Code::Ldpc { tbs, e } => {
            let payload = rng.bits(tbs);
            let Some(ldpc) = Ldpc::bg2(tbs + 16) else {
                return false;
            };
            let llr = soft(&ldpc_encode(&payload, ldpc.lifting(), 0, e), flips, &mut rng);
            let Some(mut input) = ldpc.input() else {
                return false;
            };
            ldpc.dematch(&llr, 2, 0, &mut input)
                && ldpc
                    .decode(&input, CRC16, 16)
                    .is_some_and(|bits| bits[..tbs] == payload[..])
        }
    }
}

#[test]
fn decoders_correct_inverted_code_bits() {
    // Inverted bits per row are less than half of the count at which a decode first fails
    let table = [
        (Code::Viterbi { bits: 40 }, 6),
        (Code::Viterbi { bits: 27 }, 4),
        (Code::Turbo { tbs: 16, rv: 0, e: 400 }, 40),
        (
            Code::Turbo {
                tbs: 1032,
                rv: 0,
                e: 3000,
            },
            150,
        ),
        (
            Code::Turbo {
                tbs: 488,
                rv: 2,
                e: 2000,
            },
            120,
        ),
        (
            Code::Turbo {
                tbs: 2216,
                rv: 1,
                e: 5000,
            },
            180,
        ),
        (Code::Polar { a: 32, e: 864 }, 80),
        (Code::Polar { a: 39, e: 432 }, 35),
        (Code::Polar { a: 39, e: 216 }, 9),
        (Code::Ldpc { tbs: 176, e: 1200 }, 100),
    ];
    for (row, (code, flips)) in table.iter().enumerate() {
        for seed in [77, 154, 231] {
            assert!(round_trip(code, *flips, seed), "row {row} seed {seed}");
        }
    }
}

/// Soft bits of unit magnitude for the transmission of `payload` under `rv`, with the soft bits
/// outside `received` at 0.
/// `code` is a turbo or LDPC row, and its own redundancy version is not used.
fn part(code: &Code, payload: &[u8], rv: u8, received: core::ops::Range<usize>) -> Vec<f32> {
    let bits = match *code {
        Code::Turbo { tbs, e, .. } => CodeBlock::new(tbs).map(|block| turbo_encode(payload, &block, rv, e)),
        Code::Ldpc { tbs, e } => Ldpc::bg2(tbs + 16).map(|ldpc| ldpc_encode(payload, ldpc.lifting(), rv, e)),
        _ => None,
    };
    let bits = bits.unwrap_or_default();
    (0..bits.len())
        .map(|i| {
            if received.contains(&i) {
                1.0 - 2.0 * f32::from(bits[i])
            } else {
                0.0
            }
        })
        .collect()
}

/// Payload decoded from the sum of `first` under redundancy version 0 and of `second`.
/// A turbo block adds `second` under `rv`, and an LDPC block under each redundancy version in turn.
fn summed(code: &Code, first: &[f32], second: Option<(&[f32], u8)>) -> Option<Vec<u8>> {
    match *code {
        Code::Turbo { tbs, .. } => {
            let block = CodeBlock::new(tbs)?;
            let mut input = TurboInput::new(&block);
            turbo_dematch(first, &block, 0, &mut input);
            if let Some((second, rv)) = second {
                turbo_dematch(second, &block, rv, &mut input);
            }
            let mut out = Vec::new();
            TurboDecoder::new().decode(&block, &input, &mut out).map(|_| out)
        }
        Code::Ldpc { tbs, .. } => {
            let ldpc = Ldpc::bg2(tbs + 16)?;
            let mut input = ldpc.input()?;
            ldpc.dematch(first, 2, 0, &mut input);
            let bits = match second {
                Some((second, _)) => ldpc.decode_any_rv(&input, second, 2, CRC16, 16),
                None => ldpc.decode(&input, CRC16, 16),
            };
            bits.map(|bits| bits[..tbs].to_vec())
        }
        _ => None,
    }
}

#[test]
fn halves_of_two_transmissions_decode_only_summed() {
    // Each half holds fewer soft bits than the block has payload bits.
    // The second half is of a later transmission under the listed redundancy version.
    let table = [
        (
            Code::Turbo {
                tbs: 1032,
                rv: 0,
                e: 1800,
            },
            0,
        ),
        (
            Code::Turbo {
                tbs: 1032,
                rv: 0,
                e: 1800,
            },
            2,
        ),
        (
            Code::Turbo {
                tbs: 488,
                rv: 0,
                e: 1000,
            },
            3,
        ),
        (Code::Ldpc { tbs: 176, e: 360 }, 0),
        (Code::Ldpc { tbs: 176, e: 360 }, 1),
        (Code::Ldpc { tbs: 176, e: 360 }, 2),
        (Code::Ldpc { tbs: 176, e: 360 }, 3),
    ];
    for (row, (code, rv)) in table.iter().enumerate() {
        let (Code::Turbo { tbs, e, .. } | Code::Ldpc { tbs, e }) = *code else {
            continue;
        };
        let mut rng = Rng(91 + row as u64);
        let (payload, other) = (rng.bits(tbs), rng.bits(tbs));
        let first = part(code, &payload, 0, 0..e / 2);
        let second = part(code, &payload, *rv, e / 2..e);
        let second_alone = part(code, &payload, 0, e / 2..e);
        assert_eq!(summed(code, &first, None), None, "row {row} first half");
        assert_eq!(summed(code, &second_alone, None), None, "row {row} second half");
        assert_eq!(summed(code, &first, Some((&second, *rv))), Some(payload), "row {row}");
        // A second half of another transport block fails the CRC of the sum
        let foreign = part(code, &other, *rv, e / 2..e);
        assert_eq!(
            summed(code, &first, Some((&foreign, *rv))),
            None,
            "row {row} other block"
        );
    }
}

#[test]
fn lte_si_window_occasions() {
    // Position, window in ms, period in frames, subframe index, then the occasion with the frames to the boundary
    let table = [
        (0, 20, 16, 0, Some(((0, 0), 2))),
        (0, 20, 16, 1, Some(((0, 1), 2))),
        (1, 20, 16, 0, Some(((2, 0), 2))),
        (3, 20, 64, 0, Some(((6, 0), 2))),
        // The frame of the window start wraps at the period
        (3, 40, 8, 0, Some(((4, 0), 4))),
        // A window from subframe 5 of an odd frame into the next frame
        (1, 15, 8, 0, Some(((1, 5), 2))),
        (1, 15, 8, 5, Some(((2, 0), 1))),
        (1, 15, 8, 14, Some(((2, 9), 1))),
        (1, 15, 8, 15, None),
        // Subframe 5 of an even frame carries SIB1
        (1, 5, 8, 0, None),
        (3, 5, 8, 0, Some(((1, 5), 1))),
        (2, 40, 8, 35, Some(((3, 5), 1))),
        (1, 40, 8, 25, None),
    ];
    for (row, &(position, window_ms, period, index, expected)) in table.iter().enumerate() {
        let window = lte::SiWindow::new(position, window_ms, period);
        let occasion = window.occasion(index).map(|at| (at, window.frames_to_boundary(index)));
        assert_eq!(occasion, expected, "row {row}");
    }
}

#[test]
fn nr_si_window_occasions() {
    let type0 = nr::SiSearch {
        period: 20,
        offset: 2,
        duration: 2,
        symbol: 0,
    };
    let every = nr::SiSearch {
        period: 1,
        offset: 0,
        duration: 1,
        symbol: 0,
    };
    let fifth = nr::SiSearch {
        period: 5,
        offset: 2,
        duration: 1,
        symbol: 0,
    };
    // SI message index, window in slots, period in frames, search space, frame of the window, its SFN and the
    // pass, then the window's first frame, first slot and frame count, and the captured slot.
    let table = [
        (1, 5, 8, every, 0, 0, 0, (0, 5, 1), Some(5)),
        (1, 5, 8, every, 0, 0, 3, (0, 5, 1), Some(8)),
        (1, 5, 8, every, 0, 0, 5, (0, 5, 1), Some(5)),
        (3, 5, 8, every, 0, 1, 0, (1, 5, 1), Some(5)),
        (0, 10, 8, fifth, 0, 0, 0, (0, 0, 1), Some(2)),
        (0, 10, 8, fifth, 0, 0, 1, (0, 0, 1), Some(7)),
        // A window of two frames, monitored in the even frame only
        (1, 20, 16, type0, 0, 2, 0, (2, 0, 2), Some(2)),
        (1, 20, 16, type0, 0, 2, 1, (2, 0, 2), Some(3)),
        (1, 20, 16, type0, 1, 3, 0, (2, 0, 2), None),
        (1, 20, 16, every, 1, 3, 0, (2, 0, 2), Some(1)),
        (1, 20, 16, every, 2, 4, 0, (2, 0, 2), None),
        // The frame of the window start wraps at the period
        (2, 160, 16, every, 15, 15, 0, (0, 0, 16), Some(5)),
    ];
    for (row, &(index, slots, period, search, frame, sfn, pass, start, slot)) in table.iter().enumerate() {
        let window = nr::SiWindow::new(index, slots, period);
        assert_eq!((window.frame, window.slot, window.frames()), start, "row {row}");
        assert_eq!(window.occasion(&search, frame, sfn, pass), slot, "row {row}");
    }
}

#[test]
fn scan_bands_follow_the_preset() {
    let covered = |bands: &[scan::Band], band: &scan::Band| {
        bands
            .iter()
            .any(|kept| kept.system == band.system && kept.low_khz <= band.low_khz && band.high_khz <= kept.high_khz)
    };
    let union = scan::bands(None);
    // A full list would have dropped a band
    assert!(union.len() < scan::SCAN_BANDS, "union of {} bands", union.len());
    for (i, band) in union.iter().enumerate() {
        let others: Vec<scan::Band> = union
            .iter()
            .enumerate()
            .filter(|&(j, _)| j != i)
            .map(|(_, b)| *b)
            .collect();
        assert!(
            !covered(&others, band),
            "union band {} lies inside another band",
            band.number
        );
    }
    for preset in scan::PRESETS {
        let narrowed = scan::bands(Some(preset));
        for band in preset.bands {
            assert!(
                covered(&union, band),
                "{} band {} outside the union",
                preset.name,
                band.number
            );
            assert!(
                covered(&narrowed, band),
                "{} band {} not scanned",
                preset.name,
                band.number
            );
        }
        for band in &narrowed {
            assert!(
                preset.bands.contains(band),
                "{} scans band {} of another preset",
                preset.name,
                band.number
            );
        }
    }
}
