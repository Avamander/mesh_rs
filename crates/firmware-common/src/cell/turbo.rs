//! Turbo code rate dematching (36.212 5.1.4.1) and max-log-MAP decoding of the parallel
//! concatenated code of 36.212 5.1.3.2, for transport blocks of one code block.
//!
//! Soft bits are log-likelihood ratios with a positive value for bit 0.

use alloc::vec::Vec;

use super::fec::{CRC24A, bits_value, crc};
use crate::platform::bulk::bulk_vec;

/// QPP interleaver `f1` per code block size index (36.212 Table 5.1.3-3)
const F1: [u16; 188] = [
    3, 7, 19, 7, 7, 11, 5, 11, 7, 41, 103, 15, 9, 17, 9, 21, 101, 21, 57, 23, 13, 27, 11, 27, 85, 29, 33, 15, 17, 33,
    103, 19, 19, 37, 19, 21, 21, 115, 193, 21, 133, 81, 45, 23, 243, 151, 155, 25, 51, 47, 91, 29, 29, 247, 29, 89, 91,
    157, 55, 31, 17, 35, 227, 65, 19, 37, 41, 39, 185, 43, 21, 155, 79, 139, 23, 217, 25, 17, 127, 25, 239, 17, 137,
    215, 29, 15, 147, 29, 59, 65, 55, 31, 17, 171, 67, 35, 19, 39, 19, 199, 21, 211, 21, 43, 149, 45, 49, 71, 13, 17,
    25, 183, 55, 127, 27, 29, 29, 57, 45, 31, 59, 185, 113, 31, 17, 171, 209, 253, 367, 265, 181, 39, 27, 127, 143, 43,
    29, 45, 157, 47, 13, 111, 443, 51, 51, 451, 257, 57, 313, 271, 179, 331, 363, 375, 127, 31, 33, 43, 33, 477, 35,
    233, 357, 337, 37, 71, 71, 37, 39, 127, 39, 39, 31, 113, 41, 251, 43, 21, 43, 45, 45, 161, 89, 323, 47, 23, 47,
    263,
];

/// QPP interleaver `f2` per code block size index (36.212 Table 5.1.3-3)
const F2: [u16; 188] = [
    10, 12, 42, 16, 18, 20, 22, 24, 26, 84, 90, 32, 34, 108, 38, 120, 84, 44, 46, 48, 50, 52, 36, 56, 58, 60, 62, 32,
    198, 68, 210, 36, 74, 76, 78, 120, 82, 84, 86, 44, 90, 46, 94, 48, 98, 40, 102, 52, 106, 72, 110, 168, 114, 58,
    118, 180, 122, 62, 84, 64, 66, 68, 420, 96, 74, 76, 234, 80, 82, 252, 86, 44, 120, 92, 94, 48, 98, 80, 102, 52,
    106, 48, 110, 112, 114, 58, 118, 60, 122, 124, 84, 64, 66, 204, 140, 72, 74, 76, 78, 240, 82, 252, 86, 88, 60, 92,
    846, 48, 28, 80, 102, 104, 954, 96, 110, 112, 114, 116, 354, 120, 610, 124, 420, 64, 66, 136, 420, 216, 444, 456,
    468, 80, 164, 504, 172, 88, 300, 92, 188, 96, 28, 240, 204, 104, 212, 192, 220, 336, 228, 232, 236, 120, 244, 248,
    168, 64, 130, 264, 134, 408, 138, 280, 142, 480, 146, 444, 120, 152, 462, 234, 158, 80, 96, 902, 166, 336, 170, 86,
    174, 176, 178, 120, 182, 184, 186, 94, 190, 480,
];

/// Code block size for table index `index`: steps of 8 to 512, 16 to 1024, 32 to 2048, and 64 to 6144
fn block_size(index: usize) -> usize {
    match index {
        0..=59 => 40 + 8 * index,
        60..=91 => 512 + 16 * (index - 59),
        92..=123 => 1024 + 32 * (index - 91),
        _ => 2048 + 64 * (index - 123),
    }
}

/// Inter-column permutation of the turbo sub-block interleaver
const TURBO_PERMUTATION: [usize; 32] = [
    0, 16, 8, 24, 4, 20, 12, 28, 2, 18, 10, 26, 6, 22, 14, 30, 1, 17, 9, 25, 5, 21, 13, 29, 3, 19, 11, 27, 7, 23, 15,
    31,
];

/// Maximum supported code block size: largest DCI 1A common transport block (2216 bits) plus 24-bit CRC
pub const DECODER_MAX: usize = 2240;
/// Decoder iterations, each a pass of both constituent decoders
const ITERATIONS: usize = 8;
/// Extrinsic scaling, which corrects the overestimate of max-log-MAP
const EXTRINSIC_SCALE: f32 = 0.7;
/// Soft value of a filler bit, which is known to be 0
const KNOWN: f32 = 1.0e4;
const STATES: usize = 8;

/// Next state and parity bit of the constituent encoder for each `(state, input)`.
/// State bit 0 is the newest feedback register value.
const fn trellis() -> [[(u8, u8); 2]; STATES] {
    let mut out = [[(0u8, 0u8); 2]; STATES];
    let mut state = 0;
    while state < STATES {
        let (r1, r2, r3) = (state & 1, (state >> 1) & 1, (state >> 2) & 1);
        let mut input = 0;
        while input < 2 {
            let a = input ^ r2 ^ r3;
            let parity = a ^ r1 ^ r3;
            out[state][input] = (((a | (r1 << 1) | (r2 << 2)) as u8), parity as u8);
            input += 1;
        }
        state += 1;
    }
    out
}

const TRELLIS: [[(u8, u8); 2]; STATES] = trellis();

/// Turbo coding parameters of a transport block of `tbs` bits in one code block
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeBlock {
    /// Code block size `K`
    pub k: usize,
    /// Filler bits `F` at the start of the block
    pub filler: usize,
    index: usize,
}

impl CodeBlock {
    /// Parameters for `tbs` bits plus the 24-bit CRC, `None` above one code block
    #[must_use]
    pub fn new(tbs: usize) -> Option<Self> {
        let b = tbs + 24;
        let index = (0..F1.len()).find(|&i| block_size(i) >= b)?;
        let k = block_size(index);
        Some(Self {
            k,
            filler: k - b,
            index,
        })
    }

    pub(super) fn interleave(&self, i: usize) -> usize {
        let k = self.k as u64;
        let i = i as u64;
        ((u64::from(F1[self.index]) * i + u64::from(F2[self.index]) * i % k * i) % k) as usize
    }
}

/// Soft input of one code block as the three encoder output streams of `K + 4` bits each
pub struct TurboInput {
    pub streams: [Vec<f32>; 3],
}

/// Encoder stream position of each circular buffer bit for `block`, or `None` for dummy and filler bits
fn circular_buffer(block: &CodeBlock) -> Vec<Option<(u8, u16)>> {
    let d = block.k + 4;
    let rows = d.div_ceil(32);
    let k_pi = 32 * rows;
    let dummies = k_pi - d;
    // Stream position of interleaver output `k` of stream `i`, or `None` for a dummy or filler bit
    let position = |stream: usize, k: usize| -> Option<(u8, u16)> {
        let index = if stream < 2 {
            let column = TURBO_PERMUTATION[k / rows];
            (k % rows) * 32 + column
        } else {
            (TURBO_PERMUTATION[k / rows] + 32 * (k % rows) + 1) % k_pi
        };
        let at = index.checked_sub(dummies)?;
        if stream < 2 && at < block.filler {
            return None;
        }
        Some((stream as u8, at as u16))
    };
    let mut out = bulk_vec(3 * k_pi);
    for k in 0..k_pi {
        out.push(position(0, k));
    }
    for k in 0..k_pi {
        out.push(position(1, k));
        out.push(position(2, k));
    }
    out
}

/// Add rate-matched soft bits `e` for redundancy version `rv` into `input`
pub fn turbo_dematch(e: &[f32], block: &CodeBlock, rv: u8, input: &mut TurboInput) {
    let buffer = circular_buffer(block);
    let n_cb = buffer.len();
    let rows = (block.k + 4).div_ceil(32);
    let k0 = rows * (2 * n_cb.div_ceil(8 * rows) * usize::from(rv) + 2);
    let mut j = 0;
    for value in e {
        loop {
            let slot = buffer[(k0 + j) % n_cb];
            j += 1;
            if let Some((stream, at)) = slot {
                if let Some(target) = input.streams[usize::from(stream)].get_mut(usize::from(at)) {
                    *target += value;
                }
                break;
            }
        }
    }
}

impl TurboInput {
    #[must_use]
    pub fn new(block: &CodeBlock) -> Self {
        let len = block.k + 4;
        let stream = || {
            let mut values = bulk_vec(len);
            values.resize(len, 0.0);
            values
        };
        Self {
            streams: [stream(), stream(), stream()],
        }
    }
}

/// Max-log-MAP extrinsic output of one constituent decoder over `k` data steps and 3 tail steps,
/// reusing `alpha` for forward metrics.
fn constituent(
    systematic: &[f32],
    parity: &[f32],
    apriori: &[f32],
    tail: &[(f32, f32); 3],
    alpha: &mut Vec<[f32; STATES]>,
    extrinsic: &mut [f32],
) {
    let k = systematic.len();
    let steps = k + 3;
    alpha.clear();
    alpha.resize(steps + 1, [f32::NEG_INFINITY; STATES]);
    alpha[0][0] = 0.0;
    let branch = |step: usize, input: usize, parity_bit: u8| -> f32 {
        let (sys, par, apr) = if step < k {
            (systematic[step], parity[step], apriori[step])
        } else {
            (tail[step - k].0, tail[step - k].1, 0.0)
        };
        let u = if input == 0 { 0.5 } else { -0.5 };
        let p = if parity_bit == 0 { 0.5 } else { -0.5 };
        u * (sys + apr) + p * par
    };
    for step in 0..steps {
        let (current, next) = alpha.split_at_mut(step + 1);
        let current = &current[step];
        let next = &mut next[0];
        for (state, &a) in current.iter().enumerate() {
            if a == f32::NEG_INFINITY {
                continue;
            }
            for input in 0..2 {
                // Termination steps take the input that clears the feedback
                if step >= k && input != ((state >> 1) ^ (state >> 2)) & 1 {
                    continue;
                }
                let (to, parity_bit) = TRELLIS[state][input];
                let m = a + branch(step, input, parity_bit);
                let slot = &mut next[usize::from(to)];
                if m > *slot {
                    *slot = m;
                }
            }
        }
        let top = next.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        if top.is_finite() {
            for value in next.iter_mut() {
                *value -= top;
            }
        }
    }
    let mut beta = [f32::NEG_INFINITY; STATES];
    beta[0] = 0.0;
    for step in (0..steps).rev() {
        let mut previous = [f32::NEG_INFINITY; STATES];
        let mut best = [f32::NEG_INFINITY; 2];
        for state in 0..STATES {
            let a = alpha[step][state];
            if a == f32::NEG_INFINITY {
                continue;
            }
            for input in 0..2 {
                if step >= k && input != ((state >> 1) ^ (state >> 2)) & 1 {
                    continue;
                }
                let (to, parity_bit) = TRELLIS[state][input];
                let b = beta[usize::from(to)];
                if b == f32::NEG_INFINITY {
                    continue;
                }
                let gamma = branch(step, input, parity_bit);
                if gamma + b > previous[state] {
                    previous[state] = gamma + b;
                }
                if step < k {
                    let p = if parity_bit == 0 { 0.5 } else { -0.5 };
                    let total = a + p * parity[step] + b;
                    if total > best[input] {
                        best[input] = total;
                    }
                }
            }
        }
        if step < k {
            extrinsic[step] = (best[0] - best[1]) * EXTRINSIC_SCALE;
        }
        let top = previous.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        if top.is_finite() {
            for (b, p) in beta.iter_mut().zip(previous) {
                *b = p - top;
            }
        }
    }
}

/// Decoder state for one code block
pub struct TurboDecoder {
    systematic: Vec<f32>,
    systematic2: Vec<f32>,
    extrinsic1: Vec<f32>,
    extrinsic2: Vec<f32>,
    apriori: Vec<f32>,
    order: Vec<u16>,
    alpha: Vec<[f32; STATES]>,
    bits: Vec<u8>,
}

impl Default for TurboDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl TurboDecoder {
    /// Decoder with room for blocks of [`DECODER_MAX`] bits claimed as bulk data
    #[must_use]
    pub fn new() -> Self {
        Self {
            systematic: bulk_vec(DECODER_MAX),
            systematic2: bulk_vec(DECODER_MAX),
            extrinsic1: bulk_vec(DECODER_MAX),
            extrinsic2: bulk_vec(DECODER_MAX),
            apriori: bulk_vec(DECODER_MAX),
            order: bulk_vec(DECODER_MAX),
            alpha: bulk_vec(DECODER_MAX + 4),
            bits: bulk_vec(DECODER_MAX),
        }
    }

    /// Decode `input` into `out` (with the 24-bit CRC stripped) and return the iterations used.
    /// Returns `None` if `block.k > DECODER_MAX`, a stream holds fewer than `block.k + 4` soft bits,
    /// or CRC24A fails after [`ITERATIONS`].
    pub fn decode(&mut self, block: &CodeBlock, input: &TurboInput, out: &mut Vec<u8>) -> Option<usize> {
        let k = block.k;
        if k > DECODER_MAX {
            return None;
        }
        let [d0, d1, d2] = &input.streams;
        if [d0, d1, d2].iter().any(|stream| stream.len() < k + 4) {
            return None;
        }
        self.order.clear();
        self.order.extend((0..k).map(|i| block.interleave(i) as u16));
        self.systematic.clear();
        self.systematic.extend_from_slice(&d0[..k]);
        for value in self.systematic.iter_mut().take(block.filler) {
            *value = KNOWN;
        }
        self.systematic2.clear();
        self.systematic2
            .extend(self.order.iter().map(|&i| self.systematic[usize::from(i)]));
        let parity1 = &d1[..k];
        let parity2 = &d2[..k];
        let tail1 = [(d0[k], d1[k]), (d2[k], d0[k + 1]), (d1[k + 1], d2[k + 1])];
        let tail2 = [(d0[k + 2], d1[k + 2]), (d2[k + 2], d0[k + 3]), (d1[k + 3], d2[k + 3])];
        self.extrinsic1.clear();
        self.extrinsic1.resize(k, 0.0);
        self.extrinsic2.clear();
        self.extrinsic2.resize(k, 0.0);
        self.apriori.clear();
        self.apriori.resize(k, 0.0);
        self.bits.clear();
        self.bits.resize(k, 0);
        for iteration in 1..=ITERATIONS {
            // Decoder 1 takes decoder 2's extrinsic output deinterleaved
            for (i, &at) in self.order.iter().enumerate() {
                self.apriori[usize::from(at)] = self.extrinsic2[i];
            }
            constituent(
                &self.systematic,
                parity1,
                &self.apriori,
                &tail1,
                &mut self.alpha,
                &mut self.extrinsic1,
            );
            for (i, &at) in self.order.iter().enumerate() {
                self.apriori[i] = self.extrinsic1[usize::from(at)];
            }
            constituent(
                &self.systematic2,
                parity2,
                &self.apriori,
                &tail2,
                &mut self.alpha,
                &mut self.extrinsic2,
            );
            for (i, &at) in self.order.iter().enumerate() {
                let at = usize::from(at);
                let total = self.systematic[at] + self.extrinsic1[at] + self.extrinsic2[i];
                self.bits[at] = u8::from(total < 0.0);
            }
            let payload = &self.bits[block.filler..];
            let (data, parity) = payload.split_at(payload.len() - 24);
            if crc(data, CRC24A, 24) == bits_value(parity) {
                out.clear();
                out.extend_from_slice(data);
                return Some(iteration);
            }
        }
        None
    }
}
