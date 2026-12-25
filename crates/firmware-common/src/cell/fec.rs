//! LTE channel coding on soft bits: CRC (36.212 5.1.1), tail-biting convolutional decoding
//! (36.212 5.1.3.1) and convolutional rate dematching (36.212 5.1.4.2).
//!
//! Soft bits are log-likelihood ratios with a positive value for bit 0.

use alloc::vec::Vec;

/// `gCRC16(D)`
pub const CRC16: u32 = 0x1021;
/// `gCRC24A(D)`
pub const CRC24A: u32 = 0x86_4cfb;
/// `gCRC24B(D)`
pub const CRC24B: u32 = 0x80_0063;
/// `gCRC24C(D)` (38.212 5.1)
pub const CRC24C: u32 = 0xB2_B117;

/// CRC of `len` bits with generator `poly` over `bits`, each 0 or 1, with a zero initial value
#[must_use]
pub fn crc(bits: &[u8], poly: u32, len: u32) -> u32 {
    let top = 1u32 << (len - 1);
    let mask = (top << 1).wrapping_sub(1);
    let mut reg = 0u32;
    for &bit in bits {
        let feedback = (reg & top != 0) ^ (bit != 0);
        reg = (reg << 1) & mask;
        if feedback {
            reg ^= poly & mask;
        }
    }
    reg
}

/// Integer value of `bits`, most significant bit first
#[must_use]
pub fn bits_value(bits: &[u8]) -> u32 {
    bits.iter().fold(0, |acc, &bit| (acc << 1) | u32::from(bit))
}

/// Generator polynomials 133, 171 and 165 (octal), bit `j` multiplying input `c(k - j)`
const GENERATORS: [u32; 3] = [0x6d, 0x4f, 0x57];
const STATES: usize = 64;

/// Encoder outputs for each 7-bit register value, bit `i` for generator `i`
const fn output_table() -> [u8; 128] {
    let mut table = [0u8; 128];
    let mut reg = 0;
    while reg < 128 {
        let mut out = 0u8;
        let mut i = 0;
        while i < 3 {
            out |= (((reg as u32 & GENERATORS[i]).count_ones() & 1) as u8) << i;
            i += 1;
        }
        table[reg] = out;
        reg += 1;
    }
    table
}

const OUTPUTS: [u8; 128] = output_table();

/// Tail-biting Viterbi decoder for the rate 1/3, constraint length 7 code
#[derive(Default)]
pub struct Viterbi {
    /// Survivor choices per step: bit `s` is set when state `s` came from the predecessor with the
    /// oldest register bit set.
    decisions: Vec<u64>,
}

/// Decoding passes over the circular input (the middle pass is kept)
const PASSES: usize = 3;

impl Viterbi {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Decode `out.len()` bits from interleaved soft bits `llr` (`d(0)(k), d(1)(k), d(2)(k)`).
    /// Runs three passes around the circular trellis from equal start metrics and keeps the middle pass.
    pub fn decode(&mut self, llr: &[f32], out: &mut [u8]) {
        let len = out.len();
        if len == 0 || llr.len() < 3 * len {
            return;
        }
        let steps = PASSES * len;
        self.decisions.clear();
        self.decisions.resize(steps, 0);
        let mut metric = [0.0f32; STATES];
        let mut next = [0.0f32; STATES];
        for step in 0..steps {
            let k = step % len;
            let soft = [llr[3 * k], llr[3 * k + 1], llr[3 * k + 2]];
            // Branch metric of each encoder output
            let mut branches = [0.0f32; 8];
            for (out, branch) in branches.iter_mut().enumerate() {
                for (i, s) in soft.iter().enumerate() {
                    *branch += if out >> i & 1 == 0 { *s } else { -*s };
                }
            }
            let mut choice = 0u64;
            for (state, slot) in next.iter_mut().enumerate() {
                let input = state & 1;
                let mut best = f32::NEG_INFINITY;
                let mut best_oldest = 0u64;
                for oldest in 0..2usize {
                    let previous = (state >> 1) | (oldest << 5);
                    let out = OUTPUTS[input | (previous << 1)];
                    let candidate = metric[previous] + branches[usize::from(out)];
                    if candidate > best {
                        best = candidate;
                        best_oldest = oldest as u64;
                    }
                }
                *slot = best;
                choice |= best_oldest << state;
            }
            self.decisions[step] = choice;
            let top = next.iter().copied().fold(f32::NEG_INFINITY, f32::max);
            for (m, n) in metric.iter_mut().zip(&next) {
                *m = n - top;
            }
        }
        let mut state = (0..STATES)
            .max_by(|&a, &b| metric[a].total_cmp(&metric[b]))
            .unwrap_or(0);
        for step in (0..steps).rev() {
            if (len..2 * len).contains(&step) {
                out[step - len] = (state & 1) as u8;
            }
            let oldest = (self.decisions[step] >> state & 1) as usize;
            state = (state >> 1) | (oldest << 5);
        }
    }
}

/// Inter-column permutation of the convolutional sub-block interleaver
const CONV_PERMUTATION: [usize; 32] = [
    1, 17, 9, 25, 5, 21, 13, 29, 3, 19, 11, 27, 7, 23, 15, 31, 0, 16, 8, 24, 4, 20, 12, 28, 2, 18, 10, 26, 6,
    22, 14, 30,
];

/// Position of each circular buffer bit in the interleaved encoder output `d(0)(k), d(1)(k),
/// d(2)(k)` for a code block of `len` bits, excluding dummy bits.
#[must_use]
pub fn conv_buffer_map(len: usize) -> Vec<u16> {
    let rows = len.div_ceil(32);
    let dummies = rows * 32 - len;
    let mut map = Vec::with_capacity(3 * len);
    for stream in 0..3 {
        for &column in &CONV_PERMUTATION {
            for row in 0..rows {
                let index = row * 32 + column;
                if index >= dummies {
                    map.push((3 * (index - dummies) + stream) as u16);
                }
            }
        }
    }
    map
}

/// Add rate-matched soft bits `e` into `out` (laid out for the Viterbi decoder) using the circular
/// buffer `map` from [`conv_buffer_map`].
pub fn conv_dematch(e: &[f32], map: &[u16], out: &mut [f32]) {
    if map.is_empty() {
        return;
    }
    for (k, value) in e.iter().enumerate() {
        if let Some(slot) = out.get_mut(usize::from(map[k % map.len()])) {
            *slot += value;
        }
    }
}
