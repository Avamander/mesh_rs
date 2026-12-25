//! X25519 over the PKA using the RFC 7748 Montgomery ladder, with every intermediate in PKA SRAM.
//!
//! The conditional swap exchanges register *indices* on the CPU, so the engine receives the same
//! operation sequence regardless of the key bits.

use core::hint::black_box;

use nrf_pac::cc_pka::vals::Opcode;

use crate::ctl::Cc310;
use crate::pka::{LEN_OP, Modulus, OPERAND_WORDS, P25519, Pka, Step};

/// Field operations required by the algorithms, over virtual-register indices
pub(crate) trait FieldOps {
    /// Enter a field, after which every operation below is modulo the current modulus
    fn set_modulus(&mut self, m: &Modulus);
    fn add(&mut self, a: u8, b: u8, r: u8);
    fn sub(&mut self, a: u8, b: u8, r: u8);
    fn mul(&mut self, a: u8, b: u8, r: u8);
    /// r = a*b + c
    fn mla(&mut self, a: u8, b: u8, c: u8, r: u8);
    /// Run `steps` in order
    fn run(&mut self, steps: &[Step]);
    /// r = a^e, e a full-width register operand
    fn exp(&mut self, a: u8, e: u8, r: u8);
    /// r = 1/a mod n by the engine's GCD, in a third of the Fermat exponentiation's time.
    ///
    /// **`a` does not survive**: the opcode works in place, so the caller must be finished with it.
    /// Public inputs only, since the GCD's running time follows its operand where `exp` is fixed.
    fn inv(&mut self, a: u8, r: u8);
    /// r = a mod n for an input as wide as the register, not just the operand size
    fn reduce(&mut self, a: u8, r: u8);
    fn load(&mut self, r: u8, words: &[u32; OPERAND_WORDS]);
    fn read(&mut self, r: u8) -> [u32; OPERAND_WORDS];
}

impl FieldOps for Pka<'_> {
    fn set_modulus(&mut self, m: &Modulus) {
        Pka::set_modulus(self, m);
    }
    // The ALU set enqueues: a long register-to-register run touches no CPU state, so completion is
    // absorbed by whatever barriers next, a load or a read or a microcoded operation.
    #[inline]
    fn add(&mut self, a: u8, b: u8, r: u8) {
        self.queue(Opcode::ModAddInc, LEN_OP, a, b, r, 0);
    }
    #[inline]
    fn sub(&mut self, a: u8, b: u8, r: u8) {
        self.queue(Opcode::ModSubDecNeg, LEN_OP, a, b, r, 0);
    }
    #[inline]
    fn mul(&mut self, a: u8, b: u8, r: u8) {
        self.queue(Opcode::ModMul, LEN_OP, a, b, r, 0);
    }
    #[inline]
    fn mla(&mut self, a: u8, b: u8, c: u8, r: u8) {
        self.queue(Opcode::ModMlac, LEN_OP, a, b, r, c);
    }
    fn run(&mut self, steps: &[Step]) {
        self.run_steps(steps);
    }
    // The microcoded set never shares a pipeline: `exec` barriers first and polls to completion
    fn exp(&mut self, a: u8, e: u8, r: u8) {
        self.exec(Opcode::ModExp, LEN_OP, a, e, r, 0);
    }
    fn inv(&mut self, a: u8, r: u8) {
        Pka::inv_reg(self, a, r);
    }
    fn reduce(&mut self, a: u8, r: u8) {
        self.exec(Opcode::Reduction, LEN_OP, a, 0, r, 0);
    }
    fn load(&mut self, r: u8, words: &[u32; OPERAND_WORDS]) {
        Pka::load(self, r, words);
    }
    fn read(&mut self, r: u8) -> [u32; OPERAND_WORDS] {
        let mut out = [0; OPERAND_WORDS];
        Pka::read(self, r, &mut out);
        out
    }
}

// Ladder register plan: the round's whole state, resident in R2..=R20 for all 255 iterations.
// R0/R1 hold N/Np and R30/R31 the engine's scratch, leaving R21 up free.
const X1: u8 = 2;
const TC: u8 = 3;
const X2: u8 = 4;
const A24: u8 = 5;
const X3: u8 = 6;
const TD: u8 = 7;
const Z2: u8 = 8;
const TI: u8 = 9;
const Z3: u8 = 10;
const TDA: u8 = 11;
const TA: u8 = 12;
const TB: u8 = 13;
const TBB: u8 = 14;
const TE: u8 = 15;
const TF: u8 = 16;
const TCB: u8 = 17;
const TG: u8 = 18;
const TH: u8 = 19;
const TAA: u8 = 20;

const ZERO: [u32; 8] = [0; 8];
const ONE: [u32; 8] = [1, 0, 0, 0, 0, 0, 0, 0];
/// (a - 2) / 4 for curve25519's a = 486662
const A24_WORDS: [u32; 8] = [121_665, 0, 0, 0, 0, 0, 0, 0];

/// X25519 shared-secret multiply.
/// The scalar is clamped and the u high bit is masked here,
/// and a low-order peer u yields the all-zero output that the caller rejects.
pub fn x25519(cc: &mut Cc310, scalar: &[u8; 32], peer_u: &[u8; 32]) -> [u8; 32] {
    let mut pka = cc.pka();
    pka.set_modulus(&P25519);
    ladder(&mut pka, scalar, peer_u)
}

/// Swap two register indices when `swap` is 1, branch-free
fn cswap(swap: u8, a: &mut u8, b: &mut u8) {
    let mask = select_mask(swap);
    let t = mask & (*a ^ *b);
    *a ^= t;
    *b ^= t;
}

/// Run `steps` one operation at a time, for an implementation that does not submit packed opcodes
#[cfg(any(test, feature = "probes"))]
pub(crate) fn run_each<F: FieldOps>(f: &mut F, steps: &[Step]) {
    for step in steps {
        let (op, [a, b, c, r]) = step.unpack();
        match op {
            Opcode::ModAddInc => f.add(a, b, r),
            Opcode::ModSubDecNeg => f.sub(a, b, r),
            Opcode::ModMul => f.mul(a, b, r),
            Opcode::ModMlac => f.mla(a, b, c, r),
            _ => unreachable!("not a step opcode"),
        }
    }
}

/// All ones if `bit` is 1, all zeros if it is 0.
/// The compiler could branch on a mask known to be one of the two, so its range is hidden.
#[inline(always)]
pub(crate) fn select_mask(bit: u8) -> u8 {
    black_box(bit.wrapping_neg())
}

/// Register `yes` if `set`, else `no`, without branching
pub(crate) fn pick(set: bool, yes: u8, no: u8) -> u8 {
    no ^ (select_mask(u8::from(set)) & (yes ^ no))
}

/// r = a^(2^n)
fn square_times<F: FieldOps>(f: &mut F, a: u8, n: u32, r: u8) {
    f.mul(a, a, r);
    for _ in 1..n {
        f.mul(r, r, r);
    }
}

/// r = a^(2^250 - 1) and `tmp[0]` = a^11, by one fixed sequence of 249 squarings and 10 multiplies.
/// `a`, `r` and `tmp` are five different registers.
fn pow_2_250_minus_1<F: FieldOps>(f: &mut F, a: u8, r: u8, tmp: [u8; 3]) {
    let [a11, b, c] = tmp;
    f.mul(a, a, a11); // a^2
    square_times(f, a11, 2, b); // a^8
    f.mul(a, b, b); // a^9
    f.mul(a11, b, a11);
    f.mul(a11, a11, r); // a^22
    f.mul(r, b, b); // 2^5 - 1
    square_times(f, b, 5, r);
    f.mul(r, b, b); // 2^10 - 1
    square_times(f, b, 10, r);
    f.mul(r, b, c); // 2^20 - 1
    square_times(f, c, 20, r);
    f.mul(r, c, r); // 2^40 - 1
    square_times(f, r, 10, r);
    f.mul(r, b, b); // 2^50 - 1
    square_times(f, b, 50, r);
    f.mul(r, b, c); // 2^100 - 1
    square_times(f, c, 100, r);
    f.mul(r, c, r); // 2^200 - 1
    square_times(f, r, 50, r);
    f.mul(r, b, r);
}

/// r = a^(p - 2) = 1/a mod p = 2^255 - 19, or 0 for a = 0.
/// The operation sequence is the same for every `a`, so `a` may be secret.
/// `a`, `r` and `tmp` are five different registers.
pub(crate) fn invert_p25519<F: FieldOps>(f: &mut F, a: u8, r: u8, tmp: [u8; 3]) {
    pow_2_250_minus_1(f, a, r, tmp);
    square_times(f, r, 5, r);
    f.mul(r, tmp[0], r);
}

/// r = a^((p - 5) / 8) mod p = 2^255 - 19, the exponentiation of a square root.
/// `a`, `r` and `tmp` are five different registers.
pub(crate) fn pow_p25519_root<F: FieldOps>(f: &mut F, a: u8, r: u8, tmp: [u8; 3]) {
    pow_2_250_minus_1(f, a, r, tmp);
    square_times(f, r, 2, r);
    f.mul(r, a, r);
}

/// The clamp, setup and first `rounds` iterations of the ladder loop, returning the current
/// register assignment and the pending swap so the caller can finish or inspect.
fn ladder_rounds<F: FieldOps>(f: &mut F, scalar: &[u8; 32], peer_u: &[u8; 32], rounds: usize) -> (u8, u8, u8, u8, u8) {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    // Mask the u high bit, then reduce on the engine so every operand meets the < p
    // precondition. Non-canonical u values are still accepted, as in the software ladder.
    let mut u = *peer_u;
    u[31] &= 0x7F;
    f.load(TA, &words_from_le(&u));
    f.reduce(TA, X1);
    f.load(Z3, &ONE);
    // A second Reduction here would barrier, where the ALU set enqueues
    f.mul(X1, Z3, X3);
    f.load(X2, &ONE);
    f.load(Z2, &ZERO);
    f.load(A24, &A24_WORDS);

    let (mut x2, mut z2, mut x3, mut z3) = (X2, Z2, X3, Z3);
    let mut swap = 0u8;
    for t in (255 - rounds..255).rev() {
        let bit = (k[t / 8] >> (t % 8)) & 1;
        swap ^= bit;
        cswap(swap, &mut x2, &mut x3);
        cswap(swap, &mut z2, &mut z3);
        swap = bit;

        f.run(&[
            Step::add(x2, z2, TA),   // A = x2 + z2
            Step::sub(x2, z2, TB),   // B = x2 - z2
            Step::mul(TA, TA, TAA),  // AA
            Step::add(x3, z3, TC),   // C = x3 + z3
            Step::mul(TB, TB, TBB),  // BB
            Step::sub(x3, z3, TD),   // D = x3 - z3
            Step::mul(TD, TA, TDA),  // DA
            Step::sub(TAA, TBB, TE), // E = AA - BB
            Step::mul(TC, TB, TCB),  // CB
            Step::add(TDA, TCB, TG),
            Step::mul(TG, TG, x3), // x3 = (DA + CB)^2
            Step::sub(TDA, TCB, TH),
            Step::mul(TH, TH, TI),       // (DA - CB)^2
            Step::mul(TAA, TBB, x2),     // x2 = AA * BB
            Step::mla(A24, TE, TAA, TF), // AA + a24 * E
            Step::mul(TE, TF, z2),       // z2 = E * (AA + a24 * E)
            Step::mul(TI, X1, z3),       // z3 = x1 * (DA - CB)^2
        ]);
    }
    (x2, z2, x3, z3, swap)
}

pub(crate) fn ladder<F: FieldOps>(f: &mut F, scalar: &[u8; 32], peer_u: &[u8; 32]) -> [u8; 32] {
    let (mut x2, mut z2, mut x3, mut z3, swap) = ladder_rounds(f, scalar, peer_u, 255);
    cswap(swap, &mut x2, &mut x3);
    cswap(swap, &mut z2, &mut z3);

    // u = x2 / z2 by Fermat inversion.
    // A low-order input has z2 = 0, and 0^(p-2) is 0, so the output is all-zero.
    invert_p25519(f, z2, TA, [TB, TC, TD]);
    f.mul(x2, TA, TG);
    le_from_words(&f.read(TG))
}

/// One truncated-ladder state: rounds run, then w0 of x2, z2, x3, z3 before the final swap
#[cfg(feature = "probes")]
pub type LadderCheckpoint = (usize, [u32; 4]);

/// Host-model states of the first RFC 7748 vector's ladder, for the on-target checkpoint probe:
/// the first checkpoint that disagrees names the round window where the engine diverges.
#[cfg(feature = "probes")]
pub const LADDER_CHECKPOINTS: &[LadderCheckpoint] = &[
    (1, [0xA130D828, 0xF6F55F40, 0x278B1CD1, 0x9DA36FBE]),
    (2, [0xAB9B183E, 0x6003FE60, 0xED0387AE, 0x23D08F63]),
    (4, [0x10EDCB12, 0x401D844B, 0xE5CA33CD, 0x89FF0E20]),
    (8, [0x598ADB1E, 0x5DDED493, 0x1858B0C7, 0xDA880717]),
    (16, [0xFA61F913, 0xFAB98738, 0x5F9989E6, 0x8EA87FF1]),
    (32, [0xE21F45E2, 0x390C0036, 0xA8BFC76C, 0x69EDDAA8]),
    (64, [0x77841969, 0x33FEFD40, 0xE66B8372, 0xB342ABCC]),
    (128, [0x74FD6B7B, 0x02CEAAF0, 0x97233F87, 0xFAAA6F33]),
    (255, [0xB04A2E5D, 0xAB47D427, 0xB2DFCB76, 0x01AB7437]),
];

/// The same for the second RFC 7748 vector, whose u has the masked high bit set: a ladder fault can
/// be data-dependent, so one vector does not place it.
#[cfg(feature = "probes")]
pub const LADDER_CHECKPOINTS_2: &[LadderCheckpoint] = &[
    (1, [0x0DDC4A99, 0xD43168AC, 0x9B7C26CD, 0x483C8794]),
    (2, [0xEFE1903F, 0xC80C9A99, 0xEEF9F71A, 0x9E778445]),
    (4, [0x4D834E9A, 0x0519B291, 0xEB9F0993, 0xFF80FDB4]),
    (8, [0xE5857AE2, 0x8849F414, 0x34792F08, 0xDEF45978]),
    (16, [0x193C2437, 0x93B06EDD, 0xABF1F466, 0x1C1864ED]),
    (32, [0xFC5C2E65, 0x734FDFBA, 0xC929F967, 0x36735BAA]),
    (64, [0xCE477777, 0xEF6D4908, 0x2BF061C0, 0x4ABD605C]),
    (128, [0x297A1F78, 0xBD017831, 0x27616636, 0xC89EB1CA]),
    (255, [0x28689B69, 0x161D847B, 0xC39A5719, 0x5899F422]),
];

/// Run `rounds` iterations of the ladder on the engine and return w0 of x2/z2/x3/z3, for
/// comparison against [`LADDER_CHECKPOINTS`] when called with the same vector.
#[cfg(feature = "probes")]
pub fn ladder_probe(cc: &mut Cc310, scalar: &[u8; 32], peer_u: &[u8; 32], rounds: usize) -> [u32; 4] {
    let mut pka = cc.pka();
    pka.set_modulus(&P25519);
    let (x2, z2, x3, z3, _swap) = ladder_rounds(&mut pka, scalar, peer_u, rounds);
    [
        FieldOps::read(&mut pka, x2)[0],
        FieldOps::read(&mut pka, z2)[0],
        FieldOps::read(&mut pka, x3)[0],
        FieldOps::read(&mut pka, z3)[0],
    ]
}

/// A 32-byte little-endian value as PKA operand words
pub fn words_from_le(bytes: &[u8; 32]) -> [u32; OPERAND_WORDS] {
    let mut words = [0u32; OPERAND_WORDS];
    for (word, chunk) in words.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *word = u32::from_le_bytes(*chunk);
    }
    words
}

/// PKA operand words back to a 32-byte little-endian value
pub fn le_from_words(words: &[u32; OPERAND_WORDS]) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    for (chunk, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *chunk = word.to_le_bytes();
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Model;

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    /// Both checkpoint tables are the on-target probe's reference values and are not derived from
    /// the crate, so each entry is recomputed on the model.
    #[test]
    #[cfg(feature = "probes")]
    fn checkpoint_tables_match_model() {
        let cases = [
            (
                "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                LADDER_CHECKPOINTS,
            ),
            (
                "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
                LADDER_CHECKPOINTS_2,
            ),
        ];
        for (k, u, table) in cases {
            let (k, u) = (hex32(k), hex32(u));
            for &(rounds, want) in table {
                let mut model = Model::new();
                model.set_modulus(&P25519);
                let (x2, z2, x3, z3, _swap) = ladder_rounds(&mut model, &k, &u, rounds);
                let mut w = |r| FieldOps::read(&mut model, r)[0];
                assert_eq!([w(x2), w(z2), w(x3), w(z3)], want, "after {rounds} rounds");
            }
        }
    }

    #[test]
    fn ladder_rfc_7748_vectors() {
        // Second vector's u has its high bit set, so the mask path is exercised
        let cases = [
            (
                "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
            ),
            (
                "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
                "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
            ),
        ];
        for (k, u, expected) in cases {
            let mut model = Model::new();
            assert_eq!(ladder(&mut model, &hex32(k), &hex32(u)), hex32(expected));
        }
    }

    #[test]
    fn low_order_u_zero_secret() {
        let mut model = Model::new();
        assert_eq!(ladder(&mut model, &[7u8; 32], &[0u8; 32]), [0u8; 32]);
    }

    #[test]
    fn non_canonical_u_reduced() {
        // u = p + 3 produces the same result as u = 3
        let p_plus_3 = {
            let mut b = le_from_words(&P25519.n);
            b[0] += 3;
            b
        };
        let mut three = [0u8; 32];
        three[0] = 3;
        let mut m1 = Model::new();
        let mut m2 = Model::new();
        let k = [42u8; 32];
        assert_eq!(ladder(&mut m1, &k, &p_plus_3), ladder(&mut m2, &k, &three));
    }
}
