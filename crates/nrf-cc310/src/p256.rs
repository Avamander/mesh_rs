//! P-256 (secp256r1) scalar multiplication over the PKA for LE Secure Connections pairing.
//!
//! A signed 3-bit window over the odd multiples P, 3P, 5P and 7P, with modified Jacobian doublings.
//! Every scalar issues the same PKA operation sequence and only selects register indices, although an individual
//! operation's timing can depend on its operands (`HARDWARE.md` lists `ModExp` timing by exponent).
//! All values crossing this module's boundary are big-endian, as SEC1 specifies.

use core::hint::black_box;

use crate::algo::{FieldOps, le_from_words, pick, select_mask, words_from_le};
use crate::ctl::Cc310;
use crate::pka::{Modulus, OPERAND_WORDS, Step};

/// The field prime p = 2^256 - 2^224 + 2^192 + 2^96 - 1
pub const P256_FIELD: Modulus = Modulus {
    n: [
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0001,
        0xFFFF_FFFF,
    ],
    np: [0xFFFF_FFFF, 0x0000_007F, 0x0000_0080],
    bits: 256,
};

/// The group order n, which every private scalar must fall below
const ORDER: [u32; OPERAND_WORDS] = [
    0xFC63_2551,
    0xF3B9_CAC2,
    0xA717_9E84,
    0xBCE6_FAAD,
    0xFFFF_FFFF,
    0xFFFF_FFFF,
    0x0000_0000,
    0xFFFF_FFFF,
];

/// The curve coefficient a = -3 mod p
const A: [u32; OPERAND_WORDS] = [
    0xFFFF_FFFC,
    0xFFFF_FFFF,
    0xFFFF_FFFF,
    0x0000_0000,
    0x0000_0000,
    0x0000_0000,
    0x0000_0001,
    0xFFFF_FFFF,
];

/// b, for the on-curve check
const B: [u32; OPERAND_WORDS] = [
    0x27D2_604B,
    0x3BCE_3C3E,
    0xCC53_B0F6,
    0x651D_06B0,
    0x7698_86BC,
    0xB3EB_BD55,
    0xAA3A_93E7,
    0x5AC6_35D8,
];

/// The base point G
const GX: [u32; OPERAND_WORDS] = [
    0xD898_C296,
    0xF4A1_3945,
    0x2DEB_33A0,
    0x7703_7D81,
    0x63A4_40F2,
    0xF8BC_E6E5,
    0xE12C_4247,
    0x6B17_D1F2,
];
const GY: [u32; OPERAND_WORDS] = [
    0x37BF_51F5,
    0xCBB6_4068,
    0x6B31_5ECE,
    0x2BCE_3357,
    0x7C0F_9E16,
    0x8EE7_EB4A,
    0xFE1A_7F9B,
    0x4FE3_42E2,
];

/// p - 2, the Fermat inversion exponent
const P_MINUS_2: [u32; OPERAND_WORDS] = [
    0xFFFF_FFFD,
    0xFFFF_FFFF,
    0xFFFF_FFFF,
    0x0000_0000,
    0x0000_0000,
    0x0000_0000,
    0x0000_0001,
    0xFFFF_FFFF,
];

const ZERO: [u32; OPERAND_WORDS] = [0; OPERAND_WORDS];
const ONE: [u32; OPERAND_WORDS] = [1, 0, 0, 0, 0, 0, 0, 0];

// Register plan for R2..=R26, with R0/R1 the modulus pair and R30/R31 the engine's scratch.
// The accumulator is (X, Y, Z, W) in modified Jacobian coordinates, where W = a Z^4.
const X: u8 = 2;
const Y: u8 = 3;
const Z: u8 = 4;
const W: u8 = 5;
/// X and Y of P, 3P, 5P and 7P, in consecutive register pairs
const TABLE: u8 = 6;
/// Coefficient a of the curve on which the table points are affine
const A_T: u8 = 14;
/// Common Z of the table points
const Z_T: u8 = 15;
const ZERO_R: u8 = 16;
/// Negated Y of the selected table point
const NEG_Y: u8 = 17;
const T0: u8 = 18;
const T1: u8 = 19;
const T2: u8 = 20;
const T3: u8 = 21;
const T4: u8 = 22;
const T5: u8 = 23;
/// Ratio of the common Z before and after each addition of the table build
const H: [u8; 3] = [24, 25, 26];

/// Signed digits after the leading one, at three bits each
const DIGITS: usize = 85;

/// Doubling of the accumulator, whose last two steps update W
static DOUBLE: [Step; 20] = [
    Step::mul(X, X, T0),
    Step::add(T0, T0, T1),
    Step::mul(Y, Y, T2),
    Step::add(T1, T0, T0), // 3 X^2
    Step::mul(Y, Z, Z),
    Step::add(T2, T2, T1), // 2 Y^2
    Step::mul(X, T1, T2),
    Step::add(T0, W, T0), // M = 3 X^2 + W
    Step::mul(T1, T1, T1),
    Step::add(T2, T2, T2), // S = 4 X Y^2
    Step::mul(T0, T0, X),
    Step::add(T1, T1, T1), // U = 8 Y^4
    Step::sub(X, T2, X),   // X' = M^2 - 2 S
    Step::sub(X, T2, X),
    Step::sub(T2, X, T2),
    Step::mul(T0, T2, Y), // Y' = M (S - X') - U
    Step::add(Z, Z, Z),   // Z' = 2 Y Z
    Step::sub(Y, T1, Y),
    Step::mul(T1, W, W), // W' = 2 U W
    Step::add(W, W, W),
];

/// Double the accumulator, whose W is updated only if `with_w` is set
fn double<F: FieldOps>(f: &mut F, with_w: bool) {
    f.run(&DOUBLE[..if with_w { 20 } else { 18 }]);
}

/// Add the table point (`x`, `y`), or its negation, to the accumulator, whose W is computed only if `with_w` is set.
/// The result is wrong if the accumulator is the identity, the added point or its negation.
fn add_affine<F: FieldOps>(f: &mut F, (x, y): (u8, u8), negative: bool, with_w: bool) {
    let steps = [
        Step::mul(Z, Z, T0),
        Step::sub(ZERO_R, y, NEG_Y),
        Step::mul(x, T0, T1),
        Step::mul(T0, Z, T0),
        Step::sub(T1, X, T1), // H = x Z^2 - X
        Step::mul(pick(negative, NEG_Y, y), T0, T0),
        Step::mul(Z, T1, Z),  // Z' = Z H
        Step::sub(T0, Y, T0), // R = y Z^3 - Y
        Step::mul(T1, T1, T2),
        Step::mul(T1, T2, T1), // H^3
        Step::mul(X, T2, T2),  // X H^2
        Step::mul(Y, T1, Y),   // Y H^3
        Step::add(T2, T2, T3),
        Step::mul(T0, T0, X),
        Step::add(T3, T1, T3),
        Step::sub(X, T3, X), // X' = R^2 - H^3 - 2 X H^2
        Step::sub(T2, X, T2),
        Step::mul(T0, T2, T2), // Y' = R (X H^2 - X') - Y H^3
        Step::sub(T2, Y, Y),
        Step::mul(Z, Z, W),
        Step::mul(W, W, W),
        Step::mul(W, A_T, W),
    ];
    f.run(&steps[..if with_w { 22 } else { 19 }]);
}

/// Registers of X and Y of the table point `2 * index + 1`
const fn entry(index: u8) -> (u8, u8) {
    (TABLE + 2 * index, TABLE + 2 * index + 1)
}

/// Build the table from the affine point in (T4, T5), with the curve's `a` in `A_T`.
/// The points keep a common Z, so on the isomorphic curve with `a Z^4` as its coefficient they are affine.
fn build_table<F: FieldOps>(f: &mut F) {
    // 2P in (X, Y) and P in the first entry, both with Z = 2y
    let (x0, y0) = entry(0);
    f.mul(T4, T4, T0); // M = 3 x^2 + a
    f.add(T0, T0, T1);
    f.add(T1, T0, T0);
    f.add(T0, A_T, T0);
    f.mul(T5, T5, T1); // 2 y^2
    f.add(T1, T1, T1);
    f.mul(T4, T1, x0); // 4 x y^2
    f.add(x0, x0, x0);
    f.mul(T1, T1, y0); // 8 y^4
    f.add(y0, y0, y0);
    f.mul(T0, T0, X);
    f.sub(X, x0, X);
    f.sub(X, x0, X);
    f.sub(x0, X, T2);
    f.mul(T0, T2, Y);
    f.sub(Y, y0, Y);
    f.add(T5, T5, Z_T);

    // Each addition of 2P multiplies the common Z by `h` and rescales 2P to it
    for (i, h) in (0u8..).zip(H) {
        let ((x2, y2), (x3, y3)) = (entry(i), entry(i + 1));
        f.sub(X, x2, h);
        f.mul(h, h, T0);
        f.mul(X, T0, X);
        f.mul(x2, T0, T1);
        f.sub(Y, y2, T2);
        f.sub(X, T1, T3);
        f.mul(Y, T3, Y);
        f.mul(T2, T2, x3);
        f.sub(x3, X, x3);
        f.sub(x3, T1, x3);
        f.sub(X, x3, T3);
        f.mul(T2, T3, y3);
        f.sub(y3, Y, y3);
        f.mul(Z_T, h, Z_T);
    }

    // Rescale 5P, 3P and P to the Z of 7P by the product of the ratios after each
    f.mul(H[1], H[2], H[1]);
    f.mul(H[0], H[1], H[0]);
    for (i, h) in (0u8..).zip(H) {
        let (x, y) = entry(i);
        f.mul(h, h, T0);
        f.mul(x, T0, x);
        f.mul(T0, h, T0);
        f.mul(y, T0, y);
    }
    f.mul(Z_T, Z_T, T0);
    f.mul(T0, T0, T0);
    f.mul(A_T, T0, A_T);
}

/// `scalar` if it is odd, else `ORDER - scalar`, which is then odd, and whether it was even
fn odd_scalar(scalar: &[u32; OPERAND_WORDS]) -> ([u32; OPERAND_WORDS], bool) {
    let even = scalar[0] & 1 ^ 1;
    // The compiler could branch on a mask known to be all zeros or all ones, so hide its range
    let mask = black_box(even.wrapping_neg());
    let mut k = *scalar;
    let mut borrow = 0;
    for (word, order) in k.iter_mut().zip(ORDER) {
        let difference = u64::from(order).wrapping_sub(u64::from(*word)).wrapping_sub(borrow);
        borrow = difference >> 63;
        *word ^= (*word ^ difference as u32) & mask;
    }
    (k, even == 1)
}

/// Table index and sign of digit `i` of the odd scalar `k`, with `true` for a negative digit.
/// The digit is `2 t - 7` for the three bits `t` from bit `3 i + 1`, so it is odd and never zero.
/// The digits and a leading one at position [`DIGITS`] sum to `k` in base 8.
fn digit(k: &[u32; OPERAND_WORDS], i: usize) -> (u8, bool) {
    let at = 3 * i + 1;
    let (word, shift) = (at / 32, at % 32);
    let high = k.get(word + 1).copied().unwrap_or(0);
    let t = ((u64::from(high) << 32 | u64::from(k[word])) >> shift) as u8 & 7;
    let negative = t >> 2 ^ 1;
    ((t ^ select_mask(negative)) & 3, negative == 1)
}

/// `scalar * (px, py)` in affine coordinates, for a scalar in `1..ORDER` and a point on the curve.
/// `None` is returned for an engine result without an affine form.
pub(crate) fn mul_point<F: FieldOps>(
    f: &mut F,
    scalar: &[u8; 32],
    px: &[u32; OPERAND_WORDS],
    py: &[u32; OPERAND_WORDS],
) -> Option<([u8; 32], [u8; 32])> {
    let (k, negated) = odd_scalar(&words_from_be(scalar));

    f.set_modulus(&P256_FIELD);
    f.load(T4, px);
    f.load(T5, py);
    f.load(A_T, &A);
    f.load(ZERO_R, &ZERO);
    f.load(Z, &ONE);
    build_table(f);

    // The leading digit is one, so the accumulator starts as P
    let (x, y) = entry(0);
    f.add(x, ZERO_R, X);
    f.add(y, ZERO_R, Y);
    f.add(A_T, ZERO_R, W);
    // The accumulator is 8 A times P before each addition, where A is the odd value of the digits so far.
    // 8 A exceeds every digit and stays below the order by more than 7 until the last addition.
    // There, equal operands require 8 A = ORDER + digit, so the digit is -1 or 7 because ORDER is 1 modulo 8.
    // For -1, A = (ORDER - 1) / 8 is even, and for 7, the scalar is ORDER + 14.
    // Opposite operands require a scalar equal to the order, so `add_affine` never receives an excluded pair.
    for i in (0..DIGITS).rev() {
        double(f, true);
        double(f, true);
        double(f, false);
        let (index, negative) = digit(&k, i);
        add_affine(f, entry(index), negative, i != 0);
    }

    // A scalar in range never produces the identity from a valid base, so this check is only a guard
    if f.read(Z) == ZERO {
        return None;
    }
    // (X/Z^2, Y/Z^3) by Fermat inversion, with Z first converted back from the table's curve
    f.mul(Z, Z_T, Z);
    f.load(T2, &P_MINUS_2);
    f.exp(Z, T2, T0);
    f.mul(T0, T0, T1);
    f.mul(X, T1, X);
    f.mul(T0, T1, T1);
    f.mul(Y, T1, Y);
    f.sub(ZERO_R, Y, NEG_Y);
    f.add(pick(negated, NEG_Y, Y), ZERO_R, T2);
    Some((be_from_words(&f.read(X)), be_from_words(&f.read(T2))))
}

/// Whether `(x, y)` satisfies y^2 = x^3 - 3x + b, the check that blocks the invalid-curve attack
fn on_curve<F: FieldOps>(f: &mut F, x: &[u32; OPERAND_WORDS], y: &[u32; OPERAND_WORDS]) -> bool {
    f.set_modulus(&P256_FIELD);
    f.load(T0, x);
    f.load(T1, y);
    f.load(T2, &B);
    f.mul(T0, T0, T3); // x^2
    f.mul(T3, T0, T3); // x^3
    f.add(T0, T0, T4); // 2x
    f.add(T4, T0, T4); // 3x
    f.sub(T3, T4, T3); // x^3 - 3x
    f.add(T3, T2, T3); // + b
    f.mul(T1, T1, T4); // y^2
    f.read(T3) == f.read(T4)
}

/// A 32-byte big-endian value as PKA operand words
fn words_from_be(bytes: &[u8; 32]) -> [u32; OPERAND_WORDS] {
    let mut le = *bytes;
    le.reverse();
    words_from_le(&le)
}

/// PKA operand words back to a 32-byte big-endian value
fn be_from_words(words: &[u32; OPERAND_WORDS]) -> [u8; 32] {
    let mut bytes = le_from_words(words);
    bytes.reverse();
    bytes
}

/// Whether `v` is below `limit`, both little-endian word arrays.
/// Every word is visited regardless of the values, since stopping at the first difference would leak through timing
/// how much of a secret scalar matches the order.
/// The result is the borrow of a full-width subtract.
fn less_than(v: &[u32; OPERAND_WORDS], limit: &[u32; OPERAND_WORDS]) -> bool {
    let mut borrow = 0u64;
    for (a, b) in v.iter().zip(limit) {
        borrow = (u64::from(*a)).wrapping_sub(u64::from(*b)).wrapping_sub(borrow) >> 63;
    }
    borrow == 1
}

/// Whether `v` is a valid private scalar in `1..n`, both halves run whatever the first returns
fn scalar_in_range(v: &[u32; OPERAND_WORDS]) -> bool {
    let nonzero = v.iter().fold(0, |acc, &w| acc | w) != 0;
    nonzero & less_than(v, &ORDER)
}

/// This device's public key `secret * G`, as `X || Y` big-endian, `None` for a scalar out of range
pub fn public_key(cc: &mut Cc310, secret: &[u8; 32]) -> Option<[u8; 64]> {
    if !scalar_in_range(&words_from_be(secret)) {
        return None;
    }
    let mut pka = cc.pka();
    let (x, y) = mul_point(&mut pka, secret, &GX, &GY)?;
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&x);
    out[32..].copy_from_slice(&y);
    Some(out)
}

/// The ECDH shared point's X coordinate, big-endian, `None` for a scalar out of range or a peer
/// `X || Y` that is not on the curve.
pub fn ecdh(cc: &mut Cc310, secret: &[u8; 32], peer: &[u8; 64]) -> Option<[u8; 32]> {
    if !scalar_in_range(&words_from_be(secret)) {
        return None;
    }
    let (mut px, mut py) = ([0u8; 32], [0u8; 32]);
    px.copy_from_slice(&peer[..32]);
    py.copy_from_slice(&peer[32..]);
    let (px, py) = (words_from_be(&px), words_from_be(&py));
    // A coordinate at or above p is not a canonical encoding of anything
    if !less_than(&px, &P256_FIELD.n) || !less_than(&py, &P256_FIELD.n) {
        return None;
    }
    let mut pka = cc.pka();
    if !on_curve(&mut pka, &px, &py) {
        return None;
    }
    mul_point(&mut pka, secret, &px, &py).map(|(x, _y)| x)
}

#[cfg(test)]
mod tests {
    use std::vec::Vec;

    use p256::elliptic_curve::sec1::ToSec1Point;

    use super::*;
    use crate::algo::run_each;
    use crate::model::Model;

    /// Run the engine's sequence on the host bignum model
    fn model_mul(scalar: &[u8; 32], px: &[u32; 8], py: &[u32; 8]) -> Option<([u8; 32], [u8; 32])> {
        let mut model = Model::new();
        mul_point(&mut model, scalar, px, py)
    }

    /// `scalar * G` as the `p256` crate computes it
    fn oracle_public(scalar: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
        let key = p256::SecretKey::from_slice(scalar).expect("a scalar in range");
        let point = key.public_key().to_sec1_point(false);
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        x.copy_from_slice(point.x().expect("affine x"));
        y.copy_from_slice(point.y().expect("affine y"));
        (x, y)
    }

    fn scalar(seed: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        // Generate varied bit patterns across all bytes to exercise every digit
        for (i, b) in s.iter_mut().enumerate() {
            *b = seed.wrapping_mul(31).wrapping_add(i as u8 * 7).wrapping_add(1);
        }
        s
    }

    /// `ORDER - n`, big-endian
    fn order_minus(n: u32) -> [u8; 32] {
        let mut k = ORDER;
        k[0] -= n;
        be_from_words(&k)
    }

    /// Scalars of all 32 bytes, small scalars, and scalars near the order, where an excluded pair of the
    /// incomplete addition would occur.
    #[test]
    fn base_point_mul_matches_p256() {
        let small = [1u8, 2, 3, 4, 5, 7, 8, 15, 16, 17].map(|n| {
            let mut k = [0u8; 32];
            k[31] = n;
            k
        });
        let scalars = small
            .into_iter()
            .chain([1, 2, 3, 4, 5, 6, 7, 8, 9].map(order_minus))
            .chain([1, 2, 3, 17, 200, 255].map(scalar));
        for k in scalars {
            assert_eq!(model_mul(&k, &GX, &GY), Some(oracle_public(&k)), "{k:02x?}");
        }
    }

    /// Model that records the kind of each operation
    struct Trace {
        model: Model,
        ops: Vec<&'static str>,
    }

    impl FieldOps for Trace {
        fn set_modulus(&mut self, m: &Modulus) {
            self.ops.push("modulus");
            self.model.set_modulus(m);
        }
        fn add(&mut self, a: u8, b: u8, r: u8) {
            self.ops.push("add");
            self.model.add(a, b, r);
        }
        fn sub(&mut self, a: u8, b: u8, r: u8) {
            self.ops.push("sub");
            self.model.sub(a, b, r);
        }
        fn mul(&mut self, a: u8, b: u8, r: u8) {
            self.ops.push("mul");
            self.model.mul(a, b, r);
        }
        fn mla(&mut self, a: u8, b: u8, c: u8, r: u8) {
            self.ops.push("mla");
            self.model.mla(a, b, c, r);
        }
        fn run(&mut self, steps: &[Step]) {
            run_each(self, steps);
        }
        fn exp(&mut self, a: u8, e: u8, r: u8) {
            self.ops.push("exp");
            self.model.exp(a, e, r);
        }
        fn inv(&mut self, a: u8, r: u8) {
            self.ops.push("inv");
            self.model.inv(a, r);
        }
        fn reduce(&mut self, a: u8, r: u8) {
            self.ops.push("reduce");
            self.model.reduce(a, r);
        }
        fn load(&mut self, r: u8, words: &[u32; OPERAND_WORDS]) {
            self.ops.push("load");
            self.model.load(r, words);
        }
        fn read(&mut self, r: u8) -> [u32; OPERAND_WORDS] {
            self.ops.push("read");
            self.model.read(r)
        }
    }

    /// The scalar is secret, so it must not affect the order or the number of operations
    #[test]
    fn operation_sequence_is_fixed() {
        let trace = |k: &[u8; 32]| {
            let mut f = Trace {
                model: Model::new(),
                ops: Vec::new(),
            };
            mul_point(&mut f, k, &GX, &GY).expect("a point");
            f.ops
        };
        let expected = trace(&order_minus(1));
        assert!(!expected.contains(&"inv"), "GCD time depends on the secret Z");
        for k in [order_minus(2), scalar(2), scalar(3)] {
            assert!(trace(&k) == expected, "{k:02x?}");
        }
        let mut one = [0u8; 32];
        one[31] = 1;
        assert!(trace(&one) == expected, "1");
    }

    /// Both sides of an exchange reach the same secret
    #[test]
    fn ecdh_shared_secret_matches() {
        let (ka, kb) = (scalar(9), scalar(40));
        let (ax, ay) = oracle_public(&ka);
        let (bx, by) = oracle_public(&kb);

        let ours = model_mul(&ka, &words_from_be(&bx), &words_from_be(&by)).expect("a point");
        let theirs = model_mul(&kb, &words_from_be(&ax), &words_from_be(&ay)).expect("a point");
        assert_eq!(ours.0, theirs.0, "the shared x coordinate");

        // It is also the shared secret `p256` computes
        let secret = p256::ecdh::diffie_hellman(
            p256::SecretKey::from_slice(&ka).unwrap().to_nonzero_scalar(),
            p256::PublicKey::from_sec1_bytes(&[&[0x04][..], &bx[..], &by[..]].concat())
                .unwrap()
                .as_affine(),
        );
        assert_eq!(&ours.0[..], secret.raw_secret_bytes().as_slice());
    }

    /// A point off the curve is rejected before any operation uses the scalar
    #[test]
    fn off_curve_point_rejected() {
        let (x, y) = oracle_public(&scalar(5));
        let mut model = Model::new();
        assert!(on_curve(&mut model, &words_from_be(&x), &words_from_be(&y)));

        // y with its low bit flipped does not satisfy the curve equation
        let mut bad = y;
        bad[31] ^= 1;
        let mut model = Model::new();
        assert!(!on_curve(&mut model, &words_from_be(&x), &words_from_be(&bad)));
    }

    /// The scalar range check is the group order, not the field prime: the two differ in the top
    /// half and a scalar between them would multiply to a point off the prime-order subgroup.
    #[test]
    fn scalar_outside_order_rejected() {
        assert!(!scalar_in_range(&ZERO));
        assert!(!scalar_in_range(&ORDER));
        assert!(scalar_in_range(&ONE));
        let mut just_under = ORDER;
        just_under[0] -= 1;
        assert!(scalar_in_range(&just_under));
        // p > n, so the field prime is not a valid scalar even though it fits the width
        assert!(!scalar_in_range(&P256_FIELD.n));
    }
}
