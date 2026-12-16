//! P-256 (secp256r1) scalar multiplication over the PKA for LE Secure Connections pairing.
//!
//! Homogeneous projective coordinates and Renes-Costello-Batina complete addition use one sequence
//! for the identity, doubling, and addition of distinct points, at the cost of twice as many
//! multiplies per bit.
//! The index-swap technique from [`crate::algo`] makes the PKA operation
//! sequence independent of the scalar, although an individual operation's timing can depend on its
//! operands (`HARDWARE.md` lists `ModExp` timing by exponent).
//! All values crossing this module's
//! boundary are big-endian, as SEC1 specifies.

use crate::algo::{FieldOps, le_from_words, words_from_le};
use crate::ctl::Cc310;
use crate::pka::{Modulus, OPERAND_WORDS};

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

/// b3 = 3b mod p, the only curve constant the complete addition needs
const B3: [u32; OPERAND_WORDS] = [
    0x7777_20E2,
    0xB36A_B4BA,
    0x64FB_12E2,
    0x2F57_1411,
    0x63C9_9435,
    0x1BC3_3800,
    0xFEAF_BBB6,
    0x1052_A18A,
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

// Register plan. R0/R1 are the modulus pair and R30/R31 the engine's scratch, leaving R2..=R29:
// three point triples (the accumulator and the two a round chooses between) plus the base are
// resident for all 256 iterations, and T0..T6 are the formula's scratch.
const A: (u8, u8, u8) = (2, 3, 4);
const S: (u8, u8, u8) = (5, 6, 7);
const R: (u8, u8, u8) = (8, 9, 10);
const P: (u8, u8, u8) = (11, 12, 13);
const T0: u8 = 14;
const T1: u8 = 15;
const T2: u8 = 16;
const T3: u8 = 17;
const T4: u8 = 18;
const T5: u8 = 19;
const T6: u8 = 20;
const B3R: u8 = 21;
const EXP: u8 = 22;

/// Swap two register indices when `swap` is 1, branch-free
fn cswap(swap: u8, a: &mut u8, b: &mut u8) {
    let mask = swap.wrapping_neg();
    let t = mask & (*a ^ *b);
    *a ^= t;
    *b ^= t;
}

/// The same over a whole point triple
fn cswap3(swap: u8, a: &mut (u8, u8, u8), b: &mut (u8, u8, u8)) {
    cswap(swap, &mut a.0, &mut b.0);
    cswap(swap, &mut a.1, &mut b.1);
    cswap(swap, &mut a.2, &mut b.2);
}

/// The Renes-Costello-Batina complete addition in homogeneous projective coordinates, specialised
/// to a = -3: each `a * x` becomes a subtraction of `x + x + x`, trading a modular multiply for two
/// adds.
/// Complete means no input pair is excluded (the identity, equal points, a point plus its negation).
/// The destination must alias neither input, though the two inputs may be the same point, which performs a doubling.
/// `x3` is written early as scratch, so the destination is overwritten first.
fn add<F: FieldOps>(f: &mut F, (x1, y1, z1): (u8, u8, u8), (x2, y2, z2): (u8, u8, u8), (x3, y3, z3): (u8, u8, u8)) {
    f.mul(x1, x2, T0); // t0 = X1*X2
    f.mul(y1, y2, T1); // t1 = Y1*Y2
    f.mul(z1, z2, T2); // t2 = Z1*Z2

    f.add(x1, y1, T3); // t3 = (X1+Y1)*(X2+Y2) - (t0+t1)
    f.add(x2, y2, T4);
    f.mul(T3, T4, T3);
    f.add(T0, T1, T4);
    f.sub(T3, T4, T3);

    f.add(x1, z1, T4); // t4 = (X1+Z1)*(X2+Z2) - (t0+t2)
    f.add(x2, z2, T5);
    f.mul(T4, T5, T4);
    f.add(T0, T2, T5);
    f.sub(T4, T5, T4);

    f.add(y1, z1, T5); // t5 = (Y1+Z1)*(Y2+Z2) - (t1+t2)
    f.add(y2, z2, x3);
    f.mul(T5, x3, T5);
    f.add(T1, T2, x3);
    f.sub(T5, x3, T5);

    f.mul(B3R, T2, x3); // Z3 = b3*t2 - 3*t4
    f.add(T4, T4, z3);
    f.add(z3, T4, z3);
    f.sub(x3, z3, z3);

    f.sub(T1, z3, x3); // X3 = t1 - Z3, Z3 = t1 + Z3, Y3 = X3*Z3
    f.add(T1, z3, z3);
    f.mul(x3, z3, y3);

    f.add(T2, T2, T6); // t6 = 3*t2
    f.add(T6, T2, T6);
    f.add(T0, T0, T1); // t1 = 3*t0 - 3*t2
    f.add(T1, T0, T1);
    f.sub(T1, T6, T1);
    f.add(T0, T6, T2); // t2 = t0 + 3*t2

    f.mul(B3R, T4, T4); // t4 = b3*t4 - 3*t2
    f.add(T2, T2, T6);
    f.add(T6, T2, T6);
    f.sub(T4, T6, T4);

    f.mul(T1, T4, T0); // Y3 += t1*t4
    f.add(y3, T0, y3);
    f.mul(T5, T4, T0); // X3 = t3*X3 - t5*t4
    f.mul(T3, x3, x3);
    f.sub(x3, T0, x3);
    f.mul(T3, T1, T0); // Z3 = t5*Z3 + t3*t1
    f.mul(T5, z3, z3);
    f.add(z3, T0, z3);
}

/// `scalar * (px, py)` in affine coordinates, or `None` if the product is the identity.
/// The base is loaded affine (Z = 1) and the scalar is processed most-significant bit first:
/// one complete doubling and one complete addition per bit, with the round's result selected by index swap.
pub(crate) fn mul_point<F: FieldOps>(
    f: &mut F,
    scalar: &[u8; 32],
    px: &[u32; OPERAND_WORDS],
    py: &[u32; OPERAND_WORDS],
) -> Option<([u8; 32], [u8; 32])> {
    f.set_modulus(&P256_FIELD);
    f.load(B3R, &B3);
    f.load(P.0, px);
    f.load(P.1, py);
    f.load(P.2, &ONE);
    // The identity, which the complete formula takes as an addend like any other point
    f.load(A.0, &ZERO);
    f.load(A.1, &ONE);
    f.load(A.2, &ZERO);

    let (mut acc, mut dbl, mut sum) = (A, R, S);
    for bit in (0..256).rev() {
        // The scalar is big-endian, so bit `i` sits in byte `31 - i/8`
        let b = (scalar[31 - bit / 8] >> (bit % 8)) & 1;
        add(f, acc, acc, dbl);
        add(f, dbl, P, sum);
        // `dbl` takes the round's result, the sum when the bit is set, and then trades places with
        // the accumulator, leaving the spent accumulator as the next round's scratch.
        cswap3(b, &mut dbl, &mut sum);
        core::mem::swap(&mut acc, &mut dbl);
    }

    // Z = 0 is the identity, which has no affine form.
    // A scalar in range never produces it against a valid base, so this check is only a guard.
    if f.read(acc.2) == ZERO {
        return None;
    }
    // (X/Z, Y/Z) by Fermat inversion
    f.load(EXP, &P_MINUS_2);
    f.exp(acc.2, EXP, T0);
    f.mul(acc.0, T0, T1);
    f.mul(acc.1, T0, T2);
    Some((be_from_words(&f.read(T1)), be_from_words(&f.read(T2))))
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
    use p256::elliptic_curve::sec1::ToSec1Point;

    use super::*;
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
        // Generate varied bit patterns across all bytes to exercise the scalar multiplication ladder
        for (i, b) in s.iter_mut().enumerate() {
            *b = seed.wrapping_mul(31).wrapping_add(i as u8 * 7).wrapping_add(1);
        }
        s
    }

    /// The complete-addition ladder against the `p256` crate, over scalars with spread bits. k = 1
    /// and k = 2 lead, the two cases exercising the complete formula's identity and equal-point
    /// branches.
    #[test]
    fn base_point_mul_matches_p256() {
        let mut one = [0u8; 32];
        one[31] = 1;
        let mut two = [0u8; 32];
        two[31] = 2;
        let scalars = [
            ("1*G is G", one),
            ("2*G", two),
            ("seed 1", scalar(1)),
            ("seed 2", scalar(2)),
            ("seed 3", scalar(3)),
            ("seed 17", scalar(17)),
            ("seed 200", scalar(200)),
            ("seed 255", scalar(255)),
        ];
        for (label, k) in scalars {
            let (x, y) = model_mul(&k, &GX, &GY).expect("a point");
            assert_eq!((x, y), oracle_public(&k), "{label}");
        }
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
