//! Strict Ed25519 verification and signing over the PKA.
//!
//! SHA-512 runs in software, while algebraic operations run on the engine with intermediates in PKA
//! SRAM.
//! Verification branches only on public values.
//! Its double-scalar pass uses joint sparse form over a four-entry cached table.
//! Negating a cached point only relabels registers, so it uses the same addition.
//! The fixed-base multiplication used for signing and key derivation has a
//! secret scalar, so it avoids recoding and uses one operation sequence for every scalar.
//! Projective Z is inverted by exponentiation rather than the GCD.
//!
//! Acceptance follows strict RFC 8032 rules: `s` is canonical and below the group order, `R` and the
//! public key both decompress, neither has small order, and the recomputed `R` is compared as an
//! encoding.
//! A non-canonical y is still decompressed as its residue mod p, matching the software path.

use sha512::Sha512;

use crate::algo::{FieldOps, le_from_words, words_from_le};
use crate::ctl::Cc310;
use crate::pka::{ED25519_ORDER, P25519, P25519_MINUS_2};

/// Why a signature was rejected, split because a public key that is not a point is a different
/// fault from a signature that does not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// The public key is not a curve point
    BadKey,
    /// The signature does not verify: malleable `s`, undecodable `R`, a small-order input, or a
    /// recomputed `R` that does not match.
    BadSignature,
}

/// Curve and field constants derived from p = 2^255 - 19 and Ed25519's d, least significant word
/// first.
pub(crate) mod consts {
    /// d = -121665/121666 mod p, the curve parameter
    pub const EDWARDS_D: [u32; 8] = [
        0x1359_78A3,
        0x75EB_4DCA,
        0x4141_D8AB,
        0x0070_0A4D,
        0x7779_E898,
        0x8CC7_4079,
        0x2B6F_FE73,
        0x5203_6CEE,
    ];
    /// 2d, folded into the addition formula
    pub const EDWARDS_D2: [u32; 8] = [
        0x26B2_F159,
        0xEBD6_9B94,
        0x8283_B156,
        0x00E0_149A,
        0xEEF3_D130,
        0x198E_80F2,
        0x56DF_FCE7,
        0x2406_D9DC,
    ];
    /// (p-5)/8 = 2^252 - 3, the decompression square-root exponent
    pub const P_MINUS_5_DIV_8: [u32; 8] = [
        0xFFFF_FFFD,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0x0FFF_FFFF,
    ];
    /// sqrt(-1) = 2^((p-1)/4) mod p, the square-root sign correction
    pub const SQRT_M1: [u32; 8] = [
        0x4A0E_A0B0,
        0xC4EE_1B27,
        0xAD2F_E478,
        0x2F43_1806,
        0x3DFB_D7A7,
        0x2B4D_0099,
        0x4FC1_DF0B,
        0x2B83_2480,
    ];
    /// 2^256 mod l, which folds the high half of a 64-byte hash into the group order
    pub const TWO_256_MOD_L: [u32; 8] = [
        0x8D98_951D,
        0xD6EC_3174,
        0x737D_CF70,
        0xC6EF_5BF4,
        0xFFFF_FFFE,
        0xFFFF_FFFF,
        0xFFFF_FFFF,
        0x0FFF_FFFF,
    ];
    pub const BASEPOINT_X: [u32; 8] = [
        0x8F25_D51A,
        0xC956_2D60,
        0x9525_A7B2,
        0x692C_C760,
        0xFDD6_DC5C,
        0xC0A4_E231,
        0xCD6E_53FE,
        0x2169_36D3,
    ];
    pub const BASEPOINT_Y: [u32; 8] = [
        0x6666_6658,
        0x6666_6666,
        0x6666_6666,
        0x6666_6666,
        0x6666_6666,
        0x6666_6666,
        0x6666_6666,
        0x6666_6666,
    ];
    /// x*y for the basepoint, its extended coordinate
    pub const BASEPOINT_T: [u32; 8] = [
        0xA5B7_DDA3,
        0x6DDE_8AB3,
        0x7751_52F5,
        0x20F0_9F80,
        0x64AB_E37D,
        0x66EA_4E8E,
        0xD78B_7665,
        0x6787_5F0F,
    ];
    pub const ZERO: [u32; 8] = [0; 8];
    pub const ONE: [u32; 8] = [1, 0, 0, 0, 0, 0, 0, 0];
}

// Register plan for the 32 PKA virtual registers.
// R0/R1 hold the modulus and its Barrett parameter and R30/R31 are the engine's scratch, leaving R2..=R29.
// Table points are stored cached as (Y-X, Y+X, 2d*T, Z), the only form the addition reads,
// and the two decompressed entries have Z = 1, so both share the ONE register.
// Two constants, the accumulator, four table entries and eight field temporaries fill all 28 exactly.
// Register 11 has a second role, the Fermat exponent of a secret point's compression,
// which only a fixed-base multiplication reaches and which builds no table entry there.
const ZERO: u8 = 2;
const ONE: u8 = 3;
const ACC: Pt = Pt::at(4);
/// The basepoint B
const BASE: Cached = Cached {
    minus: 8,
    plus: 9,
    t2d: 10,
    z: ONE,
};
/// -A, cached with the negation folded in
const NEG_A: Cached = Cached {
    minus: 11,
    plus: 12,
    t2d: 13,
    z: ONE,
};
/// B + (-A)
const SUM: Cached = Cached {
    minus: 14,
    plus: 15,
    t2d: 16,
    z: 17,
};
/// B - (-A), the fourth entry the signed columns need
const DIFF: Cached = Cached {
    minus: 18,
    plus: 19,
    t2d: 20,
    z: 21,
};
const T: [u8; 8] = [22, 23, 24, 25, 26, 27, 28, 29];

/// Extended scratch overlaying SUM before the table exists: Z uses the register retained by the
/// cached layout and T uses the register assigned to 2d*T, so caching in place never moves Z.
const AX: Pt = Pt {
    x: SUM.minus,
    y: SUM.plus,
    z: SUM.z,
    t: SUM.t2d,
};
/// The same over DIFF, holding the extended basepoint while the table is built
const BX: Pt = Pt {
    x: DIFF.minus,
    y: DIFF.plus,
    z: DIFF.z,
    t: DIFF.t2d,
};
/// Destination that a fixed-base multiplication discards the addition into for a cleared scalar bit, over
/// registers only verification's table uses.
const TRASH: Pt = AX;

/// A point in extended coordinates (X:Y:Z:T), as four register indices
#[derive(Clone, Copy)]
struct Pt {
    x: u8,
    y: u8,
    z: u8,
    t: u8,
}

impl Pt {
    const fn at(base: u8) -> Pt {
        Pt {
            x: base,
            y: base + 1,
            z: base + 2,
            t: base + 3,
        }
    }
}

/// A table point as the addition reads it: Y-X, Y+X, 2d*T and Z, as four register indices.
/// Negating one is free, since the first two fields trade places and the sign of 2d*T is absorbed
/// downstream, which is what lets four stored entries serve every signed column.
#[derive(Clone, Copy)]
struct Cached {
    /// Y - X
    minus: u8,
    /// Y + X
    plus: u8,
    /// 2d * T
    t2d: u8,
    /// Z, the shared ONE register for a decompressed entry
    z: u8,
}

/// Verify `sig` over `msg` under `pubkey`.
///
/// # Errors
/// [`VerifyError::BadKey`] if the public key is not a curve point, [`VerifyError::BadSignature`]
/// otherwise.
pub fn verify(cc: &mut Cc310, pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), VerifyError> {
    // k is the hash of R, the key and the message, taken mod l
    let mut hasher = Sha512::new();
    hasher.update(&sig[..32]);
    hasher.update(pubkey);
    hasher.update(msg);
    let mut hash = [0u8; 64];
    hash.copy_from_slice(&hasher.finalize());

    let mut pka = cc.pka();
    verify_prehashed(&mut pka, pubkey, sig, &hash)
}

pub(crate) fn verify_prehashed<F: FieldOps>(
    f: &mut F,
    pubkey: &[u8; 32],
    sig: &[u8; 64],
    hash: &[u8; 64],
) -> Result<(), VerifyError> {
    let mut sig_r = [0u8; 32];
    sig_r.copy_from_slice(&sig[..32]);
    let mut sig_s = [0u8; 32];
    sig_s.copy_from_slice(&sig[32..]);

    f.set_modulus(&P25519);
    f.load(ZERO, &consts::ZERO);
    f.load(ONE, &consts::ONE);

    // The key is checked first and reported separately, since a key that is not a point fails every
    // signature and is a different fault from a bad signature.
    if !decompress(f, pubkey, AX) {
        return Err(VerifyError::BadKey);
    }
    if !scalar_is_canonical(&sig_s) || !decompress(f, &sig_r, ACC) {
        return Err(VerifyError::BadSignature);
    }
    // A small-order R or key makes the equation satisfiable without the private key
    if is_small_order(f, ACC) || is_small_order(f, AX) {
        return Err(VerifyError::BadSignature);
    }

    f.set_modulus(&ED25519_ORDER);
    let k = reduce_wide(f, hash);
    f.set_modulus(&P25519);

    // The table for R' = [s]B + [k](-A): both points cached, then their sum and difference, so a
    // signed column can name any of the four.
    cache_neg(f, AX, NEG_A);
    load_base_ext(f);
    cache(f, BX, BASE);
    add_cached(f, BX, NEG_A, false, AX);
    cache(f, AX, SUM);
    add_cached(f, BX, NEG_A, true, BX);
    cache(f, BX, DIFF);

    // Both scalars sit below l < 2^253, which 254 signed columns always cover
    let digits = jsf(&sig_s, &k);
    load_identity(f, ACC);
    // The leading all-zero columns would only double the identity, so the pass starts below them
    if let Some(top) = (0..digits.len()).rev().find(|&i| digits[i] != (0, 0)) {
        for i in (0..=top).rev() {
            double(f, ACC, ACC);
            let (u1, u2) = digits[i];
            if (u1, u2) == (0, 0) {
                continue;
            }
            // A column's sign goes into the addition, so four entries cover all eight nonzero pairs
            let neg = u1 < 0 || (u1 == 0 && u2 < 0);
            let (ub, ua) = if neg { (-u1, -u2) } else { (u1, u2) };
            let entry = match (ub, ua) {
                (1, 0) => BASE,
                (0, 1) => NEG_A,
                (1, 1) => SUM,
                _ => DIFF,
            };
            add_cached(f, ACC, entry, neg, ACC);
        }
    }

    if compress(f, ACC) == sig_r {
        Ok(())
    } else {
        Err(VerifyError::BadSignature)
    }
}

/// Sign `msg` under `expanded`, the 64-byte `clamped_scalar || prefix` an identity persists once
/// its seed is gone.
/// Only SHA-512 runs on the CPU, and the nonce's fixed-base multiplication and the final multiply-add run on the
/// engine.
pub fn sign(cc: &mut Cc310, expanded: &[u8; 64], pubkey: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let mut pka = cc.pka();
    sign_with(&mut pka, expanded, pubkey, msg)
}

pub(crate) fn sign_with<F: FieldOps>(f: &mut F, expanded: &[u8; 64], pubkey: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    // The nonce is the hash of the key's prefix half and the message, so signing is deterministic
    // and needs no entropy.
    let mut hash = [0u8; 64];
    hash.copy_from_slice(&{
        let mut h = Sha512::new();
        h.update(&expanded[32..]);
        h.update(msg);
        h.finalize()
    });

    f.set_modulus(&ED25519_ORDER);
    let r = reduce_wide(f, &hash);

    // R = [r]B
    base_mult(f, &r);
    let sig_r = compress_secret(f, ACC);

    // S = (r + k s) mod l, with k binding R, the key and the message
    hash.copy_from_slice(&{
        let mut h = Sha512::new();
        h.update(sig_r);
        h.update(pubkey);
        h.update(msg);
        h.finalize()
    });

    f.set_modulus(&ED25519_ORDER);
    let k = reduce_wide(f, &hash);
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&expanded[..32]);
    // Clamping sets bit 254, which puts the stored scalar above l, so every operand of the
    // multiply-add has to be reduced first.
    f.load(T[0], &words_from_le(&scalar));
    f.reduce(T[0], T[1]);
    f.load(T[2], &words_from_le(&k));
    f.load(T[3], &words_from_le(&r));
    f.mla(T[1], T[2], T[3], T[4]);

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&sig_r);
    sig[32..].copy_from_slice(&le_from_words(&f.read(T[4])));
    sig
}

/// One of two destinations, chosen without branching on `set`: the addition runs either way and
/// only the destination selection depends on the bit.
fn destination(set: bool, live: Pt, discard: Pt) -> Pt {
    let mask = u8::from(set).wrapping_neg();
    let of = |l: u8, d: u8| d ^ (mask & (l ^ d));
    Pt {
        x: of(live.x, discard.x),
        y: of(live.y, discard.y),
        z: of(live.z, discard.z),
        t: of(live.t, discard.t),
    }
}

/// `[scalar]B` into `ACC`, with the field constants and cached basepoint loaded on the way.
/// The scalar is below l, so bit 252 is the highest set.
/// The scalar is secret here, so it is not recoded: every bit takes one doubling and one addition,
/// and the sum of a cleared bit goes to a discard point.
/// `add_cached` writes its destination without reading it, so that point needs no value.
fn base_mult<F: FieldOps>(f: &mut F, scalar: &[u8; 32]) {
    f.set_modulus(&P25519);
    f.load(ZERO, &consts::ZERO);
    f.load(ONE, &consts::ONE);
    load_base_ext(f);
    cache(f, BX, BASE);
    load_identity(f, ACC);
    for i in (0..253).rev() {
        double(f, ACC, ACC);
        add_cached(f, ACC, BASE, false, destination(bit(scalar, i), ACC, TRASH));
    }
}

/// The public key an expanded key signs under: `A = [s]B` compressed, from the same
/// `clamped_scalar || prefix` the identity persists.
pub fn public_key(cc: &mut Cc310, expanded: &[u8; 64]) -> [u8; 32] {
    let mut pka = cc.pka();
    public_key_with(&mut pka, expanded)
}

pub(crate) fn public_key_with<F: FieldOps>(f: &mut F, expanded: &[u8; 64]) -> [u8; 32] {
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&expanded[..32]);
    // Clamping sets bit 254, putting the scalar above l.
    // Reducing changes no point, since [l]B is the identity, and keeps the multiply inside 253 iterations.
    f.set_modulus(&ED25519_ORDER);
    f.load(T[0], &words_from_le(&scalar));
    f.reduce(T[0], T[1]);
    let s = le_from_words(&f.read(T[1]));
    base_mult(f, &s);
    compress_secret(f, ACC)
}

/// The Montgomery u-coordinate of an Ed25519 public key, `u = (1+y)/(1-y)`, or `None` for a
/// non-point. The identity's y = 1 inverts zero to u = 0, which X25519 callers reject.
pub fn to_montgomery(cc: &mut Cc310, pubkey: &[u8; 32]) -> Option<[u8; 32]> {
    let mut pka = cc.pka();
    to_montgomery_with(&mut pka, pubkey)
}

pub(crate) fn to_montgomery_with<F: FieldOps>(f: &mut F, pubkey: &[u8; 32]) -> Option<[u8; 32]> {
    f.set_modulus(&P25519);
    f.load(ZERO, &consts::ZERO);
    f.load(ONE, &consts::ONE);
    if !decompress(f, pubkey, ACC) {
        return None;
    }
    f.add(ONE, ACC.y, T[0]);
    f.sub(ONE, ACC.y, T[1]);
    // The key is public, so the GCD inversion is allowed.
    // It overwrites `T[1]`, which no later step reads.
    f.inv(T[1], T[2]);
    f.mul(T[0], T[2], T[3]);
    Some(le_from_words(&f.read(T[3])))
}

/// `s` must be below the group order with its high bit clear, or the signature is malleable
fn scalar_is_canonical(s: &[u8; 32]) -> bool {
    if s[31] & 0x80 != 0 {
        return false;
    }
    let w = words_from_le(s);
    for (word, limit) in w.iter().zip(ED25519_ORDER.n).rev() {
        if *word != limit {
            return *word < limit;
        }
    }
    // s == l reduces to zero, so it is not a canonical encoding of itself
    false
}

fn bit(scalar: &[u8; 32], i: usize) -> bool {
    scalar[i / 8] >> (i % 8) & 1 == 1
}

/// The joint sparse form of two scalars below 2^253, least significant column first: signed
/// columns over {-1, 0, 1}, about half of them nonzero against binary's three quarters, and no
/// joint recoding does better. Solinas' rules, one carry per row, and 254 columns always suffice.
fn jsf(s: &[u8; 32], k: &[u8; 32]) -> [(i8, i8); 254] {
    /// The three bits from `i` up, which with the row's carry are all the digit rules read
    fn window(v: &[u8; 32], i: usize) -> u32 {
        u32::from(bit(v, i)) | u32::from(bit(v, i + 1)) << 1 | u32::from(bit(v, i + 2)) << 2
    }
    /// An odd residue takes ±1 from its low two bits, flipped when the mod-8 residue and the
    /// other row indicate the carry pairs the next columns better the other way.
    fn digit(l: u32, other: u32) -> i8 {
        if l & 1 == 0 {
            return 0;
        }
        let u = 2 - (l & 3) as i8;
        if (l & 7 == 3 || l & 7 == 5) && other & 3 == 2 {
            return -u;
        }
        u
    }
    let mut out = [(0i8, 0i8); 254];
    let (mut d1, mut d2) = (0u32, 0u32);
    for (i, column) in out.iter_mut().enumerate() {
        let (l1, l2) = (d1 + window(s, i), d2 + window(k, i));
        let (u1, u2) = (digit(l1, l2), digit(l2, l1));
        if 2 * d1 as i8 == 1 + u1 {
            d1 = 1 - d1;
        }
        if 2 * d2 as i8 == 1 + u2 {
            d2 = 1 - d2;
        }
        *column = (u1, u2);
    }
    out
}

/// A plain-binary joint pass over caller-chosen scalars, so the pass's two parts can be separated:
/// 253 doublings, one cached addition per set bit pair.
/// The second table entry is the basepoint again, so the result is `[s+k]B`, which a curve library on the same chip
/// can check.
#[cfg(feature = "probes")]
pub fn joint_loop_probe(cc: &mut Cc310, s: &[u8; 32], k: &[u8; 32]) -> [u8; 32] {
    let f = &mut cc.pka();
    f.set_modulus(&P25519);
    f.load(ZERO, &consts::ZERO);
    f.load(ONE, &consts::ONE);
    load_base_ext(f);
    cache(f, BX, BASE);
    cache(f, BX, NEG_A);
    add_cached(f, BX, NEG_A, false, AX);
    cache(f, AX, SUM);
    load_identity(f, ACC);
    for i in (0..253).rev() {
        double(f, ACC, ACC);
        match (bit(s, i), bit(k, i)) {
            (false, false) => {}
            (true, false) => add_cached(f, ACC, BASE, false, ACC),
            (false, true) => add_cached(f, ACC, NEG_A, false, ACC),
            (true, true) => add_cached(f, ACC, SUM, false, ACC),
        }
    }
    compress(f, ACC)
}

/// Additions the joint pass takes over these scalars: plain binary's count of 253 columns against
/// the joint sparse form's of 254, the trade the recoding makes.
#[cfg(feature = "probes")]
#[must_use]
pub fn joint_density(s: &[u8; 32], k: &[u8; 32]) -> (u32, u32) {
    let binary = (0..253).filter(|&i| bit(s, i) || bit(k, i)).count() as u32;
    let recoded = jsf(s, k).iter().filter(|&&c| c != (0, 0)).count() as u32;
    (binary, recoded)
}

/// First divergence of a lockstep run from the model: the operation's index in issue order, its kind, the
/// destination register whose engine value disagreed, both sides' leading words, and the tail
/// words of the operands as the engine held them.
#[cfg(feature = "probes")]
#[derive(Clone, Copy)]
pub struct Divergence {
    pub op: u32,
    pub kind: &'static str,
    pub reg: u8,
    pub engine: [u32; 2],
    pub model: [u32; 2],
    pub a_tail: [u32; 2],
    pub b_tail: [u32; 2],
}

/// Runs the engine and bignum model in lockstep, comparing every destination to identify the first diverging operation
#[cfg(feature = "probes")]
struct Lockstep<'a> {
    pka: crate::pka::Pka<'a>,
    model: crate::model::Model,
    op: u32,
    diverged: Option<Divergence>,
}

#[cfg(feature = "probes")]
impl Lockstep<'_> {
    fn check(&mut self, kind: &'static str, a: u8, b: u8, r: u8) {
        self.op += 1;
        if self.diverged.is_some() {
            return;
        }
        let engine = FieldOps::read(&mut self.pka, r);
        let model = FieldOps::read(&mut self.model, r);
        if engine != model {
            self.diverged = Some(Divergence {
                op: self.op,
                kind,
                reg: r,
                engine: [engine[0], engine[1]],
                model: [model[0], model[1]],
                a_tail: self.tail(a),
                b_tail: self.tail(b),
            });
        }
    }

    /// The words past the operand, which only the engine's own writes ever set
    fn tail(&mut self, reg: u8) -> [u32; 2] {
        let mut full = [0u32; crate::pka::VREG_WORDS];
        self.pka.read(reg, &mut full);
        [full[crate::pka::OPERAND_WORDS], full[crate::pka::OPERAND_WORDS + 1]]
    }
}

#[cfg(feature = "probes")]
impl FieldOps for Lockstep<'_> {
    fn set_modulus(&mut self, m: &crate::pka::Modulus) {
        self.pka.set_modulus(m);
        FieldOps::set_modulus(&mut self.model, m);
    }
    fn add(&mut self, a: u8, b: u8, r: u8) {
        FieldOps::add(&mut self.pka, a, b, r);
        FieldOps::add(&mut self.model, a, b, r);
        self.check("add", a, b, r);
    }
    fn sub(&mut self, a: u8, b: u8, r: u8) {
        FieldOps::sub(&mut self.pka, a, b, r);
        FieldOps::sub(&mut self.model, a, b, r);
        self.check("sub", a, b, r);
    }
    fn mul(&mut self, a: u8, b: u8, r: u8) {
        FieldOps::mul(&mut self.pka, a, b, r);
        FieldOps::mul(&mut self.model, a, b, r);
        self.check("mul", a, b, r);
    }
    fn mla(&mut self, a: u8, b: u8, c: u8, r: u8) {
        FieldOps::mla(&mut self.pka, a, b, c, r);
        FieldOps::mla(&mut self.model, a, b, c, r);
        self.check("mla", a, b, r);
    }
    fn exp(&mut self, a: u8, e: u8, r: u8) {
        FieldOps::exp(&mut self.pka, a, e, r);
        FieldOps::exp(&mut self.model, a, e, r);
        self.check("exp", a, e, r);
    }
    fn inv(&mut self, a: u8, r: u8) {
        FieldOps::inv(&mut self.pka, a, r);
        FieldOps::inv(&mut self.model, a, r);
        self.check("inv", a, a, r);
    }
    fn reduce(&mut self, a: u8, r: u8) {
        FieldOps::reduce(&mut self.pka, a, r);
        FieldOps::reduce(&mut self.model, a, r);
        self.check("red", a, a, r);
    }
    fn load(&mut self, r: u8, words: &[u32; crate::pka::OPERAND_WORDS]) {
        FieldOps::load(&mut self.pka, r, words);
        FieldOps::load(&mut self.model, r, words);
    }
    fn read(&mut self, r: u8) -> [u32; crate::pka::OPERAND_WORDS] {
        let engine = FieldOps::read(&mut self.pka, r);
        let model = FieldOps::read(&mut self.model, r);
        if self.diverged.is_none() && engine != model {
            self.diverged = Some(Divergence {
                op: self.op,
                kind: "read",
                reg: r,
                engine: [engine[0], engine[1]],
                model: [model[0], model[1]],
                a_tail: self.tail(r),
                b_tail: [0; 2],
            });
        }
        engine
    }
}

/// [`public_key`] with the model in lockstep, so a run that strays reports the first operation
/// whose engine result left the model.
#[cfg(feature = "probes")]
pub fn public_key_lockstep(cc: &mut Cc310, expanded: &[u8; 64]) -> ([u8; 32], Option<Divergence>) {
    let mut f = Lockstep {
        pka: cc.pka(),
        model: crate::model::Model::new(),
        op: 0,
        diverged: None,
    };
    let pk = public_key_with(&mut f, expanded);
    (pk, f.diverged)
}

/// Runs [`reduce_wide`] with sentinel-filled destinations so an unwritten reduction result is detectable
#[cfg(feature = "probes")]
pub fn reduce_wide_probe(cc: &mut Cc310, hash: &[u8; 64]) -> [u8; 32] {
    // Below l, so the fold that follows runs on a legal operand whichever way this comes out
    const POISON: [u32; 8] = [
        0x5A5A_5A5A,
        0x5A5A_5A5A,
        0x5A5A_5A5A,
        0x5A5A_5A5A,
        0x5A5A_5A5A,
        0x5A5A_5A5A,
        0x5A5A_5A5A,
        0x0A5A_5A5A,
    ];
    let mut f = cc.pka();
    f.set_modulus(&ED25519_ORDER);
    f.load(T[1], &POISON);
    f.load(T[2], &POISON);
    reduce_wide(&mut f, hash)
}

/// A 64-byte hash mod l, as (low + high * 2^256).
/// The engine reduces at most one modulus plus a word wide, so the halves are folded rather than reduced in one step.
fn reduce_wide<F: FieldOps>(f: &mut F, hash: &[u8; 64]) -> [u8; 32] {
    let mut half = [0u8; 32];
    half.copy_from_slice(&hash[..32]);
    f.load(T[0], &words_from_le(&half));
    f.reduce(T[0], T[1]);
    half.copy_from_slice(&hash[32..]);
    f.load(T[0], &words_from_le(&half));
    f.reduce(T[0], T[2]);
    f.load(T[3], &consts::TWO_256_MOD_L);
    f.mul(T[2], T[3], T[4]);
    f.add(T[1], T[4], T[5]);
    le_from_words(&f.read(T[5]))
}

/// Recover x from a compressed y, or report that no such point exists.
/// The high bit is the sign of x and the rest is reduced mod p, so a non-canonical y decodes as its residue.
/// x = sqrt(u/v) with u = y²-1 and v = dy²+1 comes from the merged inversion-and-square-root
/// (uv³)(uv⁷)^((p-5)/8), which is off by sqrt(-1) in two of its four cases and not a root at all in the other two.
fn decompress<F: FieldOps>(f: &mut F, bytes: &[u8; 32], out: Pt) -> bool {
    let mut y = *bytes;
    let sign = y[31] >> 7;
    y[31] &= 0x7F;
    f.load(T[0], &words_from_le(&y));
    f.reduce(T[0], out.y);

    f.mul(out.y, out.y, T[0]); // y²
    f.sub(T[0], ONE, T[1]); // u = y² - 1
    f.load(T[7], &consts::EDWARDS_D);
    f.mla(T[0], T[7], ONE, T[2]); // v = d y² + 1
    f.mul(T[2], T[2], T[3]);
    f.mul(T[3], T[2], T[3]); // v³
    f.mul(T[3], T[3], T[4]);
    f.mul(T[4], T[2], T[4]); // v⁷
    f.mul(T[1], T[3], T[5]); // u v³
    f.mul(T[1], T[4], T[6]); // u v⁷
    // y² in T[0] is spent once v is formed, so the exponent takes its register
    f.load(T[0], &consts::P_MINUS_5_DIV_8);
    f.exp(T[6], T[0], T[7]);
    f.mul(T[5], T[7], out.x); // candidate root r
    f.mul(out.x, out.x, T[5]);
    f.mul(T[5], T[2], T[6]); // v r²

    // vr² equals u, -u, -u*sqrt(-1) or none of them.
    // The first two are the square cases, and the middle two need the root multiplied by sqrt(-1).
    f.sub(ZERO, T[1], T[3]);
    f.load(T[7], &consts::SQRT_M1);
    f.mul(T[3], T[7], T[4]);
    let check = f.read(T[6]);
    let correct = check == f.read(T[1]);
    let flipped = check == f.read(T[3]);
    let flipped_i = check == f.read(T[4]);
    if flipped || flipped_i {
        f.mul(out.x, T[7], T[5]);
        copy(f, T[5], out.x);
    }
    if !correct && !flipped {
        return false;
    }

    // The root is taken nonnegative, then given the encoded sign
    let negative = f.read(out.x)[0] & 1 == 1;
    if negative != (sign == 1) {
        f.sub(ZERO, out.x, T[5]);
        copy(f, T[5], out.x);
    }
    f.load(out.z, &consts::ONE);
    f.mul(out.x, out.y, out.t);
    true
}

/// [8]P == identity, the small-order test, scratching over the registers the extended basepoint
/// later occupies, which stand free until the table is built.
fn is_small_order<F: FieldOps>(f: &mut F, p: Pt) -> bool {
    double(f, p, BX);
    double(f, BX, BX);
    double(f, BX, BX);
    // The identity is (0:1:1:0) up to the projective factor: x = 0 and y = 1
    f.read(BX.x) == consts::ZERO && f.read(BX.y) == f.read(BX.z)
}

fn load_identity<F: FieldOps>(f: &mut F, p: Pt) {
    f.load(p.x, &consts::ZERO);
    f.load(p.y, &consts::ONE);
    f.load(p.z, &consts::ONE);
    f.load(p.t, &consts::ZERO);
}

/// The engine has no move, and no operation may write to one of its input operands
fn copy<F: FieldOps>(f: &mut F, from: u8, to: u8) {
    f.add(from, ZERO, to);
}

/// The basepoint in extended coordinates, into the build scratch
fn load_base_ext<F: FieldOps>(f: &mut F) {
    f.load(BX.x, &consts::BASEPOINT_X);
    f.load(BX.y, &consts::BASEPOINT_Y);
    f.load(BX.z, &consts::ONE);
    f.load(BX.t, &consts::BASEPOINT_T);
}

/// Rewrite an extended point as a cached one, through temporaries so it can overlay in place.
/// `out.z` is never written: the overlays already share the register, and the affine entries
/// alias ONE.
fn cache<F: FieldOps>(f: &mut F, ext: Pt, out: Cached) {
    f.sub(ext.y, ext.x, T[1]);
    f.add(ext.y, ext.x, T[2]);
    f.load(T[0], &consts::EDWARDS_D2);
    f.mul(ext.t, T[0], T[3]);
    copy(f, T[1], out.minus);
    copy(f, T[2], out.plus);
    copy(f, T[3], out.t2d);
}

/// Cache -P from a decompressed point, which must not overlap `out`: -P is (-X : Y : Z : -T), so
/// the sum and the difference trade places and 2d*T changes sign.
fn cache_neg<F: FieldOps>(f: &mut F, ext: Pt, out: Cached) {
    f.add(ext.y, ext.x, out.minus); // Y - (-X)
    f.sub(ext.y, ext.x, out.plus); // Y + (-X)
    f.load(T[0], &consts::EDWARDS_D2);
    f.mul(ext.t, T[0], T[1]);
    f.sub(ZERO, T[1], out.t2d); // 2d (-T)
}

/// Add a cached point, or its negation, to an extended one: the a = -1 complete addition with the
/// addend's sum, difference and 2d*T pre-baked, three operations short of the two-extended form.
/// `neg` is free: the two cached fields trade places, C changes sign, and a sign on C only
/// swaps which of F and G receive the difference and the sum.
///
/// `out` may alias `p1`, whose reads all occur first, but never `p2`.
fn add_cached<F: FieldOps>(f: &mut F, p1: Pt, p2: Cached, neg: bool, out: Pt) {
    let (m, p) = if neg { (p2.plus, p2.minus) } else { (p2.minus, p2.plus) };
    let (fr, gr) = if neg { (T[0], T[7]) } else { (T[7], T[0]) };
    f.sub(p1.y, p1.x, T[0]);
    f.mul(T[0], m, T[2]); // A = (Y1-X1)(Y2-X2)
    f.add(p1.y, p1.x, T[0]);
    f.mul(T[0], p, T[3]); // B = (Y1+X1)(Y2+X2)
    f.mul(p1.t, p2.t2d, T[4]); // C = 2d T1 T2
    f.mul(p1.z, p2.z, T[0]);
    f.add(T[0], T[0], T[5]); // D = 2 Z1 Z2
    f.sub(T[3], T[2], T[6]); // E = B - A
    f.sub(T[5], T[4], fr); // F = D - C
    f.add(T[5], T[4], gr); // G = D + C
    f.add(T[3], T[2], T[1]); // H = B + A
    f.mul(T[6], T[7], out.x); // X3 = E F
    f.mul(T[0], T[1], out.y); // Y3 = G H
    f.mul(T[6], T[1], out.t); // T3 = E H
    f.mul(T[7], T[0], out.z); // Z3 = F G
}

/// Extended-coordinate doubling for a = -1, cheaper than feeding a point to `add` twice over
fn double<F: FieldOps>(f: &mut F, p: Pt, out: Pt) {
    f.mul(p.x, p.x, T[0]); // A = X²
    f.mul(p.y, p.y, T[1]); // B = Y²
    f.mul(p.z, p.z, T[2]);
    f.add(T[2], T[2], T[3]); // C = 2Z²
    f.sub(ZERO, T[0], T[4]); // D = -A
    f.add(p.x, p.y, T[2]);
    f.mul(T[2], T[2], T[5]);
    f.sub(T[5], T[0], T[2]);
    f.sub(T[2], T[1], T[5]); // E = (X+Y)² - A - B
    f.add(T[4], T[1], T[6]); // G = D + B
    f.sub(T[6], T[3], T[7]); // F = G - C
    f.sub(T[4], T[1], T[2]); // H = D - B
    f.mul(T[5], T[7], out.x);
    f.mul(T[6], T[2], out.y);
    f.mul(T[5], T[2], out.t);
    f.mul(T[7], T[6], out.z);
}

/// Back to affine and into the 32-byte encoding, inverting Z by the engine's GCD, which saves
/// 1.24 ms over Fermat. Every Z reaching here descends from public inputs alone.
fn compress<F: FieldOps>(f: &mut F, p: Pt) -> [u8; 32] {
    // The GCD overwrites `p.z`, which is why this runs last
    f.inv(p.z, T[0]);
    encode(f, p, T[0])
}

/// The same encoding for a point a secret scalar produced, inverting Z by Fermat: a projective Z
/// depends on the scalar's bits even where the affine point it represents is public.
fn compress_secret<F: FieldOps>(f: &mut F, p: Pt) -> [u8; 32] {
    // NEG_A's first register is untouched through a fixed-base multiply, so the exponent goes there
    f.load(NEG_A.minus, &P25519_MINUS_2);
    f.exp(p.z, NEG_A.minus, T[0]);
    encode(f, p, T[0])
}

/// A point and the inverse of its Z as the 32-byte encoding: y with x's low bit in the top bit
fn encode<F: FieldOps>(f: &mut F, p: Pt, z_inv: u8) -> [u8; 32] {
    f.mul(p.x, z_inv, T[1]);
    f.mul(p.y, z_inv, T[2]);
    let x = f.read(T[1]);
    let mut out = le_from_words(&f.read(T[2]));
    out[31] |= u8::from(x[0] & 1 == 1) << 7;
    out
}

#[cfg(test)]
mod tests;
