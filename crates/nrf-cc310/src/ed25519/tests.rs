use curve25519_dalek::constants::EIGHT_TORSION;
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::vec::Vec;

use super::*;
use crate::model::Model;
use crate::pka::OPERAND_WORDS;

/// The whole algorithm through the bignum model: the same op sequence the engine runs
fn model_verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), VerifyError> {
    let mut hasher = Sha512::new();
    hasher.update(&sig[..32]);
    hasher.update(pubkey);
    hasher.update(msg);
    let mut hash = [0u8; 64];
    hash.copy_from_slice(&hasher.finalize());
    verify_prehashed(&mut Model::new(), pubkey, sig, &hash)
}

/// The default software backend implementation, returning the same error variants
fn dalek_verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), VerifyError> {
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|_| VerifyError::BadKey)?;
    vk.verify_strict(msg, &Signature::from_bytes(sig))
        .map_err(|_| VerifyError::BadSignature)
}

fn agree(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64], case: &str) {
    assert_eq!(model_verify(pubkey, msg, sig), dalek_verify(pubkey, msg, sig), "{case}");
}

/// Signing keys and messages from fixed seeds, so nothing here needs entropy
fn corpus() -> Vec<([u8; 32], Vec<u8>, [u8; 64])> {
    [0usize, 1, 32, 100, 257]
        .iter()
        .enumerate()
        .map(|(i, &len)| {
            let key = SigningKey::from_bytes(&[i as u8 + 1; 32]);
            let msg: Vec<u8> = (0..len).map(|b| (b * 7 + i) as u8).collect();
            let sig = key.sign(&msg).to_bytes();
            (key.verifying_key().to_bytes(), msg, sig)
        })
        .collect()
}

/// Signing has one correct signature per key and message, so dalek's is the whole specification
#[test]
fn signatures_match_dalek() {
    for (i, &len) in [0usize, 1, 32, 100, 257].iter().enumerate() {
        let seed = [i as u8 + 1; 32];
        let key = SigningKey::from_bytes(&seed);
        let msg: Vec<u8> = (0..len).map(|b| (b * 7 + i) as u8).collect();

        let mut expanded = [0u8; 64];
        expanded.copy_from_slice(&Sha512::digest(seed));
        expanded[0] &= 248;
        expanded[31] &= 127;
        expanded[31] |= 64;

        let pubkey = key.verifying_key().to_bytes();
        let got = sign_with(&mut Model::new(), &expanded, &pubkey, &msg);
        assert_eq!(got, key.sign(&msg).to_bytes(), "message of {len} B");
        // The signature is also accepted by this crate's verifier, in addition to matching bytes
        assert_eq!(model_verify(&pubkey, &msg, &got), Ok(()), "{len} B round trip");
    }
}

/// Verify public-key and Montgomery derivations against dalek, including inputs with no result:
/// a key that is not a point, and the identity point, whose u is zero.
#[test]
fn public_key_and_montgomery() {
    for i in 0..4u8 {
        let seed = [i + 1; 32];
        let key = SigningKey::from_bytes(&seed);
        let mut expanded = [0u8; 64];
        expanded.copy_from_slice(&Sha512::digest(seed));
        expanded[0] &= 248;
        expanded[31] &= 127;
        expanded[31] |= 64;

        let pubkey = key.verifying_key().to_bytes();
        assert_eq!(
            public_key_with(&mut Model::new(), &expanded),
            pubkey,
            "public key of seed {i}"
        );
        assert_eq!(
            to_montgomery_with(&mut Model::new(), &pubkey),
            Some(key.verifying_key().to_montgomery().to_bytes()),
            "montgomery of seed {i}"
        );
    }

    // The Edwards identity: a point, so it converts, and its u is the zero X25519 rejects
    let identity = EIGHT_TORSION[0].compress().to_bytes();
    assert_eq!(to_montgomery_with(&mut Model::new(), &identity), Some([0u8; 32]));

    let not_a_point = (0u8..)
        .map(|n| [n; 32])
        .find(|k| VerifyingKey::from_bytes(k).is_err())
        .expect("some [n; 32] is not a curve point");
    assert_eq!(to_montgomery_with(&mut Model::new(), &not_a_point), None);
}

#[test]
fn tampered_signature_rejected() {
    for (pubkey, msg, sig) in corpus() {
        // Every byte of R, of s and of the key, one bit at a time
        for i in 0..64 {
            let mut bad = sig;
            bad[i] ^= 1;
            agree(&pubkey, &msg, &bad, "flipped signature bit");
        }
        for i in 0..32 {
            let mut bad = pubkey;
            bad[i] ^= 1;
            agree(&bad, &msg, &sig, "flipped key bit");
        }
        if !msg.is_empty() {
            let mut bad = msg.clone();
            bad[0] ^= 1;
            agree(&pubkey, &bad, &sig, "flipped message bit");
        }
    }
}

#[test]
fn malleable_scalars_rejected() {
    let l = Scalar::ZERO - Scalar::ONE; // l - 1, the largest canonical scalar
    for (pubkey, msg, sig) in corpus() {
        let mut s = [0u8; 32];
        s.copy_from_slice(&sig[32..]);

        // s + l is a second encoding of the same scalar, and does not verify
        let shifted = Scalar::from_bytes_mod_order(s) + Scalar::ONE + l;
        let mut bad = sig;
        bad[32..].copy_from_slice(&shifted.to_bytes());
        agree(&pubkey, &msg, &bad, "s reduced differently");

        // The high bit is rejected before any arithmetic happens
        let mut high = sig;
        high[63] |= 0x80;
        agree(&pubkey, &msg, &high, "s with the high bit set");
        assert_eq!(model_verify(&pubkey, &msg, &high), Err(VerifyError::BadSignature));

        // s = l exactly, which reduces to zero rather than to itself
        let mut at_l = sig;
        at_l[32..].copy_from_slice(&le_from_words(&ED25519_ORDER.n));
        agree(&pubkey, &msg, &at_l, "s equal to the group order");
    }
}

#[test]
fn invalid_points_rejected() {
    let (pubkey, msg, sig) = corpus().into_iter().next().expect("corpus is not empty");
    let mut hostile: Vec<[u8; 32]> = EIGHT_TORSION.iter().map(|p| p.compress().0).collect();
    hostile.extend([
        [0xFF; 32],                                                               // y far above p, and not a point
        le_from_words(&P25519.n),                                                 // y = p, the non-canonical zero
        [0x00; 32],                                                               // y = 0
        *b"\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x80", // -identity
    ]);
    for (i, candidate) in hostile.iter().enumerate() {
        agree(candidate, &msg, &sig, "hostile public key");
        let mut bad = sig;
        bad[..32].copy_from_slice(candidate);
        agree(&pubkey, &msg, &bad, "hostile R");
        // A key that decompresses is reported apart from one that does not
        let via_dalek = VerifyingKey::from_bytes(candidate).is_ok();
        assert_eq!(
            model_verify(candidate, &msg, &sig) != Err(VerifyError::BadKey),
            via_dalek,
            "case {i}: the key/signature error split follows decompression"
        );
    }
}

/// Signatures that satisfy the verification equation with a small-order `R`, which only the order test rejects.
/// The key is `[a]B + T` for each torsion point T, so with `s = k a` the recomputed `R` is `-[k]T`.
#[test]
fn small_order_r_rejected() {
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;

    let a = Scalar::from(0x1234_5678_9ABC_DEFFu64);
    let mut forged = 0;
    for torsion in EIGHT_TORSION {
        let key = a * ED25519_BASEPOINT_POINT + torsion;
        let pubkey = key.compress().to_bytes();
        for n in 0..8u8 {
            let msg = [n; 4];
            for candidate in EIGHT_TORSION {
                let mut sig = [0u8; 64];
                sig[..32].copy_from_slice(candidate.compress().as_bytes());
                let mut hasher = Sha512::new();
                hasher.update(&sig[..32]);
                hasher.update(pubkey);
                hasher.update(msg);
                let mut hash = [0u8; 64];
                hash.copy_from_slice(&hasher.finalize());
                let k = Scalar::from_bytes_mod_order_wide(&hash);
                let s = k * a;
                sig[32..].copy_from_slice(s.as_bytes());
                forged += usize::from(s * ED25519_BASEPOINT_POINT - k * key == candidate);
                agree(&pubkey, &msg, &sig, "small-order R");
                assert_eq!(model_verify(&pubkey, &msg, &sig), Err(VerifyError::BadSignature));
            }
        }
    }
    assert!(forged > 0, "no case satisfied the equation");
}

/// The joint sparse form rebuilds both scalars exactly from signed columns, at the halved density
/// the pass's addition count is sized for.
#[test]
fn jsf_exact_and_sparse() {
    use num_bigint::{BigInt, Sign};

    let mut one = [0u8; 32];
    one[0] = 1;
    // Bits 0..=252 all set, the densest input the pass can receive
    let mut dense = [0xFFu8; 32];
    dense[31] = 0x1F;
    let mut alt = [0xA5u8; 32];
    alt[31] = 0x05;
    let cases = [[0u8; 32], one, dense, le_from_words(&ED25519_ORDER.n), alt];

    let of = |v: &[u8; 32]| BigInt::from_bytes_le(Sign::Plus, v);
    for a in &cases {
        for b in &cases {
            let digits = jsf(a, b);
            let (mut v1, mut v2) = (BigInt::ZERO, BigInt::ZERO);
            let mut joint = 0usize;
            for (i, &(u1, u2)) in digits.iter().enumerate() {
                assert!(u1.abs() <= 1 && u2.abs() <= 1, "column {i} out of range");
                v1 += BigInt::from(u1) << i;
                v2 += BigInt::from(u2) << i;
                joint += usize::from((u1, u2) != (0, 0));
            }
            assert_eq!(v1, of(a), "first scalar");
            assert_eq!(v2, of(b), "second scalar");
            // Binary joint density averages 3/4 of 253, and the joint sparse form averages ~1/2
            assert!(joint <= 140, "joint weight {joint}");
        }
    }
}

#[test]
fn constants_match_definitions() {
    use num_bigint::BigUint;

    let of = |w: &[u32; OPERAND_WORDS]| {
        w.iter()
            .rev()
            .fold(BigUint::ZERO, |acc, &x| (acc << 32) | BigUint::from(x))
    };
    let p = (BigUint::from(1u8) << 255) - 19u8;
    let l = of(&ED25519_ORDER.n);
    let d = of(&consts::EDWARDS_D);

    // d = -121665/121666, so 121666 d + 121665 == 0 mod p
    assert_eq!(
        (BigUint::from(121_666u32) * &d + BigUint::from(121_665u32)) % &p,
        BigUint::ZERO
    );
    assert_eq!(of(&consts::EDWARDS_D2), (&d * 2u8) % &p);
    assert_eq!((of(&consts::SQRT_M1)).modpow(&BigUint::from(2u8), &p), &p - 1u8);
    assert_eq!(of(&crate::pka::P25519_MINUS_2), &p - 2u8);
    assert_eq!(of(&consts::TWO_256_MOD_L), (BigUint::from(1u8) << 256) % &l);
    // The basepoint is on the curve and its extended coordinate is the product
    let (bx, by) = (of(&consts::BASEPOINT_X), of(&consts::BASEPOINT_Y));
    assert_eq!(of(&consts::BASEPOINT_T), (&bx * &by) % &p);
    assert_eq!(
        (&p - (&bx * &bx) % &p + (&by * &by) % &p) % &p,
        (1u8 + (&d * ((&bx * &bx) % &p) % &p * ((&by * &by) % &p)) % &p) % &p
    );
    // And it is the one dalek uses
    assert_eq!(
        le_from_words(&consts::BASEPOINT_Y)[..31],
        curve25519_dalek::constants::ED25519_BASEPOINT_COMPRESSED.0[..31]
    );
}
