//! The baked moduli and Barrett parameters, recomputed from their definitions

use nrf_cc310::pka::{ED25519_ORDER, Modulus, P25519};
use num_bigint::BigUint;

fn from_words(words: &[u32]) -> BigUint {
    words
        .iter()
        .rev()
        .fold(BigUint::ZERO, |acc, &w| (acc << 32) | BigUint::from(w))
}

#[test]
fn barrett_parameters() {
    for m in [&P25519, &ED25519_ORDER] {
        let n = from_words(&m.n);
        assert_eq!(u64::from(m.bits), n.bits(), "bits field is the exact length");
        let np = (BigUint::from(1u8) << (u64::from(m.bits) + 64 + 8 - 1)) / &n;
        assert_eq!(from_words(&m.np), np);
    }
}

#[test]
fn curve25519_moduli() {
    assert_eq!(from_words(&P25519.n), (BigUint::from(1u8) << 255) - 19u8);
    let cofactor_part = BigUint::parse_bytes(b"27742317777372353535851937790883648493", 10).unwrap();
    assert_eq!(
        from_words(&ED25519_ORDER.n),
        (BigUint::from(1u8) << 252) + cofactor_part
    );
}

/// The fields are API, since firmware loads its own field constants through this struct.
/// Being public is a compile-time property, so it is asserted at compile time.
const _: Modulus = Modulus {
    n: P25519.n,
    np: P25519.np,
    bits: P25519.bits,
};
