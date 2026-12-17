//! Digits and table lookup of the signed fixed-base comb.
//!
//! An odd scalar below 2^256 is a sum of +-2^i over all 256 bits.
//! The digits form four rows of 64 columns, and the table holds the point of every column pattern.
//! No column is zero, so each takes one addition whatever the scalar.

use core::hint::black_box;

use super::comb_table::Table;
use crate::algo::{select_mask, words_from_le};
use crate::pka::ED25519_ORDER;

/// Doublings per multiplication, each followed by one addition from each table
pub const ROWS: usize = 32;

/// Signs of the 256 digits of `scalar`, or of `scalar + l` if it is even, with a set bit positive.
/// They are ordered by table, then by row of the digit matrix.
/// `scalar` is below l, and adding l changes no multiple of the basepoint.
pub fn signed_digits(scalar: &[u8; 32]) -> [[u32; 4]; 2] {
    let mut k = words_from_le(scalar);
    let even = black_box((k[0] & 1).wrapping_sub(1));
    let mut carry = 0;
    for (word, order) in k.iter_mut().zip(ED25519_ORDER.n) {
        let sum = u64::from(*word) + u64::from(order & even) + carry;
        *word = sum as u32;
        carry = sum >> 32;
    }
    core::array::from_fn(|table| {
        core::array::from_fn(|tooth| {
            let i = 2 * tooth + table;
            k[i] >> 1 | k.get(i + 1).copied().unwrap_or(1) << 31
        })
    })
}

/// Write the point of `table` for the column at bit `shift` of its `digits`, and return whether to subtract it.
/// The digits are secret, so every entry is read and multiplied by its selector, which is 1 for the point and 0 for
/// the others.
pub fn select(digits: &[u32; 4], table: &Table, shift: usize, point: &mut [[u32; 8]; 3]) -> bool {
    let [d0, d1, d2, d3] = *digits;
    let digit = |word: u32| word >> shift & 1;
    let negative = digit(d3) ^ 1;
    let index = (digit(d0) | digit(d1) << 1 | digit(d2) << 2) ^ (u32::from(select_mask(negative as u8)) & 7);
    let selectors: [u32; 8] = core::array::from_fn(|i| (i as u32 ^ index).wrapping_sub(1) >> 31);
    // The compiler could branch on a value known to be 0 or 1, so hide the range of the selectors
    let selectors = black_box(&selectors);
    for (words, halves) in point.iter_mut().zip(table) {
        for (out, entries) in words.as_chunks_mut::<4>().0.iter_mut().zip(halves) {
            *out = scan(entries, selectors);
        }
    }
    negative == 1
}

/// Sum of the entries times their selectors.
/// The four words are separate variables so that they stay in registers at `opt-level = "z"`, which unrolls no loop.
/// A multiply-accumulate is one cycle on the Cortex-M4 for all operands, against two for a mask and an OR.
#[inline(always)]
fn scan(entries: &[[u32; 4]; 8], selectors: &[u32; 8]) -> [u32; 4] {
    let (mut w0, mut w1, mut w2, mut w3) = (0u32, 0u32, 0u32, 0u32);
    for ([e0, e1, e2, e3], selector) in entries.iter().zip(selectors) {
        w0 = w0.wrapping_add(e0.wrapping_mul(*selector));
        w1 = w1.wrapping_add(e1.wrapping_mul(*selector));
        w2 = w2.wrapping_add(e2.wrapping_mul(*selector));
        w3 = w3.wrapping_add(e3.wrapping_mul(*selector));
    }
    [w0, w1, w2, w3]
}
