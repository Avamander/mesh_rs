//! Software bignum register-file model of the PKA for host testing.
//!
//! Algorithms are generic over [`FieldOps`], so this model executes the exact operation sequence
//! that the hardware engine receives, using arbitrary-precision arithmetic instead of hardware.

use num_bigint::BigUint;

use crate::algo::{FieldOps, run_each};
use crate::pka::{Modulus, OPERAND_WORDS, Step};

pub struct Model {
    regs: [BigUint; 32],
    n: BigUint,
}

impl Model {
    pub fn new() -> Model {
        Model {
            regs: core::array::from_fn(|_| BigUint::ZERO),
            n: (BigUint::from(1u8) << 255) - 19u8,
        }
    }
}

impl FieldOps for Model {
    fn set_modulus(&mut self, m: &Modulus) {
        self.n =
            m.n.iter()
                .rev()
                .fold(BigUint::ZERO, |acc, &w| (acc << 32) | BigUint::from(w));
    }
    fn add(&mut self, a: u8, b: u8, r: u8) {
        self.regs[r as usize] = (&self.regs[a as usize] + &self.regs[b as usize]) % &self.n;
    }
    fn sub(&mut self, a: u8, b: u8, r: u8) {
        self.regs[r as usize] = ((&self.regs[a as usize] + &self.n) - &self.regs[b as usize]) % &self.n;
    }
    fn mul(&mut self, a: u8, b: u8, r: u8) {
        self.regs[r as usize] = (&self.regs[a as usize] * &self.regs[b as usize]) % &self.n;
    }
    fn mla(&mut self, a: u8, b: u8, c: u8, r: u8) {
        self.regs[r as usize] = (&self.regs[a as usize] * &self.regs[b as usize] + &self.regs[c as usize]) % &self.n;
    }
    fn run(&mut self, steps: &[Step]) {
        run_each(self, steps);
    }
    fn exp(&mut self, a: u8, e: u8, r: u8) {
        self.regs[r as usize] = self.regs[a as usize].modpow(&self.regs[e as usize], &self.n);
    }
    fn inv(&mut self, a: u8, r: u8) {
        // A zero operand has no inverse, and the engine returns zero, so this does too
        let out = self.regs[a as usize].modinv(&self.n).unwrap_or(BigUint::ZERO);
        // Zero operand `a` to match hardware, which destroys the input register
        self.regs[a as usize] = BigUint::ZERO;
        self.regs[r as usize] = out;
    }
    fn reduce(&mut self, a: u8, r: u8) {
        self.regs[r as usize] = &self.regs[a as usize] % &self.n;
    }
    fn load(&mut self, r: u8, words: &[u32; OPERAND_WORDS]) {
        self.regs[r as usize] = words
            .iter()
            .rev()
            .fold(BigUint::ZERO, |acc, &w| (acc << 32) | BigUint::from(w));
    }
    fn read(&mut self, r: u8) -> [u32; OPERAND_WORDS] {
        let mut words = [0u32; OPERAND_WORDS];
        for (i, word) in words.iter_mut().enumerate() {
            let shifted = &self.regs[r as usize] >> (32 * i);
            *word = shifted.iter_u32_digits().next().unwrap_or(0);
        }
        words
    }
}
