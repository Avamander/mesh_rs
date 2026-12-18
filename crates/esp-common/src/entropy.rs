//! SAR-ADC-backed hardware random number generator (`Trng`) for initial identity key generation.
//!
//! Uses `ADC1` thermal noise while the RF subsystem is off at boot, releasing `ADC1` for battery
//! voltage measurements once [`Entropy`] is dropped.

use esp_hal::peripherals::{ADC1, RNG};
use esp_hal::rng::{Trng, TrngSource};

/// SAR-ADC-backed true random number generator
pub struct Entropy<'d> {
    // Drop `Trng` before `TrngSource`
    trng: Trng,
    _source: TrngSource<'d>,
}

impl<'d> Entropy<'d> {
    /// Enable the SAR-ADC entropy source and initialize [`Trng`]
    #[must_use]
    pub fn new(rng: RNG<'d>, adc1: ADC1<'d>) -> Entropy<'d> {
        let source = TrngSource::new(rng, adc1);
        let trng = Trng::try_new().unwrap_or_else(|_| panic!("TRNG unavailable despite an active entropy source"));
        Entropy { trng, _source: source }
    }

    /// Generate a 32-byte random identity seed
    pub fn seed(&mut self) -> [u8; 32] {
        let mut seed = [0u8; 32];
        self.trng.read(&mut seed);
        seed
    }

    /// Draw a 64-bit seed from the first 8 bytes of [`Self::seed`]
    pub fn seed_u64(&mut self) -> u64 {
        let [a, b, c, d, e, f, g, h, ..] = self.seed();
        u64::from_le_bytes([a, b, c, d, e, f, g, h])
    }
}
