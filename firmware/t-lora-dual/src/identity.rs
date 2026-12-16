//! First-boot identity entropy and flash partition layout for the LilyGo T-LoRa Dual.
//!
//! The radios are LR1121s, driven through an SPI command protocol rather than the directly
//! readable registers of an SX127x, so this board draws its seed from the classic ESP32's own
//! SAR-ADC entropy source instead of radio noise.
//! Unlike the RF-subsystem-fed hardware RNG, the
//! SAR-ADC source needs neither WiFi nor BLE running to produce true random output.

use esp_hal::peripherals::{ADC1, RNG};
use esp_hal::rng::{Trng, TrngSource};
use esp_storage::FlashStorage;

/// Identity partition offset (partitions.csv)
pub const FLASH_OFFSET: u32 = 0x3F_F000;
/// Identity record sector size
pub const SECTOR_SIZE: u32 = FlashStorage::SECTOR_SIZE;

/// SAR-ADC-backed true RNG
pub struct Entropy<'d> {
    // Drop order matters: Trng before TrngSource
    trng: Trng,
    _source: TrngSource<'d>,
}

impl<'d> Entropy<'d> {
    /// Enables the entropy source
    #[must_use]
    pub fn new(rng: RNG<'d>, adc1: ADC1<'d>) -> Entropy<'d> {
        let source = TrngSource::new(rng, adc1);
        let trng = Trng::try_new().unwrap_or_else(|_| panic!("TRNG unavailable despite an active entropy source"));
        Entropy { trng, _source: source }
    }

    /// Draws a 32-byte identity seed
    pub fn seed(&mut self) -> [u8; 32] {
        let mut seed = [0u8; 32];
        self.trng.read(&mut seed);
        seed
    }
}
