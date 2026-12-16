//! Hardware entropy collection for initial key generation.
//!
//! If any entropy source fails, the entire draw is zeroed and an error is returned, so partial output
//! is never returned.

use nrf_cc310::rng::EHR_BYTES;

/// Collections tried per 24-byte block.
/// Each collection already steps through every ring-oscillator length on a health-test rejection,
/// so a retry only covers a timeout.
const COLLECT_TRIES: usize = 3;

/// Returns false while another user holds the cell, or when every collection for a block failed.
/// Thread mode users hold the cell across one synchronous operation only, so a claim is tried once,
/// because spinning on this core could not release it.
fn mix_trng(buf: &mut [u8]) -> bool {
    let Some(mut cc) = nrf_cc310::Cc310::claim() else {
        defmt::warn!("entropy: the CC310 is in use by another operation");
        return false;
    };
    let mut trng = cc.trng();
    for chunk in buf.chunks_mut(EHR_BYTES) {
        let Some(words) = (0..COLLECT_TRIES).find_map(|_| trng.collect().ok()) else {
            defmt::warn!("entropy: the CC310 TRNG produced no collection");
            return false;
        };
        let bytes = words.iter().flat_map(|w| w.to_le_bytes());
        for (b, t) in chunk.iter_mut().zip(bytes) {
            *b ^= t;
        }
    }
    true
}

/// False, with `buf` zeroed, when a source fails
pub fn fill(buf: &mut [u8], first: impl FnOnce(&mut [u8]) -> bool) -> bool {
    let ok = first(buf) && mix_trng(buf);
    if !ok {
        buf.fill(0);
    }
    ok
}

/// The RNG peripheral for boot draws made before the SoftDevice takes it.
/// The driver is blocking, because the async driver would arm the RNG interrupt at a SoftDevice-reserved level.
/// The bias corrector is on, which the product specification requires for unbiased output.
/// Drop it before enabling the SoftDevice, since its destructor writes TASKS_STOP.
pub fn boot_rng(
    rng: embassy_nrf::Peri<'_, embassy_nrf::peripherals::RNG>,
) -> embassy_nrf::rng::Rng<'_, embassy_nrf::mode::Blocking> {
    let rng = embassy_nrf::rng::Rng::new_blocking(rng);
    rng.set_bias_correction(true);
    rng
}

/// As [`fill`] for a boot draw with no way to decline. A failure panics rather than generating a key.
/// Under `hwcrypto` the same cell signs every packet, so an unresponsive one already stops the node.
pub fn fill_boot(buf: &mut [u8], rng: &mut embassy_nrf::rng::Rng<'_, embassy_nrf::mode::Blocking>) {
    let ok = fill(buf, |b| {
        rng.blocking_fill_bytes(b);
        true
    });
    if !ok {
        panic!("entropy: CC310 TRNG unavailable for a key draw");
    }
}
