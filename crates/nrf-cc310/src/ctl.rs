//! CryptoCell ownership and power sequencing.
//!
//! The single-user hardware is protected by one global claim.
//! CC registers are inaccessible until
//! `ENABLE` is set, and an enabled cell prevents System ON IDLE.
//! Dropping the claim guard powers
//! the cell down.

use core::sync::atomic::{AtomicBool, Ordering};

use nrf_pac::cc_din::vals::DinDmaMemBusyStatus;
use nrf_pac::cc_dout::vals::DoutDmaMemBusyStatus;
use nrf_pac::{CC_DIN, CC_DOUT, CC_HOST_RGF, CC_RNG, CRYPTOCELL};

use crate::fault::Engine;
use crate::hash::Hash;
use crate::pka::Pka;

static CLAIMED: AtomicBool = AtomicBool::new(false);

/// Exclusive handle to the enabled cell. Engines borrow from it one at a time
pub struct Cc310 {
    _private: (),
}

impl Cc310 {
    /// Claim and enable the cell, or `None` while another user holds it.
    /// Do not hold the handle across an `.await`, because a caller spinning for the claim never yields,
    /// so the holder never releases.
    pub fn claim() -> Option<Cc310> {
        if CLAIMED.swap(true, Ordering::Acquire) {
            return None;
        }
        CRYPTOCELL.enable().write(|w| w.set_enable(true));
        // Every IMR source comes up masked, and completion is polled rather than signalled
        Some(Cc310 { _private: () })
    }

    /// The TRNG, whose ring oscillator runs only while a collection is outstanding
    #[cfg(feature = "trng")]
    pub fn trng(&mut self) -> crate::rng::Trng<'_> {
        crate::rng::Trng::new(self)
    }

    /// The AES engine
    pub fn aes(&mut self) -> crate::aes::Aes<'_> {
        crate::aes::Aes::new(self)
    }

    /// The PKA engine
    pub fn pka(&mut self) -> Pka<'_> {
        Pka::new(self)
    }

    /// The HASH engine
    pub fn hash(&mut self) -> Hash<'_> {
        Hash::new(self)
    }

    /// The subsystem signature register, a fixed hardware ID
    pub fn signature(&self) -> u32 {
        CC_HOST_RGF.host_signature().read()
    }

    /// Whether `engine` has latched a timeout, so its registers hold stale contents
    #[must_use]
    pub fn faulted(&self, engine: Engine) -> bool {
        crate::fault::timed_out(engine)
    }

    /// Put `engine` back in a usable state and clear its latch.
    /// The PKA reset discards the SRAM partitioning, so the memory map is rewritten with it.
    /// AES and HASH cycle their clock, then reset.
    /// Each reset runs through an engine handle, whose drop gates the clocks again.
    /// No operand survives any of the three resets.
    pub fn recover(&mut self, engine: Engine) {
        match engine {
            Engine::Pka => self.pka().sw_reset(),
            Engine::Hash => self.hash().reset(),
            Engine::Aes => self.aes().reset(),
        }
    }

    /// Stop any DMA in flight, so a buffer the caller is about to release is not written to.
    /// `limit` is the calling engine's poll bound.
    pub(crate) fn stop_dma(&mut self, engine: Engine, limit: u32) {
        CC_DIN.din_sw_reset().write(|w| w.set_reset(true));
        CC_DOUT.dout_sw_reset().write(|w| w.set_reset(true));
        let quiet = crate::fault::wait(engine, limit, || {
            CC_DIN.din_dma_mem_busy().read().status() == DinDmaMemBusyStatus::Idle
                && CC_DOUT.dout_dma_mem_busy().read().status() == DoutDmaMemBusyStatus::Idle
        });
        if !quiet {
            self.power_cycle();
        }
    }

    /// Drop the cell's power and bring it back, the one stop the hardware guarantees for a transfer
    /// its own reset leaves running. Every engine clock comes back gated.
    pub(crate) fn power_cycle(&mut self) {
        power_down();
        CRYPTOCELL.enable().write(|w| w.set_enable(true));
    }
}

/// Documented power-down order: clear pending interrupts, then disable.
/// The RNG interrupt latch feeds the shared latch, so it is cleared first.
fn power_down() {
    CC_RNG.rng_icr().write_value(nrf_pac::cc_rng::regs::RngIcr(0xFFFF_FFFF));
    CC_HOST_RGF
        .icr()
        .write_value(nrf_pac::cc_host_rgf::regs::Icr(0xFFFF_FFFF));
    CRYPTOCELL.enable().write(|w| w.set_enable(false));
}

impl Drop for Cc310 {
    fn drop(&mut self) {
        power_down();
        CLAIMED.store(false, Ordering::Release);
    }
}
