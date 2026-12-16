//! AES-128-ECB using the AES engine.
//!
//! ECB has no chaining, so the engine is configured once and the entire buffer is streamed in one
//! DMA transfer. DMA can access only SRAM, which an in-place `&mut [u8]` always satisfies.
//! CPU
//! writes through `DIN_BUFFER` measured slower at every tested size, including one block.

use core::sync::atomic::{Ordering, compiler_fence};

use nrf_pac::cc_aes::vals::{DecKey0, ModeKey0, NkKey0};
use nrf_pac::cc_ctl::vals::{CryptoBusyStatus, Mode};
use nrf_pac::{CC_AES, CC_CTL, CC_DIN, CC_DOUT, CC_HOST_RGF, CC_MISC};

use crate::ctl::Cc310;
use crate::fault::Engine;

/// Bytes in one AES block
pub const BLOCK: usize = 16;

/// Poll reads allowed for the engine or a transfer, well above the longest measured wait of 30
const POLL_LIMIT: u32 = 20_000;

/// Cipher direction
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Encrypt,
    Decrypt,
}

/// The most bytes one DMA transaction takes, checked because the size field truncates silently
const MAX_TRANSFER: usize = u16::MAX as usize;

/// Error returned when an AES transform does not run
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AesError {
    /// The length is not a positive multiple of the block size, or is past what one DMA takes
    BadLength,
    /// The engine never went idle, or the transfer never completed
    Timeout,
}

/// The clocked AES engine. Dropping it gates the engine and DMA clocks again
pub struct Aes<'a> {
    cc: &'a mut Cc310,
}

impl<'a> Aes<'a> {
    pub(crate) fn new(cc: &'a mut Cc310) -> Self {
        CC_MISC.aes_clk().write(|w| w.set_enable(true));
        CC_MISC.dma_clk().write(|w| w.set_enable(true));
        // The clock status is the first register that can fail to report ready, and a transfer
        // needs both clocks.
        spin(|| {
            let s = CC_MISC.clk_status().read();
            s.aes_clk() && s.dma_clk()
        });
        Aes { cc }
    }

    /// AES-128-ECB over `data` in place, which must be a positive multiple of [`BLOCK`].
    ///
    /// # Errors
    /// [`AesError::BadLength`] on a bad length, [`AesError::Timeout`] if the engine never goes idle
    /// or the transfer never completes.
    pub fn ecb(&mut self, key: &[u8; BLOCK], data: &mut [u8], dir: Direction) -> Result<(), AesError> {
        self.configure(key, dir)?;
        self.transfer(data)
    }

    /// ECB with the key word order and the IV chosen: `ascending` false writes the key words the
    /// other way round, and `iv` fills all four IV words instead of zeroing them.
    ///
    /// # Errors
    /// Same as [`Aes::ecb`].
    #[cfg(feature = "probes")]
    pub fn ecb_probe(
        &mut self,
        key: &[u8; BLOCK],
        data: &mut [u8],
        dir: Direction,
        ascending: bool,
        iv: u32,
    ) -> Result<(), AesError> {
        self.configure_with(key, dir, ascending, Some(iv))?;
        self.transfer(data)
    }

    /// Claim the engine and program the key, mode and data path
    fn configure(&mut self, key: &[u8; BLOCK], dir: Direction) -> Result<(), AesError> {
        self.configure_with(key, dir, true, None)
    }

    fn configure_with(
        &mut self,
        key: &[u8; BLOCK],
        dir: Direction,
        ascending: bool,
        iv: Option<u32>,
    ) -> Result<(), AesError> {
        if !spin(|| CC_CTL.crypto_busy().read().status() == CryptoBusyStatus::Idle) {
            return Err(AesError::Timeout);
        }
        CC_CTL.crypto_ctl().write(|w| w.set_mode(Mode::AesActive));
        CC_AES.aes_control().write(|w| {
            w.set_dec_key0(match dir {
                Direction::Encrypt => DecKey0::Encrypt,
                Direction::Decrypt => DecKey0::Decrypt,
            });
            w.set_mode_key0(ModeKey0::Ecb);
            w.set_nk_key0(NkKey0::_128bits);
        });
        // The key words go in ascending order or the engine takes the wrong key
        let key_words = key.as_chunks::<4>().0;
        let words = key_words.len();
        for (i, word) in key_words.iter().enumerate() {
            let w = u32::from_le_bytes(*word);
            CC_AES
                .aes_key_0(if ascending { i } else { words - 1 - i })
                .write_value(w);
        }
        // ECB ignores the IV, so nothing but the probe writes it
        if let Some(iv) = iv {
            for i in 0..4 {
                CC_AES.aes_iv_0(i).write_value(iv);
            }
        }
        Ok(())
    }

    /// Stream `data` through the configured engine and back over itself
    fn transfer(&mut self, data: &mut [u8]) -> Result<(), AesError> {
        if data.is_empty() || !data.len().is_multiple_of(BLOCK) || data.len() > MAX_TRANSFER {
            return Err(AesError::BadLength);
        }
        let addr = data.as_mut_ptr() as u32;
        let len = data.len() as u32;
        // A transfer that finished after its timeout leaves the completion bit latched
        CC_HOST_RGF.icr().write(|w| w.set_dout_to_mem_clear(true));
        // Plain memory around the engine's trigger and completion, so the stores the engine reads and the
        // loads of what the engine wrote must not cross the fences.
        compiler_fence(Ordering::SeqCst);
        // Configure the destination first, because writing the source size starts the operation
        CC_DOUT.dst_mem_addr().write_value(addr);
        CC_DOUT.dst_mem_size().write(|w| w.set_size(len));
        CC_DIN.src_mem_addr().write_value(addr);
        CC_DIN.src_mem_size().write(|w| w.set_size(len));
        let done = spin(|| CC_HOST_RGF.irr().read().dout_to_mem_int());
        compiler_fence(Ordering::SeqCst);
        if !done {
            // The borrow on `data` ends here, so the transfer over it is stopped first
            self.cc.stop_dma(Engine::Aes, POLL_LIMIT);
            return Err(AesError::Timeout);
        }
        CC_HOST_RGF.icr().write(|w| w.set_dout_to_mem_clear(true));
        Ok(())
    }

    /// Start a transfer over `data` and stop it immediately: whether both DMA busy flags read
    /// `Idle` afterwards, and whether the transfer had not already completed.
    #[cfg(feature = "probes")]
    pub fn abort_probe(&mut self, key: &[u8; BLOCK], data: &mut [u8]) -> (bool, bool) {
        use nrf_pac::cc_din::vals::DinDmaMemBusyStatus;
        use nrf_pac::cc_dout::vals::DoutDmaMemBusyStatus;

        if self.configure(key, Direction::Encrypt).is_err() {
            return (false, false);
        }
        let addr = data.as_mut_ptr() as u32;
        let len = data.len() as u32;
        CC_HOST_RGF.icr().write(|w| w.set_dout_to_mem_clear(true));
        compiler_fence(Ordering::SeqCst);
        CC_DOUT.dst_mem_addr().write_value(addr);
        CC_DOUT.dst_mem_size().write(|w| w.set_size(len));
        CC_DIN.src_mem_addr().write_value(addr);
        CC_DIN.src_mem_size().write(|w| w.set_size(len));
        self.cc.stop_dma(Engine::Aes, POLL_LIMIT);
        compiler_fence(Ordering::SeqCst);
        let idle = CC_DIN.din_dma_mem_busy().read().status() == DinDmaMemBusyStatus::Idle
            && CC_DOUT.dout_dma_mem_busy().read().status() == DoutDmaMemBusyStatus::Idle;
        let unfinished = !CC_HOST_RGF.irr().read().dout_to_mem_int();
        CC_HOST_RGF.icr().write(|w| w.set_dout_to_mem_clear(true));
        (idle, unfinished)
    }

    /// Reset the engine and clear its latch: cycle the clock to unwedge it, then its own reset while
    /// clocked. Dropping the handle gates the clocks and returns the flow to bypass.
    pub(crate) fn reset(&mut self) {
        CC_MISC.aes_clk().write(|w| w.set_enable(false));
        CC_MISC.aes_clk().write(|w| w.set_enable(true));
        CC_AES.aes_sw_reset().write(|w| w.set_reset(true));
        crate::fault::clear(Engine::Aes);
    }
}

impl Drop for Aes<'_> {
    fn drop(&mut self) {
        CC_CTL.crypto_ctl().write(|w| w.set_mode(Mode::Bypass));
        CC_MISC.dma_clk().write(|w| w.set_enable(false));
        CC_MISC.aes_clk().write(|w| w.set_enable(false));
    }
}

/// Fault latch checked to determine whether the engine requires a reset
pub fn timed_out() -> bool {
    crate::fault::timed_out(Engine::Aes)
}

/// Poll `ready` to a bound, latching the timeout if it never comes
fn spin(ready: impl Fn() -> bool) -> bool {
    crate::fault::wait(Engine::Aes, POLL_LIMIT, ready)
}
