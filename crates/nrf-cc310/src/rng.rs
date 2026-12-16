//! CryptoCell TRNG using ring-oscillator entropy, with 192 bits per collection.
//!
//! Inverter timing jitter supplies noise across four chain lengths, with sample counts stored in
//! FICR. The shortest chain that passes the hardware health tests is fastest.
//! If those tests reject
//! a collection, the driver selects the next longer chain and retries.

use nrf_pac::cc_rng::vals::{
    AutocorrErrMask, CrngtErrMask, DmaDoneMask, EhrValidMask, TrngConfigRoscLen, VncErrMask, WatchdogMask,
};
use nrf_pac::cc_rng_sram::vals::SramReady;
use nrf_pac::{CC_HOST_RGF, CC_RNG, CC_RNG_SRAM, FICR};

use crate::ctl::Cc310;

/// Words in one entropy holding register collection
pub const EHR_WORDS: usize = 6;
/// Bytes in one collection
pub const EHR_BYTES: usize = EHR_WORDS * 4;

/// The RNG's own SRAM, which the DMA engine collects into
const RNG_SRAM_BYTES: usize = 2048;

/// Samples one DMA run can take: `RNG_DMA_SAMPLES_NUM` is eight bits wide, but 2 kB of 192-bit
/// samples fitting the SRAM behind it is the tighter bound.
pub const DMA_MAX_SAMPLES: usize = RNG_SRAM_BYTES / EHR_BYTES;

/// Poll reads allowed for a collection, about 30x the ~60 ms one takes at the shortest length
const COLLECT_LIMIT: u32 = 4_000_000;

/// Attempts to write the sample count after a reset
const CONFIG_LIMIT: u32 = 1_000;

/// Error returned when entropy cannot be collected
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RngError {
    /// A health test rejected the collection at every ring-oscillator length
    HealthTests,
    /// The engine never reported a valid collection
    Timeout,
}

/// Health test that rejected a collection
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthTest {
    /// Autocorrelation
    Autocorr,
    /// Continuous RNG test, the SP 800-90B repetition and adaptive-proportion counters
    Crngt,
    /// Von Neumann corrector
    Vnc,
}

const LENGTHS: [TrngConfigRoscLen; 4] = [
    TrngConfigRoscLen::Rosc1,
    TrngConfigRoscLen::Rosc2,
    TrngConfigRoscLen::Rosc3,
    TrngConfigRoscLen::Rosc4,
];

/// The clocked RNG engine. Dropping it stops the ring oscillator and gates the engine clock
pub struct Trng<'a> {
    _cc: &'a mut Cc310,
    /// Index into [`LENGTHS`]. Health-test failures step it up and nothing steps it down
    rosc: usize,
    /// Rejected collections per test, in [`HealthTest`] order
    rejects: [u32; 3],
    /// Whether the sample count read back as written
    configured: bool,
}

impl<'a> Trng<'a> {
    pub(crate) fn new(cc: &'a mut Cc310) -> Self {
        let mut trng = Trng {
            _cc: cc,
            rosc: 0,
            rejects: [0; 3],
            configured: false,
        };
        trng.configured = trng.configure();
        trng
    }

    #[must_use]
    pub fn configured(&self) -> bool {
        self.configured
    }

    /// Sample count FICR holds for the current ring-oscillator length
    fn sample_count(&self) -> u32 {
        let t = FICR.trng90b();
        match self.rosc {
            0 => t.rosc1().read(),
            1 => t.rosc2().read(),
            2 => t.rosc3().read(),
            _ => t.rosc4().read(),
        }
    }

    /// Reset the engine and program the current ring-oscillator length with its sample count.
    /// The enable and count are written together and retried until the count reads back, since the
    /// engine drops writes for a while after reset and an unsuccessful count write prevents
    /// collection from completing.
    fn configure(&mut self) -> bool {
        CC_RNG.rng_clk().write(|w| w.set_enable(true));
        CC_RNG.rng_sw_reset().write(|w| w.set_reset(true));
        let want = self.sample_count();
        let mut configured = false;
        for _ in 0..CONFIG_LIMIT {
            CC_RNG.rng_clk().write(|w| w.set_enable(true));
            CC_RNG.sample_cnt().write_value(want);
            if CC_RNG.sample_cnt().read() == want {
                configured = true;
                break;
            }
        }
        CC_RNG.trng_config().write(|w| w.set_rosc_len(LENGTHS[self.rosc]));
        // `RNG_IMR` resets to 0x3F (every source masked), and a masked bit does not reach `RNG_INT` in
        // the host aggregator.
        // Every source that is waited on is unmasked here except the watchdog, which is never armed.
        // No CPU interrupt follows, since `HOST_IMR` is a second mask.
        CC_RNG.rng_imr().write(|w| {
            w.set_ehr_valid_mask(EhrValidMask::IrqEnable);
            w.set_autocorr_err_mask(AutocorrErrMask::IrqEnable);
            w.set_crngt_err_mask(CrngtErrMask::IrqEnable);
            w.set_vnc_err_mask(VncErrMask::IrqEnable);
            w.set_watchdog_mask(WatchdogMask::IrqDisable);
            w.set_dma_done_mask(DmaDoneMask::IrqDisable);
        });
        self.clear_status();
        configured
    }

    /// Clear the engine status register, then the host aggregator status.
    /// `HOST_IRR`'s `RNG_INT` is asserted again from `RNG_ISR`, so the other order leaves it latched
    /// and the next wait returns at once.
    fn clear_status(&mut self) {
        CC_RNG.rng_icr().write(|w| {
            w.set_ehr_valid_clear(true);
            w.set_autocorr_err_clear(true);
            w.set_crngt_err_clear(true);
            w.set_vnc_err_clear(true);
            w.set_watchdog_clear(true);
            w.set_dma_done_clear(true);
        });
        CC_HOST_RGF.icr().write(|w| w.set_rng_clear(true));
    }

    /// Wait for `RNG_INT` in the host aggregator, then stop the source and DMA and return `RNG_ISR`.
    /// Both stop at once, because the oscillator need not keep running and an enabled DMA starts another run.
    fn wait_rng_int(&mut self, bound: u32) -> Option<nrf_pac::cc_rng::regs::RngIsr> {
        let mut fired = false;
        for _ in 0..bound {
            if CC_HOST_RGF.irr().read().rng_int() {
                fired = true;
                break;
            }
        }
        CC_RNG.noise_source().write(|w| w.set_enable(false));
        fired.then(|| CC_RNG.rng_isr().read())
    }

    /// The ring-oscillator length in use, 1 through 4
    #[must_use]
    pub fn rosc_len(&self) -> u8 {
        self.rosc as u8 + 1
    }

    /// The engine's held sample count and FICR's calibrated one, which differ when the write did
    /// not take effect.
    #[must_use]
    pub fn sample_cnt(&self) -> (u32, u32) {
        (CC_RNG.sample_cnt().read(), self.sample_count())
    }

    /// Rejections by autocorrelation, the continuous RNG test, and the von Neumann corrector
    #[must_use]
    pub fn rejects(&self) -> [u32; 3] {
        self.rejects
    }

    /// One 192-bit collection, stepping the ring oscillator longer on a health-test rejection.
    ///
    /// # Errors
    /// [`RngError::HealthTests`] when every length is rejected, [`RngError::Timeout`] on no
    /// collection.
    pub fn collect(&mut self) -> Result<[u32; EHR_WORDS], RngError> {
        loop {
            match self.collect_once() {
                Ok(words) => return Ok(words),
                Err(Some(test)) => {
                    self.rejects[test as usize] += 1;
                    if self.rosc + 1 == LENGTHS.len() {
                        return Err(RngError::HealthTests);
                    }
                    self.rosc += 1;
                    self.configured = self.configure();
                }
                Err(None) => return Err(RngError::Timeout),
            }
        }
    }

    /// One collection at the current length: `Err(Some)` names the rejecting test, `Err(None)` a
    /// timeout.
    fn collect_once(&mut self) -> Result<[u32; EHR_WORDS], Option<HealthTest>> {
        CC_RNG.noise_source().write(|w| w.set_enable(true));
        // Wait on the aggregated interrupt bit, then read `RNG_ISR` once because the engine raises both together
        let outcome = match self.wait_rng_int(COLLECT_LIMIT) {
            None => Err(None),
            Some(isr) if isr.autocorr_err_int() => Err(Some(HealthTest::Autocorr)),
            Some(isr) if isr.crngt_err_int() => Err(Some(HealthTest::Crngt)),
            Some(isr) if isr.vnc_err_int() => Err(Some(HealthTest::Vnc)),
            Some(isr) if isr.ehr_valid_int() => Ok(core::array::from_fn(|i| CC_RNG.ehr_data(i).read())),
            Some(_) => Err(None),
        };
        self.clear_status();
        outcome
    }

    /// Drive the health tests into rejecting, so the length-stepping recovery runs.
    ///
    /// A sample count far below the FICR value leaves the oscillator barely sampled, triggering
    /// genuine hardware rejections from the SP 800-90B tests rather than forced ones.
    /// Returns the length it ended on and which tests fired.
    /// A fresh handle restores a working configuration.
    #[cfg(feature = "probes")]
    pub fn probe_health_stepping(&mut self, starved: u32, attempts: u8) -> (u8, [u32; 3], bool) {
        let mut collected = false;
        for _ in 0..attempts {
            // Re-starved every attempt: a rejection steps the length, and the reconfigure that
            // follows puts the FICR count back.
            CC_RNG.sample_cnt().write_value(starved);
            collected = self.collect().is_ok();
            if self.rejects.iter().sum::<u32>() > 0 {
                break;
            }
        }
        (self.rosc_len(), self.rejects, collected)
    }

    /// Collect entropy with the ring oscillator left running between collections instead of stopping
    /// and restarting it as the driver and product specification do.
    ///
    /// Returns the number of valid collections written to `out`.
    /// A short count indicates that stopping and restarting the oscillator is required to re-arm the engine,
    /// and a full count indicates that cycling the oscillator is optional.
    #[cfg(feature = "probes")]
    pub fn probe_continuous(&mut self, out: &mut [[u32; EHR_WORDS]]) -> u8 {
        CC_RNG.noise_source().write(|w| w.set_enable(true));
        let mut got = 0u8;
        for slot in out.iter_mut() {
            let mut valid = false;
            for _ in 0..COLLECT_LIMIT {
                let isr = CC_RNG.rng_isr().read();
                if isr.autocorr_err_int() || isr.crngt_err_int() || isr.vnc_err_int() {
                    break;
                }
                if isr.ehr_valid_int() {
                    *slot = core::array::from_fn(|i| CC_RNG.ehr_data(i).read());
                    valid = true;
                    break;
                }
            }
            got += u8::from(valid);
            // Clearing EHR_VALID is what lets the next collection report, with the source left on
            self.clear_status();
            if !valid {
                break;
            }
        }
        CC_RNG.noise_source().write(|w| w.set_enable(false));
        self.clear_status();
        got
    }

    /// Fill `out` through the RNG's DMA engine.
    /// One run collects up to [`DMA_MAX_SAMPLES`] 192-bit samples into the RNG SRAM with no CPU work per sample,
    /// using one handshake and one read-out per run instead of one per 24 bytes.
    pub fn fill_dma(&mut self, out: &mut [u8]) -> Result<(), RngError> {
        self.fill_dma_with(out, false)
    }

    /// [`Trng::fill_dma`] with every ring-oscillator length in the mask, one collection per length
    #[cfg(feature = "probes")]
    pub fn probe_dma_all_lengths(&mut self, out: &mut [u8]) -> Result<(), RngError> {
        self.fill_dma_with(out, true)
    }

    fn fill_dma_with(&mut self, out: &mut [u8], all_lengths: bool) -> Result<(), RngError> {
        for run in out.chunks_mut(DMA_MAX_SAMPLES * EHR_BYTES) {
            let samples = run.len().div_ceil(EHR_BYTES);
            // The engine steps only within its mask, so a rejected single-length run steps here
            loop {
                match self.dma_run(samples, all_lengths) {
                    Ok(()) => break,
                    Err(RngError::HealthTests) if self.rosc + 1 < LENGTHS.len() => {
                        self.rosc += 1;
                        self.configured = self.configure();
                    }
                    Err(e) => return Err(e),
                }
            }
            self.read_sram(run);
        }
        Ok(())
    }

    /// One DMA run of `samples` collections into the RNG SRAM, starting at its first word
    fn dma_run(&mut self, samples: usize, all_lengths: bool) -> Result<(), RngError> {
        self.clear_status();
        CC_RNG.rng_dma_sram_addr().write(|w| w.set_rng_sram_dma_addr(0));
        CC_RNG
            .rng_dma_samples_num()
            .write(|w| w.set_rng_samples_num(samples as u8));
        // Only the length in use, since a run takes one collection per bit set.
        // The caller steps the length.
        CC_RNG.rng_dma_rosc_len().write(|w| {
            w.set_rosc1(all_lengths || self.rosc == 0);
            w.set_rosc2(all_lengths || self.rosc == 1);
            w.set_rosc3(all_lengths || self.rosc == 2);
            w.set_rosc4(all_lengths || self.rosc == 3);
        });
        // CPU cycles allowed per collection, at the maximum since the watchdog source is masked
        CC_RNG.rng_watchdog_val().write_value(u32::MAX);
        CC_RNG.rng_dma().write(|w| w.set_enable(true));

        // `ENABLE` clearing itself is the only end-of-run signal.
        // `RNG_INT` fires per collection, so waiting on it returns after the first sample and stops the run with the
        // rest missing from SRAM.
        while CC_RNG.rng_dma().read().enable() {}
        CC_RNG.noise_source().write(|w| w.set_enable(false));
        let isr = CC_RNG.rng_isr().read();
        for (i, rejected) in [isr.autocorr_err_int(), isr.crngt_err_int(), isr.vnc_err_int()]
            .into_iter()
            .enumerate()
        {
            if rejected {
                self.rejects[i] += 1;
            }
        }
        self.clear_status();
        // A run that ends with a rejection standing has exhausted the lengths it was given
        if isr.autocorr_err_int() || isr.crngt_err_int() || isr.vnc_err_int() {
            return Err(RngError::HealthTests);
        }
        Ok(())
    }

    /// Read `out` back from the RNG SRAM, which is accessible only through its own port.
    /// Each word is read once the port reports ready, since an early read returns the previous word.
    fn read_sram(&mut self, out: &mut [u8]) {
        // A byte address, and the first read returns the previously-pointed word, not the new one
        CC_RNG_SRAM.sram_addr().write(|w| w.set_sram_addr(0));
        let _ = CC_RNG_SRAM.sram_data().read();
        for chunk in out.chunks_mut(4) {
            while CC_RNG_SRAM.sram_data_ready().read().sram_ready() != SramReady::Idle {}
            let word = CC_RNG_SRAM.sram_data().read().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }

    /// Fill `out` with entropy, discarding any unused bytes from the final 24-byte collection
    pub fn fill(&mut self, out: &mut [u8]) -> Result<(), RngError> {
        for chunk in out.chunks_mut(EHR_BYTES) {
            let words = self.collect()?;
            let mut bytes = [0u8; EHR_BYTES];
            for (four, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
                *four = word.to_le_bytes();
            }
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

impl Drop for Trng<'_> {
    fn drop(&mut self) {
        CC_RNG.rng_dma().write(|w| w.set_enable(false));
        CC_RNG.noise_source().write(|w| w.set_enable(false));
        // The reset clears EHR_DATA, else the last collection is left in registers for a later
        // claimant to read.
        CC_RNG.rng_sw_reset().write(|w| w.set_reset(true));
        CC_RNG.rng_clk().write(|w| w.set_enable(false));
    }
}
