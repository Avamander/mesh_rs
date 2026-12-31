//! Carrier-frequency self-calibration for plain-crystal boards.
//! Nodes measure carrier offset against received traffic and retune locally.
//! Opt-in by providing an `Sx1276Fei`, while TCXO boards use `NoFreqError` to anchor the mesh.

use embedded_hal_async::spi::SpiDevice;

/// Samples kept for the median, kept small because each one takes a received packet
const SAMPLES: usize = 8;
/// A correction is only computed once the ring is full, so one packet never moves the carrier
const MIN_SAMPLES: usize = SAMPLES;
/// Minimum gap between samples, so one frequent sender cannot dominate the median
const SAMPLE_INTERVAL_MS: u64 = 30_000;
/// Largest single retune, so convergence is slow and a mis-measured burst moves the node little
const MAX_STEP_HZ: i32 = 1_000;
/// Largest error attributed to the local crystal, since a larger offset has another cause
const MAX_CORRECTION_PPM: i64 = 30;

/// Convert the SX1276's 20-bit two's-complement `LoRaFeiValue` (registers 0x28..0x2A) to Hz.
///
/// `FErrHz = LoRaFeiValue * 2^24 / F_XOSC * BW_kHz / 500`, with `F_XOSC` = 32 MHz.
#[must_use]
pub fn fei_to_hz(raw: u32, bw_hz: u32) -> i32 {
    // Sign-extend the 20-bit field before scaling
    let value = i64::from(raw & 0x000F_FFFF) - if raw & 0x0008_0000 != 0 { 1 << 20 } else { 0 };
    // 2^24 / 32e6 / 500 folds into one divisor, and bw is in Hz here rather than kHz
    let hz = value * (1 << 24) * i64::from(bw_hz) / 16_000_000_000_000;
    hz as i32
}

// The radio task owns its source concretely, so an unnameable, non-`Send` future is fine here
#[allow(async_fn_in_trait)]
pub trait FreqErrorSource {
    /// Carrier of the last packet minus the local centre in Hz, or `None` if the read failed
    async fn freq_error_hz(&mut self, bw_hz: u32) -> Option<i32>;

    /// Whether the measurement may move the local carrier (`false` for display-only measurements)
    fn calibrates(&self) -> bool {
        true
    }
}

/// A frequency-error source that does not alter the carrier, for TCXO boards where the measured
/// offset reflects the sender's error rather than the local one.
pub struct MeasureOnly<FE>(pub FE);

impl<FE: FreqErrorSource> FreqErrorSource for MeasureOnly<FE> {
    fn freq_error_hz(&mut self, bw_hz: u32) -> impl Future<Output = Option<i32>> {
        self.0.freq_error_hz(bw_hz)
    }

    fn calibrates(&self) -> bool {
        false
    }
}

/// For radios with no frequency-error report, or whose reference is stable enough not to need one
pub struct NoFreqError;

impl FreqErrorSource for NoFreqError {
    async fn freq_error_hz(&mut self, _bw_hz: u32) -> Option<i32> {
        None
    }
}

/// SX1276 frequency-error indicator, read via a separate SPI handle.
/// Must serialize with the lora-phy driver and only reads between receive windows.
pub struct Sx1276Fei<S> {
    spi: S,
}

/// `RegFeiMsb`, where the three error registers read as one auto-incrementing burst
const REG_FEI_MSB: u8 = 0x28;

impl<S: SpiDevice> Sx1276Fei<S> {
    #[must_use]
    pub fn new(spi: S) -> Sx1276Fei<S> {
        Sx1276Fei { spi }
    }
}

impl<S: SpiDevice> FreqErrorSource for Sx1276Fei<S> {
    async fn freq_error_hz(&mut self, bw_hz: u32) -> Option<i32> {
        let mut rx = [0u8; 4];
        // A read clears the register's high bit, and the chip streams 0x28..0x2A back after it
        self.spi.transfer(&mut rx, &[REG_FEI_MSB & 0x7F, 0, 0, 0]).await.ok()?;
        let raw = (u32::from(rx[1]) << 16) | (u32::from(rx[2]) << 8) | u32::from(rx[3]);
        // The chip reports the local centre minus the received carrier (DS section 4.1.6)
        Some(-fei_to_hz(raw, bw_hz))
    }
}

/// Convert the SX126x's 20-bit two's-complement frequency-error field to Hz.
///
/// Each LSB is worth `1.55 Hz * BW_kHz / 1600`, which folds to `raw * 31 * BW_Hz / 32_000_000`.
#[must_use]
pub fn sx126x_fei_to_hz(raw: u32, bw_hz: u32) -> i32 {
    // Sign-extend the 20-bit field before scaling
    let value = i64::from(raw & 0x000F_FFFF) - if raw & 0x0008_0000 != 0 { 1 << 20 } else { 0 };
    (value * 31 * i64::from(bw_hz) / 32_000_000) as i32
}

/// SX126x frequency-error indicator (register 0x076B), read via a separate SPI handle between receive windows.
/// The datasheet does not specify the sign, so the value must not move the carrier.
pub struct Sx126xFei<S> {
    spi: S,
}

/// `ReadRegister` opcode: 16-bit address, one status byte, then data
const SX126X_READ_REGISTER: u8 = 0x1D;
/// The frequency-error field's register address, big-endian bytes
const SX126X_REG_FREQ_ERROR: u16 = 0x076B;

impl<S: SpiDevice> Sx126xFei<S> {
    #[must_use]
    pub fn new(spi: S) -> Sx126xFei<S> {
        Sx126xFei { spi }
    }
}

impl<S: SpiDevice> FreqErrorSource for Sx126xFei<S> {
    async fn freq_error_hz(&mut self, bw_hz: u32) -> Option<i32> {
        let mut rx = [0u8; 7];
        let tx = [
            SX126X_READ_REGISTER,
            (SX126X_REG_FREQ_ERROR >> 8) as u8,
            (SX126X_REG_FREQ_ERROR & 0xFF) as u8,
            0, // status byte the chip clocks out before data
            0,
            0,
            0,
        ];
        self.spi.transfer(&mut rx, &tx).await.ok()?;
        let raw = (u32::from(rx[4]) << 16) | (u32::from(rx[5]) << 8) | u32::from(rx[6]);
        Some(sx126x_fei_to_hz(raw, bw_hz))
    }
}

/// Tracks carrier error and yields a corrected centre.
/// Takes the median of the samples and clamps the total correction, so bad measurements cannot move the carrier
/// off-band.
pub struct FreqCal {
    /// The configured centre, which corrections are relative to rather than compounded onto
    base_hz: u32,
    bw_hz: u32,
    applied_hz: i32,
    samples: [i32; SAMPLES],
    filled: usize,
    last_sample_ms: Option<u64>,
}

impl FreqCal {
    #[must_use]
    pub fn new(base_hz: u32, bw_hz: u32) -> FreqCal {
        FreqCal {
            base_hz,
            bw_hz,
            applied_hz: 0,
            samples: [0; SAMPLES],
            filled: 0,
            last_sample_ms: None,
        }
    }

    /// A calibration starting from a previous run's offset, clamped so a record written by a wider
    /// build cannot push it past this build's bound.
    /// The ring starts empty, since only the offset is stored and not the samples behind it.
    #[must_use]
    pub fn restored(base_hz: u32, bw_hz: u32, applied_hz: i32) -> FreqCal {
        let mut cal = FreqCal::new(base_hz, bw_hz);
        let clamp = cal.clamp_hz();
        cal.applied_hz = applied_hz.clamp(-clamp, clamp);
        cal
    }

    /// The centre corrections are relative to, which identifies whether a stored offset belongs to
    /// this carrier.
    #[must_use]
    pub fn base_hz(&self) -> u32 {
        self.base_hz
    }

    /// The offset in force, which a settled node stores
    #[must_use]
    pub fn applied_hz(&self) -> i32 {
        self.applied_hz
    }

    #[must_use]
    pub fn freq_hz(&self) -> u32 {
        self.base_hz.saturating_add_signed(self.applied_hz)
    }

    /// Maximum allowed move: the largest plausible crystal error.
    /// Deliberately exceeds the modem's capture window to allow recovering full link margin.
    fn clamp_hz(&self) -> i32 {
        (i64::from(self.base_hz) * MAX_CORRECTION_PPM / 1_000_000) as i32
    }

    /// A correction is worth making only once the error degrades sensitivity: 5% of bandwidth
    fn hysteresis_hz(&self) -> i32 {
        (self.bw_hz / 20) as i32
    }

    /// Records a packet's measured error.
    /// Drops samples closer than `SAMPLE_INTERVAL_MS`, so one frequent sender cannot fill the ring.
    pub fn push(&mut self, err_hz: i32, now_ms: u64) -> bool {
        // A full ring waits for `take_correction`, and the radio loop drains after each push
        if self.filled == SAMPLES {
            return false;
        }
        if let Some(last) = self.last_sample_ms
            && now_ms.saturating_sub(last) < SAMPLE_INTERVAL_MS
        {
            return false;
        }
        self.last_sample_ms = Some(now_ms);
        self.samples[self.filled] = err_hz;
        self.filled += 1;
        true
    }

    /// Adopts an offset found by the acquisition sweep and clears the sample ring
    #[cfg(feature = "freq-sweep")]
    pub fn adopt_offset(&mut self, offset_hz: i32) {
        let clamp = self.clamp_hz();
        self.applied_hz = offset_hz.clamp(-clamp, clamp);
        self.filled = 0;
    }

    /// Returns a new centre once a full ring shows an error past the hysteresis.
    /// The step is bounded, so the centre moves in several corrections.
    pub fn take_correction(&mut self) -> Option<u32> {
        if self.filled < MIN_SAMPLES {
            return None;
        }
        let median = median(&mut self.samples);
        self.filled = 0;
        if median.abs() < self.hysteresis_hz() {
            return None;
        }
        let step = median.clamp(-MAX_STEP_HZ, MAX_STEP_HZ);
        let clamp = self.clamp_hz();
        let applied = (self.applied_hz + step).clamp(-clamp, clamp);
        if applied == self.applied_hz {
            return None; // already at the correction bound
        }
        self.applied_hz = applied;
        Some(self.freq_hz())
    }
}

/// Median of the sample ring, sorted in place since the ring is refilled after every correction
fn median(samples: &mut [i32; SAMPLES]) -> i32 {
    mesh_core::sort::by_key_asc(samples.as_mut_slice(), |s| *s);
    samples[SAMPLES / 2]
}

/// Acquisition sweep: steps the centre to find packets when starting outside the capture window.
/// Experimental and off by default, as sweeping leaves long periods with no reception.
#[cfg(feature = "freq-sweep")]
#[derive(Default)]
pub struct Sweep {
    step: usize,
}

#[cfg(feature = "freq-sweep")]
impl Sweep {
    /// Time without a reception that triggers a sweep step, longer than typical advert intervals
    pub const NO_RX_MS: u64 = 600_000;

    /// Next centre offset, alternating outwards in quarter-bandwidth steps and wrapping at the end
    pub fn next_offset(&mut self, bw_hz: u32) -> i32 {
        let quarter = (bw_hz / 4) as i32;
        let offsets = [0, quarter, -quarter, 2 * quarter, -2 * quarter];
        let offset = offsets[self.step % offsets.len()];
        self.step += 1;
        offset
    }
}

#[cfg(test)]
mod tests;
