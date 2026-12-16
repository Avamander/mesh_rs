//! Noise-floor estimation and radio measurements used by listen-before-talk.
//!
//! The radio loop samples instantaneous RSSI during receive windows and updates the estimated noise floor.
//! Readings use a second handle on the radio's SPI device, as in [`crate::freqcal`], because lora-phy owns the chip but
//! does not expose these reads.
//! Portable gating and ambient CAD calibration are implemented in [`mesh_core::lbt`].

use embedded_hal_async::spi::SpiDevice;

pub use mesh_core::lbt::{
    AmbientCad, CAD_PROBE_INTERVAL_MS, CadTune, LBT_FORCE_AFTER_MS, LbtDecision, LbtGate, WindowObs,
};

/// Maintenance cadence once the floor has converged, kept coarse by the per-sample settle delay.
/// While converging, or while a transmit waits on a busy channel, the loop samples every window.
pub const SAMPLE_INTERVAL_MS: u64 = 15_000;
/// Samples averaged into one floor estimate
pub const CONVERGE_SAMPLES: u16 = 64;
/// Acceptance band above the floor: a sample farther up than this is traffic, not noise
pub const ACCEPT_ABOVE_DB: i16 = 14;
/// The floor never converges below this, and readings under it are frontend artifacts
pub const FLOOR_MIN_DBM: i16 = -120;
// The radio task owns its source concretely, so an unnameable, non-`Send` future is fine here
#[allow(async_fn_in_trait)]
pub trait RssiSource {
    /// Whether this source can read at all, with the sampling path skipped entirely when false
    const AVAILABLE: bool = true;

    /// The channel's instantaneous RSSI in dBm, read in receive mode, `None` when unsupported or when the read failed
    async fn rssi_dbm(&mut self) -> Option<i16>;
}

/// For radios with no instantaneous-RSSI read, or boards that do not sample the floor
pub struct NoRssi;

impl RssiSource for NoRssi {
    const AVAILABLE: bool = false;

    async fn rssi_dbm(&mut self) -> Option<i16> {
        None
    }
}

/// `GetRssiInst` opcode: one status byte, then the level in half-dB steps below zero
const SX126X_GET_RSSI_INST: u8 = 0x15;

/// SX126x instantaneous RSSI, valid only while the chip is in RX
pub struct Sx126xRssi<S> {
    spi: S,
}

impl<S: SpiDevice> Sx126xRssi<S> {
    #[must_use]
    pub fn new(spi: S) -> Sx126xRssi<S> {
        Sx126xRssi { spi }
    }
}

impl<S: SpiDevice> RssiSource for Sx126xRssi<S> {
    async fn rssi_dbm(&mut self) -> Option<i16> {
        let mut rx = [0u8; 3];
        self.spi.transfer(&mut rx, &[SX126X_GET_RSSI_INST, 0, 0]).await.ok()?;
        Some(-(i16::from(rx[2])) / 2)
    }
}

/// `RegRssiValue`: the current (not packet-averaged) RSSI, readable at any time in LoRa mode
const SX127X_REG_RSSI_VALUE: u8 = 0x1B;
/// dBm offset for the HF port (868/915 MHz frontend), against -164 for the LF port
const SX127X_RSSI_OFFSET_HF: i16 = -157;

/// SX127x instantaneous RSSI
pub struct Sx127xRssi<S> {
    spi: S,
}

impl<S: SpiDevice> Sx127xRssi<S> {
    #[must_use]
    pub fn new(spi: S) -> Sx127xRssi<S> {
        Sx127xRssi { spi }
    }
}

impl<S: SpiDevice> RssiSource for Sx127xRssi<S> {
    async fn rssi_dbm(&mut self) -> Option<i16> {
        let mut rx = [0u8; 2];
        self.spi
            .transfer(&mut rx, &[SX127X_REG_RSSI_VALUE & 0x7F, 0])
            .await
            .ok()?;
        Some(SX127X_RSSI_OFFSET_HF + i16::from(rx[1]))
    }
}

/// LR11xx command opcodes, two big-endian bytes.
/// A command's reply arrives in the *next* SPI transaction, prefixed by a status byte whose command-status field (bits
/// 3..1) must read `Data`.
/// A reply read while the chip is still busy fails that check and the sample is dropped, which is also how this
/// diagnostic reader survives having no BUSY pin.
const LR11XX_GET_RSSI_INST: [u8; 2] = [0x02, 0x05];
const LR11XX_CMD_STATUS_DATA: u8 = 3;

/// LR11xx instantaneous RSSI ("if no RF packet is present, the value corresponds to the RF noise"), valid while the
/// chip is in RX.
pub struct Lr11xxRssi<S> {
    spi: S,
}

impl<S: SpiDevice> Lr11xxRssi<S> {
    #[must_use]
    pub fn new(spi: S) -> Lr11xxRssi<S> {
        Lr11xxRssi { spi }
    }
}

impl<S: SpiDevice> RssiSource for Lr11xxRssi<S> {
    async fn rssi_dbm(&mut self) -> Option<i16> {
        let mut stat = [0u8; 2];
        self.spi.transfer(&mut stat, &LR11XX_GET_RSSI_INST).await.ok()?;
        let mut rx = [0u8; 2];
        self.spi.transfer(&mut rx, &[0, 0]).await.ok()?;
        ((rx[0] >> 1) & 0x7 == LR11XX_CMD_STATUS_DATA).then(|| -(i16::from(rx[1])) / 2)
    }
}

/// The floor estimator: a converging average of quiet samples, plus the since-boot range the UI charts.
/// A sample counts only while it reads below the floor plus [`ACCEPT_ABOVE_DB`], so passing traffic cannot raise the
/// estimate.
/// The attempt timestamp is separate, so a source that reads nothing still waits out the interval rather than retrying
/// every loop pass.
pub struct NoiseFloor {
    last_attempt_ms: Option<u64>,
    /// The converged estimate, `None` until the first average completes
    floor: Option<i16>,
    sum: i32,
    accepted: u16,
    range: Option<(i16, i16)>,
}

impl NoiseFloor {
    #[must_use]
    pub fn new() -> NoiseFloor {
        NoiseFloor {
            last_attempt_ms: None,
            floor: None,
            sum: 0,
            accepted: 0,
            range: None,
        }
    }

    #[must_use]
    pub fn floor_dbm(&self) -> Option<i16> {
        self.floor
    }

    /// Whether to sample at this window: always while converging or while a transmit waits on the channel
    /// (`want_fresh`), else at the maintenance cadence.
    #[must_use]
    pub fn due(&self, now_ms: u64, want_fresh: bool) -> bool {
        if self.floor.is_none() || want_fresh {
            return true;
        }
        self.last_attempt_ms
            .is_none_or(|last| now_ms.saturating_sub(last) >= SAMPLE_INTERVAL_MS)
    }

    /// Stamp an attempt, successful or not
    pub fn stamp(&mut self, now_ms: u64) {
        self.last_attempt_ms = Some(now_ms);
    }

    /// Fold in one sample, returning `(latest, min, max)` with the since-boot range updated
    pub fn record(&mut self, dbm: i16) -> (i16, i16, i16) {
        let (min, max) = match self.range {
            Some((min, max)) => (min.min(dbm), max.max(dbm)),
            None => (dbm, dbm),
        };
        self.range = Some((min, max));

        let quiet = match self.floor {
            Some(floor) => dbm < floor + ACCEPT_ABOVE_DB,
            None => true,
        };
        if quiet {
            self.sum += i32::from(dbm);
            self.accepted += 1;
            if self.accepted >= CONVERGE_SAMPLES {
                let avg = (self.sum / i32::from(self.accepted)) as i16;
                self.floor = Some(avg.max(FLOOR_MIN_DBM));
                self.sum = 0;
                self.accepted = 0;
            }
        }
        (dbm, min, max)
    }

    /// Start a fresh average against the current floor (a threshold change, a retune)
    pub fn recalibrate(&mut self) {
        self.sum = 0;
        self.accepted = 0;
    }

    /// Forget the floor and re-converge from scratch, after a frontend reset when the old estimate is not valid as the
    /// acceptance reference.
    pub fn reset(&mut self) {
        self.floor = None;
        self.recalibrate();
    }
}

impl Default for NoiseFloor {
    fn default() -> NoiseFloor {
        NoiseFloor::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn converged(at_dbm: i16) -> NoiseFloor {
        let mut nf = NoiseFloor::new();
        for _ in 0..CONVERGE_SAMPLES {
            nf.record(at_dbm);
        }
        assert_eq!(nf.floor_dbm(), Some(at_dbm.max(FLOOR_MIN_DBM)));
        nf
    }

    /// The interval is timed from the attempt, not the sample, so a failing source waits it out
    #[test]
    fn cadence_from_attempt() {
        let mut nf = converged(-110);
        assert!(nf.due(0, false), "no attempt yet");
        nf.stamp(0);
        assert!(!nf.due(SAMPLE_INTERVAL_MS - 1, false));
        assert!(nf.due(SAMPLE_INTERVAL_MS, false));
        nf.stamp(SAMPLE_INTERVAL_MS);
        assert!(
            !nf.due(SAMPLE_INTERVAL_MS + 1, false),
            "a failed read waits the interval"
        );
    }

    /// While converging or while a transmit waits, every window samples
    #[test]
    fn sample_every_window() {
        let mut nf = NoiseFloor::new();
        nf.stamp(0);
        assert!(nf.due(1, false), "unconverged ignores the cadence");
        let mut nf = converged(-110);
        nf.stamp(0);
        assert!(nf.due(1, true), "a waiting transmit ignores it too");
    }

    /// The since-boot range tracks both extremes across samples, seeded from the first
    #[test]
    fn range_tracks_extremes() {
        let mut nf = NoiseFloor::new();
        assert_eq!(nf.record(-110), (-110, -110, -110));
        assert_eq!(nf.record(-95), (-95, -110, -95));
        assert_eq!(nf.record(-121), (-121, -121, -95));
        assert_eq!(nf.record(-100), (-100, -121, -95));
    }

    /// Before a floor exists every sample counts, and the first batch's clamped average sets it
    #[test]
    fn first_floor_clamped() {
        assert_eq!(converged(-105).floor_dbm(), Some(-105));
        assert_eq!(converged(-140).floor_dbm(), Some(FLOOR_MIN_DBM));
    }

    /// Once converged, traffic above the acceptance band enters the range but not the floor average
    #[test]
    fn traffic_excluded() {
        let mut nf = converged(-110);
        for _ in 0..CONVERGE_SAMPLES {
            nf.record(-60);
        }
        assert_eq!(nf.floor_dbm(), Some(-110), "loud samples were all rejected");
        for _ in 0..CONVERGE_SAMPLES {
            nf.record(-108);
        }
        assert_eq!(nf.floor_dbm(), Some(-108), "quiet samples re-converge");
    }

    /// `reset` clears the floor as the acceptance reference, so a stuck low estimate can recover
    #[test]
    fn reset_reconverges() {
        let mut nf = converged(-120);
        nf.record(-100);
        assert_eq!(nf.floor_dbm(), Some(-120), "a -100 sample is rejected while stuck");
        nf.reset();
        assert_eq!(nf.floor_dbm(), None);
        for _ in 0..CONVERGE_SAMPLES {
            nf.record(-100);
        }
        assert_eq!(nf.floor_dbm(), Some(-100), "accept-all convergence recovered");
    }
}
