//! Radio telemetry for status panels: airtime, noise floor, frequency error, CAD calibration steps,
//! and chip self-diagnostics.
//!
//! The radio loop publishes only readings requested by its hooks.
//! Each reading is `None` until its
//! first publication.

use core::cell::Cell;
use core::num::NonZeroU32;

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use portable_atomic::{AtomicU32, Ordering};

use crate::noise::CadTune;
use crate::radiodiag::{ChipRegs, ChipStatus};

/// Last published value with a sequence number that changes on each publication, `None` before the first
struct Latest<T>(Mutex<CriticalSectionRawMutex, Cell<Option<(T, u32)>>>);

impl<T: Copy> Latest<T> {
    const fn new() -> Latest<T> {
        Latest(Mutex::new(Cell::new(None)))
    }

    fn publish(&self, value: T) {
        self.0.lock(|cell| {
            let seq = cell.get().map_or(0, |(_, seq)| seq.wrapping_add(1));
            cell.set(Some((value, seq)));
        });
    }

    fn read(&self) -> Option<(T, u32)> {
        self.0.lock(Cell::get)
    }
}

/// Rolling duty-cycle airtime in ms and its allowance in ms per minute, `None` while no allowance is published
static AIRTIME: Mutex<CriticalSectionRawMutex, Cell<Option<(u32, NonZeroU32)>>> = Mutex::new(Cell::new(None));

/// Publishes airtime stats, `None` withdrawing the reading where no allowance is configured
pub fn set_airtime(used_ms: u32, budget_ms: Option<NonZeroU32>) {
    AIRTIME.lock(|cell| cell.set(budget_ms.map(|budget_ms| (used_ms, budget_ms))));
}

/// Airtime as (used ms, allowance ms per minute), `None` while no allowance is published
#[must_use]
pub fn airtime_reading() -> Option<(u32, NonZeroU32)> {
    AIRTIME.lock(Cell::get)
}

/// Noise floor as (latest, min, max) in dBm
static NOISE_FLOOR: Latest<(i16, i16, i16)> = Latest::new();

/// Publishes noise floor sample
pub fn set_noise_floor(latest: i16, min: i16, max: i16) {
    NOISE_FLOOR.publish((latest, min, max));
}

/// Noise floor as (latest, min, max, sequence number) in dBm, `None` before the first sample
#[must_use]
pub fn noise_floor_reading() -> Option<(i16, i16, i16, u32)> {
    NOISE_FLOOR
        .read()
        .map(|((latest, min, max), seq)| (latest, min, max, seq))
}

/// Last measured frequency error in Hz
static FREQ_ERROR: Latest<i32> = Latest::new();

/// Publishes a measured frequency error in Hz
pub fn set_freq_error(hz: i32) {
    FREQ_ERROR.publish(hz);
}

/// Last frequency error as (Hz, sequence number), `None` before the first measurement
#[must_use]
pub fn freq_error_reading() -> Option<(i32, u32)> {
    FREQ_ERROR.read()
}

/// Whether the last ambient-CAD step raised the detPeak offset
static CAD_TUNE_UP: Latest<bool> = Latest::new();

/// Publishes one CAD detPeak step
pub fn set_cad_tune(tune: CadTune) {
    CAD_TUNE_UP.publish(tune == CadTune::Desensitized);
}

/// Last CAD step as (raised, sequence number), `None` before the first step
#[must_use]
pub fn cad_tune_reading() -> Option<(bool, u32)> {
    CAD_TUNE_UP.read()
}

static RADIO_STATUS: Mutex<CriticalSectionRawMutex, Cell<Option<ChipStatus>>> = Mutex::new(Cell::new(None));
static RADIO_REGS: Mutex<CriticalSectionRawMutex, Cell<Option<ChipRegs>>> = Mutex::new(Cell::new(None));
static RADIO_DIAG_SEQ: AtomicU32 = AtomicU32::new(0);

/// Publishes fast-bucket chip status
pub fn set_radio_status(status: ChipStatus) {
    RADIO_STATUS.lock(|c| c.set(Some(status)));
    RADIO_DIAG_SEQ.fetch_add(1, Ordering::Relaxed);
}

/// Publishes slow-bucket chip registers
pub fn set_radio_regs(regs: ChipRegs) {
    RADIO_REGS.lock(|c| c.set(Some(regs)));
    RADIO_DIAG_SEQ.fetch_add(1, Ordering::Relaxed);
}

/// Last chip status reading
#[must_use]
pub fn radio_status_reading() -> Option<ChipStatus> {
    RADIO_STATUS.lock(Cell::get)
}

/// Last chip registers reading
#[must_use]
pub fn radio_regs_reading() -> Option<ChipRegs> {
    RADIO_REGS.lock(Cell::get)
}

/// Diagnostics seq num
#[must_use]
pub fn radio_diag_seq() -> u32 {
    RADIO_DIAG_SEQ.load(Ordering::Relaxed)
}
