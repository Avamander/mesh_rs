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
use portable_atomic::{AtomicBool, AtomicU32, Ordering};

use crate::noise::CadTune;
use crate::radiodiag::{ChipRegs, ChipStatus};

/// Rolling duty-cycle airtime
static AIRTIME_USED: AtomicU32 = AtomicU32::new(0);
/// The duty-cycle allowance per minute, `0` until published and read through [`airtime_reading`]
static AIRTIME_BUDGET: AtomicU32 = AtomicU32::new(0);

/// Publishes airtime stats, `None` withdrawing the reading where no allowance is configured
pub fn set_airtime(used_ms: u32, budget_ms: Option<NonZeroU32>) {
    AIRTIME_USED.store(used_ms, Ordering::Relaxed);
    AIRTIME_BUDGET.store(budget_ms.map_or(0, NonZeroU32::get), Ordering::Relaxed);
}

/// Airtime as (used ms, allowance ms per minute), `None` while no allowance is published
#[must_use]
pub fn airtime_reading() -> Option<(u32, NonZeroU32)> {
    NonZeroU32::new(AIRTIME_BUDGET.load(Ordering::Relaxed))
        .map(|budget_ms| (AIRTIME_USED.load(Ordering::Relaxed), budget_ms))
}

/// Noise floor stats
static NOISE_LATEST: AtomicU32 = AtomicU32::new(0);
static NOISE_RANGE: AtomicU32 = AtomicU32::new(0);
/// Noise seq num
static NOISE_SEQ: AtomicU32 = AtomicU32::new(0);
const NOISE_VALID: u32 = 1 << 16;

/// Publishes noise floor sample
pub fn set_noise_floor(latest: i16, min: i16, max: i16) {
    NOISE_RANGE.store((u32::from(min as u16) << 16) | u32::from(max as u16), Ordering::Relaxed);
    NOISE_LATEST.store(NOISE_VALID | u32::from(latest as u16), Ordering::Relaxed);
    NOISE_SEQ.fetch_add(1, Ordering::Relaxed);
}

/// Noise floor reading
#[must_use]
pub fn noise_floor_reading() -> Option<(i16, i16, i16, u32)> {
    let latest = NOISE_LATEST.load(Ordering::Relaxed);
    (latest & NOISE_VALID != 0).then(|| {
        let range = NOISE_RANGE.load(Ordering::Relaxed);
        (
            (latest & 0xFFFF) as u16 as i16,
            (range >> 16) as u16 as i16,
            (range & 0xFFFF) as u16 as i16,
            NOISE_SEQ.load(Ordering::Relaxed),
        )
    })
}

/// Last measured frequency error in Hz and its sequence number, `None` until the first measurement
static FREQ_ERROR: Mutex<CriticalSectionRawMutex, Cell<Option<(i32, u32)>>> = Mutex::new(Cell::new(None));

/// Publishes a measured frequency error in Hz
pub fn set_freq_error(hz: i32) {
    FREQ_ERROR.lock(|cell| {
        let seq = cell.get().map_or(1, |(_, seq)| seq.wrapping_add(1));
        cell.set(Some((hz, seq)));
    });
}

/// Last frequency error as (Hz, sequence number), `None` before the first measurement
#[must_use]
pub fn freq_error_reading() -> Option<(i32, u32)> {
    FREQ_ERROR.lock(Cell::get)
}

/// Last ambient-CAD step's direction, and a sequence so a reader reacts once per step.
/// Sequence 0 means the detPeak offset has not moved this boot.
static CAD_TUNE_UP: AtomicBool = AtomicBool::new(false);
static CAD_TUNE_SEQ: AtomicU32 = AtomicU32::new(0);

/// Publishes one CAD detPeak step
pub fn set_cad_tune(tune: CadTune) {
    CAD_TUNE_UP.store(tune == CadTune::Desensitized, Ordering::Relaxed);
    CAD_TUNE_SEQ.fetch_add(1, Ordering::Relaxed);
}

/// Last CAD step as (raised, seq)
#[must_use]
pub fn cad_tune_reading() -> Option<(bool, u32)> {
    let seq = CAD_TUNE_SEQ.load(Ordering::Relaxed);
    (seq != 0).then(|| (CAD_TUNE_UP.load(Ordering::Relaxed), seq))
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
