//! Acquisition of broadcast time from an LTE or NR cell at a known frequency: synchronisation, MIB,
//! SIB1 and the SI window of the time block, over a [`Capture`] receiver.

pub mod lte;
pub mod nr;
pub mod scan;

use alloc::vec::Vec;

use super::rrc::Sib16;
use super::{Pbch, Resampler, Searcher};
use crate::platform::bulk::bulk_vec;

/// Microseconds on the receiver's clock
pub type Micros = u64;

/// Most words of a capture, 1.024 ms at 16 MS/s
pub const CAPTURE_WORDS: usize = 16_380;
/// Fewest words of a capture, 0.5 ms at 16 MS/s
pub const CAPTURE_WORDS_MIN: usize = 8_000;
/// Fewest words of a capture that holds an LTE subframe after its lead.
/// A shorter capture holds part of a subframe or of an NR slot at 15 kHz, and a transport block is
/// combined from captures of its first part and of its second part.
pub const WHOLE_WORDS: usize = 16_224;
/// SI windows captured with the assignment of an SI message known before a cell whose captures are
/// shorter than [`WHOLE_WORDS`] is reported as [`Outcome::NeedsFullCapture`].
pub const PART_WINDOWS: u32 = 4;
/// SI windows of the time block tried before acquisition reports a decode failure
pub const TIME_WINDOWS: u32 = 8;
/// Seconds from 1900-01-01 00:00:00 to 1970-01-01 00:00:00
const UNIX_FROM_1900_S: u64 = 2_208_988_800;

/// Receiver of raw I/Q captures at 16 MS/s
pub trait Capture {
    /// Tune to `khz` with `ppb` of crystal correction and wait for the PLL to settle.
    /// Returns false when the receiver cannot tune to `khz`.
    fn tune(&mut self, khz: u32, ppb: i32) -> bool;

    /// Set the gain index and wait for the gain to settle
    fn set_gain(&mut self, index: u8);

    fn now(&mut self) -> Micros;

    /// Replace `words` with the words captured from `at`, or from now when `at` has passed.
    /// The receiver sets the word count, from [`CAPTURE_WORDS_MIN`] to [`CAPTURE_WORDS`].
    /// Returns false when the capture failed.
    fn capture_at(&mut self, at: Micros, words: &mut Vec<u32>) -> bool;
}

/// Capture from `at` into `words`, false for a failed capture and for fewer than [`CAPTURE_WORDS_MIN`] words.
/// A successful capture stores its word count in `held`.
fn capture(rx: &mut impl Capture, at: Micros, words: &mut Vec<u32>, held: &mut usize) -> bool {
    let captured = rx.capture_at(at, words) && words.len() >= CAPTURE_WORDS_MIN;
    if captured {
        *held = words.len();
    }
    captured
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum System {
    Lte,
    Nr,
}

/// Acquisition stage reported by [`Outcome::Decode`]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Mib,
    Sib1,
    /// SI message carrying the time block
    Si,
}

/// Carrier of a cell to acquire time from
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub system: System,
    /// LTE carrier centre or NR SSB centre in kHz
    pub khz: u32,
}

/// Decoded time block and the receiver time of the frame boundary it refers to
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeBlock {
    pub system: System,
    pub pci: u16,
    /// SIB16 or SIB9 `timeInfo` fields
    pub time: Sib16,
    /// Receiver time of the SFN boundary at or after the end of the SI window, which `time.utc_10ms`
    /// refers to (36.331 6.3.1, 38.331 6.3.1).
    pub boundary: Micros,
}

impl TimeBlock {
    /// Unix time of `boundary` in milliseconds, `None` for a `timeInfoUTC` before 1970.
    /// `timeInfoUTC` is UTC, and `leapSeconds` is the GPS to UTC offset, which UTC does not need.
    #[must_use]
    pub fn unix_ms(&self) -> Option<u64> {
        (self.time.utc_10ms * 10).checked_sub(UNIX_FROM_1900_S * 1000)
    }
}

/// Result of an acquisition
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Time(TimeBlock),
    /// SIB1 schedules no time block, or the time block has no `timeInfo`
    NoTimeBlock,
    /// NR SIB1 marks the SI message of SIB9 as not broadcasting
    OnRequestOnly,
    NoCell,
    /// A cell was detected and `stage` did not decode
    Decode {
        system: System,
        stage: Stage,
    },
    /// The SI message of the time block did not decode from captures shorter than [`WHOLE_WORDS`]
    NeedsFullCapture {
        system: System,
        pci: u16,
    },
}

impl Outcome {
    /// Priority rank when combining outcomes across target cells (higher wins)
    fn rank(&self) -> u8 {
        match self {
            Self::NoCell => 0,
            Self::Decode { .. } => 1,
            Self::NoTimeBlock | Self::NeedsFullCapture { .. } => 2,
            Self::OnRequestOnly => 3,
            Self::Time(_) => 4,
        }
    }
}

/// Acquisition state for a status display
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    /// Scanning band `band` of `system` for cells
    Scanning {
        system: System,
        band: u8,
    },
    /// Searching for a cell at `khz`
    Searching {
        system: System,
        khz: u32,
    },
    ReadingSib1 {
        system: System,
        pci: u16,
    },
    /// Capturing the SI windows of the time block
    WaitingForTime {
        system: System,
        pci: u16,
    },
}

/// Receiver of acquisition progress and per-capture diagnostics
pub trait Observer {
    fn progress(&mut self, _progress: Progress) {}
    fn lte(&mut self, _event: &lte::Event<'_>) {}
    fn nr(&mut self, _event: &nr::Event<'_>) {}
}

impl Observer for () {}

/// Crystal error with its standard uncertainty, both in parts per billion
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrystalError {
    pub ppb: i32,
    pub sigma_ppb: u32,
}

/// Maximum carrier frequency error of an LTE base station in ppb (Home BS limit, 3GPP TS 36.104 6.5.1)
const LTE_CARRIER_SIGMA_PPB: u32 = 250;

impl CrystalError {
    /// Compute crystal error from an LTE carrier offset `cfo_hz` at `khz` from the LO (inverse of [`Self::cfo_hz`])
    fn from_lte_carrier(cfo_hz: f32, khz: u32) -> Self {
        Self {
            ppb: libm::roundf(-cfo_hz * 1e6 / khz as f32) as i32,
            sigma_ppb: LTE_CARRIER_SIGMA_PPB,
        }
    }

    /// Carrier offset at `khz` caused by the crystal error.
    /// A fast crystal puts the LO above the carrier, so the carrier lands below it by the same fraction.
    fn cfo_hz(self, khz: u32) -> f32 {
        -(khz as f32) * self.ppb as f32 * 1e-6
    }

    /// Uncertainty of [`Self::cfo_hz`]
    fn cfo_sigma_hz(self, khz: u32) -> f32 {
        khz as f32 * self.sigma_ppb as f32 * 1e-6
    }
}

/// Working buffers of an acquisition
pub struct Acquirer {
    /// Words of the last capture
    pub words: Vec<u32>,
    /// Last capture at the LTE search rate
    pub x: Vec<super::Cplx>,
    pub resampler: Resampler,
    pub searcher: Searcher,
    pbch: Pbch,
    /// NR PSS search tables, built by the first NR search
    nr_search: Option<nr::PssSearch>,
    /// Crystal error from a current estimate, or `None` when unavailable
    pub crystal: Option<CrystalError>,
    /// Crystal error from an aged estimate or one learned at another temperature, or `None` when unavailable
    pub stale_crystal: Option<CrystalError>,
    /// Crystal error measured on the last LTE carrier with a decoded MIB, or `None` before any MIB decodes
    lte_crystal: Option<CrystalError>,
    /// Word count of the last successful capture, which a failed capture leaves in place
    capture_words: usize,
}

impl Acquirer {
    /// Claim the capture buffer, `None` when no memory is available for it
    #[must_use]
    pub fn new() -> Option<Self> {
        let words = bulk_vec::<u32>(CAPTURE_WORDS);
        if words.capacity() < CAPTURE_WORDS {
            return None;
        }
        Some(Self {
            words,
            x: Vec::with_capacity(Resampler::output_len(CAPTURE_WORDS)),
            resampler: Resampler::new(),
            searcher: Searcher::new(),
            pbch: Pbch::new(),
            nr_search: None,
            crystal: None,
            stale_crystal: None,
            lte_crystal: None,
            capture_words: 0,
        })
    }

    /// The last successful capture holds part of a subframe
    fn partial(&self) -> bool {
        (CAPTURE_WORDS_MIN..WHOLE_WORDS).contains(&self.capture_words)
    }

    /// Acquire time from the cell at `target`
    pub fn target_time(&mut self, rx: &mut impl Capture, obs: &mut dyn Observer, target: Target) -> Outcome {
        match target.system {
            System::Lte => self.lte_time(rx, obs, target.khz, lte::GAIN),
            System::Nr => self.nr_time(rx, obs, target.khz, nr::GAIN),
        }
    }

    /// Acquire time from the first cell of `targets` that broadcasts it.
    /// Without a time, returns the outcome of the cell that got furthest.
    pub fn time(&mut self, rx: &mut impl Capture, obs: &mut dyn Observer, targets: &[Target]) -> Outcome {
        let mut furthest = Outcome::NoCell;
        for &target in targets {
            let outcome = self.target_time(rx, obs, target);
            if matches!(outcome, Outcome::Time(_)) {
                return outcome;
            }
            if outcome.rank() > furthest.rank() {
                furthest = outcome;
            }
        }
        furthest
    }
}
