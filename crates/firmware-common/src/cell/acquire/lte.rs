//! LTE acquisition: PSS and SSS search, MIB, SIB1 combined over its redundancy versions, and SI
//! messages in their windows (36.331 5.2.3).

use alloc::vec::Vec;

use super::super::dl::{ALL_SYMBOLS, CellConfig, Dci, DciFormat, Downlink, SI_RNTI};
use super::super::rrc::{Sib1, SystemInfo, parse_sib1, parse_system_information};
use super::super::{CellHit, Mib, Resampler, SEARCH_RATE_HZ, cp_timing};
use super::{
    Acquirer, CAPTURE_WORDS, Capture, CrystalError, Micros, Observer, Outcome, PART_WINDOWS, Progress, Stage, System,
    TIME_WINDOWS, TimeBlock, WHOLE_WORDS, capture,
};
use crate::platform::bulk::bulk_vec;

/// Gain index of an acquisition from a target list
pub const GAIN: u8 = 64;
/// PSS metric above which the SSS is decoded
pub const PSS_THRESHOLD: f32 = 0.2;
/// Carrier offsets searched when [`expected_cfo_hz`] returns `None`
pub const OFFSETS_HZ: [f32; 3] = [-20_000.0, 0.0, 20_000.0];
/// Largest distance of a carrier from the searched offset at which the recorded cells are identified
const OFFSET_REACH_HZ: f32 = 15_000.0;
/// Captures of [`CAPTURE_WORDS`] words tried for the MIB, and in proportion more of shorter captures.
/// With an offset from [`expected_cfo_hz`] a search without a cell ends after one pass through the PSS period.
const MIB_ATTEMPTS: u32 = 12;
/// Minimum SSS ratio required to time a capture, above the 1.0 to 1.15 measured on noise
const SSS_RATIO_MIN: f32 = 1.3;
/// Subframe 0 PSS position targeted in a timed capture, in microseconds from its start
const MIB_LEAD_US: u64 = 150;
/// Time from the PSS useful part to the end of the PBCH, 351 us, with 14 us of margin
const PBCH_SPAN_US: u64 = 365;
/// Time from the SSS useful part to the end of the PSS, 138 us, with 12 us of margin.
/// Consecutive search captures overlap by this time, so one of them holds both symbols.
const SEARCH_OVERLAP_US: u64 = 150;
/// Period of the PSS
const PSS_PERIOD_US: u64 = 5_000;
/// Slot length
const SLOT_US: u64 = 500;
/// Slot length in capture samples
const SLOT_SAMPLES: f32 = 8_000.0;
/// Symbols 0 to 3 of a subframe as bits, which hold the PCFICH and the PDCCH
const CONTROL_SYMBOLS: u16 = 0b1111;
/// Symbols of slot 1 as bits
const SLOT1_SYMBOLS: u16 = ALL_SYMBOLS & !0x7f;
/// Subframes from a transmission of an SI message to the repetition captured in the same window
const REPETITION_SUBFRAMES: u32 = 10;
/// Shortest time from the end of processing to a timed capture
const MIB_MARGIN_US: u64 = 2_000;
/// Radio frame length
const FRAME_US: u64 = 10_000;
/// Capture samples per microsecond
const CAPTURE_SAMPLES_PER_US: f32 = 16.0;
/// Microseconds from a subframe start to the useful part of its PSS, 6656 samples at 15.36 MS/s
const PSS_FROM_SUBFRAME_US: f32 = 6656.0 / 15.36;
/// Subframes at the start of an SI window that are captured, one per SI period
pub const SI_ATTEMPTS: u32 = 6;
/// Timed captures tried for SIB1, whose soft bits are combined across transmissions
const SIB1_ATTEMPTS: u32 = 32;
/// Capture start before the subframe
const SUBFRAME_LEAD_US: u64 = 12;
/// Search span of the cyclic prefix timing around the predicted subframe start, about 21 us
const CP_SPAN: usize = 40;

/// Result of one captured subframe
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SubframeResult {
    CaptureFailed,
    /// The capture does not contain a PSS of the cell's SSS group in the expected subframe
    NoPss(Option<CellHit>),
    NoCpTiming,
    OutsideCapture,
    NoDci,
    /// The allocation lies outside the received band, and the next capture uses LO offset `next`
    OutsideBand {
        next: i16,
    },
    CrcFailed,
    Decoded {
        bytes: usize,
        iterations: usize,
    },
}

/// Purpose of a captured subframe
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wanted {
    Sib1 {
        attempt: u32,
    },
    /// SI message at zero-based `position` of SIB1's list
    Si {
        position: u32,
        attempt: u32,
    },
}

/// Part of a subframe held by a capture
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    Whole,
    /// Symbols from the subframe start, with the PCFICH and the PDCCH
    First,
    /// Symbols from the start of slot 1, decoded with the assignment of an earlier capture
    Second,
}

/// Diagnostics of one captured subframe
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SubframeReport {
    pub wanted: Wanted,
    pub part: Part,
    pub sfn: u32,
    pub subframe: u32,
    /// Subframe start in capture samples
    pub start: Option<f32>,
    pub cfo_hz: f32,
    /// CFI and its decision quality, `None` for a CFI reused from the capture on the carrier
    pub cfi: Option<(u8, Option<f32>)>,
    pub dci: Option<Dci>,
    pub result: SubframeResult,
}

/// Acquisition diagnostics
#[derive(Clone, Copy, Debug)]
pub enum Event<'a> {
    CaptureFailed {
        attempt: u32,
    },
    NoCell {
        attempt: u32,
    },
    /// Cell detected as `detected` and its MIB, with `cell.pci` updated from the decoded MIB
    Detected {
        attempt: u32,
        detected: u16,
        cell: &'a CellHit,
        mib: Option<&'a Mib>,
    },
    /// The LO moved `subcarriers` from the carrier to `khz`
    LoOffset {
        subcarriers: i16,
        khz: u32,
    },
    Subframe(&'a SubframeReport),
    Sib1(&'a [u8]),
}

/// Microseconds from capture start to the useful part of the PSS at search rate sample `at`
fn pss_offset_us(at: usize) -> u64 {
    at as u64 * 1_000_000 / u64::from(SEARCH_RATE_HZ)
}

/// Length of a capture of `words` words in microseconds
fn capture_us(words: usize) -> u64 {
    words as u64 / 16
}

/// Subframe 0 PSS position targeted in a timed capture of `words` words, in microseconds from its
/// start: [`MIB_LEAD_US`], or earlier when the PBCH would end after the capture.
fn mib_lead_us(words: usize) -> u64 {
    MIB_LEAD_US.min(capture_us(words).saturating_sub(PBCH_SPAN_US))
}

/// Carrier offset at `khz` from the crystal error, `None` when the error is unknown or its uncertainty
/// exceeds [`OFFSET_REACH_HZ`].
fn expected_cfo_hz(crystal: Option<CrystalError>, khz: u32) -> Option<f32> {
    crystal
        .filter(|crystal| crystal.cfo_sigma_hz(khz) <= OFFSET_REACH_HZ)
        .map(|crystal| crystal.cfo_hz(khz))
}

/// Advance through the PSS period per search capture of `words` words
fn search_step_us(words: usize) -> u64 {
    capture_us(words).saturating_sub(SEARCH_OVERLAP_US).max(1)
}

/// Start of the search capture after a capture of `words` words at `at` without a cell:
/// [`search_step_us`] further into the PSS period, in the first period that starts 1 ms after `now`.
fn next_search(at: Micros, words: usize, now: Micros) -> Micros {
    let mut next = at + search_step_us(words);
    while next < now + 1_000 {
        next += PSS_PERIOD_US;
    }
    next
}

/// Redundancy version of transmission `k` of SIB1 or of an SI message (36.321 5.3.1), with `k`
/// counted in SIB1 frame pairs or in subframes of the SI window.
#[must_use]
pub fn redundancy_version(k: u32) -> u8 {
    [0, 2, 3, 1][(k % 4) as usize]
}

/// SI window of the message at zero-based `position` of SIB1's list (36.331 5.2.3)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SiWindow {
    /// The window starts in the frames with `SFN mod period == frame`
    pub frame: u32,
    /// First subframe of the window in that frame
    pub subframe: u32,
    pub window_ms: u32,
    /// `si-Periodicity` in frames
    pub period: u32,
}

impl SiWindow {
    #[must_use]
    pub fn new(position: u32, window_ms: u32, period: u32) -> Self {
        let x = position * window_ms;
        Self {
            frame: x / 10 % period,
            subframe: x % 10,
            window_ms,
            period,
        }
    }

    /// `SFN mod period` and subframe of subframe `index` of the window.
    /// `None` past the window and for subframe 5 of an even frame, which carries SIB1.
    #[must_use]
    pub fn occasion(&self, index: u32) -> Option<(u32, u32)> {
        if index >= self.window_ms {
            return None;
        }
        let absolute = self.subframe + index;
        let (frame, subframe) = ((self.frame + absolute / 10) % self.period, absolute % 10);
        (subframe != 5 || frame % 2 == 1).then_some((frame, subframe))
    }

    /// Frames from the frame of subframe `index` to the first frame boundary at or after the window end
    #[must_use]
    pub fn frames_to_boundary(&self, index: u32) -> u32 {
        (self.subframe + self.window_ms).div_ceil(10) - (self.subframe + index) / 10
    }
}

/// Cell, MIB and the start of the decoded frame
#[derive(Clone, Copy, Debug)]
pub struct Synced {
    pub cell: CellHit,
    pub mib: Mib,
    /// Start of subframe 0 of frame `mib.sfn`
    pub frame_start: Micros,
}

/// Frame timing of the cell against the receiver clock
pub struct Tracker {
    /// Start of subframe 0 of frame `sfn`
    pub frame_start: Micros,
    pub sfn: u32,
    /// Receiver microseconds per cell microsecond, from the carrier offset
    rate: f64,
    pub cfo_hz: f32,
}

impl Tracker {
    fn new(synced: &Synced, khz: u32) -> Self {
        let mut tracker = Self {
            frame_start: synced.frame_start,
            sfn: u32::from(synced.mib.sfn),
            rate: 1.0,
            cfo_hz: synced.cell.pss.cfo_hz,
        };
        tracker.set_cfo(synced.cell.pss.cfo_hz, khz);
        tracker
    }

    /// A carrier received `cfo_hz` above the LO puts the receiver crystal low by `cfo_hz / f`, so
    /// receiver intervals run short by the same fraction.
    fn set_cfo(&mut self, cfo_hz: f32, khz: u32) {
        self.cfo_hz = cfo_hz;
        self.rate = 1.0 - f64::from(cfo_hz) / (f64::from(khz) * 1000.0);
    }

    /// Start of `subframe` of the frame `frames` after `sfn`
    #[must_use]
    pub fn subframe(&self, frames: u32, subframe: u32) -> Micros {
        let cell_us = f64::from(frames) * 10_000.0 + f64::from(subframe) * 1_000.0;
        self.frame_start + libm::round(cell_us * self.rate) as u64
    }

    /// Frames after `sfn` to the first frame accepted by `wanted` whose `subframe` starts at least
    /// [`MIB_MARGIN_US`] after `now`.
    /// `wanted` must accept at least one SFN.
    fn next(&self, now: Micros, subframe: u32, wanted: impl Fn(u32) -> bool) -> u32 {
        let earliest = now + MIB_MARGIN_US + SUBFRAME_LEAD_US;
        let mut frames = 1;
        while !wanted((self.sfn + frames) % 1024) || self.subframe(frames, subframe) < earliest {
            frames += 1;
        }
        frames
    }
}

/// Receiver LO offset from the carrier
struct LoOffset {
    applied: i16,
    wanted: i16,
    /// CFI and DCI of the last allocation decoded with the LO on the carrier, used while the LO is
    /// offset and the PDCCH lies partly outside the received band.
    scheduled: Option<(u8, Dci)>,
}

/// Cell with decoded MIB, tracked for captures of single subframes
pub struct Camp {
    pub khz: u32,
    pub tracker: Tracker,
    pub dl: Downlink,
    lo: LoOffset,
}

impl Camp {
    #[must_use]
    pub fn new(synced: &Synced, khz: u32) -> Self {
        Self {
            khz,
            tracker: Tracker::new(synced, khz),
            dl: Downlink::new(CellConfig {
                pci: synced.cell.pci,
                prb: synced.mib.prb,
                ports: synced.mib.ports,
                phich_ng6: synced.mib.phich_ng6,
                phich_extended: synced.mib.phich_extended,
            }),
            lo: LoOffset {
                applied: 0,
                wanted: 0,
                scheduled: None,
            },
        }
    }

    /// Tune to the carrier plus the wanted LO offset when it differs from the applied offset
    fn retune(&mut self, rx: &mut impl Capture, obs: &mut dyn Observer) {
        if self.lo.applied == self.lo.wanted {
            return;
        }
        let target = (i64::from(self.khz) + 15 * i64::from(self.lo.wanted)) as u32;
        if rx.tune(target, 0) {
            self.lo.applied = self.lo.wanted;
            obs.lte(&Event::LoOffset {
                subcarriers: self.lo.applied,
                khz: target,
            });
        }
    }

    /// Capture `subframe` of the frame `frames` after `tracker.sfn` into `words`, from the start of
    /// slot 1 when `second`, for redundancy version `rv`.
    fn take(
        &self,
        rx: &mut impl Capture,
        wanted: Wanted,
        (frames, subframe): (u32, u32),
        rv: u8,
        second: bool,
        words: &mut Vec<u32>,
        held: &mut usize,
    ) -> Taken {
        let slot = if second { SLOT_US } else { 0 };
        let at = self.tracker.subframe(frames, subframe) + slot - SUBFRAME_LEAD_US;
        let captured = capture(rx, at, words, held);
        Taken {
            wanted,
            at,
            sfn: (self.tracker.sfn + frames) % 1024,
            subframe,
            rv,
            second,
            captured,
        }
    }
}

/// Capture of a subframe before it is decoded
#[derive(Clone, Copy)]
struct Taken {
    wanted: Wanted,
    /// Capture start
    at: Micros,
    sfn: u32,
    subframe: u32,
    rv: u8,
    /// The capture starts at slot 1
    second: bool,
    captured: bool,
}

impl Acquirer {
    /// Capture at `khz` until a capture holds a subframe 0 PSS with the PBCH after it, timed from
    /// the PSS of the previous capture, and decode the MIB.
    /// Captures without a cell step through the 5 ms PSS period.
    ///
    /// # Errors
    /// [`Outcome::NoCell`] when no capture held a cell, and [`Stage::Mib`] otherwise.
    pub fn lte_sync(
        &mut self,
        rx: &mut impl Capture,
        obs: &mut dyn Observer,
        khz: u32,
        gain: u8,
    ) -> Result<Synced, Outcome> {
        obs.progress(Progress::Searching {
            system: System::Lte,
            khz,
        });
        if !rx.tune(khz, 0) {
            return Err(Outcome::NoCell);
        }
        rx.set_gain(gain);
        let mut at = rx.now() + 1_000;
        let mut detected = false;
        let expected = expected_cfo_hz(self.crystal, khz);
        let mut words = CAPTURE_WORDS;
        for attempt in 0.. {
            let attempts = if expected.is_some() && !detected {
                PSS_PERIOD_US.div_ceil(search_step_us(words)) as u32
            } else {
                (MIB_ATTEMPTS as usize * CAPTURE_WORDS).div_ceil(words) as u32
            };
            if attempt >= attempts {
                break;
            }
            if !capture(rx, at, &mut self.words, &mut self.capture_words) {
                obs.lte(&Event::CaptureFailed { attempt });
                at = rx.now() + 1_000;
                continue;
            }
            words = self.words.len();
            self.resampler.run(&self.words.as_slice(), &mut self.x);
            let cell = self
                .searcher
                .search(&self.x, expected.as_ref().map_or(&OFFSETS_HZ, core::slice::from_ref))
                .filter(|hit| hit.metric >= PSS_THRESHOLD)
                .and_then(|hit| self.searcher.identify(&self.x, &hit))
                .filter(|cell| cell.sss_ratio >= SSS_RATIO_MIN);
            let Some(mut cell) = cell else {
                obs.lte(&Event::NoCell { attempt });
                at = next_search(at, words, rx.now());
                continue;
            };
            detected = true;
            let found = cell.pci;
            let mib = self.pbch.decode_group(&self.x, &cell).map(|(pci, mib)| {
                cell.pci = pci;
                mib
            });
            obs.lte(&Event::Detected {
                attempt,
                detected: found,
                cell: &cell,
                mib: mib.as_ref(),
            });
            if let Some(mib) = mib {
                self.lte_crystal = Some(CrystalError::from_lte_carrier(cell.pss.cfo_hz, khz));
                let pss_us = Resampler::input_time(cell.pss.at as f32) / CAPTURE_SAMPLES_PER_US;
                let frame_start =
                    (at + libm::roundf(pss_us) as u64).saturating_sub(libm::roundf(PSS_FROM_SUBFRAME_US) as u64);
                return Ok(Synced { cell, mib, frame_start });
            }
            // Next subframe 0 PSS after processing, placed `lead` into the capture
            let lead = mib_lead_us(words);
            let to_sf0 = if cell.subframe == 0 { FRAME_US } else { FRAME_US / 2 };
            let mut target = at + pss_offset_us(cell.pss.at) + to_sf0;
            let earliest = rx.now() + MIB_MARGIN_US + lead;
            while target < earliest {
                target += FRAME_US;
            }
            at = target - lead;
        }
        Err(if detected {
            Outcome::Decode {
                system: System::Lte,
                stage: Stage::Mib,
            }
        } else {
            Outcome::NoCell
        })
    }

    /// Capture `subframe` offset by `frames` from `camp.tracker`, align it on its PSS or cyclic
    /// prefixes, and decode the DCI 1A or 1C for SI-RNTI and its PDSCH into `block`.
    /// With `second` the capture starts at slot 1 and is decoded with the assignment of the last DCI.
    /// Sets the wanted LO offset to the offset that receives the allocation of the decoded DCI.
    /// Returns the turbo decoder iterations.
    #[allow(
        clippy::too_many_arguments,
        reason = "one capture needs the cell, its position and the output"
    )]
    pub fn lte_subframe(
        &mut self,
        rx: &mut impl Capture,
        obs: &mut dyn Observer,
        camp: &mut Camp,
        wanted: Wanted,
        frames: u32,
        subframe: u32,
        rv: u8,
        second: bool,
        block: &mut Vec<u8>,
    ) -> Option<usize> {
        let taken = camp.take(
            rx,
            wanted,
            (frames, subframe),
            rv,
            second,
            &mut self.words,
            &mut self.capture_words,
        );
        self.lte_decode(obs, camp, &taken, block)
    }

    /// Decode the capture `taken` in `self.words` as [`Acquirer::lte_subframe`] does
    fn lte_decode(
        &mut self,
        obs: &mut dyn Observer,
        camp: &mut Camp,
        taken: &Taken,
        block: &mut Vec<u8>,
    ) -> Option<usize> {
        let mut report = SubframeReport {
            wanted: taken.wanted,
            part: if taken.second { Part::Second } else { Part::Whole },
            sfn: taken.sfn,
            subframe: taken.subframe,
            start: None,
            cfo_hz: camp.tracker.cfo_hz,
            cfi: None,
            dci: None,
            result: SubframeResult::CaptureFailed,
        };
        if taken.captured {
            report.result = self.subframe_result(camp, &mut report, taken, block);
        }
        report.cfo_hz = camp.tracker.cfo_hz;
        obs.lte(&Event::Subframe(&report));
        match report.result {
            SubframeResult::Decoded { iterations, .. } => Some(iterations),
            _ => None,
        }
    }

    fn subframe_result(
        &mut self,
        camp: &mut Camp,
        report: &mut SubframeReport,
        taken: &Taken,
        block: &mut Vec<u8>,
    ) -> SubframeResult {
        let Camp { khz, tracker, dl, lo } = camp;
        let (sfn, subframe) = (taken.sfn, taken.subframe);
        let Taken { at, rv, second, .. } = *taken;
        dl.set_lo_offset(lo.applied);
        let words = self.words.as_slice();
        if !second && words.len() < WHOLE_WORDS {
            report.part = Part::First;
        }
        let part = report.part;
        self.resampler.run(&words, &mut self.x);
        // The PSS lies outside the search band while the LO is off the carrier, and a capture of part
        // of a subframe is aligned on its cyclic prefixes.
        let start = if part == Part::Whole && lo.applied == 0 && (subframe == 0 || subframe == 5) {
            let expected = expected_cfo_hz(self.crystal, *khz);
            let cell = self
                .searcher
                .search(&self.x, expected.as_ref().map_or(&OFFSETS_HZ, core::slice::from_ref))
                .and_then(|hit| self.searcher.identify(&self.x, &hit));
            // A co-site sector of the same SSS group has the same frame timing
            let group = dl.cell().pci / 3;
            let Some(cell) = cell.filter(|c| c.pci / 3 == group && u32::from(c.subframe) == subframe) else {
                return SubframeResult::NoPss(cell);
            };
            tracker.set_cfo(cell.pss.cfo_hz, *khz);
            Resampler::input_time(cell.pss.at as f32) - PSS_FROM_SUBFRAME_US * CAPTURE_SAMPLES_PER_US
        } else {
            let predicted = Resampler::output_index(SUBFRAME_LEAD_US as f32 * CAPTURE_SAMPLES_PER_US);
            let Some(slot) = cp_timing(&self.x, libm::roundf(predicted) as usize, CP_SPAN) else {
                return SubframeResult::NoCpTiming;
            };
            // The capture of slot 1 starts one slot after the subframe
            Resampler::input_time(slot as f32) - if second { SLOT_SAMPLES } else { 0.0 }
        };
        tracker.frame_start = at
            .saturating_add_signed(libm::roundf(start / CAPTURE_SAMPLES_PER_US) as i64)
            .saturating_sub(libm::round(f64::from(subframe) * 1_000.0 * tracker.rate) as u64);
        tracker.sfn = sfn;
        report.start = Some(start);
        let present = dl.receive(&words, start, subframe as u8, tracker.cfo_hz);
        let held = match part {
            Part::Whole => present == ALL_SYMBOLS,
            Part::First => present & CONTROL_SYMBOLS == CONTROL_SYMBOLS,
            Part::Second => present & SLOT1_SYMBOLS != 0,
        };
        if !held {
            return SubframeResult::OutsideCapture;
        }
        // Subframe 5 of an even frame carries SIB1
        let sib1 = subframe == 5 && sfn % 2 == 0;
        // Slot 1 has no PDCCH, and the PDCCH lies partly outside the received band while the LO is offset
        let (cfi, mut dci) = match lo.scheduled.filter(|_| second || lo.applied != 0) {
            Some((cfi, dci)) => {
                report.cfi = Some((cfi, None));
                (cfi, dci)
            }
            None if second => return SubframeResult::NoDci,
            None => {
                let (cfi, quality) = dl.cfi();
                report.cfi = Some((cfi, Some(quality)));
                let Some(dci) = dl.find_dci(cfi, SI_RNTI) else {
                    return SubframeResult::NoDci;
                };
                (cfi, dci)
            }
        };
        // Format 1C and a reused assignment have no redundancy version of this transmission
        if dci.format == DciFormat::Format1c || lo.applied != 0 || second {
            dci.rv = rv;
        }
        report.dci = Some(dci);
        if lo.applied == 0 && !second {
            // Captures of slot 1 decoded with another assignment summed other resource elements
            if part == Part::First && lo.scheduled.is_some_and(|(_, kept)| !kept.same_assignment(&dci)) {
                dl.clear_combined();
            }
            lo.scheduled = Some((cfi, dci));
            lo.wanted = dl.lo_offset_for(&dci);
        }
        // Parts of a subframe are summed with the parts of other transmissions of the transport block
        match dl.decode_pdsch(cfi, &dci, SI_RNTI, sib1 || part != Part::Whole, block) {
            Some(iterations) => SubframeResult::Decoded {
                bytes: block.len(),
                iterations,
            },
            None if lo.wanted != lo.applied => SubframeResult::OutsideBand { next: lo.wanted },
            None => SubframeResult::CrcFailed,
        }
    }

    /// Decode the MIB at `khz`, then SIB1 as [`Acquirer::lte_sib1_block`] does.
    ///
    /// # Errors
    /// The error of [`Acquirer::lte_sync`], or [`Stage::Sib1`].
    pub fn lte_sib1(
        &mut self,
        rx: &mut impl Capture,
        obs: &mut dyn Observer,
        khz: u32,
        gain: u8,
        block: &mut Vec<u8>,
    ) -> Result<Camp, Outcome> {
        let synced = self.lte_sync(rx, obs, khz, gain)?;
        obs.progress(Progress::ReadingSib1 {
            system: System::Lte,
            pci: synced.cell.pci,
        });
        let mut camp = Camp::new(&synced, khz);
        if self.lte_sib1_block(rx, obs, &mut camp, block) {
            return Ok(camp);
        }
        Err(Outcome::Decode {
            system: System::Lte,
            stage: Stage::Sib1,
        })
    }

    /// Decode SIB1 of `camp` from subframe 5 of even frames into `block`, soft combined over its
    /// redundancy versions.
    /// Captures shorter than [`WHOLE_WORDS`] hold slot 0 and slot 1 of successive transmissions in
    /// turn, from the first DCI on.
    /// Returns false when SIB1 did not decode.
    pub fn lte_sib1_block(
        &mut self,
        rx: &mut impl Capture,
        obs: &mut dyn Observer,
        camp: &mut Camp,
        block: &mut Vec<u8>,
    ) -> bool {
        let mut second = false;
        for attempt in 0..SIB1_ATTEMPTS {
            camp.retune(rx, obs);
            let frames = camp.tracker.next(rx.now(), 5, |sfn| sfn % 2 == 0);
            let rv = redundancy_version((camp.tracker.sfn + frames) % 1024 / 2);
            let wanted = Wanted::Sib1 { attempt };
            if self
                .lte_subframe(rx, obs, camp, wanted, frames, 5, rv, second, block)
                .is_some()
            {
                obs.lte(&Event::Sib1(block));
                return true;
            }
            second = !second && self.partial() && camp.lo.scheduled.is_some();
        }
        false
    }

    /// Decode the SI message at zero-based `position` of `sib1` into `block`, capturing one subframe
    /// of its window per period for `attempts` periods, from the first [`SI_ATTEMPTS`] subframes of
    /// the window in turn.
    /// Returns the receiver time of the first frame boundary at or after the end of the window.
    ///
    /// Captures shorter than [`WHOLE_WORDS`] hold part of a subframe.
    /// A window is then captured as slot 0 of the subframe and slot 1 of the subframe
    /// [`REPETITION_SUBFRAMES`] later, summed when slot 0 alone does not decode.
    /// From the first DCI on, the subframe of that DCI is captured in every window, and every
    /// second window as slot 1 alone, decoded with the assignment of that DCI.
    ///
    /// # Errors
    /// [`Stage::Si`] when the message did not decode, and [`Outcome::NeedsFullCapture`] after
    /// [`PART_WINDOWS`] windows captured in parts with the assignment known.
    pub fn lte_si_message(
        &mut self,
        rx: &mut impl Capture,
        obs: &mut dyn Observer,
        camp: &mut Camp,
        sib1: &Sib1,
        position: u32,
        attempts: u32,
        block: &mut Vec<u8>,
    ) -> Result<Micros, Outcome> {
        let failed = Outcome::Decode {
            system: System::Lte,
            stage: Stage::Si,
        };
        let period = u32::from(*sib1.si_periods.get(position as usize).ok_or(failed)?);
        let window = SiWindow::new(position, u32::from(sib1.window_ms), period);
        // Each SI message has its own DCI, received from the carrier first
        camp.lo.wanted = 0;
        camp.lo.scheduled = None;
        // Capture of slot 1, taken before slot 0 is decoded
        let mut later_words = Vec::new();
        // Subframe of the window whose DCI was decoded, and the windows captured in parts since
        let mut found = None;
        let mut parts = 0;
        for attempt in 0..attempts {
            let index = found.unwrap_or(attempt % SI_ATTEMPTS.min(window.window_ms));
            let Some((frame, subframe)) = window.occasion(index) else {
                continue;
            };
            camp.retune(rx, obs);
            let frames = camp.tracker.next(rx.now(), subframe, |sfn| sfn % period == frame);
            let rv = redundancy_version(index);
            let wanted = Wanted::Si { position, attempt };
            let boundary = |camp: &Camp, index: u32| camp.tracker.subframe(window.frames_to_boundary(index), 0);
            if !self.partial() {
                if self
                    .lte_subframe(rx, obs, camp, wanted, frames, subframe, rv, false, block)
                    .is_some()
                {
                    return Ok(boundary(camp, index));
                }
                continue;
            }
            // The content of a time block changes with the window, so no soft bits pass between windows
            camp.dl.clear_combined();
            if found.is_some() && parts % 2 == 1 {
                if self
                    .lte_subframe(rx, obs, camp, wanted, frames, subframe, rv, true, block)
                    .is_some()
                {
                    return Ok(boundary(camp, index));
                }
            } else {
                let first = camp.take(
                    rx,
                    wanted,
                    (frames, subframe),
                    rv,
                    false,
                    &mut self.words,
                    &mut self.capture_words,
                );
                let repeated = index + REPETITION_SUBFRAMES;
                let later = window.occasion(repeated).and_then(|(_, subframe)| {
                    if later_words.capacity() < CAPTURE_WORDS {
                        later_words = bulk_vec(CAPTURE_WORDS);
                    }
                    let rv = redundancy_version(repeated);
                    (later_words.capacity() >= CAPTURE_WORDS).then(|| {
                        camp.take(
                            rx,
                            wanted,
                            (frames + 1, subframe),
                            rv,
                            true,
                            &mut later_words,
                            &mut self.capture_words,
                        )
                    })
                });
                if self.lte_decode(obs, camp, &first, block).is_some() {
                    return Ok(boundary(camp, index));
                }
                // A failed later capture is not swapped in, so the first capture stays in `self.words`
                if let Some(later) = later.filter(|later| later.captured && camp.lo.scheduled.is_some()) {
                    core::mem::swap(&mut self.words, &mut later_words);
                    if self.lte_decode(obs, camp, &later, block).is_some() {
                        return Ok(boundary(camp, repeated));
                    }
                }
            }
            if camp.lo.scheduled.is_some() {
                found = Some(index);
                parts += 1;
                if parts >= PART_WINDOWS {
                    return Err(Outcome::NeedsFullCapture {
                        system: System::Lte,
                        pci: camp.dl.cell().pci,
                    });
                }
            }
        }
        Err(failed)
    }

    /// Acquire time from the LTE cell at `khz`: MIB, SIB1, then the SI window of SIB16
    pub fn lte_time(&mut self, rx: &mut impl Capture, obs: &mut dyn Observer, khz: u32, gain: u8) -> Outcome {
        let mut block = Vec::new();
        let mut camp = match self.lte_sib1(rx, obs, khz, gain, &mut block) {
            Ok(camp) => camp,
            Err(outcome) => return outcome,
        };
        let pci = camp.dl.cell().pci;
        let Some(sib1) = parse_sib1(&block).filter(|sib1| !sib1.tdd) else {
            return Outcome::Decode {
                system: System::Lte,
                stage: Stage::Sib1,
            };
        };
        let Some((position, _)) = sib1.sib16 else {
            return Outcome::NoTimeBlock;
        };
        obs.progress(Progress::WaitingForTime {
            system: System::Lte,
            pci,
        });
        let failed = Outcome::Decode {
            system: System::Lte,
            stage: Stage::Si,
        };
        let boundary =
            match self.lte_si_message(rx, obs, &mut camp, &sib1, u32::from(position), TIME_WINDOWS, &mut block) {
                Ok(boundary) => boundary,
                Err(outcome) => return outcome,
            };
        match parse_system_information(&block) {
            Some(SystemInfo::Time(time)) => Outcome::Time(TimeBlock {
                system: System::Lte,
                pci,
                time,
                boundary,
            }),
            Some(SystemInfo::NoTime) => Outcome::NoTimeBlock,
            None => failed,
        }
    }
}
