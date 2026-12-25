//! NR acquisition: PSS search through the SSB period, MIB, SIB1 from the Type0-PDCCH occasions,
//! and SI messages in their windows (38.213 13, 38.331 5.2.2.3.2).

use alloc::vec::Vec;

use super::super::dl::SI_RNTI;
use super::super::nr::{self, NrMib, SsbReceiver};
use super::super::nr_dl::{Dci10, NrSlot, SLOT_SYMBOLS, SibBlock, coreset_zero, search_space_zero};
use super::super::nr_rrc::{NrSearchSpace, NrSib1, parse_nr_sib1, parse_nr_system_information};
use super::super::resample::windowed_sinc;
use super::super::{Cplx, rotate, unpack};
use super::{
    Acquirer, CAPTURE_WORDS, Capture, CrystalError, Micros, Observer, Outcome, PART_WINDOWS, Progress, Stage, System,
    TIME_WINDOWS, TimeBlock, capture,
};
use crate::platform::bulk::bulk_vec;

/// Gain index of an acquisition from a target list
pub const GAIN: u8 = 60;
/// SSB period assumed by a PSS search
const SSB_PERIOD_US: u64 = 20_000;
/// Overlap of consecutive captures of a PSS search, which advance 1 ms per [`CAPTURE_WORDS`] words
const SWEEP_OVERLAP_US: u64 = 23;
/// Capture start before the first symbol of a capture without the PDCCH of its slot, in microseconds
const PART_LEAD_US: u64 = 20;
/// Samples at 16 MS/s after the last whole symbol counted in a capture, for the resampler filter
/// and the slot start search.
const SYMBOL_MARGIN: usize = 80;
/// Captures tried for SIB1 when a capture holds part of a slot
const SIB_PART_CAPTURES: u32 = 12;
/// Decimation from 16 MS/s for the PSS search
const DECIMATION: usize = 8;
/// Useful part of a symbol at 15 kHz subcarrier spacing, in samples at 2 MS/s
const SYMBOL: usize = 133;
/// Low-pass taps of the PSS decimator
const TAPS: usize = 31;
/// Maximum distance in Hz between a carrier and the nearest searched offset in a PSS search
const CFO_REACH_HZ: f32 = 4_000.0;
/// Relative carrier offsets searched around the sweep's strongest PSS frequency in a timed capture
const CFO_STEPS_HZ: [f32; 3] = [-CFO_REACH_HZ, 0.0, CFO_REACH_HZ];
/// Maximum number of carrier offsets in a PSS search, covering 28 kHz on each side (10 ppm at 2800 MHz)
const SWEEP_OFFSETS: usize = 7;
/// Minimum PSS correlation metric for detection (noise measures 0.07 to 0.1)
pub const PSS_MIN: f32 = 0.25;
/// PSS position in the timed capture of the SSB, which leaves the 4 SSB symbols inside it
pub const PSS_LEAD_US: u64 = 100;
/// `N_ID^(2)` values 0 to 2 as bits
pub const ALL_NID2: u8 = 0b111;
/// Capture start before a monitored slot, in microseconds
const SLOT_LEAD_US: u64 = 50;
/// Even frames captured per Type0-PDCCH slot for SIB1
const SIB_FRAMES: u32 = 2;
/// PSS start offsets searched around the timed capture's PSS, in 16 MS/s samples
const SSB_SPAN: i32 = 24;
/// Step of the PSS start search in 16 MS/s samples
const SSB_STEP: usize = 4;
/// Slot start offsets searched around [`SLOT_LEAD_US`], in 16 MS/s samples
const SLOT_SPAN: i32 = 48;
/// Period of the PDCCH DMRS timing estimate, 256 samples at 15.36 MS/s, in 16 MS/s samples
const STEP_PERIOD: i32 = 267;
/// Step of the slot start search in 16 MS/s samples
const SLOT_STEP: usize = 8;
/// Most captures of one SI window, 64 KiB each
const WINDOW_CAPTURES_MAX: usize = 32;

/// Strongest PSS correlation of a capture
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct PssHit {
    pub metric: f32,
    pub nid2: usize,
    /// Start of the useful part of the PSS symbol in samples at 2 MS/s
    pub at: usize,
    pub cfo_hz: f32,
}

impl PssHit {
    /// Microseconds from capture start to the useful part of the PSS.
    /// Decimator output `at` is centred on input sample `8 * at + 15`.
    #[must_use]
    pub fn micros(&self) -> u64 {
        (self.sample() / 16) as u64
    }

    /// PSS start in 16 MS/s samples
    fn sample(&self) -> usize {
        DECIMATION * self.at + (TAPS - 1) / 2
    }
}

/// Reason an SI search space is not received
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SiUnsupported {
    /// SIB1's `searchSpaceOtherSystemInformation` was not read
    SearchSpaceUnread,
    /// The search space `id` is outside CORESET#0 or has no candidates at aggregation levels 4 and 8
    SearchSpace { id: u8 },
}

/// Acquisition diagnostics
#[derive(Clone, Copy, Debug)]
pub enum Event<'a> {
    /// PSS search at `khz` over `offsets` carrier offsets around `cfo_hz` (`None` when crystal error is unknown)
    Sweep {
        khz: u32,
        gain: u8,
        cfo_hz: Option<f32>,
        offsets: usize,
    },
    CaptureFailed {
        attempt: u32,
    },
    NoPss,
    Strongest(&'a PssHit),
    TimedCaptureFailed,
    SsbOutsideCapture,
    PbchCrcFailed {
        pci: u16,
        sss_ratio: f32,
    },
    Mib {
        pci: u16,
        cfo_hz: f32,
        mib: &'a NrMib,
    },
    ReservedCoreset,
    UnsupportedCoreset {
        rbs: usize,
        symbols: usize,
        scs_30khz: bool,
    },
    SlotCaptureFailed {
        sfn: u16,
        slot: u32,
    },
    Dci {
        slot: u32,
        dci: &'a Dci10,
    },
    /// No DCI in a Type0-PDCCH slot, with the PDCCH DMRS metric and the slot start in samples
    NoDci {
        slot: u32,
        metric: f32,
        at: i32,
    },
    PdschCrcFailed {
        sfn: Option<u16>,
        slot: u32,
    },
    /// Capture of `slot` without its PDCCH, with the demodulated symbols as bits
    SlotPart {
        slot: u32,
        symbols: u16,
    },
    /// SI message `index` and the monitoring slots of its search space
    SiSearch {
        index: usize,
        period: u16,
        window_slots: u16,
        search: &'a SiSearch,
        allocations: usize,
    },
    SiUnsupported(SiUnsupported),
    NoMemory,
    SiMessage {
        sfn: u16,
        slot: u32,
        message: &'a [u8],
    },
    /// An SI window without the message
    Window {
        sfn: u16,
        dcis: u32,
        captures: usize,
    },
}

/// Time-domain PSS symbol for `nid2` at 2 MS/s, on subcarriers 56 to 182 of an SSB centred on
/// subcarrier 120.
fn pss_symbol(nid2: usize) -> Vec<Cplx> {
    let d = nr::pss(nid2 as u16).map(|value| Cplx::new(f32::from(value), 0.0));
    (0..SYMBOL)
        .map(|i| {
            let mut subcarriers = d;
            // Phase advance per subcarrier at sample `i`
            let step = 2.0 * core::f32::consts::PI * 15_000.0 * i as f32 / 2.0e6;
            rotate(&mut subcarriers, step, -64);
            subcarriers.into_iter().fold(Cplx::default(), |sum, value| sum + value)
        })
        .collect()
}

/// PSS search tables and buffers: the decimator taps and the PSS symbols of the three `N_ID^(2)`
pub struct PssSearch {
    taps: Vec<f32>,
    symbols: Vec<Vec<Cplx>>,
    /// Capture decimated to 2 MS/s
    y: Vec<Cplx>,
    /// Running sum of the power of `y`
    energy: Vec<f32>,
    rotated: Vec<Cplx>,
}

impl Default for PssSearch {
    fn default() -> Self {
        Self::new()
    }
}

impl PssSearch {
    #[must_use]
    pub fn new() -> Self {
        let taps = windowed_sinc(TAPS, 0.98e6 / 16.0e6);
        let len = CAPTURE_WORDS / DECIMATION;
        Self {
            taps,
            symbols: (0..3).map(pss_symbol).collect(),
            y: Vec::with_capacity(len),
            energy: Vec::with_capacity(len + 1),
            rotated: Vec::with_capacity(len),
        }
    }

    /// Strongest correlation in `words` over the PSS of the `N_ID^(2)` set in `allowed` as bits and
    /// the carrier offsets `steps` around `base_cfo`.
    pub fn correlate(&mut self, words: &[u32], base_cfo: f32, steps: &[f32], allowed: u8) -> PssHit {
        let n = words.len();
        let mean = words
            .iter()
            .fold(Cplx::default(), |sum, &w| {
                let (i, q) = unpack(w);
                sum + Cplx::new(f32::from(i), f32::from(q))
            })
            .scale(1.0 / n.max(1) as f32);
        self.y.clear();
        for window in words.windows(TAPS).step_by(DECIMATION) {
            let mut acc = Cplx::default();
            for (&word, &h) in window.iter().zip(&self.taps) {
                let (i, q) = unpack(word);
                acc += (Cplx::new(f32::from(i), f32::from(q)) - mean).scale(h);
            }
            self.y.push(acc);
        }
        self.energy.clear();
        let mut sum = 0.0f32;
        self.energy.push(sum);
        for value in &self.y {
            sum += value.norm_sqr();
            self.energy.push(sum);
        }
        let template_energy = 127.0 * SYMBOL as f32;
        let mut best = PssHit::default();
        for &step in steps {
            let cfo = base_cfo + step;
            let w = -2.0 * core::f32::consts::PI * cfo / 2.0e6;
            self.rotated.clear();
            self.rotated.extend_from_slice(&self.y);
            rotate(&mut self.rotated, w, 0);
            for (nid2, symbol) in self
                .symbols
                .iter()
                .enumerate()
                .filter(|(nid2, _)| allowed >> nid2 & 1 == 1)
            {
                for (p, window) in self.rotated.windows(SYMBOL).enumerate() {
                    let mut acc = Cplx::default();
                    for (a, b) in window.iter().zip(symbol) {
                        acc += *a * b.conj();
                    }
                    let power = self.energy[p + SYMBOL] - self.energy[p];
                    let metric = acc.norm_sqr() / (template_energy * power.max(1e-9));
                    if metric > best.metric {
                        best = PssHit {
                            metric,
                            nid2,
                            at: p,
                            cfo_hz: cfo,
                        };
                    }
                }
            }
        }
        best
    }
}

/// Return offsets spaced by twice [`CFO_REACH_HZ`] covering `sigma_hz` on each side of the expected carrier frequency.
/// Caps the list at the [`SWEEP_OFFSETS`] offsets nearest the expected frequency.
fn sweep_offsets(sigma_hz: f32) -> heapless::Vec<f32, SWEEP_OFFSETS> {
    let spacing = 2.0 * CFO_REACH_HZ;
    let wanted = libm::ceilf((sigma_hz - CFO_REACH_HZ) / spacing).max(0.0) as usize;
    let each_side = wanted.min(SWEEP_OFFSETS / 2);
    let mut offsets = heapless::Vec::new();
    for index in 0..=2 * each_side {
        let _ = offsets.push((index as f32 - each_side as f32) * spacing);
    }
    offsets
}

/// Start of the useful part of `symbol` in a 15 kHz half frame, in microseconds
fn symbol_us(symbol: usize) -> f32 {
    let slot = symbol / 14;
    let l = symbol % 14;
    let samples: usize = (0..=l).map(|m| if m % 7 == 0 { 80 } else { 72 }).sum::<usize>() + 1024 * l;
    slot as f32 * 1000.0 + samples as f32 / 15.36
}

/// Samples at 16 MS/s from the start of a 15 kHz slot to the cyclic prefix of `symbol`, up to 14
fn symbol_start(symbol: usize) -> usize {
    let long = usize::from(symbol > 0) + usize::from(symbol > 7);
    (symbol * (1024 + 72) + 8 * long) * 25 / 24
}

/// Symbols from the start of a slot inside a capture of `words` words that starts [`SLOT_LEAD_US`]
/// before the slot.
fn symbols_held(words: usize) -> usize {
    let end = words.saturating_sub(SLOT_LEAD_US as usize * 16 + SYMBOL_MARGIN);
    (0..SLOT_SYMBOLS).take_while(|&l| symbol_start(l + 1) <= end).count()
}

/// Monitoring slots of the SI search space at 15 kHz (38.213 10.1)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SiSearch {
    /// Monitoring period and offset in slots
    pub period: usize,
    pub offset: usize,
    /// Consecutive monitored slots per period
    pub duration: usize,
    /// First symbol of the CORESET in a monitored slot
    pub symbol: usize,
}

impl SiSearch {
    /// Monitoring slots of the search space `space`, `None` outside CORESET#0 or without candidates
    /// at aggregation levels 4 and 8.
    #[must_use]
    pub fn from_space(space: &NrSearchSpace) -> Option<Self> {
        if space.coreset != 0 || space.candidates[2] == 0 && space.candidates[3] == 0 {
            return None;
        }
        let symbol = (0..SLOT_SYMBOLS)
            .find(|l| space.symbols >> (13 - l) & 1 == 1)
            .unwrap_or(0);
        Some(Self {
            period: usize::from(space.period).max(1),
            offset: usize::from(space.offset),
            duration: usize::from(space.duration),
            symbol,
        })
    }

    /// `slot` of the frame `sfn` is monitored
    #[must_use]
    pub fn monitors(&self, sfn: usize, slot: usize) -> bool {
        (10 * sfn + slot + 10240 - self.offset % 10240) % self.period < self.duration
    }
}

/// SI window of the SI message at zero-based `index` of SIB1's list (38.331 5.2.2.3.2), at 15 kHz
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SiWindow {
    /// The window starts in the frames with `SFN mod period == frame`
    pub frame: u32,
    /// First slot of the window in that frame
    pub slot: usize,
    pub slots: usize,
    /// `si-Periodicity` in frames
    pub period: u32,
}

impl SiWindow {
    #[must_use]
    pub fn new(index: usize, window_slots: u16, period: u16) -> Self {
        let x = index * usize::from(window_slots);
        let period = u32::from(period).max(1);
        Self {
            frame: (x / 10) as u32 % period,
            slot: x % 10,
            slots: usize::from(window_slots),
            period,
        }
    }

    /// Frames from the first frame of the window to the first frame boundary at or after its end
    #[must_use]
    pub fn frames(&self) -> u32 {
        (self.slot + self.slots).div_ceil(10) as u32
    }

    /// True when `(frame, slot)` relative to the window start lies inside the window
    #[must_use]
    pub fn contains(&self, frame: u32, slot: usize) -> bool {
        (self.slot..self.slot + self.slots).contains(&(10 * frame as usize + slot))
    }

    /// Monitored slot captured at window-relative `frame` (with SFN `sfn`) during `pass`.
    /// Each frame is captured once, advancing the selected slot by one per frame and per pass.
    #[must_use]
    pub fn occasion(&self, search: &SiSearch, frame: u32, sfn: usize, pass: u32) -> Option<usize> {
        let monitored = |slot: &usize| self.contains(frame, *slot) && search.monitors(sfn, *slot);
        let count = (0..10).filter(monitored).count();
        (0..10).filter(monitored).nth((frame + pass) as usize % count.max(1))
    }
}

/// Capture of one slot of an SI window before it is decoded
struct SlotCapture {
    /// Frame of the window, from 0
    frame: u32,
    slot: usize,
    /// First symbol of a capture that starts after the PDCCH of the slot
    first: Option<usize>,
    words: Vec<u32>,
}

/// DCI of an SI message whose PDSCH did not decode, and the capture of that DCI
#[derive(Clone, Copy)]
struct FoundSi {
    dci: Dci10,
    /// Pass of [`SiWindow::occasion`] in that window
    rotation: u32,
    /// Frame of the window, from 0
    frame: u32,
    slot: usize,
}

/// Cell decoded from its SSB, with the timing of its Type0-PDCCH occasions
pub struct Cell {
    pub grid: NrSlot,
    pub pci: u16,
    pub mib: NrMib,
    pub cfo_hz: f32,
    /// Receiver clock interval per cell interval, `1 - cfo_hz / f`, because a carrier received
    /// `cfo_hz` above the LO puts the receiver crystal low by the same fraction.
    pub rate: f64,
    /// Start of the frame with SFN `mib.sfn`
    pub frame: Micros,
    /// First Type0-PDCCH slot of the SSB and the SFN parity of its frames (38.213 13)
    pub n0: usize,
    pub parity: u16,
    /// CORESET#0 symbol and resource blocks
    pub symbol: usize,
    pub rbs: usize,
}

impl Cell {
    /// Cell with PCI `pci` and MIB `mib` at SSB centre `khz`, whose frame with SFN `mib.sfn` starts
    /// at `frame`.
    ///
    /// # Errors
    /// [`Event::ReservedCoreset`] or [`Event::UnsupportedCoreset`] for a CORESET#0 other than 48 RB
    /// and 1 symbol at 15 kHz.
    pub fn new(khz: u32, pci: u16, mib: NrMib, cfo_hz: f32, frame: Micros) -> Result<Self, Event<'static>> {
        let (Some((rbs, symbols, offset)), Some((o, sets, halves, first_symbol))) =
            (coreset_zero(mib.coreset_zero), search_space_zero(mib.search_space_zero))
        else {
            return Err(Event::ReservedCoreset);
        };
        if rbs != 48 || symbols != 1 || mib.scs_common_30khz {
            return Err(Event::UnsupportedCoreset {
                rbs,
                symbols,
                scs_30khz: mib.scs_common_30khz,
            });
        }
        let i = usize::from(mib.ssb_index);
        let first_slot = o + i * halves / 2;
        let first = -120 - isize::from(mib.k_ssb) - 12 * offset as isize;
        Ok(Self {
            grid: NrSlot::new(first, rbs, pci, u64::from(khz) * 1000),
            pci,
            mib,
            cfo_hz,
            rate: 1.0 - f64::from(cfo_hz) / (f64::from(khz) * 1000.0),
            frame,
            n0: first_slot % 10,
            parity: ((first_slot / 10) % 2) as u16,
            symbol: if sets == 2 && i % 2 == 1 { symbols } else { first_symbol },
            rbs,
        })
    }

    /// Receiver time at the start of `slot`, offset by `frames` from `mib.sfn`
    #[must_use]
    pub fn slot_start(&self, frames: u32, slot: usize) -> Micros {
        let cell_us = 10_000 * u64::from(frames) + 1_000 * slot as u64;
        self.frame + libm::round(cell_us as f64 * self.rate) as u64
    }

    /// SFN at offset `frames` after `mib.sfn`
    #[must_use]
    pub fn sfn(&self, frames: u32) -> u16 {
        ((u32::from(self.mib.sfn) + frames) % 1024) as u16
    }

    /// Move `frame` so that a slot found `at` samples into its capture starts [`SLOT_LEAD_US`]
    /// into later captures.
    fn retime(&mut self, at: i32) {
        let shift = (at - (SLOT_LEAD_US * 16) as i32) / 16;
        self.frame = self.frame.saturating_add_signed(i64::from(shift));
    }

    /// Search CORESET#0 at `symbol` in the capture `words` of slot `slot`, started [`SLOT_LEAD_US`]
    /// before it, for a DCI format 1_0 with SI-RNTI.
    /// Returns the PDCCH DMRS metric, the slot start in samples and the DCI, with the slot
    /// demodulated at the refined slot start in `grid` when a DCI is found.
    pub fn slot_dci(&mut self, words: &[u32], slot: u32, symbol: usize) -> (f32, i32, Option<Dci10>) {
        let (rbs, cfo) = (self.rbs, self.cfo_hz);
        let grid = &mut self.grid;
        let lead = (SLOT_LEAD_US * 16) as i32;
        let mut strongest = (0.0f32, lead);
        // Demodulate the CORESET symbol of the slot starting at `at`, false when it is outside the capture
        let receive =
            |grid: &mut NrSlot, at: i32| grid.receive(&words, at as f32, slot, cfo, symbol + 1) >> symbol & 1 == 1;
        for d in (-SLOT_SPAN..=SLOT_SPAN).step_by(SLOT_STEP) {
            if receive(grid, lead + d) {
                let metric = grid.dmrs_metric(symbol, rbs);
                if metric > strongest.0 {
                    strongest = (metric, lead + d);
                }
            }
        }
        let mut found = None;
        if receive(grid, strongest.1) {
            let corrected = strongest.1 + libm::roundf(grid.pdcch_timing(symbol, rbs)) as i32;
            // The phase step repeats every 256 samples at 15.36 MS/s, so try both neighbouring periods too
            let candidates = [
                strongest.1 - 4,
                strongest.1,
                strongest.1 + 4,
                corrected,
                corrected - STEP_PERIOD,
                corrected + STEP_PERIOD,
            ];
            for at in candidates {
                if found.is_none() && receive(grid, at) {
                    found = grid.find_dci(symbol, rbs, SI_RNTI).map(|dci| (dci, at));
                }
            }
        }
        let Some((dci, at)) = found else {
            return (strongest.0, strongest.1, None);
        };
        // Refine the slot start on the PDCCH DMRS of the decoded DCI
        let refined = if receive(grid, at) {
            at + libm::roundf(grid.pdcch_timing(symbol, rbs)) as i32
        } else {
            at
        };
        grid.receive(&words, refined as f32, slot, cfo, SLOT_SYMBOLS);
        (strongest.0, refined, Some(dci))
    }

    /// Demodulate the symbols of `slot` in the capture `words`, which started [`PART_LEAD_US`]
    /// before symbol `first`, with the slot start aligned on the PDSCH DMRS of `block`.
    /// Returns the demodulated symbols as bits, 0 without a DMRS symbol of `block` among them.
    pub fn slot_part(&mut self, words: &[u32], slot: u32, first: usize, block: &SibBlock) -> u16 {
        let mut start = (PART_LEAD_US * 16) as f32 - symbol_start(first) as f32;
        // The start predicted from the last DCI is within a few samples, and each pass removes the
        // error measured at the previous start.
        for _ in 0..2 {
            self.grid.receive(&words, start, slot, self.cfo_hz, SLOT_SYMBOLS);
            let Some(correction) = self.grid.sib_timing(block) else {
                return 0;
            };
            start += correction;
        }
        let symbols = self.grid.receive(&words, start, slot, self.cfo_hz, SLOT_SYMBOLS);
        if block.dmrs_in(symbols) { symbols } else { 0 }
    }
}

impl Acquirer {
    /// Return the best available crystal error for a PSS search, preferring the valid estimate, then the LTE
    /// measurement, and finally the stale estimate.
    fn search_crystal(&self) -> Option<CrystalError> {
        self.crystal.or(self.lte_crystal).or(self.stale_crystal)
    }

    /// Tune to `khz` and capture across the 20 ms SSB period for the strongest PSS matching `allowed`.
    /// Searches the frequency uncertainty of [`Self::search_crystal`] around the expected carrier offset.
    /// Returns the carrier offset, strongest PSS hit, and capture start time, or `None` if no PSS reaches [`PSS_MIN`].
    pub fn nr_sweep(
        &mut self,
        rx: &mut impl Capture,
        obs: &mut dyn Observer,
        khz: u32,
        gain: u8,
        allowed: u8,
    ) -> Option<(f32, PssHit, Micros)> {
        obs.progress(Progress::Searching {
            system: System::Nr,
            khz,
        });
        if !rx.tune(khz, 0) {
            return None;
        }
        rx.set_gain(gain);
        let expected = self.search_crystal();
        let cfo_hz = expected.map(|crystal| crystal.cfo_hz(khz));
        // Without a crystal error estimate, search only at the nominal LO frequency
        let offsets = sweep_offsets(expected.map_or(0.0, |crystal| crystal.cfo_sigma_hz(khz)));
        let base_cfo = cfo_hz.unwrap_or(0.0);
        obs.nr(&Event::Sweep {
            khz,
            gain,
            cfo_hz,
            offsets: offsets.len(),
        });
        let search = self.nr_search.get_or_insert_with(PssSearch::new);
        let mut strongest: Option<(PssHit, Micros)> = None;
        let mut at = rx.now() + 1_000;
        // Advance of the next capture and the part of the SSB period captured
        let mut step = 1_000;
        let mut covered = 0;
        for attempt in 0.. {
            if covered >= SSB_PERIOD_US {
                break;
            }
            // Step one capture length through the 20 ms SSB period per capture
            if attempt > 0 {
                at += SSB_PERIOD_US + step;
                let earliest = rx.now() + 2_000;
                while at < earliest {
                    at += SSB_PERIOD_US;
                }
            }
            if capture(rx, at, &mut self.words, &mut self.capture_words) {
                step = (self.words.len() as u64 / 16).saturating_sub(SWEEP_OVERLAP_US);
                let hit = search.correlate(&self.words, base_cfo, &offsets, allowed);
                if strongest.is_none_or(|(best, _)| hit.metric > best.metric) {
                    strongest = Some((hit, at));
                }
            } else {
                obs.nr(&Event::CaptureFailed { attempt });
            }
            covered += step;
        }
        let Some((hit, found_at)) = strongest.filter(|(hit, _)| hit.metric >= PSS_MIN) else {
            obs.nr(&Event::NoPss);
            return None;
        };
        obs.nr(&Event::Strongest(&hit));
        Some((hit.cfo_hz, hit, found_at))
    }

    /// Capture `delay_us` after a later PSS of the sweep's strongest SSB, returning the strongest
    /// PSS of that capture and its scheduled start.
    pub fn nr_timed_capture(
        &mut self,
        rx: &mut impl Capture,
        obs: &mut dyn Observer,
        base_cfo: f32,
        hit: PssHit,
        found_at: Micros,
        delay_us: i64,
    ) -> Option<(PssHit, Micros)> {
        let mut timed = (found_at + hit.micros() + 20_000).saturating_add_signed(delay_us);
        let earliest = rx.now() + 2_000;
        while timed < earliest {
            timed += 20_000;
        }
        if !capture(rx, timed, &mut self.words, &mut self.capture_words) {
            obs.nr(&Event::TimedCaptureFailed);
            return None;
        }
        let search = self.nr_search.get_or_insert_with(PssSearch::new);
        Some((
            search.correlate(&self.words, base_cfo, &CFO_STEPS_HZ, 1 << hit.nid2),
            timed,
        ))
    }

    /// Decode the MIB of the strongest SSB at `khz` among the `N_ID^(2)` set in `allowed` and derive
    /// its Type0-PDCCH occasions.
    ///
    /// # Errors
    /// [`Outcome::NoCell`] without a PSS, and [`Stage::Mib`] otherwise.
    pub fn nr_cell(
        &mut self,
        rx: &mut impl Capture,
        obs: &mut dyn Observer,
        khz: u32,
        gain: u8,
        allowed: u8,
    ) -> Result<Cell, Outcome> {
        let failed = Outcome::Decode {
            system: System::Nr,
            stage: Stage::Mib,
        };
        let (base_cfo, hit, found_at) = self.nr_sweep(rx, obs, khz, gain, allowed).ok_or(Outcome::NoCell)?;
        let (again, timed) = self
            .nr_timed_capture(rx, obs, base_cfo, hit, found_at, -(PSS_LEAD_US as i64))
            .ok_or(failed)?;
        let nid2 = again.nid2 as u16;
        let approx = again.sample() as i32;
        let mut ssb = SsbReceiver::new();
        let src = self.words.as_slice();
        let mut best = (0.0f32, approx);
        for d in (-SSB_SPAN..=SSB_SPAN).step_by(SSB_STEP) {
            if ssb.receive(&src, (approx + d) as f32, again.cfo_hz, 1).is_some() {
                let metric = ssb.pss_metric(nid2);
                if metric > best.0 {
                    best = (metric, approx + d);
                }
            }
        }
        let mut cfo = again.cfo_hz;
        for _ in 0..2 {
            let Some(residual) = ssb.receive(&src, best.1 as f32, cfo, 4) else {
                obs.nr(&Event::SsbOutsideCapture);
                return Err(failed);
            };
            cfo += residual;
        }
        ssb.receive(&src, best.1 as f32, cfo, 4);
        let cell = ssb.cell(nid2);
        // A co-channel cell biases the cyclic prefix estimate, so refine on the PBCH DMRS of `cell`
        for _ in 0..2 {
            cfo += ssb.pbch_cfo(cell.pci, u64::from(khz) * 1000);
            ssb.receive(&src, best.1 as f32, cfo, 4);
        }
        let Some(mib) = ssb.mib(cell.pci) else {
            obs.nr(&Event::PbchCrcFailed {
                pci: cell.pci,
                sss_ratio: cell.sss_ratio,
            });
            return Err(failed);
        };
        obs.nr(&Event::Mib {
            pci: cell.pci,
            cfo_hz: cfo,
            mib: &mib,
        });
        let pss_symbol = [2, 8, 16, 22][usize::from(mib.ssb_index) % 4];
        let pss_at = timed + (best.1.max(0) / 16) as u64;
        let frame = pss_at
            .saturating_sub(libm::roundf(symbol_us(pss_symbol)) as u64)
            .saturating_sub(if mib.half_frame { 5000 } else { 0 });
        Cell::new(khz, cell.pci, mib, cfo, frame).map_err(|event| {
            obs.nr(&event);
            failed
        })
    }

    /// SIB1 of `cell` from its Type0-PDCCH occasions over [`SIB_FRAMES`] frames.
    ///
    /// Captures shorter than [`super::WHOLE_WORDS`] hold part of a slot, and up to [`SIB_PART_CAPTURES`]
    /// of them are summed.
    /// After a capture with the DCI, the slot of that DCI is captured from its first symbol outside
    /// that capture and from its start in turn.
    /// A capture without the DCI is tried under each redundancy version.
    pub fn nr_sib1_block(&mut self, rx: &mut impl Capture, obs: &mut dyn Observer, cell: &mut Cell) -> Option<Vec<u8>> {
        let mut frames = u32::from(cell.sfn(0) % 2 != cell.parity);
        // Slot of the last SIB1 DCI from the frame start, and its PDSCH with the captures summed
        let mut kept: Option<(usize, SibBlock)> = None;
        // First symbol of the next capture when it starts after the PDCCH
        let mut later: Option<usize> = None;
        let mut searched = 0;
        for attempt in 0.. {
            let partial = self.partial();
            if attempt >= if partial { SIB_PART_CAPTURES } else { 2 * SIB_FRAMES } {
                break;
            }
            // The two Type0-PDCCH slots are captured in turn until one holds the SIB1 DCI
            let slots_from_frame = kept.as_ref().map_or(cell.n0 + searched % 2, |(slot, _)| *slot);
            if later.is_none() {
                searched += 1;
            }
            let slot = (slots_from_frame % 10) as u32;
            let earliest = rx.now() + 2_000;
            let lead = match later {
                Some(first) => (symbol_start(first) / 16) as i64 - PART_LEAD_US as i64,
                None => -(SLOT_LEAD_US as i64),
            };
            let mut at = cell.slot_start(frames, slots_from_frame).saturating_add_signed(lead);
            while at < earliest {
                at += 20_000;
                frames += 2;
            }
            if !capture(rx, at, &mut self.words, &mut self.capture_words) {
                obs.nr(&Event::SlotCaptureFailed {
                    sfn: cell.sfn(frames),
                    slot,
                });
                continue;
            }
            if let (Some(first), Some((_, block))) = (later.take(), kept.as_mut()) {
                let symbols = cell.slot_part(&self.words, slot, first, block);
                obs.nr(&Event::SlotPart { slot, symbols });
                if symbols != 0
                    && let Some(sib1) = block.add_any_rv(&cell.grid)
                {
                    return Some(sib1);
                }
                obs.nr(&Event::PdschCrcFailed { sfn: None, slot });
                continue;
            }
            let (metric, at, dci) = cell.slot_dci(&self.words, slot, cell.symbol);
            let Some(dci) = dci else {
                obs.nr(&Event::NoDci { slot, metric, at });
                continue;
            };
            obs.nr(&Event::Dci { slot, dci: &dci });
            if dci.other_si {
                continue;
            }
            cell.retime(at);
            // Whole captures are decoded one at a time
            let summed = kept.take().filter(|(_, block)| partial && block.assigned_by(&dci));
            let block = match summed {
                Some((_, block)) => Some(block),
                None => cell.grid.sib_block(&dci, cell.mib.dmrs_type_a_pos3, &[]),
            };
            let Some(mut block) = block else {
                obs.nr(&Event::PdschCrcFailed { sfn: None, slot });
                continue;
            };
            if let Some(sib1) = block.add(&cell.grid, dci.rv) {
                return Some(sib1);
            }
            obs.nr(&Event::PdschCrcFailed { sfn: None, slot });
            if self.partial() {
                let held = symbols_held(self.capture_words);
                later = block.dmrs_in(!0 << held).then_some(held);
                kept = Some((slots_from_frame, block));
            }
        }
        None
    }

    /// Acquire the strongest cell at `khz` whose SIB1 decodes, returning the cell and SIB1 bytes.
    /// Tries each `N_ID^(2)` in decreasing PSS order, because a co-channel cell can block the SIB1
    /// PDCCH of a stronger SSB.
    ///
    /// # Errors
    /// [`Outcome::NoCell`] without a PSS, [`Stage::Mib`] when no MIB decoded, and [`Stage::Sib1`]
    /// otherwise.
    pub fn nr_cell_sib1(
        &mut self,
        rx: &mut impl Capture,
        obs: &mut dyn Observer,
        khz: u32,
        gain: u8,
    ) -> Result<(Cell, Vec<u8>), Outcome> {
        let mut failure = None;
        let mut allowed = ALL_NID2;
        while allowed != 0 {
            let mut cell = match self.nr_cell(rx, obs, khz, gain, allowed) {
                Ok(cell) => cell,
                Err(outcome) => return Err(failure.unwrap_or(outcome)),
            };
            obs.progress(Progress::ReadingSib1 {
                system: System::Nr,
                pci: cell.pci,
            });
            if let Some(block) = self.nr_sib1_block(rx, obs, &mut cell) {
                return Ok((cell, block));
            }
            failure = Some(Outcome::Decode {
                system: System::Nr,
                stage: Stage::Sib1,
            });
            allowed &= !(1 << (cell.pci % 3));
        }
        Err(failure.unwrap_or(Outcome::NoCell))
    }

    /// Search the SI windows of the SI message at zero-based `index` of `sib1` over up to `windows`
    /// periods.
    /// Returns the message and the receiver time of the first frame boundary at or after the end of
    /// its window.
    /// Each window is captured one monitoring slot per frame and decoded after the window, because
    /// decoding one capture takes longer than a frame.
    /// A SIB1 capture before each window after the first realigns slot timing to the cell.
    /// `self.words` holds the capture of the returned message.
    ///
    /// Captures shorter than [`super::WHOLE_WORDS`] hold part of a slot, and the captures of one window
    /// with the same assignment are summed.
    /// From the first DCI of the message on, the frames of a window after the frame of that DCI
    /// are captured in its slot from the first symbol outside the capture of the DCI.
    /// Every second window holds the slot of the DCI from that symbol, decoded with the assignment
    /// of that DCI under each redundancy version.
    ///
    /// # Errors
    /// [`Stage::Si`] when the message did not decode, and [`Outcome::NeedsFullCapture`] after
    /// [`PART_WINDOWS`] windows captured in parts with the assignment known.
    pub fn nr_si_message(
        &mut self,
        rx: &mut impl Capture,
        obs: &mut dyn Observer,
        cell: &mut Cell,
        sib1: &NrSib1,
        index: usize,
        windows: u32,
    ) -> Result<(Vec<u8>, Micros), Outcome> {
        let failed = Outcome::Decode {
            system: System::Nr,
            stage: Stage::Si,
        };
        let si = sib1.si.get(index).ok_or(failed)?;
        // Monitoring slots of the SI search space, or the Type0 occasions of search space 0 (38.213 10.1)
        let search = match (sib1.other_si_read, sib1.other_si) {
            (false, _) => {
                obs.nr(&Event::SiUnsupported(SiUnsupported::SearchSpaceUnread));
                return Err(failed);
            }
            (true, Some(space)) => {
                let Some(search) = SiSearch::from_space(&space) else {
                    obs.nr(&Event::SiUnsupported(SiUnsupported::SearchSpace { id: space.id }));
                    return Err(failed);
                };
                search
            }
            (true, None) => SiSearch {
                period: 20,
                offset: cell.n0 + 10 * usize::from(cell.parity),
                duration: 2,
                symbol: cell.symbol,
            },
        };
        let allocations = sib1
            .allocations
            .get(..usize::from(sib1.allocation_count))
            .unwrap_or(&[]);
        obs.nr(&Event::SiSearch {
            index,
            period: si.period,
            window_slots: sib1.window_slots,
            search: &search,
            allocations: allocations.len(),
        });
        let window = SiWindow::new(index, sib1.window_slots, si.period);
        let window_frames = window.frames().min(WINDOW_CAPTURES_MAX as u32);
        let mut captures: Vec<SlotCapture> = Vec::with_capacity(window_frames as usize);
        let pos3 = cell.mib.dmrs_type_a_pos3;
        let mut found: Option<FoundSi> = None;
        // Windows captured in parts with the assignment known
        let mut parts = 0;
        for pass in 0..windows {
            if pass > 0 && self.nr_sib1_block(rx, obs, cell).is_none() {
                continue;
            }
            let mut frames = (rx.now().saturating_sub(cell.frame) / 10_000) as u32 + 1;
            while u32::from(cell.sfn(frames)) % window.period != window.frame {
                frames += 1;
            }
            let partial = self.partial();
            let held = symbols_held(self.capture_words);
            // A second-half capture without a DMRS symbol of the block cannot be equalized, so it is not scheduled
            let found_before = found.filter(|found| {
                partial
                    && cell
                        .grid
                        .sib_block(&found.dci, pos3, allocations)
                        .is_some_and(|block| block.dmrs_in(!0 << held))
            });
            let alone = parts % 2 == 1;
            let rotation = found_before.map_or(pass, |found| found.rotation);
            captures.clear();
            for frame in 0..window_frames {
                let sfn = cell.sfn(frames + frame);
                let Some(mut slot) = window.occasion(&search, frame, usize::from(sfn), rotation) else {
                    continue;
                };
                let mut first = None;
                if let Some(found) = found_before {
                    let repeats = window.contains(frame, found.slot) && search.monitors(usize::from(sfn), found.slot);
                    if frame == found.frame {
                        slot = found.slot;
                        first = alone.then_some(held);
                    } else if !alone && frame > found.frame && repeats {
                        slot = found.slot;
                        first = Some(held);
                    }
                }
                let mut words = bulk_vec::<u32>(CAPTURE_WORDS);
                if words.capacity() < CAPTURE_WORDS {
                    obs.nr(&Event::NoMemory);
                    break;
                }
                let lead = match first {
                    Some(first) => (symbol_start(first) / 16) as i64 - PART_LEAD_US as i64,
                    None => -(SLOT_LEAD_US as i64),
                };
                let at = cell.slot_start(frames + frame, slot).saturating_add_signed(lead);
                if capture(rx, at, &mut words, &mut self.capture_words) {
                    captures.push(SlotCapture {
                        frame,
                        slot,
                        first,
                        words,
                    });
                } else {
                    obs.nr(&Event::SlotCaptureFailed { sfn, slot: slot as u32 });
                }
            }
            let mut dcis = 0;
            // PDSCH of the message with the captures of this window summed
            let mut block: Option<SibBlock> = None;
            for SlotCapture {
                frame,
                slot,
                first,
                words,
            } in &captures
            {
                let (frame, sfn, slot) = (*frame, cell.sfn(frames + frame), *slot as u32);
                let message = if let Some(first) = *first {
                    if block.is_none() {
                        block = found.and_then(|found| cell.grid.sib_block(&found.dci, pos3, allocations));
                    }
                    let Some(block) = block.as_mut() else {
                        continue;
                    };
                    let symbols = cell.slot_part(words, slot, first, block);
                    obs.nr(&Event::SlotPart { slot, symbols });
                    if symbols == 0 {
                        continue;
                    }
                    block.add_any_rv(&cell.grid)
                } else {
                    let (_, _, Some(dci)) = cell.slot_dci(words, slot, search.symbol) else {
                        continue;
                    };
                    obs.nr(&Event::Dci { slot, dci: &dci });
                    dcis += 1;
                    // The parts summed over a window are those of the SI message
                    if partial && !dci.other_si {
                        continue;
                    }
                    let rows = if dci.other_si { allocations } else { &[] };
                    let summed = block.take().filter(|block| block.assigned_by(&dci));
                    let mut added = match summed {
                        Some(block) => Some(block),
                        None => cell.grid.sib_block(&dci, pos3, rows),
                    };
                    let message = added.as_mut().and_then(|block| block.add(&cell.grid, dci.rv));
                    if partial {
                        block = added;
                        if message.is_none() {
                            found = Some(FoundSi {
                                dci,
                                rotation,
                                frame,
                                slot: slot as usize,
                            });
                        }
                    }
                    if message.is_some() && !dci.other_si {
                        continue;
                    }
                    message
                };
                let Some(message) = message else {
                    obs.nr(&Event::PdschCrcFailed { sfn: Some(sfn), slot });
                    continue;
                };
                obs.nr(&Event::SiMessage {
                    sfn,
                    slot,
                    message: &message,
                });
                self.words.clear();
                self.words.extend_from_slice(words);
                return Ok((message, cell.slot_start(frames + window.frames(), 0)));
            }
            obs.nr(&Event::Window {
                sfn: cell.sfn(frames),
                dcis,
                captures: captures.len(),
            });
            if partial && found.is_some() {
                parts += 1;
                if parts >= PART_WINDOWS {
                    return Err(Outcome::NeedsFullCapture {
                        system: System::Nr,
                        pci: cell.pci,
                    });
                }
            }
        }
        Err(failed)
    }

    /// Acquire time from the strongest NR cell at `khz` whose SIB1 decodes: MIB, SIB1, then the SI
    /// window of SIB9.
    pub fn nr_time(&mut self, rx: &mut impl Capture, obs: &mut dyn Observer, khz: u32, gain: u8) -> Outcome {
        let (mut cell, block) = match self.nr_cell_sib1(rx, obs, khz, gain) {
            Ok(found) => found,
            Err(outcome) => return outcome,
        };
        let Some(sib1) = parse_nr_sib1(&block) else {
            return Outcome::Decode {
                system: System::Nr,
                stage: Stage::Sib1,
            };
        };
        let Some(index) = sib1.sib9() else {
            return Outcome::NoTimeBlock;
        };
        if !sib1.si[index].broadcasting {
            return Outcome::OnRequestOnly;
        }
        let pci = cell.pci;
        obs.progress(Progress::WaitingForTime {
            system: System::Nr,
            pci,
        });
        let failed = Outcome::Decode {
            system: System::Nr,
            stage: Stage::Si,
        };
        let (message, boundary) = match self.nr_si_message(rx, obs, &mut cell, &sib1, index, TIME_WINDOWS) {
            Ok(decoded) => decoded,
            Err(outcome) => return outcome,
        };
        match parse_nr_system_information(&message).and_then(|info| info.sib9) {
            Some(Some(time)) => Outcome::Time(TimeBlock {
                system: System::Nr,
                pci,
                time,
                boundary,
            }),
            Some(None) => Outcome::NoTimeBlock,
            None => failed,
        }
    }
}
