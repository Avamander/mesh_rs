//! Cell scan over the bands of a cell band preset: LTE carriers on the 100 kHz channel raster and NR SSBs on the
//! synchronisation raster, tuned one raster point at a time, with the MIB and SIB1 of each detected cell decoded.

use alloc::vec::Vec;

use super::super::nr_rrc::parse_nr_sib1;
use super::super::rrc::parse_sib1;
use super::{Acquirer, Capture, Observer, Progress, System, lte, nr};

/// Downlink range of one band inside the tuning range of the S3 receiver
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Band {
    pub system: System,
    /// LTE operating band or NR band number
    pub number: u8,
    pub low_khz: u32,
    pub high_khz: u32,
}

const fn band(system: System, number: u8, low_mhz: u32, high_mhz: u32) -> Band {
    Band {
        system,
        number,
        low_khz: low_mhz * 1000,
        high_khz: high_mhz * 1000,
    }
}

// FDD downlink ranges of 36.101 Table 5.5-1 and 38.101-1 Table 5.2-1, clipped to the tuning ranges of 1840 to 1880,
// 1930 to 2020, 2110 to 2200, 2350 to 2360 and 2620 to 2690 MHz.
// Bands n40 and n41 are left out because their SSBs use 30 kHz subcarriers, which the NR search does not detect.
const LTE_1: Band = band(System::Lte, 1, 2110, 2170);
const LTE_2: Band = band(System::Lte, 2, 1930, 1990);
/// Band 3 from 1805 MHz, clipped
const LTE_3: Band = band(System::Lte, 3, 1840, 1880);
const LTE_7: Band = band(System::Lte, 7, 2620, 2690);
const LTE_25: Band = band(System::Lte, 25, 1930, 1995);
const LTE_30: Band = band(System::Lte, 30, 2350, 2360);
/// Band 66, which contains band 4
const LTE_66: Band = band(System::Lte, 66, 2110, 2200);
const NR_1: Band = band(System::Nr, 1, 2110, 2170);
const NR_2: Band = band(System::Nr, 2, 1930, 1990);
/// Band n3 from 1805 MHz, clipped
const NR_3: Band = band(System::Nr, 3, 1840, 1880);
const NR_7: Band = band(System::Nr, 7, 2620, 2690);
const NR_25: Band = band(System::Nr, 25, 1930, 1995);
const NR_30: Band = band(System::Nr, 30, 2350, 2360);
const NR_66: Band = band(System::Nr, 66, 2110, 2200);
const NR_70: Band = band(System::Nr, 70, 1995, 2020);

/// Cell band preset of one country or region, named as in the radio presets
#[derive(Debug, PartialEq, Eq)]
pub struct Preset {
    pub name: &'static str,
    pub bands: &'static [Band],
}

/// Cell band presets.
/// Mobile licences in these countries are technology neutral, so each FDD band of the allocation is listed for LTE
/// and NR.
pub const PRESETS: &[Preset] = &[
    // ACMA spectrum licences in the 1800 MHz, 2 GHz and 2.5 GHz FDD bands
    Preset {
        name: "Australia",
        bands: &[LTE_1, LTE_3, LTE_7, NR_1, NR_3, NR_7],
    },
    // RSM PIB 23 mobile service bands, 1800, 2100 and 2600 MHz FDD
    Preset {
        name: "New Zealand",
        bands: &[LTE_1, LTE_3, LTE_7, NR_1, NR_3, NR_7],
    },
    // FCC PCS with G block, AWS-1 and AWS-3, WCS and AWS-4 with H block, and ISED 2500 MHz FDD.
    // Bands 2 and 4 lie inside bands 25 and 66.
    Preset {
        name: "USA/Canada",
        bands: &[LTE_7, LTE_25, LTE_30, LTE_66, NR_7, NR_25, NR_30, NR_66, NR_70],
    },
    // Subtel concessions in PCS 1900, AWS and 2600 MHz FDD
    Preset {
        name: "Chile",
        bands: &[LTE_2, LTE_7, LTE_66, NR_2, NR_7, NR_66],
    },
    // ARFM licences in 1800 and 2100 MHz, and the 2500 to 2600 MHz award is TDD band 41
    Preset {
        name: "Vietnam",
        bands: &[LTE_1, LTE_3, NR_1, NR_3],
    },
    // CEPT harmonised 1800 MHz, 2 GHz and 2.6 GHz FDD bands, and Ofcom licences in the same bands
    Preset {
        name: "EU/UK",
        bands: &[LTE_1, LTE_3, LTE_7, NR_1, NR_3, NR_7],
    },
    // CTU licences in 1800, 2100 and 2600 MHz FDD
    Preset {
        name: "Czech Republic",
        bands: &[LTE_1, LTE_3, LTE_7, NR_1, NR_3, NR_7],
    },
    // ANACOM multiband auction licences in 1800, 2100 and 2600 MHz FDD
    Preset {
        name: "Portugal",
        bands: &[LTE_1, LTE_3, LTE_7, NR_1, NR_3, NR_7],
    },
    // ComCom mobile licences in 1800, 2100 and 2600 MHz FDD
    Preset {
        name: "Switzerland",
        bands: &[LTE_1, LTE_3, LTE_7, NR_1, NR_3, NR_7],
    },
    // RDI (Agentschap Telecom) licences in 1800, 2100 and 2600 MHz FDD
    Preset {
        name: "Netherlands",
        bands: &[LTE_1, LTE_3, LTE_7, NR_1, NR_3, NR_7],
    },
];

/// Preset named `name`, compared without ASCII case
#[must_use]
pub fn preset(name: &[u8]) -> Option<&'static Preset> {
    PRESETS
        .iter()
        .find(|preset| preset.name.as_bytes().eq_ignore_ascii_case(name))
}

/// Most bands scanned, which holds the union of all presets
pub const SCAN_BANDS: usize = 16;

/// Bands of one scan
pub type Bands = heapless::Vec<Band, SCAN_BANDS>;

/// Whether `outer` is a band of the same system as `inner` whose range contains the range of `inner`
fn covers(outer: &Band, inner: &Band) -> bool {
    outer.system == inner.system && outer.low_khz <= inner.low_khz && inner.high_khz <= outer.high_khz
}

/// Bands scanned with `preset`, or with the union of all presets when `preset` is `None`.
/// A band whose range lies inside a wider band of the same system is left out, and so is a repeated range.
#[must_use]
pub fn bands(preset: Option<&Preset>) -> Bands {
    match preset {
        Some(preset) => merged(preset.bands.iter()),
        None => merged(PRESETS.iter().flat_map(|preset| preset.bands)),
    }
}

/// `candidates` without the bands that lie inside a wider band and without repeated ranges
fn merged<'a>(candidates: impl Iterator<Item = &'a Band> + Clone) -> Bands {
    let mut bands = Bands::new();
    for band in candidates.clone() {
        let wider = candidates
            .clone()
            .any(|other| covers(other, band) && !covers(band, other));
        let repeated = bands.iter().any(|kept| covers(kept, band));
        if !wider && !repeated {
            let _ = bands.push(*band);
        }
    }
    bands
}

/// LTE channel raster step (36.101 5.7.2)
const LTE_RASTER_KHZ: u32 = 100;
/// Half the narrowest LTE carrier, 1.4 MHz, the closest carrier centre to a band edge
const LTE_EDGE_KHZ: u32 = 700;
/// NR synchronisation raster below 3 GHz, `N * 1200 + M * 50` kHz with M of 1, 3 or 5 (38.104 5.4.3.1)
const NR_RASTER_KHZ: u32 = 1200;
const NR_M_KHZ: [u32; 3] = [50, 150, 250];
/// Half the SSB width of 240 subcarriers at 15 kHz, the closest SSB centre to a band edge
const NR_EDGE_KHZ: u32 = 1800;

/// LTE carrier centres of `band` in kHz
fn lte_raster(band: &Band) -> impl Iterator<Item = u32> {
    let first = (band.low_khz + LTE_EDGE_KHZ).div_ceil(LTE_RASTER_KHZ) * LTE_RASTER_KHZ;
    let last = band.high_khz - LTE_EDGE_KHZ;
    (first..=last).step_by(LTE_RASTER_KHZ as usize)
}

/// NR SSB centres of `band` in kHz
fn nr_raster(band: &Band) -> impl Iterator<Item = u32> {
    let low = band.low_khz + NR_EDGE_KHZ;
    let high = band.high_khz - NR_EDGE_KHZ;
    (low / NR_RASTER_KHZ..=high / NR_RASTER_KHZ)
        .flat_map(|n| NR_M_KHZ.iter().map(move |m| n * NR_RASTER_KHZ + m))
        .filter(move |khz| (low..=high).contains(khz))
}

/// Time block listing in the SIB1 of a detected cell
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Listing {
    /// SIB1 did not decode
    Unknown,
    /// SIB1 schedules no time block, or the LTE cell is TDD
    None,
    /// The time block is broadcast in an SI message with `si-Periodicity` `period` in frames
    Broadcast { period: u16 },
    /// NR SIB1 marks the SI message of SIB9 as sent on request only
    OnRequest,
}

/// Cell detected by a scan
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Found {
    pub system: System,
    /// LTE carrier centre or NR SSB centre
    pub khz: u32,
    pub pci: u16,
    pub listing: Listing,
    /// PSS correlation metric of the detection
    pub strength: f32,
}

/// Observer that forwards every event and records the metric of the strongest NR PSS
struct Tap<'a> {
    inner: &'a mut dyn Observer,
    nr_metric: f32,
}

impl Observer for Tap<'_> {
    fn progress(&mut self, progress: Progress) {
        self.inner.progress(progress);
    }

    fn lte(&mut self, event: &lte::Event<'_>) {
        self.inner.lte(event);
    }

    fn nr(&mut self, event: &nr::Event<'_>) {
        if let nr::Event::Strongest(hit) = event {
            self.nr_metric = hit.metric;
        }
        self.inner.nr(event);
    }
}

impl Acquirer {
    /// Scan `bands` in order and pass each cell whose MIB decodes to `found`.
    /// A [`crate::cell::request::stop`] ends the scan at the next raster point.
    pub fn scan(
        &mut self,
        rx: &mut impl Capture,
        obs: &mut dyn Observer,
        bands: &[Band],
        found: &mut dyn FnMut(Found),
    ) {
        let stopping = crate::cell::request::stopping;
        for band in bands {
            obs.progress(Progress::Scanning {
                system: band.system,
                band: band.number,
            });
            match band.system {
                System::Lte => {
                    for khz in lte_raster(band) {
                        if stopping() {
                            return;
                        }
                        if let Some(cell) = self.scan_lte(rx, obs, khz) {
                            found(cell);
                        }
                    }
                }
                System::Nr => {
                    for khz in nr_raster(band) {
                        if stopping() {
                            return;
                        }
                        if let Some(cell) = self.scan_nr(rx, obs, khz) {
                            found(cell);
                        }
                    }
                }
            }
        }
    }

    /// LTE cell at `khz` with its SIB1 listing, `None` when no MIB decodes
    fn scan_lte(&mut self, rx: &mut impl Capture, obs: &mut dyn Observer, khz: u32) -> Option<Found> {
        let synced = self.lte_sync(rx, obs, khz, lte::GAIN).ok()?;
        let mut camp = lte::Camp::new(&synced, khz);
        let mut block = Vec::new();
        let listing = if self.lte_sib1_block(rx, obs, &mut camp, &mut block) {
            match parse_sib1(&block) {
                Some(sib1) if sib1.tdd => Listing::None,
                Some(sib1) => sib1
                    .sib16
                    .map_or(Listing::None, |(_, period)| Listing::Broadcast { period }),
                None => Listing::Unknown,
            }
        } else {
            Listing::Unknown
        };
        Some(Found {
            system: System::Lte,
            khz,
            pci: synced.cell.pci,
            listing,
            strength: synced.cell.pss.metric,
        })
    }

    /// NR cell at `khz` with its SIB1 listing, `None` when no MIB decodes
    fn scan_nr(&mut self, rx: &mut impl Capture, obs: &mut dyn Observer, khz: u32) -> Option<Found> {
        let mut tap = Tap {
            inner: obs,
            nr_metric: 0.0,
        };
        let mut cell = self.nr_cell(rx, &mut tap, khz, nr::GAIN, nr::ALL_NID2).ok()?;
        let sib1 = self
            .nr_sib1_block(rx, &mut tap, &mut cell)
            .and_then(|block| parse_nr_sib1(&block));
        let listing = match sib1 {
            Some(sib1) => match sib1.sib9() {
                Some(index) if sib1.si[index].broadcasting => Listing::Broadcast {
                    period: sib1.si[index].period,
                },
                Some(_) => Listing::OnRequest,
                None => Listing::None,
            },
            None => Listing::Unknown,
        };
        Some(Found {
            system: System::Nr,
            khz,
            pci: cell.pci,
            listing,
            strength: tap.nr_metric,
        })
    }
}
