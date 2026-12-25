//! Unaligned PER decoding (X.691) of the NR BCCH-DL-SCH messages that carry broadcast time: the
//! SIB1 fields that locate SIB9, the PLMN and the SI scheduling, and SystemInformation with SIB9
//! (38.331 6.2.2, 6.3.1).

use super::rrc::{Bits, Sib16, parse_sib16};

/// `maxSI-Message`
pub const MAX_SI: usize = 32;
/// Index of `sibType9` in the root of `SIB-TypeInfo.type`
const SIB_TYPE_9: u16 = 7;
/// `si-Periodicity` values in frames
const PERIODS: [u16; 7] = [8, 16, 32, 64, 128, 256, 512];
/// `si-WindowLength` values in slots
const WINDOWS: [u16; 11] = [5, 10, 20, 40, 80, 160, 320, 640, 1280, 2560, 5120];
/// `monitoringSlotPeriodicityAndOffset` periods in slots
const SEARCH_PERIODS: [u16; 15] = [1, 2, 4, 5, 8, 10, 16, 20, 40, 80, 160, 320, 640, 1280, 2560];
/// `maxNrofDL-Allocations`
pub const MAX_ALLOCATIONS: usize = 16;

/// SI message of SIB1's `schedulingInfoList`
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct NrSiMessage {
    /// `si-Periodicity` in frames
    pub period: u16,
    /// `si-BroadcastStatus` is `broadcasting`
    pub broadcasting: bool,
    /// Root `SIB-TypeInfo.type` indices of the carried SIBs as bits, bit 0 for SIB2
    pub types: u16,
}

/// Common search space of `searchSpaceOtherSystemInformation` (38.331 6.3.2 `SearchSpace`)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct NrSearchSpace {
    pub id: u8,
    pub coreset: u8,
    /// Monitoring period and offset in slots
    pub period: u16,
    pub offset: u16,
    /// Consecutive monitored slots per period
    pub duration: u16,
    /// `monitoringSymbolsWithinSlot`, bit 13 for symbol 0
    pub symbols: u16,
    /// PDCCH candidates for aggregation levels 1, 2, 4, 8 and 16
    pub candidates: [u8; 5],
}

/// Row of `pdsch-TimeDomainAllocationList` (38.331 6.3.2 `PDSCH-TimeDomainResourceAllocation`)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct PdschAllocation {
    pub k0: u8,
    pub type_b: bool,
    /// First symbol and symbol count from `startSymbolAndLength` (38.214 5.1.2.1)
    pub start: u8,
    pub length: u8,
}

/// PLMN, SI scheduling and SI message PDCCH and PDSCH configuration from NR SIB1
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NrSib1 {
    pub mcc: Option<u16>,
    pub mnc: u16,
    /// `si-WindowLength` in slots
    pub window_slots: u16,
    pub si: [NrSiMessage; MAX_SI],
    pub si_count: u8,
    /// Search space of SI messages, `None` for search space 0 or a configuration that was not read
    pub other_si: Option<NrSearchSpace>,
    /// `searchSpaceOtherSystemInformation` was read
    pub other_si_read: bool,
    /// `pdsch-TimeDomainAllocationList`, empty when absent or not read
    pub allocations: [PdschAllocation; MAX_ALLOCATIONS],
    pub allocation_count: u8,
}

impl NrSiMessage {
    /// The message carries SIB9
    #[must_use]
    pub fn sib9(&self) -> bool {
        self.types >> SIB_TYPE_9 & 1 == 1
    }
}

impl NrSib1 {
    /// Zero-based index of the SI message carrying SIB9
    #[must_use]
    pub fn sib9(&self) -> Option<usize> {
        self.si[..usize::from(self.si_count)].iter().position(NrSiMessage::sib9)
    }
}

/// SIB1 from an NR BCCH-DL-SCH message, `None` for a SystemInformation message or a truncated
/// SIB1, and `si_count` 0 when SIB1 has no `si-SchedulingInfo`.
#[must_use]
pub fn parse_nr_sib1(data: &[u8]) -> Option<NrSib1> {
    let mut b = Bits::new(data);
    // BCCH-DL-SCH-MessageType c1, then systemInformationBlockType1
    if b.bit()? || !b.bit()? {
        return None;
    }
    let present = b.bits(11)?;
    let has = |n: u32| present >> (10 - n) & 1 == 1;
    if has(0) {
        skip_cell_selection_info(&mut b)?;
    }
    let (mcc, mnc) = cell_access_related_info(&mut b)?;
    if has(1) {
        let offset = b.bit()?;
        b.skip(2 + 3 + if offset { 4 } else { 0 })?;
    }
    let mut sib1 = NrSib1 {
        mcc,
        mnc,
        window_slots: 0,
        si: [NrSiMessage::default(); MAX_SI],
        si_count: 0,
        other_si: None,
        other_si_read: false,
        allocations: [PdschAllocation::default(); MAX_ALLOCATIONS],
        allocation_count: 0,
    };
    if !has(2) {
        return Some(sib1);
    }
    let extended = b.bit()?;
    let options = b.bits(3)?;
    let count = b.constrained(MAX_SI as u64)? as usize + 1;
    for slot in sib1.si.iter_mut().take(count) {
        let broadcasting = !b.bit()?;
        let period = *PERIODS.get(b.constrained(PERIODS.len() as u64)? as usize)?;
        let mut types = 0u16;
        let entries = b.constrained(32)? as usize + 1;
        for _ in 0..entries {
            let options = b.bits(2)?;
            // Extension values of the extensible `type` are normally small numbers
            if b.bit()? {
                b.small()?;
            } else {
                types |= 1 << b.bits(4)?;
            }
            b.skip(if options & 2 != 0 { 5 } else { 0 })?;
        }
        *slot = NrSiMessage {
            period,
            broadcasting,
            types,
        };
    }
    sib1.si_count = count as u8;
    sib1.window_slots = *WINDOWS.get(b.constrained(WINDOWS.len() as u64)? as usize)?;
    // `si-RequestConfig` and `si-RequestConfigSUL` are not decoded, so later fields cannot be located
    if options & 0b110 != 0 || !has(3) {
        return Some(sib1);
    }
    b.skip(if options & 1 != 0 { 24 } else { 0 })?;
    if extended {
        skip_extensions(&mut b)?;
    }
    if serving_cell_config_common(&mut b, &mut sib1).is_none() {
        sib1.other_si = None;
        sib1.other_si_read = false;
        sib1.allocation_count = 0;
    }
    Some(sib1)
}

/// Read the SI search space and PDSCH time allocations from `servingCellConfigCommon`, the first
/// fields of `initialDownlinkBWP` in `downlinkConfigCommon` (38.331 6.3.2).
fn serving_cell_config_common(b: &mut Bits<'_>, sib1: &mut NrSib1) -> Option<()> {
    // ServingCellConfigCommonSIB extension bit and 4 optional fields, DownlinkConfigCommonSIB
    // extension bit.
    b.skip(1 + 4 + 1)?;
    let bands = b.constrained(8)? as usize + 1;
    for _ in 0..bands {
        let band = b.bit()?;
        let pmax = b.bit()?;
        b.skip(if band { 10 } else { 0 })?;
        if pmax {
            let values = b.constrained(8)? as usize + 1;
            for _ in 0..values {
                let additional = b.bit()?;
                b.skip(if additional { 6 } else { 0 } + 3)?;
            }
        }
    }
    b.skip(12)?;
    let carriers = b.constrained(5)? as usize + 1;
    for _ in 0..carriers {
        let extended = b.bit()?;
        b.skip(12 + 3 + 9)?;
        if extended {
            skip_extensions(b)?;
        }
    }
    // BWP-DownlinkCommon extension bit and 2 optional fields, then `genericParameters`
    let _extended = b.bit()?;
    let pdcch = b.bit()?;
    let pdsch = b.bit()?;
    let _cyclic_prefix = b.bit()?;
    b.skip(16 + 3)?;
    if pdcch && b.bit()? {
        pdcch_config_common(b, sib1)?;
    }
    if pdsch && b.bit()? {
        let extended = b.bit()?;
        if b.bit()? {
            let count = b.constrained(MAX_ALLOCATIONS as u64)? as usize + 1;
            for row in sib1.allocations.iter_mut().take(count) {
                let k0 = if b.bit()? { b.constrained(33)? as u8 } else { 0 };
                let type_b = b.bit()?;
                let (start, length) = sliv(b.bits(7)? as u8);
                *row = PdschAllocation {
                    k0,
                    type_b,
                    start,
                    length,
                };
            }
            sib1.allocation_count = count as u8;
        }
        if extended {
            skip_extensions(b)?;
        }
    }
    Some(())
}

/// First symbol and length of a PDSCH start and length indicator (38.214 5.1.2.1)
fn sliv(value: u8) -> (u8, u8) {
    let (high, low) = (value / 14, value % 14);
    if high + low < 14 {
        (low, high + 1)
    } else {
        (13 - low, 15 - high)
    }
}

/// Read `searchSpaceOtherSystemInformation` and its entry of `commonSearchSpaceList` from
/// `PDCCH-ConfigCommon`.
fn pdcch_config_common(b: &mut Bits<'_>, sib1: &mut NrSib1) -> Option<()> {
    let extended = b.bit()?;
    let present = b.bits(8)?;
    let has = |n: u32| present >> (7 - n) & 1 == 1;
    b.skip(if has(0) { 4 } else { 0 })?;
    if has(1) {
        skip_control_resource_set(b)?;
    }
    b.skip(if has(2) { 4 } else { 0 })?;
    let mut spaces = [None; 4];
    if has(3) {
        let count = b.constrained(4)? as usize + 1;
        for space in spaces.iter_mut().take(count) {
            *space = Some(search_space(b)?);
        }
    }
    b.skip(if has(4) { 6 } else { 0 })?;
    let id = if has(5) { b.constrained(40)? as u8 } else { 0 };
    // `pagingSearchSpace` and `ra-SearchSpace`
    b.skip(if has(6) { 6 } else { 0 } + if has(7) { 6 } else { 0 })?;
    if extended {
        skip_extensions(b)?;
    }
    sib1.other_si_read = true;
    if id != 0 {
        sib1.other_si = spaces.iter().flatten().find(|space| space.id == id).copied();
        if sib1.other_si.is_none() {
            sib1.other_si_read = false;
        }
    }
    Some(())
}

/// Skip a `ControlResourceSet` without TCI state lists
fn skip_control_resource_set(b: &mut Bits<'_>) -> Option<()> {
    let extended = b.bit()?;
    let present = b.bits(4)?;
    if present & 0b1100 != 0 {
        return None;
    }
    b.skip(4 + 45 + 2)?;
    if !b.bit()? {
        let shift = b.bit()?;
        b.skip(2 + 2 + if shift { 9 } else { 0 })?;
    }
    b.skip(1 + if present & 1 != 0 { 16 } else { 0 })?;
    if extended {
        skip_extensions(b)?;
    }
    Some(())
}

/// `SearchSpace` with a common search space type for DCI formats 0_0 and 1_0 only
fn search_space(b: &mut Bits<'_>) -> Option<NrSearchSpace> {
    let present = b.bits(6)?;
    let has = |n: u32| present >> (5 - n) & 1 == 1;
    let mut space = NrSearchSpace {
        id: b.constrained(40)? as u8,
        duration: 1,
        ..NrSearchSpace::default()
    };
    if has(0) {
        space.coreset = b.constrained(12)? as u8;
    }
    if has(1) {
        let choice = b.constrained(SEARCH_PERIODS.len() as u64)? as usize;
        space.period = SEARCH_PERIODS[choice];
        space.offset = b.constrained(u64::from(space.period))? as u16;
    }
    if has(2) {
        space.duration = b.constrained(2558)? as u16 + 2;
    }
    if has(3) {
        space.symbols = b.bits(14)? as u16;
    }
    if has(4) {
        for level in &mut space.candidates {
            // `n0` to `n6`, then `n8`
            let code = b.bits(3)? as u8;
            *level = if code == 7 { 8 } else { code };
        }
    }
    if has(5) {
        if b.bit()? {
            let extended = b.bit()?;
            b.skip(1)?;
            if extended {
                skip_extensions(b)?;
            }
        } else {
            let formats = b.bits(5)?;
            if formats & 0b01111 != 0 {
                return None;
            }
            if formats != 0 && b.bit()? {
                skip_extensions(b)?;
            }
        }
    }
    Some(space)
}

/// Skip `cellSelectionInfo`
fn skip_cell_selection_info(b: &mut Bits<'_>) -> Option<()> {
    let present = b.bits(4)?;
    let mut width = 6;
    for (bit, field) in [(8, 3), (4, 6), (2, 5), (1, 3)] {
        if present & bit != 0 {
            width += field;
        }
    }
    b.skip(width)
}

/// MCC and MNC of the first PLMN of `cellAccessRelatedInfo`, with the rest skipped
fn cell_access_related_info(b: &mut Bits<'_>) -> Option<(Option<u16>, u16)> {
    let extended = b.bit()?;
    // `cellReservedForOtherUse` has a single value, encoded in zero bits
    let _reserved_other = b.bit()?;
    let infos = b.constrained(12)? as usize + 1;
    let mut first = None;
    for _ in 0..infos {
        let info_extended = b.bit()?;
        let options = b.bits(2)?;
        let plmns = b.constrained(12)? as usize + 1;
        for _ in 0..plmns {
            let has_mcc = b.bit()?;
            let mcc = if has_mcc { Some(digits(b, 3)?) } else { None };
            let mnc_digits = if b.bit()? { 3 } else { 2 };
            let mnc = digits(b, mnc_digits)?;
            first.get_or_insert((mcc, mnc));
        }
        b.skip(if options & 2 != 0 { 24 } else { 0 } + if options & 1 != 0 { 8 } else { 0 } + 36 + 1)?;
        if info_extended {
            skip_extensions(b)?;
        }
    }
    if extended {
        skip_extensions(b)?;
    }
    first
}

/// Decimal value of `count` 4-bit digits
fn digits(b: &mut Bits<'_>, count: usize) -> Option<u16> {
    let mut value = 0u16;
    for _ in 0..count {
        value = value * 10 + b.bits(4)? as u16;
    }
    Some(value)
}

/// Skip the extension additions of an extensible SEQUENCE whose extension bit is set: the
/// addition bitmap and an open type for each present addition (X.691 19.7 to 19.9).
fn skip_extensions(b: &mut Bits<'_>) -> Option<()> {
    let additions = b.small()? as usize + 1;
    let mut present = 0;
    for _ in 0..additions {
        present += usize::from(b.bit()?);
    }
    for _ in 0..present {
        let length = b.length()?;
        b.skip(8 * length)?;
    }
    Some(())
}

/// Blocks of an NR SystemInformation message up to SIB9 or the first root block other than SIB9
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NrSystemInfo {
    /// Root `sib-TypeAndInfo` alternatives as bits, bit 0 for SIB2
    pub types: u16,
    /// Extension alternatives as bits, bit 0 for `sib10-r16`
    pub extensions: u32,
    /// SIB9 `timeInfo`, `Some(None)` for a SIB9 without it
    pub sib9: Option<Option<Sib16>>,
    /// Blocks after the first root block other than SIB9 were not read, because a root block has no
    /// length field.
    pub truncated: bool,
}

/// Blocks of an NR BCCH-DL-SCH SystemInformation message, `None` for SIB1 or a truncated message
#[must_use]
pub fn parse_nr_system_information(data: &[u8]) -> Option<NrSystemInfo> {
    let mut b = Bits::new(data);
    // c1, systemInformation, criticalExtensions systemInformation
    if b.bit()? || b.bit()? || b.bit()? {
        return None;
    }
    let _options = b.bits(2)?;
    let count = b.constrained(32)? as usize + 1;
    let mut info = NrSystemInfo {
        types: 0,
        extensions: 0,
        sib9: None,
        truncated: false,
    };
    for index in 0..count {
        if b.bit()? {
            let extension = b.small()?;
            info.extensions |= 1u32.checked_shl(extension as u32).unwrap_or(0);
            let length = b.length()?;
            b.skip(8 * length)?;
            continue;
        }
        let root = b.bits(3)? as u16;
        info.types |= 1 << root;
        if root == SIB_TYPE_9 {
            info.sib9 = Some(parse_sib16(&mut b)?);
            return Some(info);
        }
        info.truncated = index + 1 < count;
        return Some(info);
    }
    Some(info)
}
