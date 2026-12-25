//! Unaligned PER decoding (X.691) of the LTE BCCH-DL-SCH messages that carry broadcast time:
//! SystemInformationBlockType1 for the SI scheduling, and SystemInformation with SIB16
//! (36.331 6.2.2, 6.3.1).

/// Index of `sibType16-v1130` in the root of `SIB-Type`
const SIB_TYPE_16: u8 = 13;
/// Index of `sib16-v1130` among the extension alternatives of `sib-TypeAndInfo`
const SIB_INFO_16: u8 = 4;
/// `si-WindowLength` values in milliseconds
const WINDOWS_MS: [u8; 7] = [1, 2, 5, 10, 15, 20, 40];

/// Bit reader over a byte string, most significant bit first
pub(crate) struct Bits<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Bits<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }

    pub(crate) fn bit(&mut self) -> Option<bool> {
        let byte = self.data.get(self.at / 8)?;
        let bit = byte >> (7 - self.at % 8) & 1 == 1;
        self.at += 1;
        Some(bit)
    }

    pub(crate) fn bits(&mut self, count: usize) -> Option<u64> {
        let mut value = 0u64;
        for _ in 0..count {
            value = (value << 1) | u64::from(self.bit()?);
        }
        Some(value)
    }

    /// Constrained whole number in `0..values` (offset from the lower bound)
    pub(crate) fn constrained(&mut self, values: u64) -> Option<u64> {
        let width = 64 - (values - 1).leading_zeros();
        self.bits(width as usize).filter(|&value| value < values)
    }

    /// Length determinant of an unconstrained length (X.691 11.9.4.2)
    pub(crate) fn length(&mut self) -> Option<usize> {
        if !self.bit()? {
            return Some(self.bits(7)? as usize);
        }
        if !self.bit()? {
            return Some(self.bits(14)? as usize);
        }
        None
    }

    /// Normally small non-negative whole number (X.691 11.6)
    pub(crate) fn small(&mut self) -> Option<u64> {
        if self.bit()? { None } else { self.bits(6) }
    }

    pub(crate) fn skip(&mut self, count: usize) -> Option<()> {
        self.at += count;
        (self.at <= 8 * self.data.len()).then_some(())
    }
}

/// System information scheduling from SIB1
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sib1 {
    pub mcc: Option<u16>,
    pub mnc: u16,
    pub band: u8,
    pub tdd: bool,
    /// `si-WindowLength` in milliseconds
    pub window_ms: u8,
    pub value_tag: u8,
    /// Zero-based index and `si-Periodicity` (in frames) of the SI message carrying SIB16
    pub sib16: Option<(u8, u16)>,
    /// `si-Periodicity` in frames for each of the `si_count` SI messages
    pub si_periods: [u16; MAX_SI],
    pub si_count: u8,
}

/// `maxSI-Message`
pub const MAX_SI: usize = 32;

/// First block of a SystemInformation message: root SIB numbers 2 to 11 or an extension index
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstBlock {
    Root(u8),
    Extension(u8),
}

/// First block of a BCCH-DL-SCH SystemInformation message
#[must_use]
pub fn first_block(data: &[u8]) -> Option<FirstBlock> {
    let mut b = Bits::new(data);
    if b.bit()? || b.bit()? || b.bit()? {
        return None;
    }
    let _non_critical = b.bit()?;
    let _count = b.bits(5)?;
    if b.bit()? {
        Some(FirstBlock::Extension(b.small()? as u8))
    } else {
        Some(FirstBlock::Root(b.bits(4)? as u8 + 2))
    }
}

/// SIB1 from a BCCH-DL-SCH message
#[must_use]
pub fn parse_sib1(data: &[u8]) -> Option<Sib1> {
    let mut b = Bits::new(data);
    // c1, then systemInformationBlockType1
    if b.bit()? || !b.bit()? {
        return None;
    }
    let p_max = b.bit()?;
    let tdd = b.bit()?;
    let _non_critical = b.bit()?;
    // cellAccessRelatedInfo
    let csg_identity = b.bit()?;
    let plmns = b.bits(3)? + 1;
    // `maxPLMN-r11` is 6
    if plmns > 6 {
        return None;
    }
    let mut mcc = None;
    let mut mnc = 0;
    for index in 0..plmns {
        let mut plmn_mcc = None;
        if b.bit()? {
            plmn_mcc = Some((0..3).try_fold(0u16, |acc, _| Some(acc * 10 + b.bits(4)? as u16))?);
        }
        let digits = if b.bit()? { 3 } else { 2 };
        let plmn_mnc = (0..digits).try_fold(0u16, |acc, _| Some(acc * 10 + b.bits(4)? as u16))?;
        b.skip(1)?;
        if index == 0 {
            mcc = plmn_mcc;
            mnc = plmn_mnc;
        }
    }
    // trackingAreaCode, cellIdentity, cellBarred, intraFreqReselection, csg-Indication
    b.skip(16 + 28 + 1 + 1 + 1)?;
    if csg_identity {
        b.skip(27)?;
    }
    // cellSelectionInfo
    let offset = b.bit()?;
    b.skip(6)?;
    if offset {
        b.skip(3)?;
    }
    if p_max {
        b.skip(6)?;
    }
    let band = b.bits(6)? as u8 + 1;
    let messages = b.bits(5)? + 1;
    let mut sib16 = None;
    let mut si_periods = [0u16; MAX_SI];
    for position in 0..messages {
        // `si-Periodicity` has the 7 values rf8 to rf512
        let code = b.bits(3)?;
        if code == 7 {
            return None;
        }
        let periodicity = 8u16 << code;
        si_periods[position as usize] = periodicity;
        let count = b.bits(5)?;
        for _ in 0..count {
            let sib = if b.bit()? {
                b.small()?;
                None
            } else {
                Some(b.bits(4)? as u8)
            };
            if sib == Some(SIB_TYPE_16) {
                sib16 = Some((position as u8, periodicity));
            }
        }
    }
    if tdd {
        b.skip(3 + 4)?;
    }
    let window_ms = *WINDOWS_MS.get(b.bits(3)? as usize)?;
    let value_tag = b.bits(5)? as u8;
    Some(Sib1 {
        mcc,
        mnc,
        band,
        tdd,
        window_ms,
        value_tag,
        sib16,
        si_periods,
        si_count: messages as u8,
    })
}

/// SIB16 time fields (36.331 6.3.1)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sib16 {
    /// `timeInfoUTC-r11`, 10 ms units since 1900-01-01 00:00:00
    pub utc_10ms: u64,
    pub dst: Option<u8>,
    pub leap_seconds: Option<i16>,
    /// `localTimeOffset-r11` in 15-minute units
    pub local_offset: Option<i8>,
}

/// Outcome of a SystemInformation message
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemInfo {
    /// SIB16 without `timeInfo-r11`, or no SIB16
    NoTime,
    Time(Sib16),
}

/// Decode SIB16 from a BCCH-DL-SCH SystemInformation message.
/// Returns `None` if the message is not SystemInformation or SIB16 follows an unsized root block.
#[must_use]
pub fn parse_system_information(data: &[u8]) -> Option<SystemInfo> {
    let mut b = Bits::new(data);
    // c1, systemInformation, systemInformation-r8
    if b.bit()? || b.bit()? || b.bit()? {
        return None;
    }
    let _non_critical = b.bit()?;
    let count = b.bits(5)? + 1;
    for _ in 0..count {
        if !b.bit()? {
            return None;
        }
        let index = b.small()?;
        let len = b.length()?;
        let end = b.at + 8 * len;
        if end > 8 * data.len() {
            return None;
        }
        if index == u64::from(SIB_INFO_16) {
            // The open type bounds the SIB16 fields
            let mut sib = Bits {
                data: &data[..end.div_ceil(8)],
                at: b.at,
            };
            return parse_sib16(&mut sib).map(|sib| sib.map_or(SystemInfo::NoTime, SystemInfo::Time));
        }
        b.at = end;
    }
    Some(SystemInfo::NoTime)
}

/// `timeInfo` of SIB16 (36.331 6.3.1), also the encoding of SIB9 (38.331 6.3.1), `None` inside when
/// absent.
pub(crate) fn parse_sib16(b: &mut Bits<'_>) -> Option<Option<Sib16>> {
    let _extended = b.bit()?;
    let time_info = b.bit()?;
    let _late = b.bit()?;
    if !time_info {
        return Some(None);
    }
    let dst = b.bit()?;
    let leap = b.bit()?;
    let local = b.bit()?;
    let utc_10ms = b.constrained(549_755_813_888)?;
    let dst = if dst { Some(b.bits(2)? as u8) } else { None };
    let leap_seconds = if leap {
        Some(b.constrained(256)? as i16 - 127)
    } else {
        None
    };
    let local_offset = if local {
        Some(b.constrained(128)? as i8 - 63)
    } else {
        None
    };
    Some(Some(Sib16 {
        utc_10ms,
        dst,
        leap_seconds,
        local_offset,
    }))
}
