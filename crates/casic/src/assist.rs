//! Assistance records
//!
//! Protocol V6 (the AT6668) adds Galileo and QZSS records

use crate::frame::Frame;
use crate::msg::{Constellation, Constellations};
use crate::{class, id};

/// Assistance record accepted by the receiver (and emitted under protocol V4).
/// Ephemeris is one frame per satellite, while ionosphere and UTC are one frame per constellation.
/// All of them are stored in [`class::MSG`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssistKind {
    GpsEph,
    GpsIon,
    GpsUtc,
    BdsEph,
    BdsIon,
    BdsUtc,
    GlnEph,
    /// `MSG-GALEPH`, protocol V6 only
    GalEph,
    /// `MSG-GALUTC`, protocol V6 only
    GalUtc,
    /// `MSG-QZSEPH`, protocol V6 only
    QzsEph,
    /// `MSG-QZSION`, protocol V6 only
    QzsIon,
    /// `MSG-QZSUTC`, protocol V6 only
    QzsUtc,
}

/// Every transferable record.
/// GLONASS has no ionosphere or UTC message, and Galileo no ionosphere message.
const KINDS: [AssistKind; 12] = [
    AssistKind::GpsEph,
    AssistKind::GpsIon,
    AssistKind::GpsUtc,
    AssistKind::BdsEph,
    AssistKind::BdsIon,
    AssistKind::BdsUtc,
    AssistKind::GlnEph,
    AssistKind::GalEph,
    AssistKind::GalUtc,
    AssistKind::QzsEph,
    AssistKind::QzsIon,
    AssistKind::QzsUtc,
];

impl AssistKind {
    #[must_use]
    pub fn id(self) -> u8 {
        match self {
            AssistKind::GpsEph => id::MSG_GPSEPH,
            AssistKind::GpsIon => id::MSG_GPSION,
            AssistKind::GpsUtc => id::MSG_GPSUTC,
            AssistKind::BdsEph => id::MSG_BDSEPH,
            AssistKind::BdsIon => id::MSG_BDSION,
            AssistKind::BdsUtc => id::MSG_BDSUTC,
            AssistKind::GlnEph => id::MSG_GLNEPH,
            AssistKind::GalEph => id::MSG_GALEPH,
            AssistKind::GalUtc => id::MSG_GALUTC,
            AssistKind::QzsEph => id::MSG_QZSEPH,
            AssistKind::QzsIon => id::MSG_QZSION,
            AssistKind::QzsUtc => id::MSG_QZSUTC,
        }
    }

    /// The one length this message is defined at. A frame of any other length is not this message
    #[must_use]
    pub fn payload_len(self) -> usize {
        match self {
            AssistKind::GpsEph | AssistKind::QzsEph => 72,
            AssistKind::GpsIon | AssistKind::BdsIon | AssistKind::QzsIon => 16,
            AssistKind::GpsUtc | AssistKind::BdsUtc | AssistKind::GalUtc | AssistKind::QzsUtc => 20,
            AssistKind::BdsEph => 92,
            AssistKind::GlnEph => 68,
            // The specification lists 76, and URANUS6 reads 80 with the fields 4 bytes later
            AssistKind::GalEph => 80,
        }
    }

    #[must_use]
    pub fn constellation(self) -> Constellation {
        match self {
            AssistKind::GpsEph | AssistKind::GpsIon | AssistKind::GpsUtc => Constellation::Gps,
            AssistKind::BdsEph | AssistKind::BdsIon | AssistKind::BdsUtc => Constellation::Beidou,
            AssistKind::GlnEph => Constellation::Glonass,
            AssistKind::GalEph | AssistKind::GalUtc => Constellation::Galileo,
            AssistKind::QzsEph | AssistKind::QzsIon | AssistKind::QzsUtc => Constellation::Qzss,
        }
    }

    /// Ephemeris arrives one frame per satellite, so a request for it answers with a burst
    #[must_use]
    pub fn is_ephemeris(self) -> bool {
        matches!(
            self,
            AssistKind::GpsEph | AssistKind::BdsEph | AssistKind::GlnEph | AssistKind::GalEph | AssistKind::QzsEph
        )
    }

    /// Defined in protocol V6 alone, not in protocol V4
    #[must_use]
    pub fn is_v6(self) -> bool {
        matches!(self.constellation(), Constellation::Galileo | Constellation::Qzss)
    }
}

/// Read a frame as an assistance record.
/// `None` for any other message, and for one of these with a payload of the wrong length.
#[must_use]
pub fn classify(frame: &Frame<'_>) -> Option<AssistKind> {
    if frame.class != class::MSG {
        return None;
    }
    let kind = match frame.id {
        id::MSG_GPSEPH => AssistKind::GpsEph,
        id::MSG_GPSION => AssistKind::GpsIon,
        id::MSG_GPSUTC => AssistKind::GpsUtc,
        id::MSG_BDSEPH => AssistKind::BdsEph,
        id::MSG_BDSION => AssistKind::BdsIon,
        id::MSG_BDSUTC => AssistKind::BdsUtc,
        id::MSG_GLNEPH => AssistKind::GlnEph,
        id::MSG_GALEPH => AssistKind::GalEph,
        id::MSG_GALUTC => AssistKind::GalUtc,
        id::MSG_QZSEPH => AssistKind::QzsEph,
        id::MSG_QZSION => AssistKind::QzsIon,
        id::MSG_QZSUTC => AssistKind::QzsUtc,
        _ => return None,
    };
    (frame.payload.len() == kind.payload_len()).then_some(kind)
}

/// The records to collect for a selection of constellations.
/// Protocol V6 records are input-only and cannot be polled from the receiver.
pub fn harvest_set(constellations: Constellations) -> impl Iterator<Item = AssistKind> {
    KINDS
        .into_iter()
        .filter(move |kind| !kind.is_v6() && constellations.has(kind.constellation()))
}

/// Receiver rating of a stored record.
/// Only [`Validity::Valid`] contributes to a fix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Validity {
    Missing,
    Unhealthy,
    Expired,
    Valid,
}

impl Validity {
    /// Codes above 3 are undefined, and read as missing so that nothing counts them as usable
    #[must_use]
    pub fn from_code(code: u8) -> Validity {
        match code {
            1 => Validity::Unhealthy,
            2 => Validity::Expired,
            3 => Validity::Valid,
            _ => Validity::Missing,
        }
    }

    #[must_use]
    pub fn is_valid(self) -> bool {
        self == Validity::Valid
    }
}

/// The fields naming one ephemeris frame
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EphPeek {
    /// Satellite number within its own constellation, counted from 1
    pub svid: u8,
    pub valid: Validity,
}

/// Read the field that names an ephemeris frame and whether it is usable, without decoding the orbit.
/// `None` for every other message, including the ionosphere and UTC records.
#[must_use]
pub fn eph_peek(frame: &Frame<'_>) -> Option<EphPeek> {
    let kind = classify(frame)?;
    let p = frame.payload;
    match kind {
        AssistKind::GpsEph => Some(EphPeek {
            svid: p[68],
            valid: Validity::from_code(p[69]),
        }),
        AssistKind::BdsEph => Some(EphPeek {
            svid: p[88],
            valid: Validity::from_code(p[89]),
        }),
        AssistKind::GlnEph => Some(EphPeek {
            svid: p[62],
            valid: Validity::from_code(p[64]),
        }),
        AssistKind::GalEph => Some(EphPeek {
            svid: p[76],
            valid: Validity::from_code(p[77]),
        }),
        // The GPS layout, so the GPS offsets
        AssistKind::QzsEph => Some(EphPeek {
            svid: p[68],
            valid: Validity::from_code(p[69]),
        }),
        _ => None,
    }
}

/// One satellite's almanac and ephemeris validity, from its `NAV-STATUS` slot
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SvStatus {
    pub constellation: Constellation,
    /// Satellite number within its own constellation, counted from 1
    pub svid: u8,
    pub almanac: Validity,
    pub ephemeris: Validity,
}

/// The UTC and ionosphere records one constellation holds, from its flag byte
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtcIon {
    pub utc: Validity,
    pub ionosphere: Validity,
}

impl UtcIon {
    fn from_flags(byte: u8) -> UtcIon {
        UtcIon {
            utc: Validity::from_code(byte >> 4),
            ionosphere: Validity::from_code(byte & 0x0F),
        }
    }

    /// Both records usable
    #[must_use]
    pub fn is_complete(self) -> bool {
        self.utc.is_valid() && self.ionosphere.is_valid()
    }
}

const NAV_STATUS_LEN: usize = 80;
/// Start offset and slot count of each constellation's per-satellite flags
const GPS_FLAGS: (usize, usize) = (8, 32);
const GLN_FLAGS: (usize, usize) = (40, 24);
const BDS_FLAGS: (usize, usize) = (64, 14);
const GPS_UTCION: usize = 78;
const BDS_UTCION: usize = 79;
/// `posValid` for a three-dimensional fix. Lower codes are estimated, held or two-dimensional
const POS_VALID_3D: u8 = 7;

/// Receiver fix status and per-satellite almanac and ephemeris validity (`NAV-STATUS`), borrowing the frame payload
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NavStatus<'a> {
    payload: &'a [u8],
}

impl<'a> NavStatus<'a> {
    /// Read a `NAV-STATUS` reply
    #[must_use]
    pub fn parse(frame: &Frame<'a>) -> Option<NavStatus<'a>> {
        let matches = frame.class == class::NAV && frame.id == id::NAV_STATUS && frame.payload.len() >= NAV_STATUS_LEN;
        matches.then_some(NavStatus { payload: frame.payload })
    }

    /// Milliseconds since power-on or reset
    #[must_use]
    pub fn run_time_ms(self) -> u32 {
        u32::from_le_bytes([self.payload[0], self.payload[1], self.payload[2], self.payload[3]])
    }

    /// Milliseconds between fixes
    #[must_use]
    pub fn fix_interval_ms(self) -> u16 {
        u16::from_le_bytes([self.payload[4], self.payload[5]])
    }

    /// 0 no fix, 6 two-dimensional, 7 three-dimensional, 8 combined with dead reckoning.
    /// Codes 1 to 5 are positions supplied, estimated or held over rather than solved.
    #[must_use]
    pub fn pos_valid(self) -> u8 {
        self.payload[6]
    }

    #[must_use]
    pub fn has_3d_fix(self) -> bool {
        self.pos_valid() == POS_VALID_3D
    }

    #[must_use]
    pub fn vel_valid(self) -> u8 {
        self.payload[7]
    }

    /// GPS satellites 1 to 32
    pub fn gps(self) -> impl Iterator<Item = SvStatus> + 'a {
        self.slots(Constellation::Gps, GPS_FLAGS)
    }

    /// GLONASS satellites 1 to 24
    pub fn glonass(self) -> impl Iterator<Item = SvStatus> + 'a {
        self.slots(Constellation::Glonass, GLN_FLAGS)
    }

    /// BeiDou satellites 1 to 14
    pub fn beidou(self) -> impl Iterator<Item = SvStatus> + 'a {
        self.slots(Constellation::Beidou, BDS_FLAGS)
    }

    /// Every satellite slot the receiver reports, across all three constellations
    pub fn satellites(self) -> impl Iterator<Item = SvStatus> + 'a {
        self.gps().chain(self.glonass()).chain(self.beidou())
    }

    /// Count of satellites the receiver has usable ephemeris for
    #[must_use]
    pub fn ephemeris_valid(self) -> usize {
        self.satellites().filter(|sv| sv.ephemeris.is_valid()).count()
    }

    #[must_use]
    pub fn gps_utcion(self) -> UtcIon {
        UtcIon::from_flags(self.payload[GPS_UTCION])
    }

    #[must_use]
    pub fn beidou_utcion(self) -> UtcIon {
        UtcIon::from_flags(self.payload[BDS_UTCION])
    }

    /// The GPS flag byte as the frame encodes it, for a record that keeps the census verbatim
    #[must_use]
    pub fn gps_utcion_byte(self) -> u8 {
        self.payload[GPS_UTCION]
    }

    /// The BeiDou flag byte as the frame encodes it
    #[must_use]
    pub fn beidou_utcion_byte(self) -> u8 {
        self.payload[BDS_UTCION]
    }

    /// The high nibble of a slot rates the almanac, the low nibble the ephemeris
    fn slots(
        self,
        constellation: Constellation,
        (offset, count): (usize, usize),
    ) -> impl Iterator<Item = SvStatus> + 'a {
        let flags: &'a [u8] = &self.payload[offset..offset + count];
        flags.iter().enumerate().map(move |(slot, &flags)| SvStatus {
            constellation,
            svid: slot as u8 + 1,
            almanac: Validity::from_code(flags >> 4),
            ephemeris: Validity::from_code(flags & 0x0F),
        })
    }
}

const NAV2_STATUS_LEN: usize = 48;

/// The protocol V6 census (`NAV2-STATUS`): valid ephemeris counts and PRN masks per system, and the UTC and ionosphere
/// flags.
/// It has no fix state and no almanac.
/// Borrows the frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nav2Status<'a> {
    payload: &'a [u8],
}

impl<'a> Nav2Status<'a> {
    /// Read a `NAV2-STATUS` reply
    #[must_use]
    pub fn parse(frame: &Frame<'a>) -> Option<Nav2Status<'a>> {
        let matches =
            frame.class == class::NAV2 && frame.id == id::NAV2_STATUS && frame.payload.len() >= NAV2_STATUS_LEN;
        matches.then_some(Nav2Status { payload: frame.payload })
    }

    #[must_use]
    pub fn eph_num_gps(self) -> u8 {
        self.payload[0]
    }

    #[must_use]
    pub fn eph_num_gln(self) -> u8 {
        self.payload[1]
    }

    #[must_use]
    pub fn eph_num_gal(self) -> u8 {
        self.payload[2]
    }

    #[must_use]
    pub fn eph_num_bds(self) -> u8 {
        self.payload[3]
    }

    #[must_use]
    pub fn eph_num_qzs(self) -> u8 {
        self.payload[4]
    }

    #[must_use]
    pub fn eph_num_irn(self) -> u8 {
        self.payload[5]
    }

    /// Bit n set for a valid ephemeris on PRN n + 1
    #[must_use]
    pub fn eph_prn_mask_gps(self) -> u32 {
        self.u32_at(8)
    }

    #[must_use]
    pub fn eph_prn_mask_gln(self) -> u32 {
        self.u32_at(12)
    }

    #[must_use]
    pub fn eph_prn_mask_gal(self) -> u64 {
        u64::from(self.u32_at(16)) | (u64::from(self.u32_at(20)) << 32)
    }

    #[must_use]
    pub fn eph_prn_mask_bds(self) -> u64 {
        u64::from(self.u32_at(24)) | (u64::from(self.u32_at(28)) << 32)
    }

    #[must_use]
    pub fn eph_prn_mask_qzs(self) -> u32 {
        self.u32_at(32)
    }

    #[must_use]
    pub fn eph_prn_mask_irn(self) -> u32 {
        self.u32_at(36)
    }

    #[must_use]
    pub fn utc_ion_gps(self) -> UtcIon {
        UtcIon::from_flags(self.payload[40])
    }

    #[must_use]
    pub fn utc_ion_gal(self) -> UtcIon {
        UtcIon::from_flags(self.payload[41])
    }

    #[must_use]
    pub fn utc_ion_bds(self) -> UtcIon {
        UtcIon::from_flags(self.payload[42])
    }

    #[must_use]
    pub fn utc_ion_qzs(self) -> UtcIon {
        UtcIon::from_flags(self.payload[43])
    }

    /// Satellites with a valid ephemeris across every system the census counts
    #[must_use]
    pub fn ephemeris_valid(self) -> usize {
        self.payload[..6].iter().map(|&n| usize::from(n)).sum()
    }

    fn u32_at(self, at: usize) -> u32 {
        u32::from_le_bytes([
            self.payload[at],
            self.payload[at + 1],
            self.payload[at + 2],
            self.payload[at + 3],
        ])
    }
}

#[cfg(test)]
mod tests;
