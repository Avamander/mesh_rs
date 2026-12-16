#![no_std]
//! Codec for the CASIC binary GNSS protocol and its `$PCAS` command set
//!
//! Parses interleaved binary and ASCII streams without I/O or allocation.
//! Standard NMEA sentences are handled by the `nmea` crate,
//! while CASIC binary frames and `$PCAS` sentences are handled here.

pub mod assist;
pub mod frame;
pub mod msg;
pub mod pcas;

/// Message classes, where NMEA is used only in CFG-MSG to address NMEA sentences
pub mod class {
    /// Protocol V4 navigation results, which protocol V6 replaces with [`NAV2`]
    pub const NAV: u8 = 0x01;
    /// Protocol V6 navigation results (AT6668)
    pub const NAV2: u8 = 0x11;
    pub const ACK: u8 = 0x05;
    pub const CFG: u8 = 0x06;
    /// Ephemeris, ionosphere, UTC records, and assistance injection
    pub const MSG: u8 = 0x08;
    pub const MON: u8 = 0x0A;
    /// Assistance: only `AID-INI` and `AID-HUI` exist
    pub const AID: u8 = 0x0B;
    /// Addresses an NMEA sentence inside `CFG-MSG`
    pub const NMEA: u8 = 0x4E;
}

/// Message ids, within their class
pub mod id {
    pub const ACK_NACK: u8 = 0x00;
    pub const ACK_ACK: u8 = 0x01;

    pub const CFG_PRT: u8 = 0x00;
    pub const CFG_MSG: u8 = 0x01;
    pub const CFG_RST: u8 = 0x02;
    pub const CFG_RATE: u8 = 0x04;
    /// Sets `navSystem` (defined in chipset spec, not Quectel datasheet).
    /// Protocol V6 has no
    /// such message, so a V6 receiver selects its systems by `$PCAS04` alone.
    pub const CFG_NAVX: u8 = 0x07;
    /// SBAS grid correction switch, defined in protocol V6 only
    pub const CFG_SBAS: u8 = 0x23;

    pub const MON_VER: u8 = 0x04;

    /// Fix state plus the receiver's own almanac and ephemeris census
    pub const NAV_STATUS: u8 = 0x00;
    /// Per-satellite details including used-in-fix flag
    pub const NAV_GPSINFO: u8 = 0x20;
    pub const NAV_BDSINFO: u8 = 0x21;
    pub const NAV_GLNINFO: u8 = 0x22;
    /// UTC time with its week, leap second and date validity
    pub const NAV_TIMEUTC: u8 = 0x10;
    /// Protocol V6 ephemeris census in [`super::class::NAV2`], with no fix state and no almanac
    pub const NAV2_STATUS: u8 = 0x00;
    /// Protocol V6 UTC time with its validity flags and satellite time source
    pub const NAV2_TIMEUTC: u8 = 0x05;

    /// Orbit, ionosphere and UTC records, emitted on request and accepted back verbatim
    pub const MSG_BDSUTC: u8 = 0x00;
    pub const MSG_BDSION: u8 = 0x01;
    pub const MSG_BDSEPH: u8 = 0x02;
    pub const MSG_GPSUTC: u8 = 0x05;
    pub const MSG_GPSION: u8 = 0x06;
    pub const MSG_GPSEPH: u8 = 0x07;
    pub const MSG_GLNEPH: u8 = 0x08;
    /// Protocol V6 input records, not defined in protocol V4
    pub const MSG_BD3ION: u8 = 0x03;
    pub const MSG_BD3EPH: u8 = 0x04;
    pub const MSG_GALUTC: u8 = 0x09;
    pub const MSG_GALEPH: u8 = 0x0B;
    pub const MSG_QZSUTC: u8 = 0x0C;
    pub const MSG_QZSION: u8 = 0x0D;
    pub const MSG_QZSEPH: u8 = 0x0E;
    pub const MSG_IRNEPH: u8 = 0x11;
    pub const MSG_IGP: u8 = 0x17;

    pub const AID_INI: u8 = 0x01;
    /// Ionosphere and UTC parameters as a single assistance frame
    pub const AID_HUI: u8 = 0x03;

    pub const NMEA_GGA: u8 = 0x00;
    pub const NMEA_GLL: u8 = 0x01;
    pub const NMEA_GSA: u8 = 0x02;
    pub const NMEA_GSV: u8 = 0x03;
    pub const NMEA_RMC: u8 = 0x04;
    pub const NMEA_VTG: u8 = 0x05;
    pub const NMEA_ZDA: u8 = 0x08;
}

pub use nmea::Error;
