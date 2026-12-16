//! CASIC CFG and ACK messages for receiver configuration
//!
//! Follows full CASIC protocol spec rather than Quectel's subset (e.g., includes CFG-NAVX).

use crate::frame::{Frame, MAX_FRAME, encode};
use crate::{Error, class, id};

/// The frame acknowledgement and the coarse assistance position, shared with the UBX codec
pub use nmea::{Ack, CoarsePosition};

/// A single constellation, for messages that hold one system's records.
/// Protocol V4 defines only the first three.
/// In V4, QZSS and SBAS are satellite groups within the GPS talker, enabled per PRN via `$PCAS15`, without a
/// dedicated `navSystem` bit, ephemeris message, or status slot.
/// Galileo and QZSS apply only to protocol V6 assistance records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Constellation {
    Gps,
    Beidou,
    Glonass,
    Galileo,
    Qzss,
}

/// Constellations the receiver tracks.
/// Galileo, QZSS, and SBAS are selectable on protocol V6 only, while a protocol V4 receiver always tracks QZSS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Constellations {
    pub gps: bool,
    pub beidou: bool,
    pub glonass: bool,
    pub galileo: bool,
    pub qzss: bool,
    /// SBAS L1 C/A, which protocol V4 enables per PRN by `$PCAS15` alone
    pub sbas: bool,
}

/// The `$PCAS04` mode1 bits for BeiDou's B1I signal, Galileo E1, BeiDou B1C, QZSS L1 and SBAS L1
const L1_BEIDOU_B1I: u8 = 1 << 1;
const L1_GALILEO: u8 = 1 << 3;
const L1_BEIDOU_B1C: u8 = 1 << 4;
const L1_QZSS: u8 = 1 << 5;
const L1_SBAS: u8 = 1 << 6;
/// The `navSystem` bits within the mode1 layout: B0 GPS, B1 BeiDou, B2 GLONASS
const NAVX_SYSTEMS: u8 = 0b111;

impl Constellations {
    /// Default receiver constellations
    #[must_use]
    pub fn gps_beidou() -> Constellations {
        Constellations {
            gps: true,
            beidou: true,
            ..Constellations::default()
        }
    }

    /// The `$PCAS04` mode1 bitmask: B0 GPS, B1 BeiDou, B2 GLONASS, B3 Galileo, B5 QZSS, B6 SBAS.
    /// Its low three bits are the `navSystem` bitmask.
    #[must_use]
    pub fn mask(self) -> u8 {
        u8::from(self.gps)
            | u8::from(self.beidou) << 1
            | u8::from(self.glonass) << 2
            | u8::from(self.galileo) << 3
            | u8::from(self.qzss) << 5
            | u8::from(self.sbas) << 6
    }

    #[must_use]
    pub fn from_mask(mask: u8) -> Constellations {
        Constellations {
            gps: mask & 0b001 != 0,
            beidou: mask & L1_BEIDOU_B1I != 0,
            glonass: mask & 0b100 != 0,
            galileo: mask & L1_GALILEO != 0,
            qzss: mask & L1_QZSS != 0,
            sbas: mask & L1_SBAS != 0,
        }
    }

    /// Whether one constellation is part of the selection
    #[must_use]
    pub fn has(self, constellation: Constellation) -> bool {
        match constellation {
            Constellation::Gps => self.gps,
            Constellation::Beidou => self.beidou,
            Constellation::Glonass => self.glonass,
            Constellation::Galileo => self.galileo,
            Constellation::Qzss => self.qzss,
        }
    }

    /// The `$PCAS04` mode1 value, or `None` if no primary constellation is selected.
    /// Protocol V4 uses the low three bits for its seven combinations, and protocol V6 adds a separate bit for BeiDou
    /// B1C (enabled here alongside B1I).
    /// SBAS is an augmentation system and cannot be selected on its own.
    #[must_use]
    pub fn pcas04_mode(self, v6: bool) -> Option<u8> {
        let mut mode = self.mask();
        if !v6 {
            mode &= NAVX_SYSTEMS;
        } else if mode & L1_BEIDOU_B1I != 0 {
            mode |= L1_BEIDOU_B1C;
        }
        (mode & !L1_SBAS != 0).then_some(mode)
    }
}

/// Amount of battery-backed RAM that a reset clears.
/// Hot start keeps all stored data, while cold start discards orbit data so the receiver must reacquire it from
/// broadcast signals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Restart {
    Hot,
    Warm,
    Cold,
    Factory,
}

impl Restart {
    /// The `navBbrMask`: which sections of battery-backed RAM to clear
    fn bbr_mask(self) -> u16 {
        match self {
            // Keep everything, so the receiver reuses its orbit data and fixes in seconds
            Restart::Hot => 0x0000,
            // Drop ephemeris only
            Restart::Warm => 0x0001,
            // Everything except the configuration
            Restart::Cold => 0x01FF,
            // Configuration too
            Restart::Factory => 0xFFFF,
        }
    }

    /// The `startMode` byte
    fn start_mode(self) -> u8 {
        match self {
            Restart::Hot => 0,
            Restart::Warm => 1,
            Restart::Cold => 2,
            Restart::Factory => 3,
        }
    }

    /// The `$PCAS10` flag, the ASCII equivalent
    #[must_use]
    pub fn pcas10_flag(self) -> u8 {
        self.start_mode()
    }
}

/// `CFG-RST` (0x06 0x02): restart the receiver, in its protocol V4 layout
pub fn cfg_rst(restart: Restart, out: &mut [u8]) -> Result<usize, Error> {
    let bbr = restart.bbr_mask().to_le_bytes();
    // navBbrMask:u16 | resetMode:u8 (1 = software) | startMode:u8
    let payload = [bbr[0], bbr[1], 0x01, restart.start_mode()];
    encode(class::CFG, id::CFG_RST, &payload, out)
}

/// `CFG-RST` in its protocol V6 layout (AT6668): three reserved bytes, then `resetMode`, which
/// numbers hot, warm, cold and factory as V4's `startMode` does.
/// V6 has no `navBbrMask`.
pub fn cfg_rst_v6(restart: Restart, out: &mut [u8]) -> Result<usize, Error> {
    let payload = [0, 0, 0, restart.start_mode()];
    encode(class::CFG, id::CFG_RST, &payload, out)
}

/// `CFG-SBAS` (0x06 0x23), protocol V6 only: `SbasCorrMask` BIT0 applies the SBAS grid
/// corrections, and the rest of the 16 bytes is reserved.
pub fn cfg_sbas(corrections: bool, out: &mut [u8]) -> Result<usize, Error> {
    let mut payload = [0u8; 16];
    payload[0] = u8::from(corrections);
    encode(class::CFG, id::CFG_SBAS, &payload, out)
}

/// `CFG-NAVX` with no payload, which polls the receiver's current navigation settings.
/// The response is a `CFG-NAVX` frame, read by [`parse_cfg_navx`].
/// Protocol V4 only.
pub fn cfg_navx_query(out: &mut [u8]) -> Result<usize, Error> {
    encode(class::CFG, id::CFG_NAVX, &[], out)
}

/// Binary and text enabled in both directions: binary in/out on B0/B4, text in/out on B1/B5
pub const PROTO_BINARY_AND_TEXT: u8 = 0b0011_0011;
/// 8 data bits, no parity, one stop bit: `[7:6]=11` for 8 bits and `[11:9]=100` for no parity
pub const UART_MODE_8N1: u16 = 0x08C0;

/// `CFG-PRT` (0x06 0x00): a UART port's protocol mix, framing, and baud rate, set all at once
pub fn cfg_prt(port_id: u8, proto_mask: u8, mode: u16, baud_rate: u32, out: &mut [u8]) -> Result<usize, Error> {
    let mode_b = mode.to_le_bytes();
    let baud_b = baud_rate.to_le_bytes();
    let payload = [
        port_id, proto_mask, mode_b[0], mode_b[1], baud_b[0], baud_b[1], baud_b[2], baud_b[3],
    ];
    encode(class::CFG, id::CFG_PRT, &payload, out)
}

/// `CFG-MSG` (0x06 0x01): how often a message is emitted, as a divisor of the fix rate.
/// `0` silences it, `n` emits it every n-th fix, and `0xFFFF` emits it exactly once.
pub fn cfg_msg(msg_class: u8, msg_id: u8, rate: u16, out: &mut [u8]) -> Result<usize, Error> {
    let r = rate.to_le_bytes();
    let payload = [msg_class, msg_id, r[0], r[1]];
    encode(class::CFG, id::CFG_MSG, &payload, out)
}

/// The `CFG-NAVX` mask bit that arms `navSystem`.
/// The receiver applies only the fields whose mask bit is set, so without this the constellation byte is ignored.
const NAVX_MASK_NAVSYSTEM: u32 = 1 << 8;
/// Byte offset of `navSystem` in the 44-byte payload
const NAVX_NAVSYSTEM_OFFSET: usize = 13;
const NAVX_LEN: usize = 44;

/// `CFG-NAVX` (0x06 0x07): select the constellations. The Quectel datasheet omits this message.
///
/// Other fields keep their mask bit clear, so the receiver preserves their current values.
pub fn cfg_navx_constellations(constellations: Constellations, out: &mut [u8]) -> Result<usize, Error> {
    let mut payload = [0u8; NAVX_LEN];
    payload[0..4].copy_from_slice(&NAVX_MASK_NAVSYSTEM.to_le_bytes());
    payload[NAVX_NAVSYSTEM_OFFSET] = constellations.mask() & NAVX_SYSTEMS;
    encode(class::CFG, id::CFG_NAVX, &payload, out)
}

/// Receiver dynamic platform model, used to tune the navigation filter
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DynamicModel(pub u8);

impl DynamicModel {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self.0 {
            0 => "portable",
            1 => "stationary",
            2 => "walking",
            3 => "vehicle",
            4 => "sea",
            5 => "air <1g",
            6 => "air <2g",
            7 => "air <4g",
            _ => "?",
        }
    }
}

/// Whether the receiver may settle for a 2D fix
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixMode(pub u8);

impl FixMode {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self.0 {
            1 => "2D only",
            2 => "3D only",
            3 => "auto",
            _ => "?",
        }
    }
}

/// Navigation settings reported by the receiver in response to a `CFG-NAVX` poll
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NavSettings {
    pub dynamic_model: DynamicModel,
    pub fix_mode: FixMode,
    pub min_svs: u8,
    pub max_svs: u8,
    /// Weakest satellite the receiver will use, in dB-Hz
    pub min_cno: u8,
    /// Satellites below this elevation are ignored, in degrees
    pub min_elevation_deg: i8,
    pub constellations: Constellations,
}

/// Read a polled `CFG-NAVX` reply
#[must_use]
pub fn parse_cfg_navx(frame: &Frame<'_>) -> Option<NavSettings> {
    if frame.class != class::CFG || frame.id != id::CFG_NAVX || frame.payload.len() < NAVX_LEN {
        return None;
    }
    let p = frame.payload;
    Some(NavSettings {
        dynamic_model: DynamicModel(p[4]),
        fix_mode: FixMode(p[5]),
        min_svs: p[6],
        max_svs: p[7],
        min_cno: p[8],
        min_elevation_deg: p[11] as i8,
        constellations: Constellations::from_mask(p[NAVX_NAVSYSTEM_OFFSET] & NAVX_SYSTEMS),
    })
}

/// Read a frame as an ACK, if that is what it is
#[must_use]
pub fn parse_ack(frame: &Frame<'_>) -> Option<Ack> {
    if frame.class != class::ACK || frame.payload.len() < 2 {
        return None;
    }
    let accepted = match frame.id {
        id::ACK_ACK => true,
        id::ACK_NACK => false,
        _ => return None,
    };
    Some(Ack {
        class: frame.payload[0],
        id: frame.payload[1],
        accepted,
    })
}

/// Unix seconds at the GPS epoch, 1980-01-06
const GPS_EPOCH_UNIX: u32 = 315_964_800;
/// GPS time runs ahead of UTC by the leap seconds UTC has taken since the epoch, 18 since 2017
const GPS_UTC_OFFSET_SECS: u32 = 18;
const SECS_PER_WEEK: u32 = 604_800;
/// Metres per second.
/// `pAcc` and `tAcc` are both variances in m^2, so a time uncertainty has to cross into distance before it is squared.
/// Both are R4 on the wire, hence single precision.
const SPEED_OF_LIGHT_M_S: f32 = 299_792_458.0;

const AID_INI_LEN: usize = 56;
/// The position fields hold a real fix rather than nothing
const AID_FLAG_POSITION_VALID: u8 = 1 << 0;
const AID_FLAG_TIME_VALID: u8 = 1 << 1;
/// The position is latitude/longitude/altitude rather than ECEF metres, in the same three words
const AID_FLAG_POSITION_LLA: u8 = 1 << 5;

/// Coarse GPS time for [`aid_ini`]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CoarseTime {
    /// Full GPS week, not reduced mod 1024
    pub week: u16,
    /// GPS seconds into that week
    pub tow_s: u32,
    /// One-sigma uncertainty in seconds
    pub accuracy_s: f32,
}

impl CoarseTime {
    /// Convert a Unix timestamp to GPS week and time of week, or `None` before the GPS epoch
    #[must_use]
    pub fn from_unix(unix_secs: u32, accuracy_s: f32) -> Option<CoarseTime> {
        let gps = unix_secs
            .checked_sub(GPS_EPOCH_UNIX)?
            .checked_add(GPS_UTC_OFFSET_SECS)?;
        Some(CoarseTime {
            week: u16::try_from(gps / SECS_PER_WEEK).ok()?,
            tow_s: gps % SECS_PER_WEEK,
            accuracy_s,
        })
    }
}

/// `AID-INI` (0x0B 0x01): give the receiver its approximate position and time, so it can narrow the
/// satellite search.
///
/// Omit either half if it is unknown, since a wrong hint is worse than none.
pub fn aid_ini(position: Option<CoarsePosition>, time: Option<CoarseTime>, out: &mut [u8]) -> Result<usize, Error> {
    let mut payload = [0u8; AID_INI_LEN];
    let mut flags = 0u8;

    if let Some(p) = position {
        payload[0..8].copy_from_slice(&p.lat_deg.to_le_bytes());
        payload[8..16].copy_from_slice(&p.lon_deg.to_le_bytes());
        payload[16..24].copy_from_slice(&p.alt_m.to_le_bytes());
        // pAcc is a variance, so the one-sigma metres square
        let p_acc = p.accuracy_m * p.accuracy_m;
        payload[36..40].copy_from_slice(&p_acc.to_le_bytes());
        flags |= AID_FLAG_POSITION_VALID | AID_FLAG_POSITION_LLA;
    }

    if let Some(t) = time {
        payload[24..32].copy_from_slice(&f64::from(t.tow_s).to_le_bytes());
        payload[52..54].copy_from_slice(&t.week.to_le_bytes());
        // tAcc is a variance in m^2 like pAcc, not in seconds: the spec's own worked example reads
        // the time error back as sqrt(tAcc)/c, so the seconds have to be turned into light-metres
        // before squaring.
        let light_m = t.accuracy_s * SPEED_OF_LIGHT_M_S;
        let t_acc = light_m * light_m;
        payload[40..44].copy_from_slice(&t_acc.to_le_bytes());
        flags |= AID_FLAG_TIME_VALID;
    }

    payload[55] = flags;
    encode(class::AID, id::AID_INI, &payload, out)
}

/// `NAV-TIMEUTC` payload length, V4.2.0.3 §2.7.5
const NAV_TIMEUTC_LEN: usize = 24;
/// `valid` B0 time of week and B1 week, both valid
const TIMEUTC_TOW_WEEK_VALID: u8 = 0b011;
/// `valid` B2, the leap second correction is valid
const TIMEUTC_LEAP_VALID: u8 = 0b100;
/// `dateValid` 2 date from a satellite, 3 reliable date from several. 1 is external input
const DATE_FROM_SATELLITE: u8 = 2;
const DATE_FROM_SATELLITES: u8 = 3;

/// `NAV2-TIMEUTC` payload length, V6.3.2 §3.9.6
const NAV2_TIMEUTC_LEN: usize = 20;
/// `tflagx` B0 time of week, B1 week and B3 week and time of week reliable, V6.3.2 §3.7.3
const TFLAGX_TOW_WEEK_RELIABLE: u8 = 0b1011;
/// `tflagx` B2, the UTC leap second is valid
const TFLAGX_LEAP_VALID: u8 = 0b0100;
/// The highest `tsrc` V6.3.2 §3.7.4 names: 0 GPS, 1 BDS, 2 GLONASS, 3 Galileo, 4 IRNSS
const TSRC_IRNSS: u8 = 4;

/// A `NAV-TIMEUTC` (0x01 0x10) answer, protocol V4.
/// The receiver resolves it from its first decoded subframes, before a fix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NavTimeUtc {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub min: u8,
    pub sec: u8,
    /// B0 time of week valid, B1 week valid, B2 leap second correction valid
    pub valid: u8,
    /// The system timed against: 0 GPS, 1 BDS, 2 GLONASS
    pub time_src: u8,
    /// 0 invalid, 1 external input, 2 from a satellite, 3 reliable from several satellites
    pub date_valid: u8,
}

impl NavTimeUtc {
    /// The time as Unix seconds when both week and date were derived from satellite signals.
    /// Returns `None` if the date came from external aiding (`AID-INI`) or the receiver's RTC.
    #[must_use]
    pub fn satellite_unix(&self) -> Option<u32> {
        let derived = matches!(self.date_valid, DATE_FROM_SATELLITE | DATE_FROM_SATELLITES);
        (derived && self.valid & TIMEUTC_TOW_WEEK_VALID == TIMEUTC_TOW_WEEK_VALID)
            .then(|| utc_unix(self.year, self.month, self.day, self.hour, self.min, self.sec))
            .flatten()
    }

    #[must_use]
    pub fn leap_valid(&self) -> bool {
        self.valid & TIMEUTC_LEAP_VALID != 0
    }
}

/// Read a frame as a `NAV-TIMEUTC` answer, if that is what it is
#[must_use]
pub fn parse_nav_timeutc(frame: &Frame<'_>) -> Option<NavTimeUtc> {
    if frame.class != class::NAV || frame.id != id::NAV_TIMEUTC || frame.payload.len() < NAV_TIMEUTC_LEN {
        return None;
    }
    let p = frame.payload;
    Some(NavTimeUtc {
        year: u16::from_le_bytes([p[14], p[15]]),
        month: p[16],
        day: p[17],
        hour: p[18],
        min: p[19],
        sec: p[20],
        valid: p[21],
        time_src: p[22],
        date_valid: p[23],
    })
}

/// A `NAV2-TIMEUTC` (0x11 0x05) answer, protocol V6
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nav2TimeUtc {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    /// B0 time of week valid, B1 week valid, B2 leap second valid, B3 week and time reliable
    pub tflagx: u8,
    /// The satellite system timed against: 0 GPS, 1 BDS, 2 GLONASS, 3 Galileo, 4 IRNSS
    pub tsrc: u8,
    /// Leap seconds from UTC to the `tsrc` system's time: 18 for GPS, 4 for BDS, 0 for GLONASS
    pub leapsec: i8,
}

impl Nav2TimeUtc {
    /// The time as Unix seconds where week and time of week are valid and reliable against a
    /// named satellite system.
    /// Validity alone may come from external input (RTC or AGNSS).
    #[must_use]
    pub fn satellite_unix(&self) -> Option<u32> {
        let reliable = self.tflagx & TFLAGX_TOW_WEEK_RELIABLE == TFLAGX_TOW_WEEK_RELIABLE;
        (reliable && self.tsrc <= TSRC_IRNSS)
            .then(|| utc_unix(self.year, self.month, self.day, self.hour, self.minute, self.second))
            .flatten()
    }

    #[must_use]
    pub fn leap_valid(&self) -> bool {
        self.tflagx & TFLAGX_LEAP_VALID != 0
    }
}

/// Read a frame as a `NAV2-TIMEUTC` answer, if that is what it is
#[must_use]
pub fn parse_nav2_timeutc(frame: &Frame<'_>) -> Option<Nav2TimeUtc> {
    if frame.class != class::NAV2 || frame.id != id::NAV2_TIMEUTC || frame.payload.len() < NAV2_TIMEUTC_LEN {
        return None;
    }
    let p = frame.payload;
    Some(Nav2TimeUtc {
        year: u16::from_le_bytes([p[10], p[11]]),
        month: p[12],
        day: p[13],
        hour: p[14],
        minute: p[15],
        second: p[16],
        tflagx: p[17],
        tsrc: p[18],
        leapsec: p[19] as i8,
    })
}

/// One satellite of a [`SatReport`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SatInfo {
    pub svid: u8,
    pub used: bool,
    pub cn0_dbhz: u8,
    /// Elevation and azimuth in degrees, where the receiver has a prediction above the horizon
    pub position: Option<(u8, u16)>,
}

/// A protocol V4 per-satellite report, `NAV-GPSINFO`, `NAV-BDSINFO` or `NAV-GLNINFO`, listing every
/// satellite of one system the receiver has in view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SatReport<'a> {
    pub system: Constellation,
    entries: &'a [u8],
}

const SVINFO_HEAD_LEN: usize = 8;
const SVINFO_ENTRY_LEN: usize = 12;
/// Flags B4: the prediction is invalid, and B7:B6 01 almanac or 11 ephemeris
const SVINFO_PREDICTION_INVALID: u8 = 1 << 4;

/// Read a frame as a per-satellite report, if that is what it is
#[must_use]
pub fn parse_sat_report<'a>(frame: &Frame<'a>) -> Option<SatReport<'a>> {
    let system = match (frame.class, frame.id) {
        (class::NAV, id::NAV_GPSINFO) => Constellation::Gps,
        (class::NAV, id::NAV_BDSINFO) => Constellation::Beidou,
        (class::NAV, id::NAV_GLNINFO) => Constellation::Glonass,
        _ => return None,
    };
    let p = frame.payload;
    let len = SVINFO_ENTRY_LEN * usize::from(*p.get(4)?);
    let entries = p.get(SVINFO_HEAD_LEN..SVINFO_HEAD_LEN + len)?;
    Some(SatReport { system, entries })
}

impl SatReport<'_> {
    /// Each satellite the report lists, leaving out those with no satellite number yet.
    /// An entry is chn, svid, flags, quality, CN0, elev I1, azim I2, prRes R4.
    pub fn sats(&self) -> impl Iterator<Item = SatInfo> + '_ {
        self.entries
            .as_chunks::<SVINFO_ENTRY_LEN>()
            .0
            .iter()
            .filter(|e| e[1] != 0)
            .map(|e| {
                let flags = e[2];
                let predicted = flags & SVINFO_PREDICTION_INVALID == 0 && (flags >> 6) & 0b01 != 0;
                let elev = u8::try_from(e[5] as i8).ok().filter(|el| *el <= 90);
                let azim = u16::try_from(i16::from_le_bytes([e[6], e[7]]))
                    .ok()
                    .filter(|az| *az < 360);
                SatInfo {
                    svid: e[1],
                    used: flags & 1 != 0,
                    cn0_dbhz: e[4],
                    position: elev.zip(azim).filter(|_| predicted),
                }
            })
    }
}

/// A UTC calendar time as Unix seconds, `None` for a field outside its range
fn utc_unix(year: u16, month: u8, day: u8, hour: u8, min: u8, sec: u8) -> Option<u32> {
    let in_range = (1..=12).contains(&month) && (1..=31).contains(&day) && hour < 24 && min < 60 && sec < 60;
    if !in_range {
        return None;
    }
    let days = nmea::days_from_civil(i32::from(year), u32::from(month), u32::from(day));
    let secs = u32::from(hour) * 3600 + u32::from(min) * 60 + u32::from(sec);
    u32::try_from(days * 86_400 + i64::from(secs)).ok()
}

/// A scratch buffer big enough for any frame this module builds
#[must_use]
pub fn buffer() -> [u8; MAX_FRAME] {
    [0; MAX_FRAME]
}

#[cfg(test)]
mod tests;
