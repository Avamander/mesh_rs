//! `$PAIR` sentences: the commands this crate builds, and the receiver's replies and notices.
//!
//! A command number has three digits.
//! The receiver echoes it in the `$PAIR001` acknowledgement, which matches a reply to its command.

use core::fmt;

use crate::Error;

/// Longest sentence this module builds, including the CRLF.
/// `$PAIR471` length is up to 18 * 8 hex digits plus 36 bytes of framing.
pub const MAX_SENTENCE: usize = 180;

/// Command numbers, as echoed in `$PAIR001`
pub mod cmd {
    pub const POWER_ON: u16 = 2;
    pub const POWER_OFF: u16 = 3;
    pub const HOT_START: u16 = 4;
    pub const WARM_START: u16 = 5;
    pub const COLD_START: u16 = 6;
    pub const FULL_COLD_START: u16 = 7;
    pub const GET_VERSION: u16 = 20;
    pub const SYSTEM_REBOOT: u16 = 23;
    pub const SET_FIX_RATE: u16 = 50;
    pub const SET_NMEA_OUTPUT_RATE: u16 = 62;
    pub const SET_SEARCH_MODE: u16 = 66;
    pub const GET_SEARCH_MODE: u16 = 67;
    pub const LOCK_SLEEP: u16 = 382;
    pub const EPO_GET_STATUS: u16 = 470;
    pub const EPO_SET_DATA: u16 = 471;
    pub const EPO_ERASE_FLASH_DATA: u16 = 472;
    pub const NVRAM_SAVE_NAVIGATION_DATA: u16 = 511;
    pub const NVRAM_CLEAR_NAVIGATION_DATA: u16 = 512;
    pub const SAVE_SETTING: u16 = 513;
    pub const RESTORE_DEFAULTS: u16 = 514;
    pub const TIME_SET_REF_UTC: u16 = 590;
    pub const LOC_SET_REF: u16 = 600;
    pub const ENTER_BACKUP: u16 = 650;
    pub const SET_DATA_TYPE: u16 = 862;
    pub const GET_DATA_TYPE: u16 = 863;
    pub const SET_BAUD_RATE: u16 = 864;
    pub const SET_FLOW_CONTROL: u16 = 866;
    pub const GET_FLOW_CONTROL: u16 = 867;
}

/// Result code from a `$PAIR001` acknowledgment
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum AckResult {
    /// Command accepted
    Ok,
    /// Accepted and still running. A final acknowledgement follows
    Processing,
    Failed,
    /// The receiver does not have this command
    Unsupported,
    /// Parameter out of range or missing, or checksum mismatch
    ParamError,
    /// The positioning engine is busy. The same command may succeed on a retry
    Busy,
    /// Any other code
    Unknown(u8),
}

impl AckResult {
    fn from_code(code: u8) -> AckResult {
        match code {
            0 => AckResult::Ok,
            1 => AckResult::Processing,
            2 => AckResult::Failed,
            3 => AckResult::Unsupported,
            4 => AckResult::ParamError,
            5 => AckResult::Busy,
            other => AckResult::Unknown(other),
        }
    }

    /// Whether the command completed and was accepted.
    /// `Processing` is not final, so it returns `false`.
    #[must_use]
    pub fn accepted(self) -> bool {
        self == AckResult::Ok
    }
}

/// `$PAIR001` acknowledgement: the command number and its result code
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Ack {
    pub command: u16,
    pub result: AckResult,
}

impl Ack {
    /// The result if this acknowledges `command`, otherwise `None`
    #[must_use]
    pub fn for_command(self, command: u16) -> Option<AckResult> {
        (self.command == command).then_some(self.result)
    }
}

/// A GNSS system, numbered as in `$PAIR010`, `$PAIR470` and `$PAIR471`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum GnssSystem {
    Gps,
    Glonass,
    Galileo,
    Beidou,
}

impl GnssSystem {
    fn code(self) -> u8 {
        match self {
            GnssSystem::Gps => 0,
            GnssSystem::Glonass => 1,
            GnssSystem::Galileo => 2,
            GnssSystem::Beidou => 3,
        }
    }

    fn from_code(code: u8) -> Option<GnssSystem> {
        match code {
            0 => Some(GnssSystem::Gps),
            1 => Some(GnssSystem::Glonass),
            2 => Some(GnssSystem::Galileo),
            3 => Some(GnssSystem::Beidou),
            _ => None,
        }
    }
}

/// `$PAIR470` reply: the EPO data stored for `system`.
/// The week/TOW pairs give the range stored (`FWN`/`FTOW` to `LWN`/`LTOW`) and the range in use
/// (`FCWN`/`FCTOW` to `LCWN`/`LCTOW`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct EpoStatus {
    pub system: GnssSystem,
    /// Number of stored EPO sets (`Set`)
    pub sets: u16,
    /// GPS week and TOW of the first stored set
    pub stored_first: (u16, u32),
    /// GPS week and TOW of the last stored set
    pub stored_last: (u16, u32),
    /// GPS week and TOW of the first set currently in use
    pub current_first: (u16, u32),
    /// GPS week and TOW of the last set currently in use
    pub current_last: (u16, u32),
}

/// `$PAIR010` assistance request, sent by the receiver at power-up
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum AidingRequest {
    /// EPO data for `system` around `week`/`tow_s`
    Epo {
        system: GnssSystem,
        week: u16,
        tow_s: u32,
    },
    Time,
    Position,
}

/// Constellations searched by the receiver, as reported by `$PAIR067` and set by `$PAIR066`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SearchMode {
    pub gps: bool,
    pub glonass: bool,
    pub galileo: bool,
    pub beidou: bool,
    pub qzss: bool,
    /// `Res`, documented as always 0. Sent back as received
    pub reserved: u8,
}

/// The `$PAIR020` reply fields this crate reads (SIMCom SIM65M NMEA Message User Guide V1.00, 2.3.11)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version<'a> {
    /// `<Project_board>` of the project version, for example `AG3335M`
    pub board: &'a str,
    /// `<SDK version>` of the project version, for example `V1.0.0`
    pub sdk: &'a str,
    /// `<SDK build time>` of the project version as `YYYYMMDD`
    pub sdk_built: &'a str,
    /// `Frequency` is `D` (dual band) rather than `S` (single band)
    pub dual_frequency: bool,
}

/// Parse a `$PAIR020` reply.
/// Returns `None` if the checksum is wrong, the sentence is another one, or the project version has no
/// `<Project_board>_<SDK version>_<SDK build time>` fields.
#[must_use]
pub fn parse_version(sentence: &str) -> Option<Version<'_>> {
    let mut f = nmea::verify(sentence)?.strip_prefix("PAIR020,")?.split(',');
    let (board, rest) = f.next()?.split_once('_')?;
    let (sdk, sdk_built) = rest.rsplit_once('_')?;
    let dual_frequency = f.next()?.trim() == "D";
    Some(Version {
        board,
        sdk,
        sdk_built,
        dual_frequency,
    })
}

/// A `$PAIR` sentence from the receiver
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Message {
    Ack(Ack),
    /// `$PAIR011,001`: the receiver has started and accepts commands
    Startup,
    /// `$PAIR012`: the CPU woke from sleep on its GNSS_DATA_IN_EINT pin and accepts commands again
    /// (SIMCom SIM65M NMEA Message User Guide V1.00, 2.3.10).
    Wakeup,
    EpoStatus(EpoStatus),
    AidingRequested(AidingRequest),
    /// `$PAIR067` reply
    SearchMode(SearchMode),
    /// `$PAIR863` reply, an [`io`] bitmap
    PortDataType(u16),
    /// `$PAIR867` reply
    FlowControl(FlowControl),
}

/// Parse one `$PAIR` sentence.
/// Returns `None` if the checksum is wrong or the sentence is not recognized.
#[must_use]
pub fn parse(sentence: &str) -> Option<Message> {
    let body = nmea::verify(sentence)?;
    let (kind, fields) = match body.split_once(',') {
        Some((kind, fields)) => (kind, fields),
        None => (body, ""),
    };
    match kind {
        "PAIR001" => {
            let (command, result) = fields.split_once(',')?;
            Some(Message::Ack(Ack {
                command: command.trim().parse().ok()?,
                result: AckResult::from_code(result.trim().parse().ok()?),
            }))
        }
        // Type 1 is the only notification type defined
        "PAIR011" => (fields.trim().parse::<u8>().ok()? == 1).then_some(Message::Startup),
        "PAIR012" => Some(Message::Wakeup),
        "PAIR470" => {
            let mut f = fields.split(',');
            let system = GnssSystem::from_code(f.next()?.trim().parse().ok()?)?;
            let sets = f.next()?.trim().parse().ok()?;
            let stored_first = (f.next()?.trim().parse().ok()?, f.next()?.trim().parse().ok()?);
            let stored_last = (f.next()?.trim().parse().ok()?, f.next()?.trim().parse().ok()?);
            let current_first = (f.next()?.trim().parse().ok()?, f.next()?.trim().parse().ok()?);
            let current_last = (f.next()?.trim().parse().ok()?, f.next()?.trim().parse().ok()?);
            Some(Message::EpoStatus(EpoStatus {
                system,
                sets,
                stored_first,
                stored_last,
                current_first,
                current_last,
            }))
        }
        // Sent only by the receiver, so this module has no builder for it
        "PAIR010" => {
            let mut f = fields.split(',');
            match f.next()?.trim().parse::<u8>().ok()? {
                0 => {
                    let system = GnssSystem::from_code(f.next()?.trim().parse().ok()?)?;
                    let week = f.next()?.trim().parse().ok()?;
                    let tow_s = f.next()?.trim().parse().ok()?;
                    Some(Message::AidingRequested(AidingRequest::Epo { system, week, tow_s }))
                }
                // Types 1 and 2 have a single `-1` field in place of data
                1 => f.next().map(|_| Message::AidingRequested(AidingRequest::Time)),
                2 => f.next().map(|_| Message::AidingRequested(AidingRequest::Position)),
                _ => None,
            }
        }
        "PAIR863" => Some(Message::PortDataType(fields.trim().parse().ok()?)),
        "PAIR867" => Some(Message::FlowControl(FlowControl::from_code(
            fields.trim().parse().ok()?,
        ))),
        "PAIR067" => {
            let mut f = fields.split(',');
            let mut enabled = || Some(f.next()?.trim().parse::<u8>().ok()? != 0);
            let (gps, glonass, galileo, beidou, qzss) = (enabled()?, enabled()?, enabled()?, enabled()?, enabled()?);
            let reserved = f.next()?.trim().parse().ok()?;
            Some(Message::SearchMode(SearchMode {
                gps,
                glonass,
                galileo,
                beidou,
                qzss,
                reserved,
            }))
        }
        _ => None,
    }
}

/// NMEA sentence types for `$PAIR062`, with the receiver's numbering
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NmeaKind {
    Gga = 0,
    Gll = 1,
    Gsa = 2,
    Gsv = 3,
    Rmc = 4,
    Vtg = 5,
    Zda = 6,
    Grs = 7,
    Gst = 8,
    Gns = 9,
}

impl NmeaKind {
    /// The type of `sentence`, from the three letters after the two-letter talker ID.
    /// Returns `None` for `$PAIR` and other proprietary sentences.
    #[must_use]
    pub fn of(sentence: &str) -> Option<NmeaKind> {
        Some(match sentence.strip_prefix('$')?.get(2..5)? {
            "GGA" => NmeaKind::Gga,
            "GLL" => NmeaKind::Gll,
            "GSA" => NmeaKind::Gsa,
            "GSV" => NmeaKind::Gsv,
            "RMC" => NmeaKind::Rmc,
            "VTG" => NmeaKind::Vtg,
            "ZDA" => NmeaKind::Zda,
            "GRS" => NmeaKind::Grs,
            "GST" => NmeaKind::Gst,
            "GNS" => NmeaKind::Gns,
            _ => return None,
        })
    }
}

/// Largest `$PAIR062` rate: one sentence per 20 fixes
const MAX_OUTPUT_RATE: u8 = 20;

/// `$PAIR062`: output `kind` once per `rate` fixes, or never if `rate` is 0
pub fn nmea_output_rate(kind: NmeaKind, rate: u8, out: &mut [u8]) -> Result<usize, Error> {
    if rate > MAX_OUTPUT_RATE {
        return Err(Error::Unsupported);
    }
    sentence(format_args!("PAIR062,{},{rate}", kind as u8), out)
}

/// `$PAIR066`: set the constellations to search.
/// The receiver answers `$PAIR001` and then reboots.
/// It accepts only the combinations listed in its specification.
pub fn set_gnss_search_mode(mode: SearchMode, out: &mut [u8]) -> Result<usize, Error> {
    let SearchMode {
        gps,
        glonass,
        galileo,
        beidou,
        qzss,
        reserved,
    } = mode;
    sentence(
        format_args!(
            "PAIR066,{},{},{},{},{},{reserved}",
            u8::from(gps),
            u8::from(glonass),
            u8::from(galileo),
            u8::from(beidou),
            u8::from(qzss),
        ),
        out,
    )
}

/// `$PAIR020`: query the firmware release information.
/// The receiver answers `$PAIR001` and then a `$PAIR020` that [`parse_version`] reads.
pub fn get_version(out: &mut [u8]) -> Result<usize, Error> {
    sentence(format_args!("PAIR020"), out)
}

/// `$PAIR067`: query the search mode.
/// The receiver answers `$PAIR001` and then a `$PAIR067` with the [`SearchMode`].
pub fn get_gnss_search_mode(out: &mut [u8]) -> Result<usize, Error> {
    sentence(format_args!("PAIR067"), out)
}

/// `$PAIR513`: save the current settings to the receiver's flash
pub fn save_setting(out: &mut [u8]) -> Result<usize, Error> {
    sentence(format_args!("PAIR513"), out)
}

/// A receiver I/O port as addressed by the `$PAIR86x` commands (SIMCom SIM65M guide 2.3.149)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Port {
    /// 0 UART, 1 I2C, 2 SPI, 3 USB, 4 SD card
    pub kind: u8,
    pub index: u8,
}

impl Port {
    #[must_use]
    pub const fn uart(index: u8) -> Port {
        Port { kind: 0, index }
    }
}

/// Data type bits for a port, set by `$PAIR862` and reported by `$PAIR863` (SIMCom SIM65M guide
/// 2.3.149).
/// The receiver also reports undocumented bits. Leave them unchanged when updating.
pub mod io {
    pub const OUT_NMEA: u16 = 0x01;
    pub const OUT_LOG: u16 = 0x02;
    pub const OUT_CMD_RSP: u16 = 0x04;
    /// Binary protocol responses, such as the acknowledgements to Flash EPO frames
    pub const OUT_DATA_RSP: u16 = 0x08;
    pub const OUT_RTCM: u16 = 0x10;
    pub const IN_CMD: u16 = 0x20;
    /// Binary protocol input, such as Flash EPO frames
    pub const IN_DATA: u16 = 0x40;
    pub const IN_RTCM: u16 = 0x80;
}

/// A UART's flow control, set by `$PAIR866` and reported by `$PAIR867` (SIMCom SIM65M guide
/// 2.3.153).
/// With `Software` the receiver removes 0x11 and 0x13 (XON and XOFF) from its input, which
/// corrupts binary frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum FlowControl {
    None,
    Software,
    Hardware,
    Other(u8),
}

impl FlowControl {
    #[must_use]
    pub const fn from_code(code: u8) -> FlowControl {
        match code {
            0 => FlowControl::None,
            1 => FlowControl::Software,
            2 => FlowControl::Hardware,
            other => FlowControl::Other(other),
        }
    }

    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            FlowControl::None => 0,
            FlowControl::Software => 1,
            FlowControl::Hardware => 2,
            FlowControl::Other(code) => code,
        }
    }
}

/// `$PAIR863`: query a port's data types (SIMCom SIM65M guide 2.3.150).
/// The receiver answers `$PAIR001` and then a `$PAIR863` with the bitmap.
pub fn get_port_data_type(port: Port, out: &mut [u8]) -> Result<usize, Error> {
    sentence(format_args!("PAIR863,{},{}", port.kind, port.index), out)
}

/// `$PAIR862`: set a port's data types to the [`io`] bitmap `types`
pub fn set_port_data_type(port: Port, types: u16, out: &mut [u8]) -> Result<usize, Error> {
    sentence(format_args!("PAIR862,{},{},{types}", port.kind, port.index), out)
}

/// `$PAIR867`: query a UART's flow control.
/// The receiver answers `$PAIR001` and then a `$PAIR867` with the setting.
pub fn get_flow_control(port: Port, out: &mut [u8]) -> Result<usize, Error> {
    sentence(format_args!("PAIR867,{},{}", port.kind, port.index), out)
}

/// `$PAIR866`: set a UART's flow control (SIMCom SIM65M guide 2.3.153).
/// The setting takes effect after a reboot.
pub fn set_flow_control(port: Port, mode: FlowControl, out: &mut [u8]) -> Result<usize, Error> {
    sentence(
        format_args!("PAIR866,{},{},{}", port.kind, port.index, mode.code()),
        out,
    )
}

/// `$PAIR023`: reboot the receiver, which sends no acknowledgement (SIMCom SIM65M guide 2.3.14)
pub fn system_reboot(out: &mut [u8]) -> Result<usize, Error> {
    sentence(format_args!("PAIR023"), out)
}

/// `$PAIR514`: restore all settings to factory defaults
pub fn restore_defaults(out: &mut [u8]) -> Result<usize, Error> {
    sentence(format_args!("PAIR514"), out)
}

/// `$PAIR470`: query the EPO data stored for `system`.
/// The receiver answers `$PAIR001` and then a `$PAIR470` with the [`EpoStatus`].
pub fn epo_status(system: GnssSystem, out: &mut [u8]) -> Result<usize, Error> {
    sentence(format_args!("PAIR470,{}", system.code()), out)
}

/// `$PAIR472`: erase all EPO data from the receiver's flash
pub fn epo_erase_flash_data(out: &mut [u8]) -> Result<usize, Error> {
    sentence(format_args!("PAIR472"), out)
}

/// `$PAIR004`: hot start, which uses all data in NVRAM
pub fn hot_start(out: &mut [u8]) -> Result<usize, Error> {
    sentence(format_args!("PAIR004"), out)
}

/// `$PAIR471`: send one 72 B EPO record as 18 little-endian 32-bit words.
/// The receiver stores it in RAM, so it must be sent again after every reboot.
pub fn epo_set_data(system: GnssSystem, sv_id: u8, record: &[u8; 72], out: &mut [u8]) -> Result<usize, Error> {
    sentence(
        format_args!("PAIR471,{},{sv_id:X},{}", system.code(), HexWords(record)),
        out,
    )
}

/// Formats a 72 B record as 18 little-endian `u32` words in hex without leading zeros
struct HexWords<'a>(&'a [u8; 72]);

impl fmt::Display for HexWords<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, word) in self.0.as_chunks::<4>().0.iter().enumerate() {
            if index > 0 {
                f.write_str(",")?;
            }
            write!(f, "{:X}", u32::from_le_bytes(*word))?;
        }
        Ok(())
    }
}

/// `$PAIR590`: send the UTC time, accurate to 3 s, to shorten TTFF.
/// It must be sent again after every reboot.
pub fn time_set_ref_utc(
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    out: &mut [u8],
) -> Result<usize, Error> {
    if year < 1980 || !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 59
    {
        return Err(Error::Unsupported);
    }
    sentence(
        format_args!("PAIR590,{year},{month},{day},{hour},{minute},{second}"),
        out,
    )
}

/// `$PAIR600` latitude range in degrees * 1e6
const LAT_E6: core::ops::RangeInclusive<i32> = -90_000_000..=90_000_000;
/// `$PAIR600` longitude range in degrees * 1e6
const LON_E6: core::ops::RangeInclusive<i32> = -180_000_000..=180_000_000;

/// `$PAIR600`: send a reference position, accurate to 30 km, to shorten TTFF.
/// It must be sent again after every reboot.
///
/// `lat_e6` and `lon_e6` are degrees * 1e6, the position store's unit.
/// Height and accuracies are whole metres sent as `N.0`, and the bearing is whole degrees sent as `N`, since AG3335M
/// firmware V3.3.0 rejects a bearing with a decimal point.
#[allow(clippy::too_many_arguments)]
pub fn loc_set_ref(
    lat_e6: i32,
    lon_e6: i32,
    height_m: i32,
    acc_major_m: u32,
    acc_minor_m: u32,
    bearing_deg: u32,
    acc_vert_m: u32,
    out: &mut [u8],
) -> Result<usize, Error> {
    if !LAT_E6.contains(&lat_e6) || !LON_E6.contains(&lon_e6) {
        return Err(Error::Unsupported);
    }
    sentence(
        format_args!(
            "PAIR600,{},{},{height_m}.0,{acc_major_m}.0,{acc_minor_m}.0,{bearing_deg},\
             {acc_vert_m}.0",
            nmea::DegE6(lat_e6),
            nmea::DegE6(lon_e6),
        ),
        out,
    )
}

/// `$PAIR511`: save the navigation data from RTC RAM to NVM, so the receiver can warm-start after
/// a power cut.
/// Send it again when the navigation data has changed.
pub fn nvram_save_navigation_data(out: &mut [u8]) -> Result<usize, Error> {
    sentence(format_args!("PAIR511"), out)
}

/// `$PAIR382`: disable the CPU's idle sleep if `lock` is set, or enable it again (SIMCom SIM65M
/// guide 2.3.73).
/// With sleep disabled the receiver accepts commands without a GNSS_DATA_IN_EINT wake.
pub fn lock_sleep(lock: bool, out: &mut [u8]) -> Result<usize, Error> {
    sentence(format_args!("PAIR382,{}", u8::from(lock)), out)
}

/// `$PAIR650` duration range in seconds, up to two years (protocol specification 2.4.51)
const BACKUP_SECONDS: core::ops::RangeInclusive<u32> = 10..=62_208_000;

/// Shortest VCC off time in Backup mode, in milliseconds (LC86G hardware design V1.1, figures 7 and 9)
pub const BACKUP_MIN_OFF_MS: u64 = 1_000;

/// Shortest RESET_N low pulse in milliseconds (LC86G hardware design V1.1, 4.2.1)
pub const RESET_MIN_MS: u64 = 100;

/// `$PAIR650`: enter Backup mode for `seconds`, or with no time limit if 0 (protocol specification
/// 2.4.51).
/// In Backup mode only the RTC runs and commands are ignored.
/// The host then removes VCC and leaves V_BCKP powered, and restores VCC to wake the receiver.
pub fn enter_backup(seconds: u32, out: &mut [u8]) -> Result<usize, Error> {
    if seconds != 0 && !BACKUP_SECONDS.contains(&seconds) {
        return Err(Error::Unsupported);
    }
    sentence(format_args!("PAIR650,{seconds}"), out)
}

/// Build `$<body>*<checksum><CR><LF>` in `out` and return its length
fn sentence(body: fmt::Arguments<'_>, out: &mut [u8]) -> Result<usize, Error> {
    nmea::sentence(body, out).ok_or(Error::BufferTooSmall)
}

#[cfg(test)]
mod tests;
