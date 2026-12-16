//! `$PCAS` command set: NMEA-formatted ASCII sentences accepted alongside the binary protocol.
//!
//! Used for queries lacking binary equivalents (`$PQVERNO`) or fallbacks (`$PCAS04`).

use core::fmt;

use crate::Error;
use crate::msg::{Constellations, Restart};

/// Longest sentence this module builds, including the CRLF
pub const MAX_SENTENCE: usize = 96;

/// Builds `$<body>*<checksum><CR><LF>`, returning bytes written
fn sentence(body: fmt::Arguments<'_>, out: &mut [u8]) -> Result<usize, Error> {
    nmea::sentence(body, out).ok_or(Error::BufferTooSmall)
}

/// `$PQVERNO,R`: request the receiver's identification over `$GPTXT` lines
pub fn version_query(out: &mut [u8]) -> Result<usize, Error> {
    sentence(format_args!("PQVERNO,R"), out)
}

/// `$PCAS00`: save the current configuration to flash, surviving a full power-off
pub fn save_config(out: &mut [u8]) -> Result<usize, Error> {
    sentence(format_args!("PCAS00"), out)
}

/// `$PCAS04`: select constellations, the ASCII fallback for `cfg_navx_constellations` on protocol
/// V4 and the only route on V6, whose mode1 is hexadecimal.
pub fn constellations(c: Constellations, v6: bool, out: &mut [u8]) -> Result<usize, Error> {
    let mode = c.pcas04_mode(v6).ok_or(Error::Unsupported)?;
    sentence(format_args!("PCAS04,{:X}", u32::from(mode)), out)
}

/// Every SBAS PRN `$PCAS15` reaches, bit 0 = PRN 120: PRN 120 to 138 under protocol V4, 120 to
/// 143 under V6.
#[must_use]
pub fn sbas_prn_range(v6: bool) -> u32 {
    match v6 {
        true => (1 << 24) - 1,
        false => (1 << 19) - 1,
    }
}

/// `$PCAS15`: which SBAS PRNs the receiver may track, bit 0 = PRN 120.
/// The SBAS group is number 4 under protocol V4 and 5 under V6, and a PRN past the protocol's range is rejected.
pub fn sbas_prns(mask: u32, v6: bool, out: &mut [u8]) -> Result<usize, Error> {
    if mask & !sbas_prn_range(v6) != 0 {
        return Err(Error::Unsupported);
    }
    let group = if v6 { 5 } else { 4 };
    sentence(format_args!("PCAS15,{group},{mask:X}"), out)
}

/// `$PCAS10`: restart, the ASCII equivalent of `CFG-RST`
pub fn restart(r: Restart, out: &mut [u8]) -> Result<usize, Error> {
    sentence(format_args!("PCAS10,{}", u32::from(r.pcas10_flag())), out)
}

/// Per-sentence NMEA output rates for `$PCAS03` (`0` = off, `1..=9` = every N fixes, `None` = keep
/// current).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NmeaOutput {
    pub gga: Option<u8>,
    pub gll: Option<u8>,
    pub gsa: Option<u8>,
    pub gsv: Option<u8>,
    pub rmc: Option<u8>,
    pub vtg: Option<u8>,
    pub zda: Option<u8>,
    pub ant: Option<u8>,
}

/// Optional PCAS03 divisor (None = keep current)
struct Divisor(Option<u8>);

impl fmt::Display for Divisor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(v) => write!(f, "{}", u32::from(v)),
            None => Ok(()),
        }
    }
}

/// `$PCAS03`: set periodic sentence output
pub fn nmea_output(cfg: NmeaOutput, out: &mut [u8]) -> Result<usize, Error> {
    let fields = [cfg.gga, cfg.gll, cfg.gsa, cfg.gsv, cfg.rmc, cfg.vtg, cfg.zda, cfg.ant];
    if fields.iter().flatten().any(|&v| v > 9) {
        return Err(Error::Unsupported);
    }
    let [gga, gll, gsa, gsv, rmc, vtg, zda, ant] = fields.map(Divisor);
    // L76K's 14-field $PCAS03, four short of CASIC V4.2's 18 (no res3, res4, res5, nTIM)
    sentence(
        format_args!("PCAS03,{gga},{gll},{gsa},{gsv},{rmc},{vtg},{zda},{ant},,,,,,"),
        out,
    )
}

/// Queries for `product_info` (answered via `$GPTXT` lines)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProductInfo {
    Firmware = 0,
    /// `HW=<chip>,<serial>` on the AT6668, while the L76K (URANUS5 V5.3.0.0) answers nothing
    HardwareAndSerial = 1,
    WorkingMode = 2,
    CustomerNumber = 3,
    /// The chip variant and serial in a `TXT-IC` line.
    /// Only V6 documents it, yet the L76K answers
    /// too (`IC=AT6558R-5N-32-1C580901`).
    ChipInfo = 6,
}

/// `$PCAS06,<n>`: query one receiver information field
pub fn product_info(info: ProductInfo, out: &mut [u8]) -> Result<usize, Error> {
    sentence(format_args!("PCAS06,{}", info as u32), out)
}

/// Whether the chip a `TXT-IC` or `TXT-HW` line names takes the protocol V6 assistance records.
/// The AT6668 answers `$PCAS06,1` with `HW=AT6668` and states `IC=AT6668-…` at boot, while the
/// L76K's AT6558 is a protocol V4 part.
#[must_use]
pub fn takes_v6_records(chip: &str) -> bool {
    chip.contains("AT6668")
}

/// `$GPTXT` identity line split into key/value, or `None` if warning
#[must_use]
pub fn parse_gptxt_field(line: &str) -> Option<(&str, &str)> {
    // $GPTXT,<total>,<num>,<severity>,<payload>*<checksum>
    let body = nmea::verify(line)?;
    // Split off the 4 leading fields, since the payload keeps its own commas
    let mut parts = body.splitn(5, ',');
    if !parts.next()?.ends_with("TXT") {
        return None;
    }
    let (_total, _num, _severity) = (parts.next()?, parts.next()?, parts.next()?);
    parts.next()?.split_once('=')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn built(f: impl FnOnce(&mut [u8]) -> Result<usize, Error>) -> alloc::string::String {
        let mut out = [0u8; MAX_SENTENCE];
        let n = f(&mut out).expect("build");
        core::str::from_utf8(&out[..n]).expect("ascii").into()
    }

    extern crate alloc;

    #[test]
    fn builds_documented_sentences() {
        assert_eq!(
            built(version_query),
            "$PQVERNO,R*3F\r\n",
            "the identity query from Quectel's support thread"
        );
        assert_eq!(
            built(|o| constellations(Constellations::gps_beidou(), false, o)),
            "$PCAS04,3*1A\r\n",
            "the datasheet's own PCAS04 example"
        );
        assert_eq!(
            built(|o| restart(Restart::Hot, o)),
            "$PCAS10,0*1C\r\n",
            "the datasheet's own PCAS10 example"
        );
        assert_eq!(
            built(save_config),
            "$PCAS00*01\r\n",
            "the datasheet's own PCAS00 example"
        );
    }

    #[test]
    fn nmea_output_set_divisors() {
        // Driver's on-connect set
        let ours = NmeaOutput {
            gga: Some(1),
            gll: Some(0),
            gsa: Some(1),
            gsv: Some(1),
            rmc: Some(1),
            vtg: Some(0),
            ..NmeaOutput::default()
        };
        assert_eq!(built(|o| nmea_output(ours, o)), "$PCAS03,1,0,1,1,1,0,,,,,,,,*02\r\n");
        // All-None leaves every field empty
        assert_eq!(
            built(|o| nmea_output(NmeaOutput::default(), o)),
            "$PCAS03,,,,,,,,,,,,,,*02\r\n"
        );
    }

    #[test]
    fn unsupported_setting_rejected() {
        let mut out = [0u8; MAX_SENTENCE];
        // A divisor past the documented range
        let cfg = NmeaOutput {
            gsv: Some(10),
            ..NmeaOutput::default()
        };
        assert!(matches!(nmea_output(cfg, &mut out), Err(Error::Unsupported)));
        // A constellation selection PCAS04 has no mode for
        assert!(matches!(
            constellations(Constellations::default(), true, &mut out),
            Err(Error::Unsupported)
        ));
    }

    #[test]
    fn parses_gptxt_identity_fields() {
        assert_eq!(parse_gptxt_field("$GPTXT,01,01,02,MA=CASIC*27"), Some(("MA", "CASIC")));
        assert_eq!(
            parse_gptxt_field("$GPTXT,01,01,02,SW=URANUS5,V5.3.0.0*1D"),
            Some(("SW", "URANUS5,V5.3.0.0")),
            "the value may itself contain commas"
        );
        assert_eq!(
            parse_gptxt_field("$GPTXT,01,01,02,ANTENNA OPEN*26"),
            None,
            "a warning line is not a key/value pair"
        );
        assert_eq!(parse_gptxt_field("$GNRMC,,V,,,,,,,,,,N*4D"), None);
        assert_eq!(
            parse_gptxt_field("$GPTXT,01,01,02,MA=CASIC*28"),
            None,
            "a corrupt identity line is rejected rather than reported"
        );
    }
}
