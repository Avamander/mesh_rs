extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use super::*;

// The sentences the L76K protocol specification prints as its own examples, checksums and all
const SPEC_RMC: &str = "$GNRMC,071556.000,A,3149.29103,N,11706.92916,E,0.00,0.00,250420,,,A,V*09";
const SPEC_GGA: &str = "$GNGGA,071556.000,3149.29103,N,11706.92916,E,1,21,0.7,75.7,M,-5.0,M,,*69";
const SPEC_GSA: &str = "$GNGSA,A,3,10,13,15,20,,,,,,,,,2.5,2.0,1.5,1*35";

#[test]
fn rmc_clock_needs_date() {
    let cases = [
        // The spec's own RMC: 2020-04-25 07:15:56 UTC
        (SPEC_RMC, true, Some(1_587_798_956)),
        // The receiver reports the time long before it has decoded the date
        ("$GNRMC,071556.000,V,,,,,,,,,,N,V*29", false, None),
    ];
    for (sentence, valid, unix_secs) in cases {
        assert_eq!(
            parse(sentence),
            Some((Talker::Gn, Sentence::Rmc(Rmc { valid, unix_secs }))),
            "{sentence}"
        );
    }
}

#[test]
fn gga_fix_and_no_fix() {
    let cases = [
        // Minutes round to 1e6, and altitude (75.7 m) rounds rather than truncates
        (
            SPEC_GGA,
            Talker::Gn,
            Gga {
                quality: 1,
                sats_used: 21,
                lat_e6: Some(31_821_517),
                lon_e6: Some(117_115_486),
                altitude_m: Some(76),
                hdop_e2: Some(70),
            },
        ),
        // Zero is a valid coordinate, so the empty fields of a no-fix sentence decode as `None`
        (
            "$GNGGA,000000.000,,,,,0,00,25.5,,,,,,*7A",
            Talker::Gn,
            Gga {
                quality: 0,
                sats_used: 0,
                lat_e6: None,
                lon_e6: None,
                altitude_m: None,
                hdop_e2: Some(2550),
            },
        ),
        // Southern and western hemispheres decode negative
        (
            "$GPGGA,123456.00,3350.00000,S,01822.50000,W,1,08,0.9,10.0,M,0.0,M,,*6D",
            Talker::Gp,
            Gga {
                quality: 1,
                sats_used: 8,
                lat_e6: Some(-33_833_333),
                lon_e6: Some(-18_375_000),
                altitude_m: Some(10),
                hdop_e2: Some(90),
            },
        ),
    ];
    for (sentence, talker, gga) in cases {
        assert_eq!(parse(sentence), Some((talker, Sentence::Gga(gga))), "{sentence}");
    }
}

#[test]
fn gsa_nmea_411_system_id() {
    // The spec's GSA ends with System ID 1 (GPS), and a sentence without it predates NMEA 4.11
    let cases = [
        (SPEC_GSA, Some(1)),
        ("$GNGSA,A,3,10,13,15,20,,,,,,,,,2.5,2.0,1.5*28", None),
    ];
    for (sentence, system_id) in cases {
        let Some((_, Sentence::Gsa(gsa))) = parse(sentence) else {
            panic!("{sentence} must parse");
        };
        assert_eq!(gsa.fix_mode, 3, "{sentence}");
        // HDOP is second of three DOPs
        assert_eq!(gsa.hdop_e2, Some(200), "{sentence}");
        // The four populated slots are the PRNs used in this system's fix, the blanks are not
        assert_eq!(gsa.used(), &[10, 13, 15, 20], "{sentence}");
        assert_eq!(gsa.system_id(), system_id, "{sentence}");
    }
}

#[test]
fn corrupt_sentence_rejected() {
    // One latitude digit altered, a plausible value the checksum rejects
    let corrupt = "$GNGGA,071556.000,3149.29104,N,11706.92916,E,1,21,0.7,75.7,M,-5.0,M,,*69";
    assert!(parse(corrupt).is_none());
    assert!(parse("$GNGGA,071556.000*00").is_none(), "a wrong checksum");
    assert!(parse("GNGGA,071556.000").is_none(), "no framing at all");
}

#[test]
fn gsv_sentences() {
    let sv = |prn, elevation_deg, azimuth_deg, cno_dbhz| {
        Some(SvInView {
            prn,
            elevation_deg: Some(elevation_deg),
            azimuth_deg: Some(azimuth_deg),
            cno_dbhz,
        })
    };
    let cases = [
        // A full sentence: four satellites and the cycle's counts
        (
            "$BDGSV,2,1,07,01,50,057,45,02,32,110,40,03,25,180,38,04,10,270,30*69",
            Talker::Bd,
            Gsv {
                msg_total: 2,
                msg_num: 1,
                in_view: 7,
                sats: [
                    sv(1, 50, 57, Some(45)),
                    sv(2, 32, 110, Some(40)),
                    sv(3, 25, 180, Some(38)),
                    sv(4, 10, 270, Some(30)),
                ],
            },
        ),
        // A cycle's last sentence with two: PRN 30 tracked, PRN 07 in view with no SNR yet
        (
            "$GPGSV,3,3,09,30,45,090,28,07,08,200,*7C",
            Talker::Gp,
            Gsv {
                msg_total: 3,
                msg_num: 3,
                in_view: 9,
                sats: [sv(30, 45, 90, Some(28)), sv(7, 8, 200, None), None, None],
            },
        ),
        // An empty sky with a lone trailing signalId, which is not a satellite
        (
            "$GAGSV,1,1,00,2*76",
            Talker::Ga,
            Gsv {
                msg_total: 1,
                msg_num: 1,
                in_view: 0,
                sats: [None; 4],
            },
        ),
        // One satellite whose block is not shifted by the signalId behind it
        (
            "$GAGSV,1,1,01,05,10,300,25,1*44",
            Talker::Ga,
            Gsv {
                msg_total: 1,
                msg_num: 1,
                in_view: 1,
                sats: [sv(5, 10, 300, Some(25)), None, None, None],
            },
        ),
        // Three satellites, the fourth slot left empty rather than filled from the signalId
        (
            "$GPGSV,1,1,03,10,40,083,46,12,17,308,43,25,07,344,39,1*5B",
            Talker::Gp,
            Gsv {
                msg_total: 1,
                msg_num: 1,
                in_view: 3,
                sats: [
                    sv(10, 40, 83, Some(46)),
                    sv(12, 17, 308, Some(43)),
                    sv(25, 7, 344, Some(39)),
                    None,
                ],
            },
        ),
    ];
    for (sentence, talker, gsv) in cases {
        assert_eq!(parse(sentence), Some((talker, Sentence::Gsv(gsv))), "{sentence}");
    }
}

#[test]
fn days_from_civil_matches_epoch() {
    assert_eq!(days_from_civil(1970, 1, 1), 0);
    assert_eq!(days_from_civil(2000, 3, 1), 11_017);
    // A leap day, which the March-based year is arranged to make unremarkable
    assert_eq!(days_from_civil(2020, 2, 29), 18_321);
}

#[test]
fn scaled_rounds_half_away() {
    assert_eq!(scaled("0.7", 2), Some(70));
    assert_eq!(scaled("2.155", 2), Some(216), "the third decimal rounds the second");
    assert_eq!(scaled("75.7", 0), Some(76));
    assert_eq!(scaled("-5.6", 0), Some(-6), "away from zero, not toward it");
    assert_eq!(scaled("", 2), None);
    assert_eq!(scaled("x", 2), None);
}

/// Covers mid-stream UART chunks and dropped bytes
#[test]
fn line_assembler_resyncs() {
    let collect = |bytes: &[u8]| -> Vec<String> {
        let mut line = Line::new();
        let mut out = Vec::new();
        for &b in bytes {
            line.push(b, |s| out.push(String::from(s)));
        }
        out
    };

    // Bytes before the first `$` are the tail of a sentence we joined halfway through
    assert_eq!(collect(b"29103,N*11\r\n$GPTXT,A*01\r\n"), ["$GPTXT,A*01"]);
    // Either terminator ends a sentence, and CRLF does not yield an empty second one
    assert_eq!(collect(b"$A*01\r\n$B*02\n$C*03\r"), ["$A*01", "$B*02", "$C*03"]);
    // A `$` mid-sentence restarts it: what came before lost its ending
    assert_eq!(collect(b"$GPGGA,trunc$GPTXT,B*02\r\n"), ["$GPTXT,B*02"]);

    // An overlong line is dropped rather than wedging the assembler, and the next one assembles
    let mut overlong = Vec::from(b"$".as_slice());
    overlong.extend(core::iter::repeat_n(b'x', Line::MAX + 10));
    overlong.extend_from_slice(b"*01\r\n$GPTXT,C*03\r\n");
    assert_eq!(collect(&overlong), ["$GPTXT,C*03"]);
}

/// The sign is on the value, not the whole-degree part, and divide-remainder fails near zero
#[test]
fn sub_degree_keeps_sign() {
    let shown = |deg_e6| alloc::format!("{}", DegE6(deg_e6));
    assert_eq!(shown(-500_000), "-0.500000", "half a degree south or west");
    assert_eq!(shown(-1), "-0.000001", "the smallest step off zero");
    assert_eq!(shown(500_000), "0.500000");
    assert_eq!(shown(0), "0.000000");
    // Ordinary values keep their plain six-decimal format
    assert_eq!(shown(59_437_000), "59.437000");
    assert_eq!(shown(-24_745_000), "-24.745000");
    // The full range, including the value whose magnitude does not fit i32's positive half
    assert_eq!(shown(180_000_000), "180.000000");
    assert_eq!(shown(i32::MIN), "-2147.483648");
}

#[test]
fn sentence_framing_round_trips() {
    let mut out = [0u8; 32];
    let n = sentence(format_args!("PCAS04,3"), &mut out).expect("fits");
    assert_eq!(&out[..n], b"$PCAS04,3*1A\r\n");
    // The checksum covers the body only, excluding `$` and `*`
    assert_eq!(checksum(b"PCAS04,3"), 0x1A);
    assert_eq!(
        verify(core::str::from_utf8(&out[..n - 2]).expect("ascii")),
        Some("PCAS04,3")
    );

    // Not fitting is reported rather than truncated, at either end of the buffer
    assert_eq!(sentence(format_args!("PCAS04,3"), &mut [0u8; 4]), None);
    assert_eq!(
        sentence(format_args!("PCAS04,3"), &mut [0u8; 13]),
        None,
        "one byte short of the checksum and terminator"
    );
    assert_eq!(sentence(format_args!("PCAS04,3"), &mut []), None);
}
