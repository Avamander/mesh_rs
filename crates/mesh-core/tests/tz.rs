//! Tests for POSIX `TZ` rules: canonical text round-trips, daylight saving transition instants,
//! local-to-UTC wall-clock conversion, and struct size bounds.

use core::mem::size_of;

use mesh_core::civil::days_from_civil;
use mesh_core::tz::{LocalOffset, TZ_RULE_MAX, TzError, TzRule};

fn parse(text: &str) -> TzRule {
    TzRule::parse(text.as_bytes()).unwrap_or_else(|error| panic!("{text}: {error:?}"))
}

/// Build a UTC timestamp from a civil date and seconds offset from midnight
fn utc(year: i32, month: u32, day: u32, secs_of_day: i64) -> i64 {
    days_from_civil(year, month, day) * 86_400 + secs_of_day
}

/// All tzdata footer formats parse, format into canonical text, and re-parse to the same rule
#[test]
fn canonical_roundtrip() {
    let cases = [
        ("EET-2EEST,M3.5.0/3,M10.5.0/4", "EET-2EEST,M3.5.0/3,M10.5.0/4"),
        ("CET-1CEST,M3.5.0,M10.5.0/3", "CET-1CEST,M3.5.0,M10.5.0/3"),
        ("GMT0BST,M3.5.0/1,M10.5.0", "GMT0BST,M3.5.0/1,M10.5.0"),
        // Quoted numeric abbreviation with a 45-minute offset
        ("<+0545>-5:45", "<+0545>-5:45"),
        // Negative transition times (Nuuk) and 24-hour transition times (Santiago)
        ("<-03>3<-02>,M3.5.0/-2,M10.5.0/-1", "<-03>3<-02>,M3.5.0/-2,M10.5.0/-1"),
        ("<-04>4<-03>,M9.1.6/24,M4.1.6/24", "<-04>4<-03>,M9.1.6/24,M4.1.6/24"),
        // A DST abbreviation without transition dates defaults to the US rule, and an explicit
        // standard-plus-one-hour DST offset is omitted in canonical output.
        ("EST5EDT", "EST5EDT,M3.2.0,M11.1.0"),
        ("EST5EDT4,M3.2.0,M11.1.0", "EST5EDT,M3.2.0,M11.1.0"),
        // Ireland's negative DST offset differs from standard-plus-one and is preserved
        ("IST-1GMT0,M10.5.0,M3.5.0/1", "IST-1GMT0,M10.5.0,M3.5.0/1"),
        ("NST3:30NDT,M3.2.0,M11.1.0", "NST3:30NDT,M3.2.0,M11.1.0"),
        // Half-hour daylight saving step (Lord Howe)
        (
            "<+1030>-10:30<+11>-11,M10.1.0,M4.1.0",
            "<+1030>-10:30<+11>-11,M10.1.0,M4.1.0",
        ),
        // Explicit plus signs, padded times, and default 02:00 transition times are omitted
        ("EST+5EDT,M3.2.0/02:00:00,M11.1.0/2", "EST5EDT,M3.2.0,M11.1.0"),
        // Sub-minute seconds in an offset are preserved
        ("XYZ-5:30:15", "XYZ-5:30:15"),
        // 1-based Julian days (excluding Feb 29) and 0-based Julian days (including Feb 29)
        ("ABC1DEF,J60/1:30,J300", "ABC1DEF,J60/1:30,J300"),
        ("ABC1DEF,59,299/26", "ABC1DEF,59,299/26"),
        // Purely alphabetic abbreviations omit angle brackets in canonical output
        ("<ABC>1", "ABC1"),
        // Chatham's 44-byte footer with quarter-hour transition times
        (
            "<+1245>-12:45<+1345>,M9.5.0/2:45,M4.1.0/3:45",
            "<+1245>-12:45<+1345>,M9.5.0/2:45,M4.1.0/3:45",
        ),
        ("JST-9", "JST-9"),
        ("UTC0", "UTC0"),
    ];
    for (text, canonical) in cases {
        let rule = parse(text);
        let written = rule.to_string();
        assert_eq!(written, canonical, "{text}");
        assert_eq!(parse(&written), rule, "{text} re-parsed");
    }
    assert_eq!(TzRule::UTC.to_string(), "UTC0");
    assert_eq!(TzRule::fixed(0), TzRule::UTC);
    assert_eq!(TzRule::fixed(5 * 3600 + 45 * 60), parse("<+0545>-5:45"));
    assert_eq!(TzRule::fixed(-3 * 3600), parse("<-03>3"));
}

#[test]
fn parse_error_table() {
    let too_long = "A".repeat(TZ_RULE_MAX + 1);
    let cases = [
        ("AB1", TzError::Abbreviation),
        ("ABCDEFG1", TzError::Abbreviation),
        ("<+03", TzError::Abbreviation),
        ("ABC", TzError::Offset),
        ("ABC25", TzError::Offset),
        ("ABC1:60", TzError::Offset),
        ("ABC1DEF,M3.0.0,M10.5.0", TzError::Transition),
        ("ABC1DEF,M3.6.0,M10.5.0", TzError::Transition),
        ("ABC1DEF,M13.1.0,M10.5.0", TzError::Transition),
        ("ABC1DEF,J366,M10.5.0", TzError::Transition),
        // Missing end transition, and transitions specified without a DST abbreviation
        ("ABC1DEF,M3.5.0", TzError::Transition),
        ("ABC1,M3.5.0,M10.5.0", TzError::Transition),
        ("ABC1DEF,M3.5.0/168,M10.5.0", TzError::Time),
        ("ABC1DEF,M3.5.0/1:60,M10.5.0", TzError::Time),
        ("ABC1DEF,M3.5.0,M10.5.0junk", TzError::Trailing),
        (too_long.as_str(), TzError::Length),
        // 62 bytes of input whose canonical text widens to 70
        (
            "<+ABCDE>-1:1:1<-FGHIJ>-2:2:2,M12.5.6/-166:1:1,M11.5.6/-166:1:1",
            TzError::Length,
        ),
    ];
    for (text, error) in cases {
        assert_eq!(TzRule::parse(text.as_bytes()), Err(error), "{text}");
    }
}

/// `offset_at` one second before and at each transition across northern and southern hemispheres,
/// negative transition times, half-hour steps, New Year, and fixed-offset rules.
#[test]
fn dst_transitions() {
    struct Case {
        rule: &'static str,
        /// UTC timestamps when daylight saving time starts and then ends
        start: i64,
        end: i64,
        std: i32,
        dst: i32,
        std_name: &'static str,
        dst_name: &'static str,
    }
    let cases = [
        // Last Sunday of March at 03:00 EET, last Sunday of October at 04:00 EEST (both 01:00 UTC)
        Case {
            rule: "EET-2EEST,M3.5.0/3,M10.5.0/4",
            start: utc(2026, 3, 29, 3600),
            end: utc(2026, 10, 25, 3600),
            std: 7200,
            dst: 10_800,
            std_name: "EET",
            dst_name: "EEST",
        },
        // Sydney: first Sunday of October at 02:00 AEST and first Sunday of April at 03:00 AEDT,
        // where the end transition precedes the start transition within the calendar year.
        Case {
            rule: "AEST-10AEDT,M10.1.0,M4.1.0/3",
            start: utc(2026, 10, 4, 7200 - 36_000),
            end: utc(2026, 4, 5, 10_800 - 39_600),
            std: 36_000,
            dst: 39_600,
            std_name: "AEST",
            dst_name: "AEDT",
        },
        // Nuuk expresses the EU transition instants as 23:00 standard and 00:00 daylight on the
        // prior day.
        Case {
            rule: "<-02>2<-01>,M3.5.0/-1,M10.5.0/0",
            start: utc(2026, 3, 29, 3600),
            end: utc(2026, 10, 25, 3600),
            std: -7200,
            dst: -3600,
            std_name: "-02",
            dst_name: "-01",
        },
        // Lord Howe uses a 30-minute daylight saving step
        Case {
            rule: "<+1030>-10:30<+11>-11,M10.1.0,M4.1.0",
            start: utc(2026, 10, 4, 7200 - 37_800),
            end: utc(2026, 4, 5, 7200 - 39_600),
            std: 37_800,
            dst: 39_600,
            std_name: "+1030",
            dst_name: "+11",
        },
        // January 1 at minus one hour starts daylight time on December 31 of the prior year
        Case {
            rule: "STD0DST,J1/-1,J200/0",
            start: utc(2025, 12, 31, 82_800),
            end: utc(2026, 7, 18, 82_800),
            std: 0,
            dst: 3600,
            std_name: "STD",
            dst_name: "DST",
        },
    ];
    for case in cases {
        let rule = parse(case.rule);
        let standard = LocalOffset {
            secs: case.std,
            dst: false,
        };
        let daylight = LocalOffset {
            secs: case.dst,
            dst: true,
        };
        assert_eq!(rule.offset_at(case.start - 1), standard, "{} before start", case.rule);
        assert_eq!(rule.offset_at(case.start), daylight, "{} at start", case.rule);
        assert_eq!(rule.offset_at(case.end - 1), daylight, "{} before end", case.rule);
        assert_eq!(rule.offset_at(case.end), standard, "{} at end", case.rule);
        assert_eq!(rule.abbrev_at(case.start), case.dst_name, "{}", case.rule);
        assert_eq!(rule.abbrev_at(case.end), case.std_name, "{}", case.rule);
    }

    // In the southern hemisphere, January 1 falls in daylight saving time and July 1 in standard
    // time.
    let sydney = parse("AEST-10AEDT,M10.1.0,M4.1.0/3");
    assert!(sydney.offset_at(utc(2026, 1, 1, 0)).dst);
    assert!(!sydney.offset_at(utc(2026, 7, 1, 0)).dst);

    let nepal = parse("<+0545>-5:45");
    for instant in [utc(2026, 1, 1, 0), utc(2026, 7, 1, 43_200)] {
        assert_eq!(
            nepal.offset_at(instant),
            LocalOffset {
                secs: 20_700,
                dst: false
            }
        );
        assert_eq!(nepal.abbrev_at(instant), "+0545");
    }
}

#[test]
fn wall_time_to_utc() {
    let eet = parse("EET-2EEST,M3.5.0/3,M10.5.0/4");
    // 03:30 on 2026-10-25 occurs twice (first as EEST at 00:30 UTC, then as EET at 01:30 UTC),
    // and `to_utc` selects the earlier instant.
    assert_eq!(eet.to_utc(utc(2026, 10, 25, 3 * 3600 + 1800)), utc(2026, 10, 25, 1800));
    // 03:30 on 2026-03-29 falls in the spring-forward gap and resolves using the standard offset
    // (04:30 EEST).
    let skipped = eet.to_utc(utc(2026, 3, 29, 3 * 3600 + 1800));
    assert_eq!(skipped, utc(2026, 3, 29, 5400));
    assert!(eet.offset_at(skipped).dst);
    // Ordinary dates in summer and winter
    assert_eq!(eet.to_utc(utc(2026, 7, 1, 12 * 3600)), utc(2026, 7, 1, 9 * 3600));
    assert_eq!(eet.to_utc(utc(2026, 1, 15, 12 * 3600)), utc(2026, 1, 15, 10 * 3600));
    assert_eq!(
        TzRule::fixed(-5 * 3600).to_utc(utc(2026, 7, 1, 0)),
        utc(2026, 7, 1, 5 * 3600)
    );
}

/// [`TzRule`] fits its size budget for the UI store, firmware state, and signal payloads
#[test]
fn rule_size() {
    assert!(size_of::<TzRule>() <= 48, "{}", size_of::<TzRule>());
}
