use super::*;
use crate::frame::Parser;

/// Decode one frame we just built
fn decoded(bytes: &[u8], mut check: impl FnMut(&Frame<'_>)) {
    let mut p = Parser::new();
    let mut seen = false;
    p.feed(bytes, |f| {
        check(&f);
        seen = true;
    });
    assert!(seen, "the frame did not parse back");
}

/// 2021-03-03 00:00:00 UTC, the date in the AGNSS note's own log
const UNIX_2021_03_03: u32 = 1_614_729_600;

#[test]
fn coarse_time_from_unix() {
    let t = CoarseTime::from_unix(UNIX_2021_03_03, 1.0).expect("after the GPS epoch");
    // Week 2147 began on 2021-02-28, and the 3rd is its Wednesday: three days in, plus the 18
    // leap seconds by which GPS time runs ahead of UTC.
    assert_eq!(t.week, 2147);
    assert_eq!(t.tow_s, 3 * 86_400 + 18);

    // A clock reading zero is not a time, so it is rejected rather than seeded
    assert_eq!(CoarseTime::from_unix(0, 1.0), None);
}

/// Built against the payload table, then read back through our own parser
#[test]
fn aid_ini_position_and_time() {
    let position = CoarsePosition {
        lat_deg: 59.437,
        lon_deg: 24.7536,
        alt_m: 30.0,
        accuracy_m: 50_000.0,
    };
    let time = CoarseTime::from_unix(UNIX_2021_03_03, 10.0).expect("after the GPS epoch");
    let mut out = buffer();
    let n = aid_ini(Some(position), Some(time), &mut out).expect("encode");

    decoded(&out[..n], |f| {
        assert_eq!((f.class, f.id), (class::AID, id::AID_INI));
        assert_eq!(f.payload.len(), 56);
        let lat = f64::from_le_bytes(f.payload[0..8].try_into().unwrap());
        let lon = f64::from_le_bytes(f.payload[8..16].try_into().unwrap());
        let alt = f64::from_le_bytes(f.payload[16..24].try_into().unwrap());
        let tow = f64::from_le_bytes(f.payload[24..32].try_into().unwrap());
        assert_eq!((lat, lon, alt), (59.437, 24.7536, 30.0));
        assert_eq!(tow, f64::from(time.tow_s));
        assert_eq!(u16::from_le_bytes([f.payload[52], f.payload[53]]), 2147);

        // Both accuracies are variances in square metres, time by way of the distance light
        // covers in it. 50 km of position uncertainty, 10 s of clock uncertainty.
        let p_acc = f32::from_le_bytes(f.payload[36..40].try_into().unwrap());
        let t_acc = f32::from_le_bytes(f.payload[40..44].try_into().unwrap());
        assert_eq!(p_acc, 50_000.0 * 50_000.0);
        let light_10s = 10.0 * 299_792_458.0f32;
        assert!((t_acc / (light_10s * light_10s) - 1.0).abs() < 1e-6, "{t_acc}");

        // position valid | time valid | position is LLA rather than ECEF metres
        assert_eq!(f.payload[55], 0b0010_0011);
    });
}

/// An omitted half is left unflagged rather than flagged valid as zeros, so an unseeded clock
/// never injects 1980 as the time.
#[test]
fn aid_ini_omitted_half_unflagged() {
    let mut out = buffer();
    let n = aid_ini(
        Some(CoarsePosition {
            lat_deg: 59.437,
            lon_deg: 24.7536,
            alt_m: 30.0,
            accuracy_m: 50_000.0,
        }),
        None,
        &mut out,
    )
    .expect("encode");
    decoded(&out[..n], |f| {
        assert_eq!(f.payload[55], 0b0010_0001, "position and LLA, but not time");
        assert_eq!(f.payload[24..32], [0; 8], "no time was written");
        assert_eq!(f.payload[52..54], [0; 2], "no week was written");
    });

    let n = aid_ini(None, CoarseTime::from_unix(UNIX_2021_03_03, 10.0), &mut out).expect("encode");
    decoded(&out[..n], |f| {
        assert_eq!(f.payload[55], 0b0000_0010, "time, but no position");
        assert_eq!(f.payload[0..24], [0; 24], "no position was written");
    });
}

/// The spec's own worked CFG-PRT "Set" and CFG-MSG examples, byte for byte
#[test]
fn encodes_spec_examples() {
    let mut out = buffer();
    let n = cfg_prt(0xFF, PROTO_BINARY_AND_TEXT, UART_MODE_8N1, 9600, &mut out).expect("encode");
    assert_eq!(
        &out[..n],
        [
            0xBA, 0xCE, 0x08, 0x00, 0x06, 0x00, 0xFF, 0x33, 0xC0, 0x08, 0x80, 0x25, 0x00, 0x00, 0x87, 0x59, 0xC6, 0x08,
        ]
    );

    // "Configure the GGA sentence output frequency" to once per fix
    let n = cfg_msg(class::NMEA, id::NMEA_GGA, 1, &mut out).expect("encode");
    assert_eq!(
        &out[..n],
        [
            0xBA, 0xCE, 0x04, 0x00, 0x06, 0x01, 0x4E, 0x00, 0x01, 0x00, 0x52, 0x00, 0x07, 0x01
        ]
    );
}

/// Every restart requests a software reset, not the watchdog, and clears the `navBbrMask`
/// sections its start mode implies: bit 0 ephemeris, bit 1 almanac, bit 9 configuration.
#[test]
fn cfg_rst_restarts() {
    for (restart, bbr, start_mode) in [
        (Restart::Hot, 0x0000u16, 0x00u8),
        (Restart::Warm, 0x0001, 0x01),
        (Restart::Cold, 0x01FF, 0x02),
        (Restart::Factory, 0xFFFF, 0x03),
    ] {
        let mut out = buffer();
        let n = cfg_rst(restart, &mut out).expect("encode");

        let mut p = Parser::new();
        let mut checked = false;
        p.feed(&out[..n], |f| {
            assert_eq!((f.class, f.id), (class::CFG, id::CFG_RST));
            assert_eq!(u16::from_le_bytes([f.payload[0], f.payload[1]]), bbr);
            assert_eq!(f.payload[2], 0x01, "software reset, not the watchdog");
            assert_eq!(f.payload[3], start_mode);
            checked = true;
        });
        assert!(checked, "an encoded frame passes its own checksum");
    }
}

#[test]
fn pcas04_modes() {
    for mask in 0..=0b111u8 {
        let c = Constellations::from_mask(mask);
        assert_eq!(c.mask(), mask);
        assert_eq!(c.pcas04_mode(false), (mask != 0).then_some(mask));
    }
    assert_eq!(Constellations::gps_beidou().pcas04_mode(false), Some(3));
    assert_eq!(
        Constellations::from_mask(0b111).pcas04_mode(false),
        Some(7),
        "GPS + BeiDou + GLONASS"
    );
    assert_eq!(
        Constellations::default().pcas04_mode(true),
        None,
        "no constellations at all is not something PCAS04 can request"
    );
    let all = Constellations::from_mask(0b10_1111);
    assert_eq!(all.mask(), 0x2F);
    assert_eq!(
        all.pcas04_mode(true),
        Some(0x3F),
        "B1C is enabled with B1I on protocol V6"
    );
    assert_eq!(
        all.pcas04_mode(false),
        Some(7),
        "protocol V4 has no Galileo or QZSS bit"
    );
    let no_beidou = Constellations::from_mask(0b10_1101);
    assert_eq!(no_beidou.pcas04_mode(true), Some(0x2D));
}

#[test]
fn parse_ack_and_nack() {
    let mut p = Parser::new();
    let ack_ack = [
        0xBA, 0xCE, 0x04, 0x00, 0x05, 0x01, 0x06, 0x01, 0x00, 0x00, 0x0A, 0x01, 0x05, 0x01,
    ];
    let mut got = None;
    p.feed(&ack_ack, |f| got = parse_ack(&f));
    assert_eq!(
        got,
        Some(Ack {
            class: class::CFG,
            id: id::CFG_MSG,
            accepted: true
        })
    );

    // ACK-NACK for CFG-RST
    let mut out = buffer();
    let n = encode(class::ACK, id::ACK_NACK, &[class::CFG, id::CFG_RST, 0, 0], &mut out).expect("encode");
    let mut got = None;
    p.feed(&out[..n], |f| got = parse_ack(&f));
    assert_eq!(got.map(|a| a.accepted), Some(false));
}

/// Round-trips through the wire, not through our own struct
#[test]
fn cfg_navx_parses_wire_payload() {
    let mut out = buffer();
    // Hand-build a reply payload the way the receiver would
    let mut payload = [0u8; NAVX_LEN];
    payload[4] = 3; // vehicle
    payload[5] = 3; // auto 2D/3D
    payload[6] = 3; // min SVs
    payload[7] = 12; // max SVs
    payload[8] = 20; // min C/N0
    payload[11] = 5i8 as u8; // min elevation
    payload[NAVX_NAVSYSTEM_OFFSET] = 0b111;
    let n = encode(class::CFG, id::CFG_NAVX, &payload, &mut out).expect("encode");

    let mut p = Parser::new();
    let mut got = None;
    p.feed(&out[..n], |f| got = parse_cfg_navx(&f));
    let s = got.expect("parsed");
    assert_eq!(s.dynamic_model, DynamicModel(3));
    assert_eq!(s.fix_mode, FixMode(3));
    assert_eq!((s.min_svs, s.max_svs, s.min_cno), (3, 12, 20));
    assert_eq!(s.min_elevation_deg, 5);
    assert_eq!(s.constellations, Constellations::from_mask(0b111));
}
