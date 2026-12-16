use alloc::vec;

use super::*;

// An MMA stream decodes signed and unsigned triples, a zero-pad byte ending it
#[test]
fn mma_stream_decode() {
    let mut data = Vec::new();
    data.extend_from_slice(&[2, 0x67]); // ch2 temperature (2 bytes, /10, signed)
    data.extend_from_slice(&(-51i16).to_be_bytes()); // min -5.1 C
    data.extend_from_slice(&215i16.to_be_bytes()); // max 21.5 C
    data.extend_from_slice(&80i16.to_be_bytes()); // avg 8.0 C
    data.extend_from_slice(&[1, 0x74]); // ch1 voltage (2 bytes, /100, unsigned)
    data.extend_from_slice(&370u16.to_be_bytes());
    data.extend_from_slice(&410u16.to_be_bytes());
    data.extend_from_slice(&389u16.to_be_bytes());
    data.push(0); // zero-pad end marker

    let records = decode_mma(&data);
    assert_eq!(records.len(), 2);
    assert_eq!(
        (
            records[0].channel,
            records[0].type_id,
            records[0].min.raw,
            records[0].max.raw
        ),
        (2, 0x67, -51, 215)
    );
    assert_eq!((records[0].avg.raw, records[0].min.divisor), (80, 10));
    assert_eq!(
        (
            records[1].channel,
            records[1].type_id,
            records[1].min.milli(),
            records[1].max.milli()
        ),
        (1, 0x74, 3_700, 4_100)
    );
    assert!(decode_mma(&data[..5]).is_empty(), "a truncated triple yields nothing");
}

// build_telemetry -> parse round-trip through the self-voltage signature
#[test]
fn build_parse_round_trip() {
    let records = vec![
        Record::Scalar(Reading {
            channel: 0x01,
            type_id: 0x74,
            raw: 370,
            divisor: 100,
        }), // self voltage 3.70 V
        Record::Scalar(Reading {
            channel: 0x02,
            type_id: 0x67,
            raw: -40,
            divisor: 10,
        }), // temperature -4.0 C (signed)
        Record::Accel {
            channel: 0x03,
            x: Component {
                raw: 512,
                divisor: 1000,
            },
            y: Component {
                raw: -1000,
                divisor: 1000,
            },
            z: Component { raw: 0, divisor: 1000 },
        },
    ];
    let body = build_telemetry(0xDEAD_BEEF, &records);
    let t = parse(&body).expect("encoded body parses as telemetry");
    assert_eq!(t.reflected_timestamp, 0xDEAD_BEEF);
    assert_eq!(t.readings, records);
}

// A 1e-6 fix becomes a 1e-4 wire GPS record (last two digits round away) gated under LOCATION,
// and an inertial reading goes on in the units it was measured in.
#[test]
fn sensed_reading_wire_scale() {
    let mut src = SelfTelemetry::from_battery_mv(3700).with_location(59_437_049, -24_745_051, 30);
    let recs = src.records();
    assert_eq!(recs.len(), 2, "the voltage record comes first");
    // The self-voltage record is derived from millivolts: 3700 mV -> raw 370 at divisor 100
    let v = recs[0].as_scalar().expect("voltage scalar");
    assert_eq!((v.channel, v.type_id, v.raw, v.divisor), (1, 0x74, 370, 100));
    assert_eq!(v.milli(), 3700);
    let Record::GpsLocation { channel, lat, lon, alt } = &recs[1] else {
        panic!("the location is a GPS record");
    };
    assert_eq!(*channel, TELEM_CHANNEL_SELF);
    // 59.437049 deg -> 594370 at 1e-4 deg: the trailing 49 rounds up
    assert_eq!((lat.raw, lat.divisor), (594_370, GPS_LATLON_DIV));
    // Rounding is away from zero, so a western longitude does not shift east
    assert_eq!((lon.raw, lon.divisor), (-247_451, GPS_LATLON_DIV));
    assert_eq!((alt.raw, alt.divisor), (3_000, GPS_ALT_DIV));

    // Only a requester with LOCATION receives it
    let base_only = src.records_for(TELEM_PERM_BASE).expect("base is set");
    assert_eq!(base_only.len(), 1, "the position needs its own permission");
    assert_eq!(
        src.records_for(TELEM_PERM_BASE | TELEM_PERM_LOCATION).map(|r| r.len()),
        Some(2)
    );

    // A non-battery non-position sensor is ENVIRONMENT, and a mask without BASE produces no body
    let temp = Record::Scalar(Reading {
        channel: 2,
        type_id: 0x67,
        raw: 215,
        divisor: 10,
    });
    src.extra.push(temp.clone());
    let battery = src.records()[0].clone();
    assert_eq!(
        src.records_for(TELEM_PERM_BASE | TELEM_PERM_ENVIRONMENT).unwrap(),
        vec![battery, temp]
    );
    assert!(src.records_for(TELEM_PERM_LOCATION).is_none());

    // Milli-g and centi-degrees per second are already the wire's units, so unlike the altitude
    // above the axes are not scaled by their divisor.
    let inertial = SelfTelemetry::from_battery_mv(3700)
        .with_accelerometer(-1000, 12, 981)
        .with_gyrometer(0, -250, 3);
    let recs = inertial.records();
    let Record::Accel { channel, x, y, z } = &recs[1] else {
        panic!("the axes are an accelerometer record");
    };
    assert_eq!(*channel, TELEM_CHANNEL_SELF);
    assert_eq!(
        [(x.raw, x.divisor), (y.raw, y.divisor), (z.raw, z.divisor)],
        [(-1000, ACCEL_DIV), (12, ACCEL_DIV), (981, ACCEL_DIV)]
    );
    let Record::Gyro { x, y, z, .. } = &recs[2] else {
        panic!("the rates are a gyrometer record");
    };
    assert_eq!(
        [(x.raw, x.divisor), (y.raw, y.divisor), (z.raw, z.divisor)],
        [(0, GYRO_DIV), (-250, GYRO_DIV), (3, GYRO_DIV)]
    );
    // Neither is a battery or a position, so both need ENVIRONMENT
    assert_eq!(inertial.records_for(TELEM_PERM_BASE).map(|r| r.len()), Some(1));
}

// Big-endian two's-complement sign extension decodes a negative temperature as negative
#[test]
fn temperature_sign_extended() {
    let mut body = 0u32.to_le_bytes().to_vec();
    body.extend_from_slice(&[0x01, 0x74, 0x01, 0x72]); // mandatory voltage signature
    body.extend_from_slice(&[0x02, 0x67, 0xFF, 0xD8]); // ch 2, temperature, -40 (0xFFD8) /10
    let t = parse(&body).unwrap();
    assert_eq!(t.readings.len(), 2);
    let temp = t.readings[1].as_scalar().expect("scalar temperature");
    assert_eq!((temp.type_id, temp.raw, temp.divisor), (0x67, -40, 10));
    assert_eq!(temp.milli(), -4000); // -4.0 C
}

// Each compound record decodes from its wire KAT and re-encodes to the same bytes
#[test]
fn compound_record_kats() {
    // build_telemetry prepends the 4-byte reflected timestamp, and the record bytes follow it
    fn record_bytes(record: &Record) -> Vec<u8> {
        build_telemetry(0, core::slice::from_ref(record))[TAG_LEN..].to_vec()
    }
    let comp = |raw, divisor| Component { raw, divisor };

    let kats: [(&[u8], Record); 5] = [
        (
            // channel 5, GPS: lat 523700 (52.37 deg), lon 48900 (4.89 deg), alt -150 (-1.5 m)
            &[0x05, 0x88, 0x07, 0xFD, 0xB4, 0x00, 0xBF, 0x04, 0xFF, 0xFF, 0x6A],
            Record::GpsLocation {
                channel: 5,
                lat: comp(523_700, GPS_LATLON_DIV),
                lon: comp(48_900, GPS_LATLON_DIV),
                alt: comp(-150, GPS_ALT_DIV),
            },
        ),
        (
            // channel 3, accelerometer: x 512, y -1000 (0xFC18), z 0, at 0.001 g
            &[0x03, 0x71, 0x02, 0x00, 0xFC, 0x18, 0x00, 0x00],
            Record::Accel {
                channel: 3,
                x: comp(512, ACCEL_DIV),
                y: comp(-1000, ACCEL_DIV),
                z: comp(0, ACCEL_DIV),
            },
        ),
        (
            // channel 2, gyrometer: x 250, y -250 (0xFF06), z 0, at 0.01 deg/s
            &[0x02, 0x86, 0x00, 0xFA, 0xFF, 0x06, 0x00, 0x00],
            Record::Gyro {
                channel: 2,
                x: comp(250, GYRO_DIV),
                y: comp(-250, GYRO_DIV),
                z: comp(0, GYRO_DIV),
            },
        ),
        (
            // channel 4, colour: one unscaled byte per R/G/B
            &[0x04, 0x87, 0x12, 0x34, 0x56],
            Record::Colour {
                channel: 4,
                r: 0x12,
                g: 0x34,
                b: 0x56,
            },
        ),
        (
            // channel 6, polyline: size 8 (base only, no deltas), factor 2, then lon and lat
            &[0x06, 0xF0, 0x08, 0x02, 0x00, 0xBF, 0x04, 0x07, 0xFD, 0xB4],
            Record::Polyline {
                channel: 6,
                factor: 2,
                lon: comp(48_900, GPS_LATLON_DIV),
                lat: comp(523_700, GPS_LATLON_DIV),
                deltas: Vec::new(),
            },
        ),
    ];

    for (wire, record) in kats {
        assert_eq!(decode_lpp(wire), vec![record.clone()], "decode {wire:02X?}");
        assert_eq!(record_bytes(&record), wire, "re-encode {record:?}");
    }
}

// A compound's width is consumed exactly, so records after a GPS and polyline still parse
#[test]
fn offsets_after_compounds() {
    let mut lpp = vec![0x05, 0x88]; // GPS
    lpp.extend_from_slice(&[0x07, 0xFD, 0xB4, 0x00, 0xBF, 0x04, 0xFF, 0xFF, 0x6A]);
    lpp.extend_from_slice(&[0x06, 0xF0]); // polyline
    lpp.extend_from_slice(&[0x0A, 0x01]); // size 10: 8-byte base + 2 delta bytes, factor 1
    lpp.extend_from_slice(&[0x00, 0xBF, 0x04, 0x07, 0xFD, 0xB4]); // lon 48900, lat 523700
    lpp.extend_from_slice(&[0xAB, 0xCD]); // 2 raw delta bytes
    lpp.extend_from_slice(&[0x01, 0x74, 0x01, 0x72]); // voltage 3.70 V

    let readings = decode_lpp(&lpp);
    assert_eq!(readings.len(), 3);
    assert!(matches!(readings[0], Record::GpsLocation { .. }));
    match &readings[1] {
        Record::Polyline { deltas, .. } => assert_eq!(deltas.as_slice(), &[0xAB, 0xCD]),
        other => panic!("expected Polyline, got {other:?}"),
    }
    let v = readings[2].as_scalar().expect("scalar voltage after compounds");
    assert_eq!((v.type_id, v.raw), (0x74, 370));
}

// Records decoded before the tail are kept
#[test]
fn unreadable_tails() {
    // Each fixture leads with a voltage 3.70 V record and ends in the unreadable tail
    let cases: [(&[u8], &str); 5] = [
        (
            // trailing AES zero-padding: a channel-0 byte ends the stream
            &[0x01, 0x74, 0x01, 0x72, 0x00, 0x00, 0x00, 0x00],
            "zero padding",
        ),
        (
            // polyline size 12 but only 6 value bytes follow: take() fails, stream stops
            &[
                0x01, 0x74, 0x01, 0x72, 0x06, 0xF0, 0x0C, 0x01, 0x00, 0xBF, 0x04, 0x07, 0xFD,
            ],
            "truncated polyline",
        ),
        (
            // polyline size 3 is below the 8-byte base: malformed, stream stops
            &[0x01, 0x74, 0x01, 0x72, 0x06, 0xF0, 0x03, 0x00, 0x00],
            "undersized polyline",
        ),
        (
            // unknown type 0xAB: decode stops, keeps the voltage
            &[0x01, 0x74, 0x01, 0x72, 0x02, 0xAB, 0x00, 0x00],
            "unknown type id",
        ),
        (
            // GPS (needs 9 bytes) with only 3 present: take() fails, stream stops, no panic
            &[0x01, 0x74, 0x01, 0x72, 0x05, 0x88, 0x07, 0xFD, 0xB4],
            "truncated GPS",
        ),
    ];
    for (lpp, why) in cases {
        let readings = decode_lpp(lpp);
        assert_eq!(readings.len(), 1, "{why}");
        let v = readings[0].as_scalar().expect(why);
        assert_eq!((v.type_id, v.raw), (0x74, 370), "{why}");
    }
}

// A body without the ch1/type-0x74 voltage signature is not telemetry and is rejected
#[test]
fn non_telemetry_rejected() {
    // temperature-first body: valid LPP, but lacks the voltage signature
    let mut temp_first = 0u32.to_le_bytes().to_vec();
    temp_first.extend_from_slice(&[0x01, 0x67, 0x00, 0x00]);
    assert_eq!(parse(&temp_first), Err(ProtoError::Unsupported));

    // too short for tag + one record
    assert_eq!(parse(&[0x01, 0x74]), Err(ProtoError::Unsupported));
    assert!(parse(&[]).is_err());
}
