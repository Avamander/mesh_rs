extern crate alloc;

use alloc::string::String;

use super::*;

fn built(f: impl FnOnce(&mut [u8]) -> Result<usize, Error>) -> String {
    let mut out = [0u8; MAX_SENTENCE];
    let n = f(&mut out).expect("build");
    core::str::from_utf8(&out[..n]).expect("ascii").into()
}

/// Sentences are all from the documentation
#[test]
fn builds_documented_sentences() {
    let cases: [(String, &str); 7] = [
        (built(|o| nmea_output_rate(NmeaKind::Gga, 3, o)), "$PAIR062,0,3*3D\r\n"),
        (built(save_setting), "$PAIR513*3D\r\n"),
        (built(restore_defaults), "$PAIR514*3A\r\n"),
        (built(|o| epo_status(GnssSystem::Gps, o)), "$PAIR470,0*25\r\n"),
        (
            built(|o| time_set_ref_utc(2019, 2, 10, 9, 0, 58, o)),
            "$PAIR590,2019,2,10,9,0,58*0B\r\n",
        ),
        // The specification sends the bearing as `0.0`, which AG3335M firmware V3.3.0 rejects
        (
            built(|o| loc_set_ref(24_772_816, 121_022_636, 175, 50, 50, 0, 100, o)),
            "$PAIR600,24.772816,121.022636,175.0,50.0,50.0,0,100.0*18\r\n",
        ),
        (built(nvram_save_navigation_data), "$PAIR511*3F\r\n"),
    ];
    for (ours, spec) in cases {
        assert_eq!(ours, spec);
    }
}

/// The specification's `$PAIR471` example, built from the record's 72 raw bytes
#[test]
fn epo_set_data_example() {
    let words: [u32; 18] = [
        0x5605_6272,
        0xF2BC_0244,
        0x4F19_AE34,
        0xF95C_534D,
        0xFAE6_7014,
        0x4F19_AF6B,
        0xF967_49BD,
        0x9F34_1F2D,
        0x06F4_EA9F,
        0x77DB_4710,
        0x066A_DAC2,
        0x9ADF_3B01,
        0x8CC8_B19C,
        0x29D2_D20C,
        0xFC5B_2E94,
        0x1000_001C,
        0x1100_5000,
        0x748B_45F4,
    ];
    let mut record = [0u8; 72];
    for (chunk, word) in record.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }

    let built = built(|o| epo_set_data(GnssSystem::Glonass, 0x16, &record, o));
    assert_eq!(
        built,
        "$PAIR471,1,16,56056272,F2BC0244,4F19AE34,F95C534D,FAE67014,4F19AF6B,F96749BD,\
         9F341F2D,6F4EA9F,77DB4710,66ADAC2,9ADF3B01,8CC8B19C,29D2D20C,FC5B2E94,1000001C,\
         11005000,748B45F4*0A\r\n"
    );
}

#[test]
fn out_of_range_setting_rejected() {
    let mut out = [0u8; MAX_SENTENCE];
    assert!(nmea_output_rate(NmeaKind::Gsv, 21, &mut out).is_err());
    assert!(nmea_output_rate(NmeaKind::Gsv, 20, &mut out).is_ok());

    for (y, mo, d, h, mi, s) in [
        (1979, 12, 31, 23, 59, 59),
        (2019, 0, 10, 9, 0, 58),
        (2019, 13, 10, 9, 0, 58),
        (2019, 2, 0, 9, 0, 58),
        (2019, 2, 32, 9, 0, 58),
        (2019, 2, 10, 24, 0, 58),
        (2019, 2, 10, 9, 60, 58),
        (2019, 2, 10, 9, 0, 60),
    ] {
        assert!(
            matches!(time_set_ref_utc(y, mo, d, h, mi, s, &mut out), Err(Error::Unsupported)),
            "{y}-{mo}-{d} {h}:{mi}:{s} is outside a calendar"
        );
    }
    assert!(time_set_ref_utc(1980, 1, 1, 0, 0, 0, &mut out).is_ok());

    for (lat_e6, lon_e6) in [(90_000_001, 0), (-90_000_001, 0), (0, 180_000_001), (0, -180_000_001)] {
        assert!(
            matches!(
                loc_set_ref(lat_e6, lon_e6, 0, 0, 0, 0, 0, &mut out),
                Err(Error::Unsupported)
            ),
            "{lat_e6},{lon_e6} is outside a coordinate"
        );
    }
    assert!(loc_set_ref(90_000_000, 180_000_000, 0, 0, 0, 0, 0, &mut out).is_ok());
}

#[test]
fn parse_sentences() {
    let cases: [(&str, Option<Message>); 14] = [
        (
            "$PAIR001,050,0*3E",
            Some(Message::Ack(Ack {
                command: cmd::SET_FIX_RATE,
                result: AckResult::Ok,
            })),
        ),
        // A command number with a leading zero parses as its decimal value
        (
            "$PAIR001,004,1*3E",
            Some(Message::Ack(Ack {
                command: cmd::HOT_START,
                result: AckResult::Processing,
            })),
        ),
        (
            "$PAIR001,650,4*3C",
            Some(Message::Ack(Ack {
                command: cmd::ENTER_BACKUP,
                result: AckResult::ParamError,
            })),
        ),
        ("$PAIR011,001*27", Some(Message::Startup)),
        // Notification type 2 is undefined
        ("$PAIR011,002*24", None),
        // Wrong checksum
        ("$PAIR001,650,0*3C", None),
        // No checksum
        ("$PAIR001,050,0", None),
        // No leading `$`
        ("PAIR001,050,0*3E", None),
        // Missing result field
        ("$PAIR001,050*22", None),
        // A navigation sentence
        (
            "$GNGGA,071556.000,3149.29103,N,11706.92916,E,1,21,0.7,75.7,M,-5.0,M,,*69",
            None,
        ),
        (
            "$PAIR470,0,1,2098,194400,2098,216000,2098,194400,2098,216000*38",
            Some(Message::EpoStatus(EpoStatus {
                system: GnssSystem::Gps,
                sets: 1,
                stored_first: (2098, 194_400),
                stored_last: (2098, 216_000),
                current_first: (2098, 194_400),
                current_last: (2098, 216_000),
            })),
        ),
        (
            "$PAIR010,0,0,2044,369413*33",
            Some(Message::AidingRequested(AidingRequest::Epo {
                system: GnssSystem::Gps,
                week: 2044,
                tow_s: 369_413,
            })),
        ),
        ("$PAIR010,1,-1*16", Some(Message::AidingRequested(AidingRequest::Time))),
        (
            "$PAIR010,2,-1*15",
            Some(Message::AidingRequested(AidingRequest::Position)),
        ),
    ];
    for (sentence, expected) in cases {
        assert_eq!(parse(sentence), expected, "{sentence}");
    }
}

#[test]
fn short_buffer_rejected() {
    let mut out = [0u8; 8];
    assert!(matches!(save_setting(&mut out), Err(Error::BufferTooSmall)));
    // The longest `$PAIR471` fits in `MAX_SENTENCE` bytes
    let mut exact = [0u8; MAX_SENTENCE];
    assert!(epo_set_data(GnssSystem::Beidou, 0xFF, &[0xFF; 72], &mut exact).is_ok());
}
