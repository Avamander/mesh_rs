use super::*;
use crate::frame::{Parser, encode};

/// Two ephemeris frames from the AGNSS application note
const GPSEPH_SV1: &[u8] = &[
    0xBA, 0xCE, 0x48, 0x00, 0x08, 0x07, 0xCD, 0xCD, 0x9A, 0x10, 0xE5, 0x7D, 0x0D, 0xA1, 0xA0, 0x03, 0x59, 0x05, 0x58,
    0x30, 0x63, 0x21, 0x98, 0x4B, 0x91, 0x03, 0xDA, 0x64, 0x0F, 0x28, 0xEC, 0x77, 0x2E, 0xB1, 0x4C, 0xA8, 0xFF, 0xFF,
    0xEC, 0x2C, 0x81, 0x05, 0x12, 0x05, 0x85, 0x14, 0xDB, 0x19, 0x9C, 0x05, 0x0C, 0x00, 0x40, 0x00, 0xFA, 0x32, 0x63,
    0x00, 0xFA, 0x32, 0x00, 0x00, 0x8E, 0x96, 0x18, 0x00, 0xB7, 0xFF, 0x00, 0x0A, 0x27, 0x00, 0x00, 0x00, 0x01, 0x03,
    0xA3, 0x41, 0xE2, 0x9B, 0x3D, 0x28,
];
const GPSEPH_SV2: &[u8] = &[
    0xBA, 0xCE, 0x48, 0x00, 0x08, 0x07, 0xF3, 0xE1, 0x31, 0x8C, 0x1E, 0xFC, 0x0C, 0xA1, 0x8D, 0xA9, 0x6D, 0x0A, 0x3B,
    0xF5, 0x4C, 0xC1, 0x28, 0xF5, 0xA4, 0x0D, 0x0A, 0x5C, 0x32, 0x27, 0xC1, 0xAD, 0xD6, 0xAD, 0xAB, 0xA3, 0xFF, 0xFF,
    0xE0, 0x31, 0x8F, 0x04, 0xDA, 0x05, 0x7F, 0x15, 0x26, 0x17, 0x08, 0x07, 0x57, 0xFF, 0xB1, 0xFF, 0xFA, 0x32, 0x63,
    0x00, 0xFA, 0x32, 0x00, 0x00, 0x39, 0xED, 0xEC, 0xFF, 0xDF, 0xFF, 0x00, 0xDA, 0x2A, 0x00, 0x00, 0x00, 0x02, 0x03,
    0xA3, 0x41, 0x2E, 0xC4, 0x6B, 0x1F,
];

/// Build a frame, then read it back the way the demux would
fn round_trip<T>(msg_class: u8, msg_id: u8, payload: &[u8], read: impl Fn(&Frame<'_>) -> T) -> T {
    let mut out = [0u8; crate::frame::MAX_FRAME];
    let n = encode(msg_class, msg_id, payload, &mut out).expect("encode");
    let mut parser = Parser::new();
    let mut got = None;
    parser.feed(&out[..n], |f| got = Some(read(&f)));
    got.expect("an encoded frame passes its own checksum")
}

#[test]
fn classify_exact_length() {
    let payload = [0u8; 92];
    for kind in KINDS {
        let len = kind.payload_len();
        assert_eq!(
            round_trip(class::MSG, kind.id(), &payload[..len], classify),
            Some(kind),
            "{kind:?} at its own length"
        );
        // Every defined length is a multiple of four, so one word short still encodes
        assert_eq!(
            round_trip(class::MSG, kind.id(), &payload[..len - 4], classify),
            None,
            "{kind:?} one word short"
        );
    }
}

#[test]
fn classify_msg_class() {
    assert_eq!(
        round_trip(class::NAV, id::MSG_GPSEPH, &[0u8; 72], classify),
        None,
        "the ids repeat across classes, so the class has to be checked"
    );
    assert_eq!(
        round_trip(class::MSG, 0x0A, &[0u8; 72], classify),
        None,
        "an id the class does not define"
    );
}

#[test]
fn harvest_set_constellations() {
    for (mask, want) in [(0b000, 0), (0b001, 3), (0b011, 6), (0b100, 1), (0b111, 7)] {
        let set = harvest_set(Constellations::from_mask(mask));
        assert_eq!(set.count(), want, "mask {mask:#05b}");
    }
    assert!(harvest_set(Constellations::gps_beidou()).all(|kind| kind.constellation() != Constellation::Glonass));
    assert_eq!(
        harvest_set(Constellations::from_mask(0b100))
            .next()
            .map(AssistKind::is_ephemeris),
        Some(true),
        "GLONASS transfers ephemeris and nothing else"
    );
}

/// Against frames the module itself accepted, so the offsets are checked against the wire
#[test]
fn eph_peek_wire_frames() {
    for (bytes, svid) in [(GPSEPH_SV1, 1u8), (GPSEPH_SV2, 2)] {
        let mut parser = Parser::new();
        let mut peek = None;
        parser.feed(bytes, |f| peek = eph_peek(&f));
        assert_eq!(
            peek,
            Some(EphPeek {
                svid,
                valid: Validity::Valid,
            })
        );
    }
}

#[test]
fn eph_peek_layouts() {
    let mut bds = [0u8; 92];
    bds[88] = 21;
    bds[89] = 3;
    assert_eq!(
        round_trip(class::MSG, id::MSG_BDSEPH, &bds, eph_peek),
        Some(EphPeek {
            svid: 21,
            valid: Validity::Valid,
        })
    );

    let mut gln = [0u8; 68];
    gln[62] = 7;
    gln[64] = 2;
    assert_eq!(
        round_trip(class::MSG, id::MSG_GLNEPH, &gln, eph_peek),
        Some(EphPeek {
            svid: 7,
            valid: Validity::Expired,
        })
    );
}

#[test]
fn eph_peek_ignores_non_ephemeris() {
    let payload = [0u8; 20];
    for kind in KINDS.into_iter().filter(|k| !k.is_ephemeris()) {
        assert_eq!(
            round_trip(class::MSG, kind.id(), &payload[..kind.payload_len()], eph_peek),
            None,
            "{kind:?}"
        );
    }
}

/// A census with a distinct combination in each constellation's first and last slot
fn nav_status_payload() -> [u8; NAV_STATUS_LEN] {
    let mut p = [0u8; NAV_STATUS_LEN];
    p[0..4].copy_from_slice(&120_000u32.to_le_bytes());
    p[4..6].copy_from_slice(&1000u16.to_le_bytes());
    p[6] = POS_VALID_3D;
    p[7] = 7;
    // GPS 1 both valid, GPS 2 almanac only, GPS 3 an undefined pair, GPS 32 ephemeris only
    p[8] = 0x33;
    p[9] = 0x30;
    p[10] = 0x5F;
    p[39] = 0x03;
    // GLONASS 1 almanac expired and ephemeris unhealthy, GLONASS 24 both valid
    p[40] = 0x21;
    p[63] = 0x33;
    // BeiDou 1 both valid, BeiDou 14 nothing
    p[64] = 0x33;
    p[77] = 0x00;
    // GPS UTC valid with an unhealthy ionosphere, BeiDou both valid
    p[78] = 0x31;
    p[79] = 0x33;
    p
}

#[test]
fn nav_status_parses() {
    use Constellation::{Beidou, Glonass, Gps};
    use Validity::{Expired, Missing, Unhealthy, Valid};

    let sv = |constellation, svid, almanac, ephemeris| SvStatus {
        constellation,
        svid,
        almanac,
        ephemeris,
    };
    round_trip(class::NAV, id::NAV_STATUS, &nav_status_payload(), |f| {
        let nav = NavStatus::parse(f).expect("a status frame");
        assert_eq!(nav.run_time_ms(), 120_000);
        assert_eq!(nav.fix_interval_ms(), 1000);
        assert!(nav.has_3d_fix());
        assert_eq!(
            (nav.gps().count(), nav.glonass().count(), nav.beidou().count()),
            (32, 24, 14),
            "every slot is reported, populated or not"
        );
        assert_eq!(nav.ephemeris_valid(), 4, "GPS 1 and 32, GLONASS 24, BeiDou 1");

        for (slot, want) in [
            (0, sv(Gps, 1, Valid, Valid)),
            (1, sv(Gps, 2, Valid, Missing)),
            // An undefined code decodes as missing
            (2, sv(Gps, 3, Missing, Missing)),
            // Slots count from 1
            (31, sv(Gps, 32, Missing, Valid)),
        ] {
            assert_eq!(nav.gps().nth(slot), Some(want), "GPS slot {slot}");
        }
        assert_eq!(nav.glonass().next(), Some(sv(Glonass, 1, Expired, Unhealthy)));
        assert_eq!(nav.beidou().last(), Some(sv(Beidou, 14, Missing, Missing)));

        assert_eq!(
            nav.gps_utcion(),
            UtcIon {
                utc: Valid,
                ionosphere: Unhealthy
            }
        );
        assert!(
            !nav.gps_utcion().is_complete(),
            "an unhealthy ionosphere leaves the pair incomplete"
        );
        assert!(nav.beidou_utcion().is_complete());
    });
}

#[test]
fn nav_status_rejects_malformed() {
    let p = nav_status_payload();
    let parses = |f: &Frame<'_>| NavStatus::parse(f).is_some();
    assert!(
        !round_trip(class::NAV, id::NAV_STATUS, &p[..76], parses),
        "short of the flag bytes"
    );
    assert!(
        !round_trip(class::MSG, id::NAV_STATUS, &p, parses),
        "id 0x00 also names a BeiDou UTC record"
    );
}
