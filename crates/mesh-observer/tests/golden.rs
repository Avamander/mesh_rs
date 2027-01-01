//! Exact JSON of every message type, compared as whole strings

use mesh_observer::message::{Position, Stats, Status, write_status};
use mesh_observer::{
    Coverage, Direction, Neighbor, NeighborStatus, Neighbors, Origin, Packet, Timestamp, write_neighbors, write_packet,
};

use mesh_core::proto::meshcore::header::{Frame, Path, PayloadType, RouteType};

/// Serialised frame and its parsed form
fn frame(route: RouteType, hash_size: u8, hops: &[u8], payload: &[u8]) -> (Vec<u8>, Frame) {
    let f = Frame::originate(
        route,
        PayloadType::TxtMsg,
        Path::new(hash_size, hops.to_vec()).unwrap(),
        payload.to_vec(),
    );
    (f.serialize().unwrap(), f)
}

fn origin_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = i as u8;
    }
    k
}

/// 2026-01-02T03:04:05.678901Z
fn at() -> Timestamp {
    Timestamp::from_unix(1_767_323_045, 678_901)
}

fn packet(p: &Packet<'_>) -> String {
    let mut out = String::new();
    write_packet(&mut out, p).unwrap();
    serde_json::from_str::<serde_json::Value>(&out).expect("well-formed JSON");
    out
}

const KEY_HEX: &str = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F";

/// A received direct packet with two-byte hops has string-typed numbers, uppercase `hash`, `raw` and `origin_id`,
/// lowercase `path` hops and a score multiplied by 1000.
#[test]
fn a_received_direct_packet() {
    let key = origin_key();
    let (wire, header) = frame(RouteType::Direct, 2, &[0x09, 0x3e, 0x5e, 0x28], b"hello");
    assert_eq!(wire.len(), 11, "wire length must match expected len field");

    let json = packet(&Packet {
        frame: &wire,
        header: &header,
        origin: Origin {
            name: "obs",
            public_key: &key,
        },
        at: at(),
        direction: Direction::Rx,
        // -5.0 dB is 5 dB above the SF8 floor, so the score is (-5 - -10) / 10 * (1 - 11 / 256) = 0.4785
        snr_quarter_db: Some(-20),
        rssi_dbm: Some(-65),
        score: Some(mesh_observer::packet_score_qdb(-20, 8, wire.len())),
        freq_error_hz: None,
    });

    assert_eq!(
        json,
        format!(
            concat!(
                r#"{{"timestamp":"2026-01-02T03:04:05.678901+00:00","#,
                r#""hash":"{hash}","origin":"obs","type":"PACKET","direction":"rx","#,
                r#""time":"03:04:05","date":"02/01/2026","#,
                r#""len":"11","packet_type":"2","route":"D","payload_len":"5","#,
                r#""raw":"{raw}","origin_id":"{key}","#,
                r#""SNR":"-5.0","RSSI":"-65","score":"478","#,
                r#""path":["093e","5e28"]}}"#,
            ),
            hash = hex_upper(&header.packet_hash8()),
            raw = hex_upper(&wire),
            key = KEY_HEX,
        )
    );
}

/// A received flood packet has no `path`, and no `score` when the spreading factor is unknown
#[test]
fn received_flood_packet() {
    let key = origin_key();
    let (wire, header) = frame(RouteType::Flood, 1, &[0x11, 0x22], b"x");

    let json = packet(&Packet {
        frame: &wire,
        header: &header,
        origin: Origin {
            name: "obs",
            public_key: &key,
        },
        at: at(),
        direction: Direction::Rx,
        snr_quarter_db: Some(50),
        rssi_dbm: Some(-80),
        score: None,
        freq_error_hz: Some(-1240),
    });

    assert_eq!(
        json,
        format!(
            concat!(
                r#"{{"timestamp":"2026-01-02T03:04:05.678901+00:00","#,
                r#""hash":"{hash}","origin":"obs","type":"PACKET","direction":"rx","#,
                r#""time":"03:04:05","date":"02/01/2026","#,
                r#""len":"5","packet_type":"2","route":"F","payload_len":"1","#,
                r#""raw":"{raw}","origin_id":"{key}","#,
                r#""SNR":"12.5","RSSI":"-80","freq_err":"-1240"}}"#,
            ),
            hash = hex_upper(&header.packet_hash8()),
            raw = hex_upper(&wire),
            key = KEY_HEX,
        )
    );
}

/// A transmitted packet has no reception measurements, even if they are set
#[test]
fn transmitted_packet() {
    let key = origin_key();
    let (wire, header) = frame(RouteType::Flood, 1, &[], b"x");

    let json = packet(&Packet {
        frame: &wire,
        header: &header,
        origin: Origin {
            name: "obs",
            public_key: &key,
        },
        at: at(),
        direction: Direction::Tx,
        snr_quarter_db: Some(50),
        rssi_dbm: Some(-80),
        score: Some(1.0),
        freq_error_hz: Some(320),
    });

    assert!(json.contains(r#""direction":"tx""#));
    for absent in ["SNR", "RSSI", "score", "freq_err"] {
        assert!(!json.contains(absent), "a transmission has no {absent}: {json}");
    }
}

/// Counters without a value are omitted from `stats`, and a zero counter is written
#[test]
fn status_omits_unknowns() {
    let key = origin_key();
    let mut out = String::new();
    write_status(
        &mut out,
        &Status {
            origin: Origin {
                name: "obs",
                public_key: &key,
            },
            at: at(),
            online: true,
            model: "ThinkNode-M7",
            firmware_version: "0.1.55",
            radio: "869.618,62.5,8,8",
            client_version: "mesh-rs/0.1.55",
            repeat: Some(true),
            stats: Stats {
                uptime_secs: Some(3600),
                packets_received: Some(128),
                packets_sent: Some(0),
                errors: Some(2),
                noise_floor: Some(-110),
                ..Stats::default()
            },
            position: Some(Position {
                lat_micros: 59_437_000,
                lon_micros: 24_753_600,
            }),
            power_source: None,
            #[cfg(feature = "repeater")]
            qos: None,
            #[cfg(feature = "repeater")]
            pacing: None,
        },
    )
    .unwrap();
    serde_json::from_str::<serde_json::Value>(&out).expect("well-formed JSON");

    assert_eq!(
        out,
        format!(
            concat!(
                r#"{{"status":"online","timestamp":"2026-01-02T03:04:05.678901+00:00","#,
                r#""origin":"obs","origin_id":"{key}","model":"ThinkNode-M7","#,
                r#""firmware_version":"0.1.55","radio":"869.618,62.5,8,8","#,
                r#""client_version":"mesh-rs/0.1.55","repeat":"on","#,
                r#""stats":{{"uptime_secs":3600,"packets_sent":0,"packets_received":128,"#,
                r#""errors":2,"noise_floor":-110}},"#,
                r#""lat":59.437000,"lon":24.753600}}"#,
            ),
            key = KEY_HEX,
        )
    );
}

/// Without any counter the message has no `stats` object, as in a last will with the `offline` status
#[test]
fn status_without_stats() {
    let key = origin_key();
    let mut out = String::new();
    write_status(
        &mut out,
        &Status {
            origin: Origin {
                name: "obs",
                public_key: &key,
            },
            at: at(),
            online: false,
            model: "m",
            firmware_version: "v",
            radio: "r",
            client_version: "c",
            repeat: None,
            stats: Stats::default(),
            position: None,
            power_source: None,
            #[cfg(feature = "repeater")]
            qos: None,
            #[cfg(feature = "repeater")]
            pacing: None,
        },
    )
    .unwrap();
    serde_json::from_str::<serde_json::Value>(&out).expect("well-formed JSON");

    assert_eq!(
        out,
        format!(
            concat!(
                r#"{{"status":"offline","timestamp":"2026-01-02T03:04:05.678901+00:00","#,
                r#""origin":"obs","origin_id":"{key}","model":"m","firmware_version":"v","#,
                r#""radio":"r","client_version":"c"}}"#,
            ),
            key = KEY_HEX,
        )
    );
}

#[cfg(feature = "repeater")]
#[test]
fn status_with_qos_snapshot_is_valid_json() {
    let key = origin_key();
    let mut snap = mesh_core::mesh_qos::QosSnapshot {
        chutil_permille: 125,
        ..Default::default()
    };
    snap.classes[mesh_core::mesh_qos::QosClass::FloodAdvert.index()].shed_ceil = 4;
    let mut out = String::new();
    write_status(
        &mut out,
        &Status {
            origin: Origin {
                name: "obs",
                public_key: &key,
            },
            at: at(),
            online: true,
            model: "m",
            firmware_version: "v",
            radio: "r",
            client_version: "c",
            repeat: Some(true),
            stats: Stats::default(),
            position: None,
            power_source: None,
            qos: Some(snap),
            pacing: Some(mesh_observer::PacingStats {
                alpha_pm: 1350,
                lbt: Some(mesh_observer::LbtStats {
                    cad_busy: 12,
                    preamble_busy: 5,
                    rssi_busy: 1,
                    forced: 2,
                    recoveries: 1,
                }),
                crc_drops: 34,
                budget_deferred: 7,
                oversized_drops: 3,
            }),
        },
    )
    .unwrap();
    let val: serde_json::Value = serde_json::from_str(&out).expect("well-formed JSON");
    assert_eq!(val["qos"]["mode"], "on");
    assert_eq!(val["qos"]["chutil_pm"], 125);
    assert_eq!(val["qos"]["pacing"]["alpha_pm"], 1350);
    assert_eq!(val["qos"]["pacing"]["lbt_cad_busy"], 12);
    assert_eq!(val["qos"]["pacing"]["lbt_preamble_busy"], 5);
    assert_eq!(val["qos"]["pacing"]["lbt_rssi_busy"], 1);
    assert_eq!(val["qos"]["pacing"]["lbt_forced"], 2);
    assert_eq!(val["qos"]["pacing"]["lbt_recoveries"], 1);
    assert_eq!(val["qos"]["pacing"]["crc_drops"], 34);
    assert_eq!(val["qos"]["pacing"]["budget_deferred"], 7);
    assert_eq!(val["qos"]["pacing"]["oversized_drops"], 3);
    assert_eq!(val["qos"]["classes"]["fadv"]["sc"], 4);

    out.clear();
    write_status(
        &mut out,
        &Status {
            origin: Origin {
                name: "obs",
                public_key: &key,
            },
            at: at(),
            online: true,
            model: "m",
            firmware_version: "v",
            radio: "r",
            client_version: "c",
            repeat: Some(true),
            stats: Stats::default(),
            position: None,
            power_source: None,
            qos: Some(snap),
            pacing: None,
        },
    )
    .unwrap();
    let val_no_pacing: serde_json::Value = serde_json::from_str(&out).expect("well-formed JSON");
    assert!(val_no_pacing["qos"].get("pacing").is_none());

    // A radio that transmits without LBT has pacing counters and no `lbt_*` fields
    out.clear();
    write_status(
        &mut out,
        &Status {
            origin: Origin {
                name: "obs",
                public_key: &key,
            },
            at: at(),
            online: true,
            model: "m",
            firmware_version: "v",
            radio: "r",
            client_version: "c",
            repeat: Some(true),
            stats: Stats::default(),
            position: None,
            power_source: None,
            qos: Some(snap),
            pacing: Some(mesh_observer::PacingStats {
                alpha_pm: 1000,
                lbt: None,
                crc_drops: 34,
                budget_deferred: 7,
                oversized_drops: 3,
            }),
        },
    )
    .unwrap();
    let val_no_lbt: serde_json::Value = serde_json::from_str(&out).expect("well-formed JSON");
    assert_eq!(
        val_no_lbt["qos"]["pacing"],
        serde_json::json!({"alpha_pm": 1000, "crc_drops": 34, "budget_deferred": 7, "oversized_drops": 3})
    );
}

/// `snr` is a number in a `neighbors` message, unlike the `SNR` string of a `packets` message
#[test]
fn neighbour_snr_is_number() {
    let key = origin_key();
    let mut out = String::new();
    write_neighbors(
        &mut out,
        &Neighbors {
            origin: Origin {
                name: "obs",
                public_key: &key,
            },
            at: at(),
            coverage: Coverage {
                total: 4,
                queried: 3,
                truncated: true,
            },
            self_scopes: "Europe,UK",
            default_scope: Some("UK"),
        },
        [
            Neighbor {
                public_key: &[0xAAu8; 4],
                // 8.5 dB
                snr_quarter_db: Some(34),
                heard_secs_ago: 120,
                scopes: "*,Europe",
                status: NeighborStatus::Responded,
            },
            Neighbor {
                public_key: &[0xBBu8; 4],
                snr_quarter_db: Some(-20),
                heard_secs_ago: 3_600,
                scopes: "",
                status: NeighborStatus::Timeout,
            },
        ],
    )
    .unwrap();
    serde_json::from_str::<serde_json::Value>(&out).expect("well-formed JSON");

    assert_eq!(
        out,
        format!(
            concat!(
                r#"{{"timestamp":"2026-01-02T03:04:05.678901+00:00","origin":"obs","#,
                r#""origin_id":"{key}","total_neighbors":4,"queried_neighbors":3,"truncated":true,"#,
                r#""self":{{"scopes":"Europe,UK","default_scope":"UK"}},"neighbors":["#,
                r#"{{"pubkey":"AAAAAAAA","snr":8.5,"heard_secs_ago":120,"#,
                r#""scopes":"*,Europe","status":"responded"}},"#,
                r#"{{"pubkey":"BBBBBBBB","snr":-5.0,"heard_secs_ago":3600,"#,
                r#""scopes":"","status":"timeout"}}]}}"#,
            ),
            key = KEY_HEX,
        )
    );

    // Types of the numeric fields
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(v["neighbors"][0]["snr"].is_number(), "snr is a number on this topic");
    assert!(v["neighbors"][0]["heard_secs_ago"].is_number(), "so is the age");
}

/// A node without neighbours publishes an empty array rather than omitting the field
#[test]
fn empty_neighbour_list() {
    let key = origin_key();
    let mut out = String::new();
    write_neighbors(
        &mut out,
        &Neighbors {
            origin: Origin {
                name: "obs",
                public_key: &key,
            },
            at: at(),
            coverage: Coverage {
                total: 0,
                queried: 0,
                truncated: false,
            },
            self_scopes: "",
            default_scope: None,
        },
        core::iter::empty(),
    )
    .unwrap();
    serde_json::from_str::<serde_json::Value>(&out).expect("well-formed JSON");
    assert!(out.ends_with(r#""self":{"scopes":""},"neighbors":[]}"#), "{out}");
}

/// Scope names are escaped as JSON strings
#[test]
fn scope_names_are_escaped() {
    let key = origin_key();
    let mut out = String::new();
    write_neighbors(
        &mut out,
        &Neighbors {
            origin: Origin {
                name: "obs",
                public_key: &key,
            },
            at: at(),
            coverage: Coverage {
                total: 1,
                queried: 0,
                truncated: false,
            },
            self_scopes: "say \"eu\"",
            default_scope: Some("\"eu\""),
        },
        [Neighbor {
            public_key: &[0x01],
            snr_quarter_db: Some(0),
            heard_secs_ago: 0,
            scopes: "back\\slash",
            status: NeighborStatus::SendFailed,
        }],
    )
    .unwrap();
    let v: serde_json::Value = serde_json::from_str(&out).expect("well-formed JSON");
    assert_eq!(v["self"]["scopes"], "say \"eu\"");
    assert_eq!(v["self"]["default_scope"], "\"eu\"");
    assert_eq!(v["neighbors"][0]["scopes"], "back\\slash");
    assert_eq!(v["neighbors"][0]["status"], "send_failed");
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}
