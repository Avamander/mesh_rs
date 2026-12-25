//! Frame and path codec tests: path_len encoding, parse/serialize round-trips, packet hashes

use mesh_core::proto::meshcore::header::*;
use mesh_core::proto::meshcore::routing::{ForwardPolicy, forward};
use mesh_core::types::ProtoError;

#[test]
fn path_len_roundtrip() {
    for hash_size in 1..=3u8 {
        for hop_count in [0usize, 1, 5, 63] {
            let b = encode_path_len(hop_count, hash_size).unwrap();
            assert_eq!(decode_path_len(b).unwrap(), (hop_count, hash_size));
        }
    }
    assert!(decode_path_len(0b1100_0000).is_err()); // reserved hash-size 0b11
    assert!(encode_path_len(64, 1).is_err()); // hop_count too large
    assert!(encode_path_len(0, 4).is_err()); // bad hash size
}

#[test]
fn path_hash_size_range() {
    // The single validating gate: only 1..=3 yields a Path, so the range is a type invariant
    for hs in 1..=3u8 {
        assert!(Path::new(hs, Vec::new()).is_ok());
        assert!(Path::empty(hs).is_ok());
    }
    for bad in [0u8, 4, 255] {
        assert!(Path::new(bad, Vec::new()).is_err());
        assert!(Path::empty(bad).is_err());
    }
}

/// However a path is built or grown it never holds more than the 6-bit hop count or
/// `MAX_PATH_SIZE` bytes, so its hop count fits a `u8` and a full flood path is not relayed.
/// With 2- and 3-byte hashes the byte limit binds first (32 and 21 hops), with 1-byte the hop count.
#[test]
fn path_hop_byte_limits() {
    let mut me = [0u8; 32];
    me[..3].copy_from_slice(&[0xAB, 0xCD, 0xEF]);
    let repeater = ForwardPolicy {
        repeat_enabled: true,
        ..ForwardPolicy::default()
    };
    let flood = |path: Path| Frame {
        route: RouteType::Flood,
        payload_type: PayloadType::TxtMsg as u8,
        version: 0,
        transport_codes: None,
        path,
        payload: vec![1, 2, 3],
    };
    for (hash_size, max_hops) in [(1u8, 63u8), (2, 32), (3, 21)] {
        let width = usize::from(hash_size);
        let hops_of = |n: u8| vec![0x11; usize::from(n) * width];

        // Building: a path at its limit is accepted, one hop past it is rejected like a bad width
        let full = Path::new(hash_size, hops_of(max_hops)).expect("a path at its limit");
        let count: u8 = full.hop_count();
        assert_eq!(count, max_hops, "{hash_size}-byte hashes");
        assert_eq!(
            Path::new(hash_size, hops_of(max_hops + 1)),
            Err(ProtoError::BadHeader),
            "{hash_size}-byte hashes: one hop past the limit"
        );

        // Growing: one hop under takes our hash, a full path rejects it and is left unchanged
        let mut under = Path::new(hash_size, hops_of(max_hops - 1)).unwrap();
        assert!(under.append_self(&me).is_ok(), "{hash_size}-byte hashes");
        assert_eq!(under.hop_count(), max_hops);
        assert!(under.hops().ends_with(&me[..width]), "our hash is the last hop");
        let mut grown = full.clone();
        assert!(grown.append_self(&me).is_err(), "{hash_size}-byte hashes");
        assert_eq!(
            grown, full,
            "{hash_size}-byte hashes: a rejected append changes nothing"
        );

        // Relaying: the last free hop goes out with our hash, a full path is not retransmitted.
        // Upstream Mesh::routeRecvPacket relays only while
        // (n + 1) * hash_size <= MAX_PATH_SIZE, and since fb0aab44 only while n < 63.
        let last_free = flood(Path::new(hash_size, hops_of(max_hops - 1)).unwrap());
        let relayed = forward(&repeater, last_free, &me).expect("the last free hop is relayed");
        assert_eq!(relayed.path.hop_count(), max_hops);
        assert!(relayed.serialize().is_ok(), "{hash_size}-byte hashes");
        // Divergence from stock before fb0aab44, whose byte check admits a 64th 1-byte hop, overflowing the 6-bit count
        assert!(
            forward(&repeater, flood(full), &me).is_none(),
            "{hash_size}-byte hashes: a full path is not relayed"
        );
    }
}

#[test]
fn path_multibyte_next_hop() {
    let mut path = Path::new(2, vec![0xAA, 0xBB, 0xCC, 0xDD]).unwrap();
    assert_eq!(path.hop_count(), 2);

    let mut me = [0u8; 32];
    me[0] = 0xAA;
    me[1] = 0xBB;
    me[2] = 0x99; // 3rd byte differs, must not matter for a 2-byte hash
    assert!(path.matches_self(&me));

    path.remove_self();
    assert_eq!(path.hops(), [0xCC, 0xDD]);
    assert!(!path.matches_self(&me));

    path.append_self(&me).unwrap();
    assert_eq!(path.hops(), [0xCC, 0xDD, 0xAA, 0xBB]);
}

// Serialize/parse round-trips over every route type and hash-size layout: a flood advert with an
// empty 1-byte path, a direct text with a 2-byte path, and a transport-direct frame with two codes.
#[test]
fn frame_roundtrip_layouts() {
    // (route, is_flood, is_direct, payload_type, hash_size, hops, transport_codes, payload)
    let cases = [
        (
            RouteType::Flood,
            true,
            false,
            PayloadType::Advert,
            1u8,
            vec![],
            None,
            vec![1u8, 2, 3, 4],
        ),
        (
            RouteType::Direct,
            false,
            true,
            PayloadType::TxtMsg,
            2,
            vec![0x11, 0x22, 0x33, 0x44],
            None,
            vec![9, 9, 9],
        ),
        (
            RouteType::TransportDirect,
            false,
            true,
            PayloadType::TxtMsg,
            3,
            vec![1, 2, 3],
            Some([0xBEEF, 0x1234]),
            vec![],
        ),
    ];

    for (route, is_flood, is_direct, payload_type, hash_size, hops, transport_codes, payload) in cases {
        let hop_count = hops.len() / hash_size as usize;
        let f = Frame {
            route,
            payload_type: payload_type as u8,
            version: 0,
            transport_codes,
            path: Path::new(hash_size, hops).unwrap(),
            payload,
        };
        let g = Frame::parse(&f.serialize().unwrap()).unwrap();
        assert_eq!(f, g, "{route:?} must round-trip");
        assert_eq!(g.payload_kind(), Some(payload_type));
        assert_eq!(g.path.hash_size(), hash_size);
        assert_eq!(usize::from(g.path.hop_count()), hop_count);
        assert_eq!(g.transport_codes, transport_codes);
        assert_eq!(g.route.is_flood(), is_flood);
        assert_eq!(g.route.is_direct(), is_direct);
    }
}

#[test]
fn ragged_path_rejected() {
    // hops not a whole number of hash_size entries (3 % 2 != 0): reject, don't mis-declare
    let f = Frame {
        route: RouteType::Direct,
        payload_type: PayloadType::TxtMsg as u8,
        version: 0,
        transport_codes: None,
        path: Path::new(2, vec![1, 2, 3]).unwrap(),
        payload: vec![],
    };
    assert!(f.serialize().is_err());
}

#[test]
fn reserved_versions_rejected() {
    // version bits are the top 2 of the header: v0-v1 parse (v1 lets a repeater relay a
    // future-version flood opaquely), v2-v3 reserved and rejected.
    let pl = encode_path_len(0, 1).unwrap();
    let hdr = |ver: u8| (ver << 6) | (PayloadType::Advert as u8) << 2 | (RouteType::Flood as u8);
    assert_eq!(Frame::parse(&[hdr(0), pl]).unwrap().version, 0);
    assert_eq!(Frame::parse(&[hdr(1), pl]).unwrap().version, 1);
    assert_eq!(Frame::parse(&[hdr(2), pl]), Err(ProtoError::BadHeader));
    assert_eq!(Frame::parse(&[hdr(3), pl]), Err(ProtoError::BadHeader));
}

// Deterministic packet-hash KATs pinning SHA-256(type || payload)[..8].
// TRACE also mixes in the encoded on-wire path_len byte as a uint16 LE: SHA-256(type(0x09) || path_len_byte || 0x00 ||
// payload)[..8].
#[test]
fn packet_hash_kats() {
    let grp_txt_payload = vec![
        0xD9, 0xBA, 0x8E, 0x4E, 0xA9, 0x44, 0x48, 0x22, 0xAC, 0x56, 0xB4, 0xD5, 0x2A, 0xC3, 0xC0, 0x04, 0x4C, 0x6A,
        0xE4, 0x02, 0x99, 0x7B, 0xB9, 0x80, 0x5C, 0xCB, 0x33, 0x1E, 0xC3, 0x37, 0x8D, 0xCE, 0x33, 0x9F, 0x2D,
    ];
    let trace_payload = vec![1u8, 2, 3, 4, 5, 6, 7, 8, 9];
    // (route, payload_type, hash_size, hops, payload, expected hash8)
    let cases = [
        (
            RouteType::Flood,
            PayloadType::GrpTxt as u8,
            1u8,
            vec![],
            grp_txt_payload,
            [0x88, 0x7B, 0x9B, 0xE6, 0x05, 0x6D, 0x0B, 0x05],
            "GRP_TXT, empty path",
        ),
        // 1-byte hash, 3 hops -> path_len byte 3
        (
            RouteType::Direct,
            PayloadType::Trace as u8,
            1,
            vec![0xAA, 0xBB, 0xCC],
            trace_payload.clone(),
            [0x10, 0x34, 0x32, 0x1F, 0x7A, 0xC3, 0xE0, 0x31],
            "TRACE, 1-byte hash",
        ),
        // 2-byte hash, 2 hops -> the ENCODED path_len byte 0x42 enters, not len(path) == 4
        (
            RouteType::Direct,
            PayloadType::Trace as u8,
            2,
            vec![0x11, 0x22, 0x33, 0x44],
            trace_payload,
            [0x44, 0xE3, 0x5A, 0xA8, 0xB8, 0xA1, 0xF1, 0x27],
            "TRACE, 2-byte hash",
        ),
        (
            RouteType::Flood,
            PayloadType::TxtMsg as u8,
            1,
            vec![],
            vec![0xAA, 0xBB, 0xCC, 0xDD],
            [0x16, 0x4D, 0x94, 0xFF, 0x1B, 0xF7, 0xEB, 0xC0],
            "TXT_MSG, empty path",
        ),
        (
            RouteType::Flood,
            PayloadType::Ack as u8,
            1,
            vec![],
            vec![0x11, 0x22, 0x33, 0x44],
            [0x5E, 0xF3, 0xDF, 0x16, 0x0F, 0xC8, 0xD1, 0x7E],
            "ACK, empty path",
        ),
        (
            RouteType::Flood,
            PayloadType::Path as u8,
            1,
            vec![],
            vec![0x01, 0x02, 0x03],
            [0xE2, 0xD4, 0xFF, 0x3D, 0xB8, 0xFA, 0x72, 0x73],
            "PATH, empty path",
        ),
        (
            RouteType::Direct,
            PayloadType::Trace as u8,
            1,
            vec![0xAA, 0xBB],
            vec![1, 2, 3, 4],
            [0xBB, 0xA9, 0xFD, 0xD3, 0x06, 0x24, 0x53, 0xEC],
            "TRACE, 1-byte hash, 2 hops",
        ),
    ];
    for (route, payload_type, hash_size, hops, payload, want, why) in cases {
        let f = Frame {
            route,
            payload_type,
            version: 0,
            transport_codes: None,
            path: Path::new(hash_size, hops).unwrap(),
            payload,
        };
        assert_eq!(f.packet_hash8(), want, "{why}");
    }
}

// For a non-TRACE packet the hash depends only on payload type + payload bytes, independent of
// route, transport codes, version, and path, so a forwarder mutating the header never moves it.
#[test]
fn packet_hash_ignores_header() {
    let base = || Frame {
        route: RouteType::Flood,
        payload_type: PayloadType::TxtMsg as u8,
        version: 0,
        transport_codes: None,
        path: Path::empty(1).unwrap(),
        payload: vec![1, 2, 3, 4, 5],
    };
    let want = base().packet_hash8();

    // route_type (incl. its transport-codes presence) excluded
    let mut r = base();
    r.route = RouteType::TransportDirect;
    r.transport_codes = Some([0xDEAD, 0xBEEF]);
    assert_eq!(
        r.packet_hash8(),
        want,
        "route + transport codes must not enter the hash"
    );

    // transport codes alone excluded
    let mut tc = base();
    tc.route = RouteType::TransportFlood;
    tc.transport_codes = Some([0x1234, 0x5678]);
    assert_eq!(tc.packet_hash8(), want, "transport codes must not enter the hash");

    // version bits excluded (the hash covers `payload_type & 0x0F` only)
    let mut v = base();
    v.version = 2;
    assert_eq!(v.packet_hash8(), want, "version must not enter the hash");

    // the accumulated path is excluded
    let mut p = base();
    p.path = Path::new(1, vec![0xAB, 0xCD]).unwrap();
    assert_eq!(p.packet_hash8(), want, "path must not enter the hash");

    // the payload type is hashed first, so it changes the hash
    let mut t = base();
    t.payload_type = PayloadType::Advert as u8;
    assert_ne!(t.packet_hash8(), want, "payload type must enter the hash");
}

// The malformed-input rejection matrix.
// Header byte layout is `(version<<6) | (payload_type<<2) | route`,
// so `0x09` is Flood/TxtMsg/v0 and `0x08` is TransportFlood/TxtMsg.
#[test]
fn parse_reject_table() {
    let mut big_payload = vec![0x09, 0x00];
    big_payload.extend(core::iter::repeat_n(0u8, MAX_PAYLOAD + 1));

    // (why, bytes, the hop count and payload a frame that does parse decodes to)
    type Case = (&'static str, Vec<u8>, Option<(usize, Vec<u8>)>);
    let cases: [Case; 8] = [
        ("empty", vec![], None),
        ("a header with no path_len byte", vec![0x09], None),
        ("path_len 255, the reserved hash size 0b11", vec![0x09, 0xFF], None),
        (
            "a path claiming hops it does not contain",
            vec![0x09, encode_path_len(3, 1).unwrap()],
            None,
        ),
        (
            "a transport flood with 2 of its 4 code bytes",
            vec![0x08, 0x11, 0x22],
            None,
        ),
        ("a payload past MAX_PAYLOAD", big_payload, None),
        ("a packet past MAX_PACKET", vec![0u8; MAX_PACKET + 1], None),
        (
            "path_len 0, which absorbs the would-be path into the payload",
            vec![0x09, 0x00, 0xAA, 0xBB, 0xCC],
            Some((0, vec![0xAA, 0xBB, 0xCC])),
        ),
    ];
    for (why, bytes, want) in cases {
        match (Frame::parse(&bytes), want) {
            (Ok(f), Some((hops, payload))) => {
                assert_eq!(usize::from(f.path.hop_count()), hops, "{why}");
                assert_eq!(f.payload, payload, "{why}");
            }
            (Err(_), None) => {}
            (got, want) => panic!("{why}: expected {want:?}, got {got:?}"),
        }
    }
}

// Paths are capped at 64 bytes (2-byte hashes to 32 hops, 3-byte to 21), and exceeding it yields
// BadHeader. For 1-byte hashes the encoded path_len byte equals the hop count.
#[test]
fn path_decode_boundaries() {
    // (hash_size, max hops within 64 B)
    for (hash_size, max_hops) in [(1u8, 63usize), (2, 32), (3, 21)] {
        let bytes_at_max = max_hops * hash_size as usize;
        assert!(bytes_at_max <= MAX_PATH_SIZE);

        // At the max: decodes cleanly
        let mut at_max = vec![encode_path_len(max_hops, hash_size).unwrap()];
        at_max.extend(core::iter::repeat_n(0xCDu8, bytes_at_max));
        let (p, consumed) = Path::decode(&at_max).unwrap();
        assert_eq!(p.hash_size(), hash_size);
        assert_eq!(usize::from(p.hop_count()), max_hops);
        assert_eq!(consumed, 1 + bytes_at_max);

        // One hop over 64 bytes: rejected (only meaningful for multi-byte, where +1 hop > 64 B)
        if (max_hops + 1) * hash_size as usize > MAX_PATH_SIZE {
            let mut over = vec![encode_path_len(max_hops + 1, hash_size).unwrap()];
            over.extend(core::iter::repeat_n(0xCDu8, (max_hops + 1) * hash_size as usize));
            assert_eq!(Path::decode(&over), Err(ProtoError::BadHeader));
        }
    }

    // 1-byte backward compatibility: encoded byte == hop count == path byte count
    for hops in [0usize, 1, 7, 63] {
        assert_eq!(encode_path_len(hops, 1).unwrap() as usize, hops);
    }
}
