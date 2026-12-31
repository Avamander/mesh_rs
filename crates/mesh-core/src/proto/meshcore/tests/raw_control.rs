//! RAW_CUSTOM and CONTROL tests: zero-hop surfacing, guards, and origination

use super::*;

// A zero-hop CONTROL/discovery packet (DIRECT, high marker bit set, empty path) is surfaced as
// Event::Control with the control byte and body, and is not re-broadcast even by a repeater.
#[test]
fn control_zero_hop_surfaced() {
    let (mut proto, mut state) = MeshCoreProto::new(ident(5, Role::Repeater), Config::default());
    // A NODE_DISCOVER_RESP body: [0] = 0x90 (RESP) | node_type with the marker bit 0x80 set,
    // [1] = inbound SNR*4, [2..6] = request tag, [6..] = responder pubkey.
    let mut payload = vec![0x91u8, 0x14];
    payload.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    payload.extend_from_slice(&[0xAB; 32]);
    let frame = Frame {
        route: RouteType::Direct,
        payload_type: PayloadType::Control as u8,
        version: 0,
        transport_codes: None,
        path: Path::empty(1).unwrap(), // zero-hop: path-hash-count 0
        payload: payload.clone(),
    };
    let mut out = Vec::new();
    proto.ingest_first(frame, None, &mut state, 0, &mut out);

    match deliver(&out) {
        Some(Event::Control { ctrl_type, data, .. }) => {
            assert_eq!(*ctrl_type, 0x91);
            assert_eq!(data, &payload[1..]);
        }
        other => panic!("expected Event::Control, got {other:?}"),
    }
    assert!(
        !out.iter().any(|a| matches!(a, Action::Rebroadcast(_))),
        "a consumed control packet must not be re-broadcast"
    );
}

// A surfaced control packet reports its own path_len byte, the sender's hash-size bits over zero
// hops, as upstream pushes `packet->path_len`.
#[test]
fn control_path_len_byte() {
    for hash_size in 1..=3 {
        let (mut proto, mut state) = MeshCoreProto::new(ident(6, Role::Chat), Config::default());
        let frame = Frame {
            route: RouteType::Direct,
            payload_type: PayloadType::Control as u8,
            version: 0,
            transport_codes: None,
            path: Path::empty(hash_size).unwrap(),
            payload: vec![0xA1, 0x14],
        };
        let wire = frame.path.path_len_byte();
        let mut out = Vec::new();
        proto.ingest_first(frame, None, &mut state, 0, &mut out);
        match deliver(&out) {
            Some(Event::Control { path_len, .. }) => {
                assert_eq!(*path_len, wire, "{hash_size}-byte hashes");
            }
            other => panic!("{hash_size}-byte hashes: expected Event::Control, got {other:?}"),
        }
    }
}

// The control guards reject anything not a marked zero-hop DIRECT control: a FLOOD route, a cleared
// marker bit, or a non-zero path-hash-count each yields no Event::Control and no output.
#[test]
fn control_guards_reject() {
    let (mut proto, mut state) = MeshCoreProto::new(ident(6, Role::Chat), Config::default());
    let control = |route: RouteType, ctrl: u8, path: Path| Frame {
        route,
        payload_type: PayloadType::Control as u8,
        version: 0,
        transport_codes: None,
        path,
        payload: vec![ctrl, 0x14, 0x01, 0x02, 0x03, 0x04],
    };

    // Wrong route: FLOOD instead of DIRECT
    let mut out = Vec::new();
    proto.ingest_first(
        control(RouteType::Flood, 0x91, Path::empty(1).unwrap()),
        None,
        &mut state,
        0,
        &mut out,
    );
    assert!(out.is_empty(), "flood-routed control is rejected");

    // Missing marker: the high bit of the control byte is clear
    let mut out = Vec::new();
    proto.ingest_first(
        control(RouteType::Direct, 0x10, Path::empty(1).unwrap()),
        None,
        &mut state,
        0,
        &mut out,
    );
    assert!(out.is_empty(), "control without the 0x80 marker is rejected");

    // Non-zero path-hash-count: a marked DIRECT control that still has a hop
    let mut out = Vec::new();
    proto.ingest_first(
        control(RouteType::Direct, 0x91, Path::new(1, vec![0x07]).unwrap()),
        None,
        &mut state,
        0,
        &mut out,
    );
    assert!(out.is_empty(), "a pathed control is rejected and not forwarded");
}

// A DIRECT RAW_CUSTOM packet is surfaced as opaque application bytes with its receive SNR/RSSI and
// never forwarded. A FLOOD variant is dropped outright, neither delivered nor repeated.
#[test]
fn raw_custom_flood_dropped() {
    let (mut rptr, mut r_state) = MeshCoreProto::new(ident(7, Role::Repeater), Config::default());
    let meta = RxMeta {
        rssi_dbm: Some(-90),
        snr_db: Some(2.5),
        freq_err_hz: None,
    };

    let direct = Frame::originate(
        RouteType::Direct,
        PayloadType::RawCustom,
        Path::empty(1).unwrap(),
        vec![0xDE, 0xAD, 0xBE, 0xEF],
    );
    let mut out = Vec::new();
    rptr.ingest_first(direct, Some(&meta), &mut r_state, 0, &mut out);
    assert_eq!(
        deliver(&out),
        Some(&Event::RawCustom {
            payload: vec![0xDE, 0xAD, 0xBE, 0xEF],
            snr: Some(10), // 2.5 dB in quarter-dB
            rssi: Some(-90),
        })
    );
    assert!(
        !out.iter().any(|a| matches!(a, Action::Rebroadcast(_))),
        "RAW_CUSTOM is never forwarded"
    );

    // A flood RAW_CUSTOM is dropped outright, even by a repeater
    let flood = Frame::originate(
        RouteType::Flood,
        PayloadType::RawCustom,
        Path::empty(1).unwrap(),
        vec![0x01, 0x02],
    );
    let mut out = Vec::new();
    rptr.ingest_first(flood, Some(&meta), &mut r_state, 1, &mut out);
    assert!(deliver(&out).is_none(), "a flood RAW_CUSTOM is not surfaced");
    assert!(
        !out.iter().any(|a| matches!(a, Action::Rebroadcast(_))),
        "a flood RAW_CUSTOM is not re-broadcast"
    );
}

// Build a zero-hop DIRECT CONTROL frame containing a node-discovery request: control byte, role
// filter bitmask, echo tag, and an optional `since` cursor.
fn discover_req(ctrl: u8, filter: u8, tag: [u8; 4], since: Option<u32>) -> Frame {
    let mut payload = vec![ctrl, filter];
    payload.extend_from_slice(&tag);
    if let Some(s) = since {
        payload.extend_from_slice(&s.to_le_bytes());
    }
    Frame {
        route: RouteType::Direct,
        payload_type: PayloadType::Control as u8,
        version: 0,
        transport_codes: None,
        path: Path::empty(1).unwrap(),
        payload,
    }
}

fn has_reply(out: &[Action<Event>]) -> bool {
    out.iter().any(|a| matches!(a, Action::Reply(_)))
}

// A NODE_DISCOVER_REQ produces a reply only from a repeater or sensor whose role the filter selects, and from a
// repeater only when forwarding is enabled.
// The reply is a zero-hop DIRECT NODE_DISCOVER_RESP of [0x90 | role, inbound SNR, request tag, pubkey].
// With the prefix-only bit set, the pubkey is its first 8 bytes.
// Every request is also delivered as Event::Control.
#[test]
fn discover_reply_gating() {
    // seed, role, forwarding disabled, ctrl byte, role filter, tag, replied pubkey bytes
    type Case = (u8, Role, bool, u8, u8, [u8; 4], Option<usize>);
    let cases: [Case; 7] = [
        // The prefix-only request bit trims the reply's pubkey to its 8-byte prefix
        (
            5,
            Role::Repeater,
            false,
            CTL_TYPE_NODE_DISCOVER_REQ | CTL_DISCOVER_PREFIX_ONLY,
            1 << Role::Repeater.as_u8(),
            [1, 2, 3, 4],
            Some(8),
        ),
        // Repeater, but the filter selects only chat nodes: no reply
        (
            5,
            Role::Repeater,
            false,
            CTL_TYPE_NODE_DISCOVER_REQ,
            1 << Role::Chat.as_u8(),
            [1, 2, 3, 4],
            None,
        ),
        // A non-repeater never responds to discovery
        (
            6,
            Role::Chat,
            false,
            CTL_TYPE_NODE_DISCOVER_REQ,
            1 << Role::Repeater.as_u8(),
            [1, 2, 3, 4],
            None,
        ),
        // With forwarding turned off (`set repeat off`), a repeater stops responding to discovery
        (
            5,
            Role::Repeater,
            true,
            CTL_TYPE_NODE_DISCOVER_REQ,
            1 << Role::Repeater.as_u8(),
            [1, 2, 3, 4],
            None,
        ),
        // A sensor ignores a probe whose filter omits the sensor role
        (
            4,
            Role::Sensor,
            false,
            CTL_TYPE_NODE_DISCOVER_REQ,
            1 << Role::Repeater.as_u8(),
            [0x11, 0x22, 0x33, 0x44],
            None,
        ),
        // A sensor-filtered probe is responded to as SENSOR, with the full pubkey
        (
            4,
            Role::Sensor,
            false,
            CTL_TYPE_NODE_DISCOVER_REQ,
            1 << Role::Sensor.as_u8(),
            [0x11, 0x22, 0x33, 0x44],
            Some(32),
        ),
        // A repeater responds to a repeater-filtered probe with its full pubkey
        (
            5,
            Role::Repeater,
            false,
            CTL_TYPE_NODE_DISCOVER_REQ,
            1 << Role::Repeater.as_u8(),
            [0xDE, 0xAD, 0xBE, 0xEF],
            Some(32),
        ),
    ];
    let meta = RxMeta {
        rssi_dbm: Some(-80),
        snr_db: Some(5.0), // 20 quarter-dB
        freq_err_hz: None,
    };
    for (seed, role, forwarding_disabled, ctrl, filter, tag, expected) in cases {
        let id = ident(seed, role);
        let cfg = Config {
            forwarding_disabled,
            ..Config::default()
        };
        let (mut proto, mut state) = MeshCoreProto::new(id.clone(), cfg);
        let mut out = Vec::new();
        proto.ingest_first(
            discover_req(ctrl, filter, tag, None),
            Some(&meta),
            &mut state,
            0,
            &mut out,
        );

        assert!(
            matches!(deliver(&out), Some(Event::Control { .. })),
            "the control data is always surfaced"
        );
        match expected {
            None => assert!(!has_reply(&out), "an excluded or gated node produces no reply"),
            Some(len) => {
                assert!(
                    out.iter()
                        .any(|a| matches!(a, Action::Reply(f) if f.pacing == TxPacing::Contend)),
                    "the reply is sent in the contention window"
                );
                let resp = Frame::parse(&reply_bytes(&out)).unwrap();
                assert_eq!(resp.payload_kind(), Some(PayloadType::Control));
                assert!(resp.route.is_direct(), "the reply is DIRECT");
                assert_eq!(resp.path.hop_count(), 0, "zero-hop");
                assert_eq!(
                    resp.payload[0],
                    CTL_TYPE_NODE_DISCOVER_RESP | role.as_u8(),
                    "reply includes our role"
                );
                assert_eq!(resp.payload[1] as i8, 20, "the reply includes the inbound SNR");
                assert_eq!(&resp.payload[2..6], &tag, "the tag is echoed");
                assert_eq!(resp.payload.len(), 6 + len);
                assert_eq!(&resp.payload[6..], &id.public_key()[..len]);
            }
        }
    }
}

// An incremental probe, with `since` newer than our last-published discovery info, is skipped.
// Once a self-advert stamps our discovery-modified time, the same probe produces a response.
#[test]
fn discover_since_cursor() {
    let (mut proto, mut state) = MeshCoreProto::new(ident(5, Role::Repeater), Config::default());
    proto.set_unix_time(1_000); // node wall clock

    // No self-advert yet (discovery_mod_ts == 0): a since>0 probe produces no response
    let mut out = Vec::new();
    proto.ingest_first(
        discover_req(
            CTL_TYPE_NODE_DISCOVER_REQ,
            1 << Role::Repeater.as_u8(),
            [1, 2, 3, 4],
            Some(500),
        ),
        None,
        &mut state,
        0,
        &mut out,
    );
    assert!(!has_reply(&out), "info older than the requester's cursor: no reply");

    // Advertise (stamps discovery_mod_ts = 1_000), then the same since=500 probe produces a response
    let mut adv = Vec::new();
    proto.build(Command::Advertise, &mut state, 0, &mut adv).unwrap();
    let mut out = Vec::new();
    proto.ingest_first(
        discover_req(
            CTL_TYPE_NODE_DISCOVER_REQ,
            1 << Role::Repeater.as_u8(),
            [1, 2, 3, 4],
            Some(500),
        ),
        None,
        &mut state,
        1,
        &mut out,
    );
    assert!(
        has_reply(&out),
        "after publishing fresher info, the probe produces a response"
    );
}

// A discovery flood is rate-limited: only DISCOVER_REPLY_MAX replies go out within the window
#[test]
fn discover_rate_limited() {
    let (mut proto, mut state) = MeshCoreProto::new(ident(5, Role::Repeater), Config::default());
    let mut replies = 0;
    for i in 0..(state::DISCOVER_REPLY_MAX as u32 + 3) {
        let mut out = Vec::new();
        proto.ingest_first(
            discover_req(
                CTL_TYPE_NODE_DISCOVER_REQ,
                1 << Role::Repeater.as_u8(),
                i.to_le_bytes(), // a distinct tag per request
                None,
            ),
            None,
            &mut state,
            0, // same window
            &mut out,
        );
        if has_reply(&out) {
            replies += 1;
        }
    }
    assert_eq!(
        replies,
        state::DISCOVER_REPLY_MAX,
        "at most DISCOVER_REPLY_MAX discovery replies per window"
    );
}

// Build a NODE_DISCOVER_RESP: control byte (0x90 | role), the responder's echoed SNR byte, the
// probe tag, and its pubkey. Zero-hop DIRECT CONTROL, like a real reply.
fn discover_resp(pubkey: [u8; 32], role: Role, tag: [u8; 4], snr_byte: u8) -> Frame {
    let mut payload = vec![CTL_TYPE_NODE_DISCOVER_RESP | role.as_u8(), snr_byte];
    payload.extend_from_slice(&tag);
    payload.extend_from_slice(&pubkey);
    Frame {
        route: RouteType::Direct,
        payload_type: PayloadType::Control as u8,
        version: 0,
        transport_codes: None,
        path: Path::empty(1).unwrap(),
        payload,
    }
}

// Command::DiscoverNodes broadcasts a zero-hop NODE_DISCOVER_REQ (repeaters, since 0), and a
// repeater's tagged reply is learned as a neighbour with our reception SNR, not the echoed byte.
#[test]
fn discover_nodes_learns_resp() {
    let (mut proto, mut state) = MeshCoreProto::new(ident(1, Role::Chat), Config::default());
    let mut out = Vec::new();
    proto.build(Command::DiscoverNodes, &mut state, 0, &mut out).unwrap();

    let req = Frame::parse(&reply_bytes(&out)).unwrap();
    assert_eq!(req.payload_kind(), Some(PayloadType::Control));
    assert!(req.route.is_direct(), "the probe is DIRECT");
    assert_eq!(req.path.hop_count(), 0, "zero-hop");
    assert_eq!(req.payload[0], CTL_TYPE_NODE_DISCOVER_REQ);
    assert_eq!(req.payload[1], 1 << Role::Repeater.as_u8(), "filter: repeaters");
    assert_eq!(&req.payload[6..10], &0u32.to_le_bytes(), "since = 0");
    let tag: [u8; 4] = req.payload[2..6].try_into().unwrap();

    // The same probe after a restart has another tag
    let (mut restarted, mut fresh) = MeshCoreProto::new(ident(1, Role::Chat), Config::default());
    restarted.seed_entropy(0x9E37_79B9_7F4A_7C15);
    let mut again = Vec::new();
    restarted
        .build(Command::DiscoverNodes, &mut fresh, 0, &mut again)
        .unwrap();
    assert_ne!(Frame::parse(&reply_bytes(&again)).unwrap().payload[2..6], tag);

    // A repeater responds with our tag: learned as a neighbour, SNR = our reception (3 dB = 12 qdb)
    let responder = ident(9, Role::Repeater);
    let meta = RxMeta {
        rssi_dbm: Some(-70),
        snr_db: Some(3.0),
        freq_err_hz: None,
    };
    let mut out = Vec::new();
    proto.ingest_first(
        discover_resp(responder.public_key(), Role::Repeater, tag, 0x7F),
        Some(&meta),
        &mut state,
        10,
        &mut out,
    );
    let n = state.neighbours();
    assert_eq!(n.len(), 1, "the reply is learned as a neighbour");
    assert_eq!(n[0].public_key, responder.public_key());
    assert_eq!(n[0].snr_qdb, Some(12), "neighbour SNR is our reception of the reply");

    // The `discover.neighbors` admin CLI verb originates the same probe, so an operator or a
    // companion app over a CLI_DATA admin DM can trigger it.
    let mut cli_out = Vec::new();
    proto.apply_admin_cli(cli::AdminCommand::DiscoverNeighbours, 0, &mut state, 20, &mut cli_out);
    let cli_req = Frame::parse(&reply_bytes(&cli_out)).unwrap();
    assert_eq!(cli_req.payload_kind(), Some(PayloadType::Control));
    assert_eq!(cli_req.payload[0], CTL_TYPE_NODE_DISCOVER_REQ);
}

// Discovery replies are learned only when they belong to a live probe of ours: a mismatched tag, an
// expired window, a non-repeater reply, and our own pubkey are all ignored.
#[test]
fn stray_resp_ignored() {
    let me = ident(1, Role::Chat);
    let (mut proto, mut state) = MeshCoreProto::new(me.clone(), Config::default());
    let mut out = Vec::new();
    proto.build(Command::DiscoverNodes, &mut state, 0, &mut out).unwrap();
    let tag: [u8; 4] = Frame::parse(&reply_bytes(&out)).unwrap().payload[2..6]
        .try_into()
        .unwrap();
    let other = ident(9, Role::Repeater).public_key();

    let ingest = |proto: &mut MeshCoreProto, state: &mut State, frame: Frame, now: u64| {
        let mut out = Vec::new();
        proto.ingest_first(frame, None, state, now, &mut out);
    };

    // Wrong tag
    ingest(
        &mut proto,
        &mut state,
        discover_resp(other, Role::Repeater, [9, 9, 9, 9], 0),
        10,
    );
    // Non-repeater node type, even with the right tag
    ingest(&mut proto, &mut state, discover_resp(other, Role::Chat, tag, 0), 10);
    // Our own pubkey (a self-reply)
    ingest(
        &mut proto,
        &mut state,
        discover_resp(me.public_key(), Role::Repeater, tag, 0),
        10,
    );
    // Right tag but past the 60 s window
    ingest(
        &mut proto,
        &mut state,
        discover_resp(other, Role::Repeater, tag, 0),
        60_000,
    );
    assert!(
        state.neighbours().is_empty(),
        "no mismatched, stale, self, or non-repeater reply is learned"
    );
}
