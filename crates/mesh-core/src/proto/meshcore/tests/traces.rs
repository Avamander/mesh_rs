//! Trace and path-discovery tests: SNR appending, hop limits, and route surfacing

use super::*;

// A TRACE at its endpoint surfaces the accumulated per-hop SNR values, not a rebroadcast
#[test]
fn endpoint_surfaces_snrs() {
    let (mut proto, mut state) = MeshCoreProto::new(ident(5, Role::Repeater), Config::default());
    let frame = Frame {
        route: RouteType::Direct,
        payload_type: PayloadType::Trace as u8,
        version: 0,
        transport_codes: None,
        path: Path::new(1, vec![0x14, 0xF8]).unwrap(), // two recorded SNR bytes (header path)
        payload: trace::build(0xC88E_314F, 0, 0x01, &[0x01, 0x02]), // one 2-byte requested hop
    };
    // offset = 2 SNRs * 2-byte entries = 4 >= the 2-byte hash list -> we are the endpoint
    let mut out = Vec::new();
    proto.ingest_first(frame, None, &mut state, 0, &mut out);

    match deliver(&out) {
        Some(Event::Trace {
            tag,
            auth_code,
            flags,
            hops,
            path_snrs,
            snr,
        }) => {
            assert_eq!(*tag, 0xC88E_314F);
            assert_eq!(*auth_code, 0);
            assert_eq!(*flags, 0x01);
            assert_eq!(*hops, [0x01, 0x02]);
            assert_eq!(*path_snrs, vec![20_i8, -8]); // 0x14 -> 20, 0xF8 -> -8
            assert_eq!(*snr, None, "no RX metadata, so the endpoint SNR is unknown");
        }
        other => panic!("expected Event::Trace, got {other:?}"),
    }
    assert!(!out.iter().any(|a| matches!(a, Action::Rebroadcast(_))));
}

// Command::SendTrace originates a DIRECT TRACE.
// The header path starts empty (one SNR byte per
// hop), and the payload contains the probed route.
#[test]
fn send_route_in_payload() {
    let (mut proto, mut state) = MeshCoreProto::new(ident(1, Role::Chat), Config::default());
    let mut out = Vec::new();
    proto
        .build(
            Command::SendTrace {
                tag: 7,
                auth_code: 9,
                flags: 0x01,
                path_hashes: vec![0x11, 0x22, 0x33, 0x44],
                token: Some(42),
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();

    let frame = Frame::parse(&reply_bytes(&out)).unwrap();
    assert_eq!(frame.route, RouteType::Direct);
    assert_eq!(frame.payload_kind(), Some(PayloadType::Trace));
    assert!(frame.path.hops().is_empty(), "the SNR path starts empty");

    let t = trace::parse(&frame.payload).unwrap();
    assert_eq!(t.tag, 7);
    assert_eq!(t.auth_code, 9);
    assert_eq!(t.flags, 0x01);
    assert_eq!(t.hops, [0x11, 0x22, 0x33, 0x44]);

    // The Sent echo has the tag in the ack slot, the token, and a real round-trip estimate
    match deliver(&out) {
        Some(Event::Sent {
            crc,
            est_timeout_ms,
            token,
            ..
        }) => {
            assert_eq!(*crc, Some(7u32.to_le_bytes()));
            assert_eq!(*token, Some(42));
            assert!(*est_timeout_ms > 0, "a real estimate, not the zero stub");
        }
        other => panic!("expected Event::Sent, got {other:?}"),
    }
}

// A mid-path repeater records its measured SNR at its byte offset and re-emits the TRACE with the
// requested-hop payload untouched and no app event while in flight.
#[test]
fn forward_appends_snr() {
    let id = ident(7, Role::Repeater);
    let pk = id.public_key();
    // (tag, auth, flags, recorded SNR bytes, requested hops, measured SNR dB, expected SNR path)
    let cases = [
        // No SNRs recorded yet -> offset 0, we are requested hop 0 (1-byte hops), and SNR
        // 5.0 dB * 4 is recorded as one i8 byte.
        (1, 2, 0x00u8, vec![], vec![pk[0], 0x99], 5.0, vec![20u8]),
        // flags 0x01 -> 2-byte hops, hop index 2 (bytes [4..6]) is our pubkey prefix, and a 4th
        // hop after us keeps the trace mid-path.
        // Our SNR (-2.5 dB * 4 = -10) is appended after the two existing bytes.
        (
            0xAABB_CCDD,
            0x1234,
            0x01,
            vec![0x10, 0x20],
            vec![0xA1, 0xA2, 0xB1, 0xB2, pk[0], pk[1], 0xC1, 0xC2],
            -2.5,
            vec![0x10, 0x20, (-10_i8) as u8],
        ),
    ];
    for (tag, auth, flags, prior, hashes, snr_db, expected) in cases {
        let (mut proto, mut state) = MeshCoreProto::new(id.clone(), Config::default());
        let frame = Frame {
            route: RouteType::Direct,
            payload_type: PayloadType::Trace as u8,
            version: 0,
            transport_codes: None,
            path: Path::new(1, prior).unwrap(),
            payload: trace::build(tag, auth, flags, &hashes),
        };
        let meta = RxMeta {
            rssi_dbm: Some(-50),
            snr_db: Some(snr_db),
            freq_err_hz: None,
        };
        let mut out = Vec::new();
        proto.ingest_first(frame, Some(&meta), &mut state, 0, &mut out);

        assert!(deliver(&out).is_none(), "a mid-path trace is not surfaced");
        let fwd = out
            .iter()
            .find_map(|a| match a {
                Action::Rebroadcast(f) => Some(Frame::parse(&f.bytes).unwrap()),
                _ => None,
            })
            .expect("trace was forwarded");
        assert_eq!(fwd.payload_kind(), Some(PayloadType::Trace));
        assert_eq!(fwd.path.hops(), expected);
        assert_eq!(
            fwd.payload,
            trace::build(tag, auth, flags, &hashes),
            "the requested-hop payload is untouched"
        );
    }
}

// A trace not ours to advance is dropped silently.
// A FLOOD route would amplify, and a DIRECT trace
// whose next expected hop is not us is off-path.
#[test]
fn off_path_or_flood_dropped() {
    let id = ident(7, Role::Repeater);
    let pk = id.public_key();
    // (route, first requested hop, second hash, RX metadata present)
    let cases = [
        (RouteType::Flood, pk[0], 0x99, true),
        (RouteType::Direct, pk[0].wrapping_add(1), 0xBB, false), // first hop is not us
    ];
    for (route, first_hop, second_hash, with_meta) in cases {
        let (mut proto, mut state) = MeshCoreProto::new(id.clone(), Config::default());
        let frame = Frame {
            route,
            payload_type: PayloadType::Trace as u8,
            version: 0,
            transport_codes: None,
            path: Path::empty(1).unwrap(),
            payload: trace::build(1, 2, 0x00, &[first_hop, second_hash]),
        };
        let meta = RxMeta {
            rssi_dbm: Some(-50),
            snr_db: Some(5.0),
            freq_err_hz: None,
        };
        let mut out = Vec::new();
        proto.ingest_first(frame, with_meta.then_some(&meta), &mut state, 0, &mut out);
        assert!(
            out.is_empty(),
            "the trace must be neither forwarded/amplified nor surfaced"
        );
    }
}

// TRACE forwarding stops at the hop limit, where a further hop cannot be encoded
#[test]
fn forward_stops_at_hop_limit() {
    let id = ident(11, Role::Repeater);
    let pk = id.public_key();
    let (mut proto, mut state) = MeshCoreProto::new(id, Config::default());
    let meta = RxMeta {
        rssi_dbm: Some(-50),
        snr_db: Some(5.0),
        freq_err_hz: None,
    };
    // 1-byte hops, with this repeater the requested hop at `offset == snr_count`, `snr_count` SNR
    // bytes already recorded, and one more hash after us, leaving us mid-path.
    let trace_at = |snr_count: usize| {
        let mut hashes = vec![0u8; snr_count + 1];
        hashes[snr_count] = pk[0];
        Frame {
            route: RouteType::Direct,
            payload_type: PayloadType::Trace as u8,
            version: 0,
            transport_codes: None,
            path: Path::new(1, vec![7u8; snr_count]).unwrap(),
            payload: trace::build(1, 2, 0x00, &hashes),
        }
    };

    // One below the limit: the final SNR byte still encodes -> forwarded
    let mut below = Vec::new();
    proto.ingest_first(
        trace_at(header::MAX_HOP_COUNT - 1),
        Some(&meta),
        &mut state,
        0,
        &mut below,
    );
    assert!(
        below.iter().any(|a| matches!(a, Action::Rebroadcast(_))),
        "one hop below the limit still forwards"
    );

    // At the limit: a further 1-byte hop cannot be encoded -> dropped, not forwarded
    let mut at_limit = Vec::new();
    proto.ingest_first(
        trace_at(header::MAX_HOP_COUNT),
        Some(&meta),
        &mut state,
        0,
        &mut at_limit,
    );
    assert!(
        !at_limit.iter().any(|a| matches!(a, Action::Rebroadcast(_))),
        "at the hop limit the trace is not forwarded"
    );
}

// Path discovery sends a forced-FLOOD telemetry REQ even over a cached path, so the peer
// path-returns the route.
// The PATH-wrapped reply surfaces both directions' routes, with no
// telemetry and no reciprocal PATH.
#[test]
fn discovery_surfaces_both_paths() {
    let alice_id = ident(1, Role::Chat);
    let bob_id = ident(2, Role::Chat);
    let (mut alice, mut ast) = MeshCoreProto::new(alice_id, Config::default());
    let (mut bob, mut bst) = MeshCoreProto::new(
        bob_id.clone(),
        Config {
            self_telemetry: Some(response::SelfTelemetry::from_battery_mv(3300)),
            telemetry_modes: TelemetryModes::default().with_mode(TelemetryClass::Base, TelemetryMode::AllowAll),
            ..Config::default()
        },
    );
    alice.set_unix_time(5000);
    bob.set_unix_time(5000);
    learn_each_other(&mut alice, &mut ast, &mut bob, &mut bst);
    learn_each_other(&mut bob, &mut bst, &mut alice, &mut ast);
    // A stale cached path the probe result must leave alone
    ast.set_out_path(&bob_id.public_key(), Path::new(1, vec![0x99]).unwrap(), 5000);

    let mut out = Vec::new();
    alice
        .build(
            Command::SendPathDiscovery {
                to: bob_id.public_key(),
                token: Some(9),
            },
            &mut ast,
            0,
            &mut out,
        )
        .unwrap();
    let mut req = Frame::parse(&reply_bytes(&out)).unwrap();
    assert_eq!(req.payload_type, PayloadType::Req as u8, "path discovery is a REQ");
    assert!(
        req.route.is_flood(),
        "path discovery always FLOODs, even over the cached path"
    );
    assert!(
        out.iter()
            .any(|x| matches!(x, Action::Deliver(Event::Sent { token: Some(9), .. }))),
        "the framed send surfaces as Sent echoing the token"
    );
    req.path = Path::new(1, vec![0xAA]).unwrap(); // one relay hop recorded on the way out

    let mut bout = Vec::new();
    bob.ingest_first(req, None, &mut bst, 0, &mut bout);
    let mut reply = Frame::parse(&reply_bytes(&bout)).unwrap();
    assert_eq!(reply.payload_kind(), Some(PayloadType::Path));
    assert!(reply.route.is_flood(), "the probe reply floods back");
    reply.path = Path::new(1, vec![0xBB]).unwrap(); // one relay hop recorded on the way back

    let mut cout = Vec::new();
    alice.ingest_first(reply, None, &mut ast, 0, &mut cout);
    assert!(
        cout.iter().any(|a| matches!(
            a,
            Action::Deliver(Event::PathDiscoveryResponse {
                from,
                out_path,
                in_path,
                token: Some(9),
            }) if *from == bob_id.public_key()
                && out_path.hops() == [0xAA]
                && in_path.hops() == [0xBB]
        )),
        "both directions' routes surface, correlated to the probe token"
    );
    assert!(
        !cout.iter().any(|a| matches!(a, Action::Reply(_))),
        "a claimed probe reply sends no reciprocal PATH return"
    );
    assert!(
        !cout.iter().any(|a| matches!(
            a,
            Action::Deliver(Event::PathLearned { .. }) | Action::Deliver(Event::Telemetry { .. })
        )),
        "the probe is diagnostic: no path event, telemetry extra discarded"
    );
    assert_eq!(
        ast.contact(&bob_id.public_key())
            .unwrap()
            .out_path
            .as_ref()
            .unwrap()
            .hops(),
        [0x99],
        "the cached out_path stays untouched"
    );
    assert!(
        !ast.has_pending_discovery(&bob_id.public_key()),
        "the pending probe is consumed by its reply"
    );
}

// A discovered route is cached for a contact without a path, and `PathLearned` follows the reply so it is persisted
#[test]
fn discovery_caches_missing_path() {
    let alice_id = ident(1, Role::Chat);
    let bob_id = ident(2, Role::Chat);
    let bob_key = bob_id.public_key();
    let (mut alice, mut ast) = MeshCoreProto::new(alice_id, Config::default());
    let (mut bob, mut bst) = MeshCoreProto::new(
        bob_id,
        Config {
            self_telemetry: Some(response::SelfTelemetry::from_battery_mv(3300)),
            telemetry_modes: TelemetryModes::default().with_mode(TelemetryClass::Base, TelemetryMode::AllowAll),
            ..Config::default()
        },
    );
    alice.set_unix_time(5000);
    bob.set_unix_time(5000);
    learn_each_other(&mut alice, &mut ast, &mut bob, &mut bst);
    learn_each_other(&mut bob, &mut bst, &mut alice, &mut ast);
    assert!(
        ast.contact(&bob_key).unwrap().out_path.is_none(),
        "precondition: no cached path"
    );

    let probe = Command::SendPathDiscovery {
        to: bob_key,
        token: Some(9),
    };
    let mut out = Vec::new();
    alice.build(probe, &mut ast, 0, &mut out).unwrap();
    let mut req = Frame::parse(&reply_bytes(&out)).unwrap();
    req.path = Path::new(1, vec![0xAA]).unwrap(); // one relay hop recorded on the way out

    let mut bout = Vec::new();
    bob.ingest_first(req, None, &mut bst, 0, &mut bout);
    let reply = Frame::parse(&reply_bytes(&bout)).unwrap();

    let mut cout = Vec::new();
    alice.ingest_first(reply, None, &mut ast, 0, &mut cout);
    let events = delivered(&cout);
    assert!(
        matches!(
            events[..],
            [Event::PathDiscoveryResponse { .. }, Event::PathLearned { peer }] if *peer == bob_key
        ),
        "got {events:?}"
    );
    let cached = ast.contact(&bob_key).unwrap().out_path.as_ref().unwrap();
    assert_eq!(cached.hops(), [0xAA], "the forward route is cached");
}

// A discovery reply is claimed only when it reflects the probe's own request tag, so another
// request's PATH-wrapped reply dispatches as telemetry and leaves the probe pending.
#[test]
fn discovery_claim_needs_tag() {
    let alice_id = ident(1, Role::Chat);
    let bob_id = ident(2, Role::Chat);
    let (mut alice, mut ast) = MeshCoreProto::new(alice_id, Config::default());
    let (mut bob, mut bst) = MeshCoreProto::new(
        bob_id.clone(),
        Config {
            self_telemetry: Some(response::SelfTelemetry::from_battery_mv(3300)),
            telemetry_modes: TelemetryModes::default().with_mode(TelemetryClass::Base, TelemetryMode::AllowAll),
            ..Config::default()
        },
    );
    alice.set_unix_time(5000);
    bob.set_unix_time(5000);
    learn_each_other(&mut alice, &mut ast, &mut bob, &mut bst);
    learn_each_other(&mut bob, &mut bst, &mut alice, &mut ast);

    // A telemetry request with no cached path floods, so its reply also comes back PATH-wrapped
    let mut tel_out = Vec::new();
    alice
        .build(
            Command::RequestTelemetry {
                to: bob_id.public_key(),
                token: Some(1),
            },
            &mut ast,
            0,
            &mut tel_out,
        )
        .unwrap();
    let tel_req = Frame::parse(&reply_bytes(&tel_out)).unwrap();

    // The probe dispatched a second later has a different request tag
    alice.set_unix_time(5001);
    let mut disc_out = Vec::new();
    alice
        .build(
            Command::SendPathDiscovery {
                to: bob_id.public_key(),
                token: Some(9),
            },
            &mut ast,
            0,
            &mut disc_out,
        )
        .unwrap();
    let disc_req = Frame::parse(&reply_bytes(&disc_out)).unwrap();

    // The telemetry reply, though PATH+RESPONSE from the probed peer, must not claim the probe
    let mut bout = Vec::new();
    bob.ingest_first(tel_req, None, &mut bst, 0, &mut bout);
    let tel_reply = Frame::parse(&reply_bytes(&bout)).unwrap();
    assert_eq!(tel_reply.payload_kind(), Some(PayloadType::Path));
    let mut aout = Vec::new();
    alice.ingest_first(tel_reply, None, &mut ast, 0, &mut aout);
    assert!(
        aout.iter()
            .any(|a| matches!(a, Action::Deliver(Event::Telemetry { token: Some(1), .. }))),
        "the telemetry reply dispatches as telemetry"
    );
    assert!(
        !aout
            .iter()
            .any(|a| matches!(a, Action::Deliver(Event::PathDiscoveryResponse { .. }))),
        "a reply reflecting another request's tag must not claim the probe"
    );
    assert!(
        ast.has_pending_discovery(&bob_id.public_key()),
        "the probe stays pending"
    );

    // The reply reflecting the probe's own tag then claims it
    let mut bout = Vec::new();
    bob.ingest_first(disc_req, None, &mut bst, 0, &mut bout);
    let disc_reply = Frame::parse(&reply_bytes(&bout)).unwrap();
    let mut aout = Vec::new();
    alice.ingest_first(disc_reply, None, &mut ast, 0, &mut aout);
    assert!(
        aout.iter()
            .any(|a| matches!(a, Action::Deliver(Event::PathDiscoveryResponse { token: Some(9), .. }))),
        "the probe's own reply is claimed, echoing its token"
    );
    assert!(
        !ast.has_pending_discovery(&bob_id.public_key()),
        "the pending probe is consumed by its reply"
    );
}
