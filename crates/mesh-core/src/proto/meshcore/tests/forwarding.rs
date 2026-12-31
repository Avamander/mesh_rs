//! Forwarding tests: REQ reply routing, repeater relay policy, and flood scoping

use super::*;
#[cfg(feature = "repeater")]
use crate::engine::{Input, NodeEngine, Output};

// Build a REQ DM from `sender` to `recipient`: encrypt [ts(4 LE) || req_type(1)] and DM-frame it.
// `sender` must hold `recipient`'s advert so the shared secret resolves.
fn build_req(sender: &MeshCoreProto, sender_state: &State, recipient: &[u8; 32], ts: u32) -> Frame {
    let shared = sender.shared_with(sender_state, recipient).unwrap();
    let mut inner = ts.to_le_bytes().to_vec();
    inner.push(0x02); // req_type (KEEP_ALIVE), the responder doesn't branch on it
    sender
        .build_dm(sender_state, recipient, PayloadType::Req, &shared, &inner, false)
        .unwrap()
}

// A FLOOD ProtocolRequest addressed to us is replied to with a flooded PATH packet whose body echoes
// the traversed path and reflected timestamp in the request's hash mode, so the requester learns
// the return route.
#[test]
fn flood_req_keeps_hash_mode() {
    // (request hash size, request flood path, request ts, reply's on-wire path_len byte)
    let cases: [(u8, Vec<u8>, u32, Option<u8>); 2] = [
        // Alice's REQ floods to Bob through a repeater (hash 0xAA accumulates in the path)
        (1, vec![0xAA], 0x3039, None),
        // Two 2-byte hops, and the reply's outer path is empty in 2-byte mode, so its on-wire
        // path_len byte is (2-1)<<6 | 0 == 0x40 (byte[1], after header).
        (2, vec![0x01, 0x02, 0x03, 0x04], 0, Some(0x40)),
    ];
    for (hash_size, hops, ts, wire_len_byte) in cases {
        let alice = ident(1, Role::Chat);
        let bob = ident(2, Role::Repeater); // a repeater would otherwise re-flood
        let (mut a_proto, mut a_state) = MeshCoreProto::new(alice.clone(), Config::default());
        let (mut b_proto, mut b_state) = MeshCoreProto::new(bob.clone(), Config::default());
        learn_each_other(&mut a_proto, &mut a_state, &mut b_proto, &mut b_state);

        let mut req = build_req(&a_proto, &a_state, &bob.public_key(), ts);
        req.path = Path::new(hash_size, hops.clone()).unwrap();
        assert!(req.route.is_flood());

        let mut b_out = Vec::new();
        b_proto.ingest_first(
            Frame::parse(&req.serialize().unwrap()).unwrap(),
            None,
            &mut b_state,
            40,
            &mut b_out,
        );

        let reply = Frame::parse(&reply_bytes(&b_out)).unwrap();
        assert_eq!(reply.payload_kind(), Some(PayloadType::Path));
        assert!(reply.route.is_flood());
        assert_eq!(reply.payload[0], alice.public_key()[0]); // dest = requester
        assert_eq!(reply.payload[1], bob.public_key()[0]); // src = us
        assert_eq!(reply.path.hash_size(), hash_size, "request hash mode kept");
        assert!(reply.path.is_empty());
        if let Some(byte) = wire_len_byte {
            assert_eq!(reply.serialize().unwrap()[1], byte);
        }

        // The PATH body decrypts to the echoed return path + the piggybacked RESPONSE
        let shared = a_proto.shared_with(&a_state, &bob.public_key()).unwrap();
        let raw = dm::mac_then_decrypt(&shared, &reply.payload[2..]).unwrap();
        let info = path::parse(&raw).unwrap();
        assert_eq!(info.path, Path::new(hash_size, hops).unwrap());
        assert_eq!(info.extra_type, PayloadType::Response as u8);
        assert_eq!(&info.extra[..4], ts.to_le_bytes().as_slice());

        assert!(
            !b_out.iter().any(|a| matches!(a, Action::Rebroadcast(_))),
            "the consumed REQ must not be re-flooded"
        );
    }
}

// A DIRECT ProtocolRequest produces a RESPONSE routed according to records for the requester: with a
// cached return path it routes DIRECT over the reversed path, otherwise it floods.
#[test]
fn direct_req_reply_route() {
    // (cached return path to the requester, request ts)
    let cases: [(Option<Path>, u32); 2] = [(Some(Path::new(2, vec![0x01, 0x02]).unwrap()), 7), (None, 9)];
    for (cached, ts) in cases {
        let alice = ident(1, Role::Chat);
        let bob = ident(2, Role::Repeater);
        let (mut a_proto, mut a_state) = MeshCoreProto::new(alice.clone(), Config::default());
        let (mut b_proto, mut b_state) = MeshCoreProto::new(bob.clone(), Config::default());
        learn_each_other(&mut a_proto, &mut a_state, &mut b_proto, &mut b_state);
        if let Some(out_path) = &cached {
            b_state.set_out_path(&alice.public_key(), out_path.clone(), 0);
        }

        let mut req = build_req(&a_proto, &a_state, &bob.public_key(), ts);
        req.route = RouteType::Direct;
        req.path = Path::empty(2).unwrap();

        let mut b_out = Vec::new();
        b_proto.ingest_first(
            Frame::parse(&req.serialize().unwrap()).unwrap(),
            None,
            &mut b_state,
            40,
            &mut b_out,
        );

        let reply = Frame::parse(&reply_bytes(&b_out)).unwrap();
        assert_eq!(reply.payload_kind(), Some(PayloadType::Response));
        match &cached {
            Some(out_path) => {
                assert!(reply.route.is_direct());
                assert_eq!(&reply.path, out_path);
            }
            None => {
                assert!(reply.route.is_flood());
                assert!(reply.path.is_empty());
            }
        }
        assert_eq!(reply.payload[0], alice.public_key()[0]);
        assert_eq!(reply.payload[1], bob.public_key()[0]);

        // The RESPONSE body decrypts to the reflected request timestamp
        let shared = a_proto.shared_with(&a_state, &bob.public_key()).unwrap();
        let raw = dm::mac_then_decrypt(&shared, &reply.payload[2..]).unwrap();
        assert_eq!(&raw[..4], ts.to_le_bytes().as_slice());
    }
}

// A flood we cannot decode (a DM for another node, or a future payload version) yields no reply and
// no event, and a repeater relays it opaquely rather than black-holing it.
// Builds without `repeater` do not relay the flood.
#[test]
fn undecodable_flood_relayed() {
    // (payload type, payload version)
    let cases = [
        (PayloadType::Req, 0),
        // Future wire format tagged as payload version 1, which a v0 parse of an advert would drop
        (PayloadType::TxtMsg, 1),
        (PayloadType::Advert, 1),
        (PayloadType::GrpTxt, 1),
    ];
    for (payload_type, version) in cases {
        let bob = ident(2, Role::Repeater);
        let (mut b_proto, mut b_state) = MeshCoreProto::new(bob.clone(), Config::default());

        // DM-framed for some other node (dest hash != our hash), flooded, with a block-sized body
        let mut payload = vec![bob.public_key()[0].wrapping_add(1), 0x55];
        payload.extend_from_slice(&[0u8; 18]); // 2-byte MAC + one 16-byte cipher block
        let frame = Frame {
            route: RouteType::Flood,
            payload_type: payload_type as u8,
            version,
            transport_codes: None,
            path: Path::empty(1).unwrap(),
            payload,
        };

        // The wire round-trip preserves the version
        let parsed = Frame::parse(&frame.serialize().unwrap()).unwrap();
        assert_eq!(parsed.version, version, "the frame parses off the wire");

        let mut out = Vec::new();
        b_proto.ingest_first(parsed, None, &mut b_state, 1, &mut out);
        assert!(
            deliver(&out).is_none() && !out.iter().any(|a| matches!(a, Action::Reply(_))),
            "an undecodable flood produces neither delivery nor reply"
        );
        assert_eq!(
            out.iter().any(|a| matches!(a, Action::Rebroadcast(_))),
            cfg!(feature = "repeater"),
            "a repeater relays it opaquely"
        );
    }

    // A v1 frame does not mark the v0 packet with the same payload as seen
    #[cfg(feature = "repeater")]
    {
        let (mut eng, mut state) = NodeEngine::<MeshCoreProto>::new(ident(2, Role::Repeater), Config::default());
        for version in [1, 0] {
            let mut frame = Frame::originate(
                RouteType::Flood,
                PayloadType::TxtMsg,
                Path::empty(1).unwrap(),
                vec![0x99; 20],
            );
            frame.version = version;
            let mut out = Vec::new();
            eng.handle(
                &mut state,
                Input::RawRx {
                    frame: &frame.serialize().unwrap(),
                    meta: None,
                    now: 0,
                },
                &mut out,
            );
            assert!(
                out.iter().any(|o| matches!(o, Output::Tx { .. })),
                "v{version} is relayed"
            );
        }
    }
}

// Empty-payload packets are dropped at protocol RX: Frame::parse accepts the bytes so round-trips
// hold, but MeshCoreProto::parse rejects them, so they are never deduped or forwarded.
#[test]
fn empty_payload_dropped() {
    let (proto, _state) = MeshCoreProto::new(ident(6, Role::Chat), Config::default());
    let frame = Frame {
        route: RouteType::Flood,
        payload_type: PayloadType::Advert as u8,
        version: 0,
        transport_codes: None,
        path: Path::empty(1).unwrap(),
        payload: vec![],
    };
    let bytes = frame.serialize().unwrap();
    assert!(Frame::parse(&bytes).is_ok(), "low-level deserialize round-trips");
    assert!(proto.parse(&bytes, None).is_err(), "protocol RX drops empty payload");
}

// Forwarding a DIRECT frame we are the next hop for is role-gated: a repeater advances the path
// (removing itself) and re-emits, a companion never repeats.
// Builds without `repeater` do not forward in either role.
#[test]
fn direct_next_hop_role_gate() {
    // (role, whether the frame is forwarded)
    let cases = [(Role::Repeater, cfg!(feature = "repeater")), (Role::Chat, false)];
    for (role, expect_forward) in cases {
        let me = ident(5, role);
        let (mut proto, mut state) = MeshCoreProto::new(me.clone(), Config::default());

        let mut hops = Vec::new();
        hops.extend_from_slice(&me.public_key()[..2]); // next hop = us (2-byte hash)
        hops.extend_from_slice(&[0xEE, 0xFF]); // then the following hop
        let frame = Frame {
            route: RouteType::Direct,
            payload_type: PayloadType::TxtMsg as u8,
            version: 0,
            transport_codes: None,
            path: Path::new(2, hops).unwrap(),
            payload: vec![0u8; 20], // not addressed to us, just forwarded
        };

        let mut out = Vec::new();
        proto.ingest_first(frame, None, &mut state, 1, &mut out);

        let fwd = out.iter().find_map(|a| match a {
            Action::Rebroadcast(f) => Some(f),
            _ => None,
        });
        if !expect_forward {
            assert!(fwd.is_none(), "{role:?} must not repeat in this build");
            continue;
        }
        let g = Frame::parse(&fwd.expect("repeater rebroadcasts the DIRECT frame").bytes).unwrap();
        assert_eq!(g.path.hop_count(), 1);
        assert_eq!(g.path.first(), Some(&[0xEE, 0xFF][..])); // our hop is removed
    }
}

// A repeater that is the endpoint of a FLOOD DM delivers and ACKs it without re-flooding it
#[test]
fn endpoint_dm_not_reflooded() {
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Repeater); // repeater: would otherwise forward
    let (mut a_proto, mut a_state) = resident_node(alice, Config::default());
    let (mut b_proto, mut b_state) = resident_node(bob.clone(), Config::default());
    a_proto.set_unix_time(1000);

    // Bob learns Alice's identity (caches the DM secret and resolves the 1-byte source hash)
    let mut adv_out = Vec::new();
    a_proto
        .build(Command::Advertise, &mut a_state, 10, &mut adv_out)
        .unwrap();
    b_proto.ingest_first(
        Frame::parse(&reply_bytes(&adv_out)).unwrap(),
        None,
        &mut b_state,
        20,
        &mut Vec::new(),
    );

    // Alice -> Bob, FLOOD-routed (no return path cached yet)
    let mut a_out = Vec::new();
    a_proto
        .build(
            Command::SendText {
                txt_type: txt::TxtType::Plain,
                attempt: 0,
                timestamp: None,
                to: bob.public_key(),
                text: b"hi bob".to_vec(),
                token: None,
            },
            &mut a_state,
            30_000,
            &mut a_out,
        )
        .unwrap();
    let dm = Frame::parse(&reply_bytes(&a_out)).unwrap();
    assert!(dm.route.is_flood(), "DM floods without a cached return path");

    let mut b_out = Vec::new();
    b_proto.ingest_first(dm, None, &mut b_state, 40, &mut b_out);

    // Delivered and ACKed, but the consumed DM is not re-injected into the mesh
    assert!(matches!(deliver(&b_out), Some(Event::Text { .. })));
    assert!(b_out.iter().any(|a| matches!(a, Action::Reply(_))), "endpoint ACKs");
    assert!(
        !b_out.iter().any(|a| matches!(a, Action::Rebroadcast(_))),
        "consumed DM must not be re-flooded"
    );
}

// An origination region scopes FLOOD sends as TRANSPORT_FLOOD with that region's transport
// code (an HMAC over the payload under the region key).
// A connected app overrides the scope with Key, Unscoped or Default.
#[test]
fn app_scope_override() {
    use crate::proto::meshcore::FloodScope;
    let region = transport::region_key("#nl-li");
    let other = transport::region_key("#nl-ut");
    let bob = ident(2, Role::Chat);
    let send_text = |to: [u8; 32]| Command::SendText {
        to,
        text: b"hi".to_vec(),
        token: None,
        txt_type: txt::TxtType::Plain,
        attempt: 0,
        timestamp: None,
    };
    let (mut b, mut b_st) = MeshCoreProto::new(bob.clone(), Config::default());
    let mut adv = Vec::new();
    b.build(Command::Advertise, &mut b_st, 10, &mut adv).unwrap();
    let adv_frame = Frame::parse(&reply_bytes(&adv)).unwrap();

    // A node whose default scopes to `region`
    let (mut node, mut st) = MeshCoreProto::new(
        ident(1, Role::Chat),
        Config {
            origin_scope: Some(region),
            ..Config::default()
        },
    );
    node.ingest_first(adv_frame, None, &mut st, 20, &mut Vec::new());
    let send = |node: &mut MeshCoreProto, st: &mut State, now| {
        let mut out = Vec::new();
        node.build(send_text(bob.public_key()), st, now, &mut out).unwrap();
        Frame::parse(&reply_bytes(&out)).unwrap()
    };
    let set = |node: &mut MeshCoreProto, st: &mut State, scope| {
        node.build(
            Command::Configure(NodeSetting::SendScope(scope)),
            st,
            10,
            &mut Vec::new(),
        )
        .unwrap();
    };

    // Default: the local node scope applies
    let frame = send(&mut node, &mut st, 30_000);
    assert_eq!(frame.route, RouteType::TransportFlood);
    assert_eq!(
        frame.transport_codes.unwrap()[0],
        transport::calc_transport_code(&region, frame.payload_type, &frame.payload)
    );

    // An override key scopes to that key instead
    set(&mut node, &mut st, FloodScope::Key(other));
    let frame = send(&mut node, &mut st, 40_000);
    assert_eq!(frame.route, RouteType::TransportFlood);
    assert_eq!(
        frame.transport_codes.unwrap()[0],
        transport::calc_transport_code(&other, frame.payload_type, &frame.payload),
        "the override key, not the default"
    );

    // Unscoped floods plain even though a default is configured
    set(&mut node, &mut st, FloodScope::Unscoped);
    let frame = send(&mut node, &mut st, 50_000);
    assert_eq!(frame.route, RouteType::Flood, "the app forced plain flood");
    assert!(frame.transport_codes.is_none());

    // Clearing the override restores the node's default, which was never overwritten
    set(&mut node, &mut st, FloodScope::Default);
    let frame = send(&mut node, &mut st, 60_000);
    assert_eq!(frame.route, RouteType::TransportFlood);
    let codes = frame.transport_codes.expect("a transport frame has codes");
    assert_eq!(
        codes[0],
        transport::calc_transport_code(&region, frame.payload_type, &frame.payload),
        "the default is kept through the override"
    );
    assert_eq!(codes[1], 0, "the return-region slot is reserved and unused");

    // A node with no configured default floods plain and sends no codes at all
    let (mut plain, mut p_st) = MeshCoreProto::new(ident(3, Role::Chat), Config::default());
    plain.ingest_first(
        Frame::parse(&reply_bytes(&adv)).unwrap(),
        None,
        &mut p_st,
        20,
        &mut Vec::new(),
    );
    let frame = send(&mut plain, &mut p_st, 30_000);
    assert_eq!(frame.route, RouteType::Flood, "an unscoped node floods plain");
    assert!(frame.transport_codes.is_none());
}

// A DIRECT packet aimed at another next hop is released without being marked seen, so a later copy
// relays through us.
// The packet hash ignores route and path, so recording it would suppress both the relay that names us
// and the sender's FLOOD fallback.
#[cfg(feature = "repeater")]
#[test]
fn released_direct_not_seen() {
    let rptr = ident(5, Role::Repeater);
    let rpk = rptr.public_key();
    let frame = |route: RouteType, hops: Vec<u8>| {
        Frame {
            route,
            payload_type: PayloadType::TxtMsg as u8,
            version: 0,
            transport_codes: None,
            path: Path::new(1, hops).unwrap(),
            payload: vec![0x99; 20], // a DM between two other nodes
        }
        .serialize()
        .unwrap()
    };

    enum Second {
        RelayThroughUs,
        FloodFallback,
    }

    let cases = [
        ("the relay that names us", vec![0xEE, rpk[0]], Second::RelayThroughUs),
        ("the sender's flood fallback", vec![0xEE], Second::FloodFallback),
    ];

    for (label, first_hops, second) in cases {
        let (mut eng, mut state) = NodeEngine::<MeshCoreProto>::new(rptr.clone(), Config::default());

        // The first copy names another next hop, so we are not on its route
        let mut out = Vec::new();
        eng.handle(
            &mut state,
            Input::RawRx {
                frame: &frame(RouteType::Direct, first_hops),
                meta: None,
                now: 0,
            },
            &mut out,
        );
        assert!(
            out.iter().all(|o| !matches!(o, Output::Tx { .. })),
            "{label}: not the next hop, so the copy is released"
        );

        let next = match second {
            Second::RelayThroughUs => frame(RouteType::Direct, vec![rpk[0]]),
            Second::FloodFallback => frame(RouteType::Flood, Vec::new()),
        };
        let mut out = Vec::new();
        eng.handle(
            &mut state,
            Input::RawRx {
                frame: &next,
                meta: None,
                now: 1,
            },
            &mut out,
        );
        let tx = out
            .iter()
            .find_map(|o| match o {
                Output::Tx { frame, .. } => Some(frame),
                _ => None,
            })
            .unwrap_or_else(|| panic!("{label}: the second copy is forwarded"));
        if matches!(second, Second::RelayThroughUs) {
            let g = Frame::parse(&tx.bytes).unwrap();
            assert_eq!(
                g.path.hop_count(),
                0,
                "{label}: our hop is removed and the frame re-emitted"
            );
        }
    }
}

// A FLOOD copy a path-dependent gate blocks (here the unscoped hop cap) is not marked forward-seen,
// so a later copy on a passable path relays.
// Dispatch and forward use separate rings, so a group text a subscribed repeater can decrypt is
// dispatched exactly once across the two copies, and an undecryptable one never.
#[cfg(feature = "repeater")]
#[test]
fn gated_flood_relays_better_copy() {
    let ch = GroupChannel::from_psk(&[0x55u8; 16]).unwrap();
    let with_ch = || Config {
        channels: vec![ch.clone()],
        ..Config::default()
    };

    // A sender posts a group text, and its FLOOD GRP_TXT frame comes off the wire
    // The name is printable, so the post passes the well-formed text check.
    let named = Identity::from_seed(&[1; 32], Role::Chat, b"sender".to_vec(), 2).unwrap();
    let (mut sender, mut s_state) = MeshCoreProto::new(named, with_ch());
    let mut s_out = Vec::new();
    sender
        .build(
            Command::SendGroupText {
                channel_idx: 0,
                text: b"hello mesh".to_vec(),
                timestamp: Some(1),
                token: None,
            },
            &mut s_state,
            0,
            &mut s_out,
        )
        .unwrap();
    let post = Frame::parse(&reply_bytes(&s_out)).unwrap();

    // A DM between two other nodes: undecryptable here, so a pure relay candidate
    let dm = Frame {
        route: RouteType::Flood,
        payload_type: PayloadType::TxtMsg as u8,
        version: 0,
        transport_codes: None,
        path: Path::new(1, Vec::new()).unwrap(),
        payload: vec![0x99; 20],
    };

    // The channel MAC and the dedup key both ignore the path, so it varies freely per copy
    let with_path = |built: &Frame, hops: Vec<u8>| {
        let header = Frame {
            route: built.route,
            payload_type: built.payload_type,
            version: built.version,
            transport_codes: built.transport_codes,
            path: Path::new(1, hops).unwrap(),
            payload: Vec::new(),
        };
        header.serialize_with_payload(&built.payload).unwrap()
    };
    // Count content deliveries only, not the per-reception RawRxLog monitor feed
    let deliveries = |out: &[Output<MeshCoreProto>]| {
        out.iter()
            .filter(|o| matches!(o, Output::Deliver(ev) if !matches!(ev, Event::RawRxLog { .. })))
            .count()
    };

    for (label, built, surfaced) in [
        ("a subscribed group post", post, 1usize),
        ("an undecryptable DM", dm, 0),
    ] {
        let mut rid = ident(2, Role::Repeater);
        rid.forward.flood_max_unscoped = 2; // a path at or over 2 hops is dropped
        let (mut eng, mut state) = NodeEngine::<MeshCoreProto>::new(rid, with_ch());

        // Copy 1 arrives at the hop cap: the gate blocks the relay
        let mut out = Vec::new();
        eng.handle(
            &mut state,
            Input::RawRx {
                frame: &with_path(&built, vec![0xAA, 0xBB]),
                meta: None,
                now: 0,
            },
            &mut out,
        );
        assert_eq!(deliveries(&out), surfaced, "{label}: surfaced once, or not at all");
        assert!(
            out.iter().all(|o| !matches!(o, Output::Tx { .. })),
            "{label}: the over-cap copy is not relayed"
        );

        // Copy 2 of the same packet arrives under the cap: not re-surfaced, but now relayed
        let mut out = Vec::new();
        eng.handle(
            &mut state,
            Input::RawRx {
                frame: &with_path(&built, vec![0xCC]),
                meta: None,
                now: 1,
            },
            &mut out,
        );
        assert_eq!(deliveries(&out), 0, "{label}: the better copy is not re-surfaced");
        assert!(
            out.iter().any(|o| matches!(o, Output::Tx { .. })),
            "{label}: the better-pathed copy relays through us"
        );
    }
}

// Under an advert burst on a radio-equipped repeater, QoS sheds excess flood adverts at their ceiling
// while direct relays and local sends still pass, and the `qos` admin CLI configures and reports it.
#[cfg(feature = "repeater")]
#[test]
fn qos_advert_ceiling_sheds_while_direct_passes() {
    use crate::airtime::{Modem, RadioConfig};
    use crate::proto::meshcore::advert::Advert;

    let rid = ident(2, Role::Repeater);
    let cfg = Config {
        radio: Some(Modem::Lora(RadioConfig::default())),
        max_airtime_per_minute_ms: 6_000,
        ..Config::default()
    };
    let (mut eng, mut state) = NodeEngine::<MeshCoreProto>::new(rid.clone(), cfg);

    // Send 8 distinct valid signed flood adverts from different peers at t = 0..80 ms
    let mut relayed_advs = 0usize;
    for i in 10u8..18 {
        let peer = ident(i, Role::Chat);
        let mut adv = Advert::from_fields(
            peer.public_key(),
            100 + u32::from(i),
            Role::Chat,
            None,
            None,
            None,
            b"peer",
        );
        adv.signature = peer.sign(&adv.signed_region());
        let frame = Frame::originate(
            RouteType::Flood,
            PayloadType::Advert,
            Path::new(1, Vec::new()).unwrap(),
            adv.serialize(),
        );
        let raw = frame.serialize().unwrap();
        let mut out = Vec::new();
        eng.handle(
            &mut state,
            Input::RawRx {
                frame: &raw,
                meta: None,
                now: u64::from(i) * 10,
            },
            &mut out,
        );
        if out.iter().any(|o| matches!(o, Output::Tx { .. })) {
            relayed_advs += 1;
        }
    }
    assert!(
        relayed_advs > 0 && relayed_advs < 8,
        "advert burst partially shed: {relayed_advs}"
    );
    assert!(eng.protocol().qos().stats(mesh_qos::QosClass::FloodAdvert).shed_ceil > 0);

    // A direct data frame routed through this repeater still passes
    let direct_frame = Frame {
        route: RouteType::Direct,
        payload_type: PayloadType::TxtMsg as u8,
        version: 0,
        transport_codes: None,
        path: Path::new(1, vec![rid.public_key()[0], 0xEE]).unwrap(),
        payload: vec![0xAA; 24],
    };
    let direct_raw = direct_frame.serialize().unwrap();
    let mut out = Vec::new();
    eng.handle(
        &mut state,
        Input::RawRx {
            frame: &direct_raw,
            meta: None,
            now: 200,
        },
        &mut out,
    );
    let direct_tx = out.iter().find_map(|o| match o {
        Output::Tx { frame, .. } => Some(frame),
        _ => None,
    });
    let direct_tx = direct_tx.expect("direct relay passes while advert band is saturated");
    assert_eq!(direct_tx.qos.band, mesh_qos::TxBand::DirectData);

    // Admin CLI round-trip emits SettingChanged + QosRadioChanged and shows up in config_diff
    let mut out = Vec::new();
    eng.handle(
        &mut state,
        Input::AppCmd {
            cmd: Command::RunCli {
                line: b"qos class fadv min=10 max=20".to_vec(),
                token: None,
            },
            now: 300,
        },
        &mut out,
    );
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Deliver(Event::SettingChanged(NodeSetting::QosOverrides(_)))))
    );
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Deliver(Event::QosRadioChanged(_))))
    );
    assert!(
        eng.config_diff()
            .iter()
            .any(|l| l.starts_with("qos class fadv min=10 max=20"))
    );

    // CBOR persistence round-trip for QoS ConfigRecord variants
    #[cfg(feature = "records")]
    {
        use crate::records::{ConfigRecord, ConfigValue};
        for setting in [
            NodeSetting::QosMode(mesh_qos::QosMode::Monitor),
            NodeSetting::QosFlags(mesh_qos::QosFlags(
                mesh_qos::QosFlags::ADMISSION | mesh_qos::QosFlags::PACING,
            )),
            NodeSetting::QosOverrides(eng.protocol().qos().overrides()),
        ] {
            let rec = ConfigRecord::from_setting(&setting).expect("persistable");
            let bytes = minicbor::to_vec(&rec).unwrap();
            let decoded: ConfigRecord = minicbor::decode(&bytes).unwrap();
            assert_eq!(decoded.value.to_setting_checked(), Some(setting));
        }
        assert_eq!(ConfigValue::QosMode(99).to_setting_checked(), None);
    }
}

// DIRECT TRACE relays go through QoS admission in the Bulk band instead of bypassing as Local
#[cfg(feature = "repeater")]
#[test]
fn trace_relay_uses_bulk_qos_band() {
    use crate::airtime::{Modem, RadioConfig};

    let rid = ident(0x41, Role::Repeater);
    let cfg = Config {
        radio: Some(Modem::Lora(RadioConfig::default())),
        max_airtime_per_minute_ms: 6_000,
        ..Config::default()
    };
    let (mut eng, mut state) = NodeEngine::<MeshCoreProto>::new(rid.clone(), cfg);
    // TRACE payload: tag(4) + auth(4) + flags(1) + path_hashes([our_hash, next_hash])
    let mut payload = vec![0u8; 9];
    payload[0] = 0x11;
    payload.push(rid.public_key()[0]);
    payload.push(0x99);
    let trace_frame = Frame {
        route: RouteType::Direct,
        payload_type: PayloadType::Trace as u8,
        version: 0,
        transport_codes: None,
        path: Path::empty(1).unwrap(),
        payload,
    };
    let raw = trace_frame.serialize().unwrap();
    let mut out = Vec::new();
    eng.handle(
        &mut state,
        Input::RawRx {
            frame: &raw,
            meta: Some(RxMeta {
                rssi_dbm: Some(-70),
                snr_db: Some(5.0),
                freq_err_hz: None,
            }),
            now: 100,
        },
        &mut out,
    );
    let tx = out
        .iter()
        .find_map(|o| match o {
            Output::Tx { frame, .. } => Some(frame),
            _ => None,
        })
        .expect("trace relay emitted");
    assert_eq!(tx.qos.band, mesh_qos::TxBand::Bulk);
    assert!(tx.qos.admitted);
    assert_eq!(eng.protocol().qos().stats(mesh_qos::QosClass::Bulk).admitted_total(), 1);
}
