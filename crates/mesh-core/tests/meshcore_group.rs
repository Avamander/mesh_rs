//! Group channel (GRP_TXT) send/receive through the public MeshCore API: config, origination,
//! ingest, own-echo suppression, and a pinned wire vector of a relayed frame.

use mesh_core::Action;
use mesh_core::MeshProtocol;
use mesh_core::proto::meshcore::advert::Role;
use mesh_core::proto::meshcore::header::{Frame, Path, PayloadType};
use mesh_core::proto::meshcore::identity::Identity;
use mesh_core::proto::meshcore::{Command, Config, Event, GroupChannel, MeshCoreProto, State};

fn node(seed: u8, role: Role, name: &[u8]) -> (MeshCoreProto, State) {
    // path_hash_size 1, upstream's default 1-byte path hashes
    let id = Identity::from_seed(&[seed; 32], role, name.to_vec(), 1).unwrap();
    MeshCoreProto::new(id, Config::default())
}

fn group_event(out: &[Action<Event>]) -> Option<(u8, Vec<u8>, u32, Vec<u8>)> {
    out.iter().find_map(|a| match a {
        Action::Deliver(Event::GroupText {
            channel_hash,
            name,
            timestamp,
            text,
            ..
        }) => Some((*channel_hash, name.clone(), *timestamp, text.clone())),
        _ => None,
    })
}

fn group_data_event(out: &[Action<Event>]) -> Option<(u8, u16, Vec<u8>)> {
    out.iter().find_map(|a| match a {
        Action::Deliver(Event::GroupData {
            channel_hash,
            data_type,
            data,
            ..
        }) => Some((*channel_hash, *data_type, data.clone())),
        _ => None,
    })
}

fn reply_frame(out: &[Action<Event>]) -> Frame {
    let bytes = out
        .iter()
        .find_map(|a| match a {
            Action::Reply(f) => Some(f.bytes.clone()),
            _ => None,
        })
        .expect("a Reply frame was produced");
    Frame::parse(&bytes).expect("reply frame parses")
}

fn has_rebroadcast(out: &[Action<Event>]) -> bool {
    out.iter().any(|a| matches!(a, Action::Rebroadcast(_)))
}

/// The two group broadcast kinds, driven through one helper
#[derive(Clone, Copy, Debug)]
enum Kind {
    Txt,
    Data,
}

/// Post `body` on the node's channel 0 as `kind` and return the flooded frame
fn post(kind: Kind, proto: &mut MeshCoreProto, st: &mut State, body: &[u8]) -> Frame {
    let cmd = match kind {
        Kind::Txt => Command::SendGroupText {
            channel_idx: 0,
            text: body.to_vec(),
            timestamp: None,
            token: None,
        },
        Kind::Data => Command::SendGroupData {
            channel_idx: 0,
            data_type: 0x07,
            data: body.to_vec(),
            direct_path: None,
            token: None,
        },
    };
    let mut out = Vec::new();
    proto.build(cmd, st, 0, &mut out).unwrap();
    reply_frame(&out)
}

/// Whether a group broadcast of `kind` was surfaced as an event
fn surfaced(kind: Kind, out: &[Action<Event>]) -> bool {
    match kind {
        Kind::Txt => group_event(out).is_some(),
        Kind::Data => group_data_event(out).is_some(),
    }
}

// A group post originates on the matching channel and a node sharing the channel decrypts: a text
// surfaces as GroupText with our folded name, body and timestamp, a datagram as GroupData with its
// data-type and blob. Both flood by default, and a datagram may follow an explicit DIRECT route.
#[test]
fn send_receive_roundtrip() {
    enum Expect {
        Text(Vec<u8>),
        Data(u16, Vec<u8>),
    }

    let mut gps = Vec::new();
    gps.extend_from_slice(&59_437_000_i32.to_le_bytes()); // lat * 1e6
    gps.extend_from_slice(&24_745_000_i32.to_le_bytes()); // lon * 1e6
    gps.extend_from_slice(&30_i16.to_le_bytes()); // altitude

    type Case = (&'static str, [u8; 16], PayloadType, Option<Vec<u8>>, Command, Expect);
    let cases: [Case; 3] = [
        (
            "a text post",
            [0x11; 16],
            PayloadType::GrpTxt,
            None,
            Command::SendGroupText {
                channel_idx: 0,
                text: b"hello channel".to_vec(),
                timestamp: None,
                token: None,
            },
            Expect::Text(b"hello channel".to_vec()),
        ),
        (
            "a flooded datagram",
            [0x11; 16],
            PayloadType::GrpData,
            None,
            Command::SendGroupData {
                channel_idx: 0,
                data_type: 0x0123,
                data: gps.clone(),
                direct_path: None,
                token: None,
            },
            Expect::Data(0x0123, gps),
        ),
        (
            "a datagram steered along an explicit route",
            [0x44; 16],
            PayloadType::GrpData,
            Some(vec![0xAB, 0xCD]), // a 2-hop DIRECT route in 1-byte path hashes
            Command::SendGroupData {
                channel_idx: 0,
                data_type: 0x0234,
                data: b"steered".to_vec(),
                direct_path: Some(Path::new(1, vec![0xAB, 0xCD]).unwrap()),
                token: None,
            },
            Expect::Data(0x0234, b"steered".to_vec()),
        ),
    ];

    for (label, psk, kind, route, cmd, want) in cases {
        let hash = GroupChannel::from_psk(&psk).unwrap().channel_hash();
        let (mut alice, mut a_state) = node(1, Role::Chat, b"alice");
        a_state.add_channel(GroupChannel::from_psk(&psk).unwrap());
        alice.set_unix_time(424_242);
        let (mut bob, mut b_state) = node(2, Role::Chat, b"bob");
        b_state.add_channel(GroupChannel::from_psk(&psk).unwrap());

        let mut a_out = Vec::new();
        alice.build(cmd, &mut a_state, 0, &mut a_out).unwrap();
        let mut frame = reply_frame(&a_out);
        assert_eq!(frame.payload_kind(), Some(kind), "{label}");
        assert_eq!(
            frame.payload[0], hash,
            "{label}: the payload leads with the channel hash"
        );
        match &route {
            None => assert!(frame.route.is_flood(), "{label}: floods"),
            Some(hops) => {
                assert!(frame.route.is_direct(), "{label}: routed DIRECT");
                assert_eq!(frame.path.hops(), hops, "{label}: the supplied route is used verbatim");
            }
        }

        // A DIRECT datagram is read only where its route ends, so bob receives it from the last
        // relay with the hops consumed. The post then decrypts on the channel whatever its route.
        if route.is_some() {
            frame.path = Path::empty(1).unwrap();
        }
        let mut b_out = Vec::new();
        bob.ingest_first(frame, None, &mut b_state, 0, &mut b_out);
        match want {
            Expect::Text(body) => assert_eq!(
                group_event(&b_out),
                Some((hash, b"alice".to_vec(), 424_242, body)),
                "{label}"
            ),
            Expect::Data(data_type, blob) => {
                assert_eq!(group_data_event(&b_out), Some((hash, data_type, blob)), "{label}")
            }
        }
    }
}

// Two configured channels can collide on the 1-byte wire hash, so the event's channel_idx names
// the channel whose MAC verified and a message is not mis-attributed to the other one.
#[test]
fn colliding_hashes_use_mac() {
    // Precomputed collision: both PSKs hash (SHA-256 first byte) to the same channel id
    let psk_a = [0x11u8; 16];
    let mut psk_b = [0x22u8; 16];
    (psk_b[0], psk_b[1]) = (0x01, 0xB1);
    let hash = GroupChannel::from_psk(&psk_a).unwrap().channel_hash();
    assert_eq!(
        GroupChannel::from_psk(&psk_b).unwrap().channel_hash(),
        hash,
        "the PSK pair must collide on the wire hash, the premise of this test"
    );

    // Bob holds both colliding channels, Alice only the second (psk_b)
    let (mut alice, mut a_state) = node(1, Role::Chat, b"alice");
    a_state.add_channel(GroupChannel::from_psk(&psk_b).unwrap());
    let (mut bob, mut b_state) = node(2, Role::Chat, b"bob");
    b_state.add_channel(GroupChannel::from_psk(&psk_a).unwrap());
    b_state.add_channel(GroupChannel::from_psk(&psk_b).unwrap());

    let channel_idx = |out: &[Action<Event>]| {
        out.iter()
            .find_map(|a| match a {
                Action::Deliver(Event::GroupText { channel_idx, .. }) => Some(*channel_idx),
                _ => None,
            })
            .expect("a GroupText event was delivered")
    };

    // Alice's message decrypts only under psk_b: at Bob's table index 1, not hash-first 0
    let mut a_out = Vec::new();
    alice
        .build(
            Command::SendGroupText {
                channel_idx: 0,
                text: b"on the second channel".to_vec(),
                timestamp: None,
                token: None,
            },
            &mut a_state,
            0,
            &mut a_out,
        )
        .unwrap();
    let mut b_out = Vec::new();
    bob.ingest_first(reply_frame(&a_out), None, &mut b_state, 0, &mut b_out);
    assert_eq!(
        channel_idx(&b_out),
        1,
        "the channel whose MAC verified, not the first hash match"
    );

    // A message under psk_a lands on index 0
    let (mut carol, mut c_state) = node(3, Role::Chat, b"carol");
    c_state.add_channel(GroupChannel::from_psk(&psk_a).unwrap());
    let mut c_out = Vec::new();
    carol
        .build(
            Command::SendGroupText {
                channel_idx: 0,
                text: b"on the first channel".to_vec(),
                timestamp: None,
                token: None,
            },
            &mut c_state,
            0,
            &mut c_out,
        )
        .unwrap();
    let mut b_out = Vec::new();
    bob.ingest_first(reply_frame(&c_out), None, &mut b_state, 0, &mut b_out);
    assert_eq!(channel_idx(&b_out), 0);
}

// A group flood for a channel we don't hold is ignored, for GRP_TXT and GRP_DATA: no matching hash
// surfaces nothing, and a different-key channel sharing the hash fails the MAC too.
#[test]
fn unknown_channel_ignored() {
    for kind in [Kind::Txt, Kind::Data] {
        let (mut alice, mut a_state) = node(1, Role::Chat, b"alice");
        a_state.add_channel(GroupChannel::from_psk(&[0x22u8; 16]).unwrap());
        // Each reception decodes its own frame from the one transmission
        let wire = post(kind, &mut alice, &mut a_state, b"secret").serialize().unwrap();
        let rx = || Frame::parse(&wire).unwrap();

        // Bob has no channels at all: nothing to decrypt with
        let (mut bob, mut b_state) = node(2, Role::Chat, b"bob");
        let mut b_out = Vec::new();
        bob.ingest_first(rx(), None, &mut b_state, 0, &mut b_out);
        assert!(!surfaced(kind, &b_out), "{kind:?}: no channel configured -> ignored");

        // Bob has an unrelated channel, and on a hash collision the MAC under it fails
        b_state.add_channel(GroupChannel::from_psk(&[0x99u8; 16]).unwrap());
        let mut b_out = Vec::new();
        bob.ingest_first(rx(), None, &mut b_state, 0, &mut b_out);
        assert!(!surfaced(kind, &b_out), "{kind:?}: wrong channel key -> ignored");
    }
}

// A node must not surface, nor as a repeater re-flood, its own group flood echoing back through the
// mesh, for either GRP_TXT or GRP_DATA.
// The same frame delivered to a peer still surfaces, since
// the suppression keys on our just-sent echo rather than on the channel.
#[test]
fn own_echo_suppressed() {
    let psk = [0x33u8; 16];
    let hash = GroupChannel::from_psk(&psk).unwrap().channel_hash();

    for kind in [Kind::Txt, Kind::Data] {
        // Repeater so forwarding is otherwise enabled: the echo must be dropped, not rebroadcast
        let (mut alice, mut a_state) = node(1, Role::Repeater, b"alice");
        a_state.add_channel(GroupChannel::from_psk(&psk).unwrap());
        // Each reception decodes its own frame from the one transmission
        let wire = post(kind, &mut alice, &mut a_state, b"loopback").serialize().unwrap();
        let rx = || Frame::parse(&wire).unwrap();

        // The flood echoes back to Alice: suppressed (no event) and not re-flooded
        let mut echo_out = Vec::new();
        alice.ingest_first(rx(), None, &mut a_state, 0, &mut echo_out);
        assert!(!surfaced(kind, &echo_out), "{kind:?}: own echo is not re-surfaced");
        assert!(
            !has_rebroadcast(&echo_out),
            "{kind:?}: own echo is consumed, not re-flooded"
        );

        // The identical frame reaching a peer on the same channel still surfaces normally
        let (mut bob, mut b_state) = node(2, Role::Chat, b"bob");
        b_state.add_channel(GroupChannel::from_psk(&psk).unwrap());
        let mut b_out = Vec::new();
        bob.ingest_first(rx(), None, &mut b_state, 0, &mut b_out);
        match kind {
            Kind::Txt => assert_eq!(
                group_event(&b_out),
                Some((hash, b"alice".to_vec(), 0, b"loopback".to_vec())),
                "a peer still receives the same group text"
            ),
            Kind::Data => assert_eq!(
                group_data_event(&b_out),
                Some((hash, 0x07, b"loopback".to_vec())),
                "a peer still receives the same datagram"
            ),
        }
    }
}

// A repeater on the channel both surfaces a peer's group flood and re-floods it: group messages are
// broadcasts, and only our own echo is held back.
// Without the `repeater` feature, the message is surfaced without rebroadcasting.
#[test]
fn repeater_refloods_foreign() {
    let psk = [0x44u8; 16];

    let (mut alice, mut a_state) = node(1, Role::Chat, b"alice");
    a_state.add_channel(GroupChannel::from_psk(&psk).unwrap());
    let mut a_out = Vec::new();
    alice
        .build(
            Command::SendGroupText {
                channel_idx: 0,
                text: b"relay me".to_vec(),
                timestamp: None,
                token: None,
            },
            &mut a_state,
            0,
            &mut a_out,
        )
        .unwrap();
    let frame = reply_frame(&a_out);

    let (mut rptr, mut r_state) = node(9, Role::Repeater, b"rptr");
    r_state.add_channel(GroupChannel::from_psk(&psk).unwrap());
    let mut r_out = Vec::new();
    rptr.ingest_first(frame, None, &mut r_state, 0, &mut r_out);

    assert!(group_event(&r_out).is_some(), "repeater surfaces the group text");
    assert_eq!(
        has_rebroadcast(&r_out),
        cfg!(feature = "repeater"),
        "repeater re-floods a foreign group broadcast"
    );
}

// Golden vector: a GRP_TXT relayed over two hops on a made-up channel, with a multi-byte UTF-8
// sender name. The pinned bytes come from an independent AES-128-ECB and HMAC-SHA256 reference.
// The encoder reproduces them and the full receive pipeline recovers the message from them.
#[test]
fn relayed_golden_vector() {
    use mesh_core::proto::meshcore::header::RouteType;
    use mesh_core::proto::meshcore::txt::TxtType;

    let psk = [
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
    ];
    let channel = GroupChannel::from_psk16(&psk);
    assert_eq!(channel.channel_hash(), 0xFC, "SHA-256(psk)[0]");

    let name = "🐙tester".as_bytes();
    let payload = channel
        .build(TxtType::Plain, 0, 1_750_000_000, name, b"Hello mesh!")
        .unwrap();
    let relayed = Path::new(1, vec![0xA1, 0xB2]).unwrap();
    let wire = Frame::originate(RouteType::Flood, PayloadType::GrpTxt, relayed, payload)
        .serialize()
        .unwrap();
    assert_eq!(
        wire,
        hex("1502A1B2FC8BF08DDA833F3BAA2ADB32CF2DBF06C3CE151307B394E98B1A56F97E75B1021E8AA7"),
        "header, path, channel hash, MAC and ciphertext"
    );

    let (mut me, mut state) = node(7, Role::Chat, b"me");
    state.add_channel(channel);

    let frame = Frame::parse(&wire).unwrap();
    assert_eq!(frame.payload_kind(), Some(PayloadType::GrpTxt));
    assert_eq!(frame.path.hops(), [0xA1, 0xB2]);

    let mut out = Vec::new();
    me.ingest_first(frame, None, &mut state, 0, &mut out);

    let (channel_hash, name_out, timestamp, text) =
        group_event(&out).expect("the relayed frame decodes to a GroupText");
    assert_eq!(channel_hash, 0xFC);
    assert_eq!(timestamp, 1_750_000_000);
    assert_eq!(name_out, name);
    assert_eq!(text, b"Hello mesh!");
}

// GRP_DATA frames contain binary data and are never surfaced as GroupText: the payload type alone
// selects the decoding, so the same payload reads as text under GRP_TXT but not GRP_DATA.
#[test]
fn data_not_decoded_as_text() {
    use mesh_core::proto::meshcore::header::{Path, RouteType};
    use mesh_core::proto::meshcore::txt::TxtType;

    let psk = [0x55u8; 16];
    let ch = GroupChannel::from_psk(&psk).unwrap();
    let payload = ch.build(TxtType::Plain, 0, 42, b"alice", b"data?").unwrap();

    let framed = |ptype: PayloadType| Frame {
        route: RouteType::Flood,
        payload_type: ptype as u8,
        version: 0,
        transport_codes: None,
        path: Path::empty(1).unwrap(),
        payload: payload.clone(),
    };

    let (mut rptr, mut r_state) = node(9, Role::Repeater, b"rptr");
    r_state.add_channel(GroupChannel::from_psk(&psk).unwrap());

    // Tagged GRP_TXT, the payload decodes to text on this channel
    let mut txt_out = Vec::new();
    rptr.ingest_first(framed(PayloadType::GrpTxt), None, &mut r_state, 0, &mut txt_out);
    assert_eq!(
        group_event(&txt_out).map(|m| m.1),
        Some(b"alice".to_vec()),
        "the payload is a valid GRP_TXT for this channel"
    );

    // The identical payload tagged GRP_DATA is not decoded as text
    let mut data_out = Vec::new();
    rptr.ingest_first(framed(PayloadType::GrpData), None, &mut r_state, 0, &mut data_out);
    assert!(
        group_event(&data_out).is_none(),
        "GRP_DATA must not be decoded as a text message"
    );
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
