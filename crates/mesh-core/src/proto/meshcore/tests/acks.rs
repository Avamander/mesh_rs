//! ACKs: CRC correlation to sent texts, multipart ACK wrappers, and foreign-ACK filtering

use super::*;
#[cfg(feature = "repeater")]
use crate::engine::{Input, NodeEngine, Output};

// A retransmit whose attempt wrapped past 3 reuses the same control byte, so its ACK CRC matches
// the original CRC.
// The ACK packet must differ on the wire, else repeaters dedup it as a replay.
#[test]
fn wrapped_attempt_distinct_hash() {
    let author = ident(1, Role::Chat).public_key();
    let (mut bob, st) = MeshCoreProto::new(ident(2, Role::Chat), Config::default());

    let msg = |attempt| txt::TxtMsg {
        timestamp: 1000,
        txt_type: txt::TxtType::Plain,
        attempt,
        sender_prefix: None,
        text: b"hi bob".to_vec(),
    };
    let mut ack_frame = |attempt| {
        let payload = bob.ack_payload(&author, &msg(attempt)).unwrap();
        Frame::parse(&bob.build_acks(&st, &author, payload)[0].bytes).unwrap()
    };
    let ack0 = ack_frame(0);
    let ack4 = ack_frame(4);

    // attempt 0 and attempt 4 collapse to the same control byte, hence the same 4-byte CRC ...
    assert_eq!(
        ack::parse_payload(&ack0.payload).unwrap(),
        ack::parse_payload(&ack4.payload).unwrap(),
    );
    // ... but the packets must not collide under the dedup hash
    assert_ne!(ack0.packet_hash8(), ack4.packet_hash8());
}

// With multi_acks and a cached return path, a DIRECT text is ACKed twice: a MULTIPART-wrapped
// duplicate (with its own packet hash, so dedup keeps it) ahead of the plain ACK, and the sender
// resolves on whichever arrives first.
#[test]
fn multi_acks_copy_first() {
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Chat);
    let (mut a_proto, mut a_state) = MeshCoreProto::new(alice.clone(), Config::default());
    let (mut b_proto, mut b_state) = MeshCoreProto::new(
        bob.clone(),
        Config {
            multi_acks: 1,
            ..Config::default()
        },
    );
    a_proto.set_unix_time(1000);

    // Mutual advert learning, then both sides hold a (zero-hop) return path to the other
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
    let mut b_adv = Vec::new();
    b_proto.build(Command::Advertise, &mut b_state, 11, &mut b_adv).unwrap();
    a_proto.ingest_first(
        Frame::parse(&reply_bytes(&b_adv)).unwrap(),
        None,
        &mut a_state,
        21,
        &mut Vec::new(),
    );
    a_state.set_out_path(&bob.public_key(), Path::empty(2).unwrap(), 25);
    b_state.set_out_path(&alice.public_key(), Path::empty(2).unwrap(), 25);

    // Alice sends DIRECT, and Bob replies with the multipart duplicate followed by the plain ACK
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
    let sent_crc = match deliver(&a_out) {
        Some(Event::Sent { crc: Some(crc), .. }) => *crc,
        other => panic!("expected an Event::Sent, got {other:?}"),
    };
    let mut b_out = Vec::new();
    b_proto.ingest_first(
        Frame::parse(&reply_bytes(&a_out)).unwrap(),
        None,
        &mut b_state,
        40,
        &mut b_out,
    );
    let (replies, pacing): (Vec<Frame>, Vec<TxPacing>) = b_out
        .iter()
        .filter_map(|a| match a {
            Action::Reply(f) => Some((Frame::parse(&f.bytes).ok()?, f.pacing)),
            _ => None,
        })
        .unzip();
    assert_eq!(replies.len(), 2, "one duplicate + the plain ACK");
    assert_eq!(pacing, [TxPacing::Origin, TxPacing::Hold { ms: 300 }]);
    assert_eq!(replies[0].payload_kind(), Some(PayloadType::Multipart));
    assert_eq!(replies[0].payload[0], (1 << 4) | PayloadType::Ack as u8);
    assert_eq!(replies[1].payload_kind(), Some(PayloadType::Ack));
    assert!(replies[0].route.is_direct() && replies[1].route.is_direct());
    assert_eq!(
        &replies[0].payload[1..],
        &replies[1].payload[..],
        "both copies have the same ACK payload"
    );
    assert_ne!(
        replies[0].packet_hash8(),
        replies[1].packet_hash8(),
        "the wrapper byte keeps the duplicate from being deduped as a replay"
    );

    // The duplicate alone resolves Alice's pending send: the first ACK is a plain Event::Ack
    let mut replies = replies.into_iter();
    let mut a_out2 = Vec::new();
    a_proto.ingest_first(replies.next().unwrap(), None, &mut a_state, 50, &mut a_out2);
    assert!(
        delivered(&a_out2)
            .iter()
            .any(|e| matches!(e, Event::Ack { crc } if *crc == sent_crc))
    );

    // The following plain-ACK copy, same CRC, surfaces as Event::AckRepeated with the running total
    let mut a_out3 = Vec::new();
    a_proto.ingest_first(replies.next().unwrap(), None, &mut a_state, 60, &mut a_out3);
    assert!(
        delivered(&a_out3)
            .iter()
            .any(|e| matches!(e, Event::AckRepeated { crc, count } if *crc == sent_crc && *count == 2)),
        "the second copy of the ACK is counted, not re-delivered as a fresh Ack"
    );
    assert!(
        !delivered(&a_out3).iter().any(|e| matches!(e, Event::Ack { .. })),
        "a repeat ACK must not surface as another Event::Ack"
    );
}

// The CRC in Event::Sent equals the returned Event::Ack's CRC, so an app correlates without
// re-deriving.
// For attempt > 3 the [0x00, attempt] tail leaves the tracked CRC covering the canonical inner.
#[test]
fn crc_matches_sent_event() {
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Chat);
    let (mut a_proto, mut a_state) = MeshCoreProto::new(alice, Config::default());
    let (mut b_proto, mut b_state) = MeshCoreProto::new(bob.clone(), Config::default());
    a_proto.set_unix_time(1000);

    // Bob learns Alice (resolves her 1-byte src hash + caches the DM secret)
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
    // ...and Alice learns Bob, so she can open the DM-framed PATH return that contains his ACK
    let mut b_adv = Vec::new();
    b_proto.build(Command::Advertise, &mut b_state, 11, &mut b_adv).unwrap();
    a_proto.ingest_first(
        Frame::parse(&reply_bytes(&b_adv)).unwrap(),
        None,
        &mut a_state,
        21,
        &mut Vec::new(),
    );

    // Alice sends, and build surfaces the expected ACK CRC via Event::Sent alongside the frame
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
    let sent_crc = match deliver(&a_out) {
        Some(Event::Sent { crc: Some(crc), .. }) => *crc,
        other => panic!("expected an Event::Sent, got {other:?}"),
    };

    // Bob receives the DM and emits an ACK frame
    let mut b_out = Vec::new();
    b_proto.ingest_first(
        Frame::parse(&reply_bytes(&a_out)).unwrap(),
        None,
        &mut b_state,
        40,
        &mut b_out,
    );

    // Alice ingests Bob's ACK, giving an Event::Ack whose crc matches the one stored at send time
    let mut a_ack_out = Vec::new();
    a_proto.ingest_first(
        Frame::parse(&reply_bytes(&b_out)).unwrap(),
        None,
        &mut a_state,
        50,
        &mut a_ack_out,
    );
    let events = delivered(&a_ack_out);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Ack { crc } if *crc == sent_crc)),
        "incoming ACK CRC must match the Event::Sent CRC from the send path (got {events:?})"
    );
    // The PATH return that contained the ACK also sets Alice's direct route to Bob
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::PathLearned { peer } if *peer == bob.public_key())),
        "the flood text's reply sets the sender's return path"
    );
    assert!(
        a_state.contact(&bob.public_key()).unwrap().out_path.is_some(),
        "the learned out_path is cached so the next send goes DIRECT"
    );

    // Round 2: with the route cached, Alice's next send goes DIRECT and Bob replies with a bare
    // ACK. Attempt 5 does not fit the control byte, so build() appends it as the tail [0x00, 5].
    let mut a_out2 = Vec::new();
    a_proto
        .build(
            Command::SendText {
                txt_type: txt::TxtType::Plain,
                attempt: 5,
                timestamp: None,
                to: bob.public_key(),
                text: b"hi again".to_vec(),
                token: None,
            },
            &mut a_state,
            60_000,
            &mut a_out2,
        )
        .unwrap();
    let sent_crc2 = match deliver(&a_out2) {
        Some(Event::Sent { crc: Some(crc), .. }) => *crc,
        other => panic!("expected an Event::Sent, got {other:?}"),
    };
    let sent = Frame::parse(&reply_bytes(&a_out2)).unwrap();
    assert!(sent.route.is_direct());
    let mut b_out2 = Vec::new();
    b_proto.ingest_first(sent, None, &mut b_state, 70, &mut b_out2);
    let reply = Frame::parse(&reply_bytes(&b_out2)).unwrap();
    assert_eq!(
        reply.payload_kind(),
        Some(PayloadType::Ack),
        "a DIRECT text produces a bare ACK, not a path return"
    );

    let mut a_ack_out2 = Vec::new();
    a_proto.ingest_first(reply, None, &mut a_state, 80, &mut a_ack_out2);
    assert!(
        delivered(&a_ack_out2)
            .iter()
            .any(|e| matches!(e, Event::Ack { crc } if *crc == sent_crc2)),
        "the extended-attempt ACK CRC must match the tracked expected_ack"
    );
}

// A retransmit's ACK arriving on the PATH-return path reports the announced CRC, as the standalone
// path does, and the reply also sets the sender's route.
#[test]
fn path_return_announced_crc() {
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Chat);
    let (mut a_proto, mut a_state) = MeshCoreProto::new(alice, Config::default());
    let (mut b_proto, mut b_state) = MeshCoreProto::new(bob.clone(), Config::default());
    a_proto.set_unix_time(1000);

    // Mutual advert learning (DM secrets and identities, with no route cached from an advert)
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
    let mut b_adv = Vec::new();
    b_proto.build(Command::Advertise, &mut b_state, 11, &mut b_adv).unwrap();
    a_proto.ingest_first(
        Frame::parse(&reply_bytes(&b_adv)).unwrap(),
        None,
        &mut a_state,
        21,
        &mut Vec::new(),
    );

    // Alice sends and it FLOODs, no route cached, so capture the announced (attempt-0) CRC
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
            1_000,
            &mut a_out,
        )
        .unwrap();
    let sent_crc = match deliver(&a_out) {
        Some(Event::Sent { crc: Some(crc), .. }) => *crc,
        other => panic!("expected an Event::Sent, got {other:?}"),
    };

    // The original is "lost": the retransmit fires at the entry's (fallback) deadline instead.
    // Attempt 1 FLOODs again (no route yet) and puts a distinct CRC (crcs[1]) on the wire.
    let due = a_state.pending_acks[0].deadline;
    let mut retx_out = Vec::new();
    a_proto.tick(&mut a_state, due, &mut retx_out);
    assert_eq!(a_state.pending_acks[0].attempt, 1);
    let wire_crc = a_state.pending_acks[0].crcs[1];
    assert_ne!(wire_crc, sent_crc, "attempt 1's CRC differs from attempt 0's");
    let retx = Frame::parse(&reply_bytes(&retx_out)).unwrap();
    assert!(
        retx.route.is_flood(),
        "the retransmit floods, so Bob replies with a PATH return, not a bare ACK"
    );

    // Bob receives only the retransmit (attempt 1) and returns a PATH-return ACK (crc1)
    let mut b_out = Vec::new();
    b_proto.ingest_first(retx, None, &mut b_state, 2_000, &mut b_out);
    let reply = Frame::parse(&reply_bytes(&b_out)).unwrap();
    assert_eq!(
        reply.payload_kind(),
        Some(PayloadType::Path),
        "a FLOOD text produces a PATH return containing the ACK"
    );

    // Alice ingests it on the PATH-return path: the ACK reports the announced (Sent) CRC, not crc1
    let mut a_ack_out = Vec::new();
    a_proto.ingest_first(reply, None, &mut a_state, 3_000, &mut a_ack_out);
    let events = delivered(&a_ack_out);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Ack { crc } if *crc == sent_crc)),
        "the PATH-return ACK reports the Sent CRC, not the attempt-1 wire CRC (got {events:?})"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, Event::Ack { crc } if *crc == wire_crc)),
        "the raw wire CRC must never surface"
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::PathLearned { peer } if *peer == bob.public_key())),
        "the flood text's reply also sets the sender's return path"
    );
    assert!(
        a_state.pending_acks.is_empty(),
        "the PATH-return ACK resolved the pending send"
    );
}

// A multipart ACK (PAYLOAD_TYPE_MULTIPART wrapping an ACK) surfaces the inner CRC, stripping the
// control byte. An ACK surfaces only when it resolves one of our own pending sends.
#[test]
fn multipart_inner_crc() {
    let (mut proto, mut state) = MeshCoreProto::new(ident(9, Role::Chat), Config::default());
    let crc = [0xDE, 0xAD, 0xBE, 0xEF];

    // multipart wire form: payload[0] = (remaining << 4) | inner_type, then the inner bytes
    let multi = |inner_type: u8, inner: &[u8]| {
        let mut payload = vec![(2u8 << 4) | inner_type]; // remaining = 2
        payload.extend_from_slice(inner);
        Frame {
            route: RouteType::Direct, // multipart ACKs are sent DIRECT, never flooded
            payload_type: PayloadType::Multipart as u8,
            version: 0,
            transport_codes: None,
            path: Path::empty(1).unwrap(),
            payload,
        }
    };

    // Nothing is pending yet, so a foreign DM's ACK has a CRC matching no send of ours
    let foreign = [0x11, 0x22, 0x33, 0x44];
    let plain_ack = Frame {
        route: RouteType::Direct,
        payload_type: PayloadType::Ack as u8,
        version: 0,
        transport_codes: None,
        path: Path::empty(1).unwrap(),
        payload: vec![0x11, 0x22, 0x33, 0x44, 0, 0], // crc(4) || attempt || extra
    };
    let mut out = Vec::new();
    proto.ingest_first(plain_ack, None, &mut state, 0, &mut out);
    assert!(
        deliver(&out).is_none(),
        "an ACK matching no pending send must not be reported as ours"
    );
    let mut out = Vec::new();
    proto.ingest_first(multi(PayloadType::Ack as u8, &foreign), None, &mut state, 0, &mut out);
    assert!(
        deliver(&out).is_none(),
        "a relayed multipart ACK matching no pending send must not be reported as ours"
    );

    // Seed a pending send whose ACK CRC matches this frame's CRC.
    // A mis-parsed CRC, folding in the control byte, would not match the seed and would surface nothing.
    assert!(
        state.track_pending_ack([2u8; 32], 1000, b"x".to_vec(), 0, crc, 10_000, TxTag(0), 0),
        "seed a pending send the ACK can resolve"
    );

    let mut out = Vec::new();
    proto.ingest_first(multi(PayloadType::Ack as u8, &crc), None, &mut state, 0, &mut out);
    match deliver(&out) {
        Some(Event::Ack { crc: got }) => {
            assert_eq!(*got, crc, "CRC is payload[1..5], not the control byte + payload[1..4]");
        }
        other => panic!("expected an Ack event, got {other:?}"),
    }

    // A multipart wrapping a non-ACK inner type yields no ACK (only the ACK variant is defined)
    let mut out = Vec::new();
    proto.ingest_first(multi(PayloadType::TxtMsg as u8, &crc), None, &mut state, 0, &mut out);
    assert!(deliver(&out).is_none(), "non-ACK multipart must not emit an Ack");

    // Too short for control byte + 4-byte CRC, so no ACK
    let mut out = Vec::new();
    proto.ingest_first(multi(PayloadType::Ack as u8, &[1, 2, 3]), None, &mut state, 0, &mut out);
    assert!(deliver(&out).is_none(), "truncated multipart ACK must not emit an Ack");
}

// Relaying a DIRECT ACK with multi_acks on prepends that many MULTIPART-wrapped copies, remaining
// nibbles counting down, each a distinct packet hash, for plain and MULTIPART ACK next hops.
// The first copy waits one random direct retransmit delay, every later one 300 ms more, the plain ACK
// last.
#[cfg(feature = "repeater")]
#[test]
fn relayed_direct_multi_copies() {
    let rptr = ident(5, Role::Repeater);
    let rpk = rptr.public_key();

    // A DIRECT frame whose next hop is us (2-byte hashes) and one further hop, addressed elsewhere
    let routed = |payload_type: PayloadType, payload: Vec<u8>| {
        let mut hops = Vec::new();
        hops.extend_from_slice(&rpk[..2]); // next hop = us
        hops.extend_from_slice(&[0xEE, 0xFF]); // then the following hop
        Frame {
            route: RouteType::Direct,
            payload_type: payload_type as u8,
            version: 0,
            transport_codes: None,
            path: Path::new(2, hops).unwrap(),
            payload,
        }
    };
    let relay = |multi_acks: u8, frame: Frame| -> (Vec<Frame>, Vec<TxPacing>) {
        let (mut r, mut st) = MeshCoreProto::new(rptr.clone(), Config::default());
        r.build(
            Command::Configure(NodeSetting::MultiAcks(multi_acks)),
            &mut st,
            0,
            &mut Vec::new(),
        )
        .unwrap();
        let mut out = Vec::new();
        r.ingest_first(frame, None, &mut st, 1, &mut out);
        out.iter()
            .filter_map(|a| match a {
                Action::Rebroadcast(f) => Some((Frame::parse(&f.bytes).unwrap(), f.pacing)),
                _ => None,
            })
            .unzip()
    };
    let delay = TxPacing::Relay { after_ms: 0 };
    let step = TxPacing::Hold { ms: 300 };

    // Plain DIRECT ACK with multi_acks on: the MULTIPART duplicate precedes the plain relay, both
    // path-advanced.
    let (relays, pacing) = relay(1, routed(PayloadType::Ack, vec![1, 2, 3, 4]));
    assert_eq!(relays.len(), 2, "one duplicate + one plain relay");
    assert_eq!(
        pacing,
        vec![delay, step],
        "the copy waits the random retransmit delay, the plain ACK follows 300 ms later"
    );
    assert_eq!(
        relays[0].payload_kind(),
        Some(PayloadType::Multipart),
        "duplicate first"
    );
    assert_eq!(
        relays[0].payload[0],
        (1 << 4) | PayloadType::Ack as u8,
        "remaining = 1, ACK inner"
    );
    assert_eq!(&relays[0].payload[1..], &[1, 2, 3, 4], "wraps the ACK payload");
    assert_eq!(relays[1].payload_kind(), Some(PayloadType::Ack), "then the plain ACK");
    assert_eq!(relays[1].payload, vec![1, 2, 3, 4]);
    for f in &relays {
        assert_eq!(f.path.hop_count(), 1, "our hop is removed from the path");
        assert_eq!(f.path.first(), Some(&[0xEE, 0xFF][..]));
    }

    // multi_acks = 2: the wrapped copies count down remaining = 2, 1, then the plain ACK
    let (relays, pacing) = relay(2, routed(PayloadType::Ack, vec![1, 2, 3, 4]));
    assert_eq!(relays.len(), 3, "two duplicates + one plain relay");
    assert_eq!(relays[0].payload[0], (2 << 4) | PayloadType::Ack as u8);
    assert_eq!(relays[1].payload[0], (1 << 4) | PayloadType::Ack as u8);
    assert_eq!(relays[2].payload_kind(), Some(PayloadType::Ack));
    assert_eq!(pacing, vec![delay, step, step], "one random delay, then 300 ms steps");

    // A MULTIPART ACK next hop is unwrapped to a plain ACK and gets the same duplicate treatment,
    // after waiting for copies still due from the sender (remaining + 1, 300 ms apart).
    let mut wrapped = vec![(1 << 4) | PayloadType::Ack as u8];
    wrapped.extend_from_slice(&[9, 9, 9, 9]);
    let (relays, pacing) = relay(1, routed(PayloadType::Multipart, wrapped));
    assert_eq!(relays.len(), 2, "an unwrapped multipart ACK also gets a duplicate");
    assert_eq!(relays[0].payload_kind(), Some(PayloadType::Multipart));
    assert_eq!(relays[1].payload_kind(), Some(PayloadType::Ack));
    assert_eq!(relays[1].payload, vec![9, 9, 9, 9]);
    assert_eq!(
        pacing,
        vec![TxPacing::Relay { after_ms: 600 }, step],
        "the random delay is offset by the two copies in flight"
    );

    // With multi_acks off the relay is a single plain copy after the random retransmit delay
    let (relays, pacing) = relay(0, routed(PayloadType::Ack, vec![1, 2, 3, 4]));
    assert_eq!(relays.len(), 1, "no duplicate when multi_acks is off");
    assert_eq!(relays[0].payload_kind(), Some(PayloadType::Ack));
    assert_eq!(pacing, vec![delay]);

    // Through the seen table, the wrapped copies of one ACK are relayed once and the plain ACK once, so a relay
    // sends 2 * (multi_acks + 1) frames however many copies it receives.
    let cfg = Config {
        multi_acks: 2,
        ..Config::default()
    };
    let (mut eng, mut st) = NodeEngine::<MeshCoreProto>::new(rptr.clone(), cfg);
    let copy = |remaining: u8| {
        routed(
            PayloadType::Multipart,
            vec![(remaining << 4) | PayloadType::Ack as u8, 1, 2, 3, 4],
        )
    };
    let mut sent = Vec::new();
    for (now, frame) in [copy(2), copy(1), routed(PayloadType::Ack, vec![1, 2, 3, 4])]
        .iter()
        .enumerate()
    {
        let mut out = Vec::new();
        eng.handle(
            &mut st,
            Input::RawRx {
                frame: &frame.serialize().unwrap(),
                meta: None,
                now: now as u64 * 300,
            },
            &mut out,
        );
        sent.push(out.iter().filter(|o| matches!(o, Output::Tx { .. })).count());
    }
    assert_eq!(sent, [3, 0, 3]);

    // An ACK of our own send is not relayed, even when we are its next hop
    let (mut r, mut st) = MeshCoreProto::new(rptr.clone(), Config::default());
    assert!(st.track_pending_ack([2u8; 32], 1000, b"x".to_vec(), 0, [1, 2, 3, 4], 10_000, TxTag(0), 0));
    let mut out = Vec::new();
    r.ingest_first(routed(PayloadType::Ack, vec![1, 2, 3, 4]), None, &mut st, 1, &mut out);
    assert!(matches!(deliver(&out), Some(Event::Ack { crc: [1, 2, 3, 4] })));
    assert!(!out.iter().any(|a| matches!(a, Action::Rebroadcast(_))));
}
