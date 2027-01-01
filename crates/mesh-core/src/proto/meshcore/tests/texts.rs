//! Text DM tests: send/receive round-trips, typing rules, and PATH-return learning

use super::*;

// Decrypt a PATH-return reply and parse its [path_len || path || extra_type || extra] body
fn open_path_return(proto: &MeshCoreProto, st: &State, peer: &[u8; 32], reply: &Frame) -> path::PathInfo {
    assert_eq!(reply.payload_kind(), Some(PayloadType::Path));
    let secret = proto.shared_with(st, peer).unwrap();
    path::parse(&dm::mac_then_decrypt(&secret, &reply.payload[2..]).unwrap()).unwrap()
}

// SendTextToPrefix resolves the 6-byte companion prefix against the node-global contact table
// (learned from adverts, not any per-connection cache) and sends exactly like a keyed SendText.
#[test]
fn send_to_prefix_resolves() {
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Chat);
    let (mut a_proto, mut a_state) = MeshCoreProto::new(alice.clone(), Config::default());
    let (mut b_proto, mut b_state) = MeshCoreProto::new(bob.clone(), Config::default());

    // Alice learns Bob from his advert (and Bob learns Alice, so he can resolve her DM src hash)
    let mut adv_out = Vec::new();
    b_proto
        .build(Command::Advertise, &mut b_state, 10, &mut adv_out)
        .unwrap();
    a_proto.ingest_first(
        Frame::parse(&reply_bytes(&adv_out)).unwrap(),
        None,
        &mut a_state,
        20,
        &mut Vec::new(),
    );
    let mut a_adv = Vec::new();
    a_proto.build(Command::Advertise, &mut a_state, 11, &mut a_adv).unwrap();
    b_proto.ingest_first(
        Frame::parse(&reply_bytes(&a_adv)).unwrap(),
        None,
        &mut b_state,
        21,
        &mut Vec::new(),
    );

    // Send by Bob's 6-byte prefix: it resolves to his full key and frames the DM
    let mut prefix = [0u8; 6];
    prefix.copy_from_slice(&bob.public_key()[..6]);
    let mut out = Vec::new();
    a_proto
        .build(
            Command::SendTextToPrefix {
                dest_prefix: prefix,
                text: b"hi".to_vec(),
                token: Some(9),
                txt_type: txt::TxtType::Plain,
                attempt: 0,
                timestamp: None,
            },
            &mut a_state,
            30,
            &mut out,
        )
        .unwrap();
    assert!(matches!(deliver(&out), Some(Event::Sent { token: Some(9), .. })));
    let frame = Frame::parse(&reply_bytes(&out)).unwrap();
    let mut b_out = Vec::new();
    b_proto.ingest_first(frame, None, &mut b_state, 40, &mut b_out);
    assert!(
        matches!(deliver(&b_out), Some(Event::Text { from, .. }) if *from == alice.public_key()),
        "the prefix-addressed DM decrypts at the resolved contact"
    );
}

// A flood text exchange sets routes in both directions: the sender replies to a flooded PATH
// return with a DIRECT extra-less PATH return, and a DIRECT path return gets no reciprocal (no
// ping-pong).
#[test]
fn flood_sets_both_paths() {
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Chat);
    // multi_acks off leaves a single plain DIRECT ACK without the default's MULTIPART duplicate
    let cfg = || Config {
        multi_acks: 0,
        ..Config::default()
    };
    let (mut a_proto, mut a_state) = MeshCoreProto::new(alice.clone(), cfg());
    let (mut b_proto, mut b_state) = MeshCoreProto::new(bob.clone(), cfg());
    a_proto.set_unix_time(1000);

    // Mutual advert learning, so each side can open the other's DM-framed path returns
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

    // Alice floods a text, and Bob replies with the flooded PATH return containing the ACK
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
    let mut b_out = Vec::new();
    b_proto.ingest_first(
        Frame::parse(&reply_bytes(&a_out)).unwrap(),
        None,
        &mut b_state,
        40,
        &mut b_out,
    );

    // Alice ingests it: she learns her route to Bob AND emits the reciprocal, a DIRECT-routed
    // extra-less PATH return.
    let mut a_out2 = Vec::new();
    a_proto.ingest_first(
        Frame::parse(&reply_bytes(&b_out)).unwrap(),
        None,
        &mut a_state,
        50,
        &mut a_out2,
    );
    assert!(a_state.contact(&bob.public_key()).unwrap().out_path.is_some());
    let recip = Frame::parse(&reply_bytes(&a_out2)).unwrap();
    assert!(recip.route.is_direct(), "the reciprocal is sent DIRECT");
    let info = open_path_return(&a_proto, &a_state, &bob.public_key(), &recip);
    // Parsing keeps only the low nibble, so the raw byte is read from the plaintext.
    // Upstream writes the no-extra filler as 0xFF, and ZephCore drops a PATH whose extra type is not 1, 3 or 0xFF.
    let secret = a_proto.shared_with(&a_state, &bob.public_key()).unwrap();
    let plain = dm::mac_then_decrypt(&secret, &recip.payload[2..]).unwrap();
    assert_eq!(
        plain[1 + info.path.hops().len()],
        0xFF,
        "the reciprocal has no extra, only the peer's return path"
    );

    // Bob ingests the reciprocal: he learns his route to Alice, and emits no further reply
    let mut b_out2 = Vec::new();
    b_proto.ingest_first(recip, None, &mut b_state, 60, &mut b_out2);
    assert!(
        delivered(&b_out2)
            .iter()
            .any(|e| matches!(e, Event::PathLearned { peer } if *peer == alice.public_key()))
    );
    assert!(
        b_state.contact(&alice.public_key()).unwrap().out_path.is_some(),
        "one flood exchange leaves both directions direct-routable"
    );
    assert!(
        !b_out2.iter().any(|a| matches!(a, Action::Reply(_))),
        "a DIRECT path return gets no reciprocal (no ping-pong)"
    );

    // With both routes cached, Alice's next text goes DIRECT and Bob's ACK comes back DIRECT over
    // his cached return path, not as a mesh-wide flood.
    let mut a_out3 = Vec::new();
    a_proto
        .build(
            Command::SendText {
                txt_type: txt::TxtType::Plain,
                attempt: 0,
                timestamp: None,
                to: bob.public_key(),
                text: b"hi again".to_vec(),
                token: None,
            },
            &mut a_state,
            70_000,
            &mut a_out3,
        )
        .unwrap();
    let sent = Frame::parse(&reply_bytes(&a_out3)).unwrap();
    assert!(sent.route.is_direct());
    let mut b_out3 = Vec::new();
    b_proto.ingest_first(sent, None, &mut b_state, 80, &mut b_out3);
    let ack = Frame::parse(&reply_bytes(&b_out3)).unwrap();
    assert_eq!(ack.payload_kind(), Some(PayloadType::Ack));
    assert!(
        ack.route.is_direct(),
        "the ACK takes the cached return path instead of flooding"
    );
}

// The app's timestamp and attempt fold into the message so the ACK CRC matches.
// Retries reuse the timestamp with an incremented attempt, so SEND_CONFIRMED matches a retransmit.
#[test]
fn ack_crc_folds_attempt() {
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Chat);
    let (mut a_proto, mut a_state) = MeshCoreProto::new(alice.clone(), Config::default());
    let (mut b_proto, mut b_state) = MeshCoreProto::new(bob.clone(), Config::default());
    a_proto.set_unix_time(9999); // node clock, deliberately not the app timestamp below

    // Bob learns Alice so he can resolve her src hash and DM secret to ACK her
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
    // Alice learns Bob, so she can open the DM-framed PATH return that contains his ACK
    let mut b_adv = Vec::new();
    b_proto.build(Command::Advertise, &mut b_state, 11, &mut b_adv).unwrap();
    a_proto.ingest_first(
        Frame::parse(&reply_bytes(&b_adv)).unwrap(),
        None,
        &mut a_state,
        21,
        &mut Vec::new(),
    );

    // The app resends attempt 2 of a message it stamped 1000 (a retry)
    let mut a_out = Vec::new();
    a_proto
        .build(
            Command::SendText {
                to: bob.public_key(),
                text: b"retry me".to_vec(),
                token: None,
                txt_type: txt::TxtType::Plain,
                attempt: 2,
                timestamp: Some(1000),
            },
            &mut a_state,
            30_000,
            &mut a_out,
        )
        .unwrap();
    let sent_crc = match deliver(&a_out) {
        Some(Event::Sent { crc: Some(crc), .. }) => *crc,
        other => panic!("expected Event::Sent, got {other:?}"),
    };
    // The surfaced CRC reflects the app's attempt, so a retry does not collide with attempt 0
    assert_ne!(
        sent_crc,
        ack::ack_crc(
            &txt::build(1000, txt::TxtType::Plain, 0, b"retry me"),
            &alice.public_key()
        ),
        "the app's attempt is folded into the CRC, so a retry gets its own"
    );

    // Bob receives the retry: the wire frame has the app's timestamp, not the node clock
    let mut b_out = Vec::new();
    b_proto.ingest_first(
        Frame::parse(&reply_bytes(&a_out)).unwrap(),
        None,
        &mut b_state,
        40,
        &mut b_out,
    );
    assert!(matches!(
        deliver(&b_out),
        Some(Event::Text { timestamp, .. }) if *timestamp == 1000
    ));

    // Bob's ACK has the CRC the app stored, so SEND_CONFIRMED matches the retry
    let mut a_ack_out = Vec::new();
    a_proto.ingest_first(
        Frame::parse(&reply_bytes(&b_out)).unwrap(),
        None,
        &mut a_state,
        50,
        &mut a_ack_out,
    );
    assert!(
        delivered(&a_ack_out)
            .iter()
            .any(|e| matches!(e, Event::Ack { crc } if *crc == sent_crc))
    );
}

// SendText rejects SIGNED_PLAIN originations because their ACKs would never match.
// A tokenless rejection emits no event, while a tokened one also delivers a SendFailed with the token.
#[test]
fn signed_plain_rejected() {
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Chat);
    let (mut a_proto, mut a_state) = MeshCoreProto::new(alice, Config::default());
    a_state.contacts.push(ContactInfo {
        public_key: bob.public_key(),
        name: contact_name(&[]),
        role: Role::Chat,
        flags: 0,
        last_advert_ts: 0,
        lastmod: 0,
        last_seen: 0,
        last_active: None,
        last_dm_secs: None,
        sync_since: 0,
        shared_secret: None,
        out_path: None,
        advert_payload: None,
        gps: None,
    });
    let signed_plain = |token| Command::SendText {
        to: bob.public_key(),
        text: b"hi".to_vec(),
        token,
        txt_type: txt::TxtType::SignedPlain,
        attempt: 0,
        timestamp: None,
    };

    // No token: the caller receives the error, and nothing else is emitted
    let mut out = Vec::new();
    let err = a_proto
        .build(signed_plain(None), &mut a_state, 0, &mut out)
        .unwrap_err();
    assert_eq!(err, ProtoError::Unsupported);
    assert!(out.is_empty(), "a rejected send emits no frame");
    assert!(a_state.pending_acks.is_empty(), "nothing is ACK-tracked");

    // With a token: the same error, plus a SendFailed with the token
    let mut out = Vec::new();
    let result = a_proto.build(signed_plain(Some(0x1234)), &mut a_state, 0, &mut out);
    assert!(result.is_err(), "the caller receives the error");
    let Some(Event::SendFailed { token, reason }) = deliver(&out) else {
        panic!("expected Event::SendFailed with the token");
    };
    assert_eq!(*token, Some(0x1234));
    assert_eq!(*reason, SendFailReason::Unsupported);
    assert!(
        !out.iter().any(|a| matches!(a, Action::Reply(_))),
        "nothing went on the air"
    );
    assert!(a_state.pending_acks.is_empty(), "nothing is ACK-tracked");
}

// Sending CLI_DATA through a companion Command re-stamps with the node clock, so a stale app
// timestamp cannot trip the recipient's replay window. It delivers as CommandData, never ACKed.
#[test]
fn cli_data_restamped() {
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Chat);
    let (mut a_proto, mut a_state) = resident_node(alice, Config::default());
    let (mut b_proto, mut b_state) = resident_node(bob.clone(), Config::default());
    a_proto.set_unix_time(9999); // node clock, which replaces the app timestamp for CLI_DATA

    // Bob learns Alice so he can resolve her src hash and DM secret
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

    let mut a_out = Vec::new();
    a_proto
        .build(
            Command::SendText {
                to: bob.public_key(),
                text: b"reboot".to_vec(),
                token: None,
                txt_type: txt::TxtType::CliData,
                attempt: 0,
                timestamp: Some(1000),
            },
            &mut a_state,
            30_000,
            &mut a_out,
        )
        .unwrap();

    // An untracked send: no CRC, not retransmitting, and nothing left in the pending table
    match deliver(&a_out) {
        Some(Event::Sent {
            crc, retransmitting, ..
        }) => {
            assert_eq!(*crc, None, "CLI_DATA is never ACKed, so it has no CRC");
            assert!(!*retransmitting, "an un-ACKed send is not tracked for retransmit");
        }
        other => panic!("expected Event::Sent, got {other:?}"),
    }
    assert!(
        a_state.pending_acks.is_empty(),
        "CLI_DATA must not occupy the pending-ACK table"
    );

    // Bob decrypts it as a CommandData stamped with Alice's node clock (9999), not her app's 1000,
    // and returns no ACK.
    let mut b_out = Vec::new();
    b_proto.ingest_first(
        Frame::parse(&reply_bytes(&a_out)).unwrap(),
        None,
        &mut b_state,
        40,
        &mut b_out,
    );
    assert!(matches!(
        deliver(&b_out),
        Some(Event::CommandData { timestamp, .. }) if *timestamp == 9999
    ));
    // A CLI text gets neither an ACK nor a flood PATH return, unlike PLAIN and SIGNED texts
    assert!(
        !b_out.iter().any(|a| matches!(a, Action::Reply(_))),
        "a non-admin's CLI_DATA produces no ACK and no PATH return"
    );
}

// A SIGNED_PLAIN DM (e.g. a room-server post push) is delivered as a SignedText event with the
// author prefix, and ACKed with a CRC keyed by OUR pubkey rather than the sender pubkey used for
// PLAIN.
#[test]
fn signed_ack_receiver_key() {
    let alice = ident(1, Role::Chat); // represents the room server (the DM sender)
    let bob = ident(2, Role::Chat); // us, the receiver
    let (mut a_proto, mut a_state) = MeshCoreProto::new(alice.clone(), Config::default());
    let (mut b_proto, mut b_state) = MeshCoreProto::new(bob.clone(), Config::default());

    // Bob learns Alice's identity (resolves the 1-byte source hash and caches the DM secret)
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

    // Build a SIGNED_PLAIN inner by hand: ts || control || sender_prefix(4) || text
    let mut inner = 1000u32.to_le_bytes().to_vec();
    inner.push((txt::TxtType::SignedPlain as u8) << 2); // attempt 0
    inner.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]); // author pubkey prefix
    inner.extend_from_slice(b"room post");

    let shared = a_proto.shared_with(&a_state, &bob.public_key()).unwrap();
    let dm = a_proto
        .build_dm(&a_state, &bob.public_key(), PayloadType::TxtMsg, &shared, &inner, false)
        .unwrap();

    let mut b_out = Vec::new();
    b_proto.ingest_first(
        Frame::parse(&dm.serialize().unwrap()).unwrap(),
        None,
        &mut b_state,
        40,
        &mut b_out,
    );

    // Delivered as SignedText with the sender prefix exposed
    match deliver(&b_out) {
        Some(Event::SignedText {
            from,
            timestamp,
            sender_prefix,
            text,
            ..
        }) => {
            assert_eq!(*from, alice.public_key());
            assert_eq!(*timestamp, 1000);
            assert_eq!(*sender_prefix, [0xAA, 0xBB, 0xCC, 0xDD]);
            assert_eq!(text, b"room post");
        }
        other => panic!("expected a SignedText event, got {other:?}"),
    }

    // The flood text gets a PATH return whose ACK extra is keyed with OUR (bob's) pubkey over the
    // full inner (prefix included), differing from the sender-keyed CRC PLAIN would use.
    let reply = Frame::parse(&reply_bytes(&b_out)).unwrap();
    let info = open_path_return(&b_proto, &b_state, &alice.public_key(), &reply);
    assert_eq!(info.extra_type, PayloadType::Ack as u8);
    let got = ack::parse_payload(&info.extra).unwrap();
    assert_eq!(got, ack::ack_crc(&inner, &bob.public_key()));
    assert_ne!(
        got,
        ack::ack_crc(&inner, &alice.public_key()),
        "SIGNED_PLAIN must not be keyed with the sender's pubkey"
    );
}

// A DM with malformed text or padding is dropped without a reply and leaves the sync position alone.
// Control bytes in a SIGNED_PLAIN sender prefix and an extended attempt are not malformed.
#[test]
fn malformed_text_dropped() {
    use txt::TxtType::{Plain, SignedPlain};
    /// Name, text type, bytes after the control byte, and the delivered text or `None` for a drop
    type Case<'a> = (&'a str, txt::TxtType, &'a [u8], Option<&'a [u8]>);

    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Chat);
    let (mut a_proto, mut a_state) = MeshCoreProto::new(alice.clone(), Config::default());
    let (mut b_proto, mut b_state) = MeshCoreProto::new(bob.clone(), Config::default());
    learn_each_other(&mut a_proto, &mut a_state, &mut b_proto, &mut b_state);
    let shared = a_proto.shared_with(&a_state, &bob.public_key()).unwrap();

    // MeshOS signature: magic, version, 8-byte key id and 64-byte signature
    let mut meshos = b"hi\0S\x01".to_vec();
    meshos.extend_from_slice(&[0xA5; 72]);
    let cases: [Case; 10] = [
        ("plain", Plain, b"hello", Some(b"hello")),
        ("tab and line break", Plain, b"a\tb\r\nc", Some(b"a\tb\r\nc")),
        ("extended attempt", Plain, b"hi\0\x04", Some(b"hi")),
        ("control prefix", SignedPlain, b"\0\x01\x02\xFFpost", Some(b"post")),
        ("invalid UTF-8", Plain, b"\xFF\xFE", None),
        ("control character", Plain, b"he\x02llo", None),
        ("junk after the NUL", Plain, b"hi\0\0junk", None),
        ("attempt then junk", Plain, b"hi\0\x04j", None),
        ("MeshOS signature", Plain, &meshos, None),
        ("signed with junk", SignedPlain, b"\xAA\xBB\xCC\xDDpost\0\0junk", None),
    ];
    let mut timestamp = 1000u32;
    for (name, txt_type, body, expected) in cases {
        timestamp += 1;
        let mut inner = timestamp.to_le_bytes().to_vec();
        inner.push((txt_type as u8) << 2);
        inner.extend_from_slice(body);
        let dm = a_proto
            .build_dm(&a_state, &bob.public_key(), PayloadType::TxtMsg, &shared, &inner, false)
            .unwrap();
        let sync_since = b_state.contact(&alice.public_key()).unwrap().sync_since;
        let mut out = Vec::new();
        b_proto.ingest_first(
            Frame::parse(&dm.serialize().unwrap()).unwrap(),
            None,
            &mut b_state,
            u64::from(timestamp),
            &mut out,
        );

        let text = delivered(&out).into_iter().find_map(|e| match e {
            Event::Text { text, .. } | Event::SignedText { text, .. } => Some(text.as_slice()),
            _ => None,
        });
        assert_eq!(text, expected, "{name}: delivered text");
        let replied = out.iter().any(|a| matches!(a, Action::Reply(_)));
        assert_eq!(replied, expected.is_some(), "{name}: reply");
        if expected.is_none() {
            let after = b_state.contact(&alice.public_key()).unwrap().sync_since;
            assert_eq!(after, sync_since, "{name}: sync position");
        }
    }
}
