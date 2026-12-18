//! Timer tests: deadlines, ACK-timeout estimation, and retransmit escalation

use super::*;
use crate::airtime::RadioConfig;

const LOCAL_ADVERT_INTERVAL_MS: Instant = 60 * 60 * 1000;
const SELF_ADVERT_INTERVAL_MS: Instant = 24 * 60 * 60 * 1000;

fn test_cfg() -> Config {
    Config {
        local_advert_interval: Some(LOCAL_ADVERT_INTERVAL_MS),
        self_advert_interval: Some(SELF_ADVERT_INTERVAL_MS),
        ..Config::default()
    }
}

// True when an action is a Reply containing a frame of the given payload type
fn reply_kind(out: &[Action<Event>], kind: PayloadType) -> bool {
    out.iter().any(|a| match a {
        Action::Reply(f) => Frame::parse(&f.bytes).map(|g| g.payload_kind()) == Ok(Some(kind)),
        _ => false,
    })
}

// Protocol timers schedule the soonest event, a pending ACK retransmit ahead of periodic adverts
#[test]
fn next_deadline_soonest() {
    // (role, the only deadline while idle)
    let cases = [(Role::Chat, None), (Role::Repeater, Some(SELF_ADVERT_INTERVAL_MS))];
    for (role, idle_deadline) in cases {
        let (mut proto, mut state) = resident_node(ident(1, role), test_cfg());
        // Disable the zero-hop local-advert timer so the flood advert is the only one scheduled
        state.last_local_advert = Instant::MAX - LOCAL_ADVERT_INTERVAL_MS;
        assert_eq!(proto.next_deadline(&state), idle_deadline, "idle deadline for {role:?}");

        let mut send_out = Vec::new();
        proto
            .build(
                Command::SendText {
                    txt_type: txt::TxtType::Plain,
                    attempt: 0,
                    timestamp: None,
                    to: ident(2, Role::Chat).public_key(),
                    text: b"x".to_vec(),
                    token: None,
                },
                &mut state,
                1_000,
                &mut send_out,
            )
            .unwrap();
        let flood_timeout = proto.est_ack_timeout_ms(reply_bytes(&send_out).len(), true, 0);
        assert_eq!(
            proto.next_deadline(&state),
            Some(
                1_000u64
                    .saturating_add(flood_timeout)
                    .saturating_add(KEYUP_ANCHOR_FALLBACK_MS)
            ),
            "the pending retransmit (at its unarmed fallback) is the soonest event for {role:?}"
        );
    }
}

// A resident favourite arms no expiry wakeup, since only an explicit Delete removes one and the
// deadline could never fire. A plain contact beside it arms one.
#[test]
fn next_deadline_skips_favourite() {
    let (proto, mut state) = MeshCoreProto::new(ident(1, Role::Chat), Config::default());
    state.contacts.push(ContactInfo {
        public_key: [0xAA; 32],
        name: contact_name(b"alice"),
        role: Role::Chat,
        flags: 1, // favourite
        last_advert_ts: 0,
        lastmod: 0,
        last_seen: 1_000,
        last_active: None,
        last_dm_secs: None,
        sync_since: 0,
        shared_secret: None,
        out_path: None,
        advert_payload: None,
        gps: None,
    });
    assert_eq!(
        proto.next_deadline(&state),
        None,
        "only a favourite resident: no expiry wake scheduled"
    );

    state.contacts.push(ContactInfo {
        public_key: [0xCC; 32],
        name: contact_name(b"carol"),
        role: Role::Chat,
        flags: 0,
        last_advert_ts: 0,
        lastmod: 0,
        last_seen: 1_000,
        last_active: None,
        last_dm_secs: None,
        sync_since: 0,
        shared_secret: None,
        out_path: None,
        advert_payload: None,
        gps: None,
    });
    assert_eq!(
        proto.next_deadline(&state),
        Some(1_000 + CONTACT_EXPIRY_MS),
        "a plain contact arms its expiry deadline"
    );
}

// A text DM with no ACK is retransmitted on the timeout with a bumped attempt (so the wire frame
// and its dedup hash change), and a matching ACK for any transmitted attempt stops retransmits.
#[test]
fn unacked_dm_retransmits() {
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Chat);
    let (mut a_proto, mut a_state) = resident_node(alice, test_cfg());
    a_proto.set_unix_time(1000);

    // Alice sends to Bob (she derives the DM secret on the fly, no advert needed)
    let mut a_out = Vec::new();
    a_proto
        .build(
            Command::SendText {
                txt_type: txt::TxtType::Plain,
                attempt: 0,
                timestamp: None,
                to: bob.public_key(),
                text: b"hi".to_vec(),
                token: None,
            },
            &mut a_state,
            0,
            &mut a_out,
        )
        .unwrap();
    let original = Frame::parse(&reply_bytes(&a_out)).unwrap();
    // The send FLOODs (no cached path), so the ACK wait is the flood timeout for this airtime
    let flood_timeout = a_proto.est_ack_timeout_ms(reply_bytes(&a_out).len(), true, 0);
    let sent_crc = match deliver(&a_out) {
        Some(Event::Sent { crc: Some(crc), .. }) => *crc,
        other => panic!("expected Event::Sent, got {other:?}"),
    };
    // The send is tracked unarmed: its frame is not on air yet, so its deadline is the fallback
    assert_eq!(a_state.pending_acks.len(), 1);
    assert_eq!(a_state.pending_acks[0].attempt, 0);
    assert!(!a_state.pending_acks[0].armed);
    assert_eq!(a_state.pending_acks[0].tx_tag, tx_tag(&reply_bytes(&a_out)));
    assert_eq!(
        a_state.pending_acks[0].deadline,
        flood_timeout.saturating_add(KEYUP_ANCHOR_FALLBACK_MS)
    );

    // The radio reports the frame on air at 2 s: the deadline re-anchors to key_up + timeout
    a_proto.note_tx_done(&mut a_state, tx_tag(&reply_bytes(&a_out)), 2_000);
    assert!(a_state.pending_acks[0].armed);
    let due = 2_000u64.saturating_add(flood_timeout);
    assert_eq!(a_state.pending_acks[0].deadline, due);
    assert_eq!(a_proto.next_deadline(&a_state), Some(due));

    // Before the anchored timeout: no retransmit
    let mut quiet = Vec::new();
    a_proto.tick(&mut a_state, due - 1, &mut quiet);
    assert!(!quiet.iter().any(|a| matches!(a, Action::Reply(_))));

    // At the timeout: a retransmit goes out with attempt bumped to 1, distinct on the wire
    let mut retx_out = Vec::new();
    a_proto.tick(&mut a_state, due, &mut retx_out);
    let retx = Frame::parse(&reply_bytes(&retx_out)).unwrap();
    assert_eq!(retx.payload_kind(), Some(PayloadType::TxtMsg));
    assert_ne!(
        retx.packet_hash8(),
        original.packet_hash8(),
        "the retransmit must not dedup as the original"
    );
    assert_eq!(a_state.pending_acks[0].attempt, 1);
    // The retransmit re-enters unarmed: same-length FLOOD, so one timeout + grace from the tick
    assert!(!a_state.pending_acks[0].armed);
    assert_eq!(
        a_state.pending_acks[0].deadline,
        due.saturating_add(flood_timeout)
            .saturating_add(KEYUP_ANCHOR_FALLBACK_MS)
    );
    // It decrypts to the same text with the bumped attempt
    let shared = a_proto.shared_with(&a_state, &bob.public_key()).unwrap();
    let raw = dm::mac_then_decrypt(&shared, &retx.payload[2..]).unwrap();
    let msg = txt::parse(&raw).unwrap();
    assert_eq!(msg.text, b"hi");
    assert_eq!(msg.attempt, 1);

    // Bob ACKs the original (attempt-0) CRC.
    // The entry clears even though we are now on attempt 1,
    // because every transmitted CRC is retained for matching.
    let ack = Frame::originate(
        RouteType::Flood,
        PayloadType::Ack,
        Path::empty(2).unwrap(),
        ack::build_payload(sent_crc, 0, 0),
    );
    let mut ack_out = Vec::new();
    a_proto.ingest_first(
        Frame::parse(&ack.serialize().unwrap()).unwrap(),
        None,
        &mut a_state,
        6_000,
        &mut ack_out,
    );
    assert!(matches!(deliver(&ack_out), Some(Event::Ack { .. })));
    assert!(a_state.pending_acks.is_empty(), "a matching ACK stops retransmits");

    // No further retransmit once the message is acknowledged
    let mut after = Vec::new();
    a_proto.tick(&mut a_state, 100_000, &mut after);
    assert!(!after.iter().any(|a| matches!(a, Action::Reply(_))));
}

// An unACKed text DM is retransmitted at most up to MAX_TXT_ATTEMPT, then dropped
#[test]
fn unacked_dm_max_attempts() {
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Chat);
    let (mut a_proto, mut a_state) = resident_node(alice, test_cfg());
    a_proto.set_unix_time(1000);

    let mut out = Vec::new();
    a_proto
        .build(
            Command::SendText {
                txt_type: txt::TxtType::Plain,
                attempt: 0,
                timestamp: None,
                to: bob.public_key(),
                text: b"hi".to_vec(),
                token: None,
            },
            &mut a_state,
            0,
            &mut out,
        )
        .unwrap();

    // Step to each entry's own fallback deadline, with no key-up reported, so the progress
    // guarantee alone triggers every retransmit.
    for expected_attempt in 1..=MAX_TXT_ATTEMPT {
        let due = a_state.pending_acks[0].deadline;
        let mut o = Vec::new();
        a_proto.tick(&mut a_state, due, &mut o);
        assert!(
            reply_kind(&o, PayloadType::TxtMsg),
            "retransmit fires while attempts remain"
        );
        assert_eq!(a_state.pending_acks[0].attempt, expected_attempt);
    }
    // The next timeout, with attempts exhausted, drops the entry without retransmitting
    let due = a_state.pending_acks[0].deadline;
    let mut last = Vec::new();
    a_proto.tick(&mut a_state, due, &mut last);
    assert!(
        !last.iter().any(|a| matches!(a, Action::Reply(_))),
        "no retransmit past the max attempts"
    );
    assert!(
        a_state.pending_acks.is_empty(),
        "the entry is dropped after max attempts"
    );
}

// The ACK-retransmit wait scales monotonically with airtime, payload length, and route
#[test]
fn ack_timeout_scaling() {
    let cfg = Config {
        radio: Some(RadioConfig::default().into()),
        ..test_cfg()
    };
    let (proto, _state) = MeshCoreProto::new(ident(1, Role::Chat), cfg);
    // A 22-byte frame on the EU/UK Narrow preset is 312 ms of airtime
    assert_eq!(proto.est_ack_timeout_ms(22, true, 0), 5_492); // 500 + 16*312
    assert_eq!(proto.est_ack_timeout_ms(22, false, 0), 2_622); // 500 + (312*6 + 250)*1
    assert_eq!(proto.est_ack_timeout_ms(22, false, 2), 6_866); // 500 + (312*6 + 250)*3
    // More hops on a direct path, and a flood, each wait longer than a single-hop direct send
    assert!(proto.est_ack_timeout_ms(22, false, 2) > proto.est_ack_timeout_ms(22, false, 0));
    assert!(proto.est_ack_timeout_ms(22, true, 0) > proto.est_ack_timeout_ms(22, false, 0));
    // A longer payload (more airtime) strictly increases the deadline for either route
    assert!(proto.est_ack_timeout_ms(200, true, 0) > proto.est_ack_timeout_ms(22, true, 0));
    assert!(proto.est_ack_timeout_ms(200, false, 3) > proto.est_ack_timeout_ms(22, false, 0));
}

// build feeds the sent frame's route and on-wire path length into the recorded pending-ACK wait: a
// DIRECT multi-hop send waits longer than a short FLOOD, and the unarmed deadline adds the key-up
// grace.
// The per-hop factor is the hop count, as upstream masks `path_len & 63`, so a 2-byte-hash
// route waits as long as a 1-byte-hash route of the same hops.
#[test]
fn direct_multihop_deadline() {
    let bob = ident(2, Role::Chat);

    let cases = [
        ("a short flood send", None, 0usize, 0usize),
        (
            "a 1-byte-hash 2-hop path",
            Some(Path::new(1, vec![0xAA, 0xBB]).unwrap()),
            2,
            2,
        ),
        (
            "a 2-byte-hash 2-hop path",
            Some(Path::new(2, vec![0x11, 0x22, 0x33, 0x44]).unwrap()),
            4,
            2,
        ),
    ];

    let mut flood_deadline = None;
    for (label, out_path, path_bytes, hops) in cases {
        let (mut proto, mut state) = resident_node(ident(1, Role::Chat), test_cfg());
        let is_flood = out_path.is_none();
        if out_path.is_some() {
            state.contacts.push(ContactInfo {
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
                out_path,
                advert_payload: None,
                gps: None,
            });
        }
        let mut out = Vec::new();
        proto
            .build(
                Command::SendText {
                    txt_type: txt::TxtType::Plain,
                    attempt: 0,
                    timestamp: None,
                    to: bob.public_key(),
                    text: b"hi".to_vec(),
                    token: None,
                },
                &mut state,
                0,
                &mut out,
            )
            .unwrap();
        let bytes = reply_bytes(&out);
        let frame = Frame::parse(&bytes).unwrap();
        assert_eq!(frame.route.is_flood(), is_flood, "{label}");
        assert_eq!(usize::from(frame.path.hop_count()), hops, "{label}");
        assert_eq!(frame.path.hops().len(), path_bytes, "{label}: the on-wire path length");

        let est = proto.est_ack_timeout_ms(bytes.len(), is_flood, hops as u8);
        let entry = state.pending_acks.last().unwrap();
        assert_eq!(u64::from(entry.timeout_ms), est, "{label}");
        assert_eq!(
            entry.deadline,
            est.saturating_add(KEYUP_ANCHOR_FALLBACK_MS),
            "{label}: the unarmed deadline adds the key-up grace"
        );
        if hops != path_bytes {
            assert_ne!(
                est,
                proto.est_ack_timeout_ms(bytes.len(), is_flood, path_bytes as u8),
                "{label}: the wait tracks the hop count, not the byte length"
            );
        }
        match flood_deadline {
            None => flood_deadline = Some(entry.deadline),
            Some(flood) => assert!(
                entry.deadline > flood,
                "{label}: a multi-hop direct send waits longer than a short flood"
            ),
        }
    }
}

// ACK retransmit policy: the first retransmit retries DIRECT over the cached out_path (a path that
// lost one frame can be good), a later one escalates to FLOOD and clears the suspect path.
#[test]
fn retransmit_flood_escalation() {
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Chat);
    let (mut a_proto, mut a_state) = MeshCoreProto::new(alice, test_cfg());
    a_proto.set_unix_time(1000);

    // Bob has a known 2-hop out_path, so the original send and the first retransmit route DIRECT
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
        out_path: Some(Path::new(1, vec![0xAA, 0xBB]).unwrap()),
        advert_payload: None,
        gps: None,
    });

    let mut out = Vec::new();
    a_proto
        .build(
            Command::SendText {
                txt_type: txt::TxtType::Plain,
                attempt: 0,
                timestamp: None,
                to: bob.public_key(),
                text: b"hi".to_vec(),
                token: None,
            },
            &mut a_state,
            0,
            &mut out,
        )
        .unwrap();
    let original = Frame::parse(&reply_bytes(&out)).unwrap();
    assert!(
        original.route.is_direct(),
        "the original send routes DIRECT over the cached path"
    );

    // First retransmit (attempt 1): DIRECT over the cached out_path, which is retained
    let d1 = a_state.pending_acks[0].deadline;
    let mut r1 = Vec::new();
    a_proto.tick(&mut a_state, d1, &mut r1);
    let retx1 = Frame::parse(&reply_bytes(&r1)).unwrap();
    assert_eq!(a_state.pending_acks[0].attempt, 1);
    assert!(
        retx1.route.is_direct(),
        "the first retransmit retries DIRECT over the cached path"
    );
    assert_eq!(retx1.path.hop_count(), 2);
    assert!(
        a_state.contact(&bob.public_key()).unwrap().out_path.is_some(),
        "the path is kept after a single direct retry"
    );

    // Second retransmit (attempt 2): escalates to FLOOD and clears the suspect path
    let d2 = a_state.pending_acks[0].deadline;
    let mut r2 = Vec::new();
    a_proto.tick(&mut a_state, d2, &mut r2);
    let retx2 = Frame::parse(&reply_bytes(&r2)).unwrap();
    assert_eq!(a_state.pending_acks[0].attempt, 2);
    assert!(retx2.route.is_flood(), "a later retransmit escalates to FLOOD");
    assert!(
        a_state.contact(&bob.public_key()).unwrap().out_path.is_none(),
        "the suspect path is cleared so it is re-learned"
    );
}

// Build a plain text send at `now`, returning the emitted frame's bytes (the tx_tag input)
fn send_text(proto: &mut MeshCoreProto, state: &mut State, to: [u8; 32], now: Instant) -> Vec<u8> {
    let mut out = Vec::new();
    proto
        .build(
            Command::SendText {
                txt_type: txt::TxtType::Plain,
                attempt: 0,
                timestamp: None,
                to,
                text: b"hi".to_vec(),
                token: None,
            },
            state,
            now,
            &mut out,
        )
        .unwrap();
    reply_bytes(&out)
}

// Each attempt anchors to its own key-up: the retransmit replaces the stored tag, so a stale
// completion arms nothing while the new frame's does. Once anchored, no later completion moves it.
#[test]
fn attempt_key_up_anchor() {
    let (mut a_proto, mut a_state) = resident_node(ident(1, Role::Chat), test_cfg());
    a_proto.set_unix_time(1000);
    let first = send_text(&mut a_proto, &mut a_state, ident(2, Role::Chat).public_key(), 0);
    let est = a_proto.est_ack_timeout_ms(first.len(), true, 0);

    // Attempt 0 keys up at 1 s, and its anchored deadline fires the retransmit
    a_proto.note_tx_done(&mut a_state, tx_tag(&first), 1_000);
    let due = a_state.pending_acks[0].deadline;
    let mut retx_out = Vec::new();
    a_proto.tick(&mut a_state, due, &mut retx_out);
    let second = reply_bytes(&retx_out);
    assert_eq!(a_state.pending_acks[0].attempt, 1);
    assert!(!a_state.pending_acks[0].armed);
    assert_eq!(
        a_state.pending_acks[0].tx_tag,
        tx_tag(&second),
        "the retransmit stores its own frame's tag"
    );

    // A stale echo of attempt 0's completion arms nothing
    let fallback = a_state.pending_acks[0].deadline;
    a_proto.note_tx_done(&mut a_state, tx_tag(&first), due + 100);
    assert!(!a_state.pending_acks[0].armed);
    assert_eq!(a_state.pending_acks[0].deadline, fallback);

    // Attempt 1's own key-up anchors it
    a_proto.note_tx_done(&mut a_state, tx_tag(&second), due + 500);
    assert!(a_state.pending_acks[0].armed);
    let anchored = (due + 500).saturating_add(est);
    assert_eq!(
        a_state.pending_acks[0].deadline, anchored,
        "attempt 1's deadline is measured from attempt 1's key-up"
    );

    // The anchor never moves twice, and a completion matching no pending send schedules nothing
    a_proto.note_tx_done(&mut a_state, tx_tag(&second), due + 900);
    assert_eq!(a_state.pending_acks[0].deadline, anchored);
    a_proto.note_tx_done(&mut a_state, tx_tag(b"some other frame"), due + 1_000);
    assert_eq!(a_state.pending_acks[0].deadline, anchored);
}

// The driver-visible chain through the engine: AppCmd tracks the send unarmed, a tagged TxDone
// schedules it, and the ArmTimer moves to the key-up-anchored deadline scaled by the preset.
#[test]
fn engine_tx_done_arms_timer() {
    use crate::engine::{Input, NodeEngine, Output};

    // A non-default preset (SF7, fast), so it diverges from the default EU/UK Narrow (SF8) one
    let radio = RadioConfig {
        sf: 7,
        bw_hz: 250_000,
        cr_denom: 5,
        preamble: 8,
        explicit_header: true,
        crc: true,
    };
    let (eng, mut state) = NodeEngine::<MeshCoreProto>::new(ident(1, Role::Chat), test_cfg());
    let mut eng = eng.with_radio(radio.into());
    eng.set_cold_contacts(false);
    assert_eq!(
        eng.radio(),
        Some(radio.into()),
        "with_radio is the single source of truth"
    );
    let mut out = Vec::new();
    eng.handle(
        &mut state,
        Input::AppCmd {
            cmd: Command::SendText {
                txt_type: txt::TxtType::Plain,
                attempt: 0,
                timestamp: None,
                to: ident(2, Role::Chat).public_key(),
                text: b"hi".to_vec(),
                token: None,
            },
            now: 0,
        },
        &mut out,
    );
    let bytes = out
        .iter()
        .find_map(|o| match o {
            Output::Tx { frame, .. } => Some(frame.bytes.clone()),
            _ => None,
        })
        .expect("the send emits a Tx frame");
    assert!(!state.pending_acks[0].armed);

    let mut done_out = Vec::new();
    eng.handle(
        &mut state,
        Input::TxDone {
            airtime_us: 0,
            now: 4_000,
            tx_tag: Some(tx_tag(&bytes)),
            is_flood: true,
            is_local: true,
        },
        &mut done_out,
    );
    assert!(state.pending_acks[0].armed, "the tagged completion schedules it");
    let anchored = state.pending_acks[0].deadline;
    assert!(
        done_out
            .iter()
            .any(|o| matches!(o, Output::ArmTimer(t) if *t == anchored)),
        "the timer re-arms to the key-up-anchored deadline"
    );

    // A FLOOD send waits 500 + 16 * airtime_ms, so the deadline tracks the configured preset
    let len = bytes.len();
    let airtime_ms = u64::from(radio.airtime_us(len).unwrap() / 1000);
    assert_eq!(anchored, 4_000 + 500 + 16 * airtime_ms);
    assert_ne!(
        radio.airtime_us(len).unwrap(),
        RadioConfig::default().airtime_us(len).unwrap(),
        "the chosen preset's airtime differs from the default"
    );
}
