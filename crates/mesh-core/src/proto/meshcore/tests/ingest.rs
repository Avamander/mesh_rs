//! End-to-end tests for the RESPONSE (0x01) ingest arm: telemetry surfacing and PATH-wrapped
//! replies through the engine. A descendant of `meshcore` so it can reach the private DM builders.

use alloc::vec;
use alloc::vec::Vec;

use crate::proto::meshcore::advert::Role;
use crate::proto::meshcore::header::{Frame, Path, PayloadType, RouteType};
use crate::proto::meshcore::identity::Identity;
use crate::proto::meshcore::path;
use crate::proto::meshcore::{Command, Config, Event, MeshCoreProto, SendFailReason, State};
use crate::proto::traits::MeshProtocol;
use crate::types::Action;

use super::{deliver, delivered, ident, learn_each_other, reply_bytes};

/// Alice and Bob, where Bob has ingested Alice's advert, so Bob resolves her 1-byte DM source hash
/// and holds the shared secret.
fn pair() -> (MeshCoreProto, State, MeshCoreProto, State, Identity, Identity) {
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Chat);
    let (mut a, mut a_st) = MeshCoreProto::new(alice.clone(), Config::default());
    let (mut b, mut b_st) = MeshCoreProto::new(bob.clone(), Config::default());
    let mut adv = Vec::new();
    a.build(Command::Advertise, &mut a_st, 10, &mut adv).unwrap();
    b.ingest_first(
        Frame::parse(&reply_bytes(&adv)).unwrap(),
        None,
        &mut b_st,
        20,
        &mut Vec::new(),
    );
    (a, a_st, b, b_st, alice, bob)
}

// A RESPONSE (0x01) DM decrypts to `reflected_tag(4) + body`.
// One matching no pending request of
// ours surfaces whole as an untokened Event::BinaryResponse whatever its body: a self-voltage
// record, a temperature record, or a path return's own body arriving under the RESPONSE type.
// Telemetry or path is selected by payload type, not the body, so that last one is never cached as
// an out_path.
#[test]
fn unclaimed_response_surfaces() {
    let voltage = [0x01u8, 0x74, 0x01, 0x72];
    let body = |ts: u32, records: &[u8]| {
        let mut inner = ts.to_le_bytes().to_vec(); // reflected request timestamp
        inner.extend_from_slice(records);
        inner
    };
    let learned = Path::new(2, vec![0x11, 0x22, 0x33, 0x44]).unwrap();

    let cases = [
        // ch 1, voltage, 370 (3.70 V)
        body(1, &voltage),
        // ch 1 temperature, not the 0x74 signature
        body(0, &[0x01, 0x67, 0x00, 0x00]),
        // a path return's own body, arriving under the RESPONSE type
        path::build(&learned, PayloadType::Response as u8, &body(9, &voltage)).unwrap(),
    ];
    for inner in cases {
        let (a, a_st, mut b, mut b_st, alice, bob) = pair();

        let shared = a.shared_with(&a_st, &bob.public_key()).unwrap();
        let dm = a
            .build_dm(&a_st, &bob.public_key(), PayloadType::Response, &shared, &inner, false)
            .unwrap();

        let mut out = Vec::new();
        b.ingest_first(
            Frame::parse(&dm.serialize().unwrap()).unwrap(),
            None,
            &mut b_st,
            40,
            &mut out,
        );

        match deliver(&out) {
            Some(Event::BinaryResponse { from, tag, data, token }) => {
                assert_eq!(*from, alice.public_key());
                assert_eq!(*tag, u32::from_le_bytes(inner[..4].try_into().unwrap()));
                assert_eq!(
                    &data[..inner.len() - 4],
                    &inner[4..],
                    "the body is passed through verbatim"
                );
                assert!(
                    data[inner.len() - 4..].iter().all(|&b| b == 0),
                    "only the cipher zero-pad follows"
                );
                assert_eq!(*token, None, "no pending request matches it");
            }
            other => panic!("expected an untokened binary response, got {other:?}"),
        }
        assert_eq!(
            b_st.contact(&alice.public_key()).unwrap().out_path,
            None,
            "no RESPONSE caches an out_path, whatever its body"
        );
    }
}

// A path return arrives as a PATH frame, decrypted body `path_len + path + RESPONSE + tag + LPP`:
// the Path arm caches the 2-byte-hash return path, emits PathLearned, and surfaces the embedded
// RESPONSE whole, since it matches no pending request of ours.
#[test]
fn path_frame_caches_path() {
    let (a, a_st, mut b, mut b_st, alice, bob) = pair();

    let mut embedded = 9u32.to_le_bytes().to_vec();
    embedded.extend_from_slice(&[0x01, 0x74, 0x01, 0x72]); // embedded voltage 3.70 V
    let learned = Path::new(2, vec![0x11, 0x22, 0x33, 0x44]).unwrap(); // 2-byte hashes
    let inner = path::build(&learned, PayloadType::Response as u8, &embedded).unwrap();
    let shared = a.shared_with(&a_st, &bob.public_key()).unwrap();
    let dm = a
        .build_dm(&a_st, &bob.public_key(), PayloadType::Path, &shared, &inner, false)
        .unwrap();

    let mut out = Vec::new();
    b.ingest_first(
        Frame::parse(&dm.serialize().unwrap()).unwrap(),
        None,
        &mut b_st,
        40,
        &mut out,
    );

    // The learned return path is cached as Alice's out_path
    assert_eq!(b_st.contact(&alice.public_key()).unwrap().out_path, Some(learned));
    // PathLearned for Alice and the wrapped response both surface
    assert!(
        out.iter()
            .any(|ac| matches!(ac, Action::Deliver(Event::PathLearned { peer }) if *peer == alice.public_key()))
    );
    assert!(out.iter().any(|ac| matches!(
        ac,
        Action::Deliver(Event::BinaryResponse { tag: 9, data, token: None, .. })
            if data.starts_with(&[0x01, 0x74, 0x01, 0x72])
    )));
}

// `SendPathReturn` sends one DIRECT PATH frame over the contact's `out_path`, which the peer stores as its route.
// A contact without an `out_path` and an unknown key fail without sending a frame, so the command never floods.
#[test]
fn path_return_command_goes_direct_over_the_out_path_or_fails_without_a_frame() {
    let stranger = [0x55; 32];
    let two_hops = Path::new(2, vec![0x11, 0x22, 0x33, 0x44]).unwrap();
    let zero_hops = Path::empty(2).unwrap();
    // Label, whether the peer is a contact, its `out_path`, and the failure reason or `None` for a sent frame
    type Case = (&'static str, bool, Option<Path>, Option<SendFailReason>);
    let cases: [Case; 4] = [
        ("two-hop out_path", true, Some(two_hops), None),
        ("zero-hop out_path", true, Some(zero_hops), None),
        ("no out_path", true, None, Some(SendFailReason::NoPath)),
        ("unknown key", false, None, Some(SendFailReason::NoContact)),
    ];
    for (label, known, out_path, failure) in cases {
        let (mut a, mut a_st, mut b, mut b_st, alice, bob) = pair();
        a.set_cold_contacts(false);
        b.set_cold_contacts(false);
        learn_each_other(&mut b, &mut b_st, &mut a, &mut a_st);
        if let Some(out_path) = &out_path {
            a_st.set_out_path(&bob.public_key(), out_path.clone(), 25);
        }
        // Hash size and hop count differ from both `out_path` values, so the outer path cannot pass as the body
        let return_path = Path::new(1, vec![0xA1, 0xA2, 0xA3]).unwrap();
        let cmd = Command::SendPathReturn {
            to: if known { bob.public_key() } else { stranger },
            path: return_path.clone(),
            token: Some(77),
        };
        let mut out = Vec::new();
        a.build(cmd, &mut a_st, 30, &mut out).unwrap();

        let frames: Vec<Frame> = out
            .iter()
            .filter_map(|action| match action {
                Action::Reply(frame) | Action::Rebroadcast(frame) => Some(Frame::parse(&frame.bytes).unwrap()),
                Action::Deliver(_) => None,
            })
            .collect();
        assert!(
            frames.iter().all(|frame| !frame.route.is_flood()),
            "{label}: a frame was flooded"
        );
        let events = delivered(&out);
        assert_eq!(events.len(), 1, "{label}: {events:?}");
        if let Some(reason) = failure {
            assert!(frames.is_empty(), "{label}: a frame was sent");
            assert!(
                matches!(events[0], Event::SendFailed { token: Some(77), reason: got } if *got == reason),
                "{label}: {events:?}"
            );
            continue;
        }
        assert!(
            matches!(
                events[0],
                Event::Sent {
                    is_flood: false,
                    token: Some(77),
                    crc: None,
                    ..
                }
            ),
            "{label}: {events:?}"
        );
        let Ok([mut frame]) = <[Frame; 1]>::try_from(frames) else {
            panic!("{label}: the command did not send exactly one frame");
        };
        assert_eq!(frame.route, RouteType::Direct, "{label}");
        assert_eq!(frame.payload_kind(), Some(PayloadType::Path), "{label}");
        assert_eq!(Some(&frame.path), out_path.as_ref(), "{label}");

        // Bob receives the frame after the relays removed their hops from the outer path
        frame.path = Path::empty(frame.path.hash_size()).unwrap();
        let mut got = Vec::new();
        b.ingest_first(frame, None, &mut b_st, 40, &mut got);
        assert_eq!(
            b_st.contact(&alice.public_key()).unwrap().out_path,
            Some(return_path),
            "{label}"
        );
    }
}

// A request correlates its reply by peer and reflected tag.
// Event::Sent includes the token (real timeout, request tag in the CRC slot), and the reply that reflects the tag
// returns the token, consumed on first match.
// A second reply, matching no pending request, surfaces whole and untokened.
#[test]
fn request_token_echoed() {
    // (carrier, the request, its token, the reply's records)
    type Case = (&'static str, fn([u8; 32]) -> Command, u64, Vec<u8>);
    let cases: [Case; 2] = [
        (
            // a voltage record, then a record of unknown type (0x7F) that decoding stops at
            "telemetry",
            |to| Command::RequestTelemetry { to, token: Some(9) },
            9,
            vec![0x01, 0x74, 0x01, 0x72, 0x02, 0x7F, 0xAA],
        ),
        (
            // a non-telemetry body: temperature-first, no voltage signature
            "binary",
            |to| Command::SendBinaryReq {
                to,
                req_type: 0x30,
                data: vec![0xDE, 0xAD],
                token: Some(11),
            },
            11,
            vec![0x01, 0x67, 0x00, 0x00],
        ),
    ];
    for (label, request, token, records) in cases {
        let binary = label == "binary";
        let (a, a_st, mut b, mut b_st, alice, bob) = pair();

        // Bob sends Alice the request with a correlation token
        let mut out = Vec::new();
        b.build(request(alice.public_key()), &mut b_st, 30, &mut out).unwrap();
        let _ = reply_bytes(&out); // the REQ frame went out
        let tag = match deliver(&out) {
            Some(Event::Sent {
                token: got,
                est_timeout_ms,
                crc,
                ..
            }) => {
                assert_eq!(*got, Some(token), "{label}");
                assert!(*est_timeout_ms > 0, "{label}: a real timeout, not zero");
                u32::from_le_bytes(crc.expect("the CRC slot contains the tag"))
            }
            other => panic!("{label}: expected Event::Sent, got {other:?}"),
        };

        // Alice replies, then replies again once nothing is pending
        let shared = a.shared_with(&a_st, &bob.public_key()).unwrap();
        let reply = |reflected: u32, now, b: &mut MeshCoreProto, b_st: &mut State| {
            let mut inner = reflected.to_le_bytes().to_vec();
            inner.extend_from_slice(&records);
            let dm = a
                .build_dm(&a_st, &bob.public_key(), PayloadType::Response, &shared, &inner, false)
                .unwrap();
            let mut out = Vec::new();
            b.ingest_first(
                Frame::parse(&dm.serialize().unwrap()).unwrap(),
                None,
                b_st,
                now,
                &mut out,
            );
            out
        };

        let out = reply(tag, 40, &mut b, &mut b_st);
        match deliver(&out) {
            Some(Event::Telemetry {
                readings,
                lpp,
                token: got,
                ..
            }) if !binary => {
                assert_eq!(*got, Some(token), "the request token is echoed");
                assert_eq!(readings.len(), 1, "decoding stops at the unknown type");
                assert_eq!(
                    &lpp[..records.len()],
                    &records[..],
                    "raw bytes are passed through verbatim"
                );
                assert!(
                    lpp[records.len()..].iter().all(|&b| b == 0),
                    "only the cipher zero-pad follows"
                );
            }
            Some(Event::BinaryResponse {
                from,
                tag: got_tag,
                data,
                token: got,
            }) if binary => {
                assert_eq!(*from, alice.public_key());
                assert_eq!(*got_tag, tag, "the reflected tag is surfaced");
                assert_eq!(*got, Some(token), "the request token is echoed");
                assert_eq!(
                    &data[..records.len()],
                    &records[..],
                    "the reply body is passed through verbatim"
                );
                assert!(
                    data[records.len()..].iter().all(|&b| b == 0),
                    "only the cipher zero-pad follows"
                );
            }
            other => panic!("{label}: unexpected reply event {other:?}"),
        }

        let out = reply(tag + 1, 50, &mut b, &mut b_st);
        match deliver(&out) {
            Some(Event::BinaryResponse {
                tag: got_tag,
                token: None,
                ..
            }) if *got_tag == tag + 1 => {}
            other => panic!("{label}: a reply matching nothing surfaces whole and untokened, got {other:?}"),
        }
    }
}

// With a status, a telemetry and a binary request pending to one peer, a reply resolves the request whose tag it
// reflects, in any order of arrival and whatever its body.
// A login reply whose server clock equals one of those tags resolves the pending login and leaves the request pending.
#[test]
fn reply_resolves_request_by_tag() {
    // The order in which the replies to the status (0), telemetry (1), and binary (2) requests arrive, and the
    // request whose tag is the server clock of a login reply arriving first.
    let cases: [([usize; 3], Option<usize>); 4] = [
        ([2, 1, 0], None),
        ([1, 2, 0], None),
        ([0, 2, 1], Some(0)),
        ([2, 1, 0], Some(2)),
    ];
    for (order, login_clock) in cases {
        let (a, a_st, mut b, mut b_st, alice, bob) = pair();
        let to = alice.public_key();
        let requests = [
            Command::SendStatusReq { to, token: Some(0) },
            Command::RequestTelemetry { to, token: Some(1) },
            Command::SendBinaryReq {
                to,
                req_type: 0x30,
                data: vec![],
                token: Some(2),
            },
        ];
        let tags = requests.map(|request| {
            let mut out = Vec::new();
            b.build(request, &mut b_st, 30, &mut out).unwrap();
            match deliver(&out) {
                Some(Event::Sent { crc: Some(crc), .. }) => u32::from_le_bytes(*crc),
                other => panic!("expected Event::Sent with a tag, got {other:?}"),
            }
        });

        if login_clock.is_some() {
            let login = Command::SendLogin {
                to,
                password: b"pw".to_vec(),
                token: Some(3),
            };
            b.build(login, &mut b_st, 30, &mut Vec::new()).unwrap();
        }

        let shared = a.shared_with(&a_st, &bob.public_key()).unwrap();
        // The actions of Bob for a RESPONSE from Alice with the body `inner`
        let mut respond = |inner: &[u8]| {
            let dm = a
                .build_dm(&a_st, &bob.public_key(), PayloadType::Response, &shared, inner, false)
                .unwrap();
            let mut out = Vec::new();
            b.ingest_first(
                Frame::parse(&dm.serialize().unwrap()).unwrap(),
                None,
                &mut b_st,
                40,
                &mut out,
            );
            out
        };
        if let Some(index) = login_clock {
            let mut inner = tags[index].to_le_bytes().to_vec();
            // Login OK, no keep-alive, admin role code, admin permissions, blob, firmware level
            inner.extend_from_slice(&[0, 0, 1, 3, 9, 9, 9, 9, 2]);
            let out = respond(&inner);
            assert!(
                matches!(
                    deliver(&out),
                    Some(Event::LoginResult {
                        success: true,
                        is_admin: true,
                        token: Some(3),
                        ..
                    })
                ),
                "{order:?}: login reply with the clock of request {index} gave {:?}",
                deliver(&out)
            );
        }
        for index in order {
            let mut inner = tags[index].to_le_bytes().to_vec();
            // Voltage-first, so every body parses as telemetry, padded past the length of a login reply
            inner.extend_from_slice(&[0x01, 0x74, 0x01, 0x72]);
            inner.extend_from_slice(&[0x55; 28]);
            let out = respond(&inner);
            let got = match deliver(&out) {
                Some(Event::StatusResponse { tag, token, .. }) => (0, *tag, *token),
                Some(Event::Telemetry {
                    reflected_timestamp,
                    token,
                    ..
                }) => (1, *reflected_timestamp, *token),
                Some(Event::BinaryResponse { tag, token, .. }) => (2, *tag, *token),
                other => panic!("{order:?}: unexpected reply event {other:?}"),
            };
            assert_eq!(got, (index, tags[index], Some(index as u64)), "{order:?}");
        }
    }
}

// Call messages sent within one second arrive once each with increasing timestamps, and the receiver sends no answer.
// A message of a node that has an ACL entry and is no contact is dropped.
#[cfg(feature = "voice-call")]
#[test]
fn call_messages_get_no_answer() {
    use crate::proto::meshcore::PERM_ACL_ADMIN;
    use crate::proto::meshcore::call::{CallMessage, DeclineReason, SessionId};

    let (mut a, mut a_st, mut b, mut b_st, alice, bob) = pair();
    learn_each_other(&mut b, &mut b_st, &mut a, &mut a_st);
    a.set_unix_time(1_800_000_000);
    let session = SessionId(0x1234_5678);
    let invite = CallMessage::Invite {
        version: 1,
        session,
        preset: 1,
    };
    let accept = CallMessage::Accept {
        session,
        nonce: 0x9ABC_DEF0,
    };
    let decline = CallMessage::Decline {
        session,
        reason: DeclineReason::Busy,
    };
    let mut last = 0;
    let mut frame = Vec::new();
    for msg in [invite, invite, accept, decline, CallMessage::Cancel { session }] {
        let command = Command::SendCall {
            to: bob.public_key(),
            msg,
            token: None,
        };
        let mut sent = Vec::new();
        a.build(command, &mut a_st, 30, &mut sent).unwrap();
        frame = reply_bytes(&sent);
        let mut out = Vec::new();
        b.ingest_first(Frame::parse(&frame).unwrap(), None, &mut b_st, 40, &mut out);
        let [
            Action::Deliver(Event::Call {
                from,
                timestamp,
                msg: received,
            }),
        ] = out.as_slice()
        else {
            panic!("expected one call event for {msg:?} from {} actions", out.len());
        };
        assert_eq!((*from, *received), (alice.public_key(), msg));
        assert!(*timestamp > last, "{msg:?}");
        last = *timestamp;
    }

    let (mut b, mut b_st) = MeshCoreProto::new(bob, Config::default());
    b.set_cold_contacts(false);
    b_st.set_acl(alice.public_key(), PERM_ACL_ADMIN);
    let mut out = Vec::new();
    b.ingest_first(Frame::parse(&frame).unwrap(), None, &mut b_st, 50, &mut out);
    assert!(out.is_empty());
}

// Every peer-addressed command has the same NoContact guard, so to a stranger it delivers
// SendFailed echoing the token and puts nothing on the wire.
#[test]
fn stranger_fails_no_contact() {
    let stranger = ident(9, Role::Chat).public_key();
    // Each variant below reaches a build_* helper that must return SendFailed for an unknown peer
    let commands = |token: Option<u64>| {
        alloc::vec![
            Command::RequestTelemetry { to: stranger, token },
            Command::SendBinaryReq {
                to: stranger,
                req_type: 0x30,
                data: alloc::vec![],
                token,
            },
            Command::SendLogin {
                to: stranger,
                password: b"pw".to_vec(),
                token,
            },
            Command::SendStatusReq { to: stranger, token },
            Command::SendPathDiscovery { to: stranger, token },
            Command::SendTextToPrefix {
                dest_prefix: [0xEE; 6], // matches no stored contact
                text: b"hi".to_vec(),
                token,
                txt_type: crate::proto::meshcore::txt::TxtType::Plain,
                attempt: 0,
                timestamp: None,
            },
        ]
    };

    for cmd in commands(Some(4)) {
        let (_a, _a_st, mut b, mut b_st, _alice, _bob) = pair();
        b.set_cold_contacts(false);
        let mut out = Vec::new();
        let cmd_name = alloc::format!("{cmd:?}");
        b.build(cmd, &mut b_st, 30, &mut out).unwrap();
        assert!(
            matches!(
                deliver(&out),
                Some(Event::SendFailed {
                    token: Some(4),
                    reason: SendFailReason::NoContact,
                })
            ),
            "{cmd_name} must return SendFailed(NoContact) for an unknown contact"
        );
        assert!(
            !out.iter().any(|a| matches!(a, Action::Reply(_))),
            "{cmd_name} must emit no frame for an unknown contact"
        );
    }
}
