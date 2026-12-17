//! End-to-end tests for the RESPONSE (0x01) ingest arm: telemetry surfacing and PATH-wrapped
//! replies through the engine. A descendant of `meshcore` so it can reach the private DM builders.

use alloc::vec;
use alloc::vec::Vec;

use crate::proto::meshcore::advert::Role;
use crate::proto::meshcore::header::{Frame, Path, PayloadType};
use crate::proto::meshcore::identity::Identity;
use crate::proto::meshcore::path;
use crate::proto::meshcore::{Command, Config, Event, MeshCoreProto, SendFailReason, State};
use crate::proto::traits::MeshProtocol;
use crate::types::Action;

use super::{deliver, ident, reply_bytes};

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

// A request correlates its reply by peer.
// Event::Sent includes the token (real timeout, request tag
// in the CRC slot), and the reply returns it verbatim, consumed on first match.
// A second reply,
// matching no pending request, surfaces whole and untokened.
#[test]
fn request_token_echoed() {
    // (carrier, the request, its token, the reply's records, the tag it reflects)
    type Case = (&'static str, fn([u8; 32]) -> Command, u64, Vec<u8>, u32);
    let cases: [Case; 2] = [
        (
            // a voltage record, then a record of unknown type (0x7F) that decoding stops at
            "telemetry",
            |to| Command::RequestTelemetry { to, token: Some(9) },
            9,
            vec![0x01, 0x74, 0x01, 0x72, 0x02, 0x7F, 0xAA],
            1,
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
            7,
        ),
    ];
    for (label, request, token, records, tag) in cases {
        let binary = label == "binary";
        let (a, a_st, mut b, mut b_st, alice, bob) = pair();

        // Bob sends Alice the request with a correlation token
        let mut out = Vec::new();
        b.build(request(alice.public_key()), &mut b_st, 30, &mut out).unwrap();
        let _ = reply_bytes(&out); // the REQ frame went out
        match deliver(&out) {
            Some(Event::Sent {
                token: got,
                est_timeout_ms,
                crc,
                ..
            }) => {
                assert_eq!(*got, Some(token), "{label}");
                assert!(*est_timeout_ms > 0, "{label}: a real timeout, not zero");
                assert!(crc.is_some(), "{label}: the CRC slot holds the tag");
            }
            other => panic!("{label}: expected Event::Sent, got {other:?}"),
        }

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

// With a telemetry and a binary request both pending to one peer, a reply in telemetry format
// resolves the telemetry one first (the firmware's check order).
#[test]
fn telemetry_before_binary() {
    let (a, a_st, mut b, mut b_st, alice, bob) = pair();

    b.build(
        Command::RequestTelemetry {
            to: alice.public_key(),
            token: Some(1),
        },
        &mut b_st,
        30,
        &mut Vec::new(),
    )
    .unwrap();
    b.build(
        Command::SendBinaryReq {
            to: alice.public_key(),
            req_type: 0x30,
            data: vec![],
            token: Some(2),
        },
        &mut b_st,
        31,
        &mut Vec::new(),
    )
    .unwrap();

    let mut inner = 5u32.to_le_bytes().to_vec();
    inner.extend_from_slice(&[0x01, 0x74, 0x01, 0x72]); // voltage-first: telemetry format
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
    assert!(
        matches!(deliver(&out), Some(Event::Telemetry { token: Some(1), .. })),
        "the telemetry request resolves first"
    );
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
