//! Multipart tests: fragment reassembly through the engine

use super::*;

// Wrap a payload chunk as a PAYLOAD_TYPE_MULTIPART fragment: payload[0] = (remaining << 4) | inner
fn multipart_frag(remaining: u8, inner: u8, chunk: &[u8]) -> Frame {
    let mut payload = vec![(remaining << 4) | inner];
    payload.extend_from_slice(chunk);
    Frame {
        route: RouteType::Direct, // multipart is sent DIRECT, never flooded
        payload_type: PayloadType::Multipart as u8,
        version: 0,
        transport_codes: None,
        path: Path::empty(1).unwrap(),
        payload,
    }
}

// A multipart TXT reassembles as `remaining` counts 2 -> 1 -> 0, then runs the normal TXT path
#[test]
fn txt_reassembles() {
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Chat);
    let (mut a_proto, mut a_state) = MeshCoreProto::new(alice.clone(), Config::default());
    let (mut b_proto, mut b_state) = MeshCoreProto::new(bob.clone(), Config::default());
    a_proto.set_unix_time(1000);

    // Bob ingests Alice's advert, which resolves her 1-byte source hash and caches the DM secret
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

    // Build Alice's DM, then split its payload into three multipart TXT fragments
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
    let dm = Frame::parse(&reply_bytes(&a_out)).unwrap().payload;
    let txt = PayloadType::TxtMsg as u8;
    let n = dm.len();
    let (c0, c1, c2) = (&dm[..n / 3], &dm[n / 3..2 * n / 3], &dm[2 * n / 3..]);

    // The first two fragments are buffered and nothing is delivered
    let mut out = Vec::new();
    b_proto.ingest_first(multipart_frag(2, txt, c0), None, &mut b_state, 40, &mut out);
    assert!(out.is_empty(), "a non-final fragment delivers nothing");
    let mut out = Vec::new();
    b_proto.ingest_first(multipart_frag(1, txt, c1), None, &mut b_state, 41, &mut out);
    assert!(out.is_empty(), "a mid-sequence fragment delivers nothing");

    // The final fragment (remaining == 0) completes the sequence, and the TXT is delivered and ACKed
    let mut out = Vec::new();
    b_proto.ingest_first(multipart_frag(0, txt, c2), None, &mut b_state, 42, &mut out);
    match deliver(&out) {
        Some(Event::Text { from, text, .. }) => {
            assert_eq!(*from, alice.public_key());
            assert_eq!(text, b"hi bob");
        }
        other => panic!("expected the reassembled TXT as Event::Text, got {other:?}"),
    }
    assert_eq!(
        Frame::parse(&reply_bytes(&out)).unwrap().payload_kind(),
        Some(PayloadType::Ack),
        "a reassembled TXT is ACKed like a directly-received one"
    );
    assert_eq!(b_state.multipart_len(), 0, "the completed sequence frees its buffer");
}
