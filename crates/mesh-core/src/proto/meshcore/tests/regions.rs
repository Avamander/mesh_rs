//! Regions-query tests: ANON_REQ byte layout, reply round-trip with a non-contact peer, claim
//! ordering against other pending requests, and the reversed reply path.

use super::*;
use crate::proto::meshcore::header::encode_path_len;
use crate::proto::meshcore::transport::Region;
use crate::proto::meshcore::{anon, transport};

// A DIRECT ANON_REQ, decrypted body `[ts:4][subtype 0x01][reply path]`, needs no contact on either
// side. The reply surfaces the served names, with the '*' wildcard and denied regions absent.
#[test]
fn query_round_trip_non_contact() {
    let server_id = ident(6, Role::Repeater);
    let mut cfg = Config::default();
    let mut known = Region::from_name("private").unwrap();
    known.deny_flood = true;
    cfg.regions = vec![
        Region::from_name("nl-li").unwrap(),
        Region::from_name("usa").unwrap(),
        known,
    ];
    let (mut server, mut s_st) = MeshCoreProto::new(server_id.clone(), cfg);
    server.set_unix_time(3000);
    let (mut client, mut c_st) = MeshCoreProto::new(ident(5, Role::Chat), Config::default());
    client.set_unix_time(1111);

    let mut out = Vec::new();
    client
        .build(
            Command::RequestRegions {
                to: server_id.public_key(),
            },
            &mut c_st,
            10,
            &mut out,
        )
        .unwrap();
    let req = Frame::parse(&reply_bytes(&out)).unwrap();
    assert!(req.route.is_direct(), "the reply is only served DIRECT");
    assert_eq!(req.payload_kind(), Some(PayloadType::AnonReq));
    assert!(req.path.is_empty(), "no cached route: zero-hop");

    // Decrypted request body, byte for byte: timestamp, subtype, empty reply path
    let (req_from, inner) = anon::open(&server_id.scalar(), &server_id.public_key(), &req.payload).unwrap();
    assert_eq!(req_from, client.identity.public_key());
    let mut expect = 1111u32.to_le_bytes().to_vec();
    expect.push(0x01);
    expect.push(encode_path_len(0, client.identity.path_hash_size()).unwrap());
    assert_eq!(&inner[..expect.len()], expect);
    assert!(
        inner[expect.len()..].iter().all(|&b| b == 0),
        "only the cipher's zero pad follows the body"
    );

    let mut s_out = Vec::new();
    server.ingest_first(req, None, &mut s_st, 20, &mut s_out);
    let reply = Frame::parse(&reply_bytes(&s_out)).unwrap();
    assert!(reply.route.is_direct());

    assert!(
        c_st.contact(&server_id.public_key()).is_none(),
        "the peer is deliberately not a contact"
    );
    let mut c_out = Vec::new();
    client.ingest_first(reply, None, &mut c_st, 30, &mut c_out);
    assert_eq!(
        deliver(&c_out),
        Some(&Event::RegionsReply {
            from: server_id.public_key(),
            names: vec![b"nl-li".to_vec(), b"usa".to_vec()],
        }),
        "wildcard and denied entries dropped, served names surfaced"
    );
    assert!(c_st.pending_queries.is_empty(), "the claim consumes the pending query");
}

// The reply is claimed by peer and reflected tag ahead of the per-peer claims, so a concurrent
// login to the same peer is still pending rather than claiming the regions reply.
#[test]
fn concurrent_login_kept_pending() {
    let server_id = ident(6, Role::Repeater);
    let cfg = Config {
        regions: vec![Region::from_name("nl-li").unwrap()],
        ..Config::default()
    };
    let (mut server, mut s_st) = MeshCoreProto::new(server_id.clone(), cfg);
    server.set_unix_time(3000);
    let (mut client, mut c_st) = MeshCoreProto::new(ident(5, Role::Chat), Config::default());
    client.set_unix_time(1111);
    learn_each_other(&mut server, &mut s_st, &mut client, &mut c_st);

    // The login send tracks its pending entry, and its frame is dropped, without a reply
    let mut out = Vec::new();
    client
        .build(
            Command::SendLogin {
                to: server_id.public_key(),
                password: b"pw".to_vec(),
                token: Some(7),
            },
            &mut c_st,
            10,
            &mut out,
        )
        .unwrap();
    assert!(c_st.has_pending_login(&server_id.public_key()));

    out.clear();
    client
        .build(
            Command::RequestRegions {
                to: server_id.public_key(),
            },
            &mut c_st,
            11,
            &mut out,
        )
        .unwrap();
    let mut s_out = Vec::new();
    server.ingest_first(
        Frame::parse(&reply_bytes(&out)).unwrap(),
        None,
        &mut s_st,
        20,
        &mut s_out,
    );

    let mut c_out = Vec::new();
    client.ingest_first(
        Frame::parse(&reply_bytes(&s_out)).unwrap(),
        None,
        &mut c_st,
        30,
        &mut c_out,
    );
    assert!(
        matches!(deliver(&c_out), Some(Event::RegionsReply { .. })),
        "the tag-keyed claim takes precedence over the login's any-body claim"
    );
    assert!(
        c_st.has_pending_login(&server_id.public_key()),
        "the login stays pending for its own reply"
    );
}

// A routed query uses the cached out_path and embeds it reversed (hop hashes back to front) as
// the reply path, so the peer replies DIRECT.
#[test]
fn reply_path_reversed() {
    let server_id = ident(6, Role::Repeater);
    let (mut server, mut s_st) = MeshCoreProto::new(server_id.clone(), Config::default());
    let (mut client, mut c_st) = MeshCoreProto::new(ident(5, Role::Chat), Config::default());
    client.set_unix_time(1111);
    learn_each_other(&mut server, &mut s_st, &mut client, &mut c_st);
    c_st.contacts
        .iter_mut()
        .find(|c| c.public_key == server_id.public_key())
        .unwrap()
        .out_path = Some(Path::new(1, vec![0xAA, 0xBB]).unwrap());

    let mut out = Vec::new();
    client
        .build(
            Command::RequestRegions {
                to: server_id.public_key(),
            },
            &mut c_st,
            10,
            &mut out,
        )
        .unwrap();
    let req = Frame::parse(&reply_bytes(&out)).unwrap();
    assert!(req.route.is_direct());
    assert_eq!(req.path.hops(), [0xAA, 0xBB], "routed over the cached path");

    let (_, inner) = anon::open(&server_id.scalar(), &server_id.public_key(), &req.payload).unwrap();
    let mut expect = 1111u32.to_le_bytes().to_vec();
    expect.push(0x01);
    expect.push(encode_path_len(2, 1).unwrap());
    expect.extend_from_slice(&[0xBB, 0xAA]);
    assert_eq!(&inner[..expect.len()], expect, "the reply path is the route reversed");
}

// The reply's name list is untrusted.
// It is normalized, stripped of invalid names (wildcard, bad
// charsets) and the zero pad, deduplicated, and capped at the table budget.
#[test]
fn reply_names_validated() {
    let cases: &[(&[u8], &[&[u8]])] = &[
        (b"*,nl-li,usa", &[b"nl-li", b"usa"]),
        (b"nl-li", &[b"nl-li"]),
        (b"usa\0\0\0\0", &[b"usa"]),
        (b"NL,$x,ok-1,,", &[b"ok-1"]),
        (b"usa,usa,usa", &[b"usa"]),
        (b"", &[]),
        (b"*", &[]),
    ];
    for (input, expect) in cases {
        let names: Vec<Vec<u8>> = expect.iter().map(|n| n.to_vec()).collect();
        assert_eq!(
            transport::parse_region_names(input),
            names,
            "{:?}",
            core::str::from_utf8(input)
        );
    }

    let mut long = Vec::new();
    for i in 0..crate::budget::REGIONS_CAP + 4 {
        if i > 0 {
            long.push(b',');
        }
        long.extend_from_slice(alloc::format!("r{i}").as_bytes());
    }
    assert_eq!(transport::parse_region_names(&long).len(), crate::budget::REGIONS_CAP);
}
