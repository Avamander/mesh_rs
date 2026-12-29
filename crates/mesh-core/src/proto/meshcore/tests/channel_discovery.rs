//! Public channel discovery tests: the two name-list query kinds resolved apart on one peer, the
//! hashtag-name validation of a reply, and the reply bounded to one payload.

use super::*;
use crate::proto::meshcore::transport::{self, MAX_HASHTAG_NAME_LEN, Region};

// One peer holds a regions and a channels query at once, and each reply resolves to its own event
// by tag and kind, whichever arrives first.
// The delivered name keys the same channel a node
// installs from that name locally, so the leading '#' and the case are kept across the wire.
#[test]
fn queries_resolve_separately() {
    let server_id = ident(6, Role::Repeater);
    let mut cfg = Config {
        regions: vec![Region::from_name("nl-li").unwrap()],
        ..Config::default()
    };
    cfg.add_advertised_channel(b"#MeshCore-RS".to_vec()).unwrap();
    let (mut server, mut s_st) = resident_node(server_id.clone(), cfg);
    server.set_unix_time(3000);
    let (mut client, mut c_st) = resident_node(ident(5, Role::Chat), Config::default());

    let mut requests = Vec::new();
    for (command, at) in [
        (
            Command::RequestRegions {
                to: server_id.public_key(),
            },
            1111,
        ),
        (
            Command::RequestChannels {
                to: server_id.public_key(),
            },
            1112,
        ),
    ] {
        client.set_unix_time(at);
        let mut out = Vec::new();
        client.build(command, &mut c_st, 10, &mut out).unwrap();
        requests.push(reply_bytes(&out));
    }
    assert_eq!(c_st.pending_queries.len(), 2, "one peer holds a query of each kind");

    let mut replies = Vec::new();
    for req in &requests {
        let mut s_out = Vec::new();
        server.ingest_first(Frame::parse(req).unwrap(), None, &mut s_st, 20, &mut s_out);
        replies.push(reply_bytes(&s_out));
    }

    // The channels reply arrives first, so tag and kind, not arrival order, select each event
    let expected = [
        Event::ChannelsReply {
            from: server_id.public_key(),
            names: vec![b"#MeshCore-RS".to_vec()],
        },
        Event::RegionsReply {
            from: server_id.public_key(),
            names: vec![b"nl-li".to_vec()],
        },
    ];
    for (reply, event) in replies.iter().rev().zip(&expected) {
        let mut c_out = Vec::new();
        client.ingest_first(Frame::parse(reply).unwrap(), None, &mut c_st, 30, &mut c_out);
        assert_eq!(deliver(&c_out), Some(event));
    }
    assert!(c_st.pending_queries.is_empty(), "each claim consumes its own query");

    let Event::ChannelsReply { names, .. } = &expected[0] else {
        unreachable!()
    };
    let discovered = GroupChannel::from_hashtag(core::str::from_utf8(&names[0]).unwrap());
    let installed = GroupChannel::from_psk(&crate::crypto::sha256(&[b"#MeshCore-RS".as_slice()])[..16]).unwrap();
    assert_eq!(
        discovered.channel_hash(),
        installed.channel_hash(),
        "the discovered name derives the key of a local channel with that name"
    );
}

// A reply's names are untrusted: a bare token, a '+' region channel, a reserved '#$' name, a bare
// '#', an over-long name, a name with a space and a repeat are dropped, and the valid names keep
// their '#' and case.
// The longest valid name fills the 31 bytes that upstream stores of a channel name.
#[test]
fn invalid_names_dropped() {
    let longest = alloc::format!("#{}", "x".repeat(MAX_HASHTAG_NAME_LEN));
    assert_eq!(longest.len(), 31);
    let input = alloc::format!("#foo,bar,#$private,+nl-li,#Foo,#foo,#,{longest}x,#a b,{longest},#ok\0\0");
    assert_eq!(
        transport::parse_channel_names(input.as_bytes()),
        vec![
            b"#foo".to_vec(),
            b"#Foo".to_vec(),
            longest.into_bytes(),
            b"#ok".to_vec()
        ]
    );
}

// The reply is bounded to one payload, so the export cuts on a name boundary at the size limit and
// what it contains parses back whole.
#[test]
fn reply_cut_on_name_boundary() {
    // Eight 25-byte names with commas run 207 bytes, and six fit the 160-byte limit at 155
    let names: Vec<Vec<u8>> = (0..8)
        .map(|i| alloc::format!("#{i}{}", "n".repeat(23)).into_bytes())
        .collect();
    let wire = transport::export_channel_names(&names);
    assert!(wire.len() <= transport::MAX_REGION_NAMES_LEN);
    assert_eq!(transport::parse_channel_names(&wire)[..], names[..6]);
}
