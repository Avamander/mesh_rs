//! Group channels: config seeding, posting, and channel-slot management

use super::*;

// Posting a group text builds the FLOOD GRP_TXT frame and, in the same tick, delivers a loopback
// GroupText with the token, our name, and the app timestamp. The mesh echo is suppressed.
#[test]
fn post_loops_back() {
    let ch = GroupChannel::from_psk(&[0x11u8; 16]).unwrap();
    let hash = ch.channel_hash();
    let cfg = Config {
        channels: vec![ch],
        ..Config::default()
    };
    let id = ident(1, Role::Chat);
    let name = id.name.clone();
    let (mut proto, mut state) = MeshCoreProto::new(id, cfg);
    proto.set_unix_time(999); // node clock, deliberately != the app timestamp below

    let mut out = Vec::new();
    proto
        .build(
            Command::SendGroupText {
                channel_idx: 0,
                text: b"hi all".to_vec(),
                timestamp: Some(424_242),
                token: Some(0xABCD),
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();

    // A FLOOD GRP_TXT frame leads with the channel hash and contains the app timestamp
    let frame = Frame::parse(&reply_bytes(&out)).unwrap();
    assert_eq!(frame.payload_kind(), Some(PayloadType::GrpTxt));
    assert!(frame.route.is_flood());
    assert_eq!(frame.payload[0], hash);

    // The loopback event echoes the token, identity name, and app timestamp, not the node clock
    let Some(Event::GroupText {
        channel_idx,
        name: ev_name,
        timestamp,
        text,
        token,
        ..
    }) = deliver(&out)
    else {
        panic!("a loopback GroupText is delivered for our own post");
    };
    assert_eq!(*channel_idx, 0);
    assert_eq!(*ev_name, name);
    assert_eq!(*timestamp, 424_242, "the app timestamp is honored, not the node clock");
    assert_eq!(text, b"hi all");
    assert_eq!(*token, Some(0xABCD));
}

// Command::SetChannel writes a channel at an existing index (replace) or past the end, which
// materialises the empty slots before it. Only an index beyond MAX_CHANNELS is rejected.
#[test]
fn set_channel_slots() {
    let first = GroupChannel::from_psk(&[0x11u8; 16]).unwrap();
    let cfg = Config {
        channels: vec![first],
        ..Config::default()
    };
    let (mut proto, mut state) = MeshCoreProto::new(ident(1, Role::Chat), cfg);
    let mut out = Vec::new();

    // Append at the table end (index == len) grows the table
    let appended = GroupChannel::from_psk(&[0x22u8; 16]).unwrap();
    let appended_hash = appended.channel_hash();
    proto
        .build(
            Command::SetChannel {
                channel_idx: 1,
                channel: Some(appended),
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    assert_eq!(state.channels.len(), 2);
    assert_eq!(state.channel_at(1).unwrap().channel_hash(), appended_hash);

    // Replace at an existing index overwrites in place, not grows
    let replacement = GroupChannel::from_psk(&[0x33u8; 16]).unwrap();
    let replacement_hash = replacement.channel_hash();
    proto
        .build(
            Command::SetChannel {
                channel_idx: 0,
                channel: Some(replacement),
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    assert_eq!(state.channels.len(), 2);
    assert_eq!(state.channel_at(0).unwrap().channel_hash(), replacement_hash);

    // A write past the end materialises the empty slots before it (the table is a fixed
    // MAX_CHANNELS slots), so an app may write at any free index, not just the first.
    let sparse = GroupChannel::from_psk(&[0x44u8; 16]).unwrap();
    let sparse_hash = sparse.channel_hash();
    proto
        .build(
            Command::SetChannel {
                channel_idx: 5,
                channel: Some(sparse),
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    assert_eq!(state.channels.len(), 6, "slots up to the written index exist");
    assert!(
        state.channel_at(2).is_none() && state.channel_at(4).is_none(),
        "the gap slots stay empty"
    );
    assert_eq!(state.channel_at(5).unwrap().channel_hash(), sparse_hash);

    // Clearing a slot (SetChannel None) empties it without shifting later indices and drops it from
    // the RX lookup, so it can never decrypt a phantom post.
    assert!(
        state.channels_by_hash_indexed(replacement_hash).any(|(i, _)| i == 0),
        "slot 0 is in the RX lookup before the clear"
    );
    proto
        .build(
            Command::SetChannel {
                channel_idx: 0,
                channel: None,
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    assert_eq!(state.channels.len(), 6, "the slot stays present (empty)");
    assert!(state.channel_at(0).is_none(), "slot 0 is cleared");
    assert_eq!(
        state.channel_at(5).unwrap().channel_hash(),
        sparse_hash,
        "index 5 still selects the same channel"
    );
    assert!(
        state.channels_by_hash_indexed(replacement_hash).next().is_none(),
        "a cleared channel is absent from the hash lookup"
    );

    let err = proto.build(
        Command::SetChannel {
            channel_idx: crate::proto::meshcore::state::MAX_CHANNELS as u8,
            channel: Some(GroupChannel::from_psk(&[0x66u8; 16]).unwrap()),
        },
        &mut state,
        0,
        &mut out,
    );
    assert!(err.is_err(), "an index past the bound is rejected");
}

// An unconfigured channel slot rejects the post
#[test]
fn empty_slot_post_fails() {
    let (mut proto, mut state) = MeshCoreProto::new(ident(1, Role::Chat), Config::default());
    let mut out = Vec::new();

    let result = proto.build(
        Command::SendGroupText {
            channel_idx: 7, // nothing configured there
            text: b"anyone".to_vec(),
            timestamp: Some(1),
            token: Some(0x99),
        },
        &mut state,
        0,
        &mut out,
    );
    assert!(result.is_err());

    let Some(Event::SendFailed { token, .. }) = deliver(&out) else {
        panic!("a post that cannot be built must not leave its row on Sending");
    };
    assert_eq!(*token, Some(0x99));
}

// Channel posts are never ACKed: success is receiving a repeater's rebroadcast of our post,
// detected as a duplicate and counted against the send's token.
#[test]
fn own_echo_counts_repeat() {
    let ch = GroupChannel::from_psk(&[0x11u8; 16]).unwrap();
    let cfg = Config {
        channels: vec![ch],
        ..Config::default()
    };
    let (mut proto, mut state) = MeshCoreProto::new(ident(1, Role::Chat), cfg);

    let mut out = Vec::new();
    proto
        .build(
            Command::SendGroupText {
                channel_idx: 0,
                text: b"anyone about".to_vec(),
                timestamp: Some(1),
                token: Some(0x5151),
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    let sent = reply_bytes(&out);

    // A repeater rebroadcasts it: the path length increases by one hop but the packet hash does
    // not change, so the copy is recognisable as ours.
    let rx = Frame::parse(&sent).unwrap();
    let mut dup_out = Vec::new();
    proto.note_duplicate(&rx, &mut state, &mut dup_out);

    let Some(Event::PostRepeated { token, repeats }) = deliver(&dup_out) else {
        panic!("expected PostRepeated for the echo of our own post");
    };
    assert_eq!(*token, 0x5151, "the count reports the send's token");
    assert_eq!(*repeats, 1);

    // A second repeater rebroadcasts it too
    let mut again = Vec::new();
    proto.note_duplicate(&rx, &mut state, &mut again);
    let Some(Event::PostRepeated { repeats, .. }) = deliver(&again) else {
        panic!("expected PostRepeated for the second echo");
    };
    assert_eq!(*repeats, 2);

    // Another node's post on the same channel is a duplicate too, but keyed by packet hash, so it
    // is counted against no token of ours.
    let (mut other, mut other_state) = MeshCoreProto::new(
        ident(2, Role::Chat),
        Config {
            channels: vec![GroupChannel::from_psk(&[0x11u8; 16]).unwrap()],
            ..Config::default()
        },
    );
    let mut theirs = Vec::new();
    other
        .build(
            Command::SendGroupText {
                channel_idx: 0,
                text: b"theirs".to_vec(),
                timestamp: Some(2),
                token: Some(9),
            },
            &mut other_state,
            0,
            &mut theirs,
        )
        .unwrap();
    let foreign = Frame::parse(&reply_bytes(&theirs)).unwrap();
    let mut dup_out = Vec::new();
    proto.note_duplicate(&foreign, &mut state, &mut dup_out);
    assert!(
        deliver(&dup_out).is_none(),
        "a duplicate we did not send does not count toward a post we did"
    );
}

// A group origination's flood scope follows the app's live session override and the channel's own
// scope, in the precedence the labelled cases list.
#[test]
fn scope_precedence() {
    use crate::proto::meshcore::transport;

    let scoped_key = transport::derive_region_key("nl-li");
    let node_key = transport::derive_region_key("usa");
    let session_key = transport::derive_region_key("elsewhere");
    let pinned_key = transport::derive_region_key("test");
    let with_scope = |psk: u8, scope| {
        let mut ch = GroupChannel::from_psk(&[psk; 16]).unwrap();
        ch.scope = scope;
        ch
    };
    let cfg = Config {
        channels: vec![
            with_scope(0x11, FloodScope::Key(scoped_key)),
            with_scope(0x22, FloodScope::Unscoped),
            with_scope(0x33, FloodScope::Pinned(pinned_key)),
            with_scope(0x44, FloodScope::Default),
        ],
        origin_scope: Some(node_key),
        ..Config::default()
    };
    let (mut proto, mut state) = MeshCoreProto::new(ident(1, Role::Chat), cfg);

    // (label, session override, channel index, route, the key the code is computed under)
    type Case = (&'static str, FloodScope, u8, RouteType, Option<[u8; 16]>);
    let cases: [Case; 6] = [
        (
            "a channel's own key takes precedence over the node default",
            FloodScope::Default,
            0,
            RouteType::TransportFlood,
            Some(scoped_key),
        ),
        (
            "an Unscoped channel floods plain despite the node default",
            FloodScope::Default,
            1,
            RouteType::Flood,
            None,
        ),
        (
            "a channel with no scope of its own takes the node's",
            FloodScope::Default,
            3,
            RouteType::TransportFlood,
            Some(node_key),
        ),
        (
            "the live session override takes precedence over the channel",
            FloodScope::Key(session_key),
            1,
            RouteType::TransportFlood,
            Some(session_key),
        ),
        (
            "a pinned channel ignores the override",
            FloodScope::Key(session_key),
            2,
            RouteType::TransportFlood,
            Some(pinned_key),
        ),
        (
            "a pinned channel ignores an unscoped override too",
            FloodScope::Unscoped,
            2,
            RouteType::TransportFlood,
            Some(pinned_key),
        ),
    ];
    for (label, session, channel_idx, want_route, want_key) in cases {
        proto
            .build(
                Command::Configure(NodeSetting::SendScope(session)),
                &mut state,
                0,
                &mut Vec::new(),
            )
            .unwrap();
        let mut out = Vec::new();
        proto
            .build(
                Command::SendGroupText {
                    channel_idx,
                    text: b"hi".to_vec(),
                    timestamp: None,
                    token: None,
                },
                &mut state,
                0,
                &mut out,
            )
            .unwrap();
        let frame = Frame::parse(&reply_bytes(&out)).unwrap();
        assert_eq!(frame.route, want_route, "{label}");
        match want_key {
            Some(key) => assert_eq!(
                frame.transport_codes.unwrap()[0],
                transport::calc_transport_code(&key, frame.payload_type, &frame.payload),
                "{label}"
            ),
            None => assert!(frame.transport_codes.is_none(), "{label}"),
        }
    }
}

// A group text past the length limit is cut before the character that crosses it, so receivers get valid UTF-8
#[test]
fn long_text_cut_at_character() {
    let ch = GroupChannel::from_psk(&[0x11u8; 16]).unwrap();
    let cfg = Config {
        channels: vec![ch.clone()],
        ..Config::default()
    };
    let (mut proto, mut state) = MeshCoreProto::new(ident(1, Role::Chat), cfg);
    let limit = limits::max_group_text_len(proto.identity.name.len());
    let mut out = Vec::new();
    proto
        .build(
            Command::SendGroupText {
                channel_idx: 0,
                text: [vec![b'x'; limit - 1], "é".as_bytes().to_vec()].concat(),
                timestamp: None,
                token: None,
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    let msg = ch.parse(&Frame::parse(&reply_bytes(&out)).unwrap().payload).unwrap();
    assert_eq!(msg.text, vec![b'x'; limit - 1]);
}

// SetChannelScope mutates the configured slot in place, delivers the whole channel to the driver
// for persistence, ignores a pinned slot, and rejects an empty one.
#[test]
fn set_channel_scope() {
    let key = crate::proto::meshcore::transport::derive_region_key("nl-li");
    let pinned = crate::proto::meshcore::transport::derive_region_key("test");
    let mut locked = GroupChannel::from_hashtag("+test");
    locked.scope = FloodScope::Pinned(pinned);
    let cfg = Config {
        channels: vec![GroupChannel::from_psk(&[0x11u8; 16]).unwrap(), locked],
        ..Config::default()
    };
    let (mut proto, mut state) = MeshCoreProto::new(ident(1, Role::Chat), cfg);
    let mut out = Vec::new();
    proto
        .build(
            Command::SetChannelScope {
                channel_idx: 0,
                scope: FloodScope::Key(key),
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    assert_eq!(
        state.channel_at(0).unwrap().scope,
        FloodScope::Key(key),
        "applied in place"
    );
    match deliver(&out) {
        Some(Event::ChannelScopeChanged { channel_idx, channel }) => {
            assert_eq!(*channel_idx, 0);
            assert_eq!(channel.scope, FloodScope::Key(key));
            assert_eq!(channel.key_len, 16, "the event includes the whole channel");
        }
        other => panic!("expected ChannelScopeChanged, got {other:?}"),
    }

    // A pinned slot keeps its own key: the write is ignored and announces nothing
    let mut out = Vec::new();
    proto
        .build(
            Command::SetChannelScope {
                channel_idx: 1,
                scope: FloodScope::Unscoped,
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    assert_eq!(state.channel_at(1).unwrap().scope, FloodScope::Pinned(pinned));
    assert!(deliver(&out).is_none(), "an ignored write announces nothing");

    assert!(
        proto
            .build(
                Command::SetChannelScope {
                    channel_idx: 7,
                    scope: FloodScope::Unscoped,
                },
                &mut state,
                0,
                &mut Vec::new()
            )
            .is_err(),
        "an empty slot is rejected"
    );
}

// A companion CMD_SET_CHANNEL has no scope, so a same-key rewrite keeps a manually configured scope
// rather than resetting it. A changed key is a different channel and takes the incoming scope.
#[test]
fn same_key_keeps_scope() {
    let key = crate::proto::meshcore::transport::derive_region_key("nl-li");
    let cfg = Config {
        channels: vec![GroupChannel::from_psk(&[0x11u8; 16]).unwrap()],
        ..Config::default()
    };
    let (mut proto, mut state) = MeshCoreProto::new(ident(1, Role::Chat), cfg);
    let mut out = Vec::new();

    // Manually set the slot scope to a region
    proto
        .build(
            Command::SetChannelScope {
                channel_idx: 0,
                scope: FloodScope::Key(key),
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();

    // A same-key rewrite (a companion write, scope Default) keeps the manually configured scope
    proto
        .build(
            Command::SetChannel {
                channel_idx: 0,
                channel: Some(GroupChannel::from_psk(&[0x11u8; 16]).unwrap()),
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    assert_eq!(
        state.channel_at(0).unwrap().scope,
        FloodScope::Key(key),
        "a same-key rewrite keeps the scope"
    );

    // A changed key is a different channel, so it takes the incoming inherit scope
    proto
        .build(
            Command::SetChannel {
                channel_idx: 0,
                channel: Some(GroupChannel::from_psk(&[0x99u8; 16]).unwrap()),
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    assert_eq!(
        state.channel_at(0).unwrap().scope,
        FloodScope::Default,
        "a changed key resets to the incoming scope"
    );

    // A same-key rewrite with its own scope keeps it, and the stored scope is kept only for a
    // scope-less write.
    let mut scoped_write = GroupChannel::from_psk(&[0x99u8; 16]).unwrap();
    scoped_write.scope = FloodScope::Unscoped;
    proto
        .build(
            Command::SetChannel {
                channel_idx: 0,
                channel: Some(scoped_write),
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    assert_eq!(
        state.channel_at(0).unwrap().scope,
        FloodScope::Unscoped,
        "a write with its own scope is not overwritten by the stored scope"
    );
}

// A message reports the scope it arrived under, whatever its payload type: the transport code is a
// tag over the payload, independent of the decryption key.
// A message in an unconfigured region
// decrypts with its code announced, an undecryptable one announces its code alone, and a pinned
// key needs no region entry.
#[test]
fn arrival_scope() {
    let ch = GroupChannel::from_psk(&[0x11u8; 16]).unwrap();
    let test_ch = GroupChannel::from_hashtag("+test");
    let ours = transport::Region::from_name("eu").unwrap();
    let pinned_key = transport::derive_region_key("test");
    let node_id = ident(2, Role::Chat);

    let (mut sender, mut s_state) = resident_node(
        ident(1, Role::Chat),
        Config {
            channels: vec![ch.clone(), test_ch.clone()],
            ..Config::default()
        },
    );
    let mut pinned_ch = test_ch;
    pinned_ch.scope = FloodScope::Pinned(pinned_key);
    let (mut node, mut n_state) = resident_node(
        node_id.clone(),
        Config {
            channels: vec![ch, pinned_ch],
            regions: vec![ours.clone()],
            ..Config::default()
        },
    );
    learn_each_other(&mut sender, &mut s_state, &mut node, &mut n_state);

    let mut post = |channel_idx: u8, text: &[u8]| {
        let mut out = Vec::new();
        sender
            .build(
                Command::SendGroupText {
                    channel_idx,
                    text: text.to_vec(),
                    timestamp: Some(1),
                    token: None,
                },
                &mut s_state,
                0,
                &mut out,
            )
            .unwrap();
        reply_bytes(&out)
    };
    // Each delivery decodes its own frame from the one transmission
    let rx = |wire: &[u8]| Frame::parse(wire).unwrap();
    let group_wire = post(0, b"hi all");
    let group = rx(&group_wire);
    let on_pinned = rx(&post(1, b"hi region"));

    let mut dm_out = Vec::new();
    sender
        .build(
            Command::SendText {
                txt_type: txt::TxtType::Plain,
                attempt: 0,
                timestamp: None,
                to: node_id.public_key(),
                text: b"hi node".to_vec(),
                token: None,
            },
            &mut s_state,
            30_000,
            &mut dm_out,
        )
        .unwrap();
    let dm_wire = reply_bytes(&dm_out);
    let dm = rx(&dm_wire);

    // A TxtMsg with no matching key: nothing to deliver, and a code to report
    let opaque = Frame {
        route: RouteType::Flood,
        payload_type: PayloadType::TxtMsg as u8,
        version: 0,
        transport_codes: None,
        path: Path::empty(1).unwrap(),
        payload: vec![0x99; 20],
    };

    let code_under =
        |frame: &Frame, key: &[u8; 16]| transport::calc_transport_code(key, frame.payload_type, &frame.payload);
    let scoped = |frame: &Frame, key: &[u8; 16]| {
        let mut copy = rx(&frame.serialize().unwrap());
        copy.route = RouteType::TransportFlood;
        copy.transport_codes = Some([code_under(frame, key), 0]);
        copy
    };
    let theirs = transport::region_key("#nowhere");
    let unknown = |frame: &Frame| transport::RxScope::Unknown {
        code: code_under(frame, &theirs),
    };

    // (label, frame, the scope stamped on the delivery, the code announced)
    let cases = [
        (
            "group post, unscoped",
            rx(&group_wire),
            Some(transport::RxScope::Unscoped),
            None,
        ),
        (
            "group post, our region",
            scoped(&group, &ours.key),
            Some(transport::RxScope::Known { region: Some(0) }),
            None,
        ),
        (
            "group post, an unconfigured region",
            scoped(&group, &theirs),
            Some(unknown(&group)),
            Some(code_under(&group, &theirs)),
        ),
        ("dm, unscoped", rx(&dm_wire), Some(transport::RxScope::Unscoped), None),
        (
            "dm, our region",
            scoped(&dm, &ours.key),
            Some(transport::RxScope::Known { region: Some(0) }),
            None,
        ),
        (
            "dm, an unconfigured region",
            scoped(&dm, &theirs),
            Some(unknown(&dm)),
            Some(code_under(&dm, &theirs)),
        ),
        ("undecodable, our region", scoped(&opaque, &ours.key), None, None),
        (
            "undecodable, an unconfigured region",
            scoped(&opaque, &theirs),
            None,
            Some(code_under(&opaque, &theirs)),
        ),
        (
            "group post on a pinned channel",
            scoped(&on_pinned, &pinned_key),
            Some(transport::RxScope::Known { region: None }),
            None,
        ),
    ];
    for (i, (label, frame, want_scope, want_code)) in cases.into_iter().enumerate() {
        let mut out = Vec::new();
        node.ingest_first(frame, None, &mut n_state, 100 + i as u64, &mut out);
        let events = delivered(&out);
        let got = events.iter().find_map(|e| match e {
            Event::GroupText { scope, .. } | Event::Text { scope, .. } => Some(*scope),
            _ => None,
        });
        assert_eq!(got, want_scope, "{label}");

        let announced: Vec<u16> = events
            .iter()
            .filter_map(|e| match e {
                Event::UnknownScopeRx { code, .. } => Some(*code),
                _ => None,
            })
            .collect();
        assert_eq!(announced, want_code.into_iter().collect::<Vec<u16>>(), "{label}");
    }
}

// A delivered message reports the route as the packet's own `path_len` byte, hash size included,
// as upstream copies `pkt->path_len` into the companion frame, and the archived byte decodes back
// to the same route.
#[test]
fn received_path_len_byte() {
    let ch = GroupChannel::from_psk(&[0x11u8; 16]).unwrap();
    let node_id = ident(2, Role::Chat);
    let (mut sender, mut s_state) = resident_node(
        ident(1, Role::Chat),
        Config {
            channels: vec![ch.clone()],
            ..Config::default()
        },
    );
    let (mut node, mut n_state) = resident_node(
        node_id.clone(),
        Config {
            channels: vec![ch],
            ..Config::default()
        },
    );
    learn_each_other(&mut sender, &mut s_state, &mut node, &mut n_state);

    // (hash size, hop count), every hash size the byte can encode
    let paths = [(1u8, 2usize), (2, 0), (2, 3), (3, 1)];
    let mut now = 30_000;
    for (hash_size, hops) in paths {
        let text = alloc::format!("{hash_size}x{hops}").into_bytes();
        let commands = [
            Command::SendGroupText {
                channel_idx: 0,
                text: text.clone(),
                timestamp: Some(1),
                token: None,
            },
            Command::SendText {
                txt_type: txt::TxtType::Plain,
                attempt: 0,
                timestamp: None,
                to: node_id.public_key(),
                text,
                token: None,
            },
        ];
        for command in commands {
            let label = alloc::format!("{command:?}");
            let mut out = Vec::new();
            sender.build(command, &mut s_state, now, &mut out).unwrap();
            let hop_bytes = (0x40u8..).take(hops * usize::from(hash_size)).collect();
            let frame = Frame {
                route: RouteType::Flood,
                path: Path::new(hash_size, hop_bytes).unwrap(),
                ..Frame::parse(&reply_bytes(&out)).unwrap()
            };
            let wire = frame.path.path_len_byte();

            let mut out = Vec::new();
            node.ingest_first(frame, None, &mut n_state, now, &mut out);
            let route = delivered(&out)
                .into_iter()
                .find_map(|e| match e {
                    Event::GroupText { route, .. } | Event::Text { route, .. } => Some(*route),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{label}: nothing delivered"));
            assert_eq!(route.path_len_byte(), wire, "{label}");
            assert_eq!(RxRoute::from_path_len_byte(wire), route, "{label}");
            now += 1_000;
        }
    }
}
