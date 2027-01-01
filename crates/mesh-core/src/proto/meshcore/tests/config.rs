//! Runtime-config tests: `Command::Configure` mutates in-RAM identity/config and sends nothing

use super::*;
use crate::proto::meshcore::AdvertLocPolicy;

// Command::Configure changes the in-RAM identity and config and sends no frame.
// An accepted LBT setting produces one Event::LbtChanged, and a rejected one produces no event.
// PathHashMode and AutoAdd are converted from their wire value, and the other settings are stored as given.
#[test]
fn configure_in_ram() {
    let (mut proto, mut state) = MeshCoreProto::new(ident(1, Role::Repeater), Config::default());
    let mut out = Vec::new();
    fn set(proto: &mut MeshCoreProto, state: &mut State, out: &mut Vec<Action<Event>>, setting: NodeSetting) {
        proto.build(Command::Configure(setting), state, 10, out).unwrap();
    }

    // Settings that apply in RAM verbatim, one per destination struct the dispatch writes to
    set(&mut proto, &mut state, &mut out, NodeSetting::Name(b"newname".to_vec()));
    assert_eq!(proto.identity.name, b"newname");
    set(&mut proto, &mut state, &mut out, NodeSetting::MultiAcks(2));
    assert_eq!(proto.cfg.multi_acks, 2);
    set(
        &mut proto,
        &mut state,
        &mut out,
        NodeSetting::LoopDetect(routing::LoopDetect::Strict),
    );
    assert_eq!(proto.identity.forward.loop_detect, routing::LoopDetect::Strict);
    set(&mut proto, &mut state, &mut out, NodeSetting::FloodMaxUnscoped(3));
    assert_eq!(proto.identity.forward.flood_max_unscoped, 3);
    set(&mut proto, &mut state, &mut out, NodeSetting::FloodMaxAdvert(5));
    assert_eq!(proto.identity.forward.flood_max_advert, 5);

    // wire mode 2 maps to a 3-byte originating hash width
    set(&mut proto, &mut state, &mut out, NodeSetting::PathHashMode(2));
    assert_eq!(proto.identity.path_hash_size(), 3);
    // mode > 2 is rejected, leaving the width unchanged
    assert!(
        proto
            .build(
                Command::Configure(NodeSetting::PathHashMode(3)),
                &mut state,
                12,
                &mut out
            )
            .is_err()
    );
    assert_eq!(proto.identity.path_hash_size(), 3);

    // LBT RSSI threshold must be in -110..=-40
    set(
        &mut proto,
        &mut state,
        &mut out,
        NodeSetting::Lbt {
            mode: crate::proto::meshcore::LbtMode::Rssi,
            rssi_threshold: -90,
        },
    );
    assert_eq!(proto.cfg.lbt_rssi_threshold, -90);
    // Threshold out of bounds is rejected, leaving the threshold unchanged
    assert!(
        proto
            .build(
                Command::Configure(NodeSetting::Lbt {
                    mode: crate::proto::meshcore::LbtMode::Rssi,
                    rssi_threshold: -30
                }),
                &mut state,
                12,
                &mut out
            )
            .is_err()
    );
    assert_eq!(proto.cfg.lbt_rssi_threshold, -90);

    // The config byte holds the overwrite-oldest bit (bit 0), which flips the table-full policy
    // and is stripped from the stored role mask, where it would alias role NONE = ADV_TYPE 0.
    set(
        &mut proto,
        &mut state,
        &mut out,
        NodeSetting::AutoAdd {
            config: AUTO_ADD_OVERWRITE_OLDEST | 0x04,
            max_hops: 3,
        },
    );
    assert_eq!(proto.cfg.autoadd.role_mask, 0x04, "overwrite bit stripped");
    assert_eq!(proto.cfg.autoadd.max_hops, 3);
    assert!(proto.cfg.overwrite_oldest_contact_when_full);

    // Configure sends nothing, and its one event is the LBT setting of record for the radio loop,
    // raised for the change that went through and not for the rejected one.
    assert_eq!(out.len(), 1, "one event in all");
    assert!(
        matches!(
            &out[0],
            Action::Deliver(Event::LbtChanged {
                mode: crate::proto::meshcore::LbtMode::Rssi,
                rssi_threshold: -90,
            })
        ),
        "the LBT setting of record reaches the radio"
    );
}

// A newcomer's advert whose role manual-add leaves out, or which arrived from further away than the hop ceiling, is
// surfaced for the client to add but not auto-stored.
// The ceiling applies with manual-add off too, and a contact already held refreshes past it, as upstream filters only
// adverts with no contact.
#[test]
fn manual_add_storage_gate() {
    // Node A (a Chat) originates a flood self-advert
    let (mut a, mut a_state) = MeshCoreProto::new(ident(1, Role::Chat), Config::default());
    let a_pk = a.identity.public_key();
    a.set_unix_time(1_000);
    let mut a_out = Vec::new();
    a.build(Command::Advertise, &mut a_state, 10, &mut a_out).unwrap();
    let adv_bytes = reply_bytes(&a_out);

    // A repeater with the given manual-add switch, role mask and hop ceiling, ingesting A's advert
    // over `hops` relays: returns (advert surfaced, contact stored), the path outside the signed
    // advert.
    let ingest_with_mask = |manual: bool, role_mask: u8, max_hops: u8, hops: u8| {
        let (mut b, mut b_state) = MeshCoreProto::new(ident(7, Role::Repeater), Config::default());
        let mut cfg = Vec::new();
        b.build(
            Command::Configure(NodeSetting::ManualAdd(manual)),
            &mut b_state,
            11,
            &mut cfg,
        )
        .unwrap();
        b.build(
            Command::Configure(NodeSetting::AutoAdd {
                config: role_mask,
                max_hops,
            }),
            &mut b_state,
            12,
            &mut cfg,
        )
        .unwrap();
        let mut frame = Frame::parse(&adv_bytes).unwrap();
        frame.path = Path::new(1, (0..hops).collect()).unwrap();
        let mut out = Vec::new();
        b.ingest_first(frame, None, &mut b_state, 13, &mut out);
        (
            matches!(deliver(&out), Some(Event::Advert { .. })),
            b_state.contact(&a_pk).is_some(),
        )
    };

    // (label, manual add, role mask, max hops, hops, (advert surfaced, contact stored))
    type Case = (&'static str, bool, u8, u8, u8, (bool, bool));
    // Chat's role bit is 1 << 1, and max_hops 1 admits a direct advert only
    let cases: &[Case] = &[
        ("role filtered", true, 0, 0, 0, (true, false)),
        ("role enabled", true, 1 << 1, 0, 0, (true, true)),
        ("inside the hop ceiling", true, 0xFF, 1, 0, (true, true)),
        ("past the hop ceiling", true, 0xFF, 1, 1, (true, false)),
        ("every role with manual add off", false, 0, 0, 0, (true, true)),
        ("past the hop ceiling, manual add off", false, 0, 1, 1, (true, false)),
    ];
    for (label, manual, role_mask, max_hops, hops, want) in cases {
        assert_eq!(
            ingest_with_mask(*manual, *role_mask, *max_hops, *hops),
            *want,
            "{label}"
        );
    }

    // With manual add on, a mask with every bit set enables only the four roles that have a bit
    for adv_type in 0..16 {
        let policy = |manual_add| AutoAddConfig {
            manual_add,
            role_mask: 0xFF,
            max_hops: 0,
        };
        assert_eq!(
            policy(true).should_store(adv_type, 0),
            (1..=4).contains(&adv_type),
            "type {adv_type}"
        );
        assert!(
            policy(false).should_store(adv_type, 0),
            "type {adv_type}, manual add off"
        );
    }

    // A held contact's later advert from past the ceiling refreshes it
    let (mut b, mut b_state) = MeshCoreProto::new(ident(7, Role::Repeater), Config::default());
    let mut out = Vec::new();
    b.ingest_first(Frame::parse(&adv_bytes).unwrap(), None, &mut b_state, 13, &mut out);
    assert!(b_state.contact(&a_pk).is_some(), "the direct advert stores");
    b.build(
        Command::Configure(NodeSetting::AutoAdd { config: 0, max_hops: 1 }),
        &mut b_state,
        14,
        &mut out,
    )
    .unwrap();
    a.set_unix_time(2_000);
    let mut a_out = Vec::new();
    a.build(Command::Advertise, &mut a_state, 20, &mut a_out).unwrap();
    let mut later = Frame::parse(&reply_bytes(&a_out)).unwrap();
    later.path = Path::new(1, vec![1, 2, 3]).unwrap();
    b.ingest_first(later, None, &mut b_state, 21, &mut out);
    assert_eq!(
        b_state.contact(&a_pk).map(|c| c.last_advert_ts),
        Some(2_000),
        "a held contact refreshes past the hop ceiling"
    );
}

// The runtime forwarding kill-switch (`set repeat off`) stops a repeater from relaying floods and DIRECT traces
#[cfg(feature = "repeater")]
#[test]
fn repeat_off_stops_relay() {
    let bob = ident(2, Role::Repeater);
    let (mut b, mut b_state) = MeshCoreProto::new(bob.clone(), Config::default());

    // A flood REQ destined elsewhere (dest hash != ours), where `dest_tweak` varies the packet hash
    // so a second ingest is not dedup-dropped.
    let flood = |dest_tweak: u8| {
        let mut payload = vec![bob.public_key()[0].wrapping_add(dest_tweak), 0x55];
        payload.extend_from_slice(&[0u8; 18]); // 2-byte MAC + one 16-byte cipher block
        Frame {
            route: RouteType::Flood,
            payload_type: PayloadType::Req as u8,
            version: 0,
            transport_codes: None,
            path: Path::empty(1).unwrap(),
            payload,
        }
    };
    // A TRACE over 2-byte hops with this repeater as the first of two, where `tag` varies the packet hash
    let trace = |tag: u32| {
        let key = bob.public_key();
        Frame::originate(
            RouteType::Direct,
            PayloadType::Trace,
            Path::empty(1).unwrap(),
            trace::build(tag, 0, 0x01, &[key[0], key[1], 0x99, 0x98]),
        )
    };

    let mut on = Vec::new();
    b.ingest_first(flood(1), None, &mut b_state, 1, &mut on);
    assert!(
        on.iter().any(|a| matches!(a, Action::Rebroadcast(_))),
        "a repeater relays a flood while repeat is on"
    );
    let mut on = Vec::new();
    b.ingest_first(trace(1), None, &mut b_state, 1, &mut on);
    assert!(
        on.iter().any(|a| matches!(a, Action::Rebroadcast(_))),
        "a repeater relays a trace while repeat is on"
    );

    let mut cfg = Vec::new();
    b.build(
        Command::Configure(NodeSetting::Repeat(false)),
        &mut b_state,
        2,
        &mut cfg,
    )
    .unwrap();
    let mut off = Vec::new();
    b.ingest_first(flood(3), None, &mut b_state, 3, &mut off);
    b.ingest_first(trace(2), None, &mut b_state, 3, &mut off);
    assert!(
        !off.iter().any(|a| matches!(a, Action::Rebroadcast(_))),
        "repeat off relays nothing"
    );
}

// An admin's CLI_DATA command DM is parsed and applied in-RAM (not surfaced as CommandData), and the node replies with
// a DM.
// `clock sync` has no explicit time: the node adopts the message stamp plus one second, and the reply DM is stamped
// with the adopted clock.
#[test]
fn admin_cli_dm_applies() {
    // 2026-01-02T03:04:05Z
    const SYNC_TS: u32 = 1_767_323_045;
    let admin = ident(1, Role::Chat);
    let node_id = ident(2, Role::Repeater);
    let (mut a, mut a_st) = MeshCoreProto::new(admin.clone(), Config::default());
    let cfg = Config {
        clock_settable: true,
        ..Config::default()
    };
    let (mut node, mut n_st) = MeshCoreProto::new(node_id.clone(), cfg);
    node.set_unix_time(1000);

    // Each side learns the other, and the node provisions the admin in its ACL
    learn_each_other(&mut a, &mut a_st, &mut node, &mut n_st);
    learn_each_other(&mut node, &mut n_st, &mut a, &mut a_st);
    node.build(
        Command::SetPerm {
            pubkey: admin.public_key(),
            perms: 3,
        },
        &mut n_st,
        21,
        &mut Vec::new(),
    )
    .unwrap();

    // Admin -> node: a CLI_DATA "set name newname" command DM
    let shared = a.shared_with(&a_st, &node_id.public_key()).unwrap();
    let inner = txt::build(1000, txt::TxtType::CliData, 0, b"set name newname");
    let dm = a
        .build_dm(
            &a_st,
            &node_id.public_key(),
            PayloadType::TxtMsg,
            &shared,
            &inner,
            false,
        )
        .unwrap();
    let mut out = Vec::new();
    node.ingest_first(
        Frame::parse(&dm.serialize().unwrap()).unwrap(),
        None,
        &mut n_st,
        40,
        &mut out,
    );

    // Applied in-RAM, not surfaced as a CommandData event, and a reply DM was sent
    assert_eq!(node.identity.name, b"newname");
    assert!(
        !out.iter()
            .any(|a| matches!(a, Action::Deliver(Event::CommandData { .. }))),
        "an admin command is handled, not surfaced"
    );
    assert!(
        out.iter().any(|a| matches!(a, Action::Reply(_))),
        "the node sends a CLI reply DM"
    );

    // `clock sync` takes its epoch from the message stamp rather than from the command text
    let inner = txt::build(SYNC_TS, txt::TxtType::CliData, 0, b"clock sync");
    let dm = a
        .build_dm(
            &a_st,
            &node_id.public_key(),
            PayloadType::TxtMsg,
            &shared,
            &inner,
            false,
        )
        .unwrap();
    let mut out = Vec::new();
    node.ingest_first(
        Frame::parse(&dm.serialize().unwrap()).unwrap(),
        None,
        &mut n_st,
        50,
        &mut out,
    );
    assert_eq!(node.unix_time, SYNC_TS + 1);
    assert!(delivered(&out).iter().any(|e| matches!(
        e,
        Event::ClockSet(t) if *t == SYNC_TS + 1
    )));

    // The admin decodes the reply as CLI data.
    // The flooded command produced a PATH return first, so the reply is the TxtMsg frame, not the first out.
    let reply = out
        .iter()
        .find_map(|a| match a {
            Action::Reply(f) if Frame::parse(&f.bytes).unwrap().payload_type == PayloadType::TxtMsg as u8 => {
                Some(f.bytes.clone())
            }
            _ => None,
        })
        .expect("a CLI reply DM was produced");
    let mut back = Vec::new();
    a.ingest_first(Frame::parse(&reply).unwrap(), None, &mut a_st, 60, &mut back);
    assert!(delivered(&back).iter().any(|e| matches!(
        e,
        Event::CommandData { text, timestamp, .. }
            if text == b"OK - clock set: 03:04 - 2/1/2026 UTC" && *timestamp == SYNC_TS + 1
    )));
}

// A `clock sync` from the local link has no message timestamp: the reply states that and the clock is not written,
// whether or not it was set before.
#[test]
fn local_clock_sync_has_no_timestamp() {
    for unix_time in [0, 1_767_323_045] {
        let cfg = Config {
            clock_settable: true,
            ..Config::default()
        };
        let (mut node, mut st) = MeshCoreProto::new(ident(2, Role::Repeater), cfg);
        node.set_unix_time(unix_time);
        let mut out = Vec::new();
        node.run_frame_cli(b"clock sync", Some(7), &mut st, 0, &mut out);
        assert!(
            matches!(
                delivered(&out).as_slice(),
                [Event::CliReply { token: Some(7), handled: true, text }]
                    if text == b"Error: command has no timestamp, use time <unix seconds>"
            ),
            "one reply and no clock write at {unix_time}"
        );
        assert_eq!(node.unix_time, unix_time);
    }
}

// `time <secs>` and `clock sync` write the wall clock only where the host opted in (`clock_settable`), guarded against
// moving backwards, and announce it via Event::ClockSet.
// The `clock` read responds in either case.
#[test]
fn clock_set_gated_monotonic() {
    // 2026-01-02T03:04:05Z
    const NOW: u32 = 1_767_323_045;

    // Flag off (the default): both verbs are rejected, the clock is unchanged, nothing is announced
    let (mut node, mut st) = MeshCoreProto::new(ident(2, Role::Repeater), Config::default());
    node.set_unix_time(1_000);
    let mut out = Vec::new();
    for cmd in [cli::AdminCommand::SetClock(NOW), cli::AdminCommand::SyncClock] {
        assert_eq!(
            node.apply_admin_cli(cmd, NOW, &mut st, 0, &mut out),
            "Error: clock is host-managed"
        );
    }
    assert_eq!(node.unix_time, 1_000);
    assert!(out.is_empty(), "a rejected set announces nothing");
    assert_eq!(
        node.apply_admin_cli(cli::AdminCommand::GetClock, 0, &mut st, 0, &mut out),
        "00:16 - 1/1/1970 UTC"
    );

    // Flag on: a forward `time` is applied as specified and is announced for the driver to apply
    let cfg = Config {
        clock_settable: true,
        ..Config::default()
    };
    let (mut node, mut st) = MeshCoreProto::new(ident(2, Role::Repeater), cfg);
    node.set_unix_time(1_000);
    let mut out = Vec::new();
    assert_eq!(
        node.apply_admin_cli(cli::AdminCommand::SetClock(NOW), 0, &mut st, 0, &mut out),
        "OK - clock set: 03:04 - 2/1/2026 UTC"
    );
    assert_eq!(node.unix_time, NOW);
    assert!(matches!(out.last(), Some(Action::Deliver(Event::ClockSet(NOW)))));

    // The guard measures against the moved clock, so the same value cannot be set twice
    assert_eq!(
        node.apply_admin_cli(cli::AdminCommand::SetClock(NOW), 0, &mut st, 0, &mut out),
        "Error: clock cannot go backwards"
    );

    // `clock sync` adopts one second past the message's own stamp
    out.clear();
    assert_eq!(
        node.apply_admin_cli(cli::AdminCommand::SyncClock, NOW + 10, &mut st, 0, &mut out),
        "OK - clock set: 03:04 - 2/1/2026 UTC"
    );
    assert_eq!(node.unix_time, NOW + 11);
    assert!(matches!(
        out.last(),
        Some(Action::Deliver(Event::ClockSet(t))) if *t == NOW + 11
    ));
    assert_eq!(
        node.apply_admin_cli(cli::AdminCommand::SyncClock, 1_000, &mut st, 0, &mut out),
        "Error: clock cannot go backwards"
    );
}

// `contact.timesource <hex> on|off` updates only `CONTACT_FLAG_TIME_TOWER` on the matching contact,
// emits `ContactStored` for persistence, and returns an error when no contact matches the prefix.
#[test]
fn contact_timesource_flag() {
    use crate::proto::meshcore::companion::CONTACT_FLAG_TIME_TOWER;
    const FAV: [u8; 32] = [0x77; 32];
    const PLAIN: [u8; 32] = [0x99; 32];
    let (mut node, mut st) = MeshCoreProto::new(ident(2, Role::Chat), Config::default());
    for (public_key, flags) in [(FAV, 0x03), (PLAIN, 0x00)] {
        node.build(
            Command::AddUpdateContact {
                public_key,
                adv_type: 1,
                flags,
                out_path: None,
                name: b"c".to_vec(),
                gps_lat: None,
                gps_lon: None,
                last_advert_ts: 0,
                lastmod: None,
                last_active: None,
                token: None,
            },
            &mut st,
            0,
            &mut Vec::new(),
        )
        .unwrap();
    }

    // (line, reply, favourite's flags after, plain contact's flags after, record announced)
    type Case = (&'static str, &'static str, u8, u8, Option<[u8; 32]>);
    let cases: [Case; 4] = [
        (
            "contact.timesource 7777 on",
            "OK - used for time requests",
            0x03 | CONTACT_FLAG_TIME_TOWER,
            0x00,
            Some(FAV),
        ),
        (
            "contact.timesource 99 on",
            "OK - used for time requests once favourited",
            0x03 | CONTACT_FLAG_TIME_TOWER,
            CONTACT_FLAG_TIME_TOWER,
            Some(PLAIN),
        ),
        (
            "contact.timesource 77 off",
            "OK - no longer used for time requests",
            0x03,
            CONTACT_FLAG_TIME_TOWER,
            Some(FAV),
        ),
        (
            "contact.timesource abcd on",
            "Error: no contact starts with that prefix",
            0x03,
            CONTACT_FLAG_TIME_TOWER,
            None,
        ),
    ];
    for (line, reply, fav_flags, plain_flags, announced) in cases {
        let mut out = Vec::new();
        assert_eq!(
            node.apply_admin_cli(cli::parse(line), 0, &mut st, 0, &mut out),
            reply,
            "{line}"
        );
        assert_eq!(st.contact(&FAV).unwrap().flags, fav_flags, "{line}");
        assert_eq!(st.contact(&PLAIN).unwrap().flags, plain_flags, "{line}");
        let stored = delivered(&out).iter().find_map(|e| match e {
            Event::ContactStored { public_key } => Some(*public_key),
            _ => None,
        });
        assert_eq!(stored, announced, "{line}");
    }
}

// A CLI_COMMAND text DM runs the node CLI only for a sender whose contact flags grant remote CLI.
// Granted runs it and replies as CLI_DATA under a monotonic-unique stamp (stepped past the sender timestamp on
// collision, any correlation prefix reflected).
// Not granted surfaces the type 3 event, no reply or PATH return.
// An ACL admin's CLI_COMMAND uses the admin path as a synonym of CLI_DATA.
#[test]
fn cli_command_remote_flag() {
    const NOW: u32 = 50_000;
    let sender = ident(1, Role::Chat);
    let node_id = ident(2, Role::Chat);
    let (mut a, mut a_st) = MeshCoreProto::new(sender.clone(), Config::default());
    let (mut node, mut n_st) = MeshCoreProto::new(node_id.clone(), Config::default());
    node.set_unix_time(NOW);
    learn_each_other(&mut a, &mut a_st, &mut node, &mut n_st);
    learn_each_other(&mut node, &mut n_st, &mut a, &mut a_st);

    let node_pk = node_id.public_key();
    let shared = a.shared_with(&a_st, &node_pk).unwrap();
    let send = |a: &MeshCoreProto, a_st: &State, ts: u32, text: &[u8]| {
        let inner = txt::build(ts, txt::TxtType::CliCommand, 0, text);
        a.build_dm(a_st, &node_pk, PayloadType::TxtMsg, &shared, &inner, false)
            .unwrap()
            .serialize()
            .unwrap()
    };

    // Without the grant it surfaces as a type 3 message and produces no reply or PATH return
    let mut out = Vec::new();
    node.ingest_first(
        Frame::parse(&send(&a, &a_st, 1_234, b"get name")).unwrap(),
        None,
        &mut n_st,
        30,
        &mut out,
    );
    assert!(delivered(&out).iter().any(|e| matches!(
        e,
        Event::CliCommand { from, text, .. }
            if *from == sender.public_key() && text == b"get name"
    )));
    assert!(
        !out.iter().any(|a| matches!(a, Action::Reply(_))),
        "an ungranted CLI_COMMAND produces no reply and no PATH return"
    );

    // Granted: handled rather than surfaced, and the reply's stamp collides with the sender's stamp
    // (both NOW), so the reply stamp is bumped by one.
    n_st.contacts
        .iter_mut()
        .find(|c| c.public_key == sender.public_key())
        .unwrap()
        .flags = companion::CONTACT_FLAG_REMOTE_CLI;
    let mut out = Vec::new();
    node.ingest_first(
        Frame::parse(&send(&a, &a_st, NOW, b"clock")).unwrap(),
        None,
        &mut n_st,
        40,
        &mut out,
    );
    assert!(
        !delivered(&out).iter().any(|e| matches!(e, Event::CliCommand { .. })),
        "a granted CLI_COMMAND is handled, not surfaced"
    );
    let mut back = Vec::new();
    a.ingest_first(
        Frame::parse(&reply_bytes(&out)).unwrap(),
        None,
        &mut a_st,
        41,
        &mut back,
    );
    assert!(delivered(&back).iter().any(|e| matches!(
        e,
        Event::CommandData { text, timestamp, .. }
            if text == b"13:53 - 1/1/1970 UTC" && *timestamp == NOW + 1
    )));

    // An unknown prefixed command reflects the prefix before the error, stamp one past the previous
    let mut out = Vec::new();
    node.ingest_first(
        Frame::parse(&send(&a, &a_st, 7, b"zz|frobnicate")).unwrap(),
        None,
        &mut n_st,
        42,
        &mut out,
    );
    let mut back = Vec::new();
    a.ingest_first(
        Frame::parse(&reply_bytes(&out)).unwrap(),
        None,
        &mut a_st,
        43,
        &mut back,
    );
    assert!(delivered(&back).iter().any(|e| matches!(
        e,
        Event::CommandData { text, timestamp, .. }
            if text == b"zz|Unknown command" && *timestamp == NOW + 1
    )));

    // A known prefixed command reflects the prefix in front of its reply
    let mut out = Vec::new();
    node.ingest_first(
        Frame::parse(&send(&a, &a_st, 8, b"ab|clock")).unwrap(),
        None,
        &mut n_st,
        44,
        &mut out,
    );
    let mut back = Vec::new();
    a.ingest_first(
        Frame::parse(&reply_bytes(&out)).unwrap(),
        None,
        &mut a_st,
        45,
        &mut back,
    );
    assert!(delivered(&back).iter().any(|e| matches!(
        e,
        Event::CommandData { text, timestamp, .. }
            if text == b"ab|13:53 - 1/1/1970 UTC" && *timestamp == NOW + 2
    )));

    // An ACL admin's CLI_COMMAND uses the admin path, a synonym of CLI_DATA
    node.build(
        Command::SetPerm {
            pubkey: sender.public_key(),
            perms: 3,
        },
        &mut n_st,
        60,
        &mut Vec::new(),
    )
    .unwrap();
    let mut out = Vec::new();
    node.ingest_first(
        Frame::parse(&send(&a, &a_st, 99, b"set name newname")).unwrap(),
        None,
        &mut n_st,
        61,
        &mut out,
    );
    assert_eq!(node.identity.name, b"newname");
    assert!(
        !delivered(&out).iter().any(|e| matches!(e, Event::CliCommand { .. })),
        "an admin's CLI_COMMAND is handled, not surfaced"
    );
    assert!(out.iter().any(|a| matches!(a, Action::Reply(_))));
}

// The correlation prefix of a logged-in admin's command is stripped before dispatch and leads the reply, errors
// included.
// The board settings handler receives the line without it.
// A value read with `get` is prefixed with `> `, and an error or a listing is not.
#[test]
fn admin_cli_reflects_prefix() {
    let admin = ident(1, Role::Chat);
    let node_id = ident(2, Role::Repeater);
    let (mut a, mut a_st) = MeshCoreProto::new(admin.clone(), Config::default());
    let (mut node, mut n_st) = MeshCoreProto::new(node_id.clone(), Config::default());
    node.set_board_settings(Some(|line| {
        line.contains(" wifi.ssid").then(|| alloc::format!("board got {line}"))
    }));
    learn_each_other(&mut a, &mut a_st, &mut node, &mut n_st);
    learn_each_other(&mut node, &mut n_st, &mut a, &mut a_st);
    node.build(
        Command::SetPerm {
            pubkey: admin.public_key(),
            perms: 3,
        },
        &mut n_st,
        21,
        &mut Vec::new(),
    )
    .unwrap();

    let node_pk = node_id.public_key();
    let shared = a.shared_with(&a_st, &node_pk).unwrap();
    let cases = [
        ("4F|set name tagged", "4F|OK"),
        ("get name", "> tagged"),
        ("  a1|get name", "a1|> tagged"),
        ("4F|nonsense", "4F|Unknown command"),
        ("4F|set wifi.ssid My Net", "4F|board got set wifi.ssid My Net"),
        ("4F|get wifi.ssid", "4F|> board got get wifi.ssid"),
        ("4F|set nope 1", "4F|Error: unknown setting"),
        ("4F|get nope", "4F|Error: unknown setting"),
        ("4F|get config", "4F|All defaults"),
        ("set owner.info Alice|Ops", "OK"),
        ("get owner.info", "> Alice|Ops"),
        ("get config", "set owner.info Alice|Ops"),
    ];
    for (ts, (line, expected)) in (4000..).zip(cases) {
        let inner = txt::build(ts, txt::TxtType::CliData, 0, line.as_bytes());
        let dm = a
            .build_dm(&a_st, &node_pk, PayloadType::TxtMsg, &shared, &inner, false)
            .unwrap();
        let mut out = Vec::new();
        node.ingest_first(
            Frame::parse(&dm.serialize().unwrap()).unwrap(),
            None,
            &mut n_st,
            u64::from(ts),
            &mut out,
        );
        // The PATH return of a flooded command precedes the reply
        let reply = out
            .iter()
            .find_map(|a| match a {
                Action::Reply(f) => Frame::parse(&f.bytes)
                    .ok()
                    .filter(|f| f.payload_type == PayloadType::TxtMsg as u8),
                _ => None,
            })
            .expect("a CLI reply DM was produced");
        let mut back = Vec::new();
        a.ingest_first(reply, None, &mut a_st, u64::from(ts), &mut back);
        let text = delivered(&back)
            .into_iter()
            .find_map(|e| match e {
                Event::CommandData { text, .. } => Some(text.clone()),
                _ => None,
            })
            .expect("the admin decodes the reply");
        assert_eq!(core::str::from_utf8(&text), Ok(expected), "{line}");
    }
    assert_eq!(node.cfg.owner_info, b"Alice\nOps", "clients receive separate lines");
}

// A CLI reply sent back to the node with its dest and src hash bytes swapped decrypts as a CLI text from the admin
// it was addressed to.
// The node drops it: a `get name` readback of `set name evil` is not run as a command, no reply
// is sent, and the admin's next command is accepted.
#[test]
fn reflected_cli_reply_dropped() {
    let admin = ident(1, Role::Chat);
    let node_id = ident(2, Role::Repeater);
    let (mut a, mut a_st) = MeshCoreProto::new(admin.clone(), Config::default());
    let (mut node, mut n_st) = MeshCoreProto::new(node_id.clone(), Config::default());
    // The node's clock is ahead of the admin clock, so its reply stamps exceed the admin's timestamps
    node.set_unix_time(5000);
    learn_each_other(&mut a, &mut a_st, &mut node, &mut n_st);
    learn_each_other(&mut node, &mut n_st, &mut a, &mut a_st);
    node.build(
        Command::SetPerm {
            pubkey: admin.public_key(),
            perms: 3,
        },
        &mut n_st,
        21,
        &mut Vec::new(),
    )
    .unwrap();

    let node_pk = node_id.public_key();
    let shared = a.shared_with(&a_st, &node_pk).unwrap();
    let run = |node: &mut MeshCoreProto, n_st: &mut State, ts: u32, text: &[u8]| {
        let inner = txt::build(ts, txt::TxtType::CliData, 0, text);
        let dm = a
            .build_dm(&a_st, &node_pk, PayloadType::TxtMsg, &shared, &inner, false)
            .unwrap();
        let mut out = Vec::new();
        node.ingest_first(
            Frame::parse(&dm.serialize().unwrap()).unwrap(),
            None,
            n_st,
            40,
            &mut out,
        );
        out
    };

    run(&mut node, &mut n_st, 4000, b"set name set name evil");
    assert_eq!(node.identity.name, b"set name evil");
    let out = run(&mut node, &mut n_st, 4001, b"get name");
    let mut reflected = out
        .iter()
        .find_map(|a| match a {
            Action::Reply(f) => Frame::parse(&f.bytes)
                .ok()
                .filter(|f| f.payload_type == PayloadType::TxtMsg as u8),
            _ => None,
        })
        .expect("a CLI reply DM was produced");
    reflected.payload.swap(0, 1);

    let mut out = Vec::new();
    node.ingest_first(reflected, None, &mut n_st, 50, &mut out);
    assert_eq!(node.identity.name, b"set name evil", "the readback is not run");
    assert!(out.is_empty(), "a reflected reply produces no reply and no event");

    run(&mut node, &mut n_st, 4002, b"set name ok");
    assert_eq!(node.identity.name, b"ok", "the admin's next command runs");
}

// `get config` is a diff against the build's defaults: an all-defaults node returns `All defaults`,
// and moving one parameter surfaces that line.
#[test]
fn get_config_default_diff() {
    let (mut node, mut st) = MeshCoreProto::new(ident(2, Role::Repeater), Config::default());
    let mut out = Vec::new();
    assert_eq!(
        node.apply_admin_cli(cli::AdminCommand::GetConfig { start: 0 }, 0, &mut st, 0, &mut out),
        "All defaults"
    );
    assert_eq!(
        node.apply_admin_cli(cli::parse("set multi.acks 3"), 0, &mut st, 0, &mut out),
        "OK"
    );
    assert_eq!(
        node.apply_admin_cli(cli::AdminCommand::GetConfig { start: 0 }, 0, &mut st, 0, &mut out),
        "set multi.acks 3"
    );
}

// Region provisioning: `region allowf/denyf/remove <name>` upsert or drop entries, and transport_keys is re-derived
// from the table, not written directly.
// Each mutation announces Event::RegionsChanged so a driver can persist it.
// `region default <name>` derives the scope key from the name without disturbing a serving flag.
// `NodeSetting::RegionKeys` replaces keys directly.
#[test]
fn region_scope_provisioning() {
    use crate::proto::meshcore::transport::{self, Region};

    let (mut node, mut st) = MeshCoreProto::new(ident(2, Role::Repeater), Config::default());
    let mut out = Vec::new();
    let key = transport::region_key("#eu");
    let regions_changed = |out: &[Action<Event>]| {
        out.iter()
            .any(|a| matches!(a, Action::Deliver(Event::RegionsChanged(_))))
    };

    // allowf on an unknown name upserts it as served and announces the new table
    assert_eq!(
        node.apply_admin_cli(cli::AdminCommand::RegionAllow(b"#eu".to_vec()), 0, &mut st, 0, &mut out),
        "OK"
    );
    assert_eq!(node.cfg.regions, vec![Region::from_name("eu").unwrap()]);
    assert!(node.identity.forward.transport_keys.contains(&key));
    assert!(matches!(
        out.last(),
        Some(Action::Deliver(Event::RegionsChanged(regions))) if regions == &node.cfg.regions
    ));

    // idempotent: a second allowf does not duplicate the entry
    out.clear();
    node.apply_admin_cli(cli::AdminCommand::RegionAllow(b"#eu".to_vec()), 0, &mut st, 0, &mut out);
    assert_eq!(node.cfg.regions.len(), 1);

    // denyf flips the flag in place, and the entry is kept rather than removed
    out.clear();
    node.apply_admin_cli(cli::AdminCommand::RegionDeny(b"#eu".to_vec()), 0, &mut st, 0, &mut out);
    assert_eq!(node.cfg.regions.len(), 1, "denyf keeps the entry");
    assert!(node.cfg.regions[0].deny_flood);
    assert!(
        !node.identity.forward.transport_keys.contains(&key),
        "a denied region no longer feeds the relay filter"
    );
    assert!(regions_changed(&out));

    // remove drops the entry outright
    out.clear();
    node.apply_admin_cli(
        cli::AdminCommand::RegionRemove(b"#eu".to_vec()),
        0,
        &mut st,
        0,
        &mut out,
    );
    assert!(node.cfg.regions.is_empty());
    assert!(matches!(
        out.last(),
        Some(Action::Deliver(Event::RegionsChanged(regions))) if regions.is_empty()
    ));

    // scope derives the key from the name it was given, and announces it
    out.clear();
    node.apply_admin_cli(
        cli::AdminCommand::SetScope(Some(b"#eu".to_vec())),
        0,
        &mut st,
        0,
        &mut out,
    );
    assert_eq!(node.cfg.origin_scope, Some(key));
    assert!(
        out.iter().any(|a| matches!(
            a,
            Action::Deliver(Event::OriginScopeChanged(Some(k))) if *k == key
        )),
        "the new scope is announced"
    );

    // scope on a name already in the table never touches its serving flag
    out.clear();
    node.apply_admin_cli(cli::AdminCommand::RegionDeny(b"#eu".to_vec()), 0, &mut st, 0, &mut out);
    out.clear();
    node.apply_admin_cli(
        cli::AdminCommand::SetScope(Some(b"#eu".to_vec())),
        0,
        &mut st,
        0,
        &mut out,
    );
    assert!(
        node.cfg.regions[0].deny_flood,
        "scope must not re-serve a region the operator denied"
    );
    assert!(
        !regions_changed(&out),
        "no table mutation happened, so no RegionsChanged is announced"
    );

    // RegionKeys (the raw-key setting) replaces transport_keys directly
    node.build(
        Command::Configure(NodeSetting::RegionKeys(vec![[9u8; 16]])),
        &mut st,
        1,
        &mut out,
    )
    .unwrap();
    assert_eq!(node.identity.forward.transport_keys, vec![[9u8; 16]]);
}

// A name failing the naming rules is rejected by every region-touching admin command rather than
// hashed as given (a stray space or uppercase must not derive a key no other node derives), with no
// table mutation and no announced event.
#[test]
fn region_bad_name_rejected() {
    let (mut node, mut st) = MeshCoreProto::new(ident(2, Role::Repeater), Config::default());
    let mut out = Vec::new();

    for cmd in [
        cli::AdminCommand::RegionAllow(b"NOT VALID".to_vec()),
        cli::AdminCommand::RegionDeny(b"NOT VALID".to_vec()),
        cli::AdminCommand::RegionRemove(b"NOT VALID".to_vec()),
        cli::AdminCommand::SetScope(Some(b"NOT VALID".to_vec())),
    ] {
        out.clear();
        assert_eq!(
            node.apply_admin_cli(cmd, 0, &mut st, 0, &mut out),
            "Error: bad region name"
        );
        assert!(node.cfg.regions.is_empty());
        assert!(out.is_empty(), "a rejected command announces nothing");
    }
}

// Command::SetDefaultScope (the companion's SET_DEFAULT_FLOOD_SCOPE) upserts the named region when the key traces back
// to it, like the admin CLI's `scope <name>`.
// A key that does not derive from the name sets the scope but skips the upsert (it would mislabel the region).
// Both announce.
#[test]
fn default_scope_matching_key() {
    use crate::proto::meshcore::transport::{self, Region};

    let (mut proto, mut state) = MeshCoreProto::new(ident(1, Role::Chat), Config::default());
    let mut out = Vec::new();
    let key = transport::region_key("#eu");

    // The key derives from the name: upsert + scope, both announced
    proto
        .build(
            Command::SetDefaultScope {
                name: b"#eu".to_vec(),
                key: Some(key),
            },
            &mut state,
            10,
            &mut out,
        )
        .unwrap();
    assert_eq!(proto.cfg.origin_scope, Some(key));
    assert_eq!(proto.cfg.regions, vec![Region::from_name("eu").unwrap()]);
    assert!(
        out.iter()
            .any(|a| matches!(a, Action::Deliver(Event::RegionsChanged(_)))),
        "the upsert is announced"
    );
    assert!(
        out.iter()
            .any(|a| matches!(a, Action::Deliver(Event::OriginScopeChanged(Some(k))) if *k == key)),
        "the new scope is announced"
    );

    // A private key under a label: the scope is set raw, the table untouched (a name this key does
    // not derive from must not be inserted).
    out.clear();
    let private_key = [0xAB; 16];
    proto
        .build(
            Command::SetDefaultScope {
                name: b"secret-net".to_vec(),
                key: Some(private_key),
            },
            &mut state,
            11,
            &mut out,
        )
        .unwrap();
    assert_eq!(proto.cfg.origin_scope, Some(private_key));
    assert_eq!(
        proto.cfg.regions,
        vec![Region::from_name("eu").unwrap()],
        "the mismatched name is not inserted"
    );
    assert!(
        !out.iter()
            .any(|a| matches!(a, Action::Deliver(Event::RegionsChanged(_)))),
        "no table mutation happened, so no RegionsChanged is announced"
    );
    assert!(out.iter().any(|a| matches!(
        a,
        Action::Deliver(Event::OriginScopeChanged(Some(k))) if *k == private_key
    )));

    // Clearing works for any name, and leaves the table untouched
    out.clear();
    proto
        .build(
            Command::SetDefaultScope {
                name: Vec::new(),
                key: None,
            },
            &mut state,
            12,
            &mut out,
        )
        .unwrap();
    assert_eq!(proto.cfg.origin_scope, None);
    assert_eq!(proto.cfg.regions, vec![Region::from_name("eu").unwrap()]);
}

// The location in an advert is the policy applied to two independent sources: the coordinates a
// client typed, which are config of record, and the fix a receiver sensed, which never is.
#[test]
fn advert_location_policy() {
    use crate::proto::meshcore::advert::Advert;
    let typed = (59_437_000, 24_745_000);
    let sensed = (58_378_000, 26_729_000);
    type Loc = Option<(i32, i32)>;
    type Case = (&'static str, Loc, Loc, AdvertLocPolicy, (Option<i32>, Option<i32>));
    let cases: &[Case] = &[
        ("nothing set", None, None, AdvertLocPolicy::None, (None, None)),
        (
            "coordinates alone share nothing",
            Some(typed),
            None,
            AdvertLocPolicy::None,
            (None, None),
        ),
        (
            "sharing advertises what the client typed",
            Some(typed),
            None,
            AdvertLocPolicy::Share,
            (Some(typed.0), Some(typed.1)),
        ),
        (
            "sharing nothing shares nothing",
            None,
            None,
            AdvertLocPolicy::Share,
            (None, None),
        ),
        (
            "prefs advertises what the client typed",
            Some(typed),
            None,
            AdvertLocPolicy::Prefs,
            (Some(typed.0), Some(typed.1)),
        ),
        (
            "a fix ranks above the typed pair",
            Some(typed),
            Some(sensed),
            AdvertLocPolicy::Share,
            (Some(sensed.0), Some(sensed.1)),
        ),
        (
            "prefs keeps the typed pair through a fix",
            Some(typed),
            Some(sensed),
            AdvertLocPolicy::Prefs,
            (Some(typed.0), Some(typed.1)),
        ),
        (
            "a fix does not override a node that shares nothing",
            Some(typed),
            Some(sensed),
            AdvertLocPolicy::None,
            (None, None),
        ),
    ];

    for (label, client_set, fix, policy, want) in cases {
        let (mut proto, mut state) = MeshCoreProto::new(ident(1, Role::Chat), Config::default());
        let mut out = Vec::new();
        proto
            .build(
                Command::Configure(NodeSetting::AdvertLocation(*client_set)),
                &mut state,
                10,
                &mut out,
            )
            .unwrap();
        assert!(out.is_empty(), "{label}: a config set emits nothing");
        proto
            .build(
                Command::Configure(NodeSetting::SensedLocation(*fix)),
                &mut state,
                11,
                &mut out,
            )
            .unwrap();
        proto
            .build(
                Command::Configure(NodeSetting::AdvertLocPolicy(*policy)),
                &mut state,
                12,
                &mut out,
            )
            .unwrap();
        out.clear();
        proto.build(Command::Advertise, &mut state, 13, &mut out).unwrap();
        let adv = Advert::parse(&Frame::parse(&reply_bytes(&out)).unwrap().payload).unwrap();
        assert_eq!((adv.lat, adv.lon), *want, "{label}");

        // The policy reads back as set, and a measured fix is never written into the config
        let info = proto.self_info_snapshot();
        assert_eq!(info.advert_loc_policy, *policy, "{label}");
        assert_eq!(info.advert_location, *client_set, "{label}");
    }
}

// The relay filter's transport keys always derive from the region table: applying it re-derives the keys from
// non-denied entries and truncates at the budget cap.
// A boot-config table runs the same derivation, so a host-provisioned node cannot diverge from a reconfigured one.
#[test]
fn regions_derive_transport_keys() {
    use crate::proto::meshcore::transport::{self, Region};

    let served = Region::from_name("nl-li").unwrap();
    let mut known = Region::from_name("usa").unwrap();
    known.deny_flood = true;

    let seeded = Config {
        regions: vec![served.clone(), known.clone()],
        ..Config::default()
    };
    let (booted, _) = MeshCoreProto::new(ident(1, Role::Repeater), seeded);
    assert_eq!(booted.identity.forward.transport_keys, vec![served.key]);

    let (mut proto, mut state) = MeshCoreProto::new(ident(1, Role::Repeater), Config::default());
    let mut out = Vec::new();
    proto
        .build(
            Command::Configure(NodeSetting::Regions(vec![served.clone(), known.clone()])),
            &mut state,
            10,
            &mut out,
        )
        .unwrap();
    assert_eq!(proto.cfg.regions, vec![served.clone(), known]);
    assert_eq!(
        proto.identity.forward.transport_keys,
        vec![served.key],
        "only non-denied entries feed the relay filter"
    );
    assert_eq!(
        served.key,
        transport::region_key("#nl-li"),
        "bare input derives the '#'-prefixed key"
    );

    // Beyond `REGIONS_CAP` the table truncates, and the derived keys follow the kept entries only
    let over: Vec<Region> = (0..crate::budget::REGIONS_CAP + 3)
        .map(|i| Region::from_name(&alloc::format!("r{i}")).unwrap())
        .collect();
    proto
        .build(
            Command::Configure(NodeSetting::Regions(over.clone())),
            &mut state,
            11,
            &mut out,
        )
        .unwrap();
    assert_eq!(proto.cfg.regions.len(), crate::budget::REGIONS_CAP);
    assert_eq!(proto.cfg.regions[..], over[..crate::budget::REGIONS_CAP]);
    assert_eq!(proto.identity.forward.transport_keys.len(), crate::budget::REGIONS_CAP);
}

// A default scope whose key matches a table entry reads back with the region's name recovered (the key is a one-way
// hash only the table maps back to a name).
// A raw key with no entry reads back nameless.
#[test]
fn self_info_scope_name() {
    use crate::proto::meshcore::transport::{self, Region};

    let (mut proto, mut state) = MeshCoreProto::new(ident(1, Role::Chat), Config::default());
    let mut out = Vec::new();
    let mut known = Region::from_name("nl-li").unwrap();
    known.deny_flood = true;
    proto
        .build(
            Command::Configure(NodeSetting::Regions(vec![known.clone()])),
            &mut state,
            10,
            &mut out,
        )
        .unwrap();
    proto
        .build(
            Command::Configure(NodeSetting::OriginScope(Some(known.key))),
            &mut state,
            10,
            &mut out,
        )
        .unwrap();
    let info = proto.self_info_snapshot();
    assert_eq!(info.origin_scope, Some((b"nl-li".to_vec(), known.key)));
    assert_eq!(info.regions, vec![(b"nl-li".to_vec(), true)]);

    // A raw key under no table entry scopes with no name
    let raw = transport::region_key("#somewhere-else");
    proto
        .build(
            Command::Configure(NodeSetting::OriginScope(Some(raw))),
            &mut state,
            10,
            &mut out,
        )
        .unwrap();
    assert_eq!(
        proto.self_info_snapshot().origin_scope,
        Some((alloc::vec::Vec::new(), raw))
    );
}

// A full region table rejects a new name up front (cap truncation would drop it while reporting OK), and flips flags on
// existing entries.
// A scope whose upsert cannot fit applies, reading back nameless like a private key.
#[test]
fn full_region_table_new_name() {
    use crate::proto::meshcore::transport;

    let (mut node, mut st) = MeshCoreProto::new(ident(2, Role::Repeater), Config::default());
    let mut out = Vec::new();
    let regions_changed = |out: &[Action<Event>]| {
        out.iter()
            .any(|a| matches!(a, Action::Deliver(Event::RegionsChanged(_))))
    };
    for i in 0..crate::budget::REGIONS_CAP {
        let name = alloc::format!("r{i}");
        assert_eq!(
            node.apply_admin_cli(
                cli::AdminCommand::RegionAllow(name.into_bytes()),
                0,
                &mut st,
                0,
                &mut out
            ),
            "OK"
        );
    }
    assert_eq!(node.cfg.regions.len(), crate::budget::REGIONS_CAP);

    // A new name is rejected with an error: table unchanged, no change announced
    out.clear();
    assert_eq!(
        node.apply_admin_cli(
            cli::AdminCommand::RegionAllow(b"one-more".to_vec()),
            0,
            &mut st,
            0,
            &mut out
        ),
        "Error: region table full"
    );
    assert_eq!(node.cfg.regions.len(), crate::budget::REGIONS_CAP);
    assert!(!regions_changed(&out), "a rejected upsert announces no table change");

    // An existing entry flips its flag at capacity
    out.clear();
    assert_eq!(
        node.apply_admin_cli(cli::AdminCommand::RegionDeny(b"r0".to_vec()), 0, &mut st, 0, &mut out),
        "OK"
    );
    assert!(node.cfg.regions.iter().any(|r| r.name == b"r0" && r.deny_flood));

    // A scope naming an unretainable region applies, reading back nameless like a private key
    out.clear();
    let key = transport::derive_region_key("one-more");
    node.set_default_scope(b"one-more", Some(key), &mut out);
    assert_eq!(node.cfg.origin_scope, Some(key));
    assert_eq!(
        node.cfg.regions.len(),
        crate::budget::REGIONS_CAP,
        "no truncated phantom upsert"
    );
    assert!(!regions_changed(&out), "no table change to announce");
    assert!(matches!(
        out.last(),
        Some(Action::Deliver(Event::OriginScopeChanged(Some(_))))
    ));
    assert_eq!(
        node.self_info_snapshot().origin_scope,
        Some((alloc::vec::Vec::new(), key)),
        "the scope reads back nameless"
    );
}
