//! Contact-table tests: bounds and eviction, expiry deferral, and companion table commands

use super::*;
use core::num::NonZeroU32;

// GetContacts snapshots the contacts table into a Contacts event and GetContactByKey one record
// out of it, both local queries with no wire packet.
#[test]
fn get_contacts_snapshot() {
    let (mut proto, mut state) = resident_node(ident(1, Role::Chat), Config::default());
    state.contacts.push(ContactInfo {
        public_key: [0x22; 32],
        name: contact_name(b"bob"),
        role: Role::Repeater,
        flags: 0,
        last_advert_ts: 4242, // peer's advert clock
        lastmod: 5000,        // our clock at last modification
        last_seen: 0,
        last_active: None,
        last_dm_secs: None,
        sync_since: 0,
        shared_secret: None,
        out_path: Some(Path::new(1, vec![0xAA, 0xBB]).unwrap()),
        advert_payload: None,
        gps: None,
    });

    let snapshot = |proto: &mut MeshCoreProto, state: &mut State, since| {
        let mut out = Vec::new();
        proto
            .build(Command::GetContacts { since, token: None }, state, 0, &mut out)
            .unwrap();
        let Some(Event::Contacts { contacts, .. }) = deliver(&out) else {
            panic!("GetContacts delivers a Contacts event");
        };
        contacts.clone()
    };

    // No cursor returns the whole table, with both clocks separately
    let all = snapshot(&mut proto, &mut state, None);
    assert_eq!(all.len(), 1);
    let c = &all[0];
    assert_eq!(c.public_key, [0x22; 32]);
    assert_eq!(c.name, b"bob");
    assert_eq!(c.adv_type, Role::Repeater.as_u8());
    assert_eq!(c.last_advert_ts, 4242, "the peer's advert clock is preserved");
    assert_eq!(c.lastmod, 5000, "our modification clock is the sync cursor");
    assert_eq!(c.out_path.as_ref().unwrap().hops(), [0xAA, 0xBB]);

    // `since` filters strictly on lastmod: the boundary is excluded, an earlier cursor keeps it
    assert!(
        snapshot(&mut proto, &mut state, Some(5000)).is_empty(),
        "a cursor at lastmod excludes the contact (strictly greater)"
    );
    assert_eq!(
        snapshot(&mut proto, &mut state, Some(4999)).len(),
        1,
        "an earlier cursor still returns the contact"
    );
    // `total` reports the full table size whatever the filter, so a `since` matching nothing
    // reports 1 contact. pyMC reports the filtered count.
    let mut out = Vec::new();
    proto
        .build(
            Command::GetContacts {
                since: Some(5000),
                token: None,
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    match deliver(&out) {
        Some(Event::Contacts { contacts, total, .. }) => {
            assert!(contacts.is_empty(), "since=5000 filters out the only contact");
            assert_eq!(*total, 1, "total reports the full table size");
        }
        other => panic!("expected Contacts, got {other:?}"),
    }

    // GetContactByKey returns the same record by full key, and None for an absent key
    let by_key = |proto: &mut MeshCoreProto, state: &mut State, public_key, token| {
        let mut out = Vec::new();
        proto
            .build(Command::GetContactByKey { public_key, token }, state, 0, &mut out)
            .unwrap();
        match deliver(&out) {
            Some(Event::Contact { contact, token: t }) => {
                assert_eq!(*t, token);
                contact.clone()
            }
            other => panic!("expected a Contact record, got {other:?}"),
        }
    };
    let one = by_key(&mut proto, &mut state, [0x22; 32], Some(3)).expect("a record by key");
    assert_eq!(one.name, b"bob");
    assert_eq!(one.adv_type, Role::Repeater.as_u8());
    assert_eq!(one.last_advert_ts, 4242);
    assert_eq!(one.lastmod, 5000);
    assert_eq!(one.out_path.as_ref().unwrap().hops(), [0xAA, 0xBB]);
    assert!(by_key(&mut proto, &mut state, [0x23; 32], Some(4)).is_none());
}

// A large table's GetContacts reply arrives as bounded chunks, not one whole-table Vec: each chunk
// has its offset, only the last is `done`, every one reports the full total, in table order.
#[test]
fn get_contacts_chunked() {
    let (mut proto, mut state) = MeshCoreProto::new(ident(1, Role::Chat), Config::default());
    for i in 0..20u8 {
        state.contacts.push(ContactInfo {
            public_key: [i; 32],
            name: contact_name(&[i]),
            role: Role::Chat,
            flags: 0,
            last_advert_ts: 0,
            lastmod: u32::from(i),
            last_seen: 0,
            last_active: None,
            last_dm_secs: None,
            sync_since: 0,
            shared_secret: None,
            out_path: None,
            advert_payload: None,
            gps: None,
        });
    }
    let mut out = Vec::new();
    proto
        .build(
            Command::GetContacts {
                since: None,
                token: None,
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    let chunks: Vec<_> = out
        .iter()
        .filter_map(|a| match a {
            Action::Deliver(Event::Contacts {
                contacts,
                offset,
                done,
                total,
                ..
            }) => Some((contacts, *offset, *done, *total)),
            _ => None,
        })
        .collect();
    assert_eq!(chunks.len(), 3, "20 contacts split at the 8-contact chunk");
    assert_eq!((chunks[0].1, chunks[0].2, chunks[0].0.len()), (0, false, 8));
    assert_eq!((chunks[1].1, chunks[1].2, chunks[1].0.len()), (8, false, 8));
    assert_eq!((chunks[2].1, chunks[2].2, chunks[2].0.len()), (16, true, 4));
    assert!(chunks.iter().all(|c| c.3 == 20), "every chunk reports the full total");
    let keys: Vec<u8> = chunks
        .iter()
        .flat_map(|c| c.0.iter().map(|s| s.public_key[0]))
        .collect();
    assert_eq!(
        keys,
        (0..20).collect::<Vec<u8>>(),
        "concatenated chunks are the whole table in order"
    );
}

// The resident table stops growing at its cap, and two settings select the outcome: without the
// overwrite opt-in and with no flash store the newcomer is rejected, with the opt-in the LRU peer
// is evicted, and with flash behind the table the LRU peer is demoted.
// Recency is last_seen, not the advert ts.
#[test]
fn full_table_policy() {
    let cap = state::HOT_CONTACTS;
    assert!(cap < 250, "one identity per seed needs a cap below the u8 range");

    // Each distinct seed produces a distinct valid keypair for a new advertiser
    let advert_of = |seed: u8| {
        let (mut proto, mut state) = MeshCoreProto::new(ident(seed, Role::Chat), Config::default());
        let mut out = Vec::new();
        proto.build(Command::Advertise, &mut state, 1, &mut out).unwrap();
        reply_bytes(&out)
    };

    enum Lost {
        Full,
        Evicted,
        Demoted,
    }

    let cases: &[(&str, bool, bool, Lost)] = &[
        ("nothing behind the table", false, false, Lost::Full),
        ("the overwrite opt-in", true, false, Lost::Evicted),
        ("flash behind the table", false, true, Lost::Demoted),
        ("both", true, true, Lost::Demoted),
    ];

    for (label, overwrite, cold, want) in cases {
        let cfg = Config {
            overwrite_oldest_contact_when_full: *overwrite,
            ..Config::default()
        };
        let (mut proto, mut state) = MeshCoreProto::new(ident(200, Role::Chat), cfg);
        proto.set_cold_contacts(*cold);

        // Fill exactly to the cap at increasing times, so seed 1 is the least-recently-seen
        for seed in 1..=cap as u8 {
            let mut out = Vec::new();
            proto.ingest_first(
                Frame::parse(&advert_of(seed)).unwrap(),
                None,
                &mut state,
                u64::from(seed),
                &mut out,
            );
            assert!(
                matches!(deliver(&out), Some(Event::Advert { .. })),
                "{label}: an advert under the cap is learned"
            );
        }
        assert_eq!(state.contacts.len(), cap, "{label}: table filled to the cap");

        let oldest = ident(1, Role::Chat).public_key();
        let seed = cap as u8 + 1;
        let newcomer = ident(seed, Role::Chat).public_key();
        let mut out = Vec::new();
        proto.ingest_first(
            Frame::parse(&advert_of(seed)).unwrap(),
            None,
            &mut state,
            cap as u64 + 1,
            &mut out,
        );
        let evs = delivered(&out);

        match want {
            Lost::Full => {
                // The rejected advert surfaces its full record, so a client can add it by hand
                assert!(
                    matches!(evs.first(), Some(Event::Advert { public_key, is_new: true, .. }) if *public_key == newcomer),
                    "{label}: an overflow advert surfaces its full record"
                );
                assert!(
                    matches!(evs.get(1), Some(Event::ContactsFull)),
                    "{label}: the record is followed by the full-table notice"
                );
                assert!(
                    state.contact(&newcomer).is_none(),
                    "{label}: the overflow contact is not stored"
                );
                assert!(
                    state.contact(&oldest).is_some(),
                    "{label}: the resident contacts are kept"
                );
            }
            Lost::Evicted | Lost::Demoted => {
                // A demotion includes the peer's whole record, an eviction its key alone
                let signal = evs.iter().find_map(|e| match (want, &**e) {
                    (Lost::Evicted, Event::ContactEvicted { public_key }) => Some(*public_key),
                    (Lost::Demoted, Event::ContactDemoted { contact }) => Some(contact.public_key),
                    _ => None,
                });
                assert_eq!(
                    signal,
                    Some(oldest),
                    "{label}: the least-recently-seen contact is displaced"
                );
                assert!(
                    evs.iter()
                        .any(|e| matches!(e, Event::Advert { public_key, .. } if *public_key == newcomer)),
                    "{label}: the newcomer is learned"
                );
                assert!(
                    !evs.iter().any(|e| matches!(e, Event::ContactsFull)),
                    "{label}: no full-table notice once a slot is freed"
                );
                assert!(
                    state.contact(&oldest).is_none(),
                    "{label}: the displaced contact left the resident table"
                );
                assert!(state.contact(&newcomer).is_some(), "{label}: the newcomer was admitted");
            }
        }
        assert_eq!(
            state.contacts.len(),
            cap,
            "{label}: the table did not grow past the cap"
        );
    }
}

// A learned advert keeps its raw payload for export/re-share, but only the most-recently-seen
// MAX_ADVERT_PAYLOADS contacts do, so a filling table does not retain one signed advert per entry.
#[test]
fn advert_payload_cap() {
    let (mut b_proto, mut b_state) = MeshCoreProto::new(ident(200, Role::Chat), Config::default());
    let cap = state::MAX_ADVERT_PAYLOADS;
    let total = cap + 6; // over the payload cap, well under the resident cap

    let flood = |b_proto: &mut MeshCoreProto, b_state: &mut State, seed: u8, t: u64| {
        let (mut atk_proto, mut atk_state) = MeshCoreProto::new(ident(seed, Role::Chat), Config::default());
        let mut adv_out = Vec::new();
        atk_proto
            .build(Command::Advertise, &mut atk_state, 1, &mut adv_out)
            .unwrap();
        let frame = Frame::parse(&reply_bytes(&adv_out)).unwrap();
        let mut out = Vec::new();
        b_proto.ingest_first(frame, None, b_state, t, &mut out);
    };

    // Learn `total` distinct adverts at increasing times, so a lower seed was seen earlier
    for seed in 1..=total as u8 {
        flood(&mut b_proto, &mut b_state, seed, u64::from(seed));
    }

    assert_eq!(b_state.contacts.len(), total, "every contact is still in the table");
    let with_payload = b_state.contacts.iter().filter(|c| c.advert_payload.is_some()).count();
    assert_eq!(
        with_payload, cap,
        "only the cap most-recently-seen contacts keep their raw advert"
    );
    assert!(
        b_state
            .contact(&ident(1, Role::Chat).public_key())
            .unwrap()
            .advert_payload
            .is_none(),
        "the least-recently-seen contact's advert was dropped"
    );
    assert!(
        b_state
            .contact(&ident(total as u8, Role::Chat).public_key())
            .unwrap()
            .advert_payload
            .is_some(),
        "the most-recently-seen contact keeps its advert for export/share"
    );
}

// A contact whose last advert (by our monotonic clock) is older than the TTL is evicted on tick,
// while a fresher one is retained. Eviction keys on our local last-seen, not the wire timestamp.
#[test]
fn stale_contact_evicted() {
    let alice = ident(1, Role::Chat);
    let (mut a_proto, mut a_state) = resident_node(alice.clone(), Config::default());
    let (mut b_proto, mut b_state) = resident_node(ident(2, Role::Chat), Config::default());

    // Bob learns Alice from an advert received at t = 1000, so last_seen = 1000
    a_proto.set_unix_time(50);
    let mut adv_out = Vec::new();
    a_proto
        .build(Command::Advertise, &mut a_state, 0, &mut adv_out)
        .unwrap();
    b_proto.ingest_first(
        Frame::parse(&reply_bytes(&adv_out)).unwrap(),
        None,
        &mut b_state,
        1_000,
        &mut Vec::new(),
    );
    assert_eq!(b_state.contact(&alice.public_key()).unwrap().last_seen, 1_000);

    // Just before the TTL elapses from last-seen: still present, and no eviction surfaced
    let mut fresh_out = Vec::new();
    b_proto.tick(&mut b_state, 1_000 + CONTACT_EXPIRY_MS - 1, &mut fresh_out);
    assert!(
        b_state.contact(&alice.public_key()).is_some(),
        "a fresh-enough contact is retained"
    );
    assert!(
        !fresh_out
            .iter()
            .any(|a| matches!(a, Action::Deliver(Event::ContactEvicted { .. }))),
        "a retained contact surfaces no eviction"
    );

    // At the TTL the contact is dropped.
    // With every contact resident here the drop is a
    // ContactEvicted, so the driver prunes the record and the app learns the peer is gone.
    let mut expired_out = Vec::new();
    b_proto.tick(&mut b_state, 1_000 + CONTACT_EXPIRY_MS, &mut expired_out);
    assert!(
        b_state.contact(&alice.public_key()).is_none(),
        "a stale contact is evicted"
    );
    assert!(
        expired_out.iter().any(|a| matches!(
            a,
            Action::Deliver(Event::ContactEvicted { public_key }) if *public_key == alice.public_key()
        )),
        "expiry surfaces the drop as a ContactEvicted"
    );
}

/// A favourite is user-pinned: it is kept past the TTL and only an explicit Delete removes it.
/// A plain contact beside it with no traffic past the TTL loses its slot: removed (RAM-only, app
/// notified) or demoted (flash holds it, peer is cold). Exactly one event is emitted either way.
#[test]
fn favourite_kept_past_ttl() {
    const FAV: [u8; 32] = [0xAA; 32];
    const PLAIN: [u8; 32] = [0xCC; 32];
    let seed = |public_key, name: &[u8], flags| ContactInfo {
        public_key,
        name: contact_name(name),
        role: Role::Chat,
        flags,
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
    };

    let cases = [
        ("RAM only drops the record", false),
        ("flash keeps it and the peer goes cold", true),
    ];

    for (label, cold) in cases {
        let (mut proto, mut state) = MeshCoreProto::new(ident(1, Role::Chat), Config::default());
        proto.set_cold_contacts(cold);
        state.contacts.push(seed(FAV, b"alice", 1));
        state.contacts.push(seed(PLAIN, b"carol", 0));

        let mut out = Vec::new();
        proto.tick(&mut state, 1_000 + CONTACT_EXPIRY_MS, &mut out);

        assert!(state.contact(&FAV).is_some(), "{label}: a favourite is never expired");
        assert!(
            state.contact(&PLAIN).is_none(),
            "{label}: a plain contact leaves the resident table at the TTL"
        );
        let signals: Vec<&Event> = out
            .iter()
            .filter_map(|a| match a {
                Action::Deliver(e @ (Event::ContactEvicted { .. } | Event::ContactDemoted { .. })) => Some(e),
                _ => None,
            })
            .collect();
        assert_eq!(signals.len(), 1, "{label}: exactly one signal goes out");
        // A demotion includes the record flash holds, an eviction the peer's key
        let lost = match signals[0] {
            Event::ContactDemoted { contact } if cold => Some(contact.public_key),
            Event::ContactEvicted { public_key } if !cold => Some(*public_key),
            _ => None,
        };
        assert_eq!(lost, Some(PLAIN), "{label}: the signal reports the expired peer");
    }
}

// A DM in either direction refreshes a contact's last_seen, so a peer we are actively messaging
// is not evicted even once it stops advertising.
#[test]
fn dm_defers_expiry() {
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Chat);

    for (label, inbound) in [("alice DMs bob", true), ("bob DMs alice", false)] {
        let (mut a_proto, mut a_state) = resident_node(alice.clone(), Config::default());
        let (mut b_proto, mut b_state) = resident_node(bob.clone(), Config::default());
        a_proto.set_unix_time(1000);

        // Bob learns Alice from an advert at t = 1_000 (last_seen, and her cached shared secret)
        let mut adv_out = Vec::new();
        a_proto
            .build(Command::Advertise, &mut a_state, 0, &mut adv_out)
            .unwrap();
        b_proto.ingest_first(
            Frame::parse(&reply_bytes(&adv_out)).unwrap(),
            None,
            &mut b_state,
            1_000,
            &mut Vec::new(),
        );

        // Almost a full TTL later a DM passes between them
        let refresh = 1_000 + CONTACT_EXPIRY_MS - 1;
        let dm = |to| Command::SendText {
            txt_type: txt::TxtType::Plain,
            attempt: 0,
            timestamp: None,
            to,
            text: b"still here".to_vec(),
            token: None,
        };
        if inbound {
            let mut a_out = Vec::new();
            a_proto
                .build(dm(bob.public_key()), &mut a_state, 0, &mut a_out)
                .unwrap();
            b_proto.ingest_first(
                Frame::parse(&reply_bytes(&a_out)).unwrap(),
                None,
                &mut b_state,
                refresh,
                &mut Vec::new(),
            );
        } else {
            b_proto
                .build(dm(alice.public_key()), &mut b_state, refresh, &mut Vec::new())
                .unwrap();
        }
        assert_eq!(
            b_state.contact(&alice.public_key()).unwrap().last_seen,
            refresh,
            "{label}: the DM refreshes last_seen"
        );

        b_proto.tick(&mut b_state, 1_000 + CONTACT_EXPIRY_MS, &mut Vec::new());
        assert!(
            b_state.contact(&alice.public_key()).is_some(),
            "{label}: a DM-refreshed contact is kept past the advert-relative TTL"
        );
    }
}

// Inbound PLAIN/SIGNED text advances a contact's lastmod (the incremental-sync cursor), so a peer
// that only receives DMs still re-surfaces on the next GetContacts{since}. CLI_DATA is excluded.
#[test]
fn inbound_text_lastmod() {
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Chat);
    let (mut a_proto, mut a_state) = MeshCoreProto::new(alice.clone(), Config::default());
    let (mut b_proto, mut b_state) = MeshCoreProto::new(bob.clone(), Config::default());

    // Bob learns Alice at his clock t = 100, stamping her lastmod at 100
    b_proto.set_unix_time(100);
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
    assert_eq!(b_state.contact(&alice.public_key()).unwrap().lastmod, 100);

    let shared = a_proto.shared_with(&a_state, &bob.public_key()).unwrap();
    let dm = |proto: &MeshCoreProto, state: &State, inner: &[u8]| {
        proto
            .build_dm(state, &bob.public_key(), PayloadType::TxtMsg, &shared, inner, false)
            .unwrap()
            .serialize()
            .unwrap()
    };

    // Bob's clock advances, then a PLAIN DM arrives and re-stamps lastmod to the new clock
    b_proto.set_unix_time(500);
    let text = txt::build(1000, txt::TxtType::Plain, 0, b"ping");
    b_proto.ingest_first(
        Frame::parse(&dm(&a_proto, &a_state, &text)).unwrap(),
        None,
        &mut b_state,
        40,
        &mut Vec::new(),
    );
    assert_eq!(
        b_state.contact(&alice.public_key()).unwrap().lastmod,
        500,
        "an inbound PLAIN text advances the sync cursor"
    );

    // A later CLI_DATA reply must not move the cursor: lastmod bumps only for PLAIN/SIGNED
    b_proto.set_unix_time(900);
    let cli = txt::build(1000, txt::TxtType::CliData, 0, b"reboot");
    b_proto.ingest_first(
        Frame::parse(&dm(&a_proto, &a_state, &cli)).unwrap(),
        None,
        &mut b_state,
        60,
        &mut Vec::new(),
    );
    assert_eq!(
        b_state.contact(&alice.public_key()).unwrap().lastmod,
        500,
        "CLI_DATA leaves the sync cursor unchanged"
    );
}

// Contact-table commands: a client-pushed record upserts and acks, reset-path clears the cached
// route, remove deletes, and each reports NOT_FOUND for an unknown key.
#[test]
fn table_commands() {
    let (mut proto, mut state) = resident_node(ident(1, Role::Chat), Config::default());
    proto.set_unix_time(1_000);
    let run = |proto: &mut MeshCoreProto, state: &mut State, cmd| {
        let mut out = Vec::new();
        proto.build(cmd, state, 0, &mut out).unwrap();
        out
    };

    // Add: the record is stored with its fields, and a missing lastmod stamps the node clock
    let out = run(
        &mut proto,
        &mut state,
        Command::AddUpdateContact {
            public_key: [0x77; 32],
            adv_type: 2,
            flags: 0x01,
            out_path: Some(Path::new(1, vec![0xAA, 0xBB]).unwrap()),
            name: b"carol".to_vec(),
            gps_lat: None,
            gps_lon: None,
            last_advert_ts: 42,
            lastmod: None,
            last_active: None,
            token: Some(5),
        },
    );
    assert!(
        delivered(&out).iter().any(|e| matches!(
            e,
            Event::ContactOp {
                result: ContactOpResult::Ok,
                token: Some(5),
            }
        )),
        "the add is acked OK"
    );
    assert!(
        delivered(&out).iter().any(|e| matches!(
            e,
            Event::ContactStored { public_key } if *public_key == [0x77; 32]
        )),
        "and announces the store so a flash-backed driver persists the pushed contact"
    );
    let c = state.contact(&[0x77; 32]).unwrap();
    assert_eq!(c.name, b"carol");
    assert_eq!(c.role, Role::Repeater);
    assert_eq!(c.flags, 0x01, "the client's flags byte is stored");
    assert_eq!(c.last_advert_ts, 42);
    assert_eq!(c.lastmod, 1_000, "a missing lastmod stamps the node clock");
    assert_eq!(c.out_path.as_ref().unwrap().hops(), [0xAA, 0xBB]);

    // Update in place: the pushed record replaces name, path, and lastmod, leaving the table at 1
    let out = run(
        &mut proto,
        &mut state,
        Command::AddUpdateContact {
            public_key: [0x77; 32],
            adv_type: 1,
            flags: 0x03,
            out_path: None,
            name: b"carol2".to_vec(),
            gps_lat: None,
            gps_lon: None,
            last_advert_ts: 43,
            lastmod: Some(2_222),
            last_active: None,
            token: Some(6),
        },
    );
    assert!(
        delivered(&out).iter().any(|e| matches!(
            e,
            Event::ContactOp {
                result: ContactOpResult::Ok,
                token: Some(6),
            }
        )),
        "the in-place update is acked OK"
    );
    assert!(
        delivered(&out).iter().any(|e| matches!(
            e,
            Event::ContactStored { public_key } if *public_key == [0x77; 32]
        )),
        "and re-announces the store so the renamed record is persisted, not reverted from flash"
    );
    assert_eq!(state.contacts.len(), 1);
    let c = state.contact(&[0x77; 32]).unwrap();
    assert_eq!(c.name, b"carol2");
    assert_eq!(c.flags, 0x03, "the pushed record replaces the flags");
    assert_eq!(c.lastmod, 2_222, "a client-supplied lastmod is honored");
    assert!(c.out_path.is_none(), "the pushed record replaces the path");

    // A locally pushed name is not wire-bounded, so an over-long one is trimmed on a codepoint
    // boundary.
    // One ASCII byte plus eight 4-byte emoji is 33 bytes, and the eighth is dropped whole.
    let emoji = "😀".as_bytes();
    let mut long = vec![b'a'];
    for _ in 0..8 {
        long.extend_from_slice(emoji);
    }
    assert_eq!(long.len(), 33);
    run(
        &mut proto,
        &mut state,
        Command::AddUpdateContact {
            public_key: [0x77; 32],
            adv_type: 1,
            flags: 0x03,
            out_path: None,
            name: long,
            gps_lat: None,
            gps_lon: None,
            last_advert_ts: 44,
            lastmod: Some(2_223),
            last_active: None,
            token: Some(20),
        },
    );
    let mut expected = vec![b'a'];
    for _ in 0..7 {
        expected.extend_from_slice(emoji);
    }
    let stored = &state.contact(&[0x77; 32]).unwrap().name;
    assert!(stored.len() <= 32, "trimmed to the 32-byte cap");
    assert!(
        core::str::from_utf8(stored).is_ok(),
        "trimmed on a codepoint boundary, not cut mid-emoji"
    );
    assert_eq!(stored.as_slice(), expected.as_slice());

    // Reset path: clears the cached route (unknown key reports NOT_FOUND)
    state.set_out_path(&[0x77; 32], Path::new(2, vec![1, 2]).unwrap(), 3_000);
    let out = run(
        &mut proto,
        &mut state,
        Command::ResetPath {
            public_key: [0x77; 32],
            token: Some(7),
        },
    );
    assert!(
        delivered(&out).iter().any(|e| matches!(
            e,
            Event::ContactOp {
                result: ContactOpResult::Ok,
                token: Some(7),
            }
        )),
        "the path reset is acked OK"
    );
    assert!(
        delivered(&out).iter().any(|e| matches!(
            e,
            Event::ContactStored { public_key } if *public_key == [0x77; 32]
        )),
        "and announces the store so the cleared route is persisted, not restored from flash"
    );
    assert!(state.contact(&[0x77; 32]).unwrap().out_path.is_none());
    let out = run(
        &mut proto,
        &mut state,
        Command::ResetPath {
            public_key: [1; 32],
            token: Some(8),
        },
    );
    assert!(matches!(
        deliver(&out),
        Some(Event::ContactOp {
            result: ContactOpResult::NotFound,
            token: Some(8),
        })
    ));
    assert!(
        !delivered(&out).iter().any(|e| matches!(e, Event::ContactStored { .. })),
        "a reset that found no contact announces no store"
    );

    // Remove: deletes the contact, and a second remove reports NOT_FOUND
    let out = run(
        &mut proto,
        &mut state,
        Command::RemoveContact {
            public_key: [0x77; 32],
            token: Some(9),
        },
    );
    assert!(
        delivered(&out).iter().any(|e| matches!(
            e,
            Event::ContactOp {
                result: ContactOpResult::Ok,
                token: Some(9),
            }
        )),
        "a successful remove acks OK"
    );
    assert!(
        delivered(&out).iter().any(|e| matches!(
            e,
            Event::ContactEvicted { public_key } if *public_key == [0x77; 32]
        )),
        "and surfaces an eviction so a flash-backed driver prunes the record"
    );
    assert!(state.contacts.is_empty());
    let out = run(
        &mut proto,
        &mut state,
        Command::RemoveContact {
            public_key: [0x77; 32],
            token: Some(10),
        },
    );
    assert!(matches!(
        deliver(&out),
        Some(Event::ContactOp {
            result: ContactOpResult::NotFound,
            token: Some(10),
        })
    ));
    assert!(
        !delivered(&out)
            .iter()
            .any(|e| matches!(e, Event::ContactEvicted { .. })),
        "a remove that found nothing evicts nothing"
    );
}

// A pushed record into a full table evicts like the advert path (oldest non-favourite,
// ContactEvicted).
// TABLE_FULL is reported only when every slot is a favourite, and an update of a known key always applies in place.
#[test]
fn add_update_full_table() {
    let (mut proto, mut state) = resident_node(ident(1, Role::Chat), Config::default());
    for i in 0..state::HOT_CONTACTS {
        let mut pk = [0u8; 32];
        pk[0] = (i & 0xFF) as u8;
        pk[1] = (i >> 8) as u8;
        assert!(matches!(
            state.upsert_contact_record(
                pk,
                Role::Chat,
                1,
                b"x",
                None,
                None,
                0,
                0,
                0,
                None,
                WhenFull::TakeStranger,
            ),
            ContactPush::Stored { .. }
        ));
    }

    let mut out = Vec::new();
    proto
        .build(
            Command::AddUpdateContact {
                public_key: [0xEE; 32],
                adv_type: 1,
                flags: 0,
                out_path: None,
                name: b"late".to_vec(),
                gps_lat: None,
                gps_lon: None,
                last_advert_ts: 0,
                lastmod: None,
                last_active: None,
                token: Some(1),
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    assert!(matches!(
        deliver(&out),
        Some(Event::ContactOp {
            result: ContactOpResult::TableFull,
            token: Some(1),
        })
    ));
    assert!(
        !delivered(&out).iter().any(|e| matches!(e, Event::ContactStored { .. })),
        "a dropped add stored nothing, so it announces no store"
    );
    assert_eq!(state.contacts.len(), state::HOT_CONTACTS);
    assert!(state.contact(&[0xEE; 32]).is_none(), "the add was dropped");

    // Un-pin one entry: the retried add succeeds by evicting exactly it, surfacing ContactEvicted
    let mut victim = [0u8; 32];
    victim[0] = 7;
    state
        .contacts
        .iter_mut()
        .find(|c| c.public_key == victim)
        .unwrap()
        .flags = 0;
    let mut out = Vec::new();
    proto
        .build(
            Command::AddUpdateContact {
                public_key: [0xEE; 32],
                adv_type: 1,
                flags: 0,
                out_path: None,
                name: b"late".to_vec(),
                gps_lat: None,
                gps_lon: None,
                last_advert_ts: 0,
                lastmod: None,
                last_active: None,
                token: Some(2),
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    assert!(
        out.iter().any(|a| matches!(
            a,
            Action::Deliver(Event::ContactEvicted { public_key }) if *public_key == victim
        )),
        "the un-pinned entry is evicted and surfaced"
    );
    assert!(
        out.iter().any(|a| matches!(
            a,
            Action::Deliver(Event::ContactOp {
                result: ContactOpResult::Ok,
                token: Some(2),
            })
        )),
        "the add is acknowledged"
    );
    assert!(
        out.iter().any(|a| matches!(
            a,
            Action::Deliver(Event::ContactStored { public_key }) if *public_key == [0xEE; 32]
        )),
        "and the stored newcomer is announced for persistence"
    );
    assert_eq!(state.contacts.len(), state::HOT_CONTACTS);
    assert!(state.contact(&[0xEE; 32]).is_some(), "the newcomer is stored");

    // An update of a known key is in-place and still succeeds on a full table
    let mut pk = [0u8; 32];
    pk[0] = 3;
    let mut out = Vec::new();
    proto
        .build(
            Command::AddUpdateContact {
                public_key: pk,
                adv_type: 1,
                flags: 0,
                out_path: None,
                name: b"renamed".to_vec(),
                gps_lat: None,
                gps_lon: None,
                last_advert_ts: 0,
                lastmod: None,
                last_active: None,
                token: Some(2),
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    assert!(
        delivered(&out).iter().any(|e| matches!(
            e,
            Event::ContactOp {
                result: ContactOpResult::Ok,
                token: Some(2),
            }
        )),
        "the in-place update on a full table is acked OK"
    );
    assert!(
        delivered(&out).iter().any(|e| matches!(
            e,
            Event::ContactStored { public_key } if *public_key == pk
        )),
        "and announces the store so the rename persists"
    );
    assert_eq!(state.contact(&pk).unwrap().name, b"renamed");
}

// A self-export is a signed advert packet another node can import (verified and learned like a
// received advert).
// The importer can then re-export and share the stored advert, and a forged import is rejected.
#[test]
fn export_import_share() {
    let a_ident = ident(1, Role::Chat);
    let a_pk = a_ident.public_key();
    let (mut a, mut sa) = resident_node(a_ident, Config::default());
    let (mut b, mut sb) = resident_node(ident(2, Role::Chat), Config::default());
    a.set_unix_time(9_000);

    // A exports itself: a raw advert packet
    let mut out = Vec::new();
    a.build(
        Command::ExportContact {
            public_key: None,
            token: Some(1),
        },
        &mut sa,
        0,
        &mut out,
    )
    .unwrap();
    let advert = match deliver(&out) {
        Some(Event::ContactExported {
            frame: Some(f),
            token: Some(1),
        }) => f.clone(),
        other => panic!("expected an exported advert, got {other:?}"),
    };

    // B imports it: acked OK, and A is learned exactly like a received advert
    let mut out = Vec::new();
    b.build(
        Command::ImportContact {
            frame: advert.clone(),
            token: Some(2),
        },
        &mut sb,
        0,
        &mut out,
    )
    .unwrap();
    let events = delivered(&out);
    assert!(events.iter().any(|e| matches!(
        e,
        Event::ContactOp {
            result: ContactOpResult::Ok,
            token: Some(2),
        }
    )));
    assert!(
        events.iter().any(|e| matches!(e, Event::Advert { is_new: true, .. })),
        "an import surfaces the same learn event as a received advert"
    );
    let c = sb.contact(&a_pk).unwrap();
    assert_eq!(c.name.as_slice(), &[b'n', 1]);
    assert_eq!(c.last_advert_ts, 9_000);

    // B re-exports the learned contact: a valid, verifiable advert packet for A
    let mut out = Vec::new();
    b.build(
        Command::ExportContact {
            public_key: Some(a_pk),
            token: Some(3),
        },
        &mut sb,
        0,
        &mut out,
    )
    .unwrap();
    let exported = match deliver(&out) {
        Some(Event::ContactExported {
            frame: Some(f),
            token: Some(3),
        }) => f.clone(),
        other => panic!("expected an exported contact, got {other:?}"),
    };
    let pkt = Frame::parse(&exported).unwrap();
    assert!(matches!(pkt.payload_kind(), Some(PayloadType::Advert)));
    let adv = Advert::parse(&pkt.payload).unwrap();
    assert_eq!(adv.public_key, a_pk);
    adv.verify().unwrap();

    // B shares A: the stored advert is re-broadcast zero-hop, TRANSPORT_DIRECT under codes {0, 0}
    let mut out = Vec::new();
    b.build(
        Command::ShareContact {
            public_key: a_pk,
            token: Some(4),
        },
        &mut sb,
        0,
        &mut out,
    )
    .unwrap();
    assert!(matches!(
        deliver(&out),
        Some(Event::ContactOp {
            result: ContactOpResult::Ok,
            token: Some(4),
        })
    ));
    let shared = Frame::parse(&reply_bytes(&out)).unwrap();
    assert_eq!(
        (shared.route, shared.transport_codes),
        (RouteType::TransportDirect, Some([0, 0])),
        "a share is zero-hop, marked so a receiving repeater keeps it out of its neighbours"
    );
    assert!(shared.path.hops().is_empty());
    assert_eq!(
        Advert::parse(&shared.payload).unwrap().public_key,
        a_pk,
        "the shared packet contains the stored advert"
    );

    // A forged import (flipped signature byte) reports ILLEGAL_ARG and learns nothing
    let (mut d, mut sd) = resident_node(ident(3, Role::Chat), Config::default());
    let mut forged = advert;
    forged[40] ^= 1; // inside the advert signature
    let mut out = Vec::new();
    d.build(
        Command::ImportContact {
            frame: forged,
            token: Some(5),
        },
        &mut sd,
        0,
        &mut out,
    )
    .unwrap();
    assert!(matches!(
        deliver(&out),
        Some(Event::ContactOp {
            result: ContactOpResult::IllegalArg,
            token: Some(5),
        })
    ));
    assert!(sd.contacts.is_empty());

    // Sharing a client-pushed contact (no stored advert) faults for its blob like any other.
    // A driver that finds nothing in flash resumes with none, which reports the unable-to-send error.
    // An unknown key is not a fault: there is nothing to fetch, so a share reports NOT_FOUND and
    // an export an empty frame outright.
    assert!(matches!(
        sb.upsert_contact_record(
            [0x99; 32],
            Role::Chat,
            0,
            b"pushed",
            None,
            None,
            0,
            0,
            0,
            None,
            WhenFull::TakeStranger,
        ),
        ContactPush::Stored { .. }
    ));
    let mut out = Vec::new();
    b.build(
        Command::ShareContact {
            public_key: [0x99; 32],
            token: Some(6),
        },
        &mut sb,
        0,
        &mut out,
    )
    .unwrap();
    let pushed_fault = match deliver(&out) {
        Some(Event::AdvertBlobFault(f)) => f.clone(),
        other => panic!("a known contact with no in-RAM advert faults, got {other:?}"),
    };
    let mut out = Vec::new();
    b.build(
        Command::ResumeAdvertBlob {
            fault: pushed_fault,
            blob: None,
        },
        &mut sb,
        0,
        &mut out,
    )
    .unwrap();
    assert!(matches!(
        deliver(&out),
        Some(Event::ContactOp {
            result: ContactOpResult::TableFull,
            token: Some(6),
        })
    ));
    let mut out = Vec::new();
    b.build(
        Command::ShareContact {
            public_key: [0x9A; 32],
            token: Some(7),
        },
        &mut sb,
        0,
        &mut out,
    )
    .unwrap();
    assert!(matches!(
        deliver(&out),
        Some(Event::ContactOp {
            result: ContactOpResult::NotFound,
            token: Some(7),
        })
    ));
    let mut out = Vec::new();
    b.build(
        Command::ExportContact {
            public_key: Some([0x9A; 32]),
            token: Some(8),
        },
        &mut sb,
        0,
        &mut out,
    )
    .unwrap();
    assert!(matches!(
        deliver(&out),
        Some(Event::ContactExported {
            frame: None,
            token: Some(8),
        })
    ));
}

// A full table admits a newcomer by evicting the least-recently-seen non-favourite, most distant on
// ties (no route = farthest).
// Favourites are never evicted, and an all-favourite table rejects the newcomer.
#[test]
fn full_table_eviction_order() {
    let mut state = State::default();
    let pk = |i: usize| {
        let mut pk = [0u8; 32];
        pk[0] = (i & 0xFF) as u8;
        pk[1] = (i >> 8) as u8;
        pk
    };
    // Slot 0: a favourite with the oldest last_seen of all.
    // Slots 1 and 2 tie as oldest
    // non-favourites, and 1 has a one-hop route while 2 has none, so 2 is the farther of the tie.
    for i in 0..state::HOT_CONTACTS {
        let flags = u8::from(i == 0);
        let path = (i == 1).then(|| Path::new(1, vec![0xAA]).unwrap());
        let seen = match i {
            0 => 0,
            1 | 2 => 1,
            _ => 10 + i as u64,
        };
        assert!(matches!(
            state.upsert_contact_record(
                pk(i),
                Role::Chat,
                flags,
                b"c",
                path,
                None,
                0,
                0,
                seen,
                None,
                WhenFull::TakeStranger,
            ),
            ContactPush::Stored { evicted: None }
        ));
    }

    let stored = state.upsert_contact_record(
        pk(900),
        Role::Chat,
        0,
        b"new",
        None,
        None,
        0,
        0,
        99,
        None,
        WhenFull::TakeStranger,
    );
    assert!(
        matches!(stored, ContactPush::Stored { evicted: Some(e) } if e.public_key == pk(2)),
        "the routeless one of the two oldest non-favourites is evicted, not the favourite"
    );
    assert!(state.contact(&pk(0)).is_some(), "the favourite is kept");
    assert!(state.contact(&pk(1)).is_some(), "the nearer tie is kept");

    // All favourites: mark every slot, so a newcomer is rejected rather than evicting a favourite
    let keys: alloc::vec::Vec<[u8; 32]> = state.contacts.iter().map(|c| c.public_key).collect();
    for k in keys {
        let c = state.contacts.iter_mut().find(|c| c.public_key == k).unwrap();
        c.flags |= 1;
    }
    assert!(matches!(
        state.upsert_contact_record(
            pk(901),
            Role::Chat,
            0,
            b"late",
            None,
            None,
            0,
            0,
            100,
            None,
            WhenFull::TakeStranger,
        ),
        ContactPush::Full
    ));
}

/// A share/export of a known contact whose raw advert has aged out of the in-RAM cache
/// (`advert_payload: None`) does not complete directly: it faults with an [`AdvertBlobFault`] so a
/// flash-backed driver can fetch the blob and resume.
/// The resume completes the operation with the fetched advert,
/// or with the same not-available result the direct path gives when flash has no copy either.
/// The RAM-only driver hook produces exactly that no-blob resume.
#[test]
fn share_export_blob_fault() {
    let (mut proto, mut state) = MeshCoreProto::new(ident(1, Role::Chat), Config::default());
    let peer = [9u8; 32];
    state.contacts.push(ContactInfo {
        public_key: peer,
        name: contact_name(b"peer"),
        role: Role::Chat,
        flags: 0,
        last_advert_ts: 100,
        lastmod: 0,
        last_seen: 0,
        last_active: None,
        last_dm_secs: None,
        sync_since: 0,
        shared_secret: None,
        out_path: None,
        advert_payload: None, // known contact, advert evicted from the RAM cache
        gps: None,
    });
    // Opaque advert bytes: the frame builders wrap them verbatim, so the content does not matter
    let blob = vec![0xABu8; 40];

    let mut out = Vec::new();
    proto
        .build(
            Command::ShareContact {
                public_key: peer,
                token: Some(1),
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    let fault = match deliver(&out) {
        Some(Event::AdvertBlobFault(f)) => f.clone(),
        other => panic!("expected a blob fault, got {other:?}"),
    };
    assert_eq!(fault.public_key, peer);
    assert_eq!(fault.op, AdvertBlobOp::Share);
    assert_eq!(fault.token, Some(1));
    // A fault defers the response: no ContactOp yet, and nothing broadcast
    assert!(delivered(&out).iter().all(|e| !matches!(e, Event::ContactOp { .. })));
    assert!(!out.iter().any(|a| matches!(a, Action::Reply(_))));

    // Resume with the fetched blob: re-broadcast zero-hop and return OK
    let mut out = Vec::new();
    proto
        .build(
            Command::ResumeAdvertBlob {
                fault: fault.clone(),
                blob: Some(blob.clone()),
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    assert!(matches!(
        deliver(&out),
        Some(Event::ContactOp {
            result: ContactOpResult::Ok,
            token: Some(1),
        })
    ));
    let shared = Frame::parse(&reply_bytes(&out)).unwrap();
    assert!(!shared.route.is_flood(), "a share is zero-hop DIRECT");

    // Resume with no blob (unstored in flash too): the same graceful not-available failure
    let mut out = Vec::new();
    proto
        .build(
            Command::ResumeAdvertBlob {
                fault: fault.clone(),
                blob: None,
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    assert!(matches!(
        deliver(&out),
        Some(Event::ContactOp {
            result: ContactOpResult::TableFull,
            token: Some(1),
        })
    ));
    assert!(
        !out.iter().any(|a| matches!(a, Action::Reply(_))),
        "no blob, nothing to broadcast"
    );

    // The RAM-only driver hook turns the fault into exactly that no-blob resume
    assert!(matches!(
        proto.resume_without_fetch(Event::AdvertBlobFault(fault)),
        Ok(Command::ResumeAdvertBlob { blob: None, .. })
    ));

    // Export faults the same way, and resumes into a frame (or an empty one when unstored)
    let mut out = Vec::new();
    proto
        .build(
            Command::ExportContact {
                public_key: Some(peer),
                token: Some(2),
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    let efault = match deliver(&out) {
        Some(Event::AdvertBlobFault(f)) => f.clone(),
        other => panic!("expected a blob fault, got {other:?}"),
    };
    assert_eq!(efault.op, AdvertBlobOp::Export);

    let mut out = Vec::new();
    proto
        .build(
            Command::ResumeAdvertBlob {
                fault: efault.clone(),
                blob: Some(blob),
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    assert!(matches!(
        deliver(&out),
        Some(Event::ContactExported {
            frame: Some(_),
            token: Some(2),
        })
    ));

    let mut out = Vec::new();
    proto
        .build(
            Command::ResumeAdvertBlob {
                fault: efault,
                blob: None,
            },
            &mut state,
            0,
            &mut out,
        )
        .unwrap();
    assert!(matches!(
        deliver(&out),
        Some(Event::ContactExported {
            frame: None,
            token: Some(2),
        })
    ));
}

/// A peer DMed inside [`state::DM_PIN_SECS`] is evicted only after every advert-only peer, so a
/// busy mesh does not displace a live conversation.
/// The pin is a preference, not a class: the oldest is evicted when all are pinned.
#[test]
fn dm_pin_defers_eviction() {
    let pk = |i: usize| {
        let mut pk = [0u8; 32];
        pk[0] = (i & 0xFF) as u8;
        pk[1] = (i >> 8) as u8;
        pk
    };
    let mut state = State::default();
    // Slot 0 is the oldest by last_seen and would lose its slot on LRU alone, every other slot
    // being more recent. Adverts only, nothing has been DMed yet.
    for i in 0..state::HOT_CONTACTS {
        let seen = 1000 + i as u64;
        assert!(matches!(
            state.upsert_contact_record(
                pk(i),
                Role::Chat,
                0,
                b"c",
                None,
                None,
                0,
                0,
                seen,
                None,
                WhenFull::TakeStranger,
            ),
            ContactPush::Stored { evicted: None }
        ));
    }
    let now = 1000 + state::HOT_CONTACTS as u64;

    // A DM pins slot 0, so the next newcomer takes slot 1 instead, though slot 1 was seen later
    state.touch_contact(&pk(0), now, 0);
    let stored = state.upsert_contact_record(
        pk(900),
        Role::Chat,
        0,
        b"new",
        None,
        None,
        0,
        0,
        now,
        None,
        WhenFull::TakeStranger,
    );
    assert!(
        matches!(stored, ContactPush::Stored { evicted: Some(e) } if e.public_key == pk(1)),
        "the conversation is pinned, so the oldest advert-only peer is evicted instead"
    );
    assert!(state.contact(&pk(0)).is_some(), "the DMed peer stays resident");

    // Aged past the window the peer is back on the LRU, and not at the bottom of it, since the DM
    // refreshed `last_seen` too and the oldest advert-only peer is evicted first.
    let later = now + u64::from(state::DM_PIN_SECS) * 1000;
    let stored = state.upsert_contact_record(
        pk(901),
        Role::Chat,
        0,
        b"late",
        None,
        None,
        0,
        0,
        later,
        None,
        WhenFull::TakeStranger,
    );
    assert!(
        matches!(stored, ContactPush::Stored { evicted: Some(e) } if e.public_key == pk(2)),
        "an aged-out conversation ranks on the LRU by last receive time, like any other contact"
    );
    assert!(
        state.contact(&pk(0)).is_some(),
        "the DM moved it up the LRU, so it is no longer the oldest"
    );

    // With every remaining slot mid-conversation, eviction takes the oldest rather than rejecting
    let keys: alloc::vec::Vec<[u8; 32]> = state.contacts.iter().map(|c| c.public_key).collect();
    for (n, k) in keys.iter().enumerate() {
        state.touch_contact(k, later + 1 + n as u64, 0);
    }
    let oldest_dm = keys[0];
    let stored = state.upsert_contact_record(
        pk(902),
        Role::Chat,
        0,
        b"last",
        None,
        None,
        0,
        0,
        later + 500,
        None,
        WhenFull::TakeStranger,
    );
    assert!(
        matches!(stored, ContactPush::Stored { evicted: Some(e) } if e.public_key == oldest_dm),
        "an all-in-conversation table evicts its oldest conversation rather than rejecting"
    );
}

/// The engine cannot read flash.
/// A DM from a contact that is only in flash therefore returns [`Event::ContactFault`] with the frame.
/// The driver reads the contact from flash and sends [`Command::ResumeContact`] to deliver the frame,
/// and an empty resume drops it.
/// With every contact in RAM a DM must not fault.
#[test]
fn cold_sender_dm_resumes() {
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Chat);

    // With cold contacts off the undecryptable DM is a genuine non-match and is simply dropped
    {
        let (mut a_proto, mut a_state) = resident_node(alice.clone(), Config::default());
        let (mut b_proto, mut b_state) = resident_node(bob.clone(), Config::default());
        a_proto.set_unix_time(1000);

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
        assert!(
            !delivered(&b_out)
                .iter()
                .any(|e| matches!(e, Event::ContactFault(_) | Event::Text { .. })),
            "a node with every contact in RAM drops the DM rather than faulting"
        );

        // The RAM-only driver hook maps a ContactFault to a no-records resume
        let fault = ContactFault {
            hash_prefix: 7,
            frame: Vec::new(),
        };
        assert!(matches!(
            b_proto.resume_without_fetch(Event::ContactFault(fault)),
            Ok(Command::ResumeContact { records, .. }) if records.is_empty()
        ));
    }

    let (mut a_proto, mut a_state) = resident_node(alice.clone(), Config::default());
    let (mut b_proto, mut b_state) = resident_node(bob.clone(), Config::default());
    a_proto.set_unix_time(1000);
    b_proto.set_cold_contacts(true); // cold contacts live only in flash

    // Alice DMs Bob.
    // Bob has never learned Alice, so she is "cold": no resident contact has her
    // key, and Bob cannot derive the shared secret to decrypt.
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
    let frame_bytes = reply_bytes(&a_out);

    // Bob ingests it: no resident contact decrypts, so it faults for the cold sender rather than
    // dropping. The DM is not surfaced yet, and a companion does not relay, so nothing is replied.
    let mut b_out = Vec::new();
    b_proto.ingest_first(Frame::parse(&frame_bytes).unwrap(), None, &mut b_state, 40, &mut b_out);
    let fault = delivered(&b_out)
        .iter()
        .find_map(|e| match e {
            Event::ContactFault(f) => Some(f.clone()),
            _ => None,
        })
        .expect("a DM from a cold sender faults");
    assert_eq!(fault.hash_prefix, alice.public_key()[0]);
    assert!(!fault.frame.is_empty(), "the fault includes the frame to re-ingest");
    assert!(
        !delivered(&b_out).iter().any(|e| matches!(e, Event::Text { .. })),
        "the DM is deferred, not surfaced, until the sender is loaded"
    );
    assert!(
        !b_out.iter().any(|a| matches!(a, Action::Reply(_))),
        "a companion does not relay, and the ACK waits for the resume"
    );

    // A resume that found nothing in flash (empty records) drops the DM, with no delivery and no
    // second fault, so the driver is never looped.
    let mut b_out = Vec::new();
    b_proto
        .build(
            Command::ResumeContact {
                fault: fault.clone(),
                records: Vec::new(),
            },
            &mut b_state,
            45,
            &mut b_out,
        )
        .unwrap();
    assert!(
        !delivered(&b_out)
            .iter()
            .any(|e| matches!(e, Event::Text { .. } | Event::ContactFault(_))),
        "an empty resume neither delivers nor re-faults"
    );
    assert!(
        b_state.contact(&alice.public_key()).is_none(),
        "Alice is still cold after an empty resume"
    );

    // The driver read Alice's stored record and feeds it back.
    // Bob loads her and re-delivers the
    // frame, so the DM decrypts, surfaces as Alice's, and the deferred ACK is sent.
    let alice_record = ContactSnapshot {
        public_key: alice.public_key(),
        name: b"alice".to_vec(),
        adv_type: Role::Chat.as_u8(),
        flags: 0,
        last_advert_ts: 0,
        lastmod: 0,
        out_path: None,
        gps: None,
        last_active: None,
        sync_since: 0,
        has_shared_secret: false,
        has_advert: false,
    };
    let mut b_out = Vec::new();
    b_proto
        .build(
            Command::ResumeContact {
                fault,
                records: vec![alice_record],
            },
            &mut b_state,
            50,
            &mut b_out,
        )
        .unwrap();
    let text = delivered(&b_out)
        .iter()
        .find_map(|e| match e {
            Event::Text { from, text, .. } => Some((*from, text.clone())),
            _ => None,
        })
        .expect("the resumed DM decrypts and surfaces");
    assert_eq!(text.0, alice.public_key());
    assert_eq!(text.1, b"hi bob");
    assert!(
        b_out.iter().any(|a| matches!(a, Action::Reply(_))),
        "the deferred ACK is sent once the sender is loaded"
    );
    assert!(
        b_state.contact(&alice.public_key()).is_some(),
        "the sender is now resident"
    );
}

/// A record for a contact only flash holds, as the driver returns one on a key fault
fn stored_snapshot(public_key: [u8; 32]) -> ContactSnapshot {
    ContactSnapshot {
        public_key,
        name: b"bob".to_vec(),
        adv_type: Role::Chat.as_u8(),
        flags: 0,
        last_advert_ts: 900,
        lastmod: 900,
        out_path: None,
        gps: None,
        last_active: NonZeroU32::new(900),
        sync_since: 0,
        has_shared_secret: false,
        has_advert: false,
    }
}

/// Fill every slot with a contact heard at `now` or just before it, flagged by `flags`
fn fill_table(state: &mut State, now: Instant, flags: u8) {
    for i in 0..state.contact_cap() {
        let mut pk = [0xEE; 32];
        pk[1] = (i & 0xFF) as u8;
        pk[2] = (i >> 8) as u8;
        let seen = now - i as u64;
        let stored = state.upsert_contact_record(
            pk,
            Role::Chat,
            flags,
            b"c",
            None,
            None,
            0,
            0,
            seen,
            None,
            WhenFull::Reject,
        );
        assert!(matches!(stored, ContactPush::Stored { evicted: None }));
    }
}

/// Stored contacts sharing the sender's hash byte are only candidates.
/// A full table loads the one that decrypts the frame, wherever it is in the list, and demotes a single resident.
#[test]
fn cold_resume_loads_sender() {
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Chat);
    let decoy = |i: u8| {
        let mut pk = ident(100 + i, Role::Chat).public_key();
        pk[0] = alice.public_key()[0];
        stored_snapshot(pk)
    };
    for sender_at in [0, 3, 6] {
        let (mut a_proto, mut a_state) = resident_node(alice.clone(), Config::default());
        let (mut b_proto, mut b_state) = resident_node(bob.clone(), Config::default());
        a_proto.set_unix_time(1000);
        b_proto.set_unix_time(1000);
        b_proto.set_cold_contacts(true);
        // Up for months, so a restored record ranks by its real age, below every resident
        let now = 10_000_000_000;
        fill_table(&mut b_state, now, 0);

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
                now,
                &mut a_out,
            )
            .unwrap();
        let mut records: Vec<ContactSnapshot> = (0..6).map(decoy).collect();
        records.insert(sender_at, stored_snapshot(alice.public_key()));

        let mut b_out = Vec::new();
        b_proto
            .build(
                Command::ResumeContact {
                    fault: ContactFault {
                        hash_prefix: alice.public_key()[0],
                        frame: reply_bytes(&a_out),
                    },
                    records,
                },
                &mut b_state,
                now,
                &mut b_out,
            )
            .unwrap();
        let events = delivered(&b_out);
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::Text { from, .. } if *from == alice.public_key())),
            "sender at {sender_at} decrypts, got {events:?}"
        );
        let demoted = events
            .iter()
            .filter(|e| matches!(e, Event::ContactDemoted { .. }))
            .count();
        assert_eq!(demoted, 1, "sender at {sender_at}: only the sender takes a slot");
    }
}

/// With evicted contacts kept in flash, a peer in an active exchange outranks a favourite.
/// The one non-favourite slot of a table of favourites would otherwise be reclaimed by the next advert.
#[test]
fn dm_pin_outranks_favourite() {
    let now = 10_000_000;
    let mut state = State::default();
    fill_table(&mut state, now, 1);
    let peer = state.contacts[0].public_key;
    state.contacts[0].flags = 0;
    state.touch_contact(&peer, now, 0);

    let push = |state: &mut State, key: u8, when_full| {
        state.upsert_contact_record(
            [key; 32],
            Role::Repeater,
            0,
            b"new",
            None,
            None,
            0,
            0,
            now,
            None,
            when_full,
        )
    };
    let stored = push(&mut state, 1, WhenFull::TakeAny);
    assert!(matches!(stored, ContactPush::Stored { evicted: Some(e) } if e.flags & 1 != 0));
    assert!(state.contact(&peer).is_some(), "the peer stays resident");

    // An idle non-favourite is still taken ahead of every favourite
    let stored = push(&mut state, 2, WhenFull::TakeAny);
    assert!(matches!(stored, ContactPush::Stored { evicted: Some(e) } if e.public_key == [1; 32]));
}

/// A command for a contact absent from the table fails outright only on a RAM-only node.
/// With flash behind it the command suspends, the driver reads the record by key, and the command runs again,
/// so a peer outside the hot set is addressable, deletable and shareable.
/// A share needs a second read for the raw advert, raised from inside the first resume.
/// An all-favourite table demotes its
/// least-recently-seen slot, and the demotion is delivered before the command result.
#[test]
fn cold_command_reruns() {
    let bob = ident(2, Role::Chat);
    let favourite = |i: usize| {
        let mut pk = [0u8; 32];
        pk[0] = (i & 0xFF) as u8;
        pk[1] = (i >> 8) as u8;
        pk
    };

    enum Resumed {
        FramesTheDm,
        Removes,
        FaultsForTheAdvert,
        DemotesTheOldestFavourite,
    }

    // The last field fills every slot with a favourite before the command runs
    let cases = [
        (
            "send",
            Command::SendText {
                txt_type: txt::TxtType::Plain,
                attempt: 0,
                timestamp: None,
                to: bob.public_key(),
                text: b"hi".to_vec(),
                token: Some(7),
            },
            Resumed::FramesTheDm,
            false,
        ),
        (
            "remove",
            Command::RemoveContact {
                public_key: bob.public_key(),
                token: Some(3),
            },
            Resumed::Removes,
            false,
        ),
        (
            "share",
            Command::ShareContact {
                public_key: bob.public_key(),
                token: Some(5),
            },
            Resumed::FaultsForTheAdvert,
            false,
        ),
        (
            "remove from an all-favourite table",
            Command::RemoveContact {
                public_key: bob.public_key(),
                token: Some(3),
            },
            Resumed::DemotesTheOldestFavourite,
            true,
        ),
    ];

    for (label, cmd, want, all_favourites) in cases {
        let (mut proto, mut state) = MeshCoreProto::new(ident(1, Role::Chat), Config::default());
        proto.set_cold_contacts(true);
        proto.set_unix_time(1000);
        if all_favourites {
            for i in 0..state::HOT_CONTACTS {
                assert!(matches!(
                    state.upsert_contact_record(
                        favourite(i),
                        Role::Chat,
                        1,
                        b"fav",
                        None,
                        None,
                        0,
                        0,
                        100 + i as u64,
                        None,
                        WhenFull::TakeStranger,
                    ),
                    ContactPush::Stored { evicted: None }
                ));
            }
        }

        let mut out = Vec::new();
        proto.build(cmd, &mut state, 30_000, &mut out).unwrap();
        let fault = match delivered(&out).as_slice() {
            [Event::ContactKeyFault(f)] => f.clone(),
            other => panic!("{label}: expected one key fault, got {other:?}"),
        };
        assert_eq!(fault.target, ContactKeyTarget::Key(bob.public_key()), "{label}");
        assert!(
            !out.iter().any(|a| matches!(a, Action::Reply(_))),
            "{label}: nothing goes out while the command is suspended"
        );

        // The driver read the record and the command runs again.
        // Cleared rather than shadowed, so the replay holds the only copy of the suspended command.
        out.clear();
        proto
            .build(
                Command::ResumeContactKey {
                    fault,
                    record: Some(stored_snapshot(bob.public_key())),
                },
                &mut state,
                30_100,
                &mut out,
            )
            .unwrap();

        match want {
            Resumed::FramesTheDm => {
                assert!(
                    out.iter().any(|a| matches!(a, Action::Reply(_))),
                    "{label}: the resumed send frames the DM"
                );
                assert!(
                    !delivered(&out)
                        .iter()
                        .any(|e| matches!(e, Event::SendFailed { .. } | Event::ContactKeyFault(_))),
                    "{label}: and neither fails nor faults a second time"
                );
                assert!(
                    state.contact(&bob.public_key()).is_some(),
                    "{label}: the read record is resident afterwards"
                );
            }
            Resumed::Removes => {
                assert!(
                    delivered(&out).iter().any(|e| matches!(
                        e,
                        Event::ContactEvicted { public_key } if *public_key == bob.public_key()
                    )),
                    "{label}: the remove surfaces the eviction the driver deletes the record on"
                );
                assert!(
                    delivered(&out).iter().any(|e| matches!(
                        e,
                        Event::ContactOp {
                            result: ContactOpResult::Ok,
                            token: Some(3),
                        }
                    )),
                    "{label}: and responds to the app's request with Ok"
                );
                assert!(
                    state.contact(&bob.public_key()).is_none(),
                    "{label}: the loaded record is not kept after its own removal"
                );
            }
            Resumed::FaultsForTheAdvert => {
                assert!(
                    matches!(
                        delivered(&out).as_slice(),
                        [Event::AdvertBlobFault(f)] if f.public_key == bob.public_key()
                            && f.op == AdvertBlobOp::Share
                            && f.token == Some(5)
                    ),
                    "{label}: the resume raises the advert fault and returns no result yet"
                );
            }
            Resumed::DemotesTheOldestFavourite => {
                let events = delivered(&out);
                let demoted = events.iter().position(|e| {
                    matches!(e, Event::ContactDemoted { contact }
                        if contact.public_key == favourite(0))
                });
                let answered = events.iter().position(|e| matches!(e, Event::ContactOp { .. }));
                assert!(
                    matches!((demoted, answered), (Some(d), Some(a)) if d < a),
                    "{label}: the demoted favourite is delivered before the result, \
                     got {events:?}"
                );
                assert!(
                    !events.iter().any(|e| matches!(
                        e,
                        Event::ContactOp {
                            result: ContactOpResult::NotFound,
                            ..
                        }
                    )),
                    "{label}: the command finds the contact the resume loaded"
                );
            }
        }
    }
}

/// The two fault cases that do not find a record: a node with no flash tier must not suspend a
/// command, and one whose flash lacks the record reports the miss rather than re-faulting.
#[test]
fn key_fault_miss() {
    let bob = ident(2, Role::Chat);
    let remove = || Command::RemoveContact {
        public_key: bob.public_key(),
        token: Some(3),
    };
    let not_found = |out: &[Action<Event>]| {
        delivered(out).iter().any(|e| {
            matches!(
                e,
                Event::ContactOp {
                    result: ContactOpResult::NotFound,
                    token: Some(3),
                }
            )
        })
    };

    // Cold contacts off: the miss is reported at once
    let (mut proto, mut state) = resident_node(ident(1, Role::Chat), Config::default());
    proto.set_unix_time(1000);
    let mut out = Vec::new();
    proto.build(remove(), &mut state, 30_000, &mut out).unwrap();
    assert!(
        not_found(&out),
        "a node with no flash reports the miss without faulting"
    );

    // Cold contacts on, but flash has no record either: the resume reports the same miss
    proto.set_cold_contacts(true);
    let mut out = Vec::new();
    proto.build(remove(), &mut state, 30_000, &mut out).unwrap();
    let fault = match delivered(&out).as_slice() {
        [Event::ContactKeyFault(f)] => f.clone(),
        other => panic!("expected one key fault, got {other:?}"),
    };
    // The RAM-only driver hook maps the fault to that same empty resume
    assert!(matches!(
        proto.resume_without_fetch(Event::ContactKeyFault(fault.clone())),
        Ok(Command::ResumeContactKey { record: None, .. })
    ));

    // Cleared rather than shadowed, so the replay holds the only copy of the suspended command
    out.clear();
    proto
        .build(
            Command::ResumeContactKey { fault, record: None },
            &mut state,
            30_100,
            &mut out,
        )
        .unwrap();
    assert!(
        not_found(&out),
        "an empty read reports the miss the command would have reported directly"
    );
    assert!(
        !delivered(&out).iter().any(|e| matches!(e, Event::ContactKeyFault(_))),
        "and does not fault a second time"
    );
}

/// An enumeration on a node whose flash holds more than the table reports the whole set as the
/// total, serves the resident rows, and is left open for the driver to page the rest in.
#[test]
fn enumeration_pages_flash() {
    let (mut proto, mut state) = MeshCoreProto::new(ident(1, Role::Chat), Config::default());
    proto.set_cold_contacts(true);
    proto.set_stored_contacts(20);
    proto.set_unix_time(1000);
    for i in 0..3u8 {
        state.contacts.push(ContactInfo {
            public_key: [i; 32],
            name: contact_name(b"peer"),
            role: Role::Chat,
            flags: 0,
            last_advert_ts: 0,
            lastmod: 100,
            last_seen: 1_000,
            last_active: None,
            last_dm_secs: None,
            sync_since: 0,
            shared_secret: None,
            out_path: None,
            advert_payload: None,
            gps: None,
        });
    }

    let mut out = Vec::new();
    proto
        .build(
            Command::GetContacts {
                since: None,
                token: Some(9),
            },
            &mut state,
            30_000,
            &mut out,
        )
        .unwrap();
    let fault = match delivered(&out).as_slice() {
        [
            Event::Contacts {
                contacts,
                offset: 0,
                done: false,
                total: 20,
                token: Some(9),
            },
            Event::ContactsFault(f),
        ] => {
            assert_eq!(contacts.len(), 3, "the resident rows go out first");
            f.clone()
        }
        other => panic!("expected the resident chunk then a fault, got {other:?}"),
    };
    assert_eq!(fault.offset, 3, "the stored pages continue where RAM stopped");
    assert_eq!(fault.total, 20, "and keep reporting the whole set");

    // One stored page, then the close: offsets continue and the total never changes mid-enumeration
    let mut out = Vec::new();
    proto
        .build(
            Command::ResumeContacts {
                fault: fault.clone(),
                contacts: alloc::vec![ContactSnapshot::from(&state.contacts[0])],
                offset: fault.offset,
                done: false,
            },
            &mut state,
            30_100,
            &mut out,
        )
        .unwrap();
    assert!(matches!(
        delivered(&out).as_slice(),
        [Event::Contacts {
            offset: 3,
            done: false,
            total: 20,
            token: Some(9),
            ..
        }]
    ));

    // A node with no store behind it closes the enumeration on what the table held
    assert!(matches!(
        proto.resume_without_fetch(Event::ContactsFault(fault)),
        Ok(Command::ResumeContacts {
            done: true,
            offset: 3,
            ..
        })
    ));

    // With nothing stored past the table, the enumeration closes on the resident rows
    proto.set_stored_contacts(0);
    let mut out = Vec::new();
    proto
        .build(
            Command::GetContacts {
                since: None,
                token: Some(9),
            },
            &mut state,
            30_200,
            &mut out,
        )
        .unwrap();
    assert!(matches!(
        delivered(&out).as_slice(),
        [Event::Contacts {
            done: true,
            total: 3,
            ..
        }]
    ));
}

/// A restored contact's activity stamp places it on the LRU.
/// The engine's clock restarts each boot, so an age older than the uptime reads as distance zero,
/// and a reboot does not expire a table it has not refreshed.
/// The order peers were last active in is kept, and eviction uses it.
#[test]
fn restored_activity_lru() {
    const NOW: u32 = 1_700_000_000;
    // A day ago, a week ago, a month ago
    let at = NonZeroU32::new;
    let fresh = restored_last_seen(at(NOW - 24 * 60 * 60), NOW, 0);
    let stale = restored_last_seen(at(NOW - 7 * 24 * 60 * 60), NOW, 0);
    let ancient = restored_last_seen(at(NOW - 30 * 24 * 60 * 60), NOW, 0);
    assert!(fresh > stale, "the day-old peer ranks above the week-old one");
    assert!(stale >= ancient, "an older peer never ranks above a more recent one");

    // Every one of them is at least the grace window from expiry at boot
    for seeded in [fresh, stale, ancient] {
        let age = 0u64.saturating_sub(seeded);
        assert!(
            CONTACT_EXPIRY_MS.saturating_sub(age) >= RESTORE_GRACE_MS,
            "a restored contact starts no closer than the grace window to expiry"
        );
    }

    // The clamp applies exactly at the window: all older entries clamp to the floor
    let window = CONTACT_EXPIRY_MS - RESTORE_GRACE_MS;
    let at_boundary = u32::try_from(window / 1_000).unwrap();
    assert_eq!(restored_last_seen(at(NOW - at_boundary), NOW, 0), 0);
    assert_eq!(restored_last_seen(at(NOW - at_boundary - 1), NOW, 0), 0);
    assert!(
        restored_last_seen(at(NOW - at_boundary + 1), NOW, 0) > 0,
        "one second inside the window still orders above the floor"
    );

    // A stamp from the future (a clock corrected backwards) is treated as activity right now
    assert_eq!(restored_last_seen(at(NOW + 500), NOW, 0), window);
}

/// A restored contact keeps the activity it was stored with, so the most-recently-messaged peer is
/// the last one evicted. `lastmod` cannot provide that: it moves on content and edits, not contact.
#[test]
fn restored_eviction_by_activity() {
    let (mut proto, mut state) = resident_node(ident(1, Role::Chat), Config::default());
    const NOW: u32 = 1_700_000_000;
    proto.unix_time = NOW;

    // `chatty` was edited long ago but messaged yesterday, while `edited` was renamed a minute ago
    // and has had no traffic in a week.
    let mut out = Vec::new();
    for (pk, lastmod, last_active) in [
        ([0xAA; 32], NOW - 30 * 24 * 60 * 60, NOW - 24 * 60 * 60),
        ([0xBB; 32], NOW - 60, NOW - 7 * 24 * 60 * 60),
    ] {
        let _ = proto.build(
            Command::AddUpdateContact {
                public_key: pk,
                adv_type: Role::Chat.as_u8(),
                flags: 0,
                out_path: None,
                name: b"peer".to_vec(),
                gps_lat: None,
                gps_lon: None,
                last_advert_ts: 0,
                lastmod: Some(lastmod),
                last_active: Some(NonZeroU32::new(last_active)),
                token: None,
            },
            &mut state,
            0,
            &mut out,
        );
    }

    let chatty = state.contact(&[0xAA; 32]).expect("stored").last_seen;
    let edited = state.contact(&[0xBB; 32]).expect("stored").last_seen;
    assert!(
        chatty > edited,
        "activity orders the LRU, not the edit stamp: {chatty} vs {edited}"
    );

    // Fill the rest of the table with peers active now, then push one more: the evicted slot is the
    // least recently active one, not the one edited longest ago.
    let mut filler = [0u8; 32];
    let cap = crate::proto::meshcore::state::HOT_CONTACTS;
    for i in 0..(cap - 2) {
        filler[0] = u8::try_from(i).unwrap();
        filler[1] = 1;
        let _ = proto.build(
            Command::AddUpdateContact {
                public_key: filler,
                adv_type: Role::Chat.as_u8(),
                flags: 0,
                out_path: None,
                name: b"filler".to_vec(),
                gps_lat: None,
                gps_lon: None,
                last_advert_ts: 0,
                lastmod: Some(NOW),
                last_active: None,
                token: None,
            },
            &mut state,
            0,
            &mut out,
        );
    }
    assert_eq!(state.contacts.len(), cap);

    out.clear();
    let _ = proto.build(
        Command::AddUpdateContact {
            public_key: [0xCC; 32],
            adv_type: Role::Chat.as_u8(),
            flags: 0,
            out_path: None,
            name: b"newcomer".to_vec(),
            gps_lat: None,
            gps_lon: None,
            last_advert_ts: 0,
            lastmod: Some(NOW),
            last_active: None,
            token: None,
        },
        &mut state,
        0,
        &mut out,
    );
    assert!(
        delivered(&out)
            .iter()
            .any(|e| matches!(e, Event::ContactEvicted { public_key: [0xBB, ..] })),
        "the least recently active peer is evicted"
    );
}

/// A local edit is a modification, not contact: renaming, starring, or typing a route re-pushes the
/// whole record, and that push must not move the peer up the activity order or extend its TTL.
/// Only a push with an activity stamp moves it (a restored record, or a contact from a new advert).
#[test]
fn local_edit_keeps_lru() {
    let (mut proto, mut state) = MeshCoreProto::new(ident(1, Role::Chat), Config::default());
    const NOW: u32 = 1_700_000_000;
    proto.unix_time = NOW;
    let pk = [0xAA; 32];

    let push = |proto: &mut MeshCoreProto, st: &mut State, name: &[u8], last_active, now| {
        let mut out = Vec::new();
        let _ = proto.build(
            Command::AddUpdateContact {
                public_key: pk,
                adv_type: Role::Chat.as_u8(),
                flags: 0,
                out_path: None,
                name: name.to_vec(),
                gps_lat: None,
                gps_lon: None,
                last_advert_ts: 0,
                lastmod: None,
                last_active,
                token: None,
            },
            st,
            now,
            &mut out,
        );
    };

    // Added from an advert received a week ago, so it enters the table already stale
    let received = NOW - 7 * 24 * 60 * 60;
    push(&mut proto, &mut state, b"peer", Some(NonZeroU32::new(received)), 0);
    let (seen, active) = {
        let c = state.contact(&pk).expect("stored");
        (c.last_seen, c.last_active)
    };
    assert_eq!(active, NonZeroU32::new(received), "the advert time is the activity");

    // A rename an hour later re-pushes the record with no activity stamp
    proto.unix_time = NOW + 3_600;
    push(&mut proto, &mut state, b"renamed", None, 3_600_000);
    let c = state.contact(&pk).expect("still stored");
    assert_eq!(c.name.as_slice(), b"renamed", "the edit was applied");
    assert_eq!(c.lastmod, NOW + 3_600, "and moved the modification cursor");
    assert_eq!(
        (c.last_seen, c.last_active),
        (seen, active),
        "but left the activity exactly where it was"
    );

    // A newly added peer takes the add time as its first activity, so a just-added contact is not
    // instantly the eviction candidate.
    let mut out = Vec::new();
    let _ = proto.build(
        Command::AddUpdateContact {
            public_key: [0xBB; 32],
            adv_type: Role::Chat.as_u8(),
            flags: 0,
            out_path: None,
            name: b"new".to_vec(),
            gps_lat: None,
            gps_lon: None,
            last_advert_ts: 0,
            lastmod: None,
            last_active: None,
            token: None,
        },
        &mut state,
        3_600_000,
        &mut out,
    );
    let added = state.contact(&[0xBB; 32]).expect("stored");
    assert_eq!(added.last_active, NonZeroU32::new(NOW + 3_600));
    assert!(
        added.last_seen > seen,
        "a contact added now ranks above one last received a week ago"
    );
}
