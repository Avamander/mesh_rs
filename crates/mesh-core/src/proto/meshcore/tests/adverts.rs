//! Adverts: origination, verification and learning, replay protection, and periodic timers

use super::*;

const LOCAL_ADVERT_INTERVAL_MS: Instant = 60 * 60 * 1000;
const SELF_ADVERT_INTERVAL_MS: Instant = 24 * 60 * 60 * 1000;

fn test_cfg() -> Config {
    Config {
        local_advert_interval: Some(LOCAL_ADVERT_INTERVAL_MS),
        self_advert_interval: Some(SELF_ADVERT_INTERVAL_MS),
        ..Config::default()
    }
}

// Self-advert cadences are role-gated on their own timers: a sensor schedules only the zero-hop
// local advert (empty DIRECT path, so a repeater learns the sender without re-flooding), and a
// repeater floods its signed self-advert on the longer interval.
// Each fires and rolls its own anchor forward.
#[test]
fn self_advert_cadences() {
    enum Cadence {
        Local,
        Flood,
    }

    let cases = [
        (
            "a sensor's zero-hop local advert",
            Role::Sensor,
            LOCAL_ADVERT_INTERVAL_MS,
            Cadence::Local,
        ),
        (
            "a repeater's flood self-advert",
            Role::Repeater,
            SELF_ADVERT_INTERVAL_MS,
            Cadence::Flood,
        ),
    ];

    for (label, role, interval, cadence) in cases {
        let me = ident(3, role);
        let (mut proto, mut state) = MeshCoreProto::new(me.clone(), test_cfg());
        // Isolate the flood cadence by moving the much shorter local timer far into the future
        if matches!(cadence, Cadence::Flood) {
            state.last_local_advert = Instant::MAX - LOCAL_ADVERT_INTERVAL_MS;
        }
        assert_eq!(
            proto.next_deadline(&state),
            Some(interval),
            "{label}: the only scheduled deadline"
        );

        let mut early = Vec::new();
        proto.tick(&mut state, interval - 1, &mut early);
        assert!(early.is_empty(), "{label}: nothing fires before the interval elapses");

        let mut out = Vec::new();
        proto.tick(&mut state, interval, &mut out);
        let frame = Frame::parse(&reply_bytes(&out)).unwrap();
        assert_eq!(frame.payload_kind(), Some(PayloadType::Advert));
        let adv = Advert::parse(&frame.payload).unwrap();
        assert_eq!(adv.public_key, me.public_key());
        assert!(adv.verify().is_ok(), "{label}: the advert is self-signed");
        assert_eq!(
            proto.next_deadline(&state),
            Some(interval.saturating_add(interval)),
            "{label}: the timer rolled forward"
        );

        match cadence {
            Cadence::Local => {
                assert!(frame.route.is_direct(), "{label}: zero-hop DIRECT");
                assert!(frame.path.is_empty(), "{label}: zero-hop, so the path is empty");
                assert_eq!(state.last_local_advert, interval, "{label}");

                let (mut rptr, mut r_state) = MeshCoreProto::new(ident(7, Role::Repeater), test_cfg());
                let mut r_out = Vec::new();
                rptr.ingest_first(frame, None, &mut r_state, 0, &mut r_out);
                assert!(
                    matches!(deliver(&r_out), Some(Event::Advert { .. })),
                    "{label}: the neighbor learns the advertised node"
                );
                assert!(
                    !r_out.iter().any(|a| matches!(a, Action::Rebroadcast(_))),
                    "{label}: a zero-hop local advert is never re-flooded"
                );
            }
            Cadence::Flood => {
                assert!(frame.route.is_flood(), "{label}");
                assert_eq!(state.last_self_advert, interval, "{label}");
            }
        }
    }
}

// The flood self-advert and zero-hop local advert run on independent timers: firing the local one
// leaves the flood anchor untouched, and next_deadline reports the soonest of the two.
#[test]
fn advert_timers_independent() {
    let (mut proto, mut state) = MeshCoreProto::new(ident(1, Role::Repeater), test_cfg());

    assert_eq!(
        proto.next_deadline(&state),
        Some(LOCAL_ADVERT_INTERVAL_MS),
        "the local advert (shorter interval) is the soonest of the two timers"
    );

    // Fire only the local advert at its interval, leaving the flood anchor untouched
    let mut local_out = Vec::new();
    proto.tick(&mut state, LOCAL_ADVERT_INTERVAL_MS, &mut local_out);
    let local = Frame::parse(&reply_bytes(&local_out)).unwrap();
    assert!(local.route.is_direct(), "the local advert is zero-hop DIRECT");
    assert_eq!(local.payload_kind(), Some(PayloadType::Advert));
    assert_eq!(state.last_local_advert, LOCAL_ADVERT_INTERVAL_MS);
    assert_eq!(state.last_self_advert, 0, "the flood timer is untouched");

    // The flood advert fires on its own (much later) interval, independent of the local timer
    let mut out = Vec::new();
    proto.tick(&mut state, SELF_ADVERT_INTERVAL_MS, &mut out);
    let has_flood_advert = out.iter().any(|a| match a {
        Action::Reply(f) => Frame::parse(&f.bytes)
            .map(|fr| fr.route.is_flood() && fr.payload_kind() == Some(PayloadType::Advert))
            .unwrap_or(false),
        _ => false,
    });
    assert!(has_flood_advert, "the flood advert fires on its own interval");
    assert_eq!(state.last_self_advert, SELF_ADVERT_INTERVAL_MS);

    // next_deadline is the soonest of the two: the local advert, one interval after this tick
    assert_eq!(
        proto.next_deadline(&state),
        Some(SELF_ADVERT_INTERVAL_MS.saturating_add(LOCAL_ADVERT_INTERVAL_MS)),
        "next_deadline returns the soonest of the flood and local timers"
    );
}

// Command::AdvertiseLocal emits the same zero-hop advert the periodic local timer sends (signed,
// DIRECT, empty path) and anchors that timer.
#[test]
fn advertise_local_zero_hop() {
    let chat = ident(4, Role::Chat);
    let (mut proto, mut state) = MeshCoreProto::new(chat.clone(), test_cfg());
    let mut out = Vec::new();
    proto
        .build(Command::AdvertiseLocal, &mut state, 5_000, &mut out)
        .unwrap();

    let frame = Frame::parse(&reply_bytes(&out)).unwrap();
    assert_eq!(frame.payload_kind(), Some(PayloadType::Advert));
    assert!(frame.route.is_direct(), "zero-hop DIRECT, not a flood");
    assert!(frame.path.is_empty(), "zero-hop: the path is empty");
    let adv = Advert::parse(&frame.payload).unwrap();
    assert_eq!(adv.public_key, chat.public_key());
    assert!(adv.verify().is_ok(), "the local advert is self-signed");
    assert_eq!(
        state.last_local_advert, 5_000,
        "the on-demand send anchors the periodic local-advert timer"
    );
    assert_eq!(state.last_self_advert, 0, "the flood self-advert timer is untouched");
}

// Adverts are stamped with the driver-supplied Unix time, and a known contact's advert timestamp
// must strictly increase, so replays and older adverts are dropped.
#[test]
fn replay_and_unix_time() {
    let alice = ident(1, Role::Chat);
    let (mut a_proto, mut a_state) = MeshCoreProto::new(alice.clone(), test_cfg());
    let (mut b_proto, mut b_state) = MeshCoreProto::new(ident(2, Role::Chat), test_cfg());

    a_proto.set_unix_time(100);
    let mut out1 = Vec::new();
    a_proto.build(Command::Advertise, &mut a_state, 7, &mut out1).unwrap();
    let adv_t100 = reply_bytes(&out1);
    let parsed = Advert::parse(&Frame::parse(&adv_t100).unwrap().payload).unwrap();
    assert_eq!(parsed.timestamp, 100);

    let mut b1 = Vec::new();
    b_proto.ingest_first(Frame::parse(&adv_t100).unwrap(), None, &mut b_state, 0, &mut b1);
    // Bob's first advert from Alice: signature verifies and Alice is added as a new contact without a DM secret
    assert!(matches!(
        deliver(&b1),
        Some(Event::Advert { public_key, is_new, .. })
            if *public_key == alice.public_key() && *is_new
    ));
    let c = b_state.contact(&alice.public_key()).expect("alice learned as contact");
    assert_eq!(c.last_advert_ts, 100);
    assert!(c.shared_secret.is_none());

    // Replay (ts 100 <= 100) dropped
    let mut b2 = Vec::new();
    b_proto.ingest_first(Frame::parse(&adv_t100).unwrap(), None, &mut b_state, 0, &mut b2);
    assert!(deliver(&b2).is_none());

    // Strictly newer (ts 200) accepted
    a_proto.set_unix_time(200);
    let mut out3 = Vec::new();
    a_proto.build(Command::Advertise, &mut a_state, 7, &mut out3).unwrap();
    let mut b3 = Vec::new();
    b_proto.ingest_first(
        Frame::parse(&reply_bytes(&out3)).unwrap(),
        None,
        &mut b_state,
        0,
        &mut b3,
    );
    // Alice is a known contact now, so the newer advert is a refresh, not a new discovery
    assert!(matches!(deliver(&b3), Some(Event::Advert { is_new, .. }) if !*is_new));
    assert_eq!(b_state.contact(&alice.public_key()).unwrap().last_advert_ts, 200);
}

// Our own echo (a self-contact would cache a useless ECDH(self,self) secret), a forged signature,
// and ADVERT-tagged garbage are neither learned nor re-flooded.
// A valid advert without a name or with role `None` is never learned, and is relayed only when the `repeater` feature
// is enabled.
#[test]
fn bad_or_nameless_not_learned() {
    let me = ident(7, Role::Repeater); // repeater: forwarding is otherwise enabled
    let (mut own_proto, mut own_state) = MeshCoreProto::new(me.clone(), test_cfg());
    let mut adv_out = Vec::new();
    own_proto
        .build(Command::Advertise, &mut own_state, 1000, &mut adv_out)
        .unwrap();
    // Our own (validly signed) advert comes back to us
    let own_frame = Frame::parse(&reply_bytes(&adv_out)).unwrap();

    // A validly-signed FLOOD advert, then flip a signature byte so verify() fails
    let attacker = ident(3, Role::Chat);
    let (mut atk_proto, mut atk_state) = MeshCoreProto::new(attacker.clone(), test_cfg());
    let mut atk_out = Vec::new();
    atk_proto
        .build(Command::Advertise, &mut atk_state, 1000, &mut atk_out)
        .unwrap();
    let mut forged = Frame::parse(&reply_bytes(&atk_out)).unwrap();
    forged.payload[36] ^= 0xFF; // first byte of the 64-byte signature region

    let unparseable = Frame {
        route: RouteType::Flood,
        payload_type: PayloadType::Advert as u8,
        version: 0,
        transport_codes: None,
        path: Path::empty(2).unwrap(),
        payload: vec![0u8; 8], // far too short for the fixed pubkey||ts||sig region
    };

    // A sender with an empty name emits a validly-signed FLOOD advert that has no name
    let nameless = Identity::from_seed(&[3u8; 32], Role::Chat, Vec::new(), 2).unwrap();
    let (mut n_proto, mut n_state) = MeshCoreProto::new(nameless.clone(), test_cfg());
    let mut n_out = Vec::new();
    n_proto
        .build(Command::Advertise, &mut n_state, 1000, &mut n_out)
        .unwrap();
    let nameless_frame = Frame::parse(&reply_bytes(&n_out)).unwrap();
    let adv = Advert::parse(&nameless_frame.payload).unwrap();
    assert!(adv.name.is_empty(), "the advert has no name");
    assert!(adv.verify().is_ok(), "the nameless advert is validly self-signed");
    assert!(
        nameless_frame.route.is_flood(),
        "a flood advert is eligible for re-flood"
    );

    // A validly-signed FLOOD advert with a name and role `None`
    let roleless = ident(3, Role::None);
    let (mut z_proto, mut z_state) = MeshCoreProto::new(roleless.clone(), test_cfg());
    z_proto.set_unix_time(2_000);
    let mut z_out = Vec::new();
    z_proto
        .build(Command::Advertise, &mut z_state, 1000, &mut z_out)
        .unwrap();
    let roleless_frame = || Frame::parse(&reply_bytes(&z_out)).unwrap();

    // A contact refreshed by such an advert would lose its role
    let (mut peer, mut peer_state) = MeshCoreProto::new(ident(7, Role::Repeater), test_cfg());
    atk_proto.set_unix_time(1_000);
    let mut named_out = Vec::new();
    atk_proto
        .build(Command::Advertise, &mut atk_state, 1000, &mut named_out)
        .unwrap();
    let mut peer_out = Vec::new();
    let named = Frame::parse(&reply_bytes(&named_out)).unwrap();
    peer.ingest_first(named, None, &mut peer_state, 1, &mut peer_out);
    peer.ingest_first(roleless_frame(), None, &mut peer_state, 2, &mut peer_out);
    let held = peer_state
        .contact(&roleless.public_key())
        .expect("the chat advert is stored");
    assert_eq!((held.role, held.last_advert_ts), (Role::Chat, 1_000));

    // A fresh receiving repeater per row, with the own-echo row ingesting into the advertiser itself
    let (r1, s1) = MeshCoreProto::new(ident(7, Role::Repeater), test_cfg());
    let (r2, s2) = MeshCoreProto::new(ident(7, Role::Repeater), test_cfg());
    let (r3, s3) = MeshCoreProto::new(ident(7, Role::Repeater), test_cfg());
    let (r4, s4) = MeshCoreProto::new(ident(7, Role::Repeater), test_cfg());
    // label, receiver, initial state, frame, learned-subject key, relayed, now
    type Case<'a> = (&'a str, MeshCoreProto, State, Frame, Option<[u8; 32]>, bool, Instant);
    let cases: [Case; 5] = [
        (
            "own advert echo",
            own_proto,
            own_state,
            own_frame,
            Some(me.public_key()),
            false,
            2000,
        ),
        (
            "forged advert",
            r1,
            s1,
            forged,
            Some(attacker.public_key()),
            false,
            2000,
        ),
        ("unparseable advert", r2, s2, unparseable, None, false, 1),
        (
            "nameless advert",
            r3,
            s3,
            nameless_frame,
            Some(nameless.public_key()),
            cfg!(feature = "repeater"),
            2000,
        ),
        (
            "advert with role none",
            r4,
            s4,
            roleless_frame(),
            Some(roleless.public_key()),
            cfg!(feature = "repeater"),
            2000,
        ),
    ];
    for (label, mut proto, mut state, frame, subject, relayed, now) in cases {
        let mut out = Vec::new();
        proto.ingest_first(frame, None, &mut state, now, &mut out);

        if let Some(key) = subject {
            assert!(
                state.contact(&key).is_none(),
                "{label}: must not be learned as a contact"
            );
        }
        assert!(deliver(&out).is_none(), "{label}: no Advert event");
        assert_eq!(
            out.iter().any(|a| matches!(a, Action::Rebroadcast(_))),
            relayed,
            "{label}: only a validly signed advert is relayed"
        );
    }
}

// A zero-hop repeater advert received over the air updates both RAM caches (advert-path by pubkey,
// and the direct-neighbour table), SNR in quarter-dB and both stamped with our wall clock.
// The same advert shared on by another node has the share marker, so a receiver records no neighbour.
#[test]
fn zero_hop_repeater_neighbour() {
    let rptr = ident(1, Role::Repeater);
    let (mut a_proto, mut a_state) = MeshCoreProto::new(rptr.clone(), test_cfg());
    let (mut b_proto, mut b_state) = MeshCoreProto::new(ident(2, Role::Chat), test_cfg());
    b_proto.set_unix_time(1000);

    let mut a_out = Vec::new();
    a_proto.build(Command::Advertise, &mut a_state, 1, &mut a_out).unwrap();
    let frame = Frame::parse(&reply_bytes(&a_out)).unwrap();
    assert!(frame.path.is_empty(), "precondition: received zero-hop");

    let meta = RxMeta {
        rssi_dbm: Some(-80),
        snr_db: Some(2.5),
        freq_err_hz: None,
    };
    let mut b_out = Vec::new();
    b_proto.ingest_first(frame, Some(&meta), &mut b_state, 5, &mut b_out);

    // Direct-neighbour table: the repeater, SNR * 4, stamped with our clock
    let n = b_state.neighbours();
    assert_eq!(n.len(), 1);
    assert_eq!(n[0].public_key, rptr.public_key());
    assert_eq!(n[0].snr_qdb, Some(10), "2.5 dB in quarter-dB");
    assert_eq!(n[0].heard_ts, 1000, "our wall clock at reception");

    // Advert-path cache: an empty (zero-hop) path stamped with our clock
    let ap = b_state.advert_path(&rptr.public_key()).expect("advert path cached");
    assert_eq!(ap.recv_ts, 1000);
    assert!(ap.path.is_empty(), "a zero-hop advert has an empty path");

    // Command::GetAdvertPath surfaces the cached path, echoing the token
    let mut q = Vec::new();
    b_proto
        .build(
            Command::GetAdvertPath {
                public_key: rptr.public_key(),
                token: Some(7),
            },
            &mut b_state,
            5,
            &mut q,
        )
        .unwrap();
    match deliver(&q) {
        Some(Event::AdvertPath { path: Some(ap), token }) => {
            assert_eq!(*token, Some(7));
            assert!(ap.path.is_empty());
        }
        other => panic!("expected AdvertPath, got {other:?}"),
    }

    // A chat (non-repeater) advert updates the advert-path cache but not the neighbour table
    let chat = ident(3, Role::Chat);
    let (mut c_proto, mut c_state) = MeshCoreProto::new(chat.clone(), test_cfg());
    let mut c_out = Vec::new();
    c_proto.build(Command::Advertise, &mut c_state, 1, &mut c_out).unwrap();
    let cframe = Frame::parse(&reply_bytes(&c_out)).unwrap();
    b_proto.ingest_first(cframe, Some(&meta), &mut b_state, 6, &mut Vec::new());
    assert_eq!(b_state.neighbours().len(), 1, "a chat advert is not a neighbour");
    assert!(
        b_state.advert_path(&chat.public_key()).is_some(),
        "its advert path is cached"
    );

    // The repeater's advert shared on by B is zero-hop too, but marked as a share, so a receiver
    // learns the contact and records no neighbour.
    let mut share = Vec::new();
    b_proto
        .build(
            Command::ShareContact {
                public_key: rptr.public_key(),
                token: None,
            },
            &mut b_state,
            7,
            &mut share,
        )
        .unwrap();
    let shared = Frame::parse(&reply_bytes(&share)).unwrap();
    assert!(shared.path.is_empty(), "precondition: shared zero-hop");
    let (mut d_proto, mut d_state) = MeshCoreProto::new(ident(4, Role::Chat), test_cfg());
    d_proto.set_unix_time(1000);
    d_proto.ingest_first(shared, Some(&meta), &mut d_state, 8, &mut Vec::new());
    assert!(
        d_state.contact(&rptr.public_key()).is_some(),
        "the shared repeater is learned as a contact"
    );
    assert!(
        d_state.neighbours().is_empty(),
        "a shared advert adds no neighbour at the receiver"
    );

    // A locally imported advert (no receive metadata) updates neither cache
    let mut exp = Vec::new();
    a_proto
        .build(
            Command::ExportContact {
                public_key: None,
                token: None,
            },
            &mut a_state,
            1,
            &mut exp,
        )
        .unwrap();
    let Some(Event::ContactExported { frame: Some(pkt), .. }) = deliver(&exp) else {
        panic!("export delivers a self-advert packet");
    };
    let neighbours_before = b_state.neighbours().len();
    b_proto
        .build(
            Command::ImportContact {
                frame: pkt.clone(),
                token: None,
            },
            &mut b_state,
            7,
            &mut Vec::new(),
        )
        .unwrap();
    assert_eq!(
        b_state.neighbours().len(),
        neighbours_before,
        "an import is not an over-the-air neighbour sighting"
    );
}

// A default scope narrows the flood self-advert like any origination: the frame goes out
// TRANSPORT_FLOOD with the region code, the signed advert unchanged. The local advert is DIRECT.
#[test]
fn self_advert_default_scope() {
    use crate::proto::meshcore::transport;

    let (mut proto, mut state) = MeshCoreProto::new(ident(4, Role::Chat), test_cfg());
    let key = transport::region_key("#nl-li");
    let mut out = Vec::new();
    proto
        .build(
            Command::Configure(NodeSetting::OriginScope(Some(key))),
            &mut state,
            5,
            &mut out,
        )
        .unwrap();

    proto.build(Command::Advertise, &mut state, 7, &mut out).unwrap();
    let frame = Frame::parse(&reply_bytes(&out)).unwrap();
    assert_eq!(frame.route, RouteType::TransportFlood);
    assert_eq!(
        frame.transport_codes.unwrap()[0],
        transport::calc_transport_code(&key, PayloadType::Advert as u8, &frame.payload),
        "the code is what the firmware derives for this region and payload"
    );
    let adv = Advert::parse(&frame.payload).unwrap();
    assert!(adv.verify().is_ok(), "scoping must not touch the signed advert");

    out.clear();
    proto.build(Command::AdvertiseLocal, &mut state, 8, &mut out).unwrap();
    let local = Frame::parse(&reply_bytes(&out)).unwrap();
    assert!(
        local.route.is_direct(),
        "the zero-hop local advert stays DIRECT, not scoped"
    );
}
