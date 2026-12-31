//! Telemetry-provider RX tests.
//! A descendant of the `meshcore` module so it can reach the parent's
//! private `build_dm`/`shared_with` DM builders and the GET_TELEMETRY_DATA request discriminator.

use alloc::vec;
use alloc::vec::Vec;

use super::super::*;
use crate::proto::traits::MeshProtocol;
use crate::types::Action;

use super::{deliver, ident, learn_each_other, reply_bytes};

// Build a GET_TELEMETRY_DATA REQ from `sender` to `recipient`: inner is
// [ts(4 LE) || 0x03 || reserved(4)=0] DM-framed (the reserved bytes are the permission mask).
fn build_telemetry_req(sender: &MeshCoreProto, sender_state: &State, recipient: &[u8; 32], ts: u32) -> Frame {
    let shared = sender.shared_with(sender_state, recipient).unwrap();
    let mut inner = ts.to_le_bytes().to_vec();
    inner.push(REQ_TYPE_GET_TELEMETRY_DATA);
    inner.extend_from_slice(&[0u8; 4]); // reserved permission inverse-mask (0 = request all)
    sender
        .build_dm(sender_state, recipient, PayloadType::Req, &shared, &inner, false)
        .unwrap()
}

// Build a DIRECT GET_TELEMETRY_DATA REQ whose first reserved byte is `reserved0`, the inverse
// permission mask, so 0x00 requests everything. Routed DIRECT so a configured peer replies.
fn build_telemetry_req_masked(
    sender: &MeshCoreProto,
    sender_state: &State,
    recipient: &[u8; 32],
    ts: u32,
    reserved0: u8,
) -> Frame {
    let shared = sender.shared_with(sender_state, recipient).unwrap();
    let mut inner = ts.to_le_bytes().to_vec();
    inner.push(REQ_TYPE_GET_TELEMETRY_DATA);
    inner.push(reserved0); // first reserved byte = inverse permission mask
    inner.extend_from_slice(&[0u8; 3]); // remaining reserved bytes
    let req = sender
        .build_dm(sender_state, recipient, PayloadType::Req, &shared, &inner, false)
        .unwrap();
    let mut req = Frame::parse(&req.serialize().unwrap()).unwrap();
    req.route = RouteType::Direct;
    req.path = Path::empty(2).unwrap();
    req
}

// Build a DIRECT ProtocolRequest of an arbitrary sub-type, for the permission-gated scaffolds
fn build_req_of_type(
    sender: &MeshCoreProto,
    sender_state: &State,
    recipient: &[u8; 32],
    ts: u32,
    req_type: u8,
) -> Frame {
    let shared = sender.shared_with(sender_state, recipient).unwrap();
    let mut inner = ts.to_le_bytes().to_vec();
    inner.push(req_type);
    inner.extend_from_slice(&[0u8; 4]); // reserved permission inverse-mask
    let req = sender
        .build_dm(sender_state, recipient, PayloadType::Req, &shared, &inner, false)
        .unwrap();
    let mut req = Frame::parse(&req.serialize().unwrap()).unwrap();
    req.route = RouteType::Direct;
    req.path = Path::empty(2).unwrap();
    req
}

// GET_AVG_MIN_MAX and GET_ACCESS_LIST require read-only and admin permissions, and a guest gets no
// reply.
#[test]
fn stats_requests_acl_gated() {
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Repeater);
    let (mut a_proto, mut a_state) = MeshCoreProto::new(alice.clone(), Config::default());
    let (mut b_proto, mut b_state) = MeshCoreProto::new(bob.clone(), Config::default());
    learn_each_other(&mut a_proto, &mut a_state, &mut b_proto, &mut b_state);
    // A return path exists, so a reply could be sent whenever the requester is authorized
    b_state.set_out_path(&alice.public_key(), Path::new(2, vec![0x01, 0x02]).unwrap(), 0);

    // One climbing timestamp for logins and requests alike: a fulfilled request updates the client's
    // replay watermark, which the next login and request must pass.
    let mut ts = 0x10u32;
    let replies = |b_proto: &mut MeshCoreProto,
                   b_state: &mut State,
                   a_proto: &MeshCoreProto,
                   a_state: &State,
                   req_type: u8,
                   ts: u32| {
        let req = build_req_of_type(a_proto, a_state, &bob.public_key(), ts, req_type);
        let mut out = Vec::new();
        b_proto.ingest_first(req, None, b_state, 40, &mut out);
        out.iter().any(|a| matches!(a, Action::Reply(_)))
    };

    // (ACL role to grant, whether GET_AVG_MIN_MAX produces a reply, whether GET_ACCESS_LIST produces a reply)
    let ladder = [
        (None, false, false), // a guest with no login session
        (Some(PERM_ACL_READ_ONLY), true, false),
        (Some(PERM_ACL_ADMIN), true, true),
    ];
    for (perm, avg_ok, acl_ok) in ladder {
        if let Some(perm) = perm {
            ts += 1;
            assert!(b_state.upsert_session(&alice.public_key(), perm, ts, 0));
        }
        ts += 1;
        assert_eq!(
            replies(
                &mut b_proto,
                &mut b_state,
                &a_proto,
                &a_state,
                REQ_TYPE_GET_AVG_MIN_MAX,
                ts
            ),
            avg_ok,
            "GET_AVG_MIN_MAX at acl {perm:?}"
        );
        ts += 1;
        assert_eq!(
            replies(
                &mut b_proto,
                &mut b_state,
                &a_proto,
                &a_state,
                REQ_TYPE_GET_ACCESS_LIST,
                ts
            ),
            acl_ok,
            "GET_ACCESS_LIST at acl {perm:?}"
        );
    }
}

// A GET_AVG_MIN_MAX reply is the reflected timestamp, the node clock, and one record per scalar reading current in
// the window, with the average weighted by time.
// The temperature is 10.0 °C from 0 s to 100 s, 20.0 °C to 300 s and then withdrawn, and the request arrives at 400 s.
#[test]
fn avg_min_max_windows() {
    const CLOCK: u32 = 10_000;
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Repeater);
    let (mut a_proto, mut a_state) = MeshCoreProto::new(alice.clone(), Config::default());
    let (mut b_proto, mut b_state) = MeshCoreProto::new(bob.clone(), Config::default());
    b_proto.set_unix_time(CLOCK);
    learn_each_other(&mut a_proto, &mut a_state, &mut b_proto, &mut b_state);
    b_state.set_acl(alice.public_key(), PERM_ACL_READ_ONLY);

    for (at_secs, temperature) in [(0, Some(100)), (100, Some(200)), (300, None)] {
        let mut telemetry = response::SelfTelemetry::from_battery_mv(3700);
        if let Some(raw) = temperature {
            telemetry = telemetry.with_scalar(response::Reading::new(2, response::LPP_TEMPERATURE, raw).unwrap());
        }
        b_proto
            .build(
                Command::UpdateTelemetry(Some(telemetry)),
                &mut b_state,
                at_secs * 1000,
                &mut Vec::new(),
            )
            .unwrap();
    }

    let window = |start: u32, end: u32, reserved: [u8; 2]| {
        let mut data = start.to_le_bytes().to_vec();
        data.extend_from_slice(&end.to_le_bytes());
        data.extend_from_slice(&reserved);
        data
    };
    // (request data, whether the battery voltage is reported, temperature minimum, maximum and average)
    let cases = [
        (window(86_400, 0, [0, 0]), true, Some((100, 200, 166))), // (100 * 100 + 200 * 200) / 300
        (window(350, 250, [0, 0]), true, Some((100, 200, 151))),  // 49 s at 10.0 and 51 s at 20.0
        (window(250, 150, [0, 0]), true, Some((200, 200, 200))),
        (window(50, 0, [0, 0]), true, None),     // after the withdrawal
        (window(900, 500, [0, 0]), false, None), // before the node started
        (window(50, 50, [0, 0]), false, None),
        (window(86_400, 0, [0, 1]), false, None),
        (Vec::new(), false, None),
    ];
    for (i, (data, voltage, temperature)) in cases.into_iter().enumerate() {
        let ts = CLOCK + 1 + i as u32;
        let shared = a_proto.shared_with(&a_state, &bob.public_key()).unwrap();
        let mut inner = ts.to_le_bytes().to_vec();
        inner.push(REQ_TYPE_GET_AVG_MIN_MAX);
        inner.extend_from_slice(&data);
        let mut req = a_proto
            .build_dm(&a_state, &bob.public_key(), PayloadType::Req, &shared, &inner, false)
            .unwrap();
        req.route = RouteType::Direct;
        req.path = Path::empty(2).unwrap();
        let mut out = Vec::new();
        b_proto.ingest_first(
            Frame::parse(&req.serialize().unwrap()).unwrap(),
            None,
            &mut b_state,
            400_000,
            &mut out,
        );

        let reply = Frame::parse(&reply_bytes(&out)).unwrap();
        let body = dm::mac_then_decrypt(&shared, &reply.payload[2..]).unwrap();
        let mut body = Reader::new(&body);
        assert_eq!(body.u32_le(), Ok(ts), "case {i}");
        assert_eq!(body.u32_le(), Ok(CLOCK), "case {i}");
        let records = response::decode_mma(body.rest());
        let find = |channel, type_id| {
            records
                .iter()
                .find(|r| r.channel == channel && r.type_id == type_id)
                .map(|r| (r.min.raw, r.max.raw, r.avg.raw))
        };
        assert_eq!(
            find(1, response::LPP_VOLTAGE),
            voltage.then_some((370, 370, 370)),
            "case {i}"
        );
        assert_eq!(find(2, response::LPP_TEMPERATURE), temperature, "case {i}");
    }
}

// A GET_TELEMETRY_DATA request produces a reply only from a node with a telemetry source: a configured
// battery voltage returns in a RESPONSE (3700 mV -> raw 370, divisor 100), and a node without one
// sends no reply.
#[test]
fn telemetry_reply_with_source() {
    // (configured telemetry source, request ts)
    let cases = [
        (Some(response::SelfTelemetry::from_battery_mv(3700)), 0x55u32),
        (None, 7),
    ];
    for (self_telemetry, ts) in cases {
        let alice = ident(1, Role::Chat);
        let bob = ident(2, Role::Repeater);
        let (mut a_proto, mut a_state) = MeshCoreProto::new(alice.clone(), Config::default());
        let expect_reply = self_telemetry.is_some();
        let cfg = Config {
            self_telemetry,
            ..Config::default()
        };
        let (mut b_proto, mut b_state) = MeshCoreProto::new(bob.clone(), cfg);
        learn_each_other(&mut a_proto, &mut a_state, &mut b_proto, &mut b_state);

        // Bob holds a return path to Alice, so the telemetry reply goes DIRECT as a RESPONSE
        let out_path = Path::new(2, vec![0x01, 0x02]).unwrap();
        if expect_reply {
            b_state.set_out_path(&alice.public_key(), out_path.clone(), 0);
        }

        let mut req = build_telemetry_req(&a_proto, &a_state, &bob.public_key(), ts);
        req.route = RouteType::Direct;
        req.path = Path::empty(2).unwrap();

        let mut b_out = Vec::new();
        b_proto.ingest_first(
            Frame::parse(&req.serialize().unwrap()).unwrap(),
            None,
            &mut b_state,
            40,
            &mut b_out,
        );

        if !expect_reply {
            assert!(
                !b_out.iter().any(|a| matches!(a, Action::Reply(_))),
                "no telemetry source: a GET_TELEMETRY_DATA request produces no reply"
            );
            continue;
        }
        let reply = Frame::parse(&reply_bytes(&b_out)).unwrap();
        assert_eq!(reply.payload_kind(), Some(PayloadType::Response));
        assert!(reply.route.is_direct());
        assert_eq!(reply.path, out_path);

        // The RESPONSE body decrypts and parses back to our configured voltage
        let shared = a_proto.shared_with(&a_state, &bob.public_key()).unwrap();
        let raw = dm::mac_then_decrypt(&shared, &reply.payload[2..]).unwrap();
        let t = response::parse(&raw).expect("RESPONSE body parses as telemetry");
        assert_eq!(t.reflected_timestamp, ts);
        let v = t.readings[0].as_scalar().expect("scalar voltage");
        assert_eq!((v.channel, v.type_id, v.raw, v.divisor), (1, 0x74, 370, 100));
        assert_eq!(v.milli(), 3700); // 3.70 V, float-free
    }
}

// The inverse permission mask (first reserved byte) filters the responder's readings.
// Base-only strips the environment record, the full mask returns all, and a cleared base bit gets no reply.
#[test]
fn permission_mask_filters() {
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Repeater);
    let (mut a_proto, mut a_state) = MeshCoreProto::new(alice.clone(), Config::default());
    // Bob's source includes an environment sensor (temperature on channel 2) beyond the battery
    let src = response::SelfTelemetry {
        battery_mv: 3700,
        extra: vec![response::Record::Scalar(response::Reading {
            channel: 2,
            type_id: 0x67,
            raw: 215,
            divisor: 10,
        })],
    };
    let cfg = Config {
        self_telemetry: Some(src),
        ..Config::default()
    };
    let (mut b_proto, mut b_state) = MeshCoreProto::new(bob.clone(), cfg);
    learn_each_other(&mut a_proto, &mut a_state, &mut b_proto, &mut b_state);
    b_state.set_out_path(&alice.public_key(), Path::new(2, vec![0x01, 0x02]).unwrap(), 0);
    // A repeater grants a guest the base class only, so Alice has a read-only grant
    b_state.set_acl(alice.public_key(), PERM_ACL_READ_ONLY);

    // Decrypt + parse the RESPONSE telemetry from Bob's reply
    let decode = |b_out: &[Action<Event>]| {
        let reply = Frame::parse(&reply_bytes(b_out)).unwrap();
        let shared = a_proto.shared_with(&a_state, &bob.public_key()).unwrap();
        let raw = dm::mac_then_decrypt(&shared, &reply.payload[2..]).unwrap();
        response::parse(&raw).unwrap()
    };
    let ingest = |b_proto: &mut MeshCoreProto, b_state: &mut State, req: Frame, now| {
        let mut b_out = Vec::new();
        b_proto.ingest_first(
            Frame::parse(&req.serialize().unwrap()).unwrap(),
            None,
            b_state,
            now,
            &mut b_out,
        );
        b_out
    };

    // Base-only (reserved 0xFE -> mask 0x01): only the battery record comes back
    let req = build_telemetry_req_masked(&a_proto, &a_state, &bob.public_key(), 0x55, 0xFE);
    let t = decode(&ingest(&mut b_proto, &mut b_state, req, 40));
    assert_eq!(t.readings.len(), 1, "the base-only mask strips the environment reading");
    assert_eq!(t.readings[0].as_scalar().unwrap().type_id, 0x74);

    // Request all (reserved 0x00 -> mask 0xFF): battery + environment both come back
    let req = build_telemetry_req_masked(&a_proto, &a_state, &bob.public_key(), 0x56, 0x00);
    assert_eq!(
        decode(&ingest(&mut b_proto, &mut b_state, req, 41)).readings.len(),
        2,
        "the full mask returns battery + environment"
    );

    // Base bit cleared (reserved 0xFF -> mask 0x00): no reply at all
    let b_out = ingest(
        &mut b_proto,
        &mut b_state,
        build_telemetry_req_masked(&a_proto, &a_state, &bob.public_key(), 0x57, 0xFF),
        42,
    );
    assert!(
        !b_out.iter().any(|a| matches!(a, Action::Reply(_))),
        "a mask without the base bit produces no telemetry reply"
    );

    // A local read is not filtered, and reports 0 V without a source
    let self_read = |proto: &mut MeshCoreProto, state: &mut State| {
        let mut out = Vec::new();
        proto
            .build(Command::GetSelfTelemetry { token: Some(7) }, state, 43, &mut out)
            .unwrap();
        match deliver(&out) {
            Some(Event::Telemetry {
                from,
                readings,
                lpp,
                token: Some(7),
                ..
            }) => {
                assert_eq!(**lpp, response::encode_records(readings));
                (*from, readings.to_vec())
            }
            other => panic!("expected own telemetry, got {other:?}"),
        }
    };
    let want = b_proto.cfg.self_telemetry.as_ref().unwrap().records();
    assert_eq!(self_read(&mut b_proto, &mut b_state), (bob.public_key(), want));
    let none = response::SelfTelemetry::from_battery_mv(0).records();
    let (mut c_proto, mut c_state) = MeshCoreProto::new(alice.clone(), Config::default());
    assert_eq!(self_read(&mut c_proto, &mut c_state), (alice.public_key(), none));
}

// Config of a node with one reading of each telemetry class
fn every_class_config() -> Config {
    let temperature = response::Reading::new(2, response::LPP_TEMPERATURE, 215).unwrap();
    Config {
        self_telemetry: Some(
            response::SelfTelemetry::from_battery_mv(3700)
                .with_location(59_437_000, 24_753_600, 10)
                .with_scalar(temperature),
        ),
        ..Config::default()
    }
}

// Classes of the readings in the responder's reply to a request for every class, empty when there is no reply
fn classes_received(
    requester: &MeshCoreProto,
    requester_state: &State,
    responder: &mut MeshCoreProto,
    responder_state: &mut State,
    ts: u32,
) -> Vec<TelemetryClass> {
    let to = responder.identity.public_key();
    let req = build_telemetry_req_masked(requester, requester_state, &to, ts, 0x00);
    let mut out = Vec::new();
    responder.ingest_first(req, None, responder_state, 40, &mut out);
    if !out.iter().any(|a| matches!(a, Action::Reply(_))) {
        return Vec::new();
    }
    let reply = Frame::parse(&reply_bytes(&out)).unwrap();
    let shared = requester.shared_with(requester_state, &to).unwrap();
    let raw = dm::mac_then_decrypt(&shared, &reply.payload[2..]).unwrap();
    let telemetry = response::parse(&raw).unwrap();
    telemetry
        .readings
        .iter()
        .map(|record| match record {
            response::Record::Scalar(r) if r.type_id == response::LPP_VOLTAGE => TelemetryClass::Base,
            response::Record::GpsLocation { .. } => TelemetryClass::Location,
            _ => TelemetryClass::Environment,
        })
        .collect()
}

// A chat node grants each telemetry class based on its configured mode and the contact's flags.
// A contact without the base class does not receive a reply.
#[test]
fn chat_modes_gate_classes() {
    use TelemetryClass::{Base, Environment, Location};
    use TelemetryMode::{AllowAll, AllowFlags, Deny};

    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Chat);
    let (mut a_proto, mut a_state) = MeshCoreProto::new(alice, Config::default());
    let (mut b_proto, mut b_state) = MeshCoreProto::new(bob, every_class_config());
    learn_each_other(&mut a_proto, &mut a_state, &mut b_proto, &mut b_state);

    let modes = |base, location, environment| {
        TelemetryModes::default()
            .with_mode(Base, base)
            .with_mode(Location, location)
            .with_mode(Environment, environment)
    };
    // (modes, contact flags with the favourite in bit 0 and the class permissions from bit 1, classes received)
    let cases: [(TelemetryModes, u8, &[TelemetryClass]); 5] = [
        (TelemetryModes::default(), 0xFF, &[]),
        (modes(AllowAll, Deny, Deny), 0xFF, &[Base]),
        (modes(AllowFlags, AllowFlags, AllowFlags), 0b1010, &[Base, Environment]),
        (modes(AllowFlags, AllowFlags, AllowFlags), 0b1101, &[]), // favourite, location and environment
        (modes(AllowAll, AllowAll, AllowAll), 0, &[Base, Location, Environment]),
    ];
    for (ts, (modes, flags, expected)) in (0x60u32..).zip(cases) {
        b_proto.cfg.telemetry_modes = modes;
        b_state.contacts[0].flags = flags;
        assert_eq!(
            classes_received(&a_proto, &a_state, &mut b_proto, &mut b_state, ts),
            expected,
            "{modes:?} with contact flags {flags:#06b}"
        );
    }
}

// A repeater, room or sensor grants a guest the base class only, and a read-only client every class
#[test]
fn guest_receives_base_only() {
    use TelemetryClass::{Base, Environment, Location};

    let grants: [(u8, &[TelemetryClass]); 2] = [
        (PERM_ACL_GUEST, &[Base]),
        (PERM_ACL_READ_ONLY, &[Base, Location, Environment]),
    ];
    for role in [Role::Repeater, Role::Room, Role::Sensor] {
        let alice = ident(1, Role::Chat);
        let bob = ident(2, role);
        let (mut a_proto, mut a_state) = MeshCoreProto::new(alice.clone(), Config::default());
        let (mut b_proto, mut b_state) = MeshCoreProto::new(bob, every_class_config());
        learn_each_other(&mut a_proto, &mut a_state, &mut b_proto, &mut b_state);

        for (ts, (perms, expected)) in (0x60u32..).zip(grants) {
            assert!(b_state.upsert_session(&alice.public_key(), perms, ts, 0));
            assert_eq!(
                classes_received(&a_proto, &a_state, &mut b_proto, &mut b_state, ts),
                expected,
                "{role:?} with permissions {perms}"
            );
        }
    }
}

// Command::RequestTelemetry originates a GET_TELEMETRY_DATA REQ DM (0x03 discriminator).
// With no cached out_path it floods, so the peer replies with a PATH packet wrapping the telemetry
// RESPONSE.
#[test]
fn request_round_trip() {
    let alice = ident(1, Role::Chat);
    let bob = ident(2, Role::Repeater);
    let (mut a_proto, mut a_state) = MeshCoreProto::new(alice.clone(), Config::default());
    let cfg = Config {
        self_telemetry: Some(response::SelfTelemetry::from_battery_mv(4100)),
        ..Config::default()
    };
    let (mut b_proto, mut b_state) = MeshCoreProto::new(bob.clone(), cfg);
    // Each ingests the other's advert, so the requester resolves Bob and Bob replies DIRECT
    learn_each_other(&mut a_proto, &mut a_state, &mut b_proto, &mut b_state);
    learn_each_other(&mut b_proto, &mut b_state, &mut a_proto, &mut a_state);

    // Alice originates the request
    let mut a_out = Vec::new();
    a_proto
        .build(
            Command::RequestTelemetry {
                to: bob.public_key(),
                token: None,
            },
            &mut a_state,
            30,
            &mut a_out,
        )
        .unwrap();
    let mut req = Frame::parse(&reply_bytes(&a_out)).unwrap();
    assert_eq!(req.payload_kind(), Some(PayloadType::Req));
    assert!(req.route.is_flood());
    req.path = Path::new(1, vec![0xAA]).unwrap(); // one relay records its hash on the way out

    // Bob ingests it and replies with a PATH frame wrapping the RESPONSE
    let mut b_out = Vec::new();
    b_proto.ingest_first(
        Frame::parse(&req.serialize().unwrap()).unwrap(),
        None,
        &mut b_state,
        40,
        &mut b_out,
    );
    let reply = Frame::parse(&reply_bytes(&b_out)).unwrap();
    assert_eq!(reply.payload_kind(), Some(PayloadType::Path));
    let shared = b_proto.shared_with(&b_state, &alice.public_key()).unwrap();
    let raw = dm::mac_then_decrypt(&shared, &reply.payload[2..]).unwrap();
    let info = path::parse(&raw).expect("PATH body");
    assert_eq!(
        info.path,
        Path::new(1, vec![0xAA]).unwrap(),
        "the reply echoes the route the request recorded"
    );
    assert_eq!(info.extra_type, PayloadType::Response as u8);

    // Alice's own ingest surfaces Bob's 4.10 V (4100 mV -> raw 410)
    let mut a_in = Vec::new();
    a_proto.ingest_first(reply, None, &mut a_state, 50, &mut a_in);
    assert!(
        a_in.iter().any(|ac| matches!(
            ac,
            Action::Deliver(Event::Telemetry { readings, .. })
                if readings[0].as_scalar().is_some_and(|v| v.milli() == 4100)
        )),
        "the requester surfaces the peer's telemetry"
    );
}

// A sensor wakes on its read interval only while a subscription can push.
// An expired one, or one whose region the sensor does not serve, leaves the read timer unarmed.
#[test]
fn sensor_wakeup_lifetime() {
    let region = transport::Region::from_name("nl-li").unwrap();
    // (seconds the clock moves past the subscribe, whether the region is served)
    let cases = [(0u32, true), (61, true), (0, false)];
    for (elapsed, served) in cases {
        let alice = ident(1, Role::Chat);
        let sensor = ident(2, Role::Sensor);
        let (mut a_proto, mut a_state) = MeshCoreProto::new(alice.clone(), Config::default());
        let cfg = Config {
            self_telemetry: Some(response::SelfTelemetry::from_battery_mv(3700)),
            regions: vec![region.clone()],
            origin_scope: Some(region.key),
            ..Config::default()
        };
        let (mut s_proto, mut s_state) = MeshCoreProto::new(sensor.clone(), cfg);
        s_proto.set_unix_time(10_000);
        learn_each_other(&mut a_proto, &mut a_state, &mut s_proto, &mut s_state);
        s_state.set_acl(alice.public_key(), PERM_ACL_READ_ONLY);

        // SUBSCRIBE: push_tag, a 60 s lifetime and one battery-voltage minimum delta
        let mut inner = 9_999u32.to_le_bytes().to_vec();
        inner.push(REQ_TYPE_SUBSCRIBE);
        inner.extend_from_slice(&0xC0DEu32.to_le_bytes());
        inner.extend_from_slice(&60u16.to_le_bytes());
        inner.extend_from_slice(&[0, 4, 1, 0x74, 0, 10]);
        let shared = a_proto.shared_with(&a_state, &sensor.public_key()).unwrap();
        let mut req = a_proto
            .build_dm(&a_state, &sensor.public_key(), PayloadType::Req, &shared, &inner, false)
            .unwrap();
        req.route = RouteType::Direct;
        req.path = Path::empty(2).unwrap();
        s_proto.ingest_first(
            Frame::parse(&req.serialize().unwrap()).unwrap(),
            None,
            &mut s_state,
            0,
            &mut Vec::new(),
        );
        let read_due = s_state.last_sensor_read + sensor::SENSOR_READ_INTERVAL_MS;
        assert_eq!(s_proto.next_deadline(&s_state), Some(read_due), "subscribed");

        s_proto.set_unix_time(10_000 + elapsed);
        if !served {
            s_proto.cfg.regions.clear();
        }
        let live = elapsed == 0 && served;
        assert_eq!(
            s_proto.next_deadline(&s_state) == Some(read_due),
            live,
            "{elapsed} s on, region served {served}"
        );
    }
}
