//! Clock-tower tests: gated time replies and matching incoming time replies by sender and tag
//! alongside concurrent region queries to the same peer.

use super::*;
use crate::proto::meshcore::transport::Region;

const TAG: u32 = 0x5EED_1234;

// A time request produces a reply only when `clock_tower` is enabled and the clock source tier is
// above `Mesh`, returning `[tag][unix_time][tier]`.
// Flooded requests or lower clock tiers receive no reply.
#[test]
fn reply_gating() {
    let tower_id = ident(6, Role::Repeater);
    let (mut tower, mut t_st) = MeshCoreProto::new(tower_id.clone(), Config::default());
    tower.set_unix_time(5000);
    let client_id = ident(5, Role::Chat);
    let (mut client, mut c_st) = MeshCoreProto::new(client_id.clone(), Config::default());
    let secret = crate::crypto::shared_secret(&client_id.scalar(), &tower_id.public_key()).unwrap();

    // (gate, tier, route, expect_reply)
    let cases = [
        (true, TimeTier::Gnss, RouteType::Direct, true),
        (true, TimeTier::App, RouteType::Direct, true),
        (true, TimeTier::Mesh, RouteType::Direct, false),
        (true, TimeTier::Restored, RouteType::Direct, false),
        (false, TimeTier::Gnss, RouteType::Direct, false),
        (true, TimeTier::Gnss, RouteType::Flood, false),
    ];
    for (i, (gate, tier, route, expect_reply)) in cases.into_iter().enumerate() {
        let label = alloc::format!("gate {gate}, tier {tier:?}, {route:?}");
        tower.cfg.clock_tower = gate;
        tower.set_clock_tier(tier);
        // A distinct tag per row keeps the tower's dedup from dropping a repeat request
        let tag = TAG + i as u32;
        let mut out = Vec::new();
        client
            .build(
                Command::RequestTime {
                    to: tower_id.public_key(),
                    tag,
                },
                &mut c_st,
                10,
                &mut out,
            )
            .unwrap();
        let mut req = Frame::parse(&reply_bytes(&out)).unwrap();
        assert!(req.route.is_direct(), "a time request is always DIRECT");
        req.route = route;

        let mut t_out = Vec::new();
        tower.ingest_first(req, None, &mut t_st, 20, &mut t_out);
        let reply = t_out.iter().find_map(|a| match a {
            Action::Reply(f) => Some(Frame::parse(&f.bytes).unwrap()),
            _ => None,
        });
        let Some(reply) = reply else {
            assert!(!expect_reply, "{label}: silent");
            continue;
        };
        assert!(expect_reply, "{label}: replied");
        assert_eq!(reply.payload_kind(), Some(PayloadType::Response), "{label}");
        assert!(reply.route.is_direct(), "{label}");
        let inner = dm::mac_then_decrypt(&secret, &reply.payload[2..]).unwrap();
        let mut expect = tag.to_le_bytes().to_vec();
        expect.extend_from_slice(&5000u32.to_le_bytes());
        expect.push(tier as u8);
        assert_eq!(&inner[..9], expect, "{label}: [tag][unix_time][tier]");
        assert!(
            inner[9..].iter().all(|&b| b == 0),
            "{label}: only the cipher's zero pad follows the tier"
        );
    }
}

// A RESPONSE resolves the pending time query only when it comes from the queried tower with the
// matching tag, while a concurrent regions query to the same tower is still pending.
// Replies with another tag or from another peer are surfaced as unclaimed `BinaryResponse` events, and replies
// truncated before the tier byte are dropped.
#[test]
fn reply_claimed_by_sender_tag() {
    let tower_id = ident(6, Role::Repeater);
    let cfg = Config {
        regions: vec![Region::from_name("nl-li").unwrap()],
        clock_tower: true,
        ..Config::default()
    };
    let (mut tower, mut t_st) = MeshCoreProto::new(tower_id.clone(), cfg);
    tower.set_unix_time(5000);
    tower.set_clock_tier(TimeTier::Gnss);
    let other_id = ident(7, Role::Repeater);
    let (mut other, mut o_st) = MeshCoreProto::new(other_id.clone(), Config::default());
    let client_id = ident(5, Role::Chat);
    let (mut client, mut c_st) = MeshCoreProto::new(client_id.clone(), Config::default());
    client.set_unix_time(1111);
    learn_each_other(&mut tower, &mut t_st, &mut client, &mut c_st);
    learn_each_other(&mut client, &mut c_st, &mut tower, &mut t_st);
    learn_each_other(&mut other, &mut o_st, &mut client, &mut c_st);
    learn_each_other(&mut client, &mut c_st, &mut other, &mut o_st);

    let request = |client: &mut MeshCoreProto, c_st: &mut State, cmd| {
        let mut out = Vec::new();
        client.build(cmd, c_st, 10, &mut out).unwrap();
        reply_bytes(&out)
    };
    let time_req = || Command::RequestTime {
        to: tower_id.public_key(),
        tag: TAG,
    };
    let regions_req = request(
        &mut client,
        &mut c_st,
        Command::RequestRegions {
            to: tower_id.public_key(),
        },
    );

    // A RESPONSE body from `from` to the client, sealed under their pair's secret
    let respond = |from: &MeshCoreProto, f_st: &State, inner: &[u8]| {
        let shared = from.shared_with(f_st, &client_id.public_key()).unwrap();
        let dm = from
            .build_dm(
                f_st,
                &client_id.public_key(),
                PayloadType::Response,
                &shared,
                inner,
                false,
            )
            .unwrap();
        Frame::parse(&dm.serialize().unwrap()).unwrap()
    };
    let body = |tag: u32, tier: TimeTier| {
        let mut b = tag.to_le_bytes().to_vec();
        b.extend_from_slice(&5000u32.to_le_bytes());
        b.push(tier as u8);
        b
    };

    // An unclaimed RESPONSE surfaces whole and untokened, with the cipher's zero pad in its data
    let unclaimed = |from: [u8; 32], tag: u32| {
        let mut data = body(tag, TimeTier::Gnss)[4..].to_vec();
        data.resize(16 - 4, 0);
        Event::BinaryResponse {
            from,
            tag,
            data,
            token: None,
        }
    };

    // (label, reply frame, delivered event, pending queries left)
    let cases = [
        (
            "another request's tag",
            respond(&tower, &t_st, &body(TAG + 1, TimeTier::Gnss)),
            Some(unclaimed(tower_id.public_key(), TAG + 1)),
            2,
        ),
        (
            "the tag from an unqueried peer",
            respond(&other, &o_st, &body(TAG, TimeTier::Gnss)),
            Some(unclaimed(other_id.public_key(), TAG)),
            2,
        ),
        (
            "the tower under the tag sent",
            respond(&tower, &t_st, &body(TAG, TimeTier::Gnss)),
            Some(Event::TimeReply {
                from: tower_id.public_key(),
                unix_time: 5000,
                tier: TimeTier::Gnss,
            }),
            1,
        ),
    ];
    for (label, reply, expected, pending) in cases {
        // A repeat query replaces the pending tag, so every row starts from the same two queries
        request(&mut client, &mut c_st, time_req());
        assert_eq!(c_st.pending_queries.len(), 2, "{label}");
        let mut c_out = Vec::new();
        client.ingest_first(reply, None, &mut c_st, 30, &mut c_out);
        assert_eq!(deliver(&c_out), expected.as_ref(), "{label}");
        assert_eq!(c_st.pending_queries.len(), pending, "{label}");
    }

    // The cipher zero-pads a body to its block, so a reply short of the tier byte reaches the
    // dispatch only as a bare slice, which is claimed and then dropped.
    request(&mut client, &mut c_st, time_req());
    let mut c_out = Vec::new();
    <MeshCoreProto>::handle_contact_response(
        &tower_id.public_key(),
        &body(TAG, TimeTier::Gnss)[..8],
        &mut c_st,
        &mut c_out,
    );
    assert_eq!(deliver(&c_out), None, "no tier byte");
    assert_eq!(c_st.pending_queries.len(), 1, "no tier byte");

    // The regions query is pending through every time reply and resolves to its own event
    let mut t_out = Vec::new();
    tower.ingest_first(Frame::parse(&regions_req).unwrap(), None, &mut t_st, 20, &mut t_out);
    let mut c_out = Vec::new();
    client.ingest_first(
        Frame::parse(&reply_bytes(&t_out)).unwrap(),
        None,
        &mut c_st,
        40,
        &mut c_out,
    );
    assert_eq!(
        deliver(&c_out),
        Some(&Event::RegionsReply {
            from: tower_id.public_key(),
            names: vec![b"nl-li".to_vec()],
        })
    );
    assert!(c_st.pending_queries.is_empty());
}
