//! Login and session tests: ANON_REQ handshakes, permissions, replays, status, and access lists

use super::*;

// The node folds a fresh tag ahead of the caller's body and reports it in `Sent`, the id the peer's RESPONSE reflects.
// The receiver decodes the tag leading the plaintext, even with an empty caller body.
#[test]
fn anon_req_tag_prefix() {
    let me = ident(1, Role::Chat);
    let server_id = ident(9, Role::Repeater);
    let (mut proto, mut state) = resident_node(me, Config::default());
    proto.set_unix_time(1_700_000_777);

    let mut out = Vec::new();
    proto
        .build(
            Command::SendAnonReq {
                to: server_id.public_key(),
                data: b"guest\0".to_vec(),
                token: Some(42),
            },
            &mut state,
            0,
            &mut out,
        )
        .expect("builds");
    let tag = 1_700_000_777u32.to_le_bytes();
    assert!(
        out.iter().any(|a| matches!(
            a,
            Action::Deliver(Event::Sent { crc: Some(c), token: Some(42), .. }) if *c == tag
        )),
        "the caller receives the folded tag back"
    );

    let (mut server, mut st) = resident_node(server_id, Config::default());
    // The tag doubles as the request timestamp, so the receiver's replay window checks it
    server.set_unix_time(1_700_000_775);
    let mut got = Vec::new();
    server.ingest_first(Frame::parse(&reply_bytes(&out)).unwrap(), None, &mut st, 0, &mut got);
    let events = delivered(&got);
    assert!(
        events.iter().any(|e| matches!(
            e,
            // The body follows the tag, with the cipher's zero-pad tail behind it
            Event::AnonReq { data, .. } if data[..4] == tag && data[4..].starts_with(b"guest\0")
        )),
        "the peer decodes the tag leading the plaintext, got {events:?}"
    );
}

// Build an app ANON_REQ with body `data` to `to`, returning the actions and the frame sent
fn send_anon_req(proto: &mut MeshCoreProto, st: &mut State, to: [u8; 32], data: &[u8]) -> (Vec<Action<Event>>, Frame) {
    let cmd = Command::SendAnonReq {
        to,
        data: data.to_vec(),
        token: Some(42),
    };
    let mut out = Vec::new();
    proto.build(cmd, st, 0, &mut out).expect("builds");
    let frame = Frame::parse(&reply_bytes(&out)).unwrap();
    (out, frame)
}

// A scoped client node to which `peer` is a non-contact (`None`) or a contact with the given cached path
fn client_with_peer(peer: &Identity, contact: Option<Option<Path>>) -> (MeshCoreProto, State) {
    let cfg = Config {
        origin_scope: Some([7; 16]),
        ..Config::default()
    };
    let (mut client, mut cst) = resident_node(ident(1, Role::Chat), cfg);
    client.set_unix_time(5000);
    if let Some(out_path) = contact {
        let (mut server, mut sst) = resident_node(peer.clone(), Config::default());
        server.set_unix_time(5000);
        learn_each_other(&mut server, &mut sst, &mut client, &mut cst);
        if let Some(path) = out_path {
            cst.set_out_path(&peer.public_key(), path, 5000);
        }
    }
    (client, cst)
}

// An app ANON_REQ goes DIRECT over a contact's cached path, floods under the node's scope to a contact without one,
// and goes zero-hop DIRECT to a non-contact. Only the flood has transport codes.
#[test]
fn anon_req_route() {
    let peer = ident(9, Role::Repeater);
    let two_hops = Path::new(1, vec![0x42, 0x43]).unwrap();
    // Label, the contact for `client_with_peer`, then the expected route and hops
    type Case = (&'static str, Option<Option<Path>>, RouteType, &'static [u8]);
    let cases: [Case; 3] = [
        ("routed contact", Some(Some(two_hops)), RouteType::Direct, &[0x42, 0x43]),
        ("pathless contact", Some(None), RouteType::TransportFlood, &[]),
        ("non-contact", None, RouteType::Direct, &[]),
    ];
    for (label, contact, want_route, want_hops) in cases {
        let (mut client, mut cst) = client_with_peer(&peer, contact);
        let (_, req) = send_anon_req(&mut client, &mut cst, peer.public_key(), b"guest\0");
        assert_eq!(req.payload_kind(), Some(PayloadType::AnonReq), "{label}");
        assert_eq!(req.route, want_route, "{label}");
        assert_eq!(req.path.hops(), want_hops, "{label}");
        assert_eq!(req.transport_codes.is_some(), want_route.is_flood(), "{label}");
    }
}

// An app info request to a contact without a path transmits nothing and fails with `NoPath`.
// A room reads the same body as a login, so the request to a room is flooded.
#[test]
fn anon_req_info_needs_path() {
    for (role, want_fail) in [(Role::Repeater, true), (Role::Room, false)] {
        let peer = ident(9, role);
        let (mut client, mut cst) = client_with_peer(&peer, Some(None));
        let cmd = Command::SendAnonReq {
            to: peer.public_key(),
            data: vec![ANON_REQ_TYPE_OWNER, 0],
            token: Some(42),
        };
        let mut out = Vec::new();
        client.build(cmd, &mut cst, 0, &mut out).unwrap();
        let failed = matches!(
            deliver(&out),
            Some(Event::SendFailed {
                token: Some(42),
                reason: SendFailReason::NoPath,
            })
        );
        assert_eq!(failed, want_fail, "{role:?}: {:?}", delivered(&out));
        let sent = out.iter().any(|a| matches!(a, Action::Reply(_)));
        assert_eq!(sent, !want_fail, "{role:?}");
    }
}

// `Sent` reports the route an app ANON_REQ took and the timeout estimate for that route
#[test]
fn anon_req_sent_report() {
    let peer = ident(9, Role::Repeater);
    let two_hops = Path::new(1, vec![0x42, 0x43]).unwrap();
    // (label, contact, flooded, hops the timeout covers)
    let cases: [(&str, Option<Option<Path>>, bool, u8); 3] = [
        ("routed contact", Some(Some(two_hops)), false, 2),
        ("pathless contact", Some(None), true, 0),
        ("non-contact", None, false, 0),
    ];
    for (label, contact, want_flood, hops) in cases {
        let (mut client, mut cst) = client_with_peer(&peer, contact);
        let (out, _) = send_anon_req(&mut client, &mut cst, peer.public_key(), b"guest\0");
        let want_timeout = client.est_ack_timeout_ms(reply_bytes(&out).len(), want_flood, hops);
        let Some(Event::Sent {
            is_flood,
            est_timeout_ms,
            token: Some(42),
            ..
        }) = deliver(&out)
        else {
            panic!("{label}: expected Sent, got {:?}", delivered(&out));
        };
        assert_eq!(*is_flood, want_flood, "{label}");
        assert_eq!(u64::from(*est_timeout_ms), want_timeout, "{label}");
    }
}

// A non-contact's reply to an app ANON_REQ decrypts from the pending query and surfaces under the tag in `Sent`.
// A regions query to the same peer in the same second has a different tag, so the reply does not resolve it.
#[test]
fn anon_req_non_contact_reply() {
    let server_id = ident(9, Role::Repeater);
    let cfg = Config {
        owner_info: b"owner@example".to_vec(),
        ..Config::default()
    };
    let (mut server, mut sst) = MeshCoreProto::new(server_id.clone(), cfg);
    server.set_unix_time(6000);
    let (mut client, mut cst) = client_with_peer(&server_id, None);

    let to = server_id.public_key();
    client
        .build(Command::RequestRegions { to }, &mut cst, 0, &mut Vec::new())
        .unwrap();
    let (out, req) = send_anon_req(&mut client, &mut cst, to, &[ANON_REQ_TYPE_OWNER, 0]);
    let Some(Event::Sent {
        crc: Some(sent_tag), ..
    }) = deliver(&out)
    else {
        panic!("expected Sent with a tag, got {:?}", delivered(&out));
    };

    let mut sout = Vec::new();
    server.ingest_first(req, None, &mut sst, 0, &mut sout);
    let reply = Frame::parse(&reply_bytes(&sout)).unwrap();
    assert!(cst.contact(&to).is_none(), "precondition: the peer is not a contact");
    // The pending query holds the peer's key, so a node with stored contacts reads none of them for the reply
    client.set_cold_contacts(true);

    let mut cout = Vec::new();
    client.ingest_first(reply, None, &mut cst, 0, &mut cout);
    let Some(Event::BinaryResponse { from, tag, data, .. }) = deliver(&cout) else {
        panic!("expected BinaryResponse, got {:?}", delivered(&cout));
    };
    assert_eq!(*from, to);
    assert_eq!(tag.to_le_bytes(), *sent_tag);
    let mut body = 6000u32.to_le_bytes().to_vec();
    body.extend_from_slice(&server_id.name);
    body.extend_from_slice(b"\nowner@example");
    assert!(data.starts_with(&body), "the clock and owner text follow the tag");
    assert_eq!(cst.pending_queries.len(), 1, "the regions query is pending");
}

// A login-server password config
fn login_cfg(guest: Option<&[u8]>, admin: Option<&[u8]>) -> Config {
    Config {
        login: LoginConfig {
            guest_password: guest.map(|p| p.to_vec()),
            admin_password: admin.map(|p| p.to_vec()),
            ..LoginConfig::default()
        },
        ..Config::default()
    }
}

// Frame an ANON_REQ login from `client` to `server`: inner = timestamp(4 LE) || password || NUL,
// sealed with ECDH(client, server) like a real client builds it.
fn login_request(
    client: &Identity,
    server: &Identity,
    password: &[u8],
    ts: u32,
    route: RouteType,
    path: Path,
) -> Frame {
    let secret = crate::crypto::shared_secret(&client.scalar(), &server.public_key()).unwrap();
    let mut inner = ts.to_le_bytes().to_vec();
    inner.extend_from_slice(password);
    inner.push(0x00); // password is a C string
    let payload = anon::build(&server.public_key(), &client.public_key(), &secret, &inner).unwrap();
    Frame {
        route,
        payload_type: PayloadType::AnonReq as u8,
        version: 0,
        transport_codes: None,
        path,
        payload,
    }
}

// Frame a room-server ANON_REQ login: inner = timestamp(4) || sync_since(4) || password
fn room_login_request(client: &Identity, server: &Identity, password: &[u8], ts: u32, sync_since: u32) -> Frame {
    let secret = crate::crypto::shared_secret(&client.scalar(), &server.public_key()).unwrap();
    let inner = login::build_request(ts, Some(sync_since), password);
    let payload = anon::build(&server.public_key(), &client.public_key(), &secret, &inner).unwrap();
    Frame {
        route: RouteType::Direct,
        payload_type: PayloadType::AnonReq as u8,
        version: 0,
        transport_codes: None,
        path: Path::empty(1).unwrap(),
        payload,
    }
}

// Drive the room's push schedule until it emits a frame.
// The poll visits one member per round, and a post must settle first, so several rounds may pass before one goes out.
fn tick_until_push(room: &mut MeshCoreProto, st: &mut State, start: Instant) -> Vec<Action<Event>> {
    let mut now = start;
    for _ in 0..8 {
        let mut out = Vec::new();
        room.tick(st, now, &mut out);
        if out.iter().any(|a| matches!(a, Action::Reply(_))) {
            return out;
        }
        now = now.saturating_add(state::SYNC_PUSH_INTERVAL_MS);
    }
    panic!("the room pushed nothing");
}

// Frame a DIRECT plain TXT_MSG DM, as a room client posting to the room builds it
fn text_dm(from: &Identity, to: &Identity, timestamp: u32, attempt: u8, text: &[u8]) -> Frame {
    let secret = crate::crypto::shared_secret(&from.scalar(), &to.public_key()).unwrap();
    let inner = txt::build(timestamp, txt::TxtType::Plain, attempt, text);
    let mut payload = vec![to.public_key()[0], from.public_key()[0]];
    payload.extend_from_slice(&dm::encrypt_then_mac(&secret, &inner).unwrap());
    Frame {
        route: RouteType::Direct,
        payload_type: PayloadType::TxtMsg as u8,
        version: 0,
        transport_codes: None,
        path: Path::empty(1).unwrap(),
        payload,
    }
}

// Frame a DIRECT SIGNED_PLAIN DM, as a room redistributing a post builds it: the inner holds
// the post timestamp and the author's pubkey prefix ahead of the text.
fn signed_push(from: &Identity, to: &Identity, post_ts: u32, attempt: u8, text: &[u8]) -> Frame {
    let secret = crate::crypto::shared_secret(&from.scalar(), &to.public_key()).unwrap();
    let mut inner = post_ts.to_le_bytes().to_vec();
    inner.push(((txt::TxtType::SignedPlain as u8) << 2) | (attempt & 3));
    inner.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
    inner.extend_from_slice(text);
    let mut payload = vec![to.public_key()[0], from.public_key()[0]];
    payload.extend_from_slice(&dm::encrypt_then_mac(&secret, &inner).unwrap());
    Frame {
        route: RouteType::Direct,
        payload_type: PayloadType::TxtMsg as u8,
        version: 0,
        transport_codes: None,
        path: Path::empty(1).unwrap(),
        payload,
    }
}

// Frame a DIRECT KEEP_ALIVE REQ DM, as a stock room client builds it: inner = timestamp(4) || 0x02 || sync_since(4).
// Returns the frame and the 9-byte inner the ACK CRC covers.
fn keep_alive_req(from: &Identity, to: &Identity, ts: u32, sync_since: u32) -> (Frame, Vec<u8>) {
    let secret = crate::crypto::shared_secret(&from.scalar(), &to.public_key()).unwrap();
    let mut inner = ts.to_le_bytes().to_vec();
    inner.push(0x02);
    inner.extend_from_slice(&sync_since.to_le_bytes());
    let mut payload = vec![to.public_key()[0], from.public_key()[0]];
    payload.extend_from_slice(&dm::encrypt_then_mac(&secret, &inner).unwrap());
    let frame = Frame {
        route: RouteType::Direct,
        payload_type: PayloadType::Req as u8,
        version: 0,
        transport_codes: None,
        path: Path::empty(1).unwrap(),
        payload,
    };
    (frame, inner)
}

// Decrypt a login reply frame (PATH or RESPONSE) sealed to the client, returning the padded inner
fn open_login_reply(client: &Identity, server: &Identity, frame: &Frame) -> Vec<u8> {
    let secret = crate::crypto::shared_secret(&client.scalar(), &server.public_key()).unwrap();
    // [dest_hash(1)][src_hash(1)][mac(2)||ciphertext]
    dm::mac_then_decrypt(&secret, &frame.payload[2..]).unwrap()
}

// A login reply is sealed to the client (dest=client, src=server) and floods back when no route is cached.
// A FLOOD login gets a PATH return whose body reflects the request path (path_len first) ahead of [RESPONSE || 13-byte
// reply], and a DIRECT one a bare RESPONSE.
// The password selects the permissions.
#[test]
fn reply_path_and_grant() {
    let client = ident(1, Role::Chat);
    let server_id = ident(2, Role::Repeater);
    let (mut server, mut st) = MeshCoreProto::new(server_id.clone(), login_cfg(Some(b"guest"), Some(b"admin123")));
    server.set_unix_time(5000);

    // (login ts: strictly increasing past the replay gate, route, password, request path, the
    // decrypted bytes ahead of the reply, reply payload type, admin, granted permissions).
    type Case = (u32, RouteType, &'static [u8], Path, Vec<u8>, PayloadType, bool, u8);
    let cases: [Case; 3] = [
        // An empty return path encodes path_len 0, then the piggybacked RESPONSE
        (
            5000,
            RouteType::Flood,
            b"guest",
            Path::empty(1).unwrap(),
            vec![0, PayloadType::Response as u8],
            PayloadType::Path,
            false,
            login::PERM_GUEST,
        ),
        // 2 hops, 1-byte hashes
        (
            5001,
            RouteType::Flood,
            b"guest",
            Path::new(1, vec![0xAA, 0xBB]).unwrap(),
            vec![
                header::encode_path_len(2, 1).unwrap(),
                0xAA,
                0xBB,
                PayloadType::Response as u8,
            ],
            PayloadType::Path,
            false,
            login::PERM_GUEST,
        ),
        // A DIRECT login needs no path back, so the reply starts at offset 0
        (
            5002,
            RouteType::Direct,
            b"admin123",
            Path::empty(1).unwrap(),
            vec![],
            PayloadType::Response,
            true,
            login::PERM_ADMIN,
        ),
    ];
    for (ts, route, password, path, prefix, want_kind, admin, perms) in cases {
        let req = login_request(&client, &server_id, password, ts, route, path);
        let mut out = Vec::new();
        server.ingest_first(req, None, &mut st, 0, &mut out);

        let reply = Frame::parse(&reply_bytes(&out)).unwrap();
        assert_eq!(reply.payload_kind(), Some(want_kind), "login at {ts}");
        assert!(reply.route.is_flood(), "no cached out_path for reply");
        assert_eq!(reply.payload[0], client.public_key()[0], "dest hash = client");
        assert_eq!(reply.payload[1], server_id.public_key()[0], "src hash = server");

        let inner = open_login_reply(&client, &server_id, &reply);
        assert_eq!(&inner[..prefix.len()], &prefix[..], "request path reflected");
        let lr = &inner[prefix.len()..prefix.len() + login::REPLY_LEN];
        assert_eq!(&lr[0..4], &5000u32.to_le_bytes(), "reply timestamp is our wall clock");
        assert_eq!(lr[4], login::RESP_SERVER_LOGIN_OK);
        assert_eq!(lr[5], 0, "legacy keep-alive");
        assert_eq!(lr[6], u8::from(admin));
        assert_eq!(lr[7], perms);
        assert_eq!(lr[12], login::FIRMWARE_VER_LEVEL);

        assert!(matches!(
            deliver(&out),
            Some(Event::Login { from, is_admin }) if *from == client.public_key() && *is_admin == admin
        ));
        assert_eq!(st.session_perms(&client.public_key()), Some(perms));
    }

    // A login with the admin password on a sensor stores the client in the ACL with both alert bits, and a stored
    // client keeps the bits it has.
    // A case is its name, the server's role, the ACL entry before the login, the password, the permissions in the reply
    // and the ACL entry after it.
    const SUBSCRIBED: u8 = login::PERM_ADMIN | login::PERM_ALERTS_LOW | login::PERM_ALERTS_HIGH;
    const LOW_ONLY: u8 = login::PERM_ADMIN | login::PERM_ALERTS_LOW;
    type AclCase = (&'static str, Role, Option<u8>, &'static [u8], u8, Option<u8>);
    let cases: [AclCase; 4] = [
        (
            "a new admin on a sensor",
            Role::Sensor,
            None,
            b"admin123",
            SUBSCRIBED,
            Some(SUBSCRIBED),
        ),
        (
            "a stored admin with a cleared bit",
            Role::Sensor,
            Some(LOW_ONLY),
            b"admin123",
            LOW_ONLY,
            Some(LOW_ONLY),
        ),
        (
            "a guest on a sensor",
            Role::Sensor,
            None,
            b"guest",
            login::PERM_GUEST,
            None,
        ),
        (
            "an admin on a repeater",
            Role::Repeater,
            None,
            b"admin123",
            login::PERM_ADMIN,
            None,
        ),
    ];
    for (label, role, stored, password, replied, acl) in cases {
        let server_id = ident(2, role);
        let (mut server, mut st) = MeshCoreProto::new(server_id.clone(), login_cfg(Some(b"guest"), Some(b"admin123")));
        server.set_unix_time(5000);
        if let Some(perms) = stored {
            st.set_acl(client.public_key(), perms);
        }
        let path = Path::empty(1).unwrap();
        let req = login_request(&client, &server_id, password, 5000, RouteType::Direct, path);
        let mut out = Vec::new();
        server.ingest_first(req, None, &mut st, 0, &mut out);

        let reply = Frame::parse(&reply_bytes(&out)).unwrap();
        assert_eq!(open_login_reply(&client, &server_id, &reply)[7], replied, "{label}");
        assert_eq!(st.acl_perms(&client.public_key()), acl, "{label}");
    }
}

// A repeater replies to a flooded login with a flooded PATH return and clears the client's cached `out_path`.
// It replies to a DIRECT login with a RESPONSE, sent DIRECT over the cached `out_path` or flooded when none is cached.
// A client that is not a contact is replied to the same way, with the `out_path` cached on its session.
#[test]
fn login_reply_route() {
    let client_id = ident(1, Role::Chat);
    let server_id = ident(2, Role::Repeater);
    let (mut server, mut st) = resident_node(server_id.clone(), login_cfg(Some(b"guest"), None));
    server.set_unix_time(5000);
    let (mut client, mut cst) = resident_node(client_id.clone(), Config::default());
    client.set_unix_time(5000);
    learn_each_other(&mut client, &mut cst, &mut server, &mut st);

    let stored = || Some(Path::new(1, vec![0x11, 0x22]).unwrap());
    // Case tuple: label, login route, whether the client is a contact of the server, `out_path` before login, reply
    // payload type, whether the reply is flooded, reply outer path, and `out_path` after login.
    type Case = (
        &'static str,
        RouteType,
        bool,
        Option<Path>,
        PayloadType,
        bool,
        &'static [u8],
        Option<Path>,
    );
    const PATH: PayloadType = PayloadType::Path;
    const RESPONSE: PayloadType = PayloadType::Response;
    let hops: &[u8] = &[0x11, 0x22];
    // The cases without a contact use the session of the cases before them, so they are last
    #[rustfmt::skip]
    let cases: [Case; 6] = [
        ("flooded", RouteType::Flood, true, stored(), PATH, true, &[], None),
        ("DIRECT with an out_path", RouteType::Direct, true, stored(), RESPONSE, false, hops, stored()),
        ("DIRECT without an out_path", RouteType::Direct, true, None, RESPONSE, true, &[], None),
        ("no contact, DIRECT with an out_path", RouteType::Direct, false, stored(), RESPONSE, false, hops, stored()),
        ("no contact, flooded", RouteType::Flood, false, stored(), PATH, true, &[], None),
        ("no contact, DIRECT without an out_path", RouteType::Direct, false, None, RESPONSE, true, &[], None),
    ];
    for (ts, (label, route, contact, before, want_kind, want_flood, want_path, after)) in (5000..).zip(cases) {
        let key = client_id.public_key();
        if contact {
            st.contacts.iter_mut().find(|c| c.public_key == key).unwrap().out_path = before;
        } else {
            st.contacts.clear();
            st.sessions.iter_mut().find(|s| s.client == key).unwrap().out_path = before;
        }
        let req = login_request(&client_id, &server_id, b"guest", ts, route, Path::empty(1).unwrap());
        let mut out = Vec::new();
        server.ingest_first(req, None, &mut st, 0, &mut out);

        let reply = Frame::parse(&reply_bytes(&out)).unwrap();
        assert_eq!(reply.payload_kind(), Some(want_kind), "{label}");
        assert_eq!(reply.route.is_flood(), want_flood, "{label}");
        assert_eq!(reply.route.is_direct(), !want_flood, "{label}");
        assert_eq!(reply.path.hops(), want_path, "{label}");
        assert_eq!(st.out_path(&key), after.as_ref(), "{label}");
    }
}

// A server floods its replies under the served region of a flooded request, and unscoped to an unscoped request.
// A denied or unknown region falls back to `origin_scope`, which a chat node uses for every reply.
#[test]
fn flooded_reply_scope() {
    let [served, denied, own, unknown] = ["#served", "#denied", "#own", "#unknown"].map(transport::region_key);
    let region = |name: &[u8], key, deny_flood| transport::Region {
        name: name.to_vec(),
        key,
        deny_flood,
    };
    let client = ident(1, Role::Chat);
    // Case tuple: label, server role, request scope, reply scope
    let cases = [
        ("unscoped", Role::Repeater, None, None),
        ("served region", Role::Repeater, Some(served), Some(served)),
        ("denied region", Role::Repeater, Some(denied), Some(own)),
        ("unknown region", Role::Repeater, Some(unknown), Some(own)),
        ("room", Role::Room, Some(served), Some(served)),
        ("chat node", Role::Chat, None, Some(own)),
    ];
    for (label, role, asked, want) in cases {
        let server_id = ident(2, role);
        let cfg = Config {
            origin_scope: Some(own),
            regions: vec![region(b"served", served, false), region(b"denied", denied, true)],
            ..login_cfg(None, Some(b"admin123"))
        };
        let (mut server, mut st) = resident_node(server_id.clone(), cfg);
        server.set_unix_time(5000);

        // An admin login, an admin CLI command and a keep-alive request
        let login = if role == Role::Room {
            room_login_request(&client, &server_id, b"admin123", 5000, 0)
        } else {
            let path = Path::empty(1).unwrap();
            login_request(&client, &server_id, b"admin123", 5000, RouteType::Flood, path)
        };
        let secret = crate::crypto::shared_secret(&client.scalar(), &server_id.public_key()).unwrap();
        let mut payload = vec![server_id.public_key()[0], client.public_key()[0]];
        let inner = txt::build(5001, txt::TxtType::CliData, 0, b"get name");
        payload.extend_from_slice(&dm::encrypt_then_mac(&secret, &inner).unwrap());
        let command = Frame::originate(RouteType::Flood, PayloadType::TxtMsg, Path::empty(1).unwrap(), payload);

        let (keep_alive, _) = keep_alive_req(&client, &server_id, 5002, 0);

        let mut out = Vec::new();
        for mut request in [login, command, keep_alive] {
            request.route = RouteType::Flood;
            if let Some(key) = asked {
                let code = transport::calc_transport_code(&key, request.payload_type, &request.payload);
                request.route = RouteType::TransportFlood;
                request.transport_codes = Some([code, 0]);
            }
            server.ingest_first(request, None, &mut st, 0, &mut out);
        }
        let replies: Vec<Frame> = out
            .iter()
            .filter_map(|a| match a {
                Action::Reply(f) => Some(Frame::parse(&f.bytes).unwrap()),
                _ => None,
            })
            .collect();
        let kinds: Vec<_> = replies.iter().map(Frame::payload_kind).collect();
        assert_eq!(
            kinds,
            [
                PayloadType::Path,
                PayloadType::Path,
                PayloadType::TxtMsg,
                PayloadType::Path
            ]
            .map(Some),
            "{label}: the login reply, the PATH return and the reply of the command, then the keep-alive reply"
        );
        for reply in replies {
            assert!(reply.route.is_flood(), "{label}");
            let code = want.map(|key| transport::calc_transport_code(&key, reply.payload_type, &reply.payload));
            assert_eq!(reply.transport_codes.map(|codes| codes[0]), code, "{label}");
        }
    }
}

// A login that cannot authenticate produces no response: no reply, no Login event, no session.
// A malformed or tampered request is rejected at decryption, and a wrong password at the check.
// allow_read_only opens a room, so on any other role it never turns a wrong password into a
// read-only grant.
#[test]
fn failed_login_silent() {
    let server_id = ident(7, Role::Chat); // Chat: no forwarding
    let mut cfg = login_cfg(Some(b"guest"), Some(b"admin123"));
    cfg.login.allow_read_only = true;
    let (mut server, mut st) = MeshCoreProto::new(server_id.clone(), cfg);
    let client5 = ident(5, Role::Chat);
    let client8 = ident(8, Role::Chat);
    let client11 = ident(11, Role::Chat);
    let request = |client: &Identity, password: &[u8]| {
        login_request(
            client,
            &server_id,
            password,
            100,
            RouteType::Flood,
            Path::empty(1).unwrap(),
        )
    };

    let short = Frame {
        route: RouteType::Flood,
        payload_type: PayloadType::AnonReq as u8,
        version: 0,
        transport_codes: None,
        path: Path::empty(1).unwrap(),
        payload: vec![0u8; 10], // far too short for dest_hash + pubkey + sealed block
    };
    let mut wrong_dest = request(&client8, b"guest");
    wrong_dest.payload[0] = server_id.public_key()[0].wrapping_add(1); // not addressed to us
    // Flip one MAC bit (the 2-byte MAC is located after the dest hash and sender pubkey)
    let mut tampered = request(&client11, b"guest");
    tampered.payload[33] ^= 0x01;
    // Replace the sender pubkey with a small-order point: ECDH rejects it before the MAC check
    let mut low_order = request(&client11, b"guest");
    low_order.payload[1..33].fill(0);

    let cases = [
        ("wrong password", request(&client5, b"nope")),
        ("too-short frame", short),
        ("wrong dest hash", wrong_dest),
        ("tampered MAC", tampered),
        ("low-order sender key", low_order),
    ];
    for (label, req) in cases {
        let mut out = Vec::new();
        server.ingest_first(req, None, &mut st, 0, &mut out);
        assert!(!out.iter().any(|a| matches!(a, Action::Reply(_))), "{label}: no reply");
    }
    assert!(
        st.session_perms(&client5.public_key()).is_none(),
        "no session for a failed login"
    );
    assert_eq!(
        st.session_perms(&client11.public_key()),
        None,
        "no session was recorded"
    );
}

// With no password configured we are not a login server: an ANON_REQ surfaces verbatim as an
// AnonReq event, no reply. allow_read_only opens a room, so a repeater with it set is not a login
// server either.
#[test]
fn no_password_anon_req() {
    let client = ident(9, Role::Chat);
    let server_id = ident(10, Role::Repeater);
    let mut cfg = Config::default();
    cfg.login.allow_read_only = true;
    let (mut server, mut st) = MeshCoreProto::new(server_id.clone(), cfg);

    let req = login_request(
        &client,
        &server_id,
        b"guest",
        100,
        RouteType::Flood,
        Path::empty(1).unwrap(),
    );
    let mut out = Vec::new();
    server.ingest_first(req, None, &mut st, 0, &mut out);

    assert!(matches!(
        deliver(&out),
        Some(Event::AnonReq { from, .. }) if *from == client.public_key()
    ));
    assert!(!out.iter().any(|a| matches!(a, Action::Reply(_))));
    // A repeater has no app to pass the request to, so it emits a rejection event for the log
    assert!(out.iter().any(|a| matches!(
        a,
        Action::Deliver(Event::LoginRejected { from, reason: login::Rejection::NotServing })
            if *from == client.public_key()
    )));
}

// A room server syncs posts between members: a plain post is retained under the room's clock, not stored twice on a
// retransmit, and pushed to every logged-in member but the author.
// The cursor waits for the ACK.
#[test]
fn room_push_skips_author() {
    let room_id = ident(2, Role::Room);
    let (mut room, mut st) = MeshCoreProto::new(room_id.clone(), login_cfg(Some(b"roompw"), None));
    room.set_unix_time(5000);

    let alice = ident(3, Role::Chat);
    let bob = ident(4, Role::Chat);

    // The room learns both members from their adverts, so it can decrypt their DMs and reply
    for who in [&alice, &bob] {
        let (mut p, mut s) = MeshCoreProto::new(who.clone(), Config::default());
        let mut adv = Vec::new();
        p.build(Command::Advertise, &mut s, 1, &mut adv).unwrap();
        room.ingest_first(
            Frame::parse(&reply_bytes(&adv)).unwrap(),
            None,
            &mut st,
            1,
            &mut Vec::new(),
        );
    }
    // Both log in with the room password.
    // Bob resumes from cursor 0, while Alice's cursor 3 has a low byte an ANON_REQ info sub-type shares, so it reaches
    // the login only through the room dispatch clause.
    for (who, sync_since) in [(&alice, 3), (&bob, 0)] {
        let req = room_login_request(who, &room_id, b"roompw", 5000, sync_since);
        room.ingest_first(req, None, &mut st, 10, &mut Vec::new());
    }
    assert_eq!(st.sessions.len(), 2, "both members logged in");

    // Alice posts, and the room retains it stamped with its own clock rather than the sender clock
    let post = text_dm(&alice, &room_id, 6000, 0, b"hello room");
    room.ingest_first(post, None, &mut st, 20, &mut Vec::new());
    assert_eq!(st.posts.len(), 1);
    assert_eq!(st.posts[0].author, alice.public_key());
    assert_eq!(st.posts[0].text, b"hello room");
    assert_eq!(st.posts[0].timestamp, 5000, "stamped with the room's clock");

    // A retransmit of the same post (a fresh attempt, so a distinct packet) is not stored twice
    let retry = text_dm(&alice, &room_id, 6000, 1, b"hello room");
    room.ingest_first(retry, None, &mut st, 25, &mut Vec::new());
    assert_eq!(st.posts.len(), 1, "a retransmitted post is not stored twice");

    // A post must settle before it is pushed, and the poll visits one member per round: exactly one
    // frame goes out, to bob only (never back to the author).
    room.set_unix_time(5000 + state::POST_SYNC_DELAY_SECS);
    let pushed = tick_until_push(&mut room, &mut st, 20 + state::PUSH_NOTIFY_DELAY_MS);
    let frames: Vec<Frame> = pushed
        .iter()
        .filter_map(|a| match a {
            Action::Reply(f) => Some(Frame::parse(&f.bytes).unwrap()),
            _ => None,
        })
        .collect();
    assert_eq!(frames.len(), 1, "pushed to bob, never back to its author");

    // A SIGNED_PLAIN text DM with the room's post timestamp, alice's 4-byte prefix, and the text
    assert_eq!(frames[0].payload_kind(), Some(PayloadType::TxtMsg));
    let secret = crate::crypto::shared_secret(&bob.scalar(), &room_id.public_key()).unwrap();
    let inner = dm::mac_then_decrypt(&secret, &frames[0].payload[2..]).unwrap();
    let msg = txt::parse(&inner).unwrap();
    assert_eq!(msg.txt_type, txt::TxtType::SignedPlain);
    assert_eq!(msg.timestamp, 5000, "the room's post timestamp");
    assert_eq!(&msg.sender_prefix.unwrap()[..], &alice.public_key()[..4]);
    assert_eq!(msg.text, b"hello room");

    fn session<'a>(st: &'a State, who: &Identity) -> &'a state::Session {
        st.sessions.iter().find(|s| s.client == who.public_key()).unwrap()
    }
    assert!(
        matches!(session(&st, &bob).push, state::RoomPush::InFlight { .. }),
        "push in flight"
    );
    assert_eq!(session(&st, &bob).sync_since, 0, "cursor waits for the ACK");
    assert_eq!(
        session(&st, &alice).push,
        state::RoomPush::default(),
        "the author is pushed nothing"
    );
}

// A login's timestamp must strictly increase: a replay is silent, a strictly newer one
// authenticates.
// A rejected login must not advance the login-blob counter, so the next accepted
// login gets the next blob.
#[test]
fn rejected_keeps_blob_counter() {
    let client = ident(21, Role::Chat);
    let server_id = ident(22, Role::Repeater);
    let (mut server, mut st) = MeshCoreProto::new(server_id.clone(), login_cfg(Some(b"guest"), None));
    server.set_unix_time(100); // ts 100/101 are fresh

    let login = |server: &mut MeshCoreProto, st: &mut State, ts: u32| {
        let req = login_request(
            &client,
            &server_id,
            b"guest",
            ts,
            RouteType::Direct,
            Path::empty(1).unwrap(),
        );
        let mut out = Vec::new();
        server.ingest_first(req, None, st, 0, &mut out);
        out
    };
    // The 4-byte uniqueness blob is located at reply bytes [8..12] of a DIRECT login's RESPONSE reply
    let blob_of = |out: &[Action<Event>]| -> u32 {
        let reply = Frame::parse(&reply_bytes(out)).unwrap();
        let inner = open_login_reply(&client, &server_id, &reply);
        u32::from_le_bytes(inner[8..12].try_into().unwrap())
    };

    let first = blob_of(&login(&mut server, &mut st, 100));

    // A replayed timestamp is rejected (no reply) and must leave the blob counter untouched
    assert!(
        !login(&mut server, &mut st, 100)
            .iter()
            .any(|a| matches!(a, Action::Reply(_))),
        "a replayed login produces no reply"
    );

    // The next accepted login gets exactly the next blob, so the replay consumed none
    let second = blob_of(&login(&mut server, &mut st, 101));
    assert_eq!(
        second,
        first.wrapping_add(1),
        "the rejected login must not have advanced the blob counter"
    );
}

// Replay across reboot or eviction: with the per-client timestamp gone (fresh server, empty session
// table) a captured admin login is rejected, whether stale against our clock or against a clockless
// server, so the replay never re-grants admin. A login stamped at the server clock authenticates.
#[test]
fn stale_rejected_no_session() {
    let client = ident(15, Role::Chat);
    let server_id = ident(16, Role::Repeater);

    let cases = [
        (
            "a stale stamp against a running clock",
            Some(100_000u32),
            100_000u32,
            login::Rejection::StaleTimestamp,
        ),
        (
            "any stamp against a clockless server",
            None,
            100,
            login::Rejection::NoClock,
        ),
    ];

    for (label, clock, fresh_ts, why) in cases {
        let (mut server, mut st) = MeshCoreProto::new(server_id.clone(), login_cfg(None, Some(b"admin123")));
        if let Some(now) = clock {
            server.set_unix_time(now);
        }

        // No session exists for `client`, as just after a reboot, so replay an old captured login
        let replay = login_request(
            &client,
            &server_id,
            b"admin123",
            100,
            RouteType::Direct,
            Path::empty(1).unwrap(),
        );
        let mut out = Vec::new();
        server.ingest_first(replay, None, &mut st, 0, &mut out);
        // Silent on the air, with only the rejection and its reason announced for the log
        assert!(
            !out.iter().any(|a| matches!(a, Action::Reply(_))),
            "{label}: the replay produces no reply"
        );
        assert_eq!(
            delivered(&out),
            [&Event::LoginRejected {
                from: client.public_key(),
                reason: why,
            }],
            "{label}: only the rejection and its reason are announced"
        );
        assert!(
            st.session_perms(&client.public_key()).is_none(),
            "{label}: the replay does not grant admin"
        );

        // A login stamped at the server's own clock authenticates
        server.set_unix_time(fresh_ts);
        let fresh = login_request(
            &client,
            &server_id,
            b"admin123",
            fresh_ts,
            RouteType::Direct,
            Path::empty(1).unwrap(),
        );
        let mut out = Vec::new();
        server.ingest_first(fresh, None, &mut st, 0, &mut out);
        assert_eq!(
            st.session_perms(&client.public_key()),
            Some(login::PERM_ADMIN),
            "{label}: a fresh login is accepted"
        );
    }
}

// A repeater login and the admin request after it, on a node whose table is full of favourites and whose other contacts
// are in flash.
// New adverts between each request and its reply evict favourites and leave the repeater resident, so the replies
// decrypt without a flash read.
// A repeater demoted regardless is loaded back from among stored contacts with the same hash byte.
#[test]
fn login_reply_full_table() {
    for demoted in [false, true] {
        let server_id = ident(22, Role::Repeater);
        let to = server_id.public_key();
        let (mut client, mut cst) = resident_node(ident(21, Role::Chat), Config::default());
        let (mut server, mut sst) = resident_node(server_id, login_cfg(None, Some(b"admin123")));
        client.set_unix_time(5000);
        server.set_unix_time(5000);
        learn_each_other(&mut server, &mut sst, &mut client, &mut cst);
        client.set_cold_contacts(true);
        // Up for months, so a restored record ranks by its real age, below every resident
        let now = 10_000_000_000;
        for i in 1..cst.contact_cap() {
            let mut key = [0xEE; 32];
            key[1] = i as u8;
            let stored = cst.upsert_contact_record(
                key,
                Role::Chat,
                1,
                b"favourite",
                None,
                None,
                0,
                0,
                now,
                None,
                WhenFull::Reject,
            );
            assert!(matches!(stored, ContactPush::Stored { evicted: None }));
        }

        let requests = [
            Command::SendLogin {
                to,
                password: b"admin123".to_vec(),
                token: Some(7),
            },
            Command::SendBinaryReq {
                to,
                req_type: REQ_TYPE_GET_ACCESS_LIST,
                data: vec![0, 0],
                token: Some(8),
            },
        ];
        for (n, cmd) in requests.into_iter().enumerate() {
            let is_login = n == 0;
            client.set_unix_time(5001 + n as u32);
            let mut out = Vec::new();
            client.build(cmd, &mut cst, now, &mut out).unwrap();
            let mut sout = Vec::new();
            let req = Frame::parse(&reply_bytes(&out)).unwrap();
            server.ingest_first(req, None, &mut sst, now, &mut sout);
            let reply = Frame::parse(&reply_bytes(&sout)).unwrap();
            assert!(
                sst.contacts.is_empty(),
                "the repeater serves a client whose advert it never heard"
            );

            for seed in 0..3 {
                let (mut other, mut ost) =
                    resident_node(ident(100 + 10 * n as u8 + seed, Role::Chat), Config::default());
                other.set_unix_time(5000);
                learn_each_other(&mut other, &mut ost, &mut client, &mut cst);
            }
            assert!(
                cst.contact(&to).is_some(),
                "request {n}: adverts leave the repeater resident"
            );

            let mut cout = Vec::new();
            if demoted {
                let mut stored = ContactSnapshot::from(cst.contact(&to).unwrap());
                stored.last_active = core::num::NonZeroU32::new(1);
                cst.contacts.retain(|c| c.public_key != to);
                client.ingest_first(reply, None, &mut cst, now, &mut cout);
                let Some(Event::ContactFault(fault)) = deliver(&cout) else {
                    panic!("request {n}: expected ContactFault, got {:?}", delivered(&cout));
                };
                let fault = fault.clone();
                let mut records = vec![stored];
                for seed in 0..5 {
                    let mut other = records[0].clone();
                    other.public_key = ident(200 + seed, Role::Chat).public_key();
                    other.public_key[0] = to[0];
                    records.push(other);
                }
                cout.clear();
                let cmd = Command::ResumeContact { fault, records };
                client.build(cmd, &mut cst, now, &mut cout).unwrap();
            } else {
                client.ingest_first(reply, None, &mut cst, now, &mut cout);
            }
            let events = delivered(&cout);
            assert!(
                events.iter().any(|e| match e {
                    Event::LoginResult {
                        success,
                        is_admin,
                        token,
                        ..
                    } => is_login && *success && *is_admin && *token == Some(7),
                    Event::BinaryResponse { token, .. } => !is_login && *token == Some(8),
                    _ => false,
                }),
                "request {n}, demoted {demoted}: got {events:?}"
            );
        }
    }
}

// A SendLogin is an ANON_REQ reported without a CRC, flooded without a cached path and DIRECT with
// one.
// The server replies to a flood with a PATH return containing the login reply as its RESPONSE extra, and to a DIRECT
// one with a bare RESPONSE.
// In both cases the reply is matched to the pending login and a LoginResult with the request token is emitted.
#[test]
fn send_login_result_routes() {
    // (cached return path, password, flooded, reply payload type, admin, granted permissions)
    type Case = (bool, &'static [u8], bool, PayloadType, bool, u8);
    let cases: [Case; 2] = [
        (false, b"admin123", true, PayloadType::Path, true, login::PERM_ADMIN),
        (true, b"guest", false, PayloadType::Response, false, login::PERM_GUEST),
    ];
    for (cached, password, flooded, want_kind, want_admin, want_perms) in cases {
        let client_id = ident(21, Role::Chat);
        let server_id = ident(22, Role::Repeater);
        let (mut client, mut cst) = MeshCoreProto::new(client_id, Config::default());
        let (mut server, mut sst) = MeshCoreProto::new(server_id.clone(), login_cfg(Some(b"guest"), Some(b"admin123")));
        client.set_unix_time(5000);
        server.set_unix_time(5000);
        learn_each_other(&mut server, &mut sst, &mut client, &mut cst);
        if cached {
            cst.set_out_path(&server_id.public_key(), Path::empty(2).unwrap(), 5000);
        }

        let mut out = Vec::new();
        client
            .build(
                Command::SendLogin {
                    to: server_id.public_key(),
                    password: password.to_vec(),
                    token: Some(7),
                },
                &mut cst,
                0,
                &mut out,
            )
            .unwrap();
        assert!(
            matches!(
                deliver(&out),
                Some(Event::Sent {
                    crc: None,
                    retransmitting: false,
                    is_flood,
                    token: Some(7),
                    ..
                }) if *is_flood == flooded
            ),
            "a login reports no CRC, cached path {cached}"
        );
        let req = Frame::parse(&reply_bytes(&out)).unwrap();
        assert_eq!(req.payload_kind(), Some(PayloadType::AnonReq));
        assert_eq!(req.route.is_flood(), flooded, "cached path {cached}");
        assert!(cst.has_pending_login(&server_id.public_key()));

        let mut sout = Vec::new();
        server.ingest_first(req, None, &mut sst, 0, &mut sout);
        let reply = Frame::parse(&reply_bytes(&sout)).unwrap();
        assert_eq!(reply.payload_kind(), Some(want_kind));

        let mut cout = Vec::new();
        client.ingest_first(reply, None, &mut cst, 0, &mut cout);
        assert_eq!(
            cout.iter().any(|a| matches!(
                a,
                Action::Deliver(Event::PathLearned { peer }) if *peer == server_id.public_key()
            )),
            flooded,
            "only the PATH return sets a route"
        );
        assert!(cout.iter().any(|a| matches!(
            a,
            Action::Deliver(Event::LoginResult {
                from,
                success: true,
                is_admin,
                perms,
                timestamp: 5000,
                keepalive_secs: 0,
                token: Some(7),
                ..
            }) if *from == server_id.public_key() && *is_admin == want_admin && *perms == want_perms
        )));
        assert!(
            !cst.has_pending_login(&server_id.public_key()),
            "the pending login is consumed by its reply"
        );
    }
}

// The reply to a second login that arrives after the reply to the first is a login result with the token of the
// second login, with and without a status request sent in between, and the status reply resolves that request.
// An empty binary reply after both login replies is not a login result.
#[test]
fn second_login_reply_is_login_result() {
    for status_pending in [false, true] {
        let client_id = ident(21, Role::Chat);
        let server_id = ident(22, Role::Repeater);
        let to = server_id.public_key();
        let client_key = client_id.public_key();
        let (mut client, mut cst) = MeshCoreProto::new(client_id, Config::default());
        let (mut server, mut sst) = MeshCoreProto::new(server_id, login_cfg(Some(b"guest"), Some(b"admin123")));
        client.set_unix_time(5000);
        server.set_unix_time(5000);
        learn_each_other(&mut server, &mut sst, &mut client, &mut cst);
        learn_each_other(&mut client, &mut cst, &mut server, &mut sst);

        // Send `cmd` from the client to the server and return the server's reply frame
        let mut exchange = |cmd: Command, client: &mut MeshCoreProto, cst: &mut State| {
            let mut out = Vec::new();
            client.build(cmd, cst, 0, &mut out).unwrap();
            let mut sout = Vec::new();
            server.ingest_first(Frame::parse(&reply_bytes(&out)).unwrap(), None, &mut sst, 0, &mut sout);
            Frame::parse(&reply_bytes(&sout)).unwrap()
        };
        let login = |password: &[u8], token| Command::SendLogin {
            to,
            password: password.to_vec(),
            token: Some(token),
        };
        let guest_reply = exchange(login(b"guest", 1), &mut client, &mut cst);
        let admin_reply = exchange(login(b"admin123", 2), &mut client, &mut cst);

        let ingest = |reply: Frame, client: &mut MeshCoreProto, cst: &mut State| {
            let mut out = Vec::new();
            client.ingest_first(reply, None, cst, 0, &mut out);
            out
        };
        let login_result = |out: &[Action<Event>]| {
            out.iter().find_map(|a| match a {
                Action::Deliver(Event::LoginResult {
                    success: true,
                    is_admin,
                    token,
                    ..
                }) => Some((*is_admin, *token)),
                _ => None,
            })
        };
        let out = ingest(guest_reply, &mut client, &mut cst);
        assert_eq!(
            login_result(&out),
            Some((false, Some(2))),
            "status pending {status_pending}"
        );

        let status_reply =
            status_pending.then(|| exchange(Command::SendStatusReq { to, token: Some(3) }, &mut client, &mut cst));
        let out = ingest(admin_reply, &mut client, &mut cst);
        assert_eq!(
            login_result(&out),
            Some((true, Some(2))),
            "status pending {status_pending}"
        );
        assert!(
            !out.iter()
                .any(|a| matches!(a, Action::Deliver(Event::StatusResponse { .. }))),
            "a login reply is not a status reply"
        );
        if let Some(status_reply) = status_reply {
            let out = ingest(status_reply, &mut client, &mut cst);
            assert!(
                out.iter()
                    .any(|a| matches!(a, Action::Deliver(Event::StatusResponse { token: Some(3), .. })))
            );
        }

        // An empty binary reply is all zero after its tag once the cipher pads it to 16 bytes
        let shared = server.shared_with(&sst, &client_key).unwrap();
        let empty = server
            .build_dm(&sst, &client_key, PayloadType::Response, &shared, &[7, 0, 0, 0], false)
            .unwrap();
        let out = ingest(
            Frame::parse(&empty.serialize().unwrap()).unwrap(),
            &mut client,
            &mut cst,
        );
        assert_eq!(login_result(&out), None, "status pending {status_pending}");
        assert!(
            out.iter()
                .any(|a| matches!(a, Action::Deliver(Event::BinaryResponse { token: None, .. }))),
            "an empty binary reply after an answered login is a binary response"
        );
    }
}

// A login to a room-server contact inserts the sync-since resume cursor between the timestamp and
// the password: 0 for a fresh contact, then the newest pushed post's timestamp, forward-only, so a
// re-pushed post is re-ACKed without replaying the room on the next login.
#[test]
fn room_login_sync_cursor() {
    let client_id = ident(25, Role::Chat);
    let room_id = ident(26, Role::Room);
    let (mut client, mut cst) = MeshCoreProto::new(client_id.clone(), Config::default());
    let (mut room, mut rst) = MeshCoreProto::new(room_id.clone(), Config::default());
    client.set_unix_time(7000);
    room.set_unix_time(7000);
    learn_each_other(&mut room, &mut rst, &mut client, &mut cst);

    let login_cursor = |client: &mut MeshCoreProto, cst: &mut State| {
        let mut out = Vec::new();
        client
            .build(
                Command::SendLogin {
                    to: room_id.public_key(),
                    password: b"pw".to_vec(),
                    token: None,
                },
                cst,
                0,
                &mut out,
            )
            .unwrap();
        let req = Frame::parse(&reply_bytes(&out)).unwrap();
        let (from, raw) = anon::open(&room_id.scalar(), &room_id.public_key(), &req.payload).unwrap();
        assert_eq!(from, client_id.public_key());
        assert!(u32::from_le_bytes(raw[0..4].try_into().unwrap()) >= 7000);
        assert!(raw[8..].starts_with(b"pw"));
        u32::from_le_bytes(raw[4..8].try_into().unwrap())
    };
    assert_eq!(login_cursor(&mut client, &mut cst), 0, "fresh contact");

    // A pushed post advances the cursor to its timestamp and is ACKed
    let mut out = Vec::new();
    client.ingest_first(
        signed_push(&room_id, &client_id, 4200, 0, b"post"),
        None,
        &mut cst,
        0,
        &mut out,
    );
    assert!(out.iter().any(|a| matches!(a, Action::Reply(_))));

    // A retry of the same post (a lost ACK, the attempt nonce varied) is re-ACKed and moves nothing
    let mut again = Vec::new();
    client.ingest_first(
        signed_push(&room_id, &client_id, 4200, 1, b"post"),
        None,
        &mut cst,
        0,
        &mut again,
    );
    assert!(again.iter().any(|a| matches!(a, Action::Reply(_))));

    assert_eq!(
        login_cursor(&mut client, &mut cst),
        4200,
        "the next login resumes from the pushed post"
    );
}

// The room cursor is kept while the contact is kept and resets with it: an app record push keeps
// it (a rename must not replay the room), while a remove and re-add starts over at 0.
#[test]
fn record_push_keeps_cursor() {
    let client_id = ident(61, Role::Chat);
    let room_id = ident(62, Role::Room);
    let (mut client, mut cst) = MeshCoreProto::new(client_id.clone(), Config::default());
    let (mut room, mut rst) = MeshCoreProto::new(room_id.clone(), Config::default());
    learn_each_other(&mut room, &mut rst, &mut client, &mut cst);
    client.ingest_first(
        signed_push(&room_id, &client_id, 4200, 0, b"post"),
        None,
        &mut cst,
        0,
        &mut Vec::new(),
    );
    let push_record = |client: &mut MeshCoreProto, cst: &mut State| {
        client
            .build(
                Command::AddUpdateContact {
                    public_key: room_id.public_key(),
                    adv_type: Role::Room.as_u8(),
                    flags: 0,
                    out_path: None,
                    name: b"renamed".to_vec(),
                    gps_lat: None,
                    gps_lon: None,
                    last_advert_ts: 0,
                    lastmod: None,
                    last_active: None,
                    token: None,
                },
                cst,
                0,
                &mut Vec::new(),
            )
            .unwrap();
    };
    let cursor = |cst: &State| {
        cst.contacts
            .iter()
            .find(|c| c.public_key == room_id.public_key())
            .unwrap()
            .sync_since
    };

    push_record(&mut client, &mut cst);
    assert_eq!(cursor(&cst), 4200, "an app edit preserves the cursor");

    client
        .build(
            Command::RemoveContact {
                public_key: room_id.public_key(),
                token: None,
            },
            &mut cst,
            0,
            &mut Vec::new(),
        )
        .unwrap();
    push_record(&mut client, &mut cst);
    assert_eq!(cursor(&cst), 0, "a re-added contact starts over");
}

// A status request reports the reflected tag in the Sent CRC slot, and the peer replies with its
// running stats block, surfaced as a StatusResponse echoing the token, not as telemetry.
// The raised error flags appear in `err_events` and in the `stats-core` errors field until `clear stats`, and the boot
// flags appear in both after it.
#[test]
fn status_reply_token() {
    let client_id = ident(28, Role::Chat);
    let server_id = ident(29, Role::Chat);
    let (mut client, mut cst) = MeshCoreProto::new(client_id, Config::default());
    let (mut server, mut sst) = MeshCoreProto::new(server_id.clone(), Config::default());
    client.set_unix_time(8000);
    server.set_unix_time(8000);
    // Both directions: the client addresses the server, and the server resolves the REQ's src hash
    learn_each_other(&mut server, &mut sst, &mut client, &mut cst);
    learn_each_other(&mut client, &mut cst, &mut server, &mut sst);

    let mut out = Vec::new();
    client
        .build(
            Command::SendStatusReq {
                to: server_id.public_key(),
                token: Some(11),
            },
            &mut cst,
            0,
            &mut out,
        )
        .unwrap();
    let tag = 8000u32.to_le_bytes();
    assert!(matches!(
        deliver(&out),
        Some(Event::Sent {
            crc: Some(c),
            retransmitting: false,
            token: Some(11),
            ..
        }) if *c == tag
    ));
    let req = Frame::parse(&reply_bytes(&out)).unwrap();
    assert_eq!(req.payload_kind(), Some(PayloadType::Req));
    assert!(cst.has_pending_status(&server_id.public_key()));

    // Drive the server's tx/dup counters through the stats hooks before it generates the reply
    server.note_tx_sent(true, 1_000, &mut sst);
    server.note_tx_sent(false, 1_000, &mut sst);
    server.note_duplicate(&req, &mut sst, &mut Vec::new());
    let raised = status::ERR_EVENT_FULL | status::ERR_EVENT_CAD_TIMEOUT | status::ERR_EVENT_STARTRX_TIMEOUT;
    server.note_err_events(raised, &mut sst);
    server.note_boot_err_events(status::ERR_EVENT_WATCHDOG_RESET, &mut sst);
    let reported = raised | status::ERR_EVENT_WATCHDOG_RESET;

    let mut sout = Vec::new();
    server.ingest_first(req, None, &mut sst, 0, &mut sout);
    let reply = Frame::parse(&reply_bytes(&sout)).unwrap();

    let mut cout = Vec::new();
    client.ingest_first(reply, None, &mut cst, 0, &mut cout);
    let data = cout
        .iter()
        .find_map(|a| match a {
            Action::Deliver(Event::StatusResponse {
                from,
                tag: 8000,
                data,
                token: Some(11),
            }) if *from == server_id.public_key() => Some(data.clone()),
            _ => None,
        })
        .expect("the claimed reply surfaces as a StatusResponse");
    // The 56-byte stats block (plus cipher pad): the server ingested the learn advert and this
    // request (both floods), sent the two noted frames, and dropped one flood duplicate.
    assert!(data.len() >= 56, "stats block: got {}", data.len());
    assert_eq!(&data[8..12], &2u32.to_le_bytes(), "n_recv");
    assert_eq!(&data[12..16], &2u32.to_le_bytes(), "n_sent");
    assert_eq!(&data[24..28], &1u32.to_le_bytes(), "sent_flood");
    assert_eq!(&data[28..32], &1u32.to_le_bytes(), "sent_direct");
    assert_eq!(&data[32..36], &2u32.to_le_bytes(), "recv_flood");
    assert_eq!(&data[36..40], &0u32.to_le_bytes(), "recv_direct");
    assert_eq!(&data[46..48], &1u16.to_le_bytes(), "flood_dups");
    assert_eq!(&data[40..42], &reported.to_le_bytes(), "err_events");
    assert_eq!(&data[0..2], &0u16.to_le_bytes(), "batt_mv: no telemetry source");
    assert!(
        !cout
            .iter()
            .any(|a| matches!(a, Action::Deliver(Event::Telemetry { .. }))),
        "a claimed status reply is not double-surfaced as telemetry"
    );
    assert!(!cst.has_pending_status(&server_id.public_key()));

    let mut cli = |line: &[u8]| {
        let mut out = Vec::new();
        server
            .build(
                Command::RunCli {
                    line: line.to_vec(),
                    token: None,
                },
                &mut sst,
                0,
                &mut out,
            )
            .unwrap();
        match deliver(&out) {
            Some(Event::CliReply { text, .. }) => alloc::string::String::from_utf8(text.clone()).unwrap(),
            other => panic!("no CLI reply: {other:?}"),
        }
    };
    let errors = alloc::format!("\"errors\":{reported},");
    assert!(
        cli(b"stats-core").contains(&errors),
        "stats-core reports the raised and boot flags"
    );
    cli(b"clear stats");
    let boot = alloc::format!("\"errors\":{},", status::ERR_EVENT_WATCHDOG_RESET);
    assert!(
        cli(b"stats-core").contains(&boot),
        "clear stats clears the raised flags and keeps the boot flags"
    );
}

// GET_ACCESS_LIST enumerates authenticated sessions and standing ACL grants (setperm) as pubkey_prefix(6) | perms(1)
// entries after the reflected timestamp.
// A deleted (zero-perm) session is skipped, a pubkey in both tables is listed once with its session perms, a nonzero
// reserved byte gets the bare ts.
#[test]
fn access_list_body() {
    use crate::proto::meshcore::state::AclEntry;
    // sessions, standing ACL, reserved query byte, expected entries
    type Case<'a> = (&'a [(u8, u8)], &'a [(u8, u8)], u8, &'a [(u8, u8)]);
    let cases: [Case; 3] = [
        // A deleted (zero-permission) session entry is skipped
        (&[(0xA1, PERM_ACL_ADMIN), (0xB2, 0)], &[], 0, &[(0xA1, PERM_ACL_ADMIN)]),
        // An unknown query form (nonzero reserved byte) gets only the timestamp
        (&[(0xA1, PERM_ACL_ADMIN), (0xB2, 0)], &[], 1, &[]),
        // The two sessions (A1, D4) in order, D4's session perms shadowing its ACL grant, then
        // the standing ACL admin (C3) that has not logged in this boot.
        (
            &[(0xA1, PERM_ACL_READ_ONLY), (0xD4, PERM_ACL_READ_ONLY)],
            &[(0xC3, PERM_ACL_ADMIN), (0xD4, PERM_ACL_ADMIN)],
            0,
            &[
                (0xA1, PERM_ACL_READ_ONLY),
                (0xD4, PERM_ACL_READ_ONLY),
                (0xC3, PERM_ACL_ADMIN),
            ],
        ),
    ];
    for (sessions, acl, query, expected) in cases {
        let mut st = State::default();
        for (i, (byte, perms)) in sessions.iter().enumerate() {
            st.sessions.push(Session {
                client: [*byte; 32],
                perms: *perms,
                last_ts: i as u32 + 1,
                last_activity: 0,
                ..Session::default()
            });
        }
        for (byte, perms) in acl {
            st.acl.push(AclEntry {
                pubkey: [*byte; 32],
                perms: *perms,
                ..AclEntry::default()
            });
        }

        let raw = [9u8, 0, 0, 0, REQ_TYPE_GET_ACCESS_LIST, query, 0];
        let body = <MeshCoreProto>::build_access_list(&raw, &st);
        assert_eq!(body.len(), 4 + 7 * expected.len(), "timestamp + 7-byte entries");
        assert_eq!(&body[0..4], &[9, 0, 0, 0]);
        for (i, (byte, perms)) in expected.iter().enumerate() {
            let entry = &body[4 + 7 * i..4 + 7 * (i + 1)];
            assert_eq!(&entry[..6], &[*byte; 6], "6-byte pubkey prefix");
            assert_eq!(entry[6], *perms);
        }

        // The client's own decode parses the body with the reflected timestamp stripped, and a
        // trailing partial entry (cipher zero-pad) is dropped rather than erroring.
        let mut padded = body[4..].to_vec();
        padded.extend_from_slice(&[0, 0, 0]);
        let want: Vec<login::AclEntry> = expected
            .iter()
            .map(|(byte, perms)| login::AclEntry {
                pubkey_prefix: [*byte; 6],
                perms: *perms,
            })
            .collect();
        assert_eq!(login::parse_access_list(&padded).unwrap(), want);
    }
}

// A GET_OWNER_INFO request produces, for any known peer, a Response DM whose decrypted body
// is [reflected_ts][firmware\nname\nowner_info], reflecting the owner info set at runtime.
#[test]
fn owner_info_reply() {
    let server_id = ident(33, Role::Repeater);
    let client_id = ident(34, Role::Chat);
    let (mut server, mut sst) = MeshCoreProto::new(server_id.clone(), Config::default());
    let from = client_id.public_key();

    server
        .build(
            Command::Configure(NodeSetting::OwnerInfo(b"Alice <a@b>".to_vec())),
            &mut sst,
            0,
            &mut Vec::new(),
        )
        .unwrap();

    let pkt = Frame {
        route: RouteType::Direct,
        payload_type: PayloadType::Req as u8,
        version: 0,
        transport_codes: None,
        path: Path::empty(1).unwrap(),
        payload: vec![],
    };
    let raw = [9u8, 0, 0, 0, REQ_TYPE_GET_OWNER_INFO, 0, 0];
    let reply = server
        .build_req_reply(&pkt, &from, &raw, &mut sst, 0)
        .expect("owner info reply");

    // Decrypt the Response DM body with the client<->server ECDH secret
    let frame = Frame::parse(&reply.bytes).unwrap();
    let secret = crate::crypto::shared_secret(&client_id.scalar(), &server_id.public_key()).unwrap();
    let inner = dm::mac_then_decrypt(&secret, &frame.payload[2..]).unwrap();
    let text = core::str::from_utf8(&inner[4..]).unwrap();
    assert!(text.contains("meshcore-rs"), "reply includes the firmware version");
    assert!(text.contains("Alice <a@b>"), "reply includes the runtime owner info");
}

// Logout is local only: it drops the pending login, so a late reply is not delivered as a
// LoginResult.
#[test]
fn logout_clears_pending() {
    let client_id = ident(30, Role::Chat);
    let server_id = ident(31, Role::Repeater);
    let (mut client, mut cst) = MeshCoreProto::new(client_id, Config::default());
    let (mut server, mut sst) = MeshCoreProto::new(server_id.clone(), login_cfg(Some(b"guest"), None));
    client.set_unix_time(9000);
    server.set_unix_time(9000);
    learn_each_other(&mut server, &mut sst, &mut client, &mut cst);

    let mut out = Vec::new();
    client
        .build(
            Command::SendLogin {
                to: server_id.public_key(),
                password: b"guest".to_vec(),
                token: Some(2),
            },
            &mut cst,
            0,
            &mut out,
        )
        .unwrap();
    let req = Frame::parse(&reply_bytes(&out)).unwrap();
    let mut sout = Vec::new();
    server.ingest_first(req, None, &mut sst, 0, &mut sout);
    let reply = Frame::parse(&reply_bytes(&sout)).unwrap();

    let mut out = Vec::new();
    client
        .build(
            Command::Logout {
                peer: server_id.public_key(),
            },
            &mut cst,
            0,
            &mut out,
        )
        .unwrap();
    assert!(out.is_empty(), "logout sends nothing and emits nothing");
    assert!(!cst.has_pending_login(&server_id.public_key()));

    let mut cout = Vec::new();
    client.ingest_first(reply, None, &mut cst, 0, &mut cout);
    assert!(
        !cout
            .iter()
            .any(|a| matches!(a, Action::Deliver(Event::LoginResult { .. }))),
        "a logged-out login's late reply is not surfaced"
    );
}

// setperm provisions a standing ACL role, and a blank-password login then re-authenticates that client without a
// password.
// The ACL alone makes us a login server, so login works with no password at all, and without the ACL entry a blank
// password is rejected.
// A guest-role setperm removes the entry again.
#[test]
fn setperm_blank_password() {
    let client = ident(1, Role::Chat);
    let admin_pw: fn() -> Config = || login_cfg(None, Some(b"admin123"));
    let no_pw: fn() -> Config = Config::default;
    let room_pw: fn() -> Config = || login_cfg(Some(b"roompw"), None);

    // (server role, config, provisioned in the ACL, granted admin)
    type Case = (&'static str, Role, fn() -> Config, bool, Option<bool>);
    let cases: &[Case] = &[
        (
            "an admin-password repeater, provisioned",
            Role::Repeater,
            admin_pw,
            true,
            Some(true),
        ),
        (
            "an admin-password repeater, a stranger",
            Role::Repeater,
            admin_pw,
            false,
            None,
        ),
        (
            "no password configured, provisioned",
            Role::Repeater,
            no_pw,
            true,
            Some(true),
        ),
        ("a closed room, a stranger", Role::Room, room_pw, false, None),
    ];

    for (label, role, cfg, provisioned, want) in cases {
        let server_id = ident(2, *role);
        let (mut server, mut st) = MeshCoreProto::new(server_id.clone(), cfg());
        server.set_unix_time(5000);
        if *provisioned {
            server
                .build(
                    Command::SetPerm {
                        pubkey: client.public_key(),
                        perms: 3,
                    },
                    &mut st,
                    0,
                    &mut Vec::new(),
                )
                .unwrap();
            assert_eq!(st.acl_perms(&client.public_key()), Some(3), "{label}");
        }

        let req = if matches!(role, Role::Room) {
            room_login_request(&client, &server_id, b"", 5000, 0)
        } else {
            login_request(
                &client,
                &server_id,
                b"",
                5000,
                RouteType::Flood,
                Path::empty(1).unwrap(),
            )
        };
        let mut out = Vec::new();
        server.ingest_first(req, None, &mut st, 0, &mut out);
        let granted = out.iter().find_map(|a| match a {
            Action::Deliver(Event::Login { is_admin, .. }) => Some(*is_admin),
            _ => None,
        });
        assert_eq!(granted, *want, "{label}");
    }

    // A guest-role (0) setperm removes the ACL entry
    let server_id = ident(2, Role::Repeater);
    let (mut server, mut st) = MeshCoreProto::new(server_id, admin_pw());
    let mut sink = Vec::new();
    let perm = |perms| Command::SetPerm {
        pubkey: client.public_key(),
        perms,
    };
    server.build(perm(3), &mut st, 0, &mut sink).unwrap();
    assert_eq!(st.acl_perms(&client.public_key()), Some(3));
    server.build(perm(0), &mut st, 0, &mut sink).unwrap();
    assert_eq!(st.acl_perms(&client.public_key()), None);

    // A live session follows setperm, and a revoked client's later guest login receives the guest role.
    // Fields: session perms, shared login, setperm, session perms afterwards, grant of a guest login afterwards.
    let cases = [
        (PERM_ACL_ADMIN, false, 0, None, (PERM_ACL_GUEST, true)),
        (
            PERM_ACL_ADMIN,
            false,
            PERM_ACL_READ_ONLY,
            Some(PERM_ACL_READ_ONLY),
            (PERM_ACL_READ_ONLY, false),
        ),
        (
            PERM_ACL_GUEST,
            true,
            PERM_ACL_ADMIN,
            Some(PERM_ACL_ADMIN),
            (PERM_ACL_ADMIN, false),
        ),
    ];
    let key = client.public_key();
    for (before, shared_login, set, after, guest_grant) in cases {
        let label = alloc::format!("{before} set to {set}");
        let mut st = State::default();
        st.sessions.push(Session {
            client: key,
            perms: before,
            shared_login,
            last_msg_ts: 77,
            ..Session::default()
        });
        server.build(perm(set), &mut st, 0, &mut sink).unwrap();
        assert_eq!(st.session_perms(&key), after, "{label}");
        assert_eq!(st.shared_login_grant(&key, PERM_ACL_GUEST), guest_grant, "{label}");
        assert!(
            st.sessions.iter().all(|s| s.last_msg_ts == 77),
            "{label}: watermark lost"
        );
    }
}

// REQ timestamps and CLI text timestamps are gated separately, so neither kind blocks the other, and a replayed REQ
// or CLI text is not served again. An admin with a login session and one with only an ACL entry are gated alike.
#[test]
fn req_and_cli_replay_gates() {
    for via_login in [false, true] {
        let label = if via_login { "session admin" } else { "ACL admin" };
        let client = ident(1, Role::Chat);
        let server_id = ident(2, Role::Repeater);
        let (mut c, mut c_st) = MeshCoreProto::new(client.clone(), Config::default());
        let (mut server, mut st) = MeshCoreProto::new(server_id.clone(), login_cfg(None, Some(b"admin123")));
        server.set_unix_time(5000);
        learn_each_other(&mut c, &mut c_st, &mut server, &mut st);
        if via_login {
            let login = login_request(
                &client,
                &server_id,
                b"admin123",
                5000,
                RouteType::Direct,
                Path::empty(1).unwrap(),
            );
            server.ingest_first(login, None, &mut st, 30, &mut Vec::new());
        } else {
            st.set_acl(client.public_key(), PERM_ACL_ADMIN);
        }
        assert_eq!(st.session_perms(&client.public_key()).is_some(), via_login, "{label}");

        let secret = crate::crypto::shared_secret(&client.scalar(), &server_id.public_key()).unwrap();
        let frame = |payload_type: PayloadType, inner: &[u8]| {
            let mut payload = vec![server_id.public_key()[0], client.public_key()[0]];
            payload.extend_from_slice(&dm::encrypt_then_mac(&secret, inner).unwrap());
            Frame {
                route: RouteType::Direct,
                payload_type: payload_type as u8,
                version: 0,
                transport_codes: None,
                path: Path::empty(1).unwrap(),
                payload,
            }
        };
        let cli = |ts: u32, text: &[u8]| frame(PayloadType::TxtMsg, &txt::build(ts, txt::TxtType::CliData, 0, text));
        let status_req = |ts: u32| {
            let mut inner = ts.to_le_bytes().to_vec();
            inner.extend_from_slice(&[REQ_TYPE_GET_STATUS, 0, 0, 0, 0]);
            frame(PayloadType::Req, &inner)
        };
        let replied = |server: &mut MeshCoreProto, st: &mut State, f: Frame| {
            let mut out = Vec::new();
            server.ingest_first(f, None, st, 40, &mut out);
            out.iter().any(|a| matches!(a, Action::Reply(_)))
        };

        replied(&mut server, &mut st, cli(5010, b"set name first"));
        assert_eq!(server.identity.name, b"first", "{label}");
        assert!(
            replied(&mut server, &mut st, status_req(5005)),
            "{label}: a REQ older than the last CLI text is answered"
        );
        assert!(replied(&mut server, &mut st, status_req(5050)), "{label}");
        assert!(
            !replied(&mut server, &mut st, status_req(5050)),
            "{label}: a replayed REQ gets no reply"
        );
        replied(&mut server, &mut st, cli(5011, b"set name second"));
        assert_eq!(
            server.identity.name, b"second",
            "{label}: a CLI text older than the last REQ runs"
        );
        assert!(
            !replied(&mut server, &mut st, cli(5010, b"set name first")),
            "{label}: a replayed CLI text gets no reply"
        );
        assert_eq!(
            server.identity.name, b"second",
            "{label}: a replayed CLI text is not run"
        );

        // After a reboot the watermarks are zero and only the ACL grant is restored.
        // Once a clock source is set, frames stamped more than 15 minutes before that time are replays.
        if !via_login {
            let (mut server, mut st) = MeshCoreProto::new(server_id.clone(), login_cfg(None, Some(b"admin123")));
            learn_each_other(&mut c, &mut c_st, &mut server, &mut st);
            st.set_acl(client.public_key(), PERM_ACL_ADMIN);
            server.set_clock_tier(TimeTier::Gnss);
            server.set_unix_time(100_000);
            assert!(
                !replied(&mut server, &mut st, cli(5010, b"set name first")),
                "a CLI text from before the reboot gets no reply"
            );
            assert_ne!(
                server.identity.name, b"first",
                "a CLI text from before the reboot is not run"
            );
            assert!(
                !replied(&mut server, &mut st, status_req(5050)),
                "a REQ from before the reboot gets no reply"
            );
            replied(&mut server, &mut st, cli(100_001, b"set name third"));
            assert_eq!(server.identity.name, b"third", "a new CLI text runs");
            assert!(
                replied(&mut server, &mut st, status_req(100_002)),
                "a new REQ is answered"
            );
        }
    }
}

// Frame an anonymous info request (owner/clock/regions) from `client` to `server`: inner = timestamp(4 LE) ||
// subtype(1) || reply-path.
// `reply_path` is the raw `[len_byte, hops...]` field the requester embeds so the node can reply DIRECT along it
// (`&[0]` = empty = zero-hop reply).
fn anon_info_request(
    client: &Identity,
    server: &Identity,
    subtype: u8,
    ts: u32,
    route: RouteType,
    path: Path,
    reply_path: &[u8],
) -> Frame {
    let secret = crate::crypto::shared_secret(&client.scalar(), &server.public_key()).unwrap();
    let mut inner = ts.to_le_bytes().to_vec();
    inner.push(subtype);
    inner.extend_from_slice(reply_path);
    let payload = anon::build(&server.public_key(), &client.public_key(), &secret, &inner).unwrap();
    Frame {
        route,
        payload_type: PayloadType::AnonReq as u8,
        version: 0,
        transport_codes: None,
        path,
        payload,
    }
}

// An anonymous info request (DIRECT) is replied to without a login, even with a password configured:
// the reply reflects the request timestamp, our clock, then the sub-type's body.
#[test]
fn anon_info_request_layout() {
    use crate::proto::meshcore::transport::Region;
    let server_id = ident(2, Role::Repeater);
    let mut cfg = login_cfg(Some(b"guest"), Some(b"admin123")); // login enabled
    cfg.owner_info = b"owner@example".to_vec();
    cfg.regions = vec![Region::from_name("#nl-li").unwrap(), Region::from_name("#usa").unwrap()];
    let (mut server, mut st) = MeshCoreProto::new(server_id.clone(), cfg);
    server.set_unix_time(5000);

    // OWNER returns name\nowner_info
    let mut owner_body = server_id.name.clone();
    owner_body.push(b'\n');
    owner_body.extend_from_slice(b"owner@example");

    // The wildcard is listed only by a build that can relay
    let regions: &[u8] = if cfg!(feature = "repeater") {
        b"*,nl-li,usa"
    } else {
        b"nl-li,usa"
    };
    // (client seed, sub-type, request ts, expected body after the clock)
    let cases: [(u8, u8, u32, &[u8]); 3] = [
        (1, ANON_REQ_TYPE_OWNER, 4321, &owner_body),
        // BASIC features byte: not a bridge, forwarding enabled
        (3, ANON_REQ_TYPE_BASIC, 7, &[0]),
        // REGIONS: wildcard for relayed plain flood, then names comma-joined, '#' stripped
        (5, ANON_REQ_TYPE_REGIONS, 11, regions),
    ];
    let mut now = 0;
    for (seed, subtype, ts, body) in cases {
        let client = ident(seed, Role::Chat);
        let req = anon_info_request(
            &client,
            &server_id,
            subtype,
            ts,
            RouteType::Direct,
            Path::empty(1).unwrap(),
            &[0],
        );
        let mut out = Vec::new();
        server.ingest_first(req, None, &mut st, now, &mut out);
        now += state::ANON_INFO_REPLY_WINDOW_MS; // a fresh reply-rate window per row

        let reply = Frame::parse(&reply_bytes(&out)).unwrap();
        assert_eq!(reply.payload_kind(), Some(PayloadType::Response));
        let inner = open_login_reply(&client, &server_id, &reply); // dest|src|mac|ct
        assert_eq!(&inner[0..4], &ts.to_le_bytes(), "reflects the request timestamp");
        assert_eq!(&inner[4..8], &5000u32.to_le_bytes(), "contains our clock");
        assert_eq!(&inner[8..8 + body.len()], body, "the sub-type's body follows the clock");
    }
}

// Every anon-info reply is rate-limited: past ANON_INFO_REPLY_MAX in the window further requests
// produce no reply, so an ANON_REQ loop cannot amplify airtime.
// A request past the window produces a reply again.
#[test]
fn anon_info_rate_limit() {
    let server_id = ident(2, Role::Repeater);
    let (mut server, mut st) = MeshCoreProto::new(server_id.clone(), login_cfg(Some(b"guest"), None));
    server.set_unix_time(5000);

    let mut replies = 0;
    for i in 0..(state::ANON_INFO_REPLY_MAX as u32 + 3) {
        let client = ident(100 + i as u8, Role::Chat); // a distinct requester each time
        let req = anon_info_request(
            &client,
            &server_id,
            ANON_REQ_TYPE_OWNER,
            1000 + i,
            RouteType::Direct,
            Path::empty(1).unwrap(),
            &[0],
        );
        let mut out = Vec::new();
        server.ingest_first(req, None, &mut st, 0, &mut out); // same window (now = 0)
        if out.iter().any(|a| matches!(a, Action::Reply(_))) {
            replies += 1;
        }
    }
    assert_eq!(
        replies,
        state::ANON_INFO_REPLY_MAX,
        "at most ANON_INFO_REPLY_MAX anon-info replies per window"
    );

    // Past the window the limiter has reset, so a fresh request produces a reply again
    let client = ident(120, Role::Chat);
    let req = anon_info_request(
        &client,
        &server_id,
        ANON_REQ_TYPE_OWNER,
        2000,
        RouteType::Direct,
        Path::empty(1).unwrap(),
        &[0],
    );
    let mut out = Vec::new();
    server.ingest_first(req, None, &mut st, state::ANON_INFO_REPLY_WINDOW_MS, &mut out);
    assert!(
        out.iter().any(|a| matches!(a, Action::Reply(_))),
        "a request past the window produces a reply again"
    );
}

// The reply is sent DIRECT along the requester-embedded reply-path, never flooded.
// Divergence: a known direct neighbour receives a zero-hop reply instead, whatever path it supplied.
#[test]
fn anon_info_reply_path() {
    let client = ident(1, Role::Chat);
    let server_id = ident(2, Role::Repeater);

    // reply-path field = [len_byte: hop count and hash width][hops...]
    let cases: &[(&str, bool, &[u8], &[u8])] = &[
        ("a stranger's one-hop path", false, &[0x01, 0x42], &[0x42]),
        ("a neighbour's bogus two-hop path", true, &[0x02, 0x99, 0x88], &[]),
    ];

    for (label, neighbour, reply_path, want_hops) in cases {
        let (mut server, mut st) = MeshCoreProto::new(server_id.clone(), login_cfg(Some(b"guest"), None));
        if *neighbour {
            st.upsert_neighbour(client.public_key(), 0, 0, None); // adjacent
            assert!(
                st.contact(&client.public_key()).is_none(),
                "{label}: a neighbour is not a contact"
            );
        }

        let req = anon_info_request(
            &client,
            &server_id,
            ANON_REQ_TYPE_OWNER,
            7,
            RouteType::Direct,
            Path::empty(1).unwrap(),
            reply_path,
        );
        let mut out = Vec::new();
        server.ingest_first(req, None, &mut st, 0, &mut out);

        let reply = Frame::parse(&reply_bytes(&out)).unwrap();
        assert_eq!(reply.payload_kind(), Some(PayloadType::Response), "{label}");
        assert_eq!(
            reply.route,
            RouteType::Direct,
            "{label}: the reply is DIRECT, not flooded"
        );
        assert_eq!(reply.path.hops(), *want_hops, "{label}");
    }
}

// A room's guest password admits a posting member (read-write) whose plain text is retained.
// On an open room a blank password grants a read-only guest: it may read, but its text is never stored or ACKed.
#[test]
fn room_guest_cannot_post() {
    let member_id = ident(44, Role::Chat);
    let guest_id = ident(45, Role::Chat);
    let server_id = ident(46, Role::Room);
    let mut cfg = login_cfg(Some(b"roompw"), None);
    cfg.login.allow_read_only = true;
    let (mut server, mut st) = MeshCoreProto::new(server_id.clone(), cfg);
    server.set_unix_time(5000);

    // The server needs each client as a contact to open its DM (the sender is resolved by pubkey
    // hash).
    let (mut member, mut mst) = MeshCoreProto::new(member_id.clone(), Config::default());
    let (mut guest, mut gst) = MeshCoreProto::new(guest_id.clone(), Config::default());
    learn_each_other(&mut member, &mut mst, &mut server, &mut st);
    learn_each_other(&mut guest, &mut gst, &mut server, &mut st);

    // The room password grants read-write, and a blank password on an open room grants a guest
    server.ingest_first(
        room_login_request(&member_id, &server_id, b"roompw", 5000, 0),
        None,
        &mut st,
        0,
        &mut Vec::new(),
    );
    let mut glogin = Vec::new();
    server.ingest_first(
        room_login_request(&guest_id, &server_id, b"", 5001, 0),
        None,
        &mut st,
        0,
        &mut glogin,
    );
    assert!(
        matches!(deliver(&glogin), Some(Event::Login { is_admin: false, .. })),
        "an open room grants the blank-password login"
    );
    assert_eq!(
        st.session_perms(&member_id.public_key()),
        Some(PERM_ACL_READ_WRITE),
        "the room password admits a posting member"
    );
    assert_eq!(
        st.session_perms(&guest_id.public_key()),
        Some(PERM_ACL_GUEST),
        "a blank password admits a read-only guest"
    );

    // The member's plain text becomes a room post and is ACKed
    let mut mout = Vec::new();
    server.ingest_first(
        text_dm(&member_id, &server_id, 100, 0, b"hi room"),
        None,
        &mut st,
        0,
        &mut mout,
    );
    assert_eq!(st.posts.len(), 1, "a member's text is retained as a post");
    assert_eq!(st.posts[0].author, member_id.public_key());
    assert!(
        mout.iter().any(|a| matches!(a, Action::Reply(_))),
        "the member's post is ACKed"
    );

    // The guest's text is discarded and not ACKed, so the guest receives no delivery confirmation
    let mut gout = Vec::new();
    server.ingest_first(
        text_dm(&guest_id, &server_id, 101, 0, b"let me in"),
        None,
        &mut st,
        0,
        &mut gout,
    );
    assert_eq!(st.posts.len(), 1, "a read-only guest's text is never posted");
    assert!(
        !gout.iter().any(|a| matches!(a, Action::Reply(_))),
        "and it produces no reply, not an ACK"
    );
}

// End-to-end room replay through a real member node: the member node's ingest decodes the pushed post and
// confirms it with an ACK, which must equal the CRC the server stored the push with and advances the member's
// cursor.
// A stock companion's MULTIPART-wrapped ACK also advances it, and so does the ACK in the PATH return to a flooded push.
// That PATH return also makes the next push to the member DIRECT.
#[test]
fn room_push_ack_advances_cursor() {
    let plain: fn(Frame) -> Frame = |ack| ack;
    // A single-fragment MULTIPART frame, as a stock companion's advance copy arrives
    let wrapped: fn(Frame) -> Frame = |mut ack| {
        let mut p = vec![PayloadType::Ack as u8]; // remaining = 0, inner = ACK
        p.extend_from_slice(&ack.payload);
        ack.payload_type = PayloadType::Multipart as u8;
        ack.payload = p;
        ack
    };

    // Case tuple: label, ACK transform, whether the reader is a contact of the server with a known return path
    let cases = [
        ("the plain ACK", plain, true),
        ("a multipart-wrapped copy", wrapped, true),
        ("a PATH return from a member without a contact", plain, false),
    ];
    for (label, wrap, routed) in cases {
        let author_id = ident(47, Role::Chat);
        let reader_id = ident(48, Role::Chat);
        let server_id = ident(49, Role::Room);
        let (mut server, mut st) = MeshCoreProto::new(server_id.clone(), login_cfg(Some(b"roompw"), None));
        server.set_unix_time(5000);
        let (mut author, mut ast) = MeshCoreProto::new(author_id.clone(), Config::default());
        let (mut reader, mut rst) = MeshCoreProto::new(reader_id.clone(), Config::default());

        // The server needs both clients as contacts to open their DMs, and the reader needs the
        // server to open the pushed post and address its ACK.
        learn_each_other(&mut author, &mut ast, &mut server, &mut st);
        learn_each_other(&mut reader, &mut rst, &mut server, &mut st);
        learn_each_other(&mut server, &mut st, &mut reader, &mut rst);

        // Both log in as posting members, the reader resuming from the start of the history
        for (id, ts) in [(&author_id, 5000u32), (&reader_id, 5001)] {
            server.ingest_first(
                room_login_request(id, &server_id, b"roompw", ts, 0),
                None,
                &mut st,
                0,
                &mut Vec::new(),
            );
        }
        // A known return path makes the push a DIRECT DM, acknowledged with a standalone ACK.
        // No path to a member without a contact has been learned yet, so its first push is flooded.
        let reader_pub = reader_id.public_key();
        if routed {
            st.contacts
                .iter_mut()
                .find(|c| c.public_key == reader_pub)
                .unwrap()
                .out_path = Some(Path::empty(1).unwrap());
        } else {
            st.contacts.retain(|c| c.public_key != reader_pub);
        }

        // The author posts, and on the push schedule the server sends it to the reader
        server.ingest_first(
            text_dm(&author_id, &server_id, 100, 0, b"hi room"),
            None,
            &mut st,
            0,
            &mut Vec::new(),
        );
        let post_ts = st.posts[0].timestamp;

        server.set_unix_time(5000 + state::POST_SYNC_DELAY_SECS);
        let pout = tick_until_push(&mut server, &mut st, state::PUSH_NOTIFY_DELAY_MS);
        let pushed = Frame::parse(&reply_bytes(&pout)).unwrap();
        assert_eq!(pushed.payload_kind(), Some(PayloadType::TxtMsg), "{label}");
        assert_eq!(pushed.route.is_flood(), !routed, "{label}");
        let push = st.sessions.iter().find(|s| s.client == reader_pub).unwrap().push;
        let state::RoomPush::InFlight { crc: expected_ack, .. } = push else {
            panic!("{label}: the push stores the ACK we expect back, got {push:?}");
        };

        // The reader decodes it as a signed post from the author and replies with that exact CRC
        let mut rout = Vec::new();
        reader.ingest_first(pushed, None, &mut rst, 0, &mut rout);
        match deliver(&rout) {
            Some(Event::SignedText { sender_prefix, .. }) => {
                assert_eq!(sender_prefix[..], author_id.public_key()[..4], "{label}: author prefix");
            }
            other => panic!("{label}: expected a signed post, got {other:?}"),
        }
        let ack = Frame::parse(&reply_bytes(&rout)).unwrap();
        if routed {
            assert_eq!(ack.payload_kind(), Some(PayloadType::Ack), "{label}");
            assert_eq!(
                ack.payload[..4],
                expected_ack[..],
                "{label}: the member's ACK matches the CRC the server precomputed"
            );
        } else {
            assert_eq!(ack.payload_kind(), Some(PayloadType::Path), "{label}");
        }

        // Feeding that copy back resolves the push and advances the cursor
        server.ingest_first(wrap(ack), None, &mut st, 0, &mut Vec::new());
        let s = st.sessions.iter().find(|s| s.client == reader_pub).unwrap();
        assert_eq!(
            s.push,
            state::RoomPush::default(),
            "{label}: the in-flight push resolved"
        );
        assert_eq!(s.sync_since, post_ts, "{label}: cursor advanced to the acked post");

        // The first push used up to eight push rounds, so the second post arrives after them
        let later = state::PUSH_NOTIFY_DELAY_MS + 8 * state::SYNC_PUSH_INTERVAL_MS;
        server.ingest_first(
            text_dm(&author_id, &server_id, 101, 0, b"again"),
            None,
            &mut st,
            later,
            &mut Vec::new(),
        );
        server.set_unix_time(5000 + 2 * state::POST_SYNC_DELAY_SECS);
        let pout = tick_until_push(&mut server, &mut st, later + state::PUSH_NOTIFY_DELAY_MS);
        let pushed = Frame::parse(&reply_bytes(&pout)).unwrap();
        assert_eq!(pushed.payload_kind(), Some(PayloadType::TxtMsg), "{label}");
        assert!(pushed.route.is_direct(), "{label}: the next push is DIRECT");
    }
}

// A member's own post is never pushed back to it: the selection skips posts the client authored,
// and acking a later member's post advances the author's cursor past its own.
// A member's KEEP_ALIVE is ACKed with its unsynced count and resets its cursor and push, and the login reply advertises
// the configured keep-alive interval.
#[test]
fn own_post_not_pushed_back() {
    let author_id = ident(63, Role::Chat);
    let reader_id = ident(64, Role::Chat);
    let server_id = ident(65, Role::Room);
    let (mut server, mut st) = MeshCoreProto::new(server_id.clone(), login_cfg(Some(b"roompw"), None));
    server.set_unix_time(5000);
    let (mut author, mut ast) = MeshCoreProto::new(author_id.clone(), Config::default());
    let (mut reader, mut rst) = MeshCoreProto::new(reader_id.clone(), Config::default());

    // The server needs both clients as contacts to open their DMs, and each client needs the server
    // to open its pushed post and address the ACK.
    learn_each_other(&mut author, &mut ast, &mut server, &mut st);
    learn_each_other(&mut reader, &mut rst, &mut server, &mut st);
    learn_each_other(&mut server, &mut st, &mut author, &mut ast);
    learn_each_other(&mut server, &mut st, &mut reader, &mut rst);

    for (id, ts) in [(&author_id, 5000u32), (&reader_id, 5001)] {
        server.ingest_first(
            room_login_request(id, &server_id, b"roompw", ts, 0),
            None,
            &mut st,
            0,
            &mut Vec::new(),
        );
    }
    let author_pub = author_id.public_key();
    let reader_pub = reader_id.public_key();
    // Known return paths make the pushes DIRECT DMs, acknowledged with standalone ACKs
    for key in [author_pub, reader_pub] {
        st.contacts.iter_mut().find(|c| c.public_key == key).unwrap().out_path = Some(Path::empty(1).unwrap());
    }

    // The author posts.
    // Once the post settles, the one push that goes out targets the reader, while the author does not receive a
    // candidate because selection skips its own post.
    server.ingest_first(
        text_dm(&author_id, &server_id, 100, 0, b"mine"),
        None,
        &mut st,
        0,
        &mut Vec::new(),
    );
    let own_ts = st.posts[0].timestamp;
    server.set_unix_time(5000 + state::POST_SYNC_DELAY_SECS);
    let pout = tick_until_push(&mut server, &mut st, state::PUSH_NOTIFY_DELAY_MS);
    fn session(st: &State, key: [u8; 32]) -> &state::Session {
        st.sessions.iter().find(|s| s.client == key).unwrap()
    }
    assert_eq!(
        session(&st, author_pub).push,
        state::RoomPush::default(),
        "no push is ever scheduled for the author of its own post"
    );
    assert!(
        matches!(session(&st, reader_pub).push, state::RoomPush::InFlight { .. }),
        "the reader is the push's one target"
    );
    assert!(
        st.next_unsynced_post(&author_pub).is_none(),
        "the author's own post is no sync candidate for it"
    );

    // The reader's real ACK resolves its push, so the next round is free for the author
    let mut rout = Vec::new();
    reader.ingest_first(Frame::parse(&reply_bytes(&pout)).unwrap(), None, &mut rst, 0, &mut rout);
    server.ingest_first(
        Frame::parse(&reply_bytes(&rout)).unwrap(),
        None,
        &mut st,
        0,
        &mut Vec::new(),
    );

    // The reader posts later.
    // The author is pushed that post alone, and its ACK advances the author's cursor past the post it wrote itself.
    server.ingest_first(
        text_dm(&reader_id, &server_id, 200, 0, b"yours"),
        None,
        &mut st,
        0,
        &mut Vec::new(),
    );
    let foreign_ts = st.posts[1].timestamp;
    assert!(foreign_ts > own_ts);
    server.set_unix_time(5000 + 2 * state::POST_SYNC_DELAY_SECS);
    let pout = tick_until_push(&mut server, &mut st, state::PUSH_NOTIFY_DELAY_MS);
    let mut aout = Vec::new();
    author.ingest_first(Frame::parse(&reply_bytes(&pout)).unwrap(), None, &mut ast, 0, &mut aout);
    match deliver(&aout) {
        Some(Event::SignedText {
            sender_prefix, text, ..
        }) => {
            assert_eq!(
                sender_prefix[..],
                reader_pub[..4],
                "the author receives the reader's post, never its own"
            );
            assert_eq!(text, b"yours");
        }
        other => panic!("expected the pushed post, got {other:?}"),
    }
    server.ingest_first(
        Frame::parse(&reply_bytes(&aout)).unwrap(),
        None,
        &mut st,
        0,
        &mut Vec::new(),
    );
    let s = session(&st, author_pub);
    assert_eq!(s.push, state::RoomPush::default(), "the author's push resolved");
    assert_eq!(
        s.sync_since, foreign_ts,
        "the cursor passed the author's own earlier post"
    );
    assert!(
        st.next_unsynced_post(&author_pub).is_none() && st.next_unsynced_post(&reader_pub).is_none(),
        "both members are synced"
    );

    // The author posts again and the push to the reader goes out, but the reader's ACK is lost.
    // The reader's KEEP_ALIVE carries its own cursor, which clears the push and replaces the room's cursor.
    server.ingest_first(
        text_dm(&author_id, &server_id, 300, 0, b"again"),
        None,
        &mut st,
        0,
        &mut Vec::new(),
    );
    server.set_unix_time(5000 + 3 * state::POST_SYNC_DELAY_SECS);
    tick_until_push(&mut server, &mut st, state::PUSH_NOTIFY_DELAY_MS);
    assert!(matches!(
        session(&st, reader_pub).push,
        state::RoomPush::InFlight { .. }
    ));
    let (req, inner) = keep_alive_req(&reader_id, &server_id, 5100, own_ts);
    let mut kout = Vec::new();
    server.ingest_first(req, None, &mut st, 0, &mut kout);
    let ack = Frame::parse(&reply_bytes(&kout)).unwrap();
    assert_eq!(ack.payload_kind(), Some(PayloadType::Ack));
    assert_eq!(
        ack.payload[..4],
        ack::ack_crc(&inner, &reader_pub)[..],
        "the ACK CRC covers the 9-byte request and the reader's key"
    );
    assert_eq!(ack.payload[4], 1, "the author's newest post is the one unsynced post");
    let s = session(&st, reader_pub);
    assert_eq!(
        s.push,
        state::RoomPush::default(),
        "the keep-alive clears the in-flight push"
    );
    assert_eq!(s.sync_since, own_ts, "the reader's cursor replaces the room's");

    // A zero cursor is absent or padding and leaves the room's cursor in place
    let (req, _) = keep_alive_req(&reader_id, &server_id, 5101, 0);
    let mut kout = Vec::new();
    server.ingest_first(req, None, &mut st, 0, &mut kout);
    assert_eq!(Frame::parse(&reply_bytes(&kout)).unwrap().payload[4], 1);
    assert_eq!(session(&st, reader_pub).sync_since, own_ts);

    // A configured keep-alive interval is advertised in the login reply in units of 16 s, rounded down
    let mut configure = |secs| {
        server.build(
            Command::Configure(NodeSetting::KeepAliveInterval(secs)),
            &mut st,
            0,
            &mut Vec::new(),
        )
    };
    assert!(configure(799).is_err(), "below the 800 s floor");
    configure(900).unwrap();
    let mut lout = Vec::new();
    server.ingest_first(
        room_login_request(&reader_id, &server_id, b"roompw", 5102, own_ts),
        None,
        &mut st,
        0,
        &mut lout,
    );
    let reply = open_login_reply(&reader_id, &server_id, &Frame::parse(&reply_bytes(&lout)).unwrap());
    assert_eq!(reply[5], 56, "900 s rounds down to 896 s");
}

// Room-server recovery paths: traffic from a paused member clears the push failure count that
// paused it, a new login re-baselines the post-dedup clock, and a post is truncated at its first
// NUL (the ACKed C string).
#[test]
fn room_paused_member_recovery() {
    let member = [0xA7u8; 32];
    let mut st = State::default();
    st.sessions.push(Session {
        client: member,
        perms: PERM_ACL_READ_WRITE,
        ..Session::default()
    });

    // Each push of the same unsynced post has a fresh attempt nonce through timeouts, pausing
    // and the revival, so no retry repeats an earlier packet hash that dedup would drop.
    let mut nonces = Vec::new();
    for round in 0..4u8 {
        if round == state::MAX_PUSH_FAILURES {
            assert!(st.next_push_client().is_none(), "paused after its failures");
            st.record_client_activity(&member, 500);
        }
        let (_, nonce) = st.next_push_client().expect("the member takes a push");
        assert!(!nonces.contains(&nonce), "round {round} reused nonce {nonce}");
        nonces.push(nonce);
        st.note_push(&member, [round; 4], 1, 100);
        st.expire_pushes(100);
    }

    // A member paused by repeated push timeouts resumes on its next traffic, without a new login
    st.sessions[0].push = state::RoomPush::Paused;
    st.next_push = None;
    st.record_client_activity(&member, 1_000);
    assert_eq!(
        st.sessions[0].push,
        state::RoomPush::default(),
        "traffic from the member resumes it"
    );
    assert!(st.next_push.is_some(), "and schedules its pending sync");

    // A repeated timestamp is a retransmit (ACKed, stored once), an older one a backwards clock
    // dropped in silence.
    // A new login re-baselines the cursor so the member is not stuck.
    use crate::proto::meshcore::state::PostAccept;
    assert_eq!(st.accept_post_ts(&member, 500), PostAccept::New);
    assert_eq!(
        st.accept_post_ts(&member, 500),
        PostAccept::Retransmit,
        "the same timestamp is a retransmit"
    );
    assert_eq!(
        st.accept_post_ts(&member, 400),
        PostAccept::Stale,
        "an older timestamp is a backwards clock"
    );
    st.set_room_cursor(&member, 0, 2_000);
    assert_eq!(
        st.accept_post_ts(&member, 400),
        PostAccept::New,
        "a fresh login re-baselines the post-dedup clock"
    );

    // Retained post text stops at the first NUL, and at a character boundary when it is too long
    st.add_post(member, b"hi\0hidden", 7_000, 3_000);
    assert_eq!(st.posts[0].text, b"hi");
    let split = [vec![b'x'; state::MAX_POST_TEXT_LEN - 1], "é".as_bytes().to_vec()].concat();
    st.add_post(member, &split, 7_001, 3_000);
    assert_eq!(st.posts[1].text, vec![b'x'; state::MAX_POST_TEXT_LEN - 1]);
}

// Only a guest is barred from posting: a read-only client (ACL-provisioned, blank-password
// re-auth) may post, and an empty configured room password admits any blank-password login as a
// posting member.
#[test]
fn read_only_and_open_room_post() {
    let ro_id = ident(50, Role::Chat);
    let poster_id = ident(51, Role::Chat);
    let server_id = ident(52, Role::Room);
    let mut cfg = login_cfg(None, None);
    cfg.login.guest_password = Some(Vec::new()); // an open room: no password to post
    let (mut server, mut st) = MeshCoreProto::new(server_id.clone(), cfg);
    server.set_unix_time(5000);

    let (mut ro, mut rost) = MeshCoreProto::new(ro_id.clone(), Config::default());
    let (mut poster, mut pst) = MeshCoreProto::new(poster_id.clone(), Config::default());
    learn_each_other(&mut ro, &mut rost, &mut server, &mut st);
    learn_each_other(&mut poster, &mut pst, &mut server, &mut st);

    // A provisioned client keeps its standing read-only role on a blank password
    st.set_acl(ro_id.public_key(), PERM_ACL_READ_ONLY);
    server.ingest_first(
        room_login_request(&ro_id, &server_id, b"", 5000, 0),
        None,
        &mut st,
        0,
        &mut Vec::new(),
    );
    assert_eq!(st.session_perms(&ro_id.public_key()), Some(PERM_ACL_READ_ONLY));

    // An unprovisioned blank password falls through to the empty room password: a posting member
    server.ingest_first(
        room_login_request(&poster_id, &server_id, b"", 5001, 0),
        None,
        &mut st,
        0,
        &mut Vec::new(),
    );
    assert_eq!(st.session_perms(&poster_id.public_key()), Some(PERM_ACL_READ_WRITE));

    // Neither is a guest, so both may post
    server.ingest_first(
        text_dm(&ro_id, &server_id, 100, 0, b"read-only can post"),
        None,
        &mut st,
        0,
        &mut Vec::new(),
    );
    server.ingest_first(
        text_dm(&poster_id, &server_id, 101, 0, b"so can a poster"),
        None,
        &mut st,
        0,
        &mut Vec::new(),
    );
    assert_eq!(st.posts.len(), 2, "only a guest is barred from posting");
    assert_eq!(st.posts[0].author, ro_id.public_key());
    assert_eq!(st.posts[1].author, poster_id.public_key());
}

// A room server with `clock_tower` enabled processes normal room logins (including when the sync
// cursor's low byte equals `ANON_REQ_TYPE_TIME`) and replies to DIRECT time requests whose 4-byte tag
// is outside the login timestamp freshness window.
#[test]
fn room_clock_tower() {
    enum Probe {
        Login { password: &'static [u8] },
        Time { tag: u32, route: RouteType },
    }
    let room_id = ident(2, Role::Room);
    let (mut room, mut st) = MeshCoreProto::new(room_id.clone(), login_cfg(Some(b"roompw"), None));
    room.set_unix_time(5000);
    room.set_clock_tier(TimeTier::Gnss);
    let alice = ident(3, Role::Chat);
    let (mut client, mut c_st) = MeshCoreProto::new(alice.clone(), Config::default());
    let secret = crate::crypto::shared_secret(&alice.scalar(), &room_id.public_key()).unwrap();

    // (gate, probe, logged in, replied with the time)
    let cases = [
        (true, Probe::Login { password: b"roompw" }, true, false),
        (true, Probe::Login { password: b"wrong" }, false, false),
        (
            true,
            Probe::Time {
                tag: 0x5EED_0001,
                route: RouteType::Direct,
            },
            false,
            true,
        ),
        (
            true,
            Probe::Time {
                tag: 4990,
                route: RouteType::Direct,
            },
            false,
            false,
        ),
        (
            true,
            Probe::Time {
                tag: 0x5EED_0002,
                route: RouteType::Flood,
            },
            false,
            false,
        ),
        (
            false,
            Probe::Time {
                tag: 0x5EED_0003,
                route: RouteType::Direct,
            },
            false,
            false,
        ),
    ];
    for (i, (gate, probe, logged_in, replied)) in cases.into_iter().enumerate() {
        room.cfg.clock_tower = gate;
        let sessions = st.sessions.len();
        let (req, tag) = match probe {
            // A cursor whose low byte matches the time sub-type
            Probe::Login { password } => {
                let ts = 5000 + i as u32;
                (room_login_request(&alice, &room_id, password, ts, 0x0105), None)
            }
            Probe::Time { tag, route } => {
                let mut out = Vec::new();
                client
                    .build(
                        Command::RequestTime {
                            to: room_id.public_key(),
                            tag,
                        },
                        &mut c_st,
                        10,
                        &mut out,
                    )
                    .unwrap();
                let mut req = Frame::parse(&reply_bytes(&out)).unwrap();
                req.route = route;
                (req, Some(tag))
            }
        };
        let mut out = Vec::new();
        room.ingest_first(req, None, &mut st, 20 + i as u64, &mut out);

        let label = alloc::format!("case {i}");
        assert_eq!(st.sessions.len() > sessions, logged_in, "{label}: login");
        let time_reply = out.iter().any(|a| {
            let Action::Reply(f) = a else { return false };
            let Ok(reply) = Frame::parse(&f.bytes) else {
                return false;
            };
            let Some(tag) = tag else { return false };
            dm::mac_then_decrypt(&secret, &reply.payload[2..]).is_ok_and(|inner| {
                inner.len() >= 9
                    && inner[..4] == tag.to_le_bytes()
                    && inner[4..8] == 5000u32.to_le_bytes()
                    && inner[8] == TimeTier::Gnss as u8
            })
        });
        assert_eq!(time_reply, replied, "{label}: time reply");
        if !logged_in && !replied {
            assert!(!out.iter().any(|a| matches!(a, Action::Reply(_))), "{label}: silent");
        }
    }
}
