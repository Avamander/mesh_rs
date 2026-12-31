//! Companion frame codec tests: command decode and response/push encode

use mesh_companion_codec::*;
use mesh_core::proto::meshcore::header::Path;
use mesh_core::types::ProtoError;

// SELF_INFO decodes the full fixed header (identity, location, telemetry, radio) then the name
#[test]
fn decodes_self_info() {
    let mut frame = vec![RESP_CODE_SELF_INFO, 1, 22, 30];
    frame.extend_from_slice(&[0xAB; 32]);
    frame.extend_from_slice(&1_000_000i32.to_le_bytes()); // adv_lat
    frame.extend_from_slice(&(-2_000_000i32).to_le_bytes()); // adv_lon
    frame.push(2); // multi_acks
    frame.push(1); // adv_loc_policy
    frame.push(0b0001_0110); // telemetry_mode
    frame.push(1); // manual_add_contacts
    frame.extend_from_slice(&869_525u32.to_le_bytes()); // freq kHz
    frame.extend_from_slice(&250_000u32.to_le_bytes()); // bw Hz
    frame.push(11); // sf
    frame.push(5); // cr
    frame.extend_from_slice(b"my node");
    match decode(&frame).unwrap() {
        CompanionEvent::SelfInfo { info, node_name } => {
            assert_eq!(info.public_key, [0xAB; 32]);
            assert_eq!(info.adv_type, 1);
            assert_eq!(info.tx_power_dbm, 22);
            assert_eq!(info.max_tx_power_dbm, 30);
            assert_eq!(info.adv_lat, 1_000_000);
            assert_eq!(info.adv_lon, -2_000_000);
            assert_eq!(info.multi_acks, 2);
            assert_eq!(info.adv_loc_policy, 1);
            assert_eq!(info.telemetry_mode, 0b0001_0110);
            assert!(info.manual_add_contacts);
            assert_eq!(info.radio_freq_khz, 869_525);
            assert_eq!(info.radio_bw_hz, 250_000);
            assert_eq!(info.radio_sf, 11);
            assert_eq!(info.radio_cr, 5);
            assert_eq!(node_name, b"my node");
        }
        other => panic!("expected SelfInfo, got {other:?}"),
    }
}

// encode_resp_self_info places every field at its fixed byte offset, with distinct values for the
// same-typed fields (tx/max_tx power, lat/lon, the three policy bytes, freq/bw, sf/cr).
#[test]
fn self_info_field_offsets() {
    let info = SelfInfoFields {
        public_key: [0xC7; 32],
        adv_type: 0x11,
        tx_power_dbm: -5,
        max_tx_power_dbm: 30,
        adv_lat: 12_345_678,
        adv_lon: -87_654_321,
        multi_acks: 0xA1,
        adv_loc_policy: 0xA2,
        telemetry_mode: 0xA3,
        manual_add_contacts: true,
        radio_freq_khz: 869_525,
        radio_bw_hz: 250_000,
        radio_sf: 11,
        radio_cr: 5,
    };
    let out = encode_resp_self_info(&info, b"nodeX");
    assert_eq!(out.len(), 58 + 5);
    assert_eq!(out[0], RESP_CODE_SELF_INFO);
    assert_eq!(out[1], 0x11); // adv_type
    assert_eq!(out[2] as i8, -5); // tx_power_dbm
    assert_eq!(out[3] as i8, 30); // max_tx_power_dbm
    assert_eq!(&out[4..36], &[0xC7; 32]); // public_key
    assert_eq!(&out[36..40], &12_345_678i32.to_le_bytes()); // adv_lat
    assert_eq!(&out[40..44], &(-87_654_321i32).to_le_bytes()); // adv_lon
    assert_eq!(out[44], 0xA1); // multi_acks
    assert_eq!(out[45], 0xA2); // adv_loc_policy
    assert_eq!(out[46], 0xA3); // telemetry_mode
    assert_eq!(out[47], 1); // manual_add_contacts
    assert_eq!(&out[48..52], &869_525u32.to_le_bytes()); // radio_freq_khz
    assert_eq!(&out[52..56], &250_000u32.to_le_bytes()); // radio_bw_hz
    assert_eq!(out[56], 11); // radio_sf
    assert_eq!(out[57], 5); // radio_cr
    assert_eq!(&out[58..], b"nodeX"); // node_name

    // An over-long operator name is cut to NODE_NAME_MAX, keeping the frame under the device cap
    let long = encode_resp_self_info(&info, &[b'x'; 200]);
    assert_eq!(long.len(), 58 + NODE_NAME_MAX);
    assert_eq!(&long[58..], &[b'x'; NODE_NAME_MAX][..]);
}

// A received contact text decodes its prefix, type, timestamp, and body
#[test]
fn decodes_contact_message() {
    let mut frame = vec![RESP_CODE_CONTACT_MSG_RECV];
    frame.extend_from_slice(&[1, 2, 3, 4, 5, 6]); // from_prefix
    frame.push(2); // path_len
    frame.push(TXT_TYPE_PLAIN);
    frame.extend_from_slice(&1_000u32.to_le_bytes());
    frame.extend_from_slice(b"hi there");
    match decode(&frame).unwrap() {
        CompanionEvent::ContactMessage {
            from_prefix,
            path_len,
            txt_type,
            author_prefix,
            timestamp,
            snr,
            text,
        } => {
            assert_eq!(from_prefix, [1, 2, 3, 4, 5, 6]);
            assert_eq!(path_len, 2);
            assert_eq!(txt_type, TXT_TYPE_PLAIN);
            assert_eq!(author_prefix, None, "a plain text has no author");
            assert_eq!(timestamp, 1_000);
            assert_eq!(snr, None); // the pre-v3 frame has no SNR
            assert_eq!(text, b"hi there");
        }
        other => panic!("expected ContactMessage, got {other:?}"),
    }
}

// A room post (TXT_TYPE_SIGNED_PLAIN) leads its body with the author's 4-byte pubkey prefix, split
// off so the text is clean. A signed body too short for the prefix is decoded as text.
#[test]
fn signed_message_splits_author() {
    let frame = encode_resp_contact_msg(
        3,
        -8,
        &[1, 2, 3, 4, 5, 6],
        2,
        TXT_TYPE_SIGNED_PLAIN,
        1_000,
        b"\xDE\xAD\xBE\xEFhello room",
    );
    assert_eq!(
        decode(&frame).unwrap(),
        CompanionEvent::ContactMessage {
            from_prefix: [1, 2, 3, 4, 5, 6],
            path_len: 2,
            txt_type: TXT_TYPE_SIGNED_PLAIN,
            author_prefix: Some([0xDE, 0xAD, 0xBE, 0xEF]),
            timestamp: 1_000,
            snr: Some(-8),
            text: b"hello room".to_vec(),
        }
    );

    // A signed body with fewer than four bytes is not split: the bytes are kept as text
    let short = encode_resp_contact_msg(3, 0, &[9; 6], 0, TXT_TYPE_SIGNED_PLAIN, 7, b"ab");
    assert!(matches!(
        decode(&short).unwrap(),
        CompanionEvent::ContactMessage { author_prefix: None, text, .. } if text == b"ab"
    ));
}

// At the version-3 boundary the encoders switch from the legacy opcode (no SNR header) to the
// V3 opcode with the SNR byte and 2 reserved bytes, which decodes back to that SNR.
#[test]
fn message_frame_by_version() {
    let old = encode_resp_contact_msg(2, -20, &[1, 2, 3, 4, 5, 6], 0, TXT_TYPE_PLAIN, 1_000, b"hi");
    let v3 = encode_resp_contact_msg(3, -20, &[1, 2, 3, 4, 5, 6], 0, TXT_TYPE_PLAIN, 1_000, b"hi");
    assert_eq!(old[0], RESP_CODE_CONTACT_MSG_RECV);
    assert_eq!(v3[0], RESP_CODE_CONTACT_MSG_RECV_V3);
    assert_eq!(v3[1] as i8, -20);
    assert_eq!(&v3[2..4], &[0, 0]); // reserved
    assert_eq!(v3.len(), old.len() + 3); // snr + 2 reserved
    assert_eq!(
        decode(&v3).unwrap(),
        CompanionEvent::ContactMessage {
            from_prefix: [1, 2, 3, 4, 5, 6],
            path_len: 0,
            txt_type: TXT_TYPE_PLAIN,
            author_prefix: None,
            timestamp: 1_000,
            snr: Some(-20),
            text: b"hi".to_vec(),
        }
    );

    let old = encode_resp_channel_msg(2, -8, 4, 0, TXT_TYPE_PLAIN, 1_000, b"hi");
    let v3 = encode_resp_channel_msg(3, -8, 4, 0, TXT_TYPE_PLAIN, 1_000, b"hi");
    assert_eq!(old[0], RESP_CODE_CHANNEL_MSG_RECV);
    assert_eq!(v3[0], RESP_CODE_CHANNEL_MSG_RECV_V3);
    assert_eq!(v3[1] as i8, -8);
    assert_eq!(v3.len(), old.len() + 3); // snr + 2 reserved
}

// A group datagram frame is `code | snr | reserved(2) | channel | path_len | data_type(2 LE) |
// data_len | data`, and decodes back to the channel, u16 data_type, SNR, and raw blob it pins.
#[test]
fn channel_data_wire_layout() {
    let frame = encode_resp_channel_data(2, 4, 0xFF, 0x1234, &[0xAA, 0xBB]);
    assert_eq!(
        frame,
        vec![
            RESP_CODE_CHANNEL_DATA_RECV,
            2, // snr
            0x00,
            0x00, // reserved
            4,    // channel index
            0xFF, // path_len
            0x34,
            0x12, // data_type 0x1234 LE
            2,    // data_len
            0xAA,
            0xBB, // data
        ]
    );
    assert_eq!(
        decode(&frame).unwrap(),
        CompanionEvent::ChannelData {
            channel: 4,
            path_len: 0xFF,
            data_type: 0x1234,
            snr: 2,
            data: vec![0xAA, 0xBB],
        }
    );
}

// The advert push has a full 32-byte pubkey, and bare or unknown opcodes degrade gracefully
#[test]
fn decodes_advert_and_unknown_opcodes() {
    let mut frame = vec![PUSH_CODE_ADVERT];
    frame.extend_from_slice(&[0xCD; 32]);
    assert_eq!(
        decode(&frame).unwrap(),
        CompanionEvent::Advert { public_key: [0xCD; 32] }
    );
    assert_eq!(decode(&[RESP_CODE_OK]).unwrap(), CompanionEvent::Ok);
    assert_eq!(
        decode(&[PUSH_CODE_MSG_WAITING]).unwrap(),
        CompanionEvent::MessageWaiting
    );
    assert_eq!(decode(&[0x77]).unwrap(), CompanionEvent::Other(0x77));
    assert!(decode(&[]).is_err(), "empty frame has no opcode");
    assert!(
        decode(&[PUSH_CODE_ADVERT, 1, 2]).is_err(),
        "truncated advert is rejected"
    );
    assert!(
        decode(&[PUSH_CODE_SEND_CONFIRMED, 1, 2, 3, 4]).is_err(),
        "send-confirmed missing the trip-time half is rejected"
    );
    assert!(
        decode(&[RESP_CODE_SENT, 0, 1, 2, 3, 4]).is_err(),
        "sent missing the est_timeout half is rejected"
    );
    let mut truncated_self_info = vec![RESP_CODE_SELF_INFO, 1, 22, 30];
    truncated_self_info.extend_from_slice(&[0xAB; 32]); // stops after pubkey, before lat/lon/radio
    assert!(
        decode(&truncated_self_info).is_err(),
        "self-info cut inside the fixed header is rejected rather than short-read"
    );
}

// Outbound encoders produce the documented layouts (opcode-prefixed)
#[test]
fn encodes_commands() {
    let start = encode_app_start(b"meshcore-rs");
    assert_eq!(start[0], CMD_APP_START);
    assert_eq!(&start[1..8], &[0u8; 7]); // 7 reserved bytes
    assert_eq!(&start[8..], b"meshcore-rs"); // app name follows the reserved bytes

    let txt = encode_send_txt(TXT_TYPE_PLAIN, 0, 1_000, &[9; 6], b"yo");
    assert_eq!(txt[0], CMD_SEND_TXT_MSG);
    assert_eq!(txt[1], TXT_TYPE_PLAIN);
    assert_eq!(txt[2], 0); // attempt
    assert_eq!(&txt[3..7], &1_000u32.to_le_bytes());
    assert_eq!(&txt[7..13], &[9; 6]);
    assert_eq!(&txt[13..], b"yo");
}

// SET_FLOOD_SCOPE_KEY has `subtype(1) | [key(16)]`: subtype 0 sets the override key (or clears
// to default when absent or all-zero), subtype 1 forces unscoped floods, an unknown subtype is
// rejected.
#[test]
fn flood_scope_key_forms() {
    let key = [0x5Au8; 16];
    let mut with_key = vec![CMD_SET_FLOOD_SCOPE_KEY, 0];
    with_key.extend_from_slice(&key);
    assert_eq!(
        decode_command(&with_key).unwrap(),
        CompanionCommand::SetFloodScopeKey {
            scope: FloodScope::Key(key)
        }
    );
    assert_eq!(
        decode_command(&[CMD_SET_FLOOD_SCOPE_KEY, 0]).unwrap(),
        CompanionCommand::SetFloodScopeKey {
            scope: FloodScope::Default
        },
        "no key clears the override"
    );
    assert_eq!(
        decode_command(&[CMD_SET_FLOOD_SCOPE_KEY, 1]).unwrap(),
        CompanionCommand::SetFloodScopeKey {
            scope: FloodScope::Unscoped
        }
    );
    assert!(decode_command(&[CMD_SET_FLOOD_SCOPE_KEY, 2]).is_err());
    assert!(decode_command(&[CMD_SET_FLOOD_SCOPE_KEY]).is_err(), "no subtype");
    // A short key is not a key: the override clears rather than scoping to padded bytes
    assert_eq!(
        decode_command(&[CMD_SET_FLOOD_SCOPE_KEY, 0, 1, 2, 3]).unwrap(),
        CompanionCommand::SetFloodScopeKey {
            scope: FloodScope::Default
        }
    );
    // meshcore-cli resets the scope (`scope 0`, and on entering chat) with an all-zero key, so a
    // full-zero key cannot be used as a scope and clears the override like upstream's null key.
    let mut zero_key = vec![CMD_SET_FLOOD_SCOPE_KEY, 0];
    zero_key.extend_from_slice(&[0; 16]);
    assert_eq!(
        decode_command(&zero_key).unwrap(),
        CompanionCommand::SetFloodScopeKey {
            scope: FloodScope::Default
        }
    );
}

// The server decodes the CMD_* frames a client encodes, and rejects a truncated one rather than
// misparsing it. `None` is a row the decoder must reject.
#[test]
fn decodes_commands() {
    let pk = [0x5Au8; 32];
    let mut set_time = vec![CMD_SET_DEVICE_TIME];
    set_time.extend_from_slice(&1_800_000_000u32.to_le_bytes());
    let mut short_binary_req = vec![CMD_SEND_BINARY_REQ];
    short_binary_req.extend_from_slice(&[0xCD; 32]);
    let mut short_login = encode_send_login(&pk, b"pw\x00junk");
    short_login.truncate(20); // shorter than the pubkey
    let mut discovery_v1 = encode_send_path_discovery_req(&[7; 32]);
    discovery_v1[1] = 1;

    let rows: [(&str, Vec<u8>, Option<CompanionCommand>); 27] = [
        (
            "app start",
            encode_app_start(b"app"),
            Some(CompanionCommand::AppStart {
                app_name: b"app".to_vec(),
            }),
        ),
        (
            "send text",
            encode_send_txt(TXT_TYPE_PLAIN, 3, 1_000, &[9; 6], b"hey"),
            Some(CompanionCommand::SendText {
                txt_type: TXT_TYPE_PLAIN,
                attempt: 3,
                timestamp: 1_000,
                dest_prefix: [9; 6],
                text: b"hey".to_vec(),
            }),
        ),
        ("truncated send text", vec![CMD_SEND_TXT_MSG, 0], None),
        (
            "sync next message",
            encode_sync_next_message(),
            Some(CompanionCommand::SyncNextMessage { frag_ack: None }),
        ),
        (
            "sync next message with a v14 fragment ack",
            encode_sync_next_message_ack(0x0207, 3),
            Some(CompanionCommand::SyncNextMessage {
                frag_ack: Some((0x0207, 3)),
            }),
        ),
        (
            "device query",
            vec![CMD_DEVICE_QUERY, 3],
            Some(CompanionCommand::DeviceQuery { app_target_ver: 3 }),
        ),
        ("device query without app_target_ver", vec![CMD_DEVICE_QUERY], None),
        (
            "get device time",
            vec![CMD_GET_DEVICE_TIME],
            Some(CompanionCommand::GetDeviceTime),
        ),
        (
            "get battery and storage",
            vec![CMD_GET_BATT_AND_STORAGE],
            Some(CompanionCommand::GetBattAndStorage),
        ),
        (
            "set device time",
            set_time,
            Some(CompanionCommand::SetDeviceTime { epoch: 1_800_000_000 }),
        ),
        (
            "set device time short of its 4-byte epoch",
            vec![CMD_SET_DEVICE_TIME, 0, 0],
            None,
        ),
        (
            "get one channel",
            vec![CMD_GET_CHANNEL, 2],
            Some(CompanionCommand::GetChannel { index: Some(2) }),
        ),
        (
            "get channel with no index is the full-list request",
            vec![CMD_GET_CHANNEL],
            Some(CompanionCommand::GetChannel { index: None }),
        ),
        (
            "flood self advert",
            encode_send_self_advert(true),
            Some(CompanionCommand::SendSelfAdvert { flood: true }),
        ),
        (
            "the bare advert opcode is zero-hop",
            vec![CMD_SEND_SELF_ADVERT],
            Some(CompanionCommand::SendSelfAdvert { flood: false }),
        ),
        (
            "send trace path",
            encode_send_trace_path(0xA1B2_C3D4, 7, 0x01, &[0x11, 0x22, 0x33, 0x44]),
            Some(CompanionCommand::SendTracePath {
                tag: 0xA1B2_C3D4,
                auth_code: 7,
                flags: 0x01,
                path: vec![0x11, 0x22, 0x33, 0x44],
            }),
        ),
        (
            "telemetry request for a peer",
            encode_send_telemetry_req(Some(&[0xCD; 32])),
            Some(CompanionCommand::SendTelemetryReq { to: Some([0xCD; 32]) }),
        ),
        (
            "telemetry request with no pubkey requests our own",
            encode_send_telemetry_req(None),
            Some(CompanionCommand::SendTelemetryReq { to: None }),
        ),
        (
            "binary request",
            encode_send_binary_req(&[0xCD; 32], 0x03, &[0xDE, 0xAD]),
            Some(CompanionCommand::SendBinaryReq {
                to: [0xCD; 32],
                req_type: 0x03,
                data: vec![0xDE, 0xAD],
            }),
        ),
        ("binary request short of its type byte", short_binary_req, None),
        (
            "login",
            encode_send_login(&pk, b"admin123"),
            Some(CompanionCommand::SendLogin {
                public_key: pk,
                password: b"admin123".to_vec(),
            }),
        ),
        (
            "login password is a C string cut at the first NUL",
            encode_send_login(&pk, b"pw\x00junk"),
            Some(CompanionCommand::SendLogin {
                public_key: pk,
                password: b"pw".to_vec(),
            }),
        ),
        ("login short of its pubkey", short_login, None),
        (
            "status request",
            encode_send_status_req(&pk),
            Some(CompanionCommand::SendStatusReq { public_key: pk }),
        ),
        (
            "logout",
            encode_logout(&pk),
            Some(CompanionCommand::Logout { public_key: pk }),
        ),
        (
            "path discovery request",
            encode_send_path_discovery_req(&[7; 32]),
            Some(CompanionCommand::SendPathDiscovery { public_key: [7; 32] }),
        ),
        (
            "a path discovery request at another version is not parsed as v0",
            discovery_v1,
            Some(CompanionCommand::Other(CMD_SEND_PATH_DISCOVERY_REQ)),
        ),
    ];

    for (label, frame, want) in rows {
        match want {
            Some(cmd) => assert_eq!(decode_command(&frame).unwrap(), cmd, "{label}"),
            None => assert!(decode_command(&frame).is_err(), "{label}: rejected, not misparsed"),
        }
    }

    assert_eq!(
        decode_command(&[0x79]).unwrap(),
        CompanionCommand::Other(0x79),
        "an unknown opcode is surfaced rather than rejected"
    );
    assert!(decode_command(&[]).is_err(), "empty frame has no opcode");
}

// The raw-data, anon-request and control-data commands round-trip, with a payload forwarded
// verbatim. A raw-data send names a DIRECT path (maybe zero-hop), the flood sentinel is None.
#[test]
fn decodes_opaque_payload_commands() {
    let rows: [(&str, Vec<u8>, CompanionCommand); 5] = [
        (
            "raw data over a DIRECT path",
            encode_send_raw_data(Some(&Path::new(1, vec![0xE1, 0xE2]).unwrap()), &[1, 2, 3, 4]),
            CompanionCommand::SendRawData {
                direct_path: Some(Path::new(1, vec![0xE1, 0xE2]).unwrap()),
                payload: vec![1, 2, 3, 4],
            },
        ),
        (
            "raw data zero-hop",
            encode_send_raw_data(Some(&Path::empty(1).unwrap()), &[9, 9, 9, 9]),
            CompanionCommand::SendRawData {
                direct_path: Some(Path::empty(1).unwrap()),
                payload: vec![9, 9, 9, 9],
            },
        ),
        (
            "the raw-data flood sentinel",
            encode_send_raw_data(None, &[1, 2, 3, 4]),
            CompanionCommand::SendRawData {
                direct_path: None,
                payload: vec![1, 2, 3, 4],
            },
        ),
        (
            "anonymous request",
            encode_send_anon_req(&[0x5A; 32], &[1, 2, 3]),
            CompanionCommand::SendAnonReq {
                pubkey: [0x5A; 32],
                data: vec![1, 2, 3],
            },
        ),
        (
            "control data",
            encode_send_control_data(&[0x91, 0xAB]),
            CompanionCommand::SendControlData {
                payload: vec![0x91, 0xAB],
            },
        ),
    ];

    for (label, frame, want) in rows {
        assert_eq!(decode_command(&frame).unwrap(), want, "{label}");
    }
}

// Channel send commands round-trip: a text post (type, index, timestamp, body), a flood datagram
// (path_len 0xFF), a DIRECT datagram with raw path bytes. A path_len that is neither is malformed.
#[test]
fn decodes_channel_send_commands() {
    assert_eq!(
        decode_command(&encode_send_channel_txt(TXT_TYPE_PLAIN, 2, 1_000, b"hey all")).unwrap(),
        CompanionCommand::SendChannelText {
            txt_type: TXT_TYPE_PLAIN,
            channel_idx: 2,
            timestamp: 1_000,
            text: b"hey all".to_vec(),
        }
    );
    assert_eq!(
        decode_command(&encode_send_channel_data(1, None, 0x1234, &[0xAA, 0xBB])).unwrap(),
        CompanionCommand::SendChannelData {
            channel_idx: 1,
            direct_path: None, // flood
            data_type: 0x1234,
            data: vec![0xAA, 0xBB],
        }
    );
    assert_eq!(
        decode_command(&encode_send_channel_data(
            0,
            Some(&Path::new(1, vec![0x11, 0x22]).unwrap()),
            0x0001,
            b"x"
        ))
        .unwrap(),
        CompanionCommand::SendChannelData {
            channel_idx: 0,
            direct_path: Some(Path::new(1, vec![0x11, 0x22]).unwrap()),
            data_type: 0x0001,
            data: b"x".to_vec(),
        }
    );
    // A path_len whose route exceeds MAX_PATH_SIZE and isn't the 0xFF sentinel is a BadHeader,
    // vs a path_len whose bytes never arrive (Truncated). 0x61 = hs 2, 33 hops = 66 B.
    assert_eq!(
        decode_command(&[CMD_SEND_CHANNEL_DATA, 0, 0x61, 0, 0]),
        Err(ProtoError::BadHeader)
    );
    assert_eq!(
        decode_command(&[CMD_SEND_CHANNEL_DATA, 0, 4]),
        Err(ProtoError::Truncated)
    );
    assert!(
        decode_command(&[CMD_SEND_CHANNEL_TXT_MSG, 0]).is_err(),
        "a truncated channel text is rejected"
    );
}

// A set-channel command round-trips the index, the padding-stripped name and the 128-bit key.
// A frame shorter than the fixed index, name and key fields is rejected.
// A frame long enough for a 256-bit key decodes as unsupported, so the key is not truncated.
#[test]
fn round_trips_set_channel() {
    let frame = encode_set_channel(1, b"public", &[0xAB; CHANNEL_SECRET_SIZE]);
    assert_eq!(frame.len(), 2 + CHANNEL_NAME_SIZE + CHANNEL_SECRET_SIZE);
    assert_eq!(frame[0], CMD_SET_CHANNEL);
    assert_eq!(
        decode_command(&frame).unwrap(),
        CompanionCommand::SetChannel {
            channel_idx: 1,
            name: b"public".to_vec(),
            secret: [0xAB; CHANNEL_SECRET_SIZE],
        }
    );
    assert!(
        decode_command(&[CMD_SET_CHANNEL, 0]).is_err(),
        "a set-channel short of its name/key fields is rejected"
    );

    // 16 extra bytes make room for a 256-bit key: rejected as unsupported, not truncated
    let mut wide = encode_set_channel(1, b"public", &[0xAB; CHANNEL_SECRET_SIZE]);
    wide.extend_from_slice(&[0xCD; 16]);
    assert_eq!(decode_command(&wide).unwrap(), CompanionCommand::Other(CMD_SET_CHANNEL));
    // 15 extra bytes cannot hold a 256-bit key: still the 128-bit form, trailing bytes ignored
    let mut padded = encode_set_channel(1, b"public", &[0xAB; CHANNEL_SECRET_SIZE]);
    padded.extend_from_slice(&[0xCD; 15]);
    assert_eq!(
        decode_command(&padded).unwrap(),
        CompanionCommand::SetChannel {
            channel_idx: 1,
            name: b"public".to_vec(),
            secret: [0xAB; CHANNEL_SECRET_SIZE],
        }
    );
}

// Startup-reply encoders produce their exact wire layout
#[test]
fn encodes_startup_replies() {
    assert_eq!(
        encode_resp_curr_time(0x0102_0304),
        vec![RESP_CODE_CURR_TIME, 0x04, 0x03, 0x02, 0x01]
    );
    // battery 3700 mV = 0x0E74 LE, used 5 KB, total 16 KB, charging as the vendor tail byte
    assert_eq!(
        encode_resp_batt_and_storage(3700, 5, 16, mesh_core::power::PowerSource::Charging),
        vec![RESP_CODE_BATT_AND_STORAGE, 0x74, 0x0E, 5, 0, 0, 0, 16, 0, 0, 0, 3]
    );
    // channel 2 named "public" with a 16-byte key: name zero-padded to 32, key filled to 16
    let info = encode_resp_channel_info(2, b"public", &[0xAB; 16]);
    assert_eq!(info.len(), 1 + 1 + CHANNEL_NAME_SIZE + CHANNEL_SECRET_SIZE);
    assert_eq!(info[0], RESP_CODE_CHANNEL_INFO);
    assert_eq!(info[1], 2);
    assert_eq!(&info[2..8], b"public");
    assert_eq!(&info[8..34], &[0u8; 26], "name tail is zero-padded");
    assert_eq!(&info[34..50], &[0xAB; 16], "128-bit channel key");
}

// Every server reply/push round-trips through the client decoder to its CompanionEvent, and a frame
// cut short of a field it declares is rejected rather than misparsed (the `None` rows).
#[test]
fn server_replies_round_trip() {
    let self_info = SelfInfoFields {
        public_key: [0x11; 32],
        adv_type: 1,
        tx_power_dbm: -7,
        max_tx_power_dbm: 22,
        adv_lat: 12_345,
        adv_lon: -67_890,
        multi_acks: 1,
        adv_loc_policy: 1,
        telemetry_mode: 0b0010_1001,
        manual_add_contacts: true,
        radio_freq_khz: 869_525,
        radio_bw_hz: 250_000,
        radio_sf: 11,
        radio_cr: 5,
    };
    let trace = encode_push_trace_data(0xC88E_314F, 9, 0x01, &[0x11, 0x22, 0x33, 0x44], &[20, -8], 12);
    let deleted = encode_push_contact_deleted(&[0xAB; 32]);
    let prefix = [0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6];

    let rows: [(&str, Vec<u8>, Option<CompanionEvent>); 24] = [
        (
            // role + prefix only, with no timestamp/perms/fw tail
            "a legacy 8-byte login success",
            encode_push_login_success(2, &prefix, 0x0102_0304, 0x43, 7)[..8].to_vec(),
            Some(CompanionEvent::LoginSuccess {
                is_admin: 2,
                pubkey_prefix: prefix,
                timestamp: 0,
                perms: 0,
                fw_ver: 0,
            }),
        ),
        (
            "login fail",
            encode_push_login_fail(&prefix),
            Some(CompanionEvent::LoginFail { pubkey_prefix: prefix }),
        ),
        (
            "status response",
            encode_push_status_response(&prefix, &[9, 8, 7, 6]),
            Some(CompanionEvent::StatusResponse {
                pubkey_prefix: prefix,
                data: vec![9, 8, 7, 6],
            }),
        ),
        (
            "error with a reason",
            encode_resp_err(ERR_CODE_ILLEGAL_ARG),
            Some(CompanionEvent::Err {
                reason: Some(ERR_CODE_ILLEGAL_ARG),
            }),
        ),
        (
            "a legacy bare 1-byte error",
            vec![RESP_CODE_ERR],
            Some(CompanionEvent::Err { reason: None }),
        ),
        (
            "self info",
            encode_resp_self_info(&self_info, b"node-a"),
            Some(CompanionEvent::SelfInfo {
                info: self_info,
                node_name: b"node-a".to_vec(),
            }),
        ),
        (
            "sent",
            encode_resp_sent(true, [0xAA, 0xBB, 0xCC, 0xDD], 5_000),
            Some(CompanionEvent::Sent {
                is_flood: true,
                expected_ack: [0xAA, 0xBB, 0xCC, 0xDD],
                est_timeout_ms: 5_000,
            }),
        ),
        (
            "contact message",
            encode_resp_contact_msg(0, 0, &[1, 2, 3, 4, 5, 6], 2, TXT_TYPE_PLAIN, 1_000, b"hi"),
            Some(CompanionEvent::ContactMessage {
                from_prefix: [1, 2, 3, 4, 5, 6],
                path_len: 2,
                txt_type: TXT_TYPE_PLAIN,
                author_prefix: None,
                timestamp: 1_000,
                snr: None,
                text: b"hi".to_vec(),
            }),
        ),
        (
            "channel message before v3 has no SNR",
            encode_resp_channel_msg(0, 0, 2, 0, TXT_TYPE_PLAIN, 1_000, b"bob: hi"),
            Some(CompanionEvent::ChannelMessage {
                channel: 2,
                path_len: 0,
                txt_type: TXT_TYPE_PLAIN,
                timestamp: 1_000,
                snr: None,
                text: b"bob: hi".to_vec(),
            }),
        ),
        (
            "channel message at v3",
            encode_resp_channel_msg(3, -8, 2, 0xFF, TXT_TYPE_PLAIN, 1_000, b"bob: hi"),
            Some(CompanionEvent::ChannelMessage {
                channel: 2,
                path_len: 0xFF,
                txt_type: TXT_TYPE_PLAIN,
                timestamp: 1_000,
                snr: Some(-8),
                text: b"bob: hi".to_vec(),
            }),
        ),
        (
            "no more messages",
            encode_resp_no_more_messages(),
            Some(CompanionEvent::NoMoreMessages),
        ),
        (
            "advert",
            encode_push_advert(&[0x22; 32]),
            Some(CompanionEvent::Advert { public_key: [0x22; 32] }),
        ),
        (
            "send confirmed",
            encode_push_send_confirmed(&[0xAA, 0xBB, 0xCC, 0xDD], 1_234),
            Some(CompanionEvent::SendConfirmed {
                ack: [0xAA, 0xBB, 0xCC, 0xDD],
                trip_time_ms: 1_234,
            }),
        ),
        (
            "message waiting",
            encode_push_msg_waiting(),
            Some(CompanionEvent::MessageWaiting),
        ),
        (
            "path updated",
            encode_push_path_updated(&[0xAB; 32]),
            Some(CompanionEvent::PathUpdated { public_key: [0xAB; 32] }),
        ),
        (
            "telemetry response",
            encode_push_telemetry_response(&[1, 2, 3, 4, 5, 6], &[0x01, 0x74, 0x0E, 0x74]),
            Some(CompanionEvent::TelemetryResponse {
                from_prefix: [1, 2, 3, 4, 5, 6],
                lpp: vec![0x01, 0x74, 0x0E, 0x74],
            }),
        ),
        (
            // 2-byte hop hashes (flags & 3 == 1): 4 path bytes encode 2 hops, so 2 SNR readings
            "trace data",
            trace.clone(),
            Some(CompanionEvent::TraceData {
                tag: 0xC88E_314F,
                auth_code: 9,
                flags: 0x01,
                path_hashes: vec![0x11, 0x22, 0x33, 0x44],
                path_snrs: vec![20, -8],
                final_snr: 12,
            }),
        ),
        (
            "a trace push missing its final SNR byte",
            trace[..trace.len() - 1].to_vec(),
            None,
        ),
        (
            "raw data",
            encode_push_raw_data(-6, -90, &[0xDE, 0xAD, 0xBE, 0xEF]),
            Some(CompanionEvent::RawData {
                snr: -6,
                rssi: -90,
                payload: vec![0xDE, 0xAD, 0xBE, 0xEF],
            }),
        ),
        (
            "raw data with an empty payload",
            encode_push_raw_data(10, -42, &[]),
            Some(CompanionEvent::RawData {
                snr: 10,
                rssi: -42,
                payload: Vec::new(),
            }),
        ),
        (
            "control data",
            encode_push_control_data(-6, -70, 0, &[0x91, 1, 2, 3]),
            Some(CompanionEvent::ControlData {
                snr: -6,
                rssi: -70,
                path_len: 0,
                payload: vec![0x91, 1, 2, 3],
            }),
        ),
        (
            "contacts full",
            encode_push_contacts_full(),
            Some(CompanionEvent::ContactsFull),
        ),
        (
            "contact deleted",
            deleted.clone(),
            Some(CompanionEvent::ContactDeleted { public_key: [0xAB; 32] }),
        ),
        (
            "a contact-deleted push short of its pubkey",
            deleted[..20].to_vec(),
            None,
        ),
    ];

    for (label, frame, want) in rows {
        match want {
            Some(event) => assert_eq!(decode(&frame).unwrap(), event, "{label}"),
            None => assert!(decode(&frame).is_err(), "{label}: rejected, not misparsed"),
        }
    }
}

// The contact enumeration stream: a start frame with the total, one fixed-length record per
// contact whose absent return path decodes as None, and an end frame with the sync cursor.
#[test]
fn contact_stream_frames_round_trip() {
    let pk = [0xC4u8; 32];
    let with_path = encode_resp_contact(
        &pk,
        3,
        0x81,
        Some(&Path::new(1, vec![0x11, 0x22]).unwrap()),
        b"repeater-9",
        0,
        0,
        4_000,
        9_000,
    );
    assert_eq!(with_path.len(), CONTACT_FRAME_LEN);

    let rows: [(&str, Vec<u8>, CompanionEvent); 4] = [
        (
            "start",
            encode_resp_contacts_start(5),
            CompanionEvent::ContactsStart { total: 5 },
        ),
        (
            "a contact with a known return path",
            with_path,
            CompanionEvent::Contact {
                public_key: pk,
                adv_type: 3,
                flags: 0x81,
                out_path: Some(Path::new(1, vec![0x11, 0x22]).unwrap()),
                name: b"repeater-9".to_vec(),
                gps_lat: None,
                gps_lon: None,
                last_advert_ts: 4_000,
                lastmod: 9_000,
            },
        ),
        (
            "a contact with no known return path",
            encode_resp_contact(&pk, 1, 0, None, b"n", 0, 0, 1, 2),
            CompanionEvent::Contact {
                public_key: pk,
                adv_type: 1,
                flags: 0,
                out_path: None,
                name: b"n".to_vec(),
                gps_lat: None,
                gps_lon: None,
                last_advert_ts: 1,
                lastmod: 2,
            },
        ),
        (
            "end",
            encode_resp_end_of_contacts(777),
            CompanionEvent::EndOfContacts {
                most_recent_lastmod: 777,
            },
        ),
    ];

    for (label, frame, want) in rows {
        assert_eq!(decode(&frame).unwrap(), want, "{label}");
    }
}

// The client's CMD_GET_CONTACTS encoder and the server decoder agree (with/without the optional
// 'since'), and the contact-record encoders produce the fixed 148-byte layout.
#[test]
fn contacts_enumeration_codec() {
    assert_eq!(
        decode_command(&encode_get_contacts(None)).unwrap(),
        CompanionCommand::GetContacts { since: None }
    );
    assert_eq!(
        decode_command(&encode_get_contacts(Some(99))).unwrap(),
        CompanionCommand::GetContacts { since: Some(99) }
    );
    // The wire form is the opcode, then the optional cursor as 4 LE bytes, absent for a snapshot
    assert_eq!(encode_get_contacts(None), [CMD_GET_CONTACTS]);
    assert_eq!(encode_get_contacts(Some(99)), [CMD_GET_CONTACTS, 99, 0, 0, 0]);

    assert_eq!(
        encode_resp_contacts_start(3),
        vec![RESP_CODE_CONTACTS_START, 3, 0, 0, 0]
    );
    assert_eq!(
        encode_resp_end_of_contacts(7),
        vec![RESP_CODE_END_OF_CONTACTS, 7, 0, 0, 0]
    );

    // last_advert (peer clock) and lastmod (our clock) are distinct 4-byte fields
    let rec = encode_resp_contact(
        &[0xAB; 32],
        2,
        0x81,
        Some(&Path::new(1, vec![0x11, 0x22]).unwrap()),
        b"bob",
        0,
        0,
        1_000,
        2_500,
    );
    assert_eq!(rec.len(), 148, "a CONTACT record is 148 bytes");
    assert_eq!(rec[0], RESP_CODE_CONTACT);
    assert_eq!(&rec[1..33], &[0xAB; 32]); // pubkey
    assert_eq!(rec[33], 2); // adv_type
    assert_eq!(rec[34], 0x81); // flags (favourite bit + permission bits)
    assert_eq!(rec[35], 2); // out_path_len
    assert_eq!(&rec[36..38], &[0x11, 0x22]); // out_path head
    assert_eq!(&rec[100..103], b"bob"); // name head, zero-padded
    assert_eq!(&rec[132..136], &1_000u32.to_le_bytes()); // last_advert (peer clock)
    assert_eq!(&rec[144..148], &2_500u32.to_le_bytes()); // lastmod (our clock)

    // No known path yields the out_path_len sentinel
    let unknown = encode_resp_contact(&[0; 32], 1, 0, None, b"", 0, 0, 0, 0);
    assert_eq!(unknown[35], OUT_PATH_UNKNOWN);
}

// RESP_CODE_DEVICE_INFO is the fixed 82-byte descriptor: the firmware version code and node
// limits in the header, with the model and version strings at their zero-padded offsets.
#[test]
fn encodes_device_info() {
    // A 2-byte-hash node reports mode 1, and the build date lands in its fixed 12-byte slot
    let date = build_date_utc(1_785_120_000); // 2026-07-27 00:00:00 UTC
    assert_eq!(&date, b"2026-07-27");
    let f = encode_resp_device_info(
        mesh_core::budget::MAX_CONTACTS,
        1,
        12,
        123_456,
        &date,
        "heltec-v3",
        false,
    );
    assert_eq!(f.len(), 82, "a DEVICE_INFO frame is 82 bytes");
    assert_eq!(f[0], RESP_CODE_DEVICE_INFO);
    assert_eq!(f[1], FIRMWARE_VER_CODE);
    assert_eq!(usize::from(f[2]), mesh_core::proto::meshcore::state::MAX_CONTACTS / 2);
    assert_eq!(f[3], 12, "max_channels is the caller's advertised size");
    assert_eq!(
        u32::from_le_bytes(f[4..8].try_into().unwrap()),
        123_456,
        "the stored pairing PIN reaches the wire, so a client can show which one to type"
    );
    assert_eq!(&f[8..18], b"2026-07-27", "the build date, zero-padded to 12");
    assert_eq!(&f[18..20], &[0, 0]);
    assert_eq!(&f[20..29], b"heltec-v3", "the board the host names");
    assert_eq!(&f[60..60 + FIRMWARE_VERSION.len()], FIRMWARE_VERSION.as_bytes());
    // Byte 81 (v10+) reports the width the node originates with, not a hardcoded 1-byte default
    assert_eq!(f[81], 1, "path_hash_mode reflects the caller's width");
}

// Device-admin commands decode to their explicit variants, and the declined sets are opcode-only
// (trailing payload bytes are ignored) and HAS_CONNECTION has the full 32-byte pubkey.
#[test]
fn decodes_device_admin_commands() {
    let opcode_only: &[(u8, CompanionCommand)] = &[
        (CMD_EXPORT_PRIVATE_KEY, CompanionCommand::ExportPrivateKey),
        (CMD_SIGN_START, CompanionCommand::SignStart),
        (CMD_SIGN_FINISH, CompanionCommand::SignFinish),
        (CMD_GET_CUSTOM_VARS, CompanionCommand::GetCustomVars),
        (CMD_GET_TUNING_PARAMS, CompanionCommand::GetTuningParams),
    ];
    for (opcode, expect) in opcode_only {
        assert_eq!(decode_command(&[*opcode]).unwrap(), *expect);
        // Payload bytes do not change the decode
        assert_eq!(decode_command(&[*opcode, 0xAA, 0xBB]).unwrap(), *expect);
    }

    for (frame, expect) in [
        (encode_reboot(), CompanionCommand::Reboot),
        (encode_factory_reset(), CompanionCommand::FactoryReset),
    ] {
        assert_eq!(decode_command(&frame).unwrap(), expect);
        // The opcode without its complete magic payload does not run the command
        assert_eq!(decode_command(&frame[..1]).unwrap(), CompanionCommand::Other(frame[0]));
        assert_eq!(
            decode_command(&frame[..frame.len() - 1]).unwrap(),
            CompanionCommand::Other(frame[0])
        );
    }

    assert_eq!(
        decode_command(&encode_set_tuning_params(10_000, 1_500)).unwrap(),
        CompanionCommand::SetTuningParams {
            rx_delay_base_milli: 10_000,
            airtime_factor_milli: 1_500,
        }
    );
    assert!(decode_command(&[CMD_SET_TUNING_PARAMS]).is_err());

    assert_eq!(
        decode_command(&encode_set_custom_var(b"gps", b"1:2")).unwrap(),
        CompanionCommand::SetCustomVar {
            name: b"gps".to_vec(),
            value: b"1:2".to_vec(),
        }
    );
    assert!(decode_command(&[CMD_SET_CUSTOM_VAR, b'a', b'b']).is_err());

    let mut has = vec![CMD_HAS_CONNECTION];
    has.extend_from_slice(&[0xAB; 32]);
    assert_eq!(
        decode_command(&has).unwrap(),
        CompanionCommand::HasConnection { public_key: [0xAB; 32] }
    );
    assert!(
        decode_command(&[CMD_HAS_CONNECTION, 1, 2]).is_err(),
        "a has-connection short of its 32-byte pubkey is rejected"
    );
}

// The runtime-config SET_* frames decode their payloads into the modelled fields
#[test]
fn decodes_runtime_config_set_payloads() {
    assert_eq!(
        decode_command(&[CMD_SET_ADVERT_NAME, b'h', b'i']).unwrap(),
        CompanionCommand::SetAdvertName { name: b"hi".to_vec() }
    );
    // [freq:u32 kHz][bandwidth:u32 Hz][sf:u8][cr:u8]
    let mut radio = vec![CMD_SET_RADIO_PARAMS];
    radio.extend_from_slice(&869_525u32.to_le_bytes());
    radio.extend_from_slice(&250_000u32.to_le_bytes());
    radio.extend_from_slice(&[11, 5]);
    assert_eq!(
        decode_command(&radio).unwrap(),
        CompanionCommand::SetRadioParams {
            freq_khz: 869_525,
            bandwidth_hz: 250_000,
            spreading_factor: 11,
            coding_rate: 5,
            client_repeat: false,
        }
    );
    assert_eq!(
        decode_command(&[CMD_SET_RADIO_TX_POWER, 0xF7]).unwrap(), // -9 dBm as i8
        CompanionCommand::SetRadioTxPower { dbm: -9 }
    );
    // [lat:i32 LE][lon:i32 LE] in 1e-6 degrees, with a reserved trailing altitude ignored
    let mut latlon = vec![CMD_SET_ADVERT_LATLON];
    latlon.extend_from_slice(&59_437_000i32.to_le_bytes());
    latlon.extend_from_slice(&24_745_000i32.to_le_bytes());
    assert_eq!(
        decode_command(&latlon).unwrap(),
        CompanionCommand::SetAdvertLatLon {
            lat: 59_437_000,
            lon: 24_745_000,
        }
    );
    // [reserved][mode]
    assert_eq!(
        decode_command(&[CMD_SET_PATH_HASH_MODE, 0, 2]).unwrap(),
        CompanionCommand::SetPathHashMode { mode: 2 }
    );
    // config byte, optional trailing max-hops
    assert_eq!(
        decode_command(&[CMD_SET_AUTOADD_CONFIG, 0x06, 3]).unwrap(),
        CompanionCommand::SetAutoaddConfig {
            config: 0x06,
            max_hops: Some(3)
        }
    );
    assert_eq!(
        decode_command(&[CMD_SET_AUTOADD_CONFIG, 0x06]).unwrap(),
        CompanionCommand::SetAutoaddConfig {
            config: 0x06,
            max_hops: None
        }
    );
    // manual_add is required, the rest are optional trailers
    assert_eq!(
        decode_command(&[CMD_SET_OTHER_PARAMS, 1]).unwrap(),
        CompanionCommand::SetOtherParams {
            manual_add: 1,
            telemetry_modes: None,
            advert_loc_policy: None,
            multi_acks: None
        }
    );
    assert_eq!(
        decode_command(&[CMD_SET_OTHER_PARAMS, 1, 0, 0, 2]).unwrap(),
        CompanionCommand::SetOtherParams {
            manual_add: 1,
            telemetry_modes: Some(0),
            advert_loc_policy: Some(0),
            multi_acks: Some(2)
        }
    );
    assert!(
        decode_command(&[CMD_SET_OTHER_PARAMS]).is_err(),
        "SET_OTHER_PARAMS without its required manual_add byte is rejected"
    );
    // Only a full frame [name(31) | key(16)] sets the scope, and any shorter payload clears it
    assert_eq!(
        decode_command(&[CMD_SET_DEFAULT_FLOOD_SCOPE]).unwrap(),
        CompanionCommand::SetDefaultFloodScope {
            name: Vec::new(),
            key: None
        }
    );
    // A short non-empty payload also clears, not a bogus key from its trailing bytes
    let mut short = vec![CMD_SET_DEFAULT_FLOOD_SCOPE, b'e', b'u', 0];
    short.extend_from_slice(&[0x11; 16]); // 19 payload bytes, short of the full 47
    assert_eq!(
        decode_command(&short).unwrap(),
        CompanionCommand::SetDefaultFloodScope {
            name: Vec::new(),
            key: None
        }
    );
    // A full frame sets the scope to the 16-byte key after the fixed 31-byte name, with the name's NUL padding
    // trimmed.
    let mut full = vec![CMD_SET_DEFAULT_FLOOD_SCOPE];
    full.extend_from_slice(b"eu");
    full.resize(1 + 31, 0); // NUL-pad the name to its fixed width
    full.extend_from_slice(&[0x22; 16]);
    assert_eq!(
        decode_command(&full).unwrap(),
        CompanionCommand::SetDefaultFloodScope {
            name: b"eu".to_vec(),
            key: Some([0x22; 16])
        }
    );
}

// Device-admin reply encoders produce their exact wire layout
#[test]
fn encodes_device_admin_replies() {
    assert_eq!(encode_resp_disabled(), vec![RESP_CODE_DISABLED]);

    // rx delay base 0.25 and airtime factor 15.666 travel as milli-units, LE
    let tuning = encode_resp_tuning_params(250, 15_666);
    assert_eq!(tuning[0], RESP_CODE_TUNING_PARAMS);
    assert_eq!(&tuning[1..5], &250u32.to_le_bytes());
    assert_eq!(&tuning[5..9], &15_666u32.to_le_bytes());

    // No custom vars is the bare opcode, with pairs riding behind it verbatim
    assert_eq!(encode_resp_custom_vars(&[]), vec![RESP_CODE_CUSTOM_VARS]);
    let vars = encode_resp_custom_vars(b"gps:1,gps_interval:60");
    assert_eq!(vars[0], RESP_CODE_CUSTOM_VARS);
    assert_eq!(&vars[1..], b"gps:1,gps_interval:60");
}

// The push frames whose layout has a fixed byte the decoder does not read back: two reserved
// bytes, an opcode-only frame, and the opcode plus pubkey of a deletion.
#[test]
fn push_frames_pin_their_fixed_bytes() {
    assert_eq!(
        encode_push_binary_response(0xA1B2_C3D4, &[9, 8, 7])[1],
        0,
        "the binary response reserves the byte after its opcode"
    );
    assert_eq!(
        encode_push_raw_data(-6, -90, &[0xDE, 0xAD, 0xBE, 0xEF])[3],
        0xFF,
        "the raw-data push reserves its fourth byte"
    );
    assert_eq!(
        encode_push_control_data(-6, -70, 0, &[0x91, 1, 2, 3])[0],
        PUSH_CODE_CONTROL_DATA
    );
    assert_eq!(
        encode_resp_channel_msg(3, -8, 2, 0xFF, TXT_TYPE_PLAIN, 1_000, b"bob: hi")[0],
        RESP_CODE_CHANNEL_MSG_RECV_V3
    );
    assert_eq!(
        encode_push_contacts_full(),
        vec![PUSH_CODE_CONTACTS_FULL],
        "a full table is announced by its opcode alone"
    );
    let deleted = encode_push_contact_deleted(&[0xAB; 32]);
    assert_eq!(deleted[0], PUSH_CODE_CONTACT_DELETED);
    assert_eq!(&deleted[1..33], &[0xAB; 32], "the evicted pubkey follows");

    let prefix = [0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6];
    let fail = encode_push_login_fail(&prefix);
    assert_eq!(fail, [&[PUSH_CODE_LOGIN_FAIL, 0][..], &prefix[..]].concat());
    let status = encode_push_status_response(&prefix, &[9, 8, 7, 6]);
    assert_eq!(status[0], PUSH_CODE_STATUS_RESPONSE);
    assert_eq!(status[1], 0, "reserved");
}

// The login-success push's layout, pinned byte by byte
#[test]
fn login_success_push_pins_its_layout() {
    let prefix = [0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6];
    // A room's guest role byte (2) is forwarded verbatim, where the old bool would have collapsed it
    let ok = encode_push_login_success(2, &prefix, 0x0102_0304, 0x43, 7);
    assert_eq!(ok[0], PUSH_CODE_LOGIN_SUCCESS);
    assert_eq!(ok[1], 2, "role byte, verbatim");
    assert_eq!(&ok[2..8], &prefix);
    assert_eq!(&ok[8..12], &0x0102_0304u32.to_le_bytes());
    assert_eq!(ok[12], 0x43, "ACL perms");
    assert_eq!(ok[13], 7, "firmware level");
    assert_eq!(
        decode(&ok).unwrap(),
        CompanionEvent::LoginSuccess {
            is_admin: 2,
            pubkey_prefix: prefix,
            timestamp: 0x0102_0304,
            perms: 0x43,
            fw_ver: 7,
        }
    );
}

// Contact-management commands decode from their wire frames, short or malformed keys are rejected
#[test]
fn decodes_contact_commands() {
    // A full record with the GPS + lastmod tail decodes every field, the name NUL-trimmed
    let mut add = vec![CMD_ADD_UPDATE_CONTACT];
    add.extend_from_slice(&[0x5A; 32]); // pubkey
    add.push(2); // type (repeater)
    add.push(0x41); // flags (favourite bit + a permission bit)
    add.push(3); // out_path_len
    let mut path_field = [0u8; MAX_PATH_SIZE];
    path_field[..4].copy_from_slice(&[0xA1, 0xA2, 0xA3, 0xA4]); // a stale 4th byte past the len
    add.extend_from_slice(&path_field);
    let mut name_field = [0u8; CONTACT_NAME_SIZE];
    name_field[..5].copy_from_slice(b"carol");
    add.extend_from_slice(&name_field);
    add.extend_from_slice(&9_000u32.to_le_bytes()); // last_advert
    add.extend_from_slice(&[0u8; 8]); // gps
    add.extend_from_slice(&7_777u32.to_le_bytes()); // lastmod
    assert_eq!(
        decode_command(&add).unwrap(),
        CompanionCommand::AddUpdateContact {
            public_key: [0x5A; 32],
            adv_type: 2,
            flags: 0x41,
            out_path: Some(Path::new(1, vec![0xA1, 0xA2, 0xA3]).unwrap()),
            name: b"carol".to_vec(),
            gps_lat: None,
            gps_lon: None,
            last_advert_ts: 9_000,
            lastmod: Some(7_777),
        }
    );
    // Without the GPS + lastmod tail the node stamps its own clock, out_path_len 0xFF means no path
    let mut short = vec![CMD_ADD_UPDATE_CONTACT];
    short.extend_from_slice(&[0x5A; 32]);
    short.extend_from_slice(&[1, 0, OUT_PATH_UNKNOWN]);
    short.extend_from_slice(&[0u8; MAX_PATH_SIZE + CONTACT_NAME_SIZE]);
    short.extend_from_slice(&5u32.to_le_bytes());
    assert_eq!(
        decode_command(&short).unwrap(),
        CompanionCommand::AddUpdateContact {
            public_key: [0x5A; 32],
            adv_type: 1,
            flags: 0,
            out_path: None,
            name: Vec::new(),
            gps_lat: None,
            gps_lon: None,
            last_advert_ts: 5,
            lastmod: None,
        }
    );
    // An out_path_len whose path overruns the 64-byte field is a BadHeader, distinct from a record
    // short of its fixed fields (Truncated). 0x61 = hs 2, 33 hops = 66 B.
    let mut bad = short.clone();
    bad[35] = 0x61;
    assert_eq!(decode_command(&bad), Err(ProtoError::BadHeader));
    assert_eq!(
        decode_command(&short[..80]),
        Err(ProtoError::Truncated),
        "a record short of its fixed fields is rejected"
    );

    // The by-key commands have a full 32-byte pubkey
    for (cmd, expect) in [
        (CMD_RESET_PATH, CompanionCommand::ResetPath { public_key: [7; 32] }),
        (
            CMD_REMOVE_CONTACT,
            CompanionCommand::RemoveContact { public_key: [7; 32] },
        ),
        (
            CMD_SHARE_CONTACT,
            CompanionCommand::ShareContact { public_key: [7; 32] },
        ),
        (
            CMD_GET_CONTACT_BY_KEY,
            CompanionCommand::GetContactByKey { public_key: [7; 32] },
        ),
    ] {
        let mut frame = vec![cmd];
        frame.extend_from_slice(&[7; 32]);
        assert_eq!(decode_command(&frame).unwrap(), expect);
        assert!(decode_command(&frame[..20]).is_err(), "a truncated key is rejected");
    }

    // Export targets a contact by key, or the local node advert when omitted
    let mut export = vec![CMD_EXPORT_CONTACT];
    export.extend_from_slice(&[7; 32]);
    assert_eq!(
        decode_command(&export).unwrap(),
        CompanionCommand::ExportContact {
            public_key: Some([7; 32]),
        }
    );
    assert_eq!(
        decode_command(&[CMD_EXPORT_CONTACT]).unwrap(),
        CompanionCommand::ExportContact { public_key: None }
    );
    // Import contains the raw advert packet verbatim (the engine validates it)
    assert_eq!(
        decode_command(&[CMD_IMPORT_CONTACT, 1, 2, 3]).unwrap(),
        CompanionCommand::ImportContact { advert: vec![1, 2, 3] }
    );
}

// Pin the exact PUSH_CODE_TRACE_DATA wire bytes:
// code | reserved | path_len | flags | tag(4 LE) | auth_code(4 LE) | hashes | snrs | final_snr.
#[test]
fn trace_data_upstream_layout() {
    // flags & 3 == 1 halves the 4 path hashes to 2 SNR readings
    assert_eq!(
        encode_push_trace_data(0xA1B2_C3D4, 0x0000_0009, 0x01, &[0x11, 0x22, 0x33, 0x44], &[20, -8], 12,),
        vec![
            PUSH_CODE_TRACE_DATA,
            0x00, // reserved
            0x04, // path_len
            0x01, // flags
            0xD4,
            0xC3,
            0xB2,
            0xA1, // tag 0xA1B2C3D4 LE
            0x09,
            0x00,
            0x00,
            0x00, // auth_code 9 LE
            0x11,
            0x22,
            0x33,
            0x44, // path hashes
            0x14,
            0xF8, // path snrs 20, -8
            0x0C, // final_snr 12
        ]
    );
    // A malformed TRACE can have more SNR bytes than hops, and the third reading must not replace the final SNR
    let surplus = encode_push_trace_data(1, 2, 0x01, &[0x11, 0x22, 0x33, 0x44], &[20, -8, 40], 12);
    assert_eq!(
        decode(&surplus).unwrap(),
        CompanionEvent::TraceData {
            tag: 1,
            auth_code: 2,
            flags: 0x01,
            path_hashes: vec![0x11, 0x22, 0x33, 0x44],
            path_snrs: vec![20, -8],
            final_snr: 12,
        }
    );
}

// Pin the PUSH_CODE_NEW_ADVERT builder layout: a 148-byte contact record with the pubkey at
// [1..33], a None out_path as the 0xFF sentinel at [35], and a name truncated to CONTACT_NAME_SIZE
// at [100..132]. It decodes back to the auto-add fields, and a truncated record is rejected.
#[test]
fn new_advert_upstream_layout() {
    let pubkey: [u8; 32] = core::array::from_fn(|i| i as u8); // bytes 0..32
    let long_name = vec![b'A'; 64]; // clamped to the 32-byte contact-name field
    let full = encode_push_new_advert(&pubkey, 1, 0x05, None, &long_name, 0, 0, 1_000, 2_000);
    assert_eq!(full[0], PUSH_CODE_NEW_ADVERT);
    assert_eq!(&full[1..33], &pubkey); // pubkey placement
    assert_eq!(full[33], 1); // adv_type
    assert_eq!(full[34], 0x05); // the contact's flags byte
    assert_eq!(full[35], 0xFF, "out_path_len -1 encodes as the 0xFF sentinel");
    assert_eq!(&full[36..100], &[0u8; MAX_PATH_SIZE]); // zeroed out_path
    // A 32-byte name is copied as 31 chars + NUL (readers use strlen), so byte 131 is 0
    let mut expected_name = vec![b'A'; CONTACT_NAME_SIZE - 1];
    expected_name.push(0);
    assert_eq!(
        &full[100..132],
        &expected_name[..],
        "name copied to 31 bytes + a NUL terminator"
    );

    let frame = encode_push_new_advert(&[0xAB; 32], 2, 0, None, b"bob", 0, 0, 1_000, 2_500);
    assert_eq!(frame.len(), 148);
    assert_eq!(
        decode(&frame).unwrap(),
        CompanionEvent::NewAdvert {
            public_key: [0xAB; 32],
            adv_type: 2,
            flags: 0,
            out_path: None,
            name: b"bob".to_vec(),
            gps_lat: None,
            gps_lon: None,
            last_advert_ts: 1_000,
            lastmod: 2_500,
        }
    );
    assert!(
        decode(&frame[..80]).is_err(),
        "a truncated new-advert record is rejected"
    );
}

// CMD_GET_STATS decodes its sub-type, and the three RESP_CODE_STATS blocks round-trip tagged with
// their STATS_TYPE, with the body verbatim down to negative radio rssi/snr.
#[test]
fn get_stats_round_trip() {
    assert_eq!(
        decode_command(&[CMD_GET_STATS, STATS_TYPE_RADIO]).unwrap(),
        CompanionCommand::GetStats {
            stats_type: STATS_TYPE_RADIO,
        }
    );

    let core = encode_resp_stats_core(3700, 12_345, 0x0002, 4);
    assert_eq!((core[0], core[1]), (RESP_CODE_STATS, STATS_TYPE_CORE));
    match decode(&core).unwrap() {
        CompanionEvent::Stats { stats_type, data } => {
            assert_eq!(stats_type, STATS_TYPE_CORE);
            assert_eq!(&data[0..2], &3700u16.to_le_bytes()); // battery_mv
            assert_eq!(&data[2..6], &12_345u32.to_le_bytes()); // uptime_secs
        }
        other => panic!("expected Stats, got {other:?}"),
    }

    let radio = encode_resp_stats_radio(-110, -95, -8, 42, 7);
    match decode(&radio).unwrap() {
        CompanionEvent::Stats { stats_type, data } => {
            assert_eq!(stats_type, STATS_TYPE_RADIO);
            assert_eq!(data[2] as i8, -95); // last_rssi round-trips through the unsigned byte
            assert_eq!(&data[4..8], &42u32.to_le_bytes()); // tx_air_secs
        }
        other => panic!("expected Stats, got {other:?}"),
    }

    let pkts = encode_resp_stats_packets([1, 2, 3, 4, 5, 6, 7]);
    assert_eq!((pkts[0], pkts[1]), (RESP_CODE_STATS, STATS_TYPE_PACKETS));
    assert_eq!(pkts.len(), 2 + 7 * 4);
}

// A contact out_path round-trips multi-byte hash widths because out_path_len stores the encoded
// path_len byte. CMD_ADD_UPDATE_CONTACT is the same record under a command opcode, echoed back.
#[test]
fn out_path_keeps_hash_width() {
    let path = Path::new(2, vec![0xAA, 0xBB, 0xCC, 0xDD]).unwrap(); // 2 hops, 2-byte hashes
    let mut frame = encode_resp_contact(&[0x33; 32], 1, 0, Some(&path), b"n", 0, 0, 0, 0);
    // out_path_len is the encoded byte 0x42 (hash_size 2, 2 hops), not the raw byte count 4
    assert_eq!(frame[35], 0x42);
    assert_eq!(&frame[36..40], &[0xAA, 0xBB, 0xCC, 0xDD]);
    match decode(&frame).unwrap() {
        CompanionEvent::Contact { out_path, .. } => assert_eq!(out_path, Some(path.clone())),
        other => panic!("expected Contact, got {other:?}"),
    }
    frame[0] = CMD_ADD_UPDATE_CONTACT;
    match decode_command(&frame).unwrap() {
        CompanionCommand::AddUpdateContact { out_path, .. } => assert_eq!(out_path, Some(path)),
        other => panic!("expected AddUpdateContact, got {other:?}"),
    }

    let mut record = encode_resp_contact(
        &[0xC4; 32],
        1,
        0x03,
        Some(&Path::new(1, vec![0xE1, 0xE2]).unwrap()),
        b"dave",
        0,
        0,
        1_111,
        2_222,
    );
    assert_eq!(record.len(), 148);
    record[0] = CMD_ADD_UPDATE_CONTACT;
    assert_eq!(
        decode_command(&record).unwrap(),
        CompanionCommand::AddUpdateContact {
            public_key: [0xC4; 32],
            adv_type: 1,
            flags: 0x03,
            out_path: Some(Path::new(1, vec![0xE1, 0xE2]).unwrap()),
            name: b"dave".to_vec(),
            gps_lat: None,
            gps_lon: None,
            last_advert_ts: 1_111,
            lastmod: Some(2_222),
        }
    );
}

// PATH_DISCOVERY_RESPONSE's variable path fields are encoded path_len bytes too: a multi-byte-hash
// route round-trips with its width intact rather than being read as raw-count bytes.
#[test]
fn path_discovery_hash_width() {
    let out = Path::new(3, vec![1, 2, 3, 4, 5, 6]).unwrap(); // 2 hops, 3-byte hashes
    let inp = Path::new(1, vec![9]).unwrap();
    let frame = encode_push_path_discovery_response(&[0x7; 6], &out, &inp);
    // the out path_len byte is 0x82 (hash_size 3, 2 hops), not the raw byte count 6
    assert_eq!(frame[8], 0x82);
    match decode(&frame).unwrap() {
        CompanionEvent::PathDiscoveryResponse { out_path, in_path, .. } => {
            assert_eq!(out_path, out);
            assert_eq!(in_path, inp);
        }
        other => panic!("expected PathDiscoveryResponse, got {other:?}"),
    }
}

// DEVICE_INFO round-trips: the descriptor decodes the version code, real table sizes (the wire byte
// stores half the contact capacity), the padded model/version strings, and the path_hash_mode.
#[test]
fn device_info_round_trips() {
    let frame = encode_resp_device_info(
        mesh_core::budget::MAX_CONTACTS,
        1,
        12,
        123_456,
        b"2026-12-15",
        "heltec-v3",
        true,
    );
    assert_eq!(frame.len(), DEVICE_INFO_FRAME_LEN);
    match decode(&frame).unwrap() {
        CompanionEvent::DeviceInfo {
            fw_ver,
            max_contacts,
            max_channels,
            ble_pin,
            build_date,
            model,
            version,
            client_repeat,
            path_hash_mode,
        } => {
            assert_eq!(ble_pin, 123_456);
            assert_eq!(build_date, b"2026-12-15");
            assert!(client_repeat);
            assert_eq!(fw_ver, FIRMWARE_VER_CODE);
            assert_eq!(
                usize::from(max_contacts),
                mesh_core::proto::meshcore::state::MAX_CONTACTS
            );
            assert_eq!(max_channels, 12);
            assert_eq!(model, b"heltec-v3");
            assert_eq!(version, FIRMWARE_VERSION.as_bytes());
            assert_eq!(path_hash_mode, 1, "the caller's width mode is reported at byte 81");
        }
        other => panic!("expected DeviceInfo, got {other:?}"),
    }
    // Firmware before v9 ends the frame at the version string
    assert!(matches!(
        decode(&frame[..80]).unwrap(),
        CompanionEvent::DeviceInfo {
            client_repeat: false,
            path_hash_mode: 0,
            ..
        }
    ));
}

fn synthetic_frame(opcode: u8, len: usize) -> Vec<u8> {
    let mut f = Vec::with_capacity(len);
    f.push(opcode);
    for i in 1..len {
        f.push(u8::try_from(i % 251).unwrap());
    }
    f
}

// A 200-byte frame splits into two fragments with the exact header layout: code, frag_id, index,
// count, original type, original length, and chunk offset, followed by the chunk bytes.
#[test]
fn fragment_header_layout() {
    let frame = synthetic_frame(PUSH_CODE_RAW_DATA, 200);
    let frags = fragment_frame(&frame, 0x0102, MAX_FRAME_SIZE);
    assert_eq!(frags.len(), 2);

    let f0 = &frags[0];
    assert_eq!(f0.len(), FRAME_FRAGMENT_HEADER_LEN + FRAME_FRAGMENT_CHUNK_LEN); // 10 + 166 = 176
    assert_eq!(f0[0], PUSH_CODE_FRAME_FRAGMENT);
    assert_eq!(&f0[1..3], &0x0102u16.to_le_bytes()); // frag_id
    assert_eq!(f0[3], 0); // index
    assert_eq!(f0[4], 2); // count
    assert_eq!(f0[5], PUSH_CODE_RAW_DATA); // original frame type
    assert_eq!(&f0[6..8], &200u16.to_le_bytes()); // original length
    assert_eq!(&f0[8..10], &0u16.to_le_bytes()); // chunk offset
    assert_eq!(&f0[10..], &frame[..FRAME_FRAGMENT_CHUNK_LEN]);

    let f1 = &frags[1];
    assert_eq!(f1.len(), FRAME_FRAGMENT_HEADER_LEN + (200 - FRAME_FRAGMENT_CHUNK_LEN)); // 10 + 34
    assert_eq!(f1[3], 1); // index
    assert_eq!(
        &f1[8..10],
        &u16::try_from(FRAME_FRAGMENT_CHUNK_LEN).unwrap().to_le_bytes()
    );
    assert_eq!(&f1[10..], &frame[FRAME_FRAGMENT_CHUNK_LEN..]);
}

fn reassemble_all(frags: &[Vec<u8>]) -> Option<Vec<u8>> {
    let mut r = FrameReassembler::new();
    let mut done = None;
    for f in frags {
        done = r.push(f);
    }
    done
}

// Fragmenting then reassembling reproduces the original frame across the size boundaries (just over
// the cap, an exact multiple of the chunk size, and several chunks).
#[test]
fn fragment_round_trips() {
    for len in [177, 2 * FRAME_FRAGMENT_CHUNK_LEN, 400, 500] {
        let frame = synthetic_frame(PUSH_CODE_STATUS_RESPONSE, len);
        let frags = fragment_frame(&frame, 0x00AB, MAX_FRAME_SIZE);
        assert!(frags.iter().all(|f| f.len() <= MAX_FRAME_SIZE));
        assert_eq!(reassemble_all(&frags), Some(frame), "len {len}");
    }
}

// The queued path resends the last fragment until the app acks, so the reassembler must treat a
// repeated fragment as idempotent and still reconstruct the original.
#[test]
fn reassembler_ignores_repeat() {
    let frame = synthetic_frame(PUSH_CODE_RAW_DATA, 400); // 3 fragments
    let frags = fragment_frame(&frame, 7, MAX_FRAME_SIZE);
    assert!(frags.len() >= 3);

    let mut r = FrameReassembler::new();
    assert_eq!(r.push(&frags[0]), None);
    assert_eq!(r.push(&frags[0]), None); // duplicate of the same fragment
    assert_eq!(r.push(&frags[1]), None);
    assert_eq!(r.push(&frags[1]), None); // duplicate again
    let mut done = None;
    for f in &frags[2..] {
        done = r.push(f);
    }
    assert_eq!(done, Some(frame));
}

// Two messages fragmented under different ids can interleave (a live push burst arriving mid queued
// delivery) and each still reassembles to its own frame, keyed by frag_id.
#[test]
fn reassembler_interleaved_ids() {
    let a = synthetic_frame(PUSH_CODE_RAW_DATA, 300);
    let b = synthetic_frame(PUSH_CODE_STATUS_RESPONSE, 200);
    let fa = fragment_frame(&a, 1, MAX_FRAME_SIZE);
    let fb = fragment_frame(&b, 2, MAX_FRAME_SIZE);

    let mut r = FrameReassembler::new();
    assert_eq!(r.push(&fa[0]), None); // start frag_id 1
    assert_eq!(r.push(&fb[0]), None); // interleave a second message, frag_id 2
    let done_b = fb[1..].iter().fold(None, |_, f| r.push(f));
    assert_eq!(done_b, Some(b));
    let done_a = fa[1..].iter().fold(None, |_, f| r.push(f));
    assert_eq!(done_a, Some(a));
}

// Remote-sign codec: SIGN_DATA keeps its chunk through decode (a unit-variant decode would drop
// it), and the two responses pin their wire layouts independent of the server.
#[test]
fn sign_command_and_response_codec() {
    let mut data = vec![CMD_SIGN_DATA];
    data.extend_from_slice(b"payload");
    assert_eq!(
        decode_command(&data).unwrap(),
        CompanionCommand::SignData {
            chunk: b"payload".to_vec()
        }
    );
    assert_eq!(decode_command(&[CMD_SIGN_START]).unwrap(), CompanionCommand::SignStart);
    assert_eq!(
        decode_command(&[CMD_SIGN_FINISH]).unwrap(),
        CompanionCommand::SignFinish
    );

    // SIGN_START reply: code | reserved(0) | max_len(4 LE), where 8192 == 0x2000
    assert_eq!(
        encode_resp_sign_start(8192),
        [RESP_CODE_SIGN_START, 0, 0x00, 0x20, 0x00, 0x00]
    );
    // SIGNATURE reply: code | sig(64)
    let sig = [0xABu8; 64];
    let framed = encode_resp_signature(&sig);
    assert_eq!(framed.len(), 65);
    assert_eq!(framed[0], RESP_CODE_SIGNATURE);
    assert_eq!(&framed[1..], &sig);
}
