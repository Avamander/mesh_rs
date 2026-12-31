use super::super::header::{Frame, Path, PayloadType, RouteType};
use super::super::transport::{calc_transport_code, region_key};
use super::*;
use alloc::vec;

fn our_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    k[0] = 0xAB;
    k[1] = 0xCD;
    k
}

fn repeater() -> ForwardPolicy<'static> {
    ForwardPolicy {
        repeat_enabled: true,
        ..ForwardPolicy::default()
    }
}

/// Each hop cap binds at its own boundary: advert-only, unscoped-only, general, and the 6-bit
/// ceiling.
#[test]
fn hop_caps() {
    let plain = |payload_type: PayloadType, hop_count: usize| Frame {
        route: RouteType::Flood,
        payload_type: payload_type as u8,
        version: 0,
        transport_codes: None,
        path: Path::new(1, (0..hop_count as u8).collect()).unwrap(),
        payload: vec![1, 2, 3],
    };
    let base = repeater();
    let advert_cap = ForwardPolicy {
        flood_max_advert: 8,
        ..repeater()
    };
    let flood_max_3 = ForwardPolicy {
        flood_max: 3,
        ..repeater()
    };
    let unscoped_0 = ForwardPolicy {
        flood_max_unscoped: 0,
        ..repeater()
    };
    let unscoped_3 = ForwardPolicy {
        flood_max_unscoped: 3,
        ..repeater()
    };

    let cases: [(&str, &ForwardPolicy, PayloadType, usize, bool); 10] = [
        ("an advert at its own cap", &advert_cap, PayloadType::Advert, 8, false),
        (
            "the advert cap does not bind another flooded type",
            &advert_cap,
            PayloadType::TxtMsg,
            8,
            true,
        ),
        (
            "an empty-path flood under the default cap",
            &base,
            PayloadType::TxtMsg,
            0,
            true,
        ),
        (
            "one hop under the structural ceiling",
            &base,
            PayloadType::TxtMsg,
            62,
            true,
        ),
        ("at the structural ceiling", &base, PayloadType::TxtMsg, 63, false),
        (
            "under an explicit flood_max",
            &flood_max_3,
            PayloadType::TxtMsg,
            2,
            true,
        ),
        ("at an explicit flood_max", &flood_max_3, PayloadType::TxtMsg, 3, false),
        (
            "an unscoped cap of zero denies every plain flood",
            &unscoped_0,
            PayloadType::TxtMsg,
            0,
            false,
        ),
        ("under the unscoped cap", &unscoped_3, PayloadType::TxtMsg, 2, true),
        ("at the unscoped cap", &unscoped_3, PayloadType::TxtMsg, 3, false),
    ];

    for (label, policy, payload_type, hop_count, forwards) in cases {
        let fwd = forward(policy, plain(payload_type, hop_count), &our_key());
        assert_eq!(fwd.is_some(), forwards, "{label}");
        if let Some(f) = fwd {
            assert_eq!(
                usize::from(f.path.hop_count()),
                hop_count + 1,
                "{label}: our own hash is appended"
            );
            assert_eq!(f.path.hops()[hop_count], 0xAB, "{label}");
            assert!(f.serialize().is_ok(), "{label}");
        }
    }

    // A region-matched TRANSPORT_FLOOD four hops deep forwards despite the unscoped cap of 3,
    // while the wildcard code 0 is capped as unscoped from three hops.
    let payload = vec![0x03, 0x55, 0xC9];
    let payload_type = PayloadType::GrpTxt as u8;
    let key = region_key("#nl-li");
    let code = calc_transport_code(&key, payload_type, &payload);
    let scoped_keys = [key];
    let scoped = ForwardPolicy {
        flood_max_unscoped: 3,
        transport_keys: &scoped_keys,
        ..repeater()
    };
    let frame = Frame {
        route: RouteType::TransportFlood,
        payload_type,
        version: 0,
        transport_codes: Some([code, 0]),
        path: Path::new(1, vec![0x10, 0x11, 0x12, 0x13]).unwrap(),
        payload,
    };
    assert_eq!(frame.path.hop_count(), 4);
    let wildcard = |hops: Vec<u8>| Frame {
        route: RouteType::TransportFlood,
        payload_type,
        version: 0,
        transport_codes: Some([0, 0]),
        path: Path::new(1, hops).unwrap(),
        payload: frame.payload.clone(),
    };
    assert!(
        forward(&scoped, wildcard(vec![0x10, 0x11, 0x12]), &our_key()).is_none(),
        "the wildcard is capped at flood_max_unscoped"
    );
    assert!(
        forward(&scoped, wildcard(vec![0x10, 0x11]), &our_key()).is_some(),
        "the wildcard forwards under flood_max_unscoped"
    );
    assert!(
        forward(&scoped, frame, &our_key()).is_some(),
        "a region-scoped transport flood ignores flood_max_unscoped"
    );
}

/// Dropped iff our hash appears >= the mode's threshold: Minimal 4, Moderate 2, Strict 1, Off
/// never.
#[test]
fn loop_detect_thresholds() {
    let key = our_key(); // prefix 0xAB, 0xCD
    // Our hash `n` times, plus a non-self filler hop so a non-looped path still has content
    let flood_with_self = |hash_size: u8, n: usize| {
        let ours = &key[..hash_size as usize];
        let mut hops = Vec::new();
        for _ in 0..n {
            hops.extend_from_slice(ours);
        }
        hops.extend_from_slice(&[0x11, 0x22][..hash_size as usize]);
        Frame {
            route: RouteType::Flood,
            payload_type: PayloadType::TxtMsg as u8,
            version: 0,
            transport_codes: None,
            path: Path::new(hash_size, hops).unwrap(),
            payload: vec![1, 2, 3],
        }
    };
    for hash_size in [1u8, 2] {
        let forwards = |mode: LoopDetect, n: usize| {
            let policy = ForwardPolicy {
                loop_detect: mode,
                ..repeater()
            };
            forward(&policy, flood_with_self(hash_size, n), &key).is_some()
        };
        for (mode, threshold) in [
            (LoopDetect::Minimal, 4),
            (LoopDetect::Moderate, 2),
            (LoopDetect::Strict, 1),
        ] {
            assert!(
                forwards(mode, threshold - 1),
                "{mode:?} must forward below its threshold ({hash_size}-byte hash)"
            );
            assert!(
                !forwards(mode, threshold),
                "{mode:?} must drop at its threshold ({hash_size}-byte hash)"
            );
        }
        // Off forwards whatever the count of our hash
        assert!(forwards(LoopDetect::Off, 5));
    }
}

/// Loop detection compares whole hash chunks rather than byte overlap, so a hop sharing only our
/// first byte does not count.
#[test]
fn loop_detect_chunk_exact() {
    let key = our_key(); // 2-byte prefix [0xAB, 0xCD]
    let strict = ForwardPolicy {
        loop_detect: LoopDetect::Strict,
        ..repeater()
    };
    let two_byte = |hops: Vec<u8>| Frame {
        route: RouteType::Flood,
        payload_type: PayloadType::TxtMsg as u8,
        version: 0,
        transport_codes: None,
        path: Path::new(2, hops).unwrap(),
        payload: vec![9],
    };
    // First byte matches (0xAB) but the second differs (0x99): not us, so it forwards
    assert!(forward(&strict, two_byte(vec![0xAB, 0x99]), &key).is_some());
    // A full 2-byte match is a loop, so it is dropped
    assert!(forward(&strict, two_byte(vec![0xAB, 0xCD]), &key).is_none());
}

/// Past `repeat_unrestricted_hops`, the distant-node restriction drops an unscoped FLOOD and a
/// packet narrower than `repeat_restrict_path_hash_size`. Defaults (64, 1) are a no-op.
#[test]
fn distant_node_restriction() {
    let plain = |hops: u8| Frame {
        route: RouteType::Flood,
        payload_type: PayloadType::TxtMsg as u8,
        version: 0,
        transport_codes: None,
        path: Path::new(1, (0..hops).collect()).unwrap(),
        payload: vec![1, 2, 3],
    };
    // Defaults: a deep plain flood is still forwarded (no restriction)
    assert!(forward(&repeater(), plain(5), &our_key()).is_some());

    // Restrict past 2 hops and require 2-byte hashes
    let restricted = ForwardPolicy {
        repeat_unrestricted_hops: 2,
        repeat_restrict_path_hash_size: 2,
        ..repeater()
    };
    // At/under the threshold: unaffected
    assert!(forward(&restricted, plain(2), &our_key()).is_some());
    // A distant plain (unscoped) flood is dropped: regions required
    assert!(forward(&restricted, plain(3), &our_key()).is_none());

    // A distant region-scoped flood is checked against its hash width, here one matching #nl-li
    let payload = vec![0x03, 0x55, 0xC9];
    let payload_type = PayloadType::GrpTxt as u8;
    let key = region_key("#nl-li");
    let code = calc_transport_code(&key, payload_type, &payload);
    let keys = [key];
    let scoped = ForwardPolicy {
        repeat_unrestricted_hops: 2,
        repeat_restrict_path_hash_size: 2,
        transport_keys: &keys,
        ..repeater()
    };
    let scoped_flood = |hash_size: u8, hops: &[u8]| Frame {
        route: RouteType::TransportFlood,
        payload_type,
        version: 0,
        transport_codes: Some([code, 0]),
        path: Path::new(hash_size, hops.to_vec()).unwrap(),
        payload: payload.clone(),
    };
    // 3 hops of 2-byte hashes: region and wide hash, so forwarded
    let wide = scoped_flood(2, &[0x10, 0x11, 0x12, 0x13, 0x14, 0x15]);
    assert_eq!(wide.path.hop_count(), 3);
    assert!(
        forward(&scoped, wide, &our_key()).is_some(),
        "a distant region flood with a wide hash still forwards"
    );
    // 3 hops of 1-byte hashes: narrower than the minimum, so dropped even though it is scoped
    let narrow = scoped_flood(1, &[0x10, 0x11, 0x12]);
    assert_eq!(narrow.path.hop_count(), 3);
    assert!(
        forward(&scoped, narrow, &our_key()).is_none(),
        "a distant 1-byte-hash flood is dropped"
    );
}

/// A TRANSPORT_FLOOD forwards only when its code matches a configured region key, else dropped
#[test]
fn transport_flood_scoped() {
    let payload = [0x03, 0x55, 0xC9];
    let payload_type = PayloadType::GrpTxt as u8;
    let key = region_key("#nl-li");
    let code = calc_transport_code(&key, payload_type, &payload);
    let frame = |transport_codes| Frame {
        route: RouteType::TransportFlood,
        payload_type,
        version: 0,
        transport_codes,
        path: Path::empty(1).unwrap(),
        payload: payload.to_vec(),
    };
    let scoped_frame = || frame(Some([code, 0]));
    let wildcard = || frame(Some([0, 0]));

    // Configured for #nl-li, so forwarded with our hash appended
    let scoped_keys = [key];
    let scoped = ForwardPolicy {
        transport_keys: &scoped_keys,
        // even with unscoped floods denied, a matching scoped flood is allowed
        flood_max_unscoped: 0,
        ..repeater()
    };
    let fwd = forward(&scoped, scoped_frame(), &our_key()).expect("matching region forwards");
    assert_eq!(fwd.path.hop_count(), 1);

    // Configured for a different region, so dropped
    let other_keys = [region_key("#usa")];
    let other = ForwardPolicy {
        transport_keys: &other_keys,
        ..repeater()
    };
    assert!(forward(&other, scoped_frame(), &our_key()).is_none());

    // No keys configured, so dropped
    assert!(forward(&repeater(), scoped_frame(), &our_key()).is_none());

    // Missing transport codes on a transport-routed frame are dropped without a panic
    assert!(forward(&scoped, frame(None), &our_key()).is_none());

    // The wildcard code 0 relays under any key set, but as unscoped traffic plain flood denial
    // and flood_max both bind it.
    assert!(
        forward(&scoped, wildcard(), &our_key()).is_none(),
        "the wildcard is dropped with plain floods denied"
    );
    let fwd = forward(&repeater(), wildcard(), &our_key()).expect("the wildcard relays with no key configured");
    assert_eq!(fwd.path.hop_count(), 1);
    let capped = ForwardPolicy {
        flood_max: 0,
        ..repeater()
    };
    assert!(
        forward(&capped, wildcard(), &our_key()).is_none(),
        "flood_max still binds the wildcard"
    );
}

#[test]
fn routable_types_repeated() {
    let key = our_key();
    let mk = |pt: u8| Frame {
        route: RouteType::Flood,
        payload_type: pt,
        version: 0,
        transport_codes: None,
        path: Path::empty(1).unwrap(),
        payload: vec![1, 2, 3],
    };
    // Routable types are repeated
    for pt in [
        PayloadType::Req,
        PayloadType::Response,
        PayloadType::TxtMsg,
        PayloadType::Ack,
        PayloadType::Advert,
        PayloadType::GrpTxt,
        PayloadType::GrpData,
        PayloadType::AnonReq,
        PayloadType::Path,
    ] {
        assert!(
            forward(&repeater(), mk(pt as u8), &key).is_some(),
            "{pt:?} is routable and must be repeated"
        );
    }
    // These types are not routable, so a repeater drops them on the flood path
    for pt in [
        PayloadType::Control,
        PayloadType::RawCustom,
        PayloadType::Trace,
        PayloadType::Multipart,
    ] {
        assert!(
            forward(&repeater(), mk(pt as u8), &key).is_none(),
            "{pt:?} must not be re-flooded"
        );
    }
    // Unknown/reserved nibbles (no PayloadType) are dropped too
    assert!(
        forward(&repeater(), mk(0x0C), &key).is_none(),
        "unknown payload type must not be re-flooded"
    );
}

/// A DIRECT frame whose leading hop matches our prefix is relayed with that hop removed,
/// whatever its type, since the flood-only gate does not apply to DIRECT.
/// Only TRACE is excluded
/// (SNR bytes, not hashes).
#[test]
fn direct_relays_by_next_hop() {
    let mk = |pt: u8, payload: Vec<u8>| Frame {
        route: RouteType::Direct,
        payload_type: pt,
        version: 0,
        transport_codes: None,
        path: Path::new(2, vec![0xAB, 0xCD]).unwrap(), // leading hop matches our_key() prefix
        payload,
    };
    for pt in [
        PayloadType::TxtMsg as u8,
        PayloadType::RawCustom as u8,
        PayloadType::Control as u8,
        0x0E, // an unknown/reserved payload nibble
    ] {
        let fwd = forward(&repeater(), mk(pt, vec![1, 2, 3]), &our_key())
            .unwrap_or_else(|| panic!("DIRECT type {pt:#x} must be relayed by next-hop match"));
        assert_eq!(fwd.path.hop_count(), 0, "our matched hop is removed for {pt:#x}");
        assert!(fwd.path.hops().is_empty());
    }

    // An ACK is relayed as plain DIRECT, while other types and undecoded versions keep their transport codes
    for (pt, version, want) in [
        (PayloadType::Ack, 0, (RouteType::Direct, None)),
        (PayloadType::TxtMsg, 0, (RouteType::TransportDirect, Some([7, 8]))),
        (PayloadType::Ack, 1, (RouteType::TransportDirect, Some([7, 8]))),
    ] {
        let mut frame = mk(pt as u8, vec![1, 2, 3, 4]);
        frame.route = RouteType::TransportDirect;
        frame.transport_codes = Some([7, 8]);
        frame.version = version;
        let fwd = forward(&repeater(), frame, &our_key()).unwrap();
        assert_eq!((fwd.route, fwd.transport_codes), want, "{pt:?} v{version}");
    }

    // The trace handler processes TRACE, so it is never generically relayed, even when the hop
    // matches our prefix.
    let trace = mk(PayloadType::Trace as u8, vec![0u8; 9]); // a minimal trace header
    assert!(forward(&repeater(), trace, &our_key()).is_none());
}

/// A DIRECT MULTIPART is never relayed whole.
/// An ACK inner re-sends as a plain ACK, and other inner types are dropped.
#[test]
fn direct_multipart_ack_resent() {
    let mk = |ctrl: u8, body: &[u8]| {
        let mut payload = vec![ctrl];
        payload.extend_from_slice(body);
        Frame {
            route: RouteType::Direct,
            payload_type: PayloadType::Multipart as u8,
            version: 0,
            transport_codes: None,
            path: Path::new(2, vec![0xAB, 0xCD, 0x11, 0x22]).unwrap(),
            payload,
        }
    };
    // remaining=2, ACK inner: forwarded as a plain ACK of the inner bytes, hop advanced
    let ctrl = (2 << 4) | PayloadType::Ack as u8;
    let fwd = forward(&repeater(), mk(ctrl, &[0xDE, 0xAD, 0xBE, 0xEF]), &our_key()).unwrap();
    assert_eq!(fwd.payload_type, PayloadType::Ack as u8);
    assert_eq!(fwd.payload, vec![0xDE, 0xAD, 0xBE, 0xEF]);
    assert!(fwd.route.is_direct());
    assert_eq!(fwd.path.hops(), [0x11, 0x22], "our matched hop is removed");
    // an ACK inner short of a CRC is dropped
    assert!(forward(&repeater(), mk(ctrl, &[0xDE, 0xAD]), &our_key()).is_none());
    // a non-ACK inner is dropped, not relayed
    let txt_ctrl = (1 << 4) | PayloadType::TxtMsg as u8;
    assert!(forward(&repeater(), mk(txt_ctrl, &[1, 2, 3, 4]), &our_key()).is_none());
    // an undecoded version is relayed whole
    let mut v1 = mk(ctrl, &[0xDE, 0xAD, 0xBE, 0xEF]);
    v1.version = 1;
    let whole = (v1.payload_type, v1.payload.clone());
    let fwd = forward(&repeater(), v1, &our_key()).unwrap();
    assert_eq!((fwd.payload_type, fwd.payload), whole);
}
