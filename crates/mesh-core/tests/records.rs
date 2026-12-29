//! The stored record schemas and their mappings to engine state

extern crate alloc;

use mesh_core::proto::meshcore::advert::Role;
use mesh_core::proto::meshcore::routing::LoopDetect;
use mesh_core::proto::meshcore::state::MAX_CHANNELS;
use mesh_core::proto::meshcore::state::{ContactInfo, contact_name};
use mesh_core::proto::meshcore::{AdvertLocPolicy, LbtMode, NodeSetting, transport};
use mesh_core::records;
use mesh_core::tz::{TzRule, TzSource};
use minicbor::{Decode, Encode};
use records::cbor::{self, Fault};
use records::{
    AdvertRecord, ChannelRecord, ConfigKey, ConfigRecord, ConfigValue, ContactRecord, Error, LatLon, LayoutRecord,
    PathRecord, RECORD_VERSION, Record, RegionEntry, RegionKey, TzState, from_slice, timezone_state, to_slice,
};

/// Encode and read back, through the same slice API the store will use
fn round_trip<'b, T>(record: &T, buf: &'b mut [u8]) -> T
where
    T: Encode<()> + Decode<'b, ()> + Record,
{
    let n = to_slice(record, buf).expect("the record fits");
    from_slice(&buf[..n]).expect("reads back")
}

fn contact() -> ContactRecord {
    ContactRecord {
        version: RECORD_VERSION,
        public_key: [7; 32],
        name: b"alice".to_vec(),
        adv_type: 0x01,
        favourite: true,
        last_advert_ts: 1_700_000_000,
        lastmod: 1_700_000_050,
        position: Some(LatLon {
            lat: 59_437_000,
            lon: 24_745_000,
        }),
        path_hops: Some(2),
        // A 2-hop route at 1-byte hash width: the count above and this must agree
        path: Some(PathRecord {
            hash_size: 1,
            hops: vec![0xAB, 0xCD],
        }),
        last_active: Some(1_700_000_040),
        // Favourite (the low bit, agreeing with `favourite` above) and two telemetry-permission
        // bits, so a round trip that keeps only the favourite is caught here.
        flags: Some(0b1010_0001),
        // A room resume cursor, so the round-trip checks the cursor through flash
        sync_since: Some(1_700_000_030),
    }
}

#[test]
fn every_record_round_trips() {
    let mut buf = [0u8; 512];

    assert_eq!(round_trip(&LayoutRecord::new(), &mut buf), LayoutRecord::new());
    assert_eq!(round_trip(&contact(), &mut buf), contact());

    let channel = ChannelRecord {
        version: RECORD_VERSION,
        index: 3,
        name: b"development".to_vec(),
        secret: [0xAB; 32],
        key_len: 16,
        scope_kind: Some(records::CHANNEL_SCOPE_KEY),
        scope_key: Some(records::RegionKey([7; 16])),
    };
    assert_eq!(round_trip(&channel, &mut buf), channel);
    assert_eq!(
        channel.group().unwrap().scope,
        mesh_core::proto::meshcore::FloodScope::Key([7; 16]),
        "the stored scope is restored on the channel"
    );

    let advert = AdvertRecord {
        version: RECORD_VERSION,
        payload: vec![0x5A; 132],
    };
    assert_eq!(round_trip(&advert, &mut buf), advert);

    // Names and bodies arrive from the mesh unvalidated, so a name that is not UTF-8 is kept as
    // the bytes that arrived rather than the archive losing the record.
    let raw_name = ContactRecord {
        name: vec![0xFF, 0xFE, b'!'],
        ..contact()
    };
    assert_eq!(round_trip(&raw_name, &mut buf), raw_name);
}

/// A `+` channel floods under its own name: `group()` re-derives the region pin from name and key,
/// so a stored scope of `Unscoped` (what a companion write leaves) is overridden, not read back.
#[test]
fn region_pin_overrides_scope() {
    use mesh_core::proto::meshcore::FloodScope;
    // The interop PSK for `+test`, the 16-byte hashtag derivation of the full name
    let mut secret = [0u8; 32];
    secret[..16].copy_from_slice(&[
        0x08, 0x00, 0xa3, 0x52, 0xc8, 0xf9, 0xe7, 0xf9, 0x30, 0xce, 0xd5, 0x4f, 0x4c, 0xaf, 0x31, 0xb8,
    ]);
    let channel = ChannelRecord {
        version: RECORD_VERSION,
        index: 1,
        name: b"+test".to_vec(),
        secret,
        key_len: 16,
        scope_kind: Some(records::CHANNEL_SCOPE_UNSCOPED),
        scope_key: None,
    };
    assert_eq!(
        channel.group().unwrap().scope,
        FloodScope::Pinned(transport::derive_region_key("test")),
        "the region pin overrides the stored Unscoped"
    );
}

/// A companion channel write stores its scope as inherit, so a rewrite that keeps the slot's name
/// and key keeps the stored scope. A changed key is a different channel and keeps its own.
#[test]
fn same_key_rewrite_keeps_scope() {
    let stored = ChannelRecord {
        version: RECORD_VERSION,
        index: 1,
        name: b"development".to_vec(),
        secret: [0xAB; 32],
        key_len: 16,
        scope_kind: Some(records::CHANNEL_SCOPE_KEY),
        scope_key: Some(records::RegionKey([7; 16])),
    };

    // A companion write of the same slot: same name and key, its scope stored as inherit
    let mut rewrite = ChannelRecord {
        scope_kind: None,
        scope_key: None,
        ..stored.clone()
    };
    rewrite.carry_scope_from(&stored);
    assert_eq!(
        (rewrite.scope_kind, rewrite.scope_key),
        (stored.scope_kind, stored.scope_key),
        "a same-key rewrite keeps the stored scope"
    );

    // A changed key is a different channel, so the write's own inherit scope stands
    let mut changed = ChannelRecord {
        secret: [0xCD; 32],
        scope_kind: None,
        scope_key: None,
        ..stored.clone()
    };
    changed.carry_scope_from(&stored);
    assert_eq!(
        (changed.scope_kind, changed.scope_key),
        (None, None),
        "a changed key does not inherit the old scope"
    );

    // A write with an explicit scope keeps it even when the stored record has the same key
    let mut own_scope = ChannelRecord {
        scope_kind: Some(records::CHANNEL_SCOPE_UNSCOPED),
        scope_key: None,
        ..stored.clone()
    };
    own_scope.carry_scope_from(&stored);
    assert_eq!(
        (own_scope.scope_kind, own_scope.scope_key),
        (Some(records::CHANNEL_SCOPE_UNSCOPED), None),
        "a record with its own scope is not overwritten by the stored one"
    );
}

/// A buffer too small for the record is an error, not a truncated record on the flash.
/// A truncated or malformed record is a decode fault, and a definite, indefinite or longer array decodes.
/// `minicbor::Decode` reports the same kind of fault as `from_slice`.
#[test]
fn malformed_records_rejected() {
    let mut buf = [0u8; 8];
    assert!(matches!(to_slice(&contact(), &mut buf), Err(Error::TooLong)));

    let mut buf = [0u8; 512];
    let n = to_slice(&contact(), &mut buf).expect("the record fits");
    for len in 0..n {
        let read = from_slice::<ContactRecord>(&buf[..len]);
        assert!(
            matches!(read, Err(Error::Cbor(Fault::EndOfInput))),
            "{len} of {n} bytes: {read:?}"
        );
        let err = minicbor::decode::<ContactRecord>(&buf[..len]).expect_err("truncated");
        assert!(err.is_end_of_input(), "{len} of {n} bytes: {err}");
    }

    let cases: [(&str, &[u8], Result<(), Fault>); 8] = [
        ("definite array", &[0x82, 1, 1], Ok(())),
        ("indefinite array", &[0x9F, 1, 1, 0xFF], Ok(())),
        ("field of a later build", &[0x83, 1, 1, 0x82, 5, 6], Ok(())),
        (
            "indefinite array without a break",
            &[0x9F, 1, 1],
            Err(Fault::EndOfInput),
        ),
        ("map", &[0xA1, 1, 1], Err(Fault::Invalid)),
        ("required field absent", &[0x81, 1], Err(Fault::Invalid)),
        ("version over 255", &[0x82, 0x19, 1, 0, 1], Err(Fault::Invalid)),
        ("byte string for an integer", &[0x82, 1, 0x41, 1], Err(Fault::Invalid)),
    ];
    for (name, bytes, expected) in cases {
        let read = match from_slice::<LayoutRecord>(bytes) {
            Ok(record) => {
                assert_eq!(record, LayoutRecord::new(), "{name}");
                Ok(())
            }
            Err(Error::Cbor(fault)) => Err(fault),
            Err(err) => panic!("{name}: {err:?}"),
        };
        assert_eq!(read, expected, "{name}");
        let through_minicbor = minicbor::decode::<LayoutRecord>(bytes).map(|_| ()).map_err(Fault::from);
        assert_eq!(through_minicbor, expected, "{name} through minicbor");
    }

    // A skipped element ends where `minicbor` ends it, and a truncated one is `EndOfInput`
    let elements: [&[u8]; 12] = [
        &[0x17],
        &[0x39, 1, 0],
        &[0x1B, 0, 0, 0, 0, 0, 0, 0, 1],
        &[0x43, 1, 2, 3],
        &[0x58, 2, 1, 2],
        &[0x5F, 0x41, 1, 0x42, 1, 2, 0xFF],
        &[0x62, b'a', b'b'],
        &[0x83, 1, 0x82, 2, 3, 0x9F, 4, 0xFF],
        &[0xA2, 1, 0x41, 9, 2, 0x80],
        &[0xBF, 1, 0x9F, 0x9F, 0xFF, 0xFF, 0xFF],
        &[0xC1, 0x1A, 0, 0, 0, 1],
        &[0xF9, 0x3C, 0],
    ];
    for element in elements {
        let followed = [element, &[0x01, 0x02]].concat();
        let mut ours = minicbor::Decoder::new(&followed);
        let mut theirs = ours.clone();
        cbor::skip(&mut ours).expect("skipped");
        theirs.skip().expect("skipped");
        assert_eq!(ours.position(), element.len(), "{element:02X?}");
        assert_eq!(theirs.position(), element.len(), "{element:02X?} in minicbor");
        for len in 0..element.len() {
            let mut cut = minicbor::Decoder::new(&element[..len]);
            assert_eq!(
                cbor::skip(&mut cut),
                Err(Fault::EndOfInput),
                "{len} bytes of {element:02X?}"
            );
        }
    }
    let rejected: [&[u8]; 4] = [&[0x1C], &[0x1F], &[0x82, 1, 0xFF], &[0x81; 64]];
    for element in rejected {
        let mut d = minicbor::Decoder::new(element);
        assert_eq!(cbor::skip(&mut d), Err(Fault::Invalid), "{element:02X?}");
    }
    // A length beyond the remaining input returns `EndOfInput`
    for head in [0x5B, 0x7B, 0x9B, 0xBB] {
        let mut element = [0xFF; 9];
        element[0] = head;
        let mut d = minicbor::Decoder::new(&element);
        assert_eq!(cbor::skip(&mut d), Err(Fault::EndOfInput), "{head:02X}");
    }
}

/// A field this build has but a *later* one dropped comes back as absent rather than as a decode
/// failure, so a downgrade does not brick a device that was upgraded.
#[test]
fn dropped_field_decodes_as_absent() {
    #[derive(Encode, Decode)]
    struct ContactMinus {
        #[n(0)]
        version: u8,
        #[cbor(n(1), with = "minicbor::bytes")]
        public_key: [u8; 32],
        #[cbor(n(2), with = "minicbor::bytes")]
        name: Vec<u8>,
        #[n(3)]
        adv_type: u8,
        #[n(4)]
        favourite: bool,
        #[n(5)]
        last_advert_ts: u32,
        #[n(6)]
        lastmod: u32,
        // 7 (position) is gone, and 8 keeps its index rather than sliding down into it
        #[n(8)]
        path_hops: Option<u8>,
    }

    let mut buf = [0u8; 512];
    let minus = ContactMinus {
        version: RECORD_VERSION,
        public_key: [7; 32],
        name: b"alice".to_vec(),
        adv_type: 0x01,
        favourite: true,
        last_advert_ts: 1_700_000_000,
        lastmod: 1_700_000_050,
        path_hops: Some(2),
    };
    let n = to_slice(&minus, &mut buf).expect("fits");

    let read: ContactRecord = from_slice(&buf[..n]).expect("the missing field is not a failure");
    assert_eq!(read.position, None, "absent, not garbage");
    // The activity stamp is additive too, so a record from before it decodes as absent
    assert_eq!(read.last_active, None);
    // As is the room resume cursor, which the boot restore then folds back as 0: one full replay
    assert_eq!(read.sync_since, None);
    assert_eq!(read.path_hops, Some(2), "index 8 keeps its meaning");
    assert_eq!(read.name, b"alice");
}

/// Each setting is stored under a dedicated key, so writing one twice replaces the prior record
#[test]
fn persistable_settings_round_trip() {
    let settings = [
        NodeSetting::Name(b"node".to_vec()),
        NodeSetting::PathHashMode(2),
        NodeSetting::MultiAcks(1),
        NodeSetting::ManualAdd(true),
        NodeSetting::AutoAdd {
            config: 0x01,
            max_hops: 3,
        },
        NodeSetting::OriginScope(Some([0xAB; 16])),
        NodeSetting::OriginScope(None),
        NodeSetting::HomeRegion(Some([0xCD; 16])),
        NodeSetting::HomeRegion(None),
        NodeSetting::Repeat(false),
        NodeSetting::LoopDetect(LoopDetect::Moderate),
        NodeSetting::FloodMaxUnscoped(4),
        NodeSetting::FloodMaxAdvert(5),
        NodeSetting::RepeatUnrestrictedHops(64),
        NodeSetting::RepeatRestrictPathHashSize(1),
        NodeSetting::OwnerInfo(b"owner".to_vec()),
        NodeSetting::RegionKeys(vec![[1; 16], [2; 16]]),
        NodeSetting::Regions(vec![
            transport::Region::from_name("nl-li").expect("valid region name"),
            transport::Region {
                name: b"eu".to_vec(),
                key: transport::derive_region_key("eu"),
                deny_flood: true,
            },
        ]),
        NodeSetting::RadioParams {
            freq_khz: 869_525,
            spreading_factor: 11,
            bandwidth_khz: 250,
            coding_rate: 5,
        },
        NodeSetting::TxPower(22),
        NodeSetting::AdvertLocation(Some((59_437_000, 24_745_000))),
        NodeSetting::AdvertLocation(None),
        NodeSetting::AdvertLocPolicy(AdvertLocPolicy::Share),
        // Southern-hemisphere rule with a non-default transition time, testing both the rule
        // string and the `TzSource` byte.
        NodeSetting::TimezoneRule {
            rule: TzRule::parse(b"AEST-10AEDT,M10.1.0,M4.1.0/3").expect("a valid rule"),
            source: TzSource::Network,
        },
        // Canonical text exactly `TZ_RULE_MAX` bytes long persists whole, as `parse` rejects
        // any rule whose canonical text would not fit.
        NodeSetting::TimezoneRule {
            rule: TzRule::parse(b"<+ABCDE>-1:1:1<-FGHIJ>-2:2:2,M12.5.6/-166:1:1,M11.5.6/-166")
                .expect("a rule at the canonical length bound"),
            source: TzSource::Manual,
        },
        NodeSetting::Lbt {
            mode: LbtMode::Rssi,
            rssi_threshold: -90,
        },
        NodeSetting::Lbt {
            mode: LbtMode::Cad,
            rssi_threshold: -90,
        },
        #[cfg(feature = "battery-assume")]
        NodeSetting::BatteryAssume(Some(3900)),
        // Off, which differs from an absent record
        #[cfg(feature = "battery-floor")]
        NodeSetting::BatteryFloor(None),
    ];

    let mut buf = [0u8; 512];
    let mut keys = Vec::new();
    for setting in &settings {
        let record = ConfigRecord::from_setting(setting).expect("a persistable setting");
        keys.push(record.value.key());
        let read = round_trip(&record, &mut buf);
        assert_eq!(
            read.value.to_setting(),
            *setting,
            "{setting:?} must come back as itself"
        );
    }

    // Each setting variant maps to a single key regardless of its value: the two `OriginScope`s,
    // the two `HomeRegion`s, the two `AdvertLocation`s, the two `TimezoneRule`s, and the two
    // `Lbt`s each file under one key, so the later write replaces the earlier.
    keys.sort_by_key(|k| format!("{k:?}"));
    keys.dedup();
    assert_eq!(
        keys.len(),
        settings.len() - 5,
        "the repeated settings share their key with themselves and nothing else"
    );
}

/// The stored rule and network preference apply independently, each with its default when absent
#[test]
fn tz_state_from_settings() {
    let eet = TzRule::parse(b"EET-2EEST,M3.5.0/3,M10.5.0/4").expect("a valid rule");
    let ruled = NodeSetting::TimezoneRule {
        rule: eet,
        source: TzSource::Network,
    };
    let off = NodeSetting::TimezoneFollowNetwork(false);
    for (settings, want) in [
        (vec![], TzState::DEFAULT),
        (
            vec![off.clone()],
            TzState {
                follow_network: false,
                ..TzState::DEFAULT
            },
        ),
        (
            vec![ruled.clone(), off],
            TzState {
                rule: eet,
                source: TzSource::Network,
                follow_network: false,
            },
        ),
        (
            vec![ruled],
            TzState {
                rule: eet,
                source: TzSource::Network,
                follow_network: true,
            },
        ),
    ] {
        assert_eq!(timezone_state(&settings), want, "from {settings:?}");
    }
}

/// A transient setting is not persisted: a stored `SendScope` would re-scope floods next boot for a
/// detached app, and a stored `SensedLocation` would wear flash and read stale.
#[test]
fn transient_not_persistable() {
    use mesh_core::proto::meshcore::FloodScope;
    assert!(ConfigRecord::from_setting(&NodeSetting::SendScope(FloodScope::Unscoped)).is_none());
    assert!(ConfigRecord::from_setting(&NodeSetting::SendScope(FloodScope::Key([3; 16]))).is_none());
    assert!(ConfigRecord::from_setting(&NodeSetting::SensedLocation(Some((59_437_000, 24_745_000)))).is_none());
    assert!(ConfigRecord::from_setting(&NodeSetting::SensedLocation(None)).is_none());
}

/// A region table read back is capped at `regions_cap`, so a record a bigger board wrote (or one
/// from before the cap shrank) cannot load more regions into a smaller board than its table holds.
#[test]
fn region_table_capped() {
    let over_cap: Vec<RegionEntry> = (0..mesh_core::budget::REGIONS_CAP + 4)
        .map(|i| RegionEntry {
            name: alloc::format!("r{i}").into_bytes(),
            deny_flood: false,
        })
        .collect();
    match ConfigValue::Regions(over_cap).to_setting() {
        NodeSetting::Regions(regions) => {
            assert_eq!(regions.len(), mesh_core::budget::REGIONS_CAP);
        }
        other => panic!("expected NodeSetting::Regions, got {other:?}"),
    }
}

/// A region entry whose name fails today's naming rules, written by a foreign or future build, is
/// dropped rather than kept with a raw byte key. The entries around it are kept.
#[test]
fn invalid_region_name_dropped() {
    let entries = vec![
        RegionEntry {
            name: b"nl-li".to_vec(),
            deny_flood: false,
        },
        RegionEntry {
            name: b"NOT VALID".to_vec(),
            deny_flood: false,
        },
        RegionEntry {
            name: b"eu".to_vec(),
            deny_flood: true,
        },
    ];
    match ConfigValue::Regions(entries).to_setting() {
        NodeSetting::Regions(regions) => {
            let names: Vec<&[u8]> = regions.iter().map(|r| r.name.as_slice()).collect();
            assert_eq!(names, vec![b"nl-li".as_slice(), b"eu".as_slice()]);
        }
        other => panic!("expected NodeSetting::Regions, got {other:?}"),
    }
}

/// A mode byte from a future build that named a mode this one does not have reads back as the safe
/// value for its setting, the reading that drops or withholds nothing.
#[test]
fn unknown_mode_decodes_safe() {
    // Loop detection modes are stored as fixed numbers in this module, not the enum's declaration order.
    // An unknown number reads as `Off`, the mode that drops no packets.
    assert_eq!(
        ConfigValue::LoopDetect(99).to_setting(),
        NodeSetting::LoopDetect(LoopDetect::Off)
    );
    for (byte, mode) in [
        (0, LoopDetect::Off),
        (1, LoopDetect::Minimal),
        (2, LoopDetect::Moderate),
        (3, LoopDetect::Strict),
    ] {
        assert_eq!(
            ConfigValue::LoopDetect(byte).to_setting(),
            NodeSetting::LoopDetect(mode),
            "byte {byte} is this module's own numbering and must stay so"
        );
    }

    // An unknown LBT mode byte reads back as `None` (LBT off, not the enum variant): a future mode
    // this build cannot evaluate must not be mistaken for a mode it can, so the safe reading is the
    // one that never withholds a frame the radio was always allowed to send.
    assert_eq!(
        ConfigValue::Lbt {
            mode: 7,
            rssi_threshold: -90,
        }
        .to_setting(),
        NodeSetting::Lbt {
            mode: LbtMode::None,
            rssi_threshold: -90,
        }
    );
}

/// An unknown Lbt mode byte has no safe decoding: no single "on" mode (Cad vs Rssi is a board
/// property), so it falls to `None`. `to_setting_checked` drops it instead, and a known mode passes.
#[test]
fn checked_drops_unknown_lbt() {
    assert_eq!(
        ConfigValue::Lbt {
            mode: 7,
            rssi_threshold: -90,
        }
        .to_setting_checked(),
        None
    );
    assert!(matches!(
        ConfigValue::Lbt {
            mode: 1,
            rssi_threshold: -90,
        }
        .to_setting_checked(),
        Some(NodeSetting::Lbt {
            mode: LbtMode::Cad,
            rssi_threshold: -90,
        })
    ));
}

/// The advert-location policy round-trips an unknown byte verbatim on the wire, and must do the
/// same through flash: a policy this build cannot name comes back as the byte set, not the default.
#[test]
fn unknown_policy_round_trips() {
    let setting = NodeSetting::AdvertLocPolicy(AdvertLocPolicy::Unknown(0x7F));
    let record = ConfigRecord::from_setting(&setting).expect("persistable");
    let mut buf = [0u8; 64];
    assert_eq!(round_trip(&record, &mut buf).value.to_setting(), setting);
}

/// The config store keys a setting by a raw byte and the record encodes a CBOR index, and both are the same number.
/// Different numbers would write a setting under one and read it under the other.
/// Renumbering a key makes a device look for its stored setting under the wrong number.
#[test]
fn key_byte_matches_cbor() {
    let mut buf = [0u8; 8];
    for (key, byte) in [
        (ConfigKey::Name, 0),
        (ConfigKey::PathHashMode, 1),
        (ConfigKey::MultiAcks, 2),
        (ConfigKey::ManualAdd, 3),
        (ConfigKey::AutoAdd, 4),
        (ConfigKey::OriginScope, 5),
        (ConfigKey::Repeat, 6),
        (ConfigKey::LoopDetect, 7),
        (ConfigKey::FloodMaxUnscoped, 8),
        (ConfigKey::FloodMaxAdvert, 9),
        (ConfigKey::RepeatUnrestrictedHops, 10),
        (ConfigKey::RepeatRestrictPathHashSize, 11),
        (ConfigKey::OwnerInfo, 12),
        (ConfigKey::RegionKeys, 13),
        (ConfigKey::RadioParams, 14),
        (ConfigKey::TxPower, 15),
        (ConfigKey::AdvertLocation, 16),
        (ConfigKey::AdvertLocPolicy, 17),
        (ConfigKey::Lbt, 19),
        (ConfigKey::LocalAdvertInterval, 20),
        (ConfigKey::SelfAdvertInterval, 21),
        (ConfigKey::Regions, 22),
        (ConfigKey::TimezoneRule, 34),
        (ConfigKey::TimezoneFollowNetwork, 35),
        (ConfigKey::HomeRegion, 36),
    ] {
        let n = to_slice(&key, &mut buf).expect("fits");
        let index: u8 = minicbor::decode(&buf[..n]).expect("an index-only enum stores as its index");
        assert_eq!(key.byte(), byte, "{key:?} is filed under {byte} and must stay there");
        assert_eq!(index, byte, "{key:?} encodes as {index}, not as {byte}");
    }
}

/// `ConfigKey::ALL` lists every key with no gap except bytes 13 (`RegionKeys`) and 18, which are reserved.
/// A board iterates `ALL` to load its config at boot, so a key missing from it is not restored after a reboot.
#[test]
fn key_all_dense() {
    // 32 and 33 are the relay filter's two single-value records
    const SKIPPED_BYTES: &[u8] = if cfg!(feature = "battery-assume") {
        &[13, 18, 32, 33]
    } else {
        // 49 is `BatteryAssume`
        &[13, 18, 32, 33, 49]
    };
    let mut expected = 0u8;
    for key in ConfigKey::ALL {
        while SKIPPED_BYTES.contains(&expected) {
            expected += 1;
        }
        assert_eq!(
            key.byte(),
            expected,
            "ConfigKey::ALL is out of index order at byte {expected}: {key:?}"
        );
        expected += 1;
    }
    let mut buf = [0u8; 4];
    let n = to_slice(&expected, &mut buf).expect("a small int fits");
    assert!(
        minicbor::decode::<ConfigKey>(&buf[..n]).is_err(),
        "byte {expected} decodes to a ConfigKey missing from ConfigKey::ALL"
    );

    const RESERVED_BYTE: u8 = 13;
    let n = to_slice(&RESERVED_BYTE, &mut buf).expect("a small int fits");
    let reserved: ConfigKey = minicbor::decode(&buf[..n]).expect("byte 13 names RegionKeys, which is not in ALL");
    assert_eq!(reserved, ConfigKey::RegionKeys);
    assert!(
        !ConfigKey::ALL.contains(&ConfigKey::RegionKeys),
        "byte {RESERVED_BYTE} is reserved and must never be replayed"
    );
}

/// Names and region keys store as CBOR byte strings, not as arrays of integers: an array takes two
/// bytes for every byte over 0x17, and a length-checked byte string also rejects a region key of
/// the wrong size.
#[test]
fn byte_fields_as_byte_strings() {
    let mut buf = [0u8; 512];

    let short = to_slice(
        &ContactRecord {
            name: vec![b'z'; 8],
            ..contact()
        },
        &mut buf,
    )
    .expect("fits");
    let long = to_slice(
        &ContactRecord {
            name: vec![b'z'; 40],
            ..contact()
        },
        &mut buf,
    )
    .expect("fits");
    assert!(
        long - short <= 33,
        "32 extra name bytes must take about 32 on flash, not 64: took {}",
        long - short
    );

    let n = to_slice(&RegionKey([0xCD; 16]), &mut buf).expect("fits");
    assert!(
        n < 16 + 6,
        "16 bytes plus a short header, not 16 encoded integers: got {n}"
    );
    assert_eq!(
        minicbor::decode::<RegionKey>(&buf[..n]).expect("reads back"),
        RegionKey([0xCD; 16])
    );

    // The stored advert is the raw payload of about 132 bytes.
    // It encodes as a CBOR byte string of about that length, where an integer array would be about double.
    let short = to_slice(
        &AdvertRecord {
            version: RECORD_VERSION,
            payload: vec![0x5A; 8],
        },
        &mut buf,
    )
    .expect("fits");
    let long = to_slice(
        &AdvertRecord {
            version: RECORD_VERSION,
            payload: vec![0x5A; 132],
        },
        &mut buf,
    )
    .expect("fits");
    assert!(
        long - short <= 124 + 2,
        "124 extra advert bytes must take about 124 on flash, not 248: took {}",
        long - short
    );
}

/// The boot reader returns as many contacts as flash stores, and `hot_set` selects those resident in the engine table.
/// All are selected under the cap, and the highest-ranked ones over it.
#[test]
fn hot_set_keeps_highest_ranked() {
    let hot = mesh_core::budget::HOT_CONTACTS;
    let record = |i: usize, favourite: bool, active: u32| {
        let mut c = contact();
        c.public_key = [i as u8; 32];
        c.favourite = favourite;
        c.last_active = Some(active);
        c.path = None;
        c.path_hops = None;
        c
    };

    // Under the cap everything is resident, in the order produced by the reader
    let few: Vec<ContactRecord> = (0..hot).map(|i| record(i, false, 1_000 + i as u32)).collect();
    assert_eq!(records::hot_set(&few, hot), (0..hot).collect::<Vec<_>>());

    // Over it the oldest are left behind, and a favourite is kept however stale
    let mut many = few;
    many[0] = record(0, true, 1); // the stalest record in the set, but pinned
    for i in 0..8 {
        many.push(record(hot + i, false, 1)); // stale strangers, past the cap
    }
    let resident = records::hot_set(&many, hot);
    assert_eq!(resident.len(), hot, "the table takes exactly its resident cap");
    assert!(resident.contains(&0), "a favourite is resident however stale");
    for i in 0..8 {
        assert!(
            !resident.contains(&(hot + i)),
            "the stale strangers stay in flash, unread and undeleted"
        );
    }
}

#[test]
fn contact_rank_order() {
    let rank = records::contact_record_rank;
    let fresh = || {
        let mut base = contact();
        base.favourite = false;
        base.lastmod = 10;
        base.last_active = None;
        base.path = None;
        base
    };
    let base = fresh();

    let mut favourite = fresh();
    favourite.favourite = true;
    favourite.lastmod = 0;
    assert!(rank(&favourite) > rank(&base), "a favourite outranks any recency");

    let mut newer = fresh();
    newer.lastmod = 11;
    assert!(rank(&newer) > rank(&base), "newer lastmod outranks older");

    let mut near = fresh();
    near.path = Some(PathRecord {
        hash_size: 1,
        hops: vec![1],
    });
    let mut far = fresh();
    far.path = Some(PathRecord {
        hash_size: 1,
        hops: vec![1, 2, 3],
    });
    assert!(
        rank(&near) > rank(&far),
        "the shorter route ranks higher on a recency tie"
    );
    assert!(rank(&far) > rank(&base), "any route outranks none");

    // Recency is `last_active`, the last time the node received from or messaged the peer.
    // `lastmod` changes on new advert content and local edits.
    // A peer messaged yesterday therefore outranks one renamed a minute ago that has been silent for a week.
    let mut chatty = fresh();
    chatty.lastmod = 0;
    chatty.last_active = Some(100);
    let mut edited = fresh();
    edited.lastmod = 1_000;
    edited.last_active = Some(50);
    assert!(
        rank(&chatty) > rank(&edited),
        "activity outranks edit time, whichever way lastmod runs"
    );

    // A record written before the field existed decodes `None` and falls back to `lastmod`, so it
    // ranks against records with `last_active` set rather than sorting last.
    let mut legacy = base;
    legacy.lastmod = 100;
    legacy.last_active = None;
    assert_eq!(
        rank(&legacy).1,
        rank(&chatty).1,
        "an old record's lastmod stands in for the activity it never stored"
    );
}

/// A contact keyed on `prefix` (its whole 32 bytes, so the first 8 the fold keys on are distinct)
/// with a chosen rank. `path` is cleared and no activity stored, so rank is favourite-then-lastmod.
fn contact_keyed(prefix: u8, favourite: bool, lastmod: u32) -> ContactRecord {
    ContactRecord {
        public_key: [prefix; 32],
        favourite,
        lastmod,
        path: None,
        path_hops: None,
        last_active: None,
        flags: None,
        ..contact()
    }
}

/// Feed `records` through `ContactFold`, returning kept prefixes, evicted prefixes and total count
fn fold(resident_cap: usize, stored_cap: usize, records: Vec<ContactRecord>) -> (Vec<u8>, Vec<[u8; 8]>, usize) {
    let mut fold = records::ContactFold::new(resident_cap, stored_cap);
    for r in records {
        fold.feed(r);
    }
    let (kept, evicted, held) = fold.finish();
    (kept.iter().map(|c| c.public_key[0]).collect(), evicted, held)
}

/// The RAM tier and the flash tier have separate caps.
/// A record over the RAM cap is stored on flash and loaded on the peer's next DM.
/// Only a record over the flash cap is pruned.
#[test]
fn contact_fold_caps() {
    // The store iterator returns every version of a key that is not yet compacted, newest last.
    // A duplicate replaces the earlier record, so the key has one slot with the latest version.
    let mut dup = records::ContactFold::new(8, 8);
    dup.feed(contact_keyed(0xAA, false, 100));
    dup.feed(contact_keyed(0xAA, true, 200));
    let (kept, evicted, held) = dup.finish();
    assert_eq!(kept.len(), 1, "the same key holds one slot");
    assert_eq!(kept[0].lastmod, 200, "the later record is kept on iteration order");
    assert!(kept[0].favourite);
    assert!(evicted.is_empty(), "an upsert evicts nothing");
    assert_eq!(held, 1, "the partition holds the one contact");

    // RAM holds one, flash holds both: the weaker key is left out of the restore, not deleted
    let (kept, evicted, held) = fold(
        1,
        8,
        vec![contact_keyed(0xAA, true, 100), contact_keyed(0xBB, false, 100)],
    );
    assert_eq!(kept, [0xAA], "only the stronger record is restored");
    assert!(evicted.is_empty(), "the record RAM had no room for stays a contact");
    assert_eq!(held, 2, "flash holds both");

    // Now the flash cap binds too, and the weakest of the three is the one pruned
    let (kept, evicted, held) = fold(
        2,
        2,
        vec![
            contact_keyed(0xAA, true, 100),
            contact_keyed(0xBB, true, 100),
            contact_keyed(0xCC, false, 500),
        ],
    );
    assert_eq!(kept, [0xAA, 0xBB], "the favourites are kept");
    assert_eq!(evicted, [[0xCC; 8]], "the lowest-ranked newcomer is pruned");
    assert_eq!(held, 3, "counted before the prune");

    // A newcomer that outranks the weakest stored record takes its place instead
    let (kept, evicted, _) = fold(
        2,
        2,
        vec![
            contact_keyed(0xAA, true, 100),
            contact_keyed(0xBB, false, 100),
            contact_keyed(0xCC, true, 100),
        ],
    );
    assert_eq!(kept, [0xAA, 0xCC], "the stronger newcomer took the slot");
    assert_eq!(
        evicted,
        [[0xBB; 8]],
        "the weakest stored record is pruned, not the newcomer"
    );

    // At cap, a duplicate of an already-kept key upserts in place rather than pushing a distinct
    // key out of its slot. The eviction path is for a new key that does not fit.
    let (kept, evicted, held) = fold(
        2,
        2,
        vec![
            contact_keyed(0xAA, true, 100),
            contact_keyed(0xBB, true, 100),
            // A second copy of 0xAA arrives with both tiers already at cap
            contact_keyed(0xAA, true, 150),
        ],
    );
    assert_eq!(kept, [0xAA, 0xBB], "both distinct keys are kept");
    assert!(evicted.is_empty(), "an in-place upsert at cap evicts nothing");
    assert_eq!(held, 2);

    // Prunes are settled after the scan, not during it: a key that lost its flash slot early can be
    // superseded by a newer, stronger duplicate later in the same iteration, and `finish` drops
    // from the removal list any key that ended up stored.
    let (kept, evicted, held) = fold(
        1,
        1,
        vec![
            contact_keyed(0xAA, true, 100),
            // A weak 0xCC ranks below the stored 0xAA
            contact_keyed(0xCC, false, 50),
            // Then a newer, stronger 0xCC outranks 0xAA and takes the only slot
            contact_keyed(0xCC, true, 200),
        ],
    );
    assert_eq!(kept, [0xCC], "the strongest version is what RAM restores");
    assert_eq!(
        evicted,
        [[0xAA; 8]],
        "the re-added key is kept and the displaced key is evicted"
    );
    assert_eq!(held, 2, "both keys were on flash before the prune");
}

/// The flash tier ranks by a packed word rather than by keeping records, so that word has to order
/// contacts the same way the tuple the RAM tier ranks by does.
#[test]
fn packed_rank_matches_tuple() {
    let with = |favourite: bool, active: u32, hops: Option<usize>| {
        let mut c = contact();
        c.favourite = favourite;
        c.last_active = Some(active);
        c.path = hops.map(|n| PathRecord {
            hash_size: 1,
            hops: vec![1; n],
        });
        c
    };
    let records = [
        with(false, 0, None),
        with(false, 0, Some(5)),
        with(false, 0, Some(1)),
        with(false, 5, None),
        with(false, u32::MAX, Some(2)),
        with(true, 0, None),
        with(true, u32::MAX, Some(0)),
    ];
    for a in &records {
        for b in &records {
            assert_eq!(
                records::contact_rank_key(a).cmp(&records::contact_rank_key(b)),
                records::contact_record_rank(a).cmp(&records::contact_record_rank(b)),
                "the packed rank and the tuple disagree on a pair"
            );
        }
    }

    // The packed key uses six bits for route depth, so paths past 63 hops rank the same as no path
    assert_eq!(
        records::contact_rank_key(&with(false, 9, Some(70))),
        records::contact_rank_key(&with(false, 9, None)),
    );
}

/// Superseded versions of one contact take a single slot, so they cannot crowd out another contact
#[test]
fn distinct_contacts_fill_slots() {
    let record = |key: u8, lastmod: u32| ContactRecord {
        public_key: [key; 32],
        lastmod,
        ..contact()
    };
    let mut kept = Vec::new();
    for lastmod in 0..10 {
        assert!(records::fold_distinct(&mut kept, record(1, lastmod), 2));
    }
    assert!(records::fold_distinct(&mut kept, record(2, 5), 2));
    assert!(
        !records::fold_distinct(&mut kept, record(3, 5), 2),
        "a third contact is past the cap"
    );
    assert!(
        records::fold_distinct(&mut kept, record(1, 10), 2),
        "a known one still updates"
    );
    let got: Vec<_> = kept.iter().map(|r| (r.public_key[0], r.lastmod)).collect();
    assert_eq!(got, [(1, 10), (2, 5)]);
}

/// Upserts by prefix, so a key's active version replaces the stale copy the scan produced first
#[test]
fn sweep_keeps_weakest_candidates() {
    let entry = |prefix: u8, rank: u64| records::StoredContact {
        prefix: [prefix; 8],
        rank,
    };
    let mut weakest = Vec::new();
    for (prefix, rank) in [(1u8, 50u64), (2, 10), (3, 90), (4, 30)] {
        records::fold_weakest(&mut weakest, entry(prefix, rank), 2);
    }
    let mut picked: Vec<u8> = weakest.iter().map(|e| e.prefix[0]).collect();
    picked.sort_unstable();
    assert_eq!(picked, [2, 4], "the two weakest are the candidates");

    // A later record for the same prefix updates the candidate's rank in place
    let mut weakest = Vec::new();
    records::fold_weakest(&mut weakest, entry(0xAA, 10), 2);
    records::fold_weakest(&mut weakest, entry(0xBB, 20), 2);
    records::fold_weakest(&mut weakest, entry(0xAA, 900), 2);
    assert_eq!(weakest.len(), 2, "the duplicate took no second slot");
    assert_eq!(
        weakest.iter().find(|e| e.prefix[0] == 0xAA).map(|e| e.rank),
        Some(900),
        "the candidate uses the active version's rank"
    );
}

/// Build a test channel record for `index` with `key_len`
fn channel_keyed(index: u8, key_len: u8) -> ChannelRecord {
    ChannelRecord {
        version: RECORD_VERSION,
        index,
        name: b"chan".to_vec(),
        secret: [0xAB; 32],
        key_len,
        scope_kind: None,
        scope_key: None,
    }
}

/// The boot scan returns every version of a channel slot that is not yet compacted, newest last.
/// A duplicate replaces the slot's entry, and distinct slots have separate entries.
/// An index outside `0..MAX_CHANNELS` is dropped.
#[test]
fn channel_fold_upserts() {
    // Fed (slot, value) writes, expected (slot, value) entries, label
    type Case<'a> = (&'a [(u8, u8)], &'a [(u8, u8)], &'a str);
    let cases: [Case; 3] = [
        // A newer write of slot 3 replaces the stale one in place rather than adding a second
        // entry, and a different slot is a distinct entry.
        (
            &[(3, 16), (3, 32), (7, 16)],
            &[(3, 32), (7, 16)],
            "the later record takes its slot and distinct slots coexist",
        ),
        (&[(MAX_CHANNELS as u8, 16)], &[], "a slot past the last is not restored"),
        (
            &[(MAX_CHANNELS as u8, 16), (MAX_CHANNELS as u8 - 1, 16)],
            &[(MAX_CHANNELS as u8 - 1, 16)],
            "the last valid slot is kept",
        ),
    ];
    for (feeds, expected, why) in cases {
        let mut kept = Vec::new();
        for &(index, key_len) in feeds {
            records::fold_channel(&mut kept, channel_keyed(index, key_len), MAX_CHANNELS);
        }
        let slots: Vec<(u8, u8)> = kept.iter().map(|c| (c.index, c.key_len)).collect();
        assert_eq!(slots, expected, "{why}");
    }
}

/// An unmarked store receives the default channels it lacks.
/// A scope patch on a default slot receives the default name and keeps its scope.
/// A marked store with no channels receives none, and a blank store receives every default.
#[test]
fn channel_seed_defaults() {
    let defaults = records::default_channel_records();
    let mut patch = defaults[0].clone();
    patch.name.clear();
    patch.scope_kind = Some(records::CHANNEL_SCOPE_UNSCOPED);
    let mut channels = alloc::vec![channel_keyed(3, 16), patch];

    let seed = records::seed_channels(&mut channels, false, &defaults);
    let mut named_patch = defaults[0].clone();
    named_patch.scope_kind = Some(records::CHANNEL_SCOPE_UNSCOPED);
    assert_eq!(
        seed.writes,
        [named_patch.clone(), defaults[1].clone()],
        "the patch is named and keeps its scope, and the missing default is written"
    );
    assert!(seed.mark);
    assert_eq!(
        channels,
        [named_patch, defaults[1].clone(), channel_keyed(3, 16)],
        "the table is in slot order"
    );

    let mut emptied = Vec::new();
    let seed = records::seed_channels(&mut emptied, true, &defaults);
    assert!(
        emptied.is_empty() && seed == records::ChannelSeed::default(),
        "a marked store whose user deleted every channel gains nothing"
    );

    let mut blank = Vec::new();
    let seed = records::seed_channels(&mut blank, false, &defaults);
    assert_eq!(blank, defaults);
    assert_eq!(seed.writes, defaults, "a blank store writes every default");
    assert!(seed.mark);
}

fn contact_info(pk: [u8; 32], name: &[u8]) -> ContactInfo {
    ContactInfo {
        public_key: pk,
        name: contact_name(name),
        role: Role::Chat,
        flags: 0,
        last_advert_ts: 0,
        gps: None,
        lastmod: 0,
        last_seen: 0,
        last_active: None,
        last_dm_secs: None,
        sync_since: 0,
        shared_secret: None,
        out_path: None,
        advert_payload: None,
    }
}

#[test]
fn flags_byte_round_trip() {
    let mut c = contact_info([1; 32], b"alice");
    c.flags = 0b1010_0001;
    let stored = records::to_contact_record(&c);
    assert_eq!(stored.flags, Some(0b1010_0001));
    assert!(stored.favourite, "the low bit sets the keep ordering");
    assert_eq!(records::to_contact_snapshot(&stored).flags, 0b1010_0001);

    // Records written before the full flags byte was persisted only hold the favourite bit
    for (favourite, want) in [(true, 1), (false, 0)] {
        let older = ContactRecord {
            flags: None,
            favourite,
            ..records::to_contact_record(&c)
        };
        assert_eq!(
            records::to_contact_snapshot(&older).flags,
            want,
            "favourite {favourite}"
        );
    }
}
