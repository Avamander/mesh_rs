//! Standard CBOR forms accepted and rejected by the `records::cbor` decoding helpers, exercised through
//! production record types.

use mesh_core::records::{
    ChannelRecord, ConfigRecord, ConfigValue, ContactRecord, LatLon, PathRecord, RECORD_VERSION, RegionEntry, RegionKey,
};
use minicbor::decode::Error;
use minicbor::{Decode, Decoder, Encoder};

/// Trailing array elements of every CBOR major type, plus indefinite arrays, null and a float
const EXTRAS: [&[u8]; 10] = [
    &[0x18, 0x2A],
    &[0x38, 0x63],
    &[0x43, 0xDE, 0xAD, 0xBE],
    &[0x62, b'h', b'i'],
    &[0x82, 0x01, 0x81, 0x02],
    &[0x9F, 0x01, 0xFF],
    &[0xA1, 0x01, 0xF5],
    &[0xC1, 0x1A, 0x51, 0x4B, 0x67, 0xB0],
    &[0xFA, 0x47, 0xC3, 0x50, 0x00],
    &[0xF6],
];

/// Decode `bytes` as one `T` and require the item to span the whole buffer
fn decode_whole<'b, T: Decode<'b, ()>>(bytes: &'b [u8]) -> Result<T, Error> {
    let mut d = Decoder::new(bytes);
    let value = d.decode::<T>()?;
    assert_eq!(d.position(), bytes.len(), "item length on {bytes:02x?}");
    Ok(value)
}

/// `ChannelRecord` fields 0 to 4 followed by `tail`, in a definite array of `5 + tail_items` elements
fn channel(tail_items: u64, tail: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut e = Encoder::new(&mut buf);
    e.array(5 + tail_items).unwrap();
    e.u8(RECORD_VERSION).unwrap().u8(1).unwrap().bytes(b"pub").unwrap();
    e.bytes(&[0x55; 32]).unwrap().u8(16).unwrap();
    buf.extend_from_slice(tail);
    buf
}

/// `[RECORD_VERSION, value]` as a `ConfigRecord` around an already encoded enum wrapper
fn config_record(wrapper: &[u8]) -> Vec<u8> {
    let mut buf = vec![0x82, RECORD_VERSION];
    buf.extend_from_slice(wrapper);
    buf
}

/// The `[variant_index, payload]` wrapper of `value` as an indefinite array with `extra` before the break
fn indefinite_wrapper(value: &ConfigValue, extra: &[u8]) -> Vec<u8> {
    let definite = minicbor::to_vec(value).unwrap();
    assert_eq!(definite[0], 0x82);
    let mut out = vec![0x9F];
    out.extend_from_slice(&definite[1..]);
    out.extend_from_slice(extra);
    out.push(0xFF);
    out
}

fn sample_contact() -> ContactRecord {
    ContactRecord {
        version: RECORD_VERSION,
        public_key: [0x12; 32],
        name: b"alice".to_vec(),
        adv_type: 1,
        favourite: true,
        last_advert_ts: 1_700_000_000,
        lastmod: 1_700_000_050,
        position: Some(LatLon {
            lat: 59_437_000,
            lon: 24_745_000,
        }),
        path_hops: Some(2),
        path: Some(PathRecord {
            hash_size: 2,
            hops: vec![1, 2, 3, 4],
        }),
        last_active: Some(1_700_000_040),
        flags: Some(0x81),
        sync_since: Some(1_700_000_010),
    }
}

/// Values covering every payload arm in `ConfigValue::decode`
fn sample_config_values() -> Vec<ConfigValue> {
    vec![
        ConfigValue::Name(b"node-1".to_vec()),
        ConfigValue::PathHashMode(2),
        ConfigValue::ManualAdd(true),
        ConfigValue::DevicePin(123_456),
        ConfigValue::AutoAdd {
            config: 0x55,
            max_hops: 7,
        },
        ConfigValue::OriginScope(Some(RegionKey([0x11; 16]))),
        ConfigValue::RegionKeys(vec![RegionKey([1; 16]), RegionKey([2; 16])]),
        ConfigValue::RadioParams {
            freq_khz: 869_525,
            spreading_factor: 11,
            bandwidth_khz: 250_000,
            coding_rate: 5,
        },
        ConfigValue::TxPower(i8::MIN),
        ConfigValue::AdvertLocation(Some(LatLon {
            lat: -59_437_000,
            lon: 24_745_000,
        })),
        ConfigValue::Lbt {
            mode: 1,
            rssi_threshold: -115,
        },
        ConfigValue::LocalAdvertInterval(Some(u64::MAX)),
        ConfigValue::Regions(vec![RegionEntry {
            name: b"eu".to_vec(),
            deny_flood: true,
        }]),
        ConfigValue::CadPin(None),
        ConfigValue::TimezoneRule {
            rule: b"EET-2EEST,M3.5.0/3,M10.5.0/4".to_vec(),
            source: 2,
        },
        ConfigValue::GnssAcquisition {
            periodic: true,
            first_fix_secs: 90,
        },
    ]
}

#[test]
fn definite_indefinite_and_trailing_elements_decode_alike() {
    let want = LatLon { lat: 1, lon: -2 };
    let mut forms = vec![vec![0x82, 0x01, 0x21], vec![0x9F, 0x01, 0x21, 0xFF]];
    for extra in EXTRAS {
        let mut definite = vec![0x83, 0x01, 0x21];
        definite.extend_from_slice(extra);
        forms.push(definite);
        let mut indefinite = vec![0x9F, 0x01, 0x21];
        indefinite.extend_from_slice(extra);
        indefinite.push(0xFF);
        forms.push(indefinite);
    }
    for bytes in forms {
        assert_eq!(decode_whole::<LatLon>(&bytes).unwrap(), want, "{bytes:02x?}");
    }
}

#[test]
fn optional_slots_accept_absence_and_null() {
    let mut key = vec![0x81, 0x50];
    key.extend_from_slice(&[7; 16]);
    let mut kind_and_key = vec![0x02];
    kind_and_key.extend_from_slice(&key);
    // Trailing fields after the scope slots, their count, and the expected `scope_kind` and `scope_key`
    type Row<'a> = (&'a [u8], u64, Option<u8>, Option<RegionKey>);
    let rows: [Row; 5] = [
        (&[], 0, None, None),
        (&[0xF6, 0xF6], 2, None, None),
        (&[0x02], 1, Some(2), None),
        (&[0xF6, 0xF6, 0x62, b'h', b'i'], 3, None, None),
        (kind_and_key.as_slice(), 2, Some(2), Some(RegionKey([7; 16]))),
    ];
    for (tail, items, kind, key) in rows {
        let bytes = channel(items, tail);
        let record = decode_whole::<ChannelRecord>(&bytes).unwrap();
        assert_eq!((record.scope_kind, record.scope_key), (kind, key), "{bytes:02x?}");
    }
}

#[test]
fn enum_wrapper_accepts_definite_and_indefinite_forms() {
    for value in sample_config_values() {
        let definite = minicbor::to_vec(&value).unwrap();
        let mut extended = vec![0x83];
        extended.extend_from_slice(&definite[1..]);
        extended.extend_from_slice(EXTRAS[3]);
        let forms = [
            definite,
            extended,
            indefinite_wrapper(&value, &[]),
            indefinite_wrapper(&value, EXTRAS[5]),
        ];
        for wrapper in forms {
            let bytes = config_record(&wrapper);
            assert_eq!(
                decode_whole::<ConfigRecord>(&bytes).unwrap().value,
                value,
                "{bytes:02x?}"
            );
        }
    }
}

#[test]
fn malformed_fields_are_rejected_without_end_of_input() {
    fn lat_lon(b: &[u8]) -> Option<Error> {
        minicbor::decode::<LatLon>(b).err()
    }
    fn config(b: &[u8]) -> Option<Error> {
        minicbor::decode::<ConfigRecord>(b).err()
    }
    fn region_key(b: &[u8]) -> Option<Error> {
        minicbor::decode::<RegionKey>(b).err()
    }
    let mut short_key = vec![0x81, 0x4F];
    short_key.extend_from_slice(&[0xAB; 15]);
    let mut long_key = vec![0x81, 0x51];
    long_key.extend_from_slice(&[0xAB; 17]);
    type Row = (&'static str, Vec<u8>, fn(&[u8]) -> Option<Error>);
    let rows: [Row; 10] = [
        ("null in a required slot", vec![0x82, 0xF6, 0x01], lat_lon),
        ("required field past the array end", vec![0x81, 0x01], lat_lon),
        ("i32 overflow", vec![0x82, 0x1A, 0x80, 0, 0, 0, 0x01], lat_lon),
        (
            "u8 overflow",
            config_record(&[0x82, 0x01, 0x81, 0x19, 0x01, 0x00]),
            config,
        ),
        ("i8 underflow", config_record(&[0x82, 0x0F, 0x81, 0x38, 0x80]), config),
        ("negative unsigned", config_record(&[0x82, 0x01, 0x81, 0x20]), config),
        ("15-byte RegionKey", short_key, region_key),
        ("17-byte RegionKey", long_key, region_key),
        ("definite wrapper without payload", config_record(&[0x81, 0x01]), config),
        (
            "indefinite wrapper without payload",
            config_record(&[0x9F, 0x01, 0xFF]),
            config,
        ),
    ];
    for (label, bytes, decode) in rows {
        let e = decode(&bytes).unwrap_or_else(|| panic!("{label} decoded"));
        assert!(!e.is_end_of_input(), "{label}");
    }
}

#[test]
fn truncation_reports_end_of_input() {
    let channel = minicbor::to_vec(ChannelRecord {
        version: RECORD_VERSION,
        index: 2,
        name: b"dev".to_vec(),
        secret: [0x33; 32],
        key_len: 16,
        scope_kind: Some(2),
        scope_key: Some(RegionKey([0x77; 16])),
    })
    .unwrap();
    let contact = minicbor::to_vec(sample_contact()).unwrap();
    let regions = ConfigValue::Regions(vec![RegionEntry {
        name: b"eu".to_vec(),
        deny_flood: false,
    }]);
    let definite_config = config_record(&minicbor::to_vec(&regions).unwrap());
    let indefinite_config = config_record(&indefinite_wrapper(&regions, EXTRAS[4]));
    let lat_lon = [0x9F, 0x01, 0x21, 0xFF];

    for len in 0..lat_lon.len() {
        assert!(
            minicbor::decode::<LatLon>(&lat_lon[..len])
                .unwrap_err()
                .is_end_of_input()
        );
    }
    for len in 0..channel.len() {
        assert!(
            minicbor::decode::<ChannelRecord>(&channel[..len])
                .unwrap_err()
                .is_end_of_input()
        );
    }
    for len in 0..contact.len() {
        assert!(
            minicbor::decode::<ContactRecord>(&contact[..len])
                .unwrap_err()
                .is_end_of_input()
        );
    }
    for config in [definite_config, indefinite_config] {
        for len in 0..config.len() {
            let e = minicbor::decode::<ConfigRecord>(&config[..len]).unwrap_err();
            assert!(e.is_end_of_input(), "len={len} of {config:02x?}");
        }
    }
}

/// CBOR header bytes substituted at every position of a seed
const TOKENS: [u8; 18] = [
    0x00, 0x17, 0x18, 0x1B, 0x20, 0x38, 0x40, 0x5B, 0x80, 0x9B, 0x9F, 0xA1, 0xC1, 0xF4, 0xF5, 0xF6, 0xFB, 0xFF,
];

/// Run `decode` over every prefix of `seed`, every single-bit flip, every byte replaced by each of `TOKENS`,
/// and a `2^64 - 1` element array header inserted at every offset.
fn mutate_all(seed: &[u8], decode: fn(&[u8])) {
    for len in 0..seed.len() {
        decode(&seed[..len]);
    }
    let mut buf = seed.to_vec();
    for i in 0..seed.len() {
        for bit in 0..8 {
            buf[i] = seed[i] ^ (1 << bit);
            decode(&buf);
        }
        for token in TOKENS {
            buf[i] = token;
            decode(&buf);
        }
        buf[i] = seed[i];
    }
    for i in 0..=seed.len() {
        let mut v = seed.to_vec();
        v.splice(i..i, [0x9B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        decode(&v);
    }
}

#[test]
fn mutated_records_decode_without_panic() {
    fn config(b: &[u8]) {
        let _ = minicbor::decode::<ConfigRecord>(b);
    }
    fn contact(b: &[u8]) {
        let _ = minicbor::decode::<ContactRecord>(b);
    }
    for value in sample_config_values() {
        mutate_all(&config_record(&minicbor::to_vec(&value).unwrap()), config);
        mutate_all(&config_record(&indefinite_wrapper(&value, &[])), config);
    }
    mutate_all(&minicbor::to_vec(sample_contact()).unwrap(), contact);
}
