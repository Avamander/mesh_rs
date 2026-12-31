use super::*;
use alloc::format;

/// Frames fit the budget, continuation frames are marked `+`, and splits fall on line
/// boundaries where possible.
#[test]
fn long_reply_split() {
    let budget = crate::proto::meshcore::companion::MAX_FRAME_SIZE - 1;
    let line = |i: usize| alloc::format!("line {i:02} {}\n", "x".repeat(30));
    let reply: alloc::string::String = (0..12).map(line).collect();
    let reply = reply.trim_end().as_bytes().to_vec();

    let frames = split_cli_reply(b"ab|", &reply);
    assert!(frames.len() > 1);
    let (last, more) = frames.split_last().unwrap();
    assert!(more.iter().all(|f| f.starts_with(b"ab+") && f.ends_with(b"\n")));
    assert!(last.starts_with(b"ab|"));
    assert!(frames.iter().all(|f| f.len() <= budget));
    let joined: Vec<u8> = frames.iter().flat_map(|f| f[3..].to_vec()).collect();
    assert_eq!(joined, reply);

    // A reply that fits is emitted as one frame, and an empty reply still produces one frame
    assert_eq!(split_cli_reply(b"ab|", b"OK"), [b"ab|OK".to_vec()]);
    assert_eq!(split_cli_reply(b"", b""), [Vec::<u8>::new()]);

    // One line longer than a frame is cut mid-line, never inside a character
    let wide = "é".repeat(budget);
    let frames = split_cli_reply(b"", wide.as_bytes());
    assert!(
        frames
            .iter()
            .all(|f| core::str::from_utf8(f).is_ok() && f.len() <= budget)
    );
    assert_eq!(frames.concat(), wide.as_bytes());
}

#[test]
fn parse_table() {
    // setperm takes the full 32-byte pubkey as 64 hex chars
    let hex = "ab".repeat(32);
    let setperm = format!("setperm {hex} 195");
    let setperm_over_byte = format!("setperm {hex} 256");
    let setperm_no_role = format!("setperm {hex}");
    let owner_at_cap = format!("set owner.info |{}", "x".repeat(118));
    let owner_past_cap = format!("set owner.info |{}", "x".repeat(119));

    let cases: Vec<(&str, AdminCommand)> = alloc::vec![
        // `set name` and `set owner.info` keep the multi-word remainder as the value
        (
            "set name my node",
            AdminCommand::Set(NodeSetting::Name(b"my node".to_vec()))
        ),
        (
            "set owner.info Alice <a@b>",
            AdminCommand::Set(NodeSetting::OwnerInfo(b"Alice <a@b>".to_vec()))
        ),
        (
            owner_at_cap.as_str(),
            AdminCommand::Set(NodeSetting::OwnerInfo([b"\n".as_slice(), &[b'x'; 118]].concat()))
        ),
        (
            owner_past_cap.as_str(),
            AdminCommand::Invalid(Invalid::new("owner.info", OWNER_INFO))
        ),
        (
            "set flood.max.advert 3",
            AdminCommand::Set(NodeSetting::FloodMaxAdvert(3))
        ),
        ("set path.hash.mode 2", AdminCommand::Set(NodeSetting::PathHashMode(2))),
        (
            "set path.hash.mode 5",
            AdminCommand::Invalid(Invalid::new("path.hash.mode", PATH_HASH_MODE))
        ),
        ("get owner.info", AdminCommand::Get(GetKey::OwnerInfo)),
        ("get name", AdminCommand::Get(GetKey::Name)),
        ("get public.key", AdminCommand::Get(GetKey::PublicKey)),
        ("get acl", AdminCommand::GetAcl),
        ("advert", AdminCommand::Advert { zero_hop: false }),
        ("advert.zerohop", AdminCommand::Advert { zero_hop: true }),
        ("discover.neighbors", AdminCommand::DiscoverNeighbours),
        ("discover", AdminCommand::DiscoverNeighbours),
        ("neighbors", AdminCommand::Neighbours),
        (
            "neighbor.remove abcd",
            AdminCommand::NeighbourRemove(b"\xab\xcd".to_vec())
        ),
        ("neighbor.remove", AdminCommand::NeighbourRemove(Vec::new())),
        ("time 1700", AdminCommand::SetClock(1700)),
        ("clock", AdminCommand::GetClock),
        ("clock sync", AdminCommand::SyncClock),
        ("reboot", AdminCommand::Reboot),
        ("clear stats", AdminCommand::ClearStats),
        ("clear", AdminCommand::Unknown),
        ("region allowf #eu", AdminCommand::RegionAllow(b"#eu".to_vec())),
        ("region denyf #eu", AdminCommand::RegionDeny(b"#eu".to_vec())),
        ("region remove #eu", AdminCommand::RegionRemove(b"#eu".to_vec())),
        ("region wat #eu", AdminCommand::Unknown),
        // region default: a name sets the scope, `<null>`/`none`/`off` clears, bare reads it
        ("region default #eu", AdminCommand::SetScope(Some(b"#eu".to_vec()))),
        ("region default <null>", AdminCommand::SetScope(None)),
        ("region default none", AdminCommand::SetScope(None)),
        ("region default", AdminCommand::Get(GetKey::DefaultScope)),
        // region home: a name sets it, `*` clears, a bare form reads it
        ("region home #eu", AdminCommand::SetHomeRegion(Some(b"#eu".to_vec()))),
        ("region home *", AdminCommand::SetHomeRegion(None)),
        ("region home", AdminCommand::Get(GetKey::HomeRegion)),
        (
            setperm.as_str(),
            AdminCommand::SetPerm {
                key: [0xAB; 32],
                perms: 195
            }
        ),
        // A value past one byte, odd-length hex and a missing role all fail
        (setperm_over_byte.as_str(), AdminCommand::Rejected("Error: bad params")),
        ("setperm abc 2", AdminCommand::Rejected(BAD_PUBKEY)),
        (setperm_no_role.as_str(), AdminCommand::Rejected("Error: bad params")),
        ("frobnicate", AdminCommand::Unknown),
        ("", AdminCommand::Unknown),
        ("ver", AdminCommand::Ver),
        ("identify", AdminCommand::Identify),
        ("get freq", AdminCommand::Get(GetKey::Freq)),
        ("get radio", AdminCommand::Get(GetKey::Radio)),
        ("get tx", AdminCommand::Get(GetKey::TxPower)),
        // Comma- or space-separated, decimal MHz to kHz, decimal kHz truncated to its label
        (
            "set radio 869.525,250,11,5",
            AdminCommand::Set(NodeSetting::RadioParams {
                freq_khz: 869_525,
                spreading_factor: 11,
                bandwidth_khz: 250,
                coding_rate: 5,
            })
        ),
        (
            "set radio 869.525 250 11 5",
            AdminCommand::Set(NodeSetting::RadioParams {
                freq_khz: 869_525,
                spreading_factor: 11,
                bandwidth_khz: 250,
                coding_rate: 5,
            })
        ),
        // An out-of-band field (SF 13 > 12) names its own range
        (
            "set radio 869.525,250,13,5",
            AdminCommand::Invalid(Invalid::new("sf", SF))
        ),
        ("set tx 22", AdminCommand::Set(NodeSetting::TxPower(22))),
        // `set pin` and `tz` are handled by the firmware console, so the engine leaves them
        // unhandled for the platform layer.
        ("set pin 123456", AdminCommand::UnknownSetting),
        ("set tz.offset 2", AdminCommand::UnknownSetting),
        ("get tz.offset", AdminCommand::UnknownSetting),
        ("set tz EET-2EEST,M3.5.0/3,M10.5.0/4", AdminCommand::UnknownSetting),
        ("get tz", AdminCommand::UnknownSetting),
        ("set tz.network on", AdminCommand::UnknownSetting),
        ("get tz.network", AdminCommand::UnknownSetting),
        // Location: signed decimal degrees to 1e-6, each half set independently
        ("set lat 51.5", AdminCommand::SetLat(51_500_000)),
        ("set lon -0.123456", AdminCommand::SetLon(-123_456)),
        ("get lat", AdminCommand::Get(GetKey::Lat)),
        ("get lon", AdminCommand::Get(GetKey::Lon)),
        ("set lat forty", AdminCommand::Invalid(Invalid::new("lat", LAT))),
        // GNSS subcommands
        (
            "gps advert share",
            AdminCommand::Set(NodeSetting::AdvertLocPolicy(AdvertLocPolicy::Share))
        ),
        ("gps advert", AdminCommand::Get(GetKey::AdvertLocPolicy)),
        ("gps setloc", AdminCommand::GpsSetLoc),
        ("gps diag", AdminCommand::GpsDiag),
        ("gps on", AdminCommand::GnssHw(crate::GnssHwCommand::On)),
        // Unsupported radio commands return Unsupported, `cad` and `int.thresh` map onto LBT
        (
            "set cad on",
            AdminCommand::SetLbt {
                mode: LbtMode::Cad,
                rssi_threshold: None
            }
        ),
        ("set int.thresh 8", AdminCommand::SetLbtRelative(8)),
        ("get rxdelay", AdminCommand::Unsupported),
    ];

    #[cfg(feature = "repeater")]
    let cases = {
        let mut cases = cases;
        cases.extend([
            (
                "set repeat maybe",
                AdminCommand::Invalid(Invalid::new("repeat", Expect::OnOff)),
            ),
            ("set repeat off", AdminCommand::Set(NodeSetting::Repeat(false))),
            (
                "set loop.detect strict",
                AdminCommand::Set(NodeSetting::LoopDetect(LoopDetect::Strict)),
            ),
            (
                "set repeat.unrestricted.hops 2",
                AdminCommand::Set(NodeSetting::RepeatUnrestrictedHops(2)),
            ),
            (
                "set repeat.restrict.path.hash.size 2",
                AdminCommand::Set(NodeSetting::RepeatRestrictPathHashSize(2)),
            ),
            (
                "get repeat.unrestricted.hops",
                AdminCommand::Get(GetKey::RepeatUnrestrictedHops),
            ),
        ]);
        cases
    };

    for (input, want) in cases {
        assert_eq!(parse(input), want, "{input:?}");
    }
}
