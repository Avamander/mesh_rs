use super::*;

/// Everything past the opcode byte
fn body(frame: &[u8]) -> &[u8] {
    &frame[1..]
}

/// Every vendor frame has its direction's opcode and decodes back to what built it
#[test]
fn frames_round_trip() {
    let scr = ScreenshotBegin {
        version: SCR_VERSION,
        format: 1,
        width: 320,
        height: 240,
        stride: 640,
        rotation: 3,
        len: 153_600,
    };
    let scr_begin = encode_screenshot_begin(&scr);
    assert_eq!(scr_begin.len(), 2 + SCR_BEGIN_LEN);

    // (inbound, frame, decoded)
    let cases: [(bool, Vec<u8>, VendorFrame<'_>); 23] = [
        (
            true,
            encode_console_line(b"gnss-raw on"),
            VendorFrame::ConsoleLine(b"gnss-raw on"),
        ),
        // An empty line is a frame, not a decode error
        (true, encode_console_line(b""), VendorFrame::ConsoleLine(b"")),
        (false, encode_log(b"boot ok"), VendorFrame::Log(b"boot ok")),
        (
            false,
            encode_gnss(true, 7, b"\xb5\x62"),
            VendorFrame::Gnss {
                from_receiver: true,
                seq: 7,
                bytes: b"\xb5\x62",
            },
        ),
        (
            false,
            encode_gnss(false, 8, b"\x24"),
            VendorFrame::Gnss {
                from_receiver: false,
                seq: 8,
                bytes: b"\x24",
            },
        ),
        (false, scr_begin, VendorFrame::ScreenshotBegin(scr)),
        (
            false,
            encode_screenshot_chunk(9, b"\x01\x02\x03"),
            VendorFrame::ScreenshotChunk {
                seq: 9,
                bytes: b"\x01\x02\x03",
            },
        ),
        (false, encode_screenshot_end(), VendorFrame::ScreenshotEnd),
        (
            true,
            encode_history_req(HistConvo::Dm([0xC4; 32]), 48),
            VendorFrame::HistoryReq {
                convo: HistConvo::Dm([0xC4; 32]),
                have: 48,
            },
        ),
        (
            true,
            encode_history_req(HistConvo::Channel(3), 48),
            VendorFrame::HistoryReq {
                convo: HistConvo::Channel(3),
                have: 48,
            },
        ),
        (
            false,
            encode_history_begin(true, 16, 3_400),
            VendorFrame::HistoryBegin {
                complete: true,
                rows: 16,
                len: 3_400,
            },
        ),
        (
            false,
            encode_history_chunk(4, b"\xA0\xA1"),
            VendorFrame::HistoryChunk {
                seq: 4,
                bytes: b"\xA0\xA1",
            },
        ),
        (false, encode_history_end(), VendorFrame::HistoryEnd),
        (
            true,
            encode_file_list(b"MESHCORE/MAPS"),
            VendorFrame::FileList(b"MESHCORE/MAPS"),
        ),
        // The empty path is the card's root
        (true, encode_file_list(b""), VendorFrame::FileList(b"")),
        (
            true,
            encode_file_put(4096, 0xCBF4_3926, 1_785_000_000, b"MESHCORE/MAPS/EE.MCM"),
            VendorFrame::FilePut {
                len: 4096,
                crc32: 0xCBF4_3926,
                modified: 1_785_000_000,
                path: b"MESHCORE/MAPS/EE.MCM",
            },
        ),
        (
            true,
            encode_file_data(7, b"\x01\x02\x03"),
            VendorFrame::FileData {
                seq: 7,
                bytes: b"\x01\x02\x03",
            },
        ),
        (true, encode_file_stop(), VendorFrame::FileStop),
        (
            true,
            encode_file_remove(b"MESHCORE/MAPS/OLD.MCM"),
            VendorFrame::FileRemove(b"MESHCORE/MAPS/OLD.MCM"),
        ),
        (
            false,
            encode_file_entry(false, 12_300, 1_785_000_000, b"EE.MCM"),
            VendorFrame::FileEntry {
                dir: false,
                len: 12_300,
                modified: 1_785_000_000,
                name: b"EE.MCM",
            },
        ),
        (
            false,
            encode_file_entry(true, 0, 0, b"MAPS"),
            VendorFrame::FileEntry {
                dir: true,
                len: 0,
                modified: 0,
                name: b"MAPS",
            },
        ),
        (false, encode_file_ack(173), VendorFrame::FileAck { have: 173 }),
        (
            false,
            encode_file_done(FileStatus::Full),
            VendorFrame::FileDone {
                status: FileStatus::Full,
            },
        ),
    ];
    for (inbound, frame, want) in cases {
        let opcode = if inbound { CMD_VENDOR } else { PUSH_CODE_VENDOR };
        assert_eq!(frame[0], opcode, "{want:?}");
        assert_eq!(decode(inbound, body(&frame)).unwrap(), want);
    }

    // Log bytes that do not match their check are rejected
    let mut log = defmt_head(b"\xff\x00\x01\x00").to_vec();
    log.extend_from_slice(b"\xff\x00\x01\x00");
    assert_eq!(
        decode(false, body(&log)).unwrap(),
        VendorFrame::Defmt(b"\xff\x00\x01\x00")
    );
    log[6] = b'E';
    assert!(decode(false, body(&log)).is_err());

    // A history request naming neither a DM nor a channel is rejected
    assert!(decode(true, &[SUB_HIST_REQ, 0x7F, 0, 0]).is_err());
}

/// An unknown code is rejected
#[test]
fn file_status_codes() {
    let all = [
        FileStatus::Ok,
        FileStatus::NoSlot,
        FileStatus::NoCard,
        FileStatus::Unusable,
        FileStatus::NeedsFormat,
        FileStatus::TooSmall,
        FileStatus::Io,
        FileStatus::NotFound,
        FileStatus::NotAFolder,
        FileStatus::Exists,
        FileStatus::Full,
        FileStatus::Name,
        FileStatus::Corrupt,
        FileStatus::Interrupted,
        FileStatus::Damaged,
    ];
    let mut seen = alloc::vec::Vec::new();
    for status in all {
        let code = status.code();
        assert!(!seen.contains(&code), "{status:?} reuses code {code}");
        seen.push(code);
        assert_eq!(FileStatus::from_code(code), Some(status));
    }
    assert_eq!(FileStatus::from_code(0xFF), None);
    assert!(decode(false, &[SUB_FILE_DONE, 0xFF]).is_err());
}

/// Checksum verified by the card against standard zip and PNG CRC-32 values
#[test]
fn crc32_check_value() {
    let mut crc = Crc32::new();
    crc.write(b"123456789");
    assert_eq!(crc.finish(), 0xCBF4_3926);

    // Split writes fold into the same value as one, and no bytes at all is the empty CRC
    let mut split = Crc32::new();
    split.write(b"12345");
    split.write(b"6789");
    assert_eq!(split.finish(), 0xCBF4_3926);
    assert_eq!(Crc32::new().finish(), 0);
}

/// A wrong-way subcommand is not decoded as the opposite direction's subcommand, and an unknown
/// subcommand is rejected both ways.
#[test]
fn bad_subcommands_rejected() {
    for frame in [
        encode_console_line(b"mem"),
        encode_history_req(HistConvo::Channel(0), 0),
        encode_file_list(b""),
        encode_file_put(0, 0, 0, b"A"),
        encode_file_data(0, b"\x00"),
        encode_file_stop(),
        encode_file_remove(b"A"),
    ] {
        assert!(decode(false, body(&frame)).is_err());
    }
    for frame in [
        encode_log(b"mem"),
        encode_gnss(true, 0, b"\x00"),
        encode_screenshot_end(),
        encode_history_begin(false, 1, 1),
        encode_history_chunk(0, b"\x00"),
        encode_history_end(),
        encode_file_entry(false, 0, 0, b"A"),
        encode_file_ack(0),
        encode_file_done(FileStatus::Ok),
    ] {
        assert!(decode(true, body(&frame)).is_err());
    }
    for dir in [true, false] {
        assert!(decode(dir, &[0x7F]).is_err(), "inbound {dir}");
    }
}

/// Not read past the end
#[test]
fn truncated_payloads_rejected() {
    let full = [
        encode_gnss(true, 1, b"\xff"),
        encode_screenshot_begin(&ScreenshotBegin {
            version: SCR_VERSION,
            format: 0,
            width: 122,
            height: 250,
            stride: 16,
            rotation: 0,
            len: 4000,
        }),
        encode_screenshot_chunk(1, b"\xff"),
        encode_history_begin(true, 2, 100),
        encode_history_chunk(1, b"\xff"),
    ];
    for frame in full {
        // Every prefix short of the fixed header, past the opcode byte
        let fixed = match frame[1] {
            SUB_SCR_BEGIN => 1 + SCR_BEGIN_LEN,
            SUB_HIST_BEGIN => 1 + 7,
            _ => 2,
        };
        for cut in 1..fixed {
            assert!(
                decode(false, &frame[1..=cut]).is_err(),
                "sub {:#x} accepted a {cut}-byte body",
                frame[1]
            );
        }
    }

    // File subcommands with fixed headers on both sides of the link
    let files = [
        (true, encode_file_put(1, 2, 3, b"A"), 1 + FILE_PUT_HEAD),
        (true, encode_file_data(1, b"\xff"), 2),
        (false, encode_file_entry(false, 1, 2, b"A"), 1 + FILE_ENTRY_HEAD),
        (false, encode_file_ack(1), 1 + 4),
        (false, encode_file_done(FileStatus::Ok), 2),
    ];
    for (inbound, frame, fixed) in files {
        for cut in 1..fixed {
            assert!(
                decode(inbound, &frame[1..=cut]).is_err(),
                "sub {:#x} accepted a {cut}-byte body",
                frame[1]
            );
        }
    }
    // The request's fixed tail (kind + key + have) must arrive whole
    let req = encode_history_req(HistConvo::Dm([5; 32]), 7);
    for cut in 1..req.len() - 1 {
        assert!(
            decode(true, &req[1..=cut]).is_err(),
            "a {cut}-byte history request body was accepted"
        );
    }
    // An empty body lacks a subcommand byte
    assert!(decode(true, &[]).is_err());
    assert!(decode(false, &[]).is_err());
}
