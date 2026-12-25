//! Node diagnostic commands sent as companion frames
//!
//! One opcode per direction with a subcommand byte inside.
//! Commands are sent as console command text, parsed by the node's console grammar.
//! Replies are returned as raw bytes, not hex.
//!
//! The vendor opcodes avoid upstream's ranges (`CMD_*` 1-62, `RESP_CODE_*` 0-28, `PUSH_CODE_*` 0x80-0x91).
//! Stock firmware returns `ERR_CODE_UNSUPPORTED_CMD`, and stock apps do not send vendor frames.
//!
//! A repeater can process vendor frames without linking a companion server.

use alloc::vec::Vec;

use super::reader::Reader;
use crate::types::ProtoError;

/// App -> node: a vendor command. `code(1) | sub(1) | payload`
pub const CMD_VENDOR: u8 = 0xE0;
/// Node -> app: the direct response to a vendor command. Same layout
pub const RESP_CODE_VENDOR: u8 = 0xE0;
/// Node -> app: streamed vendor output, unsolicited or following a command. Same layout
pub const PUSH_CODE_VENDOR: u8 = 0xE1;

/// A console command line, as typed
pub const SUB_CONSOLE_LINE: u8 = 0x01;
/// One line of node log output.
/// It has its own number rather than the console line number, so a wrong-direction frame
/// is a decode error rather than the other variant.
pub const SUB_LOG: u8 = 0x07;
/// A spontaneous node notice, general logging that is not a command reply.
/// It has its own number so
/// a host can file it with the heartbeat, and it decodes as a log since the two share a format.
pub const SUB_NOTICE: u8 = 0x14;
/// Request one page of stored message history for a conversation
pub const SUB_HIST_REQ: u8 = 0x08;
/// Start of a history page: its CBOR rows follow as chunks
pub const SUB_HIST_BEGIN: u8 = 0x09;
/// One chunk of a page's CBOR row bytes
pub const SUB_HIST_CHUNK: u8 = 0x0A;
/// End of a history page
pub const SUB_HIST_END: u8 = 0x0B;
/// List one directory on the card
pub const SUB_FILE_LIST: u8 = 0x0C;
/// Start writing a file to the card
pub const SUB_FILE_PUT: u8 = 0x0D;
/// One chunk of bytes for a written file
pub const SUB_FILE_DATA: u8 = 0x0E;
/// Abandon the file being written
pub const SUB_FILE_STOP: u8 = 0x0F;
/// Delete one file or empty directory
pub const SUB_FILE_REMOVE: u8 = 0x10;
/// One entry of a listing
pub const SUB_FILE_ENTRY: u8 = 0x11;
/// Bytes written to the card so far
pub const SUB_FILE_ACK: u8 = 0x12;
/// Completion of a card operation, with its [`FileStatus`] code
pub const SUB_FILE_DONE: u8 = 0x13;
/// Bytes the GNSS receiver sent
pub const SUB_GNSS_RX: u8 = 0x02;
/// Bytes sent to the GNSS receiver, including driver-generated commands
pub const SUB_GNSS_TX: u8 = 0x03;
/// Start of a screen capture
pub const SUB_SCR_BEGIN: u8 = 0x04;
/// One chunk of a capture's packed pixels
pub const SUB_SCR_CHUNK: u8 = 0x05;
/// End of a capture
pub const SUB_SCR_END: u8 = 0x06;
/// Node -> app: screen capture failed (`reason(1)`)
pub const SUB_SCR_FAILED: u8 = 0x1D;
/// Node -> app: encoded `defmt` log bytes. `check(2 LE) | bytes`.
/// A log can continue in the next frame, so a receiver joins the bytes of consecutive frames.
pub const SUB_DEFMT: u8 = 0x1E;

/// App -> node: read the public-channel discovery settings, producing a report
pub const SUB_DISCOVERY_GET: u8 = 0x15;
/// App -> node: set whether public-channel discovery is enabled.
/// It has its own number so a stray report is a decode error rather than a write.
/// `enable(1)`.
pub const SUB_DISCOVERY_SET: u8 = 0x16;
/// Node -> app: the discovery settings, the response to a get or set. `enable(1) | persist(1)`
pub const SUB_DISCOVERY_REPORT: u8 = 0x17;
/// App -> node: start a public-channel scan, streaming each discovered name back.
/// While discovery
/// is off no scan starts, and the node returns a discovery report instead.
pub const SUB_CHAN_SCAN: u8 = 0x18;
/// Node -> app: one discovered public-channel name during a scan. `name`
pub const SUB_CHAN_FOUND: u8 = 0x19;
/// Node -> app: the scan window closed, no more names follow this scan
pub const SUB_CHAN_SCAN_DONE: u8 = 0x1A;
/// App -> node: add a public channel by name, the node deriving the key from it. `name`
pub const SUB_CHAN_ADD: u8 = 0x1B;
/// Node -> app: outcome of an add-by-name request. `status(1) | slot(1)`
pub const SUB_CHAN_ADD_RESULT: u8 = 0x1C;

pub const SCR_VERSION: u8 = 1;

/// [`SUB_SCR_BEGIN`] payload width, after the subcommand byte
pub const SCR_BEGIN_LEN: usize = 13;

/// Opcode, subcommand, sequence
pub const PUSH_HEADER_LEN: usize = 3;

/// Opcode, subcommand and check ahead of the bytes of a [`SUB_DEFMT`] frame
pub const DEFMT_HEAD_LEN: usize = 4;

/// Log bytes in one [`SUB_DEFMT`] frame
pub const DEFMT_CHUNK: usize = super::companion::MAX_FRAME_SIZE - DEFMT_HEAD_LEN;

/// Longest card path a file command names
pub const FILE_PATH_MAX: usize = 64;

/// Bytes of a file in one data frame
pub const FILE_CHUNK: usize = super::companion::MAX_FRAME_SIZE - PUSH_HEADER_LEN;

/// Data frames the node buffers while the card is still writing earlier ones
pub const FILE_WINDOW: usize = 4;

/// Data frames a writer may have outstanding before the card acknowledges them.
/// One less than the
/// node's buffer, since filling it exactly loses frames when a full window arrives as one burst,
/// providing headroom for the spare slot.
pub const FILE_INFLIGHT: usize = FILE_WINDOW - 1;

/// [`SUB_FILE_PUT`] payload width ahead of the path
pub const FILE_PUT_HEAD: usize = 12;

/// [`SUB_FILE_ENTRY`] payload width ahead of the name
pub const FILE_ENTRY_HEAD: usize = 9;

/// Outcome of an SD card file operation, covering both card and transfer errors
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileStatus {
    Ok,
    /// This board has no card slot, or nothing is serving it
    NoSlot,
    NoCard,
    Unusable,
    NeedsFormat,
    TooSmall,
    Io,
    NotFound,
    NotAFolder,
    Exists,
    Full,
    Name,
    Corrupt,
    /// A data frame was missed or the sender timed out, so the partial file was discarded
    Interrupted,
    /// Received bytes did not match the declared CRC-32 checksum
    Damaged,
}

impl FileStatus {
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            FileStatus::Ok => 0,
            FileStatus::NoSlot => 1,
            FileStatus::NoCard => 2,
            FileStatus::Unusable => 3,
            FileStatus::NeedsFormat => 4,
            FileStatus::TooSmall => 5,
            FileStatus::Io => 6,
            FileStatus::NotFound => 7,
            FileStatus::NotAFolder => 8,
            FileStatus::Exists => 9,
            FileStatus::Full => 10,
            FileStatus::Name => 11,
            FileStatus::Corrupt => 12,
            FileStatus::Interrupted => 13,
            FileStatus::Damaged => 14,
        }
    }

    #[must_use]
    pub fn from_code(code: u8) -> Option<FileStatus> {
        Some(match code {
            0 => FileStatus::Ok,
            1 => FileStatus::NoSlot,
            2 => FileStatus::NoCard,
            3 => FileStatus::Unusable,
            4 => FileStatus::NeedsFormat,
            5 => FileStatus::TooSmall,
            6 => FileStatus::Io,
            7 => FileStatus::NotFound,
            8 => FileStatus::NotAFolder,
            9 => FileStatus::Exists,
            10 => FileStatus::Full,
            11 => FileStatus::Name,
            12 => FileStatus::Corrupt,
            13 => FileStatus::Interrupted,
            14 => FileStatus::Damaged,
            _ => return None,
        })
    }

    /// Human-readable description of the file operation status
    #[must_use]
    pub fn message(self) -> &'static str {
        match self {
            FileStatus::Ok => "done",
            FileStatus::NoSlot => "this board has no card slot",
            FileStatus::NoCard => "no card in the slot",
            FileStatus::Unusable => "card initialization failed",
            FileStatus::NeedsFormat => "card has no supported FAT filesystem",
            FileStatus::TooSmall => "card is too small to format",
            FileStatus::Io => "card I/O error, write is incomplete",
            FileStatus::NotFound => "no such file on the card",
            FileStatus::NotAFolder => "that path names a file, not a folder",
            FileStatus::Exists => "that name is already taken on the card",
            FileStatus::Full => "the card is full",
            FileStatus::Name => "that name cannot be written to a card",
            FileStatus::Corrupt => "card filesystem is corrupt, format to clear",
            FileStatus::Interrupted => "transfer interrupted, file discarded",
            FileStatus::Damaged => "checksum mismatch, file discarded",
        }
    }
}

/// Result of an add-by-name request
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelAddStatus {
    /// Added at the reported slot
    Ok,
    /// Every channel slot is taken
    Full,
    /// Not a valid public `#hashtag` name
    BadName,
}

impl ChannelAddStatus {
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            ChannelAddStatus::Ok => 0,
            ChannelAddStatus::Full => 1,
            ChannelAddStatus::BadName => 2,
        }
    }

    #[must_use]
    pub fn from_code(code: u8) -> Option<ChannelAddStatus> {
        Some(match code {
            0 => ChannelAddStatus::Ok,
            1 => ChannelAddStatus::Full,
            2 => ChannelAddStatus::BadName,
            _ => return None,
        })
    }

    /// User-facing description of the add result
    #[must_use]
    pub fn message(self) -> &'static str {
        match self {
            ChannelAddStatus::Ok => "channel added",
            ChannelAddStatus::Full => "no free channel slot",
            ChannelAddStatus::BadName => "not a public channel name",
        }
    }
}

/// CRC-32 as Ethernet, zip and PNG compute it, over a file being written to the card.
/// Bitwise, not
/// table-driven: the table would take a kilobyte of flash on boards already at their slot edge.
#[derive(Debug, Clone, Copy)]
pub struct Crc32(u32);

impl Default for Crc32 {
    fn default() -> Crc32 {
        Crc32::new()
    }
}

impl Crc32 {
    #[must_use]
    pub const fn new() -> Crc32 {
        Crc32(0xFFFF_FFFF)
    }

    pub fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 ^= u32::from(byte);
            for _ in 0..8 {
                let carry = self.0 & 1;
                self.0 >>= 1;
                if carry != 0 {
                    self.0 ^= 0xEDB8_8320;
                }
            }
        }
    }

    /// Finalized CRC-32 checksum
    #[must_use]
    pub const fn finish(self) -> u32 {
        !self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScreenshotBegin {
    pub version: u8,
    /// Pixel format code
    pub format: u8,
    pub width: u16,
    pub height: u16,
    /// Packed bytes per pixel row
    pub stride: u16,
    /// Quarter-turns the panel is mounted by
    pub rotation: u8,
    /// Total packed pixel bytes across all chunks
    pub len: u32,
}

/// Reason a screen capture request could not be completed
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScreenshotFailure {
    /// Display scanout stalled, so no current frame is available to capture
    ScanoutStalled,
}

impl ScreenshotFailure {
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            ScreenshotFailure::ScanoutStalled => 0,
        }
    }

    #[must_use]
    pub fn from_code(code: u8) -> Option<ScreenshotFailure> {
        Some(match code {
            0 => ScreenshotFailure::ScanoutStalled,
            _ => return None,
        })
    }
}

/// Stored conversation a history request selects
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistConvo {
    /// The peer's full public key
    Dm([u8; 32]),
    /// The channel's slot index
    Channel(u8),
}

/// `HistConvo` kind bytes on the wire
const HIST_DM: u8 = 0;
const HIST_CHANNEL: u8 = 1;

/// Borrows the caller's frame buffer, and decoding allocates nothing
#[derive(Debug, PartialEq, Eq)]
pub enum VendorFrame<'a> {
    ConsoleLine(&'a [u8]),
    Log(&'a [u8]),
    /// Encoded `defmt` log bytes that match their check
    Defmt(&'a [u8]),
    /// `seq` wraps at 256, so a gap is a drop by the node, not receiver silence
    Gnss {
        from_receiver: bool,
        seq: u8,
        bytes: &'a [u8],
    },
    ScreenshotBegin(ScreenshotBegin),
    ScreenshotChunk {
        seq: u8,
        bytes: &'a [u8],
    },
    ScreenshotEnd,
    ScreenshotFailed(ScreenshotFailure),
    /// One page of stored history, just older than the `have` rows the requester already holds
    HistoryReq {
        convo: HistConvo,
        have: u16,
    },
    /// A history page opens and `len` CBOR bytes follow as chunks, `complete` when no older entry
    /// exists.
    HistoryBegin {
        complete: bool,
        rows: u16,
        len: u32,
    },
    HistoryChunk {
        seq: u8,
        bytes: &'a [u8],
    },
    HistoryEnd,
    /// One directory's entries, the card's root where the path is empty
    FileList(&'a [u8]),
    /// File metadata queued by the writer: length, whole-file CRC-32, and modification time
    FilePut {
        len: u32,
        crc32: u32,
        modified: u32,
        path: &'a [u8],
    },
    /// `seq` counts data frames of one file, so a gap is a lost frame rather than a short file
    FileData {
        seq: u8,
        bytes: &'a [u8],
    },
    /// Abandon the file in flight, leaving whatever held that name
    FileStop,
    FileRemove(&'a [u8]),
    FileEntry {
        dir: bool,
        len: u32,
        modified: u32,
        name: &'a [u8],
    },
    /// Cumulative file bytes written to the card, used to pace the sender
    FileAck {
        have: u32,
    },
    FileDone {
        status: FileStatus,
    },
    /// Read the public-channel discovery settings
    DiscoveryGet,
    /// Set whether public-channel discovery is enabled
    DiscoverySet {
        enable: bool,
    },
    /// The discovery settings, sent in response to a get or set.
    /// `persist` is true when a written setting is saved to flash.
    DiscoveryReport {
        enable: bool,
        persist: bool,
    },
    /// Start a public-channel scan, its findings streamed as `ChannelFound` frames
    ChannelScan,
    /// One discovered public-channel name during a scan
    ChannelFound(&'a [u8]),
    /// The scan window closed, nothing more follows this scan
    ChannelScanDone,
    /// Add a public channel by name, the node deriving its key
    ChannelAdd(&'a [u8]),
    /// Result of an add-by-name request and the assigned slot on success
    ChannelAddResult {
        status: ChannelAddStatus,
        slot: u8,
    },
}

/// Decode everything after the opcode byte.
/// `inbound` is true for a frame arriving at the node, and
/// a wrong-way subcommand is a decode error rather than another frame.
pub fn decode(inbound: bool, body: &[u8]) -> Result<VendorFrame<'_>, ProtoError> {
    let mut r = Reader::new(body);
    let sub = r.u8()?;
    Ok(match (inbound, sub) {
        (true, SUB_CONSOLE_LINE) => VendorFrame::ConsoleLine(r.rest()),
        (false, SUB_LOG | SUB_NOTICE) => VendorFrame::Log(r.rest()),
        (false, SUB_DEFMT) => {
            let check = r.u16_le()?;
            let bytes = r.rest();
            if check != defmt_check(bytes) {
                return Err(ProtoError::Other("log bytes do not match their check"));
            }
            VendorFrame::Defmt(bytes)
        }
        (false, SUB_GNSS_RX | SUB_GNSS_TX) => VendorFrame::Gnss {
            from_receiver: sub == SUB_GNSS_RX,
            seq: r.u8()?,
            bytes: r.rest(),
        },
        (false, SUB_SCR_BEGIN) => VendorFrame::ScreenshotBegin(ScreenshotBegin {
            version: r.u8()?,
            format: r.u8()?,
            width: r.u16_le()?,
            height: r.u16_le()?,
            stride: r.u16_le()?,
            rotation: r.u8()?,
            len: r.u32_le()?,
        }),
        (false, SUB_SCR_CHUNK) => VendorFrame::ScreenshotChunk {
            seq: r.u8()?,
            bytes: r.rest(),
        },
        (false, SUB_SCR_END) => VendorFrame::ScreenshotEnd,
        (false, SUB_SCR_FAILED) => VendorFrame::ScreenshotFailed(
            ScreenshotFailure::from_code(r.u8()?).ok_or(ProtoError::Other("unknown capture failure"))?,
        ),
        (true, SUB_HIST_REQ) => {
            let convo = match r.u8()? {
                HIST_DM => HistConvo::Dm(r.array32()?),
                HIST_CHANNEL => HistConvo::Channel(r.u8()?),
                _ => return Err(ProtoError::Other("unknown history conversation kind")),
            };
            VendorFrame::HistoryReq {
                convo,
                have: r.u16_le()?,
            }
        }
        (false, SUB_HIST_BEGIN) => VendorFrame::HistoryBegin {
            complete: r.u8()? != 0,
            rows: r.u16_le()?,
            len: r.u32_le()?,
        },
        (false, SUB_HIST_CHUNK) => VendorFrame::HistoryChunk {
            seq: r.u8()?,
            bytes: r.rest(),
        },
        (false, SUB_HIST_END) => VendorFrame::HistoryEnd,
        (true, SUB_FILE_LIST) => VendorFrame::FileList(r.rest()),
        (true, SUB_FILE_PUT) => VendorFrame::FilePut {
            len: r.u32_le()?,
            crc32: r.u32_le()?,
            modified: r.u32_le()?,
            path: r.rest(),
        },
        (true, SUB_FILE_DATA) => VendorFrame::FileData {
            seq: r.u8()?,
            bytes: r.rest(),
        },
        (true, SUB_FILE_STOP) => VendorFrame::FileStop,
        (true, SUB_FILE_REMOVE) => VendorFrame::FileRemove(r.rest()),
        (false, SUB_FILE_ENTRY) => VendorFrame::FileEntry {
            dir: r.u8()? != 0,
            len: r.u32_le()?,
            modified: r.u32_le()?,
            name: r.rest(),
        },
        (false, SUB_FILE_ACK) => VendorFrame::FileAck { have: r.u32_le()? },
        (false, SUB_FILE_DONE) => VendorFrame::FileDone {
            status: FileStatus::from_code(r.u8()?).ok_or(ProtoError::Other("unknown card operation outcome"))?,
        },
        (true, SUB_DISCOVERY_GET) => VendorFrame::DiscoveryGet,
        (true, SUB_DISCOVERY_SET) => VendorFrame::DiscoverySet { enable: r.u8()? != 0 },
        (false, SUB_DISCOVERY_REPORT) => VendorFrame::DiscoveryReport {
            enable: r.u8()? != 0,
            persist: r.u8()? != 0,
        },
        (true, SUB_CHAN_SCAN) => VendorFrame::ChannelScan,
        (false, SUB_CHAN_FOUND) => VendorFrame::ChannelFound(r.rest()),
        (false, SUB_CHAN_SCAN_DONE) => VendorFrame::ChannelScanDone,
        (true, SUB_CHAN_ADD) => VendorFrame::ChannelAdd(r.rest()),
        (false, SUB_CHAN_ADD_RESULT) => VendorFrame::ChannelAddResult {
            status: ChannelAddStatus::from_code(r.u8()?).ok_or(ProtoError::Other("unknown channel add outcome"))?,
            slot: r.u8()?,
        },
        _ => return Err(ProtoError::Other("unknown vendor subcommand")),
    })
}

/// `CMD_VENDOR | SUB_CONSOLE_LINE | line`. No terminator: the frame length is one
#[must_use]
pub fn encode_console_line(line: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + line.len());
    out.push(CMD_VENDOR);
    out.push(SUB_CONSOLE_LINE);
    out.extend_from_slice(line);
    out
}

/// `PUSH_CODE_VENDOR | SUB_LOG | text`
#[must_use]
pub fn encode_log(line: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + line.len());
    out.push(PUSH_CODE_VENDOR);
    out.push(SUB_LOG);
    out.extend_from_slice(line);
    out
}

/// Low 16 bits of the CRC-32 of `bytes`.
/// It detects a frame cut short by a reset, whose missing bytes are read from the ROM banner that follows.
fn defmt_check(bytes: &[u8]) -> u16 {
    let mut crc = Crc32::new();
    crc.write(bytes);
    crc.finish() as u16
}

/// `PUSH_CODE_VENDOR | SUB_DEFMT | check(2 LE)`, the start of a frame whose remaining payload is `bytes`
#[must_use]
pub fn defmt_head(bytes: &[u8]) -> [u8; DEFMT_HEAD_LEN] {
    let [lo, hi] = defmt_check(bytes).to_le_bytes();
    [PUSH_CODE_VENDOR, SUB_DEFMT, lo, hi]
}

/// `PUSH_CODE_VENDOR | sub | line`, built into a frame in place so a log or notice never allocates.
/// Returns `false` where the line does not fit the frame's cap, as a line is never truncated.
#[must_use]
pub fn encode_vendor_push_into<const N: usize>(out: &mut heapless::Vec<u8, N>, sub: u8, line: &[u8]) -> bool {
    out.push(PUSH_CODE_VENDOR).is_ok() && out.push(sub).is_ok() && out.extend_from_slice(line).is_ok()
}

/// `PUSH_CODE_VENDOR | SUB_GNSS_RX|SUB_GNSS_TX | seq | bytes`
#[must_use]
pub fn encode_gnss(from_receiver: bool, seq: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PUSH_HEADER_LEN + bytes.len());
    out.push(PUSH_CODE_VENDOR);
    out.push(if from_receiver { SUB_GNSS_RX } else { SUB_GNSS_TX });
    out.push(seq);
    out.extend_from_slice(bytes);
    out
}

/// `PUSH_CODE_VENDOR | SUB_SCR_BEGIN | v | fmt | w | h | stride | rot | len`
#[must_use]
pub fn encode_screenshot_begin(begin: &ScreenshotBegin) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + SCR_BEGIN_LEN);
    out.push(PUSH_CODE_VENDOR);
    out.push(SUB_SCR_BEGIN);
    out.push(begin.version);
    out.push(begin.format);
    out.extend_from_slice(&begin.width.to_le_bytes());
    out.extend_from_slice(&begin.height.to_le_bytes());
    out.extend_from_slice(&begin.stride.to_le_bytes());
    out.push(begin.rotation);
    out.extend_from_slice(&begin.len.to_le_bytes());
    out
}

/// `PUSH_CODE_VENDOR | SUB_SCR_CHUNK | seq | bytes`
#[must_use]
pub fn encode_screenshot_chunk(seq: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PUSH_HEADER_LEN + bytes.len());
    out.push(PUSH_CODE_VENDOR);
    out.push(SUB_SCR_CHUNK);
    out.push(seq);
    out.extend_from_slice(bytes);
    out
}

/// `PUSH_CODE_VENDOR | SUB_SCR_END`
#[must_use]
pub fn encode_screenshot_end() -> Vec<u8> {
    alloc::vec![PUSH_CODE_VENDOR, SUB_SCR_END]
}

/// `PUSH_CODE_VENDOR | SUB_SCR_FAILED | reason`
#[must_use]
pub fn encode_screenshot_failed(reason: ScreenshotFailure) -> Vec<u8> {
    alloc::vec![PUSH_CODE_VENDOR, SUB_SCR_FAILED, reason.code()]
}

/// `CMD_VENDOR | SUB_HIST_REQ | kind | key(32)|idx(1) | have(2 LE)`
#[must_use]
pub fn encode_history_req(convo: HistConvo, have: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 1 + 32 + 2);
    out.push(CMD_VENDOR);
    out.push(SUB_HIST_REQ);
    match convo {
        HistConvo::Dm(key) => {
            out.push(HIST_DM);
            out.extend_from_slice(&key);
        }
        HistConvo::Channel(idx) => {
            out.push(HIST_CHANNEL);
            out.push(idx);
        }
    }
    out.extend_from_slice(&have.to_le_bytes());
    out
}

/// `PUSH_CODE_VENDOR | SUB_HIST_BEGIN | complete(1) | rows(2 LE) | len(4 LE)`
#[must_use]
pub fn encode_history_begin(complete: bool, rows: u16, len: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 7);
    out.push(PUSH_CODE_VENDOR);
    out.push(SUB_HIST_BEGIN);
    out.push(u8::from(complete));
    out.extend_from_slice(&rows.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out
}

/// `PUSH_CODE_VENDOR | SUB_HIST_CHUNK | seq | bytes`
#[must_use]
pub fn encode_history_chunk(seq: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PUSH_HEADER_LEN + bytes.len());
    out.push(PUSH_CODE_VENDOR);
    out.push(SUB_HIST_CHUNK);
    out.push(seq);
    out.extend_from_slice(bytes);
    out
}

/// `PUSH_CODE_VENDOR | SUB_HIST_END`
#[must_use]
pub fn encode_history_end() -> Vec<u8> {
    alloc::vec![PUSH_CODE_VENDOR, SUB_HIST_END]
}

/// A command containing nothing but a card path
fn encode_path(sub: u8, path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + path.len());
    out.push(CMD_VENDOR);
    out.push(sub);
    out.extend_from_slice(path);
    out
}

/// `CMD_VENDOR | SUB_FILE_LIST | path`
#[must_use]
pub fn encode_file_list(path: &[u8]) -> Vec<u8> {
    encode_path(SUB_FILE_LIST, path)
}

/// `CMD_VENDOR | SUB_FILE_REMOVE | path`
#[must_use]
pub fn encode_file_remove(path: &[u8]) -> Vec<u8> {
    encode_path(SUB_FILE_REMOVE, path)
}

/// `CMD_VENDOR | SUB_FILE_PUT | len(4 LE) | crc32(4 LE) | modified(4 LE) | path`
#[must_use]
pub fn encode_file_put(len: u32, crc32: u32, modified: u32, path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + FILE_PUT_HEAD + path.len());
    out.push(CMD_VENDOR);
    out.push(SUB_FILE_PUT);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&crc32.to_le_bytes());
    out.extend_from_slice(&modified.to_le_bytes());
    out.extend_from_slice(path);
    out
}

/// `CMD_VENDOR | SUB_FILE_DATA | seq | bytes`
#[must_use]
pub fn encode_file_data(seq: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PUSH_HEADER_LEN + bytes.len());
    out.push(CMD_VENDOR);
    out.push(SUB_FILE_DATA);
    out.push(seq);
    out.extend_from_slice(bytes);
    out
}

/// `CMD_VENDOR | SUB_FILE_STOP`
#[must_use]
pub fn encode_file_stop() -> Vec<u8> {
    alloc::vec![CMD_VENDOR, SUB_FILE_STOP]
}

/// `PUSH_CODE_VENDOR | SUB_FILE_ENTRY | dir(1) | len(4 LE) | modified(4 LE) | name`
#[must_use]
pub fn encode_file_entry(dir: bool, len: u32, modified: u32, name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + FILE_ENTRY_HEAD + name.len());
    out.push(PUSH_CODE_VENDOR);
    out.push(SUB_FILE_ENTRY);
    out.push(u8::from(dir));
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&modified.to_le_bytes());
    out.extend_from_slice(name);
    out
}

/// `PUSH_CODE_VENDOR | SUB_FILE_ACK | have(4 LE)`
#[must_use]
pub fn encode_file_ack(have: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 4);
    out.push(PUSH_CODE_VENDOR);
    out.push(SUB_FILE_ACK);
    out.extend_from_slice(&have.to_le_bytes());
    out
}

/// `PUSH_CODE_VENDOR | SUB_FILE_DONE | status`
#[must_use]
pub fn encode_file_done(status: FileStatus) -> Vec<u8> {
    alloc::vec![PUSH_CODE_VENDOR, SUB_FILE_DONE, status.code()]
}

/// `RESP_CODE_VENDOR | SUB_DISCOVERY_REPORT | enable | persist`
#[must_use]
pub fn encode_discovery_report(enable: bool, persist: bool) -> Vec<u8> {
    alloc::vec![
        RESP_CODE_VENDOR,
        SUB_DISCOVERY_REPORT,
        u8::from(enable),
        u8::from(persist),
    ]
}

/// `CMD_VENDOR | SUB_CHAN_SCAN`
#[must_use]
pub fn encode_channel_scan() -> Vec<u8> {
    alloc::vec![CMD_VENDOR, SUB_CHAN_SCAN]
}

/// `PUSH_CODE_VENDOR | SUB_CHAN_FOUND | name`
#[must_use]
pub fn encode_channel_found(name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + name.len());
    out.push(PUSH_CODE_VENDOR);
    out.push(SUB_CHAN_FOUND);
    out.extend_from_slice(name);
    out
}

/// `PUSH_CODE_VENDOR | SUB_CHAN_SCAN_DONE`
#[must_use]
pub fn encode_channel_scan_done() -> Vec<u8> {
    alloc::vec![PUSH_CODE_VENDOR, SUB_CHAN_SCAN_DONE]
}

/// `CMD_VENDOR | SUB_CHAN_ADD | name`
#[must_use]
pub fn encode_channel_add(name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + name.len());
    out.push(CMD_VENDOR);
    out.push(SUB_CHAN_ADD);
    out.extend_from_slice(name);
    out
}

/// `RESP_CODE_VENDOR | SUB_CHAN_ADD_RESULT | status | slot`
#[must_use]
pub fn encode_channel_add_result(status: ChannelAddStatus, slot: u8) -> Vec<u8> {
    alloc::vec![RESP_CODE_VENDOR, SUB_CHAN_ADD_RESULT, status.code(), slot]
}

#[cfg(test)]
mod tests;
