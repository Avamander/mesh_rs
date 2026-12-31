//! Companion-link constants shared by the protocol engine, board integration, and companion codec, and the
//! byte-stream framing of the link.

pub mod framing;
pub mod ws;

/// Binary request types: sensor telemetry gated by the inverse permission mask in its first
/// reserved byte, a sensor min/max/avg series summary (read-only or above), and the server's access
/// list (admin only). Unauthorized requests are ignored without a reply.
pub const REQ_TYPE_GET_TELEMETRY_DATA: u8 = 0x03;
pub const REQ_TYPE_GET_AVG_MIN_MAX: u8 = 0x04;
pub const REQ_TYPE_GET_ACCESS_LIST: u8 = 0x05;

/// Favourite bit in the client-managed contact flags byte (`0x02`/`0x04`/`0x08` are the telemetry
/// base/location/environment permissions). A favourite is exempt from expiry and eviction.
pub const CONTACT_FLAG_FAVOURITE: u8 = 0x01;

/// Remote-CLI grant bit in the client-managed contact flags byte: allows the contact to execute
/// this node's CLI via a [`TxtType::CliCommand`](super::txt::TxtType::CliCommand) message.
pub const CONTACT_FLAG_REMOTE_CLI: u8 = 0x10;

/// Clock-tower bit in the client-managed contact flags byte: designates a favourite contact to be
/// queried for the time while this node's wall clock ranks below `Mesh`.
pub const CONTACT_FLAG_TIME_TOWER: u8 = 0x20;

/// Padded channel name length inside a `CHANNEL_INFO` record
pub const CHANNEL_NAME_SIZE: usize = 32;
/// Max `node_name` bytes on the `SELF_INFO` wire: a 32-byte NUL-terminated buffer (31 usable), so a
/// longer operator-configured name is truncated to fit within the device frame cap.
pub const NODE_NAME_MAX: usize = 31;

/// Companion frame buffer size: maximum byte length of a single transport frame
pub const MAX_FRAME_SIZE: usize = 176;
/// Maximum byte length of a node-to-app frame: a 4-byte push header and a whole mesh payload.
/// Diverges from upstream, which cuts the text of a received message to fit [`MAX_FRAME_SIZE`].
pub const MAX_REPLY_FRAME_SIZE: usize = 4 + super::header::MAX_PAYLOAD;

/// `CMD_RUN_CLI_COMMAND` (v14+): opcode followed by CLI command text, replied to with
/// [`RESP_CODE_CLI_REPLY`] frames. Runs at local trust (sender timestamp 0).
pub const CMD_RUN_CLI_COMMAND: u8 = 66;

/// Command failure response opcode, with the reason code in the second byte
pub const RESP_CODE_ERR: u8 = 1;
/// Reply to `CMD_RUN_CLI_COMMAND` (v14+): opcode followed by the CLI reply text, with the 3-char
/// correlation prefix prepended when present in the command.
pub const RESP_CODE_CLI_REPLY: u8 = 29;

/// [`RESP_CODE_ERR`] reason code for an unsupported command
pub const ERR_CODE_UNSUPPORTED_CMD: u8 = 1;
