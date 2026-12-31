# mesh-companion-codec

`no_std` codec for the MeshCore companion protocol, the link between a node and a phone or desktop app.
It encodes the commands a client sends, decodes the replies and pushes into `CompanionEvent`, and reassembles fragmented frames.
The same crate has the node's direction: `decode_command`, `encode_resp_*` and `encode_push_*`.
It performs no I/O, so the caller supplies the transport.
Unrecognized opcodes decode to `CompanionEvent::Other` or `CompanionCommand::Other`.

## Framing

A byte stream (serial or TCP) carries frames as `sync | u16 LE length | payload`.
The sync byte is `SYNC_TO_NODE` (`0x3C`) for app to node and `SYNC_FROM_NODE` (`0x3E`) for node to app.
A payload is 1 to `MAX_FRAME_SIZE` (176) bytes from the app and 1 to `MAX_REPLY_FRAME_SIZE` (188) bytes from the node.
BLE transfers whole payloads without framing.
The module is `mesh_core::proto::meshcore::companion::framing`, re-exported here as `framing`.

```rust
use mesh_companion_codec::{encode_app_start, decode, framing};

// Send: check that the payload fits, then write the header and the payload
let payload = encode_app_start(b"my-app");
assert!(framing::fits(framing::SYNC_TO_NODE, &payload));
let header = framing::header(framing::SYNC_TO_NODE, &payload);

// Receive: feed every read, with any monotonic millisecond counter
let mut deframer = framing::Deframer::new(framing::SYNC_FROM_NODE);
deframer.feed(now_ms, &bytes_read, |payload| {
    let event = decode(payload);
});
```

The deframer rejects a declared length above the maximum of its direction, and drops a frame that is incomplete after `PARTIAL_TIMEOUT_MS` (2 s), so a corrupt length does not consume the frames after it.

## Opening a session

The client sends two commands after connecting.

1. `CMD_APP_START` (`encode_app_start`) carries 7 reserved bytes and the app name, and returns `RESP_CODE_SELF_INFO` with the node's identity.
2. `CMD_DEVICE_QUERY` (`encode_device_query`) carries the protocol version the app supports, and returns `RESP_CODE_DEVICE_INFO`.

An app that passes `APP_TARGET_VER_FRAME_FRAGMENTS` or higher receives oversized node-to-app frames as `PUSH_CODE_FRAME_FRAGMENT` chunks.
`FrameReassembler` rebuilds the original frame from them.

## Queued messages

The node queues inbound messages and sends the push `PUSH_CODE_MSG_WAITING` (`CompanionEvent::MessageWaiting`).
The client then sends `CMD_SYNC_NEXT_MESSAGE` (`encode_sync_next_message`), and the node replies with one queued message.
The client repeats the command after each message until the node returns `RESP_CODE_NO_MORE_MESSAGES`.
A queued message that arrives as fragments is acknowledged with `encode_sync_next_message_ack`, which releases the next fragment.

## Matching replies

A direct reply (`RESP_CODE_*`) has no request identifier, so a client sends one command at a time and matches the reply by its type.
Results from another node arrive later as pushes, and three of them can be matched to their request:

- `PUSH_CODE_SEND_CONFIRMED` has the acknowledgement code from the `RESP_CODE_SENT` reply to the message.
- `PUSH_CODE_BINARY_RESPONSE` has the tag from the `RESP_CODE_SENT` reply to the request.
- `PUSH_CODE_TRACE_DATA` has the tag that the client passed to `encode_send_trace_path`.

## Layout

The crate depends only on `mesh-core`, which has the keys, paths, adverts and the reply contents such as telemetry, history and the access list.

## License

This crate is licensed under the GNU AGPL v3.0-only with the following storefront exception:

Additional Permission under GNU AGPL version 3 section 7

Notwithstanding any other provision of the GNU Affero General Public License, version 3 ("AGPL-3.0-only"), the copyright holders of this Program grant you an additional permission under section 7 to convey a covered work in non-source form through the Apple App Store, Google Play or the Microsoft Store ("Permitted Storefronts"), solely to the extent required by their mandatory terms or technical restrictions, provided that:

(a) you make the complete Corresponding Source of the entire conveyed work publicly available in accordance with AGPL-3.0-only (with or without this permission) through an unrestricted channel;  
(b) you impose no additional legal or technical restrictions beyond those strictly required by the Permitted Storefront; and  
(c) you preserve all required notices and clearly state the license and source location in the application and, where permitted, the storefront listing.

All other terms of AGPL-3.0-only remain in effect. This permission does not allow relicensing or restrictive distribution outside the Permitted Storefronts.