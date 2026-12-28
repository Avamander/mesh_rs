# mesh-observer

`no_std` implementation of the MeshCore observer feed, the MQTT messages an observer publishes about the packets it receives.
The crate writes the topics and JSON payloads, schedules the neighbour survey, and has an optional publish-only MQTT client.
Callers supply both the I/O stream and timestamps.

## Topics

The default template is `meshcore/{iata}/{device}/{type}`.

| Placeholder | Value                                                             |
|-------------|-------------------------------------------------------------------|
| `{iata}`    | Location code set by the operator, usually an IATA airport code   |
| `{device}`  | Public key of the observer in uppercase hex                       |
| `{type}`    | `status`, `packets` or `neighbors`                                |
| `{token}`   | Token for brokers that expect one in the topic                    |

`is_topic_level` checks that a location code can be one level of a topic.

## Messages

| Type        | Writer            | Content                                                                     |
|-------------|-------------------|-----------------------------------------------------------------------------|
| `packets`   | `write_packet`    | One received or sent packet: raw bytes, route, path, SNR, RSSI, score and `freq_err` |
| `status`    | `write_status`    | Observer name, model, firmware, radio settings, statistics, position and `power_source` |
| `neighbors` | `write_neighbors` | Zero-hop neighbours with their SNR, age and region scopes                   |

Every writer takes a `core::fmt::Write` sink and allocates nothing.

- Numeric fields of a `packets` message, such as `len`, `SNR` and `RSSI`, are JSON strings.
- Hex is uppercase, except the hops in `path`, which are lowercase.
- Timestamps are UTC with six sub-second digits and a `+00:00` offset.
- Optional fields without a value are omitted.

```rust
use mesh_core::proto::meshcore::header::Frame;
use mesh_observer::{Direction, Origin, Packet, Timestamp, packet_score_qdb, write_packet};

// `frame` is the received packet, `snr_qdb` its SNR in quarter dB and `sf` the spreading factor
let header = Frame::parse(frame)?;
let mut json = String::new();
write_packet(&mut json, &Packet {
    frame,
    header: &header,
    origin: Origin { name: "my-observer", public_key: &public_key },
    at: Timestamp::from_unix(unix_secs, micros),
    direction: Direction::Rx,
    snr_quarter_db: Some(snr_qdb),
    rssi_dbm: Some(rssi),
    score: Some(packet_score_qdb(snr_qdb, sf, frame.len())),
    freq_error_hz: None,
})?;
```

A packet is published as it was received, so adverts in the feed contain the name and, if set, the position of their sender.
When `freq_error_hz` is set on a received packet, it is serialized as the optional `"freq_err"` string field in Hz.

## Features

Both features are off by default.

| Feature | Effect                                                                                                |
|---------|-------------------------------------------------------------------------------------------------------|
| `mqtt`  | MQTT 3.1.1 client over `embedded-io-async`, reconnect backoff, and JWT login signed with the node key |
| `ws`    | MQTT over WebSocket, includes `mqtt`                                                                  |

The client publishes with QoS 0 or 1 and does not subscribe.
Wrap the stream in TLS before passing it to the client.
