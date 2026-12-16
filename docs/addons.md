# Add-ons and sensor sources

Build custom repeaters, room servers, and sensor nodes in a separate binary crate without forking this repository.
Every board crate exposes two independent extension points:

| Extension point   | Runs in                        | Use it for                                                                                                                           |
|-------------------|--------------------------------|--------------------------------------------------------------------------------------------------------------------------------------|
| **Sensor source** | Its own Embassy task           | Blocking or async hardware I/O (I2C/SPI/ADC sensors) that publishes telemetry readings.                                              |
| **Add-on**        | The engine task (non-blocking) | Reacting to mesh events, readings, and timers, sending commands, raising alerts, custom admin CLI commands, and persistent settings. |

## End-to-end example: temperature alert

This example wires a sensor task that publishes an external temperature on CayenneLPP channel `2` together with an add-on that alerts admins when the temperature exceeds a configurable limit.

### 1. Publish readings from a sensor task (`src/temp_sensor.rs`)

A sensor source is a normal Embassy task.
Read your sensor, round to its meaningful resolution, and call `readings::publish`.
Call `readings::withdraw` if the sensor stops responding so stale values are not reported as current.

```rust
use embassy_time::{Duration, Timer};
use firmware_common::readings;
use mesh_core::proto::meshcore::response::LPP_TEMPERATURE;

pub const CHANNEL: u8 = 2;

#[embassy_executor::task]
pub async fn task() -> ! {
    loop {
        match read_tenths_c().await {
            Some(raw) => {
                let _ = readings::publish(CHANNEL, LPP_TEMPERATURE, raw);
            }
            None => readings::withdraw(CHANNEL, LPP_TEMPERATURE),
        }
        Timer::after(Duration::from_secs(60)).await;
    }
}

/// Read temperature in 0.1 °C (wire unit of `LPP_TEMPERATURE`), or `None` on sensor failure
async fn read_tenths_c() -> Option<i64> {
    None // Replace with I2C/SPI/ADC driver read
}
```

Published readings automatically appear in telemetry replies, subscription pushes, and `GET_AVG_MIN_MAX` history.

### 2. React to readings in an add-on (`src/temp_alert.rs`)

Implement `firmware_common::addon::Addon`.
Only `NAME` and `new` are required, and every other method defaults to a no-op.

```rust
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use firmware_common::addon::{Addon, CliCx, Cx, Priority};
use mesh_core::proto::meshcore::response::LPP_TEMPERATURE;

use crate::temp_sensor::CHANNEL;

const DEFAULT_LIMIT_DC: i16 = 500; // 50.0 °C in 0.1 °C units
const HYSTERESIS_DC: i16 = 20; // Clear alert 2.0 °C below limit
const ALERT_OVERHEAT: u8 = 0;

pub struct TempAlert {
    limit_dc: i16,
}

impl Addon for TempAlert {
    const NAME: &'static str = "tempalert";

    fn new() -> Self {
        Self {
            limit_dc: DEFAULT_LIMIT_DC,
        }
    }

    fn restore(&mut self, record: &[u8]) {
        if let Ok(bytes) = <[u8; 2]>::try_from(record) {
            self.limit_dc = i16::from_le_bytes(bytes);
        }
    }

    fn tick(&mut self, cx: &mut Cx<'_>) {
        let Some(reading) = cx.reading(CHANNEL, LPP_TEMPERATURE) else {
            cx.clear(ALERT_OVERHEAT);
            return;
        };
        if reading.raw >= i64::from(self.limit_dc) {
            let msg = format!(
                "Temp {}.{} C >= {}.{} C",
                reading.raw / 10,
                (reading.raw % 10).abs(),
                self.limit_dc / 10,
                (self.limit_dc % 10).abs(),
            );
            let _ = cx.alert(ALERT_OVERHEAT, Priority::High, &msg);
        } else if reading.raw <= i64::from(self.limit_dc - HYSTERESIS_DC) {
            cx.clear(ALERT_OVERHEAT);
        }
    }

    fn run_cli(&mut self, cx: &mut CliCx<'_, '_>, args: &str) -> Option<String> {
        if args.is_empty() {
            return Some(format!("{}.{} C", self.limit_dc / 10, (self.limit_dc % 10).abs()));
        }
        let Ok(deg_c) = args.parse::<i16>() else {
            return Some(String::from("Error: expected whole degrees C"));
        };
        let limit_dc = deg_c.saturating_mul(10);
        if cx.save(&limit_dc.to_le_bytes()).is_err() {
            return Some(String::from("Error: could not save setting"));
        }
        self.limit_dc = limit_dc;
        Some(format!("OK - tempalert {deg_c} C"))
    }

    fn config_lines(&self, lines: &mut Vec<String>) {
        if self.limit_dc != DEFAULT_LIMIT_DC {
            lines.push(format!("tempalert {}", self.limit_dc / 10));
        }
    }
}
```

### 3. Wire both into a board binary (`src/main.rs`)

Pass add-ons to the board entry point as a tuple of one to four types (or `()` for none).
The first type parameter is the board `Extension` (`()` selects the public build).
Spawn sensor tasks inside the closure, which also receives the board's `Spare` struct containing unused pins and bus peripherals (listed in each board's `README.md`).

```rust
#![no_std]
#![no_main]

extern crate alloc;

mod temp_alert;
mod temp_sensor;

use embassy_executor::Spawner;

use crate::temp_alert::TempAlert;

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    xiao_nrf52_repeater::run::<(), (TempAlert,)>(spawner, |spawner, _spare| {
        spawner.spawn(temp_sensor::task().expect("spawn temp_sensor"));
    })
    .await
}
```

## Project setup

Create a standalone binary crate next to a checkout of this repository (for example at `../meshcore-rs`).
Your `Cargo.toml` needs the target board crate, `firmware-common`, `mesh-core`, `embassy-time`, and the patched `lora-phy` entry:

```toml
[package]
name = "my-node"
version = "0.1.0"
edition = "2024"

[workspace]

[patch."https://github.com/lora-rs/lora-rs.git"]
lora-phy = { path = "../meshcore-rs/third_party/lora-phy" }

[[bin]]
name = "my-node"
path = "src/main.rs"
test = false

[dependencies]
xiao-nrf52-repeater = { path = "../meshcore-rs/firmware/xiao-nrf52-repeater" }
firmware-common = { path = "../meshcore-rs/crates/firmware-common" }
mesh-core = { path = "../meshcore-rs/crates/mesh-core", default-features = false, features = ["meshcore"] }

embassy-executor = { version = "0.10", features = ["defmt", "platform-cortex-m", "executor-thread"] }
embassy-time = "0.5"
cortex-m-rt = "0.7"

[build-dependencies]
firmware-build = { path = "../meshcore-rs/crates/firmware-build" }

[profile.release]
codegen-units = 1
debug = 2
lto = "fat"
opt-level = "s"
```

1. Copy `rust-toolchain.toml` and `.cargo/config.toml` from the target board directory, updating relative paths in `config.toml` to point into the checkout.
2. Add a `build.rs` calling `firmware_build::nrf_link_scripts()` on nRF52840 boards or `firmware_build::esp_linker()` on ESP32 boards.
3. On ESP32 boards, match the `main` attributes and HAL dependencies of that board's own binary.
4. If a sensor task names a peripheral type from `Spare`, add `embassy-nrf` or `esp-hal` matching the board crate's version.

### Board entry points

| Board                 | Entry points               | Notes                                                                 |
|-----------------------|----------------------------|-----------------------------------------------------------------------|
| `heltec-v2-repeater`  | `repeater::run`            |                                                                       |
| `heltec-v3`           | `run_repeater`, `run_room` |                                                                       |
| `heltec-v4`           | `run_repeater`, `run_room` |                                                                       |
| `heltec-t114`         | `run_sensor`               | Sensor node only.                                                     |
| `sensecap-solar`      | `run`                      | Takes a GNSS hook before the closure (`sensecap_solar::gnss::disable` keeps GNSS off). |
| `t-lora-dual`         | `bridge::run`              | No settings store, so `save` returns `SaveError::NoStore`.            |
| `thinknode-m7`        | `node::run`                |                                                                       |
| `xiao-nrf52-repeater` | `run`, `run_sensor`        | `run_sensor` runs a sensor node with the same signature.              |

## API reference

### `Addon` lifecycle

`NAME` must be a single word without whitespace and unique within the add-on set (verified at compile time).
Built-in admin commands take precedence over an add-on with the same first word.

| Method         | When it runs                                                                                               |
|----------------|------------------------------------------------------------------------------------------------------------|
| `new`          | Once at boot.                                                                                              |
| `restore`      | Once at boot with the last persisted record, if one exists in flash.                                       |
| `on_event`     | On every engine event, including events produced by commands the add-on sent.                              |
| `tick`         | When `next_due` has elapsed, or after a published reading or the power source changes.                     |
| `next_due`     | After every engine step to schedule the next timed tick.                                                   |
| `run_cli`      | On any console or remote admin line whose first word is `NAME`, with the rest of the line as `args`.       |
| `config_lines` | During `config` export, to append admin lines that reproduce non-default settings.                         |

### `Cx` and `CliCx`

| Method                | Available on   | Purpose                                                                      |
|-----------------------|----------------|------------------------------------------------------------------------------|
| `now`, `wall_clock`   | `Cx`, `CliCx`  | Monotonic time since boot, and Unix epoch seconds once the clock is set.     |
| `save`                | `Cx`, `CliCx`  | Persist up to 256 bytes for this add-on, or delete the record when empty.    |
| `state`               | `Cx`           | Read-only access to contacts, channels, neighbours, and counters.            |
| `readings`, `reading` | `Cx`           | Snapshot of all published readings, or one `(channel, type_id)` entry.       |
| `power_source`        | `Cx`           | Sensed power source, or `Unknown` on boards without supply sensing.          |
| `send`                | `Cx`           | Enqueue a `Command` (such as `SendGroupText` or `SendText`) for the engine.  |
| `alert`, `clear`      | `Cx`           | Raise or clear an alert by add-on-local `id`.                                |
| `install_channel`     | `CliCx`        | Add and persist a channel in the node's channel table, returning its slot.   |
| `remove_channel`      | `CliCx`        | Clear and remove a channel slot from the node's channel table.               |

### `readings`

- `readings::publish(channel, type_id, raw)` stores a scalar CayenneLPP value in its wire unit (for example 0.1 °C for `LPP_TEMPERATURE`).
- Channel `1` is reserved for the node itself (`battery_mv` is voltage on channel `1`), so external sensors use channel `2` and above.
- `publish` returns `PublishError` for an unknown or non-scalar type, a reserved channel (`0` or self-voltage on `1`), an out-of-range value (which also withdraws any earlier value for that entry), or a full table.
- Publishing the same value again is a no-op and does not wake the engine or consume a history entry.

## Operational rules and limits

| Resource | Limit | Behavior at limit |
|---|---|---|
| Add-ons per binary | 4 | Enforced by `AddonSet` tuple impls (`()` or 1 to 4 types). |
| Persisted record | 256 B per add-on | `save` returns `SaveError::TooLong` (or `NoStore` without a mounted store). |
| Published readings | 16 `(channel, type_id)` pairs | `publish` returns `PublishError::Full`. |
| `GET_AVG_MIN_MAX` history | 59 past intervals + current | Oldest interval is evicted on the next change. |
| Command queue | 8 pending, 8 dispatched/s | `send` drops the command and returns `QueueFull`. |
| Change-triggered ticks | At most 1/s | Coalesces changes since the last tick, and an overdue `next_due` retries after 1 s. |
| Active alerts | 4 per add-on set | `alert` returns `AlertError::Full`. |

- **Never block in `Addon` methods.**
  They run on the engine task, so move any waiting or peripheral I/O into a sensor source task.
- **Rate-limit mesh replies.**
  An add-on that transmits in response to received packets must enforce its own cooldown so two nodes cannot trigger a reply loop.
- **Avoid noisy telemetry updates.**
  Round sensor readings to meaningful steps before publishing, since every change wakes the engine loop and consumes a history slot.
- **Alert delivery and permissions.**
  `alert` delivers sequentially to each ACL entry with the matching priority bit: 1 attempt for `Priority::Low` (bit `+64`) and up to 4 attempts until acknowledged for `Priority::High` (bit `+128`).
  Raising an active alert ID is a no-op until `clear` is called.
  On sensor nodes, the first admin login grants both alert bits automatically.
  On any node, `setperm <pubkey-hex> <permissions>` sets the role plus alert bits (`setperm <pubkey-hex> 3` clears both for an admin, and later logins do not restore them).

## Memory and flash budget

Without add-ons (`()`), the engine task is statically allocated and the add-on wrapper is zero-sized.
With one or more add-ons, boot makes two heap allocations: one `Rc<RefCell<...>>` for the add-on structs, command queue, and active alert table, and one leaked `Box<TaskStorage<...>>` for the engine task future.

- On the XIAO nRF52840 repeater, the engine task future is 4,152 bytes without add-ons.
- A small add-on adds roughly 6 KB of flash.
- The 16-entry readings table is statically allocated in every image.
