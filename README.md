# mesh-rs

A Rust implementation of the [MeshCore](https://github.com/meshcore-dev/meshcore) LoRa mesh protocol, written from
scratch.
The repository contains a `no_std` protocol engine, shared firmware logic, repeater, room server and sensor firmware for eight
boards, and supporting radio and peripheral drivers.

## Boards

| Board                                                 | Hardware                                                   | Firmware images                                  |
|-------------------------------------------------------|------------------------------------------------------------|--------------------------------------------------|
| [`heltec-v2-repeater`](firmware/heltec-v2-repeater)   | Heltec WiFi LoRa 32 V2 (ESP32, SX1276)                     | repeater                                         |
| [`heltec-v3`](firmware/heltec-v3)                     | Heltec WiFi LoRa 32 V3 (ESP32-S3, SX1262, SSD1306 OLED)    | repeater, room server                            |
| [`heltec-v4`](firmware/heltec-v4)                     | Heltec WiFi LoRa 32 V4 (ESP32-S3, SX1262 with external FEM) | repeater, room server                            |
| [`thinknode-m7`](firmware/thinknode-m7)               | Elecrow ThinkNode M7 (ESP32-S3, LR1110, CH390D Ethernet)   | repeater, board and network diagnostic binaries  |
| [`t-lora-dual`](firmware/t-lora-dual)                 | LilyGo T-Lora Dual (ESP32, dual LR1121)                    | cross-band repeater (sub-GHz and 2.4 GHz)        |
| [`xiao-nrf52-repeater`](firmware/xiao-nrf52-repeater) | Seeed XIAO nRF52840 (nRF52840, Wio-SX1262)                 | repeater, sensor                                 |
| [`sensecap-solar`](firmware/sensecap-solar)           | Seeed SenseCAP Solar Node P1 and P1-Pro (nRF52840, SX1262) | repeater                                         |
| [`heltec-t114`](firmware/heltec-t114)                 | Heltec Mesh Node T114 (nRF52840, SX1262)                   | sensor                                           |

Each board directory is an independent Cargo workspace with its own `Cargo.lock`, `rust-toolchain.toml`, and a `README.md`
documenting board-specific hardware details.
Build and flash procedures are shared within each chip family.
See [Building firmware](#building-firmware).
Custom sensors and behaviour can be added from a separate crate.
See [Add-ons and sensor sources](docs/addons.md).

## Crates

| Crate                                         | Role                                                                                                     |
|-----------------------------------------------|----------------------------------------------------------------------------------------------------------|
| [`mesh-core`](crates/mesh-core)               | I/O-free `no_std` node engine: protocol codec, routing, cryptography, and airtime model.                 |
| [`mesh-companion-codec`](crates/mesh-companion-codec) | `no_std` companion message codec and framing for apps and nodes.                           |
| [`mesh-observer`](crates/mesh-observer)       | `no_std` MQTT observer feed: topics, JSON messages, neighbour survey, and a publish-only client.         |
| [`mesh-lora-params`](crates/mesh-lora-params) | Adapters converting MeshCore RF presets to `lora-phy` types.                                             |
| [`firmware-common`](crates/firmware-common)   | Board-agnostic firmware logic: engine loop, radio scheduler, flash storage, node identity, and console.  |
| [`esp-common`](crates/esp-common)             | ESP32-family chip support shared across the ESP boards.                                                  |
| [`nrf52-common`](crates/nrf52-common)         | nRF52840 support shared across the nRF boards.                                                           |
| [`firmware-build`](crates/firmware-build)     | Build-script helpers for the board crates.                                                               |
| [`sha512`](crates/sha512)                     | `no_std` SHA-512 optimized for minimal flash size rather than throughput (package `mesh-rs-sha512`).   |
| [`nrf-cc310`](crates/nrf-cc310)               | Register-level driver for the nRF52840 CryptoCell CC310 accelerator.                                     |
| [`nmea`](crates/nmea)                         | NMEA 0183 sentence parser, stream assembler, and command framing (package `mesh-rs-nmea`).               |
| [`casic`](crates/casic)                       | CASIC binary protocol codec and `$PCAS` commands for Quectel L76K and AT6558 GNSS receivers.             |
| [`airoha`](crates/airoha)                     | `$PAIR` command set for Airoha AG33xx GNSS receivers.                                                    |
| [`lr11xx`](crates/lr11xx)                     | Semtech LR11xx radio driver implementing the `lora-phy` `RadioKind` trait.                               |
| [`lr20xx`](crates/lr20xx)                     | Semtech LR20xx radio driver implementing the `lora-phy` `RadioKind` trait.                               |
| [`ch390`](crates/ch390)                       | WCH CH390D/H Ethernet controller driver with optional `embassy-net` integration.                         |
| [`ssd1306`](crates/ssd1306)                   | Async SSD1306 128x64 I2C OLED driver.                                                                    |
| [`bq27220`](crates/bq27220)                   | Async TI BQ27220 fuel gauge driver.                                                                      |
| [`cw2217`](crates/cw2217)                     | Async Cellwise CW2217 fuel gauge driver.                                                                 |

`third_party/lora-phy` and `third_party/lora-modulation` are a patched fork of
the [lora-rs](https://github.com/lora-rs/lora-rs) radio stack (based on commit `aef7483`).
The patches add a tunable CAD detection peak offset and support for 2.4 GHz LoRa bandwidths, and are applied across all
workspaces via Cargo's `[patch]` table.

## Host tests

The root Cargo workspace includes all crates that can be built and tested on a host machine:

```sh
cargo test --workspace
cargo build -p mesh-core --no-default-features --features meshcore --target thumbv7em-none-eabihf
```

The second command verifies that `mesh-core` compiles in `no_std` mode (requires
`rustup target add thumbv7em-none-eabihf`).
`esp-common`, `nrf52-common`, and the board crates only target embedded architectures and must be built from a board
directory.

## Building firmware

The ESP boards are built with the `esp` Xtensa toolchain from [`espup`](https://github.com/esp-rs/espup) and flashed
with [`espflash`](https://github.com/esp-rs/espflash):

```sh
espup install
. ~/export-esp.sh
```

The nRF52840 boards (`xiao-nrf52-repeater`, `sensecap-solar` and `heltec-t114`) use the pinned nightly toolchain specified in each
board's `rust-toolchain.toml` (installed automatically by `rustup` on first build) and are flashed with
[`probe-rs`](https://probe.rs) or Nordic's `nrfutil`.

Run build commands from inside the target board's directory so Cargo picks up its `.cargo/config.toml` (and
`partitions.csv` on ESP boards).

### Path remapping

By default, Rust panic messages embed full source file paths, which exposes the local checkout directory and adds
about 2 KB to the firmware image.
Each board's `.cargo/config.toml` remaps Cargo registry and toolchain paths.
To strip local checkout paths regardless of where the repository is cloned, pass `--remap-path-prefix` flags through `--config`.
For ESP boards, set these under `build.rustflags`:

```sh
R=$(cd ../.. && pwd -P)
REMAP="build.rustflags=['--remap-path-prefix=$R=.','--remap-path-prefix=$R/crates=@c','--remap-path-prefix=$R/third_party=@t','--remap-path-prefix=$R/crates/firmware-common/src=@f']"
cargo build --release --config "$REMAP"
```

Because the nRF boards define `rustflags` per target rather than globally, pass the same entries under
`target.thumbv7em-none-eabihf.rustflags` instead of `build.rustflags`.
Omitting `--config "$REMAP"` still produces a working build, and only the embedded panic path strings differ.

## Features

Board `Cargo.toml` manifests define the following Cargo features where supported by the hardware:

| Feature          | Effect                                                                                                                | Boards                                                            |
|------------------|-----------------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------|
| `repeater`       | Builds the repeater binary (packet forwarding and remote admin login).                                                | `heltec-v3`, `heltec-v4`                                          |
| `room`           | Builds the room server binary (stores posts and replays them to members without forwarding packets).                  | `heltec-v3`, `heltec-v4`                                          |
| `login`          | Enables console commands to set persistent admin, guest and read-only passwords.                                      | `heltec-v3`, `heltec-v4`                                          |
| `oled`           | Displays status pages on the SSD1306 OLED screen.                                                                     | `heltec-v3`, `heltec-v4`                                          |
| `wifi`           | Enables Wi-Fi station mode, SNTP clock sync, and passive 802.11v beacon time sync.                                    | `heltec-v3`, `heltec-v4`                                          |
| `hwcrypto`       | Offloads hashing and AES to hardware accelerators (ESP32-S3 SHA/AES peripherals or nRF52840 CryptoCell CC310).        | `heltec-v3`, `heltec-v4`, `xiao-nrf52-repeater`, `sensecap-solar`, `heltec-t114` |
| `firmware-debug` | Enables bring-up diagnostics, including per-frame logging.                                                            | all eight boards                                                  |
| `freq-sweep`     | Sweeps the carrier frequency after prolonged silence so a node with crystal drift can still acquire the mesh.          | `heltec-v2-repeater`, `xiao-nrf52-repeater`, `sensecap-solar`, `heltec-t114` |

## License

All code and modifications in this repository are licensed under the [GNU Affero General Public License v3.0](LICENSE) only, except for `third_party/codec2`.
That crate and its modifications are licensed under the [GNU Lesser General Public License v2.1](third_party/codec2/LICENSE-LGPL-2.1) only.
It is derived from [`codec2`](https://crates.io/crates/codec2) by David Rowe and Matt Weeks, and its `src/kiss_fft.rs` is under the 3-clause BSD license, Copyright (c) 2003-2010 Mark Borgerding.

The following vendored crates are derived from MIT-licensed upstream projects:

- `crates/lr11xx`, [`lr11xx`](https://crates.io/crates/lr11xx), originally licensed under MIT, Copyright (c) 2023-2025
  QUARTIQ GmbH.
- `third_party/lora-phy`, [lora-rs](https://github.com/lora-rs/lora-rs), originally licensed under MIT, Copyright (c)
  2022-2023 lora-phy project contributors.
- `third_party/lora-modulation`, [lora-rs](https://github.com/lora-rs/lora-rs), originally licensed under MIT, Copyright
  (c) 2017,2018,2019,2020 Ivaylo Petrov.

The bootloader packages in [`firmware/artifacts`](firmware/artifacts) are prebuilt third-party binaries.
