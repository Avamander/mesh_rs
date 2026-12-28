# xiao-nrf52-repeater

MeshCore repeater and sensor node firmware for the Seeed **XIAO nRF52840** driving an external **SX1262** over SPI.

## Images

```sh
cargo build --release --bin xiao-nrf52-repeater
cargo build --release --bin sensor
```

`sensor` has the sensor role, reports the battery voltage and does not forward packets.

## Hardware

- Seeed **XIAO nRF52840** + **Wio-SX1262** (or an E22-900M22S-class module).
  The `sx126x` config assumes a 1.8 V TCXO, DIO2 RF switching and an RX enable on `RF_SW1`, as on both modules, so a bare-crystal or external-switch module needs a change to `radio.rs`.

### Pin map

| Signal | Module header | XIAO pad | nRF52840 |
|--------|---------------|----------|----------|
| SCK    | J2.6          | D8       | `P1.13`  |
| MISO   | J2.5          | D9       | `P1.14`  |
| MOSI   | J2.4          | D10      | `P1.15`  |
| NSS    | J1.5          | D4       | `P0.04`  |
| RST    | J1.3          | D2       | `P0.28`  |
| BUSY   | J1.4          | D3       | `P0.29`  |
| DIO1   | J1.2          | D1       | `P0.03`  |
| RF_SW1 | J1.6          | D5       | `P0.05`  |
| LED    | none          | D11      | `P0.26`  |

`RF_SW1` is driven as RXEN, high while receiving, as upstream MeshCore drives it.
The red channel of the XIAO's RGB LED lights on transmit.

### Spare pins and peripherals

The closure passed to `run` and `run_sensor` receives these in `board::Spare`, for tasks that publish sensor readings.

| Field                | Resource                                    |
|----------------------|---------------------------------------------|
| `d6`                 | Pad D6, `P1.11`                             |
| `d7`                 | Pad D7, `P1.12`                             |
| `twispi0`, `twispi1` | `TWISPI0` and `TWISPI1`, each I2C or SPI    |
| `uarte0`, `uarte1`   | `UARTE0` and `UARTE1`                       |

Pad D0 is wired to the button and a 10 kΩ pull-up on the Wio-SX1262.

## Battery

A cell on the XIAO's `BAT` pads is read through the board's voltage divider and reported in telemetry and by the `battery` command.
Without a cell, a board on USB reports the charger's output instead, between 3.8 and 4.2 V.
Without USB the node stops when the cell falls below 3.3 V, and restarts at 3.6 V or when USB is connected.
With an LTO, LFP or sodium-ion cell, update over USB and set `battery floor <floor mV> <wake mV>` before unplugging it.

## Storage

Settings are stored on the XIAO's 2 MB QSPI NOR flash, so they persist across reboots and firmware updates, and a factory reset (`wipe-identity`) erases them with the identity.
Flash containing another firmware's files, such as stock MeshCore's companion, is left untouched, and settings are not saved until `storage-format confirm` formats it.

## Flashing

A stock board runs Seeed's Adafruit bootloader, so the first flash installs the fleet bootloader from [`fleet_bootloader_legacy.zip`](../artifacts/fleet_bootloader_legacy.zip).
Subsequent firmware updates use the fleet bootloader's serial DFU, which the firmware enters from the console.
[`xiao_nrf52_otafix_revert_signed.zip`](../artifacts/xiao_nrf52_otafix_revert_signed.zip) restores the stock-style OTAFIX bootloader.
SWD is on the pads on the XIAO's underside.
