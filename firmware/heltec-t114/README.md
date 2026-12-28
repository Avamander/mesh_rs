# heltec-t114

MeshCore sensor node firmware for the Heltec **Mesh Node T114** (nRF52840, SX1262).

## Images

```sh
cargo build --release --bin sensor
```

`sensor` has the sensor role, reports the battery voltage and does not forward packets.
The image has no BLE, display or GNSS support.

## Hardware

- Heltec **Mesh Node T114**, with the SX1262 and its 1.8 V TCXO on the board.
  DIO2 drives the antenna switch and DIO3 powers the TCXO, so neither is wired to the MCU.

### Pin map

| Signal | nRF52840 |
|--------|----------|
| SCK    | `P0.19`  |
| MISO   | `P0.23`  |
| MOSI   | `P0.22`  |
| NSS    | `P0.24`  |
| RST    | `P0.25`  |
| BUSY   | `P0.17`  |
| DIO1   | `P0.20`  |
| LED    | `P1.03`  |
| USER   | `P1.10`  |

The display and GNSS connector are unused and held off.
The display rail and backlight gates (`P0.03`, `P0.15`) are driven high, and `Vext_Ctrl` (`P0.21`), the pixel data line (`P0.14`) and the GNSS `RESET` and `WAKE_UP` pins (`P1.06`, `P1.02`) are driven low.
System OFF latches these levels.

### Spare pins and peripherals

The closure passed to `run_sensor` receives these in `board::Spare`, for tasks that publish sensor readings.

| Field                         | Resource                                            |
|-------------------------------|-----------------------------------------------------|
| `p0_07`, `p0_08`              | Header P2, I2C pins used for sensors upstream       |
| `p0_05`, `p1_12` to `p1_15`   | Header P2, shared with the empty QSPI footprint     |
| `p0_28` to `p0_31`            | Header P2, analogue inputs AIN4 to AIN7             |
| `p0_13`, `p0_16`, `p1_01`     | Header P1                                           |
| `vext`                        | Switch for the 3.3 V `Ve` pin, an `Output` at low   |
| `twispi0`, `twispi1`          | `TWISPI0` and `TWISPI1`, each I2C or SPI            |
| `spi3`, `uarte0`, `uarte1`    | `SPI3`, `UARTE0` and `UARTE1`                       |

`Ve` is on header P2 beside `P0.08` and `P0.07`, so a sensor's supply can be switched off between readings.
It also supplies the GNSS connector and the two RGB pixels.
A sensor bus on `Ve` must be released before `vext` is driven low, so that no pin drives into an unpowered part.

`P0.09` and `P0.10` are NFC pins and are not offered, because using them as GPIO writes `UICR`.
`SAADC` is used by the battery task, so the analogue pins are offered as GPIO only.

## Battery

The cell is read on AIN2 through a 390 kΩ over 100 kΩ divider that `P0.06` switches in for each sample.
The reading is reported in telemetry and by the `battery` command.

### Boot lock

Without USB the node stops when the cell falls below 3.3 V, and restarts when the solar input has charged it to 3.6 V.
Connecting USB restarts it, and pressing USER restarts it if the cell is at or above the floor voltage.
With an LTO, LFP or sodium-ion cell, update over USB and set `battery floor <floor mV> <wake mV>` before unplugging it.

## Button and LED

USER held through reset enters DFU.
USER held for 1.5 s powers the node off, and a press wakes it.
The green LED lights on transmit.

## Storage

Settings are stored in the nRF52840's internal flash, between the application and the identity page, so they persist across reboots and firmware updates.
Other images built for this flash layout preserve the node name, radio settings and key.
A factory reset (`wipe-identity`) erases the settings and identity, returning the node to defaults.

## Flashing

A stock board runs Heltec's Adafruit bootloader, so the first flash installs the fleet bootloader from [`fleet_bootloader_legacy.zip`](../artifacts/fleet_bootloader_legacy.zip).
Subsequent firmware updates use the fleet bootloader's serial DFU, which the firmware enters from the console.
[`heltec_t114_stock_revert_signed.zip`](../artifacts/heltec_t114_stock_revert_signed.zip) restores the stock bootloader.
