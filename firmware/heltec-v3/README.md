# Heltec WiFi LoRa 32 V3 firmware

Two images for the Heltec WiFi LoRa 32 V3 (ESP32-S3FN8, 8 MB flash, no PSRAM, with a bare SX1262 and no front-end
module): a repeater and a room server.
The battery-gate polarity flipped at board revision 3.2, and one image supports both by probing the gate's resting level
at boot.

## Spare pins and peripherals

The closure passed to `run_repeater` and `run_room` receives these in `Spare`, for tasks that publish sensor readings.

| Field                                                              | Resource                                               |
|--------------------------------------------------------------------|--------------------------------------------------------|
| `gpio5`, `gpio6`, `gpio26`, `gpio33`, `gpio34`, `gpio47`, `gpio48` | Header pins of the same numbers                        |
| `i2c1`                                                             | `I2C1`                                                 |
| `spi3`                                                             | `SPI3`                                                 |
| `uart1`, `uart2`                                                   | `UART1` and `UART2`                                    |
| `vext`                                                             | Claims on the supply of the `Ve` pins and the OLED     |

## Battery

When the cell falls below 3.3 V the node stops, measures the cell every 10 minutes and restarts at 3.6 V.
Pressing PRG restarts it earlier if the cell is above 3.3 V.
The board does not detect USB power, so connecting USB does not restart a stopped node.
To start it without a charged cell, disconnect the cell and power the board over USB.

| Command                        | Effect                                                                                           |
|--------------------------------|--------------------------------------------------------------------------------------------------|
| `battery floor <floor> <wake>` | Voltages in mV at which the node stops and restarts, `off` to run at every voltage               |
| `battery assume <mV>`          | Cell voltage under which the node assumes battery operation and turns Wi-Fi off, 3900 by default |
| `battery assume off`           | Turns the detection off, and with it the stop at low voltage                                     |
| `set adc.multiplier <v>`       | Corrects the measured voltage                                                                    |

Calibrate before relying on these voltages: measure the cell with a multimeter, compare it with the output of `battery`, and correct the difference with `set adc.multiplier`.
With an LTO, LFP or sodium-ion cell, disconnect the cell, update over USB, set `battery floor` and `battery assume off` or a lower value, and then reconnect it.

## Build

```sh
cargo build --release --bin repeater --features repeater
cargo build --release --bin room --features room
```

`default` enables the OLED status pages (`oled`) and Wi-Fi with SNTP time sync (`wifi`).
The room server uses the built-in admin and guest passwords and does not forward packets.
