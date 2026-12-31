# Heltec WiFi LoRa 32 V4 firmware

Two images for the Heltec WiFi LoRa 32 V4 (ESP32-S3 + SX1262 behind an external front-end module): a repeater and a room server.
Each image supports the V4.2 (GC1109 FEM), the V4.3 (KCT8103L FEM) and the V4-R8 (ESP32-S3R8, KCT8103L FEM), and detects the board at boot.

## Spare pins and peripherals

The closure passed to `run_repeater` and `run_room` receives these in `Spare`, for tasks that publish sensor readings.

| Field              | Resource                                                                      |
|--------------------|-------------------------------------------------------------------------------|
| `gpio3`, `gpio4`   | I2C SDA and SCL of the expansion kit's sensors                                |
| `gpio38`, `gpio39` | UART of the GNSS connector                                                    |
| `gpio34`           | Enable line of the GNSS connector, active low, `None` on the V4-R8            |
| `gpio42`           | Reset line of the GNSS connector, active low, or its enable line on the V4-R8 |
| `i2c1`             | `I2C1`                                                                        |
| `spi3`             | `SPI3`                                                                        |
| `uart1`, `uart2`   | `UART1` and `UART2`                                                           |

## Battery

When the cell falls below 3.3 V the node stops, measures the cell every 10 minutes and restarts at 3.6 V.
Pressing PRG restarts it earlier if the cell is above 3.3 V.
The USB port is off while the node is stopped, so flashing needs PRG held during a press of RST.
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
