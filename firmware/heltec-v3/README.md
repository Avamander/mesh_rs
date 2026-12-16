# Heltec WiFi LoRa 32 V3 firmware

Two images for the Heltec WiFi LoRa 32 V3 (ESP32-S3FN8, 8 MB flash, no PSRAM, with a bare SX1262 and no front-end
module): a repeater and a room server.
The battery-gate polarity flipped at board revision 3.2, and one image supports both by probing the gate's resting level
at boot.

## Spare pins and peripherals

The closure passed to `run_repeater` and `run_room` receives these in `Spare`, for tasks that publish sensor readings.

| Field                                                    | Resource                        |
|----------------------------------------------------------|---------------------------------|
| `gpio5`, `gpio6`, `gpio33`, `gpio34`, `gpio47`, `gpio48` | Header pins of the same numbers |
| `i2c1`                                                   | `I2C1`                          |
| `spi3`                                                   | `SPI3`                          |
| `uart1`, `uart2`                                         | `UART1` and `UART2`             |

## Build

```sh
cargo build --release --bin repeater --features repeater
cargo build --release --bin room --features room
```

`default` enables the OLED status pages (`oled`) and Wi-Fi with SNTP time sync (`wifi`).
The room server uses the built-in admin and guest passwords and does not forward packets.
