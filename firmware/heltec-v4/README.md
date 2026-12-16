# Heltec WiFi LoRa 32 V4 firmware

Two images for the Heltec WiFi LoRa 32 V4 (ESP32-S3R2 + SX1262 behind an external front-end module): a repeater and a
room server.
Both revisions, V4.2 (GC1109 FEM) and V4.3 (KCT8103L FEM), build into one image, and the fitted part is detected at
boot.

## Spare pins and peripherals

The closure passed to `run_repeater` and `run_room` receives these in `Spare`, for tasks that publish sensor readings.

| Field              | Resource                                                   |
|--------------------|------------------------------------------------------------|
| `gpio3`, `gpio4`   | I2C SDA and SCL of the expansion kit's sensors             |
| `gpio38`, `gpio39` | UART of the GNSS connector                                 |
| `gpio34`           | Enable line of the GNSS connector, active low              |
| `gpio42`           | Reset line of the GNSS connector, active low               |
| `i2c1`             | `I2C1`                                                     |
| `spi3`             | `SPI3`                                                     |
| `uart1`, `uart2`   | `UART1` and `UART2`                                        |

## Build

```sh
cargo build --release --bin repeater --features repeater
cargo build --release --bin room --features room
```

`default` enables the OLED status pages (`oled`) and Wi-Fi with SNTP time sync (`wifi`).
The room server uses the built-in admin and guest passwords and does not forward packets.
