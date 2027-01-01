# Heltec WiFi LoRa 32 V2 repeater

A MeshCore repeater for the Heltec WiFi LoRa 32 V2, a classic ESP32 with an SX1276 radio.
The node defaults to the EU/UK Narrow preset and transmits at 17 dBm through the SX1276's PA_BOOST output.
The admin and guest passwords are unset, so remote logins are rejected until one is set with the `login` console line.

## Flash layout

`partitions.csv` places the app at `0x10000` (`0x3af000` bytes), a 256 KB settings store at `0x3bf000`, and the
identity record in the final 4 KB sector at `0x3ff000`.
Flash the partition table once (`cargo run` does this automatically via `--partition-table partitions.csv`).
Firmware updates write only the app partition, preserving both the settings store and the node identity at `0x3ff000`.

## Pin map

| Function                 | GPIO        |
|--------------------------|-------------|
| SX1276 SCK / MOSI / MISO | 5 / 27 / 19 |
| SX1276 NSS / RESET       | 18 / 14     |
| SX1276 DIO0 / DIO1       | 26 / 35     |
| LED                      | 25          |

## Spare pins and peripherals

The closure passed to `repeater::run` receives these in `repeater::Spare`, for tasks that publish sensor readings.

| Field              | Resource                                             |
|--------------------|------------------------------------------------------|
| `gpio21`           | Switch of the `Vext` pins and the OLED, active low   |
| `gpio33`, `gpio36` | Header pins of the same numbers, `gpio36` input only |
| `i2c0`, `i2c1`     | `I2C0` and `I2C1`                                    |
| `spi3`             | `SPI3`                                               |
| `uart1`, `uart2`   | `UART1` and `UART2`                                  |
