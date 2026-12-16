# ThinkNode M7 (Elecrow)

A MeshCore **repeater** on the Elecrow ThinkNode M7: an ESP32-S3 with an LR1110 radio, a wired Ethernet link and PoE.

Select either Ethernet or Wi-Fi at build time:

```sh
cargo build --release --bin node                                       # `eth`, the default
cargo build --release --bin node --no-default-features --features wifi
```

Use `wifi` when powering the board over USB-C without an Ethernet connection.

## Pin map

| Function                       | GPIO                       |
|--------------------------------|----------------------------|
| LR1110 SCK / MISO / MOSI / NSS | 11 / 9 / 10 / 12           |
| LR1110 RESET / BUSY / IRQ      | 39 / 13 / 38               |
| CH390D SCLK / MOSI / MISO / CS | 47 / 48 / 14 / 21          |
| CH390D INT                     | 45                         |
| Status LED                     | 3, active low              |
| Pairing / LoRa LED             | 46                         |
| Button                         | 4, active low with pull-up |
| UART TX / RX (console)         | 43 / 44                    |

The USB-C port is a WCH USB-UART bridge (1a86:7522) on the console UART, not the ESP32-S3's native USB.

## Spare peripherals

The closure passed to `node::run` receives these in `node::Spare`, for tasks that publish sensor readings.

| Field            | Resource            |
|------------------|---------------------|
| `i2c0`, `i2c1`   | `I2C0` and `I2C1`   |
| `uart1`, `uart2` | `UART1` and `UART2` |

## LEDs

The status LED reports the network connection:

| LED        | State                         |
|------------|-------------------------------|
| Fast blink | the link driver never started |
| Off        | no cable, or no link partner  |
| Slow blink | link up, no DHCP response     |
| Steady     | the node has an IP address    |

Pressing the button prints the node's state to the console: uptime, heap, whether the radio is up, whether the clock is
set, and the address.
