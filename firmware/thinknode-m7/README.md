# ThinkNode M7 (Elecrow)

A MeshCore **repeater** on the Elecrow ThinkNode M7: an ESP32-S3 with an LR1110 radio, a wired Ethernet link and PoE.

## Network

The node uses Ethernet whenever it has an address there, and Wi-Fi otherwise.
Wi-Fi is selected after 5 s without a cable, or after 25 s without a DHCP response on a connected cable.
Set the Wi-Fi network on the console or over remote admin with `set wifi.ssid <name>` and `set wifi.pwd <password>`.

## Remote administration

The admin and guest passwords are unset, so remote logins are rejected until one is set with `login admin <password>` on the console.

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

| LED        | State                                        |
|------------|----------------------------------------------|
| Off        | no Ethernet link and no Wi-Fi network joined |
| Slow blink | link up, no DHCP response                    |
| Steady     | node has an IP address                       |

Pressing the button prints the node's state to the console: uptime, heap, whether the radio is up, whether the clock is
set, the link in use, and the address.
