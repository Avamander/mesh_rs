# T-Lora Dual (LilyGo)

A MeshCore **cross-band bridge** on the LilyGo T-Lora Dual: two LR1121 transceivers on one classic ESP32.
It repeats every frame heard on the EU/UK Narrow sub-GHz mesh or a 2.4 GHz LoRa mesh at 2482.5 MHz onto both.

Mains-powered (5 V pad), screenless and headless.
The module has no USB, so `espflash` runs over a USB-serial adapter wired to the 5V/GND/TX/RX pads.

## Pin map

`src/radio.rs` defines each pin in the function signature for its peripheral.
The assignments come from LilyGo's V1.4 schematic and the factory firmware's pin definitions.

| Function   | Radio 0 (sub-GHz) | Radio 1 (2.4 GHz) |
|------------|-------------------|-------------------|
| NSS        | 27                | 13                |
| NRESET     | 26                | 21                |
| BUSY       | 36                | 39                |
| DIO9 (IRQ) | 37                | 34                |

SCK / MISO / MOSI (25 / 33 / 32) are the one SPI bus both radios share.
The WS2812 status LED is GPIO5, driven over RMT (`src/led.rs`).
BOOT (GPIO0) is a flashing strap only, not read by the node.

Both radios share that bus with independent chip selects, so a radio waiting on its BUSY line never blocks the
other radio's transaction.

## Spare peripherals

The closure passed to `bridge::run` receives these in `bridge::Spare`, for tasks that publish sensor readings.

| Field            | Resource            |
|------------------|---------------------|
| `i2c0`, `i2c1`   | `I2C0` and `I2C1`   |
| `spi3`           | `SPI3`              |
| `uart1`, `uart2` | `UART1` and `UART2` |

## Status LED

| Colour | Meaning                 |
|--------|-------------------------|
| dark   | neither radio is on air |
| amber  | sub-GHz transmitting    |
| blue   | 2.4 GHz transmitting    |
| white  | both at once            |

The LED is off while receiving and also if both radios fail to start.

## Radio band assignment

The two radios are hardware-interchangeable.
Each has an identical RF chain: an MXD8721 switch for the sub-GHz path and an AT2401C front end for 2.4 GHz, combined
onto one antenna connector per radio through a diplexer.
The band assigned to each radio is a config choice (`src/node_config.rs`), not a wiring one.
As built, radio 0 (NSS 27) is the sub-GHz transport and the node's primary radio, and radio 1 (NSS 13) is fixed at
2482.5 MHz.

**Confirm which antenna port is live before transmitting.**
Because the assignment is software, not silkscreen, connect an 868/915 MHz antenna to the radio 0 port and a 2.4 GHz
antenna to the radio 1 port.
Swapping them causes transmission into a mismatched antenna, not onto the other band, because each port only carries the
band configured for its radio.

## 2.4 GHz transmit power

The AT2401C front end has 25 dB of small-signal gain and an absolute-maximum input rating of +5 dBm at its TXRX
port, well below the LR1121's +13 dBm high-frequency PA maximum, so driving the chip at full power would overdrive
the front end.
`BoardConfig::band24_config` sets a conservative default (`radio::BAND24_TX_POWER_DBM`) instead of the chip's ceiling.
Measure the actual radiated power before trusting a different value on this transport.
