# sensecap-solar

MeshCore repeater firmware for the Seeed **SenseCAP Solar Node P1** and **P1-Pro**: a XIAO nRF52840 Plus and a
Wio-SX1262 on a carrier board powered by a 5 W solar panel.
One image serves both variants.

## Hardware

### Pin map

| Signal                    | nRF52840                              |
|---------------------------|---------------------------------------|
| SCK / MISO / MOSI / NSS   | `P1.13` / `P1.14` / `P1.15` / `P0.04` |
| RST / BUSY / DIO1         | `P0.28` / `P0.29` / `P0.03`           |
| RF_SW (driven as RXEN)    | `P0.05`                               |
| Mesh LED (blue)           | `P0.19`                               |
| PWR key                   | `P1.01`                               |
| Cell sense / divider foot | `P0.31` / `P0.14`                     |

### Spare peripherals

The closure passed to `run` receives these in `Spare`, for tasks that publish sensor readings.

| Field                | Resource                                 |
|----------------------|------------------------------------------|
| `twispi0`, `twispi1` | `TWISPI0` and `TWISPI1`, each I2C or SPI |
| `uarte1`             | `UARTE1`                                 |

The Grove port is wired to the NFC pads `P0.09` and `P0.10`, which are configured for NFC in these images.

### Controls

- **PWR** held for 1.5 s powers the node off, and a PWR press wakes it.
- **RESET** pressed twice opens the UF2 drive.
- **PWR** held through RESET enters DFU.
- The blue Mesh LED blinks on transmit only while USB is connected or within 5 minutes of boot.

### Battery

Without USB the node stops when the cells fall below 3.1 V, and restarts when the panel has charged them to 3.6 V.
Connecting USB restarts it, and pressing PWR restarts it if the cells are at or above the floor voltage.
With LTO, LFP or sodium-ion cells, update over USB and set `battery floor <floor mV> <wake mV>` before unplugging it.

### Storage

Settings are stored on the XIAO nRF52840 Plus's 2 MB QSPI NOR flash, so they persist across reboots and firmware
updates, and a factory reset (`wipe-identity`) erases them with the identity.

## Flashing

The SWD test points are inside the case.

A stock unit runs Seeed's Adafruit bootloader, so the first flash installs the fleet bootloader from [`fleet_bootloader_legacy.zip`](../artifacts/fleet_bootloader_legacy.zip).
[`sensecap_solar_otafix_revert_signed.zip`](../artifacts/sensecap_solar_otafix_revert_signed.zip) restores the
stock-style OTAFIX bootloader.
