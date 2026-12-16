# Bootloader packages

Prebuilt Nordic Secure DFU packages for nRF52840 boards.
These packages contain third-party binaries from Nordic Semiconductor and the Adafruit nRF52 bootloader project.

| Package | Use case | Contents |
|---|---|---|
| `fleet_bootloader_legacy.zip` | Migrate from a factory Adafruit/Heltec bootloader | S140 7.3.0 SoftDevice + MBR + fleet bootloader v5 |
| `fleet_bootloader_signed.zip` | Upgrade an existing fleet bootloader (< v5) | Fleet bootloader v5 (bootloader only, signed) |
| `xiao_nrf52_otafix_revert_signed.zip` | Revert a XIAO nRF52840 to Adafruit bootloader | `0.9.2-OTAFIX2.2-BP1.3` (signed for fleet bootloader) |
| `sensecap_solar_otafix_revert_signed.zip` | Revert a SenseCAP Solar P1 to Adafruit bootloader | `0.9.2-OTAFIX2.3-BP1.4` + S140 7.3.0 (signed for fleet bootloader) |
| `heltec_t114_stock_revert_signed.zip` | Revert a Heltec Mesh Node T114 to its stock Adafruit bootloader | Heltec's `HT-n5262` build `0.9.0` + S140 6.1.1 (signed for fleet bootloader) |

## Fleet bootloader (`fleet_bootloader_legacy.zip`, `fleet_bootloader_signed.zip`)

The fleet bootloader is version 5, built from the `secure_bootloader` examples in Nordic's nRF5 SDK 17.1.0 with combined BLE and USB DFU transports placed at `0xF4000`:

- BLE DFU advertises on 1M PHY by default, or on Coded PHY after `ota coded`.
- Before starting USB, the bootloader drives the GPIO pin encoded in `UICR.CUSTOMER[31]` when a USB enable marker is present.

`fleet_bootloader_legacy.zip` bundles Nordic's S140 SoftDevice 7.3.0 (with MBR) and the fleet bootloader in a single `sd_bl.bin` for boards migrating from a stock bootloader.

`fleet_bootloader_signed.zip` contains the same bootloader without the SoftDevice, signed for boards already running the fleet bootloader.
The installed bootloader accepts it only when upgrading from a lower bootloader version.

## Revert packages

The revert packages are signed so the installed fleet bootloader accepts them.
The XIAO and SenseCAP Solar packages are builds of [`oltaco/Adafruit_nRF52_Bootloader_OTAFIX`](https://github.com/oltaco/Adafruit_nRF52_Bootloader_OTAFIX), and the T114 package is Heltec's own build of the Adafruit bootloader:

- **`xiao_nrf52_otafix_revert_signed.zip`**: `0.9.2-OTAFIX2.2-BP1.3` for the Seeed XIAO nRF52840.
- **`sensecap_solar_otafix_revert_signed.zip`**: `0.9.2-OTAFIX2.3-BP1.4` for the `sensecap_solar_p1` board, bundled with Nordic's S140 7.3.0 SoftDevice.
- **`heltec_t114_stock_revert_signed.zip`**: the bootloader of `HT-n5262-bootloader-20240709.hex` for the Heltec Mesh Node T114, bundled with Nordic's S140 6.1.1 SoftDevice.

## Licenses

- Nordic S140 SoftDevice: [`LICENSE-NORDIC-S140`](LICENSE-NORDIC-S140)
- Nordic nRF5 SDK 17.1.0: [`LICENSE-NORDIC-NRF5-SDK`](LICENSE-NORDIC-NRF5-SDK)
