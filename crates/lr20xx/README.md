# LR2021 sub-GHz LoRa backend

`Lr20xx` uses an asynchronous SPI mode 0 device and the radio's BUSY line.
The SPI adapter must support an in-transaction delay to hold NSS low for the 100 µs wake pulse.
`Lr20xxRadio` adds a level-sensitive IRQ input, a board-provided reset operation and the RF configuration used by `lora_phy::LoRa`.
The board supplies its fitted frequency band, DIO routing, TCXO startup time, regulator mode and calibrated LF PA settings.
For CAD, searches of one to four symbols use Semtech's published thresholds.
The scheduler's eight- and sixteen-symbol searches use the four-symbol threshold pending on-air characterization.

The backend uses the published `lr2021` command encoders and response types.
Its transport uses `SpiDevice` transactions so chip select is owned by the bus and an I²C expander can drive NRESET.
Cold initialization checks for LR2021 ROM 1.24, loads the matching patch and reads back its signature and version before programming the radio.
Warm sleep retains the patch.
[Rust command definitions](https://docs.rs/lr2021/0.15.0/lr2021/cmd/) · [Semtech driver](https://github.com/Lora-net/usp/tree/v1.3.0/smtc_rac_lib/smtc_radio_interface/radio_drivers/lr20xx_driver)

`vendor/lr2021-pram.bin` contains the 563 words of Semtech's `pram_lr2021` array in SPI wire order (big endian), patch type 3, version 0x16.
Its SHA-256 is `298358faa4f8f22e9706dfc79728205b74f02e0c799f7a223954c6f44960679c`.
The image is distributed under the Clear BSD License.
[Original image](https://github.com/Lora-net/usp/blob/db5bbb0f0502083e815f30bff0abab5252ed27d3/smtc_rac_lib/smtc_radio_interface/radio_drivers/lr20xx_driver/inc/lr20xx_pram_lr2021.h) · [Semtech license](vendor/LICENSE-Semtech.txt)
