# LR2021 sub-GHz LoRa backend

`Lr20xx` uses an asynchronous SPI mode 0 device and the radio's BUSY line.
The SPI adapter must support an in-transaction delay to hold NSS low for the 100 µs wake pulse.
`Lr20xxRadio` adds a level-sensitive IRQ input, a board-provided reset operation and the RF configuration used by `lora_phy::LoRa`.
The board supplies its fitted frequency band, DIO routing, TCXO startup time and calibrated LF PA settings.
For CAD, searches of one to four symbols use Semtech's published thresholds.
The scheduler's eight- and sixteen-symbol searches use the four-symbol threshold pending on-air characterization.

The backend uses the published `lr2021` command encoders and response types.
Its transport uses `SpiDevice` transactions so chip select is owned by the bus and an I²C expander can drive NRESET.
Cold initialization checks for LR2021 ROM 1.24, loads the matching patch and reads back its signature and version before programming the radio.
Warm sleep retains the patch.
[Rust command definitions](https://docs.rs/lr2021/0.15.0/lr2021/cmd/) · [Semtech driver](https://github.com/Lora-net/usp/tree/v1.2.1/smtc_rac_lib/radio_drivers/lr20xx_driver)

`vendor/lr2021-pram.bin` contains the 560 words of Semtech's `pram_lr2021` array in SPI wire order (big endian), patch type 3, version 0x13.
Its SHA-256 is `2a6cff83cf28dc553fd025644df93cf6b4077593c5ce226fce203463b40b4744`.
The image is distributed under the Clear BSD License.
[Original image](https://github.com/Lora-net/usp/blob/540bba008477a8969e554b8d10dbf90ff6160c8e/smtc_rac_lib/radio_drivers/lr20xx_driver/inc/lr20xx_pram_lr2021.h) · [Semtech license](vendor/LICENSE-Semtech.txt)
