//! Typed peripheral constructors and pin assignments for the Elecrow ThinkNode M7.
//!
//! Each constructor accepts the specific GPIO type assigned to that peripheral, so transposed pins
//! fail at compile time.
//!
//! The LR1110 radio and CH390D Ethernet controller use separate SPI hosts (`SPI2` and `SPI3`), so
//! each driver owns an exclusive SPI device handle.
//!
//! - LR1110 SCK / MISO / MOSI / NSS: GPIO 11 / 9 / 10 / 12
//! - LR1110 RESET / BUSY / IRQ: GPIO 39 / 13 / 38
//! - CH390D SCLK / MOSI / MISO / CS: GPIO 47 / 48 / 14 / 21
//! - CH390D INT: GPIO 45
//! - Status LED: GPIO 3 (active low)
//! - Pairing / LoRa LED: GPIO 46
//! - Button: GPIO 4 (active low with pull-up)
//! - UART TX / RX: GPIO 43 / 44
//!
//! Because Elecrow does not publish a schematic for the M7, these pin mappings come from the
//! upstream Meshtastic board definition.
//! The USB-C port is a WCH USB-UART bridge (1a86:7522) on the
//! UART pins, so the console runs on UART0 rather than the S3's native USB.

use embassy_time::{Delay, Duration, Timer};
use embedded_hal_bus::spi::ExclusiveDevice;
use esp_hal::Async;
use esp_hal::gpio::{Input, InputConfig, Level, Output, OutputConfig, Pull};
use esp_hal::peripherals::{
    GPIO10, GPIO11, GPIO12, GPIO13, GPIO14, GPIO21, GPIO38, GPIO39, GPIO4, GPIO45, GPIO47, GPIO48, GPIO9, SPI2, SPI3,
};
use esp_hal::spi::Mode;
use esp_hal::spi::master::{Config as SpiConfig, Spi};
use esp_hal::time::Rate;

/// Exclusive SPI device handle with automatic chip-select control
pub type SpiDev = ExclusiveDevice<Spi<'static, Async>, Output<'static>, Delay>;

/// Configure the LR1110 SPI bus for mode 0 at 8 MHz
#[must_use]
pub fn radio_spi_config() -> SpiConfig {
    SpiConfig::default()
        .with_frequency(Rate::from_mhz(8))
        .with_mode(Mode::_0)
}

/// Initialize the dedicated `SPI2` bus and chip select for the LR1110 radio
pub fn radio_spi(
    spi: SPI2<'static>,
    sck: GPIO11<'static>,
    miso: GPIO9<'static>,
    mosi: GPIO10<'static>,
    nss: GPIO12<'static>,
) -> SpiDev {
    let spi = Spi::new(spi, radio_spi_config())
        .expect("radio spi init")
        .with_sck(sck)
        .with_miso(miso)
        .with_mosi(mosi)
        .into_async();
    let nss = Output::new(nss, Level::High, OutputConfig::default());
    ExclusiveDevice::new(spi, nss, Delay).expect("radio spi device")
}

/// Configure the LR1110 `NRESET` output and `IRQ`/`BUSY` inputs (the LR1110 DIO pins control RF switching and TCXO
/// power).
pub fn radio_lines(
    reset: GPIO39<'static>,
    irq: GPIO38<'static>,
    busy: GPIO13<'static>,
) -> (Output<'static>, Input<'static>, Input<'static>) {
    let floating = InputConfig::default().with_pull(Pull::None);
    (
        Output::new(reset, Level::High, OutputConfig::default()),
        Input::new(irq, floating),
        Input::new(busy, floating),
    )
}

/// Pulse `NRESET` low and wait for `BUSY` to go low, returning `false` on timeout
pub async fn radio_hard_reset(reset: &mut Output<'static>, busy: &Input<'static>) -> bool {
    reset.set_low();
    Timer::after(Duration::from_millis(1)).await;
    reset.set_high();
    for _ in 0..100 {
        if busy.is_low() {
            return true;
        }
        Timer::after(Duration::from_millis(5)).await;
    }
    false
}

/// Configure the CH390D SPI bus for mode 0 at 20 MHz
#[must_use]
pub fn eth_spi_config() -> SpiConfig {
    SpiConfig::default()
        .with_frequency(Rate::from_mhz(20))
        .with_mode(Mode::_0)
}

/// Initialize the dedicated `SPI3` bus and chip select for the CH390D Ethernet controller
pub fn eth_spi(
    spi: SPI3<'static>,
    sclk: GPIO47<'static>,
    miso: GPIO14<'static>,
    mosi: GPIO48<'static>,
    cs: GPIO21<'static>,
) -> SpiDev {
    let spi = Spi::new(spi, eth_spi_config())
        .expect("eth spi init")
        .with_sck(sclk)
        .with_miso(miso)
        .with_mosi(mosi)
        .into_async();
    let cs = Output::new(cs, Level::High, OutputConfig::default());
    ExclusiveDevice::new(spi, cs, Delay).expect("eth spi device")
}

/// Configure the CH390D push-pull active-high interrupt input on `GPIO45`
pub fn eth_int(pin: GPIO45<'static>) -> Input<'static> {
    Input::new(pin, InputConfig::default().with_pull(Pull::None))
}

/// Configure the active-low user button on `GPIO4`
pub fn button(pin: GPIO4<'static>) -> Input<'static> {
    Input::new(pin, InputConfig::default().with_pull(Pull::Up))
}

/// Read the 6-byte factory base MAC address from eFuse
#[must_use]
pub fn mac() -> [u8; 6] {
    esp_hal::efuse::base_mac_address()
        .as_bytes()
        .try_into()
        .expect("the base MAC is six bytes")
}

/// LR1110 `DIO5`/`DIO6` RF-switch masks (bit 0 = `DIO5`, bit 1 = `DIO6`).
///
/// `DIO5` selects receive, `DIO5 | DIO6` selects low-power transmit, and `DIO6` selects the
/// +22 dBm high-power transmit path.
/// The LR1110 drives both lines automatically once configured
/// with `SetDioAsRfSwitch`.
pub const RF_SWITCH_ENABLE: u8 = 0b0000_0011;
pub const RF_SWITCH_STANDBY: u8 = 0b0000_0000;
pub const RF_SWITCH_RX: u8 = 0b0000_0001;
pub const RF_SWITCH_TX: u8 = 0b0000_0011;
pub const RF_SWITCH_TX_HP: u8 = 0b0000_0010;
/// Unused GNSS and Wi-Fi RF-switch masks (neither path is wired on this board)
pub const RF_SWITCH_GNSS: u8 = 0b0000_0000;
pub const RF_SWITCH_WIFI: u8 = 0b0000_0000;
