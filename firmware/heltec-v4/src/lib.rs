#![no_std]
//! MeshCore firmware for the Heltec WiFi LoRa 32 V4 (ESP32-S3R2 or ESP32-S3R8 + SX1262 with an external FEM).
//!
//! Engine, radio, and identity logic are in `firmware-common`, while chip-level drivers and the
//! headless boot sequence are in `esp-common`.
//! This crate provides the board-specific integration:
//! FEM and TX-switch control, pin assignments, radio configuration, battery measurement, flash
//! partition layout, build-time node configuration, and the board's [`extension`] hooks.
//! The peripheral power rail, transmit LED, and OLED status pages are re-exported from `esp-common`.
//!
//! Two firmware binaries share this crate: a `repeater` (with Wi-Fi uplink) and a `room` server.
//! Each binary supports the R2 and R8 boards, with the pins that differ selected by [`Variant`] at boot.
//! Pin and RF settings follow the `heltec_v4` and `heltec_v4_r8` variants.
//!
//! The SX1262 transmits through an external front-end module detected at boot, and `tx_power_dbm`
//! is radiated power because the FEM's gain is subtracted from the chip's output setting.

extern crate alloc;

use core::marker::PhantomData;

use defmt::info;
use embassy_executor::Spawner;
use embassy_sync::mutex::Mutex;
use embassy_time::Delay;
use embedded_hal_bus::spi::ExclusiveDevice;
use esp_common::battery_hold::SleepPads;
use esp_common::flash::Window;
use esp_common::headless_node::{Board, ConsoleLink, RadioWiring, Role};
use esp_hal::clock::CpuClock;
use esp_hal::efuse;
use esp_hal::gpio::{AnyPin, Input, InputConfig, Level, Output, OutputConfig, Pull};
use esp_hal::peripherals::{
    GPIO3, GPIO4, GPIO34, GPIO37, GPIO38, GPIO39, GPIO42, GPIO46, I2C1, SPI3, UART1, UART2,
};
use esp_hal::spi::master::{Config as SpiConfig, Spi};
use esp_hal::spi::Mode;
use esp_hal::time::Rate;
use esp_storage::FlashStorage;
use firmware_common::BoardConfig;
use firmware_common::addon::AddonSet;

use crate::extension::Extension;

// Force rustc to link `esp-backtrace` (an unused `use ... as _` import can be omitted)
const _: fn() -> esp_backtrace::Backtrace = esp_backtrace::Backtrace::capture;

pub mod battery;
pub mod extension;
pub mod fem;
pub mod node_config;
pub mod radio;
pub mod tasks;

/// Board variant, named after the MCU's in-package PSRAM
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum Variant {
    /// ESP32-S3R2 with 2 MB of quad PSRAM: the V4.2 and V4.3
    R2,
    /// ESP32-S3R8 with 8 MB of octal PSRAM, which occupies GPIO33 to GPIO37: the V4-R8
    R8,
}

impl Variant {
    /// Read the variant from the PSRAM capacity in eFuse
    fn detect() -> Variant {
        /// Capacity value of an 8 MB part
        const PSRAM_CAP_8_MB: u8 = 1;
        // `PSRAM_CAP_3` is the highest of the three capacity bits
        let high = efuse::read_field_le::<u8>(efuse::PSRAM_CAP_3);
        let capacity = (high << 2) | efuse::read_field_le::<u8>(efuse::PSRAM_CAP);
        if capacity == PSRAM_CAP_8_MB {
            Variant::R8
        } else {
            Variant::R2
        }
    }
}

/// PSRAM mode and pins that differ between the R2 and R8 boards
struct VariantPins {
    psram: esp_common::psram::PsramMode,
    /// Vext switch, active low on both boards
    vext: AnyPin<'static>,
    tx_led: AnyPin<'static>,
    /// Battery divider switch
    adc_ctrl: Option<GPIO37<'static>>,
    /// Mode line of the GC1109
    cps: Option<GPIO46<'static>>,
    /// Enable line of the GNSS connector
    vgnss_ctrl: Option<GPIO34<'static>>,
}

/// Duty the TX LED rests at when lit, low enough to take the glare off the white part
pub const TX_LED_DUTY_PCT: u8 = 10;

/// The `storage` partition at 0x81_0000 and the identity partition in the last sector of the 16 MB
/// part (partitions.csv), checked not to overlap.
pub const PARTITIONS: Window = Window::new(0x0081_0000, 0x007E_F000, 0x00FF_F000, FlashStorage::SECTOR_SIZE);

/// Pads in deep sleep.
/// PRG (GPIO0) wakes the chip.
/// The SX1262 is powered in deep sleep and wakes on a falling edge of NSS (GPIO8), so NSS is held high.
/// The FEM enable CSD (GPIO2) is held low, and then its LDO enable (GPIO7), whose external pull-up powers the FEM when
/// the pad is undriven.
/// Undriven, GPIO36 of the R2 board turns Vext off and GPIO37 disconnects the battery divider through their external
/// resistors.
const SLEEP_PADS: SleepPads = SleepPads {
    button: 0,
    held: &[(8, Level::High), (2, Level::Low), (7, Level::Low)],
};

// Shared ESP32-S3 modules re-exported from `esp_common`
pub use esp_common::clock;
/// The headless boot and the build additions it takes
pub use esp_common::headless_node;
/// The LEDC-driven transmit-activity LED, keyed by the radio loop
pub use esp_common::led;
/// The OLED status pages from the shared crate
#[cfg(feature = "oled")]
pub use esp_common::panel;
pub use esp_common::panic;
/// The ref-counted peripheral rail powering the OLED and the GNSS port
pub use esp_common::rail;
pub use esp_common::reset::full_system_reset;
pub use esp_common::storage;

/// Pins of the expansion and GNSS connectors and bus peripherals that the shared boot does not use
pub struct Spare {
    pub gpio3: GPIO3<'static>,
    pub gpio4: GPIO4<'static>,
    /// `None` on the R8 board, where the PSRAM occupies the pin
    pub gpio34: Option<GPIO34<'static>>,
    pub gpio38: GPIO38<'static>,
    pub gpio39: GPIO39<'static>,
    pub gpio42: GPIO42<'static>,
    pub i2c1: I2C1<'static>,
    pub spi3: SPI3<'static>,
    pub uart1: UART1<'static>,
    pub uart2: UART2<'static>,
}

/// Bring the board up and run the repeater with the build's additions and the add-ons of `A`.
/// `sources` spawns the tasks that publish readings, and runs after the engine, radio and battery tasks are spawned.
#[cfg(feature = "repeater")]
pub async fn run_repeater<X: Extension, A: AddonSet>(
    spawner: Spawner,
    sources: impl FnOnce(Spawner, Spare),
) -> ! {
    run::<X, A, headless_node::Repeater>(
        spawner,
        firmware_common::identity!(repeater),
        node_config::config,
        sources,
    )
    .await
}

/// Bring the board up and run the room server with the build's additions and the add-ons of `A`.
/// `sources` spawns the tasks that publish readings, and runs after the engine, radio and battery tasks are spawned.
#[cfg(feature = "room")]
pub async fn run_room<X: Extension, A: AddonSet>(spawner: Spawner, sources: impl FnOnce(Spawner, Spare)) -> ! {
    run::<X, A, headless_node::Room>(
        spawner,
        firmware_common::identity!(room),
        node_config::room_config,
        sources,
    )
    .await
}

/// Bring the HAL and the heap up, then pass the board's parts to the shared boot
#[cfg_attr(
    not(any(feature = "repeater", feature = "room")),
    allow(dead_code, reason = "each image's entry point is behind its own feature")
)]
async fn run<X: Extension, A: AddonSet, R: Role>(
    spawner: Spawner,
    identity: &'static str,
    config: fn() -> BoardConfig,
    sources: impl FnOnce(Spawner, Spare),
) -> ! {
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));

    // A post-flash chip reset leaves the RTC clock tree dead, so reboot once to bring the clocks up
    // as from power-on. MUST precede the shared boot's wall-clock restore, which reads the RTC timer.
    esp_common::reset::reboot_if_post_flash();
    // Painted before any deep call chain runs, so the census can measure the stack high-water mark
    esp_common::census::paint_stack();

    let variant = Variant::detect();
    let pins = match variant {
        Variant::R2 => VariantPins {
            psram: esp_common::psram::PsramMode::QuadSpi,
            vext: peripherals.GPIO36.into(),
            tx_led: peripherals.GPIO35.into(),
            adc_ctrl: Some(peripherals.GPIO37),
            cps: Some(peripherals.GPIO46),
            vgnss_ctrl: Some(peripherals.GPIO34),
        },
        Variant::R8 => VariantPins {
            psram: esp_common::psram::PsramMode::OctalSpi,
            vext: peripherals.GPIO40.into(),
            tx_led: peripherals.GPIO46.into(),
            adc_ctrl: None,
            cps: None,
            vgnss_ctrl: None,
        },
    };

    // The main region holds the engine, store boot reads and the radio blob
    esp_common::claim_heap!(main: 64 * 1024);
    // PSRAM registered last, so it serves as overflow and atomics are allocated internally
    esp_common::psram::init(peripherals.PSRAM, pins.psram);

    let vext = rail::Vext::shared(pins.vext, Level::Low);

    // The OLED status pages, on the panel task that owns the SSD1306 and reads the button
    #[cfg(feature = "oled")]
    let panel = move |spawner: Spawner, boot: headless_node::PanelBoot| {
        headless_node::spawn_panel::<R>(
            spawner,
            boot,
            headless_node::PanelPins {
                i2c: peripherals.I2C0,
                sda: peripherals.GPIO17.into(),
                scl: peripherals.GPIO18.into(),
                reset: peripherals.GPIO21.into(),
                // PRG button
                button: peripherals.GPIO0.into(),
                vext,
            },
        );
    };
    #[cfg(not(feature = "oled"))]
    let panel = |_: Spawner, _: headless_node::PanelBoot| {};

    headless_node::run(
        spawner,
        Board {
            build: PhantomData::<(X, A, R)>,
            name: "heltec-v4",
            identity,
            built_at: env!("BUILD_UNIX_EPOCH"),
            config,
            console: peripherals.USB_DEVICE,
            spawn_console: X::spawn_console,
            console_link: ConsoleLink::UsbSerialJtag,
            timg0: peripherals.TIMG0,
            lpwr: peripherals.LPWR,
            rtc: peripherals.RTC_TIMER,
            flash: peripherals.FLASH,
            rng: peripherals.RNG,
            adc1: peripherals.ADC1,
            aes: peripherals.AES,
            sha: peripherals.SHA,
            wifi: peripherals.WIFI,
            partitions: PARTITIONS,
            fem_settings: true,
            radio: move || async move {
                // Vext of the R8 board also supplies the LoRa antenna boost, so claim it for the life of the node
                if variant == Variant::R8 {
                    vext.lock(|v| v.borrow_mut().claim());
                }
                // Power the FEM and use its mode line as the transmit switch.
                // The FEM is the wiring's `hold`, kept for the node's life to keep its rail on.
                let (fem, rf_switch_tx) = fem::init(
                    peripherals.GPIO7,
                    peripherals.GPIO2,
                    pins.cps,
                    peripherals.GPIO5,
                )
                .await;
                let model = match variant {
                    Variant::R2 => fem.kind.model(),
                    Variant::R8 => "Heltec-V4-R8",
                };
                info!("board: {=str}", model);

                // Heltec WiFi LoRa 32 V4 + SX1262 wiring, matching both upstream variants pin for pin
                let nss = Output::new(peripherals.GPIO8, Level::High, OutputConfig::default());
                let reset = Output::new(peripherals.GPIO12, Level::High, OutputConfig::default());
                let busy = Input::new(peripherals.GPIO13, InputConfig::default().with_pull(Pull::None));
                let dio1 = Input::new(peripherals.GPIO14, InputConfig::default().with_pull(Pull::None));
                let spi = Spi::new(
                    peripherals.SPI2,
                    SpiConfig::default()
                        .with_frequency(Rate::from_mhz(8))
                        .with_mode(Mode::_0),
                )
                .expect("spi init")
                .with_sck(peripherals.GPIO9)
                .with_miso(peripherals.GPIO11)
                .with_mosi(peripherals.GPIO10)
                .into_async();
                let spi = ExclusiveDevice::new(spi, nss, Delay).expect("spi device");
                RadioWiring {
                    spi: radio::RADIO_SPI.init(Mutex::new(spi)),
                    reset: fem::ControlPin::Plain(reset),
                    busy,
                    dio1,
                    // DIO2 switches the antenna, and the FEM's mode line is driven alongside it
                    rf_switch_tx: Some(rf_switch_tx),
                    // Board model reported in uplinks, using the detected variant and FEM revision
                    model,
                    rx_gain_switchable: fem.kind.rx_gain_switchable(),
                    hold: fem,
                }
            },
            module: radio::MODULE,
            radio_task: X::radio_task,
            // Blinks dim on each transmit, its upstream role on this board
            tx_led: move || led::tx_led(peripherals.LEDC, pins.tx_led, TX_LED_DUTY_PCT),
            panel,
            // Gated by ADC_CTRL on the R2 board
            battery: battery::Divider {
                vbat: peripherals.GPIO1,
                adc_ctrl: pins.adc_ctrl,
            },
            sleep_pads: SLEEP_PADS,
            sources: move |spawner: Spawner| {
                sources(
                    spawner,
                    Spare {
                        gpio3: peripherals.GPIO3,
                        gpio4: peripherals.GPIO4,
                        gpio34: pins.vgnss_ctrl,
                        gpio38: peripherals.GPIO38,
                        gpio39: peripherals.GPIO39,
                        gpio42: peripherals.GPIO42,
                        i2c1: peripherals.I2C1,
                        spi3: peripherals.SPI3,
                        uart1: peripherals.UART1,
                        uart2: peripherals.UART2,
                    },
                );
            },
        },
    )
    .await
}
