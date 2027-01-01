#![no_std]
//! MeshCore firmware for the Heltec WiFi LoRa 32 V3 (ESP32-S3FN8 + SX1262, no external FEM).
//!
//! Engine, radio, and identity logic are in `firmware-common`, while chip-level drivers and the
//! headless boot sequence are in `esp-common`.
//! This crate provides the board-specific integration:
//! pin assignments, radio configuration, battery measurement, flash partition layout, build-time
//! node configuration, and the board's [`extension`] hooks.
//!
//! Two firmware binaries share this crate: a `repeater` (with Wi-Fi uplink) and a `room` server.
//! Pin and RF settings follow the `heltec_v3` variant (the 8 MB, non-FEM sibling of the V4).

extern crate alloc;

use core::marker::PhantomData;

use embassy_executor::Spawner;
use embassy_sync::mutex::Mutex;
use embassy_time::Delay;
use embedded_hal_bus::spi::ExclusiveDevice;
use esp_common::battery_hold::SleepPads;
use esp_common::flash::Window;
use esp_common::headless_node::{Board, ConsoleLink, RadioWiring, Role};
use esp_hal::clock::CpuClock;
use esp_hal::gpio::{Input, InputConfig, Level, Output, OutputConfig, Pull};
use esp_hal::peripherals::{GPIO5, GPIO6, GPIO26, GPIO33, GPIO34, GPIO47, GPIO48, I2C1, SPI3, UART1, UART2};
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
pub mod node_config;
pub mod radio;
pub mod tasks;

/// Duty the TX LED (GPIO35) rests at when lit, low enough to take the glare off the white part
pub const TX_LED_DUTY_PCT: u8 = 10;

/// The `storage` partition at 0x41_0000 and the identity partition in the last sector of the 8 MB
/// part (partitions.csv), checked not to overlap.
pub const PARTITIONS: Window = Window::new(0x0041_0000, 0x003E_F000, 0x007F_F000, FlashStorage::SECTOR_SIZE);

/// Pads in deep sleep.
/// PRG (GPIO0) wakes the chip.
/// The SX1262 is powered in deep sleep and wakes on a falling edge of NSS (GPIO8), so NSS is held high.
/// Undriven, GPIO36 turns Vext off and GPIO37 disconnects the battery divider through their external resistors.
const SLEEP_PADS: SleepPads = SleepPads {
    button: 0,
    held: &[(8, Level::High)],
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

/// Header pins and bus peripherals that the shared boot does not use, and the Vext claims
pub struct Spare {
    pub gpio5: GPIO5<'static>,
    pub gpio6: GPIO6<'static>,
    pub gpio26: GPIO26<'static>,
    pub gpio33: GPIO33<'static>,
    pub gpio34: GPIO34<'static>,
    pub gpio47: GPIO47<'static>,
    pub gpio48: GPIO48<'static>,
    pub i2c1: I2C1<'static>,
    pub spi3: SPI3<'static>,
    pub uart1: UART1<'static>,
    pub uart2: UART2<'static>,
    /// Supply of the header's `Ve` pins and the OLED
    pub vext: &'static rail::SharedVext,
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

    // The main region holds the engine, store boot reads, the radio blob and an observer's TLS record buffers (no PSRAM
    // on the S3FN8). The main stack takes the DRAM the statics leave, so a larger region here shrinks it.
    esp_common::claim_heap!(main: 112 * 1024);

    // GPIO36 switches Vext active low on this board, so the rail powers on driven low
    let vext = rail::Vext::shared(peripherals.GPIO36, Level::Low);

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
            name: "heltec-v3",
            identity,
            built_at: env!("BUILD_UNIX_EPOCH"),
            config,
            // UART0 through the CP2102 bridge is the only in-band access, with no USB-Serial-JTAG here
            console: peripherals.UART0,
            spawn_console: X::spawn_console,
            console_link: ConsoleLink::Bridge,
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
            fem_settings: false,
            // Heltec WiFi LoRa 32 V3 + SX1262 wiring, matching the upstream variant pin for pin.
            // Upstream leaves NRST at `RADIOLIB_NC`, but Heltec wires it to GPIO12 as on the V4, so
            // it is driven here.
            radio: move || async move {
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
                    reset,
                    busy,
                    dio1,
                    // DIO2 is the whole antenna switch
                    rf_switch_tx: None,
                    hold: (),
                    model: "Heltec-V3",
                    rx_gain_switchable: false,
                }
            },
            module: radio::MODULE,
            radio_task: X::radio_task,
            // GPIO35 blinks dim on each transmit, its upstream role on this board
            tx_led: move || led::tx_led(peripherals.LEDC, peripherals.GPIO35, TX_LED_DUTY_PCT),
            panel,
            // Gated by the divider switch
            battery: battery::Divider {
                vbat: peripherals.GPIO1,
                gate: peripherals.GPIO37,
            },
            sleep_pads: SLEEP_PADS,
            sources: move |spawner: Spawner| {
                sources(
                    spawner,
                    Spare {
                        gpio5: peripherals.GPIO5,
                        gpio6: peripherals.GPIO6,
                        gpio26: peripherals.GPIO26,
                        gpio33: peripherals.GPIO33,
                        gpio34: peripherals.GPIO34,
                        gpio47: peripherals.GPIO47,
                        gpio48: peripherals.GPIO48,
                        i2c1: peripherals.I2C1,
                        spi3: peripherals.SPI3,
                        uart1: peripherals.UART1,
                        uart2: peripherals.UART2,
                        vext,
                    },
                );
            },
        },
    )
    .await
}
