#![no_std]
//! MeshCore repeater firmware for the Seeed SenseCAP Solar Node P1 and P1-Pro (a XIAO nRF52840 Plus
//! and a Wio-SX1262 on a carrier board with a battery voltage divider, power button, two front LEDs,
//! a switched GNSS power rail, and QSPI NOR flash for settings storage).
//!
//! Provides board-specific integration for `nrf52_common::repeater`: HAL initialization, logic
//! levels, pin assignments, battery sensing, power-button handling, and USB console identity.

extern crate alloc;

use alloc::boxed::Box;
use core::future::Future;
use core::pin::Pin;

use embassy_executor::Spawner;
use embassy_nrf::gpio::{Input, Level, Output, OutputDrive, Pull};
use embassy_nrf::saadc::{self, Saadc};
use embassy_nrf::spim::{self, Spim};
use embassy_nrf::{Peri, bind_interrupts, pac, peripherals, usb};
use embassy_time::{with_timeout, Delay, Duration};
use embedded_hal_bus::spi::ExclusiveDevice;
use firmware_common::addon::AddonSet;
use nrf52_common::battery::Battery;
use nrf52_common::boot::DfuButton;
use nrf52_common::gpio_early::{EarlyPin, Pressed};
use nrf52_common::qspi_nor::{Flash, P25Q16H};
use nrf52_common::repeater::{Extension, Repeater};
use nrf52_common::tasks::PowerOffHooks;
use static_cell::StaticCell;

pub mod battery;
pub mod console;
pub mod gnss;
mod mesh_led;
pub mod node_config;
pub mod radio;

bind_interrupts!(struct Irqs {
    SPIM3 => spim::InterruptHandler<peripherals::SPI3>;
    USBD => usb::InterruptHandler<peripherals::USBD>;
    CLOCK_POWER => usb::vbus_detect::InterruptHandler;
    SAADC => saadc::InterruptHandler;
});

/// `PWR`, pressed low against its pull-up: held through RESET it enters DFU, and a press wakes the node from the boot
/// lock's sleep and from a power-off.
pub const POWER_KEY: EarlyPin = EarlyPin::new(pac::P1, 1);
pub const POWER_KEY_PRESSED: Pressed = Pressed::Low;

/// Duration `PWR` must be held to power off, matching upstream `USER_BTN_HOLD_OFF_MILLIS`
const POWER_OFF_HOLD: Duration = Duration::from_millis(1500);

/// The white LED and the RGB LED, held off for the life of the program
static DARK_LEDS: StaticCell<[Output<'static>; 4]> = StaticCell::new();
/// The radio loop's handle on the blue LED
static TX_BLINK: StaticCell<mesh_led::TxBlink> = StaticCell::new();

/// Board boot configuration: the XIAO nRF52840 Plus has the 32.768 kHz crystal and the 10 µH DCC inductor, and runs VDD
/// from its own 3.3 V regulator, so REG0 is bypassed.
/// DFU entry is `PWR` held through RESET, the OTAFIX bootloader's button for this board.
pub const BOARD: nrf52_common::boot::Board = nrf52_common::boot::Board {
    dfu_button: Some(DfuButton {
        pin: POWER_KEY,
        pressed: POWER_KEY_PRESSED,
    }),
    lf_crystal: true,
    dcdc: true,
    constant_latency: false,
    // Headless and never built with the SoftDevice, so nothing here requires it
    requires_softdevice: false,
    regout0: None,
};

// The heap this board gives the shared allocator.
// The arena is declared per board because app windows differ, while the allocator is shared.
nrf52_common::heap::arena!(96 * 1024);

/// Reboot into the bootloader's DFU.
/// `GPREGRET` survives the reset and the Secure Bootloader reads its magic there, which is how the app transfers
/// control to the bootloader.
pub fn reboot_into_dfu() -> ! {
    nrf52_common::reset::into_dfu()
}

/// Bus peripherals that no image of this board uses
pub struct Spare {
    /// I2C or SPI
    pub twispi0: Peri<'static, peripherals::TWISPI0>,
    /// I2C or SPI
    pub twispi1: Peri<'static, peripherals::TWISPI1>,
    pub uarte1: Peri<'static, peripherals::UARTE1>,
}

/// Bring the board up and run the repeater with the build's additions and the add-ons of `A`.
/// `gnss_hook` takes the receiver's parts, [`gnss::disable`] in the public image.
/// `sources` spawns the tasks that publish readings, and runs after every other task is spawned.
pub async fn run<X: Extension, A: AddonSet>(
    spawner: Spawner,
    gnss_hook: gnss::Hook,
    sources: impl FnOnce(Spawner, Spare),
) {
    nrf52_common::xiao_cell::drive_divider_low_early();

    let stack = nrf52_common::boot::stack();
    let config = nrf52_common::boot::before_hal(&BOARD, stack);
    init_heap();
    let p = embassy_nrf::init(config);
    // The 32 MHz crystal USBD needs, and the DC/DC converter.
    // A failed crystal disables the console, and boot continues without it.
    let _ = nrf52_common::boot::after_hal(&BOARD, stack);
    // Route key operations onto the CC310 before the engine's first ECDH.
    // With the offload compiled out, the software implementations handle them.
    #[cfg(feature = "hwcrypto")]
    firmware_common::hwcrypto::install();

    nrf52_common::xiao_cell::hold_divider_low(p.P0_14);
    // The white LED lit high, the RGB LED inside the case lit low
    DARK_LEDS.init([
        Output::new(p.P0_15, Level::Low, OutputDrive::Standard),
        Output::new(p.P0_26, Level::High, OutputDrive::Standard),
        Output::new(p.P0_30, Level::High, OutputDrive::Standard),
        Output::new(p.P0_06, Level::High, OutputDrive::Standard),
    ]);
    let gnss_rail = Output::new(p.P1_05, Level::Low, OutputDrive::Standard);
    // The XIAO Plus's P25Q16H: SCK, CSN, then IO0 to IO3.
    // Power down here because the boot lock blocks sleep before the store opens, and every later session also ends
    // in deep power-down.
    let mut flash = Flash::new(P25Q16H, p.QSPI, p.P0_21, p.P0_25, p.P0_20, p.P0_24, p.P0_22, p.P0_23);
    flash.power_down();

    // Cleared ahead of the boot lock's System OFF, so its wake bit cannot outlive the sleep and read as a wake on a
    // later reset, which skips the DFU button check.
    nrf52_common::clock::capture_reset_reason();

    // Read once before the radio comes up, with every pin level above already driven, so the System OFF of a blocked
    // boot latches them.
    let mut cell = Battery {
        saadc: Saadc::new(
            p.SAADC,
            Irqs,
            saadc::Config::default(),
            [battery::SENSE.channel(p.P0_31)],
        ),
        gate: None,
        sense: battery::SENSE,
    };
    let cell_mv = nrf52_common::battery::read_once(&mut cell).await;
    nrf52_common::boot_lock::check(&battery::BOOT_LOCK, cell_mv, Some((POWER_KEY, POWER_KEY_PRESSED))).await;

    let gnss::Gnss {
        switch: gnss_switch,
        stop: gnss_stop,
    } = gnss_hook(
        spawner,
        gnss::Parts {
            uarte: p.UARTE0,
            timer: p.TIMER1,
            ppi_ch0: p.PPI_CH0,
            ppi_ch1: p.PPI_CH1,
            ppi_group: p.PPI_GROUP0,
            tx: p.P1_11,
            rx: p.P1_12,
            enable: gnss_rail,
            reset: p.P1_03,
            wake_up: p.P0_02,
        },
    );

    // The Wio-SX1262 on the XIAO pads: SCK D8, MISO D9, MOSI D10, NSS D4
    let mut spi_config = spim::Config::default();
    spi_config.frequency = spim::Frequency::M8;
    let spim = Spim::new(p.SPI3, Irqs, p.P1_13, p.P1_14, p.P1_15, spi_config);
    let nss = Output::new(p.P0_04, Level::High, OutputDrive::Standard);

    mesh_led::install(Output::new(p.P0_19, Level::Low, OutputDrive::Standard));
    let power_key = Input::new(p.P1_01, Pull::Up);

    nrf52_common::repeater::run::<X, A>(
        spawner,
        Repeater {
            console: console::CONSOLE,
            usbd: p.USBD,
            irqs: Irqs,
            rng: p.RNG,
            nvmc: p.NVMC,
            flash,
            cfg: node_config::config(),
            identity_offset: node_config::FLASH_OFFSET,
            identity_page: node_config::FLASH_PAGE_SIZE,
            spi: ExclusiveDevice::new(spim, nss, Delay).expect("spi device"),
            pins: nrf52_common::sx1262::Pins {
                reset: Output::new(p.P0_28, Level::High, OutputDrive::Standard), // D2
                busy: Input::new(p.P0_29, Pull::None),                           // D3
                dio1: Input::new(p.P0_03, Pull::Down),                           // D1
                power: None,
                // `RF_SW` on D5, driven as RXEN as upstream and Meshtastic drive it
                rxen: Some(Output::new(p.P0_05, Level::Low, OutputDrive::Standard)),
            },
            module: radio::MODULE,
            led: TX_BLINK.init(mesh_led::TxBlink),
            heap_stats,
            gnss: gnss_switch,
            extras: move |spawner: Spawner, radio_ctrl: firmware_common::RadioCtrlSender| {
                // The cell is the mandatory first record of every telemetry reply
                spawner.spawn(nrf52_common::battery::battery_task(cell).expect("spawn battery"));
                // System OFF retains each pad's last driven level, including the divider control pin
                spawner.spawn(
                    nrf52_common::tasks::power_off_task(PowerOffHooks {
                        before_prepare: gnss_stop,
                        radio_ctrl: Some(radio_ctrl),
                        gnss: None,
                        steps: firmware_common::power_off::NoHooks,
                        after_prepare: Some(mesh_led_dark),
                        wake: Some((POWER_KEY, POWER_KEY_PRESSED)),
                    })
                    .expect("spawn power off"),
                );
                spawner.spawn(power_key_task(power_key).expect("spawn power key"));
                sources(
                    spawner,
                    Spare {
                        twispi0: p.TWISPI0,
                        twispi1: p.TWISPI1,
                        uarte1: p.UARTE1,
                    },
                );
            },
        },
    )
    .await
}

/// Turn the blue LED off before System OFF latches it
fn mesh_led_dark() -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(async { mesh_led::dark() })
}

/// Power the node off on a `PWR` hold, lighting the blue LED once the hold passes its threshold
#[embassy_executor::task]
async fn power_key_task(mut key: Input<'static>) -> ! {
    // The press that woke the node may still be held, and does not count toward a hold
    key.wait_for_high().await;
    loop {
        key.wait_for_low().await;
        if with_timeout(POWER_OFF_HOLD, key.wait_for_high()).await.is_err() {
            mesh_led::show_hold();
            firmware_common::power::request_power_off();
            // The power-off task shuts the node down from here
            core::future::pending::<()>().await;
        }
    }
}
