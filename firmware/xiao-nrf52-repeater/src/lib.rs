#![no_std]
//! MeshCore repeater and sensor node firmware for the Seeed XIAO nRF52840 driving an external SX1262 (Wio-SX1262 or an
//! E22-class module).
//! Board support built on `nrf52_common::repeater`: HAL initialization, pin assignments, battery
//! voltage sensing, external QSPI NOR flash storage, and USB console identity.

#[cfg(feature = "repeater")]
use embassy_executor::Spawner;
#[cfg(feature = "repeater")]
use embassy_nrf::{bind_interrupts, peripherals, saadc, spim, usb};
#[cfg(feature = "repeater")]
use firmware_common::addon::AddonSet;
#[cfg(feature = "repeater")]
use nrf52_common::led::Led;
#[cfg(feature = "repeater")]
use nrf52_common::repeater::{Extension, Repeater};
#[cfg(feature = "repeater")]
use static_cell::StaticCell;

pub mod board;
pub mod console;
pub mod node_config;
pub mod radio;

#[cfg(feature = "repeater")]
bind_interrupts!(struct Irqs {
    SPIM3 => spim::InterruptHandler<peripherals::SPI3>;
    USBD => usb::InterruptHandler<peripherals::USBD>;
    CLOCK_POWER => usb::vbus_detect::InterruptHandler;
    SAADC => saadc::InterruptHandler;
});

/// The transmit LED, held for the life of the program by the radio task
#[cfg(feature = "repeater")]
static TX_LED: StaticCell<Led> = StaticCell::new();

/// Board boot configuration: X1 is a 32.768 kHz crystal across XL1/XL2 with 10 pF load capacitors, and L3 is the 10 uH
/// DCC inductor for REG1's DC/DC converter.
/// Because the only button is RESET, there is no button-held DFU entry, and the board enters DFU through the console's
/// DFU reboot.
/// The repeater runs without the SoftDevice, so nothing here requires it.
pub const BOARD: nrf52_common::boot::Board = nrf52_common::boot::Board {
    dfu_button: None,
    lf_crystal: true,
    dcdc: true,
    constant_latency: false,
    requires_softdevice: false,
    regout0: None,
};

// The heap this board gives the shared allocator.
// The arena is declared per board because app windows differ, while the allocator is shared.
nrf52_common::heap::arena!(96 * 1024);

/// Reboot into the bootloader's DFU.
/// `GPREGRET` survives the reset and the Secure Bootloader reads its magic there, which is how the app transfers
/// control to the bootloader.
///
/// Has no effect without that bootloader, because on an SWD-flashed image nothing at the reset vector reads the magic,
/// and the reset runs this app again.
pub fn reboot_into_dfu() -> ! {
    nrf52_common::reset::into_dfu()
}

/// Bring the board up and run the repeater with the build's additions and the add-ons of `A`.
/// `sources` spawns the tasks that publish readings, and runs after every other task is spawned.
#[cfg(feature = "repeater")]
pub async fn run<X: Extension, A: AddonSet>(spawner: Spawner, sources: impl FnOnce(Spawner, board::Spare)) {
    run_as::<X, A>(spawner, console::CONSOLE, node_config::config(), sources).await
}

/// Bring the board up and run the sensor node with the build's additions and the add-ons of `A`.
/// `sources` spawns the tasks that publish readings, and runs after every other task is spawned.
#[cfg(feature = "repeater")]
pub async fn run_sensor<X: Extension, A: AddonSet>(spawner: Spawner, sources: impl FnOnce(Spawner, board::Spare)) {
    run_as::<X, A>(spawner, console::SENSOR_CONSOLE, node_config::sensor_config(), sources).await
}

/// Bring the board up and run the node in the role of `cfg`
#[cfg(feature = "repeater")]
async fn run_as<X: Extension, A: AddonSet>(
    spawner: Spawner,
    console: nrf52_common::usb::Console,
    cfg: firmware_common::BoardConfig,
    sources: impl FnOnce(Spawner, board::Spare),
) {
    nrf52_common::xiao_cell::drive_divider_low_early();

    let stack = nrf52_common::boot::stack();
    let config = nrf52_common::boot::before_hal(&BOARD, stack);
    init_heap();
    let p = embassy_nrf::init(config);
    // The 32 MHz crystal USBD needs, and the DC/DC converter.
    // A failed crystal disables the console, which this board can do without.
    let _ = nrf52_common::boot::after_hal(&BOARD, stack);
    // Route key operations onto the CC310 before the engine's first ECDH.
    // With the offload compiled out, the software implementations handle them.
    #[cfg(feature = "hwcrypto")]
    firmware_common::hwcrypto::install();

    let b = board::split(p);
    let cell = b.power.cell(Irqs);
    let (spi, pins) = b.radio.sx1262(Irqs);

    nrf52_common::repeater::run::<X, A>(
        spawner,
        Repeater {
            console,
            usbd: b.usbd,
            irqs: Irqs,
            rng: b.rng,
            nvmc: b.nvmc,
            flash: b.nor.flash(),
            cfg,
            identity_offset: node_config::FLASH_OFFSET,
            identity_page: node_config::FLASH_PAGE_SIZE,
            spi,
            pins,
            module: radio::MODULE,
            led: TX_LED.init(Led::new(b.led, board::LED_ACTIVE)),
            heap_stats,
            gnss: None,
            extras: move |spawner: Spawner, _: firmware_common::RadioCtrlSender| {
                // The cell is the mandatory first record of every telemetry reply
                spawner.spawn(nrf52_common::battery::battery_task(cell).expect("spawn battery"));
                sources(spawner, b.spare);
            },
        },
    )
    .await
}
