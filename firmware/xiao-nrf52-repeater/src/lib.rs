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
    requires_softdevice: false,
    regout0: None,
};

// Heap allocated for the shared allocator on this board.
// The arena is declared per board because app windows differ, while the allocator is shared.
nrf52_common::heap::arena!(96 * 1024);

/// Reboot into the bootloader's DFU.
/// `GPREGRET` survives the reset and the Secure Bootloader reads the magic value to enter DFU.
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

    let started = nrf52_common::boot::start(&BOARD, None, &[], init_heap);
    let b = board::split(started.peripherals);
    let mut cell = b.power.cell(Irqs);
    let (mut spi, mut pins) = b.radio.sx1262(Irqs);
    let mut flash = b.nor.flash();

    // Read and clear `RESETREAS` before the boot check, so the reset that ends a hold is not added to this boot's cause
    nrf52_common::clock::capture_reset_reason();

    // Run the boot check before the radio starts.
    // The mount leaves the flash in deep power-down for the hold.
    let mounted = nrf52_common::storage::mount(&mut flash).await;
    nrf52_common::boot_lock::check(
        &board::BOOT_LOCK,
        cfg.build_epoch,
        &mounted,
        &mut cell,
        None,
        async || nrf52_common::sx1262::sleep(&mut spi, &mut pins).await,
    )
    .await;

    nrf52_common::repeater::run::<X, A>(
        spawner,
        Repeater {
            console,
            usbd: b.usbd,
            irqs: Irqs,
            rng: b.rng,
            wdt: b.wdt,
            nvmc: embassy_nrf::nvmc::Nvmc::new(b.nvmc),
            hfxo: started.hfxo,
            store: flash,
            mounted,
            cfg,
            identity_offset: node_config::FLASH_OFFSET,
            identity_page: node_config::FLASH_PAGE_SIZE,
            spi,
            pins,
            module: radio::MODULE,
            led: TX_LED.init(Led::new(b.led, board::LED_ACTIVE)),
            heap_stats,
            gnss: None,
            panel_cmds: None,
            extras: async move |spawner: Spawner, booted: nrf52_common::repeater::Booted| {
                // The cell is the mandatory first record of every telemetry reply
                spawner.spawn(nrf52_common::battery::battery_task(cell).expect("spawn battery"));
                // RESET is the only button, so RESET or a USB cable wakes the node from System OFF.
                // System OFF retains the low level of `READ_BAT`.
                spawner.spawn(
                    nrf52_common::tasks::power_off_task(nrf52_common::tasks::PowerOffHooks {
                        before_prepare: None,
                        radio_ctrl: Some(booted.radio_ctrl),
                        gnss: None,
                        steps: firmware_common::power_off::NoHooks,
                        after_prepare: None,
                        wake: None,
                    })
                    .expect("spawn power off"),
                );
                sources(spawner, b.spare);
            },
        },
    )
    .await
}
