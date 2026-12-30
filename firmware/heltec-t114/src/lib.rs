#![no_std]
//! MeshCore sensor node firmware for the Heltec Mesh Node T114 (nRF52840 and SX1262).
//! Board support built on `nrf52_common::repeater`: HAL initialization, pin assignments, battery voltage sensing, the
//! boot lock, the USER button, the internal-flash store layout, and USB console identity.

extern crate alloc;

use alloc::boxed::Box;
use core::future::Future;
use core::pin::Pin;

use embassy_executor::Spawner;
use embassy_nrf::gpio::{Input, Pull};
use embassy_nrf::nvmc::Nvmc;
use embassy_nrf::{bind_interrupts, peripherals, saadc, spim, usb};
use firmware_common::addon::AddonSet;
use nrf52_common::boot::DfuButton;
use nrf52_common::led::Led;
use nrf52_common::repeater::{Extension, Repeater};
use nrf52_common::tasks::PowerOffHooks;
use static_cell::StaticCell;

pub mod battery;
pub mod board;
pub mod console;
pub mod node_config;
pub mod radio;

bind_interrupts!(struct Irqs {
    SPI2 => spim::InterruptHandler<peripherals::SPI2>;
    USBD => usb::InterruptHandler<peripherals::USBD>;
    CLOCK_POWER => usb::vbus_detect::InterruptHandler;
    SAADC => saadc::InterruptHandler;
});

/// The transmit LED, held for the life of the program by the radio task
static TX_LED: StaticCell<Led> = StaticCell::new();

/// Board boot configuration: a 32.768 kHz crystal across XL1/XL2 and REG1's DC/DC inductors are fitted, and VDD is the
/// board's 3.3 V regulator, so REG0 is bypassed.
/// DFU entry is USER held through reset.
pub const BOARD: nrf52_common::boot::Board = nrf52_common::boot::Board {
    dfu_button: Some(DfuButton {
        pin: board::USER,
        pressed: board::USER_PRESSED,
    }),
    lf_crystal: true,
    dcdc: true,
    // Headless and never built with the SoftDevice, so nothing here requires it
    requires_softdevice: false,
    regout0: None,
};

// Heap allocated for the shared allocator on this board.
// The arena is declared per board because app windows differ, while the allocator is shared.
nrf52_common::heap::arena!(96 * 1024);

/// Reboot into the bootloader's DFU.
/// `GPREGRET` survives the reset and the Secure Bootloader reads the magic value to enter DFU.
pub fn reboot_into_dfu() -> ! {
    nrf52_common::reset::into_dfu()
}

/// Bring the board up and run the sensor node with the build's additions and the add-ons of `A`.
/// `sources` spawns the tasks that publish readings, and runs after every other task is spawned.
pub async fn run_sensor<X: Extension, A: AddonSet>(spawner: Spawner, sources: impl FnOnce(Spawner, board::Spare)) {
    let started = nrf52_common::boot::start(&BOARD, None, &[], init_heap);
    // Drive the accessory lines and the divider gate to their off levels before the boot check
    let b = board::split(started.peripherals);
    let mut cell = b.power.cell(Irqs);
    let (mut spi, mut pins) = b.radio.sx1262(Irqs);

    // Read and clear `RESETREAS` before the boot check, so the reset that ends a hold is not added to this boot's cause
    nrf52_common::clock::capture_reset_reason();

    let wake = Some((board::USER, board::USER_PRESSED));
    let mut nvmc = Nvmc::new(b.nvmc);
    let mounted = nrf52_common::internal_store::mount(&mut nvmc, node_config::LAYOUT).await;
    let cfg = node_config::sensor_config();
    nrf52_common::boot_lock::check(
        &battery::BOOT_LOCK,
        cfg.build_epoch,
        &mounted,
        &mut cell,
        wake,
        async || nrf52_common::sx1262::sleep(&mut spi, &mut pins).await,
    )
    .await;

    let user = Input::new(b.user, Pull::Up);

    nrf52_common::repeater::run::<X, A>(
        spawner,
        Repeater {
            console: console::SENSOR_CONSOLE,
            usbd: b.usbd,
            irqs: Irqs,
            rng: b.rng,
            wdt: b.wdt,
            nvmc,
            hfxo: started.hfxo,
            store: node_config::LAYOUT,
            mounted,
            cfg,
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
                // System OFF retains each pad's last driven level
                spawner.spawn(
                    nrf52_common::tasks::power_off_task(PowerOffHooks {
                        before_prepare: None,
                        radio_ctrl: Some(booted.radio_ctrl),
                        gnss: None,
                        steps: firmware_common::power_off::NoHooks,
                        after_prepare: Some(vext_off),
                        wake,
                    })
                    .expect("spawn power off"),
                );
                spawner.spawn(nrf52_common::tasks::power_key_task(user, || {}).expect("spawn power key"));
                sources(spawner, b.spare);
            },
        },
    )
    .await
}

/// Switch the `Ve` supply off before System OFF latches its control line
fn vext_off() -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(async { nrf52_common::gpio_early::drive_low(board::VEXT) })
}
