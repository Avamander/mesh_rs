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

/// Bring the board up and run the sensor node with the build's additions and the add-ons of `A`.
/// `sources` spawns the tasks that publish readings, and runs after every other task is spawned.
pub async fn run_sensor<X: Extension, A: AddonSet>(spawner: Spawner, sources: impl FnOnce(Spawner, board::Spare)) {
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

    // Drives the accessory lines and the divider's gate, which the System OFF of a blocked boot latches
    let b = board::split(p);
    let mut cell = b.power.cell(Irqs);

    // Cleared ahead of the boot lock's System OFF, so its wake bit cannot outlive the sleep and read as a wake on a
    // later reset, which skips the DFU button check.
    nrf52_common::clock::capture_reset_reason();

    // Read once before the radio comes up
    let wake = Some((board::USER, board::USER_PRESSED));
    let cell_mv = nrf52_common::battery::read_once(&mut cell).await;
    nrf52_common::boot_lock::check(&battery::BOOT_LOCK, cell_mv, wake).await;

    let (spi, pins) = b.radio.sx1262(Irqs);
    let user = Input::new(b.user, Pull::Up);

    nrf52_common::repeater::run::<X, A>(
        spawner,
        Repeater {
            console: console::SENSOR_CONSOLE,
            usbd: b.usbd,
            irqs: Irqs,
            rng: b.rng,
            nvmc: b.nvmc,
            store: node_config::LAYOUT,
            cfg: node_config::sensor_config(),
            spi,
            pins,
            module: radio::MODULE,
            led: TX_LED.init(Led::new(b.led, board::LED_ACTIVE)),
            heap_stats,
            gnss: None,
            extras: move |spawner: Spawner, radio_ctrl: firmware_common::RadioCtrlSender| {
                // The cell is the mandatory first record of every telemetry reply
                spawner.spawn(nrf52_common::battery::battery_task(cell).expect("spawn battery"));
                // System OFF retains each pad's last driven level
                spawner.spawn(
                    nrf52_common::tasks::power_off_task(PowerOffHooks {
                        before_prepare: None,
                        radio_ctrl: Some(radio_ctrl),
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
