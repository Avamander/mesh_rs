//! Wired Ethernet driver for the CH390D controller on SPI3

use alloc::boxed::Box;

use ch390::IrqPolarity;
use ch390::net::{Device, Poll, Runner, State};
use embassy_executor::Spawner;
use embassy_time::Delay;
use esp_common::psram::{external_box_with, internal_box_with};
use firmware_common::addr_fmt::Mac;

use crate::board::SpiDev;

/// Frames buffered each way, enough that a DHCP exchange or a TCP window does not wait for the runner
const N_RX: usize = 4;
const N_TX: usize = 4;

/// Polling interval while the interrupt line is inactive.
///
/// The variant declares GPIO 45 as the interrupt, but its connection is unverified, so the runner
/// polls. 20 ms is negligible against a network round-trip and each poll is one register read.
const POLL_MS: u32 = 20;

#[embassy_executor::task]
async fn chip_task(mut runner: Runner<'static, SpiDev, Delay>) -> ! {
    runner.run(Poll::new(Delay, POLL_MS)).await
}

/// Allocate a boot-lifetime value in PSRAM, or in internal memory where no PSRAM is mapped.
/// The value must not contain an atomic, which does not work in PSRAM.
pub(super) fn place<T>(make: impl Fn() -> T) -> &'static mut T {
    Box::leak(
        external_box_with(&make)
            .or_else(|| internal_box_with(&make))
            .expect("network buffers did not fit in the heap"),
    )
}

/// Initialize the controller and start its frame task, returning the network device.
///
/// `mac` is the board address, the eFuse base MAC, so two M7s on one segment do not collide
/// and a DHCP reservation survives a reflash.
///
/// # Errors
/// The chip did not identify itself, or the SPI transfer failed.
pub async fn start(
    spawner: Spawner,
    spi: SpiDev,
    mac: [u8; 6],
) -> Result<Device<'static>, ch390::Error<<SpiDev as embedded_hal_async::spi::ErrorType>::Error>> {
    // The SPI driver copies frames through the peripheral FIFO without DMA, so the buffers may be in PSRAM
    let state = place(|| const { State::<N_RX, N_TX>::new() });
    let (device, runner) = ch390::net::new(state, spi, Delay, mac, IrqPolarity::ActiveHigh).await?;
    defmt::info!("eth: ch390d up, mac {}", Mac(mac));
    spawner.spawn(chip_task(runner).expect("spawn the ch390 runner"));
    Ok(device)
}
