//! Wired Ethernet driver for the CH390D controller on SPI3

use ch390::IrqPolarity;
use ch390::net::{Device, Poll, Runner, State};
use embassy_executor::Spawner;
use embassy_net::{Stack, StackResources};
use embassy_time::Delay;
use firmware_common::addr_fmt::Mac;
use static_cell::StaticCell;

use crate::board::SpiDev;
use crate::net::{SOCKETS, dhcp_config};

/// Frames buffered each way.
/// Four is enough that a DHCP exchange or a TCP window does not stall on
/// the runner, and small enough that the buffers fit in internal memory.
const N_RX: usize = 4;
const N_TX: usize = 4;

/// Polling interval while the interrupt line is inactive.
///
/// The variant declares GPIO 45 as the interrupt, but its connection is unverified, so the runner
/// polls. 20 ms is negligible against a network round-trip and each poll is one register read.
const POLL_MS: u32 = 20;

static STATE: StaticCell<State<N_RX, N_TX>> = StaticCell::new();
static RESOURCES: StaticCell<StackResources<SOCKETS>> = StaticCell::new();

#[embassy_executor::task]
async fn chip_task(mut runner: Runner<'static, SpiDev, Delay>) -> ! {
    runner.run(Poll::new(Delay, POLL_MS)).await
}

#[embassy_executor::task]
async fn stack_task(mut runner: embassy_net::Runner<'static, Device<'static>>) -> ! {
    runner.run().await
}

/// Bring the chip up and start the stack on it.
///
/// `mac` is the board address, the eFuse base MAC, so two M7s on one segment do not collide
/// and a DHCP reservation survives a reflash. `name` is the hostname sent in the DHCP request.
///
/// # Errors
/// The chip did not identify itself, or the SPI transfer failed.
pub async fn start(
    spawner: Spawner,
    spi: SpiDev,
    mac: [u8; 6],
    name: &str,
    seed: u64,
) -> Result<Stack<'static>, ch390::Error<<SpiDev as embedded_hal_async::spi::ErrorType>::Error>> {
    let state = STATE.init(State::new());
    let (device, runner) = ch390::net::new(state, spi, Delay, mac, IrqPolarity::ActiveHigh).await?;
    defmt::info!("eth: ch390d up, mac {}", Mac(mac));

    spawner.spawn(chip_task(runner).expect("spawn the ch390 runner"));
    let resources = RESOURCES.init(StackResources::new());
    let (stack, stack_runner) = embassy_net::new(device, dhcp_config(name), resources, seed);
    spawner.spawn(stack_task(stack_runner).expect("spawn the network stack"));
    Ok(stack)
}
