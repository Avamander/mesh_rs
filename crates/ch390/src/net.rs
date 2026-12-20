//! `embassy-net` driver integration for [`Ch390`]

use embassy_futures::select::{Either, select};
use embassy_net_driver_channel as ch;
use embassy_net_driver_channel::driver::{HardwareAddress, LinkState};
use embedded_hal_async::delay::DelayNs;
use embedded_hal_async::spi::SpiDevice;

use crate::{Ch390, Error, IrqPolarity, MTU};

/// Packet buffer state shared between `embassy-net` and [`Runner`], typically held in a `static`
pub type State<const N_RX: usize, const N_TX: usize> = ch::State<MTU, N_RX, N_TX>;

/// Network driver handle passed to `embassy_net::Stack::new`
pub type Device<'d> = ch::Device<'d, MTU>;

/// Notification source waking [`Runner::run`] when the CH390 may have pending RX frames or a
/// link state change.
///
/// Boards with the CH390 interrupt pin wired implement this on that GPIO input, while boards
/// without an interrupt line can use [`Poll`].
#[allow(async_fn_in_trait, reason = "one implementor per board, never boxed")]
pub trait Wake {
    /// Wait until the controller may have a received frame or link state change
    async fn wait(&mut self);
}

/// Periodic timer-based [`Wake`] implementation for boards without an IRQ pin
pub struct Poll<D> {
    delay: D,
    interval_ms: u32,
}

impl<D: DelayNs> Poll<D> {
    pub const fn new(delay: D, interval_ms: u32) -> Poll<D> {
        Poll { delay, interval_ms }
    }
}

impl<D: DelayNs> Wake for Poll<D> {
    async fn wait(&mut self) {
        self.delay.delay_ms(self.interval_ms).await;
    }
}

/// Initialize the CH390 and split it into an `embassy-net` [`Device`] and background [`Runner`]
///
/// # Errors
/// Returns any error produced by [`Ch390::init`].
pub async fn new<'d, const N_RX: usize, const N_TX: usize, SPI: SpiDevice, D: DelayNs>(
    state: &'d mut State<N_RX, N_TX>,
    spi: SPI,
    delay: D,
    mac: [u8; 6],
    irq_polarity: IrqPolarity,
) -> Result<(Device<'d>, Runner<'d, SPI, D>), Error<SPI::Error>> {
    let mut chip = Ch390::new(spi, delay);
    chip.init(&mac, irq_polarity).await?;
    let (runner, device) = ch::new(state, HardwareAddress::Ethernet(mac));
    Ok((device, Runner { chip, runner }))
}

/// Background runner driving TX, RX, and link state updates between `embassy-net` and [`Ch390`]
pub struct Runner<'d, SPI, D> {
    chip: Ch390<SPI, D>,
    runner: ch::Runner<'d, MTU>,
}

impl<SPI: SpiDevice, D: DelayNs> Runner<'_, SPI, D> {
    /// Drive TX, RX, and link state updates indefinitely
    ///
    /// Selects between outbound TX frames from the stack and `wake.wait()` so transmissions do
    /// not wait for the next RX wake event.
    pub async fn run<W: Wake>(&mut self, mut wake: W) -> ! {
        let mut link_up = false;
        loop {
            match select(self.runner.tx_buf(), wake.wait()).await {
                Either::First(frame) => {
                    // Drop failed transmissions and let upper-layer protocols retransmit
                    let _ = self.chip.transmit(frame).await;
                    self.runner.tx_done();
                }
                Either::Second(()) => {}
            }

            // Check RX and link state after either wake source
            self.drain_rx().await;
            if let Ok(link) = self.chip.link().await
                && link.up != link_up
            {
                link_up = link.up;
                #[cfg(feature = "defmt")]
                match link.up {
                    true => defmt::info!("eth: link up, {=u8} Mbps", link.speed_mbps),
                    false => defmt::info!("eth: link down"),
                }
                self.runner.set_link_state(if link.up {
                    LinkState::Up
                } else {
                    LinkState::Down
                });
            }
        }
    }

    /// Drain up to 16 frames from the RX FIFO into `embassy-net` RX buffers
    async fn drain_rx(&mut self) {
        // Cap per-pass reads so a burst of small frames cannot starve TX
        for _ in 0..16 {
            // Return immediately if no stack RX buffer is free so TX is not blocked.
            // Unread frames remain in the 16 KB hardware FIFO for the next pass.
            let Some(buf) = self.runner.try_rx_buf() else {
                return;
            };
            match self.chip.receive(buf).await {
                Ok(Some(len)) => self.runner.rx_done(len),
                // RX FIFO empty
                Ok(None) => return,
                // Continue after a discarded bad frame since the FIFO is still aligned, and abort
                // on desync or SPI error.
                Err(Error::ReceiveError { .. }) => {}
                Err(_) => return,
            }
        }
    }
}
