//! Board-independent power-off preparation.
//!
//! Preparation stops current-consuming loads, writes queued store data to flash, and leaves the
//! node ready for the platform's deepest sleep.
//! Board code controls the power rails, wake pin, and
//! sleep call. Because waking resets the node, these preparation steps do not need to be reversible.

use embassy_time::{Duration, with_timeout};

/// Time shutdown waits for the radio loop to acknowledge the sleep request.
/// A single-RX pass reads its control channel only between windows, which are an `rx_guard` apart.
const RADIO_SLEEP_TIMEOUT: Duration = Duration::from_secs(8);

/// A board-owned GNSS receiver that preparation can stop
pub enum GnssStop {
    /// Stopped by a board-specific function
    Board(fn()),
}

impl GnssStop {
    fn stop(self) {
        match self {
            // The signal coalesces requests, so sending one cannot fail
            GnssStop::Board(stop) => stop(),
        }
    }
}

/// Steps a build adds to the power-off sequence.
/// Every step is bounded by the build itself, and the unit type adds nothing.
#[allow(async_fn_in_trait, reason = "one implementor per build, never boxed")]
pub trait PrepareHooks {
    /// After the last known position is flushed and before the radio sleeps.
    /// Runs whatever still draws power or advertises, and whatever a driver stores while shutting down.
    async fn before_radio(&mut self) {}

    /// After the radio sleeps and the durable totals are captured, before the store drains.
    /// Stops the writers and queues the cursors that must reach flash with the drain.
    async fn before_drain(&mut self) {}

    /// After the store drains: whatever copies the drained store elsewhere
    async fn after_drain(&mut self) {}
}

/// A power-off with nothing beyond the shared steps
pub struct NoHooks;

impl PrepareHooks for NoHooks {}

/// Everything a node does before powering off, in the required order.
///
/// Ordered so nothing writes after the flush: the panel stops first, the receiver is stopped, the
/// radio is cold-slept next, the build's writers stop, and the store drains last, with only what
/// copies the drained store after it.
/// The radio sleeps before the drain because its loop can still archive a frame that arrives while the rest is shutting
/// down.
///
/// Every step is best-effort and bounded.
/// A node that cannot finish one still powers off, since the user requested it.
/// Return whether the radio loop put the chip to sleep.
pub async fn prepare<H: PrepareHooks>(
    radio_ctrl: Option<crate::RadioCtrlSender>,
    gnss: Option<GnssStop>,
    mut hooks: H,
) -> bool {
    defmt::info!("power off: preparing");
    // Nothing further reaches anyone, so stop drawing first
    crate::power::hooks().note_screen(false);

    // Before the receiver stops: the last known position is what local consumers use after the next boot.
    // No further fix arrives to pass the position writer's gate.
    crate::position::flush_last_known();

    hooks.before_radio().await;

    // On a board whose rails are powered through sleep, a running receiver is most of what the
    // node would still be drawing.
    if let Some(gnss) = gnss {
        gnss.stop();
    }

    // The chip has its own supply that stays on through the platform's sleep, so a receiver left
    // enabled determines the node's off-current.
    let radio_asleep = sleep_radio(radio_ctrl).await;

    // Capture after the radio sleeps so totals include every frame from this boot and dedup keys
    // reflect the final state before power-off.
    crate::durable::capture().await;

    hooks.before_drain().await;

    crate::flash_store::drain_writes(crate::flash_store::DRAIN_TIMEOUT).await;

    hooks.after_drain().await;
    defmt::info!("power off: ready");
    radio_asleep
}

/// Signal the radio loop to cold-sleep its chip, and return whether the chip is asleep.
/// A board without a control channel, or with a bring-up that never reached the loop, has nothing to await and returns
/// false.
async fn sleep_radio(radio_ctrl: Option<crate::RadioCtrlSender>) -> bool {
    let Some(ctrl) = radio_ctrl else {
        return false;
    };
    if !crate::radio::radio_serving() {
        defmt::info!("power off: radio loop unavailable");
        return false;
    }
    if ctrl.try_send(crate::RadioControl::Sleep).is_err() {
        defmt::warn!("power off: radio sleep request queue full");
        return false;
    }
    with_timeout(RADIO_SLEEP_TIMEOUT, crate::radio::wait_radio_asleep())
        .await
        .unwrap_or_else(|_| {
            defmt::warn!("power off: radio sleep request timed out");
            false
        })
}
