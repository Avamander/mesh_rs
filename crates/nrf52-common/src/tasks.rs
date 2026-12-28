//! Embassy task wrappers for the shared `firmware_common` loops.
//!
//! Each wrapper awaits its loop directly because these boards have no PSRAM for offloading its
//! future. Unused wrappers are not linked into firmware images.
//! Loops requiring hooks are also
//! exposed as public async functions so board builds can supply their own hooks.
#![allow(
    clippy::too_many_arguments,
    reason = "each wrapper forwards the parameter list of the loop it spawns"
)]

use core::cell::RefCell;

use embassy_nrf::gpio::Input;
use embassy_time::{Duration, with_timeout};
use firmware_common::BoardConfig;
use firmware_common::addon::WithAddons;
use firmware_common::power_off::PrepareHooks;
#[cfg(feature = "sx1262")]
use firmware_common::radio::RadioHooks;
use mesh_core::proto::meshcore::NoFilter;
use mesh_core::proto::meshcore::state::State;

use crate::Hook;
use crate::gpio_early::{EarlyPin, Pressed};
#[cfg(feature = "sx1262")]
use crate::led::Led;

/// Step the engine of a repeater without add-ons on frames, timers and the boot advert.
/// A repeater has no companion, so no companion receives its events,
/// and its only commands come from a panel, such as the Identity page's advert.
#[embassy_executor::task]
pub async fn repeater_engine_task(
    engine: firmware_common::engine::Engine<WithAddons<(), NoFilter>>,
    state: &'static RefCell<State>,
    ingress: firmware_common::IngressReceiver,
    egress: firmware_common::EgressSender,
    tx_done: firmware_common::TxDoneReceiver,
    cfg: BoardConfig,
    panel_cmds: Option<firmware_common::CompanionCmdReceiver>,
) {
    firmware_common::addon::engine_loop(
        engine,
        state,
        ingress,
        egress,
        tx_done,
        cfg,
        panel_cmds,
        firmware_common::engine::NoHooks,
    )
    .await
}

/// The transmit LED, or nothing on a board without one
#[cfg(feature = "sx1262")]
struct TxLed(Option<Led>);

#[cfg(feature = "sx1262")]
impl embedded_hal::digital::ErrorType for TxLed {
    type Error = core::convert::Infallible;
}

#[cfg(feature = "sx1262")]
impl embedded_hal::digital::OutputPin for TxLed {
    fn set_high(&mut self) -> Result<(), Self::Error> {
        if let Some(led) = &mut self.0 {
            led.on();
        }
        Ok(())
    }

    fn set_low(&mut self) -> Result<(), Self::Error> {
        if let Some(led) = &mut self.0 {
            led.off();
        }
        Ok(())
    }
}

/// Own the SX1262: receive in bounded windows, transmit queued frames between them, and apply the
/// radio settings the companion app changes.
/// Each reception's offset is measured for a status view and does not adjust the carrier, since the TCXO is the
/// reference.
#[cfg(feature = "sx1262")]
pub async fn run_radio<H: RadioHooks>(
    radio: crate::sx1262::Radio,
    led: Option<Led>,
    cfg: BoardConfig,
    ingress: firmware_common::IngressSender,
    egress: firmware_common::EgressReceiver,
    tx_done: firmware_common::TxDoneSender,
    radio_ctrl: Option<firmware_common::RadioCtrlReceiver>,
    hooks: H,
) {
    let crate::sx1262::Radio { sched, fei, rssi, diag } = radio;
    firmware_common::radio::radio_loop_on(
        firmware_common::radio::PRIMARY,
        sched,
        cfg,
        ingress,
        egress,
        tx_done,
        TxLed(led),
        firmware_common::freqcal::MeasureOnly(fei),
        rssi,
        diag,
        radio_ctrl,
        hooks,
    )
    .await
}

/// The radio loop over a chip already brought up, for a board that runs radioless on failure
#[cfg(feature = "sx1262")]
#[embassy_executor::task]
pub async fn radio_task(
    radio: crate::sx1262::Radio,
    led: Option<Led>,
    cfg: BoardConfig,
    ingress: firmware_common::IngressSender,
    egress: firmware_common::EgressReceiver,
    tx_done: firmware_common::TxDoneSender,
    radio_ctrl: Option<firmware_common::RadioCtrlReceiver>,
) {
    run_radio(
        radio,
        led,
        cfg,
        ingress,
        egress,
        tx_done,
        radio_ctrl,
        firmware_common::radio::NoHooks,
    )
    .await
}

/// Inputs of [`bringup_radio_task`] for bringing the chip up
#[cfg(feature = "sx1262")]
pub struct Bringup {
    pub spi: crate::sx1262::SpiDev,
    pub pins: crate::sx1262::Pins,
    pub module: crate::sx1262::Module,
    /// Already overlaid with any persisted radio params
    pub preset: mesh_core::RadioConfig,
    pub jitter_seed: u64,
    pub heap_stats: fn() -> (usize, usize),
}

/// Bring the SX1262 up, then own it as [`run_radio`] does.
/// A bring-up failure is logged and this returns, so the rest of the firmware keeps running.
#[cfg(feature = "sx1262")]
pub async fn bringup_radio<H: RadioHooks + 'static>(
    bringup: Bringup,
    led: Option<Led>,
    cfg: BoardConfig,
    ingress: firmware_common::IngressSender,
    egress: firmware_common::EgressReceiver,
    tx_done: firmware_common::TxDoneSender,
    radio_ctrl: Option<firmware_common::RadioCtrlReceiver>,
    hooks: H,
) {
    let Bringup {
        spi,
        pins,
        module,
        preset,
        jitter_seed,
        heap_stats,
    } = bringup;
    let built = crate::sx1262::build_for::<H>(spi, pins, module, &cfg, preset, jitter_seed, heap_stats);
    let radio = match built.await {
        Ok(radio) => radio,
        Err(err) => {
            defmt::error!("lora radio init failed: {=?}", err);
            return;
        }
    };
    run_radio(radio, led, cfg, ingress, egress, tx_done, radio_ctrl, hooks).await
}

/// [`bringup_radio`] inside a task, so boot never waits on the chip
#[cfg(feature = "sx1262")]
#[embassy_executor::task]
pub async fn bringup_radio_task(
    bringup: Bringup,
    led: Option<Led>,
    cfg: BoardConfig,
    ingress: firmware_common::IngressSender,
    egress: firmware_common::EgressReceiver,
    tx_done: firmware_common::TxDoneSender,
    radio_ctrl: Option<firmware_common::RadioCtrlReceiver>,
) {
    bringup_radio(
        bringup,
        led,
        cfg,
        ingress,
        egress,
        tx_done,
        radio_ctrl,
        firmware_common::radio::NoHooks,
    )
    .await
}

/// Reconcile the active power mode with policy, supply state and the idle timer, stopping the
/// receiver into SleepListen and waking it out where the board has one.
#[embassy_executor::task]
pub async fn power_task(gnss: Option<firmware_common::power::GnssSwitch>) -> ! {
    firmware_common::power::power_loop(firmware_common::power::PowerChannels { gnss }).await
}

/// Board additions to the shared power-off sequence
pub struct PowerOffHooks<S = firmware_common::power_off::NoHooks> {
    /// Runs before the prep while every bus is still up, such as an e-ink page drawn to be
    /// visible through the sleep.
    pub before_prepare: Option<Hook>,
    /// Sender of the radio loop's cold-sleep request
    pub radio_ctrl: Option<firmware_common::RadioCtrlSender>,
    /// Stop method that preparation uses for a board-owned receiver
    pub gnss: Option<firmware_common::power_off::GnssStop>,
    /// Build-specific power-off preparation steps
    pub steps: S,
    /// After the prep, the bounded waits on a receiver or a panel that owns its own rail, which
    /// System OFF would otherwise latch up.
    pub after_prepare: Option<Hook>,
    /// The press that resets the node out of System OFF
    pub wake: Option<(EarlyPin, Pressed)>,
}

/// Power the node off on a power-off request or the low-battery cutoff.
/// A requested power-off ends in System OFF, which only the reset of the wake press exits.
/// The low-battery cutoff ends in a reset into the low-battery hold.
/// The wake button is accessed through the PAC and is not claimed, because the DFU check reads it at boot.
/// System OFF latches pad state, so every pin keeps the level set here.
pub async fn power_off<S: PrepareHooks>(hooks: PowerOffHooks<S>) -> ! {
    firmware_common::power::serve_power_off().await;
    // Only a rising VBUS wakes the chip, so a connected cable does not prevent System OFF
    if crate::supply::bus_powered() {
        defmt::info!("power off: USB power is connected, and reconnecting the cable starts the node");
    }

    if let Some(hook) = hooks.before_prepare {
        hook().await;
    }
    firmware_common::power_off::prepare(hooks.radio_ctrl, hooks.gnss, hooks.steps).await;
    if let Some(hook) = hooks.after_prepare {
        hook().await;
    }
    // The console has a moment to push the last line before the core stops
    embassy_time::Timer::after_millis(250).await;

    crate::power_off::system_off(hooks.wake)
}

/// [`power_off`] with nothing beyond the shared steps
#[embassy_executor::task]
pub async fn power_off_task(hooks: PowerOffHooks) -> ! {
    power_off(hooks).await
}

/// Duration the power key must be held to power off, matching upstream `USER_BTN_HOLD_OFF_MILLIS`
const POWER_OFF_HOLD: Duration = Duration::from_millis(1500);

/// Power the node off on a power key hold.
/// `on_hold` runs once the hold passes its threshold, before the power-off request.
#[embassy_executor::task]
pub async fn power_key_task(mut key: Input<'static>, on_hold: fn()) -> ! {
    // The press that woke the node may still be held, and does not count toward a hold
    key.wait_for_high().await;
    loop {
        key.wait_for_low().await;
        if with_timeout(POWER_OFF_HOLD, key.wait_for_high()).await.is_err() {
            on_hold();
            firmware_common::power::request_power_off();
            // The power-off task shuts the node down from here
            core::future::pending::<()>().await;
        }
    }
}
