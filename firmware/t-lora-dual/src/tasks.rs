//! The board's tasks: thin `#[embassy_executor::task]` wrappers over the shared firmware-common
//! loops, monomorphized to this board's radio and channel types.
//! They are defined in the lib crate rather than the binary so the binary's `large_stack_frames` deny
//! does not flag the diag build's async frames.
#![allow(clippy::too_many_arguments)]

use core::cell::RefCell;

use firmware_common::BoardConfig;
use firmware_common::addon::WithAddons;
use firmware_common::engine::Engine;
use mesh_core::proto::meshcore::NoFilter;
use mesh_core::proto::meshcore::state::State;

use crate::extension::Extension;
use crate::radio;

/// Step the engine on frames, timers, and the boot advert, without add-ons or a packet filter
#[embassy_executor::task]
pub async fn engine_task(
    engine: Engine<WithAddons<(), NoFilter>>,
    state: &'static RefCell<State>,
    ingress: firmware_common::IngressReceiver,
    egress: firmware_common::EgressSender,
    tx_done: firmware_common::TxDoneReceiver,
    cfg: BoardConfig,
) {
    <() as Extension>::engine_loop(engine, state, ingress, egress, tx_done, cfg).await
}

/// Fan the engine's outbound frames to both radios, so a frame on one band repeats on the other
#[embassy_executor::task]
pub async fn egress_tee_task(
    engine: firmware_common::EgressReceiver,
    radios: [firmware_common::EgressSender; firmware_common::TRANSPORTS],
) {
    firmware_common::radio::egress_tee(engine, radios).await
}

/// Own one LR1121, receiving in bounded windows and transmitting queued frames between them.
/// One instance per radio (`pool_size = 2`): the transport index, scheduler state and `BoardConfig`
/// differ between the sub-GHz and 2.4 GHz calls.
///
/// There is no panel for chip diagnostics, and the transmit-activity line drives the shared pixel.
/// Each control channel delivers only the admin CLI's listen-before-talk changes, because nothing
/// retunes a radio live and a mains-powered board has no power-off path that cold-sleeps the chips.
#[embassy_executor::task(pool_size = 2)]
pub async fn radio_task(
    transport: usize,
    sched: radio::Sched,
    rssi: radio::Rssi,
    cfg: BoardConfig,
    ingress: firmware_common::IngressSender,
    egress: firmware_common::EgressReceiver,
    tx_done: firmware_common::TxDoneSender,
    radio_ctrl: firmware_common::RadioCtrlReceiver,
) {
    firmware_common::radio::radio_loop_on(
        transport,
        sched,
        cfg,
        ingress,
        egress,
        tx_done,
        crate::led::TxLed::new(transport),
        firmware_common::NoFreqError,
        rssi,
        firmware_common::radiodiag::NoDiag,
        Some(radio_ctrl),
        firmware_common::radio::NoHooks,
    )
    .await
}
