//! The two board tasks: thin `#[embassy_executor::task]` wrappers over the shared firmware-common
//! loops, monomorphized to this board's concrete radio + channel types.
//! They are defined in the lib crate rather than the binary so the binary's `large_stack_frames` deny
//! does not flag the async state machines inflated by the diag build.
#![allow(clippy::too_many_arguments)]

use core::cell::RefCell;

use esp_hal::gpio::Output;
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

/// Own the SX1276, receiving in bounded windows and transmitting queued frames between them.
/// The board's LoRa reference is a crystal, so the loop also self-calibrates its carrier from the
/// frequency error reported by the chip per received packet.
/// This chip has no CAD for the gate to consult, so it takes an RSSI reader instead and
/// listen-before-talk uses carrier sense.
///
/// The control channel delivers only the cold sleep that precedes a power-off.
/// Without it the chip
/// would stay in its last window for as long as the node is powered off, drawing more current than
/// the sleeping MCU saves.
#[embassy_executor::task]
pub async fn radio_task(
    sched: radio::Sched,
    fei: radio::Fei,
    rssi: radio::Rssi,
    cfg: BoardConfig,
    ingress: firmware_common::IngressSender,
    egress: firmware_common::EgressReceiver,
    tx_done: firmware_common::TxDoneSender,
    led: Output<'static>,
    radio_ctrl: firmware_common::RadioCtrlReceiver,
) {
    firmware_common::radio::radio_loop_with(
        sched,
        cfg,
        ingress,
        egress,
        tx_done,
        led,
        fei,
        rssi,
        // No panel to read chip diagnostics on
        firmware_common::radiodiag::NoDiag,
        Some(radio_ctrl),
    )
    .await
}
