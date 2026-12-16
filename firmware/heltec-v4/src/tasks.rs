//! The one task this board declares for itself: the radio, whose `Sched` and `Rssi` are this
//! board's concrete types (its FEM mode line serves as the transmit switch) and so cannot be named
//! in a shared crate.
//!
//! It lives in the lib crate rather than the binary so the binary's strict `large_stack_frames`
//! deny does not flag the async state machine the diag build inflates.
#![allow(clippy::too_many_arguments)]

use firmware_common::radio::RadioHooks;
use firmware_common::BoardConfig;

use crate::led::TxLed;
use crate::radio;

/// Own the SX1262 behind its FEM, receiving in bounded windows and transmitting queued frames
/// between them, and applying the radio settings the console changes.
/// GPIO35 blinks on each transmit, the LED's upstream role on this board.
#[embassy_executor::task]
pub async fn radio_task(
    sched: radio::Sched,
    fei: radio::Fei,
    rssi: radio::Rssi,
    diag: radio::Diag,
    cfg: BoardConfig,
    ingress: firmware_common::IngressSender,
    egress: firmware_common::EgressReceiver,
    tx_done: firmware_common::TxDoneSender,
    led: TxLed,
    radio_ctrl: firmware_common::RadioCtrlReceiver,
) {
    run_radio(
        sched,
        fei,
        rssi,
        diag,
        cfg,
        ingress,
        egress,
        tx_done,
        led,
        radio_ctrl,
        firmware_common::radio::NoHooks,
    )
    .await
}

/// The loop of [`radio_task`] with the radio hooks `H`, for a build whose own task names them.
/// Returns the loop's own future, so a task awaiting it holds nothing more.
pub fn run_radio<H: RadioHooks>(
    sched: radio::Sched,
    fei: radio::Fei,
    rssi: radio::Rssi,
    diag: radio::Diag,
    cfg: BoardConfig,
    ingress: firmware_common::IngressSender,
    egress: firmware_common::EgressReceiver,
    tx_done: firmware_common::TxDoneSender,
    led: TxLed,
    radio_ctrl: firmware_common::RadioCtrlReceiver,
    hooks: H,
) -> impl core::future::Future<Output = ()> {
    firmware_common::radio::radio_loop_on(
        firmware_common::radio::PRIMARY,
        sched,
        cfg,
        ingress,
        egress,
        tx_done,
        led,
        // The module has a TCXO, so the offset is measured and reported, never steered
        firmware_common::freqcal::MeasureOnly(fei),
        rssi,
        // Read only on console or panel request
        diag,
        Some(radio_ctrl),
        hooks,
    )
}
