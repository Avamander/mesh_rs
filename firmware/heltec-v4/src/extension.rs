//! Additions of a build to the repeater and room images on this board's console and radio: the
//! console's own lines and frames, and the radio hooks.
//! The rest of the build's additions are the shared [`headless_node::Extension`].
//! The public images take `()`, which adds none of these.

use embassy_executor::{SpawnError, SpawnToken, Spawner};
use esp_common::headless_node;
use esp_hal::peripherals::USB_DEVICE;
use firmware_common::BoardConfig;

use crate::led::TxLed;
use crate::radio;

/// The build's additions to [`crate::run_repeater`] and `crate::run_room` that name this board's
/// console and radio.
pub trait Extension: headless_node::Extension {
    /// Bring the USB console up, with the build's vendor lines installed before it first runs
    fn spawn_console(spawner: Spawner, usb: USB_DEVICE<'static>);

    /// The radio task over [`crate::tasks::run_radio`] with the build's radio hooks
    #[allow(
        clippy::too_many_arguments,
        reason = "an embassy task takes each channel end and reader the radio loop owns"
    )]
    fn radio_task(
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
    ) -> Result<SpawnToken<impl Sized>, SpawnError>;
}

/// The public images: the console handles only the shared command set, and the radio runs without
/// hooks.
impl Extension for () {
    fn spawn_console(spawner: Spawner, usb: USB_DEVICE<'static>) {
        esp_common::usb::spawn(spawner, usb);
    }

    fn radio_task(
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
    ) -> Result<SpawnToken<impl Sized>, SpawnError> {
        crate::tasks::radio_task(sched, fei, rssi, diag, cfg, ingress, egress, tx_done, led, radio_ctrl)
    }
}
