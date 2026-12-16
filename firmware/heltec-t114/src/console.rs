//! The USB CDC companion link: the only in-band access to this headless board without a probe, and the only DFU entry
//! besides the USER button once the Secure Bootloader is installed (it enters DFU on a `GPREGRET` value that the
//! running app writes).
//!
//! Everything but the board's identity and its DFU reset is in `nrf52_common::usb`.

use nrf52_common::usb::Console;

/// The sensor image's console, under the VID:PID that Meshtastic's board definition lists first for this board
pub const SENSOR_CONSOLE: Console = Console {
    vid: 0x239A,
    pid: 0x4405,
    product: "heltec-t114",
    on_touch: crate::reboot_into_dfu,
    identity: firmware_common::identity!(sensor, "secure"),
};
