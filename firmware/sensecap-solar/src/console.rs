//! The USB CDC companion link: the only in-band access to this sealed board without opening the
//! case for a probe, and the only DFU entry once the Secure Bootloader is installed (it enters DFU
//! on a `GPREGRET` value that the running app writes).
//!
//! Everything but the board's identity and its DFU reset is in `nrf52_common::usb`.

use nrf52_common::usb::Console;

/// Seeed's VID:PID, the identity the stock application enumerates under
pub const CONSOLE: Console = Console {
    vid: 0x2886,
    pid: 0x0059,
    product: "sensecap-solar",
    on_touch: crate::reboot_into_dfu,
    identity: firmware_common::identity!(repeater, "secure"),
};
