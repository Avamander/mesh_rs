//! The USB CDC companion link: the only in-band access to this headless board without a probe, and
//! the only DFU entry once the Secure Bootloader is installed (it enters DFU on a `GPREGRET` value
//! that the running app writes).
//!
//! Everything but the board's identity and its DFU reset is in `nrf52_common::usb`.

use nrf52_common::usb::Console;

/// Seeed's VID:PID, the identity the board already enumerates under
pub const CONSOLE: Console = Console {
    vid: 0x2886,
    pid: 0x0045,
    product: "xiao-nrf52-repeater",
    on_touch: crate::reboot_into_dfu,
    identity: firmware_common::identity!(repeater, "secure"),
};

/// The sensor image's console, which `identify` names as the sensor build
pub const SENSOR_CONSOLE: Console = Console {
    identity: firmware_common::identity!(sensor, "secure"),
    ..CONSOLE
};

/// The BLE companion image's console, which `identify` names as the companion build.
/// It is declared here because the `identify` line carries this crate's package name, which is the board's slug.
pub const COMPANION_CONSOLE: Console = Console {
    identity: firmware_common::identity!(companion, "secure"),
    ..CONSOLE
};
