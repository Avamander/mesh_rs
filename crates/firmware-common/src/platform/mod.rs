//! Platform support: power, battery, randomness, the panic stash and hardware crypto

pub mod addr_fmt;
pub mod battery;
#[cfg(feature = "battery-floor")]
pub mod battery_floor;
pub mod bulk;
pub mod charger;
#[cfg(feature = "hwcrypto-cc310")]
pub mod hwcrypto;
pub mod panic_stash;
pub mod power;
pub mod power_off;
pub mod random;
pub mod usb_data;

/// Register the CC310 backend in a build with `hwcrypto`, called once at boot before the first key operation.
/// A build without it runs the software implementations.
pub fn install_hwcrypto() {
    #[cfg(feature = "hwcrypto")]
    hwcrypto::install();
}
