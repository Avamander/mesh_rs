//! Factory MAC address read from eFuse blocks

use esp_hal::efuse;

/// Read the factory base MAC address in little-endian BLE wire order
#[must_use]
pub fn base_mac() -> [u8; 6] {
    let mut mac = [0u8; 6];
    mac.copy_from_slice(efuse::base_mac_address().as_bytes());
    mac.reverse();
    mac
}
