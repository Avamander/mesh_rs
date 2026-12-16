//! Build-time node configuration for the nRF52840 + SX1262 board

use firmware_common::{parse_build_epoch, BoardConfig};
use mesh_core::proto::meshcore::advert::Role;

/// Wall-clock origin at build time, where a malformed `BUILD_UNIX_EPOCH` is a compile error
const BUILD_EPOCH: u32 = parse_build_epoch(env!("BUILD_UNIX_EPOCH"));

/// The repeater's config.
/// The passwords are unset, so remote logins are rejected until an operator sets one with the `login` console line.
#[must_use]
pub fn config() -> BoardConfig {
    BoardConfig {
        // Build timestamp for advert uptime calculation
        build_epoch: BUILD_EPOCH,
        ..BoardConfig::eu_narrow("mesh-rs-nrf", Role::Repeater)
    }
}

/// The sensor image's config, which differs from the repeater's in the role alone
#[must_use]
pub fn sensor_config() -> BoardConfig {
    BoardConfig {
        build_epoch: BUILD_EPOCH,
        ..BoardConfig::eu_narrow("mesh-rs-nrf", Role::Sensor)
    }
}

/// The BLE companion image's config, which differs from the repeater's in the role alone
#[must_use]
pub fn companion_config() -> BoardConfig {
    BoardConfig {
        build_epoch: BUILD_EPOCH,
        // Chat client role (does not forward traffic, no admin surface)
        ..BoardConfig::eu_narrow("mesh-rs-nrf", Role::Chat)
    }
}

/// Identity record flash offset: the page the bootloader preserves across a DFU (`NRF_DFU_APP_DATA_AREA_SIZE`), below
/// the top settings page whose valid-app flag overwriting would leave the board with no application.
pub const FLASH_OFFSET: u32 = 0x000F_3000;
/// Identity record sector size
pub const FLASH_PAGE_SIZE: u32 = 4096;
