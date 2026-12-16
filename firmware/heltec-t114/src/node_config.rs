//! Build-time node configuration for the Heltec Mesh Node T114

use firmware_common::{BoardConfig, parse_build_epoch};
use mesh_core::proto::meshcore::advert::Role;
use nrf52_common::internal_store::Layout;

/// Wall-clock origin at build time, where a malformed `BUILD_UNIX_EPOCH` is a compile error
const BUILD_EPOCH: u32 = parse_build_epoch(env!("BUILD_UNIX_EPOCH"));

/// The sensor image's config.
/// The passwords are unset, so remote logins are rejected until an operator sets one with the `login` console line.
#[must_use]
pub fn sensor_config() -> BoardConfig {
    BoardConfig {
        // Build timestamp for advert uptime calculation
        build_epoch: BUILD_EPOCH,
        ..BoardConfig::eu_narrow("mesh-rs-heltec-t114", Role::Sensor)
    }
}

/// The store in internal flash below the identity page, because the board's QSPI footprint is empty as sold
pub const LAYOUT: Layout = nrf52_common::internal_store::FLEET_INTERNAL_256K;

/// End of the app slot in `memory.x`, emitted by `build.rs`
const APP_FLASH_END: u32 = firmware_common::parse_u32_env(env!("APP_FLASH_END"));

const _: () = LAYOUT.check(APP_FLASH_END);
