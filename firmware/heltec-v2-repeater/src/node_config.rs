//! Build-time node configuration for the Heltec V2 board (MeshCore EU/UK Narrow profile)

use firmware_common::{BoardConfig, parse_build_epoch};
use mesh_core::proto::meshcore::advert::Role;

/// Wall-clock origin fixed at build time, where a malformed `BUILD_UNIX_EPOCH` fails compilation
const BUILD_EPOCH: u32 = parse_build_epoch(env!("BUILD_UNIX_EPOCH"));

/// The repeater's config.
/// The passwords are unset, so remote logins are rejected until an operator
/// sets one with the `login` console line.
#[must_use]
pub fn config() -> BoardConfig {
    BoardConfig {
        // SX1276 PA_BOOST transmit power
        tx_power_dbm: 17,
        // Build timestamp for advert uptime calculation
        build_epoch: BUILD_EPOCH,
        // No TCXO (crystal), so this margin covers the MCU's timer and interrupt latency per CAD
        sniff_wake_us: 1_000,
        ..BoardConfig::eu_narrow("mesh-rs", Role::Repeater)
    }
}
