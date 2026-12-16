//! Build-time node configuration for the Elecrow ThinkNode M7 (ESP32-S3 + LR1110)

use firmware_common::{parse_build_epoch, BoardConfig};
use mesh_core::proto::meshcore::advert::Role;

/// Wall-clock origin fixed at build time, where a malformed `BUILD_UNIX_EPOCH` fails compilation
pub const BUILD_EPOCH: u32 = parse_build_epoch(env!("BUILD_UNIX_EPOCH"));

/// Wi-Fi credentials compiled into the `net-check` diagnostic from the build environment.
///
/// The main firmware reads stored credentials from flash or the console.
/// Because `net-check` does not mount flash storage, it takes credentials for a single network at
/// build time:
/// `WIFI_SSID=... WIFI_PASSWORD=... cargo build --bin net-check --no-default-features --features wifi`.
#[cfg(feature = "wifi")]
pub const WIFI: (&str, &str) = (
    match option_env!("WIFI_SSID") {
        Some(s) => s,
        None => "",
    },
    match option_env!("WIFI_PASSWORD") {
        Some(s) => s,
        None => "",
    },
);

#[must_use]
pub fn config() -> BoardConfig {
    BoardConfig {
        build_epoch: BUILD_EPOCH,
        // The LR1110's programmed TCXO start, half the SX126x default, giving about 5 ms more
        // sleep per sniff cycle.
        sniff_wake_us: crate::radio::TCXO_WAKE_US,
        ..BoardConfig::eu_narrow("mesh-rs-m7", Role::Repeater)
    }
}
