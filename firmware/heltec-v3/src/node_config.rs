//! Build-time node configuration for the Heltec WiFi LoRa 32 V3

use firmware_common::{parse_build_epoch, BoardConfig};
use mesh_core::proto::meshcore::advert::Role;

/// Wall-clock origin fixed at build time, where a malformed `BUILD_UNIX_EPOCH` fails compilation
const BUILD_EPOCH: u32 = parse_build_epoch(env!("BUILD_UNIX_EPOCH"));

/// The repeater image's config.
/// The passwords are unset, so no remote login succeeds until an
/// operator sets one with the `login` console line.
#[must_use]
pub fn config() -> BoardConfig {
    BoardConfig {
        build_epoch: BUILD_EPOCH,
        ..BoardConfig::eu_narrow("mesh-rs", Role::Repeater)
    }
}

/// The room image's config: a login server clients post to.
/// The admin password unlocks status and ACL, and the guest password is the posting password.
/// `allow_read_only` is off, so a blank password does not log in.
#[cfg(feature = "room")]
#[must_use]
pub fn room_config() -> BoardConfig {
    BoardConfig {
        // Default admin password, replaced by the console `set` command
        admin_password: Some("password"),
        guest_password: Some("hello"),
        build_epoch: BUILD_EPOCH,
        ..BoardConfig::eu_narrow("mesh-rs", Role::Room)
    }
}
