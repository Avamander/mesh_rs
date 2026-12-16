//! Build-time node configuration for the LilyGo T-Lora Dual: two `BoardConfig`s, one per transport,
//! sharing every node-wide field (name, role, passwords, path hash, advert cadence) and differing
//! only in the band's own carrier, power, duty budget and listen-before-talk gate.

use firmware_common::{parse_build_epoch, BoardConfig};
use mesh_core::proto::meshcore::advert::Role;
use mesh_core::proto::meshcore::LbtMode;
use mesh_core::RadioConfig;

/// Wall-clock origin fixed at build time, where a malformed `BUILD_UNIX_EPOCH` fails compilation
const BUILD_EPOCH: u32 = parse_build_epoch(env!("BUILD_UNIX_EPOCH"));

/// Radio 0: EU/UK Narrow sub-GHz, the node's radio of record.
/// The engine reports its carrier, power
/// and LBT settings, and a persisted `RadioParams` overlay or live `SET_RADIO_PARAMS` applies to
/// them.
#[must_use]
pub fn sub_ghz_config() -> BoardConfig {
    BoardConfig {
        build_epoch: BUILD_EPOCH,
        sniff_wake_us: crate::radio::TCXO_WAKE_US,
        ..BoardConfig::eu_narrow("mesh-rs-lora-dual", Role::Repeater)
    }
}

/// Radio 1: the fixed 2.4 GHz preset, set at build time and not retunable from the app.
/// It has a
/// 50% duty budget (both bands' traffic passes through this leg) and the RSSI listen-before-talk
/// gate, since no tuned CAD table exists for the 2.4 GHz widths.
#[must_use]
pub fn band24_config(sub_ghz: &BoardConfig) -> BoardConfig {
    BoardConfig {
        freq_hz: crate::radio::BAND24_FREQ_HZ,
        tx_power_dbm: crate::radio::BAND24_TX_POWER_DBM,
        max_airtime_per_minute_ms: 30_000,
        lbt_mode: LbtMode::Rssi,
        ..*sub_ghz
    }
}

/// The 2.4 GHz preset: SF10, BW 203.125 kHz, CR 4/8, 16-symbol preamble, at 2482.5 MHz.
/// A 100-byte
/// frame takes about as long there as on the sub-GHz SF8/62.5 kHz preset, so neither band is the
/// bottleneck.
#[must_use]
pub fn band24_preset() -> RadioConfig {
    RadioConfig::from_khz(10, 203, 8, 16)
}
