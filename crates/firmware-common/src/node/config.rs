//! Per-board node configuration passed into the shared engine/radio loops

use alloc::vec::Vec;

pub use crate::records::DEVELOPMENT_PSK;

/// The engine channel list of an image without a store.
/// The default slots are contiguous from 0, so the list is index-aligned with them.
#[must_use]
pub fn default_group_channels() -> Vec<GroupChannel> {
    crate::records::default_channel_records()
        .iter()
        .filter_map(crate::records::ChannelRecord::group)
        .collect()
}

/// Path-hash width a node originates packets with.
/// The header encodes `hash_size - 1` in two bits (`0b11` reserved), so only 1..=3 bytes are representable, and the
/// enum makes anything else a compile error.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PathHashSize {
    One = 1,
    Two = 2,
    Three = 3,
}

impl PathHashSize {
    #[must_use]
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

use mesh_core::proto::meshcore::advert::Role;

use mesh_core::RadioConfig;
use mesh_core::proto::meshcore::{GroupChannel, LBT_RSSI_MAX_DBM, LBT_RSSI_MIN_DBM, LbtMode, NodeSetting};

/// Parses the build-time `BUILD_UNIX_EPOCH` env var into the wall-clock origin
/// `BoardConfig::build_epoch` takes.
/// Every board evaluates it in a `const` at its site, so a malformed value is a compile error, not a runtime
/// fallback.
#[must_use]
pub const fn parse_build_epoch(s: &str) -> u32 {
    parse_u32_env(s)
}

/// A build script's decimal env var as a `u32`, at compile time, for the numbers a board must agree
/// with its build on (wall-clock origin, flash bounds).
/// A malformed value is a compile error, and the failing `const` is the site the const panic cannot name.
#[must_use]
pub const fn parse_u32_env(s: &str) -> u32 {
    let bytes = s.as_bytes();
    assert!(!bytes.is_empty(), "build script env var is empty");
    let mut value: u32 = 0;
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        assert!(byte.is_ascii_digit(), "build script env var is not a decimal integer");
        value = match value.checked_mul(10) {
            Some(v) => match v.checked_add((byte - b'0') as u32) {
                Some(v) => v,
                None => panic!("build script env var overflows u32"),
            },
            None => panic!("build script env var overflows u32"),
        };
        i += 1;
    }
    value
}

/// Static board settings.
/// The RF modulation preset (SF/BW/CR) is a separate `mesh_core::RadioConfig` kept in sync with the engine's airtime
/// model.
/// `Copy`, for passing to `'static` tasks by value.
///
/// A two-radio board builds one per radio: the node-wide settings are identical, the second just
/// overriding the band's carrier, power, duty budget, RX window and LBT gate.
#[derive(Copy, Clone)]
pub struct BoardConfig {
    pub node_name: &'static str,
    /// The role this node advertises and behaves as.
    /// A `Repeater` re-floods, while a `Chat` (companion) node originates its own traffic and forwards nothing.
    pub role: Role,
    /// Admin password for the login server, where `None` disables admin logins
    pub admin_password: Option<&'static str>,
    /// Guest password, where `None` disables guest logins
    pub guest_password: Option<&'static str>,
    pub path_hash_size: PathHashSize,
    pub freq_hz: u32,
    pub tx_power_dbm: i32,
    pub rx_window_symbols: u16,
    pub max_airtime_per_minute_ms: u32,
    /// Scales the random wait before a flood is sent or relayed, against its airtime
    pub tx_delay_factor: f32,
    /// Scales the random wait before a DIRECT relay: uniform over five times the frame's airtime
    /// times this factor.
    pub direct_tx_delay_factor: f32,
    /// Wall-clock origin: Unix seconds captured at build time.
    /// The engine's wall clock is this plus uptime, so originated advert timestamps increase monotonically within a
    /// boot.
    pub build_epoch: u32,
    pub boot_advert_secs: u64,
    /// The selected Listen-Before-Talk (LBT) mode
    pub lbt_mode: LbtMode,
    /// The energy threshold (in dBm) for RSSI-based LBT, default -90
    pub lbt_rssi_threshold: i16,
    /// The CAD detPeak offset the operator held before the last reboot, `None` while it learns
    pub cad_pin: Option<u8>,
    /// The radio's per-cycle wake time the sniff plan budgets: the TCXO start where the chip
    /// manages one (the same value programs the chip's allowance, so the two cannot drift), else
    /// the MCU's wake latency. A shorter value gives more sleep time.
    pub sniff_wake_us: u32,
}

impl BoardConfig {
    /// MeshCore EU/UK Narrow profile default (869.618 MHz, 2-byte path hash, no logins).
    /// Boards supply `node_name`/`role` and override specific settings.
    #[must_use]
    pub fn eu_narrow(node_name: &'static str, role: Role) -> BoardConfig {
        BoardConfig {
            node_name,
            role,
            // No remote admin/guest surface unless a board opts in
            admin_password: None,
            guest_password: None,
            path_hash_size: PathHashSize::Two,
            // MeshCore EU/UK Narrow carrier
            freq_hz: 869_618_000,
            // The SX1262 high-power PA's ceiling, overridden by a board without one
            tx_power_dbm: 22,
            rx_window_symbols: 248,
            // 6000 ms = the 10% duty cycle the EU/UK Narrow band allows
            max_airtime_per_minute_ms: 6000,
            tx_delay_factor: 1.0,
            // The MeshCore repeater default
            direct_tx_delay_factor: 0.3,
            // A placeholder every caller overrides with its own `parse_build_epoch`-derived const
            build_epoch: 1_715_731_200,
            // Two minutes, so a node in a boot loop or about to restore a backup never adverts
            boot_advert_secs: 120,
            #[cfg(feature = "hardware-cad")]
            lbt_mode: LbtMode::Cad,
            #[cfg(not(feature = "hardware-cad"))]
            lbt_mode: LbtMode::Rssi,
            lbt_rssi_threshold: -90,
            cad_pin: None,
            // The SX126x modules' classic TCXO allowance, overridden by a board that needs less
            sniff_wake_us: 10_000,
        }
    }

    /// Overlay persisted radio settings (LBT, carrier freq, TX power) onto `BoardConfig`, so the
    /// radio boots stored rather than default. Modulation SF/BW/CR is handled elsewhere.
    pub fn overlay_settings(&mut self, settings: &[NodeSetting]) {
        for setting in settings {
            match setting {
                NodeSetting::Lbt { mode, rssi_threshold } => {
                    self.lbt_mode = *mode;
                    // The same range the engine's `apply_setting` validates.
                    // Clamping instead of rejecting lets an out-of-range stored value still start the radio safely.
                    self.lbt_rssi_threshold = (*rssi_threshold).clamp(LBT_RSSI_MIN_DBM, LBT_RSSI_MAX_DBM);
                }
                NodeSetting::CadPin(offset) => self.cad_pin = *offset,
                NodeSetting::RadioParams { freq_khz, .. } => {
                    self.freq_hz = freq_khz.saturating_mul(1000);
                }
                NodeSetting::TxPower(dbm) => {
                    self.tx_power_dbm = i32::from(*dbm);
                }
                // Seeds the companion's DEVICE_INFO mode, and an out-of-range mode the engine also
                // rejects keeps the board default.
                NodeSetting::PathHashMode(mode) => {
                    self.path_hash_size = match mode {
                        0 => PathHashSize::One,
                        1 => PathHashSize::Two,
                        2 => PathHashSize::Three,
                        _ => self.path_hash_size,
                    };
                }
                _ => {}
            }
        }
    }
}

/// Overlay persisted modulation preset (SF/BW/CR) onto a base `RadioConfig`, so the engine airtime
/// model and radio task agree on restored settings.
#[must_use]
pub fn radio_preset_with_persisted_params(mut preset: RadioConfig, settings: &[NodeSetting]) -> RadioConfig {
    for setting in settings {
        if let NodeSetting::RadioParams {
            spreading_factor,
            bandwidth_khz,
            coding_rate,
            ..
        } = setting
        {
            preset.sf = *spreading_factor;
            preset.bw_hz = RadioConfig::bw_hz_from_khz(*bandwidth_khz);
            preset.cr_denom = *coding_rate;
        }
    }
    preset
}

// Compiles only if the const fn evaluates at compile time, the way every board site uses it
const _: u32 = parse_build_epoch("1715731200");

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::string::String;

    /// A build stamp that is not a plain decimal seconds count stops the build
    #[test]
    fn invalid_build_epoch() {
        for (input, reason) in [
            ("", "is empty"),
            ("2024-01-01", "not a decimal integer"),
            ("99999999999", "overflows u32"),
        ] {
            let panicked =
                std::panic::catch_unwind(|| parse_build_epoch(input)).expect_err("the stamp must be rejected");
            let message = panicked
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| panicked.downcast_ref::<String>().map(String::as_str))
                .unwrap_or_default();
            assert!(message.contains(reason), "{input:?} panicked with {message:?}");
        }
    }

    #[test]
    fn overlay_applied_fields() {
        let mut cfg = BoardConfig::eu_narrow("n", Role::Chat);
        let base_rx_symbols = cfg.rx_window_symbols;
        cfg.overlay_settings(&[
            NodeSetting::Lbt {
                mode: LbtMode::Rssi,
                rssi_threshold: -85,
            },
            NodeSetting::RadioParams {
                freq_khz: 915_000,
                spreading_factor: 10,
                bandwidth_khz: 250,
                coding_rate: 5,
            },
            NodeSetting::TxPower(14),
            // An unrelated setting is ignored, not a panic
            NodeSetting::MultiAcks(1),
        ]);
        assert_eq!(cfg.lbt_mode, LbtMode::Rssi);
        assert_eq!(cfg.lbt_rssi_threshold, -85);
        assert_eq!(cfg.freq_hz, 915_000_000);
        assert_eq!(cfg.tx_power_dbm, 14);
        // A field no overlaid setting touches is left at the board default
        assert_eq!(cfg.rx_window_symbols, base_rx_symbols);
    }

    #[test]
    fn lbt_threshold_clamped() {
        let mut cfg = BoardConfig::eu_narrow("n", Role::Chat);
        cfg.overlay_settings(&[NodeSetting::Lbt {
            mode: LbtMode::Rssi,
            rssi_threshold: 50, // out of range, as from a foreign or corrupt record
        }]);
        assert_eq!(cfg.lbt_rssi_threshold, -40, "clamped to the validated ceiling");

        cfg.overlay_settings(&[NodeSetting::Lbt {
            mode: LbtMode::Rssi,
            rssi_threshold: -200,
        }]);
        assert_eq!(cfg.lbt_rssi_threshold, -110, "clamped to the validated floor");
    }

    #[test]
    fn persisted_modulation() {
        let base = RadioConfig::default();
        let preset = radio_preset_with_persisted_params(
            base,
            &[
                NodeSetting::RadioParams {
                    freq_khz: 915_000,
                    spreading_factor: 10,
                    bandwidth_khz: 250,
                    coding_rate: 5,
                },
                // Not a modulation setting, ignored here (carrier and power are in BoardConfig)
                NodeSetting::TxPower(14),
            ],
        );
        assert_eq!(preset.sf, 10);
        assert_eq!(preset.bw_hz, RadioConfig::bw_hz_from_khz(250));
        assert_eq!(preset.cr_denom, 5);
        // A preset field absent from RadioParams keeps the base value
        assert_eq!(preset.preamble, base.preamble);
    }
}
