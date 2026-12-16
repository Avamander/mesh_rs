//! Carrier used by a companion node, which depends on its repeat mode.
//!
//! The stored radio settings contain the carrier of the preset.
//! While the node repeats, the radio is tuned to the repeat carrier for that preset.

#[cfg(feature = "client-repeat")]
pub use enabled::{adopt, on_air_hz, restore, state};

/// Carrier in Hz to tune for a preset on `preset_hz`
#[cfg(not(feature = "client-repeat"))]
#[must_use]
pub const fn on_air_hz(preset_hz: u32) -> u32 {
    preset_hz
}

#[cfg(feature = "client-repeat")]
mod enabled {
    use core::cell::Cell;

    use embassy_sync::blocking_mutex::Mutex;
    use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
    use mesh_core::RadioConfig;
    use mesh_core::proto::meshcore::NodeSetting;
    use mesh_core::proto::meshcore::advert::Role;
    use mesh_core::proto::meshcore::client_repeat::carrier_khz;

    use crate::{BoardConfig, RadioControl};

    #[derive(Clone, Copy)]
    struct Mode {
        on: bool,
        /// Carrier of the preset
        freq_khz: u32,
        bandwidth_khz: u32,
        spreading_factor: u8,
        coding_rate: u8,
    }

    /// Repeat mode and preset of this companion, or `None` on every other role
    static MODE: Mutex<CriticalSectionRawMutex, Cell<Option<Mode>>> = Mutex::new(Cell::new(None));

    /// Load the stored mode at boot and set the carrier the radio task starts on
    pub fn restore(cfg: &mut BoardConfig, preset: &RadioConfig, settings: &[NodeSetting]) {
        if cfg.role != Role::Chat {
            return;
        }
        let on = settings.iter().rev().find_map(|setting| match setting {
            NodeSetting::Repeat(on) => Some(*on),
            _ => None,
        });
        let mode = Mode {
            on: on.unwrap_or(false) && carrier_khz(cfg.freq_hz / 1000).is_some(),
            freq_khz: cfg.freq_hz / 1000,
            bandwidth_khz: preset.bw_hz / 1000,
            spreading_factor: preset.sf,
            coding_rate: preset.cr_denom,
        };
        MODE.lock(|cell| cell.set(Some(mode)));
        cfg.freq_hz = on_air_hz(cfg.freq_hz);
    }

    /// Record a changed setting and return the retune that a change of the repeat mode requires
    pub fn adopt(setting: &NodeSetting) -> Option<RadioControl> {
        let mut mode = MODE.lock(Cell::get)?;
        let retune = match setting {
            NodeSetting::RadioParams {
                freq_khz,
                spreading_factor,
                bandwidth_khz,
                coding_rate,
            } => {
                mode.freq_khz = *freq_khz;
                mode.bandwidth_khz = *bandwidth_khz;
                mode.spreading_factor = *spreading_factor;
                mode.coding_rate = *coding_rate;
                false
            }
            // The engine rejects the mode in a band without a repeat carrier
            NodeSetting::Repeat(true) if carrier_khz(mode.freq_khz).is_none() => return None,
            NodeSetting::Repeat(on) => core::mem::replace(&mut mode.on, *on) != *on,
            _ => return None,
        };
        MODE.lock(|cell| cell.set(Some(mode)));
        retune.then(|| RadioControl::SetParams {
            freq_hz: on_air_hz(mode.freq_khz.saturating_mul(1000)),
            bandwidth_khz: mode.bandwidth_khz,
            spreading_factor: mode.spreading_factor,
            coding_rate: mode.coding_rate,
            confirm: false,
        })
    }

    /// Whether this companion repeats and the carrier of its preset in kHz, or `None` on every other role
    #[must_use]
    pub fn state() -> Option<(bool, u32)> {
        let mode = MODE.lock(Cell::get)?;
        Some((mode.on && carrier_khz(mode.freq_khz).is_some(), mode.freq_khz))
    }

    /// Carrier in Hz to tune for a preset on `preset_hz`, which is the repeat carrier while the node repeats
    #[must_use]
    pub fn on_air_hz(preset_hz: u32) -> u32 {
        match MODE.lock(Cell::get) {
            Some(Mode { on: true, .. }) => carrier_khz(preset_hz / 1000).map_or(preset_hz, |khz| khz * 1000),
            _ => preset_hz,
        }
    }
}
