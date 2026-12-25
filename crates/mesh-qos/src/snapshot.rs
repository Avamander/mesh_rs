//! Compact `Copy` telemetry snapshot for MQTT observer status reports and lock-free readback

use crate::{CLASS_COUNT, PROFILE_VERSION, QosFlags, QosMode};

/// Per-class counters carried in a [`QosSnapshot`]
#[derive(Copy, Clone, Default, Eq, PartialEq, Debug)]
pub struct ClassSnapshot {
    pub admitted: u32,
    pub borrowed_ms: u32,
    pub shed_ceil: u32,
    pub shed_cong: u32,
    pub shed_fair: u32,
    pub shed_chutil: u32,
    pub expired: u32,
    pub admitted_air_ms: u32,
    pub shed_air_ms: u32,
}

impl ClassSnapshot {
    /// Total packets shed across all admission reasons
    #[must_use]
    pub const fn shed_total(self) -> u32 {
        self.shed_ceil
            .saturating_add(self.shed_cong)
            .saturating_add(self.shed_fair)
            .saturating_add(self.shed_chutil)
    }
}

/// Complete point-in-time QoS telemetry snapshot published for lock-free readers
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct QosSnapshot {
    pub mode: QosMode,
    pub flags: QosFlags,
    pub profile_version: u16,
    pub budget_ms_per_min: u32,
    /// Recent ambient channel utilization (`RX + TX`) in per-mille (`0..=1000`)
    pub chutil_permille: u16,
    pub classes: [ClassSnapshot; CLASS_COUNT],
}

impl Default for QosSnapshot {
    fn default() -> QosSnapshot {
        QosSnapshot {
            mode: QosMode::default(),
            flags: QosFlags::default(),
            profile_version: PROFILE_VERSION,
            budget_ms_per_min: 6000,
            chutil_permille: 0,
            classes: [ClassSnapshot::default(); CLASS_COUNT],
        }
    }
}

impl QosSnapshot {
    /// Total admitted relays across all classes
    #[must_use]
    pub fn total_admitted(&self) -> u32 {
        self.classes.iter().fold(0u32, |acc, c| acc.saturating_add(c.admitted))
    }

    /// Total shed relays across all classes
    #[must_use]
    pub fn total_shed(&self) -> u32 {
        self.classes
            .iter()
            .fold(0u32, |acc, c| acc.saturating_add(c.shed_total()))
    }

    /// Total stale-TTL expired relays across all classes
    #[must_use]
    pub fn total_expired(&self) -> u32 {
        self.classes.iter().fold(0u32, |acc, c| acc.saturating_add(c.expired))
    }
}
