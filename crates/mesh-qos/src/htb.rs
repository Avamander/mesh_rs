//! Signed airtime hierarchical token bucket (HTB) with CBQ strict priority borrowing, ambient
//! channel-utilization throttling, hop-aware local discount, and five-minute heavy-hitter fairness.

use alloc::vec::Vec;

use crate::defaults::{DEFAULT_CLASSES, PROFILE_VERSION};
use crate::heavy::{HEAVY_SLOTS, HeavySlot, HeavyTable};
use crate::snapshot::{ClassSnapshot, QosSnapshot};
use crate::{CLASS_COUNT, ClassConfig, ClassOverride, QosClass, QosFlags, QosMode, QosRadioConfig};

/// Minimum ceiling bucket depth in microseconds so a single EU Narrow frame fits without debt
const MIN_CEIL_BURST_US: i64 = 1_500_000;
/// Maximum refill step clamped on monotonic clock jumps (one duty-cycle minute)
const MAX_REFILL_DT_MS: u64 = 60_000;
/// Window (ms) during which a higher-priority congestion shed blocks lower-priority borrowing
const CBQ_PRESSURE_MS: u64 = 2_000;
/// Per-priority surplus pool reserve thresholds in per-mille (`0..=1000`) of `pool_cap_us`
const POOL_RESERVE_PERMILLE: [u16; CLASS_COUNT] = [0, 50, 100, 150, 250, 350];

/// Admission decision returned by [`QosEngine::admit`]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Decision {
    /// QoS off or admission flag disabled, so the packet relays without QoS accounting
    Bypass,
    /// Admitted from the class's guaranteed committed token bucket
    AdmitCommitted,
    /// Admitted by borrowing surplus airtime from the shared pool
    AdmitBorrowed,
    /// Shed because the class reached its hard maximum ceiling
    ShedCeiling,
    /// Shed because committed tokens ran out and borrowing was blocked by higher priority or pool reserve
    ShedCongested,
    /// Shed selectively in the borrowing zone because the flow dominated the class's five-minute EWMA
    ShedFair,
    /// Shed in the borrowing zone because ambient channel utilization exceeded the storm threshold
    ShedChUtil,
}

impl Decision {
    /// True when the relay is admitted (always true in [`QosMode::Monitor`] outside this predicate)
    #[must_use]
    pub const fn admitted(self) -> bool {
        matches!(
            self,
            Decision::Bypass | Decision::AdmitCommitted | Decision::AdmitBorrowed
        )
    }

    /// True when admission actually debited tokens from the class buckets (excludes [`Decision::Bypass`])
    #[must_use]
    pub const fn debited(self) -> bool {
        matches!(self, Decision::AdmitCommitted | Decision::AdmitBorrowed)
    }

    /// True when the relay was admitted via surplus borrowing (triggers pacing stretch when pacing is enabled)
    #[must_use]
    pub const fn borrowed(self) -> bool {
        matches!(self, Decision::AdmitBorrowed)
    }
}

/// Cumulative RAM-only counters for one QoS class
#[derive(Copy, Clone, Default, Eq, PartialEq, Debug)]
pub struct ClassStats {
    pub admitted_committed: u32,
    pub admitted_borrowed: u32,
    pub shed_ceil: u32,
    pub shed_cong: u32,
    pub shed_fair: u32,
    pub shed_chutil: u32,
    pub expired: u32,
    pub admitted_air_us: u64,
    pub borrowed_air_us: u64,
    pub shed_air_us: u64,
}

impl ClassStats {
    /// Total admitted relays (committed plus borrowed)
    #[must_use]
    pub const fn admitted_total(&self) -> u32 {
        self.admitted_committed.saturating_add(self.admitted_borrowed)
    }

    /// Total shed relays across all reasons
    #[must_use]
    pub const fn shed_total(&self) -> u32 {
        self.shed_ceil
            .saturating_add(self.shed_cong)
            .saturating_add(self.shed_fair)
            .saturating_add(self.shed_chutil)
    }

    fn snapshot(&self) -> ClassSnapshot {
        ClassSnapshot {
            admitted: self.admitted_total(),
            borrowed_ms: u32::try_from(self.borrowed_air_us / 1000).unwrap_or(u32::MAX),
            shed_ceil: self.shed_ceil,
            shed_cong: self.shed_cong,
            shed_fair: self.shed_fair,
            shed_chutil: self.shed_chutil,
            expired: self.expired,
            admitted_air_ms: u32::try_from(self.admitted_air_us / 1000).unwrap_or(u32::MAX),
            shed_air_ms: u32::try_from(self.shed_air_us / 1000).unwrap_or(u32::MAX),
        }
    }
}

/// Signed per-class bucket state
#[derive(Copy, Clone, Debug)]
struct Bucket {
    min_tokens_us: i64,
    max_tokens_us: i64,
    last_cong_ms: u64,
    has_cong: bool,
}

/// Repeater airtime QoS state machine
#[derive(Clone, Debug)]
pub struct QosEngine {
    mode: QosMode,
    flags: QosFlags,
    /// Total node transmit duty-cycle budget in microseconds per minute
    budget_us_per_min: u64,
    configs: [ClassConfig; CLASS_COUNT],
    /// Bitmask (`1 << idx`) of classes overridden from [`DEFAULT_CLASSES`]
    customized_mask: u8,
    buckets: [Bucket; CLASS_COUNT],
    /// Shared surplus airtime pool fed by unreserved share and idle-class overflow
    pool_us: i64,
    last_ms: Option<u64>,
    last_chutil_permille: u16,
    stats: [ClassStats; CLASS_COUNT],
    heavy: HeavyTable,
}

impl QosEngine {
    /// Construct a QoS engine initialized with the baked-in defaults for `budget_ms_per_min`
    #[must_use]
    pub fn new(budget_ms_per_min: u32) -> QosEngine {
        let budget_us_per_min = u64::from(budget_ms_per_min.max(1)) * 1000;
        let mut engine = QosEngine {
            mode: QosMode::default(),
            flags: QosFlags::default(),
            budget_us_per_min,
            configs: DEFAULT_CLASSES,
            customized_mask: 0,
            buckets: [Bucket {
                min_tokens_us: 0,
                max_tokens_us: 0,
                last_cong_ms: 0,
                has_cong: false,
            }; CLASS_COUNT],
            pool_us: budget_us_per_min as i64,
            last_ms: None,
            last_chutil_permille: 0,
            stats: [ClassStats::default(); CLASS_COUNT],
            heavy: HeavyTable::default(),
        };
        engine.refill_full();
        engine
    }

    #[must_use]
    pub const fn mode(&self) -> QosMode {
        self.mode
    }

    pub fn set_mode(&mut self, mode: QosMode) {
        self.mode = mode;
    }

    #[must_use]
    pub const fn flags(&self) -> QosFlags {
        self.flags
    }

    pub fn set_flags(&mut self, flags: QosFlags) {
        self.flags = QosFlags(flags.0 & QosFlags::ALL);
    }

    pub fn set_flag(&mut self, bit: u8, on: bool) {
        self.flags.set(bit, on);
    }

    /// Update the node's total transmit duty-cycle budget in milliseconds per minute
    pub fn set_budget_ms_per_min(&mut self, budget_ms_per_min: u32) {
        self.budget_us_per_min = u64::from(budget_ms_per_min.max(1)) * 1000;
        let cap = self.pool_cap_us();
        if self.pool_us > cap {
            self.pool_us = cap;
        }
    }

    #[must_use]
    pub const fn budget_ms_per_min(&self) -> u32 {
        (self.budget_us_per_min / 1000) as u32
    }

    #[must_use]
    pub const fn class_config(&self, class: QosClass) -> ClassConfig {
        self.configs[class.index()]
    }

    #[must_use]
    pub const fn is_customized(&self, class: QosClass) -> bool {
        (self.customized_mask & (1u8 << class.index())) != 0
    }

    #[must_use]
    pub const fn stats(&self, class: QosClass) -> &ClassStats {
        &self.stats[class.index()]
    }

    /// Compact radio-task view of the current QoS configuration
    #[must_use]
    pub fn radio_config(&self) -> QosRadioConfig {
        let mut min_permille = [0u16; CLASS_COUNT];
        let mut stale_ttl_ms = [0u16; CLASS_COUNT];
        let mut i = 0;
        while i < CLASS_COUNT {
            min_permille[i] = self.configs[i].min_permille;
            stale_ttl_ms[i] = self.configs[i].stale_ttl_ms;
            i += 1;
        }
        QosRadioConfig {
            mode: self.mode,
            flags: self.flags,
            min_permille,
            stale_ttl_ms,
        }
    }

    /// Persistable list of classes manually overridden from [`DEFAULT_CLASSES`]
    #[must_use]
    pub fn overrides(&self) -> Vec<ClassOverride> {
        let mut out = Vec::new();
        for class in QosClass::ALL {
            if self.is_customized(class) {
                let c = self.configs[class.index()];
                out.push(ClassOverride {
                    class_idx: class as u8,
                    min_permille: c.min_permille,
                    max_permille: c.max_permille,
                    burst_ms: c.burst_ms,
                });
            }
        }
        out
    }

    /// Apply a manual quota override for one class after validating bounds and the 100% committed sum
    pub fn set_class_override(
        &mut self,
        class: QosClass,
        min_permille: u16,
        max_permille: u16,
        burst_ms: Option<u16>,
    ) -> Result<(), &'static str> {
        if min_permille > max_permille {
            return Err("min exceeds max");
        }
        if max_permille > 1000 {
            return Err("max exceeds 100%");
        }
        let burst = burst_ms.unwrap_or(self.configs[class.index()].burst_ms);
        if !(200..=10_000).contains(&burst) {
            return Err("burst must be 200..10000 ms");
        }
        let mut sum: u32 = 0;
        for c in QosClass::ALL {
            sum += u32::from(if c == class {
                min_permille
            } else {
                self.configs[c.index()].min_permille
            });
        }
        if sum > 1000 {
            return Err("sum of min quotas exceeds 100%");
        }
        let idx = class.index();
        self.configs[idx].min_permille = min_permille;
        self.configs[idx].max_permille = max_permille;
        self.configs[idx].burst_ms = burst;
        let def = DEFAULT_CLASSES[idx];
        if self.configs[idx].min_permille == def.min_permille
            && self.configs[idx].max_permille == def.max_permille
            && self.configs[idx].burst_ms == def.burst_ms
        {
            self.customized_mask &= !(1u8 << idx);
        } else {
            self.customized_mask |= 1u8 << idx;
        }
        let b_us = Self::burst_us(self.configs[idx]);
        let cb_us = Self::ceil_burst_us(self.configs[idx]);
        self.buckets[idx].min_tokens_us = self.buckets[idx].min_tokens_us.min(b_us);
        self.buckets[idx].max_tokens_us = self.buckets[idx].max_tokens_us.min(cb_us);
        Ok(())
    }

    /// Restore a batch of persisted overrides atomically so valid rebalanced sets survive regardless of order
    pub fn restore_overrides(&mut self, overrides: &[ClassOverride]) {
        let mut candidate = DEFAULT_CLASSES;
        let mut mask = 0u8;
        for ov in overrides {
            let Some(class) = QosClass::from_index(ov.class_idx) else {
                continue;
            };
            if ov.min_permille > ov.max_permille
                || ov.max_permille > 1000
                || !(200..=10_000).contains(&ov.burst_ms)
            {
                continue;
            }
            let idx = class.index();
            candidate[idx].min_permille = ov.min_permille;
            candidate[idx].max_permille = ov.max_permille;
            candidate[idx].burst_ms = ov.burst_ms;
            let def = DEFAULT_CLASSES[idx];
            if candidate[idx].min_permille == def.min_permille
                && candidate[idx].max_permille == def.max_permille
                && candidate[idx].burst_ms == def.burst_ms
            {
                mask &= !(1u8 << idx);
            } else {
                mask |= 1u8 << idx;
            }
        }
        let sum: u32 = candidate.iter().map(|c| u32::from(c.min_permille)).sum();
        if sum <= 1000 {
            self.configs = candidate;
            self.customized_mask = mask;
            self.refill_full();
        } else {
            self.clear_overrides();
        }
    }

    /// Reset every class back to [`DEFAULT_CLASSES`]
    pub fn clear_overrides(&mut self) {
        self.configs = DEFAULT_CLASSES;
        self.customized_mask = 0;
        self.refill_full();
    }

    /// Zero all cumulative counters and heavy-hitter history while keeping quotas and bucket fill
    pub fn reset_stats(&mut self) {
        self.stats = [ClassStats::default(); CLASS_COUNT];
        self.heavy.reset();
    }

    /// Evaluate admission for one relay candidate.
    ///
    /// Returns `(decision, should_relay)`.
    /// In [`QosMode::Monitor`], `decision` records the shadow outcome and updates stats while `should_relay` remains
    /// `true`.
    #[allow(clippy::too_many_arguments)]
    pub fn admit(
        &mut self,
        class: QosClass,
        flow_key: Option<u16>,
        hops: u8,
        airtime_us: u32,
        chutil_permille: u16,
        queued_mask: u8,
        now_ms: u64,
    ) -> (Decision, bool) {
        self.last_chutil_permille = chutil_permille.min(1000);
        if self.mode == QosMode::Off || !self.flags.contains(QosFlags::ADMISSION) {
            return (Decision::Bypass, true);
        }
        self.refill(now_ms);
        let ci = class.index();
        let air = i64::from(airtime_us);
        let cfg = self.configs[ci];
        let b_us = Self::burst_us(cfg);
        let cb_us = Self::ceil_burst_us(cfg);

        // Update heavy-hitter EWMA on arrival for visibility even if committed quota admits it
        let is_hh = if self.flags.contains(QosFlags::FAIRNESS)
            && let Some(fk) = flow_key
        {
            self.heavy.record_and_check(class, fk, airtime_us, now_ms)
        } else {
            false
        };

        // Signed ceiling check with full-bucket liveness guard for oversized slow-SF frames
        if self.buckets[ci].max_tokens_us < air && self.buckets[ci].max_tokens_us < cb_us {
            self.stats[ci].shed_ceil = self.stats[ci].shed_ceil.saturating_add(1);
            self.stats[ci].shed_air_us = self.stats[ci].shed_air_us.saturating_add(u64::from(airtime_us));
            return (Decision::ShedCeiling, self.mode == QosMode::Monitor);
        }

        // Committed check (allows negative debt when full bucket admits a single oversized frame)
        if self.buckets[ci].min_tokens_us >= air || (self.buckets[ci].min_tokens_us == b_us && air > b_us) {
            self.buckets[ci].min_tokens_us -= air;
            self.buckets[ci].max_tokens_us -= air;
            self.stats[ci].admitted_committed = self.stats[ci].admitted_committed.saturating_add(1);
            self.stats[ci].admitted_air_us = self.stats[ci].admitted_air_us.saturating_add(u64::from(airtime_us));
            return (Decision::AdmitCommitted, true);
        }

        // Borrowing zone: selective heavy-hitter shed first
        if is_hh {
            self.stats[ci].shed_fair = self.stats[ci].shed_fair.saturating_add(1);
            self.stats[ci].shed_air_us = self.stats[ci].shed_air_us.saturating_add(u64::from(airtime_us));
            if let Some(fk) = flow_key {
                self.heavy.note_shed(class, fk);
            }
            return (Decision::ShedFair, self.mode == QosMode::Monitor);
        }

        // CBQ unsatisfied higher-priority class gate: block borrowing only when a higher class is over-limit
        let my_prio = cfg.prio;
        for other in QosClass::ALL {
            let oi = other.index();
            if self.configs[oi].prio < my_prio {
                let recent_cong =
                    self.buckets[oi].has_cong && now_ms.saturating_sub(self.buckets[oi].last_cong_ms) < CBQ_PRESSURE_MS;
                let queued = (queued_mask & (1u8 << oi)) != 0;
                if self.buckets[oi].min_tokens_us < 0
                    || recent_cong
                    || (queued && self.buckets[oi].min_tokens_us <= 0)
                {
                    self.buckets[ci].last_cong_ms = now_ms;
                    self.buckets[ci].has_cong = true;
                    self.stats[ci].shed_cong = self.stats[ci].shed_cong.saturating_add(1);
                    self.stats[ci].shed_air_us = self.stats[ci].shed_air_us.saturating_add(u64::from(airtime_us));
                    return (Decision::ShedCongested, self.mode == QosMode::Monitor);
                }
            }
        }

        // Ambient ChUtil storm throttle for low-priority flood borrowing
        let mut reserve_pm = POOL_RESERVE_PERMILLE[usize::from(my_prio).min(CLASS_COUNT - 1)];
        if chutil_permille >= 300 {
            if (class == QosClass::Bulk && chutil_permille >= 300)
                || (class == QosClass::FloodAdvert && chutil_permille >= 350)
            {
                self.stats[ci].shed_chutil = self.stats[ci].shed_chutil.saturating_add(1);
                self.stats[ci].shed_air_us = self.stats[ci].shed_air_us.saturating_add(u64::from(airtime_us));
                return (Decision::ShedChUtil, self.mode == QosMode::Monitor);
            }
            if class == QosClass::FloodGroup && chutil_permille >= 400 {
                reserve_pm = (reserve_pm.saturating_mul(2)).min(800);
            }
        }

        // Hop-aware local protection: 0-hop client floods halve their pool reserve
        if hops == 0 {
            reserve_pm /= 2;
        }

        let deficit = air - self.buckets[ci].min_tokens_us.max(0);
        let reserve = (self.pool_cap_us() * i64::from(reserve_pm)) / 1000;
        if self.pool_us >= deficit + reserve {
            self.buckets[ci].min_tokens_us = self.buckets[ci].min_tokens_us.min(0);
            self.pool_us -= deficit;
            self.buckets[ci].max_tokens_us -= air;
            self.stats[ci].admitted_borrowed = self.stats[ci].admitted_borrowed.saturating_add(1);
            self.stats[ci].admitted_air_us = self.stats[ci].admitted_air_us.saturating_add(u64::from(airtime_us));
            self.stats[ci].borrowed_air_us =
                self.stats[ci].borrowed_air_us.saturating_add(u64::try_from(deficit).unwrap_or(0));
            return (Decision::AdmitBorrowed, true);
        }

        self.buckets[ci].last_cong_ms = now_ms;
        self.buckets[ci].has_cong = true;
        self.stats[ci].shed_cong = self.stats[ci].shed_cong.saturating_add(1);
        self.stats[ci].shed_air_us = self.stats[ci].shed_air_us.saturating_add(u64::from(airtime_us));
        (Decision::ShedCongested, self.mode == QosMode::Monitor)
    }

    /// Debit a completed local transmission from the shared surplus pool without ever blocking local frames
    pub fn note_local_tx(&mut self, airtime_us: u32, now_ms: u64) {
        if self.mode == QosMode::Off {
            return;
        }
        self.refill(now_ms);
        self.pool_us = (self.pool_us - i64::from(airtime_us)).max(0);
    }

    /// Refund previously debited tokens when a queued relay fails radio key-up or is dropped after admission
    pub fn refund(&mut self, class: QosClass, airtime_us: u32) {
        if self.mode == QosMode::Off || airtime_us == 0 {
            return;
        }
        let ci = class.index();
        let air = i64::from(airtime_us);
        let b_us = Self::burst_us(self.configs[ci]);
        let cb_us = Self::ceil_burst_us(self.configs[ci]);
        self.buckets[ci].min_tokens_us = (self.buckets[ci].min_tokens_us + air).min(b_us);
        self.buckets[ci].max_tokens_us = (self.buckets[ci].max_tokens_us + air).min(cb_us);
    }

    /// Record stale-TTL or drop-head queue expirations and refund their unused airtime tokens
    pub fn note_expired(&mut self, class: QosClass, airtime_us: u32) {
        self.note_expired_batch(class, 1, airtime_us);
    }

    /// Record `count` queue expirations for `class` and refund `airtime_us` of unused tokens
    pub fn note_expired_batch(&mut self, class: QosClass, count: u32, airtime_us: u32) {
        if self.mode == QosMode::Off {
            return;
        }
        if count > 0 {
            let ci = class.index();
            self.stats[ci].expired = self.stats[ci].expired.saturating_add(count);
        }
        if airtime_us > 0 {
            self.refund(class, airtime_us);
        }
    }

    /// Build a compact lock-free telemetry snapshot for MQTT observer status reports
    #[must_use]
    pub fn snapshot(&self) -> QosSnapshot {
        let mut classes = [ClassSnapshot::default(); CLASS_COUNT];
        for c in QosClass::ALL {
            classes[c.index()] = self.stats[c.index()].snapshot();
        }
        QosSnapshot {
            mode: self.mode,
            flags: self.flags,
            profile_version: PROFILE_VERSION,
            budget_ms_per_min: self.budget_ms_per_min(),
            chutil_permille: self.last_chutil_permille,
            classes,
        }
    }

    /// Top tracked heavy-hitter flows sorted by `(sheds, ewma_us)` as of `now_ms`
    #[must_use]
    pub fn heavy_snapshot(&self, now_ms: u64) -> ([Option<(HeavySlot, u16)>; HEAVY_SLOTS], usize) {
        self.heavy.snapshot(now_ms)
    }

    fn refill_full(&mut self) {
        for c in QosClass::ALL {
            let i = c.index();
            self.buckets[i] = Bucket {
                min_tokens_us: Self::burst_us(self.configs[i]),
                max_tokens_us: Self::ceil_burst_us(self.configs[i]),
                last_cong_ms: 0,
                has_cong: false,
            };
        }
        self.pool_us = self.pool_cap_us();
    }

    fn refill(&mut self, now_ms: u64) {
        let Some(prev) = self.last_ms else {
            self.last_ms = Some(now_ms);
            return;
        };
        let dt_ms = now_ms.saturating_sub(prev).min(MAX_REFILL_DT_MS);
        self.last_ms = Some(now_ms);
        if dt_ms == 0 {
            return;
        }
        let delta_budget = ((self.budget_us_per_min * dt_ms) / 60_000) as i64;
        let mut min_sum: u32 = 0;
        for cfg in &self.configs {
            min_sum += u32::from(cfg.min_permille);
        }
        let unreserved = i64::from(1000u32.saturating_sub(min_sum));
        let mut spill = (delta_budget * unreserved) / 1000;

        for i in 0..CLASS_COUNT {
            let cfg = self.configs[i];
            let b_us = Self::burst_us(cfg);
            let cb_us = Self::ceil_burst_us(cfg);
            let add_min = (delta_budget * i64::from(cfg.min_permille)) / 1000;
            let new_min = self.buckets[i].min_tokens_us + add_min;
            if new_min > b_us {
                spill += new_min - b_us;
                self.buckets[i].min_tokens_us = b_us;
            } else {
                self.buckets[i].min_tokens_us = new_min;
            }
            let add_max = (delta_budget * i64::from(cfg.max_permille)) / 1000;
            self.buckets[i].max_tokens_us = (self.buckets[i].max_tokens_us + add_max).min(cb_us);
        }
        self.pool_us = (self.pool_us + spill).min(self.pool_cap_us());
    }

    const fn burst_us(cfg: ClassConfig) -> i64 {
        (cfg.burst_ms as i64) * 1000
    }

    const fn ceil_burst_us(cfg: ClassConfig) -> i64 {
        let b = (cfg.burst_ms as i64) * 1500;
        if b > MIN_CEIL_BURST_US { b } else { MIN_CEIL_BURST_US }
    }

    const fn pool_cap_us(&self) -> i64 {
        self.budget_us_per_min as i64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Resident RAM tripwires protecting tight nRF52840 / Wio heap budgets
    #[test]
    fn size_tripwires() {
        assert!(
            core::mem::size_of::<QosEngine>() <= 1024,
            "QosEngine grew to {} bytes",
            core::mem::size_of::<QosEngine>()
        );
        assert!(
            core::mem::size_of::<QosSnapshot>() <= 256,
            "QosSnapshot grew to {} bytes",
            core::mem::size_of::<QosSnapshot>()
        );
    }

    #[test]
    fn hard_ceiling_caps_adverts_even_when_channel_idle() {
        let mut eng = QosEngine::new(6000);
        let mut shed_ceil = 0;
        // Inject 6 back-to-back 1200 ms adverts within 2 seconds (7200 ms > 26% ceiling)
        for i in 0..6u64 {
            let (dec, relay) = eng.admit(QosClass::FloodAdvert, Some(i as u16 + 1), 1, 1_200_000, 50, 0, i * 200);
            if dec == Decision::ShedCeiling {
                assert!(!relay);
                shed_ceil += 1;
            }
        }
        assert!(shed_ceil >= 3, "advert storm must hit hard ceiling (got {shed_ceil})");
        // Direct control ACK remains immediately admissible from its own committed quota
        let (dec, relay) = eng.admit(QosClass::DirectControl, None, 0, 280_000, 50, 0, 1200);
        assert_eq!(dec, Decision::AdmitCommitted);
        assert!(relay);
    }

    #[test]
    fn cbq_gate_blocks_low_priority_borrow_only_when_higher_class_over_limit() {
        let mut eng = QosEngine::new(6000);
        // Drain fadv committed bucket first (1500 ms burst)
        let _ = eng.admit(QosClass::FloodAdvert, Some(1), 2, 1_500_000, 50, 0, 0);
        // A single queued DirectControl ACK within committed quota does NOT block fadv borrowing
        let queued_dctrl = 1u8 << QosClass::DirectControl.index();
        let (dec_ok, relay_ok) = eng.admit(QosClass::FloodAdvert, Some(2), 2, 300_000, 50, queued_dctrl, 100);
        assert_eq!(dec_ok, Decision::AdmitBorrowed);
        assert!(relay_ok);
        // Once FloodInteractive (prio 2 < fadv prio 4) drains its committed bucket into borrowing AND is queued,
        // fadv borrowing is gated.
        let _ = eng.admit(QosClass::FloodInteractive, Some(3), 1, 1_600_000, 50, 0, 100);
        let _ = eng.admit(QosClass::FloodInteractive, Some(4), 1, 400_000, 50, 0, 100);
        let queued_fint = 1u8 << QosClass::FloodInteractive.index();
        let (dec, relay) = eng.admit(QosClass::FloodAdvert, Some(2), 2, 300_000, 50, queued_fint, 100);
        assert_eq!(dec, Decision::ShedCongested);
        assert!(!relay);
    }

    #[test]
    fn restore_overrides_accepts_rebalanced_quotas_in_any_order() {
        let mut eng = QosEngine::new(6000);
        // Lower fadv and bulk to 0% first, then raise fint to 60%
        eng.set_class_override(QosClass::FloodAdvert, 0, 260, None).unwrap();
        eng.set_class_override(QosClass::Bulk, 0, 130, None).unwrap();
        eng.set_class_override(QosClass::FloodInteractive, 600, 700, None).unwrap();
        let saved = eng.overrides();
        assert_eq!(saved.len(), 3);
        // On reboot, overrides are ordered by class_idx (fint before fadv and bulk), and all three must restore
        let mut rebooted = QosEngine::new(6000);
        rebooted.restore_overrides(&saved);
        assert_eq!(rebooted.class_config(QosClass::FloodInteractive).min_permille, 600);
        assert_eq!(rebooted.class_config(QosClass::FloodAdvert).min_permille, 0);
        assert_eq!(rebooted.class_config(QosClass::Bulk).min_permille, 0);
    }

    #[test]
    fn chutil_storm_blocks_fadv_borrowing_and_monitor_never_drops() {
        let mut eng = QosEngine::new(6000);
        eng.set_mode(QosMode::Monitor);
        // Drain fadv committed tokens
        let _ = eng.admit(QosClass::FloodAdvert, Some(1), 2, 1_500_000, 100, 0, 0);
        // Ambient ChUtil = 40% (400 permille) triggers ShedChUtil in Monitor while still relaying
        let (dec, relay) = eng.admit(QosClass::FloodAdvert, Some(2), 2, 700_000, 400, 0, 100);
        assert_eq!(dec, Decision::ShedChUtil);
        assert!(relay, "Monitor mode never drops relays");
        assert_eq!(eng.stats(QosClass::FloodAdvert).shed_chutil, 1);
    }

    #[test]
    fn signed_debt_liveness_guard_for_slow_preset() {
        // 1% duty cycle = 600 ms/min, oversized 2500 ms SF12 frame still passes when bucket full
        let mut eng = QosEngine::new(600);
        let (dec1, relay1) = eng.admit(QosClass::FloodInteractive, None, 1, 2_500_000, 0, 0, 0);
        assert_eq!(dec1, Decision::AdmitCommitted);
        assert!(relay1);
        // Immediate second oversized frame is shed until negative ceiling debt refills
        let (dec2, relay2) = eng.admit(QosClass::FloodInteractive, None, 1, 2_500_000, 0, 0, 1000);
        assert_eq!(dec2, Decision::ShedCeiling);
        assert!(!relay2);
    }

    #[test]
    fn heavy_hitter_sheds_spammer_while_peer_borrows() {
        let mut eng = QosEngine::new(6000);
        let spam = Some(0x0D90u16);
        let peer = Some(0x1122u16);
        // Establish peer as a second active flow in fint, then flood spammer packets into borrowing zone
        let _ = eng.admit(QosClass::FloodInteractive, peer, 1, 450_000, 100, 0, 0);
        let mut fair_sheds = 0;
        for i in 1..9u64 {
            let (dec, _) = eng.admit(QosClass::FloodInteractive, spam, 2, 450_000, 100, 0, i * 200);
            if dec == Decision::ShedFair {
                fair_sheds += 1;
            }
        }
        assert!(fair_sheds >= 1, "spammer must be selectively damped in borrowing zone");
        // Well-behaved peer in the same class still borrows cleanly
        let (dec_peer, relay_peer) = eng.admit(QosClass::FloodInteractive, peer, 1, 450_000, 100, 0, 1800);
        assert_eq!(dec_peer, Decision::AdmitBorrowed);
        assert!(relay_peer);
    }

    #[test]
    fn lone_flow_borrows_without_false_fair_shed() {
        let mut eng = QosEngine::new(6000);
        let user = Some(0x2233u16);
        // Four quick flood DMs exceed the 1600 ms committed burst, so the 4th borrows cleanly
        let mut borrowed = 0;
        for i in 0..4u64 {
            let (dec, relay) = eng.admit(QosClass::FloodInteractive, user, 0, 450_000, 50, 0, i * 200);
            assert!(relay, "lone user DM #{i} must not be shed");
            assert_ne!(dec, Decision::ShedFair);
            if dec == Decision::AdmitBorrowed {
                borrowed += 1;
            }
        }
        assert!(borrowed >= 1, "4th DM must borrow from the shared pool");
    }
}
