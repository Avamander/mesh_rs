//! Fixed-capacity five-minute EWMA heavy-hitter table for flood fairness (`fint`, `fadv`, `bulk`)

use crate::{CLASS_COUNT, QosClass};

/// Tracked flow slots claimed inline (no heap allocation)
pub const HEAVY_SLOTS: usize = 8;

/// Decay step interval in milliseconds: 8 steps = 300 s (5 min) half-life with 917/1000 per step
const DECAY_STEP_MS: u64 = 37_500;
/// Per-step decay factor in per-mille (`0.917^8 ≈ 0.50`)
const DECAY_NUM: u64 = 917;
/// Minimum share threshold in per-mille above which a dominant flow is selectively damped under borrowing
const FAIR_SHARE_PERMILLE: u64 = 450;
/// Numerator for flow-count-scaled share threshold `max(FAIR_SHARE_PERMILLE, FAIR_SHARE_SCALE / active_flows)`
const FAIR_SHARE_SCALE: u64 = 1500;

/// One tracked flow entry in the Space-Saving heavy-hitter table
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct HeavySlot {
    pub active: bool,
    pub class: QosClass,
    pub flow_key: u16,
    /// Decayed EWMA airtime in microseconds
    pub ewma_us: u64,
    /// Monotonic timestamp (ms) of the last update to `ewma_us`
    pub last_ms: u64,
    /// Airtime (microseconds) of the last frame observed on this flow, used as its activity floor
    pub last_air_us: u32,
    /// Selective fairness sheds charged to this flow
    pub sheds: u32,
}

impl Default for HeavySlot {
    fn default() -> HeavySlot {
        HeavySlot {
            active: false,
            class: QosClass::FloodInteractive,
            flow_key: 0,
            ewma_us: 0,
            last_ms: 0,
            last_air_us: 0,
            sheds: 0,
        }
    }
}

/// Fixed-size heavy-hitter tracker keyed on `(QosClass, flow_key)`
#[derive(Clone, Debug)]
pub struct HeavyTable {
    slots: [HeavySlot; HEAVY_SLOTS],
    class_ewma_us: [u64; CLASS_COUNT],
    class_last_ms: [u64; CLASS_COUNT],
}

impl Default for HeavyTable {
    fn default() -> HeavyTable {
        HeavyTable {
            slots: [HeavySlot::default(); HEAVY_SLOTS],
            class_ewma_us: [0; CLASS_COUNT],
            class_last_ms: [0; CLASS_COUNT],
        }
    }
}

impl HeavyTable {
    /// Record an arrival and return true when the flow dominates a contested class
    pub fn record_and_check(&mut self, class: QosClass, flow_key: u16, airtime_us: u32, now_ms: u64) -> bool {
        if !class.tracks_heavy_hitter() {
            return false;
        }
        let air = u64::from(airtime_us);
        let ci = class.index();
        advance_decay(&mut self.class_ewma_us[ci], &mut self.class_last_ms[ci], now_ms);
        self.class_ewma_us[ci] = self.class_ewma_us[ci].saturating_add(air);

        let idx = self.find_or_replace(class, flow_key, air, now_ms);
        let slot_ewma = self.slots[idx].ewma_us;
        // Count only flows still above half their own last frame's airtime (one five-minute half-life of a single
        // frame) so a short arriving frame does not re-activate an older long flow.
        let active_in_class = self
            .slots
            .iter()
            .filter(|s| {
                let floor = (u64::from(s.last_air_us) / 2).max(1);
                s.active && s.class == class && decay_5m(s.ewma_us, now_ms.saturating_sub(s.last_ms)) >= floor
            })
            .count();
        if active_in_class < 2 {
            return false;
        }
        // Scale the dominance share with active flow count (75% for 2 flows, 50% for 3, 45% for 4+) so an even
        // two-way conversation is not falsely shed.
        let threshold_pm = FAIR_SHARE_PERMILLE.max(FAIR_SHARE_SCALE / active_in_class as u64);
        let cls_total = self.class_ewma_us[ci].max(1);
        slot_ewma >= air.saturating_mul(3) && slot_ewma.saturating_mul(1000) / cls_total >= threshold_pm
    }

    /// Increment the shed counter of the tracked flow, if present
    pub fn note_shed(&mut self, class: QosClass, flow_key: u16) {
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| s.active && s.class == class && s.flow_key == flow_key)
        {
            slot.sheds = slot.sheds.saturating_add(1);
        }
    }

    /// Clear all tracked flows and class EWMA totals
    pub fn reset(&mut self) {
        *self = HeavyTable::default();
    }

    /// Active flows with their current share in per-mille of their class as of `now_ms`, up to `HEAVY_SLOTS`
    #[must_use]
    pub fn snapshot(&self, now_ms: u64) -> ([Option<(HeavySlot, u16)>; HEAVY_SLOTS], usize) {
        let mut out = [None; HEAVY_SLOTS];
        let mut n = 0;
        for slot in &self.slots {
            if !slot.active {
                continue;
            }
            let ewma = decay_5m(slot.ewma_us, now_ms.saturating_sub(slot.last_ms));
            if ewma == 0 && slot.sheds == 0 {
                continue;
            }
            let ci = slot.class.index();
            let cls_ewma = decay_5m(self.class_ewma_us[ci], now_ms.saturating_sub(self.class_last_ms[ci])).max(1);
            let share_pm = (ewma.saturating_mul(1000) / cls_ewma).min(1000) as u16;
            let mut copy = *slot;
            copy.ewma_us = ewma;
            out[n] = Some((copy, share_pm));
            n += 1;
        }
        // Insertion sort descending by `(sheds, ewma_us)` without pulling in slice::sort
        let mut i = 1;
        while i < n {
            let mut j = i;
            while j > 0 {
                let prev = out[j - 1].unwrap();
                let cur = out[j].unwrap();
                if (cur.0.sheds, cur.0.ewma_us) > (prev.0.sheds, prev.0.ewma_us) {
                    out.swap(j - 1, j);
                    j -= 1;
                } else {
                    break;
                }
            }
            i += 1;
        }
        (out, n)
    }

    fn find_or_replace(&mut self, class: QosClass, flow_key: u16, air: u64, now_ms: u64) -> usize {
        let last_air_us = u32::try_from(air).unwrap_or(u32::MAX);
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.active && slot.class == class && slot.flow_key == flow_key {
                advance_decay(&mut slot.ewma_us, &mut slot.last_ms, now_ms);
                slot.ewma_us = slot.ewma_us.saturating_add(air);
                slot.last_air_us = last_air_us;
                return i;
            }
        }
        if let Some(empty) = self.slots.iter().position(|s| !s.active) {
            self.slots[empty] = HeavySlot {
                active: true,
                class,
                flow_key,
                ewma_us: air,
                last_ms: now_ms,
                last_air_us,
                sheds: 0,
            };
            return empty;
        }
        // Space-Saving replacement of the smallest decayed slot
        let mut victim = 0usize;
        let mut min_ewma = u64::MAX;
        for (i, slot) in self.slots.iter_mut().enumerate() {
            advance_decay(&mut slot.ewma_us, &mut slot.last_ms, now_ms);
            if slot.ewma_us < min_ewma {
                min_ewma = slot.ewma_us;
                victim = i;
            }
        }
        self.slots[victim] = HeavySlot {
            active: true,
            class,
            flow_key,
            ewma_us: air,
            last_ms: now_ms,
            last_air_us,
            sheds: 0,
        };
        victim
    }
}

/// Apply completed [`DECAY_STEP_MS`] steps without discarding sub-step elapsed time
fn advance_decay(val: &mut u64, last_ms: &mut u64, now_ms: u64) {
    if *val == 0 {
        *last_ms = now_ms;
        return;
    }
    let dt = now_ms.saturating_sub(*last_ms);
    let steps = dt / DECAY_STEP_MS;
    if steps > 0 {
        *val = decay_steps(*val, steps);
        *last_ms = if *val == 0 {
            now_ms
        } else {
            (*last_ms).saturating_add(steps.saturating_mul(DECAY_STEP_MS))
        };
    }
}

/// Decay `val` across `dt_ms` with a five-minute half-life using integer arithmetic
#[must_use]
fn decay_5m(val: u64, dt_ms: u64) -> u64 {
    decay_steps(val, dt_ms / DECAY_STEP_MS)
}

#[must_use]
fn decay_steps(mut val: u64, steps: u64) -> u64 {
    if steps >= 32 || val == 0 {
        return 0;
    }
    let mut s = 0;
    while s < steps {
        val = val.saturating_mul(DECAY_NUM) / 1000;
        s += 1;
    }
    val
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slow_drip_spammer_detected_and_decays() {
        let mut tbl = HeavyTable::default();
        // 0d -> 90 arrives every 60 s (~1 pkt/min), well inside the 5-minute EWMA half-life
        let spam = 0x0D90u16;
        let peer = 0x1122u16;
        let air = 450_000u32;
        let mut flagged = false;
        for i in 0..8u64 {
            let t = i * 60_000;
            if tbl.record_and_check(QosClass::FloodInteractive, spam, air, t) {
                flagged = true;
            }
            if i == 1 {
                assert!(!tbl.record_and_check(QosClass::FloodInteractive, peer, air, t + 1000));
            }
        }
        assert!(flagged, "slow-drip spammer at 1 pkt/min must cross threshold");
        // After 25 minutes idle, EWMA decays back below threshold
        assert!(!tbl.record_and_check(QosClass::FloodInteractive, spam, air, 35 * 60_000));
    }

    #[test]
    fn steady_traffic_decays_across_sub_step_arrivals() {
        let mut tbl = HeavyTable::default();
        let air = 400_000u32;
        // Packets every 10 s (< 37.5 s decay step) for 30 minutes: EWMA must converge, not grow linearly
        for i in 0..180u64 {
            let _ = tbl.record_and_check(QosClass::FloodInteractive, 0x0D90, air, i * 10_000);
        }
        let total_sent = 180 * u64::from(air);
        let (snap, count) = tbl.snapshot(180 * 10_000);
        assert_eq!(count, 1);
        let ewma = snap[0].unwrap().0.ewma_us;
        assert!(
            ewma < total_sent / 3,
            "steady 10 s traffic must decay over 30 min (ewma={ewma}, sent={total_sent})"
        );
    }

    #[test]
    fn lone_flow_never_triggers_fairness() {
        let mut tbl = HeavyTable::default();
        let air = 450_000u32;
        for i in 0..10u64 {
            assert!(
                !tbl.record_and_check(QosClass::FloodInteractive, 0x1234, air, i * 1000),
                "sole active flow in a class must not trigger ShedFair"
            );
        }
    }

    #[test]
    fn stale_peer_does_not_defeat_lone_flow_guard() {
        let mut tbl = HeavyTable::default();
        let air = 450_000u32;
        // One peer sends a single flood DM 10 minutes earlier, so its EWMA decays below half a frame
        assert!(!tbl.record_and_check(QosClass::FloodInteractive, 0x1122, air, 0));
        let base = 10 * 60_000;
        for i in 0..4u64 {
            assert!(
                !tbl.record_and_check(QosClass::FloodInteractive, 0x3344, air, base + i * 1_000),
                "stale peer from 10 min ago must not trigger ShedFair on a lone active flow"
            );
        }
        // Even a much shorter arriving frame must not re-activate the stale 450 ms peer
        assert!(
            !tbl.record_and_check(QosClass::FloodInteractive, 0x3344, 80_000, base + 5_000),
            "short arriving frame must not lower the stale peer's own activity floor"
        );
    }

    #[test]
    fn two_way_conversation_not_falsely_shed() {
        let mut tbl = HeavyTable::default();
        let air = 450_000u32;
        // Two active flows alternating evenly (~50/50 split) must not trip the 2-flow (75%) threshold
        for i in 0..6u64 {
            assert!(!tbl.record_and_check(QosClass::FloodInteractive, 0xAAAA, air, i * 2_000));
            assert!(!tbl.record_and_check(QosClass::FloodInteractive, 0xBBBB, air, i * 2_000 + 1_000));
        }
        // A dominant flow taking >= 75% against one active peer must still trigger
        let mut tbl2 = HeavyTable::default();
        assert!(!tbl2.record_and_check(QosClass::FloodInteractive, 0x1111, air, 0));
        let mut flagged = false;
        for i in 1..=5u64 {
            if tbl2.record_and_check(QosClass::FloodInteractive, 0x2222, air, i * 1_000) {
                flagged = true;
            }
        }
        assert!(
            flagged,
            "dominant 5:1 flow against an active peer must trigger fairness"
        );
    }

    #[test]
    fn non_tracked_classes_never_trigger() {
        let mut tbl = HeavyTable::default();
        for i in 0..10u64 {
            assert!(!tbl.record_and_check(QosClass::DirectData, 0x0D90, 500_000, i * 1000));
            assert!(!tbl.record_and_check(QosClass::FloodGroup, 0x1100, 700_000, i * 1000));
        }
    }
}
