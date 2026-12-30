//! Per-radio transmission scheduling.
//!
//! Scheduling combines a rolling duty-cycle budget with randomized contention-window delays to
//! produce a transmit plan and priority-banded outbound queue.
//! This `no_std` module uses
//! [`crate::lora_airtime_us`] for both duty-cycle accounting and ACK-timeout estimation, keeping
//! their airtime assumptions consistent.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

#[cfg(feature = "repeater")]
use mesh_qos::{BAND_COUNT, QosClass, QosRadioConfig, TxBand};

use crate::airtime::{AirtimeWindow, MAX_DELAY_MS};
#[cfg(feature = "voice-call")]
use crate::airtime::{HourlyAirtime, HourlyLimit};
#[cfg(feature = "repeater")]
use crate::types::OutQos;
use crate::types::{TxPacing, TxPriority};

/// Contention-window base: a flood waits ~`airtime * 0.52` before the random multiplier scales it
const CW_BASE_PERCENT: u64 = 52;

/// Fixed hold before an originated DIRECT frame keys up
pub const DIRECT_ORIGIN_HOLD_MS: u64 = 500;

/// Share of the rolling duty-cycle budget available to floods when adaptive pacing is active (`80%`).
/// The top `20%` is reserved for `Local`, `DirectControl`, and `DirectData` frames.
#[cfg(feature = "repeater")]
const FLOOD_BUDGET_PERMILLE: u64 = 800;

#[cfg(feature = "repeater")]
const fn is_priority_band(band: TxBand) -> bool {
    matches!(band, TxBand::Local | TxBand::DirectControl | TxBand::DirectData)
}

/// Rolling duty-cycle budget: transmit airtime within the last minute may not exceed
/// `max_airtime_per_minute`.
/// A thin admission gate over [`AirtimeWindow`], which owns the accounting.
pub struct DutyCycleBudget {
    max_airtime_us: u64,
    window: AirtimeWindow,
    /// Airtime of mesh and voice over the last hour
    #[cfg(feature = "voice-call")]
    hour: HourlyAirtime,
    /// Hourly limit for the most recent call's band, or `None` before the first call
    #[cfg(feature = "voice-call")]
    hourly_limit: Option<HourlyLimit>,
}

impl DutyCycleBudget {
    /// `max_airtime_per_minute_ms` is the allowance per 60 s window (3600 ms is a 6% duty cycle)
    #[must_use]
    pub fn new(max_airtime_per_minute_ms: u32) -> DutyCycleBudget {
        DutyCycleBudget {
            max_airtime_us: u64::from(max_airtime_per_minute_ms) * 1000,
            window: AirtimeWindow::default(),
            #[cfg(feature = "voice-call")]
            hour: HourlyAirtime::default(),
            #[cfg(feature = "voice-call")]
            hourly_limit: None,
        }
    }

    /// Set the band's hourly limit at the start of a call.
    /// The limit also bounds mesh traffic while the last hour contains voice airtime.
    #[cfg(feature = "voice-call")]
    pub fn set_hourly_limit(&mut self, limit: HourlyLimit) {
        self.hourly_limit = Some(limit);
    }

    /// Airtime (ms) available to voice at `now_ms`, or `None` before [`set_hourly_limit`](Self::set_hourly_limit)
    #[cfg(feature = "voice-call")]
    pub fn voice_left_ms(&mut self, now_ms: u64) -> Option<u32> {
        let limit = self.hourly_limit?;
        Some(self.hour.voice_left_ms(limit, now_ms))
    }

    /// Airtime (ms) left of the hourly limit at `now_ms`, `None` before [`set_hourly_limit`](Self::set_hourly_limit).
    /// Includes `mesh_reserve_ms`, which non-audio voice packets may use.
    #[cfg(feature = "voice-call")]
    pub fn hour_left_ms(&mut self, now_ms: u64) -> Option<u32> {
        let limit = self.hourly_limit?;
        Some(self.hour.left_ms(limit.total_ms, now_ms))
    }

    /// Record a voice transmit of `airtime_us` at `now_ms` without counting it toward the per-minute mesh limit
    #[cfg(feature = "voice-call")]
    pub fn record_voice(&mut self, airtime_us: u32, now_ms: u64) {
        self.hour.record_voice(airtime_us, now_ms);
    }

    /// Earliest instant at or after `now_ms` when the hourly limit admits a mesh transmit of `airtime_us`
    #[cfg(feature = "voice-call")]
    fn hour_available_ms(&mut self, airtime_us: u32, now_ms: u64) -> u64 {
        match self.hourly_limit {
            Some(limit) => self.hour.mesh_available_at(airtime_us, limit.total_ms, now_ms),
            None => now_ms,
        }
    }

    #[cfg(not(feature = "voice-call"))]
    fn hour_available_ms(&mut self, _airtime_us: u32, now_ms: u64) -> u64 {
        now_ms
    }

    /// Airtime (µs) used within the window as of `now_ms`
    pub fn used_us(&mut self, now_ms: u64) -> u64 {
        self.window.used_within(now_ms)
    }

    /// Whether transmitting `airtime_us` now fits the budget
    pub fn can_send(&mut self, airtime_us: u32, now_ms: u64) -> bool {
        self.used_us(now_ms) + u64::from(airtime_us) <= self.max_airtime_us
            && self.hour_available_ms(airtime_us, now_ms) <= now_ms
    }

    /// Whether transmitting `airtime_us` for `band` fits the budget at `now_ms`.
    /// When `pacing_active` is true, floods are capped at `80%` of the budget to reserve `20%`
    /// for `Local`/`Direct`, and `Local`/`Direct` allow one oversized frame when the window is empty.
    #[cfg(feature = "repeater")]
    pub fn can_send_band(&mut self, band: TxBand, airtime_us: u32, now_ms: u64, pacing_active: bool) -> bool {
        if self.hour_available_ms(airtime_us, now_ms) > now_ms {
            return false;
        }
        let used = self.used_us(now_ms);
        let air = u64::from(airtime_us);
        if !pacing_active {
            return used.saturating_add(air) <= self.max_airtime_us;
        }
        if is_priority_band(band) {
            used.saturating_add(air) <= self.max_airtime_us || (used == 0 && air > self.max_airtime_us)
        } else {
            let flood_cap = (self.max_airtime_us * FLOOD_BUDGET_PERMILLE) / 1_000;
            used.saturating_add(air) <= flood_cap
        }
    }

    /// Earliest instant at or after `now_ms` when `band` can send `airtime_us`, or `None` for an oversized flood
    #[cfg(feature = "repeater")]
    pub fn next_available_ms(
        &mut self,
        band: TxBand,
        airtime_us: u32,
        now_ms: u64,
        pacing_active: bool,
    ) -> Option<u64> {
        if self.can_send_band(band, airtime_us, now_ms, pacing_active) {
            return Some(now_ms);
        }
        let air = u64::from(airtime_us);
        let in_minute = if !pacing_active {
            self.window.next_available_ms(airtime_us, self.max_airtime_us, now_ms)
        } else if is_priority_band(band) {
            if air > self.max_airtime_us {
                Some(self.window.next_empty_ms(now_ms))
            } else {
                self.window.next_available_ms(airtime_us, self.max_airtime_us, now_ms)
            }
        } else {
            let flood_cap = (self.max_airtime_us * FLOOD_BUDGET_PERMILLE) / 1_000;
            self.window.next_available_ms(airtime_us, flood_cap, now_ms)
        };
        in_minute.map(|at| at.max(self.hour_available_ms(airtime_us, now_ms)))
    }

    /// Record a transmit of `airtime_us` at `now_ms`
    pub fn record(&mut self, airtime_us: u32, now_ms: u64) {
        self.window.record(airtime_us, now_ms);
        #[cfg(feature = "voice-call")]
        self.hour.record_mesh(airtime_us, now_ms);
    }
}

/// Flood contention-window delay (ms): the [`CW_BASE_PERCENT`] base scaled by a random multiplier
/// in `[0, 5)` and `tx_delay_factor`, capped at [`MAX_DELAY_MS`] to spread rebroadcasts.
/// Single precision throughout, as upstream, so a Cortex-M4F keeps the arithmetic on its FPU.
#[must_use]
pub fn flood_delay_ms(airtime_us: u32, tx_delay_factor: f32, rand_0_to_5: f32) -> u64 {
    let base_ms = (u64::from(airtime_us) * CW_BASE_PERCENT / 100) as f32 / 1000.0;
    let ms = base_ms * rand_0_to_5.clamp(0.0, 5.0) * tx_delay_factor.max(0.0);
    (ms as u64).min(MAX_DELAY_MS)
}

/// Direct retransmit delay (ms): uniform over `[0, 5t]`, where `t` is the frame's airtime in whole
/// ms scaled by `direct_tx_delay_factor`, capped at [`MAX_DELAY_MS`].
#[must_use]
pub fn direct_delay_ms(airtime_us: u32, direct_tx_delay_factor: f32, rng: &mut Rng) -> u64 {
    let t = ((airtime_us / 1000) as f32 * direct_tx_delay_factor.max(0.0)) as u32;
    u64::from(rng.next_below(t.saturating_mul(5).saturating_add(1))).min(MAX_DELAY_MS)
}

/// Floor and span of the random hold applied before a channel-busy frame is retried
const CAD_RETRY_JITTER_MIN_MS: u32 = 120;
const CAD_RETRY_JITTER_SPAN_MS: u32 = 241;

/// Random hold (ms) before a busy-channel frame is retried, in `[120, 360]`, so nodes that deferred
/// on the same window don't retry in lock-step.
/// Upstream draws the span in three steps (`nextInt(1, 4) * 120`), whereas this implementation draws continuously:
/// three slots would re-group into three colliding sets.
#[must_use]
pub fn cad_retry_jitter_ms(rng: &mut Rng) -> u64 {
    u64::from(CAD_RETRY_JITTER_MIN_MS + rng.next_below(CAD_RETRY_JITTER_SPAN_MS))
}

/// SNR demodulation thresholds (dB) for spreading factors SF7..SF12, below which a packet is
/// unrecoverable. Each higher SF trades data rate for ~2.5 dB more sensitivity.
const SNR_THRESHOLD: [f32; 6] = [-7.5, -10.0, -12.5, -15.0, -17.5, -20.0];

/// Packet reception score in `[0, 1]`: how well this node received a frame, from its SNR (relative
/// to the SF's demod threshold) and length (longer frames likelier collided).
/// `0` below the threshold or for an unsupported SF.
/// Higher scores indicate a better-positioned relay.
#[must_use]
pub fn packet_score(snr_db: f32, packet_len: usize, sf: u8) -> f32 {
    if !(7..=12).contains(&sf) {
        return 0.0;
    }
    let threshold = SNR_THRESHOLD[usize::from(sf - 7)];
    if snr_db < threshold {
        return 0.0;
    }
    let success_rate = (snr_db - threshold) / 10.0;
    let collision_penalty = 1.0 - (packet_len as f32 / 256.0);
    (success_rate * collision_penalty).clamp(0.0, 1.0)
}

/// A higher reception score shortens the contention wait, floored at 0.2x.
/// `1.0 -> 0.2`, `0.0 -> 1.0`.
#[must_use]
pub fn score_delay_multiplier(score: f32) -> f32 {
    (1.0 - score).max(0.2)
}

/// Bias a base flood delay (ms) by an optional reception score so a well-received packet
/// rebroadcasts sooner.
/// Only base delays of at least 50 ms are adjusted, `None` leaves the delay unchanged, and the result is capped at
/// [`MAX_DELAY_MS`].
/// Shortens for the strongest receiver, whereas Meshtastic lets weak-signal nodes transmit first.
#[must_use]
pub fn scored_delay_ms(base_ms: u64, score: Option<f32>) -> u64 {
    match score {
        Some(score) if base_ms >= 50 => ((base_ms as f32 * score_delay_multiplier(score)) as u64).min(MAX_DELAY_MS),
        _ => base_ms,
    }
}

/// Non-cryptographic xorshift PRNG for contention-window jitter, seeded from runtime entropy
#[derive(Debug)]
pub struct Rng(u64);

impl Rng {
    #[must_use]
    pub fn new(seed: u64) -> Rng {
        Rng(seed | 1) // avoid the all-zero state
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    /// The next 32 bits of the stream, the high half of the state
    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    /// Uniform float in `[0, 5)`
    pub fn next_0_to_5(&mut self) -> f32 {
        // 24-bit mantissa -> [0,1), then scale
        ((self.next_u64() >> 40) as f32 / (1u32 << 24) as f32) * 5.0
    }

    /// Uniform integer in `[0, bound)`, or 0 when `bound` is 0
    pub fn next_below(&mut self, bound: u32) -> u32 {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() % u64::from(bound)) as u32
    }
}

/// Scheduling decision for an outbound frame, computed before transmission
#[derive(Debug, PartialEq, Eq)]
pub enum TxPlan {
    /// The rolling airtime budget can't admit the frame at the gate time, so the caller retries
    Defer,
    /// Admissible: wait `delay_ms` (0 = none) for the contention window, then key up
    Send { delay_ms: u64 },
}

/// Decide whether and when to transmit a frame of `airtime_us` at `now_ms`, given the duty-cycle
/// `budget` and jitter `rng` (`is_flood` from the header's route bits).
/// The gate runs first: the budget only frees with time, so a frame rejected now is rejected after any wait,
/// letting the caller defer without a delay.
/// If admitted, `pacing` picks the wait: a flood or a relay draws its route's random delay,
/// an originated direct takes [`DIRECT_ORIGIN_HOLD_MS`], a hold is exact.
#[expect(clippy::too_many_arguments, reason = "one flat scheduling decision")]
pub fn plan_transmit(
    budget: &mut DutyCycleBudget,
    rng: &mut Rng,
    is_flood: bool,
    pacing: TxPacing,
    airtime_us: u32,
    now_ms: u64,
    tx_delay_factor: f32,
    direct_tx_delay_factor: f32,
    flood_score: Option<f32>,
) -> TxPlan {
    if !budget.can_send(airtime_us, now_ms) {
        return TxPlan::Defer;
    }
    let after_ms = match pacing {
        TxPacing::Hold { ms } => {
            return TxPlan::Send {
                delay_ms: u64::from(ms),
            };
        }
        TxPacing::Origin if !is_flood => {
            return TxPlan::Send {
                delay_ms: DIRECT_ORIGIN_HOLD_MS,
            };
        }
        TxPacing::Origin => 0,
        TxPacing::Relay { after_ms } => u64::from(after_ms),
    };
    let draw_ms = if is_flood {
        // `flood_score` is `None` unless scoring is on and we cached this packet's reception score
        // at RX.
        scored_delay_ms(
            flood_delay_ms(airtime_us, tx_delay_factor, rng.next_0_to_5()),
            flood_score,
        )
    } else {
        direct_delay_ms(airtime_us, direct_tx_delay_factor, rng)
    };
    TxPlan::Send {
        delay_ms: draw_ms + after_ms,
    }
}

/// Frames one priority band holds while awaiting airtime.
/// A full band drops the newest, so a budget
/// drought cannot grow memory without bound or transmit minutes-stale ACKs/adverts once it refills.
pub use crate::budget::TX_BAND_CAP;

/// Queued frames awaiting airtime, banded by [`TxPriority`]: ACKs before data, data before adverts,
/// FIFO within a band, so a later-arriving ACK overtakes an advert already waiting for a slot.
#[derive(Default)]
pub struct TxQueue {
    bands: [VecDeque<(TxPacing, Vec<u8>)>; 3],
}

impl TxQueue {
    /// Queue a frame in its priority band. `false` means the band was full and the frame dropped
    #[must_use]
    pub fn push(&mut self, prio: TxPriority, pacing: TxPacing, frame: Vec<u8>) -> bool {
        let band = &mut self.bands[prio as usize];
        if band.len() >= TX_BAND_CAP {
            return false;
        }
        band.push_back((pacing, frame));
        true
    }

    pub fn pop(&mut self) -> Option<(TxPacing, Vec<u8>)> {
        self.bands.iter_mut().find_map(VecDeque::pop_front)
    }

    /// True when every band is empty: nothing is waiting for airtime
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bands.iter().all(VecDeque::is_empty)
    }
}

/// One frame queued inside [`QosTxQueue`] with its arrival time, release deadline, and QoS metadata
#[cfg(feature = "repeater")]
#[derive(Clone, Debug)]
pub struct QueuedFrame {
    pub enqueued_ms: u64,
    pub ready_at_ms: u64,
    pub prio: TxPriority,
    pub pacing: TxPacing,
    pub qos: OutQos,
    pub budget_deferred: bool,
    /// Whether the hold of a `TxPacing::Hold` frame starts only when the frame ahead of it completes.
    /// A `bool` fits in the struct padding, whereas `Option<u64>` for `ready_at_ms` would add 8 bytes per frame.
    pub hold_pending: bool,
    pub airtime_us: u32,
    pub frame: Vec<u8>,
}

#[cfg(feature = "repeater")]
impl QueuedFrame {
    /// Release deadline, `None` while the hold has not started
    #[must_use]
    pub fn ready_at(&self) -> Option<u64> {
        (!self.hold_pending).then_some(self.ready_at_ms)
    }

    fn is_ready(&self, now_ms: u64) -> bool {
        self.ready_at().is_some_and(|at| at <= now_ms)
    }
}

/// Expired or oversized flood frame removed from [`QosTxQueue`].
/// `admitted` is true only when QoS admission debited tokens for the frame.
#[cfg(feature = "repeater")]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct ExpiredFrame {
    pub class: QosClass,
    pub airtime_us: u32,
    pub admitted: bool,
    pub tag: crate::TxTag,
}

/// Outcome of pushing a frame into [`QosTxQueue`]
#[cfg(feature = "repeater")]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum QueuePush {
    /// Queued without eviction
    Admitted,
    /// Full flood band evicted its oldest queued frame to admit the newer frame.
    /// `admitted` is true only when QoS debited tokens for the evicted frame, and `tag` correlates that frame.
    EvictedOldest {
        class: QosClass,
        airtime_us: u32,
        admitted: bool,
        tag: crate::TxTag,
    },
    /// Full local or direct band dropped the incoming frame
    DroppedIncoming,
}

/// Base ADRR quantum in microseconds scaled by each flood band's `min_permille`
#[cfg(feature = "repeater")]
const ADRR_QUANTUM_BASE_US: i64 = 4_000_000;
/// Flood band indices inside [`QosTxQueue::bands`] (`fint`, `fgrp`, `fadv`, `bulk`)
#[cfg(feature = "repeater")]
const FLOOD_BANDS: [usize; 4] = [
    TxBand::FloodInteractive.index(),
    TxBand::FloodGroup.index(),
    TxBand::FloodAdvert.index(),
    TxBand::Bulk.index(),
];

/// Class-aware outbound queue with FQ-CoDel bounds, per-entry release timestamps, hop-ordered flood
/// tie-breaking, stale-TTL expiry, chained `TxPacing::Hold` pacing, and ADRR across backlogged flood bands.
#[cfg(feature = "repeater")]
pub struct QosTxQueue {
    bands: [VecDeque<QueuedFrame>; BAND_COUNT],
    /// Deficit counters (microseconds) for the four flood bands (`fint`, `fgrp`, `fadv`, `bulk`)
    flood_deficit_us: [i64; 4],
    /// Next flood band slot inspected by ADRR
    flood_cursor: usize,
    /// Frames deferred because the rolling duty-cycle budget was full
    budget_deferred: u32,
    /// Flood frames dropped because their airtime exceeded the flood budget cap
    oversized_drops: u32,
}

#[cfg(feature = "repeater")]
impl Default for QosTxQueue {
    fn default() -> QosTxQueue {
        QosTxQueue {
            bands: core::array::from_fn(|_| VecDeque::new()),
            flood_deficit_us: [0; 4],
            flood_cursor: 0,
            budget_deferred: 0,
            oversized_drops: 0,
        }
    }
}

#[cfg(feature = "repeater")]
impl QosTxQueue {
    fn slot_index(prio: TxPriority, band: TxBand, scheduler_active: bool) -> usize {
        if scheduler_active { band.index() } else { prio as usize }
    }

    /// Push a frame into its QoS band (or its legacy [`TxPriority`] band when `scheduler_active` is false),
    /// preserving `item.qos` intact for refunds and class accounting.
    /// A `TxPacing::Hold` frame queued behind an earlier entry in the same band waits until that entry completes
    /// before starting its hold timer via [`arm_hold_after_tx`](Self::arm_hold_after_tx).
    pub fn push(&mut self, mut item: QueuedFrame, scheduler_active: bool) -> QueuePush {
        let idx = Self::slot_index(item.prio, item.qos.band, scheduler_active);
        let cap = if scheduler_active {
            item.qos.band.queue_cap()
        } else {
            TX_BAND_CAP
        };
        let drop_head = scheduler_active && item.qos.band.drop_head_on_full();
        let q = &mut self.bands[idx];
        item.hold_pending = !q.is_empty() && matches!(item.pacing, TxPacing::Hold { .. });
        if q.len() >= cap {
            if drop_head {
                let evicted = q.pop_front();
                q.push_back(item);
                arm_front_hold(q, evicted.as_ref().map_or(0, |e| e.enqueued_ms));
                if let Some(old) = evicted
                    && let Some(class) = old.qos.band.class()
                {
                    return QueuePush::EvictedOldest {
                        class,
                        airtime_us: old.airtime_us,
                        admitted: old.qos.admitted,
                        tag: crate::tx_tag(&old.frame),
                    };
                }
                return QueuePush::Admitted;
            }
            return QueuePush::DroppedIncoming;
        }
        q.push_back(item);
        QueuePush::Admitted
    }

    /// Re-insert a deferred frame at the front of its band (for busy-channel or budget deferrals)
    pub fn push_front(&mut self, item: QueuedFrame, scheduler_active: bool) {
        let idx = Self::slot_index(item.prio, item.qos.band, scheduler_active);
        self.bands[idx].push_front(item);
    }

    /// Arm a chained `TxPacing::Hold` frame now at the head of its band after the preceding frame finished or dropped
    pub fn arm_hold_after_tx(&mut self, prio: TxPriority, band: TxBand, scheduler_active: bool, now_ms: u64) {
        let idx = Self::slot_index(prio, band, scheduler_active);
        arm_front_hold(&mut self.bands[idx], now_ms);
    }

    /// Purge frames whose sojourn time exceeds their class `stale_ttl_ms`, appending one [`ExpiredFrame`]
    /// per dropped frame so callers settle TX bookkeeping unconditionally and refund tokens only when `admitted`.
    pub fn purge_expired(&mut self, now_ms: u64, cfg: &QosRadioConfig, expired: &mut Vec<ExpiredFrame>) {
        if !cfg.scheduler_active() {
            return;
        }
        for class in QosClass::ALL {
            let ttl = u64::from(cfg.stale_ttl_ms[class.index()]);
            if ttl == 0 {
                continue;
            }
            let q = &mut self.bands[TxBand::from_class(class).index()];
            let mut i = 0;
            while i < q.len() {
                if now_ms.saturating_sub(q[i].enqueued_ms) > ttl {
                    if let Some(old) = q.remove(i) {
                        expired.push(ExpiredFrame {
                            class,
                            airtime_us: old.airtime_us,
                            admitted: old.qos.admitted,
                            tag: crate::tx_tag(&old.frame),
                        });
                    }
                } else {
                    i += 1;
                }
            }
            arm_front_hold(q, now_ms);
        }
    }

    /// Pop the highest-priority frame ready at `now_ms`, purging stale floods first.
    /// Serves `Local`, `DirectControl`, and `DirectData` strictly before flood bands, and uses ADRR
    /// with fewer-hops-first tie-breaking across ready flood bands.
    /// A `TxPacing::Hold` frame never overtakes an earlier entry in its band.
    pub fn pop_ready(
        &mut self,
        now_ms: u64,
        cfg: &QosRadioConfig,
        expired: &mut Vec<ExpiredFrame>,
    ) -> Option<QueuedFrame> {
        self.purge_expired(now_ms, cfg, expired);
        if !cfg.scheduler_active() {
            for band in &mut self.bands {
                if let Some(pos) = pick_fifo_ready(band, now_ms) {
                    return band.remove(pos);
                }
            }
            return None;
        }
        // Strictly prioritize Local, DirectControl, and DirectData ready frames
        for band_idx in [
            TxBand::Local.index(),
            TxBand::DirectControl.index(),
            TxBand::DirectData.index(),
        ] {
            let q = &mut self.bands[band_idx];
            if let Some(pos) = pick_fifo_ready(q, now_ms) {
                return q.remove(pos);
            }
        }
        // Check for any flood band with a ready frame
        let mut any_ready = false;
        for (slot, &band_idx) in FLOOD_BANDS.iter().enumerate() {
            if self.bands[band_idx].iter().any(|f| f.is_ready(now_ms)) {
                any_ready = true;
            } else {
                // Idle flood bands do not accumulate unbounded ADRR credit
                self.flood_deficit_us[slot] = 0;
            }
        }
        if !any_ready {
            return None;
        }
        // Advance ADRR over ready flood bands (at most 2 rounds guarantees termination)
        for _ in 0..8 {
            let slot = self.flood_cursor;
            self.flood_cursor = (self.flood_cursor + 1) % FLOOD_BANDS.len();
            let band_idx = FLOOD_BANDS[slot];
            let Some(pos) = pick_flood_ready(&self.bands[band_idx], now_ms) else {
                continue;
            };
            let class_idx = band_idx - 1;
            let weight = i64::from(cfg.min_permille[class_idx].max(10));
            let quantum = (ADRR_QUANTUM_BASE_US * weight) / 1000;
            self.flood_deficit_us[slot] = (self.flood_deficit_us[slot] + quantum).min(ADRR_QUANTUM_BASE_US * 2);
            let air = i64::from(self.bands[band_idx][pos].airtime_us);
            if self.flood_deficit_us[slot] >= air {
                self.flood_deficit_us[slot] -= air;
                return self.bands[band_idx].remove(pos);
            }
        }
        // Fallback if every ready flood frame exceeded one quantum: serve highest-priority ready flood
        for &band_idx in &FLOOD_BANDS {
            if let Some(pos) = pick_flood_ready(&self.bands[band_idx], now_ms) {
                return self.bands[band_idx].remove(pos);
            }
        }
        None
    }

    /// Budget-aware pop used when adaptive pacing is active.
    /// Evaluates [`DutyCycleBudget::can_send_band`] per candidate, defers budget-blocked frames to their exact
    /// wake instant, drops oversized floods that cannot fit the flood cap, and re-queues waking frames with
    /// non-blocking [`mesh_qos::post_budget_jitter_ms`] so the radio stays in RX during the jitter.
    pub fn pop_ready_budget(
        &mut self,
        now_ms: u64,
        cfg: &QosRadioConfig,
        budget: &mut DutyCycleBudget,
        cad_ms: u32,
        rng: &mut Rng,
        expired: &mut Vec<ExpiredFrame>,
    ) -> Option<QueuedFrame> {
        if !cfg.pacing_active() {
            return self.pop_ready(now_ms, cfg, expired);
        }
        self.purge_expired(now_ms, cfg, expired);
        if !cfg.scheduler_active() {
            for band in &mut self.bands {
                if let Some(pos) = resolve_ready_budget(
                    band,
                    false,
                    now_ms,
                    budget,
                    cad_ms,
                    rng,
                    expired,
                    &mut self.budget_deferred,
                    &mut self.oversized_drops,
                ) {
                    return band.remove(pos);
                }
            }
            return None;
        }
        // Strictly prioritize Local, DirectControl, and DirectData ready frames
        for band_idx in [
            TxBand::Local.index(),
            TxBand::DirectControl.index(),
            TxBand::DirectData.index(),
        ] {
            if let Some(pos) = resolve_ready_budget(
                &mut self.bands[band_idx],
                false,
                now_ms,
                budget,
                cad_ms,
                rng,
                expired,
                &mut self.budget_deferred,
                &mut self.oversized_drops,
            ) {
                return self.bands[band_idx].remove(pos);
            }
        }
        // Check for any flood band with a ready frame
        let mut any_ready = false;
        for (slot, &band_idx) in FLOOD_BANDS.iter().enumerate() {
            if self.bands[band_idx].iter().any(|f| f.is_ready(now_ms)) {
                any_ready = true;
            } else {
                self.flood_deficit_us[slot] = 0;
            }
        }
        if !any_ready {
            return None;
        }
        // Advance ADRR over ready flood bands, resolving budget eligibility before debiting deficit
        for _ in 0..8 {
            let slot = self.flood_cursor;
            self.flood_cursor = (self.flood_cursor + 1) % FLOOD_BANDS.len();
            let band_idx = FLOOD_BANDS[slot];
            let Some(pos) = resolve_ready_budget(
                &mut self.bands[band_idx],
                true,
                now_ms,
                budget,
                cad_ms,
                rng,
                expired,
                &mut self.budget_deferred,
                &mut self.oversized_drops,
            ) else {
                continue;
            };
            let class_idx = band_idx - 1;
            let weight = i64::from(cfg.min_permille[class_idx].max(10));
            let quantum = (ADRR_QUANTUM_BASE_US * weight) / 1000;
            self.flood_deficit_us[slot] = (self.flood_deficit_us[slot] + quantum).min(ADRR_QUANTUM_BASE_US * 2);
            let air = i64::from(self.bands[band_idx][pos].airtime_us);
            if self.flood_deficit_us[slot] >= air {
                self.flood_deficit_us[slot] -= air;
                return self.bands[band_idx].remove(pos);
            }
        }
        for &band_idx in &FLOOD_BANDS {
            if let Some(pos) = resolve_ready_budget(
                &mut self.bands[band_idx],
                true,
                now_ms,
                budget,
                cad_ms,
                rng,
                expired,
                &mut self.budget_deferred,
                &mut self.oversized_drops,
            ) {
                return self.bands[band_idx].remove(pos);
            }
        }
        None
    }

    /// Redraw contention timers for queued floods that were scheduled at or after `rx_start_ms`
    /// when a neighbor transmission completes cleanly.
    /// Skips `budget_deferred` frames and chained `TxPacing::Hold` frames.
    pub fn redraw_floods_after_neighbor_tx(
        &mut self,
        now_ms: u64,
        rx_start_ms: u64,
        cfg: &QosRadioConfig,
        cad_ms: u32,
        alpha_permille: u16,
        rng: &mut Rng,
    ) {
        if !cfg.pacing_active() {
            return;
        }
        if cfg.scheduler_active() {
            for &band_idx in &FLOOD_BANDS {
                redraw_band(
                    &mut self.bands[band_idx],
                    now_ms,
                    rx_start_ms,
                    cad_ms,
                    alpha_permille,
                    rng,
                );
            }
        } else {
            for band in &mut self.bands {
                redraw_band(band, now_ms, rx_start_ms, cad_ms, alpha_permille, rng);
            }
        }
    }

    /// Apply class-weighted post-RX jitter to queued frames that came due during a CANL passive reception.
    /// Pass `non_flood_only = true` after a clean RX where floods were already redrawn, or `false` after a
    /// payload CRC drop that deferred queued frames.
    pub fn defer_due_after_rx(&mut self, now_ms: u64, non_flood_only: bool, cad_ms: u32, rng: &mut Rng) {
        for band in &mut self.bands {
            for f in band.iter_mut() {
                if f.budget_deferred || matches!(f.pacing, TxPacing::Hold { .. }) || f.ready_at_ms > now_ms {
                    continue;
                }
                if non_flood_only && f.qos.band.class().is_some_and(QosClass::is_flood_class) {
                    continue;
                }
                let jitter = mesh_qos::lbt_post_rx_delay_ms(f.qos.band, cad_ms, rng.next_u32());
                f.ready_at_ms = now_ms.saturating_add(jitter);
            }
        }
    }

    /// Earliest release deadline across all queued frames, or `None` when no queued frame has a deadline
    #[must_use]
    pub fn next_ready_ms(&self) -> Option<u64> {
        self.bands
            .iter()
            .flat_map(|q| q.iter())
            .filter_map(QueuedFrame::ready_at)
            .min()
    }

    /// Bitmask (`1 << class.index()`) of relay classes currently holding at least one queued frame,
    /// inspected from each entry's true `qos.band` even when `scheduler_active` is false.
    #[must_use]
    pub fn queued_class_mask(&self) -> u8 {
        let mut mask = 0u8;
        for q in &self.bands {
            for f in q {
                if let Some(c) = f.qos.band.class() {
                    mask |= 1u8 << c.index();
                }
            }
        }
        mask
    }

    /// Frames deferred because the rolling duty-cycle budget was full
    #[must_use]
    pub fn budget_deferred(&self) -> u32 {
        self.budget_deferred
    }

    /// Flood frames dropped because their airtime exceeded the flood budget cap
    #[must_use]
    pub fn oversized_drops(&self) -> u32 {
        self.oversized_drops
    }

    /// Count a frame deferred for duty-cycle exhaustion outside [`pop_ready_budget`](Self::pop_ready_budget)
    pub fn note_budget_deferred(&mut self) {
        self.budget_deferred = self.budget_deferred.saturating_add(1);
    }

    /// Count an oversized flood dropped outside [`pop_ready_budget`](Self::pop_ready_budget)
    pub fn note_oversized_drop(&mut self) {
        self.oversized_drops = self.oversized_drops.saturating_add(1);
    }

    /// Total frames waiting across all bands
    #[must_use]
    pub fn len(&self) -> usize {
        self.bands.iter().map(VecDeque::len).sum()
    }

    /// True when every band is empty
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bands.iter().all(VecDeque::is_empty)
    }

    /// Drain all queued entries with their metadata in priority order (used on radio fault recovery)
    pub fn drain_frames(&mut self) -> Vec<QueuedFrame> {
        let mut out = Vec::with_capacity(self.len());
        for q in &mut self.bands {
            while let Some(item) = q.pop_front() {
                out.push(item);
            }
        }
        out
    }
}

/// Start the pending hold of a `TxPacing::Hold` frame at the front of `q` at `now_ms`
#[cfg(feature = "repeater")]
fn arm_front_hold(q: &mut VecDeque<QueuedFrame>, now_ms: u64) {
    if let Some(front) = q.front_mut()
        && front.hold_pending
        && let TxPacing::Hold { ms } = front.pacing
    {
        front.ready_at_ms = now_ms.saturating_add(u64::from(ms));
        front.hold_pending = false;
    }
}

/// First ready frame in a FIFO band.
/// A `TxPacing::Hold` frame is eligible only at index 0 so it never overtakes the preceding copy in a multipart
/// sequence.
#[cfg(feature = "repeater")]
fn pick_fifo_ready(q: &VecDeque<QueuedFrame>, now_ms: u64) -> Option<usize> {
    for (i, f) in q.iter().enumerate() {
        if matches!(f.pacing, TxPacing::Hold { .. }) && i > 0 {
            continue;
        }
        if f.is_ready(now_ms) {
            return Some(i);
        }
    }
    None
}

/// Index of the ready frame inside a flood band with the fewest hops (breaking ties by oldest enqueue time)
#[cfg(feature = "repeater")]
fn pick_flood_ready(q: &VecDeque<QueuedFrame>, now_ms: u64) -> Option<usize> {
    let mut best: Option<(usize, u8, u64)> = None;
    for (i, f) in q.iter().enumerate() {
        if !f.is_ready(now_ms) {
            continue;
        }
        let key = (f.qos.hops, f.enqueued_ms);
        if best.is_none_or(|(_, bh, bt)| key < (bh, bt)) {
            best = Some((i, f.qos.hops, f.enqueued_ms));
        }
    }
    best.map(|(i, _, _)| i)
}

/// Resolve budget eligibility for ready candidates inside `q`, returning the first ready index
/// that can transmit now without re-queuing.
#[cfg(feature = "repeater")]
#[expect(clippy::too_many_arguments, reason = "internal queue budget resolution helper")]
fn resolve_ready_budget(
    q: &mut VecDeque<QueuedFrame>,
    is_flood: bool,
    now_ms: u64,
    budget: &mut DutyCycleBudget,
    cad_ms: u32,
    rng: &mut Rng,
    expired: &mut Vec<ExpiredFrame>,
    budget_deferred: &mut u32,
    oversized_drops: &mut u32,
) -> Option<usize> {
    loop {
        let pos = if is_flood {
            pick_flood_ready(q, now_ms)
        } else {
            pick_fifo_ready(q, now_ms)
        }?;
        let air = q[pos].airtime_us;
        let band = q[pos].qos.band;
        if air == 0 {
            return Some(pos);
        }
        if budget.can_send_band(band, air, now_ms, true) {
            if q[pos].budget_deferred {
                q[pos].budget_deferred = false;
                let jitter = mesh_qos::post_budget_jitter_ms(band, cad_ms, rng.next_u32());
                if jitter > 0 {
                    q[pos].ready_at_ms = now_ms.saturating_add(jitter);
                    continue;
                }
            }
            return Some(pos);
        }
        match budget.next_available_ms(band, air, now_ms, true) {
            Some(wake_ms) => {
                if !q[pos].budget_deferred {
                    *budget_deferred = budget_deferred.saturating_add(1);
                }
                q[pos].budget_deferred = true;
                q[pos].ready_at_ms = wake_ms.max(now_ms.saturating_add(1));
            }
            None => {
                *oversized_drops = oversized_drops.saturating_add(1);
                if let Some(old) = q.remove(pos)
                    && let Some(class) = old.qos.band.class()
                {
                    expired.push(ExpiredFrame {
                        class,
                        airtime_us: old.airtime_us,
                        admitted: old.qos.admitted,
                        tag: crate::tx_tag(&old.frame),
                    });
                }
                arm_front_hold(q, now_ms);
            }
        }
    }
}

/// Redraw contention timers for eligible flood frames in one band after a neighbor RX completes
#[cfg(feature = "repeater")]
fn redraw_band(
    q: &mut VecDeque<QueuedFrame>,
    now_ms: u64,
    rx_start_ms: u64,
    cad_ms: u32,
    alpha_permille: u16,
    rng: &mut Rng,
) {
    for f in q.iter_mut() {
        if f.budget_deferred || matches!(f.pacing, TxPacing::Hold { .. }) || f.ready_at_ms < rx_start_ms {
            continue;
        }
        if !f.qos.band.class().is_some_and(QosClass::is_flood_class) {
            continue;
        }
        let delay = mesh_qos::pacing_delay_ms(
            f.qos.band,
            f.airtime_us,
            f.qos.hash_size,
            f.qos.borrowed,
            cad_ms,
            alpha_permille,
            rng.next_u32(),
        );
        let after_ms = match f.pacing {
            TxPacing::Relay { after_ms } => u64::from(after_ms),
            _ => 0,
        };
        f.ready_at_ms = now_ms.saturating_add(delay).saturating_add(after_ms);
    }
}

/// Compute the initial release delay (ms) for a newly enqueued frame, selecting adaptive EDCA
/// pacing when `qos_cfg.pacing_active()` is true and legacy `tx_delay_factor` pacing otherwise.
/// Random draws are bounded by [`MAX_DELAY_MS`] while explicit `after_ms` holds (such as multipart ACK holds)
/// are added unclipped so multipart jitter is preserved.
#[cfg(feature = "repeater")]
#[expect(clippy::too_many_arguments, reason = "one flat pacing decision")]
pub fn compute_release_delay_ms(
    rng: &mut Rng,
    is_flood: bool,
    pacing: TxPacing,
    qos: OutQos,
    airtime_us: u32,
    tx_delay_factor: f32,
    direct_tx_delay_factor: f32,
    flood_score: Option<f32>,
    qos_cfg: &QosRadioConfig,
    cad_ms: u32,
    alpha_permille: u16,
) -> u64 {
    let after_ms = match pacing {
        TxPacing::Hold { ms } => return u64::from(ms),
        TxPacing::Origin if !is_flood => return DIRECT_ORIGIN_HOLD_MS,
        TxPacing::Origin => 0,
        TxPacing::Relay { after_ms } => u64::from(after_ms),
    };
    let draw_ms = if qos_cfg.pacing_active() && qos.band != TxBand::Local {
        mesh_qos::pacing_delay_ms(
            qos.band,
            airtime_us,
            qos.hash_size,
            qos.borrowed,
            cad_ms,
            alpha_permille,
            rng.next_u32(),
        )
    } else if is_flood {
        scored_delay_ms(
            flood_delay_ms(airtime_us, tx_delay_factor, rng.next_0_to_5()),
            flood_score,
        )
    } else {
        direct_delay_ms(airtime_us, direct_tx_delay_factor, rng)
    };
    draw_ms.min(MAX_DELAY_MS).saturating_add(after_ms)
}

#[cfg(test)]
mod tests;
