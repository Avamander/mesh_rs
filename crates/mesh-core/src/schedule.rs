//! Per-radio transmission scheduling.
//!
//! Scheduling combines a rolling duty-cycle budget with randomized contention-window delays to
//! produce a transmit plan and priority-banded outbound queue.
//! This `no_std` module uses
//! [`crate::lora_airtime_us`] for both duty-cycle accounting and ACK-timeout estimation, keeping
//! their airtime assumptions consistent.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::airtime::{AirtimeWindow, MAX_DELAY_MS};
use crate::types::{TxPacing, TxPriority};

/// Contention-window base: a flood waits ~`airtime * 0.52` before the random multiplier scales it
const CW_BASE_PERCENT: u64 = 52;

/// Fixed hold before an originated DIRECT frame keys up
pub const DIRECT_ORIGIN_HOLD_MS: u64 = 500;

/// Rolling duty-cycle budget: transmit airtime within the last minute may not exceed
/// `max_airtime_per_minute`.
/// A thin admission gate over [`AirtimeWindow`], which owns the accounting.
pub struct DutyCycleBudget {
    max_airtime_us: u64,
    window: AirtimeWindow,
}

impl DutyCycleBudget {
    /// `max_airtime_per_minute_ms` is the allowance per 60 s window (3600 ms is a 6% duty cycle)
    #[must_use]
    pub fn new(max_airtime_per_minute_ms: u32) -> DutyCycleBudget {
        DutyCycleBudget {
            max_airtime_us: u64::from(max_airtime_per_minute_ms) * 1000,
            window: AirtimeWindow::default(),
        }
    }

    /// Airtime (µs) used within the window as of `now_ms`
    pub fn used_us(&mut self, now_ms: u64) -> u64 {
        self.window.used_within(now_ms)
    }

    /// Whether transmitting `airtime_us` now fits the budget
    pub fn can_send(&mut self, airtime_us: u32, now_ms: u64) -> bool {
        self.used_us(now_ms) + u64::from(airtime_us) <= self.max_airtime_us
    }

    /// Record a transmit of `airtime_us` at `now_ms`
    pub fn record(&mut self, airtime_us: u32, now_ms: u64) {
        self.window.record(airtime_us, now_ms);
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

    /// Whether every band is empty: nothing is waiting for airtime
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bands.iter().all(VecDeque::is_empty)
    }
}

#[cfg(test)]
mod tests;
