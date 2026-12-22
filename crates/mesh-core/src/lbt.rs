//! Listen-before-talk policy and ambient CAD calibration.
//!
//! The policy determines whether transmission may begin and adjusts detection to observed channel
//! activity.
//! This `no_std` module contains no hardware access.
//! Board code supplies instantaneous RSSI and CAD measurements.

use crate::proto::meshcore::LbtMode;

/// A busy channel stops deferring a frame after this long, so a wedged or jammed channel never
/// blocks transmission indefinitely.
/// The first expiry re-initialises the receiver and re-evaluates the channel, and the second forces the frame.
pub const LBT_FORCE_AFTER_MS: u64 = 4_000;

/// Minimum interval between idle ambient CAD probes, which slower presets scale to ~1% of idle time
pub const CAD_PROBE_INTERVAL_MS: u64 = 4_000;
/// Idle divisor: a probe of `d` recurs no sooner than every `d * CAD_PROBE_IDLE_SHARE`
pub const CAD_PROBE_IDLE_SHARE: u64 = 100;
/// Probes per evaluation window (~128 s at the probe cadence)
const CAD_WINDOW: u8 = 32;
/// Busy probes within a window that mark the channel too noisy: desensitize a step
const CAD_BUSY_RAISE: u8 = 10;
/// Busy probes across a full window at or under which the channel reads quiet: re-sensitize a step
const CAD_QUIET_LOWER: u8 = 3;
/// The most the CAD detPeak may be raised above the chip's base, by calibration or an operator pin
pub const CAD_MAX_OFFSET: u8 = 10;

/// Channel observations from the receive window that just closed
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowObs {
    /// The RSSI sampled during this window, if one was taken
    pub rssi_dbm: Option<i16>,
    /// True when a preamble was detected during the window without a packet arriving
    pub preamble_without_packet: bool,
}

/// Listen-before-talk decision for one transmit opportunity
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LbtDecision {
    Clear,
    /// The last window read busy: defer the frame and sample the channel again
    Busy,
    /// Busy past [`LBT_FORCE_AFTER_MS`] for the first time: re-initialise the receiver, re-evaluate
    Recover,
    /// Busy has persisted past [`LBT_FORCE_AFTER_MS`] even after a recovery: transmit anyway
    Forced,
}

/// Listen-before-talk gate driven by receive-window observations and pre-transmit CAD probes.
/// The radio is half-duplex and RSSI is valid only in RX, so the gate evaluates the preceding window.
///
/// [`LbtMode`] selects the evidence: `None` clears everything, `Rssi` marks busy above the absolute
/// threshold, and `Cad` uses [`note_cad`](Self::note_cad).
/// A preamble without a packet is busy in any mode except `None`.
/// Missing evidence is not busy: the gate fails open, deferring only on positive evidence.
pub struct LbtGate {
    rssi_busy: bool,
    preamble_busy: bool,
    cad_busy: bool,
    busy_since_ms: Option<u64>,
    // The receiver was re-initialised once during this busy spell
    recovered: bool,
}

impl LbtGate {
    #[must_use]
    pub fn new() -> LbtGate {
        LbtGate {
            rssi_busy: false,
            preamble_busy: false,
            cad_busy: false,
            busy_since_ms: None,
            recovered: false,
        }
    }

    /// Deposit one window's observation under the active mode and RSSI threshold (dBm).
    /// A new window supersedes any CAD result, since it is fresher evidence.
    pub fn note_window(&mut self, obs: WindowObs, mode: LbtMode, rssi_threshold_dbm: i16) {
        self.rssi_busy = mode == LbtMode::Rssi && obs.rssi_dbm.is_some_and(|rssi| rssi > rssi_threshold_dbm);
        self.preamble_busy = mode != LbtMode::None && obs.preamble_without_packet;
        self.cad_busy = false;
    }

    /// Deposit one CAD probe's result, taken immediately before a transmit consult
    pub fn note_cad(&mut self, busy: bool) {
        self.cad_busy = busy;
    }

    /// Drop the preamble evidence once its grace has run out with no packet.
    /// Retries come faster than a receive window elapses, so no window closes to supersede it.
    pub fn expire_preamble(&mut self) {
        self.preamble_busy = false;
    }

    /// Busy flags from the last evaluation as (rssi, preamble, cad), for diagnostics counters
    #[must_use]
    pub fn busy_reasons(&self) -> (bool, bool, bool) {
        (self.rssi_busy, self.preamble_busy, self.cad_busy)
    }

    /// Evaluate whether a transmit may proceed at `now_ms`.
    /// Once a busy state persists for [`LBT_FORCE_AFTER_MS`], the gate requests a receiver recovery and clears its
    /// state.
    /// If the channel is still busy past the threshold after recovery, the transmit is forced.
    pub fn allow_tx(&mut self, now_ms: u64) -> LbtDecision {
        if !self.rssi_busy && !self.preamble_busy && !self.cad_busy {
            self.busy_since_ms = None;
            self.recovered = false;
            return LbtDecision::Clear;
        }
        let since = *self.busy_since_ms.get_or_insert(now_ms);
        if now_ms.saturating_sub(since) < LBT_FORCE_AFTER_MS {
            return LbtDecision::Busy;
        }
        if self.recovered {
            self.busy_since_ms = None;
            self.recovered = false;
            return LbtDecision::Forced;
        }
        self.recovered = true;
        self.rssi_busy = false;
        self.preamble_busy = false;
        self.cad_busy = false;
        LbtDecision::Recover
    }

    /// Clear the force clock and recovery state after a clean overheard reception
    pub fn clear_busy_clock(&mut self) {
        self.busy_since_ms = None;
        self.recovered = false;
    }

    /// Drop every observation and the force clock: the channel this evidence described is gone
    pub fn reset(&mut self) {
        *self = LbtGate::new();
    }
}

impl Default for LbtGate {
    fn default() -> LbtGate {
        LbtGate::new()
    }
}

/// Direction in which an ambient probe adjusted the CAD detPeak offset
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CadTune {
    /// The offset rose: the channel reads noisy and CAD is now less sensitive
    Desensitized,
    /// The offset fell: the channel reads quiet and CAD is now more sensitive
    Sensitized,
}

/// Ambient CAD auto-calibration.
/// While idle in `Cad` mode it periodically probes the channel, and each probe result feeds
/// [`note_ambient_probe`](Self::note_ambient_probe), which tracks the busy rate over a window and steps the CAD
/// detPeak offset: up (less sensitive) when persistently noisy, down when quiet.
/// The same [`offset`](Self::offset) feeds both the probe and the pre-transmit consult.
///
/// The window is counted in probes, not seconds: 32 probes span ~128 s only while idle enough to
/// take one every [`CAD_PROBE_INTERVAL_MS`].
/// A transmit's consult folds in via [`note_consult`](Self::note_consult) when a probe was due,
/// else the congested channel worth desensitizing against would be the least sampled.
/// The offset is learned against one channel and
/// modulation (the base detPeak derives from the spreading factor), so a retune invalidates it.
pub struct AmbientCad {
    // Added to the CAD detPeak, where higher desensitizes. Bounded to [0, CAD_MAX_OFFSET]
    offset: u8,
    // Busy probe results and total valid probes in the current window
    hits: u8,
    count: u8,
    // Timestamp of the last ambient probe, for the probe cadence
    last_probe_ms: u64,
    // The probe cadence, derived from the probe's duration on the current modulation
    probe_interval_ms: u64,
    // The operator holds the offset where it is, so probes count but never move it
    pinned: bool,
    // The operator switched the idle probe off
    probing: bool,
}

impl AmbientCad {
    #[must_use]
    pub fn new() -> AmbientCad {
        AmbientCad {
            offset: 0,
            hits: 0,
            count: 0,
            last_probe_ms: 0,
            probe_interval_ms: CAD_PROBE_INTERVAL_MS,
            pinned: false,
            probing: true,
        }
    }

    /// The current CAD detPeak offset to probe and consult at
    #[must_use]
    pub fn offset(&self) -> u8 {
        self.offset
    }

    /// Busy probe results and probes in the window being filled
    #[must_use]
    pub fn window(&self) -> (u8, u8) {
        (self.hits, self.count)
    }

    /// Whether the offset is held by the operator rather than learned
    #[must_use]
    pub fn pinned(&self) -> bool {
        self.pinned
    }

    /// Whether the idle probe runs at all
    #[must_use]
    pub fn probing(&self) -> bool {
        self.probing
    }

    /// The idle probe cadence in force
    #[must_use]
    pub fn probe_interval_ms(&self) -> u64 {
        self.probe_interval_ms
    }

    /// Set the probe cadence from the probe's duration, so it claims about one part in
    /// [`CAD_PROBE_IDLE_SHARE`] of idle time and never recurs sooner than
    /// [`CAD_PROBE_INTERVAL_MS`].
    pub fn set_probe_duration_ms(&mut self, probe_ms: u64) {
        self.probe_interval_ms = probe_ms.saturating_mul(CAD_PROBE_IDLE_SHARE).max(CAD_PROBE_INTERVAL_MS);
    }

    /// Override the probe interval in milliseconds until the next retune
    pub fn set_probe_interval_ms(&mut self, interval_ms: u64) {
        self.probe_interval_ms = interval_ms.max(CAD_PROBE_INTERVAL_MS);
    }

    /// Switch the idle probe on or off. A pre-transmit consult still feeds the window either way
    pub fn set_probing(&mut self, on: bool) {
        self.probing = on;
    }

    /// Pin the offset at `offset`.
    /// Probes update window counts without changing the offset
    /// until [`release`](Self::release).
    pub fn pin(&mut self, offset: u8) {
        self.offset = offset.min(CAD_MAX_OFFSET);
        self.pinned = true;
        self.reset_window();
    }

    /// Unpin the offset so automatic calibration resumes from the current value
    pub fn release(&mut self) {
        self.pinned = false;
        self.reset_window();
    }

    /// Whether an ambient probe is due at `now_ms`
    #[must_use]
    pub fn due(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.last_probe_ms) >= self.probe_interval_ms
    }

    /// Whether the radio loop should run an idle probe: `Cad` mode, probe switched on, `idle`, and
    /// the probe interval elapsed.
    /// Host and firmware loops share it so both probe under the same conditions.
    #[must_use]
    pub fn probe_due(&self, mode: LbtMode, idle: bool, now_ms: u64) -> bool {
        mode == LbtMode::Cad && self.probing && idle && self.due(now_ms)
    }

    /// Fold a pre-transmit consult's result into the window when a probe is due, so a burst of
    /// transmits cannot advance through a full window at once.
    /// When `allow_desensitize` is false (high ambient `ChUtil`), busy windows reset without raising `offset`.
    pub fn note_consult(&mut self, busy: bool, now_ms: u64, allow_desensitize: bool) -> Option<CadTune> {
        if !self.due(now_ms) {
            return None;
        }
        self.stamp(now_ms);
        self.note_ambient_probe(busy, allow_desensitize)
    }

    /// Record that a probe ran at `now_ms`, resetting the cadence
    pub fn stamp(&mut self, now_ms: u64) {
        self.last_probe_ms = now_ms;
    }

    /// Fold one ambient probe's result into the window and adjust the offset, reporting which way
    /// it moved.
    /// Scan errors are not probes and must not be recorded.
    /// A window that reaches [`CAD_BUSY_RAISE`] busy probe results raises the offset when unpinned
    /// and `allow_desensitize` is true, and a full quiet window lowers it.
    /// Either resolution resets the window.
    pub fn note_ambient_probe(&mut self, busy: bool, allow_desensitize: bool) -> Option<CadTune> {
        self.count += 1;
        if busy {
            self.hits += 1;
        }
        let before = self.offset;
        if self.hits >= CAD_BUSY_RAISE {
            if !self.pinned && allow_desensitize {
                self.offset = (self.offset + 1).min(CAD_MAX_OFFSET);
            }
            self.reset_window();
        } else if self.count >= CAD_WINDOW {
            if self.hits <= CAD_QUIET_LOWER && !self.pinned {
                self.offset = self.offset.saturating_sub(1);
            }
            self.reset_window();
        }
        match self.offset.cmp(&before) {
            core::cmp::Ordering::Greater => Some(CadTune::Desensitized),
            core::cmp::Ordering::Less => Some(CadTune::Sensitized),
            core::cmp::Ordering::Equal => None,
        }
    }

    /// Clear the learned offset and its window and make the next probe due: the channel or
    /// modulation differs from the one the offset was learned against, and a desensitized offset
    /// applied to a fresh channel would hide real traffic from the gate.
    /// A pinned offset is kept, as are the probe switch and cadence.
    pub fn reset(&mut self) {
        if !self.pinned {
            self.offset = 0;
        }
        self.reset_window();
        self.last_probe_ms = 0;
    }

    /// Restart the window and make the next probe due while keeping the learned offset: a sniff arm
    /// or release changes how probes are taken, so a part-filled window would resolve against mixed
    /// observations, while the offset still matches this channel.
    pub fn restart_window(&mut self) {
        self.reset_window();
        self.last_probe_ms = 0;
    }

    fn reset_window(&mut self) {
        self.hits = 0;
        self.count = 0;
    }
}

impl Default for AmbientCad {
    fn default() -> AmbientCad {
        AmbientCad::new()
    }
}

#[cfg(test)]
mod tests;
