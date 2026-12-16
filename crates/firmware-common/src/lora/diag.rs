//! Bring-up diagnostics (feature `firmware-debug`): radio-task counters and a periodic health line
//! so a flashed board reports what it is doing without a debugger attached.

use embassy_time::{Duration, Instant};

/// Interval between health heartbeats
const BEAT_INTERVAL: Duration = Duration::from_secs(60);

/// Radio-task counters plus the heartbeat deadline
pub struct RadioDiag {
    pub rx_ok: u32,
    pub rx_err: u32,
    pub rx_drop: u32,
    pub tx_ok: u32,
    pub tx_defer: u32,
    pub tx_drop: u32,
    next_beat: Instant,
}

impl Default for RadioDiag {
    fn default() -> RadioDiag {
        RadioDiag {
            rx_ok: 0,
            rx_err: 0,
            rx_drop: 0,
            tx_ok: 0,
            tx_defer: 0,
            tx_drop: 0,
            next_beat: Instant::now() + BEAT_INTERVAL,
        }
    }
}

impl RadioDiag {
    /// Emit one health line per interval: uptime, heap usage, frame counters, and the transmit
    /// airtime consumed within the rolling duty-cycle window.
    /// `heap` yields (used, total) bytes and `airtime_used_us` the window airtime, both read only when the beat fires.
    /// `transport` names the loop, so a bridge's two heartbeats are distinguishable.
    pub fn beat(
        &mut self,
        transport: usize,
        heap: impl FnOnce() -> (usize, usize),
        airtime_used_us: impl FnOnce() -> u64,
    ) {
        let now = Instant::now();
        if now < self.next_beat {
            return;
        }
        self.next_beat = now + BEAT_INTERVAL;
        let (heap_used, heap_total) = heap();
        let airtime_used_us = airtime_used_us();
        defmt::info!(
            "t{} up {} s, heap {}/{} B, rx {} (err {}, drop {}), tx {} (defer {}, drop {}), airtime {} ms/min",
            transport,
            now.as_secs(),
            heap_used,
            heap_total,
            self.rx_ok,
            self.rx_err,
            self.rx_drop,
            self.tx_ok,
            self.tx_defer,
            self.tx_drop,
            airtime_used_us / 1000,
        );
    }
}
