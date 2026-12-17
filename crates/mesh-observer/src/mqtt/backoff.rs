//! Reconnect delays for a broker connection.
//!
//! Methods accept the current timestamp as a parameter.

/// Reconnect delays in seconds, used in order by consecutive failures and then repeated at the last value
pub const LADDER_SECS: [u32; 5] = [10, 30, 60, 120, 300];

/// Minimum duration in milliseconds of a connection that resets the delay when it fails.
/// It must exceed the keepalive interval, so that a connection lost at its first ping does not reset the delay.
pub const STABLE_MS: u64 = 120_000;

/// Failures at the longest delay before [`Backoff::is_exhausted`] returns true, about 15 minutes
pub const EXHAUSTED_AFTER: u8 = 3;

/// Reconnect state of one broker
#[derive(Debug, Clone, Copy)]
pub struct Backoff {
    rung: usize,
    /// Timestamp when the current connection was established, or `None` while disconnected
    connected_at_ms: Option<u64>,
    top_rung_failures: u8,
}

impl Default for Backoff {
    fn default() -> Backoff {
        Backoff::new()
    }
}

impl Backoff {
    #[must_use]
    pub fn new() -> Backoff {
        Backoff {
            rung: 0,
            connected_at_ms: None,
            top_rung_failures: 0,
        }
    }

    /// Record a connection established at `now_ms`.
    ///
    /// This clears the exhausted state and keeps the delay.
    /// [`Backoff::failed`] resets the delay if the connection lasted [`STABLE_MS`], so a broker that accepts
    /// connections and drops them is not retried at the shortest delay.
    pub fn connected(&mut self, now_ms: u64) {
        self.connected_at_ms = Some(now_ms);
        self.top_rung_failures = 0;
    }

    /// Record a failed attempt or a lost connection at `now_ms`, returning the seconds to wait before the next attempt.
    ///
    /// The number of attempts is unlimited.
    pub fn failed(&mut self, now_ms: u64) -> u32 {
        let held = self
            .connected_at_ms
            .take()
            .is_some_and(|at| now_ms.saturating_sub(at) >= STABLE_MS);
        if held {
            self.rung = 0;
            self.top_rung_failures = 0;
        }
        // Return the current delay and advance to the next
        let delay = LADDER_SECS[self.rung];
        if self.rung + 1 < LADDER_SECS.len() {
            self.rung += 1;
        } else {
            self.top_rung_failures = self.top_rung_failures.saturating_add(1);
        }
        delay
    }

    /// Whether [`EXHAUSTED_AFTER`] consecutive attempts have failed at the longest delay, for status reports.
    /// The delay is the same in this state.
    #[must_use]
    pub fn is_exhausted(&self) -> bool {
        self.top_rung_failures >= EXHAUSTED_AFTER
    }

    /// Delay in seconds returned by the next [`Backoff::failed`] call unless the delay resets
    #[must_use]
    pub fn current_delay_secs(&self) -> u32 {
        LADDER_SECS[self.rung]
    }

    /// Clear all state, for use after a change of the broker settings
    pub fn reset(&mut self) {
        *self = Backoff::new();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Consecutive failures advance through the delays and repeat the longest one
    #[test]
    fn failures_climb_ladder() {
        let mut b = Backoff::new();
        assert_eq!(b.failed(0), 10);
        assert_eq!(b.failed(1_000), 30);
        assert_eq!(b.failed(2_000), 60);
        assert_eq!(b.failed(3_000), 120);
        assert_eq!(b.failed(4_000), 300);
        assert_eq!(b.failed(5_000), 300, "delay caps at the maximum");
        assert_eq!(b.failed(6_000), 300);
    }

    /// A connection shorter than [`STABLE_MS`] does not reset the delay, and a longer one does
    #[test]
    fn short_connection_keeps_rung() {
        let mut b = Backoff::new();
        assert_eq!(b.failed(0), 10);
        assert_eq!(b.failed(1_000), 30);
        assert_eq!(b.current_delay_secs(), 60, "what the next failure would wait");

        // Lost after 75 s, below the 120 s threshold
        b.connected(10_000);
        assert_eq!(b.failed(10_000 + 75_000), 60, "short connection does not reset delay");

        // Lost at the threshold
        b.connected(200_000);
        assert_eq!(b.failed(200_000 + STABLE_MS), 10, "stable connection resets delay");
    }

    /// The exhausted state does not change the delay, and a connection clears it
    #[test]
    fn exhaustion_reported() {
        let mut b = Backoff::new();
        for _ in 0..LADDER_SECS.len() {
            b.failed(0);
        }
        assert!(!b.is_exhausted(), "first failure at max delay is not exhausted");

        for _ in 0..EXHAUSTED_AFTER {
            assert_eq!(b.failed(0), 300, "still probing");
        }
        assert!(b.is_exhausted());

        b.connected(1_000_000);
        assert!(!b.is_exhausted(), "a connection clears the count");

        b.reset();
        assert_eq!(b.current_delay_secs(), 10);
    }
}
