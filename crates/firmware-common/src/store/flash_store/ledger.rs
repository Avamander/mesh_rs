//! Per-key write tracker that retains the latest pending value for each key until the storage task
//! confirms or discards it.

use alloc::vec::Vec;

/// Result of attempting to persist a tracked write
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Write succeeded
    Stored,
    /// Write failed transiently and should be retried after the retry delay
    Retry,
    /// Write cannot succeed (for example, no flash store is mounted) and should be dropped
    Discard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Ready to be taken at or after this uptime timestamp (in milliseconds)
    Due(u64),
    /// Taken by the storage task and not yet settled
    InFlight,
}

struct Entry<K, V> {
    key: K,
    /// `None` while in flight: the storage task owns the value and restores it on retry
    value: Option<V>,
    state: State,
}

/// Tracks the latest unconfirmed write per key in insertion order
pub struct Ledger<K, V> {
    entries: Vec<Entry<K, V>>,
}

impl<K: Copy + PartialEq, V> Ledger<K, V> {
    #[must_use]
    pub const fn new() -> Self {
        Ledger { entries: Vec::new() }
    }

    /// Queue `value` for `key` immediately, superseding any existing entry for `key`
    pub fn queue(&mut self, key: K, value: V, now_ms: u64) {
        let state = State::Due(now_ms);
        if let Some(entry) = self.entries.iter_mut().find(|e| e.key == key) {
            entry.value = Some(value);
            entry.state = state;
        } else {
            self.entries.push(Entry {
                key,
                value: Some(value),
                state,
            });
        }
    }

    /// Mark the first entry due at or before `now_ms` as in flight and return its value
    pub fn take_due(&mut self, now_ms: u64) -> Option<V> {
        let entry = self
            .entries
            .iter_mut()
            .find(|e| matches!(e.state, State::Due(at) if at <= now_ms))?;
        entry.state = State::InFlight;
        entry.value.take()
    }

    /// Earliest due timestamp among waiting entries, or `None` if none are waiting
    #[must_use]
    pub fn next_due(&self) -> Option<u64> {
        self.entries
            .iter()
            .filter_map(|e| match e.state {
                State::Due(at) => Some(at),
                State::InFlight => None,
            })
            .min()
    }

    /// Complete the in-flight write for `key`, restoring `value` if it needs a retry.
    /// A newer call to [`queue`](Self::queue) supersedes it, and `value` is then dropped.
    /// The storage task settles each write before taking the next, so at most one entry is in flight.
    pub fn settle(&mut self, key: K, value: V, outcome: Outcome, retry_at_ms: u64) {
        let Some(index) = self.entries.iter().position(|e| e.key == key) else {
            return;
        };
        let Some(entry) = self.entries.get_mut(index) else {
            return;
        };
        if entry.state != State::InFlight {
            return;
        }
        match outcome {
            Outcome::Stored | Outcome::Discard => {
                self.entries.remove(index);
            }
            Outcome::Retry => {
                entry.value = Some(value);
                entry.state = State::Due(retry_at_ms);
            }
        }
    }

    /// Whether there are no pending or in-flight writes
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Discard all pending and in-flight writes
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

impl<K: Copy + PartialEq, V> Default for Ledger<K, V> {
    fn default() -> Self {
        Self::new()
    }
}
