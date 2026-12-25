//! Per-engine timeout latches and counters that preserve recovered-fault history.
//!
//! Each engine uses bounded polling, with the first expired poll setting its latch.
//! Subsequent PKA
//! and HASH calls return without accessing hardware.
//! Callers must check the latch to avoid reading
//! stale registers as plausible results.
//! `Aes::ecb` has no such check and accesses hardware on every
//! call.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Hardware engines that poll and can latch a timeout fault
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Pka,
    Hash,
    Aes,
}

impl Engine {
    /// Every engine, for a caller sweeping all the latches
    pub const ALL: [Engine; 3] = [Engine::Pka, Engine::Hash, Engine::Aes];

    /// Engine name reported in a fault, as a literal so no formatting machinery links
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Engine::Pka => "pka",
            Engine::Hash => "hash",
            Engine::Aes => "aes",
        }
    }
}

static LATCHED: [AtomicBool; 3] = [const { AtomicBool::new(false) }; 3];
static TIMEOUTS: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];

/// Whether `engine` has latched a timeout. Every result it has produced since is meaningless
#[must_use]
#[inline(always)]
pub fn timed_out(engine: Engine) -> bool {
    LATCHED[engine as usize].load(Ordering::Relaxed)
}

/// Returns the cumulative count of timeouts latched on `engine` since boot, including recovered faults
#[must_use]
pub fn timeouts(engine: Engine) -> u32 {
    TIMEOUTS[engine as usize].load(Ordering::Relaxed)
}

/// Latch a timeout. Cold, so a wait inlined into the issue path contains only a call to it
#[cold]
pub(crate) fn latch(engine: Engine) {
    if !LATCHED[engine as usize].swap(true, Ordering::Relaxed) {
        TIMEOUTS[engine as usize].fetch_add(1, Ordering::Relaxed);
    }
}

/// Clear a latch, for a recovery that has already reset the hardware behind it
pub(crate) fn clear(engine: Engine) {
    LATCHED[engine as usize].store(false, Ordering::Relaxed);
}

/// The most register reads any one poll has taken on each engine, which every poll bound is sized
/// from.
#[cfg(feature = "probes")]
static MAX_POLLS: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];

/// Reads taken by the longest single wait on this engine
#[cfg(feature = "probes")]
#[must_use]
pub fn max_polls(engine: Engine) -> u32 {
    MAX_POLLS[engine as usize].load(Ordering::Relaxed)
}

/// Poll `ready` up to `limit` times, latching a timeout if it never becomes true.
/// Always inlined, since the PKA issue path runs it once per field operation.
#[inline(always)]
pub(crate) fn wait(engine: Engine, limit: u32, mut ready: impl FnMut() -> bool) -> bool {
    if !injected() {
        for polls in 0..limit {
            if ready() {
                polled(engine, polls);
                return true;
            }
        }
    }
    latch(engine);
    false
}

/// Record the poll count for a completed wait (one atomic per completed wait under `probes`)
#[inline(always)]
pub(crate) fn polled(engine: Engine, polls: u32) {
    #[cfg(feature = "probes")]
    MAX_POLLS[engine as usize].fetch_max(polls, Ordering::Relaxed);
    #[cfg(not(feature = "probes"))]
    let _ = (engine, polls);
}

#[cfg(feature = "probes")]
static INJECT: AtomicBool = AtomicBool::new(false);

/// Force every poll of every active engine to time out so the recovery path can be tested on hardware
#[cfg(feature = "probes")]
pub fn inject(on: bool) {
    INJECT.store(on, Ordering::Relaxed);
}

/// Whether a forced timeout is enabled. Compiles to `false` without the feature
#[inline(always)]
pub(crate) fn injected() -> bool {
    #[cfg(feature = "probes")]
    {
        INJECT.load(Ordering::Relaxed)
    }
    #[cfg(not(feature = "probes"))]
    {
        false
    }
}
