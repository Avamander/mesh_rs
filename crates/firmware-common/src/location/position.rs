//! Position data shared by telemetry, adverts and other firmware tasks.
//!
//! The engine reads this state during its normal execution, without an extra wake for each fix.
//! The live fix contains the latest GNSS position from this boot.
//! The persisted last-known position has reduced precision and a timestamp.
//! The client-set location comes from operator configuration.
//! [`local_position`] selects a position for local use.
//! [`advert_position`] applies the sharing policy and selects only from the [`current`] fix and client-set location.

use core::cell::Cell;

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_time::Instant;
use mesh_core::proto::meshcore::AdvertLocPolicy;

use crate::flash_store::{StorageWrite, persist};
use crate::records::{COARSE_E6, LastFixRecord};
use crate::wall_clock::seeded_wall_clock_unix;

/// One position, in the units reported by a receiver: degrees scaled by 1e6, altitude in metres
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct Fix {
    pub lat_e6: i32,
    pub lon_e6: i32,
    pub alt_m: i16,
}

/// Altitude in metres as stored in a [`Fix`], saturated to the i16 range of the mesh advert
#[must_use]
pub fn saturating_alt_m(alt_m: i32) -> i16 {
    alt_m.max(i32::from(i16::MIN)).min(i32::from(i16::MAX)) as i16
}

/// Distance the node must move from the stored record before it is rewritten.
/// One quantum, so a record is replaced only once the stored coarse position differs from the node position.
const MOVE_E6: u32 = COARSE_E6.unsigned_abs();

/// Time after which the record of a node that has not moved is timestamped again
pub(crate) const REFRESH_SECS: u32 = 6 * 60 * 60;

/// Maximum age of the record for it to substitute for a fix.
/// Beyond this age the node is more likely to have been moved than to be at the recorded position.
pub const STALE_SECS: u32 = 30 * 24 * 60 * 60;

/// Last fix produced by a receiver.
/// Its three fields must agree, so they are stored as one value under one lock, and [`FIXED_AT`] is written in a
/// separate section right after.
///
/// Never cleared once set: losing the fix or stopping the receiver stops the updates, and the last fix is the node's
/// last known position.
/// Local readers take it at any age, while the advert and self-telemetry take it only through [`current`].
static LATEST: Mutex<CriticalSectionRawMutex, Cell<Option<Fix>>> = Mutex::new(Cell::new(None));

/// Monotonic time of the last publish
static FIXED_AT: Mutex<CriticalSectionRawMutex, Cell<Option<Instant>>> = Mutex::new(Cell::new(None));

/// Time a sensed fix is advertised and reported as the node's position.
/// After it a mobile node is likely to have moved.
pub const CURRENT_SECS: u64 = 60 * 60;

/// The record as flash holds it, seeded from the boot read and replaced whenever the gate below
/// lets a write through. Coarse and timestamped, so a consumer can check its age before use.
static LAST_KNOWN: Mutex<CriticalSectionRawMutex, Cell<Option<LastFixRecord>>> = Mutex::new(Cell::new(None));

/// Operator-configured node location, mirrored from engine config for boards without a UI store
static CLIENT_SET: Mutex<CriticalSectionRawMutex, Cell<Option<(i32, i32)>>> = Mutex::new(Cell::new(None));

/// Publish a fix from the board's GNSS task.
/// This is the only sensed-position input: the advert and the self-telemetry read it, and the last-known record is
/// written from it under the gate.
pub fn publish(fix: Fix) {
    LATEST.lock(|latest| latest.set(Some(fix)));
    FIXED_AT.lock(|at| at.set(Some(Instant::now())));
    crate::power::note_fix();
    note(fix, false);
}

/// Last published fix, or `None` on boards without GNSS or before the first fix
#[must_use]
pub fn latest() -> Option<Fix> {
    LATEST.lock(Cell::get)
}

/// When the last fix was published, `None` before the first
#[must_use]
pub fn fixed_at() -> Option<Instant> {
    FIXED_AT.lock(Cell::get)
}

/// The last fix while it is younger than [`CURRENT_SECS`], the position the advert and the
/// self-telemetry include.
#[must_use]
pub fn current() -> Option<Fix> {
    let at = fixed_at()?;
    if Instant::now().saturating_duration_since(at).as_secs() > CURRENT_SECS {
        return None;
    }
    latest()
}

/// Seed the record from the boot read, before any position is read
pub fn restore_last_known(record: Option<LastFixRecord>) {
    LAST_KNOWN.lock(|held| held.set(record));
}

/// The node's last recorded position, with the wall-clock time it was recorded
#[must_use]
pub fn last_known() -> Option<LastFixRecord> {
    LAST_KNOWN.lock(Cell::get)
}

/// Cached advert location policy, shared with other publishers such as the observer
static ADVERT_POLICY: Mutex<CriticalSectionRawMutex, Cell<AdvertLocPolicy>> =
    Mutex::new(Cell::new(AdvertLocPolicy::None));

/// Mirror the operator's own location out of the engine's config, at boot and on every change
pub fn set_client_location(at: Option<(i32, i32)>) {
    CLIENT_SET.lock(|set| set.set(at));
}

/// Mirror the advert location policy out of the engine's config, at boot and on every change
pub fn set_advert_policy(policy: AdvertLocPolicy) {
    ADVERT_POLICY.lock(|held| held.set(policy));
}

/// Position selected by the advert policy from the [`current`] fix or client-set location.
/// Return `None` when sharing is disabled, even if a fix is available.
#[must_use]
pub fn advert_position() -> Option<(i32, i32)> {
    let sensed = current().map(|fix| (fix.lat_e6, fix.lon_e6));
    let stored = CLIENT_SET.lock(Cell::get);
    ADVERT_POLICY.lock(Cell::get).coordinates(sensed, stored)
}

/// Local node position as `(lat_e6, lon_e6)`: the [`current`] fix, or the client-set location without one.
/// The advert policy does not apply, since the position is not sent.
#[must_use]
pub fn own_position() -> Option<(i32, i32)> {
    current()
        .map(|fix| (fix.lat_e6, fix.lon_e6))
        .or_else(|| CLIENT_SET.lock(Cell::get))
}

/// Clear every source, since the live fix has no other reset and the statics are process-global
#[cfg(test)]
#[allow(dead_code)] // called from the integration tests only
pub(crate) fn reset_for_test() {
    LATEST.lock(|latest| latest.set(None));
    FIXED_AT.lock(|at| at.set(None));
    LAST_KNOWN.lock(|held| held.set(None));
    CLIENT_SET.lock(|set| set.set(None));
    ADVERT_POLICY.lock(|held| held.set(AdvertLocPolicy::None));
}

/// Whether a last-known record is still inside [`STALE_SECS`] of now.
/// A node whose clock was never seeded cannot age the record, and takes it rather than treating it as expired.
#[must_use]
pub fn is_fresh(record: LastFixRecord) -> bool {
    seeded_wall_clock_unix().is_none_or(|now| now.saturating_sub(record.fixed_unix) <= STALE_SECS)
}

/// The node's position for local readers: the live fix, else the record while it is inside [`STALE_SECS`], else the
/// operator's location.
/// A node whose clock was never seeded cannot age the record, and uses it rather than returning nothing.
#[must_use]
pub fn local_position() -> Option<(i32, i32)> {
    if let Some(fix) = latest() {
        return Some((fix.lat_e6, fix.lon_e6));
    }
    if let Some(record) = last_known()
        && is_fresh(record)
    {
        return Some((record.lat_e6, record.lon_e6));
    }
    CLIENT_SET.lock(Cell::get)
}

/// Write the live fix to flash regardless of the gate, when the node is about to stop producing fixes: the power-off
/// barrier, receiver shutdown and standby entry.
/// Writes nothing on a board that has never had a fix.
pub fn flush_last_known() {
    if let Some(fix) = latest() {
        note(fix, true);
    }
}

/// The write gate.
/// A receiver reports once a second, and the record is rewritten only when it no
/// longer matches the node's position: the node has moved a whole [`MOVE_E6`], or the timestamp
/// has aged past [`REFRESH_SECS`]. A node with no record always writes one.
#[must_use]
pub(crate) fn supersedes(held: Option<LastFixRecord>, fix: Fix, now: u32) -> bool {
    held.is_none_or(|held| {
        held.lat_e6.abs_diff(fix.lat_e6) >= MOVE_E6
            || held.lon_e6.abs_diff(fix.lon_e6) >= MOVE_E6
            || now.saturating_sub(held.fixed_unix) >= REFRESH_SECS
    })
}

/// Record a fix if the gate above lets it through or the node is powering off
fn note(fix: Fix, forced: bool) {
    // The record is useful only with a timestamp, and an unseeded clock has none to give it
    let Some(now) = seeded_wall_clock_unix() else {
        return;
    };
    let held = LAST_KNOWN.lock(Cell::get);
    if !forced && !supersedes(held, fix, now) {
        return;
    }
    let record = LastFixRecord::new(fix.lat_e6, fix.lon_e6, fix.alt_m, now);
    // Two barriers within the same second, such as a power-off that also stops the receiver,
    // would otherwise write the same record twice.
    if held == Some(record) {
        return;
    }
    LAST_KNOWN.lock(|held| held.set(Some(record)));
    persist(StorageWrite::LastFix(record));
}
