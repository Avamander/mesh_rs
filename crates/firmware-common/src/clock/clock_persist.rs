//! Shared restore-and-refresh policy for the retained-RAM wall clock.
//!
//! The board owns the backing store: retained RAM on nRF and an `rtc_fast` record on ESP32.
//! It supplies the loaded record and a write closure, while this module determines when to restore and refresh the
//! clock.

use core::cell::Cell;

use embassy_futures::select::select;
use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_time::{Duration, Instant, Timer};
use mesh_core::reset::ResetCause;

use crate::power::reset_cause;
use crate::wall_clock::{
    Checkpoint, ClockSource, Correction, RATE_LEN, StoredRate, boot_decision, claim, maintain_discipline,
    note_temperature, seeded_wall_clock_unix, take_unsaved_rate, wait_clock_changed, wall_clock_unix,
};

/// Outcome of restoring the wall-clock checkpoint at boot
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootFacts {
    /// Cause of the last reset, as decoded by the chip crate
    pub cause: ResetCause,
    /// Warm boots since the last cold start, continued from the loaded record's count
    pub warm_boots: u16,
    /// True when a fresh-enough checkpoint seeded the wall clock at `Restored`
    pub restored: bool,
    /// Initial checkpoint to write before starting the refresh loop
    pub plant: Checkpoint,
}

impl BootFacts {
    /// Human-readable description of whether a checkpoint was restored
    #[must_use]
    pub fn verb(&self) -> &'static str {
        if self.restored {
            "restored from checkpoint"
        } else {
            "no checkpoint restored"
        }
    }
}

/// Applies the boot decision and returns the facts plus the record to plant: a fresh-enough
/// checkpoint seeds the clock at `Restored`, a cold or stale one seeds nothing and plants epoch 0.
#[must_use]
pub fn restore(loaded: Option<Checkpoint>, build_epoch: u32) -> BootFacts {
    let decision = boot_decision(loaded, build_epoch);
    let restored = decision
        .restore_epoch
        .is_some_and(|epoch| claim(epoch, ClockSource::Restored) != Correction::Hold);
    BootFacts {
        // The chip crate already decoded this boot's cause into the shared reset cause
        cause: reset_cause().unwrap_or(ResetCause::PowerOn),
        warm_boots: decision.warm_boots,
        restored,
        plant: Checkpoint {
            warm_boots: decision.warm_boots,
            epoch: seeded_wall_clock_unix().unwrap_or(0),
        },
    }
}

/// Epoch source that the periodic writer persists
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshSource {
    /// Persist only a seeded clock (UI boards), so an unsynced build-epoch drift never reads as a
    /// restored time next boot.
    Seeded,
    /// Persist the seeded clock, or the build-epoch fallback while unseeded (repeaters), which
    /// keeps advert timestamps monotonic across reboots.
    FallbackFrom(u32),
}

impl RefreshSource {
    /// The epoch to persist now, or `None` when a `Seeded` source has no seeded clock yet
    #[must_use]
    fn epoch(self) -> Option<u32> {
        match self {
            RefreshSource::Seeded => seeded_wall_clock_unix(),
            RefreshSource::FallbackFrom(build_epoch) => Some(wall_clock_unix(build_epoch)),
        }
    }
}

/// Periodic checkpoint writer: persists the clock every `period`, and at once on any sync or
/// upgrade. Never returns, so a board wraps it in a task.
///
/// `period` is evaluated before each wait so the checkpoint interval can adapt to the active power
/// mode.
/// Each pass also applies or withdraws the rate estimate and stores a changed estimate.
pub async fn refresh_loop(period: impl Fn() -> Duration, source: RefreshSource, mut write: impl FnMut(u32)) -> ! {
    let mut temperature_read: Option<Instant> = None;
    loop {
        let _ = select(Timer::after(period()), wait_clock_changed()).await;
        if let Some(epoch) = source.epoch() {
            write(epoch);
        }
        // Before the estimate's validity is maintained below, which compares the reading with the learned temperature
        if let Some(read) = TEMPERATURE_READER.lock(Cell::get)
            && temperature_read.is_none_or(|at| at.elapsed() >= TEMPERATURE_PERIOD)
        {
            temperature_read = Some(Instant::now());
            note_temperature(read());
        }
        // After the retained-RAM write, which a power loss erases
        if let Some(offer) = FLOOR_OFFER.lock(Cell::get)
            && let Some(seeded) = seeded_wall_clock_unix()
        {
            offer(seeded);
        }
        maintain_discipline();
        if let Some(rate) = take_unsaved_rate() {
            if let Some(save) = RATE_CHECKPOINT.lock(Cell::get) {
                save(&rate.encode());
            }
            if let Some(offer) = RATE_OFFER.lock(Cell::get) {
                offer(rate);
            }
        }
    }
}

type FloorOffer = Mutex<CriticalSectionRawMutex, Cell<Option<fn(u32)>>>;

/// Receives each seeded clock reading the writer persists, for a build that keeps a coarser copy
/// in flash, which survives a power loss that erases the checkpoint.
static FLOOR_OFFER: FloorOffer = Mutex::new(Cell::new(None));

/// Install the build's flash floor, once at boot
pub fn set_floor_offer(offer: fn(u32)) {
    FLOOR_OFFER.lock(|slot| slot.set(Some(offer)));
}

type RateCheckpoint = Mutex<CriticalSectionRawMutex, Cell<Option<fn(&[u8; RATE_LEN])>>>;

/// Writer of the retained rate record in the chip crate
static RATE_CHECKPOINT: RateCheckpoint = Mutex::new(Cell::new(None));

type RateOffer = Mutex<CriticalSectionRawMutex, Cell<Option<fn(StoredRate)>>>;

/// Receiver of each changed rate estimate, for a build that stores the estimate in flash
static RATE_OFFER: RateOffer = Mutex::new(Cell::new(None));

/// Restore the rate estimate from the retained record `loaded` and install `save` as the record's writer.
/// Called once at boot by the chip crate.
pub fn restore_rate(loaded: &[u8; RATE_LEN], save: fn(&[u8; RATE_LEN])) {
    if let Some(stored) = StoredRate::decode(loaded) {
        crate::wall_clock::restore_rate(stored);
    }
    RATE_CHECKPOINT.lock(|slot| slot.set(Some(save)));
}

/// Install the build's flash writer for the rate estimate, once at boot
pub fn set_rate_offer(offer: fn(StoredRate)) {
    RATE_OFFER.lock(|slot| slot.set(Some(offer)));
}

/// Interval between chip temperature readings
const TEMPERATURE_PERIOD: Duration = Duration::from_secs(600);

type TemperatureReader = Mutex<CriticalSectionRawMutex, Cell<Option<fn() -> Option<i16>>>>;

/// Chip temperature reader in whole °C, returning `None` when a reading fails
static TEMPERATURE_READER: TemperatureReader = Mutex::new(Cell::new(None));

/// Install the chip crate's temperature reader, read by the checkpoint writer every [`TEMPERATURE_PERIOD`].
/// Called once at boot.
pub fn set_temperature_reader(read: fn() -> Option<i16>) {
    TEMPERATURE_READER.lock(|slot| slot.set(Some(read)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wall_clock::{clock_source, reset_for_test, set_wall_clock_unix, test_guard};

    // Distant epochs, so restored/build/synced never overlap the ~60 s slack a live clock adds
    const BUILD: u32 = 1_500_000_000;
    const FRESH: u32 = 1_600_000_000; // newer than build, so restored
    const STALE: u32 = 1_400_000_000; // older than build, so discarded
    const SYNCED: u32 = 1_700_000_000;

    /// Sets the clock from a source above `Restored`
    fn synced() {
        set_wall_clock_unix(SYNCED, ClockSource::Network);
    }

    fn cp(warm_boots: u16, epoch: u32) -> Checkpoint {
        Checkpoint { warm_boots, epoch }
    }

    /// True if `value` is within the uptime slack above `epoch`
    fn near(value: u32, epoch: u32) -> bool {
        (epoch..epoch + 60).contains(&value)
    }

    /// Restore across cold/warm/stale boots, then refresh-source selection at every source, one
    /// function because the wall-clock statics are process-global.
    #[test]
    fn restore_and_refresh_policy() {
        let _guard = test_guard();

        // Cold boot, nothing loaded: count restarts, restore nothing, plant epoch 0
        reset_for_test();
        let facts = restore(None, BUILD);
        assert_eq!(facts.warm_boots, 0, "cold boot restarts the count");
        assert!(!facts.restored, "cold boot restores nothing");
        assert_eq!(facts.plant, cp(0, 0), "unclaimed cold boot plants epoch 0");
        assert_eq!(clock_source(), ClockSource::Unset, "cold boot leaves the clock unset");

        // Warm boot, fresh checkpoint: counts up, seeds Restored, plants the restored time
        reset_for_test();
        let facts = restore(Some(cp(4, FRESH)), BUILD);
        assert_eq!(facts.warm_boots, 5, "warm boot counts");
        assert!(facts.restored, "a fresh checkpoint restores");
        assert_eq!(facts.plant.warm_boots, 5);
        assert!(
            near(facts.plant.epoch, FRESH),
            "the plant holds the restored time, got {}",
            facts.plant.epoch
        );
        assert_eq!(
            clock_source(),
            ClockSource::Restored,
            "a fresh checkpoint claims the clock as Restored"
        );

        // Warm boot, stale checkpoint: counts, but the rollback is rejected and 0 planted
        reset_for_test();
        let facts = restore(Some(cp(2, STALE)), BUILD);
        assert_eq!(facts.warm_boots, 3, "warm boot counts even when stale");
        assert!(!facts.restored, "a stale checkpoint is discarded");
        assert_eq!(facts.plant, cp(3, 0), "a discarded restore plants epoch 0");
        assert_eq!(
            clock_source(),
            ClockSource::Unset,
            "a stale restore leaves the clock unset"
        );

        // A restore never downgrades a clock a better source holds, and plants its time forward
        reset_for_test();
        synced();
        let facts = restore(Some(cp(0, FRESH)), BUILD);
        assert!(!facts.restored, "a restore does not replace a fetched clock");
        assert!(
            near(facts.plant.epoch, SYNCED),
            "the plant holds the fetched time, got {}",
            facts.plant.epoch
        );

        // Refresh-source selection, Unset: Seeded writes nothing, FallbackFrom writes build drift
        reset_for_test();
        assert_eq!(
            RefreshSource::Seeded.epoch(),
            None,
            "an unset clock has nothing to persist under Seeded"
        );
        assert!(
            near(
                RefreshSource::FallbackFrom(BUILD)
                    .epoch()
                    .expect("fallback always yields"),
                BUILD
            ),
            "FallbackFrom persists the build-epoch clock while unset"
        );

        // Restored: both sources persist the restored time
        reset_for_test();
        assert_eq!(claim(FRESH, ClockSource::Restored), Correction::Seed);
        assert!(near(RefreshSource::Seeded.epoch().expect("seeded"), FRESH));
        assert!(near(
            RefreshSource::FallbackFrom(BUILD).epoch().expect("fallback"),
            FRESH
        ));

        // Fetched: both sources persist the fetched time
        reset_for_test();
        synced();
        assert!(near(RefreshSource::Seeded.epoch().expect("seeded"), SYNCED));
        assert!(near(
            RefreshSource::FallbackFrom(BUILD).epoch().expect("fallback"),
            SYNCED
        ));
    }
}
