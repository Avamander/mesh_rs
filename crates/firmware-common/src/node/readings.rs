//! Table of the scalar values that measuring tasks publish for the node's telemetry.
//!
//! The engine loop adds the table to the self-telemetry, which supplies telemetry replies, subscription pushes and the
//! minimum, maximum and average history.
//! An entry is one CayenneLPP type on one channel.
//! Channel 1 is the node itself, and an external sensor uses a channel from 2.

use core::cell::RefCell;

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use mesh_core::budget::PUBLISHED_READINGS;
use mesh_core::proto::meshcore::response::{InvalidReading, LPP_VOLTAGE, Reading, TELEM_CHANNEL_SELF};
use portable_atomic::{AtomicU32, Ordering};

/// The published readings, in the order they were first published
pub type Readings = heapless::Vec<Reading, PUBLISHED_READINGS>;

static TABLE: Mutex<CriticalSectionRawMutex, RefCell<Readings>> = Mutex::new(RefCell::new(Readings::new()));

/// Count of table changes, so a reader detects a change without comparing entries
static VERSION: AtomicU32 = AtomicU32::new(0);

/// Raised on a change of the table or of the power source, for the engine loop
static CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Reason [`publish`] rejects a reading
#[derive(Copy, Clone, PartialEq, Eq, Debug, defmt::Format)]
pub enum PublishError {
    /// The type is not a known scalar CayenneLPP type
    UnknownType,
    /// Channel 0 marks the end of the telemetry, and the voltage on channel 1 is the node's battery
    ReservedChannel,
    /// The value does not fit its type, and any earlier value of the entry is withdrawn
    OutOfRange,
    /// The table has no free entry
    Full,
}

/// Publish the value of `type_id` on `channel`, replacing the entry's earlier value.
/// `raw` is in the type's wire unit, such as 0.1 °C for a temperature.
///
/// # Errors
/// [`PublishError`] when the reading is not stored.
pub fn publish(channel: u8, type_id: u8, raw: i64) -> Result<(), PublishError> {
    if channel == 0 || (channel == TELEM_CHANNEL_SELF && type_id == LPP_VOLTAGE) {
        return Err(PublishError::ReservedChannel);
    }
    let reading = Reading::new(channel, type_id, raw).map_err(|error| match error {
        InvalidReading::UnknownType => PublishError::UnknownType,
        InvalidReading::OutOfRange => {
            withdraw(channel, type_id);
            PublishError::OutOfRange
        }
    })?;
    let changed = TABLE.lock(|table| {
        let mut table = table.borrow_mut();
        if let Some(entry) = table
            .iter_mut()
            .find(|r| r.channel == channel && r.type_id == type_id)
        {
            let changed = *entry != reading;
            *entry = reading;
            return Ok(changed);
        }
        table.push(reading).map(|()| true).map_err(|_| PublishError::Full)
    })?;
    if changed {
        note_change();
    }
    Ok(())
}

/// Remove the value of `type_id` on `channel`, for a source that can no longer measure it
pub fn withdraw(channel: u8, type_id: u8) {
    let removed = TABLE.lock(|table| {
        let mut table = table.borrow_mut();
        let before = table.len();
        table.retain(|r| r.channel != channel || r.type_id != type_id);
        table.len() != before
    });
    if removed {
        note_change();
    }
}

/// Copy of the published readings
#[must_use]
pub fn snapshot() -> Readings {
    TABLE.lock(|table| table.borrow().clone())
}

/// The published value of `type_id` on `channel`, `None` when there is none
#[must_use]
pub fn get(channel: u8, type_id: u8) -> Option<Reading> {
    TABLE.lock(|table| {
        table
            .borrow()
            .iter()
            .find(|r| r.channel == channel && r.type_id == type_id)
            .cloned()
    })
}

/// Count of table changes since boot.
/// Read it before [`snapshot`], so that a change between the two calls is detected on the next comparison.
#[must_use]
pub fn version() -> u32 {
    VERSION.load(Ordering::Relaxed)
}

/// Wait for a change of the table or of the power source after the previous wait returned.
/// The signal wakes one waiter, which is the engine loop.
pub fn wait_changed() -> impl Future<Output = ()> {
    CHANGED.wait()
}

/// Wake the engine loop after the board's power source changed
pub fn note_supply_change() {
    CHANGED.signal(());
}

fn note_change() {
    VERSION.fetch_add(1, Ordering::Relaxed);
    CHANGED.signal(());
}
