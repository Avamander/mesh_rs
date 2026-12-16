//! Past scalar readings of the node's telemetry, summarized for GET_AVG_MIN_MAX

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::{Component, MmaRecord, Reading, Record, SelfTelemetry, be_int, encode_record, lpp_spec, self_voltage};
use crate::proto::meshcore::reader::Reader;
use crate::types::Instant;

/// Number of telemetry readings a summary covers, the current one included
pub const MAX_TELEMETRY_HISTORY: usize = 60;

/// Number of past readings stored
const CAP: usize = MAX_TELEMETRY_HISTORY - 1;

/// Archived scalar readings active until `replaced_at`
#[derive(Debug)]
struct PastReadings {
    /// Encoded scalar CayenneLPP records, excluding battery voltage
    scalars: Box<[u8]>,
    /// Uptime in seconds when these readings were replaced
    replaced_at: u32,
    /// Battery voltage in 0.01 V, or 0 when no battery sample was recorded
    battery: u16,
}

const _: () = assert!(size_of::<PastReadings>() <= size_of::<Box<[u8]>>() + 8);

/// Chronological history of past scalar telemetry readings, oldest first
#[derive(Debug, Default)]
pub struct TelemetryHistory {
    entries: Vec<PastReadings>,
    /// Start of the oldest stored interval, in uptime seconds
    start: u32,
}

impl TelemetryHistory {
    /// Archive `replaced` as the telemetry active until `now`, or `None` for a gap with no telemetry.
    /// Identical consecutive readings extend the newest entry, and intervals shorter than one second are skipped.
    pub fn retire(&mut self, replaced: Option<&SelfTelemetry>, now: Instant) {
        let now = uptime_secs(now);
        let mut battery = 0;
        let mut scalars = Vec::new();
        if let Some(telemetry) = replaced {
            battery = telemetry.battery_mv / 10;
            for record in telemetry.extra.iter().filter(|r| r.as_scalar().is_some()) {
                encode_record(&mut scalars, record);
            }
        }
        if self.entries.is_empty() && battery == 0 && scalars.is_empty() {
            self.start = now;
            return;
        }
        if now <= self.current_since() {
            return;
        }
        if let Some(newest) = self.entries.last_mut()
            && newest.battery == battery
            && *newest.scalars == *scalars
        {
            newest.replaced_at = now;
            return;
        }
        if self.entries.len() >= CAP {
            self.start = self.entries.remove(0).replaced_at;
        }
        // Pre-allocate all `CAP` slots once because battery changes fill `entries`
        self.entries.reserve_exact(CAP - self.entries.len());
        self.entries.push(PastReadings {
            scalars: scalars.into_boxed_slice(),
            replaced_at: now,
            battery,
        });
    }

    /// Compute min, max and time-weighted average of scalar readings in `[now - start_secs_ago, now - end_secs_ago)`.
    /// `current` is the active telemetry at `now`.
    /// Divergence: values are weighted by duration in seconds, whereas upstream averages fixed-interval samples.
    /// Divergence: channels with no samples in the window are omitted, whereas upstream encodes NaN.
    #[must_use]
    pub fn summarize(
        &self,
        current: Option<&SelfTelemetry>,
        now: Instant,
        start_secs_ago: u32,
        end_secs_ago: u32,
    ) -> Vec<MmaRecord> {
        // Include the current second in the half-open interval `[from, to)`
        let now_end = uptime_secs(now).saturating_add(1);
        let from = now_end.saturating_sub(start_secs_ago);
        let to = now_end.saturating_sub(end_secs_ago);
        let overlap = |since: u32, until: u32| until.min(to).saturating_sub(since.max(from));

        let mut series = Vec::new();
        let secs = overlap(self.current_since(), now_end);
        if let Some(telemetry) = current {
            add(&mut series, battery_reading(telemetry.battery_mv / 10), secs);
            for reading in telemetry.extra.iter().filter_map(Record::as_scalar) {
                add(&mut series, Some(reading.clone()), secs);
            }
        }
        for (i, entry) in self.entries.iter().enumerate().rev() {
            let since = i
                .checked_sub(1)
                .map_or(self.start, |older| self.entries[older].replaced_at);
            let secs = overlap(since, entry.replaced_at);
            add(&mut series, battery_reading(entry.battery), secs);
            for reading in scalar_readings(&entry.scalars) {
                add(&mut series, Some(reading), secs);
            }
        }
        series
            .into_iter()
            .map(|mut s| {
                s.record.avg.raw = s.total / s.secs;
                s.record
            })
            .collect()
    }

    /// Start of the current telemetry interval, in uptime seconds
    fn current_since(&self) -> u32 {
        self.entries.last().map_or(self.start, |newest| newest.replaced_at)
    }
}

/// Running summary for one channel and CayenneLPP type
struct Series {
    /// Accumulated min/max record (`avg` is finalized in `summarize`)
    record: MmaRecord,
    /// Duration-weighted sum of raw values (`sum(raw * secs)`)
    total: i64,
    secs: i64,
}

/// Accumulate `reading` weighted by `secs` seconds, ignoring `None` or zero duration
fn add(series: &mut Vec<Series>, reading: Option<Reading>, secs: u32) {
    let Some(reading) = reading.filter(|_| secs > 0) else {
        return;
    };
    let secs = i64::from(secs);
    let raw = reading.raw;
    if let Some(s) = series
        .iter_mut()
        .find(|s| s.record.channel == reading.channel && s.record.type_id == reading.type_id)
    {
        s.record.min.raw = s.record.min.raw.min(raw);
        s.record.max.raw = s.record.max.raw.max(raw);
        s.total += raw * secs;
        s.secs += secs;
        return;
    }
    let value = Component {
        raw,
        divisor: reading.divisor,
    };
    series.push(Series {
        record: MmaRecord {
            channel: reading.channel,
            type_id: reading.type_id,
            min: value.clone(),
            max: value.clone(),
            avg: value,
        },
        total: raw * secs,
        secs,
    });
}

/// Returns the self-voltage reading, or `None` when `raw` is 0 (no battery sample)
fn battery_reading(raw: u16) -> Option<Reading> {
    (raw != 0).then(|| self_voltage(raw))
}

/// Decode scalar CayenneLPP records from `lpp`
fn scalar_readings(lpp: &[u8]) -> impl Iterator<Item = Reading> + '_ {
    let mut r = Reader::new(lpp);
    core::iter::from_fn(move || {
        let channel = r.u8().ok()?;
        let type_id = r.u8().ok()?;
        let (size, divisor, signed) = lpp_spec(type_id)?;
        Some(Reading {
            channel,
            type_id,
            raw: be_int(r.take(size).ok()?, signed),
            divisor,
        })
    })
}

/// Convert monotonic milliseconds to whole seconds
fn uptime_secs(now: Instant) -> u32 {
    u32::try_from(now / 1000).unwrap_or(u32::MAX)
}
