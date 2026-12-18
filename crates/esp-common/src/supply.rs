//! Power-source detection from a board's external-power pin and an optional charger DONE pin.
//!
//! The external-power pin separates `Battery` from external supply.
//! A charger DONE pin separates `Charging` from `Plugged`, and without one external supply is `Plugged`.
//! The result updates the battery indicator and the power policy, which treats `Battery` as the only source that
//! permits reduced-power operation under `Auto`.

use embassy_time::with_timeout;
use esp_hal::gpio::{Input, Level};
use firmware_common::power::{Cadence, PowerSource, note_power_source, period};

/// Sampling interval in each power mode.
/// Edges on the external-power pin end the wait early.
const CADENCE: Cadence = Cadence::new(2_000, 10_000, 10_000);

/// Charger DONE pin with the level at which the charger reports a finished charge
pub struct ChargeDone {
    pub pin: Input<'static>,
    pub done: Level,
}

/// Supply pins of a board
pub struct SupplyPins {
    pub external: Input<'static>,
    /// Level of `external` while external power is present
    pub present: Level,
    pub charge_done: Option<ChargeDone>,
}

impl SupplyPins {
    fn source(&self) -> PowerSource {
        if self.external.level() != self.present {
            return PowerSource::Battery;
        }
        match &self.charge_done {
            Some(charger) if charger.pin.level() != charger.done => PowerSource::Charging,
            _ => PowerSource::Plugged,
        }
    }
}

/// Sample the supply pins and publish power-source changes.
///
/// Publish only changes because [`note_power_source`] wakes the power task.
#[embassy_executor::task]
pub async fn watch(mut pins: SupplyPins) -> ! {
    let mut reported: Option<PowerSource> = None;
    loop {
        let source = pins.source();
        if reported != Some(source) {
            reported = Some(source);
            defmt::info!("supply: {}", source.as_u8());
            note_power_source(source);
        }
        let _ = with_timeout(period(CADENCE), pins.external.wait_for_any_edge()).await;
    }
}
