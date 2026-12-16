//! The node's own battery and fix readings, published to the engine as self-telemetry

use alloc::vec::Vec;
use core::cell::RefCell;

use mesh_core::proto::meshcore::response::SelfTelemetry;
use mesh_core::proto::meshcore::state::State;
use mesh_core::proto::meshcore::{Command, NodeSetting};
use mesh_core::{Input, Output};

use mesh_core::proto::meshcore::PacketFilter;

use super::{Engine, EngineHooks, Proto};

/// Readings published by the last refresh, so a reading that has not changed is not issued again
#[derive(PartialEq, Eq)]
pub(super) struct SelfReadings {
    battery_mv: Option<u16>,
    fix: Option<crate::position::Fix>,
    /// [`crate::readings::version`] of the published readings
    published: u32,
}

/// The node's cell voltage as its gauge last published it, `None` before the first sample
#[must_use]
pub fn self_battery_mv() -> Option<u16> {
    crate::battery::latest_mv()
}

/// Publishes battery voltage, the node's fix, the hooks' further records and the published readings as self-telemetry,
/// and passes the position to the advert builder.
/// Skipped when the readings are the same as the last pass.
/// Answers `GET_TELEMETRY_DATA` and feeds telemetry history.
pub(super) fn refresh_self_readings<F: PacketFilter, H: EngineHooks>(
    engine: &mut Engine<F>,
    state: &RefCell<State>,
    now: u64,
    last: &mut Option<SelfReadings>,
    hooks: &mut H,
    outputs: &mut Vec<Output<Proto<F>>>,
) {
    let moved = hooks.telemetry_moved();
    let readings = SelfReadings {
        battery_mv: self_battery_mv(),
        fix: crate::position::current(),
        published: crate::readings::version(),
    };
    if !moved && last.as_ref() == Some(&readings) {
        return;
    }
    // The self-voltage record is mandatory, so it holds 0 until the first sample
    let mut telemetry = SelfTelemetry::from_battery_mv(readings.battery_mv.unwrap_or(0));
    if let Some(fix) = readings.fix {
        telemetry = telemetry.with_location(fix.lat_e6, fix.lon_e6, fix.alt_m);
    }
    // The advert reads this rather than the telemetry record, and only when the node's policy
    // shares its position.
    // A fix that ages out clears it, and the advert uses the client-set location.
    if last
        .as_ref()
        .map_or(readings.fix.is_some(), |prev| prev.fix != readings.fix)
    {
        engine.handle(
            &mut *state.borrow_mut(),
            Input::AppCmd {
                cmd: Command::Configure(NodeSetting::SensedLocation(
                    readings.fix.map(|fix| (fix.lat_e6, fix.lon_e6)),
                )),
                now,
            },
            outputs,
        );
    }
    let mut telemetry = hooks.extend_telemetry(telemetry);
    let published = crate::readings::snapshot();
    telemetry.extra.reserve_exact(published.len());
    for reading in published {
        telemetry = telemetry.with_scalar(reading);
    }
    *last = Some(readings);
    engine.handle(
        &mut *state.borrow_mut(),
        Input::AppCmd {
            cmd: Command::UpdateTelemetry(Some(telemetry)),
            now,
        },
        outputs,
    );
}
