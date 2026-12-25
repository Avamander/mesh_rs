//! Interface through which a board's additional services attach to the engine loop

use embassy_time::Instant;
use mesh_core::proto::meshcore::response::SelfTelemetry;
use mesh_core::proto::meshcore::state::State;
use mesh_core::proto::meshcore::{Command, Event, GroupChannel};

use crate::fanout::UiSender;

/// Optional services a board attaches to the engine loop.
/// Every method defaults to nothing, so a loop run with [`NoHooks`] compiles none of them.
pub trait EngineHooks {
    /// Event type that the loop's panel sink receives, built from each delivered event
    type PanelEvent: From<Event> + 'static;

    /// A channel was installed by name in `slot`, for whatever else lists the node's channels.
    /// `panel` is the loop's panel sink where one is attached.
    fn channel_configured<const U: usize>(
        &mut self,
        _panel: Option<UiSender<Self::PanelEvent, U>>,
        _slot: u8,
        _name: &[u8],
        _channel: &GroupChannel,
    ) {
    }

    /// Observe an app command together with the pre-step state before the engine processes the command.
    /// A text message addressed to the 6-byte key prefix of a flash-only contact is passed again as
    /// [`Command::SendText`] with the full key once the contact is loaded from flash.
    fn on_command(&mut self, _state: &State, _cmd: &Command) {}

    /// A delivered event, received frames included as `RawRxLog`, passed with the state its step
    /// produced before the event fans out.
    /// Faults the loop serves itself are never passed.
    fn on_event(&mut self, _state: &State, _ev: &Event) {}

    /// Runs after every step with the state it left, including steps that armed no timer
    fn on_step(&mut self, _state: &State) {}

    /// Time the loop wakes at the latest for another step, read after each one.
    /// A time that has passed wakes the loop again at once, so [`on_step`](Self::on_step) has to move it.
    fn next_due(&mut self) -> Option<Instant> {
        None
    }

    /// The next command the hooks have for the engine, taken at most once per wake and stepped like an app command.
    /// Commands left over need a [`next_due`](Self::next_due) for the following wake.
    fn next_command(&mut self, _state: &State) -> Option<Command> {
        None
    }

    /// Whether the readings [`EngineHooks::extend_telemetry`] appends changed since it last ran,
    /// which re-issues the self-telemetry even when the battery and the fix are unchanged.
    fn telemetry_moved(&mut self) -> bool {
        false
    }

    /// Appends the board's further records to the node's self-telemetry
    fn extend_telemetry(&mut self, telemetry: SelfTelemetry) -> SelfTelemetry {
        telemetry
    }
}

/// An engine loop with nothing attached, whose panel sink would receive the events unwrapped
pub struct NoHooks;

impl EngineHooks for NoHooks {
    type PanelEvent = Event;
}
