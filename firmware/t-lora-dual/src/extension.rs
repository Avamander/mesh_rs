//! Additions a build makes to the bridge beyond the public image: the packet filter the engine forwards
//! through, and the console's own lines and frames.
//! The public image takes `()`, which adds neither.

use core::cell::RefCell;

use embassy_executor::{SpawnError, SpawnToken, Spawner};
use esp_hal::peripherals::UART0;
use firmware_common::BoardConfig;
use firmware_common::addon::{AddonSet, WithAddons};
use firmware_common::engine::{Engine, NoHooks};
use mesh_core::proto::meshcore::state::State;
use mesh_core::proto::meshcore::{NoFilter, PacketFilter};

/// The build's additions to [`crate::bridge::run`]
pub trait Extension {
    /// Packet filter the engine consults before it forwards a frame onto either band
    type Filter: PacketFilter + 'static;

    /// Bring the console up on UART0, with the build's vendor lines installed before it first runs
    fn spawn_console(spawner: Spawner, uart: UART0<'static>);

    /// The engine loop over this build's filter, with the add-ons of `engine`
    fn engine_loop<A: AddonSet>(
        engine: Engine<WithAddons<A, Self::Filter>>,
        state: &'static RefCell<State>,
        ingress: firmware_common::IngressReceiver,
        egress: firmware_common::EgressSender,
        tx_done: firmware_common::TxDoneReceiver,
        cfg: BoardConfig,
    ) -> impl Future<Output = ()> + 'static {
        firmware_common::addon::engine_loop(engine, state, ingress, egress, tx_done, cfg, None, NoHooks)
    }

    /// The static task of [`Extension::engine_loop`] without add-ons
    fn engine_task(
        engine: Engine<WithAddons<(), Self::Filter>>,
        state: &'static RefCell<State>,
        ingress: firmware_common::IngressReceiver,
        egress: firmware_common::EgressSender,
        tx_done: firmware_common::TxDoneReceiver,
        cfg: BoardConfig,
    ) -> Result<SpawnToken<impl Sized>, SpawnError>;
}

/// The public image: the engine forwards every eligible frame unfiltered, and the console handles
/// only the shared command set.
impl Extension for () {
    type Filter = NoFilter;

    fn spawn_console(spawner: Spawner, uart: UART0<'static>) {
        esp_common::uart::spawn(spawner, uart);
    }

    fn engine_task(
        engine: Engine<WithAddons<(), NoFilter>>,
        state: &'static RefCell<State>,
        ingress: firmware_common::IngressReceiver,
        egress: firmware_common::EgressSender,
        tx_done: firmware_common::TxDoneReceiver,
        cfg: BoardConfig,
    ) -> Result<SpawnToken<impl Sized>, SpawnError> {
        crate::tasks::engine_task(engine, state, ingress, egress, tx_done, cfg)
    }
}
