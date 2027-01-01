//! Additions a build makes to the repeater beyond the public image: the packet filter the engine forwards
//! through, its stored records, and the console's lines and frames.
//! The public image takes `()`, which adds none of them.

use core::cell::RefCell;

use embassy_executor::{SpawnError, SpawnToken, Spawner};
use esp_common::flash::Flash;
use esp_hal::peripherals::UART0;
use firmware_common::BoardConfig;
use firmware_common::addon::{AddonSet, WithAddons};
use firmware_common::engine::{Engine, NoHooks};
use firmware_common::flash_store::Stores;
use firmware_common::flash_window::Snapshot;
use firmware_common::store_task::BootExt;
use mesh_core::proto::meshcore::state::State;
use mesh_core::proto::meshcore::{NoFilter, PacketFilter};

/// The build's additions to [`crate::repeater::run`]
pub trait Extension {
    /// Packet filter the engine consults before it forwards a frame
    type Filter: PacketFilter + 'static;
    /// Stored records specific to this build, read at boot with the shared records
    type Records: BootExt + 'static;

    /// Restore [`Records`](Extension::Records) after the node opens and before the engine first steps
    fn restore(records: &mut Self::Records, filter: &mut Self::Filter);

    /// The flash storage task handling this build's storage requests
    fn storage_task(
        flash: Flash,
        stores: Result<Stores, ()>,
        health: Snapshot,
    ) -> Result<SpawnToken<impl Sized>, SpawnError>;

    /// Bring the console up on UART0, with the build's vendor lines installed before it first runs
    fn spawn_console(spawner: Spawner, uart: UART0<'static>);

    /// The engine loop over this build's filter and engine hooks, with the add-ons of `engine`
    fn engine_loop<A: AddonSet>(
        engine: Engine<WithAddons<A, Self::Filter>>,
        state: &'static RefCell<State>,
        ingress: firmware_common::IngressReceiver,
        egress: firmware_common::EgressSender,
        tx_done: firmware_common::TxDoneReceiver,
        cfg: BoardConfig,
    ) -> impl Future<Output = ()> + 'static;

    /// The static task of [`Extension::engine_loop`] without add-ons
    fn engine_task(
        engine: Engine<WithAddons<(), Self::Filter>>,
        state: &'static RefCell<State>,
        ingress: firmware_common::IngressReceiver,
        egress: firmware_common::EgressSender,
        tx_done: firmware_common::TxDoneReceiver,
        cfg: BoardConfig,
    ) -> Result<SpawnToken<impl Sized>, SpawnError>;

    /// Receiver switch for the power loop, `None` in a build without a GNSS receiver
    fn gnss() -> Option<firmware_common::power::GnssSwitch> {
        None
    }
}

/// The public image: the engine forwards every eligible frame unfiltered, the store holds only the
/// shared records, and the console handles only the shared command set.
impl Extension for () {
    type Filter = NoFilter;
    type Records = ();

    fn restore(_records: &mut (), _filter: &mut NoFilter) {}

    fn storage_task(
        flash: Flash,
        stores: Result<Stores, ()>,
        health: Snapshot,
    ) -> Result<SpawnToken<impl Sized>, SpawnError> {
        esp_common::storage::storage_task(flash, stores, health)
    }

    fn spawn_console(spawner: Spawner, uart: UART0<'static>) {
        esp_common::uart::spawn(spawner, uart);
    }

    fn engine_loop<A: AddonSet>(
        engine: Engine<WithAddons<A, NoFilter>>,
        state: &'static RefCell<State>,
        ingress: firmware_common::IngressReceiver,
        egress: firmware_common::EgressSender,
        tx_done: firmware_common::TxDoneReceiver,
        cfg: BoardConfig,
    ) -> impl Future<Output = ()> + 'static {
        firmware_common::addon::engine_loop(engine, state, ingress, egress, tx_done, cfg, None, NoHooks)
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
