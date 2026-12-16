//! Additions of a build to the node beyond the public image: the packet filter, the console's own
//! lines and frames, the records and storage requests the store serves for them, the engine and
//! radio hooks, and the uplinks that run over the network link.
//! The public image takes `()`, which adds none of these.

use core::cell::RefCell;

use embassy_executor::{SpawnError, SpawnToken, Spawner};
use embassy_net::Stack;
use esp_hal::peripherals::UART0;
use firmware_common::BoardConfig;
use firmware_common::addon::{AddonSet, WithAddons};
use firmware_common::engine::{Engine, NoHooks};
use firmware_common::flash_store::Stores;
use firmware_common::flash_window::Snapshot;
use firmware_common::store_task::BootExt;
use mesh_core::proto::meshcore::state::State;
use mesh_core::proto::meshcore::{NoFilter, PacketFilter};

use crate::flash::Flash;
use crate::led::Led;
use crate::radio;

/// The build's additions to [`crate::node::run`]
pub trait Extension {
    /// Packet filter the engine consults before it forwards a frame
    type Filter: PacketFilter + 'static;
    /// Stored records specific to this build, read at boot with the shared records
    type Records: BootExt + 'static;

    /// Bring the console up on UART0, with the build's vendor lines installed before it first runs
    fn spawn_console(spawner: Spawner, uart: UART0<'static>);

    /// Restore [`Records`](Extension::Records) and initialize build-specific task state.
    /// Called after the node opens and before the engine first steps.
    fn restore(records: &mut Self::Records, filter: &mut Self::Filter);

    /// The flash storage task handling this build's storage requests
    fn storage_task(
        flash: Flash,
        stores: Result<Stores, ()>,
        health: Snapshot,
    ) -> Result<SpawnToken<impl Sized>, SpawnError>;

    /// The radio task over [`crate::tasks::run_radio`] with the build's radio hooks
    #[allow(
        clippy::too_many_arguments,
        reason = "an embassy task takes each channel end and reader the radio loop owns"
    )]
    fn radio_task(
        sched: radio::Sched,
        rssi: radio::Rssi,
        cfg: BoardConfig,
        ingress: firmware_common::IngressSender,
        egress: firmware_common::EgressReceiver,
        tx_done: firmware_common::TxDoneSender,
        led: Led,
        radio_ctrl: firmware_common::RadioCtrlReceiver,
    ) -> Result<SpawnToken<impl Sized>, SpawnError>;

    /// The engine loop on the headless channels over this build's filter and engine hooks, with the add-ons of `engine`
    fn engine_loop<A: AddonSet>(
        engine: Engine<WithAddons<A, Self::Filter>>,
        state: &'static RefCell<State>,
        cfg: BoardConfig,
    ) -> impl Future<Output = ()> + 'static;

    /// Spawn [`Extension::engine_loop`] without add-ons as a static task
    fn spawn_engine(
        spawner: Spawner,
        engine: Engine<WithAddons<(), Self::Filter>>,
        state: &'static RefCell<State>,
        cfg: BoardConfig,
    );

    /// Spawn the build's uplinks over the link's stack, before any of them has an address
    fn spawn_uplinks(
        spawner: Spawner,
        stack: Stack<'static>,
        state: &'static RefCell<State>,
        key: [u8; 32],
        name: &'static str,
    );

    /// Spawn the build's firmware updates over the link's stack, `seed` being the update sessions'
    /// handshake randomness.
    fn spawn_updates(spawner: Spawner, stack: Stack<'static>, seed: u64);
}

/// The public image: the engine forwards every eligible frame unfiltered, the console handles only
/// the shared command set, and the store keeps only the shared records.
impl Extension for () {
    type Filter = NoFilter;
    type Records = ();

    fn spawn_console(spawner: Spawner, uart: UART0<'static>) {
        esp_common::uart::spawn(spawner, uart);
    }

    fn restore(_records: &mut (), _filter: &mut NoFilter) {}

    fn storage_task(
        flash: Flash,
        stores: Result<Stores, ()>,
        health: Snapshot,
    ) -> Result<SpawnToken<impl Sized>, SpawnError> {
        esp_common::storage::storage_task(flash, stores, health)
    }

    fn radio_task(
        sched: radio::Sched,
        rssi: radio::Rssi,
        cfg: BoardConfig,
        ingress: firmware_common::IngressSender,
        egress: firmware_common::EgressReceiver,
        tx_done: firmware_common::TxDoneSender,
        led: Led,
        radio_ctrl: firmware_common::RadioCtrlReceiver,
    ) -> Result<SpawnToken<impl Sized>, SpawnError> {
        crate::tasks::radio_task(sched, rssi, cfg, ingress, egress, tx_done, led, radio_ctrl)
    }

    fn engine_loop<A: AddonSet>(
        engine: Engine<WithAddons<A, NoFilter>>,
        state: &'static RefCell<State>,
        cfg: BoardConfig,
    ) -> impl Future<Output = ()> + 'static {
        esp_common::headless::boot().engine_loop(engine, state, cfg, NoHooks)
    }

    fn spawn_engine(
        spawner: Spawner,
        engine: Engine<WithAddons<(), NoFilter>>,
        state: &'static RefCell<State>,
        cfg: BoardConfig,
    ) {
        esp_common::headless::boot().spawn_engine(spawner, engine, state, cfg);
    }

    fn spawn_uplinks(
        _spawner: Spawner,
        _stack: Stack<'static>,
        _state: &'static RefCell<State>,
        _key: [u8; 32],
        _name: &'static str,
    ) {
    }

    fn spawn_updates(_spawner: Spawner, _stack: Stack<'static>, _seed: u64) {}
}
