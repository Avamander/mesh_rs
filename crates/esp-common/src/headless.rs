//! Shared task channels and engine startup for headless S3 boards.
//! Board-specific hardware setup is defined in each firmware entry point.
//! [`HeadlessBoot`] owns the engine and radio channels, and has no input, UI-event or GNSS channels.

use core::cell::RefCell;

use embassy_executor::Spawner;
use embassy_executor::raw::TaskStorage;
use firmware_common::BoardConfig;
use firmware_common::addon::{AddonSet, WithAddons};
use firmware_common::engine::{Engine, EngineHooks, NoHooks};
use mesh_core::proto::meshcore::state::State;
use mesh_core::proto::meshcore::{NoFilter, PacketFilter};
use static_cell::StaticCell;

/// Task channels and long-lived engine state, owned by one static instance and accessed through [`boot`]
pub struct HeadlessBoot {
    /// Frames from the radio to the engine (payload + link metadata)
    ingress: firmware_common::IngressChannel,
    /// Frames from the engine to the radio, tagged with their TX priority
    egress: firmware_common::EgressChannel,
    /// Real key-up completions, radio to engine
    tx_done: firmware_common::TxDoneChannel,
    /// Radio setting updates from the console to the radio task
    radio_ctrl: firmware_common::RadioCtrlChannel,
    /// Commands from companion transports, panels and background tasks to the engine
    cmds: firmware_common::CompanionCmdChannel,
    /// Shared engine [`State`] cell stepped by the engine task and read by the room status panel
    engine_state: StaticCell<RefCell<State>>,
}

impl HeadlessBoot {
    const fn new() -> HeadlessBoot {
        HeadlessBoot {
            ingress: firmware_common::IngressChannel::new(),
            egress: firmware_common::EgressChannel::new(),
            tx_done: firmware_common::TxDoneChannel::new(),
            radio_ctrl: firmware_common::RadioCtrlChannel::new(),
            cmds: firmware_common::CompanionCmdChannel::new(),
            engine_state: StaticCell::new(),
        }
    }

    #[must_use]
    pub fn ingress_sender(&'static self) -> firmware_common::IngressSender {
        self.ingress.sender()
    }

    #[must_use]
    pub fn ingress_receiver(&'static self) -> firmware_common::IngressReceiver {
        self.ingress.receiver()
    }

    #[must_use]
    pub fn egress_sender(&'static self) -> firmware_common::EgressSender {
        self.egress.sender()
    }

    #[must_use]
    pub fn egress_receiver(&'static self) -> firmware_common::EgressReceiver {
        self.egress.receiver()
    }

    #[must_use]
    pub fn tx_done_sender(&'static self) -> firmware_common::TxDoneSender {
        self.tx_done.sender()
    }

    #[must_use]
    pub fn tx_done_receiver(&'static self) -> firmware_common::TxDoneReceiver {
        self.tx_done.receiver()
    }

    #[must_use]
    pub fn radio_ctrl_sender(&'static self) -> firmware_common::RadioCtrlSender {
        self.radio_ctrl.sender()
    }

    #[must_use]
    pub fn radio_ctrl_receiver(&'static self) -> firmware_common::RadioCtrlReceiver {
        self.radio_ctrl.receiver()
    }

    #[must_use]
    pub fn cmd_sender(&'static self) -> firmware_common::CompanionCmdSender {
        self.cmds.sender()
    }

    #[must_use]
    pub fn cmd_receiver(&'static self) -> firmware_common::CompanionCmdReceiver {
        self.cmds.receiver()
    }

    /// Initialize the static engine [`State`] cell and return a shared [`RefCell`] reference
    #[must_use]
    pub fn init_engine_state(&'static self, state: State) -> &'static RefCell<State> {
        self.engine_state.init(RefCell::new(state))
    }

    /// The engine loop on this [`HeadlessBoot`]'s channels, with the add-ons of `engine` beside `hooks`
    pub fn engine_loop<A: AddonSet, F: PacketFilter + 'static, H: EngineHooks + 'static>(
        &'static self,
        engine: Engine<WithAddons<A, F>>,
        state: &'static RefCell<State>,
        cfg: BoardConfig,
        hooks: H,
    ) -> impl Future<Output = ()> + 'static {
        firmware_common::addon::engine_loop(
            engine,
            state,
            self.ingress_receiver(),
            self.egress_sender(),
            self.tx_done_receiver(),
            cfg,
            Some(self.cmd_receiver()),
            hooks,
        )
    }

    /// Spawn [`Self::engine_loop`] without add-ons, a packet filter or engine hooks as a static task
    pub fn spawn_engine(
        &'static self,
        spawner: Spawner,
        engine: Engine<WithAddons<(), NoFilter>>,
        state: &'static RefCell<State>,
        cfg: BoardConfig,
    ) {
        spawner.spawn(engine_task(engine, state, cfg).expect("spawn engine"));
    }
}

/// Step the engine on the shared channels, without add-ons, a packet filter or engine hooks
#[embassy_executor::task]
async fn engine_task(engine: Engine<WithAddons<(), NoFilter>>, state: &'static RefCell<State>, cfg: BoardConfig) {
    boot().engine_loop(engine, state, cfg, NoHooks).await
}

/// Spawn the engine loop that `engine_loop` returns, in task storage allocated on the internal heap.
/// The type of a loop with add-ons depends on the set, so it cannot be a static task.
///
/// # Panics
/// If the task storage does not fit in the internal heap.
pub fn spawn_engine_loop<L: Future<Output = ()> + 'static>(spawner: Spawner, engine_loop: impl FnOnce() -> L) {
    let storage: &'static TaskStorage<L> = alloc::boxed::Box::leak(
        crate::psram::internal_box_with(TaskStorage::new).expect("the engine task did not fit in internal heap"),
    );
    spawner.spawn(storage.spawn(engine_loop).expect("spawn engine"));
}

static HEADLESS: HeadlessBoot = HeadlessBoot::new();

/// Shared [`HeadlessBoot`] used by board tasks
#[must_use]
pub fn boot() -> &'static HeadlessBoot {
    &HEADLESS
}
