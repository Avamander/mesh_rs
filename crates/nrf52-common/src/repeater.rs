//! Shared startup and task wiring for nRF52 repeaters and sensor nodes without a companion, using an SX1262.
//! The role is the one in the board's [`BoardConfig`].
//!
//! The board crate initializes the HAL, claims its schematic-specific pins, and passes the required resources in
//! [`Repeater`].
//! Peripherals not consumed by this module remain with the board.
//! The build selects the store: an external QSPI NOR part with `qspi-store`, or a window of internal flash between the
//! app slot and the identity page with `internal-store`.
//! A firmware update writes only the app slot, so it preserves the store and the identity page.

use alloc::boxed::Box;
use alloc::format;
use core::cell::RefCell;
use core::convert::Infallible;
use core::marker::PhantomData;

use embassy_executor::raw::TaskStorage;
use embassy_executor::{SpawnError, SpawnToken, Spawner};
use embassy_nrf::nvmc::Nvmc;
use embassy_nrf::{Peri, peripherals};
use embassy_sync::channel::Channel;
use embedded_hal::digital::OutputPin;
use firmware_common::BoardConfig;
use firmware_common::addon::{AddonSet, EngineSpawner, WithAddons};
use firmware_common::boot::AddonRecords;
use firmware_common::clock_persist::RefreshSource;
use firmware_common::engine::{Engine, NoHooks};
use firmware_common::flash_store::Stores;
use firmware_common::flash_window::Snapshot;
use firmware_common::store_task::{BootExt, Mounted};
use mesh_core::proto::meshcore::state::State;
use mesh_core::proto::meshcore::{NoFilter, PacketFilter};
use static_cell::StaticCell;

#[cfg(feature = "internal-store")]
use crate::internal_store as store_owner;
#[cfg(feature = "qspi-store")]
use crate::storage as store_owner;
use crate::sx1262::{Module, Pins, Radio, SpiDev};
use crate::usb::{Console, ConsoleIrqs};

#[cfg(all(feature = "qspi-store", feature = "internal-store"))]
compile_error!("nrf52-common/repeater runs over one store, so enable either qspi-store or internal-store, not both");
#[cfg(not(any(feature = "qspi-store", feature = "internal-store")))]
compile_error!("nrf52-common/repeater needs a store, so enable either qspi-store or internal-store");

/// Store parameters a board passes in [`Repeater::store`], the QSPI NOR part itself on this build
#[cfg(feature = "qspi-store")]
pub type Store = crate::qspi_nor::Flash;
/// Store parameters a board passes in [`Repeater::store`], the internal-flash locations on this build
#[cfg(feature = "internal-store")]
pub type Store = crate::internal_store::Layout;

/// Flash owner passed to the storage task, the QSPI NOR part on this build
#[cfg(feature = "qspi-store")]
pub type StoreFlash = crate::qspi_nor::Flash;
/// Flash owner passed to the storage task, the internal flash of the store and the identity page on this build
#[cfg(feature = "internal-store")]
pub type StoreFlash = crate::internal_store::Flash;

/// Frames from the radio to the engine (payload + link metadata)
static INGRESS: firmware_common::IngressChannel = Channel::new();
/// Frames from the engine to the radio, tagged with their TX priority
static EGRESS: firmware_common::EgressChannel = Channel::new();
/// Real key-up completions, radio to engine
static TX_DONE: firmware_common::TxDoneChannel = Channel::new();
/// Control messages to the radio task: a listen-before-talk change from the admin CLI, or the power off's sleep request
static RADIO_CTRL: firmware_common::RadioCtrlChannel = Channel::new();
/// The engine's `State`, held in a `'static` cell for the spawned engine task
static ENGINE_STATE: StaticCell<RefCell<State>> = StaticCell::new();

/// Build-specific additions to the repeater beyond the public image: the packet filter, engine hooks,
/// console commands and frames, and extra store records and storage requests.
/// The public image uses `()` as a no-op `Extension`.
pub trait Extension {
    /// Packet filter the engine consults before it forwards a frame
    type Filter: PacketFilter + 'static;
    /// Stored records specific to this build, read at boot with the shared records
    type Records: BootExt + 'static;
    /// Radio loop hooks of this build
    type RadioHooks: firmware_common::radio::RadioHooks + 'static;

    /// Bring the USB console up, with the build's vendor lines installed before it first runs
    fn spawn_console(
        spawner: Spawner,
        usbd: Peri<'static, peripherals::USBD>,
        irqs: impl ConsoleIrqs,
        console: Console,
    );

    /// Restore [`Records`](Extension::Records) after the node opens and before the engine first steps
    fn restore(records: &mut Self::Records, filter: &mut Self::Filter, node_name: &str);

    /// The storage task handling this build's storage requests
    fn storage_task(
        flash: StoreFlash,
        stores: Result<Stores, ()>,
        health: Snapshot,
    ) -> Result<SpawnToken<impl Sized>, SpawnError>;

    /// The engine loop over this build's filter and hooks, with the add-ons of `engine` and the panel's commands
    fn engine_loop<A: AddonSet>(
        engine: Engine<WithAddons<A, Self::Filter>>,
        state: &'static RefCell<State>,
        ingress: firmware_common::IngressReceiver,
        egress: firmware_common::EgressSender,
        tx_done: firmware_common::TxDoneReceiver,
        cfg: BoardConfig,
        panel_cmds: Option<firmware_common::CompanionCmdReceiver>,
    ) -> impl Future<Output = ()> + 'static;

    /// The static task of [`Extension::engine_loop`] without add-ons
    fn engine_task(
        engine: Engine<WithAddons<(), Self::Filter>>,
        state: &'static RefCell<State>,
        ingress: firmware_common::IngressReceiver,
        egress: firmware_common::EgressSender,
        tx_done: firmware_common::TxDoneReceiver,
        cfg: BoardConfig,
        panel_cmds: Option<firmware_common::CompanionCmdReceiver>,
    ) -> Result<SpawnToken<impl Sized>, SpawnError>;

    /// The radio task, which runs the radio loop with [`RadioHooks`](Extension::RadioHooks)
    fn radio_task(
        radio: Radio,
        led: TxLed,
        cfg: BoardConfig,
        ingress: firmware_common::IngressSender,
        egress: firmware_common::EgressReceiver,
        tx_done: firmware_common::TxDoneSender,
        radio_ctrl: firmware_common::RadioCtrlReceiver,
    ) -> Result<SpawnToken<impl Sized>, SpawnError>;
}

/// The public image: every frame the engine would forward goes out, the console answers the shared grammar alone, and
/// the store holds the shared records.
impl Extension for () {
    type Filter = NoFilter;
    type Records = ();
    type RadioHooks = firmware_common::radio::NoHooks;

    fn spawn_console(
        spawner: Spawner,
        usbd: Peri<'static, peripherals::USBD>,
        irqs: impl ConsoleIrqs,
        console: Console,
    ) {
        crate::usb::spawn_secure(spawner, usbd, irqs, console);
    }

    fn restore(_records: &mut (), _filter: &mut NoFilter, _node_name: &str) {}

    fn storage_task(
        flash: StoreFlash,
        stores: Result<Stores, ()>,
        health: Snapshot,
    ) -> Result<SpawnToken<impl Sized>, SpawnError> {
        store_owner::storage_task(flash, stores, health)
    }

    fn engine_loop<A: AddonSet>(
        engine: Engine<WithAddons<A, NoFilter>>,
        state: &'static RefCell<State>,
        ingress: firmware_common::IngressReceiver,
        egress: firmware_common::EgressSender,
        tx_done: firmware_common::TxDoneReceiver,
        cfg: BoardConfig,
        panel_cmds: Option<firmware_common::CompanionCmdReceiver>,
    ) -> impl Future<Output = ()> + 'static {
        firmware_common::addon::engine_loop(engine, state, ingress, egress, tx_done, cfg, panel_cmds, NoHooks)
    }

    fn engine_task(
        engine: Engine<WithAddons<(), NoFilter>>,
        state: &'static RefCell<State>,
        ingress: firmware_common::IngressReceiver,
        egress: firmware_common::EgressSender,
        tx_done: firmware_common::TxDoneReceiver,
        cfg: BoardConfig,
        panel_cmds: Option<firmware_common::CompanionCmdReceiver>,
    ) -> Result<SpawnToken<impl Sized>, SpawnError> {
        crate::tasks::repeater_engine_task(engine, state, ingress, egress, tx_done, cfg, panel_cmds)
    }

    fn radio_task(
        radio: Radio,
        led: TxLed,
        cfg: BoardConfig,
        ingress: firmware_common::IngressSender,
        egress: firmware_common::EgressReceiver,
        tx_done: firmware_common::TxDoneSender,
        radio_ctrl: firmware_common::RadioCtrlReceiver,
    ) -> Result<SpawnToken<impl Sized>, SpawnError> {
        radio_task(radio, led, cfg, ingress, egress, tx_done, radio_ctrl)
    }
}

/// Engine task parameters other than the engine, for a build `E`
struct EngineTask<E> {
    spawner: Spawner,
    state: &'static RefCell<State>,
    cfg: BoardConfig,
    panel_cmds: Option<firmware_common::CompanionCmdReceiver>,
    build: PhantomData<E>,
}

impl<E: Extension> EngineSpawner<E::Filter> for EngineTask<E> {
    fn spawn_empty(self, engine: Engine<WithAddons<(), E::Filter>>) {
        self.spawner.spawn(
            E::engine_task(
                engine,
                self.state,
                INGRESS.receiver(),
                EGRESS.sender(),
                TX_DONE.receiver(),
                self.cfg,
                self.panel_cmds,
            )
            .expect("spawn engine task"),
        );
    }

    // Embassy tasks cannot be generic over `A: AddonSet`, so leak one heap-allocated `TaskStorage`
    fn spawn_set<A: AddonSet>(self, engine: Engine<WithAddons<A, E::Filter>>) {
        let storage: &'static TaskStorage<_> = Box::leak(Box::new(TaskStorage::new()));
        self.spawner.spawn(
            storage
                .spawn(move || {
                    E::engine_loop(
                        engine,
                        self.state,
                        INGRESS.receiver(),
                        EGRESS.sender(),
                        TX_DONE.receiver(),
                        self.cfg,
                        self.panel_cmds,
                    )
                })
                .expect("spawn engine task"),
        );
    }
}

/// The transmit blink, driven high for each key-up and low after it.
/// A board passes its pin, a [`crate::led::Led`] for its polarity, or its own wrapper type.
pub type TxLed = &'static mut dyn OutputPin<Error = Infallible>;

/// A board's facts and parts for [`run`]
pub struct Repeater<I, X> {
    pub console: Console,
    pub usbd: Peri<'static, peripherals::USBD>,
    pub irqs: I,
    pub rng: Peri<'static, peripherals::RNG>,
    pub wdt: Peri<'static, peripherals::WDT>,
    /// Internal-flash driver
    pub nvmc: Nvmc<'static>,
    /// Whether the 32 MHz crystal oscillator started during HAL initialization
    pub hfxo: bool,
    pub store: Store,
    /// Result of the `mount` function of the store module
    pub mounted: Mounted,
    pub cfg: BoardConfig,
    /// The identity record's page, the bootloader's DFU-reserved one no incoming image overwrites
    #[cfg(feature = "qspi-store")]
    pub identity_offset: u32,
    /// The identity record's erase page, in bytes
    #[cfg(feature = "qspi-store")]
    pub identity_page: u32,
    pub spi: SpiDev,
    pub pins: Pins,
    pub module: Module,
    pub led: TxLed,
    pub heap_stats: fn() -> (usize, usize),
    /// Switch the power loop uses to stop and wake the GNSS receiver, on boards that have one
    pub gnss: Option<firmware_common::power::GnssSwitch>,
    /// Commands from the board's panel to the engine, such as the Identity page's advert
    pub panel_cmds: Option<firmware_common::CompanionCmdReceiver>,
    /// Spawns the board-specific tasks after the shared tasks, or before the halt on a node without an identity
    pub extras: X,
}

/// Boot facts passed to [`Repeater::extras`]
pub struct Booted {
    /// Name used by the mesh advert and the panel
    pub node_name: &'static str,
    /// Board configuration with the stored settings applied
    pub cfg: BoardConfig,
    /// Node public key, or the identity fault that kept the radio and the engine from starting
    pub public_key: Result<[u8; 32], firmware_common::identity::IdentityFault>,
    /// Sender of the radio task's control messages, such as the power-off sleep request
    pub radio_ctrl: firmware_common::RadioCtrlSender,
}

/// Bring the console up, then the identity, the store, the radio and the engine with the add-ons of `A`, and spawn the
/// board's additions.
/// Returns once every task is spawned.
pub async fn run<E: Extension, A: AddonSet>(
    spawner: Spawner,
    board: Repeater<impl ConsoleIrqs, impl AsyncFnOnce(Spawner, Booted)>,
) {
    let Repeater {
        console,
        usbd,
        irqs,
        rng,
        wdt,
        nvmc: mut flash,
        hfxo,
        store,
        mounted,
        mut cfg,
        #[cfg(feature = "qspi-store")]
        identity_offset,
        #[cfg(feature = "qspi-store")]
        identity_page,
        spi,
        pins,
        module,
        led,
        heap_stats,
        gnss,
        panel_cmds,
        extras,
    } = board;

    // The companion link: the board's only in-band route into DFU, up before anything that can fail
    let product = console.product;
    E::spawn_console(spawner, usbd, irqs, console);
    crate::usb::settle().await;
    // Restores the wall clock before the first advert, so advert timestamps are monotonic across a reboot
    crate::boot::report(product, &cfg, hfxo);
    // The low-battery boot check runs before this function, so the hold has ended
    crate::watchdog::start(spawner, wdt);

    let mut hw_rng = crate::entropy::boot_rng(rng);
    #[cfg(feature = "internal-store")]
    let (identity_offset, identity_page) = (store.identity_offset, store.identity_page);

    let node_id = firmware_common::identity::load_or_provision(&mut flash, identity_offset, identity_page, &cfg, |s| {
        crate::entropy::fill_boot(s, &mut hw_rng)
    });
    // Spawn the maintenance task before the halt below, which directs the operator to `wipe-identity`
    #[cfg(feature = "qspi-store")]
    let mut store = {
        spawner.spawn(maintenance_task(flash, identity_offset, identity_page).expect("spawn maintenance"));
        store
    };
    // The store and the identity page share the one driver, so the storage task owns it and erases both
    #[cfg(feature = "internal-store")]
    let mut store = {
        spawner.spawn(crate::internal_store::maintenance_task(None).expect("spawn maintenance"));
        StoreFlash::new(flash, store)
    };

    // Opening writes only to lay out a blank store, so a store that is absent or holds something else leaves the node
    // on its build defaults, and the mount line reports which case applied.
    let mut boot = store_owner::open_with::<AddonRecords<A, E::Records>>(&mut store, mounted).await;
    // A stored name wins, and a first boot names the node after the chip's device ID
    let name_suffix = firmware_common::identity::serial_suffix(&crate::hardware::device_id());
    let key = match node_id.into_key() {
        Ok(key) => key,
        Err(fault) => {
            let (node_name, _) = firmware_common::boot::open_settings(&mut boot, &mut cfg, name_suffix);
            firmware_common::power::apply_power_settings(&boot.settings);
            // A factory reset clears the store before the identity page, so its owner has to run
            spawner.spawn(
                E::storage_task(store, core::mem::replace(&mut boot.stores, Err(())), boot.health)
                    .expect("spawn storage"),
            );
            drop(boot);
            // Spawn the power loop and the supply detector on a halted node as well, so the GNSS receiver is parked and
            // the low-battery cutoff has the power source.
            spawner.spawn(crate::tasks::power_task(gnss).expect("spawn power"));
            spawner.spawn(crate::supply::task().expect("spawn supply"));
            extras(
                spawner,
                Booted {
                    node_name: Box::leak(node_name.into_boxed_str()),
                    cfg,
                    public_key: Err(fault),
                    radio_ctrl: RADIO_CTRL.sender(),
                },
            )
            .await;
            firmware_common::identity::halt(fault, report).await
        }
    };
    let jitter_seed = key.jitter_seed;
    let public_key = key.identity.public_key();
    let mut node =
        firmware_common::boot::open_node::<_, WithAddons<A, E::Filter>>(&mut boot, &mut cfg, key.identity, name_suffix);
    let filter = node.engine.protocol_mut().filter_mut();
    E::restore(&mut boot.ext.inner, filter.inner_mut(), &node.node_name);
    boot.ext.restore(filter);
    // Before the power task spawns, so the node comes up in the policy it was left in
    firmware_common::power::apply_power_settings(&boot.settings);
    report(&format!("identity: {:02x?}", &public_key[..8]));

    // Sole writer for the store from here on, and everything else queues for it
    spawner.spawn(
        E::storage_task(store, core::mem::replace(&mut boot.stores, Err(())), boot.health).expect("spawn storage"),
    );
    // Replayed into the engine, so the records' blocks go back before the radio claims its own
    drop(boot);

    // A bring-up failure leaves the node running without a radio, because panicking here would lose the console, the
    // only in-band way to reflash a board with no probe.
    let built = crate::sx1262::build_for::<E::RadioHooks>(
        spi,
        pins,
        module,
        &cfg,
        node.radio_preset,
        jitter_seed,
        heap_stats,
    )
    .await;
    match built {
        Ok(radio) => {
            spawner.spawn(
                E::radio_task(
                    radio,
                    led,
                    cfg,
                    INGRESS.sender(),
                    EGRESS.receiver(),
                    TX_DONE.sender(),
                    RADIO_CTRL.receiver(),
                )
                .expect("spawn radio task"),
            );
            firmware_common::engine::attach_radio_ctrl(RADIO_CTRL.sender());
        }
        Err(err) => report(&format!("lora radio init failed, continuing deaf: {err:?}")),
    }
    let engine_state: &'static RefCell<State> = ENGINE_STATE.init(RefCell::new(node.state));
    A::spawn_engine(
        node.engine,
        EngineTask::<E> {
            spawner,
            state: engine_state,
            cfg,
            panel_cmds,
            build: PhantomData,
        },
    );

    // Keep the retained checkpoint fresh so the clock survives the next reboot
    spawner.spawn(
        crate::clock::checkpoint_task(RefreshSource::FallbackFrom(cfg.build_epoch)).expect("spawn clock refresh"),
    );
    // Reconcile the active power mode with policy, supply state, and the idle timer
    spawner.spawn(crate::tasks::power_task(gnss).expect("spawn power"));
    // Reads the cable from `USBREGSTATUS`, since the app owns `POWER` on a board without a SoftDevice,
    // and there is no charger line to refine it.
    spawner.spawn(crate::supply::task().expect("spawn supply"));

    extras(
        spawner,
        Booted {
            node_name: Box::leak(node.node_name.into_boxed_str()),
            cfg,
            public_key: Ok(public_key),
            radio_ctrl: RADIO_CTRL.sender(),
        },
    )
    .await;
}

/// Log a boot line over defmt
fn report(line: &str) {
    defmt::info!("{=str}", line);
}

/// The companion's `REBOOT` and the console's `wipe-identity`, declined without this task.
/// A wipe clears the store on the QSPI part first, this identity page second, and neither if the first failed.
#[cfg(feature = "qspi-store")]
#[embassy_executor::task]
async fn maintenance_task(flash: crate::flash::Internal, offset: u32, page_size: u32) -> ! {
    crate::maintenance::serve(
        Some(flash),
        offset,
        page_size,
        firmware_common::maintenance::ResetScope::StoreThenIdentity,
    )
    .await
}

/// Own the SX1262, receiving in bounded windows and transmitting between.
/// The public image does not run an offset reader or diagnostics, so the carrier-sense reader alone supplies the LBT
/// gate with preamble-without-packet evidence in every mode except off.
#[embassy_executor::task]
async fn radio_task(
    radio: Radio,
    led: TxLed,
    cfg: BoardConfig,
    ingress: firmware_common::IngressSender,
    egress: firmware_common::EgressReceiver,
    tx_done: firmware_common::TxDoneSender,
    radio_ctrl: firmware_common::RadioCtrlReceiver,
) {
    let Radio { sched, rssi, .. } = radio;
    firmware_common::radio::radio_loop_with(
        sched,
        cfg,
        ingress,
        egress,
        tx_done,
        led,
        firmware_common::NoFreqError,
        rssi,
        firmware_common::radiodiag::NoDiag,
        Some(radio_ctrl),
    )
    .await
}
