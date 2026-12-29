//! Shared boot and task wiring for headless ESP32-S3 repeaters and rooms using an SX1262.
//!
//! The board initializes the HAL and heap, then supplies its pin map, radio module, front end, battery sensing, and
//! partition layout in [`Board`].
//! [`Role`] selects repeater or room behavior.
//!
//! Because Embassy tasks cannot be generic, the board crate supplies its console and radio tasks as function pointers.
//! [`Extension`] provides any remaining build-specific additions.

use core::cell::RefCell;
use core::future::Future;
use core::marker::PhantomData;
use core::pin::Pin;

use defmt::info;
use embassy_executor::{SpawnError, SpawnToken, Spawner};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use embassy_time::Timer;
use embedded_hal::digital::OutputPin;
use embedded_hal_async::spi::SpiDevice;
use esp_hal::gpio::Input;
use esp_hal::peripherals::{ADC1, AES, FLASH, LPWR, RNG, RTC_TIMER, SHA, TIMG0, WIFI};
use esp_hal::rtc_cntl::Rtc;
use firmware_common::addon::{AddonSet, EngineSpawner, WithAddons};
use firmware_common::boot::AddonRecords;
use firmware_common::engine::{Engine, NoHooks};
use firmware_common::flash_store::Stores;
use firmware_common::flash_window::Snapshot;
use firmware_common::identity::IdentityFault;
use firmware_common::store_task::BootExt;
use firmware_common::{BoardConfig, CompanionCmdSender, sx1262};
use lora_phy::mod_params::RadioError;
use mesh_core::RadioConfig;
use mesh_core::proto::meshcore::state::State;
use mesh_core::proto::meshcore::{NoFilter, PacketFilter};

use crate::battery_hold::{self, CellGauge, SleepPads};
use crate::flash::{Flash, Window};
use crate::led::TxLed;
use crate::radio::{Diag, Fei, Rssi, Sched};

#[cfg(feature = "status-panel")]
use embassy_time::Delay;
#[cfg(feature = "status-panel")]
use esp_hal::gpio::{AnyPin, InputConfig, Level, Output, OutputConfig, Pull};
#[cfg(feature = "status-panel")]
use esp_hal::i2c::master::{Config as I2cConfig, I2c};
#[cfg(feature = "status-panel")]
use esp_hal::peripherals::I2C0;
#[cfg(feature = "status-panel")]
use esp_hal::time::Rate;
#[cfg(feature = "status-panel")]
use static_cell::StaticCell;

#[cfg(feature = "status-panel")]
use crate::panel::{Info, Panel};
#[cfg(feature = "status-panel")]
use crate::rail::{SharedVext, Vext};

/// Build-specific additions to the repeater and room images beyond the public build: the packet filter,
/// extra store records and storage requests, engine hooks, and network uplinks.
/// The public images use `()` as a no-op `Extension`.
pub trait Extension {
    /// Packet filter the engine consults before it forwards a frame
    type Filter: PacketFilter + 'static;
    /// Stored records specific to this build, read at boot with the shared records
    type Records: BootExt + 'static;

    /// Restore [`Records`](Extension::Records) and allocate the memory of this build's tasks.
    /// Called after the node opens and before the engine first steps.
    fn restore(records: &mut Self::Records, filter: &mut Self::Filter);

    /// The flash storage task handling this build's storage requests
    fn storage_task(
        flash: Flash,
        stores: Result<Stores, ()>,
        health: Snapshot,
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

    /// Spawn the build's uplinks over the station stack, before any of them has an address
    #[cfg(feature = "wifi")]
    fn spawn_uplinks(
        spawner: Spawner,
        stack: embassy_net::Stack<'static>,
        state: &'static RefCell<State>,
        key: [u8; 32],
        model: &'static str,
        name: &'static str,
        repeats: bool,
    );

    /// Spawn the build's firmware updates over the station stack.
    /// `variant` names the room image's entry in the release channel, `None` for the repeater, and `seed` is the update
    /// sessions' handshake randomness.
    #[cfg(feature = "wifi")]
    fn spawn_updates(
        spawner: Spawner,
        stack: embassy_net::Stack<'static>,
        variant: Option<firmware_common::dfu::Build>,
        seed: u64,
    );
}

/// The public images: the engine forwards every eligible frame unfiltered and the store keeps only the shared records
impl Extension for () {
    type Filter = NoFilter;
    type Records = ();

    fn restore(_records: &mut (), _filter: &mut NoFilter) {}

    fn storage_task(
        flash: Flash,
        stores: Result<Stores, ()>,
        health: Snapshot,
    ) -> Result<SpawnToken<impl Sized>, SpawnError> {
        crate::storage::storage_task(flash, stores, health)
    }

    fn engine_loop<A: AddonSet>(
        engine: Engine<WithAddons<A, NoFilter>>,
        state: &'static RefCell<State>,
        cfg: BoardConfig,
    ) -> impl Future<Output = ()> + 'static {
        crate::headless::boot().engine_loop(engine, state, cfg, NoHooks)
    }

    fn spawn_engine(
        spawner: Spawner,
        engine: Engine<WithAddons<(), NoFilter>>,
        state: &'static RefCell<State>,
        cfg: BoardConfig,
    ) {
        crate::headless::boot().spawn_engine(spawner, engine, state, cfg);
    }

    #[cfg(feature = "wifi")]
    fn spawn_uplinks(
        _spawner: Spawner,
        _stack: embassy_net::Stack<'static>,
        _state: &'static RefCell<State>,
        _key: [u8; 32],
        _model: &'static str,
        _name: &'static str,
        _repeats: bool,
    ) {
    }

    #[cfg(feature = "wifi")]
    fn spawn_updates(
        _spawner: Spawner,
        _stack: embassy_net::Stack<'static>,
        _variant: Option<firmware_common::dfu::Build>,
        _seed: u64,
    ) {
    }
}

/// Engine task parameters other than the engine, for a build `X`
struct EngineTask<X> {
    spawner: Spawner,
    state: &'static RefCell<State>,
    cfg: BoardConfig,
    build: PhantomData<X>,
}

impl<X: Extension> EngineSpawner<X::Filter> for EngineTask<X> {
    fn spawn_empty(self, engine: Engine<WithAddons<(), X::Filter>>) {
        X::spawn_engine(self.spawner, engine, self.state, self.cfg);
    }

    fn spawn_set<A: AddonSet>(self, engine: Engine<WithAddons<A, X::Filter>>) {
        crate::headless::spawn_engine_loop(self.spawner, move || X::engine_loop(engine, self.state, self.cfg));
    }
}

/// Differences between the repeater image and the room image
pub trait Role {
    /// The image's name in the boot banner
    const NAME: &'static str;
    /// Whether uplinks report the node as a repeater
    const REPEATS: bool;
    /// The image's entry in the release channel, `None` for the repeater
    const BUILD: Option<firmware_common::dfu::Build>;

    /// The status panel's task for this image
    #[cfg(feature = "status-panel")]
    fn panel_task(
        panel: Panel,
        button: Input<'static>,
        vext: &'static SharedVext,
        info: Info,
        cmds: CompanionCmdSender,
        state: &'static RefCell<State>,
    ) -> Result<SpawnToken<impl Sized>, SpawnError>;
}

/// A repeater with a route off the mesh, its panel on the status pages
pub struct Repeater;

impl Role for Repeater {
    const NAME: &'static str = "repeater";
    const REPEATS: bool = true;
    const BUILD: Option<firmware_common::dfu::Build> = None;

    #[cfg(feature = "status-panel")]
    fn panel_task(
        panel: Panel,
        button: Input<'static>,
        vext: &'static SharedVext,
        info: Info,
        cmds: CompanionCmdSender,
        _state: &'static RefCell<State>,
    ) -> Result<SpawnToken<impl Sized>, SpawnError> {
        crate::panel::panel_task(panel, button, vext, info, cmds)
    }
}

/// A room server, which retains members' posts and replays each to every logged-in client, and never forwards, as its
/// image has no relay.
/// Its panel opens on the live post log.
#[cfg(feature = "status-panel-room")]
pub struct Room;

#[cfg(feature = "status-panel-room")]
impl Role for Room {
    const NAME: &'static str = "room";
    const REPEATS: bool = false;
    const BUILD: Option<firmware_common::dfu::Build> = Some(firmware_common::dfu::Build::Room);

    fn panel_task(
        panel: Panel,
        button: Input<'static>,
        vext: &'static SharedVext,
        info: Info,
        cmds: CompanionCmdSender,
        state: &'static RefCell<State>,
    ) -> Result<SpawnToken<impl Sized>, SpawnError> {
        crate::panel::room_panel_task(panel, button, vext, info, cmds, state)
    }
}

/// The console the board's only in-band access runs over
pub enum ConsoleLink {
    /// UART0 through a USB-to-UART bridge, whose port exists even while the MCU is down
    Bridge,
    /// USB-Serial-JTAG peripheral of the MCU
    UsbSerialJtag,
}

/// The radio's bus and lines, and the front end between it and the antenna, as the board wires them
pub struct RadioWiring<S: 'static, Ctrl, Hold> {
    /// SPI bus of the radio, in a `'static` mutex shared by the bring-up and the radio readers
    pub spi: &'static mut Mutex<CriticalSectionRawMutex, S>,
    pub reset: Ctrl,
    pub busy: Input<'static>,
    pub dio1: Input<'static>,
    /// Transmit-side line driven by a front end beside DIO2, or `None` when DIO2 switches alone
    pub rf_switch_tx: Option<Ctrl>,
    /// Kept until the node powers off, so a front end's supply and enable lines are driven
    pub hold: Hold,
    /// Board model reported in uplinks, using the detected revision when the front end identifies one
    pub model: &'static str,
    /// Whether `radio.fem.rxgain` has anything to switch
    pub rx_gain_switchable: bool,
}

/// Status panel contents and the channels it reads, for the board's panel hook
pub struct PanelBoot {
    pub cfg: BoardConfig,
    pub preset: RadioConfig,
    /// Node public key, or the reason there is none
    pub address: Result<[u8; 32], IdentityFault>,
    pub cmds: CompanionCmdSender,
    pub state: &'static RefCell<State>,
}

/// A board's parts and facts for [`run`]
pub struct Board<X, A, R, Con, SpawnCon, Wire, Task, Led, Pnl, Bat, Src> {
    /// The build's additions, its add-on set and the image it runs
    pub build: PhantomData<(X, A, R)>,
    /// The board's name in the boot banner
    pub name: &'static str,
    /// The `identify` reply, built in the board crate so it contains that crate's name
    pub identity: &'static str,
    /// The build's `BUILD_UNIX_EPOCH`, as the banner prints it
    pub built_at: &'static str,
    /// The image's build-time config
    pub config: fn() -> BoardConfig,
    /// The console's peripheral
    pub console: Con,
    /// Bring the console up on [`Board::console`], with the build's vendor lines installed
    pub spawn_console: SpawnCon,
    pub console_link: ConsoleLink,
    pub timg0: TIMG0<'static>,
    pub lpwr: LPWR<'static>,
    pub rtc: RTC_TIMER<'static>,
    pub flash: FLASH<'static>,
    pub rng: RNG<'static>,
    /// Used by the low-battery check and the TRNG at boot, then passed to the task of [`Board::battery`]
    pub adc1: ADC1<'static>,
    pub aes: AES<'static>,
    pub sha: SHA<'static>,
    pub wifi: WIFI<'static>,
    /// The store and identity partitions (partitions.csv)
    pub partitions: Window,
    /// Whether a front end's receive-gain state is restored from the settings before the wiring
    pub fem_settings: bool,
    /// Power the board's front end where it fits one, and wire the radio's bus and lines
    pub radio: Wire,
    pub module: sx1262::Module,
    /// The radio task over the build's radio hooks
    pub radio_task: Task,
    /// The transmit LED, built once the radio is up
    pub tx_led: Led,
    /// Spawn the status panel where the image includes one
    pub panel: Pnl,
    /// The battery gauge on ADC1
    pub battery: Bat,
    /// Wake button and pad levels of deep sleep
    pub sleep_pads: SleepPads,
    /// Spawn the tasks that publish the build's readings, after the engine, radio and battery tasks are spawned
    pub sources: Src,
}

/// Wait until the console can deliver its first lines
async fn wait_console(link: ConsoleLink) {
    match link {
        // The bridge's port exists even while the MCU is down, so this wait lets a serial monitor attach before the
        // banner.
        ConsoleLink::Bridge => Timer::after_secs(1).await,
        // JTAG-serial drops bytes until the USB host enumerates, so wait only when a host is attached
        ConsoleLink::UsbSerialJtag => {
            if crate::usb_present::host_attached().await {
                Timer::after_secs(5).await;
            }
        }
    }
}

/// Bring the accelerators, the console, the identity, the store, the radio, the engine, the network and the panel up in
/// turn, then run the power loop.
/// A cell too low to boot enters the low-battery hold before any of them except the accelerators.
pub async fn run<X, A, R, Con, S, Ctrl, Hold, WireFut, TaskTok>(
    spawner: Spawner,
    board: Board<
        X,
        A,
        R,
        Con,
        impl FnOnce(Spawner, Con),
        impl FnOnce() -> WireFut,
        impl FnOnce(
            Sched<S, Ctrl>,
            Fei<S>,
            Rssi<S>,
            Diag<S>,
            BoardConfig,
            firmware_common::IngressSender,
            firmware_common::EgressReceiver,
            firmware_common::TxDoneSender,
            TxLed,
            firmware_common::RadioCtrlReceiver,
        ) -> Result<SpawnToken<TaskTok>, SpawnError>,
        impl FnOnce() -> TxLed,
        impl FnOnce(Spawner, PanelBoot),
        impl CellGauge,
        impl FnOnce(Spawner),
    >,
) -> !
where
    X: Extension,
    A: AddonSet,
    R: Role,
    S: SpiDevice + 'static,
    Ctrl: OutputPin + 'static,
    WireFut: Future<Output = RadioWiring<S, Ctrl, Hold>>,
{
    let Board {
        build: _,
        name,
        identity,
        built_at,
        config,
        console,
        spawn_console,
        console_link,
        timg0,
        lpwr,
        rtc,
        flash,
        rng,
        mut adc1,
        aes,
        sha,
        wifi,
        partitions,
        fem_settings,
        radio,
        module,
        radio_task,
        tx_led,
        panel,
        mut battery,
        sleep_pads,
        sources,
    } = board;

    // Route hashing and channel AES onto the accelerators, before the identity load's first digest
    #[cfg(feature = "hwcrypto")]
    crate::hwcrypto::install(aes, sha);
    #[cfg(not(feature = "hwcrypto"))]
    let _ = (aes, sha);

    let deep_sleep = crate::sleep::start_scheduler(spawner, timg0, lpwr);

    // One flash handle, taken before the network link so the radio's stored calibration reaches the PHY in time
    let mut flash = Flash::new(crate::flash::take(flash), partitions);

    // Before the console, the radio and Wi-Fi, so a timed recheck of the hold draws current only briefly.
    // SAFETY: the check drops its ADC driver before it returns, and the TRNG borrows ADC1 after that.
    #[allow(unsafe_code, reason = "the ADC driver of the check needs a 'static ADC1")]
    let cell_adc = unsafe { adc1.clone_unchecked() };
    let mounted = crate::storage::mount(&mut flash).await;
    // A boot that ends in the hold does not reach `clock::restore`
    crate::clock::note_boot();
    if let Some(low) = battery_hold::check(&mounted, &mut battery, cell_adc).await {
        if !low.recheck {
            spawn_console(spawner, console);
            wait_console(console_link).await;
        }
        match battery_hold::hold(low, deep_sleep, sleep_pads, radio).await {}
    }
    crate::watchdog::start(spawner);

    // Declare `Unsensed` because the board lacks charger status sensing.
    // The battery task reports battery operation detected from the cell voltage, which the power loop uses as the
    // source, and `powersaving on` selects `SleepListen` instead of `Auto` only with `battery assume off`.
    firmware_common::power::declare_supply(firmware_common::power::SupplySense::Unsensed);
    firmware_common::power::enable_cell_inference();

    // The console comes up first, so the store, radio and link can report a failure through it.
    // No bootloader takes a DFU handoff here, so `identify` reports only the board and version.
    firmware_common::dfu::set_identity(identity);
    spawn_console(spawner, console);
    // Spawned ahead of the identity load, as wiping is the only recovery from a damaged record
    spawner.spawn(crate::tasks::identity_wipe_task().expect("spawn identity wipe"));
    // Spawned ahead of the identity load, so a node without an identity also powers off
    spawner.spawn(battery_hold::power_off_task(deep_sleep, sleep_pads).expect("spawn power off"));
    wait_console(console_link).await;

    let mut cfg = config();
    info!(
        "{=str} {=str} v{=str} \"{=str}\", built at unix {=str}",
        name,
        R::NAME,
        mesh_core::proto::meshcore::FIRMWARE_VERSION_NUMBER,
        cfg.node_name,
        built_at,
    );
    info!("main stack: {} bytes", crate::census::stack_size());
    if let Some(msg) = crate::panic::take_panic() {
        defmt::error!("previous panic: {=str}", msg);
        #[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
        crate::panic::log_last_backtrace();
    }
    // Checked once the console can log it, since an undersized stack otherwise shows only as a stack-guard trip
    crate::census::require_stack();

    // Restore time from the RTC until SNTP synchronizes after the network starts, since adverts and a room's retained
    // posts are stamped with it.
    let rtc = Rtc::new(rtc);
    let facts = crate::clock::restore(&rtc, cfg.build_epoch);
    info!("clock: warm boots {}, restored {}", facts.warm_boots, facts.restored);
    spawner.spawn(crate::clock::refresh_task(rtc).expect("spawn clock refresh"));

    // The gauge samples the same ADC1, so the TRNG borrows it here and releases it below
    let mut entropy = crate::entropy::Entropy::new(rng, adc1.reborrow());
    // The identity partition is outside the store window, so it is read through the raw driver
    let node_id = firmware_common::identity::provision(
        flash.low(),
        partitions.identity(),
        partitions.identity_len(),
        &cfg,
        |s| *s = entropy.seed(),
    );
    let name_suffix = node_id.name_suffix;
    // The stack's own seed, so its ports and sequence numbers cannot be derived from the device MAC
    #[cfg(feature = "wifi")]
    let stack_seed = entropy.seed_u64();
    // Handshake seed for update sessions, drawn separately from the stack seed
    #[cfg(feature = "wifi")]
    let ota_seed = entropy.seed_u64();
    core::mem::drop(entropy);

    // Read the records, which writes only to lay out a blank store
    let mut boot = crate::storage::open_mounted::<AddonRecords<A, X::Records>>(&mut flash, mounted).await;
    let headless = crate::headless::boot();
    let key = match node_id.node.into_key() {
        Ok(key) => key,
        // Without an identity only the storage, console, panel, battery and power-off tasks run.
        // The panel displays the fault.
        Err(fault) => {
            let (_, preset) = firmware_common::boot::open_settings(&mut boot, &mut cfg, name_suffix);
            spawner.spawn(
                X::storage_task(flash, core::mem::replace(&mut boot.stores, Err(())), boot.health)
                    .expect("spawn storage"),
            );
            drop(boot);
            panel(
                spawner,
                PanelBoot {
                    cfg,
                    preset,
                    address: Err(fault),
                    cmds: headless.cmd_sender(),
                    state: headless.init_engine_state(State::default()),
                },
            );
            spawner.spawn(battery.task(adc1).expect("spawn battery"));
            firmware_common::identity::halt(fault, |line| defmt::error!("{=str}", line)).await
        }
    };
    let jitter_seed = key.jitter_seed;
    // Read before the engine consumes the record it came from
    let public_key = key.identity.public_key();
    let mut node =
        firmware_common::boot::open_node::<_, WithAddons<A, X::Filter>>(&mut boot, &mut cfg, key.identity, name_suffix);
    let filter = node.engine.protocol_mut().filter_mut();
    X::restore(&mut boot.ext.inner, filter.inner_mut());
    boot.ext.restore(filter);
    // Before the power loop spawns, so the node starts in its persisted power policy
    firmware_common::power::apply_power_settings(&boot.settings);
    // Restored before the front end's init, since the receive-gain state sets its mode line's rest level
    if fem_settings {
        firmware_common::sx1262::apply_fem_settings(&boot.settings);
    }
    info!("identity {=[u8]:02x} \"{=str}\"", public_key, node.node_name.as_str(),);
    let engine_state = headless.init_engine_state(node.state);
    // Transfer exclusive flash and store ownership to the storage task
    spawner.spawn(
        X::storage_task(flash, core::mem::replace(&mut boot.stores, Err(())), boot.health).expect("spawn storage"),
    );

    let RadioWiring {
        spi,
        mut reset,
        busy,
        dio1,
        rf_switch_tx,
        // Named rather than `_`, so the front end is powered until the power loop, which never returns
        hold: _front_end,
        model,
        rx_gain_switchable,
    } = radio().await;

    // Check that the radio responds on the bus before lora-phy accesses it
    let radio_present = firmware_common::radio::sx126x_chip_present(spi.get_mut(), &mut reset).await;
    let spi: &'static Mutex<CriticalSectionRawMutex, S> = spi;

    if radio_present {
        let pins = sx1262::Pins {
            reset: sx1262::Reset::Pin(reset),
            dio1,
            busy,
            rf_switch_rx: None,
            rf_switch_tx,
        };
        match build_radio(spi, pins, &cfg, node.radio_preset, jitter_seed, module).await {
            Ok((sched, fei, rssi, diag)) => {
                let led = tx_led();
                spawner.spawn(
                    radio_task(
                        sched,
                        fei,
                        rssi,
                        diag,
                        cfg,
                        headless.ingress_sender(),
                        headless.egress_receiver(),
                        headless.tx_done_sender(),
                        led,
                        headless.radio_ctrl_receiver(),
                    )
                    .expect("spawn radio"),
                );
                firmware_common::engine::attach_radio_ctrl(headless.radio_ctrl_sender());
            }
            Err(err) => defmt::error!("SX1262 initialization failed: {}", err),
        }
    } else {
        defmt::error!("radio not detected");
    }

    // Report to the console whether the front end has a switchable receive gain, seeded at its boot state
    if rx_gain_switchable {
        node.engine.set_fem_rxgain(Some(firmware_common::sx1262::fem_rx_gain()));
    }

    A::spawn_engine(
        node.engine,
        EngineTask::<X> {
            spawner,
            state: engine_state,
            cfg,
            build: PhantomData,
        },
    );

    // The network and uplink, only when the image includes them.
    // Without them the console is the only access, and a room still serves posts.
    #[cfg(feature = "wifi")]
    {
        // The Wi-Fi task uses saved credentials and waits when none are configured
        let stack = crate::net::wifi::start(spawner, wifi, &node.node_name, stack_seed);
        spawner.spawn(crate::net::sntp_task(stack, crate::net::DEFAULT_NTP_HOST).expect("spawn sntp"));
        // Each uplink waits for its own address and clock, so it spawns before either is available.
        // A room's uplinks flag it as a non-repeater.
        X::spawn_uplinks(
            spawner,
            stack,
            engine_state,
            public_key,
            model,
            cfg.node_name,
            R::REPEATS,
        );
        // Firmware off the release channel, on the same link, installed into the A/B slots
        X::spawn_updates(spawner, stack, R::BUILD, ota_seed);
    }
    #[cfg(not(feature = "wifi"))]
    let _ = (wifi, model);

    panel(
        spawner,
        PanelBoot {
            cfg,
            preset: node.radio_preset,
            address: Ok(public_key),
            cmds: headless.cmd_sender(),
            state: engine_state,
        },
    );

    // The gauge, on ADC1 released by the TRNG above
    spawner.spawn(battery.task(adc1).expect("spawn battery"));
    sources(spawner);

    // The once-a-minute census log line.
    // The panel reads the same values live, so these sinks discard them.
    spawner.spawn(crate::census::heartbeat_silent().expect("spawn heartbeat"));

    // Reconcile the active power mode with policy
    firmware_common::power::declare_slow_cpu();
    firmware_common::power::power_loop(firmware_common::power::PowerChannels::default()).await
}

/// The bring-up's future in internal memory behind `dyn`, so the boot's own future holds a pointer to it rather than
/// its state.
#[allow(clippy::type_complexity, reason = "the radio's four parts behind the boxed future")]
#[inline(never)]
fn build_radio<'a, S, Ctrl>(
    spi: &'static Mutex<CriticalSectionRawMutex, S>,
    pins: sx1262::Pins<Ctrl, Input<'static>>,
    cfg: &'a BoardConfig,
    preset: RadioConfig,
    jitter_seed: u64,
    module: sx1262::Module,
) -> Pin<alloc::boxed::Box<dyn Future<Output = Result<(Sched<S, Ctrl>, Fei<S>, Rssi<S>, Diag<S>), RadioError>> + 'a>>
where
    S: SpiDevice + 'static,
    Ctrl: OutputPin + 'a,
{
    crate::psram::internal_dyn(move || crate::radio::build(spi, pins, cfg, preset, jitter_seed, module))
}

/// The SSD1306's bus and lines, the page button and the peripheral rail, as the board wires them
#[cfg(feature = "status-panel")]
pub struct PanelPins {
    pub i2c: I2C0<'static>,
    pub sda: AnyPin<'static>,
    pub scl: AnyPin<'static>,
    pub reset: AnyPin<'static>,
    /// Pulled up, so a press reads low
    pub button: AnyPin<'static>,
    /// The rail's switch, shared with the GNSS port
    pub vext: AnyPin<'static>,
    /// The level on [`PanelPins::vext`] that powers the rail
    pub vext_on: Level,
}

/// The peripheral rail's one owner, shared by the panel task
#[cfg(feature = "status-panel")]
static VEXT: StaticCell<SharedVext> = StaticCell::new();

/// Spawn the status-panel task driving the SSD1306 OLED and reading the button.
/// Repeaters open on the status pages and rooms open on the live post log.
#[cfg(feature = "status-panel")]
pub fn spawn_panel<R: Role>(spawner: Spawner, boot: PanelBoot, pins: PanelPins) {
    let i2c = I2c::new(pins.i2c, I2cConfig::default().with_frequency(Rate::from_khz(400)))
        .expect("i2c init")
        .with_sda(pins.sda)
        .with_scl(pins.scl)
        .into_async();
    let panel_rst = Output::new(pins.reset, Level::High, OutputConfig::default());
    let panel = ssd1306::Ssd1306::new(i2c, panel_rst, Delay, ssd1306::DEFAULT_ADDRESS);
    let button = Input::new(pins.button, InputConfig::default().with_pull(Pull::Up));
    let vext: &'static SharedVext = VEXT.init(embassy_sync::blocking_mutex::Mutex::new(RefCell::new(Vext::new(
        pins.vext,
        pins.vext_on,
    ))));
    let info = Info {
        node_name: boot.cfg.node_name,
        role: boot.cfg.role,
        address: boot.address,
    };
    spawner.spawn(R::panel_task(panel, button, vext, info, boot.cmds, boot.state).expect("spawn panel"));
}
