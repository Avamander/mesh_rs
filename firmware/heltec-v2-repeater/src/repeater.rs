//! The repeater's boot, from the HAL init to the power loop, over the build's [`Extension`]

use alloc::boxed::Box;
use core::cell::RefCell;
use core::marker::PhantomData;

use defmt::{error, info};
use embassy_executor::Spawner;
use embassy_executor::raw::TaskStorage;
use embassy_sync::channel::Channel;
use embassy_time::Delay;
use embedded_hal_bus::spi::ExclusiveDevice;
use esp_hal::clock::CpuClock;
use esp_hal::gpio::{Input, InputConfig, Level, Output, OutputConfig, Pull};
use esp_hal::peripherals::{GPIO0, GPIO21, GPIO33, GPIO36, I2C0, I2C1, SPI3, UART1, UART2};
use esp_hal::spi::Mode;
use esp_hal::spi::master::{Config as SpiConfig, Spi};
use esp_hal::time::Rate;
use esp_rtos::sleep::DeepSleep;
use firmware_common::BoardConfig;
use firmware_common::addon::{AddonSet, EngineSpawner, WithAddons};
use firmware_common::boot::AddonRecords;
use firmware_common::engine::Engine;
use mesh_core::proto::meshcore::state::State;
use static_cell::StaticCell;

use crate::extension::Extension;
use crate::{identity, node_config, radio, tasks};

/// Frames from the radio to the engine (payload + link metadata)
static INGRESS: firmware_common::IngressChannel = Channel::new();
/// Frames from the engine to the radio, tagged with their TX priority
static EGRESS: firmware_common::EgressChannel = Channel::new();
/// Real key-up completions, radio to engine
static TX_DONE: firmware_common::TxDoneChannel = Channel::new();
/// Control messages to the radio task.
/// Nothing retunes this radio, so its one message is the cold sleep before a power-off.
static RADIO_CTRL: firmware_common::RadioCtrlChannel = Channel::new();
/// The engine's `State`, held in a `'static` cell for the spawned engine task
static ENGINE_STATE: StaticCell<RefCell<State>> = StaticCell::new();

/// Header pins and bus peripherals that the shared boot does not use
pub struct Spare {
    /// Vext switch, active low
    pub gpio21: GPIO21<'static>,
    pub gpio33: GPIO33<'static>,
    /// Input only
    pub gpio36: GPIO36<'static>,
    pub i2c0: I2C0<'static>,
    pub i2c1: I2C1<'static>,
    pub spi3: SPI3<'static>,
    pub uart1: UART1<'static>,
    pub uart2: UART2<'static>,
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
        self.spawner.spawn(
            X::engine_task(
                engine,
                self.state,
                INGRESS.receiver(),
                EGRESS.sender(),
                TX_DONE.receiver(),
                self.cfg,
            )
            .expect("spawn engine task"),
        );
    }

    // Embassy tasks cannot be generic over `A: AddonSet`, so leak one heap-allocated `TaskStorage`
    fn spawn_set<A: AddonSet>(self, engine: Engine<WithAddons<A, X::Filter>>) {
        let storage: &'static TaskStorage<_> = Box::leak(Box::new(TaskStorage::new()));
        self.spawner.spawn(
            storage
                .spawn(move || {
                    X::engine_loop(
                        engine,
                        self.state,
                        INGRESS.receiver(),
                        EGRESS.sender(),
                        TX_DONE.receiver(),
                        self.cfg,
                    )
                })
                .expect("spawn engine task"),
        );
    }
}

/// Bring the board up and run the repeater with the build's filter and console lines and the add-ons of `A`.
/// `sources` spawns the tasks that publish readings, and runs after every other task is spawned.
pub async fn run<X: Extension, A: AddonSet>(spawner: Spawner, sources: impl FnOnce(Spawner, Spare)) -> ! {
    let config = esp_hal::Config::default().with_cpu_clock(CpuClock::max());
    let peripherals = esp_hal::init(config);

    // Allocate 98768 bytes from the reclaimed-RAM segment for the engine
    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 98768);

    // The console suspends and arms its RX pad as a wake source, so a light sleep does not drop UART0, the only in-band
    // access.
    let deep_sleep = esp_common::sleep::start_scheduler(spawner, peripherals.TIMG0, peripherals.LPWR);
    esp_common::watchdog::start(spawner);

    // The companion link on UART0, this headless board's only access, up on the first executor
    X::spawn_console(spawner, peripherals.UART0);

    let mut cfg = node_config::config();
    info!(
        "meshcore-rs repeater v{=str} \"{=str}\", built at unix {}",
        mesh_core::proto::meshcore::FIRMWARE_VERSION_NUMBER,
        cfg.node_name,
        cfg.build_epoch,
    );
    // Consume it so a later panic is not misread as an early-boot loop
    if let Some(msg) = crate::panic::take_panic() {
        defmt::warn!("previous panic: {}", msg);
    }

    // Wall clock across reboots via the rtc_fast record, restored before the engine's first advert
    crate::clock::restore(cfg.build_epoch);

    // Heltec LoRa32 V2 wiring for SX1276 and LED
    let spi = Spi::new(
        peripherals.SPI2,
        SpiConfig::default()
            .with_frequency(Rate::from_mhz(8))
            .with_mode(Mode::_0),
    )
    .expect("spi init")
    .with_sck(peripherals.GPIO5)
    .with_mosi(peripherals.GPIO27)
    .with_miso(peripherals.GPIO19)
    .into_async();
    let nss = Output::new(peripherals.GPIO18, Level::High, OutputConfig::default());
    let mut spi_dev = ExclusiveDevice::new(spi, nss, Delay).expect("spi device");
    let mut reset = Output::new(peripherals.GPIO14, Level::High, OutputConfig::default());
    let dio0 = Input::new(peripherals.GPIO26, InputConfig::default().with_pull(Pull::None));
    let dio1 = Input::new(peripherals.GPIO35, InputConfig::default().with_pull(Pull::None));
    let led = Output::new(peripherals.GPIO25, Level::Low, OutputConfig::default());

    let mut hw_rng = esp_hal::rng::Rng::new();
    // One flash handle: identity is read raw first, then the same part is wrapped for the store
    let mut fs = esp_common::flash::take(peripherals.FLASH);

    // Read persisted identity or persist a fresh one, wrapping the blocking driver as async
    let node_id = firmware_common::identity::load_or_provision_async(
        &mut firmware_common::flash_window::Blocking::new(&mut fs),
        identity::FLASH_OFFSET,
        identity::SECTOR_SIZE,
        &cfg,
        identity::gather_seed(&mut spi_dev, &mut reset, &mut hw_rng, cfg.freq_hz),
    )
    .await;

    // Spawn the maintenance task before the halt below, which directs the operator to `wipe-identity`.
    // The store and the identity share one part, so the storage task erases both and this task resets behind it.
    spawner.spawn(esp_common::tasks::identity_wipe_task().expect("spawn identity wipe"));

    // Mounting never writes to a part with foreign contents, so the node starts on its build
    // defaults there. A blank partition is formatted, so settings persist from the first boot.
    let mut flash = esp_common::flash::Flash::new(fs, crate::flash::WINDOW);
    let mut boot = esp_common::storage::open_with::<AddonRecords<A, X::Records>>(&mut flash).await;

    let key = match node_id.into_key() {
        Ok(key) => key,
        Err(fault) => {
            // Spawn `storage_task` because `wipe-identity` formats the store before erasing the identity page
            spawner.spawn(
                X::storage_task(flash, core::mem::replace(&mut boot.stores, Err(())), boot.health)
                    .expect("spawn storage"),
            );
            drop(boot);
            firmware_common::identity::halt(fault, |line| error!("{=str}", line)).await
        }
    };

    let jitter_seed = key.jitter_seed;
    let public_key = key.identity.public_key();
    // A stored name wins, and a first boot names the node after the eFuse MAC
    let name_suffix = firmware_common::identity::serial_suffix(esp_hal::efuse::base_mac_address().as_bytes());
    // The engine is the whole repeater, built with the stored settings, passwords and channels
    let mut node = firmware_common::boot::open_node::<_, WithAddons<A, X::Filter>>(
        &mut boot,
        &mut cfg,
        key.identity,
        name_suffix,
    );
    let filter = node.engine.protocol_mut().filter_mut();
    X::restore(&mut boot.ext.inner, filter.inner_mut());
    boot.ext.restore(filter);
    // Before the power loop runs, so the node starts in its persisted power policy
    firmware_common::power::apply_power_settings(&boot.settings);
    info!("identity: {=[u8]:02x} \"{=str}\"", public_key, node.node_name.as_str(),);

    // Sole writer for the store from here on, and everything else queues for it
    spawner.spawn(
        X::storage_task(flash, core::mem::replace(&mut boot.stores, Err(())), boot.health).expect("spawn storage"),
    );
    // Replayed into the engine, so the boot read's blocks go back before the radio claims its own
    drop(boot);

    let iv = radio::HeltecV2Iv::new(reset, dio0, dio1);
    let built = radio::build_radio(spi_dev, iv, &cfg, node.radio_preset, jitter_seed).await;
    let (sched, fei, rssi) = match built {
        Ok(radio) => radio,
        Err(err) => {
            defmt::error!("lora radio init failed: {}", err);
            panic!("lora radio init failed");
        }
    };

    spawner.spawn(
        tasks::radio_task(
            sched,
            fei,
            rssi,
            cfg,
            INGRESS.sender(),
            EGRESS.receiver(),
            TX_DONE.sender(),
            led,
            RADIO_CTRL.receiver(),
        )
        .expect("spawn radio task"),
    );
    firmware_common::engine::attach_radio_ctrl(RADIO_CTRL.sender());
    let engine_state: &'static RefCell<State> = ENGINE_STATE.init(RefCell::new(node.state));
    A::spawn_engine(
        node.engine,
        EngineTask::<X> {
            spawner,
            state: engine_state,
            cfg,
            build: PhantomData,
        },
    );

    // Refresh the persisted checkpoint so the clock persists across reboots
    spawner.spawn(crate::clock::refresh_task(cfg.build_epoch).expect("spawn clock refresh"));

    // PRG (GPIO0) is the wake button, externally pulled up so a press reads low.
    // It doubles as the download strap, which needs a press held across a reset, not the tap that wakes the node.
    spawner.spawn(power_off_task(deep_sleep, peripherals.GPIO0).expect("spawn power off"));
    sources(
        spawner,
        Spare {
            gpio21: peripherals.GPIO21,
            gpio33: peripherals.GPIO33,
            gpio36: peripherals.GPIO36,
            i2c0: peripherals.I2C0,
            i2c1: peripherals.I2C1,
            spi3: peripherals.SPI3,
            uart1: peripherals.UART1,
            uart2: peripherals.UART2,
        },
    );

    // Reconcile the active power mode with policy.
    // Declare `Unsensed` because the board lacks supply or battery sensing, so `powersaving on` selects `SleepListen`
    // instead of `Auto`.
    firmware_common::power::declare_supply(firmware_common::power::SupplySense::Unsensed);
    firmware_common::power::power_loop(firmware_common::power::PowerChannels { gnss: X::gnss() }).await
}

/// Wait for a confirmed power-off, quieten the node and deep-sleep.
/// Never returns: the way back is a press on PRG, which resets the chip.
/// The shared prep cold-sleeps the radio first, since its own supply would otherwise keep it in its last window while
/// the node is powered off.
#[embassy_executor::task]
async fn power_off_task(sleep: DeepSleep, button: GPIO0<'static>) -> ! {
    firmware_common::power::serve_power_off().await;
    firmware_common::power_off::prepare(Some(RADIO_CTRL.sender()), None, firmware_common::power_off::NoHooks).await;
    esp_common::power_off::deep_sleep_after_console(sleep, button, Level::Low).await
}
