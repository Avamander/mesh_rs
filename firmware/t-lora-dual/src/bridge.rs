//! The bridge's boot, from the HAL init to the power loop, over the build's [`Extension`]
//!
//! One engine, one identity, two LR1121 transports.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::marker::PhantomData;

use defmt::{error, info};
use embassy_executor::Spawner;
use embassy_executor::raw::TaskStorage;
use esp_hal::clock::CpuClock;
use esp_hal::peripherals::{I2C0, I2C1, SPI3, UART1, UART2};
use firmware_common::BoardConfig;
use firmware_common::addon::{AddonSet, EngineSpawner, WithAddons};
use firmware_common::engine::{Engine, Proto};
use mesh_core::proto::meshcore::login::LoginConfig;
use mesh_core::proto::meshcore::state::State;
use mesh_core::proto::meshcore::Config as McConfig;
use mesh_core::{NodeEngine, RadioConfig};
use static_cell::StaticCell;

use crate::extension::Extension;
use crate::{identity, led, node_config, radio, tasks};

/// Frames from either radio to the engine (payload + link metadata)
static INGRESS: firmware_common::IngressChannel = firmware_common::IngressChannel::new();
/// Frames from the engine to the egress tee
static ENGINE_EGRESS: firmware_common::EgressChannel = firmware_common::EgressChannel::new();
/// The tee's copy for the sub-GHz radio
static SUB_GHZ_EGRESS: firmware_common::EgressChannel = firmware_common::EgressChannel::new();
/// The tee's copy for the 2.4 GHz radio
static BAND24_EGRESS: firmware_common::EgressChannel = firmware_common::EgressChannel::new();
/// Control messages to the sub-GHz radio task: a listen-before-talk change from the admin CLI
static SUB_GHZ_CTRL: firmware_common::RadioCtrlChannel = firmware_common::RadioCtrlChannel::new();
/// Control messages to the 2.4 GHz radio task
static BAND24_CTRL: firmware_common::RadioCtrlChannel = firmware_common::RadioCtrlChannel::new();
/// Real key-up completions, from either radio to the engine.
/// A frame keyed on both radios completes twice, so the engine's retransmit anchoring treats the second as a no-op.
static TX_DONE: firmware_common::TxDoneChannel = firmware_common::TxDoneChannel::new();
/// The engine's `State`, held in a `'static` cell for the spawned engine task
static ENGINE_STATE: StaticCell<RefCell<State>> = StaticCell::new();

/// Bus peripherals that no image of this board uses
pub struct Spare {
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
                ENGINE_EGRESS.sender(),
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
                        ENGINE_EGRESS.sender(),
                        TX_DONE.receiver(),
                        self.cfg,
                    )
                })
                .expect("spawn engine task"),
        );
    }
}

/// Bring the board up and run the bridge with the build's filter and console lines and the add-ons of `A`.
/// `sources` spawns the tasks that publish readings, and runs after every other task is spawned.
pub async fn run<X: Extension, A: AddonSet>(spawner: Spawner, sources: impl FnOnce(Spawner, Spare)) -> ! {
    let config = esp_hal::Config::default().with_cpu_clock(CpuClock::max());
    let peripherals = esp_hal::init(config);

    // Allocate 98768 bytes from the reclaimed-RAM segment for the engine
    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 98768);

    // The fixed supply keeps the wake lock held, so the bridge idles in wait-for-interrupt
    let _deep_sleep = esp_common::sleep::start_scheduler(spawner, peripherals.TIMG0, peripherals.LPWR);

    // The companion link on UART0, this headless board's only access, up on the first executor
    X::spawn_console(spawner, peripherals.UART0);

    let cfg = node_config::sub_ghz_config();
    let band24_cfg = node_config::band24_config(&cfg);
    info!(
        "meshcore-rs t-lora-dual v{=str} \"{=str}\", built at unix {}",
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

    // First-boot identity entropy from the ESP32's SAR-ADC TRNG, since the radios are LR1121s
    let mut entropy = identity::Entropy::new(peripherals.RNG, peripherals.ADC1);
    let mut flash = esp_storage::FlashStorage::new(peripherals.FLASH);
    let node_id = firmware_common::identity::load_or_provision(
        &mut flash,
        identity::FLASH_OFFSET,
        identity::SECTOR_SIZE,
        &cfg,
        |s| *s = entropy.seed(),
    );

    // Spawned before the damaged-identity halt below, because wipe-identity is the only recovery
    // and the halt message that names it requires a running wipe task.
    spawner.spawn(
        esp_common::maintenance::identity_wipe_task(flash, identity::FLASH_OFFSET, identity::SECTOR_SIZE)
            .expect("spawn identity wipe"),
    );

    if node_id.is_corrupt {
        // A bridge halts rather than advertise throwaway keys on either band
        firmware_common::identity::quarantine_halt(|line| error!("{=str}", line)).await
    }

    let mut identity = node_id.identity;
    let jitter_seed = node_id.jitter_seed;
    // Append eFuse MAC hash to node name before engine consumes identity
    identity.name =
        firmware_common::identity::serial_name(cfg.node_name, esp_hal::efuse::base_mac_address().as_bytes());
    info!("identity: {=[u8]:02x}", identity.public_key());

    // The engine is the whole bridge. Radio 0 (sub-GHz) is the radio of record for status queries
    let (engine, state) = NodeEngine::<Proto<WithAddons<A, X::Filter>>>::new(
        identity,
        McConfig {
            login: LoginConfig {
                admin_password: cfg.admin_password.map(|p| Vec::from(p.as_bytes())),
                guest_password: cfg.guest_password.map(|p| Vec::from(p.as_bytes())),
                ..LoginConfig::default()
            },
            radio_freq_khz: core::num::NonZeroU32::new(cfg.freq_hz / 1000),
            tx_power_dbm: i8::try_from(cfg.tx_power_dbm).unwrap_or(i8::MAX),
            channels: firmware_common::config::default_group_channels(),
            lbt_mode: cfg.lbt_mode,
            lbt_rssi_threshold: cfg.lbt_rssi_threshold,
            ..Default::default()
        },
    );
    let engine = engine.with_radio(RadioConfig::default().into());

    // Started before either radio, so the pixel is already off when the first key-up colours it
    spawner.spawn(led::led_task(peripherals.RMT, peripherals.GPIO5).expect("spawn led"));

    // Both LR1121s on one SPI bus, each with its own chip select
    let bus = radio::spi_bus(
        peripherals.SPI2,
        peripherals.GPIO25,
        peripherals.GPIO33,
        peripherals.GPIO32,
    );
    let (sub_ghz_nss, sub_ghz_reset, sub_ghz_busy, sub_ghz_irq) = radio::sub_ghz_lines(
        peripherals.GPIO27,
        peripherals.GPIO26,
        peripherals.GPIO36,
        peripherals.GPIO37,
    );
    let (band24_nss, band24_reset, band24_busy, band24_irq) = radio::band24_lines(
        peripherals.GPIO13,
        peripherals.GPIO21,
        peripherals.GPIO39,
        peripherals.GPIO34,
    );

    // Each radio's bring-up is independent, so with a failed chip on one band the node still repeats on the other.
    // The egress tee handles the undrained queue of a transport that never spawned.
    match radio::build_radio(
        radio::spi_device(bus, sub_ghz_nss),
        sub_ghz_reset,
        sub_ghz_irq,
        sub_ghz_busy,
        radio::Band::SubGhz,
        &cfg,
        RadioConfig::default(),
        jitter_seed,
    )
    .await
    {
        Ok((sched, rssi, version)) => {
            info!(
                "lr1121 sub-GHz hw {=u8:#04x} fw {=u8}.{=u8}, {} Hz",
                version.hw_version(),
                version.fw_major(),
                version.fw_minor(),
                cfg.freq_hz,
            );
            spawner.spawn(
                tasks::radio_task(
                    firmware_common::radio::PRIMARY,
                    sched,
                    rssi,
                    cfg,
                    INGRESS.sender(),
                    SUB_GHZ_EGRESS.receiver(),
                    TX_DONE.sender(),
                    SUB_GHZ_CTRL.receiver(),
                )
                .expect("spawn sub-GHz radio task"),
            );
            firmware_common::engine::attach_radio_ctrl(SUB_GHZ_CTRL.sender());
        }
        Err(err) => error!("lr1121 sub-GHz init failed: {}", err),
    }

    match radio::build_radio(
        radio::spi_device(bus, band24_nss),
        band24_reset,
        band24_irq,
        band24_busy,
        radio::Band::Band24,
        &band24_cfg,
        node_config::band24_preset(),
        jitter_seed,
    )
    .await
    {
        Ok((sched, rssi, version)) => {
            info!(
                "lr1121 2.4 GHz hw {=u8:#04x} fw {=u8}.{=u8}, {} Hz, {} dBm",
                version.hw_version(),
                version.fw_major(),
                version.fw_minor(),
                band24_cfg.freq_hz,
                band24_cfg.tx_power_dbm,
            );
            spawner.spawn(
                tasks::radio_task(
                    1,
                    sched,
                    rssi,
                    band24_cfg,
                    INGRESS.sender(),
                    BAND24_EGRESS.receiver(),
                    TX_DONE.sender(),
                    BAND24_CTRL.receiver(),
                )
                .expect("spawn 2.4 GHz radio task"),
            );
            firmware_common::engine::attach_radio_ctrl_on(1, BAND24_CTRL.sender());
        }
        Err(err) => error!("lr1121 2.4 GHz init failed: {}", err),
    }

    spawner.spawn(
        tasks::egress_tee_task(
            ENGINE_EGRESS.receiver(),
            [SUB_GHZ_EGRESS.sender(), BAND24_EGRESS.sender()],
        )
        .expect("spawn egress tee"),
    );

    let engine_state: &'static RefCell<State> = ENGINE_STATE.init(RefCell::new(state));
    A::spawn_engine(
        engine,
        EngineTask::<X> {
            spawner,
            state: engine_state,
            cfg,
            build: PhantomData,
        },
    );

    // Refresh the persisted checkpoint so the clock persists across reboots
    spawner.spawn(crate::clock::refresh_task(cfg.build_epoch).expect("spawn clock refresh"));
    sources(
        spawner,
        Spare {
            i2c0: peripherals.I2C0,
            i2c1: peripherals.I2C1,
            spi3: peripherals.SPI3,
            uart1: peripherals.UART1,
            uart2: peripherals.UART2,
        },
    );

    // Mains-powered from the 5 V pad, with no battery and no sleep path, declared `Fixed` so
    // `powersaving` is rejected and `Auto` runs Full.
    firmware_common::power::declare_supply(firmware_common::power::SupplySense::Fixed(
        firmware_common::power::PowerSource::Plugged,
    ));
    firmware_common::power::power_loop(firmware_common::power::PowerChannels::default()).await
}
