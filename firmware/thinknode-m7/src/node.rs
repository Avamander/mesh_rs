//! Elecrow ThinkNode M7 mains-powered repeater with wired Ethernet or Wi-Fi and UART0 console

use core::cell::RefCell;
use core::marker::PhantomData;

use defmt::info;
use embassy_executor::Spawner;
use embassy_time::Timer;
use esp_hal::clock::CpuClock;
use esp_hal::peripherals::{I2C0, I2C1, UART1, UART2};
use esp_hal::rtc_cntl::Rtc;
use firmware_common::BoardConfig;
use firmware_common::addon::{AddonSet, EngineSpawner, WithAddons};
use firmware_common::boot::AddonRecords;
use firmware_common::engine::Engine;
use mesh_core::proto::meshcore::state::State;

use crate::extension::Extension;
use crate::{board, clock, flash, identity, led, net, node_config, panic, radio, storage, tasks};

/// Bus peripherals that no image of this board uses
pub struct Spare {
    pub i2c0: I2C0<'static>,
    pub i2c1: I2C1<'static>,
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
        X::spawn_engine(self.spawner, engine, self.state, self.cfg);
    }

    fn spawn_set<A: AddonSet>(self, engine: Engine<WithAddons<A, X::Filter>>) {
        esp_common::headless::spawn_engine_loop(self.spawner, move || X::engine_loop(engine, self.state, self.cfg));
    }
}

/// Initialize board peripherals and run the node with extension `X` and the add-ons of `A`.
/// `sources` spawns the tasks that publish readings, and runs after every other task is spawned.
pub async fn run<X: Extension, A: AddonSet>(spawner: Spawner, sources: impl FnOnce(Spawner, Spare)) -> ! {
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));

    // Reboot once after flashing to restore the RTC clock tree before wall-clock restoration
    esp_common::reset::reboot_if_post_flash();
    // Fill unused stack memory before startup to measure peak stack usage later
    esp_common::census::paint_stack();
    crate::init_heap(peripherals.PSRAM);

    // Start the scheduler with a wake lock for mains power so idle uses WFI
    let _deep_sleep = esp_common::sleep::start_scheduler(spawner, peripherals.TIMG0, peripherals.LPWR);

    // Start the UART console first so initialization failures can be logged
    firmware_common::dfu::set_identity(firmware_common::identity!(repeater));
    X::spawn_console(spawner, peripherals.UART0);
    // Spawn the identity-wipe handler before identity provisioning
    spawner.spawn(esp_common::tasks::identity_wipe_task().expect("spawn identity wipe"));

    // Wait briefly for a serial monitor on the always-present WCH USB-UART bridge
    Timer::after_secs(1).await;

    let mut cfg = node_config::config();
    info!(
        "thinknode-m7 node v{=str} \"{=str}\" over {=str}, built at unix {=str}",
        mesh_core::proto::meshcore::FIRMWARE_VERSION_NUMBER,
        cfg.node_name,
        if cfg!(feature = "eth") { "eth" } else { "wifi" },
        env!("BUILD_UNIX_EPOCH"),
    );
    info!("main stack: {} bytes", esp_common::census::stack_size());
    if let Some(msg) = panic::take_panic() {
        defmt::error!("previous panic: {=str}", msg);
        panic::log_last_backtrace();
    }
    // Check minimum stack space once the console can report a failure
    esp_common::census::require_stack();

    // Restore time from the RTC until SNTP synchronizes after the network starts
    let rtc = Rtc::new(peripherals.RTC_TIMER);
    let facts = clock::restore(&rtc, cfg.build_epoch);
    info!("clock: warm boots {}, restored {}", facts.warm_boots, facts.restored);
    spawner.spawn(clock::refresh_task(rtc).expect("spawn clock refresh"));

    // Take the flash peripheral before network initialization so radio calibration data is available
    let mut fs = esp_common::flash::take(peripherals.FLASH);
    let mut entropy = identity::Entropy::new(peripherals.RNG, peripherals.ADC1);
    let node_id =
        firmware_common::identity::provision(&mut fs, identity::FLASH_OFFSET, identity::SECTOR_SIZE, &cfg, |s| {
            *s = entropy.seed()
        });
    let quarantined = node_id.quarantined;
    let jitter_seed = node_id.jitter_seed;
    // Read public key before `node_id.identity` moves into the engine
    let public_key = node_id.identity.public_key();
    let name_suffix = node_id.name_suffix;
    // Generate an independent PRNG seed for the network stack
    let stack_seed = entropy.seed_u64();
    // Generate a separate PRNG seed for OTA update TLS handshakes
    let ota_seed = entropy.seed_u64();
    core::mem::drop(entropy);

    // Wrap flash to the store window and mount persistent storage
    let mut flash = flash::Flash::new(fs, flash::WINDOW);
    let mut boot = storage::open_with::<AddonRecords<A, X::Records>>(&mut flash).await;
    let mut node = firmware_common::boot::open_node::<_, WithAddons<A, X::Filter>>(
        &mut boot,
        &mut cfg,
        node_id.identity,
        name_suffix,
    );
    let filter = node.engine.protocol_mut().filter_mut();
    X::restore(&mut boot.ext.inner, filter.inner_mut());
    boot.ext.restore(filter);
    // Apply saved power settings before starting the power loop
    firmware_common::power::apply_power_settings(&boot.settings);
    info!("identity {=[u8]:02x} \"{=str}\"", public_key, node.node_name.as_str(),);
    let headless = esp_common::headless::boot();
    let engine_state = headless.init_engine_state(node.state);
    // Transfer exclusive flash and store ownership to the storage task
    spawner.spawn(
        X::storage_task(flash, core::mem::replace(&mut boot.stores, Err(())), boot.health).expect("spawn storage"),
    );

    // Initialize the LR1110 radio unless the identity is quarantined
    let (radio_reset, radio_irq, radio_busy) =
        board::radio_lines(peripherals.GPIO39, peripherals.GPIO38, peripherals.GPIO13);
    let radio_spi = board::radio_spi(
        peripherals.SPI2,
        peripherals.GPIO11,
        peripherals.GPIO9,
        peripherals.GPIO10,
        peripherals.GPIO12,
    );
    if quarantined {
        defmt::error!(
            "identity is damaged, so the radio is disabled. Run wipe-identity on the console to \
             start over as a new node"
        );
        let _ = (radio_spi, radio_reset, radio_irq, radio_busy);
    } else {
        match radio::build_radio(
            radio_spi,
            radio_reset,
            radio_irq,
            radio_busy,
            &cfg,
            node.radio_preset,
            jitter_seed,
        )
        .await
        {
            Ok(radio::Bringup::Radio(sched, rssi, version)) => {
                info!(
                    "lr1110 hw {=u8:#04x} fw {=u8}.{=u8}",
                    version.hw_version(),
                    version.fw_major(),
                    version.fw_minor(),
                );
                spawner.spawn(
                    X::radio_task(
                        sched,
                        rssi,
                        cfg,
                        headless.ingress_sender(),
                        headless.egress_receiver(),
                        headless.tx_done_sender(),
                        led::activity(peripherals.GPIO46),
                        headless.radio_ctrl_receiver(),
                    )
                    .expect("spawn radio"),
                );
                firmware_common::engine::attach_radio_ctrl(headless.radio_ctrl_sender());
            }
            // The node runs without a radio until the service boot reboots
            #[cfg(feature = "radio-update")]
            Ok(radio::Bringup::Service { dev, version, request }) => {
                info!(
                    "lr1110 hw {=u8:#04x} fw {=u16:#06x}",
                    version.hw_version(),
                    version.fw(),
                );
                spawner.spawn(radio::service_task(dev, version, request).expect("spawn radio service"));
            }
            Err(err) => defmt::error!("LR1110 initialization failed: {}", err),
        }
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

    // Start the network link (repeating continues regardless of network link state)
    #[cfg(feature = "eth")]
    let stack = {
        let spi = board::eth_spi(
            peripherals.SPI3,
            peripherals.GPIO47,
            peripherals.GPIO14,
            peripherals.GPIO48,
            peripherals.GPIO21,
        );
        match net::eth::start(spawner, spi, board::mac(), &node.node_name, stack_seed).await {
            Ok(stack) => Some(stack),
            Err(err) => {
                defmt::error!("eth: {:?}", defmt::Debug2Format(&err));
                None
            }
        }
    };
    // Start the Wi-Fi station task using saved credentials
    #[cfg(feature = "wifi")]
    let stack = Some(net::wifi::start(spawner, peripherals.WIFI, &node.node_name, stack_seed));

    if let Some(stack) = stack {
        spawner.spawn(net::sntp_task(stack, net::DEFAULT_NTP_HOST).expect("spawn sntp"));
        // Spawn uplinks before IP and time are ready since each uplink waits internally
        X::spawn_uplinks(spawner, stack, engine_state, public_key, cfg.node_name);
        // Spawn OTA firmware updates into the A/B slots
        X::spawn_updates(spawner, stack, ota_seed);
    }
    spawner.spawn(tasks::status_led_task(led::status(peripherals.GPIO3), stack).expect("spawn status led"));
    spawner.spawn(tasks::button_task(board::button(peripherals.GPIO4), stack).expect("spawn button"));
    // Log periodic heap and stack stats to the console
    spawner.spawn(esp_common::census::heartbeat_silent().expect("spawn heartbeat"));
    sources(
        spawner,
        Spare {
            i2c0: peripherals.I2C0,
            i2c1: peripherals.I2C1,
            uart1: peripherals.UART1,
            uart2: peripherals.UART2,
        },
    );

    // Declare a fixed `Plugged` supply for this mains-powered board so `Auto` uses Full mode
    firmware_common::power::declare_supply(firmware_common::power::SupplySense::Fixed(
        firmware_common::power::PowerSource::Plugged,
    ));
    firmware_common::power::power_loop(firmware_common::power::PowerChannels::default()).await
}
