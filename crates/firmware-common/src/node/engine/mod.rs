//! Engine driver loop: steps `NodeEngine` on received frames and timers and queues transmit frames for the radio loop.
//! The internal engine timer drives periodic adverts and contact expiry once the first timer step arms it.

use alloc::vec::Vec;
use core::cell::{Cell, RefCell};

use embassy_futures::select::{Either, Either3, Either4, select, select3, select4};
use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_time::{Duration, Instant, Timer};
use mesh_core::proto::meshcore::state::State;
use mesh_core::proto::meshcore::status::{ERR_EVENT_FULL, ERR_EVENT_WATCHDOG_RESET};
use mesh_core::proto::meshcore::{
    AdvertBlobFault, AdvertKeyFault, Command, ContactFault, ContactKeyFault, ContactKeyTarget, ContactSnapshot,
    ContactsFault, Event, GroupChannel, MeshCoreProto, NoFilter, PacketFilter,
};

use crate::flash_store::StorageWrite;
use mesh_core::{CadReadback, ChannelReadback, Input, NodeEngine, Output, SupplyReadback};
use portable_atomic::{AtomicU32, AtomicU64, Ordering};

use crate::transport::{PRIMARY, TRANSPORTS};
use crate::{
    BoardConfig, CompanionCmdReceiver, CompanionEventSender, EgressSender, IngressReceiver, RadioControl,
    RadioCtrlSender, TxDoneReceiver, fanout,
};

mod hooks;
mod persist;
mod readings;
#[cfg(test)]
pub(crate) mod tests;

pub use hooks::{EngineHooks, NoHooks};
pub use persist::key_prefix;
#[doc(hidden)]
pub use persist::to_contact_snapshot;
use persist::{
    CONTACT_FINGERPRINTS, ContactPersist, apply_clock_change, apply_fem_change, apply_power_off, apply_radio_change,
    log_login_refusal, persist_command, persist_config_change, persist_contact_change,
};
pub use readings::self_battery_mv;
use readings::{SelfReadings, refresh_self_readings};

/// Protocol state machine run by a board, generic over its relay filter
pub type Proto<F = NoFilter> = MeshCoreProto<F>;

pub type Engine<F = NoFilter> = NodeEngine<Proto<F>>;

/// A chat node's engine, seeded with the board's config of record.
///
/// The carrier, power and LBT settings come from the board config, not the protocol defaults, since the status view and
/// companion app read them back (else a node reports 0.0 MHz and no LBT).
/// `preset` is the modulation the radio task is built from, overlaid with any persisted `RadioParams`.
/// `channels` is empty when flash storage replays channels, or holds default channels otherwise.
///
/// A repeater builds its own: it has an admin login surface and no store to read a config back from.
#[must_use]
pub fn build<F: PacketFilter>(
    identity: mesh_core::proto::meshcore::identity::Identity,
    cfg: &BoardConfig,
    preset: mesh_core::RadioConfig,
    channels: Vec<GroupChannel>,
) -> (Engine<F>, State) {
    let (engine, state) = NodeEngine::<Proto<F>>::new(
        identity,
        mesh_core::proto::meshcore::Config {
            login: login_config(),
            login_stored: cfg!(feature = "login"),
            radio_freq_khz: core::num::NonZeroU32::new(cfg.freq_hz / 1000),
            tx_power_dbm: i8::try_from(cfg.tx_power_dbm).unwrap_or(i8::MAX),
            lbt_mode: cfg.lbt_mode,
            lbt_rssi_threshold: cfg.lbt_rssi_threshold,
            channels,
            build_epoch: cfg.build_epoch,
            max_airtime_per_minute_ms: cfg.max_airtime_per_minute_ms,
            ..Default::default()
        },
    );
    (engine.with_radio(preset.into()), state)
}

/// The login server's credentials with which the engine starts: the live credentials restored (or defaulted) before
/// this runs, so a stored password applies at boot and the runtime watch only delivers changes.
#[cfg(feature = "login")]
fn login_config() -> mesh_core::proto::meshcore::login::LoginConfig {
    let mut cfg = mesh_core::proto::meshcore::login::LoginConfig::default();
    cfg.set_passwords(crate::login::current_bytes());
    cfg
}

/// A build without the login feature is never a login server, so its credentials are empty
#[cfg(not(feature = "login"))]
fn login_config() -> mesh_core::proto::meshcore::login::LoginConfig {
    mesh_core::proto::meshcore::login::LoginConfig::default()
}

/// Wait until the login credentials change, or forever on a build that has no login server, so the engine loop's watch
/// arm does nothing where the feature is off.
async fn login_changed() {
    #[cfg(feature = "login")]
    crate::login::wait_changed().await;
    #[cfg(not(feature = "login"))]
    core::future::pending::<()>().await;
}

/// Airtime this node has transmitted since boot, in microseconds.
/// Charged by the radio loop at each frame's real key-up, so a frame dropped or deferred before it transmits is not
/// counted.
static TX_AIRTIME_US: AtomicU64 = AtomicU64::new(0);

#[must_use]
pub fn tx_airtime_us() -> u64 {
    TX_AIRTIME_US.load(Ordering::Relaxed)
}

/// Add airtime for a completed transmission (called by the radio loop).
/// The completion event uses a shallow channel that drops rather than blocking, so this total can undercount.
pub fn note_tx_airtime(us: u64) {
    TX_AIRTIME_US.fetch_add(us, Ordering::Relaxed);
}

/// Modelled airtime of all received frames since boot (µs), a measure of channel occupancy
static RX_AIRTIME_US: AtomicU64 = AtomicU64::new(0);

#[must_use]
pub fn rx_airtime_us() -> u64 {
    RX_AIRTIME_US.load(Ordering::Relaxed)
}

/// Charge a reception's modelled airtime, for every frame the radio loop receives
pub fn note_rx_airtime(us: u64) {
    RX_AIRTIME_US.fetch_add(us, Ordering::Relaxed);
}

use crate::wall_clock::wall_epoch_base;
// Wall clock is implemented in its own module, re-exported so consumers keep importing it from here
pub use crate::wall_clock::{
    ClockSource, Correction, STEP_THRESHOLD_SECS, aiding_clock_unix, claim, clock_source, seeded_wall_clock_unix,
    set_wall_clock_unix, uptime_secs, wait_clock_changed, wait_clock_changed_aid, wall_clock_unix,
};

/// Latest clock-tower request status published by the engine loop for external readers
static CLOCK_TOWER: Mutex<CriticalSectionRawMutex, Cell<crate::clock_tower::Status>> =
    Mutex::new(Cell::new(crate::clock_tower::Status {
        state: crate::clock_tower::State::Idle,
        tower: None,
    }));

/// Returns the latest clock-tower request status
#[must_use]
pub fn clock_tower_status() -> crate::clock_tower::Status {
    CLOCK_TOWER.lock(Cell::get)
}

/// Latest repeater QoS telemetry snapshot published by the engine loop, `None` when QoS is absent
#[cfg(feature = "repeater")]
static QOS_SNAPSHOT: Mutex<CriticalSectionRawMutex, Cell<Option<mesh_core::mesh_qos::QosSnapshot>>> =
    Mutex::new(Cell::new(None));

/// Returns the latest repeater QoS snapshot for observer status export
#[cfg(feature = "repeater")]
#[must_use]
pub fn qos_snapshot() -> Option<mesh_core::mesh_qos::QosSnapshot> {
    QOS_SNAPSHOT.lock(Cell::get)
}

#[cfg(feature = "repeater")]
fn publish_qos_snapshot(snap: Option<mesh_core::mesh_qos::QosSnapshot>) {
    QOS_SNAPSHOT.lock(|cell| cell.set(snap));
}

/// Events the companion queue had no room for.
/// The fan-out never blocks the engine, so a consumer that falls behind loses events rather than stalling the mesh.
static COMPANION_DROPS: AtomicU32 = AtomicU32::new(0);

#[must_use]
pub fn companion_event_drops() -> u32 {
    COMPANION_DROPS.load(Ordering::Relaxed)
}

/// Wait limit for storage to return a faulted contact's advert, past which the fetch is abandoned
const ADVERT_FETCH_TIMEOUT_MS: u64 = 1_000;
/// Wait limit for a cold-contact fetch on an incoming-DM fault
const CONTACT_FETCH_TIMEOUT_MS: u64 = 1_000;
/// Wait limit for one page of a stored-contact enumeration, past which the scan is abandoned
const CONTACT_ENUM_PAGE_TIMEOUT_MS: u64 = 1_000;
/// Maximum passes in which a step services faults raised by servicing faults.
/// The one real chain is two long: a cold contact's record, then its stored advert.
/// The rest is headroom before giving up.
const FAULT_CHAIN_PASSES: usize = 4;

/// Duration of a companion-driven public-channel scan, the node-discovery window a repeater replies within
const CHANNEL_SCAN_WINDOW_MS: u64 = 60_000;
/// Interval between public-channel query waves, giving replies airtime before the next wave
const CHANNEL_SCAN_POLL_MS: u64 = 5_000;
/// Neighbours a wave queries, half the engine's pending-query table so a wave and the previous wave's late replies fit
/// in it together.
const CHANNEL_SCAN_QUERIES_PER_PASS: usize = mesh_core::proto::meshcore::state::MAX_PENDING_REQS / 2;

/// The panel sink of a loop run with [`NoHooks`], which a board without a panel passes as `None::<NoPanel>`
pub type NoPanel = fanout::UiSender<Event, 1>;

/// Step the engine forever: received frames, scheduled timers, and a one-shot zero-hop boot advert.
/// Board crates wrap this in a concrete `#[embassy_executor::task]`.
/// A board with a receiver sets the engine's GNSS readback before passing the engine in.
pub async fn engine_loop<F: PacketFilter>(
    engine: Engine<F>,
    state: &'static RefCell<State>,
    ingress: IngressReceiver,
    egress: EgressSender,
    tx_done: TxDoneReceiver,
    cfg: BoardConfig,
) {
    engine_loop_with(
        engine,
        state,
        ingress,
        egress,
        tx_done,
        cfg,
        None,
        None,
        None::<NoPanel>,
        NoHooks,
    )
    .await;
}

/// Like `engine_loop` but with app channels: receives commands from `cmd_rx`, fans out events to `event_tx` (companion)
/// and `ui_tx` (a panel, in the event type its hooks name), and offers `hooks` the steps a board's further services
/// follow.
#[allow(
    clippy::too_many_arguments,
    reason = "each parameter is a distinct engine channel or app channel"
)]
pub fn engine_loop_with_companion<F: PacketFilter, H: EngineHooks, const U: usize>(
    engine: Engine<F>,
    state: &'static RefCell<State>,
    ingress: IngressReceiver,
    egress: EgressSender,
    tx_done: TxDoneReceiver,
    cfg: BoardConfig,
    cmd_rx: CompanionCmdReceiver,
    event_tx: Option<CompanionEventSender>,
    ui_tx: Option<fanout::UiSender<H::PanelEvent, U>>,
    hooks: H,
) -> impl Future<Output = ()> {
    engine_loop_with(
        engine,
        state,
        ingress,
        egress,
        tx_done,
        cfg,
        Some(cmd_rx),
        event_tx,
        ui_tx,
        hooks,
    )
}

/// Waits for a companion command.
/// Without a command channel, this select arm remains pending forever and adds nothing on a repeater.
async fn companion_command(rx: Option<CompanionCmdReceiver>) -> Command {
    match rx {
        Some(rx) => rx.receive().await,
        None => core::future::pending().await,
    }
}

/// The radio loops' control channels, one per transport, attached by the board as it spawns each radio task.
/// Through these a listen-before-talk change from any admin path reaches the chip.
static RADIO_CTRL: Mutex<CriticalSectionRawMutex, Cell<[Option<RadioCtrlSender>; TRANSPORTS]>> =
    Mutex::new(Cell::new([None; TRANSPORTS]));

/// Attach the radio of record's control channel.
/// Attach before the engine task is spawned, since the loop replays the persisted CAD pin as it starts.
pub fn attach_radio_ctrl(sender: RadioCtrlSender) {
    attach_radio_ctrl_on(PRIMARY, sender);
}

/// Attach one transport's control channel, for a bridge with a radio on each band
pub fn attach_radio_ctrl_on(transport: usize, sender: RadioCtrlSender) {
    RADIO_CTRL.lock(|slots| {
        let mut attached = slots.get();
        if let Some(slot) = attached.get_mut(transport) {
            *slot = Some(sender);
        }
        slots.set(attached);
    });
}

/// Offer a control message to every attached radio loop, dropping it where a loop is behind
fn radio_control(msg: RadioControl) {
    for sender in RADIO_CTRL.lock(Cell::get).into_iter().flatten() {
        let _ = sender.try_send(msg);
    }
}

/// Channel state published by the radio of record, read for a CLI line.
/// A build without hardware CAD reports no calibration, whatever its loop published.
fn channel_readback() -> ChannelReadback {
    let lbt = crate::transport::lbt_counts();
    let packets = crate::transport::packet_counts();
    ChannelReadback {
        hardware_cad: Some(cfg!(feature = "hardware-cad")),
        cad: crate::transport::cad_state()
            .filter(|_| cfg!(feature = "hardware-cad"))
            .map(|cad| CadReadback {
                offset: cad.offset,
                pinned: cad.pinned,
                hits: cad.hits,
                count: cad.count,
            }),
        noise_floor_dbm: crate::transport::noise_floor_dbm(),
        tx_queue_len: u16::from(crate::transport::tx_queue_len()),
        // Upstream counts every failed packet read, which covers both a CRC drop and a read error
        recv_errors: packets.rx_crc_errors.saturating_add(packets.rx_errors),
        rssi_busy: lbt.rssi_busy,
        preamble_busy: lbt.preamble_busy,
        cad_busy: lbt.cad_busy,
        recoveries: lbt.recoveries,
        forced: lbt.forced,
        #[cfg(feature = "repeater")]
        qos_queued_mask: crate::transport::qos_queued_mask(),
        #[cfg(feature = "repeater")]
        chutil_permille: crate::transport::chutil_permille(),
    }
}

/// Supply readings sensed by the board, read for the `power` command.
/// External power on a `Sensed` board arrives on its USB port, and no board senses a solar charger.
fn supply_readback() -> SupplyReadback {
    use crate::power::{PowerSource, SupplySense};
    let (usb, external, charger) = match crate::power::supply_sense() {
        // VBUS or the charger's power-good drives the source.
        // `Plugged` is also what a VBUS-only board reports while the cell charges, so it leaves the charger unknown.
        SupplySense::Sensed => match crate::power::power_source() {
            PowerSource::Battery => (Some(false), Some(false), Some(false)),
            PowerSource::Plugged => (Some(true), Some(true), None),
            PowerSource::Charging => (Some(true), Some(true), Some(true)),
            PowerSource::Unknown => (None, None, None),
        },
        // USB frames show a host, and a silent bus may still supply a wall charger's power
        SupplySense::HostOnly => {
            let host = crate::power::usb_host_attached().then_some(true);
            (host, host, None)
        }
        // A declared fixed supply such as PoE reports external power and charge state, not USB
        SupplySense::Fixed(fixed) => match fixed {
            PowerSource::Battery => (None, Some(false), Some(false)),
            PowerSource::Plugged => (None, Some(true), Some(false)),
            PowerSource::Charging => (None, Some(true), Some(true)),
            PowerSource::Unknown => (None, None, None),
        },
        // Battery detection by voltage reports no external power while battery operation is assumed
        #[cfg(feature = "battery-assume")]
        SupplySense::Unsensed if crate::power::effective_source().on_battery() => (None, Some(false), None),
        SupplySense::Unsensed => (None, None, None),
    };
    SupplyReadback {
        battery_mv: self_battery_mv(),
        usb,
        solar_charger: None,
        external,
        charger,
    }
}

/// The `identify` line past its prefix: crate name, version, any bootloader and the build type
fn board_readback() -> &'static str {
    let line = crate::dfu::identity();
    line.strip_prefix("identify:").unwrap_or(line).trim_ascii_start()
}

/// The loop shared by both wrappers above.
/// The caller decides at run time whether to attach a command channel, using the same loop in either case.
#[allow(
    clippy::too_many_arguments,
    reason = "each parameter is a distinct engine channel or app channel"
)]
pub async fn engine_loop_with<F: PacketFilter, H: EngineHooks, const U: usize>(
    mut engine: Engine<F>,
    state: &'static RefCell<State>,
    ingress: IngressReceiver,
    egress: EgressSender,
    tx_done: TxDoneReceiver,
    cfg: BoardConfig,
    cmd_rx: Option<CompanionCmdReceiver>,
    event_tx: Option<CompanionEventSender>,
    ui_tx: Option<fanout::UiSender<H::PanelEvent, U>>,
    mut hooks: H,
) {
    crate::wall_clock::note_build_epoch(cfg.build_epoch);
    let mut outputs: Vec<Output<Proto<F>>> = Vec::new();
    let event_sinks = EventSinks {
        companion: event_tx,
        ui: ui_tx,
    };
    let mut next_wake: Option<u64> = None;
    let mut boot_advert = Some(Instant::now() + Duration::from_secs(cfg.boot_advert_secs));
    // A companion-driven public-channel scan: its monotonic deadline (None when idle), the neighbours already queried
    // this scan, and when the next query wave is due.
    let mut scan_until: Option<u64> = None;
    let mut scan_queried: Vec<[u8; 32]> = Vec::new();
    let mut scan_next_wave: u64 = 0;
    // Queries designated clock-tower contacts in turns granted by the ambient acquisition scheduler, starting after a
    // boot hold-off delay.
    let mut tower = crate::clock_tower::Scheduler::new(now_ms());
    // Monotonic deadline of the tower turn waiting for its reply
    let mut tower_turn_until: Option<u64> = None;
    // Last published self-telemetry readings, so a refresh only steps the engine on a change
    let mut last_self_readings: Option<SelfReadings> = None;

    // Time requests require unpredictable tags to prevent replay of recorded replies, so requests are disabled if the
    // board did not register a random number generator.
    if !crate::random::installed() {
        defmt::info!("clock tower requests off: no randomness source");
    }
    // The uniqueness blobs of status and telemetry requests draw from the board's generator, or from the engine's fixed
    // stream where it has none.
    if let (Some(high), Some(low)) = (crate::random::draw_u32(), crate::random::draw_u32()) {
        engine.seed_entropy(u64::from(high) << 32 | u64::from(low));
    }

    // Flash holds the contact set and the table is only a window onto it, so a resident miss means absence only where a
    // store mounted.
    // Without one, a board fails the miss outright.
    engine.set_cold_contacts(crate::flash_store::store_mounted());

    // This firmware sets the board clock, so an admin's `time`/`clock sync` is accepted and the adopted epoch is
    // applied on delivery.
    engine.set_clock_settable(true);

    // The CLI's channel readbacks answer from what the radio loop publishes
    engine.set_channel_readback(Some(channel_readback));

    // Every GET_STATUS reply of a boot entered by a watchdog reset carries `ERR_EVENT_WATCHDOG_RESET`
    if crate::power::reset_cause() == Some(crate::power::ResetCause::Watchdog) {
        engine.note_boot_err_events(&mut *state.borrow_mut(), ERR_EVENT_WATCHDOG_RESET);
    }

    // `power` reads the supply senses, `board` the identity line and `identify` the identity line with the DFU address,
    // each read anew per request.
    engine.set_supply_readback(Some(supply_readback));
    engine.set_board_readback(Some(board_readback));
    engine.set_identify_readback(Some(crate::dfu::identity_with_dfu));

    // Read when `reboot` arrives, since the maintenance task attaches after this loop may start
    engine.set_reboot_served(Some(crate::maintenance::reboot_served));
    engine.set_power_off_served(Some(crate::power::power_off_available));
    #[cfg(feature = "rtc-wake")]
    engine.set_wake_alarm_ready(Some(crate::power::wake_alarm_ready));
    engine.set_ota_dfu(Some(crate::dfu::ota_dfu_ready));
    engine.set_board_settings(Some(crate::vendor::run_remote_setting));

    // A held CAD offset outlives the reboot.
    // The radio loop applies it when it drains its channel, whether it has started or not.
    if let Some(offset) = cfg.cad_pin {
        radio_control(RadioControl::CadTune(crate::CadTune::Pin(offset)));
    }
    #[cfg(feature = "repeater")]
    {
        if let Some(qcfg) = engine.protocol().qos_radio_config() {
            radio_control(RadioControl::SetQos(qcfg));
        }
        publish_qos_snapshot(engine.protocol().qos_snapshot());
    }

    // Only the engine can read the dedup ring, so this loop takes the power-off snapshot
    crate::durable::attach();

    // The advert policy is mirrored beside the operator's location, so a reading from the node reports exactly the
    // location in the advert.
    crate::position::set_advert_policy(engine.advert_loc_policy());

    // The first step arms the engine's periodic timers via its ArmTimer output
    let now = stamp_clocks(&mut engine, &cfg);

    // Fingerprints gate persistence to material changes.
    // Seeded from restored contacts to prevent rewrites on first hearing, and claimed at the cap steady state reaches.
    let mut contact_persist = ContactPersist {
        fps: mesh_core::records::seed_fingerprints(&state.borrow(), CONTACT_FINGERPRINTS),
        removals: heapless::Vec::new(),
        // Sweeps before this loop started do not affect the fingerprints it just seeded
        swept_seen: crate::flash_store::contacts_swept(),
    };

    engine.handle(&mut *state.borrow_mut(), Input::Timer { now }, &mut outputs);
    // Seed self-telemetry at boot so path-discovery pings resolve before the first battery sample
    refresh_self_readings(
        &mut engine,
        state,
        now,
        &mut last_self_readings,
        &mut hooks,
        &mut outputs,
    );
    dispatch_all(
        state,
        &mut outputs,
        &egress,
        &mut next_wake,
        event_sinks,
        &mut contact_persist,
        &mut hooks,
        cfg.build_epoch,
        false,
    )
    .await;
    clamp_to_hooks(&mut next_wake, &mut hooks);

    loop {
        // Whether this step serves an app command, whose replies wait for companion room
        let mut answering = false;
        let woke = select3(
            select4(
                ingress.receive(),
                engine_timer(next_wake.map(Instant::from_millis)),
                wait_at(boot_advert),
                companion_command(cmd_rx),
            ),
            select4(
                tx_done.receive(),
                crate::durable::wait_capture(),
                login_changed(),
                crate::vendor::wait_config_report(),
            ),
            select4(
                crate::vendor::wait_cli(),
                crate::channel_scan::wait_action(),
                crate::readings::wait_changed(),
                select(
                    crate::ambient::wait_changed(crate::ambient::Method::Tower),
                    crate::flash_store::wait_contacts_deleted(),
                ),
            ),
        )
        .await;
        // Error flags raised since the last wake are added before this wake's step, so a stats request reports them
        engine.note_err_events(&mut *state.borrow_mut(), crate::transport::take_err_events());
        // Refund tokens and record expirations reported by the radio loop's lock-free accumulators
        #[cfg(feature = "repeater")]
        {
            for (idx, (exp_count, refund_us)) in crate::transport::take_qos_feedback().into_iter().enumerate() {
                if let Some(class) = mesh_core::mesh_qos::QosClass::from_index(idx as u8) {
                    if exp_count > 0 {
                        engine
                            .protocol_mut()
                            .note_qos_expired_batch(class, exp_count, refund_us);
                    } else if refund_us > 0 {
                        engine.protocol_mut().note_qos_refund(class, refund_us);
                    }
                }
            }
        }
        match woke {
            Either3::First(Either4::First((frame, meta))) => {
                // The advert cold-key fault gates on the stored count, kept by the storage task
                engine.set_stored_contacts(crate::flash_store::contacts_stored() as usize);
                let now = stamp_clocks(&mut engine, &cfg);
                engine.handle(
                    &mut *state.borrow_mut(),
                    Input::RawRx {
                        frame: &frame,
                        meta: Some(meta),
                        now,
                    },
                    &mut outputs,
                );
            }
            Either3::First(Either4::Second(())) => {
                next_wake = None;
                let now = stamp_clocks(&mut engine, &cfg);
                diag!("engine timer wake at {} ms", now);
                // Refresh ahead of the timer step, so a telemetry subscription push reads this wake's readings.
                // A battery, fix or hook record change waits for this wake.
                refresh_self_readings(
                    &mut engine,
                    state,
                    now,
                    &mut last_self_readings,
                    &mut hooks,
                    &mut outputs,
                );
                engine.handle(&mut *state.borrow_mut(), Input::Timer { now }, &mut outputs);
            }
            Either3::First(Either4::Third(())) => {
                boot_advert = None;
                defmt::info!("sending boot advert (zero-hop)");
                let now = stamp_clocks(&mut engine, &cfg);
                engine.handle(
                    &mut *state.borrow_mut(),
                    Input::AppCmd {
                        cmd: Command::AdvertiseLocal,
                        now,
                    },
                    &mut outputs,
                );
            }
            // An app command from the companion task (BLE/serial), stepped like any other input
            Either3::First(Either4::Fourth(cmd)) => {
                answering = true;
                app_command(&mut engine, state, &cfg, cmd, &mut hooks, &mut outputs);
            }
            // A completed transmit on the radio: anchors this frame's retransmit deadline at the completion instant and
            // adds its airtime.
            // A tag matching no pending DM only records airtime.
            Either3::Second(Either4::First(complete)) => {
                engine.handle(
                    &mut *state.borrow_mut(),
                    Input::TxDone {
                        airtime_us: complete.airtime_us,
                        now: complete.at,
                        tx_tag: Some(complete.tx_tag),
                        is_flood: complete.is_flood,
                        is_local: complete.is_local,
                    },
                    &mut outputs,
                );
            }
            // The node is powering off and needs the snapshot only this loop holds.
            // Not a step, since the engine is finished and nothing would consume its output.
            Either3::Second(Either4::Second(())) => {
                let seen = engine.dedup_snapshot(now_ms(), crate::records::DEDUP_SNAPSHOT_MAX);
                crate::durable::serve_capture(&seen);
                continue;
            }
            // An operator changed a login password over the console: copy the credentials into the live login server so
            // a remote login authenticates without a restart.
            // Not a step.
            Either3::Second(Either4::Third(())) => {
                #[cfg(feature = "login")]
                engine.set_login(crate::login::current_bytes());
                continue;
            }
            // Send a `config` report with the non-default settings of this engine.
            // Not a step.
            Either3::Second(Either4::Fourth(collected)) => {
                crate::vendor::send_config_report(&collected, &engine.config_diff()).await;
                continue;
            }
            // A repeater's local serial link ran a frame CLI line.
            // No companion server sends the reply, so this loop steps the engine, sends the one RESP_CODE_CLI_REPLY
            // frame itself, then continues to the tail dispatch so an advert the line raised still reaches the
            // radio.
            Either3::Third(Either4::First(line)) => {
                let text = core::str::from_utf8(&line).unwrap_or("");
                let (prefix, bare) = mesh_core::proto::meshcore::cli::split_reply_prefix(text);
                let prefix = prefix.as_bytes().to_vec();
                let bare = bare.as_bytes().to_vec();
                // The same pre-step the companion command arm runs before an engine step
                engine.set_stored_contacts(crate::flash_store::contacts_stored() as usize);
                let now = stamp_clocks(&mut engine, &cfg);
                engine.handle(
                    &mut *state.borrow_mut(),
                    Input::AppCmd {
                        cmd: Command::RunCli {
                            line: bare.clone(),
                            token: None,
                        },
                        now,
                    },
                    &mut outputs,
                );
                // Answer the reply on the push queue, not the companion fan-out a repeater lacks, leaving any other
                // output for the tail dispatch.
                let pos = outputs
                    .iter()
                    .position(|o| matches!(o, Output::Deliver(Event::CliReply { .. })));
                if let Some(pos) = pos
                    && let Output::Deliver(Event::CliReply { handled, text, .. }) = outputs.remove(pos)
                {
                    crate::vendor::push_cli_reply(&prefix, handled, &text, &bare).await;
                }
            }
            // The tower turn and wake time below are recomputed from the changed rotation
            Either3::Third(Either4::Fourth(Either::First(()))) => {}
            Either3::Third(Either4::Fourth(Either::Second(mut public_keys))) => {
                // A contact back in the table was received again after the delete, and its record is written again
                public_keys.retain(|key| state.borrow().contact(key).is_none());
                if !public_keys.is_empty() {
                    outputs.push(Output::Deliver(Event::ContactsDeleted { public_keys }));
                }
            }
            // A published reading changed or was withdrawn, or the power source changed.
            // The telemetry is refreshed at once, so the next reply has the change and the history has its time.
            Either3::Third(Either4::Third(())) => {
                let now = stamp_clocks(&mut engine, &cfg);
                refresh_self_readings(
                    &mut engine,
                    state,
                    now,
                    &mut last_self_readings,
                    &mut hooks,
                    &mut outputs,
                );
            }
            // A companion requested a public-channel scan or an add by name.
            // Both need the command dispatch and neighbour table this loop owns, and both fall through to the tail
            // dispatch so the probe or the channel's own advert reaches the radio.
            Either3::Third(Either4::Second(action)) => {
                let now = stamp_clocks(&mut engine, &cfg);
                match action {
                    crate::channel_scan::Action::Scan => {
                        engine.handle(
                            &mut *state.borrow_mut(),
                            Input::AppCmd {
                                cmd: Command::DiscoverNodes,
                                now,
                            },
                            &mut outputs,
                        );
                        // Start a new scan window with an empty query set, delaying the first wave by one poll so
                        // neighbour replies arrive first.
                        scan_until = Some(now_ms() + CHANNEL_SCAN_WINDOW_MS);
                        scan_queried.clear();
                        scan_next_wave = now_ms() + CHANNEL_SCAN_POLL_MS;
                    }
                    crate::channel_scan::Action::Add(name) => {
                        let group = mesh_core::proto::meshcore::group::GroupChannel::from_hashtag(
                            core::str::from_utf8(&name).unwrap_or(""),
                        );
                        // A channel already held under this key reports its slot, so a repeated add never splits one
                        // channel's traffic across two slots.
                        // Otherwise the lowest free slot in the engine's table, so gaps fill before the table grows.
                        let (held, slot) = {
                            let st = state.borrow();
                            let held = (0..mesh_core::budget::CHANNELS_CAP as u8).find(|&i| {
                                st.channel_at(i)
                                    .is_some_and(|ch| ch.key_len == group.key_len && ch.secret == group.secret)
                            });
                            let free = (0..mesh_core::budget::CHANNELS_CAP as u8).find(|&i| st.channel_at(i).is_none());
                            (held, free)
                        };
                        match (held, slot) {
                            (Some(held), _) => {
                                crate::vendor::try_emit(
                                    &mesh_core::proto::meshcore::vendor::encode_channel_add_result(
                                        mesh_core::proto::meshcore::vendor::ChannelAddStatus::Ok,
                                        held,
                                    ),
                                );
                            }
                            (None, Some(slot)) => {
                                engine.handle(
                                    &mut *state.borrow_mut(),
                                    Input::AppCmd {
                                        cmd: Command::SetChannel {
                                            channel_idx: slot,
                                            channel: Some(group.clone()),
                                        },
                                        now,
                                    },
                                    &mut outputs,
                                );
                                // Persist with the engine install, as the phone-sync path does
                                let mut record = crate::records::ChannelRecord {
                                    version: crate::records::RECORD_VERSION,
                                    index: slot,
                                    name: name.to_vec(),
                                    secret: group.secret,
                                    key_len: group.key_len as u8,
                                    scope_kind: None,
                                    scope_key: None,
                                };
                                record.set_scope(group.scope);
                                crate::flash_store::persist(StorageWrite::Channel(record));
                                // Whatever else lists the node's channels keeps its own copy, so the hook updates it on
                                // every phone write.
                                hooks.channel_configured(ui_tx, slot, &name, &group);
                                crate::vendor::try_emit(
                                    &mesh_core::proto::meshcore::vendor::encode_channel_add_result(
                                        mesh_core::proto::meshcore::vendor::ChannelAddStatus::Ok,
                                        slot,
                                    ),
                                );
                            }
                            (None, None) => {
                                crate::vendor::try_emit(
                                    &mesh_core::proto::meshcore::vendor::encode_channel_add_result(
                                        mesh_core::proto::meshcore::vendor::ChannelAddStatus::Full,
                                        0,
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }
        // Step one command of the hooks, unless this step already raised a flash fault: a dispatch keeps one fault of
        // each kind, so a second command could replace the first command's fault.
        let faulted = outputs
            .iter()
            .any(|out| matches!(out, Output::Deliver(ev) if is_fault(ev)));
        if !faulted {
            // The state borrow ends with this statement, since the command's own step borrows it again
            let cmd = hooks.next_command(&state.borrow());
            if let Some(cmd) = cmd {
                app_command(&mut engine, state, &cfg, cmd, &mut hooks, &mut outputs);
            }
        }
        // Apply any incoming clock-tower reply before draining outputs.
        // A reply that sets or confirms the clock stops the ambient rotation, also when it arrives after its turn.
        for out in &outputs {
            if let Output::Deliver(Event::TimeReply { from, unix_time, tier }) = out
                && tower.on_reply(from, *unix_time, *tier)
            {
                tower_turn_until = None;
                crate::ambient::end_turn(crate::ambient::Method::Tower, true);
            }
        }
        if !crate::ambient::finished() {
            // The tower can run from its next due time while a candidate and randomness exist
            let ready = {
                let st = state.borrow();
                (crate::random::installed() && crate::clock_tower::has_candidate(&st.contacts))
                    .then_some(tower.due_at_ms())
            };
            crate::ambient::set_ready(crate::ambient::Method::Tower, ready);
        }
        if tower_turn_until.is_some_and(|until| now_ms() >= until) {
            tower_turn_until = None;
            crate::ambient::end_turn(crate::ambient::Method::Tower, false);
        }
        // Issue a clock-tower time request in a granted turn
        if crate::ambient::take_turn(crate::ambient::Method::Tower) {
            let now = stamp_clocks(&mut engine, &cfg);
            let ask = {
                let st = state.borrow();
                tower.on_due(
                    now,
                    engine.clock_tower_interval_secs(),
                    &st.contacts,
                    crate::random::draw_u32(),
                )
            };
            match ask {
                Some(cmd) => {
                    engine.handle(&mut *state.borrow_mut(), Input::AppCmd { cmd, now }, &mut outputs);
                    tower_turn_until = Some(now_ms() + crate::clock_tower::REPLY_WAIT_MS);
                }
                None => crate::ambient::end_turn(crate::ambient::Method::Tower, false),
            }
        }
        CLOCK_TOWER.lock(|cell| cell.set(tower.status()));
        #[cfg(feature = "repeater")]
        publish_qos_snapshot(engine.protocol().qos_snapshot());
        // A running public-channel scan: stream any names in this step's replies, fan the next query wave when due, and
        // close the window at its deadline or once discovery is turned off.
        if let Some(until) = scan_until {
            for out in &outputs {
                if let Output::Deliver(Event::ChannelsReply { names, .. }) = out {
                    for name in names {
                        crate::vendor::try_emit(&mesh_core::proto::meshcore::vendor::encode_channel_found(name));
                    }
                }
            }
            let mono = now_ms();
            if mono >= until || !crate::discovery::enabled() {
                scan_until = None;
                scan_queried.clear();
                crate::vendor::try_emit(&mesh_core::proto::meshcore::vendor::encode_channel_scan_done());
            } else if mono >= scan_next_wave {
                let wave: Vec<[u8; 32]> = {
                    let st = state.borrow();
                    st.neighbours()
                        .iter()
                        .filter(|n| !scan_queried.contains(&n.public_key))
                        .take(CHANNEL_SCAN_QUERIES_PER_PASS)
                        .map(|n| n.public_key)
                        .collect()
                };
                if !wave.is_empty() {
                    let now = stamp_clocks(&mut engine, &cfg);
                    for to in wave {
                        engine.handle(
                            &mut *state.borrow_mut(),
                            Input::AppCmd {
                                cmd: Command::RequestChannels { to },
                                now,
                            },
                            &mut outputs,
                        );
                        scan_queried.push(to);
                    }
                }
                // Advanced even on an empty pass, so the timer paces at the poll interval rather than spinning on a
                // wake time in the past.
                scan_next_wave = mono + CHANNEL_SCAN_POLL_MS;
            }
        }
        {
            let st = state.borrow();
            // Offered after every step, not on the timer arm: an idle engine's timer can wait for hours, and a
            // reading published from it would be stale.
            hooks.on_step(&st);
            // The permission table and the dup count are in the state this loop steps, so their stored copies are
            // updated here instead of on a separate timer.
            crate::durable::after_step(&st, now_ms());
        }
        let mut faults = dispatch_all(
            state,
            &mut outputs,
            &egress,
            &mut next_wake,
            event_sinks,
            &mut contact_persist,
            &mut hooks,
            cfg.build_epoch,
            answering,
        )
        .await;
        // A resume can raise the next fault in a chain: sharing a contact only flash holds needs the record first, then
        // its stored advert.
        // Serve until a pass raises none, bounded so a chain that never settles cannot stall the loop.
        for pass in 0..FAULT_CHAIN_PASSES {
            if !faults.pending() {
                break;
            }
            // A power-off request for the snapshot while this chain runs is served here, so a chain several fetch
            // timeouts long does not outlast the capture's bounded wait.
            if let Either::First(()) = select(crate::durable::wait_capture(), core::future::ready(())).await {
                let seen = engine.dedup_snapshot(now_ms(), crate::records::DEDUP_SNAPSHOT_MAX);
                crate::durable::serve_capture(&seen);
            }
            if pass + 1 == FAULT_CHAIN_PASSES {
                defmt::warn!("flash faults still chaining after {} passes", pass + 1);
            }
            let mut raised = PendingFaults::default();
            // Share/export faulted on an aged-out raw advert: fetch from flash and resume
            if let Some(fault) = faults.advert.take() {
                let want = key_prefix(&fault.public_key);
                crate::flash_store::request_advert_read(want);
                let blob = loop {
                    match select(
                        crate::flash_store::wait_advert_read_reply(),
                        Timer::after(Duration::from_millis(ADVERT_FETCH_TIMEOUT_MS)),
                    )
                    .await
                    {
                        // A reply from a fault that timed out earlier: discard and wait for ours
                        Either::First(reply) if reply.prefix != want => continue,
                        Either::First(reply) => break reply.blob,
                        Either::Second(()) => {
                            defmt::warn!("advert fetch timed out");
                            break None;
                        }
                    }
                };
                raised.absorb(
                    resume_fault(
                        &mut engine,
                        state,
                        &cfg,
                        Command::ResumeAdvertBlob { fault, blob },
                        &mut outputs,
                        &egress,
                        &mut next_wake,
                        event_sinks,
                        &mut contact_persist,
                        &mut hooks,
                        answering,
                    )
                    .await,
                );
            }
            // Decryption failed, so the sender is unknown or non-resident.
            // Fetch by pubkey hash and resume to retry.
            if let Some(fault) = faults.contact.take() {
                let want = crate::flash_store::ContactReadRequest::Hash(fault.hash_prefix);
                let records = read_stored_contacts(want).await.unwrap_or_else(|| {
                    defmt::warn!("cold-contact fetch timed out, dropping deferred DM");
                    Vec::new()
                });
                raised.absorb(
                    resume_fault(
                        &mut engine,
                        state,
                        &cfg,
                        Command::ResumeContact { fault, records },
                        &mut outputs,
                        &egress,
                        &mut next_wake,
                        event_sinks,
                        &mut contact_persist,
                        &mut hooks,
                        answering,
                    )
                    .await,
                );
            }
            // An enumeration served the resident table and has stored contacts left.
            // Page them in and feed each back as a further chunk, one listing's scan at a time in the order raised.
            // Nothing here raises a new fault.
            while let Some(fault) = faults.contacts.pop_front() {
                // A listing that closed while its scan waited is answered closed, unscanned
                if crate::flash_store::take_closed(fault.token) {
                    close_contacts_short(&mut engine, state, &cfg, fault, &mut outputs);
                    raised.absorb(
                        dispatch_all(
                            state,
                            &mut outputs,
                            &egress,
                            &mut next_wake,
                            event_sinks,
                            &mut contact_persist,
                            &mut hooks,
                            cfg.build_epoch,
                            answering,
                        )
                        .await,
                    );
                    continue;
                }
                // The scan skips what the table just served, so it needs the current resident set.
                // A prefix from a since-demoted contact would be served by neither tier and dropped.
                crate::flash_store::note_residents(state.borrow().contacts.iter().map(|c| key_prefix(&c.public_key)));
                let seq = crate::flash_store::request_contact_enum(fault.since, fault.token);
                let mut offset = fault.offset;
                loop {
                    // One deadline per page, so commands served while it is awaited do not extend the wait for a page
                    // that never comes.
                    let page_due = Instant::now() + Duration::from_millis(CONTACT_ENUM_PAGE_TIMEOUT_MS);
                    let page = loop {
                        // Commands are polled first: the storage task queues the next page while this one is
                        // dispatched, so a page polled first would always be ready and no command would be served for
                        // the whole scan.
                        // The deadline is polled last, so a page that arrived while commands were served is taken.
                        match select3(
                            companion_command(cmd_rx),
                            crate::flash_store::wait_contact_enum_page(),
                            Timer::at(page_due),
                        )
                        .await
                        {
                            // A page left over from an enumeration that timed out.
                            // The scan behind it has moved on, so drop it rather than splicing it into this one.
                            Either3::Second(page) if page.seq != seq => continue,
                            Either3::Second(page) => break page,
                            Either3::Third(()) => {
                                defmt::warn!("stored-contact page timed out, closing the enumeration short");
                                // No request needs the scan now, so end it instead of waiting on a page while every
                                // other storage request is queued behind it.
                                crate::flash_store::abandon_contact_enum();
                                break crate::flash_store::ContactEnumPage {
                                    seq,
                                    records: Vec::new(),
                                    done: true,
                                };
                            }
                            // An app command is served between pages, so a scan never delays its reply.
                            // Each one is bounded by its own dispatch, and a fault it raises joins the next pass.
                            Either3::First(cmd) => {
                                app_command(&mut engine, state, &cfg, cmd, &mut hooks, &mut outputs);
                                raised.absorb(
                                    dispatch_all(
                                        state,
                                        &mut outputs,
                                        &egress,
                                        &mut next_wake,
                                        event_sinks,
                                        &mut contact_persist,
                                        &mut hooks,
                                        cfg.build_epoch,
                                        true,
                                    )
                                    .await,
                                );
                            }
                        }
                    };
                    let contacts: Vec<ContactSnapshot> = page.records.iter().map(to_contact_snapshot).collect();
                    let served = contacts.len();
                    raised.absorb(
                        resume_fault(
                            &mut engine,
                            state,
                            &cfg,
                            Command::ResumeContacts {
                                fault: fault.clone(),
                                contacts,
                                offset,
                                done: page.done,
                            },
                            &mut outputs,
                            &egress,
                            &mut next_wake,
                            event_sinks,
                            &mut contact_persist,
                            &mut hooks,
                            answering,
                        )
                        .await,
                    );
                    offset += served;
                    if page.done {
                        break;
                    }
                }
            }
            // A command named a contact evicted from the table.
            // Read that record by its key and run the command again.
            // With nothing to read it reports its own not-found.
            if let Some(mut fault) = faults.contact_key.take() {
                let want = match fault.target {
                    ContactKeyTarget::Key(public_key) => {
                        crate::flash_store::ContactReadRequest::Prefix(key_prefix(&public_key))
                    }
                    ContactKeyTarget::Prefix(prefix) => crate::flash_store::ContactReadRequest::ShortPrefix(prefix),
                };
                let record = read_stored_contacts(want).await.map_or_else(
                    || {
                        defmt::warn!("contact fetch timed out");
                        None
                    },
                    |records| records.into_iter().next(),
                );
                // The hooks could not resolve the prefix before the record was read
                if let Some(record) = &record
                    && fault.resolve_prefix(record)
                {
                    hooks.on_command(&state.borrow(), &fault.cmd);
                }
                raised.absorb(
                    resume_fault(
                        &mut engine,
                        state,
                        &cfg,
                        Command::ResumeContactKey { fault, record },
                        &mut outputs,
                        &egress,
                        &mut next_wake,
                        event_sinks,
                        &mut contact_persist,
                        &mut hooks,
                        answering,
                    )
                    .await,
                );
            }
            // A verified advert named a contact only flash holds.
            // Read the record by its key and learn the advert against it.
            // With nothing to read it learns as a newcomer.
            if let Some(fault) = faults.advert_key.take() {
                let want = crate::flash_store::ContactReadRequest::Prefix(key_prefix(&fault.public_key));
                let record = read_stored_contacts(want).await.map_or_else(
                    || {
                        defmt::warn!("contact lookup timed out, treating advert sender as a new contact");
                        None
                    },
                    |records| records.into_iter().next(),
                );
                raised.absorb(
                    resume_fault(
                        &mut engine,
                        state,
                        &cfg,
                        Command::ResumeAdvertKey { fault, record },
                        &mut outputs,
                        &egress,
                        &mut next_wake,
                        event_sinks,
                        &mut contact_persist,
                        &mut hooks,
                        answering,
                    )
                    .await,
                );
            }
            faults = raised;
        }
        // A chain that ran out of passes with enumerations still waiting would leave each app on a stream that never
        // closes, so answer every one with an empty final chunk that closes it.
        while let Some(fault) = faults.contacts.pop_front() {
            defmt::warn!("stored-contact enumeration abandoned after the fault chain, closing it short");
            close_contacts_short(&mut engine, state, &cfg, fault, &mut outputs);
            dispatch_all(
                state,
                &mut outputs,
                &egress,
                &mut next_wake,
                event_sinks,
                &mut contact_persist,
                &mut hooks,
                cfg.build_epoch,
                answering,
            )
            .await;
        }
        // Wake to fan the next public-channel query wave and to close the scan window, limiting the engine's next
        // wake to whichever of the two comes first.
        if let Some(until) = scan_until {
            let wake = scan_next_wave.min(until);
            next_wake = Some(next_wake.map_or(wake, |n| n.min(wake)));
        }
        // Also clamp the wake time to the next ambient scheduling change and the tower turn's reply deadline
        for due in [crate::ambient::wake_ms(), tower_turn_until].into_iter().flatten() {
            next_wake = Some(next_wake.map_or(due, |n| n.min(due)));
        }
        clamp_to_hooks(&mut next_wake, &mut hooks);
    }
}

/// Read the stored contacts for `req` from the storage task.
/// Returns `None` when no reply arrives within `CONTACT_FETCH_TIMEOUT_MS`.
async fn read_stored_contacts(req: crate::flash_store::ContactReadRequest) -> Option<Vec<ContactSnapshot>> {
    crate::flash_store::request_contact_read(req);
    loop {
        match select(
            crate::flash_store::wait_contact_read_reply(),
            Timer::after(Duration::from_millis(CONTACT_FETCH_TIMEOUT_MS)),
        )
        .await
        {
            // Discard the reply to a read that timed out earlier
            Either::First(reply) if reply.req != req => {}
            Either::First(reply) => return Some(reply.records.iter().map(to_contact_snapshot).collect()),
            Either::Second(()) => return None,
        }
    }
}

/// Run the resume command of a served fault and dispatch its outputs.
/// Returns the faults raised by the resumed operation.
#[expect(clippy::too_many_arguments, reason = "the engine and the driver state of one step")]
async fn resume_fault<F: PacketFilter, H: EngineHooks, const U: usize>(
    engine: &mut Engine<F>,
    state: &RefCell<State>,
    cfg: &BoardConfig,
    cmd: Command,
    outputs: &mut Vec<Output<Proto<F>>>,
    egress: &EgressSender,
    next_wake: &mut Option<u64>,
    event_sinks: EventSinks<H::PanelEvent, U>,
    contact_persist: &mut ContactPersist,
    hooks: &mut H,
    answering: bool,
) -> PendingFaults {
    let now = stamp_clocks(engine, cfg);
    engine.handle(&mut *state.borrow_mut(), Input::AppCmd { cmd, now }, outputs);
    dispatch_all(
        state,
        outputs,
        egress,
        next_wake,
        event_sinks,
        contact_persist,
        hooks,
        cfg.build_epoch,
        answering,
    )
    .await
}

/// Move the loop's next wake up to the time its hooks are due
fn clamp_to_hooks<H: EngineHooks>(next_wake: &mut Option<u64>, hooks: &mut H) {
    if let Some(due) = hooks.next_due() {
        // One past the millisecond `due` falls in, so the hooks find it passed when the loop wakes
        let due = due.as_millis().saturating_add(1);
        *next_wake = Some(next_wake.map_or(due, |n| n.min(due)));
    }
}

/// Step the engine on an app command, the same whether it arrives between steps or between the pages of a
/// stored-contact scan.
fn app_command<F: PacketFilter, H: EngineHooks>(
    engine: &mut Engine<F>,
    state: &RefCell<State>,
    cfg: &BoardConfig,
    cmd: Command,
    hooks: &mut H,
    outputs: &mut Vec<Output<Proto<F>>>,
) {
    persist_command(&cmd);
    hooks.on_command(&state.borrow(), &cmd);
    // An enumeration reports the whole stored set, and only the storage task counts it
    engine.set_stored_contacts(crate::flash_store::contacts_stored() as usize);
    let now = stamp_clocks(engine, cfg);
    engine.handle(&mut *state.borrow_mut(), Input::AppCmd { cmd, now }, outputs);
}

/// Answer an enumeration with its closing chunk and no stored contacts, for a listing that closed before its scan began
/// and for a scan the fault chain ran out of passes to run.
fn close_contacts_short<F: PacketFilter>(
    engine: &mut Engine<F>,
    state: &RefCell<State>,
    cfg: &BoardConfig,
    fault: ContactsFault,
    outputs: &mut Vec<Output<Proto<F>>>,
) {
    let offset = fault.offset;
    let now = stamp_clocks(engine, cfg);
    engine.handle(
        &mut *state.borrow_mut(),
        Input::AppCmd {
            cmd: Command::ResumeContacts {
                fault,
                contacts: Vec::new(),
                offset,
                done: true,
            },
            now,
        },
        outputs,
    );
}

/// Engine -> driver faults for flash servicing (aged-out advert, nonresident DM sender, a cold advertiser, a command
/// naming a contact only flash holds, an enumeration that ran past the resident table).
/// Never fanned out to the app.
/// At most one of each per step, except the enumerations, of which each companion transport's listing may raise one.
#[derive(Default)]
struct PendingFaults {
    advert: Option<AdvertBlobFault>,
    advert_key: Option<AdvertKeyFault>,
    contact: Option<ContactFault>,
    contact_key: Option<ContactKeyFault>,
    /// Stored-contact scans waiting their turn, one per listing, run in the order raised
    contacts: heapless::Deque<ContactsFault, { fanout::COMPANION_TRANSPORTS }>,
}

impl PendingFaults {
    /// Whether any operation is still waiting on flash
    fn pending(&self) -> bool {
        self.advert.is_some()
            || self.advert_key.is_some()
            || self.contact.is_some()
            || !self.contacts.is_empty()
            || self.contact_key.is_some()
    }

    /// Queue a stored-contact scan behind those waiting.
    /// The queue holds one per transport, so a further one means a listing was restarted before its scan ran, and the
    /// oldest is dropped.
    fn raise_contacts(&mut self, fault: ContactsFault) {
        if self.contacts.is_full() {
            defmt::warn!("pending stored-contact scans full, dropping the oldest");
            self.contacts.pop_front();
        }
        let _ = self.contacts.push_back(fault);
    }

    /// Fold in what a resume raised.
    /// One of each per step, so an already-pending fault takes precedence.
    /// A stored-contact scan is kept per listing, queued behind those already waiting.
    fn absorb(&mut self, raised: PendingFaults) {
        self.advert = self.advert.take().or(raised.advert);
        self.advert_key = self.advert_key.take().or(raised.advert_key);
        self.contact = self.contact.take().or(raised.contact);
        for fault in raised.contacts {
            self.raise_contacts(fault);
        }
        self.contact_key = self.contact_key.take().or(raised.contact_key);
    }
}

/// Destinations of a step's delivered events, the panel receiving them as its own event type
struct EventSinks<UE: 'static, const U: usize> {
    companion: Option<CompanionEventSender>,
    ui: Option<fanout::UiSender<UE, U>>,
}

// Written out because a derive would require the panel's event type to be `Copy` as well
impl<UE: 'static, const U: usize> Clone for EventSinks<UE, U> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<UE: 'static, const U: usize> Copy for EventSinks<UE, U> {}

/// Time a held event waits for room on a companion queue whose own transport queues no reply frame to its link
/// meanwhile.
/// A slow link that keeps sending holds the event back, and a lapse stops the engine waiting on that queue until it has
/// room again.
const CONTACTS_ROOM_TIMEOUT_MS: u64 = 500;

/// Events of a step that wait for room on a full companion queue instead of being dropped
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hold {
    /// Contact-list chunks, each one part of a listing reply, and deleted contacts, which are reported once
    Contacts,
    /// Every companion event, since the step answers an app command the app waits on
    Replies,
}

/// [`dispatch`] that holds a reply back while a companion queue is full.
/// A contact list is one reply spread over many events, and a dropped chunk loses its END_OF_CONTACTS, so a chunk waits
/// for the companion to drain rather than being dropped.
/// A step `answering` an app command holds every event the same way, since a scan keeps the queue full and its reply
/// would otherwise be lost.
/// Only a slow companion slows the step.
#[expect(clippy::too_many_arguments, reason = "the driver state one step's outputs reach")]
async fn dispatch_all<F: PacketFilter, H: EngineHooks, const U: usize>(
    state: &RefCell<State>,
    outputs: &mut Vec<Output<Proto<F>>>,
    egress: &EgressSender,
    next_wake: &mut Option<u64>,
    event_sinks: EventSinks<H::PanelEvent, U>,
    contact_persist: &mut ContactPersist,
    hooks: &mut H,
    build_epoch: u32,
    answering: bool,
) -> PendingFaults {
    let mut faults = PendingFaults::default();
    let wait = if answering { Hold::Replies } else { Hold::Contacts };
    loop {
        let (raised, held) = dispatch(
            state,
            outputs,
            egress,
            next_wake,
            event_sinks,
            contact_persist,
            hooks,
            build_epoch,
            wait,
        );
        faults.absorb(raised);
        let Some(sinks) = event_sinks.companion.filter(|_| held) else {
            return faults;
        };
        // A full queue keeps the step waiting only while its own transport sends, so one link sending never covers
        // another's stall.
        // The wait skips a stalled queue, and the step retries with the rest.
        let mut seen = fanout::companion_progress();
        loop {
            match select(
                sinks.ready(),
                Timer::after(Duration::from_millis(CONTACTS_ROOM_TIMEOUT_MS)),
            )
            .await
            {
                Either::First(()) => break,
                Either::Second(()) => {
                    let now = fanout::companion_progress();
                    if sinks.latch_stalled(seen, now) {
                        defmt::warn!(
                            "companion queue stalled for {} ms, skipping it",
                            CONTACTS_ROOM_TIMEOUT_MS
                        );
                        break;
                    }
                    seen = now;
                }
            }
        }
    }
}

/// Drain this step's outputs to the radio.
/// A frame's airtime and retransmit deadline are handled on the loop's TxDone branch from the real key-up, not here.
/// Stops before an event `hold` names that a full companion queue would drop, leaves it and what follows in `outputs`,
/// and reports that it held them back.
#[expect(clippy::too_many_arguments, reason = "the driver state one step's outputs reach")]
fn dispatch<F: PacketFilter, H: EngineHooks, const U: usize>(
    state: &RefCell<State>,
    outputs: &mut Vec<Output<Proto<F>>>,
    egress: &EgressSender,
    next_wake: &mut Option<u64>,
    event_sinks: EventSinks<H::PanelEvent, U>,
    contact_persist: &mut ContactPersist,
    hooks: &mut H,
    build_epoch: u32,
    hold: Hold,
) -> (PendingFaults, bool) {
    // Engine -> driver faults captured to service against flash
    let mut faults = PendingFaults::default();
    // Requested once the step's reply frame is booked on the transmit queue the reset waits on
    let mut reboot = false;
    let mut ota_dfu = None;
    // Nothing drains the companion queues while this runs, so their room is known up front.
    // A stalled queue is left out of it, and its events drop.
    let stop = {
        let mut room = event_sinks.companion.map_or(usize::MAX, |c| c.room());
        outputs.iter().position(|out| match out {
            Output::Deliver(ev) if !is_fault(ev) => {
                let waits =
                    hold == Hold::Replies || matches!(ev, Event::Contacts { .. } | Event::ContactsDeleted { .. });
                if room == 0 && waits {
                    return true;
                }
                room = room.saturating_sub(1);
                false
            }
            _ => false,
        })
    };
    let held = stop.is_some();
    for out in outputs.drain(..stop.unwrap_or(outputs.len())) {
        match out {
            // Non-blocking broadcast.
            // Dropping on a full EGRESS prevents an engine stall or a wedged half-duplex radio, under congestion that
            // would defer these frames anyway.
            Output::Tx { frame, .. } => {
                #[cfg(feature = "repeater")]
                let sent = egress.try_send((frame.prio, frame.pacing, frame.qos, frame.bytes));
                #[cfg(not(feature = "repeater"))]
                let sent = egress.try_send((frame.prio, frame.pacing, frame.bytes));
                if sent.is_err() {
                    defmt::warn!("egress full, dropping outbound frame");
                    crate::transport::note_err_event(ERR_EVENT_FULL);
                } else {
                    crate::transport::note_tx_queued();
                }
            }
            Output::ArmTimer(t) => *next_wake = Some(t),
            // Engine-to-driver faults are captured for the caller instead of being fanned out.
            // Every other event fans out to attached consumers and is dropped on a full queue instead of stalling.
            // The stop above holds back the events of `Hold::Contacts` for dispatch_all.
            Output::Deliver(Event::AdvertBlobFault(f)) => faults.advert = Some(f),
            Output::Deliver(Event::AdvertKeyFault(f)) => faults.advert_key = Some(f),
            Output::Deliver(Event::ContactFault(f)) => faults.contact = Some(f),
            Output::Deliver(Event::ContactKeyFault(f)) => faults.contact_key = Some(f),
            Output::Deliver(Event::ContactsFault(f)) => faults.raise_contacts(f),
            Output::Deliver(ev) => {
                diag!("event: {}", defmt::Debug2Format(&ev));
                // Drive contact persistence before the event is fanned out and moved.
                // The engine's table is the only place the learned path is stored.
                persist_contact_change(&state.borrow(), &ev, contact_persist);
                persist_config_change(&ev);
                log_login_refusal(&ev);
                apply_clock_change(&ev, build_epoch);
                apply_fem_change(&ev);
                apply_radio_change(&ev);
                apply_power_off(&ev);
                reboot |= matches!(ev, Event::Reboot);
                if let Event::OtaDfu(phy) = ev {
                    ota_dfu = Some(phy);
                }
                #[cfg(feature = "status-pages")]
                if let Event::Advert {
                    public_key,
                    name,
                    route,
                    snr,
                    ..
                } = &ev
                {
                    crate::status_pages::note_advert(public_key, name, uptime_secs(), *route, *snr);
                }
                hooks.on_event(&state.borrow(), &ev);
                let tag = fanout::EventTag::of(&ev);
                let dropped = fanout::forward_event(event_sinks.companion, event_sinks.ui, ev);
                if dropped.companion {
                    COMPANION_DROPS.fetch_add(1, Ordering::Relaxed);
                }
                if dropped.any() {
                    defmt::warn!("{} dropped, full queue:{}", tag, dropped);
                }
            }
            Output::CmdError(e) => {
                defmt::warn!("engine command failed: {}", e);
            }
        }
    }
    // The engine answered OK on the same check, and a maintenance task never detaches
    if reboot {
        let _ = crate::maintenance::request_reboot();
    }
    if let Some(phy) = ota_dfu
        && let Ok(enter) = crate::dfu::ota_dfu_entry(phy)
    {
        let _ = crate::maintenance::request_dfu(enter);
    }
    (faults, held)
}

/// Engine to driver faults, which [`dispatch`] keeps for flash servicing and never fans out
fn is_fault(ev: &Event) -> bool {
    matches!(
        ev,
        Event::AdvertBlobFault(_)
            | Event::AdvertKeyFault(_)
            | Event::ContactFault(_)
            | Event::ContactKeyFault(_)
            | Event::ContactsFault(_)
    )
}

/// Wait until `at` and until the radio has resumed mesh operation after a voice call
async fn engine_timer(at: Option<Instant>) {
    wait_at(at).await;
    #[cfg(feature = "voice-call")]
    crate::voice_radio::mesh_resumed().await;
}

/// Wait until the instant, or forever when no deadline is scheduled
async fn wait_at(at: Option<Instant>) {
    match at {
        Some(t) => Timer::at(t).await,
        None => core::future::pending().await,
    }
}

/// Engine monotonic time: embassy uptime in milliseconds
fn now_ms() -> u64 {
    Instant::now().as_millis()
}

/// Last clock source reported to the engine, `None` before the first update
static STAMPED_SOURCE: Mutex<CriticalSectionRawMutex, Cell<Option<ClockSource>>> = Mutex::new(Cell::new(None));

/// Updates the engine's wall clock (base epoch + uptime) and returns the monotonic timestamp in milliseconds from a
/// single read to avoid skew.
/// Also updates the engine's clock tier when the underlying clock source changes.
fn stamp_clocks<F: PacketFilter>(engine: &mut Engine<F>, cfg: &BoardConfig) -> u64 {
    let now = now_ms();
    let uptime_secs = u32::try_from(now / 1000).unwrap_or(u32::MAX);
    engine.set_wall_clock(wall_epoch_base(cfg.build_epoch).saturating_add(uptime_secs));
    let source = clock_source();
    if STAMPED_SOURCE.lock(|last| last.replace(Some(source))) != Some(source) {
        engine.set_clock_tier(source.tier());
    }
    now
}
