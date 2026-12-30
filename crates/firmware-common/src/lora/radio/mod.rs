//! Radio scheduler loop.
//! Handles LBT, contention delay, and duty-cycle gated TX/RX windows.

use alloc::vec::Vec;

use embassy_futures::select::{Either, Either4, select, select4};
use embassy_time::{Duration, Instant, Timer, with_deadline, with_timeout};
use embedded_hal::digital::OutputPin;
use embedded_hal_async::delay::DelayNs;
use lora_phy::LoRa;
use lora_phy::mod_params::{
    ChipFault, DutyCycleParams, ModulationParams, PacketParams, PacketStatus, RadioError, RxMode,
};
use lora_phy::mod_traits::{IrqState, RadioKind};
#[cfg(feature = "repeater")]
use mesh_core::airtime::ChUtilWindow;
#[cfg(feature = "repeater")]
use mesh_core::mesh_qos::{PacingLoop, QosRadioConfig, TxBand};
#[cfg(feature = "firmware-debug")]
use mesh_core::proto::meshcore::header::Frame;
use mesh_core::proto::meshcore::header::RouteType;
use mesh_core::proto::meshcore::status::{ERR_EVENT_CAD_TIMEOUT, ERR_EVENT_FULL, ERR_EVENT_STARTRX_TIMEOUT};
#[cfg(feature = "repeater")]
use mesh_core::schedule::{
    DutyCycleBudget, QosTxQueue, QueuePush, QueuedFrame, Rng, cad_retry_jitter_ms, compute_release_delay_ms,
};
#[cfg(not(feature = "repeater"))]
use mesh_core::schedule::{DutyCycleBudget, Rng, TxPlan, TxQueue, cad_retry_jitter_ms, plan_transmit};
use mesh_core::sniff::SniffPlan;
#[cfg(feature = "repeater")]
use mesh_core::{RadioConfig, RxMeta};
#[cfg(not(feature = "repeater"))]
use mesh_core::{RadioConfig, RxMeta, TxPacing};

#[cfg(feature = "firmware-debug")]
use crate::diag::RadioDiag;
use crate::fanout::tee_frame;
#[cfg(feature = "freq-sweep")]
use crate::freqcal::Sweep;
use crate::freqcal::{FreqCal, FreqErrorSource, NoFreqError};
use crate::noise::{AmbientCad, CadTune, LbtDecision, LbtGate, NoRssi, NoiseFloor, RssiSource, WindowObs};
use crate::power::PowerMode;
use crate::radiodiag::{DiagCadence, radio_interest};
use crate::radiodiag::{NoDiag, RadioDiagSource};
use crate::transport::{
    TxInProgress, mark_ready, mark_serving, note_cad_state, note_crc_drop, note_err_event, note_lbt_busy,
    note_lbt_enabled, note_lbt_forced, note_lbt_recovery, note_noise_floor, note_rx, note_rx_error, note_rx_signal,
    note_sniff_guard_rearm, note_sniff_reinit, note_tx, note_tx_queued_on, note_tx_settled, signal_asleep,
    signal_retune,
};
#[cfg(feature = "repeater")]
use crate::transport::{note_pacing_state, note_qos_expired, note_qos_refund, note_qos_state};
use crate::{
    BoardConfig, EgressReceiver, EgressSender, IngressSender, RadioControl, RadioCtrlReceiver, TxComplete, TxDoneSender,
};
use mesh_core::proto::meshcore::LbtMode;

// The loop's counters and liveness gates are defined in a separate leaf module, but a board and the companion still
// read them here.
pub use crate::transport::{
    LbtCounts, PRIMARY, PacketCounts, SniffGuardCounts, TRANSPORTS, await_retune_result, enabled_lbt_counts,
    enabled_lbt_counts_on, last_rx_signal, last_rx_signal_on, lbt_counts, lbt_counts_on, noise_floor_dbm,
    noise_floor_dbm_on, packet_counts, packet_counts_on, radio_ready, radio_ready_on, radio_serving,
    reset_retune_result, sniff_guard_counts, sniff_guard_counts_on, tx_queue_len, tx_queue_len_on, wait_radio_asleep,
    wait_radio_asleep_on,
};
#[cfg(feature = "repeater")]
pub use crate::transport::{PacingCounts, pacing_counts, pacing_counts_on};

mod bus;
mod hooks;
pub use bus::*;
pub use hooks::{NoHooks, RadioHooks};

/// MeshCore private LoRa syncword (0x12)
const PRIVATE_SYNC_WORD: u8 = 0x12;

/// Minimum wait before a sniff retries a pending frame, so a budget-exhausted frame does not spin
const SNIFF_RETRY_MS: u64 = 1_000;
/// Longest a sniff waits before re-arming: bounds a wedged IRQ line and re-syncs a chip that silently left the duty
/// cycle.
const SNIFF_GUARD_MS: u64 = 60_000;
/// Wait for the chip's IRQ past a frame's time on air before a transmission is aborted
pub(crate) const TX_SLACK: Duration = Duration::from_secs(1);
/// Symbols the key-up consult correlates over: Semtech's whole clear check is one 4-symbol CAD, and every symbol here
/// is one the receiver is deaf for.
pub(crate) const CONSULT_CAD_SYMBOLS: u8 = 4;
/// Symbols the idle ambient probe correlates over, where a slower result is fine and fewer false busy results keep the
/// calibration accurate on the slow narrow presets.
const PROBE_CAD_SYMBOLS: u8 = 8;
/// Symbols the MCU-timed sniff probe correlates over
const SNIFF_CAD_SYMBOLS: u8 = 8;
/// Symbol window after a preamble within which a valid transmission produces a header.
/// Detections with no header inside this window are treated as false positives.
const PREAMBLE_GRACE_SYMBOLS: u64 = 8;
/// Symbols past the preamble for stage-1 CANL detection under pacing: covers `4.25` sync symbols plus `8` explicit
/// header symbols even when detection fires at symbol 0, with slack for IRQ latency.
#[cfg(feature = "repeater")]
const CANL_HEADER_GRACE_SYMBOLS: u64 = 14;
/// Ambient `ChUtil` ceiling (25%) above which `AmbientCad` skips raising `detPeak` when pacing is active
#[cfg(feature = "repeater")]
const AMBIENT_CAD_CHUTIL_MAX_PERMILLE: u16 = 250;
/// Upper bound (ms) on the CANL passive RX hold after `HeaderValid` is confirmed
#[cfg(feature = "repeater")]
const CANL_PAYLOAD_GRACE_CAP_MS: u64 = 2_500;
/// Consecutive silent guard rearms (idle wait, chip never raised its IRQ line) that cold re-initialize the chip.
/// A quiet channel alone reaches one or two, so three in a row indicates the chip has left its receive duty cycle
/// without raising an IRQ.
const SNIFF_GUARD_STREAK_LIMIT: u8 = 3;
/// Consecutive failed transmissions or receive windows that reset the chip
const FAILURE_STREAK_LIMIT: u8 = 3;
/// Time in ms that receiver arming may fail before the chip is reset
const RESET_AFTER_MS: u64 = 2_000;
/// Minimum interval in ms between consecutive chip resets
const RESET_INTERVAL_MS: u64 = 10_000;

/// Fans the engine's outbound frames out to every radio bound to the interface, so a broadcast is transmitted on each
/// band, which is all a cross-band bridge does.
/// A board with one radio wires its engine straight to that radio's channel and never spawns this.
pub async fn egress_tee(engine: EgressReceiver, radios: [EgressSender; TRANSPORTS]) {
    loop {
        let frame = engine.receive().await;
        note_tx_settled(PRIMARY);
        let dropped = tee_frame(&radios, frame);
        for (transport, full) in dropped.0.iter().enumerate() {
            if *full {
                defmt::warn!("radio {} egress full, dropping outbound frame", transport);
                note_err_event(ERR_EVENT_FULL);
            } else {
                note_tx_queued_on(transport);
            }
        }
    }
}

pub struct RadioSched<RK: RadioKind, DLY: DelayNs> {
    lora: LoRa<RK, DLY>,
    modulation: ModulationParams,
    rx_packet: PacketParams,
    tx_packet: PacketParams,
    preset: RadioConfig,
    /// Fault from the last chip check, with which the radio is not reported ready
    chip_fault: Option<ChipFault>,
    /// Radiated-to-chip power map for the transmit path this radio feeds
    tx_path: TxPath,
    /// Duty-cycle sniff schedule for SleepListen.
    /// `None` keeps single-RX, either because the preamble is too short or because the chip declined the arm.
    sniff: Option<SniffPlan>,
    /// The board's per-cycle wake time the sniff plan budgets (`BoardConfig::sniff_wake_us`), kept for the retune
    /// re-derivation.
    sniff_wake_us: Option<u32>,
    /// The chip has no autonomous duty cycle, so SleepListen runs the MCU-timed CAD schedule.
    /// Set on the first declined arm and never cleared.
    sniff_timed: bool,
    budget: DutyCycleBudget,
    rng: Rng,
    /// Radio-side QoS configuration updated live via [`RadioControl::SetQos`]
    #[cfg(feature = "repeater")]
    qos_cfg: QosRadioConfig,
    /// Fixed-ring 60 s receive + transmit airtime window for ambient channel utilization
    #[cfg(feature = "repeater")]
    chutil_air: ChUtilWindow,
    /// Closed-loop 2-byte AIMD contention multiplier for adaptive pacing
    #[cfg(feature = "repeater")]
    pacing_loop: PacingLoop,
    /// Timestamp (ms) of the current RX window's first preamble detection, used to charge `CrcDropped` occupancy
    #[cfg(feature = "repeater")]
    preamble_started_ms: u64,
    /// Earliest time another transmit may attempt the duty-cycle budget after a deferral
    #[cfg(feature = "repeater")]
    budget_defer_until_ms: u64,
    /// Earliest release time of any queued outbound frame, bounding RX windows and sniff waits
    #[cfg(feature = "repeater")]
    next_due_ms: Option<u64>,
    /// Frame deferred for its contention delay, a busy channel or the duty-cycle budget, released ahead of the queue
    #[cfg(not(feature = "repeater"))]
    pending: Option<Vec<u8>>,
    /// The pending frame's pre-transmit wait, which a budget deferral draws again on release
    #[cfg(not(feature = "repeater"))]
    pending_pacing: TxPacing,
    /// Earliest time the pending frame may be released.
    /// The contention delay and a busy-channel hold both apply here, so the receiver is on until then.
    #[cfg(not(feature = "repeater"))]
    pending_after_ms: u64,
    /// The pending frame already drew its contention delay, so its release consults the channel and keys up without
    /// drawing another.
    #[cfg(not(feature = "repeater"))]
    pending_scheduled: bool,
    /// Until when a preamble or header the receiver detected counts as someone keying up.
    /// Zero once a packet arrives, the window elapses, or the grace runs out.
    receiving_until_ms: u64,
    /// Consecutive idle duty-cycle waits that hit the guard with the chip silent throughout, reset by any IRQ activity
    sniff_guard_streak: u8,
    /// Consecutive failed transmissions
    tx_failures: u8,
    /// Heap stats (used, total) for diag heartbeat
    #[cfg_attr(not(feature = "firmware-debug"), allow(dead_code))]
    heap_stats: fn() -> (usize, usize),
    #[cfg(feature = "firmware-debug")]
    stats: RadioDiag,
}

/// Transmit path between the radio chip and the antenna.
/// `tx_power_dbm` requests radiated power.
/// The request is capped at `max_dbm`, and the chip is set to that power minus `pa_gain_db`.
#[derive(Copy, Clone)]
pub struct TxPath {
    /// The front end's transmit gain in dB, `0` where the chip's PA feeds the antenna
    pub pa_gain_db: i8,
    /// Radiated ceiling in dBm a request is capped at before the gain comes off
    pub max_dbm: i8,
}

impl<RK: RadioKind, DLY: DelayNs> RadioSched<RK, DLY> {
    /// Read back the chip's mode, error flags and settings, and store a fault for the radio loop to report.
    /// SPI writes are not acknowledged, so an unresponsive chip passes bring-up.
    pub(crate) async fn check_chip(&mut self) {
        self.chip_fault = self.lora.check().await.err();
    }

    /// Keep normal RX windows in every power mode, including after a preset change.
    /// Used when a board's oscillator wake allowance has yet to be measured.
    pub fn disable_duty_cycle_rx(&mut self) {
        self.sniff_wake_us = None;
        self.sniff = None;
    }
}

impl TxPath {
    /// The chip's PA straight to the antenna, under the SX126x-class +22 dBm ceiling
    pub const DIRECT: TxPath = TxPath {
        pa_gain_db: 0,
        max_dbm: 22,
    };

    /// Chip setting in dBm for a requested radiated power.
    /// The chip driver clamps the result to the chip's range.
    #[must_use]
    pub fn chip_dbm(self, radiated_dbm: i32) -> i32 {
        radiated_dbm.min(i32::from(self.max_dbm)) - i32::from(self.pa_gain_db)
    }
}

/// Assembles scheduler state around an initialized lora-phy radio.
/// `sniff_wake_us` is the board's per-cycle wake time (`BoardConfig::sniff_wake_us`).
#[allow(
    clippy::too_many_arguments,
    reason = "each parameter is a distinct board radio parameter"
)]
pub async fn build_sched<RK, DLY>(
    mut lora: LoRa<RK, DLY>,
    preset: RadioConfig,
    tx_path: TxPath,
    freq_hz: u32,
    max_airtime_per_minute_ms: u32,
    sniff_wake_us: u32,
    jitter_seed: u64,
    heap_stats: fn() -> (usize, usize),
) -> Result<RadioSched<RK, DLY>, RadioError>
where
    RK: RadioKind,
    DLY: DelayNs,
{
    let mesh_lora_params::RfParams {
        modulation,
        rx_packet,
        tx_packet,
    } = mesh_lora_params::create_rf_params(
        &mut lora,
        preset.sf,
        preset.bw_hz,
        preset.cr_denom,
        freq_hz,
        preset.preamble,
        preset.explicit_header,
        preset.crc,
    )?;
    Ok(RadioSched {
        lora,
        modulation,
        rx_packet,
        tx_packet,
        preset,
        chip_fault: None,
        tx_path,
        sniff: preset.sniff_plan(sniff_wake_us),
        sniff_wake_us: Some(sniff_wake_us),
        sniff_timed: false,
        budget: DutyCycleBudget::new(max_airtime_per_minute_ms),
        rng: Rng::new(jitter_seed),
        #[cfg(feature = "repeater")]
        qos_cfg: QosRadioConfig::default(),
        #[cfg(feature = "repeater")]
        chutil_air: ChUtilWindow::default(),
        #[cfg(feature = "repeater")]
        pacing_loop: PacingLoop::new(),
        #[cfg(feature = "repeater")]
        preamble_started_ms: 0,
        #[cfg(feature = "repeater")]
        budget_defer_until_ms: 0,
        #[cfg(feature = "repeater")]
        next_due_ms: None,
        #[cfg(not(feature = "repeater"))]
        pending: None,
        #[cfg(not(feature = "repeater"))]
        pending_pacing: TxPacing::Origin,
        #[cfg(not(feature = "repeater"))]
        pending_after_ms: 0,
        #[cfg(not(feature = "repeater"))]
        pending_scheduled: false,
        receiving_until_ms: 0,
        sniff_guard_streak: 0,
        tx_failures: 0,
        heap_stats,
        #[cfg(feature = "firmware-debug")]
        stats: RadioDiag::default(),
    })
}

/// Whether the LoRa driver accepts this modulation
#[must_use]
pub fn modulation_supported(spreading_factor: u8, bandwidth_khz: u32, coding_rate: u8) -> bool {
    mesh_lora_params::spreading_factor(spreading_factor).is_some()
        && mesh_lora_params::bandwidth_khz(bandwidth_khz).is_some()
        && mesh_lora_params::coding_rate(coding_rate).is_some()
}

/// The primary radio's configured carrier, modulation, and transmit power.
/// The observer uplink reports `freq_khz`, `bw_hz`, `sf`, and `cr` as `radio` and scores received frames against them.
#[derive(Copy, Clone)]
pub struct Modulation {
    pub freq_khz: u32,
    pub bw_hz: u32,
    pub sf: u8,
    /// Coding-rate denominator: 5 to 8 for rates 4/5 to 4/8
    pub cr: u8,
    pub tx_power_dbm: i32,
}

/// The primary radio's last published modulation, `None` before its first tune
static MODULATION: embassy_sync::blocking_mutex::Mutex<
    embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex,
    core::cell::Cell<Option<Modulation>>,
> = embassy_sync::blocking_mutex::Mutex::new(core::cell::Cell::new(None));

/// Publish the primary radio's settings, read by the observer uplink and the status pages.
/// `cfg.freq_hz` is the configured carrier without the crystal correction.
fn publish_modulation(cfg: &BoardConfig, preset: RadioConfig) {
    MODULATION.lock(|cell| {
        cell.set(Some(Modulation {
            freq_khz: cfg.freq_hz / 1_000,
            bw_hz: preset.bw_hz,
            sf: preset.sf,
            cr: preset.cr_denom,
            tx_power_dbm: cfg.tx_power_dbm,
        }));
    });
}

/// The primary radio's tuned modulation, `None` before the first tune
#[must_use]
pub fn modulation() -> Option<Modulation> {
    MODULATION.lock(core::cell::Cell::get)
}

/// Retunes the radio.
/// Leaves old params in place on failure and reports `false`.
async fn retune<RK, DLY>(state: &mut RadioSched<RK, DLY>, preset: RadioConfig, freq_hz: u32) -> bool
where
    RK: RadioKind,
    DLY: DelayNs,
{
    match mesh_lora_params::create_rf_params(
        &mut state.lora,
        preset.sf,
        preset.bw_hz,
        preset.cr_denom,
        freq_hz,
        preset.preamble,
        preset.explicit_header,
        preset.crc,
    ) {
        Ok(params) => {
            state.modulation = params.modulation;
            state.rx_packet = params.rx_packet;
            state.tx_packet = params.tx_packet;
            state.preset = preset;
            state.sniff = state.sniff_wake_us.and_then(|us| preset.sniff_plan(us));
            defmt::info!(
                "radio retuned: {} Hz, sf {} bw {} Hz cr 4/{}",
                freq_hz,
                preset.sf,
                preset.bw_hz,
                preset.cr_denom
            );
            true
        }
        Err(err) => {
            defmt::warn!("retune to {} Hz failed: {}", freq_hz, err);
            false
        }
    }
}

/// Core radio loop (receives and transmits).
/// No automatic retuning.
pub fn radio_loop<RK, DLY, L>(
    state: RadioSched<RK, DLY>,
    cfg: BoardConfig,
    ingress: IngressSender,
    egress: EgressReceiver,
    tx_done: TxDoneSender,
    led: L,
) -> impl Future<Output = ()>
where
    RK: RadioKind,
    DLY: DelayNs,
    L: OutputPin,
{
    radio_loop_with(
        state,
        cfg,
        ingress,
        egress,
        tx_done,
        led,
        NoFreqError,
        NoRssi,
        NoDiag,
        None,
    )
}

/// Core radio loop with self-calibration and remote control channel, on the node's radio of record
#[allow(
    clippy::too_many_arguments,
    reason = "each parameter is a distinct board capability the wrappers above fill in"
)]
pub fn radio_loop_with<RK, DLY, L, FE, RS, RD>(
    state: RadioSched<RK, DLY>,
    cfg: BoardConfig,
    ingress: IngressSender,
    egress: EgressReceiver,
    tx_done: TxDoneSender,
    led: L,
    freq_error: FE,
    rssi: RS,
    radio_diag: RD,
    radio_ctrl: Option<RadioCtrlReceiver>,
) -> impl Future<Output = ()>
where
    RK: RadioKind,
    DLY: DelayNs,
    L: OutputPin,
    FE: FreqErrorSource,
    RS: RssiSource,
    RD: RadioDiagSource,
{
    radio_loop_on(
        PRIMARY, state, cfg, ingress, egress, tx_done, led, freq_error, rssi, radio_diag, radio_ctrl, NoHooks,
    )
}

/// Core radio loop for one numbered transport.
/// A board with two radios on different bands runs this twice against one engine, each with its own carrier, duty
/// budget, transmit queue and tallies.
/// `hooks` is what a panel attaches, and [`NoHooks`] where the board has none.
#[allow(
    clippy::too_many_arguments,
    reason = "each parameter is a distinct board capability the wrappers above fill in"
)]
pub async fn radio_loop_on<RK, DLY, L, FE, RS, RD, H>(
    transport: usize,
    mut state: RadioSched<RK, DLY>,
    mut cfg: BoardConfig,
    ingress: IngressSender,
    egress: EgressReceiver,
    tx_done: TxDoneSender,
    mut led: L,
    mut freq_error: FE,
    mut rssi: RS,
    mut radio_diag: RD,
    radio_ctrl: Option<RadioCtrlReceiver>,
    mut hooks: H,
) where
    RK: RadioKind,
    DLY: DelayNs,
    L: OutputPin,
    FE: FreqErrorSource,
    RS: RssiSource,
    RD: RadioDiagSource,
    H: RadioHooks,
{
    // Only the node's radio of record feeds the single-radio gauges the UI and the app read
    let primary = transport == PRIMARY;
    mark_serving(transport);
    if let Some(fault) = state.chip_fault {
        defmt::error!("t{} lora radio check failed: {}", transport, fault);
    } else {
        mark_ready(transport);
        defmt::info!(
            "t{} lora radio ready: {} Hz, sf {} bw {} Hz cr 4/{} preamble {}, {} dBm, syncword {=u8:#04x}",
            transport,
            cfg.freq_hz,
            state.preset.sf,
            state.preset.bw_hz,
            state.preset.cr_denom,
            state.preset.preamble,
            cfg.tx_power_dbm,
            PRIVATE_SYNC_WORD,
        );
    }
    if primary {
        publish_modulation(&cfg, state.preset);
    }
    let mut buffer = [0u8; crate::MAX_FRAME];
    #[cfg(feature = "repeater")]
    let mut queue = QosTxQueue::default();
    #[cfg(feature = "repeater")]
    let mut expired_qos = Vec::new();
    #[cfg(not(feature = "repeater"))]
    let mut queue = TxQueue::default();
    // RX-window guard against IRQ wedge hangs, recomputed on retune to match the modulation length
    let mut rx_guard = Duration::from_micros(state.preset.rx_guard_us(cfg.rx_window_symbols));
    let mut cal = calibration(cfg.freq_hz, state.preset.bw_hz);
    tune_to_restored(&mut state, &cal, &freq_error).await;
    let mut noise = NoiseFloor::new();
    // Paces the self-diagnostics chip reads by the UI's interest, and `NoDiag` boards never read
    let mut diag_cadence = DiagCadence::new();
    let mut gate = LbtGate::new();
    note_lbt_enabled(transport, cfg.lbt_mode != LbtMode::None);
    let mut rx_arm = RxArmWatch::default();
    // Tracks how busy this environment is and tunes the CAD detPeak used by both the periodic probe and the
    // pre-transmit consult.
    let mut ambient = AmbientCad::new();
    ambient.set_probe_duration_ms(state.preset.cad_us(PROBE_CAD_SYMBOLS) / 1000);
    publish_cad_state(transport, &ambient);
    // Whether the gate's observations were made while sniffing
    let mut was_sniffing = false;
    #[cfg(feature = "freq-sweep")]
    let mut sweep = Sweep::default();
    #[cfg(feature = "freq-sweep")]
    let mut last_rx_ms = Instant::now().as_millis();
    // Held until this loop exits and released only across the sniff waits and the Battery receive waits below.
    // A bus transfer is not woken by its own peripheral once the clocks are off, so a platform idle that sleeps
    // mid-transaction stalls the chip until an unrelated timer comes due.
    // The hold has no effect on a platform whose idle is a plain WFI.
    let awake = crate::power::hold_awake();
    loop {
        #[cfg(feature = "firmware-debug")]
        state.stats.beat(transport, state.heap_stats, || {
            state.budget.used_us(Instant::now().as_millis())
        });

        // Duty-cycle spent, for a panel's status line
        if primary && H::GAUGES {
            crate::telemetry::set_airtime(
                (state.budget.used_us(Instant::now().as_millis()) / 1000) as u32,
                // A zero allowance has no percentage to show, so the panel reads no budget
                core::num::NonZeroU32::new(cfg.max_airtime_per_minute_ms),
            );
        }

        // Apply pending radio settings before touching the chip
        if let Some(ctrl) = &radio_ctrl {
            while let Ok(msg) = ctrl.try_receive() {
                match msg {
                    RadioControl::SetParams {
                        freq_hz,
                        bandwidth_khz,
                        spreading_factor,
                        coding_rate,
                        confirm,
                    } => {
                        let preset = RadioConfig {
                            sf: spreading_factor,
                            bw_hz: RadioConfig::bw_hz_from_khz(bandwidth_khz),
                            cr_denom: coding_rate,
                            ..state.preset
                        };
                        // A re-sent setting writes the values the radio already has, so the channel measurements are
                        // kept.
                        let moved = freq_hz != cfg.freq_hz || !preset.same_modulation(&state.preset);
                        let applied = retune(&mut state, preset, freq_hz).await;
                        if applied && moved {
                            cfg.freq_hz = freq_hz;
                            rx_guard = Duration::from_micros(state.preset.rx_guard_us(cfg.rx_window_symbols));
                            // A new carrier or bandwidth retires the error and noise samples
                            cal = calibration(freq_hz, state.preset.bw_hz);
                            tune_to_restored(&mut state, &cal, &freq_error).await;
                            if primary {
                                publish_modulation(&cfg, state.preset);
                            }
                            noise.reset();
                            // The CAD offset was measured at the old channel's spreading factor, and the gate's
                            // evidence is from the old channel.
                            ambient.reset();
                            ambient.set_probe_duration_ms(state.preset.cad_us(PROBE_CAD_SYMBOLS) / 1000);
                            publish_cad_state(transport, &ambient);
                            gate.reset();
                            #[cfg(feature = "repeater")]
                            state.pacing_loop.reset();
                        }
                        // Report the actual retune outcome to the waiting companion
                        if confirm {
                            signal_retune(transport, applied);
                        }
                    }
                    // Read at the next key-up
                    RadioControl::SetTxPower(dbm) => {
                        cfg.tx_power_dbm = dbm;
                        if primary {
                            publish_modulation(&cfg, state.preset);
                        }
                        defmt::info!("radio tx power set to {} dBm", dbm);
                    }
                    RadioControl::SetLbt(mode, rssi_threshold) => {
                        // A mode change makes the stored evidence the wrong kind and resets an offset the new mode may
                        // not measure.
                        // A threshold change resets only the gate, whose busy result used the old threshold.
                        // A re-sent setting resets neither.
                        if mode != cfg.lbt_mode {
                            ambient.reset();
                            gate.reset();
                        } else if rssi_threshold != cfg.lbt_rssi_threshold {
                            gate.reset();
                        }
                        cfg.lbt_mode = mode;
                        cfg.lbt_rssi_threshold = rssi_threshold;
                        note_lbt_enabled(transport, mode != LbtMode::None);
                        // A build without hardware CAD runs the Cad choice as Rssi
                        if mode == LbtMode::Cad && !cfg!(feature = "hardware-cad") {
                            defmt::warn!("lbt: Cad selected on a build without CAD support, running Rssi instead");
                        }
                        defmt::info!("radio lbt set: mode {}, rssi threshold {} dBm", mode, rssi_threshold);
                        publish_cad_state(transport, &ambient);
                    }
                    RadioControl::CadTune(cmd) => {
                        match cmd {
                            crate::CadTune::Pin(offset) => ambient.pin(offset),
                            crate::CadTune::Auto => ambient.release(),
                            crate::CadTune::ProbeOff => ambient.set_probing(false),
                            crate::CadTune::ProbeEvery(secs) => {
                                ambient.set_probing(true);
                                ambient.set_probe_interval_ms(u64::from(secs) * 1000);
                            }
                            crate::CadTune::ProbeAuto => {
                                ambient.set_probing(true);
                                ambient.set_probe_duration_ms(state.preset.cad_us(PROBE_CAD_SYMBOLS) / 1000);
                            }
                            crate::CadTune::Reset => ambient.restart_window(),
                        }
                        defmt::info!(
                            "cad tune: offset {} pinned {} probe {} every {} ms",
                            ambient.offset(),
                            ambient.pinned(),
                            ambient.probing(),
                            ambient.probe_interval_ms()
                        );
                        publish_cad_state(transport, &ambient);
                    }
                    #[cfg(feature = "repeater")]
                    RadioControl::SetQos(qcfg) => {
                        let was_pacing = state.qos_cfg.pacing_active();
                        state.qos_cfg = qcfg;
                        if qcfg.pacing_active() {
                            state.budget_defer_until_ms = 0;
                            if !was_pacing {
                                state.pacing_loop.reset();
                            }
                        }
                    }
                    // The node is powering off.
                    // Cold sleep rather than warm, since no configuration is retained and cold sleep draws less.
                    // The loop stops here, so nothing re-arms the receiver after the sleep.
                    RadioControl::Sleep => {
                        let slept = state.lora.sleep(false).await;
                        match &slept {
                            Ok(()) => defmt::info!("radio asleep for power off"),
                            Err(err) => defmt::warn!("radio cold sleep failed: {}", err),
                        }
                        signal_asleep(transport, slept.is_ok());
                        core::future::pending::<()>().await;
                    }
                }
            }
        }

        #[cfg(feature = "voice-call")]
        if primary
            && hooks
                .voice(
                    &mut state.lora,
                    &mut freq_error,
                    &mut state.budget,
                    state.tx_path,
                    cfg.tx_power_dbm,
                )
                .await
        {
            continue;
        }

        // A hook that took the chip left it off the mesh's channel, so this pass serves no traffic
        if primary && RS::AVAILABLE && hooks.sweep(&mut state.lora, &mut rssi, &mut freq_error).await {
            continue;
        }

        // This pass serves the mesh, so neither a call nor another use of the chip is interrupted
        if rx_arm.reset_due(state.tx_failures, Instant::now().as_millis()) {
            reset_chip(transport, &mut state, &mut rx_arm).await;
        }

        // Service one TX per iteration to allow RX between contention waits.
        // The gate consults the configured evidence in every mode.
        // Sniffing changes only the source of the evidence: the noise sampler pauses, so the pre-TX consult measures
        // the channel instead.
        let sniff = sniff_arm(crate::power::mode(), state.sniff);
        // Crossing the sniff boundary changes the evidence stream.
        // Stored observations are from the other regime and could keep a busy result that nothing here clears.
        // A part-filled ambient window must not resolve against mixed observations.
        if sniff.is_some() != was_sniffing {
            was_sniffing = sniff.is_some();
            gate.reset();
            ambient.restart_window();
        }
        let effective = effective_lbt_mode(&cfg);
        let now_ms = Instant::now().as_millis();
        #[cfg(feature = "repeater")]
        {
            let chutil_pm = state.chutil_air.permille(now_ms);
            let pacing_active = state.qos_cfg.pacing_active();
            let allow_cad_desensitize = !pacing_active || chutil_pm < AMBIENT_CAD_CHUTIL_MAX_PERMILLE;
            let cad_ms = consult_cad_ms(state.preset);
            let alpha_pm = state.pacing_loop.alpha_pm();
            // Drain newly emitted frames into the multi-band queue, drawing each frame's release delay on enqueue
            // so a delayed flood never head-of-line blocks a higher-priority frame.
            drain_egress(transport, &mut state, &cfg, &egress, &mut queue, alpha_pm, now_ms);
            expired_qos.clear();
            let sched_active = state.qos_cfg.scheduler_active();
            let due = if pacing_active {
                queue.pop_ready_budget(
                    now_ms,
                    &state.qos_cfg,
                    &mut state.budget,
                    cad_ms,
                    &mut state.rng,
                    &mut expired_qos,
                )
            } else if now_ms >= state.budget_defer_until_ms {
                queue.pop_ready(now_ms, &state.qos_cfg, &mut expired_qos)
            } else {
                queue.purge_expired(now_ms, &state.qos_cfg, &mut expired_qos);
                None
            };
            for &exp in &expired_qos {
                note_tx_settled(transport);
                if exp.admitted {
                    note_qos_expired(transport, exp.class as u8, exp.airtime_us);
                }
            }
            note_qos_state(transport, queue.queued_class_mask(), chutil_pm);
            note_pacing_state(
                transport,
                state.pacing_loop.alpha_pm(),
                queue.budget_deferred(),
                queue.oversized_drops(),
            );
            if let Some(mut frame) = due {
                // Drop frames whose airtime cannot be modelled so they never wedge the transmit queue
                if frame.airtime_us == 0 {
                    defmt::warn!(
                        "tx dropped: airtime not modelled for a {=usize} B frame",
                        frame.frame.len()
                    );
                    note_tx_settled(transport);
                    queue.arm_hold_after_tx(frame.prio, frame.qos.band, sched_active, now_ms);
                } else if !state
                    .budget
                    .can_send_band(frame.qos.band, frame.airtime_us, now_ms, pacing_active)
                {
                    diag!(
                        "tx deferred: duty-cycle budget exhausted ({} us frame)",
                        frame.airtime_us
                    );
                    #[cfg(feature = "firmware-debug")]
                    {
                        state.stats.tx_defer += 1;
                    }
                    if pacing_active {
                        match state
                            .budget
                            .next_available_ms(frame.qos.band, frame.airtime_us, now_ms, true)
                        {
                            Some(wake_ms) => {
                                if !frame.budget_deferred {
                                    queue.note_budget_deferred();
                                }
                                frame.budget_deferred = true;
                                frame.ready_at_ms = wake_ms.max(now_ms.saturating_add(1));
                                queue.push_front(frame, sched_active);
                            }
                            None => {
                                queue.note_oversized_drop();
                                note_tx_settled(transport);
                                if frame.qos.admitted
                                    && let Some(class) = frame.qos.band.class()
                                {
                                    note_qos_expired(transport, class as u8, frame.airtime_us);
                                }
                                queue.arm_hold_after_tx(frame.prio, frame.qos.band, sched_active, now_ms);
                            }
                        }
                    } else {
                        if !frame.budget_deferred {
                            queue.note_budget_deferred();
                            frame.budget_deferred = true;
                        }
                        state.budget_defer_until_ms = now_ms.saturating_add(250);
                        frame.ready_at_ms = frame.ready_at_ms.max(state.budget_defer_until_ms);
                        queue.push_front(frame, sched_active);
                    }
                } else {
                    // Retries cut every window short, so expired preamble evidence is dropped here.
                    // A transmission still in progress deposits it again.
                    gate.expire_preamble();
                    if state.receiving_until_ms > now_ms {
                        // A transmission started while the frame waited, which marks the channel busy.
                        // The receiver stays on to receive the packet.
                        gate.note_window(
                            WindowObs {
                                rssi_dbm: None,
                                preamble_without_packet: true,
                            },
                            effective,
                            cfg.lbt_rssi_threshold,
                        );
                    } else if effective == LbtMode::Cad {
                        // The consult CAD for the gate.
                        // Errors fail open, and the bound inside the probe limits the wait, since lora-phy forbids
                        // cancelling a CAD mid-read.
                        match cad_probe(&mut state, ambient.offset(), CONSULT_CAD_SYMBOLS).await {
                            Ok(busy) => {
                                gate.note_cad(busy);
                                // The gate CAD scanned the channel at this detPeak, so when a probe is due it counts
                                // as that probe, and it is the sample taken during traffic.
                                note_cad_tune::<H>(
                                    primary,
                                    ambient.note_consult(busy, now_ms, allow_cad_desensitize),
                                    &ambient,
                                );
                                publish_cad_state(transport, &ambient);
                            }
                            Err(err) => defmt::warn!("lbt cad probe failed, no evidence: {}", err),
                        }
                    } else if sniff.is_some() && effective == LbtMode::Rssi && RS::AVAILABLE {
                        // Sniffing pauses the noise sampler, so window evidence has aged out.
                        // When the gate uses carrier sense, the consult is one fresh reading with the receiver up.
                        // An arm failure does not produce fresh evidence, so the gate fails open.
                        let armed = match state
                            .lora
                            .prepare_for_rx(
                                RxMode::Single(cfg.rx_window_symbols),
                                &state.modulation,
                                &state.rx_packet,
                            )
                            .await
                        {
                            Ok(()) => state.lora.start_rx().await,
                            Err(err) => Err(err),
                        };
                        match armed {
                            Ok(()) => {
                                rx_arm.armed();
                                Timer::after_millis(2).await;
                                if let Some(dbm) = rssi.rssi_dbm(&mut state.lora).await {
                                    gate.note_window(
                                        WindowObs {
                                            rssi_dbm: Some(dbm),
                                            preamble_without_packet: false,
                                        },
                                        effective,
                                        cfg.lbt_rssi_threshold,
                                    );
                                }
                            }
                            Err(err) => {
                                defmt::warn!("lbt rssi consult failed, no evidence: {}", err);
                                rx_arm.failed(Instant::now().as_millis());
                            }
                        }
                    }
                    match gate.allow_tx(now_ms) {
                        LbtDecision::Busy => {
                            let (rssi_busy, preamble_busy, cad_busy) = gate.busy_reasons();
                            note_lbt_busy(transport, rssi_busy, preamble_busy, cad_busy);
                            if pacing_active {
                                state.pacing_loop.on_lbt_busy();
                            }
                            // Hold a jittered spell so nodes that deferred together do not collide again
                            diag!("lbt: channel busy, frame deferred to the next window");
                            frame.ready_at_ms = if pacing_active && preamble_busy {
                                let post_rx = mesh_core::mesh_qos::lbt_post_rx_delay_ms(
                                    frame.qos.band,
                                    cad_ms,
                                    state.rng.next_u32(),
                                );
                                state.receiving_until_ms.max(now_ms).saturating_add(post_rx)
                            } else {
                                now_ms.saturating_add(cad_retry_jitter_ms(&mut state.rng))
                            };
                            queue.push_front(frame, sched_active);
                        }
                        // Busy for the entire deferral timeout: a wedged receiver gives the same readings as a jammed
                        // channel, so re-initialise the chip once and check again.
                        LbtDecision::Recover => {
                            note_lbt_recovery(transport);
                            defmt::warn!("lbt: channel busy timeout, re-initialising receiver");
                            reinit_chip(transport, &mut state, &mut rx_arm).await;
                            frame.ready_at_ms = now_ms.saturating_add(cad_retry_jitter_ms(&mut state.rng));
                            queue.push_front(frame, sched_active);
                        }
                        decision => {
                            if decision == LbtDecision::Forced {
                                note_lbt_forced(transport);
                                note_err_event(ERR_EVENT_CAD_TIMEOUT);
                                defmt::warn!("lbt: channel busy after re-init, forcing transmit");
                            }
                            // No TX blink in SleepListen, where the LED would be the only load left
                            if crate::power::mode() != crate::power::PowerMode::SleepListen {
                                let _ = led.set_high();
                            }
                            let is_local = frame.qos.band == TxBand::Local;
                            match key_up(
                                transport,
                                &mut state,
                                &cfg,
                                &frame.frame,
                                frame.airtime_us,
                                is_local,
                                &tx_done,
                            )
                            .await
                            {
                                Ok(()) => {
                                    if pacing_active {
                                        state.pacing_loop.on_tx_committed();
                                    }
                                    hooks.transmitted(&frame.frame);
                                    note_tx_settled(transport);
                                }
                                Err(err) => {
                                    defmt::warn!("lora tx failed: {}", err);
                                    note_tx_settled(transport);
                                    if frame.qos.admitted
                                        && let Some(class) = frame.qos.band.class()
                                    {
                                        note_qos_refund(transport, class as u8, frame.airtime_us);
                                    }
                                }
                            }
                            queue.arm_hold_after_tx(
                                frame.prio,
                                frame.qos.band,
                                sched_active,
                                Instant::now().as_millis(),
                            );
                            let _ = led.set_low();
                        }
                    }
                }
            }
            state.next_due_ms = queue.next_ready_ms().map(|t| {
                if pacing_active {
                    t
                } else {
                    t.max(state.budget_defer_until_ms)
                }
            });
            note_qos_state(transport, queue.queued_class_mask(), chutil_pm);
            note_pacing_state(
                transport,
                state.pacing_loop.alpha_pm(),
                queue.budget_deferred(),
                queue.oversized_drops(),
            );
        }
        #[cfg(not(feature = "repeater"))]
        {
            // A frame takes its contention delay when it is popped and waits it out with the receiver up, so the
            // channel is assessed when the frame comes due and not before.
            // The gate runs only on a release, and a clear result transmits at once.
            let due = match next_outbound(transport, &mut state, &egress, &mut queue, now_ms) {
                Some((frame, true)) => Some(frame),
                Some((frame, false)) => schedule_frame(&mut state, &cfg, frame, now_ms),
                None => None,
            };
            if let Some(frame) = due {
                // Retries cut every window short, so expired preamble evidence is dropped here.
                // A transmission still in progress deposits it again.
                gate.expire_preamble();
                if state.receiving_until_ms > now_ms {
                    gate.note_window(
                        WindowObs {
                            rssi_dbm: None,
                            preamble_without_packet: true,
                        },
                        effective,
                        cfg.lbt_rssi_threshold,
                    );
                } else if effective == LbtMode::Cad {
                    match cad_probe(&mut state, ambient.offset(), CONSULT_CAD_SYMBOLS).await {
                        Ok(busy) => {
                            gate.note_cad(busy);
                            note_cad_tune::<H>(primary, ambient.note_consult(busy, now_ms, true), &ambient);
                            publish_cad_state(transport, &ambient);
                        }
                        Err(err) => defmt::warn!("lbt cad probe failed, no evidence: {}", err),
                    }
                } else if sniff.is_some() && effective == LbtMode::Rssi && RS::AVAILABLE {
                    let armed = match state
                        .lora
                        .prepare_for_rx(
                            RxMode::Single(cfg.rx_window_symbols),
                            &state.modulation,
                            &state.rx_packet,
                        )
                        .await
                    {
                        Ok(()) => state.lora.start_rx().await,
                        Err(err) => Err(err),
                    };
                    match armed {
                        Ok(()) => {
                            rx_arm.armed();
                            Timer::after_millis(2).await;
                            if let Some(dbm) = rssi.rssi_dbm(&mut state.lora).await {
                                gate.note_window(
                                    WindowObs {
                                        rssi_dbm: Some(dbm),
                                        preamble_without_packet: false,
                                    },
                                    effective,
                                    cfg.lbt_rssi_threshold,
                                );
                            }
                        }
                        Err(err) => {
                            defmt::warn!("lbt rssi consult failed, no evidence: {}", err);
                            rx_arm.failed(Instant::now().as_millis());
                        }
                    }
                }
                match gate.allow_tx(now_ms) {
                    LbtDecision::Busy => {
                        let (rssi_busy, preamble_busy, cad_busy) = gate.busy_reasons();
                        note_lbt_busy(transport, rssi_busy, preamble_busy, cad_busy);
                        diag!("lbt: channel busy, frame deferred to the next window");
                        let after_ms = now_ms + cad_retry_jitter_ms(&mut state.rng);
                        defer(&mut state, frame, after_ms);
                    }
                    LbtDecision::Recover => {
                        note_lbt_recovery(transport);
                        defmt::warn!("lbt: channel busy timeout, re-initialising receiver");
                        reinit_chip(transport, &mut state, &mut rx_arm).await;
                        let after_ms = now_ms + cad_retry_jitter_ms(&mut state.rng);
                        defer(&mut state, frame, after_ms);
                    }
                    decision => {
                        if decision == LbtDecision::Forced {
                            note_lbt_forced(transport);
                            note_err_event(ERR_EVENT_CAD_TIMEOUT);
                            defmt::warn!("lbt: channel busy after re-init, forcing transmit");
                        }
                        if crate::power::mode() != crate::power::PowerMode::SleepListen {
                            let _ = led.set_high();
                        }
                        key_up_or_defer(transport, &mut state, &cfg, frame, &tx_done, &mut hooks).await;
                        let _ = led.set_low();
                    }
                }
            }
        }

        // SleepListen: the chip sniffs the preamble on its own and the MCU waits until the radio raises its IRQ line, a
        // frame or control message arrives, the mode moves, or the guard elapses.
        // Noise floor, ambient probes and diag reads pause here.
        // Chip transactions all run after the select resolves, so a wake never cancels one mid-flight.
        if let Some(plan) = sniff {
            // Do not wait while local work is pending: a ready queued frame skips the sniff wait outright
            let sniff_now = Instant::now().as_millis();
            #[cfg(feature = "repeater")]
            let skip_sniff = {
                let due_later = state.next_due_ms.is_some_and(|t| t > sniff_now);
                let due_now = state.next_due_ms.is_some_and(|t| t <= sniff_now);
                sniff_wait(due_later, state.next_due_ms.unwrap_or(0), due_now, sniff_now).is_none()
            };
            #[cfg(not(feature = "repeater"))]
            let skip_sniff = sniff_wait(
                state.pending.is_some(),
                state.pending_after_ms,
                !queue.is_empty(),
                sniff_now,
            )
            .is_none();
            if skip_sniff {
                continue;
            }
            // MCU-timed CAD schedule for a chip with no autonomous duty cycle: the chip sleeps between probe starts
            // paced by the plan, one uncancellable probe per cycle, and a detection is chased with a plain single-RX.
            // The cadence guarantees a preamble that starts right after one probe is still caught by the next with time
            // to arm RX.
            if state.sniff_timed {
                let cycle = Duration::from_micros(u64::from(plan.cad_period_us));
                let entered = Instant::now();
                loop {
                    // A deferred frame whose hold has elapsed is released at the pass top
                    #[cfg(feature = "repeater")]
                    let release_now = state.next_due_ms.is_some_and(|t| Instant::now().as_millis() >= t);
                    #[cfg(not(feature = "repeater"))]
                    let release_now = state.pending.is_some() && Instant::now().as_millis() >= state.pending_after_ms;
                    if release_now {
                        break;
                    }
                    // The guard bounds this schedule as it does the duty-cycle wait, so the pass top is never more than
                    // one guard away.
                    if entered.elapsed() >= Duration::from_millis(SNIFF_GUARD_MS) {
                        break;
                    }
                    let probe_started = Instant::now();
                    let busy = match cad_probe(&mut state, ambient.offset(), SNIFF_CAD_SYMBOLS).await {
                        Ok(busy) => {
                            rx_arm.armed();
                            busy
                        }
                        Err(err) => {
                            defmt::warn!("lora sniff cad probe failed: {}", err);
                            rx_arm.failed(Instant::now().as_millis());
                            Timer::after_millis(100).await;
                            break;
                        }
                    };
                    if busy {
                        let armed = match state
                            .lora
                            .prepare_for_rx(
                                RxMode::Single(cfg.rx_window_symbols),
                                &state.modulation,
                                &state.rx_packet,
                            )
                            .await
                        {
                            Ok(()) => state.lora.start_rx().await,
                            Err(err) => Err(err),
                        };
                        if let Err(err) = armed {
                            defmt::warn!("lora sniff rx arm failed: {}", err);
                            rx_arm.failed(Instant::now().as_millis());
                            Timer::after_millis(100).await;
                            break;
                        }
                        rx_arm.armed();
                        let outcome = rx_window(
                            transport,
                            &mut state,
                            rx_guard,
                            &mut buffer,
                            &mut gate,
                            effective,
                            cfg.lbt_rssi_threshold,
                            None,
                        )
                        .await;
                        rx_arm.note_window(&outcome);
                        match outcome {
                            RxOutcome::Frame { len, status, .. } => {
                                handle_rx::<_, _, _, H>(
                                    transport,
                                    &mut state,
                                    &mut cal,
                                    &mut freq_error,
                                    &ingress,
                                    &buffer,
                                    len,
                                    status,
                                )
                                .await;
                                #[cfg(feature = "freq-sweep")]
                                {
                                    last_rx_ms = Instant::now().as_millis();
                                }
                                // Service the pass top (a relay of the frame just received) first
                                break;
                            }
                            // A false detection: nothing followed the energy the probe detected
                            RxOutcome::Elapsed { .. } => {}
                            // A corrupt packet is dropped, and the probe keeps sniffing
                            RxOutcome::CrcDropped { .. } => note_crc_drop(transport),
                            // A deferred frame whose hold has elapsed is released at the pass top
                            RxOutcome::Due => break,
                            RxOutcome::Error(err) => {
                                defmt::warn!("lora sniff rx error: {}", err);
                                note_rx_error(transport);
                                #[cfg(feature = "firmware-debug")]
                                {
                                    state.stats.rx_err += 1;
                                }
                                Timer::after_millis(100).await;
                                break;
                            }
                            RxOutcome::Stalled { .. } => {
                                report_stall(&mut state.lora).await;
                                #[cfg(feature = "firmware-debug")]
                                {
                                    state.stats.rx_err += 1;
                                }
                                break;
                            }
                        }
                    }
                    // Quiet: sleep the chip until the next probe start.
                    // SX127x sleep is a register write with the configuration retained, and the next prepare wakes it
                    // through standby.
                    // Nothing here is a chip transaction, so the select cancels only waits.
                    if let Err(err) = state.lora.sleep(true).await {
                        defmt::warn!("lora sleep failed: {}", err);
                    }
                    // The chip is asleep and nothing is on the bus, so the MCU's clocks may stop until the timer that
                    // starts the next probe.
                    // This is the whole saving on a chip without hardware duty cycling.
                    let sleepable = awake.sleepable();
                    let changed = crate::power::wait_power_change(transport);
                    #[cfg(feature = "voice-call")]
                    let changed = select(changed, voice_ready(&hooks, primary));
                    let woke = select4(
                        Timer::at(probe_started + cycle),
                        egress.ready_to_receive(),
                        async {
                            match &radio_ctrl {
                                Some(ctrl) => ctrl.ready_to_receive().await,
                                None => core::future::pending().await,
                            }
                        },
                        changed,
                    )
                    .await;
                    drop(sleepable);
                    match woke {
                        Either4::First(()) => {}
                        // A frame, a control message or a mode change: the pass top services it
                        _ => break,
                    }
                }
                continue;
            }
            let duty = RxMode::DutyCycle(DutyCycleParams {
                rx_us: plan.rx_us,
                sleep_us: plan.sleep_us,
            });
            let armed = match state
                .lora
                .prepare_for_rx(duty, &state.modulation, &state.rx_packet)
                .await
            {
                Ok(()) => state.lora.start_rx().await,
                Err(err) => Err(err),
            };
            if let Err(err) = armed {
                if matches!(err, RadioError::DutyCycleUnsupported) {
                    defmt::info!("radio has no duty cycle, sleep-listen runs MCU-timed CAD");
                    state.sniff_timed = true;
                } else {
                    defmt::warn!("lora sniff arm failed: {}", err);
                    rx_arm.failed(Instant::now().as_millis());
                    Timer::after_millis(100).await;
                }
                continue;
            }
            rx_arm.armed();
            loop {
                // Queued frames cannot appear during this wait (egress arrivals break out below), so rejecting a wait
                // only re-checks what the branch entry already allowed.
                // Only the idle wait (nothing pending, nothing queued) ever runs the full guard, so only it counts
                // toward the wedge streak below.
                #[cfg(feature = "repeater")]
                let (idle_guard, wait_ms) = {
                    let sniff_now = Instant::now().as_millis();
                    let due_later = state.next_due_ms.is_some_and(|t| t > sniff_now);
                    let due_now = state.next_due_ms.is_some_and(|t| t <= sniff_now);
                    (
                        state.next_due_ms.is_none(),
                        sniff_wait(due_later, state.next_due_ms.unwrap_or(0), due_now, sniff_now),
                    )
                };
                #[cfg(not(feature = "repeater"))]
                let (idle_guard, wait_ms) = (
                    state.pending.is_none() && queue.is_empty(),
                    sniff_wait(
                        state.pending.is_some(),
                        state.pending_after_ms,
                        !queue.is_empty(),
                        Instant::now().as_millis(),
                    ),
                );
                let Some(wait_ms) = wait_ms else {
                    break;
                };
                // The chip runs its own duty cycle from here and raises DIO1 when it has something, so the MCU's clocks
                // may stop until it does.
                // That line is enabled as a wake source where the board's idle needs one.
                let sleepable = awake.sleepable();
                let changed = crate::power::wait_power_change(transport);
                #[cfg(feature = "voice-call")]
                let changed = select(changed, voice_ready(&hooks, primary));
                let woke = select4(
                    state.lora.wait_for_irq(),
                    egress.ready_to_receive(),
                    async {
                        match &radio_ctrl {
                            Some(ctrl) => ctrl.ready_to_receive().await,
                            None => core::future::pending().await,
                        }
                    },
                    select(changed, Timer::after_millis(wait_ms)),
                )
                .await;
                drop(sleepable);
                match woke {
                    Either4::First(Ok(())) => {
                        // DIO1 fired, so the chip responded: whatever it decodes to, the wedge streak this arm was
                        // building resets.
                        state.sniff_guard_streak = 0;
                        // Reads state, drops the line and applies any post-Done chip erratum workaround in one call, so
                        // acting on the state never leaves a stale clear pending.
                        let irq = state.lora.process_irq_event_clearing().await;
                        match irq {
                            Ok(Some(IrqState::Done)) => {
                                match state.lora.get_rx_result(&state.rx_packet, &mut buffer).await {
                                    Ok((len, status)) => {
                                        rx_arm.window_ended();
                                        #[cfg(feature = "repeater")]
                                        {
                                            state.preamble_started_ms = 0;
                                        }
                                        handle_rx::<_, _, _, H>(
                                            transport,
                                            &mut state,
                                            &mut cal,
                                            &mut freq_error,
                                            &ingress,
                                            &buffer,
                                            len,
                                            status,
                                        )
                                        .await;
                                        #[cfg(feature = "repeater")]
                                        if state.qos_cfg.pacing_active() {
                                            let now_ms = Instant::now().as_millis();
                                            let rx_air_us = state.preset.airtime_us(usize::from(len)).unwrap_or(0);
                                            let rx_start_ms = now_ms.saturating_sub(u64::from(rx_air_us) / 1_000);
                                            let cad_ms = consult_cad_ms(state.preset);
                                            let alpha_pm = state.pacing_loop.alpha_pm();
                                            gate.clear_busy_clock();
                                            queue.redraw_floods_after_neighbor_tx(
                                                now_ms,
                                                rx_start_ms,
                                                &state.qos_cfg,
                                                cad_ms,
                                                alpha_pm,
                                                &mut state.rng,
                                            );
                                            state.next_due_ms = queue.next_ready_ms();
                                        }
                                        #[cfg(feature = "freq-sweep")]
                                        {
                                            last_rx_ms = Instant::now().as_millis();
                                        }
                                    }
                                    // A header without a CRC leaves the payload unchecked
                                    Err(RadioError::CrcMismatch) => {
                                        rx_arm.window_ended();
                                        note_crc_drop(transport);
                                        #[cfg(feature = "repeater")]
                                        record_crc_drop_feedback(&mut state, Instant::now().as_millis());
                                    }
                                    Err(err) => {
                                        rx_arm.window_failed();
                                        #[cfg(feature = "repeater")]
                                        {
                                            state.preamble_started_ms = 0;
                                        }
                                        defmt::warn!("lora sniff rx error: {}", err);
                                        note_rx_error(transport);
                                        #[cfg(feature = "firmware-debug")]
                                        {
                                            state.stats.rx_err += 1;
                                        }
                                    }
                                }
                                break;
                            }
                            // A detection still under evaluation: the MCU waits while the chip receives it to a packet
                            // or its timeout.
                            Ok(Some(IrqState::PreambleReceived)) =>
                            {
                                #[cfg(feature = "repeater")]
                                if state.preamble_started_ms == 0 {
                                    state.preamble_started_ms = Instant::now().as_millis();
                                }
                            }
                            Ok(None) => {}
                            // A false detection ran out its timeout: the chip is back in standby, re-arm the sniff
                            Err(RadioError::ReceiveTimeout) => {
                                rx_arm.window_ended();
                                #[cfg(feature = "repeater")]
                                {
                                    state.preamble_started_ms = 0;
                                }
                                break;
                            }
                            // A corrupt packet is dropped, and the sniff re-arms
                            Err(RadioError::CrcMismatch) => {
                                rx_arm.window_ended();
                                note_crc_drop(transport);
                                #[cfg(feature = "repeater")]
                                record_crc_drop_feedback(&mut state, Instant::now().as_millis());
                                break;
                            }
                            Err(err) => {
                                rx_arm.window_failed();
                                #[cfg(feature = "repeater")]
                                {
                                    state.preamble_started_ms = 0;
                                }
                                defmt::warn!("lora sniff irq error: {}", err);
                                note_rx_error(transport);
                                #[cfg(feature = "firmware-debug")]
                                {
                                    state.stats.rx_err += 1;
                                }
                                Timer::after_millis(100).await;
                                break;
                            }
                        }
                    }
                    Either4::First(Err(err)) => {
                        rx_arm.window_failed();
                        defmt::warn!("lora sniff irq wait failed: {}", err);
                        Timer::after_millis(100).await;
                        break;
                    }
                    // The idle guard elapsed with the chip silent throughout, which alone is a quiet channel.
                    // Three such rearms in a row match the fork's silent-RTC-drop symptom (DS 15.3), so the chip is
                    // re-initialised cold.
                    Either4::Fourth(Either::Second(())) if idle_guard => {
                        note_sniff_guard_rearm(transport);
                        let (streak, escalate) = sniff_guard_escalate(state.sniff_guard_streak);
                        state.sniff_guard_streak = streak;
                        if escalate {
                            defmt::warn!(
                                "lora sniff guard silent {} times running, cold re-init",
                                SNIFF_GUARD_STREAK_LIMIT
                            );
                            note_sniff_reinit(transport);
                            reinit_chip(transport, &mut state, &mut rx_arm).await;
                        }
                        break;
                    }
                    // A frame, a control message, a mode change or a pending-frame retry: the pass top services it, and
                    // the next prepare wakes the sleeping chip over NSS.
                    Either4::Second(()) | Either4::Third(()) | Either4::Fourth(_) => break,
                }
            }
            continue;
        }

        // Ambient CAD: with neither a deferred nor a queued frame waiting to go out, probe the idle channel
        // on a cadence so the detPeak that both this probe and the pre-transmit consult run at tracks how busy this
        // environment actually is.
        // The modem is idle between receive windows here, so there is no RX to stop, and the arming below restarts
        // the receiver.
        let has_outbound = !queue.is_empty() || {
            #[cfg(not(feature = "repeater"))]
            {
                state.pending.is_some()
            }
            #[cfg(feature = "repeater")]
            {
                false
            }
        };
        let idle = !has_outbound;
        if ambient.probe_due(effective, idle, Instant::now().as_millis()) {
            ambient.stamp(Instant::now().as_millis());
            match cad_probe(&mut state, ambient.offset(), PROBE_CAD_SYMBOLS).await {
                // A scan error is not a probe: it does not report a busy or clear result for the channel
                Err(err) => defmt::warn!("cad ambient probe failed: {}", err),
                Ok(busy) => {
                    #[cfg(feature = "repeater")]
                    let allow_cad_desensitize = !state.qos_cfg.pacing_active()
                        || state.chutil_air.permille(Instant::now().as_millis()) < AMBIENT_CAD_CHUTIL_MAX_PERMILLE;
                    #[cfg(not(feature = "repeater"))]
                    let allow_cad_desensitize = true;
                    note_cad_tune::<H>(
                        primary,
                        ambient.note_ambient_probe(busy, allow_cad_desensitize),
                        &ambient,
                    );
                    publish_cad_state(transport, &ambient);
                }
            }
        }

        if let Err(err) = state
            .lora
            .prepare_for_rx(
                RxMode::Single(cfg.rx_window_symbols),
                &state.modulation,
                &state.rx_packet,
            )
            .await
        {
            defmt::warn!("lora prepare_for_rx failed: {}", err);
            rx_arm.failed(Instant::now().as_millis());
            Timer::after_millis(100).await;
            continue;
        }
        // RSSI read must follow `start_rx` to sample the active noise floor
        if let Err(err) = state.lora.start_rx().await {
            defmt::warn!("lora start_rx failed: {}", err);
            rx_arm.failed(Instant::now().as_millis());
            Timer::after_millis(100).await;
            continue;
        }
        rx_arm.armed();
        // Sample the instantaneous noise-floor RSSI
        let mut window_rssi = None;
        if RS::AVAILABLE {
            let now_ms = Instant::now().as_millis();
            if noise.due(now_ms, has_outbound || effective == LbtMode::Rssi) {
                noise.stamp(now_ms);
                Timer::after_millis(2).await;
                if let Some(dbm) = rssi.rssi_dbm(&mut state.lora).await {
                    window_rssi = Some(dbm);
                    let sample = noise.record(dbm);
                    let (latest, min, max) = sample;
                    // Latched un-gated so a headless board's companion still reports it
                    note_noise_floor(transport, latest);
                    if primary && H::GAUGES {
                        crate::telemetry::set_noise_floor(latest, min, max);
                    }
                }
            }
        }
        // Self-diagnostics read status and registers between RX windows, paced by UI interest, so a repeater with no
        // panel reads none.
        if RD::AVAILABLE && primary {
            let now_ms = Instant::now().as_millis();
            let due = diag_cadence.due(radio_interest(), now_ms);
            if due.dynamic {
                let status = radio_diag.read_status().await;
                if H::GAUGES
                    && let Some(status) = status
                {
                    crate::telemetry::set_radio_status(status);
                }
                // Stamp every attempt, so the backoff interval holds
                diag_cadence.attempted_dynamic(now_ms);
            }
            if due.static_regs {
                let regs = radio_diag.read_regs().await;
                if H::GAUGES
                    && let Some(regs) = regs
                {
                    crate::telemetry::set_radio_regs(regs);
                }
                diag_cadence.attempted_static(now_ms);
            }
        }
        let outcome = rx_window(
            transport,
            &mut state,
            rx_guard,
            &mut buffer,
            &mut gate,
            effective,
            cfg.lbt_rssi_threshold,
            crate::power::battery_light_sleep().then_some(&awake),
        )
        .await;
        rx_arm.note_window(&outcome);
        match outcome {
            RxOutcome::Frame { len, status, deferred } => {
                #[cfg(feature = "repeater")]
                {
                    state.preamble_started_ms = 0;
                }
                handle_rx::<_, _, _, H>(
                    transport,
                    &mut state,
                    &mut cal,
                    &mut freq_error,
                    &ingress,
                    &buffer,
                    len,
                    status,
                )
                .await;
                #[cfg(feature = "repeater")]
                if state.qos_cfg.pacing_active() {
                    let now_ms = Instant::now().as_millis();
                    let rx_air_us = state.preset.airtime_us(usize::from(len)).unwrap_or(0);
                    let rx_start_ms = now_ms.saturating_sub(u64::from(rx_air_us) / 1_000);
                    let cad_ms = consult_cad_ms(state.preset);
                    let alpha_pm = state.pacing_loop.alpha_pm();
                    gate.clear_busy_clock();
                    queue.redraw_floods_after_neighbor_tx(
                        now_ms,
                        rx_start_ms,
                        &state.qos_cfg,
                        cad_ms,
                        alpha_pm,
                        &mut state.rng,
                    );
                    if deferred {
                        queue.defer_due_after_rx(now_ms, true, cad_ms, &mut state.rng);
                    }
                }
                #[cfg(not(feature = "repeater"))]
                let _ = deferred;
                #[cfg(feature = "freq-sweep")]
                {
                    last_rx_ms = Instant::now().as_millis();
                }
                // The channel is quiet once a reception ends, so the busy hint clears
                gate.note_window(WindowObs::default(), effective, cfg.lbt_rssi_threshold);
            }
            // The deferred frame came due: the pass top releases it
            RxOutcome::Due => {}
            // A corrupt packet is dropped, and the loop re-arms for the next
            RxOutcome::CrcDropped { deferred } => {
                note_crc_drop(transport);
                #[cfg(feature = "repeater")]
                {
                    let now_ms = Instant::now().as_millis();
                    record_crc_drop_feedback(&mut state, now_ms);
                    if deferred && state.qos_cfg.pacing_active() {
                        let cad_ms = consult_cad_ms(state.preset);
                        queue.defer_due_after_rx(now_ms, false, cad_ms, &mut state.rng);
                    }
                }
                #[cfg(not(feature = "repeater"))]
                let _ = deferred;
                // The collided reception ended, so clear any preamble_busy hint set during its wait
                gate.note_window(WindowObs::default(), effective, cfg.lbt_rssi_threshold);
            }
            // Window elapsed with no packet: loop back to service pending transmits, then re-arm.
            // A preamble still inside its grace is someone keying up, and a held frame treats the channel as busy.
            RxOutcome::Elapsed { preamble } => {
                gate.note_window(
                    WindowObs {
                        rssi_dbm: window_rssi,
                        preamble_without_packet: preamble,
                    },
                    effective,
                    cfg.lbt_rssi_threshold,
                );
                // Step the carrier after a stretch with no reception to find packets again
                #[cfg(feature = "freq-sweep")]
                {
                    let now_ms = Instant::now().as_millis();
                    if now_ms.saturating_sub(last_rx_ms) > Sweep::NO_RX_MS {
                        let offset = sweep.next_offset(state.preset.bw_hz);
                        cal.adopt_offset(offset);
                        defmt::info!("freq sweep: trying offset {} Hz", offset);
                        let preset = state.preset;
                        if retune(&mut state, preset, cal.freq_hz()).await {
                            // A sweep step is a bandwidth-wide hop, not a trim: a new channel
                            ambient.reset();
                            gate.reset();
                            #[cfg(feature = "repeater")]
                            state.pacing_loop.reset();
                        }
                        last_rx_ms = now_ms;
                    }
                }
            }
            RxOutcome::Error(err) => {
                #[cfg(feature = "repeater")]
                {
                    state.preamble_started_ms = 0;
                }
                defmt::warn!("lora rx error: {}", err);
                note_rx_error(transport);
                #[cfg(feature = "firmware-debug")]
                {
                    state.stats.rx_err += 1;
                }
                Timer::after_millis(100).await;
            }
            RxOutcome::Stalled { preamble } => {
                #[cfg(feature = "repeater")]
                {
                    state.preamble_started_ms = 0;
                }
                report_stall(&mut state.lora).await;
                #[cfg(feature = "firmware-debug")]
                {
                    state.stats.rx_err += 1;
                }
                // A wrong SF or preamble reads as a busy channel, a wedged IRQ does not
                gate.note_window(
                    WindowObs {
                        rssi_dbm: window_rssi,
                        preamble_without_packet: preamble,
                    },
                    effective,
                    cfg.lbt_rssi_threshold,
                );
            }
        }
    }
}

/// Log a receive window without an IRQ, including any fault reported by `lora.check`
async fn report_stall<RK: RadioKind, DLY: DelayNs>(lora: &mut LoRa<RK, DLY>) {
    match lora.check().await {
        Ok(()) => defmt::warn!("lora rx window stalled, re-arming"),
        Err(fault) => defmt::error!("lora rx window stalled, radio check failed: {}", fault),
    }
}

/// Everything a completed reception feeds: tallies, calibration and the engine.
/// Shared by the single-RX pass and the SleepListen sniff.
#[allow(
    clippy::too_many_arguments,
    reason = "the flat set of loop state one reception touches"
)]
async fn handle_rx<RK, DLY, FE, H>(
    transport: usize,
    state: &mut RadioSched<RK, DLY>,
    cal: &mut FreqCal,
    freq_error: &mut FE,
    ingress: &IngressSender,
    buffer: &[u8],
    len: u8,
    status: PacketStatus,
) where
    RK: RadioKind,
    DLY: DelayNs,
    FE: FreqErrorSource,
    H: RadioHooks,
{
    // A received frame is inlined rather than heap-allocated
    let frame = crate::RxFrame::from_slice(&buffer[..usize::from(len)]).unwrap_or_default();
    // Charge the modelled time on air, so channel activity is measured from receptions too
    let rx_air_us = state.preset.airtime_us(usize::from(len)).unwrap_or(0);
    crate::engine::note_rx_airtime(u64::from(rx_air_us));
    #[cfg(feature = "repeater")]
    if rx_air_us > 0 {
        state.chutil_air.record(rx_air_us, Instant::now().as_millis());
    }
    note_rx(
        transport,
        RouteType::from_bits(frame.first().copied().unwrap_or(0)).is_flood(),
    );
    // The frequency error register describes the packet just received, so read it now
    let freq_err_hz = freq_error.freq_error_hz(state.preset.bw_hz).await;
    if H::GAUGES
        && transport == PRIMARY
        && let Some(hz) = freq_err_hz
    {
        crate::telemetry::set_freq_error(hz);
    }
    let snr_db = f32::from(status.snr);
    let meta = RxMeta {
        rssi_dbm: Some(status.rssi),
        snr_db: Some(snr_db),
        freq_err_hz,
    };
    note_rx_signal(transport, status.rssi, snr_db);
    #[cfg(feature = "firmware-debug")]
    {
        state.stats.rx_ok += 1;
        log_rx(&frame, status.rssi, snr_db);
    }
    // Apply clamped, rate-limited frequency offset.
    // A trim keeps the channel and spreading factor, so the CAD offset learned there still applies, the same reason the
    // noise floor is not reset here.
    if freq_error.calibrates()
        && let Some(hz) = freq_err_hz
        && cal.push(hz, Instant::now().as_millis())
        && let Some(freq_hz) = cal.take_correction()
    {
        let preset = state.preset;
        retune(state, preset, freq_hz).await;
        // Filed after the retune, so what is stored is an offset the node is actually working on
        note_settled(cal);
    }
    // The ingress send never blocks, or two tasks could wait on each other
    if ingress.try_send((frame, meta)).is_err() {
        defmt::warn!("ingress full, dropping received frame");
        #[cfg(feature = "firmware-debug")]
        {
            state.stats.rx_drop += 1;
        }
    }
}

/// The sniff plan to arm, `None` keeping the single-RX pass: only SleepListen sniffs, and only when the preset's
/// preamble affords a plan.
fn sniff_arm(mode: PowerMode, plan: Option<SniffPlan>) -> Option<SniffPlan> {
    (mode == PowerMode::SleepListen).then_some(plan).flatten()
}

/// Wait of a sniff pass, or `None` to service local work immediately.
/// A queued frame with nothing pending is serviced now.
/// A pending frame wakes for its retry window, paced at least [`SNIFF_RETRY_MS`] (queued frames wait behind its hold by
/// design), and an idle wait is bounded by the guard.
fn sniff_wait(pending: bool, pending_after_ms: u64, queued: bool, now_ms: u64) -> Option<u64> {
    if pending {
        Some(
            pending_after_ms
                .saturating_sub(now_ms)
                .clamp(SNIFF_RETRY_MS, SNIFF_GUARD_MS),
        )
    } else if queued {
        None
    } else {
        Some(SNIFF_GUARD_MS)
    }
}

/// Time in ms that receiver arming may fail before `ERR_EVENT_STARTRX_TIMEOUT` is raised, as upstream
const RX_DOWN_LIMIT_MS: u64 = 8_000;

/// Receiver failure counters used to trigger a chip reset
#[derive(Default)]
struct RxArmWatch {
    /// Times of the first and the last failed receiver arm since the last successful one
    failed_arms_ms: Option<(u64, u64)>,
    /// Consecutive receive windows that ended in an error or without an IRQ
    failed_windows: u8,
    /// Uptime in ms of the last reset by [`reinit_chip`]
    reset_at_ms: Option<u64>,
}

impl RxArmWatch {
    fn armed(&mut self) {
        self.failed_arms_ms = None;
    }

    /// Record a failed arm, raising `ERR_EVENT_STARTRX_TIMEOUT` once arming has failed for over [`RX_DOWN_LIMIT_MS`]
    fn failed(&mut self, now_ms: u64) {
        let since = self.failed_arms_ms.map_or(now_ms, |(first, _)| first);
        self.failed_arms_ms = Some((since, now_ms));
        if now_ms.saturating_sub(since) > RX_DOWN_LIMIT_MS {
            note_err_event(ERR_EVENT_STARTRX_TIMEOUT);
        }
    }

    /// Clear the count of failed windows after a window that the chip ended
    fn window_ended(&mut self) {
        self.failed_windows = 0;
    }

    fn window_failed(&mut self) {
        self.failed_windows = self.failed_windows.saturating_add(1);
    }

    /// Count a failed receive window, or clear the count after a window that the chip ended.
    /// A stall after a preamble can come from a signal with other modulation settings, so it is not counted.
    fn note_window(&mut self, outcome: &RxOutcome) {
        match outcome {
            RxOutcome::Frame { .. } | RxOutcome::CrcDropped { .. } | RxOutcome::Elapsed { .. } => self.window_ended(),
            RxOutcome::Error(_) | RxOutcome::Stalled { preamble: false } => self.window_failed(),
            RxOutcome::Due | RxOutcome::Stalled { preamble: true } => {}
        }
    }

    /// Clear the count of failed windows and start the next [`RESET_INTERVAL_MS`]
    fn note_reset(&mut self, now_ms: u64) {
        self.failed_windows = 0;
        self.reset_at_ms = Some(now_ms);
    }

    /// Whether the chip must be reset now.
    /// Time after the last failed arm is not counted, since a transmission or a call can follow a single failure.
    fn reset_due(&self, tx_failures: u8, now_ms: u64) -> bool {
        let arming_fails = self
            .failed_arms_ms
            .is_some_and(|(first, last)| last.saturating_sub(first) >= RESET_AFTER_MS);
        let failing = arming_fails || self.failed_windows.max(tx_failures) >= FAILURE_STREAK_LIMIT;
        let recent = self
            .reset_at_ms
            .is_some_and(|at| now_ms.saturating_sub(at) < RESET_INTERVAL_MS);
        failing && !recent
    }
}

/// Log any fault, then reset the chip with [`reinit_chip`]
async fn reset_chip<RK: RadioKind, DLY: DelayNs>(
    transport: usize,
    state: &mut RadioSched<RK, DLY>,
    rx_arm: &mut RxArmWatch,
) {
    match state.lora.check().await {
        Ok(()) => defmt::warn!("t{} lora radio failed repeatedly, resetting radio", transport),
        Err(fault) => defmt::warn!(
            "t{} lora radio failed repeatedly, resetting radio: {}",
            transport,
            fault
        ),
    }
    reinit_chip(transport, state, rx_arm).await;
}

/// Clear the failure counts, then reset, initialize, and re-check the chip before calling [`mark_ready`].
/// If initialization fails, the next radio operation repeats it.
async fn reinit_chip<RK: RadioKind, DLY: DelayNs>(
    transport: usize,
    state: &mut RadioSched<RK, DLY>,
    rx_arm: &mut RxArmWatch,
) {
    rx_arm.note_reset(Instant::now().as_millis());
    state.tx_failures = 0;
    state.sniff_guard_streak = 0;
    match state.lora.init().await {
        Ok(()) => {
            state.check_chip().await;
            if let Some(fault) = state.chip_fault {
                defmt::error!("t{} lora radio check failed after reset: {}", transport, fault);
            } else {
                defmt::info!("t{} lora radio reset", transport);
                mark_ready(transport);
            }
        }
        Err(err) => defmt::warn!("t{} lora radio reset failed: {}", transport, err),
    }
}

/// Folds one silent guard rearm into the wedge streak, returning the new streak and whether it just crossed
/// [`SNIFF_GUARD_STREAK_LIMIT`] (which also resets it, since the escalation is the recovery).
fn sniff_guard_escalate(streak: u8) -> (u8, bool) {
    let streak = streak.saturating_add(1);
    if streak >= SNIFF_GUARD_STREAK_LIMIT {
        (0, true)
    } else {
        (streak, false)
    }
}

/// Modeled 4-symbol CAD consult duration in milliseconds
#[cfg(feature = "repeater")]
fn consult_cad_ms(preset: RadioConfig) -> u32 {
    u32::try_from(preset.cad_us(CONSULT_CAD_SYMBOLS) / 1_000)
        .unwrap_or(16)
        .max(1)
}

/// Record elapsed payload-CRC collision occupancy into `chutil_air` and bump `pacing_loop` when pacing is active
#[cfg(feature = "repeater")]
fn record_crc_drop_feedback<RK: RadioKind, DLY: DelayNs>(state: &mut RadioSched<RK, DLY>, now_ms: u64) {
    let started_ms = state.preamble_started_ms;
    state.preamble_started_ms = 0;
    if !state.qos_cfg.pacing_active() {
        return;
    }
    if started_ms > 0 {
        let max_air_us = state.preset.airtime_us(255).unwrap_or(2_500_000);
        let elapsed_ms = now_ms.saturating_sub(started_ms);
        let occ_us = u32::try_from(elapsed_ms.saturating_mul(1_000))
            .unwrap_or(max_air_us)
            .min(max_air_us);
        if occ_us > 0 {
            state.chutil_air.record(occ_us, now_ms);
        }
    }
    state.pacing_loop.on_crc_drop();
}

/// Drain every pending frame from `egress` into `queue`, drawing its release delay on enqueue
#[cfg(feature = "repeater")]
#[allow(clippy::too_many_arguments, reason = "flat radio loop state")]
fn drain_egress<RK: RadioKind, DLY: DelayNs>(
    transport: usize,
    state: &mut RadioSched<RK, DLY>,
    cfg: &BoardConfig,
    egress: &EgressReceiver,
    queue: &mut QosTxQueue,
    alpha_permille: u16,
    now_ms: u64,
) {
    let sched_active = state.qos_cfg.scheduler_active();
    let cad_ms = consult_cad_ms(state.preset);
    while let Ok((prio, pacing, qos, frame)) = egress.try_receive() {
        let airtime_us = state.preset.airtime_us(frame.len()).unwrap_or(0);
        let is_flood = RouteType::from_bits(frame.first().copied().unwrap_or(0)).is_flood();
        let delay_ms = compute_release_delay_ms(
            &mut state.rng,
            is_flood,
            pacing,
            qos,
            airtime_us,
            cfg.tx_delay_factor,
            cfg.direct_tx_delay_factor,
            None,
            &state.qos_cfg,
            cad_ms,
            alpha_permille,
        );
        let entry = QueuedFrame {
            enqueued_ms: now_ms,
            ready_at_ms: now_ms.saturating_add(delay_ms),
            prio,
            pacing,
            qos,
            budget_deferred: false,
            hold_pending: false,
            airtime_us,
            frame,
        };
        match queue.push(entry, sched_active) {
            QueuePush::Admitted => {}
            QueuePush::EvictedOldest {
                class,
                airtime_us,
                admitted,
                ..
            } => {
                note_tx_settled(transport);
                if admitted {
                    note_qos_expired(transport, class as u8, airtime_us);
                }
            }
            QueuePush::DroppedIncoming => {
                defmt::warn!("tx band full, dropping outbound frame");
                note_err_event(ERR_EVENT_FULL);
                note_tx_settled(transport);
                if qos.admitted
                    && let Some(class) = qos.band.class()
                {
                    note_qos_refund(transport, class as u8, airtime_us);
                }
                #[cfg(feature = "firmware-debug")]
                {
                    state.stats.tx_drop += 1;
                }
            }
        }
    }
}

/// Drain the egress channel into `queue` and return the next frame due for transmit, with `true` when it already drew
/// its contention delay and is ready for the channel consult.
#[cfg(not(feature = "repeater"))]
fn next_outbound<RK: RadioKind, DLY: DelayNs>(
    transport: usize,
    state: &mut RadioSched<RK, DLY>,
    egress: &EgressReceiver,
    queue: &mut TxQueue,
    now_ms: u64,
) -> Option<(Vec<u8>, bool)> {
    while let Ok((prio, pacing, frame)) = egress.try_receive() {
        if !queue.push(prio, pacing, frame) {
            defmt::warn!("tx band full, dropping outbound frame");
            note_err_event(ERR_EVENT_FULL);
            note_tx_settled(transport);
            #[cfg(feature = "firmware-debug")]
            {
                state.stats.tx_drop += 1;
            }
        }
    }
    if state.pending.is_some() {
        if now_ms < state.pending_after_ms {
            return None;
        }
        let scheduled = state.pending_scheduled;
        state.pending_scheduled = false;
        return state.pending.take().map(|frame| (frame, scheduled));
    }
    let (pacing, frame) = queue.pop()?;
    state.pending_pacing = pacing;
    Some((frame, false))
}

/// Hold `frame` in `pending` until `after_ms`, marking its contention delay as already drawn
#[cfg(not(feature = "repeater"))]
fn defer<RK: RadioKind, DLY: DelayNs>(state: &mut RadioSched<RK, DLY>, frame: Vec<u8>, after_ms: u64) {
    state.pending = Some(frame);
    state.pending_after_ms = after_ms;
    state.pending_scheduled = true;
}

/// Draw `frame`'s contention delay and either return it for immediate consult or defer it in `pending`
#[cfg(not(feature = "repeater"))]
fn schedule_frame<RK: RadioKind, DLY: DelayNs>(
    state: &mut RadioSched<RK, DLY>,
    cfg: &BoardConfig,
    frame: Vec<u8>,
    now_ms: u64,
) -> Option<Vec<u8>> {
    let Ok(airtime_us) = state.preset.airtime_us(frame.len()) else {
        defmt::warn!("tx deferred: airtime not modelled for a {=usize} B frame", frame.len());
        state.pending = Some(frame);
        state.pending_after_ms = 0;
        state.pending_scheduled = false;
        return None;
    };
    let is_flood = RouteType::from_bits(frame.first().copied().unwrap_or(0)).is_flood();
    let plan = plan_transmit(
        &mut state.budget,
        &mut state.rng,
        is_flood,
        state.pending_pacing,
        airtime_us,
        now_ms,
        cfg.tx_delay_factor,
        cfg.direct_tx_delay_factor,
        None,
    );
    match plan {
        TxPlan::Defer => {
            diag!("tx deferred: duty-cycle budget exhausted ({} us frame)", airtime_us);
            #[cfg(feature = "firmware-debug")]
            {
                state.stats.tx_defer += 1;
            }
            state.pending = Some(frame);
            state.pending_after_ms = 0;
            state.pending_scheduled = false;
            None
        }
        TxPlan::Send { delay_ms } => {
            diag!(
                "tx {} B {=str}, contention {} ms, airtime {} us",
                frame.len(),
                if is_flood { "flood" } else { "direct" },
                delay_ms,
                airtime_us,
            );
            if delay_ms > 0 {
                defer(state, frame, now_ms + delay_ms);
                None
            } else {
                Some(frame)
            }
        }
    }
}

/// Key `frame` up now, or defer it for the budget when the rolling window filled while it waited
#[cfg(not(feature = "repeater"))]
async fn key_up_or_defer<RK: RadioKind, DLY: DelayNs, H: RadioHooks>(
    transport: usize,
    state: &mut RadioSched<RK, DLY>,
    cfg: &BoardConfig,
    frame: Vec<u8>,
    tx_done: &TxDoneSender,
    hooks: &mut H,
) {
    let Ok(airtime_us) = state.preset.airtime_us(frame.len()) else {
        defmt::warn!("tx dropped: airtime not modelled for a {=usize} B frame", frame.len());
        note_tx_settled(transport);
        return;
    };
    if !state.budget.can_send(airtime_us, Instant::now().as_millis()) {
        diag!("tx deferred: duty-cycle budget filled during the wait");
        state.pending = Some(frame);
        state.pending_after_ms = 0;
        state.pending_scheduled = false;
        return;
    }
    match key_up(transport, state, cfg, &frame, airtime_us, true, tx_done).await {
        Ok(()) => {
            hooks.transmitted(&frame);
            note_tx_settled(transport);
        }
        Err(err) => {
            defmt::warn!("lora tx failed: {}", err);
            note_tx_settled(transport);
        }
    }
}

/// The effective LBT mode, degrading `Cad` to `Rssi` on non-CAD builds
fn effective_lbt_mode(cfg: &BoardConfig) -> LbtMode {
    if cfg.lbt_mode == LbtMode::Cad && !cfg!(feature = "hardware-cad") {
        LbtMode::Rssi
    } else {
        cfg.lbt_mode
    }
}

/// Log a calibration step and, on a board with a panel, surface it.
/// Shared by the idle probe and the pre-transmit consult so a step reads the same whichever sample resolved the window.
fn note_cad_tune<H: RadioHooks>(primary: bool, tune: Option<CadTune>, ambient: &AmbientCad) {
    let Some(tune) = tune else {
        return;
    };
    defmt::info!("cad ambient: detPeak offset now {}", ambient.offset());
    if primary && H::GAUGES {
        crate::telemetry::set_cad_tune(tune);
    }
}

/// One [`channel_active`] detection on the mesh channel, with the detPeak offset of the ambient calibration
async fn cad_probe<RK: RadioKind, DLY: DelayNs>(
    state: &mut RadioSched<RK, DLY>,
    det_peak_steps: u8,
    symbols: u8,
) -> Result<bool, RadioError> {
    channel_active(
        &mut state.lora,
        &state.modulation,
        state.preset,
        det_peak_steps,
        symbols,
    )
    .await
}

/// Wait for a request to the voice hook, which only the radio of record serves
#[cfg(feature = "voice-call")]
async fn voice_ready<H: RadioHooks>(hooks: &H, primary: bool) {
    if primary {
        hooks.voice_ready().await;
    } else {
        core::future::pending().await
    }
}

/// One channel activity detection of `symbols` symbols at the chip's per-SF and bandwidth base plus `det_peak_steps`.
/// The result IRQ is awaited only for the CAD bound of `preset`, the configuration that `modulation` was built from.
/// A detector that never raises it is put back in standby and does not report a result, since lora-phy forbids
/// dropping the read itself.
pub(crate) async fn channel_active<RK: RadioKind, DLY: DelayNs>(
    lora: &mut LoRa<RK, DLY>,
    modulation: &ModulationParams,
    preset: RadioConfig,
    det_peak_steps: u8,
    symbols: u8,
) -> Result<bool, RadioError> {
    lora.prepare_for_cad_with_offset(modulation, det_peak_steps, symbols)
        .await?;
    lora.start_cad(modulation).await?;
    let bound = Duration::from_millis(preset.cad_wait_ms(symbols));
    irq_or_abort(lora, Instant::now() + bound, RadioError::CadTimeout).await?;
    lora.finish_cad().await
}

/// Wait for the chip's IRQ until `deadline`.
/// Without it the chip returns to standby and the wait fails with `expired`.
/// Only this wait is cancelled at the deadline, because lora-phy's IRQ processing must run to completion.
async fn irq_or_abort<RK: RadioKind, DLY: DelayNs>(
    lora: &mut LoRa<RK, DLY>,
    deadline: Instant,
    expired: RadioError,
) -> Result<(), RadioError> {
    let irq = with_deadline(deadline, lora.wait_for_irq())
        .await
        .unwrap_or(Err(expired));
    if irq.is_err() {
        let _ = lora.abort().await;
    }
    irq
}

/// End condition of one receive window
enum RxOutcome {
    /// A packet of this length and signal was received into the buffer.
    /// `deferred` is true when a due frame waited out this reception under CANL pacing.
    Frame {
        len: u8,
        status: PacketStatus,
        deferred: bool,
    },
    /// The chip's receive window ran out.
    /// `preamble` is set when a preamble was detected within its grace period and the packet has not arrived.
    Elapsed { preamble: bool },
    /// A complete packet was received but failed its CRC or its header declared none, so it is dropped rather than
    /// delivered.
    CrcDropped { deferred: bool },
    /// The deferred frame came due, and the receiver was stood down for the consult
    Due,
    /// The chip or the bus failed
    Error(RadioError),
    /// Neither the chip nor a due frame ended the window inside the guard
    Stalled { preamble: bool },
}

/// One receive window: wait for the chip's IRQ inside the guard and a deferred frame's release time, and read what it
/// raised.
/// A preamble or header starts the keying-up grace.
/// Only the wait is ever cancelled, never a read, so the chip's state is never left mid-transaction.
/// A frame that comes due while a transmission is on the air waits out the busy jitter, and the window is open to take
/// the packet.
/// `sleepable` is the loop's wake guard, released during each IRQ wait so the MCU can light-sleep.
/// The chip receives without the MCU, and DIO1 is high until its IRQ is cleared, so it wakes the MCU or prevents the
/// sleep.
#[allow(clippy::too_many_arguments, reason = "the flat set of loop state one window touches")]
async fn rx_window<RK: RadioKind, DLY: DelayNs>(
    transport: usize,
    state: &mut RadioSched<RK, DLY>,
    rx_guard: Duration,
    buffer: &mut [u8],
    gate: &mut LbtGate,
    mode: LbtMode,
    rssi_threshold: i16,
    sleepable: Option<&crate::power::Awake>,
) -> RxOutcome {
    let started = Instant::now();
    let guard_ms = rx_guard.as_millis();
    let grace_ms = state.preset.symbol_us() * (u64::from(state.preset.preamble) + PREAMBLE_GRACE_SYMBOLS) / 1000;
    #[cfg(feature = "repeater")]
    let header_grace_ms =
        state.preset.symbol_us() * (u64::from(state.preset.preamble) + CANL_HEADER_GRACE_SYMBOLS) / 1_000;
    #[cfg(feature = "repeater")]
    let payload_grace_ms = (u64::from(state.preset.airtime_us(255).unwrap_or(2_500_000)) / 1_000)
        .min(CANL_PAYLOAD_GRACE_CAP_MS)
        .max(header_grace_ms);
    #[cfg(feature = "repeater")]
    let mut header_locked = false;
    #[cfg_attr(not(feature = "repeater"), allow(unused_mut))]
    let mut deferred_this_rx = false;
    loop {
        let now_ms = Instant::now().as_millis();
        let elapsed_ms = started.elapsed().as_millis();
        if elapsed_ms >= guard_ms {
            return RxOutcome::Stalled {
                preamble: state.receiving_until_ms > now_ms,
            };
        }
        // Only a frame waiting out its delay or a busy hold bounds the window
        let mut bound_ms = guard_ms - elapsed_ms;
        #[cfg(feature = "repeater")]
        if let Some(due_ms) = state.next_due_ms {
            bound_ms = bound_ms.min(due_ms.saturating_sub(now_ms).max(1));
        }
        #[cfg(not(feature = "repeater"))]
        if state.pending.is_some() && state.pending_after_ms > 0 {
            bound_ms = bound_ms.min(state.pending_after_ms.saturating_sub(now_ms).max(1));
        }
        let released = sleepable.map(crate::power::Awake::sleepable);
        let irq = with_timeout(Duration::from_millis(bound_ms), state.lora.wait_for_irq()).await;
        drop(released);
        match irq {
            Ok(Ok(())) => match state.lora.process_irq_event_clearing().await {
                Ok(Some(IrqState::Done)) => {
                    state.receiving_until_ms = 0;
                    return match state.lora.get_rx_result(&state.rx_packet, buffer).await {
                        Ok((len, status)) => RxOutcome::Frame {
                            len,
                            status,
                            deferred: deferred_this_rx,
                        },
                        // A header without a CRC leaves the payload unchecked
                        Err(RadioError::CrcMismatch) => RxOutcome::CrcDropped {
                            deferred: deferred_this_rx,
                        },
                        Err(err) => RxOutcome::Error(err),
                    };
                }
                Ok(Some(IrqState::PreambleReceived)) => {
                    let now_ms = Instant::now().as_millis();
                    #[cfg(feature = "repeater")]
                    {
                        if !state.qos_cfg.pacing_active() {
                            // Refresh the grace on every PreambleReceived when pacing is off
                            state.receiving_until_ms = now_ms.saturating_add(grace_ms);
                        } else if state.receiving_until_ms <= now_ms {
                            state.preamble_started_ms = now_ms;
                            if !cfg!(feature = "hardware-cad") {
                                // SX127x emits PreambleReceived only on HeaderValid
                                header_locked = true;
                                state.receiving_until_ms = now_ms.saturating_add(payload_grace_ms);
                            } else {
                                header_locked = false;
                                state.receiving_until_ms = now_ms.saturating_add(header_grace_ms);
                            }
                        } else if !header_locked {
                            // SX126x and LR11xx emit a second PreambleReceived on HeaderValid
                            header_locked = true;
                            state.receiving_until_ms = now_ms.saturating_add(payload_grace_ms);
                        }
                    }
                    #[cfg(not(feature = "repeater"))]
                    {
                        state.receiving_until_ms = now_ms + grace_ms;
                    }
                }
                Ok(None) => {}
                Err(RadioError::ReceiveTimeout) => {
                    let preamble = state.receiving_until_ms > Instant::now().as_millis();
                    state.receiving_until_ms = 0;
                    #[cfg(feature = "repeater")]
                    {
                        state.preamble_started_ms = 0;
                    }
                    return RxOutcome::Elapsed { preamble };
                }
                Err(RadioError::CrcMismatch) => {
                    // A corrupt frame is not a frame, so end the window and let the loop re-arm
                    state.receiving_until_ms = 0;
                    return RxOutcome::CrcDropped {
                        deferred: deferred_this_rx,
                    };
                }
                Err(err) => {
                    state.receiving_until_ms = 0;
                    return RxOutcome::Error(err);
                }
            },
            Ok(Err(err)) => return RxOutcome::Error(err),
            Err(_) => {
                // An elapsed guard is handled at the loop top
                let now_ms = Instant::now().as_millis();
                #[cfg(feature = "repeater")]
                let frame_due = state.next_due_ms.is_some_and(|due_ms| now_ms >= due_ms);
                #[cfg(not(feature = "repeater"))]
                let frame_due =
                    state.pending.is_some() && state.pending_after_ms > 0 && now_ms >= state.pending_after_ms;
                if !frame_due {
                    continue;
                }
                if state.receiving_until_ms > now_ms && mode != LbtMode::None {
                    #[cfg(feature = "repeater")]
                    if state.qos_cfg.pacing_active() {
                        if !deferred_this_rx {
                            gate.note_window(
                                WindowObs {
                                    rssi_dbm: None,
                                    preamble_without_packet: true,
                                },
                                mode,
                                rssi_threshold,
                            );
                            note_lbt_busy(transport, false, true, false);
                            state.pacing_loop.on_lbt_busy();
                            deferred_this_rx = true;
                            diag!("lbt: transmission detected during the delay, waiting for RX completion");
                        }
                        state.next_due_ms = Some(state.receiving_until_ms);
                        continue;
                    }
                    gate.note_window(
                        WindowObs {
                            rssi_dbm: None,
                            preamble_without_packet: true,
                        },
                        mode,
                        rssi_threshold,
                    );
                    note_lbt_busy(transport, false, true, false);
                    diag!("lbt: transmission detected during the delay, frame deferred");
                    #[cfg(feature = "repeater")]
                    {
                        state.next_due_ms = Some(now_ms.saturating_add(cad_retry_jitter_ms(&mut state.rng)));
                    }
                    #[cfg(not(feature = "repeater"))]
                    {
                        state.pending_after_ms = now_ms + cad_retry_jitter_ms(&mut state.rng);
                    }
                    continue;
                }
                // Clear stale preamble_busy from an earlier CANL deferral whose receiving_until_ms has now expired
                if deferred_this_rx {
                    gate.note_window(WindowObs::default(), mode, rssi_threshold);
                }
                // Stand the receiver down cleanly so the consult starts from standby
                if let Err(err) = state.lora.enter_standby().await {
                    defmt::warn!("lora standby before consult failed: {}", err);
                }
                if let Err(err) = state.lora.clear_irq_status().await {
                    defmt::warn!("lora irq clear before consult failed: {}", err);
                }
                return RxOutcome::Due;
            }
        }
    }
}

/// Transmit the prepared frame, whose time on air is `airtime_us`.
/// Without the chip's IRQ within [`TX_SLACK`] after that time, return the chip to standby and fail with
/// [`RadioError::TransmitTimeout`].
async fn transmit<RK: RadioKind, DLY: DelayNs>(lora: &mut LoRa<RK, DLY>, airtime_us: u32) -> Result<(), RadioError> {
    let _in_progress = TxInProgress::start();
    let deadline = Instant::now() + Duration::from_micros(u64::from(airtime_us)) + TX_SLACK;
    lora.start_tx().await?;
    loop {
        irq_or_abort(lora, deadline, RadioError::TransmitTimeout).await?;
        if lora.finish_tx().await? {
            return Ok(());
        }
    }
}

/// Transmit `frame` at once: the channel was judged clear for this instant
async fn key_up<RK: RadioKind, DLY: DelayNs>(
    transport: usize,
    state: &mut RadioSched<RK, DLY>,
    cfg: &BoardConfig,
    frame: &[u8],
    airtime_us: u32,
    is_local: bool,
    tx_done: &TxDoneSender,
) -> Result<(), RadioError> {
    let is_flood = RouteType::from_bits(frame.first().copied().unwrap_or(0)).is_flood();
    let prepared = state
        .lora
        .prepare_for_tx(
            &state.modulation,
            &mut state.tx_packet,
            state.tx_path.chip_dbm(cfg.tx_power_dbm),
            frame,
        )
        .await;
    let sent = match prepared {
        Ok(()) => transmit(&mut state.lora, airtime_us).await,
        Err(err) => Err(err),
    };
    state.tx_failures = if sent.is_ok() {
        0
    } else {
        state.tx_failures.saturating_add(1)
    };
    sent?;
    // Account airtime at completion, and report it so the engine anchors this frame's retransmit deadline here rather
    // than at build time.
    // A full channel drops it and the engine's fallback covers the missed arm.
    // Every keyed-up frame reports, and an advert, ACK or forward has a tag that matches no pending entry, so it only
    // records airtime.
    let done_ms = Instant::now().as_millis();
    state.budget.record(airtime_us, done_ms);
    #[cfg(feature = "repeater")]
    state.chutil_air.record(airtime_us, done_ms);
    let _ = tx_done.try_send(TxComplete {
        airtime_us,
        at: done_ms,
        tx_tag: mesh_core::tx_tag(frame),
        is_flood,
        is_local,
    });
    // Beside the packet counts, and for the same reason.
    // The completion above is dropped rather than waited on, so a total charged off it would run short of what this
    // radio actually spent.
    // Node wide rather than per transport, a bridge keying one frame on both bands spent both.
    crate::engine::note_tx_airtime(u64::from(airtime_us));
    note_tx(transport, is_flood);
    diag!("tx done");
    #[cfg(feature = "firmware-debug")]
    {
        state.stats.tx_ok += 1;
    }
    Ok(())
}

/// Publish the calibration's offset and window for the console and the panel
fn publish_cad_state(transport: usize, ambient: &AmbientCad) {
    let (hits, count) = ambient.window();
    note_cad_state(transport, ambient.offset(), hits, count, ambient.pinned());
}

#[cfg(feature = "firmware-debug")]
fn log_rx(frame: &[u8], rssi_dbm: i16, snr_db: f32) {
    match Frame::parse(frame) {
        Ok(pkt) => {
            let hash = pkt.packet_hash8();
            defmt::info!(
                "rx {} B, rssi {} snr {}, route {}, ptype {}, {} hops, hash {=[u8]:02x}",
                frame.len(),
                rssi_dbm,
                snr_db,
                defmt::Debug2Format(&pkt.route),
                pkt.payload_type,
                pkt.path.hops().len(),
                hash[..4],
            );
        }
        Err(err) => defmt::warn!("rx {} B unparseable: {}", frame.len(), defmt::Debug2Format(&err)),
    }
}

/// Settled frequency offset from a previous run and the carrier it was measured against.
/// Installed by the boot restore before this loop builds its calibration, and absent on a node that has never settled
/// anywhere.
static SETTLED_CAL: embassy_sync::blocking_mutex::Mutex<
    embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex,
    core::cell::Cell<Option<(u32, i32)>>,
> = embassy_sync::blocking_mutex::Mutex::new(core::cell::Cell::new(None));

/// Install what the boot restore read, once, before the radio loop starts
pub fn restore_freqcal(record: Option<crate::records::FreqCalRecord>) {
    SETTLED_CAL.lock(|cell| cell.set(record.map(|r| (r.base_hz, r.applied_hz))));
}

/// Settled carrier as `(base_hz, applied_hz)`, the offset in Hz applied on the carrier `base_hz`
#[must_use]
pub fn settled_freqcal() -> Option<(u32, i32)> {
    SETTLED_CAL.lock(core::cell::Cell::get)
}

/// A calibration for `base_hz`, starting from a stored offset where one was measured on this same carrier.
/// A node retuned since then starts from the centre, since an offset is valid only on the carrier it was measured on.
fn calibration(base_hz: u32, bw_hz: u32) -> FreqCal {
    match SETTLED_CAL.lock(core::cell::Cell::get) {
        Some((stored, applied)) if stored == base_hz => FreqCal::restored(base_hz, bw_hz, applied),
        _ => FreqCal::new(base_hz, bw_hz),
    }
}

/// Tune to the corrected carrier when [`calibration`] restored an offset on a board that corrects its carrier
async fn tune_to_restored<RK, DLY, FE>(state: &mut RadioSched<RK, DLY>, cal: &FreqCal, freq_error: &FE)
where
    RK: RadioKind,
    DLY: DelayNs,
    FE: FreqErrorSource,
{
    if freq_error.calibrates() && cal.applied_hz() != 0 {
        let preset = state.preset;
        retune(state, preset, cal.freq_hz()).await;
    }
}

/// File an offset the node has settled on, so the next boot starts on the carrier it was working rather than stepping
/// back to it from centre.
/// Only a move is written, and a correction is already rare: it takes a full sample ring, past the hysteresis, in
/// bounded steps.
fn note_settled(cal: &FreqCal) {
    let now = (cal.base_hz(), cal.applied_hz());
    if SETTLED_CAL.lock(core::cell::Cell::get) == Some(now) {
        return;
    }
    SETTLED_CAL.lock(|cell| cell.set(Some(now)));
    if crate::flash_store::store_mounted() {
        crate::flash_store::persist(crate::flash_store::StorageWrite::FreqCal(
            crate::records::FreqCalRecord {
                version: crate::records::RECORD_VERSION,
                applied_hz: now.1,
                base_hz: now.0,
            },
        ));
    }
}

#[cfg(test)]
mod tests;
