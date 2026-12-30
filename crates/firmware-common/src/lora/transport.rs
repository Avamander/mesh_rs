//! Per-radio loop state: one set of since-boot tallies and liveness gates for each transport, so two radio loops on one
//! node never interleave into a single set of numbers.
//! A leaf module with no embedded-runtime dependency, so the host can run it.

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, Instant, Timer};
use portable_atomic::{AtomicBool, AtomicU32, Ordering};

/// Count of radios that one node's engine feeds.
/// Two radios on different bands are transports of the same interface, sharing one identity, one contact table and one
/// dedup ring.
pub const TRANSPORTS: usize = 2;

/// The node's primary radio index.
/// Every accessor that does not specify a transport reads this one, so a single-radio board and a bridge's sub-GHz
/// side report the same way.
pub const PRIMARY: usize = 0;

/// One radio loop's since-boot tallies and liveness
struct TransportState {
    /// Since-boot packet tallies by route class
    tx_flood: AtomicU32,
    tx_direct: AtomicU32,
    rx_flood: AtomicU32,
    rx_direct: AtomicU32,
    /// Radio-level receive failures and stalled windows, apart from a CRC drop or empty-window wait
    rx_errors: AtomicU32,
    /// Frames the radio received whole but dropped because their CRC did not check or was absent
    rx_crc_errors: AtomicU32,
    /// Outbound frames queued for this radio that it has not yet transmitted or dropped
    tx_queued: AtomicU32,
    /// Whether the radio loop senses the channel before each transmit
    lbt_enabled: AtomicBool,
    /// Channel-busy tallies
    lbt_rssi_busy: AtomicU32,
    lbt_preamble_busy: AtomicU32,
    lbt_forced: AtomicU32,
    lbt_cad_busy: AtomicU32,
    /// Times a busy spell at the force cap brought the receiver up cold before forcing
    lbt_recoveries: AtomicU32,
    /// The ambient CAD calibration, packed `set(1) | pinned(1) | offset(8) | hits(8) | count(8)`
    cad_state: AtomicU32,
    /// The last reception's signal, packed `set(1) | rssi as i8 (8) | snr quarter-dB (8)` so one
    /// atomic stores both and "nothing received" is distinguishable.
    last_rx_signal: AtomicU32,
    /// Latest noise-floor estimate (dBm) packed with a set bit, separate from the UI's richer feed
    noise_floor: AtomicU32,
    /// Times the duty-cycle sniff wait hit its guard with the chip silent the whole wait
    sniff_guard_rearms: AtomicU32,
    /// Times three such rearms in a row cold-reinitialized the chip
    sniff_reinits: AtomicU32,
    /// Bitmask (`1 << class_idx`) of QoS relay classes currently backlogged in this transport's queue
    #[cfg(feature = "repeater")]
    qos_queued_mask: AtomicU32,
    /// Ambient channel utilization (`0..=1000` per-mille) over this transport's rolling 60 s window
    #[cfg(feature = "repeater")]
    chutil_permille: AtomicU32,
    /// Current closed-loop AIMD contention multiplier in per-mille (`600..=2500`)
    #[cfg(feature = "repeater")]
    pacing_alpha_pm: AtomicU32,
    /// Frames deferred since boot because the rolling duty-cycle budget was full
    #[cfg(feature = "repeater")]
    pacing_budget_deferred: AtomicU32,
    /// Flood frames dropped since boot because their airtime exceeded the flood budget cap
    #[cfg(feature = "repeater")]
    pacing_oversized_drops: AtomicU32,
    /// Whether this radio's task reached the live loop this boot
    serving: AtomicBool,
    /// Whether the live loop runs and the chip passed its check
    ready: AtomicBool,
    /// Raised once the loop has served the cold sleep request and stopped, with whether the chip is asleep
    asleep: Signal<CriticalSectionRawMutex, bool>,
    /// Outcome of the last confirmed retune
    retune: Signal<CriticalSectionRawMutex, bool>,
}

impl TransportState {
    const fn new() -> TransportState {
        TransportState {
            tx_flood: AtomicU32::new(0),
            tx_direct: AtomicU32::new(0),
            rx_flood: AtomicU32::new(0),
            rx_direct: AtomicU32::new(0),
            rx_errors: AtomicU32::new(0),
            rx_crc_errors: AtomicU32::new(0),
            tx_queued: AtomicU32::new(0),
            lbt_enabled: AtomicBool::new(false),
            lbt_rssi_busy: AtomicU32::new(0),
            lbt_preamble_busy: AtomicU32::new(0),
            lbt_forced: AtomicU32::new(0),
            lbt_cad_busy: AtomicU32::new(0),
            lbt_recoveries: AtomicU32::new(0),
            cad_state: AtomicU32::new(0),
            last_rx_signal: AtomicU32::new(0),
            noise_floor: AtomicU32::new(0),
            sniff_guard_rearms: AtomicU32::new(0),
            sniff_reinits: AtomicU32::new(0),
            #[cfg(feature = "repeater")]
            qos_queued_mask: AtomicU32::new(0),
            #[cfg(feature = "repeater")]
            chutil_permille: AtomicU32::new(0),
            #[cfg(feature = "repeater")]
            pacing_alpha_pm: AtomicU32::new(mesh_core::mesh_qos::PacingLoop::DEFAULT as u32),
            #[cfg(feature = "repeater")]
            pacing_budget_deferred: AtomicU32::new(0),
            #[cfg(feature = "repeater")]
            pacing_oversized_drops: AtomicU32::new(0),
            serving: AtomicBool::new(false),
            ready: AtomicBool::new(false),
            asleep: Signal::new(),
            retune: Signal::new(),
        }
    }
}

static RADIOS: [TransportState; TRANSPORTS] = [const { TransportState::new() }; TRANSPORTS];

/// One radio's loop state.
/// The index is the board's contract: transport 0 is the node's radio of record, a second radio is transport 1.
fn radio(transport: usize) -> &'static TransportState {
    &RADIOS[transport]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketCounts {
    pub tx_flood: u32,
    pub tx_direct: u32,
    pub rx_flood: u32,
    pub rx_direct: u32,
    pub rx_errors: u32,
    pub rx_crc_errors: u32,
}

/// Packets the node's radio of record transmitted and received since boot
#[must_use]
pub fn packet_counts() -> PacketCounts {
    packet_counts_on(PRIMARY)
}

/// Packets one transport transmitted and received since boot
#[must_use]
pub fn packet_counts_on(transport: usize) -> PacketCounts {
    let r = radio(transport);
    PacketCounts {
        tx_flood: r.tx_flood.load(Ordering::Relaxed),
        tx_direct: r.tx_direct.load(Ordering::Relaxed),
        rx_flood: r.rx_flood.load(Ordering::Relaxed),
        rx_direct: r.rx_direct.load(Ordering::Relaxed),
        rx_errors: r.rx_errors.load(Ordering::Relaxed),
        rx_crc_errors: r.rx_crc_errors.load(Ordering::Relaxed),
    }
}

/// One transport received a frame, tallied by how it was routed
pub(crate) fn note_rx(transport: usize, is_flood: bool) {
    let r = radio(transport);
    if is_flood {
        r.rx_flood.fetch_add(1, Ordering::Relaxed);
    } else {
        r.rx_direct.fetch_add(1, Ordering::Relaxed);
    }
}

/// One transport keyed a frame up, tallied by how it was routed
pub(crate) fn note_tx(transport: usize, is_flood: bool) {
    let r = radio(transport);
    if is_flood {
        r.tx_flood.fetch_add(1, Ordering::Relaxed);
    } else {
        r.tx_direct.fetch_add(1, Ordering::Relaxed);
    }
}

/// The radio rejected a reception, or its window stalled
pub(crate) fn note_rx_error(transport: usize) {
    radio(transport).rx_errors.fetch_add(1, Ordering::Relaxed);
}

/// One transport received a whole frame whose CRC did not check or was absent, so it was dropped
pub(crate) fn note_crc_drop(transport: usize) {
    radio(transport).rx_crc_errors.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn note_rx_signal(transport: usize, rssi_dbm: i16, snr_db: f32) {
    let rssi = rssi_dbm.clamp(i16::from(i8::MIN), i16::from(i8::MAX)) as i8;
    let snr_q = (snr_db * 4.0).clamp(f32::from(i8::MIN), f32::from(i8::MAX)) as i8;
    let packed = 1 << 16 | u32::from(rssi.cast_unsigned()) << 8 | u32::from(snr_q.cast_unsigned());
    radio(transport).last_rx_signal.store(packed, Ordering::Relaxed);
}

/// The node radio's last reception as `(rssi_dbm, snr_quarter_db)`, or `None` before any reception
#[must_use]
pub fn last_rx_signal() -> Option<(i8, i8)> {
    last_rx_signal_on(PRIMARY)
}

/// One transport's last reception as `(rssi_dbm, snr_quarter_db)`, or `None` before any reception
#[must_use]
pub fn last_rx_signal_on(transport: usize) -> Option<(i8, i8)> {
    let packed = radio(transport).last_rx_signal.load(Ordering::Relaxed);
    (packed != 0).then(|| (((packed >> 8) as u8).cast_signed(), (packed as u8).cast_signed()))
}

pub(crate) fn note_noise_floor(transport: usize, dbm: i16) {
    radio(transport)
        .noise_floor
        .store(1 << 16 | u32::from(dbm.cast_unsigned()), Ordering::Relaxed);
}

/// The node radio's latest noise-floor estimate, or `None` before it converged
#[must_use]
pub fn noise_floor_dbm() -> Option<i16> {
    noise_floor_dbm_on(PRIMARY)
}

/// One transport's latest noise-floor estimate, or `None` before it converged
#[must_use]
pub fn noise_floor_dbm_on(transport: usize) -> Option<i16> {
    let packed = radio(transport).noise_floor.load(Ordering::Relaxed);
    (packed != 0).then(|| (packed as u16).cast_signed())
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SniffGuardCounts {
    pub rearms: u32,
    pub reinits: u32,
}

/// Duty-cycle sniff guard tallies on the node's radio of record since boot
#[must_use]
pub fn sniff_guard_counts() -> SniffGuardCounts {
    sniff_guard_counts_on(PRIMARY)
}

/// Duty-cycle sniff guard tallies on one transport since boot
#[must_use]
pub fn sniff_guard_counts_on(transport: usize) -> SniffGuardCounts {
    let r = radio(transport);
    SniffGuardCounts {
        rearms: r.sniff_guard_rearms.load(Ordering::Relaxed),
        reinits: r.sniff_reinits.load(Ordering::Relaxed),
    }
}

/// The duty-cycle sniff wait hit its guard with the chip silent the whole wait
pub(crate) fn note_sniff_guard_rearm(transport: usize) {
    radio(transport).sniff_guard_rearms.fetch_add(1, Ordering::Relaxed);
}

/// Three consecutive silent guard rearms cold-reinitialized the chip
pub(crate) fn note_sniff_reinit(transport: usize) {
    radio(transport).sniff_reinits.fetch_add(1, Ordering::Relaxed);
}

/// The engine queued a frame for transmit.
/// A single-radio board books it directly against that radio, and a board with two re-books it per radio in the egress
/// tee.
pub(crate) fn note_tx_queued() {
    note_tx_queued_on(PRIMARY);
}

/// A frame entered one transport's transmit queue
pub(crate) fn note_tx_queued_on(transport: usize) {
    radio(transport).tx_queued.fetch_add(1, Ordering::Relaxed);
}

/// `ERR_EVENT_*` bits raised by the radio loops and the egress path and not yet collected by the engine loop
static ERR_EVENTS: AtomicU32 = AtomicU32::new(0);

/// Raise an `ERR_EVENT_*` bit for the engine loop to add to its link stats
pub(crate) fn note_err_event(flag: u16) {
    ERR_EVENTS.fetch_or(u32::from(flag), Ordering::Relaxed);
}

/// Return the `ERR_EVENT_*` bits raised since the last call and clear them
pub(crate) fn take_err_events() -> u16 {
    ERR_EVENTS.swap(0, Ordering::Relaxed) as u16
}

/// Raised whenever a queued frame leaves any transport, for the one waiter on an empty queue
static TX_SETTLED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// A queued frame left: transmitted, or dropped by a full band or a failed send
pub(crate) fn note_tx_settled(transport: usize) {
    let _ = radio(transport)
        .tx_queued
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1));
    TX_SETTLED.signal(());
}

/// Transmissions in progress on all transports
static TX_ACTIVE: AtomicU32 = AtomicU32::new(0);

/// Uptime in milliseconds, truncated to 32 bits, at the end of the latest transmission on any transport.
/// Zero before the first transmission, which [`wait_tx_quiet`] reads as a transmission that ended at boot.
static TX_ENDED_MS: AtomicU32 = AtomicU32::new(0);

/// Uptime in milliseconds, truncated to 32 bits
fn uptime_ms32() -> u32 {
    Instant::now().as_millis() as u32
}

/// Guard that counts one transmission as in progress until dropped, covering failed and cancelled transmissions
pub(crate) struct TxInProgress;

impl TxInProgress {
    pub(crate) fn start() -> TxInProgress {
        TX_ACTIVE.fetch_add(1, Ordering::Relaxed);
        TxInProgress
    }
}

impl Drop for TxInProgress {
    fn drop(&mut self) {
        TX_ENDED_MS.store(uptime_ms32(), Ordering::Relaxed);
        // Pairs with the `Acquire` load in `wait_tx_quiet`, which then reads the end time stored above
        TX_ACTIVE.fetch_sub(1, Ordering::Release);
    }
}

/// Wait until no transmission is in progress on any transport and `quiet` has passed since the latest one ended.
/// Return after `limit` at the latest, including when a transmission was more recent than `quiet`.
pub async fn wait_tx_quiet(quiet: Duration, limit: Duration) {
    let deadline = Instant::now() + limit;
    loop {
        let active = TX_ACTIVE.load(Ordering::Acquire) > 0;
        // `Acquire` orders the read of `now` after this load, since an end time later than `now` would wrap the
        // subtraction below.
        let ended_ms = TX_ENDED_MS.load(Ordering::Acquire);
        let now = Instant::now();
        let Some(left) = deadline.checked_duration_since(now).filter(|left| left.as_ticks() > 0) else {
            return;
        };
        let rest = if active {
            quiet
        } else {
            let since_ms = (now.as_millis() as u32).wrapping_sub(ended_ms);
            match quiet.checked_sub(Duration::from_millis(u64::from(since_ms))) {
                Some(rest) if rest.as_ticks() > 0 => rest,
                _ => return,
            }
        };
        Timer::after(rest.min(left)).await;
    }
}

/// Wait until every frame accepted for transmit on any transport has left, so a reply booked
/// before the call is on air. Frames booked meanwhile extend the wait.
pub async fn wait_tx_idle() {
    while (0..TRANSPORTS).any(|t| tx_queue_len_on(t) > 0) {
        TX_SETTLED.wait().await;
    }
}

/// Frames accepted for transmit on the node's radio and still waiting, the `STATS_CORE` queue depth
#[must_use]
pub fn tx_queue_len() -> u8 {
    tx_queue_len_on(PRIMARY)
}

/// Frames accepted for transmit on one transport and still waiting
#[must_use]
pub fn tx_queue_len_on(transport: usize) -> u8 {
    u8::try_from(radio(transport).tx_queued.load(Ordering::Relaxed)).unwrap_or(u8::MAX)
}

/// Listen-before-talk outcome counts since boot
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LbtCounts {
    /// Held due to high RSSI
    pub rssi_busy: u32,
    /// Held due to a preamble without a packet
    pub preamble_busy: u32,
    /// Transmits forced after the LBT busy timeout
    pub forced: u32,
    /// Held due to CAD probe activity
    pub cad_busy: u32,
    /// Receiver re-initialisations triggered on LBT busy timeout before forcing transmit
    pub recoveries: u32,
}

/// Listen-before-talk outcome counts on the node's radio of record since boot
#[must_use]
pub fn lbt_counts() -> LbtCounts {
    lbt_counts_on(PRIMARY)
}

/// Listen-before-talk outcome counts on one transport since boot
#[must_use]
pub fn lbt_counts_on(transport: usize) -> LbtCounts {
    let r = radio(transport);
    LbtCounts {
        rssi_busy: r.lbt_rssi_busy.load(Ordering::Relaxed),
        preamble_busy: r.lbt_preamble_busy.load(Ordering::Relaxed),
        forced: r.lbt_forced.load(Ordering::Relaxed),
        cad_busy: r.lbt_cad_busy.load(Ordering::Relaxed),
        recoveries: r.lbt_recoveries.load(Ordering::Relaxed),
    }
}

/// Listen-before-talk outcome counts on the node's radio of record since boot, `None` while it transmits without LBT
#[must_use]
pub fn enabled_lbt_counts() -> Option<LbtCounts> {
    enabled_lbt_counts_on(PRIMARY)
}

/// Listen-before-talk outcome counts on one transport since boot, `None` while it transmits without LBT
#[must_use]
pub fn enabled_lbt_counts_on(transport: usize) -> Option<LbtCounts> {
    radio(transport)
        .lbt_enabled
        .load(Ordering::Relaxed)
        .then(|| lbt_counts_on(transport))
}

/// The ambient CAD calibration as last published by a radio loop
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CadState {
    /// Steps added to the chip's base detPeak
    pub offset: u8,
    /// The offset is held by the operator rather than learned
    pub pinned: bool,
    /// Busy results in the window being filled
    pub hits: u8,
    /// Probes in the window being filled
    pub count: u8,
}

/// The ambient CAD calibration on the node's radio of record, `None` before its loop published one
#[must_use]
pub fn cad_state() -> Option<CadState> {
    cad_state_on(PRIMARY)
}

/// The ambient CAD calibration on one transport, `None` before its loop published one
#[must_use]
pub fn cad_state_on(transport: usize) -> Option<CadState> {
    let packed = radio(transport).cad_state.load(Ordering::Relaxed);
    (packed & (1 << 31) != 0).then_some(CadState {
        offset: (packed >> 16) as u8,
        pinned: packed & (1 << 30) != 0,
        hits: (packed >> 8) as u8,
        count: packed as u8,
    })
}

pub(crate) fn note_cad_state(transport: usize, offset: u8, hits: u8, count: u8, pinned: bool) {
    let packed = (1u32 << 31)
        | (u32::from(pinned) << 30)
        | (u32::from(offset) << 16)
        | (u32::from(hits) << 8)
        | u32::from(count);
    radio(transport).cad_state.store(packed, Ordering::Relaxed);
}

/// Write one transport's console report: since-boot traffic into `traffic` and the channel's health into `channel`.
/// Answers `false` for a second radio that never started this boot, so a single-radio board keeps a single-radio
/// transcript.
pub(crate) fn write_report(
    transport: usize,
    traffic: &mut impl core::fmt::Write,
    channel: &mut impl core::fmt::Write,
) -> bool {
    if transport != PRIMARY && !radio_ready_on(transport) {
        return false;
    }
    let counts = packet_counts_on(transport);
    write_prefix(traffic, transport);
    let _ = write!(
        traffic,
        "rx {} flood + {} direct, err {}, crc {}, tx {} flood + {} direct, queue {}",
        counts.rx_flood,
        counts.rx_direct,
        counts.rx_errors,
        counts.rx_crc_errors,
        counts.tx_flood,
        counts.tx_direct,
        u32::from(tx_queue_len_on(transport)),
    );
    let lbt = lbt_counts_on(transport);
    let sniff = sniff_guard_counts_on(transport);
    write_prefix(channel, transport);
    match noise_floor_dbm_on(transport) {
        Some(dbm) => {
            let _ = write!(channel, "noise {} dBm", i32::from(dbm));
        }
        None => {
            let _ = write!(channel, "noise --");
        }
    }
    match last_rx_signal_on(transport) {
        Some((rssi, snr_q)) => {
            let _ = write!(channel, ", last {} dBm ", i32::from(rssi));
            write_qdb(channel, snr_q);
            let _ = write!(channel, " dB");
        }
        None => {
            let _ = write!(channel, ", last --");
        }
    }
    let _ = write!(
        channel,
        ", lbt rssi {} preamble {} cad {} recovered {} forced {}",
        lbt.rssi_busy, lbt.preamble_busy, lbt.cad_busy, lbt.recoveries, lbt.forced,
    );
    if let Some(cad) = cad_state_on(transport) {
        let _ = write!(
            channel,
            ", cad offset {}{} window {}/{}",
            u32::from(cad.offset),
            if cad.pinned { " pinned" } else { "" },
            u32::from(cad.hits),
            u32::from(cad.count),
        );
    }
    let _ = write!(channel, ", sniff rearms {}, reinits {}", sniff.rearms, sniff.reinits,);
    true
}

/// The `radio: ` or `radio N: ` line prefix, with transport 0 keeping the bare name that
/// single-radio reports use.
fn write_prefix(line: &mut impl core::fmt::Write, transport: usize) {
    if transport == PRIMARY {
        let _ = write!(line, "radio: ");
    } else {
        let _ = write!(line, "radio {transport}: ");
    }
}

/// Append a quarter-dB reading as decimal dB
fn write_qdb(line: &mut impl core::fmt::Write, q: i8) {
    let sign = if q < 0 { "-" } else { "" };
    let q = i32::from(q).abs();
    let _ = write!(line, "{sign}{}.{:02}", q / 4, (q % 4) * 25);
}

/// Publish whether the radio loop senses the channel before each transmit
pub(crate) fn note_lbt_enabled(transport: usize, enabled: bool) {
    radio(transport).lbt_enabled.store(enabled, Ordering::Relaxed);
}

/// The gate held a frame back, for one or more of the three busy indications
pub(crate) fn note_lbt_busy(transport: usize, rssi: bool, preamble: bool, cad: bool) {
    let r = radio(transport);
    if rssi {
        r.lbt_rssi_busy.fetch_add(1, Ordering::Relaxed);
    }
    if preamble {
        r.lbt_preamble_busy.fetch_add(1, Ordering::Relaxed);
    }
    if cad {
        r.lbt_cad_busy.fetch_add(1, Ordering::Relaxed);
    }
}

/// Record a transmit forced after the LBT busy timeout
pub(crate) fn note_lbt_forced(transport: usize) {
    radio(transport).lbt_forced.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn note_lbt_recovery(transport: usize) {
    radio(transport).lbt_recoveries.fetch_add(1, Ordering::Relaxed);
}

/// One transport's task reached its live radio loop
pub(crate) fn mark_serving(transport: usize) {
    radio(transport).serving.store(true, Ordering::Relaxed);
}

/// One transport's chip passed its check in the live radio loop
pub(crate) fn mark_ready(transport: usize) {
    radio(transport).ready.store(true, Ordering::Relaxed);
}

/// Whether the board radio task reached the live radio loop this boot and the chip passed its check
#[must_use]
pub fn radio_ready() -> bool {
    radio_ready_on(PRIMARY)
}

/// Whether one transport's task reached its live radio loop this boot and the chip passed its check
#[must_use]
pub fn radio_ready_on(transport: usize) -> bool {
    radio(transport).ready.load(Ordering::Relaxed)
}

/// Whether the radio task reached the live loop and can put the chip to sleep, even after a failed chip check
#[must_use]
pub fn radio_serving() -> bool {
    radio(PRIMARY).serving.load(Ordering::Relaxed)
}

/// One transport stopped serving after a cold sleep request, with `asleep` false if the sleep command failed
pub(crate) fn signal_asleep(transport: usize, asleep: bool) {
    radio(transport).asleep.signal(asleep);
}

/// Wait until the radio loop has served the cold sleep request, and return whether the chip is asleep.
/// Never resolves on a board whose radio loop does not run.
pub fn wait_radio_asleep() -> impl Future<Output = bool> {
    wait_radio_asleep_on(PRIMARY)
}

/// Wait until one transport's loop has served the cold sleep request, and return whether its chip is asleep
pub fn wait_radio_asleep_on(transport: usize) -> impl Future<Output = bool> {
    radio(transport).asleep.wait()
}

/// Report whether one transport's chip took a confirmed retune
pub(crate) fn signal_retune(transport: usize, applied: bool) {
    radio(transport).retune.signal(applied);
}

/// Clears any stale retune outcome
pub fn reset_retune_result() {
    radio(PRIMARY).retune.reset();
}

/// Awaits whether the chip took the last confirmed retune
pub fn await_retune_result() -> impl Future<Output = bool> {
    radio(PRIMARY).retune.wait()
}

/// Publish the radio loop's backlogged QoS class bitmask and ambient channel utilization (`0..=1000` per-mille)
#[cfg(feature = "repeater")]
pub(crate) fn note_qos_state(transport: usize, queued_mask: u8, chutil_permille: u16) {
    let r = radio(transport);
    r.qos_queued_mask.store(u32::from(queued_mask), Ordering::Relaxed);
    r.chutil_permille
        .store(u32::from(chutil_permille.min(1000)), Ordering::Relaxed);
}

/// Bitmask (`1 << class_idx`) of QoS relay classes currently queued on the primary radio
#[cfg(feature = "repeater")]
#[must_use]
pub fn qos_queued_mask() -> u8 {
    radio(PRIMARY).qos_queued_mask.load(Ordering::Relaxed) as u8
}

/// Ambient channel utilization (`0..=1000` per-mille) reported by the primary radio loop
#[cfg(feature = "repeater")]
#[must_use]
pub fn chutil_permille() -> u16 {
    radio(PRIMARY).chutil_permille.load(Ordering::Relaxed).min(1000) as u16
}

/// Radio-loop adaptive pacing and duty-cycle deferral counters since boot
#[cfg(feature = "repeater")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacingCounts {
    /// Current closed-loop AIMD contention multiplier in per-mille (`600..=2500`)
    pub alpha_pm: u16,
    /// Frames deferred because the rolling duty-cycle budget was full
    pub budget_deferred: u32,
    /// Flood frames dropped because their airtime exceeded the flood budget cap
    pub oversized_drops: u32,
}

/// Publish the radio loop's current AIMD multiplier and cumulative budget deferral/oversized drop tallies
#[cfg(feature = "repeater")]
pub(crate) fn note_pacing_state(transport: usize, alpha_pm: u16, budget_deferred: u32, oversized_drops: u32) {
    let r = radio(transport);
    r.pacing_alpha_pm.store(u32::from(alpha_pm), Ordering::Relaxed);
    r.pacing_budget_deferred.store(budget_deferred, Ordering::Relaxed);
    r.pacing_oversized_drops.store(oversized_drops, Ordering::Relaxed);
}

/// Adaptive pacing multiplier and budget deferral counters on the primary radio since boot
#[cfg(feature = "repeater")]
#[must_use]
pub fn pacing_counts() -> PacingCounts {
    pacing_counts_on(PRIMARY)
}

/// Adaptive pacing multiplier and budget deferral counters on one transport since boot
#[cfg(feature = "repeater")]
#[must_use]
pub fn pacing_counts_on(transport: usize) -> PacingCounts {
    let r = radio(transport);
    PacingCounts {
        alpha_pm: r.pacing_alpha_pm.load(Ordering::Relaxed) as u16,
        budget_deferred: r.pacing_budget_deferred.load(Ordering::Relaxed),
        oversized_drops: r.pacing_oversized_drops.load(Ordering::Relaxed),
    }
}

/// Lock-free per-class count of stale-TTL expired or drop-head evicted relays awaiting engine accounting
#[cfg(feature = "repeater")]
static QOS_EXPIRED_COUNT: [AtomicU32; mesh_core::mesh_qos::CLASS_COUNT] =
    [const { AtomicU32::new(0) }; mesh_core::mesh_qos::CLASS_COUNT];

/// Lock-free per-class airtime (µs) of dropped, expired, or TX-failed admitted relays awaiting token refund
#[cfg(feature = "repeater")]
static QOS_REFUND_US: [AtomicU32; mesh_core::mesh_qos::CLASS_COUNT] =
    [const { AtomicU32::new(0) }; mesh_core::mesh_qos::CLASS_COUNT];

/// Record a stale-TTL expiry or drop-head eviction on the primary transport so the engine counts `exp` and refunds
#[cfg(feature = "repeater")]
pub(crate) fn note_qos_expired(transport: usize, class_idx: u8, airtime_us: u32) {
    if transport != PRIMARY {
        return;
    }
    let idx = usize::from(class_idx);
    if idx < mesh_core::mesh_qos::CLASS_COUNT {
        QOS_EXPIRED_COUNT[idx].fetch_add(1, Ordering::Relaxed);
        QOS_REFUND_US[idx].fetch_add(airtime_us, Ordering::Relaxed);
    }
}

/// Record a TX failure or queue-full drop on the primary transport so the engine refunds tokens without bumping `exp`
#[cfg(feature = "repeater")]
pub(crate) fn note_qos_refund(transport: usize, class_idx: u8, airtime_us: u32) {
    if transport != PRIMARY {
        return;
    }
    let idx = usize::from(class_idx);
    if idx < mesh_core::mesh_qos::CLASS_COUNT {
        QOS_REFUND_US[idx].fetch_add(airtime_us, Ordering::Relaxed);
    }
}

/// Atomically drain `(expired_count, refund_airtime_us)` per QoS class for the engine loop
#[cfg(feature = "repeater")]
pub(crate) fn take_qos_feedback() -> [(u32, u32); mesh_core::mesh_qos::CLASS_COUNT] {
    let mut out = [(0u32, 0u32); mesh_core::mesh_qos::CLASS_COUNT];
    for (i, slot) in out.iter_mut().enumerate() {
        let exp = QOS_EXPIRED_COUNT[i].swap(0, Ordering::Relaxed);
        let air = QOS_REFUND_US[i].swap(0, Ordering::Relaxed);
        *slot = (exp, air);
    }
    out
}
