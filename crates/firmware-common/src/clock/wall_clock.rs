//! Node wall clock derived from a Unix time base, monotonic uptime and the measured rate of the uptime timebase.
//! Reads use the build epoch until a source initializes the clock.

use core::cell::Cell;

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_time::Instant;
use mesh_core::proto::meshcore::TimeTier;
use mesh_core::proto::meshcore::reader::Reader;
use portable_atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};

/// Notifies checkpoint writers whenever the clock changes
static CLOCK_CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Clock-change signal for GNSS coarse-time aiding.
/// Separate from [`CLOCK_CHANGED`] because an `embassy` `Signal` holds only one waker.
static CLOCK_CHANGED_AID: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Notifies a board's external RTC writer whenever a [`ClockSource::is_synced`] source sets the clock, and on an
/// [`offer_ambient_to_rtc`] that allows the write.
/// A third signal for the same single-waker reason as [`CLOCK_CHANGED_AID`].
static CLOCK_SYNCED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Set by [`note_rtc_lost`] when the external RTC held no valid time at boot
static RTC_LOST: AtomicBool = AtomicBool::new(false);

/// Set when a [`ClockSource::is_synced`] source sets the clock in this boot
static SYNCED_SINCE_BOOT: AtomicBool = AtomicBool::new(false);

/// Disciplined clock and rate estimator, read and written inside one critical section
static STATE: Mutex<CriticalSectionRawMutex, Shared> = Mutex::new(Shared {
    clock: Cell::new(Disciplined::unset()),
    estimator: Cell::new(Estimator::new()),
});

/// Cells of [`STATE`], separate so a clock read copies the [`Disciplined`] only
struct Shared {
    clock: Cell<Disciplined>,
    estimator: Cell<Estimator>,
}

/// When this firmware was built, the lower bound for any clock reading on this node.
/// Zero until the engine records it.
static BUILD_EPOCH: AtomicU32 = AtomicU32::new(0);

/// Current [`ClockSource`] encoded as a `u8`
static CLOCK_SOURCE: AtomicU8 = AtomicU8::new(ClockSource::Unset as u8);

/// Set by `gps sync`, so the receiver's next time report is written whatever the drift
static GNSS_SYNC: AtomicBool = AtomicBool::new(false);

/// [`AmbientOrigin`] of the [`ClockSource::Ambient`] clock as a `u8`.
/// Zero when the clock is not `Ambient` or was claimed through [`claim`] without an origin.
static AMBIENT_ORIGIN: AtomicU8 = AtomicU8::new(0);

/// Latest [`Correction::Seed`] or [`Correction::Step`] written to the clock, `None` until the first write
static LAST_CORRECTION: Mutex<CriticalSectionRawMutex, Cell<Option<LastCorrection>>> = Mutex::new(Cell::new(None));

/// MCU counter behind [`uptime_secs`] as a `u8`, zero until the chip crate records it
static TIMEBASE: AtomicU8 = AtomicU8::new(0);

/// One write of the wall clock
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastCorrection {
    /// [`Correction::Seed`] or [`Correction::Step`]
    pub kind: Correction,
    /// New reading minus the previous seeded reading in seconds, `None` when the clock was unset before the write
    pub delta_secs: Option<i64>,
    /// [`uptime_secs`] at the write
    pub uptime_secs: u32,
}

/// MCU counter and oscillator behind monotonic uptime
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Timebase {
    /// nRF52 RTC on the 32.768 kHz crystal oscillator (LFXO)
    NrfRtcLfxo = 1,
    /// nRF52 RTC on the 32.768 kHz RC oscillator (LFRC)
    NrfRtcLfrc = 2,
    /// ESP32 SYSTIMER on the 40 MHz crystal (XTAL_CLK)
    EspSystimerXtal = 3,
}

/// Record the MCU counter behind uptime, once at boot by the chip crate
pub fn note_timebase(timebase: Timebase) {
    TIMEBASE.store(timebase as u8, Ordering::Relaxed);
}

/// MCU counter behind uptime, `None` on a chip crate that does not record it
#[must_use]
pub fn timebase() -> Option<Timebase> {
    match TIMEBASE.load(Ordering::Relaxed) {
        1 => Some(Timebase::NrfRtcLfxo),
        2 => Some(Timebase::NrfRtcLfrc),
        3 => Some(Timebase::EspSystimerXtal),
        _ => None,
    }
}

/// Latest clock write, `None` before the first seed
#[must_use]
pub fn last_correction() -> Option<LastCorrection> {
    LAST_CORRECTION.lock(Cell::get)
}

/// Origin of a [`ClockSource::Ambient`] time
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AmbientOrigin {
    /// External RTC calendar read at boot
    Rtc = 1,
    /// GNSS receiver time before a fix
    Receiver = 2,
    /// Clock tower reply over the mesh
    Tower = 3,
    /// Cellular system information broadcast
    Cell = 4,
    /// 802.11 Time Advertisement element in an access point beacon
    Wifi = 5,
    /// LoRaWAN Class B beacon
    Beacon = 6,
}

impl AmbientOrigin {
    fn from_u8(raw: u8) -> Option<AmbientOrigin> {
        match raw {
            1 => Some(AmbientOrigin::Rtc),
            2 => Some(AmbientOrigin::Receiver),
            3 => Some(AmbientOrigin::Tower),
            4 => Some(AmbientOrigin::Cell),
            5 => Some(AmbientOrigin::Wifi),
            6 => Some(AmbientOrigin::Beacon),
            _ => None,
        }
    }

    /// Origin name for logs and the console
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            AmbientOrigin::Rtc => "external RTC",
            AmbientOrigin::Receiver => "GNSS before fix",
            AmbientOrigin::Tower => "clock tower",
            AmbientOrigin::Cell => "cell broadcast",
            AmbientOrigin::Wifi => "Wi-Fi beacon",
            AmbientOrigin::Beacon => "LoRaWAN beacon",
        }
    }
}

/// Clock source in increasing priority order
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum ClockSource {
    /// No source, reads use the build epoch
    Unset = 0,
    /// Entered manually on the device
    Manual = 1,
    /// Restored from a retained-RAM checkpoint
    Restored = 2,
    /// Obtained without local verification, from one of the [`AmbientOrigin`] sources
    Ambient = 3,
    /// Set by a companion command or the Current Time Service
    App = 4,
    /// Synchronized over SNTP
    Network = 5,
    /// Received from a GNSS fix
    Gnss = 6,
}

impl ClockSource {
    /// Whether this source was obtained during the current boot
    #[must_use]
    pub fn is_fresh(self) -> bool {
        !matches!(self, ClockSource::Unset | ClockSource::Restored)
    }

    /// Whether this source is a user entry or a time reference.
    /// An external RTC is set from these sources, never from a restored checkpoint, and from an
    /// [`Ambient`](ClockSource::Ambient) source only through [`offer_ambient_to_rtc`].
    #[must_use]
    pub fn is_synced(self) -> bool {
        matches!(
            self,
            ClockSource::Manual | ClockSource::App | ClockSource::Network | ClockSource::Gnss
        )
    }

    /// Wire tier reported in a time reply for this source
    #[must_use]
    pub fn tier(self) -> TimeTier {
        match self {
            ClockSource::Unset => TimeTier::Unset,
            ClockSource::Manual => TimeTier::Manual,
            ClockSource::Restored => TimeTier::Restored,
            // The tier below every primary source, which a requester never takes a time from
            ClockSource::Ambient => TimeTier::Mesh,
            ClockSource::App => TimeTier::App,
            ClockSource::Network => TimeTier::Network,
            ClockSource::Gnss => TimeTier::Gnss,
        }
    }
}

/// Minimum drift corrected when the current source reports again
pub const STEP_THRESHOLD_SECS: u32 = 5;

/// Result of applying a clock-source update
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Correction {
    /// A higher-priority source initialized the clock
    Seed,
    /// The current source corrected drift beyond the threshold
    Step,
    /// No source change and no step, which includes a slew by the current source
    Hold,
}

/// Result of a phase observation
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhaseCorrection {
    /// A higher-priority source became the clock source.
    /// The clock stepped past [`STEP_THRESHOLD_SECS`], and below it slewed when the observation was more certain.
    Seed,
    /// The current source stepped the clock past [`STEP_THRESHOLD_SECS`]
    Step,
    /// The current source started a slew of at most [`STEP_THRESHOLD_SECS`]
    Slew,
    /// The observation was from a lower-priority source or was less certain than the clock
    Hold,
}

impl PhaseCorrection {
    /// [`Correction`] reported by the whole-second API
    #[must_use]
    pub fn correction(self) -> Correction {
        match self {
            PhaseCorrection::Seed => Correction::Seed,
            PhaseCorrection::Step => Correction::Step,
            PhaseCorrection::Slew | PhaseCorrection::Hold => Correction::Hold,
        }
    }
}

impl ClockSource {
    fn from_u8(raw: u8) -> Option<ClockSource> {
        match raw {
            0 => Some(ClockSource::Unset),
            1 => Some(ClockSource::Manual),
            2 => Some(ClockSource::Restored),
            3 => Some(ClockSource::Ambient),
            4 => Some(ClockSource::App),
            5 => Some(ClockSource::Network),
            6 => Some(ClockSource::Gnss),
            _ => None,
        }
    }

    /// Uncertainty in microseconds of a whole-second time from this source, `None` for a source without a reference
    fn whole_second_sigma_us(self) -> Option<u32> {
        match self {
            ClockSource::Unset | ClockSource::Manual | ClockSource::Restored => None,
            _ => Some(WHOLE_SECOND_SIGMA_US),
        }
    }
}

#[must_use]
pub fn clock_source() -> ClockSource {
    // Acquire pairs with the Release store in `announce`, so an `Ambient` source is read with its origin
    ClockSource::from_u8(CLOCK_SOURCE.load(Ordering::Acquire)).unwrap_or(ClockSource::Unset)
}

/// Seconds since boot, saturating rather than wrapping at the 136-year mark
pub fn uptime_secs() -> u32 {
    u32::try_from(Instant::now().as_secs()).unwrap_or(u32::MAX)
}

/// Apply `now_unix` according to `source` priority, replacing lower-priority sources or stepping
/// the active source past [`STEP_THRESHOLD_SECS`] (and at any drift on [`request_gnss_sync`]).
/// Below the threshold the clock slews toward `now_unix` only while its own uncertainty exceeds one second.
pub fn claim(now_unix: u32, source: ClockSource) -> Correction {
    claim_from(now_unix, source, 0)
}

/// [`claim`] that records `origin` as the [`AmbientOrigin`] byte when it writes the clock
fn claim_from(now_unix: u32, source: ClockSource, origin: u8) -> Correction {
    apply(Offer::whole_second(now_unix, source), source, origin, false).correction()
}

/// Feed the reference time `phase` from `source`.
/// Source priority is that of [`claim`], a difference past [`STEP_THRESHOLD_SECS`] steps the clock, and a smaller
/// difference slews it when `phase.sigma_us` is below the clock's current phase uncertainty.
pub fn observe_phase(phase: Phase, source: ClockSource) -> PhaseCorrection {
    apply(Offer::phase(phase), source, 0, false)
}

/// [`observe_phase`] for a [`ClockSource::Ambient`] time from `origin`
pub fn observe_ambient_phase(phase: Phase, origin: AmbientOrigin) -> PhaseCorrection {
    apply(Offer::phase(phase), ClockSource::Ambient, origin as u8, false)
}

/// Apply `offer` under the source-priority rules, or unconditionally when `set` is true
fn apply(offer: Offer, source: ClockSource, origin: u8, set: bool) -> PhaseCorrection {
    let forced = !set && source == ClockSource::Gnss && GNSS_SYNC.swap(false, Ordering::Relaxed);
    with_state(|state, uptime_us| {
        let held = clock_source();
        let (outcome, delta_secs) = state.offer(uptime_us, held, offer, source, origin, set, forced);
        let kind = outcome.correction();
        if kind != Correction::Hold {
            announce(source, origin, kind, delta_secs, secs(uptime_us));
        }
        outcome
    })
}

/// Run `f` on the clock state at the current uptime in microseconds, inside one critical section
fn with_state<R>(f: impl FnOnce(&mut State, u64) -> R) -> R {
    STATE.lock(|shared| {
        let mut state = State {
            clock: shared.clock.get(),
            estimator: shared.estimator.get(),
            free_run_ppb: free_run_sigma_ppb(),
        };
        let result = f(&mut state, uptime_us());
        shared.clock.set(state.clock);
        shared.estimator.set(state.estimator);
        result
    })
}

/// Claim a pre-fix GNSS receiver time as [`AmbientOrigin::Receiver`] so aiding skips it.
/// Rejects timestamps earlier than the firmware build epoch, which indicate a lost receiver clock.
pub fn claim_receiver_time(now_unix: u32) -> Correction {
    if build_epoch().is_some_and(|build| now_unix < build) {
        return Correction::Hold;
    }
    claim_ambient(now_unix, AmbientOrigin::Receiver)
}

/// Claim `now_unix` as [`ClockSource::Ambient`] from `origin`.
/// `origin` becomes the clock's origin only when the claim writes the clock.
pub fn claim_ambient(now_unix: u32, origin: AmbientOrigin) -> Correction {
    claim_from(now_unix, ClockSource::Ambient, origin as u8)
}

/// Claim `now_unix` through [`claim_ambient`].
/// Returns whether the claim set the clock or confirmed an `Ambient` clock within [`STEP_THRESHOLD_SECS`].
#[must_use]
pub fn claim_or_confirm_ambient(now_unix: u32, origin: AmbientOrigin) -> bool {
    claim_ambient(now_unix, origin) != Correction::Hold || clock_source() == ClockSource::Ambient
}

/// Origin of the clock while its source is [`ClockSource::Ambient`]
#[must_use]
pub fn ambient_origin() -> Option<AmbientOrigin> {
    match clock_source() {
        ClockSource::Ambient => AmbientOrigin::from_u8(AMBIENT_ORIGIN.load(Ordering::Relaxed)),
        _ => None,
    }
}

/// Have the receiver's next time report set the clock even inside [`STEP_THRESHOLD_SECS`]
pub fn request_gnss_sync() {
    GNSS_SYNC.store(true, Ordering::Relaxed);
}

/// Whether a [`request_gnss_sync`] still waits for the receiver's next time report
#[must_use]
pub fn gnss_sync_pending() -> bool {
    GNSS_SYNC.load(Ordering::Relaxed)
}

/// Set the wall clock without applying source-priority rules.
/// The write is recorded as a [`Correction::Step`] when `source` is the current source, else as a [`Correction::Seed`].
pub fn set_wall_clock_unix(now_unix: u32, source: ClockSource) {
    apply(Offer::whole_second(now_unix, source), source, 0, true);
}

/// Store the source, origin byte and [`LastCorrection`] of a clock write, then signal the waiters.
/// All three are stored before the change signals, so a woken waiter reads the new origin.
fn announce(source: ClockSource, origin: u8, kind: Correction, delta_secs: Option<i64>, uptime_secs: u32) {
    let correction = LastCorrection {
        kind,
        delta_secs,
        uptime_secs,
    };
    LAST_CORRECTION.lock(|cell| cell.set(Some(correction)));
    AMBIENT_ORIGIN.store(origin, Ordering::Relaxed);
    CLOCK_SOURCE.store(source as u8, Ordering::Release);
    CLOCK_CHANGED.signal(());
    CLOCK_CHANGED_AID.signal(());
    if source.is_synced() {
        SYNCED_SINCE_BOOT.store(true, Ordering::Relaxed);
        CLOCK_SYNCED.signal(());
    }
}

/// Wait until the wall clock changes
pub fn wait_clock_changed() -> impl Future<Output = ()> {
    CLOCK_CHANGED.wait()
}

/// Wait until the wall clock changes, for a GNSS receiver task re-seeding its coarse time.
/// A separate channel from [`wait_clock_changed`], which the checkpoint writer waits on.
pub fn wait_clock_changed_aid() -> impl Future<Output = ()> {
    CLOCK_CHANGED_AID.wait()
}

/// Drop a pending [`wait_clock_changed_aid`] wake, called before a receiver task seeds the current clock
pub fn clear_clock_changed_aid() {
    CLOCK_CHANGED_AID.reset();
}

/// Wait until a [`ClockSource::is_synced`] source sets the wall clock, for a board's external RTC writer
pub fn wait_clock_synced() -> impl Future<Output = ()> {
    CLOCK_SYNCED.wait()
}

/// Record that the external RTC held no valid time when the board read it at boot
pub fn note_rtc_lost() {
    RTC_LOST.store(true, Ordering::Relaxed);
}

/// Wake the external RTC writer for the [`ClockSource::Ambient`] clock when the part held no valid time at boot and
/// no [`ClockSource::is_synced`] source has set the clock since.
/// Returns whether the writer was woken.
pub fn offer_ambient_to_rtc() -> bool {
    let write = clock_source() == ClockSource::Ambient
        && RTC_LOST.load(Ordering::Relaxed)
        && !SYNCED_SINCE_BOOT.load(Ordering::Relaxed);
    if write {
        CLOCK_SYNCED.signal(());
    }
    write
}

/// Record when this firmware was built, as the settings are restored and as the engine starts
pub fn note_build_epoch(epoch: u32) {
    BUILD_EPOCH.store(epoch, Ordering::Relaxed);
}

/// When this firmware was built, or `None` before [`note_build_epoch`]
#[must_use]
pub fn build_epoch() -> Option<u32> {
    Some(BUILD_EPOCH.load(Ordering::Relaxed)).filter(|&epoch| epoch != 0)
}

/// The Unix time at uptime zero, the build epoch while no source has set the clock
pub(crate) fn wall_epoch_base(build_epoch: u32) -> u32 {
    match clock_source() {
        ClockSource::Unset => build_epoch,
        _ => {
            let (now_us, uptime_us) = read_us();
            secs(now_us).saturating_sub(secs(uptime_us))
        }
    }
}

/// Clock reading in Unix microseconds and the uptime in microseconds of the reading
fn read_us() -> (u64, u64) {
    STATE.lock(|shared| {
        let uptime_us = uptime_us();
        (shared.clock.get().now_us(uptime_us), uptime_us)
    })
}

/// The current Unix time from the active base, or from the build epoch while unset
#[must_use]
pub fn wall_clock_unix(build_epoch: u32) -> u32 {
    seeded_wall_clock_unix().unwrap_or_else(|| build_epoch.saturating_add(uptime_secs()))
}

/// The current Unix time, or `None` before a source initializes the clock
#[must_use]
pub fn seeded_wall_clock_unix() -> Option<u32> {
    match clock_source() {
        ClockSource::Unset => None,
        _ => Some(secs(read_us().0)),
    }
}

/// The current Unix time in milliseconds, or `None` before a source initializes the clock
#[must_use]
pub fn seeded_wall_clock_unix_ms() -> Option<u64> {
    match clock_source() {
        ClockSource::Unset => None,
        _ => Some(read_us().0 / 1_000),
    }
}

/// Return the current Unix time for GNSS coarse-time aiding, or `None` when unset or sourced from
/// GNSS ([`ClockSource::Gnss`] or [`AmbientOrigin::Receiver`]).
#[must_use]
pub fn aiding_clock_unix() -> Option<u32> {
    match clock_source() {
        ClockSource::Unset | ClockSource::Gnss => None,
        ClockSource::Ambient if ambient_origin() == Some(AmbientOrigin::Receiver) => None,
        _ => seeded_wall_clock_unix(),
    }
}

/// Largest timebase rate error accepted from an observation and applied to the clock, 1000 ppm
pub const MAX_RATE_PPB: i32 = 1_000_000;

/// Uptime microseconds per microsecond of slew, which limits a slew to 500 ppm
const SLEW_DIVISOR: u64 = 2_000;

/// Temperature change in °C from the learned temperature that invalidates a rate estimate
pub const RATE_TEMP_LIMIT_C: u16 = 5;

/// Age in seconds that invalidates a rate estimate
pub const RATE_MAX_AGE_SECS: u32 = 30 * 86_400;

/// Largest sigma ratio at which two rates are combined by inverse-variance weighting
const COMPARABLE_SIGMA_RATIO: u32 = 4;

/// Smallest rate sigma in ppb held by the estimate.
/// Combining shrinks the sigma with every observation, so the floor lets an observation of up to 100 ppb, four times
/// the floor, still combine with the estimate.
const RATE_SIGMA_FLOOR_PPB: u32 = 25;

/// Uncertainty in microseconds of a whole-second time
const WHOLE_SECOND_SIGMA_US: u32 = 1_000_000;

const US_PER_SEC: u64 = 1_000_000;

/// Parts per billion in one
const PPB: i64 = 1_000_000_000;

/// Reference time at an instant of the uptime timebase
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Phase {
    /// Uptime of the instant in microseconds
    pub uptime_us: u64,
    /// Reference time at the instant in Unix microseconds
    pub reference_unix_us: u64,
    /// Uncertainty of the reference time in microseconds
    pub sigma_us: u32,
}

/// Rate error of the uptime timebase against a reference
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    /// Uptime elapsed minus reference elapsed, in parts per billion of the reference elapsed
    pub rate_ppb: i32,
    pub sigma_ppb: u32,
    /// Span of the measurement in seconds
    pub span_s: u32,
}

impl Rate {
    /// Rate against the reference of `link`, where `self` is measured against the oscillator that `link` measures
    #[must_use]
    pub fn chain(self, link: Rate) -> Rate {
        Rate {
            rate_ppb: self.rate_ppb.saturating_add(link.rate_ppb),
            sigma_ppb: self.sigma_ppb.saturating_add(link.sigma_ppb),
            span_s: self.span_s.min(link.span_s),
        }
    }
}

/// Reference of a rate observation
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateReference {
    /// GNSS PPS edge pairs
    GnssPps,
    /// LoRaWAN Class B beacon times
    Beacon,
    /// Radio TCXO rate chained with the beacon carrier offset
    BeaconCarrier,
    /// LR2021 timestamp counter on the radio TCXO
    Lr2021Tcxo,
    /// Two phase observations from one clock source
    PhasePair(ClockSource),
}

impl RateReference {
    /// First byte of the [`RateReference::PhasePair`] range, which adds the [`ClockSource`] byte
    const PHASE_PAIR: u8 = 0x10;

    /// Stored byte of this reference
    #[must_use]
    pub fn byte(self) -> u8 {
        match self {
            RateReference::GnssPps => 1,
            RateReference::Beacon => 2,
            RateReference::BeaconCarrier => 3,
            RateReference::Lr2021Tcxo => 4,
            RateReference::PhasePair(source) => Self::PHASE_PAIR + source as u8,
        }
    }

    /// Reference of a stored byte, `None` for a byte no build writes
    #[must_use]
    pub fn from_byte(raw: u8) -> Option<RateReference> {
        match raw {
            1 => Some(RateReference::GnssPps),
            2 => Some(RateReference::Beacon),
            3 => Some(RateReference::BeaconCarrier),
            4 => Some(RateReference::Lr2021Tcxo),
            _ => raw
                .checked_sub(Self::PHASE_PAIR)
                .and_then(ClockSource::from_u8)
                .map(RateReference::PhasePair),
        }
    }
}

/// Reason a rate estimate is not applied to the clock, or [`RateValidity::Valid`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateValidity {
    Valid,
    /// The chip temperature is [`RATE_TEMP_LIMIT_C`] or more from the learned temperature
    Temperature,
    /// The estimate is [`RATE_MAX_AGE_SECS`] old or older
    Aged,
}

/// Rate estimate of the uptime timebase
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateEstimate {
    pub rate_ppb: i32,
    pub sigma_ppb: u32,
    pub reference: RateReference,
    /// Chip temperature in °C at the latest observation, `None` on a board without a reading
    pub temp_c: Option<i16>,
    /// Seconds since the latest observation, `None` for a restored estimate while the clock is unset
    pub age_secs: Option<u32>,
    pub validity: RateValidity,
}

/// Rate estimate as stored in the clock checkpoint and the flash store
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredRate {
    pub rate_ppb: i32,
    pub sigma_ppb: u32,
    pub reference: RateReference,
    pub temp_c: Option<i16>,
    /// Unix seconds of the latest observation
    pub learned_unix: u32,
}

/// Rate, slew and phase uncertainty applied to the clock
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Discipline {
    /// Applied rate error of the uptime timebase, zero without a valid estimate
    pub rate_ppb: i32,
    /// Phase correction in microseconds that the slew has not applied yet
    pub slew_us: i32,
    /// Phase uncertainty in microseconds, `None` after a write from a source without a reference
    pub sigma_us: Option<u32>,
}

/// Feed the rate `rate` of the uptime timebase measured against `reference`.
/// Returns whether the estimate took the observation.
pub fn observe_rate(rate: Rate, reference: RateReference) -> bool {
    with_ctx(|state, ctx| {
        let taken = state.estimator.feed_rate(rate, reference, ctx);
        state.apply_estimate(ctx);
        taken
    })
}

/// Record the chip temperature in °C, `None` when the reading failed.
/// A board that never calls this has no temperature invalidation of its rate estimate.
pub fn note_temperature(temp_c: Option<i16>) {
    with_ctx(|state, ctx| {
        state.estimator.temp_c = temp_c;
        state.apply_estimate(ctx);
    });
}

/// Apply or withdraw the rate estimate as its age and temperature validity change, called by the checkpoint writer
pub fn maintain_discipline() {
    with_ctx(|state, ctx| state.apply_estimate(ctx));
}

/// Rate estimate with its validity, `None` until a measurement exists
#[must_use]
pub fn rate_estimate() -> Option<RateEstimate> {
    with_ctx(|state, ctx| state.estimator.estimate(ctx))
}

/// Rate, slew and phase uncertainty of the clock at this instant
#[must_use]
pub fn discipline() -> Discipline {
    with_state(|state, uptime_us| state.clock.discipline(uptime_us))
}

/// Install a stored rate estimate at boot, unless a newer estimate is present
pub fn restore_rate(stored: StoredRate) {
    with_ctx(|state, ctx| {
        state.estimator.restore(stored);
        state.apply_estimate(ctx);
    });
}

/// Rate estimate to store, `None` without an estimate or while the clock is unset
#[must_use]
pub fn stored_rate() -> Option<StoredRate> {
    with_ctx(|state, ctx| state.estimator.stored(ctx))
}

/// [`stored_rate`] once after each change of the estimate
#[must_use]
pub fn take_unsaved_rate() -> Option<StoredRate> {
    with_ctx(|state, ctx| {
        let stored = state.estimator.stored(ctx).filter(|_| state.estimator.unsaved);
        if stored.is_some() {
            state.estimator.unsaved = false;
        }
        stored
    })
}

/// [`with_state`] with the [`Ctx`] of the current instant
fn with_ctx<R>(f: impl FnOnce(&mut State, &Ctx) -> R) -> R {
    with_state(|state, uptime_us| {
        let ctx = state.ctx(uptime_us, clock_source() != ClockSource::Unset);
        f(state, &ctx)
    })
}

/// Rate uncertainty in ppb of the uptime timebase without a valid rate estimate.
/// The LFXO value is 20 ppm at 25 °C plus 21 ppm of tuning-fork parabola at 0 °C, the LFRC value is the nRF52840
/// tolerance with calibration, and an unrecorded timebase takes the largest value.
#[must_use]
pub fn free_run_sigma_ppb() -> u32 {
    match timebase() {
        Some(Timebase::NrfRtcLfxo) => 40_000,
        Some(Timebase::EspSystimerXtal) => 10_000,
        Some(Timebase::NrfRtcLfrc) | None => 500_000,
    }
}

/// Microseconds since boot
fn uptime_us() -> u64 {
    Instant::now().as_micros()
}

/// Whole seconds of a microsecond count, saturating
fn secs(us: u64) -> u32 {
    u32::try_from(us / US_PER_SEC).unwrap_or(u32::MAX)
}

fn signed(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// `us * ppb / 1e9` rounded down, for `|ppb|` up to [`MAX_RATE_PPB`].
/// The whole and fractional parts of `us / 1e9` are multiplied separately.
/// The first product is below 2^64 / 1e9 * 1e6 = 1.9e16 and the second below 1e9 * 1e6 = 1e15, so no `us` overflows.
fn scale_ppb(us: u64, ppb: i64) -> i64 {
    let whole = signed(us / PPB.unsigned_abs());
    let rest = signed(us % PPB.unsigned_abs());
    whole * ppb + (rest * ppb).div_euclid(PPB)
}

/// Time offered to the clock
#[derive(Clone, Copy)]
struct Offer {
    /// Uptime of the reference instant in microseconds, `None` for the instant of the call
    uptime_us: Option<u64>,
    reference_unix_us: u64,
    /// `None` for a source without a reference
    sigma_us: Option<u32>,
    /// Compare with the clock in whole seconds against [`STEP_THRESHOLD_SECS`]
    whole_second: bool,
}

impl Offer {
    fn whole_second(now_unix: u32, source: ClockSource) -> Offer {
        Offer {
            uptime_us: None,
            reference_unix_us: u64::from(now_unix) * US_PER_SEC,
            sigma_us: source.whole_second_sigma_us(),
            whole_second: true,
        }
    }

    fn phase(phase: Phase) -> Offer {
        Offer {
            uptime_us: Some(phase.uptime_us),
            reference_unix_us: phase.reference_unix_us,
            sigma_us: Some(phase.sigma_us),
            whole_second: false,
        }
    }
}

/// Wall clock as a Unix time at an uptime anchor, advanced by uptime at the applied rate
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Disciplined {
    /// Unix microseconds at `anchor_us`
    base_us: u64,
    /// Uptime in microseconds of the latest correction or rate change
    anchor_us: u64,
    /// Applied rate error of the uptime timebase, zero without a valid estimate
    rate_ppb: i32,
    /// Uncertainty of `rate_ppb`, the growth rate of the phase uncertainty
    drift_ppb: u32,
    /// Phase correction in microseconds not yet applied at `anchor_us`
    slew_us: i32,
    /// Phase uncertainty in microseconds at `anchor_us`, `None` after a write from a source without a reference
    sigma_us: Option<u32>,
}

impl Disciplined {
    const fn unset() -> Disciplined {
        Disciplined {
            base_us: 0,
            anchor_us: 0,
            rate_ppb: 0,
            drift_ppb: 0,
            slew_us: 0,
            sigma_us: None,
        }
    }

    /// Reference microseconds elapsed over `local_us` of uptime at the applied rate, to first order in the rate
    fn reference_elapsed(&self, local_us: u64) -> u64 {
        local_us.saturating_add_signed(-scale_ppb(local_us, i64::from(self.rate_ppb)))
    }

    /// Part of `slew_us` applied `elapsed_us` after the anchor, one microsecond per [`SLEW_DIVISOR`] of uptime
    fn slewed(&self, elapsed_us: u64) -> i32 {
        let applied = (elapsed_us / SLEW_DIVISOR).min(u64::from(self.slew_us.unsigned_abs()));
        let applied = i32::try_from(applied).unwrap_or(i32::MAX);
        if self.slew_us < 0 { -applied } else { applied }
    }

    /// Unix microseconds at `uptime_us`.
    /// The reading rises by between 0.9985 and 1.0015 microseconds per microsecond of uptime, so every second is
    /// read once and in order.
    fn now_us(&self, uptime_us: u64) -> u64 {
        let elapsed_us = uptime_us.saturating_sub(self.anchor_us);
        self.base_us
            .saturating_add(self.reference_elapsed(elapsed_us))
            .saturating_add_signed(i64::from(self.slewed(elapsed_us)))
    }

    /// Phase uncertainty in microseconds at `uptime_us`
    fn sigma_at(&self, uptime_us: u64) -> Option<u32> {
        let elapsed_us = uptime_us.saturating_sub(self.anchor_us);
        let growth = scale_ppb(elapsed_us, i64::from(self.drift_ppb.min(MAX_RATE_PPB.unsigned_abs())));
        self.sigma_us
            .map(|sigma| sigma.saturating_add(u32::try_from(growth).unwrap_or(u32::MAX)))
    }

    /// Move the anchor to `uptime_us` at the current reading, with the unapplied slew and the grown uncertainty
    fn reanchor(&mut self, uptime_us: u64) {
        let elapsed_us = uptime_us.saturating_sub(self.anchor_us);
        let now_us = self.now_us(uptime_us);
        self.sigma_us = self.sigma_at(uptime_us);
        self.slew_us -= self.slewed(elapsed_us);
        self.base_us = now_us;
        self.anchor_us = self.anchor_us.max(uptime_us);
    }

    /// Apply `rate_ppb` from `uptime_us` on, with `drift_ppb` as its uncertainty
    fn set_rate(&mut self, uptime_us: u64, rate_ppb: i32, drift_ppb: u32) {
        if (rate_ppb, drift_ppb) != (self.rate_ppb, self.drift_ppb) {
            self.reanchor(uptime_us);
            self.rate_ppb = rate_ppb.max(-MAX_RATE_PPB).min(MAX_RATE_PPB);
            self.drift_ppb = drift_ppb;
        }
    }

    /// Set the reading at `uptime_us` to `unix_us` and drop any slew
    fn step(&mut self, uptime_us: u64, unix_us: u64, sigma_us: Option<u32>) {
        self.base_us = unix_us;
        self.anchor_us = uptime_us;
        self.slew_us = 0;
        self.sigma_us = sigma_us;
    }

    /// Slew by `offset_us` from `uptime_us` on, replacing any slew in progress
    fn slew(&mut self, uptime_us: u64, offset_us: i64, sigma_us: Option<u32>) {
        self.reanchor(uptime_us);
        self.slew_us = i32::try_from(offset_us).unwrap_or(if offset_us < 0 { i32::MIN + 1 } else { i32::MAX });
        self.sigma_us = sigma_us;
    }

    fn discipline(&self, uptime_us: u64) -> Discipline {
        let elapsed_us = uptime_us.saturating_sub(self.anchor_us);
        Discipline {
            rate_ppb: self.rate_ppb,
            slew_us: self.slew_us - self.slewed(elapsed_us),
            sigma_us: self.sigma_at(uptime_us),
        }
    }
}

/// Uptime, wall clock and free-running rate uncertainty at one instant
#[derive(Debug, Clone, Copy)]
struct Ctx {
    uptime_us: u64,
    /// Unix seconds, `None` while the clock is unset
    unix: Option<u32>,
    /// [`free_run_sigma_ppb`] of the timebase
    free_run_ppb: u32,
}

/// Instant of the latest observation in a rate estimate
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LearnedAt {
    /// Uptime seconds, for an estimate learned in this boot
    Uptime(u32),
    /// Unix seconds, for a restored estimate
    Unix(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Learned {
    rate_ppb: i32,
    sigma_ppb: u32,
    reference: RateReference,
    /// Chip temperature in °C at the latest observation
    temp_c: Option<i16>,
    at: LearnedAt,
}

impl Learned {
    /// Seconds since the latest observation, `None` for a restored estimate while the clock is unset
    fn age_secs(&self, ctx: &Ctx) -> Option<u32> {
        match self.at {
            LearnedAt::Uptime(at) => Some(secs(ctx.uptime_us).saturating_sub(at)),
            LearnedAt::Unix(at) => ctx.unix.map(|now| now.saturating_sub(at)),
        }
    }
}

/// First phase observation of a pair
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PairAnchor {
    source: ClockSource,
    /// [`AmbientOrigin`] byte of an [`ClockSource::Ambient`] observation, else zero
    origin: u8,
    phase: Phase,
}

/// Rate estimate of the uptime timebase with the state that forms rates from phase pairs
#[derive(Debug, Clone, Copy)]
struct Estimator {
    learned: Option<Learned>,
    pair: Option<PairAnchor>,
    /// Latest chip temperature in °C
    temp_c: Option<i16>,
    /// Whether `learned` changed since [`take_unsaved_rate`] returned it
    unsaved: bool,
}

impl Estimator {
    const fn new() -> Estimator {
        Estimator {
            learned: None,
            pair: None,
            temp_c: None,
            unsaved: false,
        }
    }

    /// Validity of `learned`, where temperature is compared only when both readings exist.
    /// The temperature check follows the current reading, so an estimate is valid again within the limit.
    fn validity(&self, learned: &Learned, ctx: &Ctx) -> RateValidity {
        if learned.age_secs(ctx).is_some_and(|age| age >= RATE_MAX_AGE_SECS) {
            RateValidity::Aged
        } else if learned
            .temp_c
            .zip(self.temp_c)
            .is_some_and(|(then, now)| then.abs_diff(now) >= RATE_TEMP_LIMIT_C)
        {
            RateValidity::Temperature
        } else {
            RateValidity::Valid
        }
    }

    fn valid(&self, ctx: &Ctx) -> Option<Learned> {
        self.learned
            .filter(|learned| self.validity(learned, ctx) == RateValidity::Valid)
    }

    /// Rate and rate uncertainty in ppb for the clock: the valid estimate, else zero and the free-running uncertainty
    fn applied(&self, ctx: &Ctx) -> (i32, u32) {
        self.valid(ctx)
            .map_or((0, ctx.free_run_ppb), |learned| (learned.rate_ppb, learned.sigma_ppb))
    }

    fn estimate(&self, ctx: &Ctx) -> Option<RateEstimate> {
        self.learned.map(|learned| RateEstimate {
            rate_ppb: learned.rate_ppb,
            sigma_ppb: learned.sigma_ppb,
            reference: learned.reference,
            temp_c: learned.temp_c,
            age_secs: learned.age_secs(ctx),
            validity: self.validity(&learned, ctx),
        })
    }

    /// Take `rate` into the estimate and return whether the estimate changed.
    /// A rate past [`MAX_RATE_PPB`] or with a sigma at or above the free-running uncertainty is rejected.
    /// Against a valid estimate, a sigma [`COMPARABLE_SIGMA_RATIO`] times lower replaces the estimate, a sigma that
    /// many times higher is rejected, and a sigma in between is combined by inverse-variance weighting.
    fn feed_rate(&mut self, rate: Rate, reference: RateReference, ctx: &Ctx) -> bool {
        let sigma_ppb = rate.sigma_ppb.max(RATE_SIGMA_FLOOR_PPB);
        if rate.rate_ppb.unsigned_abs() > MAX_RATE_PPB.unsigned_abs() || sigma_ppb >= ctx.free_run_ppb {
            return false;
        }
        let (rate_ppb, sigma_ppb, reference) = match self.valid(ctx) {
            Some(held) if sigma_ppb >= held.sigma_ppb.saturating_mul(COMPARABLE_SIGMA_RATIO) => return false,
            Some(held) if sigma_ppb.saturating_mul(COMPARABLE_SIGMA_RATIO) > held.sigma_ppb => {
                // Both sigmas are below 1e6 ppb, so the variances are below 1e12 and the weighted sum below 2e18
                let (held_var, new_var) = (
                    u64::from(held.sigma_ppb) * u64::from(held.sigma_ppb),
                    u64::from(sigma_ppb) * u64::from(sigma_ppb),
                );
                let var_sum = held_var + new_var;
                let weighted = i64::from(held.rate_ppb) * signed(new_var) + i64::from(rate.rate_ppb) * signed(held_var);
                let combined_sigma =
                    u64::from(held.sigma_ppb) * u64::from(sigma_ppb) / mesh_core::math::isqrt(var_sum).max(1);
                (
                    i32::try_from(weighted / signed(var_sum)).unwrap_or(rate.rate_ppb),
                    u32::try_from(combined_sigma)
                        .unwrap_or(sigma_ppb)
                        .max(RATE_SIGMA_FLOOR_PPB),
                    if sigma_ppb < held.sigma_ppb {
                        reference
                    } else {
                        held.reference
                    },
                )
            }
            _ => (rate.rate_ppb, sigma_ppb, reference),
        };
        self.learned = Some(Learned {
            rate_ppb,
            sigma_ppb,
            reference,
            temp_c: self.temp_c,
            at: LearnedAt::Uptime(secs(ctx.uptime_us)),
        });
        self.unsaved = true;
        true
    }

    /// Pair `phase` with the earlier observation from the same `source` and `origin`, and feed the rate of the pair.
    /// The rate is `(uptime elapsed - reference elapsed) / reference elapsed` with a sigma of the two phase sigmas
    /// over the reference elapsed, formed once that sigma is below the valid estimate uncertainty or the free-running
    /// uncertainty.
    fn feed_phase(&mut self, phase: Phase, source: ClockSource, origin: u8, ctx: &Ctx) -> bool {
        if !pairs(source, origin) {
            return false;
        }
        let fresh = Some(PairAnchor { source, origin, phase });
        let Some(anchor) = self.pair else {
            self.pair = fresh;
            return false;
        };
        let local_us = phase.uptime_us.saturating_sub(anchor.phase.uptime_us);
        if (anchor.source, anchor.origin) != (source, origin) {
            // A lower-priority source replaces the anchor only once the anchor is past the estimate age limit
            if source > anchor.source || local_us > u64::from(RATE_MAX_AGE_SECS) * US_PER_SEC {
                self.pair = fresh;
            }
            return false;
        }
        let Some(reference_us) = phase.reference_unix_us.checked_sub(anchor.phase.reference_unix_us) else {
            self.pair = fresh;
            return false;
        };
        if reference_us < US_PER_SEC {
            return false;
        }
        let sigma_us = u64::from(anchor.phase.sigma_us) + u64::from(phase.sigma_us);
        let sigma_ppb = u32::try_from(sigma_us.saturating_mul(PPB.unsigned_abs()) / reference_us).unwrap_or(u32::MAX);
        let bound = self.valid(ctx).map_or(ctx.free_run_ppb, |held| held.sigma_ppb);
        if sigma_ppb >= bound {
            return false;
        }
        self.pair = fresh;
        // The reference elapsed is in milliseconds, so the product is below 2^63 for any difference within 1000 ppm
        let difference_us = signed(local_us) - signed(reference_us);
        let rate_ppb = difference_us.saturating_mul(1_000_000) / signed(reference_us / 1_000);
        let Ok(rate_ppb) = i32::try_from(rate_ppb) else {
            return false;
        };
        let rate = Rate {
            rate_ppb,
            sigma_ppb,
            span_s: secs(reference_us),
        };
        self.feed_rate(rate, RateReference::PhasePair(source), ctx)
    }

    /// Estimate with its observation time in Unix seconds, `None` while that time is unknown
    fn stored(&self, ctx: &Ctx) -> Option<StoredRate> {
        let learned = self.learned?;
        let learned_unix = match learned.at {
            LearnedAt::Uptime(_) => ctx.unix?.saturating_sub(learned.age_secs(ctx)?),
            LearnedAt::Unix(at) => at,
        };
        Some(StoredRate {
            rate_ppb: learned.rate_ppb,
            sigma_ppb: learned.sigma_ppb,
            reference: learned.reference,
            temp_c: learned.temp_c,
            learned_unix,
        })
    }

    /// Install `stored` unless the estimate was learned in this boot or restored from a newer record
    fn restore(&mut self, stored: StoredRate) {
        let newer = match self.learned {
            None => true,
            Some(Learned {
                at: LearnedAt::Unix(at),
                ..
            }) => stored.learned_unix > at,
            Some(_) => false,
        };
        if newer {
            self.learned = Some(Learned {
                rate_ppb: stored.rate_ppb,
                sigma_ppb: stored.sigma_ppb,
                reference: stored.reference,
                temp_c: stored.temp_c,
                at: LearnedAt::Unix(stored.learned_unix),
            });
            self.unsaved = true;
        }
    }
}

/// Whether two times from `source` and `origin` measure the timebase rate.
/// A manual or restored time, an external RTC, a receiver before its fix and a clock tower reply are not paired,
/// since none of them states an uncertainty against UTC.
fn pairs(source: ClockSource, origin: u8) -> bool {
    match source {
        ClockSource::App | ClockSource::Network | ClockSource::Gnss => true,
        // Beacon pairs are formed by the beacon source and fed as `RateReference::Beacon`
        ClockSource::Ambient => !matches!(
            AmbientOrigin::from_u8(origin),
            None | Some(AmbientOrigin::Rtc | AmbientOrigin::Receiver | AmbientOrigin::Tower | AmbientOrigin::Beacon)
        ),
        ClockSource::Unset | ClockSource::Manual | ClockSource::Restored => false,
    }
}

/// Clock and estimator copied out of [`STATE`] for one operation
struct State {
    clock: Disciplined,
    estimator: Estimator,
    /// [`free_run_sigma_ppb`] of the timebase
    free_run_ppb: u32,
}

impl State {
    fn ctx(&self, uptime_us: u64, seeded: bool) -> Ctx {
        Ctx {
            uptime_us,
            unix: seeded.then(|| secs(self.clock.now_us(uptime_us))),
            free_run_ppb: self.free_run_ppb,
        }
    }

    /// Apply the valid estimate to the clock, or a zero rate without one
    fn apply_estimate(&mut self, ctx: &Ctx) {
        let (rate_ppb, drift_ppb) = self.estimator.applied(ctx);
        self.clock.set_rate(ctx.uptime_us, rate_ppb, drift_ppb);
    }

    /// Decide and apply `offer` from `source` against the `held` source at `uptime_us`.
    /// Returns the outcome and, for a seed or step of a set clock, the new reading minus the previous in seconds.
    ///
    /// A higher-priority source always becomes the clock source, and `forced` or a difference past the threshold
    /// steps the clock.
    /// Below the threshold the clock slews to the offer only when the offer's sigma is below the clock's phase
    /// uncertainty, so a whole-second time does not move a clock that a sub-second reference set.
    #[allow(clippy::too_many_arguments, reason = "the decision reads every input of a claim")]
    fn offer(
        &mut self,
        uptime_us: u64,
        held: ClockSource,
        offer: Offer,
        source: ClockSource,
        origin: u8,
        set: bool,
        forced: bool,
    ) -> (PhaseCorrection, Option<i64>) {
        let at_us = offer.uptime_us.unwrap_or(uptime_us);
        let Some(latency_us) = uptime_us.checked_sub(at_us) else {
            return (PhaseCorrection::Hold, None);
        };
        let seeded = held != ClockSource::Unset;
        let reference_us = offer
            .reference_unix_us
            .saturating_add(self.clock.reference_elapsed(latency_us));
        let before_us = self.clock.now_us(uptime_us);
        let offset_us = signed(reference_us) - signed(before_us);
        let past = !seeded
            || if offer.whole_second {
                secs(before_us).abs_diff(secs(reference_us)) > STEP_THRESHOLD_SECS
            } else {
                offset_us.unsigned_abs() > u64::from(STEP_THRESHOLD_SECS) * US_PER_SEC
            };
        let better = offer.sigma_us.is_some_and(|sigma| {
            self.clock
                .sigma_at(uptime_us)
                .is_none_or(|clock_sigma| sigma < clock_sigma)
        });
        let outcome = if set {
            if source == held {
                PhaseCorrection::Step
            } else {
                PhaseCorrection::Seed
            }
        } else if source > held {
            PhaseCorrection::Seed
        } else if forced || (source == held && past) {
            PhaseCorrection::Step
        } else if source == held && better {
            PhaseCorrection::Slew
        } else {
            PhaseCorrection::Hold
        };
        let delta_secs = match outcome {
            PhaseCorrection::Hold => None,
            PhaseCorrection::Slew => {
                self.clock.slew(uptime_us, offset_us, offer.sigma_us);
                None
            }
            PhaseCorrection::Seed if !set && !forced && !past => {
                if better {
                    self.clock.slew(uptime_us, offset_us, offer.sigma_us);
                }
                Some(if better { offset_us / signed(US_PER_SEC) } else { 0 })
            }
            PhaseCorrection::Seed | PhaseCorrection::Step => {
                self.clock.step(uptime_us, reference_us, offer.sigma_us);
                seeded.then(|| i64::from(secs(reference_us)) - i64::from(secs(before_us)))
            }
        };
        let ctx = self.ctx(uptime_us, seeded || outcome.correction() != Correction::Hold);
        // Only a source that may set the clock measures its rate
        if (set || source >= held)
            && let Some(sigma_us) = offer.sigma_us
        {
            let phase = Phase {
                uptime_us: at_us,
                reference_unix_us: offer.reference_unix_us,
                sigma_us,
            };
            self.estimator.feed_phase(phase, source, origin, &ctx);
        }
        self.apply_estimate(&ctx);
        (outcome, delta_secs)
    }
}

/// Serializes tests that share the process-global clock state
#[cfg(any(test, feature = "test-support"))]
static TEST_LOCKED: portable_atomic::AtomicBool = portable_atomic::AtomicBool::new(false);

#[cfg(any(test, feature = "test-support"))]
pub struct TestGuard;

#[cfg(any(test, feature = "test-support"))]
impl Drop for TestGuard {
    fn drop(&mut self) {
        TEST_LOCKED.store(false, Ordering::Release);
    }
}

/// Acquire the shared no-std test lock
#[cfg(any(test, feature = "test-support"))]
pub fn test_guard() -> TestGuard {
    while TEST_LOCKED
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    TestGuard
}

#[cfg(any(test, feature = "test-support"))]
pub fn reset_for_test() {
    STATE.lock(|shared| {
        shared.clock.set(Disciplined::unset());
        shared.estimator.set(Estimator::new());
    });
    CLOCK_SOURCE.store(ClockSource::Unset as u8, Ordering::Relaxed);
    GNSS_SYNC.store(false, Ordering::Relaxed);
    AMBIENT_ORIGIN.store(0, Ordering::Relaxed);
    LAST_CORRECTION.lock(|cell| cell.set(None));
    RTC_LOST.store(false, Ordering::Relaxed);
    SYNCED_SINCE_BOOT.store(false, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reset() {
        reset_for_test();
    }

    /// 2026-01-02T03:04:05Z, away from epoch boundaries
    const NOW: u32 = 1_767_323_045;
    /// A value well beyond the correction threshold
    const ELSEWHERE: u32 = NOW + 3_600;
    const BUILD: u32 = 1_500_000_000;

    /// Whether the clock is within scheduling tolerance of `epoch`
    fn reads(epoch: u32) -> bool {
        seeded_wall_clock_unix().is_some_and(|now| (epoch..=epoch + 2).contains(&now))
    }

    /// Set initial clock state without source-priority checks
    fn holding(source: ClockSource, epoch: u32) {
        reset();
        if source != ClockSource::Unset {
            set_wall_clock_unix(epoch, source);
        }
    }

    /// An uninitialized clock reports no seeded time and uses the build epoch fallback
    #[test]
    fn unset_clock_fallback() {
        let _guard = test_guard();
        reset();
        assert_eq!(clock_source(), ClockSource::Unset);
        assert_eq!(seeded_wall_clock_unix(), None);
        // The fallback counts real uptime, which earlier tests in this binary have already advanced
        let before = uptime_secs();
        let fallback = wall_clock_unix(BUILD);
        let after = uptime_secs();
        assert!(
            (BUILD + before..=BUILD + after).contains(&fallback),
            "an unclaimed clock counts uptime from the build epoch, got {fallback}"
        );
    }

    /// Higher-priority sources replace lower ones, and an equal source corrects drift past the step
    #[test]
    fn claim_corrections() {
        let _guard = test_guard();
        let step = STEP_THRESHOLD_SECS;
        // Initial state, offered update, expected result, and final state
        let table = [
            (
                (ClockSource::Unset, 0),
                (ClockSource::Manual, NOW),
                Correction::Seed,
                (ClockSource::Manual, NOW),
            ),
            (
                (ClockSource::Manual, NOW),
                (ClockSource::Restored, ELSEWHERE),
                Correction::Seed,
                (ClockSource::Restored, ELSEWHERE),
            ),
            (
                (ClockSource::Restored, NOW),
                (ClockSource::App, ELSEWHERE),
                Correction::Seed,
                (ClockSource::App, ELSEWHERE),
            ),
            (
                (ClockSource::App, NOW),
                (ClockSource::Network, ELSEWHERE),
                Correction::Seed,
                (ClockSource::Network, ELSEWHERE),
            ),
            (
                (ClockSource::Network, NOW),
                (ClockSource::Gnss, ELSEWHERE),
                Correction::Seed,
                (ClockSource::Gnss, ELSEWHERE),
            ),
            // Lower-priority claims do not replace the active source
            (
                (ClockSource::Gnss, NOW),
                (ClockSource::Network, ELSEWHERE),
                Correction::Hold,
                (ClockSource::Gnss, NOW),
            ),
            (
                (ClockSource::Restored, NOW),
                (ClockSource::Manual, ELSEWHERE),
                Correction::Hold,
                (ClockSource::Restored, NOW),
            ),
            // The active source corrects drift in either direction
            (
                (ClockSource::Network, NOW),
                (ClockSource::Network, NOW + step + 1),
                Correction::Step,
                (ClockSource::Network, NOW + step + 1),
            ),
            (
                (ClockSource::Network, NOW),
                (ClockSource::Network, NOW - step - 1),
                Correction::Step,
                (ClockSource::Network, NOW - step - 1),
            ),
            // Drift at or below the threshold is ignored
            (
                (ClockSource::Network, NOW),
                (ClockSource::Network, NOW + step),
                Correction::Hold,
                (ClockSource::Network, NOW),
            ),
            (
                (ClockSource::Gnss, NOW),
                (ClockSource::Gnss, NOW),
                Correction::Hold,
                (ClockSource::Gnss, NOW),
            ),
        ];

        for (i, ((held, at), (writer, offered), want, (after, epoch))) in table.into_iter().enumerate() {
            holding(held, at);
            // Ignore the setup write when checking notifications
            CLOCK_CHANGED.reset();
            let decision = claim(offered, writer);
            assert_eq!(decision, want, "row {i}: {writer:?} offering {offered} to {held:?}");
            assert_eq!(clock_source(), after, "row {i}: clock source");
            assert!(
                reads(epoch),
                "row {i}: clock reads {:?}, expected {epoch}",
                seeded_wall_clock_unix()
            );
            // Notify checkpoint writers only when the clock changes
            assert_eq!(
                CLOCK_CHANGED.signaled(),
                decision != Correction::Hold,
                "row {i}: the change signal fires iff the clock moved"
            );
        }
    }

    /// Unconditional writes bypass source priority for explicit user corrections
    #[test]
    fn manual_overrides_gnss() {
        let _guard = test_guard();
        holding(ClockSource::Gnss, NOW);
        set_wall_clock_unix(ELSEWHERE, ClockSource::Manual);
        assert_eq!(clock_source(), ClockSource::Manual);
        assert!(reads(ELSEWHERE));
    }

    /// An ambient time wakes the external RTC writer only when the part lost its time at boot and no synced source
    /// has set the clock since.
    #[test]
    fn ambient_rtc_write() {
        let _guard = test_guard();
        // RTC time lost at boot, sources that set the clock in order, and whether the writer wakes
        let table: [(bool, &[ClockSource], bool); 10] = [
            (true, &[ClockSource::Ambient], true),
            (true, &[ClockSource::Restored, ClockSource::Ambient], true),
            (true, &[ClockSource::Ambient, ClockSource::Ambient], true),
            (true, &[ClockSource::Manual, ClockSource::Ambient], false),
            (true, &[ClockSource::App, ClockSource::Ambient], false),
            (true, &[ClockSource::Network, ClockSource::Ambient], false),
            (true, &[ClockSource::Gnss, ClockSource::Ambient], false),
            (true, &[ClockSource::Ambient, ClockSource::Gnss], false),
            (true, &[], false),
            (false, &[ClockSource::Ambient], false),
        ];
        for (lost, sources, wakes) in table {
            reset();
            if lost {
                note_rtc_lost();
            }
            for (i, &source) in sources.iter().enumerate() {
                set_wall_clock_unix(NOW + 60 * i as u32, source);
            }
            CLOCK_SYNCED.reset();
            assert_eq!(offer_ambient_to_rtc(), wakes, "lost {lost}, sources {sources:?}");
            assert_eq!(CLOCK_SYNCED.signaled(), wakes, "lost {lost}, sources {sources:?}");
        }
    }

    const NOW_US: u64 = NOW as u64 * US_PER_SEC;
    /// Free-running rate uncertainty of the nRF LFXO
    const FREE_RUN: u32 = 40_000;

    fn ctx(uptime_secs: u32) -> Ctx {
        Ctx {
            uptime_us: u64::from(uptime_secs) * US_PER_SEC,
            unix: Some(NOW + uptime_secs),
            free_run_ppb: FREE_RUN,
        }
    }

    /// A one-second slew in either direction reads every second once and in order
    #[test]
    fn slew_reads_every_second_once() {
        for offset_us in [1_000_000i64, -1_000_000] {
            let mut clock = Disciplined::unset();
            clock.step(0, NOW_US, Some(WHOLE_SECOND_SIGMA_US));
            clock.slew(0, offset_us, Some(10));
            let mut last = secs(clock.now_us(0));
            // 100 ms samples past the 2000 s that one second takes at 500 ppm
            for tick in 1..=21_000u64 {
                let now = secs(clock.now_us(tick * 100_000));
                assert!(
                    now == last || now == last + 1,
                    "slew of {offset_us}: {last} then {now} at tick {tick}"
                );
                last = now;
            }
            let end_us = 2_100 * US_PER_SEC;
            assert_eq!(
                signed(clock.now_us(end_us)) - signed(NOW_US + end_us),
                offset_us,
                "the whole offset is applied"
            );
            assert_eq!(clock.discipline(end_us).slew_us, 0);
        }
    }

    /// A rate change keeps the reading and the unapplied slew, and ten years of uptime at one rate do not overflow
    #[test]
    fn rate_change_keeps_reading() {
        let mut clock = Disciplined::unset();
        clock.step(0, NOW_US, Some(10));
        clock.slew(0, 400_000, Some(10));

        // 500 s apply 250 ms of the slew
        let first_us = 500 * US_PER_SEC;
        let at_first = NOW_US + first_us + 250_000;
        assert_eq!(clock.now_us(first_us), at_first);
        clock.set_rate(first_us, 20_000, 100);
        assert_eq!(clock.now_us(first_us), at_first, "reading across the first rate change");

        // 1000 s at +20 ppm read 20 ms less, and the remaining 150 ms of the slew are applied
        let second_us = first_us + 1_000 * US_PER_SEC;
        let at_second = at_first + 1_000 * US_PER_SEC - 20_000 + 150_000;
        assert_eq!(clock.now_us(second_us), at_second);
        clock.set_rate(second_us, -50_000, 100);
        assert_eq!(
            clock.now_us(second_us),
            at_second,
            "reading across the second rate change"
        );

        let span_us = 10 * 365 * 86_400 * US_PER_SEC;
        assert_eq!(
            clock.now_us(second_us + span_us),
            at_second + span_us + span_us / 20_000
        );
    }

    /// An App time read `reference_secs` after the first, on a timebase 20 ppm fast
    fn app_phase(reference_secs: u64) -> Phase {
        let reference_us = reference_secs * US_PER_SEC;
        Phase {
            uptime_us: reference_us + reference_us / 50_000,
            reference_unix_us: NOW_US + reference_us,
            sigma_us: WHOLE_SECOND_SIGMA_US,
        }
    }

    /// A pair of whole-second times forms a rate only below the estimate's sigma or the free-running uncertainty
    #[test]
    fn coarse_pair_keeps_better_rate() {
        let pps = Rate {
            rate_ppb: 12_000,
            sigma_ppb: 100,
            span_s: 600,
        };
        // Sigma of the pair is 556 ppm after an hour and 23 ppm after a day
        for (held, formed) in [(Some(pps), None), (None, Some((20_000, 23_148)))] {
            let mut estimator = Estimator::new();
            if let Some(rate) = held {
                assert!(estimator.feed_rate(rate, RateReference::GnssPps, &ctx(0)));
            }
            let before = estimator.learned;
            assert!(!estimator.feed_phase(app_phase(0), ClockSource::App, 0, &ctx(0)));
            assert!(!estimator.feed_phase(app_phase(3_600), ClockSource::App, 0, &ctx(3_600)));
            assert_eq!(estimator.learned, before, "an hour apart");
            assert_eq!(
                estimator.feed_phase(app_phase(86_400), ClockSource::App, 0, &ctx(86_400)),
                formed.is_some(),
                "a day apart with {held:?}"
            );
            match formed {
                None => assert_eq!(estimator.learned, before),
                Some(rate) => assert_eq!(
                    estimator
                        .learned
                        .map(|learned| (learned.rate_ppb, learned.sigma_ppb, learned.reference)),
                    Some((rate.0, rate.1, RateReference::PhasePair(ClockSource::App)))
                ),
            }
        }
    }

    /// Network times 20 ms uncertain measure a timebase 7 ppm fast from the second one 6 h later, a longer pair
    /// refines the rate, and an uncertain reply leaves it in place.
    #[test]
    fn network_pairs_measure_rate() {
        const RATE_PPB: i32 = 7_000;
        let mut estimator = Estimator::new();
        // (hours, reference error, sigma, estimate sigma after a new rate)
        for (hours, error_us, sigma_us, formed) in [
            (0, -20_000, 20_000, None),
            (6, 20_000, 20_000, Some(1_851)),
            (12, 0, 500_000, None),
            (18, -20_000, 20_000, Some(827)),
            (24, 0, 500_000, None),
        ] {
            let reference_us = hours * 3_600 * US_PER_SEC;
            let uptime_us = reference_us + reference_us * RATE_PPB.unsigned_abs() as u64 / PPB.unsigned_abs();
            let phase = Phase {
                uptime_us,
                reference_unix_us: (NOW_US + reference_us).saturating_add_signed(error_us),
                sigma_us,
            };
            let before = estimator.learned;
            assert_eq!(
                estimator.feed_phase(phase, ClockSource::Network, 0, &ctx(secs(uptime_us))),
                formed.is_some(),
                "{hours} h"
            );
            match formed {
                None => assert_eq!(estimator.learned, before, "{hours} h"),
                Some(sigma_ppb) => {
                    let learned = estimator.learned.expect("a rate was formed");
                    assert_eq!(learned.sigma_ppb, sigma_ppb, "{hours} h");
                    assert!(
                        learned.rate_ppb.abs_diff(RATE_PPB) <= sigma_ppb + 1,
                        "{} ppb at {hours} h",
                        learned.rate_ppb
                    );
                }
            }
        }
    }

    /// A 5 °C change or 30 days withdraw the rate from the clock, and a less certain rate replaces an invalid estimate
    #[test]
    fn rate_invalidation() {
        let mut estimator = Estimator::new();
        estimator.temp_c = Some(20);
        let pps = Rate {
            rate_ppb: 12_000,
            sigma_ppb: 100,
            span_s: 600,
        };
        let tcxo = Rate {
            rate_ppb: 9_000,
            sigma_ppb: 5_000,
            span_s: 100,
        };
        assert!(estimator.feed_rate(pps, RateReference::GnssPps, &ctx(0)));
        assert!(
            !estimator.feed_rate(tcxo, RateReference::Lr2021Tcxo, &ctx(30)),
            "a sigma 50 times higher against a valid estimate"
        );

        let held = (12_000, 100);
        let free = (0, FREE_RUN);
        for (temp_c, uptime_secs, validity, applied) in [
            (Some(24), 60, RateValidity::Valid, held),
            (Some(25), 60, RateValidity::Temperature, free),
            (Some(15), 60, RateValidity::Temperature, free),
            (None, 60, RateValidity::Valid, held),
            (Some(20), RATE_MAX_AGE_SECS - 1, RateValidity::Valid, held),
            (Some(20), RATE_MAX_AGE_SECS, RateValidity::Aged, free),
        ] {
            estimator.temp_c = temp_c;
            let ctx = ctx(uptime_secs);
            assert_eq!(
                estimator.estimate(&ctx).map(|estimate| estimate.validity),
                Some(validity),
                "{temp_c:?} at {uptime_secs} s"
            );
            assert_eq!(estimator.applied(&ctx), applied, "{temp_c:?} at {uptime_secs} s");
        }

        estimator.temp_c = Some(30);
        assert!(estimator.feed_rate(tcxo, RateReference::Lr2021Tcxo, &ctx(120)));
        assert_eq!(estimator.applied(&ctx(180)), (9_000, 5_000));
        assert_eq!(estimator.learned.and_then(|learned| learned.temp_c), Some(30));
    }
}

/// Magic bytes of a stored rate record
pub const RATE_MAGIC: [u8; 2] = *b"TR";

/// Size in bytes: magic (2) + reference (1) + check (1) + rate (4) + sigma (4) + learned (4) + temperature (3) + zero
pub const RATE_LEN: usize = 20;

impl StoredRate {
    /// Encodes to bytes: `T R | reference | check | rate_ppb LE | sigma_ppb LE | learned_unix LE | temp_c LE | 1 with
    /// a temperature | 0`.
    /// `check` is the XOR of the reference byte and every byte after `check`, which detects a write cut by a reset.
    #[must_use]
    pub fn encode(&self) -> [u8; RATE_LEN] {
        let rate = self.rate_ppb.to_le_bytes();
        let sigma = self.sigma_ppb.to_le_bytes();
        let learned = self.learned_unix.to_le_bytes();
        let temp = self.temp_c.unwrap_or(0).to_le_bytes();
        let mut out = [
            RATE_MAGIC[0],
            RATE_MAGIC[1],
            self.reference.byte(),
            0,
            rate[0],
            rate[1],
            rate[2],
            rate[3],
            sigma[0],
            sigma[1],
            sigma[2],
            sigma[3],
            learned[0],
            learned[1],
            learned[2],
            learned[3],
            temp[0],
            temp[1],
            u8::from(self.temp_c.is_some()),
            0,
        ];
        out[3] = rate_check(&out);
        out
    }

    /// Decodes a record, or `None` on a magic or check mismatch or a value outside the estimator's range
    #[must_use]
    pub fn decode(bytes: &[u8; RATE_LEN]) -> Option<StoredRate> {
        let mut reader = Reader::new(bytes);
        let magic: [u8; 2] = reader.array().ok()?;
        let reference = reader.u8().ok()?;
        let check = reader.u8().ok()?;
        let rate_ppb = reader.i32_le().ok()?;
        let sigma_ppb = reader.u32_le().ok()?;
        let learned_unix = reader.u32_le().ok()?;
        let temp_c = reader.i16_le().ok()?;
        let has_temp = reader.u8().ok()?;
        if magic != RATE_MAGIC || check != rate_check(bytes) {
            return None;
        }
        StoredRate {
            rate_ppb,
            sigma_ppb,
            reference: RateReference::from_byte(reference)?,
            temp_c: (has_temp != 0).then_some(temp_c),
            learned_unix,
        }
        .checked()
    }

    /// `self` when the rate and sigma are within the range of [`observe_rate`]
    #[must_use]
    pub fn checked(self) -> Option<StoredRate> {
        let limit = MAX_RATE_PPB.unsigned_abs();
        (self.rate_ppb.unsigned_abs() <= limit && (1..=limit).contains(&self.sigma_ppb)).then_some(self)
    }
}

/// XOR of the reference byte and every byte after the check byte of a stored rate record
fn rate_check(bytes: &[u8; RATE_LEN]) -> u8 {
    bytes.iter().skip(4).fold(bytes[2], |check, byte| check ^ byte)
}

// The retained-RAM checkpoint that keeps this clock across resets, a board-agnostic 8-byte record

/// Magic bytes gating a restore, where a mismatch (or layout change) is treated as a cold boot
pub const MAGIC: [u8; 2] = *b"TK";

/// Size in bytes: magic (2) + warm boots (2) + epoch (4)
pub const LEN: usize = 8;

/// A wall-clock checkpoint, with the epoch 4-aligned so updates are atomic and need no checksum
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    /// Warm boots since the last cold start (a magic mismatch restarts at 0)
    pub warm_boots: u16,
    /// Unix seconds when the checkpoint was written
    pub epoch: u32,
}

impl Checkpoint {
    /// Encodes to bytes: `T K | warm_boots LE | epoch LE`
    #[must_use]
    pub fn encode(&self) -> [u8; LEN] {
        let mut out = [0u8; LEN];
        out[0..2].copy_from_slice(&MAGIC);
        out[2..4].copy_from_slice(&self.warm_boots.to_le_bytes());
        out[4..8].copy_from_slice(&self.epoch.to_le_bytes());
        out
    }

    /// Decodes a record, or `None` on a magic mismatch
    #[must_use]
    pub fn decode(bytes: &[u8; LEN]) -> Option<Checkpoint> {
        if bytes[0..2] != MAGIC {
            return None;
        }
        Some(Checkpoint {
            warm_boots: u16::from_le_bytes([bytes[2], bytes[3]]),
            epoch: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        })
    }

    /// True if the checkpoint is strictly newer than the build epoch
    #[must_use]
    pub fn is_fresher_than(&self, build_epoch: u32) -> bool {
        self.epoch > build_epoch
    }
}

/// Boot decision: the warm boot count to keep and the epoch to restore (if any)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootDecision {
    pub warm_boots: u16,
    pub restore_epoch: Option<u32>,
}

/// Derives the boot decision. Cold boots restart the counter and restore nothing.
/// Warm boots increment the counter and restore the time if it beats the build epoch.
#[must_use]
pub fn boot_decision(loaded: Option<Checkpoint>, build_epoch: u32) -> BootDecision {
    BootDecision {
        warm_boots: loaded.map_or(0, |cp| cp.warm_boots.saturating_add(1)),
        restore_epoch: loaded.filter(|cp| cp.is_fresher_than(build_epoch)).map(|cp| cp.epoch),
    }
}

#[cfg(test)]
mod checkpoint_tests {
    use super::{BootDecision, Checkpoint, LEN, boot_decision};

    #[test]
    fn byte_layout() {
        let bytes = Checkpoint {
            warm_boots: 0x0201,
            epoch: 0x0A0B_0C0D,
        }
        .encode();
        assert_eq!(&bytes[0..2], b"TK", "magic leads the record");
        assert_eq!(&bytes[2..4], &[0x01, 0x02], "warm_boots is little-endian");
        assert_eq!(
            &bytes[4..8],
            &[0x0D, 0x0C, 0x0B, 0x0A],
            "epoch is little-endian at offset 4"
        );
    }

    /// Covers cold-boot garbage and a magic bit flip
    #[test]
    fn missing_magic_rejected() {
        assert_eq!(Checkpoint::decode(&[0x00; LEN]), None);
        assert_eq!(Checkpoint::decode(&[0xFF; LEN]), None);

        let mut bytes = Checkpoint {
            warm_boots: 3,
            epoch: 1_781_000_000,
        }
        .encode();
        bytes[1] ^= 0x01;
        assert_eq!(Checkpoint::decode(&bytes), None);
    }

    const BUILD: u32 = 1_781_000_000;

    #[test]
    fn checkpoint_restore() {
        for (what, loaded, want) in [
            ("no record at all", None, (0, None)),
            ("a time past the build", Some((4, BUILD + 30)), (5, Some(BUILD + 30))),
            ("a time equal to the build", Some((0, BUILD)), (1, None)),
            ("a time older than the build", Some((0, BUILD - 1)), (1, None)),
            (
                "a count at its ceiling",
                Some((u16::MAX, BUILD + 1)),
                (u16::MAX, Some(BUILD + 1)),
            ),
        ] {
            let loaded = loaded.map(|(warm_boots, epoch)| Checkpoint { warm_boots, epoch });
            let (warm_boots, restore_epoch) = want;
            assert_eq!(
                boot_decision(loaded, BUILD),
                BootDecision {
                    warm_boots,
                    restore_epoch,
                },
                "{what}"
            );
        }
    }
}
