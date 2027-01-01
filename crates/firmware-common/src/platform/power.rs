//! Firmware power settings and the loop that applies power-mode changes.
//! Tasks read the current mode from an atomic value and use signals to wait for changes.
//! [`mesh_core::power`] selects the mode, sharing that logic with the UI and the configuration
//! overlay.

use core::cell::Cell;
use core::marker::PhantomData;
use core::num::NonZeroU32;

use embassy_futures::select::select;
use embassy_sync::blocking_mutex::Mutex as BlockingMutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_sync::watch::{DynReceiver, Watch};
use embassy_time::{Duration, Instant, Timer};
use portable_atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};

pub use mesh_core::power::{
    Cadence, DEFAULT_GNSS_FIX_INTERVAL_SECS, DEFAULT_SLEEP_LISTEN_SECS, FixedSupply, Idle, PowerMode, PowerPolicy,
    PowerSource, SocFloor, SupplySense, effective_mode, idle_countdown_secs, powersaving_policy,
};
pub use mesh_core::reset::ResetCause;

use mesh_core::proto::meshcore::NodeSetting;

/// Current power mode read by other tasks
static MODE: AtomicU8 = AtomicU8::new(PowerMode::Full.as_u8());
/// The persisted policy behind it
static POLICY: AtomicU8 = AtomicU8::new(PowerPolicy::Auto.as_u8());
/// Power source reported by the board
static SOURCE: AtomicU8 = AtomicU8::new(PowerSource::Unknown.as_u8());
/// Set at boot by a board that detects battery operation from the cell voltage, so [`effective_source`] returns
/// `Battery` for an `Unknown` source while [`ON_CELL`] is set.
/// Such a board senses only a USB host, or has battery detection by voltage (`battery assume`).
static INFER_CELL: AtomicBool = AtomicBool::new(false);
/// Whether the battery task has detected battery operation from the cell voltage.
/// Acted on only where [`INFER_CELL`] is set.
static ON_CELL: AtomicBool = AtomicBool::new(false);
/// Whether the cell voltage shows that a board without supply sensing is not running on battery
#[cfg(feature = "battery-assume")]
static ASSUMED_EXTERNAL: AtomicBool = AtomicBool::new(false);
/// Idle seconds before `Auto` sleep-listens, as configured, `0` never and read through
/// [`sleep_listen_secs`].
static SLEEP_LISTEN_SECS: AtomicU32 = AtomicU32::new(DEFAULT_SLEEP_LISTEN_SECS.get());
/// Seconds between the fixes a sleep-listening node wakes its stopped receiver for, `0` never and
/// read through [`gnss_fix_interval_secs`].
static GNSS_FIX_INTERVAL_SECS: AtomicU32 = AtomicU32::new(DEFAULT_GNSS_FIX_INTERVAL_SECS.get());
/// Set while a cadence wake holds the receiver up for a fix, which holds the MCU awake with it
static GNSS_WINDOW: AtomicBool = AtomicBool::new(false);
/// Set while periodic acquisition on the fix interval is selected for every mode, by the operator or the board default
static GNSS_PERIODIC: AtomicBool = AtomicBool::new(false);
/// Set once an operator's fix interval or `gps period` is applied, so that it also applies on external power
static GNSS_INTERVAL_SET: AtomicBool = AtomicBool::new(false);
/// Longest a periodic acquisition searches before the first fix since boot, `0` no limit
static GNSS_FIRST_FIX_SECS: AtomicU32 = AtomicU32::new(DEFAULT_GNSS_FIRST_FIX_SECS);
/// Set on a node with a fixed position, where acquisitions without a fix lengthen the time to the next one
static GNSS_BACKOFF: AtomicBool = AtomicBool::new(false);
/// Consecutive periodic acquisitions that timed out before the first fix since boot, counted with [`GNSS_BACKOFF`]
static GNSS_MISSES: AtomicU8 = AtomicU8::new(0);
/// Uptime in seconds at which the next periodic acquisition starts, `0` with none scheduled
static GNSS_NEXT_SECS: AtomicU32 = AtomicU32::new(0);
/// Raised by a one-off acquisition request and taken by the loop's next pass
static GNSS_ONCE: AtomicBool = AtomicBool::new(false);
/// Set while a one-off acquisition holds up a receiver the operator holds off
static GNSS_ONCE_ACTIVE: AtomicBool = AtomicBool::new(false);
/// Set while this loop holds the receiver stopped between periodic acquisitions
static GNSS_LOOP_STOPPED: AtomicBool = AtomicBool::new(false);
/// Set while a clock calibration session keeps the receiver running in every mode
static GNSS_CALIBRATION: AtomicBool = AtomicBool::new(false);
/// Set while a switch on the case cuts the receiver's supply
static GNSS_HW_OFF: AtomicBool = AtomicBool::new(false);
/// The receiver's last solution, its fix dimensions (0, 2 or 3) above its satellites used
static GNSS_SOLUTION: AtomicU32 = AtomicU32::new(0);
/// Set while the receiver runs continuously on external power or for a SleepListen calibration session.
/// The MCU does not sleep while it is set, so the receiver's stream is read.
static GNSS_SUPPLY_HOLD: AtomicBool = AtomicBool::new(false);
/// The low-battery floor, as the last state-of-charge reading left it
static SOC_FLOOR: AtomicU8 = AtomicU8::new(SocFloor::Clear.as_u8());
/// Uptime seconds at the last input activity
static LAST_ACTIVITY_SECS: AtomicU32 = AtomicU32::new(0);
/// Uptime of the last received console byte.
/// Starting at zero keeps the console available for [`CONSOLE_IDLE_SECS`] after boot.
static LAST_CONSOLE_SECS: AtomicU32 = AtomicU32::new(0);
/// Supply sensing method of the board, as declared at boot
static SUPPLY_SENSE: AtomicU8 = AtomicU8::new(SupplySense::Sensed.as_u8());
/// USB host presence reported by the frame sampler
static USB_HOST: AtomicBool = AtomicBool::new(false);
/// Whether the console driver is suspended
static CONSOLE_SUSPENDED: AtomicBool = AtomicBool::new(false);
/// Cause of the last board reset, `None` until the chip crate decodes it at boot
static RESET_CAUSE: BlockingMutex<CriticalSectionRawMutex, Cell<Option<ResetCause>>> =
    BlockingMutex::new(Cell::new(None));

/// Minimum console idle time before MCU sleep is allowed
pub const CONSOLE_IDLE_SECS: u32 = 120;

/// Wakes [`power_loop`] when one of the reducer's inputs moves
static WAKE: Signal<CriticalSectionRawMutex, ()> = Signal::new();
/// Raised when the mode itself moves, one per radio loop since a `Signal` wakes a single waiter
static CHANGED: [Signal<CriticalSectionRawMutex, ()>; crate::transport::TRANSPORTS] =
    [const { Signal::new() }; crate::transport::TRANSPORTS];
/// Raised beside `CHANGED` for the advertiser, which cannot share a single-waiter signal with the
/// radio loop.
static ADV_CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();
/// Raised when the Wi-Fi hold or power-save decision moves, for the one Wi-Fi link task that follows them.
/// Its own signal for the same reason: a single-waiter signal cannot be shared.
static NET_CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();
/// Notify the status display or status light when the power source or power mode changes, so one
/// with a long refresh interval follows the change at once. Only one task may wait on this signal.
static UI_POWER_CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();
/// Raised by a power-off request from a UI or a console command, drained by the board's power-off
/// path.
static POWER_OFF: Signal<CriticalSectionRawMutex, ()> = Signal::new();
/// Set once a board task waits on the power-off signal, so a board that spawns none declines the
/// request.
static POWER_OFF_SERVED: AtomicBool = AtomicBool::new(false);
/// Set by a board whose power off is a standby the MCU sleeps through, regardless of the mode
static STANDBY: AtomicBool = AtomicBool::new(false);

/// Raised on a VBUS edge for a board that refines the cable reading with charger pins, so its
/// sampler re-reads at once rather than waiting a beat.
static SUPPLY_RECHECK: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Wait before the loop resends a power request that the receiver's full queue rejected.
/// The wait is short because a rejected request leaves the receiver powered.
const GNSS_RETRY: Duration = Duration::from_secs(2);
/// Time a cadence wake keeps the receiver up without a fix.
/// An assisted cold start on the slowest fitted receiver finishes inside it.
const GNSS_FIX_WINDOW: Duration = Duration::from_secs(120);
/// Search time of an operator-requested acquisition once this boot has had a fix
const GNSS_ACQUISITION_TIMEOUT: Duration = Duration::from_secs(300);
/// Default limit of a periodic acquisition before the first fix since boot, since a cold start
/// under a weak sky can take half an hour.
pub const DEFAULT_GNSS_FIRST_FIX_SECS: u32 = 60 * 60;
/// Longest first-fix limit an operator can set
pub const GNSS_FIRST_FIX_MAX_SECS: u32 = 24 * 60 * 60;
/// Shortest time in seconds to the next acquisition after one, two, three, and four or more without a fix.
/// Upstream searches again after every period.
const GNSS_BACKOFF_SECS: [u32; 4] = [10 * 60, 60 * 60, 6 * 60 * 60, 24 * 60 * 60];
/// Minimum satellite count for a 3D fix to end acquisition immediately instead of waiting for settle
const GNSS_SETTLE_SATS: u8 = 5;
/// Time a 3D fix with fewer satellites keeps the receiver up to improve
const GNSS_FIX_SETTLE: Duration = Duration::from_secs(10);

/// Maximum number of tasks that can subscribe to [`MAY_SLEEP`].
/// If capacity is exceeded, the affected task logs an error and continues without suspending.
const SLEEP_WATCHERS: usize = 14;
/// Whether the MCU may stop between events.
/// A `Watch`, not a `Signal`, since several tasks follow it and a signal holds one waiter.
static MAY_SLEEP: Watch<CriticalSectionRawMutex, bool, SLEEP_WATCHERS> = Watch::new();

/// Maximum number of tasks that can subscribe to [`MAY_LIGHT_SLEEP`]: the wake-lock, console link, touch, GNSS and
/// status panel tasks.
const LIGHT_SLEEP_WATCHERS: usize = 6;
/// Last published [`may_light_sleep`] result
static MAY_LIGHT_SLEEP: Watch<CriticalSectionRawMutex, bool, LIGHT_SLEEP_WATCHERS> = Watch::new();
/// Whether the chip has a light sleep that Battery mode uses
static BATTERY_LIGHT_SLEEP: AtomicBool = AtomicBool::new(false);

/// Panel hooks used by the power loop.
/// Install once at boot with [`install`]. Every method defaults to a node with no panel.
pub trait PowerHooks: Sync {
    /// Whether the panel is lit, which keeps the clocks a deeper idle would stop
    fn screen_lit(&self) -> bool {
        false
    }

    /// Whether the panel needs running clocks in Battery mode.
    /// False for a panel that displays its image without them, such as an e-ink panel with no light.
    fn panel_needs_clocks(&self) -> bool {
        self.screen_lit()
    }

    /// Called for each operator power setting change.
    /// Returns `true` when the panel settings store persists it, so no separate config record is written.
    fn route_setting(&self, _setting: &NodeSetting) -> bool {
        false
    }

    /// The power loop turns the panel off when entering SleepListen and wakes it on exit
    fn note_screen(&self, _on: bool) {}
}

/// A node with no panel
impl PowerHooks for () {}

const NO_HOOKS: &dyn PowerHooks = &();

static HOOKS: BlockingMutex<CriticalSectionRawMutex, Cell<&'static dyn PowerHooks>> =
    BlockingMutex::new(Cell::new(NO_HOOKS));

/// Install the build's hooks, once at boot before the power loop or the console runs
pub fn install(hooks: &'static dyn PowerHooks) {
    HOOKS.lock(|slot| slot.set(hooks));
}

/// The hooks in force, copied out so no lock is held while they run
pub(crate) fn hooks() -> &'static dyn PowerHooks {
    HOOKS.lock(Cell::get)
}

/// Active power mode of the node
#[must_use]
pub fn mode() -> PowerMode {
    PowerMode::from_u8(MODE.load(Ordering::Relaxed))
}

/// Wait until the mode moves, on the signal of the radio loop for `transport`.
/// Loops that read [`mode`] each pass need none of it.
pub fn wait_power_change(transport: usize) -> impl Future<Output = ()> {
    CHANGED[transport].wait()
}

/// Wait until the mode moves, for the one BLE host.
/// Its own signal since [`wait_power_change`]'s single waiter is the radio loop.
pub fn wait_advertising_change() -> impl Future<Output = ()> {
    ADV_CHANGED.wait()
}

/// Wait until [`wifi_link_held`], [`wifi_power_save`] or [`wifi_attempts_paused`] changes, for the board's link task.
/// Its own signal for the same reason [`wait_advertising_change`] has one.
pub fn wait_network_change() -> impl Future<Output = ()> {
    NET_CHANGED.wait()
}

/// Wait for a power-source or power-mode change so the status display or light can follow it before
/// its next periodic update.
pub fn wait_power_ui_change() -> impl Future<Output = ()> {
    UI_POWER_CHANGED.wait()
}

/// Whether the power mode, console, receiver and display allow MCU sleep.
/// Requires SleepListen mode, no console input for [`CONSOLE_IDLE_SECS`], no fix window or external power keeping the
/// receiver on, and an unlit panel.
/// A lit panel needs clocks that would stop during deeper idle.
/// Standby mode always permits MCU sleep.
#[must_use]
pub fn may_sleep() -> bool {
    if STANDBY.load(Ordering::Relaxed) {
        return true;
    }
    mode() == PowerMode::SleepListen
        && console_idle()
        && !GNSS_WINDOW.load(Ordering::Relaxed)
        && !GNSS_SUPPLY_HOLD.load(Ordering::Relaxed)
        && !hooks().screen_lit()
}

/// Set whether the chip has a light sleep that Battery mode uses, once at boot.
/// Every input then has to wake the MCU or hold it awake.
pub fn set_battery_light_sleep(allowed: bool) {
    BATTERY_LIGHT_SLEEP.store(allowed, Ordering::Relaxed);
    WAKE.signal(());
}

/// Whether the node is in Battery mode on a chip that light-sleeps there
#[must_use]
pub fn battery_light_sleep() -> bool {
    mode() == PowerMode::Battery && BATTERY_LIGHT_SLEEP.load(Ordering::Relaxed)
}

/// Whether `mode` permits MCU light sleep on this chip
#[must_use]
pub fn light_sleep_in(mode: PowerMode) -> bool {
    match mode {
        PowerMode::SleepListen => true,
        PowerMode::Battery => BATTERY_LIGHT_SLEEP.load(Ordering::Relaxed),
        PowerMode::Full => false,
    }
}

/// Whether the MCU may light-sleep between events: whenever [`may_sleep`] allows it, and in Battery mode where
/// [`set_battery_light_sleep`] allows it.
/// Battery mode has the console and receiver conditions of [`may_sleep`], and also requires no USB host and a panel
/// that needs no running clocks.
#[must_use]
pub fn may_light_sleep() -> bool {
    may_sleep()
        || (battery_light_sleep()
            && console_idle()
            && !usb_host_attached()
            && !GNSS_WINDOW.load(Ordering::Relaxed)
            && !GNSS_SUPPLY_HOLD.load(Ordering::Relaxed)
            && !hooks().panel_needs_clocks())
}

/// Publish the current [`may_sleep`] and [`may_light_sleep`] results to waiting tasks whenever an input changes
#[doc(hidden)]
pub fn publish_may_sleep() {
    let may = may_sleep();
    if MAY_SLEEP.try_get() != Some(may) {
        MAY_SLEEP.sender().send(may);
    }
    let may = may_light_sleep();
    if MAY_LIGHT_SLEEP.try_get() != Some(may) {
        MAY_LIGHT_SLEEP.sender().send(may);
    }
    update_cpu_speed();
}

/// Receiver for [`may_sleep`] or [`may_light_sleep`] changes, for tasks that wait on sleep eligibility rather than
/// polling it each pass.
pub struct SleepGate(Option<DynReceiver<'static, bool>>);

impl SleepGate {
    /// The [`may_sleep`] gate for one task.
    /// Past [`SLEEP_WATCHERS`] the task continues without waiting rather than blocking,
    /// which only draws power.
    #[must_use]
    pub fn new() -> SleepGate {
        publish_may_sleep();
        SleepGate::over(MAY_SLEEP.dyn_receiver())
    }

    /// The [`may_light_sleep`] gate for one task, for the wake lock and drivers that hold one for their lifetime
    #[must_use]
    pub fn light_sleep() -> SleepGate {
        publish_may_sleep();
        SleepGate::over(MAY_LIGHT_SLEEP.dyn_receiver())
    }

    fn over(receiver: Option<DynReceiver<'static, bool>>) -> SleepGate {
        if receiver.is_none() {
            defmt::error!("power: no sleep-gate slot left, this task will not wait");
        }
        SleepGate(receiver)
    }

    /// Wait while the MCU may sleep, returning as soon as it may not
    pub async fn wait_awake(&mut self) {
        if let Some(receiver) = &mut self.0 {
            receiver.get_and(|may| !*may).await;
        }
    }

    /// Wait until the MCU may sleep.
    /// Never returns without a slot, since a task with no sleep signal would otherwise block the node's inputs
    /// indefinitely.
    pub async fn wait_may_sleep(&mut self) {
        match &mut self.0 {
            Some(receiver) => {
                receiver.get_and(|may| *may).await;
            }
            None => core::future::pending().await,
        }
    }
}

impl Default for SleepGate {
    fn default() -> SleepGate {
        SleepGate::new()
    }
}

/// A board's clock-keeping pair, registered by the chip crate that owns the platform's idle: acquire raises the hold,
/// release clears it.
/// A platform whose deepest idle is a plain wait-for-interrupt registers none, and every guard below then has no
/// effect.
type AwakeHooks = (fn(), fn());

static AWAKE_HOOKS: BlockingMutex<CriticalSectionRawMutex, Cell<Option<AwakeHooks>>> =
    BlockingMutex::new(Cell::new(None));

/// Register the wake-lock callbacks.
/// Calls are reference-counted so multiple guards nest and [`Awake::sleepable`] can temporarily release one while
/// waiting.
pub fn register_awake_hooks(acquire: fn(), release: fn()) {
    AWAKE_HOOKS.lock(|hooks| hooks.set(Some((acquire, release))));
}

fn awake_hooks() -> Option<AwakeHooks> {
    AWAKE_HOOKS.lock(Cell::get)
}

/// Count active wake guards even on platforms without registered wake-lock hooks
static AWAKE_HOLDERS: AtomicU32 = AtomicU32::new(0);

/// Number of active wake guards, excluding guards temporarily released by `sleepable`
#[must_use]
pub fn awake_holders() -> u32 {
    AWAKE_HOLDERS.load(Ordering::Relaxed)
}

fn take_hold() {
    AWAKE_HOLDERS.fetch_add(1, Ordering::Relaxed);
    if let Some((acquire, _)) = awake_hooks() {
        acquire();
    }
}

fn give_hold() {
    AWAKE_HOLDERS.fetch_sub(1, Ordering::Relaxed);
    if let Some((_, release)) = awake_hooks() {
        release();
    }
}

/// Guard that keeps MCU clocks active until dropped, held across operations that require running clocks: a bus transfer
/// waiting on a peripheral interrupt will not complete if clocks stop.
/// Reads the hooks on each acquire and release, so a guard created before [`register_awake_hooks`] still works once
/// registered.
#[must_use = "clocks are only held until the guard is dropped"]
pub struct Awake(());

impl Awake {
    /// Temporarily release the clock hold until the returned guard is dropped, then re-acquire it
    #[must_use = "clocks are only released until the guard is dropped"]
    pub fn sleepable(&self) -> Sleepable<'_> {
        give_hold();
        Sleepable(PhantomData)
    }
}

impl Drop for Awake {
    fn drop(&mut self) {
        give_hold();
    }
}

/// The clocks are free to stop until this is dropped, at which point its [`Awake`] holds them again
pub struct Sleepable<'a>(PhantomData<&'a Awake>);

impl Drop for Sleepable<'_> {
    fn drop(&mut self) {
        take_hold();
    }
}

/// Hold the MCU's clocks up until the guard is dropped
#[must_use = "clocks are only held until the guard is dropped"]
pub fn hold_awake() -> Awake {
    take_hold();
    Awake(())
}

/// Number of active [`LongAwake`] guards
static LONG_AWAKE_HOLDERS: AtomicU32 = AtomicU32::new(0);

/// An [`Awake`] held for minutes or longer, such as for an associated Wi-Fi controller or an open receiver port.
/// The CPU runs slow under it in Battery mode, since the MCU cannot light-sleep.
#[must_use = "clocks are only held until the guard is dropped"]
pub struct LongAwake(#[allow(dead_code, reason = "held for its drop")] Awake);

impl Drop for LongAwake {
    fn drop(&mut self) {
        if LONG_AWAKE_HOLDERS.fetch_sub(1, Ordering::Relaxed) == 1 {
            update_cpu_speed();
        }
    }
}

/// Hold the MCU's clocks up for minutes or longer, until the guard is dropped
#[must_use = "clocks are only held until the guard is dropped"]
pub fn hold_awake_long() -> LongAwake {
    let awake = LongAwake(hold_awake());
    if LONG_AWAKE_HOLDERS.fetch_add(1, Ordering::Relaxed) == 0 {
        update_cpu_speed();
    }
    awake
}

/// Seconds after the last input for which the CPU runs at full speed behind a lit panel that needs no running clocks
const PANEL_BUSY_SECS: u32 = 30;

type CpuSpeedHook = BlockingMutex<CriticalSectionRawMutex, Cell<Option<fn(bool)>>>;

/// CPU clock switch, registered by a chip crate that has one. `true` requests full speed
static CPU_SPEED_HOOK: CpuSpeedHook = BlockingMutex::new(Cell::new(None));
/// Whether the board runs the CPU slow except under a [`CpuHold`] or [`LinkHold`]
static SLOW_CPU_BOARD: AtomicBool = AtomicBool::new(false);
/// Number of active [`CpuHold`] guards
static CPU_HOLDERS: AtomicU32 = AtomicU32::new(0);

/// Register the CPU clock switch, once at boot
pub fn register_cpu_speed_hook(set_full: fn(bool)) {
    CPU_SPEED_HOOK.lock(|hook| hook.set(Some(set_full)));
}

/// Run the CPU slow in every power mode, for a headless board that reports Full on any supply
pub fn declare_slow_cpu() {
    SLOW_CPU_BOARD.store(true, Ordering::Relaxed);
    update_cpu_speed();
}

/// Guard that runs the CPU at full speed until dropped
#[must_use = "the speed is only held until the guard is dropped"]
pub struct CpuHold(());

impl Drop for CpuHold {
    fn drop(&mut self) {
        if CPU_HOLDERS.fetch_sub(1, Ordering::Relaxed) == 1 {
            update_cpu_speed();
        }
    }
}

/// Run the CPU at full speed until the guard is dropped. Counted, so several holders nest
#[must_use = "the speed is only held until the guard is dropped"]
pub fn hold_cpu_speed() -> CpuHold {
    if CPU_HOLDERS.fetch_add(1, Ordering::Relaxed) == 0 {
        update_cpu_speed();
    }
    CpuHold(())
}

/// Whether the CPU is to run at full speed.
/// A node that can light-sleep between events runs at full speed, since it then returns to sleep sooner.
fn full_cpu_speed() -> bool {
    if CPU_HOLDERS.load(Ordering::Relaxed) > 0 || link_hold_taken() {
        return true;
    }
    if SLOW_CPU_BOARD.load(Ordering::Relaxed) {
        return false;
    }
    mode() == PowerMode::Full
        || hooks().panel_needs_clocks()
        || panel_busy_countdown_secs().is_some()
        || (may_light_sleep() && LONG_AWAKE_HOLDERS.load(Ordering::Relaxed) == 0)
}

/// Seconds until a lit panel that needs no running clocks stops requiring full CPU speed, `None` when it does not
fn panel_busy_countdown_secs() -> Option<u32> {
    if mode() == PowerMode::Full || !hooks().screen_lit() || hooks().panel_needs_clocks() {
        return None;
    }
    PANEL_BUSY_SECS.checked_sub(idle().secs).filter(|&secs| secs > 0)
}

/// Apply [`full_cpu_speed`] through the registered clock switch.
/// The decision is read again after each switch, so the last of several concurrent callers applies the current one.
fn update_cpu_speed() {
    let Some(set_full) = CPU_SPEED_HOOK.lock(Cell::get) else {
        return;
    };
    loop {
        let full = full_cpu_speed();
        set_full(full);
        if full_cpu_speed() == full {
            return;
        }
    }
}

/// Number of active [`LinkHold`] guards
static LINK_HOLDERS: AtomicU32 = AtomicU32::new(0);

/// Whether any [`LinkHold`] guard is active
#[must_use]
pub fn link_hold_taken() -> bool {
    LINK_HOLDERS.load(Ordering::Relaxed) > 0
}

/// Guard that keeps a battery-powered node's Wi-Fi link associated past [`WIFI_IDLE_HOLD_SECS`]
/// until dropped, preventing an idle disconnect during an active transfer.
#[must_use = "the link is only held until the guard is dropped"]
pub struct LinkHold(());

impl Drop for LinkHold {
    fn drop(&mut self) {
        // Wake the power loop on the last release to re-run the hold and power-save decisions
        if LINK_HOLDERS.fetch_sub(1, Ordering::Relaxed) == 1 {
            update_cpu_speed();
            WAKE.signal(());
        }
    }
}

/// Hold the Wi-Fi link up until the guard is dropped. Counted, so several holders nest
#[must_use = "the link is only held until the guard is dropped"]
pub fn hold_link() -> LinkHold {
    if LINK_HOLDERS.fetch_add(1, Ordering::Relaxed) == 0 {
        update_cpu_speed();
        WAKE.signal(());
    }
    LinkHold(())
}

/// Number of active [`AssociationHold`] guards
static ASSOCIATION_HOLDERS: AtomicU32 = AtomicU32::new(0);

/// Whether any [`AssociationHold`] guard is active
fn association_hold_taken() -> bool {
    ASSOCIATION_HOLDERS.load(Ordering::Relaxed) > 0
}

/// Guard that keeps a battery-powered node's Wi-Fi link associated past [`WIFI_IDLE_HOLD_SECS`] until dropped.
/// Modem power save stays on, unlike under a [`LinkHold`].
#[must_use = "the association is only held until the guard is dropped"]
pub struct AssociationHold(());

impl Drop for AssociationHold {
    fn drop(&mut self) {
        // Wake the power loop on the last release to re-run the hold decision
        if ASSOCIATION_HOLDERS.fetch_sub(1, Ordering::Relaxed) == 1 {
            WAKE.signal(());
        }
    }
}

/// Hold the Wi-Fi association up until the guard is dropped. Counted, so several holders nest
#[must_use = "the association is only held until the guard is dropped"]
pub fn hold_association() -> AssociationHold {
    if ASSOCIATION_HOLDERS.fetch_add(1, Ordering::Relaxed) == 0 {
        WAKE.signal(());
    }
    AssociationHold(())
}

/// The configured policy
#[must_use]
pub fn power_policy() -> PowerPolicy {
    PowerPolicy::from_u8(POLICY.load(Ordering::Relaxed))
}

/// Set the policy, from a UI, the vendor command or the boot-time restore
pub fn set_power_policy(policy: PowerPolicy) {
    POLICY.store(policy.as_u8(), Ordering::Relaxed);
    WAKE.signal(());
}

/// Idle seconds before `Auto` sleep-listens, `None` never doing so
#[must_use]
pub fn sleep_listen_secs() -> Option<NonZeroU32> {
    NonZeroU32::new(SLEEP_LISTEN_SECS.load(Ordering::Relaxed))
}

pub fn set_sleep_listen_secs(secs: Option<NonZeroU32>) {
    SLEEP_LISTEN_SECS.store(secs.map_or(0, NonZeroU32::get), Ordering::Relaxed);
    WAKE.signal(());
}

/// Seconds between the fixes a sleep-listening node wakes its stopped receiver for, `None` never
#[must_use]
pub fn gnss_fix_interval_secs() -> Option<NonZeroU32> {
    NonZeroU32::new(GNSS_FIX_INTERVAL_SECS.load(Ordering::Relaxed))
}

/// Set the operator's fix interval, taken from the loop's next pass
pub fn set_gnss_fix_interval_secs(secs: Option<NonZeroU32>) {
    GNSS_FIX_INTERVAL_SECS.store(secs.map_or(0, NonZeroU32::get), Ordering::Relaxed);
    GNSS_INTERVAL_SET.store(true, Ordering::Relaxed);
    WAKE.signal(());
}

/// The receiver started. A sleep pass that found it stopped scheduled nothing, so it runs again
pub fn note_gnss_running() {
    WAKE.signal(());
}

/// A fix arrived at the position intake.
/// Wakes the loop only while it holds a fix window open, so the loop is not run at the receiver's fix rate the rest of
/// the time.
pub fn note_fix() {
    if GNSS_WINDOW.load(Ordering::Relaxed) {
        WAKE.signal(());
    }
}

/// Record the receiver's solution, which decides when a periodic acquisition has a fix to end on
pub fn note_gnss_solution(fix_kind: u8, sats_used: u8) {
    GNSS_SOLUTION.store((u32::from(fix_kind) << 8) | u32::from(sats_used), Ordering::Relaxed);
}

/// The last solution as fix dimensions and satellites used
fn gnss_solution() -> (u8, u8) {
    let packed = GNSS_SOLUTION.load(Ordering::Relaxed);
    ((packed >> 8) as u8, packed as u8)
}

/// Record the state of the hardware GNSS power switch.
/// Turning the switch on ends the GNSS deferral after a low-battery hold.
pub fn note_gnss_hw_switch(on: bool) {
    if GNSS_HW_OFF.swap(!on, Ordering::Relaxed) && on {
        #[cfg(feature = "battery-floor")]
        end_gnss_deferral();
    }
}

/// Whether a switch on the case cuts the receiver's supply
#[must_use]
pub fn gnss_hw_switch_off() -> bool {
    GNSS_HW_OFF.load(Ordering::Relaxed)
}

/// Whether periodic acquisition applies to the current power source.
/// External power keeps the receiver running continuously unless the operator set the period.
fn gnss_periodic() -> bool {
    GNSS_PERIODIC.load(Ordering::Relaxed) && (GNSS_INTERVAL_SET.load(Ordering::Relaxed) || !on_external_power())
}

/// Seconds between periodic acquisitions, `None` while the receiver runs continuously
#[must_use]
pub fn gnss_period_secs() -> Option<NonZeroU32> {
    if gnss_periodic() {
        gnss_fix_interval_secs()
    } else {
        None
    }
}

/// Limit of a periodic acquisition before the first fix since boot, `0` no limit
#[must_use]
pub fn gnss_first_fix_secs() -> u32 {
    GNSS_FIRST_FIX_SECS.load(Ordering::Relaxed)
}

/// Whether a one-off acquisition holds up a receiver the operator holds off
#[must_use]
pub fn gnss_once_active() -> bool {
    GNSS_ONCE_ACTIVE.load(Ordering::Relaxed)
}

/// Set periodic acquisition and its first fix limit, taken from the loop's next pass
pub fn set_gnss_acquisition(periodic: bool, first_fix_secs: u32) {
    GNSS_PERIODIC.store(periodic, Ordering::Relaxed);
    GNSS_FIRST_FIX_SECS.store(first_fix_secs.min(GNSS_FIRST_FIX_MAX_SECS), Ordering::Relaxed);
    WAKE.signal(());
}

/// Default to periodic acquisition with [`GNSS_BACKOFF_SECS`] on a fixed node off external power.
/// Called before the stored settings are applied, so a stored `gps period` overrides the default.
pub fn default_gnss_fixed_node() {
    GNSS_BACKOFF.store(true, Ordering::Relaxed);
    set_gnss_acquisition(true, gnss_first_fix_secs());
}

/// Restart the time between acquisitions from the first [`GNSS_BACKOFF_SECS`] entry
fn reset_gnss_backoff() {
    GNSS_MISSES.store(0, Ordering::Relaxed);
}

/// Seconds until the next periodic acquisition, `None` while none is scheduled
#[must_use]
pub fn gnss_next_secs() -> Option<u32> {
    let next = NonZeroU32::new(GNSS_NEXT_SECS.load(Ordering::Relaxed))?;
    let now = u32::try_from(Instant::now().as_secs()).unwrap_or(u32::MAX);
    Some(next.get().saturating_sub(now))
}

/// Restore the stored acquisition settings, on every boot path that reads the config store
pub fn apply_gnss_acquisition_settings(settings: &[NodeSetting]) {
    for setting in settings {
        if let NodeSetting::GnssAcquisition {
            periodic,
            first_fix_secs,
        } = setting
        {
            // On a board with periodic acquisition by default, a record written by `gps firstfix` repeats the default
            if *periodic && !GNSS_PERIODIC.load(Ordering::Relaxed) {
                GNSS_INTERVAL_SET.store(true, Ordering::Relaxed);
            }
            set_gnss_acquisition(*periodic, *first_fix_secs);
        }
    }
}

/// Run the receiver periodically on `secs`, or continuously for `None`.
/// The period is the fix interval the sleep-listen cadence wakes on, so both read the one setting.
/// A receiver with no standby lever cannot be stopped between acquisitions and is rejected.
pub fn store_gnss_period(secs: Option<NonZeroU32>) -> GnssToggle {
    let Some(switch) = gnss_switch() else {
        return GnssToggle::NoReceiver;
    };
    if secs.is_some() && !gnss_standby_control(switch) {
        return GnssToggle::NoStandby;
    }
    if secs.is_some() {
        store_gnss_fix_interval_secs(secs);
    }
    reset_gnss_backoff();
    set_gnss_acquisition(secs.is_some(), gnss_first_fix_secs());
    keep_acquisition();
    GnssToggle::Taken
}

/// Set the first fix limit and keep it, `0` no limit
pub fn store_gnss_first_fix_secs(secs: u32) -> GnssToggle {
    if gnss_switch().is_none() {
        return GnssToggle::NoReceiver;
    }
    reset_gnss_backoff();
    set_gnss_acquisition(GNSS_PERIODIC.load(Ordering::Relaxed), secs);
    keep_acquisition();
    GnssToggle::Taken
}

fn keep_acquisition() {
    keep_setting(NodeSetting::GnssAcquisition {
        periodic: GNSS_PERIODIC.load(Ordering::Relaxed),
        first_fix_secs: gnss_first_fix_secs(),
    });
}

/// The receiver's state when a one-off acquisition was requested
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GnssOnce {
    /// The operator holds the receiver off, so it runs until a fix and stops again
    TurningOn,
    /// Stopped between periodic acquisitions, so the next one starts now
    Waking,
    /// Already running
    AlreadyOn,
    /// The board has no receiver
    NoReceiver,
    /// A switch on the case cuts the receiver's supply
    HwSwitchOff,
}

/// Start one acquisition now.
/// A receiver disabled by the operator runs until a settled fix or the acquisition timeout and is stopped again, and
/// a periodic one starts its next acquisition early.
pub fn request_gnss_once() -> GnssOnce {
    let Some(switch) = gnss_switch() else {
        return GnssOnce::NoReceiver;
    };
    if gnss_hw_switch_off() {
        return GnssOnce::HwSwitchOff;
    }
    reset_gnss_backoff();
    let state = if !gnss_standby_control(switch) {
        GnssOnce::AlreadyOn
    } else if gnss_user_off() && !gnss_once_active() {
        GnssOnce::TurningOn
    } else if GNSS_LOOP_STOPPED.load(Ordering::Relaxed) {
        GnssOnce::Waking
    } else {
        GnssOnce::AlreadyOn
    };
    if state != GnssOnce::AlreadyOn {
        GNSS_ONCE.store(true, Ordering::Relaxed);
        WAKE.signal(());
    }
    state
}

/// Keep the receiver running for a clock calibration session, or release it to the cadence and SleepListen stops.
/// A receiver disabled by the operator is not started.
pub fn set_gnss_calibration(on: bool) {
    if GNSS_CALIBRATION.swap(on, Ordering::Relaxed) != on {
        WAKE.signal(());
    }
}

/// Power source of the board
#[must_use]
pub fn power_source() -> PowerSource {
    PowerSource::from_u8(SOURCE.load(Ordering::Relaxed))
}

/// Cause of the last board reset, `None` where the chip crate decodes nothing.
/// It is stored here because it is written and read alongside the supply state.
#[must_use]
pub fn reset_cause() -> Option<ResetCause> {
    RESET_CAUSE.lock(Cell::get)
}

/// Publish the decoded reset cause (called once at boot by the chip crate)
pub fn note_reset_cause(cause: ResetCause) {
    RESET_CAUSE.lock(|cell| cell.set(Some(cause)));
}

/// Report the detected power source from the board supply monitor.
/// Boards without supply sensing omit `note_power_source`, so `power_source` returns `PowerSource::Unknown`.
pub fn note_power_source(source: PowerSource) {
    let byte = source.as_u8();
    let moved = SOURCE.swap(byte, Ordering::Relaxed) != byte;
    #[cfg(feature = "battery-floor")]
    if source.on_external_power() {
        GNSS_DEFERRAL_SUSPENDED.store(true, Ordering::Relaxed);
    }
    WAKE.signal(());
    // Only a real change wakes the panel and the engine loop, so a board that re-reports the same cable each beat
    // does not trigger a needless e-ink refresh.
    if moved {
        UI_POWER_CHANGED.signal(());
        crate::readings::note_supply_change();
    }
}

/// Declare the board's power-source sensing at boot.
/// For a fixed supply, also set that source instead of leaving it unknown.
pub fn declare_supply(sense: SupplySense) {
    SUPPLY_SENSE.store(sense.as_u8(), Ordering::Relaxed);
    if let SupplySense::Fixed(source) = sense {
        note_power_source(source);
    }
}

/// Supply sensing method of this board, as declared at boot
#[must_use]
pub fn supply_sense() -> SupplySense {
    SupplySense::from_u8(SUPPLY_SENSE.load(Ordering::Relaxed))
}

/// Update USB host presence from the frame sampler.
/// An attached host prevents the USB console from suspending and the MCU from light sleep in Battery mode.
pub fn note_usb_host(attached: bool) {
    if USB_HOST.swap(attached, Ordering::Relaxed) != attached {
        publish_may_sleep();
    }
}

/// Whether a USB host is on the console's bus right now
#[must_use]
pub fn usb_host_attached() -> bool {
    USB_HOST.load(Ordering::Relaxed)
}

/// Record whether the console driver is suspended, during which input is lost
pub fn note_console_suspended(suspended: bool) {
    CONSOLE_SUSPENDED.store(suspended, Ordering::Relaxed);
}

/// Whether the console driver is suspended right now
#[must_use]
pub fn console_suspended() -> bool {
    CONSOLE_SUSPENDED.load(Ordering::Relaxed)
}

/// Make [`effective_source`] return `Battery` for an `Unknown` source while [`note_on_cell`] reports battery operation.
/// For a board whose supply sense cannot report `Battery`, so a permanent `Unknown` never blocks power saving.
pub fn enable_cell_inference() {
    INFER_CELL.store(true, Ordering::Relaxed);
}

/// Report whether battery operation is detected from the cell voltage.
/// Wakes the loop when the value changes on a board with cell inference enabled, so the mode follows at once.
pub fn note_on_cell(certain: bool) {
    let moved = ON_CELL.swap(certain, Ordering::Relaxed) != certain;
    if moved && INFER_CELL.load(Ordering::Relaxed) {
        WAKE.signal(());
    }
}

/// Effective power source used for power-mode selection.
/// Same as [`power_source`], except a board with cell inference enabled whose gauge confirms cell power reads
/// `Unknown` as `Battery`.
/// A sensed supply is never overridden.
#[must_use]
pub fn effective_source() -> PowerSource {
    let raw = power_source();
    if matches!(raw, PowerSource::Unknown) && INFER_CELL.load(Ordering::Relaxed) && ON_CELL.load(Ordering::Relaxed) {
        PowerSource::Battery
    } else {
        raw
    }
}

/// Whether battery operation is assumed from the cell voltage, on a board that cannot sense external power
#[cfg(feature = "battery-assume")]
#[must_use]
pub fn battery_assumed() -> bool {
    supply_sense() == SupplySense::Unsensed && effective_source().on_battery()
}

/// Report the result of battery detection by cell voltage, `None` while the detection is off or has no result.
/// Wakes the loop when [`on_external_power`] changes, which a first result of no battery operation does.
#[cfg(feature = "battery-assume")]
pub fn note_battery_assumed(assumed: Option<bool>) {
    let external = assumed == Some(false);
    if ASSUMED_EXTERNAL.swap(external, Ordering::Relaxed) != external {
        WAKE.signal(());
    }
    note_on_cell(assumed == Some(true));
}

/// Whether the node runs on external power.
/// On a board without supply sensing, battery detection by cell voltage decides, and this is false without a result.
#[must_use]
pub fn on_external_power() -> bool {
    #[cfg(feature = "battery-assume")]
    if supply_sense() == SupplySense::Unsensed && ASSUMED_EXTERNAL.load(Ordering::Relaxed) {
        return true;
    }
    power_source().on_external_power()
}

/// Longest wait for the observer to report battery operation before Wi-Fi turns off
#[cfg(feature = "battery-assume")]
pub const BATTERY_REPORT_WAIT: Duration = Duration::from_secs(15);

/// Progress of the Wi-Fi shutdown on assumed battery operation
#[cfg(feature = "battery-assume")]
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum WifiShutdown {
    /// Battery operation is not assumed, or the policy selects Full mode
    Inactive = 0,
    /// The power loop waits for the observer reports and for the release of every [`LinkHold`]
    Pending = 1,
    /// Wi-Fi is off, except during a [`LinkHold`] in Battery mode
    Complete = 2,
}

/// Current [`WifiShutdown`], written by the power loop
#[cfg(feature = "battery-assume")]
static WIFI_SHUTDOWN: AtomicU8 = AtomicU8::new(WifiShutdown::Inactive as u8);

#[cfg(feature = "battery-assume")]
impl WifiShutdown {
    fn current() -> WifiShutdown {
        match WIFI_SHUTDOWN.load(Ordering::Relaxed) {
            1 => WifiShutdown::Pending,
            2 => WifiShutdown::Complete,
            _ => WifiShutdown::Inactive,
        }
    }

    fn publish(self) {
        WIFI_SHUTDOWN.store(self as u8, Ordering::Relaxed);
    }
}

/// Whether Wi-Fi is turning off or is off because battery operation is assumed.
/// An observer slot reports battery operation and disconnects while this is true, and does not connect again.
#[cfg(feature = "battery-assume")]
#[must_use]
pub fn wifi_shutdown_active() -> bool {
    WifiShutdown::current() != WifiShutdown::Inactive
}

#[cfg(feature = "battery-assume")]
type WifiShutdownHook = BlockingMutex<CriticalSectionRawMutex, Cell<Option<fn()>>>;

/// Callback that wakes the observer slots at the start of a Wi-Fi shutdown
#[cfg(feature = "battery-assume")]
static WIFI_SHUTDOWN_HOOK: WifiShutdownHook = BlockingMutex::new(Cell::new(None));

/// Register the callback called by the power loop at the start of a Wi-Fi shutdown
#[cfg(feature = "battery-assume")]
pub fn register_wifi_shutdown_hook(wake: fn()) {
    WIFI_SHUTDOWN_HOOK.lock(|hook| hook.set(Some(wake)));
}

/// Number of active [`BrokerSession`] guards
#[cfg(feature = "battery-assume")]
static BROKER_SESSIONS: AtomicU32 = AtomicU32::new(0);

/// Guard for one connected broker session, which a Wi-Fi shutdown waits for until it is dropped.
/// The wait ends after [`BATTERY_REPORT_WAIT`] at the latest.
#[cfg(feature = "battery-assume")]
#[must_use = "the session is only counted until the guard is dropped"]
pub struct BrokerSession(());

#[cfg(feature = "battery-assume")]
impl Drop for BrokerSession {
    fn drop(&mut self) {
        if BROKER_SESSIONS.fetch_sub(1, Ordering::Relaxed) == 1 {
            WAKE.signal(());
        }
    }
}

/// Count a connected broker session until the guard is dropped
#[cfg(feature = "battery-assume")]
pub fn note_broker_session() -> BrokerSession {
    BROKER_SESSIONS.fetch_add(1, Ordering::Relaxed);
    BrokerSession(())
}

/// Start, continue or cancel the Wi-Fi shutdown for `want`, the mode selected by the policy.
/// `deadline` is the end of the wait for the observer reports, set when the shutdown starts.
/// Returns the time left until `deadline` while a broker session is connected.
#[cfg(feature = "battery-assume")]
fn reconcile_wifi_shutdown(want: PowerMode, deadline: &mut Option<Instant>) -> Option<Duration> {
    if want == PowerMode::Full || !battery_assumed() {
        *deadline = None;
        WifiShutdown::Inactive.publish();
        return None;
    }
    let now = Instant::now();
    match WifiShutdown::current() {
        WifiShutdown::Complete => return None,
        WifiShutdown::Pending => {}
        WifiShutdown::Inactive => {
            WifiShutdown::Pending.publish();
            if let Some(wake) = WIFI_SHUTDOWN_HOOK.lock(Cell::get) {
                wake();
            }
        }
    }
    let left = deadline
        .get_or_insert(now + BATTERY_REPORT_WAIT)
        .saturating_duration_since(now);
    let connected = BROKER_SESSIONS.load(Ordering::Relaxed) > 0;
    if connected && left.as_ticks() > 0 {
        return Some(left);
    }
    // The release of the last link hold wakes the loop
    if link_hold_taken() {
        return None;
    }
    if connected {
        defmt::warn!(
            "power: observer did not report battery operation within {=u64} s",
            BATTERY_REPORT_WAIT.as_secs()
        );
    }
    WifiShutdown::Complete.publish();
    None
}

/// Request an immediate re-read from a charger-pin sampler on a VBUS edge its slow beat would
/// otherwise miss for a period. A no-op on a board without such a sampler.
pub fn request_supply_recheck() {
    SUPPLY_RECHECK.signal(());
}

/// A charger-pin sampler awaits this beside its beat, re-reading the lines when a cable edge occurs
pub fn supply_recheck() -> impl Future<Output = ()> {
    SUPPLY_RECHECK.wait()
}

/// Fold a state-of-charge reading into the low-battery floor, waking the loop only when the floor
/// moves.
/// Fed from each board's gauge task.
pub fn note_soc(percent: u8) {
    let mut floor = SocFloor::from_u8(SOC_FLOOR.load(Ordering::Relaxed));
    if floor.update(percent) {
        SOC_FLOOR.store(floor.as_u8(), Ordering::Relaxed);
        let word = match floor {
            SocFloor::Clear => "clear",
            SocFloor::Battery => "battery",
            SocFloor::SleepListen => "sleep-listen",
        };
        defmt::info!("power: low-battery floor {}", word);
        WAKE.signal(());
    }
    // A charger raises the cell voltage, so only a reading on battery ends or resumes the deferral
    #[cfg(feature = "battery-floor")]
    if effective_source().on_battery() {
        if percent >= GNSS_DEFERRAL_PCT {
            end_gnss_deferral();
        } else if GNSS_DEFERRAL_SUSPENDED.swap(false, Ordering::Relaxed) {
            WAKE.signal(());
        }
    }
}

/// The low-battery floor as the cell's charge set it, whether or not it binds right now
#[must_use]
pub fn soc_floor() -> SocFloor {
    SocFloor::from_u8(SOC_FLOOR.load(Ordering::Relaxed))
}

/// The floor as it binds: engaged by the charge and running off the cell, so the report and panel
/// never claim a cap over a plugged-in node.
#[must_use]
pub fn soc_capping() -> SocFloor {
    if effective_source().on_battery() {
        soc_floor()
    } else {
        SocFloor::Clear
    }
}

/// Length of a status LED blink
pub const STATUS_BLINK: Duration = Duration::from_millis(20);

/// Time between blinks of a status LED, longer while the low-battery floor restricts the node
#[must_use]
pub fn status_blink_interval() -> Duration {
    match soc_capping() {
        SocFloor::Clear => Duration::from_secs(5 * 60),
        SocFloor::Battery | SocFloor::SleepListen => Duration::from_secs(30 * 60),
    }
}

/// Restart the idle timer on user input
pub fn note_activity() {
    LAST_ACTIVITY_SECS.store(uptime_secs(), Ordering::Relaxed);
    WAKE.signal(());
}

/// The idle clock as the reducer takes it. A node untouched since boot idles from boot
#[must_use]
pub fn idle() -> Idle {
    Idle {
        secs: uptime_secs().saturating_sub(LAST_ACTIVITY_SECS.load(Ordering::Relaxed)),
        after_secs: sleep_listen_secs(),
    }
}

/// Record console input, restart both idle timers and wake the power loop to update sleep
/// eligibility. Call for every received byte.
pub fn note_console_activity() {
    LAST_CONSOLE_SECS.store(uptime_secs(), Ordering::Relaxed);
    note_activity();
}

/// Seconds since the console last received a byte, counted from boot until it does
fn console_quiet_secs() -> u32 {
    uptime_secs().saturating_sub(LAST_CONSOLE_SECS.load(Ordering::Relaxed))
}

/// Whether the console has been quiet for [`CONSOLE_IDLE_SECS`]
#[must_use]
pub fn console_idle() -> bool {
    console_quiet_secs() >= CONSOLE_IDLE_SECS
}

/// Seconds until the console idle timeout expires.
/// Return `None` in a mode without MCU light sleep or after the timeout has expired.
#[must_use]
pub fn console_countdown_secs() -> Option<u32> {
    console_countdown_at(mode(), console_quiet_secs())
}

/// Remaining console idle timeout in `mode`, `None` where `mode` does not permit MCU light sleep
fn console_countdown_at(mode: PowerMode, quiet_secs: u32) -> Option<u32> {
    (light_sleep_in(mode) && quiet_secs < CONSOLE_IDLE_SECS).then(|| CONSOLE_IDLE_SECS - quiet_secs)
}

/// Uptime in seconds, saturating rather than wrapping at the 136-year mark
#[cfg(not(test))]
fn uptime_secs() -> u32 {
    u32::try_from(Instant::now().as_secs()).unwrap_or(u32::MAX)
}

/// Test uptime, advanced manually to cross timer thresholds without waiting
#[cfg(test)]
static TEST_CLOCK: AtomicU32 = AtomicU32::new(0);

#[cfg(test)]
fn uptime_secs() -> u32 {
    TEST_CLOCK.load(Ordering::Relaxed)
}

/// Request a power-off.
/// The node persists, goes as dark as its platform allows, and wakes only by reset.
/// `false` where nothing serves one, since a board that cannot resume declines.
pub fn request_power_off() -> bool {
    let served = POWER_OFF_SERVED.load(Ordering::Relaxed);
    if served {
        POWER_OFF.signal(());
    }
    served
}

/// Whether a power-off handler is registered on this board
#[must_use]
pub fn power_off_available() -> bool {
    POWER_OFF_SERVED.load(Ordering::Relaxed)
}

/// Minutes until the wake alarm of a requested timed power-off
#[cfg(feature = "rtc-wake")]
static TIMED_POWER_OFF: Signal<CriticalSectionRawMutex, core::num::NonZeroU16> = Signal::new();
/// Whether the RTC reported a valid time at its last read or write
#[cfg(feature = "rtc-wake")]
static WAKE_ALARM_READY: AtomicBool = AtomicBool::new(false);

/// Request a power-off that ends after `minutes`.
/// The RTC task sets the alarm and then calls [`request_power_off`].
/// Returns `false` where no power-off task runs.
#[cfg(feature = "rtc-wake")]
pub fn request_timed_power_off(minutes: core::num::NonZeroU16) -> bool {
    let served = power_off_available();
    if served {
        TIMED_POWER_OFF.signal(minutes);
    }
    served
}

/// Wait for a timed power-off request in the RTC task, and return its minutes
#[cfg(feature = "rtc-wake")]
pub fn wait_timed_power_off() -> impl Future<Output = core::num::NonZeroU16> {
    TIMED_POWER_OFF.wait()
}

/// Publish whether the RTC has a valid time to compare an alarm with
#[cfg(feature = "rtc-wake")]
pub fn note_wake_alarm_ready(ready: bool) {
    WAKE_ALARM_READY.store(ready, Ordering::Relaxed);
}

/// Whether the RTC has a valid time to compare an alarm with
#[cfg(feature = "rtc-wake")]
#[must_use]
pub fn wake_alarm_ready() -> bool {
    WAKE_ALARM_READY.load(Ordering::Relaxed)
}

/// Register the board power-off task to handle pending power-off requests.
/// Without an `attach_power_off` call, power-off requests are rejected.
pub fn attach_power_off() {
    POWER_OFF_SERVED.store(true, Ordering::Relaxed);
}

/// Wait until a power-off is requested.
/// The board main task awaits `wait_power_off`, runs shared shutdown preparation, and enters platform sleep.
pub async fn wait_power_off() {
    POWER_OFF.wait().await;
    #[cfg(feature = "battery-floor")]
    POWER_OFF_TAKEN.store(true, Ordering::Relaxed);
}

/// Whether the low-battery cutoff requested the pending or running power-off
#[cfg(feature = "battery-floor")]
static BATTERY_EMPTY: AtomicBool = AtomicBool::new(false);
/// Whether [`wait_power_off`] has returned a request to the power-off task
#[cfg(feature = "battery-floor")]
static POWER_OFF_TAKEN: AtomicBool = AtomicBool::new(false);

/// Request the power-off of the low-battery cutoff, which ends in the low-battery hold instead of the platform sleep.
/// A power-off that is already requested or running ends in the platform sleep.
/// Returns `false` where no power-off task runs.
#[cfg(feature = "battery-floor")]
pub fn request_battery_cutoff() -> bool {
    let served = power_off_available();
    if served && !POWER_OFF_TAKEN.load(Ordering::Relaxed) && !POWER_OFF.signaled() {
        BATTERY_EMPTY.store(true, Ordering::Relaxed);
        POWER_OFF.signal(());
    }
    served
}

/// Whether the low-battery cutoff requested the pending or running power-off, which ends in the low-battery hold
#[cfg(feature = "battery-floor")]
#[must_use]
pub fn battery_empty() -> bool {
    BATTERY_EMPTY.load(Ordering::Relaxed)
}

/// Text on the display before the shutdown of the low-battery cutoff
#[cfg(feature = "battery-floor")]
pub const BATTERY_EMPTY_TEXT: &str = "Battery empty: powering off";

/// Claim the power-off request with [`attach_power_off`], wait for it, and log the power-off
pub async fn serve_power_off() {
    attach_power_off();
    wait_power_off().await;
    defmt::info!("powering off");
}

/// Mark the board as standing by in place of powering off so the MCU can sleep between events
/// regardless of power mode, console state, or display activity.
pub fn note_standby() {
    STANDBY.store(true, Ordering::Relaxed);
    publish_may_sleep();
}

/// Restore persisted power and GNSS settings from a config store.
/// Call `apply_power_settings` before spawning the power loop so the initial power mode uses the stored values.
/// Boards with a display load power settings from UI preferences and do not call `apply_power_settings`.
pub fn apply_power_settings(settings: &[NodeSetting]) {
    for setting in settings {
        match setting {
            NodeSetting::PowerPolicy(byte) => set_power_policy(PowerPolicy::from_u8(*byte)),
            NodeSetting::SleepListenSecs(secs) => set_sleep_listen_secs(*secs),
            NodeSetting::GnssFixIntervalSecs(secs) => set_gnss_fix_interval_secs(*secs),
            NodeSetting::GnssUserOff(off) => restore_gnss_user_off(*off),
            _ => {}
        }
    }
    apply_gnss_acquisition_settings(settings);
    crate::usb_data::restore(settings);
}

/// Applies and persists a power policy.
/// Panel boards route the setting into UI preferences, which the UI loop feeds back every pass.
/// Updating only the live value would be reverted within a frame.
/// Headless boards write a config record.
/// Both paths update the live value before returning, so immediate readback reports the requested
/// policy.
pub fn store_power_policy(policy: PowerPolicy) {
    set_power_policy(policy);
    keep_setting(NodeSetting::PowerPolicy(policy.as_u8()));
}

/// Set the idle threshold and keep it, the same way [`store_power_policy`] keeps the policy
pub fn store_sleep_listen_secs(secs: Option<NonZeroU32>) {
    set_sleep_listen_secs(secs);
    keep_setting(NodeSetting::SleepListenSecs(secs));
}

/// Set the fix interval and keep it, the same way [`store_power_policy`] keeps the policy
pub fn store_gnss_fix_interval_secs(secs: Option<NonZeroU32>) {
    set_gnss_fix_interval_secs(secs);
    keep_setting(NodeSetting::GnssFixIntervalSecs(secs));
}

/// Persists a setting already applied to live state.
/// Panel hooks route it to the panel's store, and otherwise it is written to the config store.
fn keep_setting(setting: NodeSetting) {
    if !hooks().route_setting(&setting) {
        persist_setting(setting);
    }
}

/// File a setting in the config store, the same record a companion `Configure` would leave.
/// A board with no store keeps nothing, so its settings apply live and reset to default on the next boot.
fn persist_setting(setting: NodeSetting) {
    if !crate::flash_store::store_mounted() {
        return;
    }
    if let Some(record) = crate::records::ConfigRecord::from_setting(&setting) {
        crate::flash_store::persist_config(record);
    }
}

/// Whether a setting set now survives a reboot, which is true only where a config store holds it
#[must_use]
pub fn settings_persist() -> bool {
    crate::flash_store::store_mounted()
}

/// The period for `cadence` in the current power mode, with [`Beat`] for periodic loops
#[must_use]
pub fn period(cadence: Cadence) -> Duration {
    Duration::from_millis(u64::from(cadence.period_ms(mode())))
}

/// A periodic deadline whose period follows the power mode, instead of a `Ticker` whose period is fixed at build: one
/// waiting on a 120-second tick does not wake when the node does.
/// The mode is read as each period is scheduled, so a change takes effect from the next tick.
pub struct Beat {
    cadence: Cadence,
    next: Instant,
}

impl Beat {
    /// A beat due one period from now
    #[must_use]
    pub fn new(cadence: Cadence) -> Beat {
        let mut beat = Beat {
            cadence,
            next: Instant::now(),
        };
        beat.arm();
        beat
    }

    /// Wait for the next beat, then arm the one after.
    /// Safe to drop: a beat lost to a sibling `select` arm keeps its deadline rather than restarting.
    pub async fn next(&mut self) {
        Timer::at(self.next).await;
        self.arm();
    }

    /// Arm the next deadline at the current mode's period.
    /// A missed period is not made up: the deadline moves forward from now rather than firing repeatedly to catch up.
    fn arm(&mut self) {
        self.next = Instant::now() + period(self.cadence);
    }
}

/// Advertising mode of the companion in the current power mode.
/// Each stack maps it to its own parameters: TrouBLE stops advertising at `Minimal`, and SoftDevice slows its interval
/// instead so a screenless node is still reachable.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AdvertisingLevel {
    /// The configured interval
    Normal,
    /// Stretched, still discoverable without a wait a user would notice
    Stretched,
    /// As little as the stack can advertise and still be reachable
    Minimal,
}

impl From<PowerMode> for AdvertisingLevel {
    fn from(mode: PowerMode) -> AdvertisingLevel {
        match mode {
            PowerMode::Full => AdvertisingLevel::Normal,
            PowerMode::Battery => AdvertisingLevel::Stretched,
            PowerMode::SleepListen => AdvertisingLevel::Minimal,
        }
    }
}

/// Advertising level for the current power mode.
/// The BLE host re-reads it after [`wait_advertising_change`].
#[must_use]
pub fn advertising_level() -> AdvertisingLevel {
    AdvertisingLevel::from(mode())
}

/// Time a node running on its cell keeps an idle Wi-Fi association before dropping it.
/// The associated radio draws more than the rest of an idle handheld, so a node no one is using drops the link rather
/// than draining the cell with it.
pub const WIFI_IDLE_HOLD_SECS: u32 = 30 * 60;

/// Whether a board's persistent Wi-Fi link should be associated now.
/// Kept while plugged in, dropped at once in SleepListen, and kept on the cell until the node has been idle
/// [`WIFI_IDLE_HOLD_SECS`] or while a [`LinkHold`] or an [`AssociationHold`] is active.
/// A board with no sensed cell runs in Full, where only a selected wired link drops the Wi-Fi link.
#[must_use]
pub fn wifi_link_held() -> bool {
    !wired_link() && wifi_held(mode(), idle().secs)
}

/// [`wifi_link_held`] in `mode` after `idle_secs`, without the wired link.
/// After the Wi-Fi shutdown on assumed battery operation, only a [`LinkHold`] in Battery mode keeps the link, with no
/// [`WIFI_IDLE_HOLD_SECS`].
fn wifi_held(mode: PowerMode, idle_secs: u32) -> bool {
    #[cfg(feature = "battery-assume")]
    if WifiShutdown::current() == WifiShutdown::Complete {
        return mode != PowerMode::SleepListen && link_hold_taken();
    }
    wifi_held_at(mode, idle_secs, link_hold_taken(), association_hold_taken())
}

/// Whether the network stack uses the wired link of a board that also has Wi-Fi
static WIRED_LINK: AtomicBool = AtomicBool::new(false);

/// Whether the network stack uses the wired link, `false` on a board without one
#[must_use]
pub fn wired_link() -> bool {
    WIRED_LINK.load(Ordering::Relaxed)
}

/// Whether Wi-Fi connection attempts are paused
#[cfg(feature = "voice-call")]
static WIFI_ATTEMPTS_PAUSED: AtomicBool = AtomicBool::new(false);

/// Pause or resume Wi-Fi connection attempts, scans and surveys, and signal the Wi-Fi link task.
/// An established association is kept during a pause.
#[cfg(feature = "voice-call")]
pub fn pause_wifi_attempts(paused: bool) {
    if WIFI_ATTEMPTS_PAUSED.swap(paused, Ordering::Relaxed) != paused {
        NET_CHANGED.signal(());
    }
}

/// Whether Wi-Fi connection attempts, scans and surveys are paused, always `false` in a build without voice calls
#[must_use]
pub fn wifi_attempts_paused() -> bool {
    #[cfg(feature = "voice-call")]
    return WIFI_ATTEMPTS_PAUSED.load(Ordering::Relaxed);
    #[cfg(not(feature = "voice-call"))]
    false
}

/// Record whether the network stack uses the wired link, and signal the Wi-Fi link task
pub fn set_wired_link(selected: bool) {
    WIRED_LINK.store(selected, Ordering::Relaxed);
    NET_CHANGED.signal(());
}

/// The pure decision behind [`wifi_link_held`].
/// A hold has no effect in SleepListen, where the clocks stop and no transfer can run.
const fn wifi_held_at(mode: PowerMode, idle_secs: u32, link_hold: bool, association_hold: bool) -> bool {
    match mode {
        PowerMode::Full => true,
        PowerMode::Battery => link_hold || association_hold || idle_secs < WIFI_IDLE_HOLD_SECS,
        PowerMode::SleepListen => false,
    }
}

/// Whether an associated Wi-Fi station should run in modem power save now.
/// True in Battery mode without an active [`LinkHold`], so a transfer runs with the receiver on.
/// A board with no sensed cell runs in Full and so never enters power save.
#[must_use]
pub fn wifi_power_save() -> bool {
    wifi_power_save_at(mode(), link_hold_taken())
}

/// The pure decision behind [`wifi_power_save`].
/// False in SleepListen, where [`wifi_held_at`] drops the link.
const fn wifi_power_save_at(mode: PowerMode, hold_taken: bool) -> bool {
    matches!(mode, PowerMode::Battery) && !hold_taken
}

/// Seconds until an idling battery node drops its held Wi-Fi link, or `None` where the mode is not counting toward a
/// drop.
/// The loop arms a timer for it, so the link falls at the threshold rather than on the next unrelated wake.
const fn wifi_hold_countdown_secs(mode: PowerMode, idle_secs: u32) -> Option<u32> {
    match mode {
        PowerMode::Battery if idle_secs < WIFI_IDLE_HOLD_SECS => Some(WIFI_IDLE_HOLD_SECS - idle_secs),
        _ => None,
    }
}

/// A receiver driver that queues its power requests, as the power loop and the console reach it
pub trait GnssControl: Sync {
    /// Queue a receiver power down or up without waiting, reporting whether the request was queued
    fn request_power(&self, on: bool) -> bool;

    /// Whether the receiver is running
    fn running(&self) -> bool;

    /// Whether the fitted receiver can be stopped. One with no standby lever runs as requested
    fn standby_control(&self) -> bool;
}

/// Switch that turns the board's receiver off and on, since a stopped receiver is most of what
/// SleepListen saves.
/// It is either a driver's request queue or a pair of calls into a board task.
#[derive(Clone, Copy)]
pub enum GnssSwitch {
    /// A driver that queues its requests
    Control(&'static dyn GnssControl),
    /// A board-owned receiver controlled via stop and resume callbacks
    Board { stop: fn(), resume: fn() },
}

impl GnssSwitch {
    /// Request the GNSS receiver off or on, returning whether the request was queued.
    /// Returns without blocking because the power loop invokes `set` while publishing the shared power mode.
    /// A `false` return indicates a full queue, so the caller records the missed transition.
    fn set(&self, on: bool) -> bool {
        if on && gnss_user_off() {
            return true;
        }
        self.drive(on)
    }

    /// Same as [`set`](Self::set) without the operator's hold, used by a one-off acquisition
    fn drive(&self, on: bool) -> bool {
        match self {
            GnssSwitch::Control(control) => control.request_power(on),
            // The signal coalesces requests, so sending one cannot fail
            GnssSwitch::Board { stop, resume } => {
                if on {
                    resume();
                } else {
                    stop();
                }
                true
            }
        }
    }

    /// Whether there is a running receiver to stop, since stopping a stopped receiver is harmless
    fn running(&self) -> bool {
        if gnss_user_off() {
            return false;
        }
        match self {
            GnssSwitch::Control(control) => control.running(),
            GnssSwitch::Board { .. } => true,
        }
    }
}

/// The board's receiver switch, copied in when the power loop starts so the console reaches the
/// same lever the loop drives.
static GNSS_SWITCH: BlockingMutex<CriticalSectionRawMutex, Cell<Option<GnssSwitch>>> =
    BlockingMutex::new(Cell::new(None));

/// Set while the operator holds the receiver off.
/// Neither a wake out of SleepListen nor a timed wake starts it until the operator does.
static GNSS_USER_OFF: AtomicBool = AtomicBool::new(false);

/// Set on a board with a physical GNSS power switch, which overrides software power controls
static GNSS_PHYSICAL_SWITCH: AtomicBool = AtomicBool::new(false);

/// Declare that a switch on the case controls the receiver, so the stored hold, the console's receiver command and the
/// panel's switch leave it alone.
/// Call at boot, before the UI or the power loop starts.
pub fn declare_gnss_physical_switch() {
    GNSS_PHYSICAL_SWITCH.store(true, Ordering::Relaxed);
}

/// Whether a switch on the case controls the receiver
#[must_use]
pub fn gnss_physical_switch() -> bool {
    GNSS_PHYSICAL_SWITCH.load(Ordering::Relaxed)
}

/// Result of an operator's receiver switch
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GnssToggle {
    /// The receiver was stopped or started
    Taken,
    /// The receiver's request queue was full, so nothing changed
    QueueFull,
    /// The board has no receiver
    NoReceiver,
    /// The fitted receiver has no standby control and is always powered
    NoStandby,
    /// A switch on the case controls the receiver, so nothing changed
    PhysicalSwitch,
}

/// Whether the operator holds the receiver off.
/// Never on a board whose case switch controls it, whatever an earlier image stored.
#[must_use]
pub fn gnss_user_off() -> bool {
    GNSS_USER_OFF.load(Ordering::Relaxed) && !gnss_physical_switch()
}

/// Charge percentage on battery that ends the GNSS deferral after a low-battery hold
pub const GNSS_DEFERRAL_PCT: u8 = 50;

/// Callback that clears the retained GNSS deferral, `None` without a deferral
#[cfg(feature = "battery-floor")]
static GNSS_DEFERRAL: BlockingMutex<CriticalSectionRawMutex, Cell<Option<fn()>>> = BlockingMutex::new(Cell::new(None));

/// Set by external power, and cleared by the first battery reading under [`GNSS_DEFERRAL_PCT`] after it is disconnected
#[cfg(feature = "battery-floor")]
static GNSS_DEFERRAL_SUSPENDED: AtomicBool = AtomicBool::new(false);

/// Defer the receiver after a low-battery hold until the charge on battery reaches [`GNSS_DEFERRAL_PCT`], the operator
/// starts the receiver or the battery floor is turned off.
/// `clear` erases the deferral from retained RAM and is called when the deferral ends.
/// Called at boot, before the power loop starts.
#[cfg(feature = "battery-floor")]
pub fn defer_gnss(clear: fn()) {
    GNSS_DEFERRAL.lock(|cell| cell.set(Some(clear)));
}

/// End the GNSS deferral, if there is one
#[cfg(feature = "battery-floor")]
pub(crate) fn end_gnss_deferral() {
    if let Some(clear) = GNSS_DEFERRAL.lock(Cell::take) {
        clear();
        defmt::info!("power: GNSS deferral ended");
        WAKE.signal(());
    }
}

/// Whether the receiver is off until the battery is charged after a low-battery hold.
/// External power suspends the deferral until a battery reading after it is disconnected.
/// A receiver without standby control is never deferred.
#[must_use]
pub fn gnss_deferred() -> bool {
    #[cfg(feature = "battery-floor")]
    let deferred = GNSS_DEFERRAL.lock(Cell::get).is_some()
        && !GNSS_DEFERRAL_SUSPENDED.load(Ordering::Relaxed)
        && gnss_switch().is_some_and(gnss_standby_control);
    #[cfg(not(feature = "battery-floor"))]
    let deferred = false;
    deferred
}

/// Whether the receiver may start at boot, or must wait for a request because it is deferred.
/// With a deferral this waits for the first pass of the power loop, which requests the start once the deferral ends.
pub async fn gnss_starts_at_boot() -> bool {
    #[cfg(feature = "battery-floor")]
    while GNSS_DEFERRAL.lock(Cell::get).is_some() && gnss_switch().is_none() {
        Timer::after_millis(100).await;
    }
    !gnss_deferred()
}

/// Stop the receiver and hold it off for the operator, or lift the hold and start it.
/// The power loop starts a receiver that it stopped, so the acquisition window opens with the receiver.
pub fn set_gnss_user_off(off: bool) -> GnssToggle {
    if gnss_physical_switch() {
        return GnssToggle::PhysicalSwitch;
    }
    let Some(switch) = gnss_switch() else {
        return GnssToggle::NoReceiver;
    };
    if !gnss_standby_control(switch) {
        // A receiver that cannot be stopped runs whatever is requested, so only an off fails
        return if off { GnssToggle::NoStandby } else { GnssToggle::Taken };
    }
    let was = GNSS_USER_OFF.swap(off, Ordering::Relaxed);
    let loop_starts = !off && GNSS_LOOP_STOPPED.load(Ordering::Relaxed);
    let taken = loop_starts || switch.set(!off);
    if taken {
        GNSS_ONCE.store(loop_starts, Ordering::Relaxed);
        reset_gnss_backoff();
    } else {
        GNSS_USER_OFF.store(was, Ordering::Relaxed);
    }
    #[cfg(feature = "battery-floor")]
    if taken && !off {
        end_gnss_deferral();
    }
    WAKE.signal(());
    if taken {
        GnssToggle::Taken
    } else {
        GnssToggle::QueueFull
    }
}

/// Apply and persist the user GNSS power-off state when accepted by the receiver switch
pub fn store_gnss_user_off(off: bool) -> GnssToggle {
    let toggle = set_gnss_user_off(off);
    if toggle == GnssToggle::Taken {
        keep_setting(NodeSetting::GnssUserOff(off));
    }
    toggle
}

/// Set when a boot-restored GNSS power-off state is waiting for the power loop to stop the receiver
static GNSS_RESTORED_STOP: AtomicBool = AtomicBool::new(false);

/// Restore the saved GNSS power-off state at boot and wake the power loop to stop the receiver
pub fn restore_gnss_user_off(off: bool) {
    if !off {
        return;
    }
    GNSS_USER_OFF.store(true, Ordering::Relaxed);
    GNSS_RESTORED_STOP.store(true, Ordering::Relaxed);
    WAKE.signal(());
}

/// Stop the GNSS receiver when a power-off state was restored at boot, returning a retry delay if
/// the receiver is busy.
fn stop_restored_hold(channels: &PowerChannels) -> Option<Duration> {
    if !GNSS_RESTORED_STOP.load(Ordering::Relaxed) {
        return None;
    }
    if let Some(gnss) = channels.gnss
        && gnss_user_off()
    {
        if !gnss_standby_control(gnss) {
            // Clear the power-off state if the receiver does not support standby
            GNSS_USER_OFF.store(false, Ordering::Relaxed);
        } else if gnss.set(false) {
            defmt::info!("power: GNSS receiver powered off from saved setting");
        } else {
            defmt::warn!("power: GNSS stop request failed, retrying");
            return Some(GNSS_RETRY);
        }
    }
    GNSS_RESTORED_STOP.store(false, Ordering::Relaxed);
    None
}

/// The board's receiver switch, `None` on a board with no receiver
#[must_use]
pub fn gnss_switch() -> Option<GnssSwitch> {
    GNSS_SWITCH.lock(Cell::get)
}

/// Whether the switch supports GNSS standby (board callbacks always support it)
fn gnss_standby_control(switch: GnssSwitch) -> bool {
    match switch {
        GnssSwitch::Control(control) => control.standby_control(),
        GnssSwitch::Board { .. } => true,
    }
}

/// Board callbacks invoked on power-mode changes. The default has no callbacks
#[derive(Default)]
pub struct PowerChannels {
    /// Switch that stops the receiver for SleepListen and wakes it afterward, where the board has one.
    /// The receiver is woken only if this loop stopped it.
    pub gnss: Option<GnssSwitch>,
}

/// Reconcile the active power mode with the configured policy and apply transitions
pub async fn power_loop(channels: PowerChannels) -> ! {
    GNSS_SWITCH.lock(|held| held.set(channels.gnss));
    let mut gnss_hold = GnssHold::Free;
    let mut link_held = wifi_held(mode(), idle().secs);
    let mut wifi_power_save = wifi_power_save_at(mode(), link_hold_taken());
    #[cfg(feature = "battery-assume")]
    let mut assumed = false;
    #[cfg(feature = "battery-assume")]
    let mut report_deadline = None;
    loop {
        let policy = power_policy();
        let source = effective_source();
        let idle = idle();
        let want = effective_mode(policy, source, idle, soc_floor());
        let from = mode();
        #[cfg(feature = "battery-assume")]
        let report_due = reconcile_wifi_shutdown(want, &mut report_deadline);
        #[cfg(not(feature = "battery-assume"))]
        let report_due: Option<Duration> = None;
        // Keep the current mode while the Wi-Fi shutdown is pending, since SleepListen drops the link at once
        #[cfg(feature = "battery-assume")]
        let want = if WifiShutdown::current() == WifiShutdown::Pending {
            from
        } else {
            want
        };
        if want != from {
            MODE.store(want.as_u8(), Ordering::Relaxed);
            CHANGED.iter().for_each(|changed| changed.signal(()));
            ADV_CHANGED.signal(());
            UI_POWER_CHANGED.signal(());
            apply(from, want);
        }
        // Every pass, not only on a change: a request the receiver's full queue rejected is resent
        // on the next wake, and a stopped receiver is woken for a fix on its cadence.
        let now = Instant::now();
        let gnss_due = reconcile_gnss(&channels, want, &mut gnss_hold, now);
        let gnss_stopped = matches!(gnss_hold, GnssHold::Stopped { .. });
        GNSS_LOOP_STOPPED.store(gnss_stopped, Ordering::Relaxed);
        // At least 1, since 0 stands for no scheduled acquisition
        let next = gnss_due
            .filter(|_| gnss_stopped)
            .map_or(0, |due| (now + due).as_secs().max(1));
        GNSS_NEXT_SECS.store(u32::try_from(next).unwrap_or(0), Ordering::Relaxed);
        let restored_due = stop_restored_hold(&channels);
        // After `apply` and the receiver, so tasks waiting on it see the panel decision that came
        // with the mode and both edges of a fix window.
        publish_may_sleep();
        // Signal the Wi-Fi link task when the hold decision or the power-save decision changes
        let now_held = wifi_held(want, idle.secs);
        let now_power_save = wifi_power_save_at(want, link_hold_taken());
        if now_held != link_held || now_power_save != wifi_power_save {
            link_held = now_held;
            wifi_power_save = now_power_save;
            NET_CHANGED.signal(());
        }
        // Signal the Wi-Fi link task as well when only the power source changes, since assumed battery operation blocks
        // its beacon time sweeps.
        #[cfg(feature = "battery-assume")]
        if battery_assumed() != assumed {
            assumed = !assumed;
            NET_CHANGED.signal(());
        }
        // Idle deadlines and the receiver's requests require timed wakeups.
        // Other input changes signal WAKE.
        // Wait until the earliest deadline that can change the mode, Wi-Fi hold, receiver or sleep eligibility.
        let wait = [
            idle_countdown_secs(policy, source, idle),
            wifi_hold_countdown_secs(want, idle.secs),
            console_countdown_at(want, console_quiet_secs()),
            panel_busy_countdown_secs(),
        ]
        .into_iter()
        .flatten()
        .map(|secs| Duration::from_secs(u64::from(secs)))
        .chain(gnss_due)
        .chain(restored_due)
        .chain(report_due)
        .min();
        match wait {
            Some(wait) => {
                let _ = select(WAKE.wait(), Timer::after(wait)).await;
            }
            None => WAKE.wait().await,
        }
    }
}

/// Apply display state changes when entering or leaving SleepListen
fn apply(from: PowerMode, to: PowerMode) {
    if to == PowerMode::SleepListen {
        hooks().note_screen(false);
    } else if from == PowerMode::SleepListen {
        // Wake the display when leaving SleepListen, since a policy change produces no input event
        hooks().note_screen(true);
    }
}

/// Receiver state this loop caused, so it restarts only a receiver it stopped
#[derive(Copy, Clone)]
enum GnssHold {
    /// No loop hold active: the receiver runs, or the user switched it off
    Free,
    /// Stopped by this loop at `since`, which the fix cadence counts from
    Stopped { since: Instant },
    /// Woken by this loop at `since` for one fix, stopped again once it settles or the window
    /// closes.
    /// `once` marks a one-off acquisition window, which closes by its own rule whatever
    /// the mode. `first_fix` is when the window's first fix arrived, which the settle counts from.
    Window {
        since: Instant,
        once: bool,
        first_fix: Option<Instant>,
    },
}

/// Reconcile GNSS receiver power with the current mode and periodic settings.
/// Called every pass, not only on transitions, because a full request queue requires a retry on the next pass.
/// Only a receiver stopped by this loop is woken by it, so a receiver turned off by the user is powered only during a
/// one-off acquisition.
/// A stopped receiver is woken every fix interval for one fix in SleepListen and whenever periodic mode is active.
/// External power keeps the receiver running in every mode unless the operator set a period, so it disciplines the
/// clock and collects navigation data, and periodic stops resume once external power is removed.
/// While [`gnss_deferred`] returns `true`, the receiver runs only for one-off acquisitions and calibration sessions.
/// Return the duration until the next GNSS action is due.
fn reconcile_gnss(channels: &PowerChannels, mode: PowerMode, hold: &mut GnssHold, now: Instant) -> Option<Duration> {
    let Some(gnss) = &channels.gnss else {
        return None;
    };
    let interval = gnss_fix_interval_secs().map(|secs| Duration::from_secs(u64::from(secs.get())));
    let sleep_listen = mode == PowerMode::SleepListen;
    let supplied = on_external_power();
    let calibrating = GNSS_CALIBRATION.load(Ordering::Relaxed) && !gnss_user_off();
    // An operator period runs the cadence in every mode and on any supply.
    // External power suspends a default period and the SleepListen stops, and a calibration session suspends all three.
    let periodic = gnss_periodic() && interval.is_some();
    let deferred = gnss_deferred() && !calibrating;
    let engaged = (periodic || deferred || (sleep_listen && !supplied)) && !calibrating;
    // While `engaged` is set the receiver runs only in acquisitions, and `GNSS_WINDOW` keeps the MCU awake for those
    GNSS_SUPPLY_HOLD.store(
        (supplied || (sleep_listen && calibrating)) && !engaged && !gnss_user_off(),
        Ordering::Relaxed,
    );
    if GNSS_ONCE.swap(false, Ordering::Relaxed)
        && let Some(retry) = start_once(gnss, hold, now, deferred)
    {
        return Some(retry);
    }
    match (*hold, engaged) {
        (GnssHold::Free, false) => None,
        (GnssHold::Free, true) => {
            // The deferral also stops a receiver that its driver has not detected yet
            if !gnss.running() && (!deferred || gnss_user_off()) {
                return None;
            }
            // A running receiver under a new period takes its first acquisition now
            if periodic && !deferred {
                open_window(hold, now, false);
                return reconcile_window(gnss, hold, now, periodic, engaged, interval);
            }
            if gnss.set(false) {
                *hold = GnssHold::Stopped { since: now };
                if deferred { None } else { interval }
            } else {
                defmt::warn!("power: GNSS stop request failed, retrying");
                Some(GNSS_RETRY)
            }
        }
        (GnssHold::Stopped { .. }, false) => {
            if gnss.set(true) {
                *hold = GnssHold::Free;
                None
            } else {
                defmt::warn!("power: GNSS wake request failed, retrying");
                Some(GNSS_RETRY)
            }
        }
        (GnssHold::Stopped { since }, true) => {
            // The operator's hold and the deferral outrank the cadence, which resumes once they end
            if gnss_user_off() || deferred {
                return None;
            }
            let due = since + acquisition_gap(interval?);
            if now < due {
                return Some(due.saturating_duration_since(now));
            }
            if gnss.set(true) {
                open_window(hold, now, false);
                defmt::info!("power: waking GNSS receiver for periodic fix");
                reconcile_window(gnss, hold, now, periodic, engaged, interval)
            } else {
                defmt::warn!("power: GNSS wake request failed, retrying");
                Some(GNSS_RETRY)
            }
        }
        (GnssHold::Window { once: false, .. }, true) if deferred && !gnss_user_off() => {
            if gnss.set(false) {
                close_window(hold, GnssHold::Stopped { since: now });
                None
            } else {
                defmt::warn!("power: GNSS stop request failed, retrying");
                Some(GNSS_RETRY)
            }
        }
        (GnssHold::Window { .. }, _) => reconcile_window(gnss, hold, now, periodic, engaged, interval),
    }
}

/// Open a one-off acquisition, returning a retry delay where the receiver's full queue rejected the
/// wake. A running receiver or an open window is already acquiring, so nothing changes.
fn start_once(gnss: &GnssSwitch, hold: &mut GnssHold, now: Instant, deferred: bool) -> Option<Duration> {
    let once = match *hold {
        GnssHold::Window { .. } => return None,
        GnssHold::Stopped { .. } => gnss_user_off() || deferred,
        GnssHold::Free if gnss_user_off() || deferred => true,
        GnssHold::Free => return None,
    };
    if gnss.drive(true) {
        open_window(hold, now, once);
        defmt::info!("power: waking GNSS receiver for one acquisition");
        None
    } else {
        GNSS_ONCE.store(true, Ordering::Relaxed);
        defmt::warn!("power: GNSS wake request failed, retrying");
        Some(GNSS_RETRY)
    }
}

fn open_window(hold: &mut GnssHold, now: Instant, once: bool) {
    GNSS_WINDOW.store(true, Ordering::Relaxed);
    GNSS_ONCE_ACTIVE.store(once, Ordering::Relaxed);
    *hold = GnssHold::Window {
        since: now,
        once,
        first_fix: None,
    };
}

fn close_window(hold: &mut GnssHold, next: GnssHold) {
    GNSS_WINDOW.store(false, Ordering::Relaxed);
    GNSS_ONCE_ACTIVE.store(false, Ordering::Relaxed);
    *hold = next;
}

/// Search time of a window.
/// A one-off or operator-periodic acquisition gets the acquisition timeout, or the first-fix limit until this boot's
/// first fix, and the sleep-listen cadence gets its own window.
fn window_limit(once: bool, periodic: bool) -> Option<Duration> {
    if !once && !periodic {
        return Some(GNSS_FIX_WINDOW);
    }
    if !once && crate::position::fixed_at().is_none() {
        let secs = gnss_first_fix_secs();
        return (secs != 0).then(|| Duration::from_secs(u64::from(secs)));
    }
    Some(GNSS_ACQUISITION_TIMEOUT)
}

/// Time from the end of an acquisition to the next one, applying [`GNSS_BACKOFF_SECS`] before the first fix.
/// An explicit operator `interval` is used whenever it is longer than the back-off step.
fn acquisition_gap(interval: Duration) -> Duration {
    let misses = usize::from(GNSS_MISSES.load(Ordering::Relaxed));
    let interval_set = GNSS_INTERVAL_SET.load(Ordering::Relaxed);
    let searching = GNSS_BACKOFF.load(Ordering::Relaxed) && crate::position::fixed_at().is_none();
    if !searching || (interval_set && misses == 0) {
        return interval;
    }
    let secs = GNSS_BACKOFF_SECS
        .get(misses.saturating_sub(1))
        .or(GNSS_BACKOFF_SECS.last());
    let step = Duration::from_secs(secs.map_or(0, |&secs| u64::from(secs)));
    if interval_set { interval.max(step) } else { step }
}

/// Close the open window once its fix settles or its timeout expires, stopping the receiver when required by periodic
/// mode or user power-off.
/// A fix settles once it is 3D, any pending clock sync has completed, and it uses at least [`GNSS_SETTLE_SATS`] or
/// [`GNSS_FIX_SETTLE`] has elapsed.
fn reconcile_window(
    gnss: &GnssSwitch,
    hold: &mut GnssHold,
    now: Instant,
    periodic: bool,
    engaged: bool,
    interval: Option<Duration>,
) -> Option<Duration> {
    let GnssHold::Window { since, once, first_fix } = *hold else {
        return None;
    };
    if !once && !engaged {
        // Leave the receiver awake when leaving periodic fix mode or plugged in during a window
        close_window(hold, GnssHold::Free);
        return None;
    }
    if !once && gnss_user_off() {
        // The operator stopped it mid-window, and the cadence resumes once the hold lifts
        close_window(hold, GnssHold::Stopped { since: now });
        return None;
    }
    let first_fix = first_fix.or_else(|| crate::position::fixed_at().filter(|at| *at > since));
    *hold = GnssHold::Window { since, once, first_fix };
    let closes = window_limit(once, periodic).map(|limit| since + limit);
    let (fix_kind, sats_used) = gnss_solution();
    let mut settles = None;
    let settled = match first_fix {
        Some(first) if fix_kind >= 3 && !crate::wall_clock::gnss_sync_pending() => {
            let at = first + GNSS_FIX_SETTLE;
            settles = Some(at);
            sats_used >= GNSS_SETTLE_SATS || now >= at
        }
        // A 2D fix holds the receiver up for a 3D one, which the next fix's wake looks for
        _ => false,
    };
    let timed_out = closes.is_some_and(|at| now >= at);
    if !settled && !timed_out {
        return [settles, closes]
            .into_iter()
            .flatten()
            .min()
            .map(|at| at.saturating_duration_since(now));
    }
    // Closing a one-off window leaves a receiver the operator has since switched on powered
    if !engaged && !gnss_user_off() {
        close_window(hold, GnssHold::Free);
        return None;
    }
    if gnss.drive(false) {
        close_window(
            hold,
            if engaged {
                GnssHold::Stopped { since: now }
            } else {
                GnssHold::Free
            },
        );
        defmt::info!(
            "power: {}, stopping GNSS receiver",
            if settled {
                "fix acquired"
            } else {
                "acquisition timed out"
            }
        );
        if first_fix.is_some() {
            reset_gnss_backoff();
        } else if periodic && !once && GNSS_BACKOFF.load(Ordering::Relaxed) && crate::position::fixed_at().is_none() {
            GNSS_MISSES.store(GNSS_MISSES.load(Ordering::Relaxed).saturating_add(1), Ordering::Relaxed);
        }
        let gap = interval.filter(|_| engaged).map(acquisition_gap);
        if let Some(gap) = gap {
            defmt::info!("power: next GNSS acquisition in {=u64} s", gap.as_secs());
        }
        gap
    } else {
        defmt::warn!("power: GNSS stop request failed, retrying");
        Some(GNSS_RETRY)
    }
}

/// Serialises tests that mutate the process-global settings: each holds [`test_guard`] for its
/// duration.
/// A spin-lock keeps it no_std-clean, freed on drop so a panic never wedges the other.
#[cfg(any(test, feature = "test-support"))]
static TEST_LOCKED: portable_atomic::AtomicBool = portable_atomic::AtomicBool::new(false);

/// RAII holder for the shared test lock, releasing it on drop
#[cfg(any(test, feature = "test-support"))]
pub struct TestGuard;

#[cfg(any(test, feature = "test-support"))]
impl Drop for TestGuard {
    fn drop(&mut self) {
        TEST_LOCKED.store(false, Ordering::Release);
    }
}

/// Acquires the shared test lock, spinning until it is free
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

/// Whether the loop was woken since the last look, for tests outside this module
#[cfg(any(test, feature = "test-support"))]
#[allow(dead_code, reason = "only the tests of crates that build this file in call it")]
pub fn take_wake_for_test() -> bool {
    WAKE.try_take().is_some()
}

/// Resets the settings to fresh-boot state, under the guard, except `POWER_OFF_SERVED`, which is
/// sticky once attached.
#[cfg(test)]
pub(crate) fn reset_for_test() {
    MODE.store(PowerMode::Full.as_u8(), Ordering::Relaxed);
    POLICY.store(PowerPolicy::Auto.as_u8(), Ordering::Relaxed);
    SOURCE.store(PowerSource::Unknown.as_u8(), Ordering::Relaxed);
    SLEEP_LISTEN_SECS.store(DEFAULT_SLEEP_LISTEN_SECS.get(), Ordering::Relaxed);
    GNSS_FIX_INTERVAL_SECS.store(DEFAULT_GNSS_FIX_INTERVAL_SECS.get(), Ordering::Relaxed);
    GNSS_WINDOW.store(false, Ordering::Relaxed);
    GNSS_PERIODIC.store(false, Ordering::Relaxed);
    GNSS_INTERVAL_SET.store(false, Ordering::Relaxed);
    GNSS_FIRST_FIX_SECS.store(DEFAULT_GNSS_FIRST_FIX_SECS, Ordering::Relaxed);
    GNSS_BACKOFF.store(false, Ordering::Relaxed);
    GNSS_MISSES.store(0, Ordering::Relaxed);
    GNSS_NEXT_SECS.store(0, Ordering::Relaxed);
    GNSS_ONCE.store(false, Ordering::Relaxed);
    GNSS_ONCE_ACTIVE.store(false, Ordering::Relaxed);
    GNSS_LOOP_STOPPED.store(false, Ordering::Relaxed);
    GNSS_CALIBRATION.store(false, Ordering::Relaxed);
    GNSS_HW_OFF.store(false, Ordering::Relaxed);
    GNSS_SOLUTION.store(0, Ordering::Relaxed);
    GNSS_SUPPLY_HOLD.store(false, Ordering::Relaxed);
    SOC_FLOOR.store(SocFloor::Clear.as_u8(), Ordering::Relaxed);
    TEST_CLOCK.store(0, Ordering::Relaxed);
    LAST_ACTIVITY_SECS.store(0, Ordering::Relaxed);
    LAST_CONSOLE_SECS.store(0, Ordering::Relaxed);
    SUPPLY_SENSE.store(SupplySense::Sensed.as_u8(), Ordering::Relaxed);
    #[cfg(feature = "battery-assume")]
    ASSUMED_EXTERNAL.store(false, Ordering::Relaxed);
    USB_HOST.store(false, Ordering::Relaxed);
    CONSOLE_SUSPENDED.store(false, Ordering::Relaxed);
    BATTERY_LIGHT_SLEEP.store(false, Ordering::Relaxed);
    SLOW_CPU_BOARD.store(false, Ordering::Relaxed);
    #[cfg(feature = "battery-assume")]
    WifiShutdown::Inactive.publish();
    #[cfg(feature = "battery-floor")]
    BATTERY_EMPTY.store(false, Ordering::Relaxed);
    #[cfg(feature = "battery-floor")]
    POWER_OFF_TAKEN.store(false, Ordering::Relaxed);
    #[cfg(feature = "battery-floor")]
    GNSS_DEFERRAL.lock(|cell| cell.set(None));
    #[cfg(feature = "battery-floor")]
    GNSS_DEFERRAL_SUSPENDED.store(false, Ordering::Relaxed);
    WAKE.reset();
    CHANGED.iter().for_each(Signal::reset);
    ADV_CHANGED.reset();
    NET_CHANGED.reset();
    UI_POWER_CHANGED.reset();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Everything the settings publish, in one pass under the guard
    #[test]
    fn settings_wake_loop() {
        let _guard = test_guard();
        reset_for_test();
        assert_eq!(mode(), PowerMode::Full, "a node boots unrestricted");
        assert_eq!(power_policy(), PowerPolicy::Auto);
        assert_eq!(power_source(), PowerSource::Unknown);
        assert_eq!(sleep_listen_secs(), Some(DEFAULT_SLEEP_LISTEN_SECS));

        set_power_policy(PowerPolicy::Battery);
        assert_eq!(power_policy(), PowerPolicy::Battery);
        assert!(WAKE.try_take().is_some(), "a policy change wakes the loop");

        note_power_source(PowerSource::Charging);
        assert_eq!(power_source(), PowerSource::Charging);
        assert!(WAKE.try_take().is_some(), "a supply change wakes the loop");

        set_sleep_listen_secs(NonZeroU32::new(60));
        assert_eq!(sleep_listen_secs(), NonZeroU32::new(60));
        assert!(WAKE.try_take().is_some(), "a new threshold wakes the loop");

        // The idle clock counts from boot until the first activity
        assert_eq!(
            idle().after_secs,
            NonZeroU32::new(60),
            "the idle state includes the configured threshold"
        );
        note_activity();
        assert_eq!(idle().secs, 0, "activity restarts the clock");
        assert!(WAKE.try_take().is_some(), "activity wakes the loop");

        note_soc(50);
        assert_eq!(soc_floor(), SocFloor::Clear);
        assert!(WAKE.try_take().is_none(), "an unmoved floor wakes nothing");
        note_soc(9);
        assert_eq!(soc_floor(), SocFloor::Battery);
        assert!(WAKE.try_take().is_some(), "an engaged floor wakes the loop");
        // The supply is Charging from above, so the floor is engaged but caps nothing
        assert_eq!(soc_capping(), SocFloor::Clear, "plugged, the floor caps nothing");
        note_power_source(PowerSource::Battery);
        assert_eq!(soc_capping(), SocFloor::Battery, "on battery the floor caps");
        let _ = WAKE.try_take();

        assert!(!may_sleep(), "an unrestricted node never stops its clocks");

        // The console idle timeout starts at boot
        assert!(!console_idle(), "a fresh boot is not console-idle");
        assert_eq!(
            console_countdown_secs(),
            None,
            "the countdown is armed only in SleepListen"
        );

        MODE.store(PowerMode::SleepListen.as_u8(), Ordering::Relaxed);
        assert_eq!(mode(), PowerMode::SleepListen);
        assert_eq!(advertising_level(), AdvertisingLevel::Minimal);
        assert_eq!(console_countdown_secs(), Some(CONSOLE_IDLE_SECS));
        assert!(!may_sleep(), "an idle console is required even when the panel is dark");
        advance_secs(CONSOLE_IDLE_SECS - 1);
        assert_eq!(console_countdown_secs(), Some(1));
        assert!(!may_sleep(), "the console is active until the timeout expires");
        advance_secs(1);
        assert!(console_idle(), "the threshold itself counts as quiet");
        assert_eq!(console_countdown_secs(), None, "nothing left to count");
        assert!(
            may_sleep(),
            "sleep-listening with a dark panel and a quiet console may stop between events"
        );
        publish_may_sleep();
        assert_eq!(MAY_SLEEP.try_get(), Some(true), "and publishes it to the gates");

        note_console_activity();
        assert!(!console_idle(), "a console byte restarts its clock");
        assert_eq!(idle().secs, 0, "console input also resets the node idle timer");
        assert_eq!(console_countdown_secs(), Some(CONSOLE_IDLE_SECS));
        assert!(!may_sleep(), "console activity prevents sleep for another two minutes");
        assert!(WAKE.try_take().is_some(), "console activity wakes the power loop");
    }

    /// Advance the test clock without waiting for real time to pass
    fn advance_secs(secs: u32) {
        TEST_CLOCK.fetch_add(secs, Ordering::Relaxed);
    }

    /// The time between acquisitions grows while they end without a fix, and only on a node with a fixed position
    #[test]
    fn acquisitions_without_fix_back_off() {
        const MIN: u64 = 60;
        const HOUR: u64 = 60 * MIN;

        /// Time out an acquisition started at `now`, move `now` to its end and return the seconds to the next one
        fn miss(channels: &PowerChannels, hold: &mut GnssHold, now: &mut Instant) -> u64 {
            open_window(hold, *now, false);
            let limit = reconcile_gnss(channels, PowerMode::Full, hold, *now).expect("a search has a limit");
            assert_eq!(limit.as_secs(), HOUR, "every search runs to the first-fix limit");
            *now += limit;
            let gap = reconcile_gnss(channels, PowerMode::Full, hold, *now).expect("the next search is scheduled");
            assert!(matches!(*hold, GnssHold::Stopped { .. }));
            gap.as_secs()
        }

        let _guard = test_guard();
        let channels = PowerChannels {
            gnss: Some(GnssSwitch::Board {
                stop: || {},
                resume: || {},
            }),
        };
        // Whether the node has a fixed position, the period in seconds, and the times to the next acquisition
        let cases = [
            (true, 10 * MIN, [10 * MIN, HOUR, 6 * HOUR, 24 * HOUR, 24 * HOUR]),
            (true, 2 * HOUR, [2 * HOUR, 2 * HOUR, 6 * HOUR, 24 * HOUR, 24 * HOUR]),
            (false, 10 * MIN, [10 * MIN; 5]),
        ];
        for (fixed_node, period, gaps) in cases {
            reset_for_test();
            if fixed_node {
                default_gnss_fixed_node();
            } else {
                set_gnss_acquisition(true, gnss_first_fix_secs());
            }
            set_gnss_fix_interval_secs(NonZeroU32::new(u32::try_from(period).expect("fits")));
            let (mut hold, mut now) = (GnssHold::Free, Instant::from_secs(1));
            for gap in gaps {
                assert_eq!(
                    miss(&channels, &mut hold, &mut now),
                    gap,
                    "fixed {fixed_node}, period {period}"
                );
            }
        }

        // The receiver is off until the lengthened time has passed
        reset_for_test();
        default_gnss_fixed_node();
        let (mut hold, mut now) = (GnssHold::Free, Instant::from_secs(1));
        miss(&channels, &mut hold, &mut now);
        assert_eq!(miss(&channels, &mut hold, &mut now), HOUR);
        let early = now + Duration::from_secs(HOUR - 1);
        assert_eq!(
            reconcile_gnss(&channels, PowerMode::Full, &mut hold, early),
            Some(Duration::from_secs(1))
        );
        // An operator request returns to the period, which has already passed
        reset_gnss_backoff();
        reconcile_gnss(&channels, PowerMode::Full, &mut hold, early);
        assert!(
            matches!(hold, GnssHold::Window { .. }),
            "the next search starts at once"
        );

        // A fix ends the back-off
        now = early;
        miss(&channels, &mut hold, &mut now);
        assert_eq!(miss(&channels, &mut hold, &mut now), HOUR);
        hold = GnssHold::Window {
            since: now,
            once: false,
            first_fix: Some(now),
        };
        note_gnss_solution(3, GNSS_SETTLE_SATS);
        assert_eq!(
            reconcile_gnss(&channels, PowerMode::Full, &mut hold, now),
            Some(Duration::from_secs(10 * MIN))
        );
        reset_for_test();
    }

    /// Wake guards are reference-counted: `sleepable` decrements the count and restores it on drop
    #[test]
    fn awake_guard_counts() {
        static HELD: portable_atomic::AtomicI32 = portable_atomic::AtomicI32::new(0);
        fn acquire() {
            HELD.fetch_add(1, Ordering::Relaxed);
        }
        fn release() {
            HELD.fetch_sub(1, Ordering::Relaxed);
        }
        let held = || HELD.load(Ordering::Relaxed);

        let _guard = test_guard();
        // Wake guards are counted even before platform hooks are registered
        assert_eq!(awake_hooks(), None, "nothing registered on a bare platform");
        let holders = awake_holders();
        let bare = hold_awake();
        assert_eq!(
            awake_holders(),
            holders + 1,
            "guards are counted without platform hooks"
        );
        drop(bare);
        assert_eq!(awake_holders(), holders);
        assert_eq!(held(), 0);

        register_awake_hooks(acquire, release);
        {
            let awake = hold_awake();
            assert_eq!(held(), 1, "a holder takes one");
            {
                let _sleepable = awake.sleepable();
                assert_eq!(held(), 0, "and releases it while sleep is allowed");
                assert_eq!(
                    awake_holders(),
                    holders,
                    "temporarily releasing a guard decreases the count"
                );
            }
            assert_eq!(held(), 1, "then takes it again");

            let second = hold_awake();
            assert_eq!(held(), 2, "holders nest rather than replace");
            drop(second);
            assert_eq!(held(), 1);
        }
        assert_eq!(held(), 0, "dropping the last holder frees the clocks");

        AWAKE_HOOKS.lock(|hooks| hooks.set(None));
    }

    /// The Wi-Fi hold and power-save decisions over mode, idle seconds, an active `LinkHold` and an active
    /// `AssociationHold`.
    #[test]
    fn wifi_decisions() {
        const EDGE: u32 = WIFI_IDLE_HOLD_SECS;
        // (mode, idle seconds, link hold, association hold, link held, power save)
        let cases = [
            (PowerMode::Full, 0, false, false, true, false),
            (PowerMode::Full, EDGE, false, false, true, false),
            (PowerMode::Full, EDGE, true, false, true, false),
            (PowerMode::Full, EDGE, false, true, true, false),
            (PowerMode::Battery, 0, false, false, true, true),
            (PowerMode::Battery, EDGE - 1, false, false, true, true),
            (PowerMode::Battery, EDGE, false, false, false, true),
            (PowerMode::Battery, 0, true, false, true, false),
            (PowerMode::Battery, EDGE, true, false, true, false),
            (PowerMode::Battery, u32::MAX, true, false, true, false),
            (PowerMode::Battery, 0, false, true, true, true),
            (PowerMode::Battery, EDGE, false, true, true, true),
            (PowerMode::Battery, u32::MAX, false, true, true, true),
            (PowerMode::Battery, EDGE, true, true, true, false),
            (PowerMode::SleepListen, 0, false, false, false, false),
            (PowerMode::SleepListen, 0, true, false, false, false),
            (PowerMode::SleepListen, 0, false, true, false, false),
        ];
        for (mode, idle_secs, link_hold, association_hold, held, power_save) in cases {
            let case = (mode, idle_secs, link_hold, association_hold);
            assert_eq!(
                wifi_held_at(mode, idle_secs, link_hold, association_hold),
                held,
                "link held for {case:?}"
            );
            assert_eq!(
                wifi_power_save_at(mode, link_hold),
                power_save,
                "power save for {case:?}"
            );
        }
    }

    /// A request only latches where a board task serves it.
    /// Attaching is permanent, so the declined case is tested first.
    #[test]
    fn power_off_latches() {
        assert!(!power_off_available(), "no power-off task by default");
        assert!(!request_power_off(), "declined rather than acked");
        assert!(POWER_OFF.try_take().is_none(), "a declined request raises nothing");

        attach_power_off();
        assert!(power_off_available());
        assert!(request_power_off());
        assert!(POWER_OFF.try_take().is_some());
        assert!(POWER_OFF.try_take().is_none(), "a drain consumes it");
    }
}
