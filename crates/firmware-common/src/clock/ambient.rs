//! Ambient time acquisition scheduler.
//!
//! Rotates through Wi-Fi beacon sweeps, cellular broadcasts, clock-tower requests and LoRaWAN beacon acquisitions one
//! at a time until an ambient method or a higher-priority source sets the clock for this boot.
//! External RTC seeds and pre-fix GNSS readings do not stop the rotation.
//! Attempts wait [`FIRST_ROUND_GAP_MS`] during the first pass and [`GAP_MS`] afterward to save radio power.

use core::cell::{Cell, RefCell};

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_time::{Instant, with_deadline};

use crate::wall_clock::{ClockSource, clock_source};

/// Acquisition method, in rotation order
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Method {
    /// 802.11 Time Advertisement sweep
    Wifi = 0,
    /// Cellular system information acquisition
    Cell = 1,
    /// Time request to a clock tower contact
    Tower = 2,
    /// LoRaWAN Class B beacon acquisition
    Beacon = 3,
}

/// Methods in rotation order
const METHODS: [Method; 4] = [Method::Wifi, Method::Cell, Method::Tower, Method::Beacon];

impl Method {
    fn bit(self) -> u8 {
        1 << self as u8
    }

    /// Method name for logs and the console
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Method::Wifi => "Wi-Fi beacon",
            Method::Cell => "cell broadcast",
            Method::Tower => "clock tower",
            Method::Beacon => "LoRaWAN beacon",
        }
    }
}

/// Gap between attempts while an available method has not run in this boot
pub const FIRST_ROUND_GAP_MS: u64 = 60_000;

/// Gap between attempts once every available method has run
pub const GAP_MS: u64 = 3_600_000;

/// Time in milliseconds for a granted turn to start before the rotation skips its method
pub const TURN_START_MS: u64 = 30_000;

/// Monotonic time in milliseconds from which a method can run, `None` when it has nothing to try
type Ready<'a> = &'a dyn Fn(Method) -> Option<u64>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Turn {
    method: Method,
    granted_ms: u64,
    started: bool,
}

/// Rotation state as shown on the panel
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// The rotation has stopped for this boot
    Finished,
    /// A turn of this method is granted or running
    Running(Method),
    /// The next grant goes to `method` at monotonic time `at_ms`
    Next { method: Method, at_ms: u64 },
    /// No method has anything to try
    Idle,
}

/// Rotation state, driven by monotonic milliseconds
#[derive(Debug)]
struct Rotation {
    /// Monotonic time at which the latest turn ended
    ended_ms: Option<u64>,
    /// Method of the latest granted turn
    last: Option<Method>,
    /// Methods that ran or were skipped in this boot, one bit per [`Method`]
    attempted: u8,
    turn: Option<Turn>,
    finished: bool,
}

impl Rotation {
    const fn new() -> Rotation {
        Rotation {
            ended_ms: None,
            last: None,
            attempted: 0,
            turn: None,
            finished: false,
        }
    }

    /// Whether an available method has not run in this boot
    fn first_round(&self, ready: Ready<'_>) -> bool {
        METHODS
            .iter()
            .any(|&method| self.attempted & method.bit() == 0 && ready(method).is_some())
    }

    /// Earliest time of the next grant, from the end of the latest turn and the methods available now
    fn due_ms(&self, ready: Ready<'_>) -> u64 {
        let gap = if self.first_round(ready) {
            FIRST_ROUND_GAP_MS
        } else {
            GAP_MS
        };
        self.ended_ms.map_or(0, |ended| ended + gap)
    }

    /// Grant the next turn when one is due.
    /// During the first round only methods that have not run are granted, in rotation order after the latest turn.
    fn poll(&mut self, now_ms: u64, ready: Ready<'_>) {
        if self.finished {
            return;
        }
        if let Some(turn) = self.turn {
            if turn.started || now_ms < turn.granted_ms + TURN_START_MS {
                return;
            }
            // Skip a turn that its method did not start, and grant the next method at once
            self.turn = None;
            self.attempted |= turn.method.bit();
        }
        if now_ms < self.due_ms(ready) {
            return;
        }
        let first_round = self.first_round(ready);
        let start = self.last.map_or(0, |method| method as usize + 1);
        let pick = (0..METHODS.len())
            .map(|i| METHODS[(start + i) % METHODS.len()])
            .filter(|&method| !first_round || self.attempted & method.bit() == 0)
            .find(|&method| ready(method).is_some_and(|at| at <= now_ms));
        if let Some(method) = pick {
            self.last = Some(method);
            self.turn = Some(Turn {
                method,
                granted_ms: now_ms,
                started: false,
            });
        }
    }

    /// Start `method`'s granted turn if it is still available.
    /// Unstarted turns expire after [`TURN_START_MS`] so the next method can proceed.
    fn take(&mut self, method: Method, now_ms: u64, ready: Ready<'_>) -> bool {
        self.poll(now_ms, ready);
        match &mut self.turn {
            Some(turn) if turn.method == method && !turn.started && ready(method).is_some() => {
                turn.started = true;
                true
            }
            _ => false,
        }
    }

    /// End `method`'s turn, stopping the rotation for this boot if `set` is true.
    /// A late `set` (such as a delayed tower reply) still stops the rotation outside its turn.
    fn end(&mut self, method: Method, set: bool, now_ms: u64) {
        if set {
            self.finish();
            return;
        }
        if self.turn.is_none_or(|turn| turn.method != method) {
            return;
        }
        self.turn = None;
        self.attempted |= method.bit();
        self.ended_ms = Some(now_ms);
    }

    /// Stop the rotation for this boot
    fn finish(&mut self) {
        self.finished = true;
        self.turn = None;
    }

    /// Rotation state for display, with the next grant predicted from the methods available now
    fn status(&self, ready: Ready<'_>) -> Status {
        if self.finished {
            return Status::Finished;
        }
        if let Some(turn) = self.turn {
            return Status::Running(turn.method);
        }
        let first_round = self.first_round(ready);
        let due = self.due_ms(ready);
        let start = self.last.map_or(0, |method| method as usize + 1);
        (0..METHODS.len())
            .map(|i| METHODS[(start + i) % METHODS.len()])
            .filter(|&method| !first_round || self.attempted & method.bit() == 0)
            .filter_map(|method| ready(method).map(|at| (method, at.max(due))))
            .min_by_key(|&(_, at)| at)
            .map_or(Status::Idle, |(method, at_ms)| Status::Next { method, at_ms })
    }

    /// Monotonic time of the next poll that can change the rotation, `None` when only a method's end can
    #[must_use]
    fn wake_ms(&self, ready: Ready<'_>) -> Option<u64> {
        if self.finished {
            return None;
        }
        if let Some(turn) = self.turn {
            return (!turn.started).then_some(turn.granted_ms + TURN_START_MS);
        }
        let first_round = self.first_round(ready);
        METHODS
            .iter()
            .filter(|&&method| !first_round || self.attempted & method.bit() == 0)
            .filter_map(|&method| ready(method))
            .min()
            .map(|at| at.max(self.due_ms(ready)))
    }
}

static ROTATION: Mutex<CriticalSectionRawMutex, RefCell<Rotation>> = Mutex::new(RefCell::new(Rotation::new()));

/// Ready time of the clock tower request, set by the engine loop
static TOWER_READY: Mutex<CriticalSectionRawMutex, Cell<Option<u64>>> = Mutex::new(Cell::new(None));

/// Ready time of the cellular acquisition, set by the cellular task
static CELL_READY: Mutex<CriticalSectionRawMutex, Cell<Option<u64>>> = Mutex::new(Cell::new(None));

/// Ready time of the beacon acquisition, set by the radio task
static BEACON_READY: Mutex<CriticalSectionRawMutex, Cell<Option<u64>>> = Mutex::new(Cell::new(None));

/// Set by the first [`take_turn`] or [`wait_turn`] for [`Method::Wifi`]
#[cfg(feature = "wifi-time")]
static WIFI_SERVED: portable_atomic::AtomicBool = portable_atomic::AtomicBool::new(false);

/// Raised for each [`Method`] when a turn, the rotation's end or a method's readiness changes
static CHANGED: [Signal<CriticalSectionRawMutex, ()>; METHODS.len()] = [const { Signal::new() }; METHODS.len()];

/// Wake every [`wait_turn`] and [`wait_changed`] to poll the rotation again, called when a method's readiness changes
pub fn notify() {
    for signal in &CHANGED {
        signal.signal(());
    }
}

/// Wait until a turn, the rotation's end or a method's readiness changes, for a loop that polls with [`take_turn`].
/// Each `method` has one waiter, shared with [`wait_turn`].
pub fn wait_changed(method: Method) -> impl Future<Output = ()> {
    CHANGED[method as usize].wait()
}

/// Mark [`Method::Wifi`] as served by the calling task, which polls or waits for its turns
fn note_served(method: Method) {
    #[cfg(feature = "wifi-time")]
    if method == Method::Wifi {
        WIFI_SERVED.store(true, portable_atomic::Ordering::Relaxed);
    }
    #[cfg(not(feature = "wifi-time"))]
    let _ = method;
}

fn now_ms() -> u64 {
    Instant::now().as_millis()
}

fn ready(method: Method) -> Option<u64> {
    match method {
        Method::Wifi => wifi_ready(),
        Method::Cell => CELL_READY.lock(Cell::get),
        Method::Tower => TOWER_READY.lock(Cell::get),
        Method::Beacon => BEACON_READY.lock(Cell::get),
    }
}

#[cfg(feature = "wifi-time")]
fn wifi_ready() -> Option<u64> {
    (WIFI_SERVED.load(portable_atomic::Ordering::Relaxed) && crate::wifi_time::ready()).then_some(0)
}

#[cfg(not(feature = "wifi-time"))]
fn wifi_ready() -> Option<u64> {
    None
}

/// Set the time from which `method` can run, `None` when it has nothing to try.
/// [`Method::Wifi`] readiness follows the `wifi_time` setting and the link state instead.
pub fn set_ready(method: Method, at_ms: Option<u64>) {
    let slot = match method {
        Method::Wifi => return,
        Method::Cell => &CELL_READY,
        Method::Tower => &TOWER_READY,
        Method::Beacon => &BEACON_READY,
    };
    if slot.lock(|cell| cell.replace(at_ms)) != at_ms {
        notify();
    }
}

/// Run `f` on the rotation after checking whether a higher-priority source has already set the clock.
/// Signals waiters whenever the active turn or finished state changes.
fn with<R>(f: impl FnOnce(&mut Rotation, u64) -> R) -> R {
    let now = now_ms();
    let above = clock_source() > ClockSource::Ambient;
    let (result, changed) = ROTATION.lock(|cell| {
        let mut rotation = cell.borrow_mut();
        let before = (rotation.turn, rotation.finished);
        if above && !rotation.finished {
            rotation.finish();
        }
        let result = f(&mut rotation, now);
        (result, before != (rotation.turn, rotation.finished))
    });
    if changed {
        notify();
    }
    result
}

/// Claim `method`'s granted turn if ready.
/// For [`Method::Wifi`], the first call also marks Wi-Fi sweeps as available on this board.
pub fn take_turn(method: Method) -> bool {
    note_served(method);
    with(|rotation, now| rotation.take(method, now, &ready))
}

/// End the turn of `method`, with `set` when it set or confirmed the clock
pub fn end_turn(method: Method, set: bool) {
    with(|rotation, now| rotation.end(method, set, now));
    if set {
        defmt::info!("ambient: clock set from {=str}, acquisition stopped", method.name());
    }
}

/// Monotonic time of the next scheduling change, for a loop that sleeps between polls
#[must_use]
pub fn wake_ms() -> Option<u64> {
    with(|rotation, _| rotation.wake_ms(&ready))
}

/// Rotation state for the panel
#[must_use]
pub fn status() -> Status {
    with(|rotation, _| rotation.status(&ready))
}

/// Whether the rotation has stopped for this boot
#[must_use]
pub fn finished() -> bool {
    with(|rotation, _| rotation.finished)
}

/// Wait until the turn of `method` starts, sleeping until the next scheduling change or a [`notify`].
/// On a build without beacon time a [`Method::Wifi`] turn never starts.
pub async fn wait_turn(method: Method) {
    if method == Method::Wifi && !cfg!(feature = "wifi-time") {
        core::future::pending::<()>().await;
    }
    let changed = &CHANGED[method as usize];
    loop {
        if take_turn(method) {
            return;
        }
        if finished() {
            core::future::pending::<()>().await;
        }
        match wake_ms() {
            Some(at) => {
                let at = at.max(now_ms() + 1);
                let _ = with_deadline(Instant::from_millis(at), changed.wait()).await;
            }
            None => changed.wait().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: u64 = 60_000;

    /// Wi-Fi and the tower available, the tower from five minutes after boot
    fn wifi_and_tower(tower_at: u64) -> impl Fn(Method) -> Option<u64> {
        move |method| match method {
            Method::Wifi => Some(0),
            Method::Cell | Method::Beacon => None,
            Method::Tower => Some(tower_at),
        }
    }

    /// Ordering, the first-round wait for a method that is not yet ready, the gap after the round, a skipped turn,
    /// and the stop after a method sets the clock.
    #[test]
    fn rotation() {
        let ready = wifi_and_tower(5 * MIN);
        let mut r = Rotation::new();
        assert!(!r.take(Method::Tower, 0, &ready));
        assert!(r.take(Method::Wifi, 0, &ready), "Wi-Fi runs first at boot");
        r.end(Method::Wifi, false, 2_000);
        // The tower has not run, so the rotation waits for it rather than repeating Wi-Fi
        assert_eq!(r.wake_ms(&ready), Some(5 * MIN));
        assert!(!r.take(Method::Wifi, 2 * MIN, &ready));
        assert!(r.take(Method::Tower, 5 * MIN, &ready));
        r.end(Method::Tower, false, 6 * MIN);
        // Every available method ran, so the next attempt waits an hour
        assert_eq!(r.wake_ms(&ready), Some(6 * MIN + GAP_MS));
        assert!(!r.take(Method::Wifi, 6 * MIN + GAP_MS - 1, &ready));
        assert!(
            r.take(Method::Wifi, 6 * MIN + GAP_MS, &ready),
            "Wi-Fi follows the tower"
        );
        r.end(Method::Wifi, false, 7 * MIN + GAP_MS);
        // A granted turn that the tower does not start is skipped
        let at = 7 * MIN + 2 * GAP_MS;
        r.poll(at, &ready);
        assert_eq!(r.turn.map(|turn| turn.method), Some(Method::Tower));
        r.poll(at + TURN_START_MS, &ready);
        assert_eq!(
            r.turn.map(|turn| turn.method),
            Some(Method::Wifi),
            "the next method is granted at once"
        );
        assert!(r.take(Method::Wifi, at + TURN_START_MS, &ready));
        r.end(Method::Wifi, true, at + TURN_START_MS + 1);
        assert!(r.finished);
        assert_eq!(r.wake_ms(&ready), None);
        assert!(!r.take(Method::Tower, at + 3 * GAP_MS, &ready));
    }

    /// A method with nothing to try is passed over, and a late success ends the rotation outside its turn
    #[test]
    fn unavailable_and_late_success() {
        let ready = |method: Method| (method == Method::Tower).then_some(0);
        let mut r = Rotation::new();
        assert!(r.take(Method::Tower, 0, &ready));
        r.end(Method::Tower, false, 60_000);
        assert_eq!(
            r.wake_ms(&ready),
            Some(60_000 + GAP_MS),
            "the only method ran, so the first round is over"
        );
        r.end(Method::Tower, true, 90_000);
        assert!(r.finished);
    }

    /// A method that becomes available after the first turn ended still runs at the first-round gap
    #[test]
    fn late_ready_method() {
        let tower = core::cell::Cell::new(None);
        let ready = |method: Method| match method {
            Method::Wifi => Some(0),
            Method::Cell | Method::Beacon => None,
            Method::Tower => tower.get(),
        };
        let mut r = Rotation::new();
        assert!(r.take(Method::Wifi, 0, &ready));
        r.end(Method::Wifi, false, 2_000);
        assert_eq!(r.wake_ms(&ready), Some(2_000 + GAP_MS));
        tower.set(Some(0));
        assert_eq!(r.wake_ms(&ready), Some(2_000 + FIRST_ROUND_GAP_MS));
        assert!(r.take(Method::Tower, 2_000 + FIRST_ROUND_GAP_MS, &ready));
    }
}
