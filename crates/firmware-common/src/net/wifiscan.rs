//! Wi-Fi scan requests and results.
//!
//! The Wi-Fi task owns the radio, handles requests, and publishes results.
//!
//! Scans also work without saved credentials so the panel can configure a network.

use core::cell::{Cell, RefCell};

use embassy_sync::blocking_mutex::Mutex as BlockingMutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use portable_atomic::{AtomicBool, AtomicU32, Ordering};

use crate::netcfg::Ssid;

/// Access points one scan reports, listed strongest first so a crowded band is cut at the quiet end
pub const WIFI_SCAN_CAP: usize = 16;

/// Connection requirements advertised by an access point
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Security {
    /// No password required
    Open,
    /// A passphrase or a raw PSK
    #[default]
    Personal,
    /// A network that this node cannot join with any password: an enterprise network requiring
    /// credentials with no entry screen, or protection older than the minimum that an association
    /// accepts.
    Unsupported,
}

/// One access point a scan found
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ap {
    pub ssid: Ssid,
    /// Signal strength in dBm, which is always negative
    pub rssi: i8,
    pub security: Security,
    /// The access point's address.
    /// One SSID is often served by several access points, and association is accepted or rejected per BSSID and not
    /// per SSID.
    pub bssid: [u8; 6],
    /// The primary channel the access point beacons on, 1 through 14, `None` when the scan omitted it
    pub channel: Option<u8>,
}

/// The access points one scan found, capped at [`WIFI_SCAN_CAP`]
pub type Aps = heapless::Vec<Ap, WIFI_SCAN_CAP>;

/// Outcome of the last scan
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScanState {
    /// No scan has been requested since boot
    #[default]
    Idle,
    /// A scan is running, or waiting for the radio to be free
    Scanning,
    /// A scan finished, and its results are published
    Done,
    /// The board has its radio switched off, so no scan can run
    Off,
    /// The radio was on and the scan did not run
    Failed,
}

/// Saved network selected by the next reselection
#[derive(Debug, PartialEq, Eq)]
pub enum Reselect {
    /// Every saved network is a candidate, and the strongest one found is selected
    Any,
    /// This network is preferred for one attempt
    Pinned(Ssid),
}

/// Set while a scan has been requested and not yet served
static PENDING: AtomicBool = AtomicBool::new(false);

/// Wakes the Wi-Fi task for a pending scan
static REQUEST: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Bumped whenever the state or the results change, so a reader can detect an update without
/// copying the list.
static GENERATION: AtomicU32 = AtomicU32::new(0);

static STATE: BlockingMutex<CriticalSectionRawMutex, Cell<ScanState>> = BlockingMutex::new(Cell::new(ScanState::Idle));

static RESULTS: BlockingMutex<CriticalSectionRawMutex, RefCell<Aps>> = BlockingMutex::new(RefCell::new(Aps::new()));

/// The reselection awaiting the Wi-Fi task, where the latest request wins
static RESELECT: BlockingMutex<CriticalSectionRawMutex, RefCell<Option<Reselect>>> =
    BlockingMutex::new(RefCell::new(None));

/// Request a scan, starting the radio if necessary
pub fn request() {
    PENDING.store(true, Ordering::Relaxed);
    // Set here and not where the scan runs, so the wait for the radio reports as part of the scan
    set_state(ScanState::Scanning);
    REQUEST.signal(());
}

/// Wait until a scan is requested
pub fn wait_request() -> impl Future<Output = ()> {
    REQUEST.wait()
}

/// Take and clear a pending scan request
pub fn take_request() -> bool {
    PENDING.swap(false, Ordering::Relaxed)
}

/// Rescan and reselect now rather than waiting for the link to drop.
///
/// For a node moved to a new location, where the current association may not be the best
/// available and a network that rejected it earlier is worth another attempt.
/// Runs the join scan, so the state reports scanning throughout.
pub fn request_rejoin() {
    reselect(Reselect::Any);
}

/// Prefer this network for the next connection attempt
pub fn request_join(ssid: &[u8]) {
    // A name too long for any saved network pins nothing
    let Ok(name) = Ssid::from_slice(ssid) else {
        return;
    };
    reselect(Reselect::Pinned(name));
}

/// Queue one reselection for the Wi-Fi task, replacing any still waiting
fn reselect(pick: Reselect) {
    RESELECT.lock(|cell| *cell.borrow_mut() = Some(pick));
    set_state(ScanState::Scanning);
    REQUEST.signal(());
}

/// Take and clear the pending reselection
pub fn take_reselect() -> Option<Reselect> {
    RESELECT.lock(|cell| cell.borrow_mut().take())
}

/// Whether a reselection is waiting to be served
#[must_use]
pub fn reselect_pending() -> bool {
    RESELECT.lock(|cell| cell.borrow().is_some())
}

/// Publish scan results, truncated to [`WIFI_SCAN_CAP`]
pub fn finished(aps: &[Ap]) {
    RESULTS.lock(|cell| {
        let mut results = cell.borrow_mut();
        results.clear();
        for ap in aps.iter().take(WIFI_SCAN_CAP) {
            let _ = results.push(ap.clone());
        }
    });
    set_state(ScanState::Done);
}

/// A scan that could not run, with `state` giving the reason.
/// The last results are stored, since a radio switched off reports nothing about what was in range while it was on.
pub fn abandoned(state: ScanState) {
    set_state(state);
}

/// Outcome of the last scan
#[must_use]
pub fn state() -> ScanState {
    STATE.lock(Cell::get)
}

/// Bumped whenever the state or the results change
#[must_use]
pub fn generation() -> u32 {
    GENERATION.load(Ordering::Relaxed)
}

/// Read the last scan's results.
/// The closure runs under the lock, so it should copy what it needs and return.
pub fn with<R>(f: impl FnOnce(&[Ap]) -> R) -> R {
    RESULTS.lock(|cell| f(cell.borrow().as_slice()))
}

fn set_state(state: ScanState) {
    STATE.lock(|cell| cell.set(state));
    GENERATION.fetch_add(1, Ordering::Relaxed);
}
