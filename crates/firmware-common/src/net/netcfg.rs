//! Saved Wi-Fi networks and credentials
//!
//! The Wi-Fi task reads this configuration and watches [`generation`] for changes.
//! Console and panel updates rewrite the record atomically.
//!
//! A node starts with an empty list, which also disables Wi-Fi
//!
//! The console edits the first entry.
//! The panel can manage multiple entries, and the Wi-Fi task selects an available network.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use embassy_sync::blocking_mutex::Mutex as BlockingMutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;

use crate::records::{RECORD_VERSION, WifiEntry, WifiRecord};

/// Saved Wi-Fi networks the node picks between, each 98 bytes.
/// Past this, saving one is rejected rather than dropping another.
pub const WIFI_NETWORKS_CAP: usize = 8;

pub use mesh_core::wifi::{SECRET_MAX, SECRET_MIN, SSID_MAX, secret_usable};

/// Longest value one `wifi` line may contain, which is the passphrase.
/// The console line it arrives on is bounded by the companion frame, so this only has to be the largest field.
pub const VALUE_MAX: usize = SECRET_MAX;

/// A value as received from the link, before the target field's length limit is checked
pub type Value = heapless::Vec<u8, VALUE_MAX>;

/// A network's name, inline rather than on the heap because the list is read under a lock
pub type Ssid = heapless::Vec<u8, SSID_MAX>;

/// A network's secret. Empty is an open network
pub type Secret = heapless::Vec<u8, SECRET_MAX>;

/// One network the node may join.
/// Every entry in the list has a name, since a nameless one joins nothing and would only take a slot from a network the
/// operator meant to keep.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SavedNetwork {
    pub ssid: Ssid,
    pub secret: Secret,
}

/// The saved networks, in the order they were added
type Networks = heapless::Vec<SavedNetwork, WIFI_NETWORKS_CAP>;

/// Text field a [`Set::Text`] sets, and its capacity.
/// Values exceeding the field capacity are rejected rather than truncated, because a truncated SSID or passphrase
/// cannot identify or authenticate to the intended network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Ssid,
    Password,
}

impl Field {
    /// The field's name, as the operator typed it and as the report prints it
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Field::Ssid => "ssid",
            Field::Password => "password",
        }
    }

    /// Maximum byte length allowed by 802.11 for this field: an ssid is at most 32 bytes, and a
    /// WPA2 secret is a passphrase of up to 63 characters or the 64 hex digits of a raw PSK.
    #[must_use]
    pub fn cap(self) -> usize {
        match self {
            Field::Ssid => SSID_MAX,
            Field::Password => SECRET_MAX,
        }
    }
}

/// One thing a `wifi` line does to the stored credentials
#[derive(Debug, PartialEq, Eq)]
pub enum Set {
    Text(Field, Value),
    /// Remove all saved networks and disable Wi-Fi
    Clear,
}

/// Saved Wi-Fi networks, empty by default
static CONFIG: BlockingMutex<CriticalSectionRawMutex, RefCell<Networks>> =
    BlockingMutex::new(RefCell::new(Networks::new()));

/// Incremented whenever saved credentials change.
///
/// The Wi-Fi task reconnects when its active credentials do not match this generation.
static GENERATION: AtomicU32 = AtomicU32::new(0);

/// Notifies the Wi-Fi task immediately when credentials change
static CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Whether the board enables the radio at all, apart from having a network to join.
///
/// True on a headless build, where a node with credentials joins unless its record disables it.
/// A panel build sets it from the restored Wi-Fi pref before the Wi-Fi task starts, so the radio
/// never runs while the toggle reads Off.
static ENABLED: AtomicBool = AtomicBool::new(true);

type PanelSwitch = BlockingMutex<CriticalSectionRawMutex, Cell<Option<fn(bool)>>>;

/// Request that routes a switch change to the panel's prefs, where the panel stores the switch
static PANEL_SWITCH: PanelSwitch = BlockingMutex::new(Cell::new(None));

/// Latest Wi-Fi link status published for the console and UI
static LINK: BlockingMutex<CriticalSectionRawMutex, RefCell<Link>> = BlockingMutex::new(RefCell::new(Link::none()));

/// Wi-Fi station connection state
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LinkState {
    /// Nothing is running: no network is set, or the board switched its radio off
    #[default]
    Off,
    /// Connecting to the network
    Connecting,
    /// Associated, with no lease yet
    Joined,
    /// Associated and addressed
    Up,
    /// The last connection attempt failed, with [`Link::reason`] saying why
    Failed,
}

impl LinkState {
    /// The state as the console and the panel print it
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            LinkState::Off => "off",
            LinkState::Connecting => "connecting",
            LinkState::Joined => "no lease",
            LinkState::Up => "up",
            LinkState::Failed => "failed",
        }
    }
}

/// Status last reported by the Wi-Fi task.
///
/// One struct holds the state and the network it is about, so no surface can pair a live state
/// with a stale network name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Link {
    pub state: LinkState,
    /// The network this status is about: the one joined, being tried, or that failed
    pub ssid: Option<Ssid>,
    /// The lease's address, absent until DHCP answers
    pub address: Option<[u8; 4]>,
    /// Default gateway reported by the DHCP lease, or `None` before DHCP completes or when omitted
    pub gateway: Option<[u8; 4]>,
    /// Station signal strength in dBm, absent while nothing is associated
    pub rssi: Option<i8>,
    /// User-facing reason for the latest failed connection attempt
    pub reason: Option<&'static str>,
}

impl Link {
    /// Initial status before the Wi-Fi task starts
    #[must_use]
    pub const fn none() -> Link {
        Link {
            state: LinkState::Off,
            ssid: None,
            address: None,
            gateway: None,
            rssi: None,
            reason: None,
        }
    }
}

/// Publish the current Wi-Fi status
pub fn set_link(link: Link) {
    let state = link.state;
    let previous = LINK.lock(|cell| core::mem::replace(&mut *cell.borrow_mut(), link).state);
    // A beacon time sweep is available only while no association is held
    if previous != state {
        notify_beacon_time();
    }
}

/// Latest Wi-Fi status reported by the Wi-Fi task
#[must_use]
pub fn link() -> Link {
    LINK.lock(|cell| cell.borrow().clone())
}

/// Current credentials generation, used by the Wi-Fi task to detect changes
#[must_use]
pub fn generation() -> u32 {
    GENERATION.load(Ordering::Relaxed)
}

/// Whether the board allows Wi-Fi. Boards without a separate setting use the saved network list
#[must_use]
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// Move the switch to a panel that keeps it in its own prefs, once at boot before the Wi-Fi task
/// starts.
/// `request` routes a change into those prefs, and the record stores no separate switch.
pub fn set_panel_owns_switch(request: fn(bool)) {
    PANEL_SWITCH.lock(|slot| slot.set(Some(request)));
}

/// The panel's request where a panel owns the switch
fn panel_switch() -> Option<fn(bool)> {
    PANEL_SWITCH.lock(Cell::get)
}

/// Whether a panel keeps the switch in its own prefs and reports it with them
#[must_use]
pub fn panel_owns_switch() -> bool {
    panel_switch().is_some()
}

/// Enable or disable Wi-Fi, notifying the Wi-Fi task only when the setting changes
pub fn set_enabled(on: bool) {
    if ENABLED.swap(on, Ordering::Relaxed) != on {
        CHANGED.signal(());
        notify_beacon_time();
    }
}

/// Wake the beacon time waiter, since the Wi-Fi switch, the link state and the restored setting decide whether a
/// sweep can run.
fn notify_beacon_time() {
    #[cfg(feature = "wifi-time")]
    crate::ambient::notify();
}

/// Wait for the credentials to change.
///
/// The signal is set until the Wi-Fi task receives it.
pub fn wait_changed() -> impl Future<Output = ()> {
    CHANGED.wait()
}

/// Record that the credentials changed
fn note_change() {
    GENERATION.fetch_add(1, Ordering::Relaxed);
    CHANGED.signal(());
}

/// Default empty Wi-Fi record when no networks are stored
fn defaults() -> WifiRecord {
    WifiRecord {
        version: RECORD_VERSION,
        ssid: Vec::new(),
        password: None,
        extra: None,
        enabled: None,
        tcp_companion: None,
        tcp_allow: None,
        wifi_time: None,
    }
}

/// Fold a stored record into the list.
///
/// The first entry comes from the record's `ssid` and `password`, the only network a single-network build reads,
/// and the rest come from `extra`.
/// An entry with no name is dropped, since no network can match it.
fn from_record(record: &WifiRecord) -> Networks {
    let mut networks = Networks::new();
    let mut push = |ssid: &[u8], secret: &[u8]| {
        if ssid.is_empty() {
            return;
        }
        let (Ok(ssid), Ok(secret)) = (Ssid::from_slice(ssid), Secret::from_slice(secret)) else {
            return;
        };
        let _ = networks.push(SavedNetwork { ssid, secret });
    };
    push(&record.ssid, record.password.as_deref().unwrap_or_default());
    for entry in record.extra.iter().flatten() {
        push(&entry.ssid, &entry.password);
    }
    networks
}

/// Convert the saved network list into a [`WifiRecord`], storing the first entry in its own
/// `ssid` and `password` fields.
fn to_record(networks: &[SavedNetwork]) -> WifiRecord {
    let mut record = defaults();
    // A panel board keeps the switch in its Wi-Fi pref, so only a headless one stores it here
    record.enabled = panel_switch().is_none().then(enabled);
    #[cfg(feature = "tcp-companion")]
    {
        record.tcp_companion = tcp_companion_enabled().then_some(true);
        record.tcp_allow = tcp_allow().map(AllowedNet::to_bytes);
    }
    #[cfg(not(feature = "tcp-companion"))]
    {
        (record.tcp_companion, record.tcp_allow) = TCP_STORED.lock(Cell::get);
    }
    record.wifi_time = WIFI_TIME.lock(Cell::get);
    let Some((first, rest)) = networks.split_first() else {
        return record;
    };
    record.ssid = first.ssid.to_vec();
    record.password = Some(first.secret.to_vec());
    record.extra = Some(
        rest.iter()
            .map(|net| WifiEntry {
                ssid: net.ssid.to_vec(),
                password: net.secret.to_vec(),
            })
            .collect(),
    );
    record
}

/// Restore saved networks before the Wi-Fi task starts
pub fn restore(record: Option<WifiRecord>) {
    let networks = record.as_ref().map(from_record).unwrap_or_default();
    CONFIG.lock(|cell| *cell.borrow_mut() = networks);
    if panel_switch().is_none() {
        ENABLED.store(
            record.as_ref().and_then(|r| r.enabled).unwrap_or(true),
            Ordering::Relaxed,
        );
    }
    #[cfg(feature = "tcp-companion")]
    {
        TCP_COMPANION.store(
            record.as_ref().and_then(|r| r.tcp_companion).unwrap_or(false),
            Ordering::Relaxed,
        );
        let allow = record
            .as_ref()
            .and_then(|r| r.tcp_allow)
            .and_then(AllowedNet::from_bytes);
        TCP_ALLOW.lock(|slot| slot.set(allow));
        TCP_CHANGED.signal(());
    }
    #[cfg(not(feature = "tcp-companion"))]
    TCP_STORED.lock(|slot| slot.set(record.as_ref().map_or((None, None), |r| (r.tcp_companion, r.tcp_allow))));
    WIFI_TIME.lock(|slot| slot.set(record.as_ref().and_then(|r| r.wifi_time)));
    note_change();
    notify_beacon_time();
}

/// Stored beacon time setting, kept on every build so a build without beacon time writes it back unchanged
static WIFI_TIME: BlockingMutex<CriticalSectionRawMutex, Cell<Option<[u8; 7]>>> = BlockingMutex::new(Cell::new(None));

/// Stored beacon time setting
#[must_use]
pub fn wifi_time() -> Option<[u8; 7]> {
    WIFI_TIME.lock(Cell::get)
}

/// Set and persist the beacon time setting
pub fn set_wifi_time(bytes: [u8; 7]) {
    if WIFI_TIME.lock(|slot| slot.replace(Some(bytes))) != Some(bytes) {
        persist(CONFIG.lock(|cell| to_record(cell.borrow().as_slice())));
    }
}

/// The `tcp_companion` and `tcp_allow` fields of a [`WifiRecord`]
#[cfg(not(feature = "tcp-companion"))]
type TcpFields = (Option<bool>, Option<[u8; 8]>);

/// TCP companion fields of the restored record, written back unchanged on a build without the TCP companion
#[cfg(not(feature = "tcp-companion"))]
static TCP_STORED: BlockingMutex<CriticalSectionRawMutex, Cell<TcpFields>> =
    BlockingMutex::new(Cell::new((None, None)));

/// Switch Wi-Fi and keep it, the way the power policy is kept.
/// A panel board routes it into the UI pref, which the UI loop feeds back every pass, and a headless board files it
/// with the networks.
/// The switch is set here either way, so a read-back straight after reports it.
pub fn store_enabled(on: bool) {
    if let Some(request) = panel_switch() {
        set_enabled(on);
        request(on);
    } else if enabled() != on {
        set_enabled(on);
        persist(CONFIG.lock(|cell| to_record(cell.borrow().as_slice())));
    }
}

/// Whether the TCP companion listens
#[cfg(feature = "tcp-companion")]
static TCP_COMPANION: AtomicBool = AtomicBool::new(false);

/// Network the TCP companion serves, absent for any address
#[cfg(feature = "tcp-companion")]
static TCP_ALLOW: BlockingMutex<CriticalSectionRawMutex, Cell<Option<AllowedNet>>> =
    BlockingMutex::new(Cell::new(None));

/// TCP port the companion listens on, upstream's `TCP_PORT`
#[cfg(feature = "tcp-companion")]
pub const TCP_COMPANION_PORT: u16 = 5000;

/// State of the TCP companion listener, published by its task
#[cfg(feature = "tcp-companion")]
static TCP_STATUS: BlockingMutex<CriticalSectionRawMutex, Cell<TcpCompanion>> =
    BlockingMutex::new(Cell::new(TcpCompanion::Off));

/// State of the TCP companion listener
#[cfg(feature = "tcp-companion")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpCompanion {
    /// The setting is off or the link is down
    Off,
    /// Accepting connections on [`TCP_COMPANION_PORT`]
    Listening,
    /// Serving the client at this address
    Connected([u8; 4]),
}

/// Reason an address and mask are not an allowed network
#[cfg(feature = "tcp-companion")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowError {
    /// The mask's one bits are not a single run from the top bit
    NonContiguous,
    /// The address has bits set outside the mask, and this is the address with them cleared
    HostBits([u8; 4]),
}

/// IPv4 network a TCP companion client must be inside, as an address and mask
#[cfg(feature = "tcp-companion")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllowedNet {
    pub addr: [u8; 4],
    pub mask: [u8; 4],
}

#[cfg(feature = "tcp-companion")]
impl AllowedNet {
    /// Network for `addr` and `mask`, rejecting a mask that is not a prefix and an address with host bits set
    pub fn parse(addr: [u8; 4], mask: [u8; 4]) -> Result<AllowedNet, AllowError> {
        let bits = u32::from_be_bytes(mask);
        if bits.leading_ones() + bits.trailing_zeros() != 32 {
            return Err(AllowError::NonContiguous);
        }
        let net = u32::from_be_bytes(addr) & bits;
        if net != u32::from_be_bytes(addr) {
            return Err(AllowError::HostBits(net.to_be_bytes()));
        }
        Ok(AllowedNet { addr, mask })
    }

    /// Whether `remote` is inside the network
    #[must_use]
    pub fn admits(&self, remote: [u8; 4]) -> bool {
        let mask = u32::from_be_bytes(self.mask);
        u32::from_be_bytes(remote) & mask == u32::from_be_bytes(self.addr) & mask
    }

    /// Number of one bits in the mask, as in `192.168.1.0/24`
    #[must_use]
    pub fn prefix_len(&self) -> u32 {
        u32::from_be_bytes(self.mask).leading_ones()
    }

    /// The network as stored in [`WifiRecord::tcp_allow`], address then mask
    fn to_bytes(self) -> [u8; 8] {
        let [a, b, c, d] = self.addr;
        let [e, f, g, h] = self.mask;
        [a, b, c, d, e, f, g, h]
    }

    /// The network from its stored form, absent when the mask is not a prefix or the address has host bits
    fn from_bytes(bytes: [u8; 8]) -> Option<AllowedNet> {
        let [a, b, c, d, e, f, g, h] = bytes;
        AllowedNet::parse([a, b, c, d], [e, f, g, h]).ok()
    }
}

/// Whether the TCP companion listens
#[cfg(feature = "tcp-companion")]
#[must_use]
pub fn tcp_companion_enabled() -> bool {
    TCP_COMPANION.load(Ordering::Relaxed)
}

/// Network the TCP companion serves, absent for any address
#[cfg(feature = "tcp-companion")]
#[must_use]
pub fn tcp_allow() -> Option<AllowedNet> {
    TCP_ALLOW.lock(Cell::get)
}

/// Notifies the TCP companion task when its setting or allowed network changes.
/// A credentials [`generation`] bump makes the Wi-Fi task drop the association and pick again, so these settings
/// signal here instead.
#[cfg(feature = "tcp-companion")]
static TCP_CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Wait for the TCP companion setting or allowed network to change, for the one TCP companion task
#[cfg(feature = "tcp-companion")]
pub fn wait_tcp_companion_change() -> impl Future<Output = ()> {
    TCP_CHANGED.wait()
}

/// Switch the TCP companion and persist it, applying live through [`wait_tcp_companion_change`]
#[cfg(feature = "tcp-companion")]
pub fn set_tcp_companion(on: bool) {
    if TCP_COMPANION.swap(on, Ordering::Relaxed) != on {
        persist(CONFIG.lock(|cell| to_record(cell.borrow().as_slice())));
        TCP_CHANGED.signal(());
    }
}

/// Set the network the TCP companion serves and persist it, applying live through [`wait_tcp_companion_change`]
#[cfg(feature = "tcp-companion")]
pub fn set_tcp_allow(net: Option<AllowedNet>) {
    if TCP_ALLOW.lock(|slot| slot.replace(net)) != net {
        persist(CONFIG.lock(|cell| to_record(cell.borrow().as_slice())));
        TCP_CHANGED.signal(());
    }
}

/// Publish the TCP companion listener state
#[cfg(feature = "tcp-companion")]
pub fn set_tcp_companion_status(status: TcpCompanion) {
    TCP_STATUS.lock(|slot| slot.set(status));
}

/// Latest TCP companion listener state
#[cfg(feature = "tcp-companion")]
#[must_use]
pub fn tcp_companion_status() -> TcpCompanion {
    TCP_STATUS.lock(Cell::get)
}

/// Read the saved networks.
/// The closure runs under the lock, so it should copy what it needs rather than reach further.
pub fn with<R>(f: impl FnOnce(&[SavedNetwork]) -> R) -> R {
    CONFIG.lock(|cell| f(cell.borrow().as_slice()))
}

/// Whether at least one Wi-Fi network is saved
#[must_use]
pub fn configured() -> bool {
    with(|networks| !networks.is_empty())
}

/// Number of saved networks
#[must_use]
pub fn count() -> usize {
    with(<[SavedNetwork]>::len)
}

/// Result of applying a Wi-Fi configuration change
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// Taken, and filed if this board has a store
    Ok,
    /// The value was longer than the field holds, so nothing changed
    TooLong(Field),
    /// Every slot holds a network already, so nothing changed
    Full,
    /// There is no network for this secret to belong to, so nothing changed
    NoNetwork,
    /// No network could be joined with this secret, so nothing changed
    BadSecret,
}

/// Apply `edit` to the list and persist the result.
///
/// The record is stored atomically. A no-op edit neither writes nor changes the generation.
fn edit(change: impl FnOnce(&mut Networks) -> Applied) -> Applied {
    let outcome = CONFIG.lock(|cell| {
        let mut networks = cell.borrow_mut();
        let before = networks.clone();
        let applied = change(&mut networks);
        (applied, (*networks != before).then(|| to_record(networks.as_slice())))
    });
    match outcome {
        (applied, None) => applied,
        (applied, Some(record)) => {
            persist(record);
            // After the write, so a task that wakes on this and re-reads gets what was stored
            note_change();
            applied
        }
    }
}

/// Apply one console change to the first entry, the network that a single-network node keeps.
/// Naming an ssid on an empty list creates that entry, and clearing the ssid removes the entry.
pub fn apply(set: &Set) -> Applied {
    if let Set::Text(field, value) = set
        && value.len() > field.cap()
    {
        return Applied::TooLong(*field);
    }
    edit(|networks| match set {
        Set::Text(Field::Ssid, value) if value.is_empty() => {
            if !networks.is_empty() {
                networks.remove(0);
            }
            Applied::Ok
        }
        Set::Text(Field::Ssid, value) => {
            let Ok(ssid) = Ssid::from_slice(value) else {
                return Applied::TooLong(Field::Ssid);
            };
            // A name already in the list moves to the front instead of overwriting the first entry,
            // which would leave two entries with the same name.
            if let Some(at) = networks.iter().position(|net| net.ssid == ssid) {
                networks.swap(0, at);
                return Applied::Ok;
            }
            match networks.first_mut() {
                Some(first) => first.ssid = ssid,
                None => {
                    let _ = networks.push(SavedNetwork {
                        ssid,
                        secret: Secret::new(),
                    });
                }
            }
            Applied::Ok
        }
        // No secret and an empty one are the same open network, so both store as empty
        Set::Text(Field::Password, value) => {
            // A saved network must exist first, since naming one is required before setting a password
            let Some(first) = networks.first_mut() else {
                return Applied::NoNetwork;
            };
            if !secret_usable(value) {
                return Applied::BadSecret;
            }
            let Ok(secret) = Secret::from_slice(value) else {
                return Applied::TooLong(Field::Password);
            };
            first.secret = secret;
            Applied::Ok
        }
        Set::Clear => {
            networks.clear();
            Applied::Ok
        }
    })
}

/// Save a network, replacing the secret if the SSID is already stored.
///
/// Replacing avoids duplicate entries when an operator retypes a passphrase for an existing SSID.
pub fn save(ssid: &[u8], secret: &[u8]) -> Applied {
    if ssid.is_empty() || ssid.len() > SSID_MAX {
        return Applied::TooLong(Field::Ssid);
    }
    if !secret_usable(secret) {
        return Applied::BadSecret;
    }
    let (Ok(ssid), Ok(secret)) = (Ssid::from_slice(ssid), Secret::from_slice(secret)) else {
        return Applied::TooLong(Field::Ssid);
    };
    edit(|networks| {
        if let Some(existing) = networks.iter_mut().find(|net| net.ssid == ssid) {
            existing.secret = secret;
            return Applied::Ok;
        }
        if networks.push(SavedNetwork { ssid, secret }).is_err() {
            return Applied::Full;
        }
        Applied::Ok
    })
}

/// Remove a saved network by SSID, returning `true` if an entry was removed
pub fn remove(ssid: &[u8]) -> bool {
    let mut gone = false;
    edit(|networks| {
        if let Some(at) = networks.iter().position(|net| net.ssid == ssid) {
            networks.remove(at);
            gone = true;
        }
        Applied::Ok
    });
    gone
}

/// File the record, if this board has a store to file it in
fn persist(record: WifiRecord) {
    if !crate::flash_store::store_mounted() {
        return;
    }
    crate::flash_store::persist(crate::flash_store::StorageWrite::Wifi(Box::new(record)));
}

/// Whether credentials set now will still be set after a reboot
#[must_use]
pub fn settings_persist() -> bool {
    crate::flash_store::store_mounted()
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    /// A value as the console passes one in
    fn value(bytes: &[u8]) -> Value {
        Value::from_slice(bytes).expect("the test value fits")
    }

    /// The names in the list, for asserting order without spelling out the secrets
    fn names() -> alloc::vec::Vec<alloc::vec::Vec<u8>> {
        with(|networks| networks.iter().map(|net| net.ssid.to_vec()).collect())
    }

    /// Serializes tests that mutate the process-global network list
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// The whole console editing surface in one function, because the list and the generation are
    /// process-global and separate test functions would run against each other's state.
    #[test]
    fn console_edits() {
        let _turn = TURN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // A field's cap is the boundary itself: exactly the cap is stored, and one byte more changes nothing.
        // Truncating instead would join a network nobody named with a secret nobody typed.
        restore(None);
        let ssid = value(&alloc::vec![b'x'; Field::Ssid.cap()]);
        assert_eq!(apply(&Set::Text(Field::Ssid, ssid.clone())), Applied::Ok);
        assert_eq!(
            apply(&Set::Text(
                Field::Ssid,
                value(&alloc::vec![b'y'; Field::Ssid.cap() + 1])
            )),
            Applied::TooLong(Field::Ssid),
        );
        // At its cap a secret is a raw key rather than a passphrase, so the boundary is tested with
        // hex digits.
        let pass = value(&alloc::vec![b'a'; Field::Password.cap()]);
        assert_eq!(apply(&Set::Text(Field::Password, pass.clone())), Applied::Ok);
        with(|networks| {
            assert_eq!(
                networks[0].ssid.as_slice(),
                ssid.as_slice(),
                "the stored value is kept after a rejection"
            );
            assert_eq!(networks[0].secret.as_slice(), pass.as_slice());
        });

        // A secret needs a network to belong to, and the console's own order names one first.
        // The reverse order is rejected rather than stored against a network nobody has named.
        restore(None);
        assert_eq!(
            apply(&Set::Text(Field::Password, value(b"seesamseesam"))),
            Applied::NoNetwork
        );
        assert!(!configured(), "a rejected secret named no network");

        // A secret no network could be joined with is rejected when set, so it never reaches the
        // store to fail later as an association that does not form.
        assert_eq!(apply(&Set::Text(Field::Ssid, value(b"kodu"))), Applied::Ok);
        assert_eq!(apply(&Set::Text(Field::Password, value(b"lyhike"))), Applied::BadSecret);
        assert_eq!(save(b"kohvik", b"lyhike"), Applied::BadSecret);
        with(|networks| assert_eq!(networks.len(), 1, "neither rejection stored anything"));

        // The Wi-Fi task reconnects only when the generation changes
        restore(None);
        let start = generation();
        assert_eq!(apply(&Set::Text(Field::Ssid, value(b"kodu"))), Applied::Ok);
        let joined = generation();
        assert!(joined > start, "a new ssid is a change");
        assert_eq!(apply(&Set::Text(Field::Ssid, value(b"kodu"))), Applied::Ok);
        assert_eq!(generation(), joined, "the same ssid again changes nothing");
        assert_eq!(
            apply(&Set::Text(Field::Ssid, value(&alloc::vec![b'z'; 33]))),
            Applied::TooLong(Field::Ssid)
        );
        assert_eq!(generation(), joined, "a rejected value is not a change");

        // The list is the off switch: a node ships empty, clearing puts one back to that, and the
        // secret goes with the network rather than lingering for whatever is named next.
        restore(None);
        assert!(!configured(), "a fresh node has no network");
        assert_eq!(apply(&Set::Text(Field::Ssid, value(b"kodu"))), Applied::Ok);
        assert_eq!(apply(&Set::Text(Field::Password, value(b"seesamseesam"))), Applied::Ok);
        assert!(configured());
        let before = generation();
        assert_eq!(apply(&Set::Clear), Applied::Ok);
        assert!(!configured(), "clearing stops the radio");
        assert!(generation() > before, "the generation change stops the Wi-Fi task");

        // An open network is an empty password against a set ssid, which is not the off switch
        assert_eq!(apply(&Set::Text(Field::Ssid, value(b"kohvik"))), Applied::Ok);
        assert_eq!(apply(&Set::Text(Field::Password, value(b""))), Applied::Ok);
        assert!(configured());

        // Clearing the ssid removes the first entry and promotes the next, which keeps the
        // console's one-network view working on a node where the panel saved several.
        restore(None);
        assert_eq!(save(b"kodu", b"seesamseesam"), Applied::Ok);
        assert_eq!(save(b"kohvik", b""), Applied::Ok);
        assert_eq!(apply(&Set::Text(Field::Ssid, value(b""))), Applied::Ok);
        assert_eq!(names(), alloc::vec![b"kohvik".to_vec()]);

        // Naming a network the list already holds moves it to the front instead of writing its
        // name over the first entry, which would list one name twice and orphan the secret already
        // stored under it.
        restore(None);
        assert_eq!(save(b"kodu", b"seesamseesam"), Applied::Ok);
        assert_eq!(save(b"kohvik", b"kohvikuparool"), Applied::Ok);
        assert_eq!(apply(&Set::Text(Field::Ssid, value(b"kohvik"))), Applied::Ok);
        assert_eq!(names(), alloc::vec![b"kohvik".to_vec(), b"kodu".to_vec()]);
        with(|networks| {
            assert_eq!(
                networks[0].secret.as_slice(),
                b"kohvikuparool",
                "the moved network kept its own secret rather than the first entry's"
            );
            assert_eq!(networks[1].secret.as_slice(), b"seesamseesam");
        });
    }

    /// Panel network edits, which identify networks by SSID rather than list index
    #[test]
    fn save_replaces_by_name() {
        let _turn = TURN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        restore(None);
        assert_eq!(save(b"kodu", b"seesamseesam"), Applied::Ok);
        assert_eq!(save(b"kodu", b"uusparool"), Applied::Ok);
        assert_eq!(count(), 1, "the same network took the new secret");
        with(|networks| assert_eq!(networks[0].secret.as_slice(), b"uusparool"));

        // A retyped passphrase that is the one already stored is not a change, so an association
        // made with it is not dropped to reconnect on the same credentials.
        let before = generation();
        assert_eq!(save(b"kodu", b"uusparool"), Applied::Ok);
        assert_eq!(generation(), before);

        for i in 1..WIFI_NETWORKS_CAP {
            assert_eq!(save(&[b'a' + u8::try_from(i).unwrap(); 4], b""), Applied::Ok);
        }
        assert_eq!(count(), WIFI_NETWORKS_CAP);
        assert_eq!(
            save(b"veel", b""),
            Applied::Full,
            "a full list rejects rather than dropping one the operator kept"
        );
        // A network already stored takes a new secret with the list full, since it needs no slot
        assert_eq!(save(b"kodu", b"kolmasparool"), Applied::Ok);

        assert!(remove(b"kodu"));
        assert_eq!(count(), WIFI_NETWORKS_CAP - 1);
        assert!(!remove(b"kodu"), "a second removal finds no entry");
        let before = generation();
        assert!(!remove(b"olematu"));
        assert_eq!(generation(), before, "removing nothing is not a change");
    }

    /// Allowed network parsing, admission at the /0, /24 and /32 boundaries, and the stored network on restore
    #[cfg(feature = "tcp-companion")]
    #[test]
    fn allowed_net() {
        let _turn = TURN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // (address, mask, parse result)
        let parsed = [
            ([192, 168, 1, 0], [255, 255, 255, 0], Ok(())),
            ([192, 168, 1, 0], [255, 0, 255, 0], Err(AllowError::NonContiguous)),
            ([0, 0, 0, 0], [0, 0, 0, 255], Err(AllowError::NonContiguous)),
            (
                [192, 168, 1, 7],
                [255, 255, 255, 0],
                Err(AllowError::HostBits([192, 168, 1, 0])),
            ),
            ([10, 0, 0, 5], [255, 0, 0, 0], Err(AllowError::HostBits([10, 0, 0, 0]))),
        ];
        for (addr, mask, want) in parsed {
            assert_eq!(
                AllowedNet::parse(addr, mask).map(|_| ()),
                want,
                "parse {addr:?} {mask:?}"
            );
        }

        // (address, mask, remote, admitted)
        let admitted = [
            ([0, 0, 0, 0], [0, 0, 0, 0], [10, 1, 2, 3], true),
            ([0, 0, 0, 0], [0, 0, 0, 0], [255, 255, 255, 255], true),
            ([192, 168, 1, 0], [255, 255, 255, 0], [192, 168, 1, 0], true),
            ([192, 168, 1, 0], [255, 255, 255, 0], [192, 168, 1, 255], true),
            ([192, 168, 1, 0], [255, 255, 255, 0], [192, 168, 0, 255], false),
            ([192, 168, 1, 0], [255, 255, 255, 0], [192, 168, 2, 0], false),
            ([10, 0, 0, 5], [255, 255, 255, 255], [10, 0, 0, 5], true),
            ([10, 0, 0, 5], [255, 255, 255, 255], [10, 0, 0, 4], false),
            ([10, 0, 0, 5], [255, 255, 255, 255], [10, 0, 0, 6], false),
        ];
        for (addr, mask, remote, want) in admitted {
            let net = AllowedNet::parse(addr, mask).expect("a valid allowed network");
            assert_eq!(net.admits(remote), want, "{remote:?} inside {addr:?} {mask:?}");
        }

        // (stored field 6, restored allowed network), where absent means any address
        let stored = [
            (None, None),
            (
                Some([192, 168, 1, 0, 255, 255, 255, 0]),
                Some(AllowedNet {
                    addr: [192, 168, 1, 0],
                    mask: [255, 255, 255, 0],
                }),
            ),
            (Some([192, 168, 1, 7, 255, 255, 255, 0]), None),
        ];
        for (field, want) in stored {
            // A network from before the restore, so the restore is seen to replace it
            let earlier = AllowedNet {
                addr: [10, 0, 0, 0],
                mask: [255, 0, 0, 0],
            };
            TCP_ALLOW.lock(|slot| slot.set(Some(earlier)));
            restore(Some(WifiRecord {
                version: RECORD_VERSION,
                ssid: b"kodu".to_vec(),
                password: None,
                extra: None,
                enabled: None,
                tcp_companion: Some(true),
                tcp_allow: field,
                wifi_time: None,
            }));
            assert_eq!(tcp_allow(), want, "restored from {field:?}");
        }
    }

    /// The record stores the first network in the fields a build that predates the list wrote, and
    /// the rest behind it, so the split and the fold are each other's inverse at every length.
    #[test]
    fn split_fold_inverse() {
        let mut networks = Networks::new();
        for i in 0..WIFI_NETWORKS_CAP {
            let n = u8::try_from(i).unwrap();
            networks
                .push(SavedNetwork {
                    ssid: Ssid::from_slice(&[b'a' + n; 4]).unwrap(),
                    secret: Secret::from_slice(&[b'p' + n; 8]).unwrap(),
                })
                .unwrap();
        }
        for len in 0..=WIFI_NETWORKS_CAP {
            let slice = &networks[..len];
            let record = to_record(slice);
            assert_eq!(
                record.extra.as_ref().map_or(0, Vec::len),
                len.saturating_sub(1),
                "entries after the first are stored in extra"
            );
            assert_eq!(from_record(&record).as_slice(), slice);
        }

        // A record written before the list existed has one network and no extra field at all
        let old = WifiRecord {
            version: RECORD_VERSION,
            ssid: b"kodu".to_vec(),
            password: Some(b"seesamseesam".to_vec()),
            extra: None,
            enabled: None,
            tcp_companion: None,
            tcp_allow: None,
            wifi_time: None,
        };
        let folded = from_record(&old);
        assert_eq!(folded.len(), 1);
        assert_eq!(folded[0].ssid.as_slice(), b"kodu");
        assert_eq!(folded[0].secret.as_slice(), b"seesamseesam");

        // A nameless entry joins nothing, so the fold drops it rather than keeping a slot open for
        // a network that cannot be picked.
        let blank = WifiRecord {
            version: RECORD_VERSION,
            ssid: Vec::new(),
            password: Some(b"seesamseesam".to_vec()),
            extra: Some(alloc::vec![WifiEntry {
                ssid: b"kohvik".to_vec(),
                password: Vec::new(),
            }]),
            enabled: None,
            tcp_companion: None,
            tcp_allow: None,
            wifi_time: None,
        };
        let folded = from_record(&blank);
        assert_eq!(folded.len(), 1);
        assert_eq!(folded[0].ssid.as_slice(), b"kohvik");
    }
}
