//! Live admin, guest and read-only credentials for the login server.
//!
//! The engine loop mirrors these credentials into the login server, and the panel displays them.
//! Console changes rewrite the record.
//! Builds provide initial admin and guest passwords: none for a repeater and the defaults for a room.
//! A later stored record overrides them, so changes survive reboots.
//!
//! An unset credential admits no login, an empty one admits a blank password, and any other is the password.
//! A node with no password set does not act as a login server, which is the initial state of a fresh repeater.
//! The read-only password applies on a repeater or sensor only.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::RefCell;

use embassy_sync::blocking_mutex::Mutex as BlockingMutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use mesh_core::proto::meshcore::login::{LoginPasswords, MAX_PASSWORD_LEN, PasswordKind};

use crate::records::{LoginRecord, RECORD_VERSION};

/// One password, bounded to what the wire login holds
pub type Password = heapless::String<MAX_PASSWORD_LEN>;

/// Credential role targeted by a `login` command
pub type Which = PasswordKind;

/// CLI and report label for the credential
#[must_use]
pub fn name(which: Which) -> &'static str {
    match which {
        Which::Admin => "admin",
        Which::Guest => "guest",
        Which::ReadOnly => "ro",
    }
}

/// Active login credentials (`None` when unset)
pub struct Credentials {
    pub admin: Option<Password>,
    pub guest: Option<Password>,
    pub ro: Option<Password>,
}

impl Credentials {
    fn slot_mut(&mut self, which: Which) -> &mut Option<Password> {
        match which {
            Which::Admin => &mut self.admin,
            Which::Guest => &mut self.guest,
            Which::ReadOnly => &mut self.ro,
        }
    }
}

static CONFIG: BlockingMutex<CriticalSectionRawMutex, RefCell<Credentials>> =
    BlockingMutex::new(RefCell::new(Credentials {
        admin: None,
        guest: None,
        ro: None,
    }));

/// Fires on every change, so the engine loop applies it to the live login server while it waits on
/// its other inputs rather than on a separate timer.
static CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Wait for the credentials to change
pub fn wait_changed() -> impl Future<Output = ()> {
    CHANGED.wait()
}

fn note_change() {
    CHANGED.signal(());
}

/// Whether any credential is set, enabling the login server
#[must_use]
pub fn configured() -> bool {
    CONFIG.lock(|c| {
        let s = c.borrow();
        s.admin.is_some() || s.guest.is_some() || s.ro.is_some()
    })
}

/// Live credentials as display strings for the UI
#[must_use]
pub fn current() -> Credentials {
    CONFIG.lock(|c| {
        let s = c.borrow();
        Credentials {
            admin: s.admin.clone(),
            guest: s.guest.clone(),
            ro: s.ro.clone(),
        }
    })
}

/// Live credentials as byte vectors for the login server (`None` when unset)
#[must_use]
pub fn current_bytes() -> LoginPasswords {
    CONFIG.lock(|c| {
        let s = c.borrow();
        let bytes = |p: &Option<Password>| p.as_ref().map(|p| p.as_bytes().to_vec());
        LoginPasswords {
            admin: bytes(&s.admin),
            guest: bytes(&s.guest),
            ro: bytes(&s.ro),
        }
    })
}

/// Install what the boot restore read, falling back to the build-time defaults on a node that has stored nothing.
/// Called once, before the engine builds.
/// The defaults are not persisted: a compile-time password applies fresh each boot until an operator stores an
/// override.
pub fn restore(record: Option<LoginRecord>, default_admin: Option<&str>, default_guest: Option<&str>) {
    CONFIG.lock(|c| {
        let mut s = c.borrow_mut();
        match record {
            Some(r) => {
                s.admin = from_bytes(r.admin);
                s.guest = from_bytes(r.guest);
                s.ro = from_bytes(r.ro);
            }
            None => {
                s.admin = from_str(default_admin);
                s.guest = from_str(default_guest);
                s.ro = None;
            }
        }
    });
    note_change();
}

/// Set one credential and persist the whole record.
/// An empty value admits a blank password.
pub fn set(which: Which, value: &str) {
    CONFIG.lock(|c| *c.borrow_mut().slot_mut(which) = from_str(Some(value)));
    persist();
    note_change();
}

/// A credential as shown on the console and the panel: "not set", "no password" for an empty one, or the password
#[must_use]
pub fn label(password: &Option<Password>) -> &str {
    match password.as_deref() {
        None => "not set",
        Some("") => "no password",
        Some(p) => p,
    }
}

/// Unset one credential, so it admits no login, and persist the whole record
pub fn unset(which: Which) {
    CONFIG.lock(|c| *c.borrow_mut().slot_mut(which) = None);
    persist();
    note_change();
}

/// Replace all credentials at once, as the admin CLI sets them, and persist the whole record
pub fn replace(passwords: &LoginPasswords) {
    CONFIG.lock(|c| {
        let mut s = c.borrow_mut();
        s.admin = from_bytes(passwords.admin.clone());
        s.guest = from_bytes(passwords.guest.clone());
        s.ro = from_bytes(passwords.ro.clone());
    });
    persist();
    note_change();
}

/// Clear all credentials, disabling the login server
pub fn clear() {
    CONFIG.lock(|c| {
        let mut s = c.borrow_mut();
        s.admin = None;
        s.guest = None;
        s.ro = None;
    });
    persist();
    note_change();
}

/// Whether a change made now will still be set after a reboot
#[must_use]
pub fn settings_persist() -> bool {
    crate::flash_store::store_mounted()
}

/// File the record, if this board has a store to file it in.
/// The record is rewritten whole: it is one map entry, so a partial write has no meaning.
fn persist() {
    if !crate::flash_store::store_mounted() {
        return;
    }
    let record = CONFIG.lock(|c| {
        let s = c.borrow();
        let bytes = |p: &Option<Password>| p.as_ref().map(|p| p.as_bytes().to_vec());
        LoginRecord {
            version: RECORD_VERSION,
            admin: bytes(&s.admin),
            guest: bytes(&s.guest),
            ro: bytes(&s.ro),
        }
    });
    crate::flash_store::persist(crate::flash_store::StorageWrite::Login(Box::new(record)));
}

/// Convert a stored byte password to a bounded display string, with invalid UTF-8 unset
fn from_bytes(bytes: Option<Vec<u8>>) -> Option<Password> {
    from_str(core::str::from_utf8(bytes.as_deref()?).ok())
}

/// A string to a bounded password, clipped to the cap of the wire login
fn from_str(s: Option<&str>) -> Option<Password> {
    let s = s?;
    let mut p = Password::new();
    for c in s.chars().take(MAX_PASSWORD_LEN) {
        if p.push(c).is_err() {
            break;
        }
    }
    Some(p)
}
