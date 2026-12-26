//! Persistence and outbound side effects of engine events.
//!
//! After each engine step, this module writes state changes to flash and forwards updates to the radio and clock.

use mesh_core::proto::meshcore::cli;
use mesh_core::proto::meshcore::state::State;
use mesh_core::proto::meshcore::{Command, Event, NodeSetting};
use mesh_core::records::{
    ConfigRecord, ConfigValue, ConfigWrite, ContactFingerprints, ContactWrite, config_change_write, contact_change,
    prune_fingerprints,
};
pub use mesh_core::records::{key_prefix, to_contact_snapshot};

use super::radio_control;
use crate::RadioControl;
use crate::flash_store::StorageWrite;
use crate::wall_clock::{ClockSource, claim, set_wall_clock_unix};

/// Persist fingerprints a node keeps, twice the resident cap, non-resident ones dropped past it
pub(super) const CONTACT_FINGERPRINTS: usize = 2 * mesh_core::budget::HOT_CONTACTS;

/// Queue for flash whatever a command is about to change, before the engine applies it.
/// A setting re-chosen at its stored value writes nothing, and a rejected one still persists and is rejected again on
/// replay.
///
/// The operator's own location is mirrored to the position module, since parts of a screenless node that fall back to
/// it cannot reach the engine's config.
/// A timezone change is taken into [`crate::tz`] the same way, so the console and the status pages read the panel's
/// edit at once.
pub(super) fn persist_command(cmd: &Command) {
    if let Command::Configure(setting) = cmd {
        persist_setting(setting);
    }
}

/// Queue one setting for flash and mirror it where a screenless node reads it outside the engine
fn persist_setting(setting: &NodeSetting) {
    if let NodeSetting::AdvertLocation(at) = setting {
        crate::position::set_client_location(*at);
    }
    if let NodeSetting::AdvertLocPolicy(policy) = setting {
        crate::position::set_advert_policy(*policy);
    }
    if let NodeSetting::KeyImport(on) = setting {
        crate::identity_key::set_import_allowed(*on);
    }
    // The observer and the panel read the name outside the engine, which adverts it itself
    if let NodeSetting::Name(name) = setting {
        crate::node_name::set(name);
    }
    crate::tz::adopt(setting);
    #[cfg(feature = "client-repeat")]
    if let Some(retune) = crate::client_repeat::adopt(setting) {
        radio_control(retune);
    }
    if let Some(record) = ConfigRecord::from_setting(setting) {
        crate::flash_store::persist_config(record);
    }
}

/// Log a rejected login with its reason.
/// The client receives no reply, so the log is the operator's only way to distinguish a wrong password from a client
/// whose clock is off.
pub(super) fn log_login_refusal(ev: &Event) {
    if let Event::LoginRejected { from, reason } = ev {
        defmt::warn!("login: rejected {=[u8]:02x}: {=str}", &from[..4], reason.as_str());
    }
}

/// Persists a change made outside `Command::Configure` (the admin CLI's `set`, `region`, `scope` and password commands,
/// `SetDefaultScope`, `SetChannelScope`), which mutate engine state with nothing this driver could intercept.
/// Keyed off the events those handlers emit.
pub(super) fn persist_config_change(ev: &Event) {
    match ev {
        // An admin `set`, stored like a companion `Configure`.
        // A radio setting also retunes the chip here, since no companion dispatch stands between the CLI and the radio
        // loop.
        Event::SettingChanged(setting) => {
            persist_setting(setting);
            match setting {
                NodeSetting::RadioParams {
                    freq_khz,
                    spreading_factor,
                    bandwidth_khz,
                    coding_rate,
                } => radio_control(RadioControl::SetParams {
                    freq_hz: crate::client_repeat::on_air_hz(freq_khz.saturating_mul(1000)),
                    bandwidth_khz: *bandwidth_khz,
                    spreading_factor: *spreading_factor,
                    coding_rate: *coding_rate,
                    confirm: false,
                }),
                NodeSetting::TxPower(dbm) => {
                    radio_control(RadioControl::SetTxPower(i32::from(*dbm)));
                }
                _ => {}
            }
            return;
        }
        // The login store files the record and signals the loop, which passes it back to the engine
        #[cfg(feature = "login")]
        Event::LoginPasswordsChanged(passwords) => {
            crate::login::replace(passwords);
            return;
        }
        // A held offset is the one the radio loop has published, and is stored only once it has published one
        Event::CadTune(cli::CadTune::Hold) => {
            if let Some(cad) = crate::transport::cad_state() {
                crate::flash_store::persist_config(ConfigRecord::new(ConfigValue::CadPin(Some(cad.offset))));
            }
            return;
        }
        _ => {}
    }
    match config_change_write(ev) {
        Some(ConfigWrite::Config(record)) => crate::flash_store::persist_config(record),
        // The storage side patches only the scope fields onto the slot's stored record
        Some(ConfigWrite::ChannelScope(record)) => crate::flash_store::persist(StorageWrite::ChannelScope(record)),
        // A build without the login server stores no passwords
        Some(ConfigWrite::Login(_)) | None => {}
    }
}

/// Applies the admin CLI's adopted wall clock through the same claim a companion set-time makes, so clock-source
/// priority applies and a GNSS or SNTP time outranks it.
pub(super) fn apply_clock_change(ev: &Event, build_epoch: u32) {
    match ev {
        Event::ClockSet(epoch) => {
            let _ = claim(*epoch, ClockSource::App);
        }
        // Reset to the build time under a new source, so the checkpoint writer stores it (and the S3 re-anchors its RTC
        // timer) before the reboot that follows, and the next boot restores the build time rather than the time this
        // one had reached.
        Event::ClockReset => set_wall_clock_unix(build_epoch, ClockSource::Manual),
        _ => {}
    }
}

/// Applies the admin CLI's front-end receive-gain switch to the rest level the board's transmit switch returns to,
/// taking effect at the next receive turn.
pub(super) fn apply_fem_change(ev: &Event) {
    if let Event::FemRxGainChanged(on) = ev {
        crate::sx1262::set_fem_rx_gain(*on);
    }
}

/// Serves the admin CLI's power-off through the board's power-off path, which a board without one declines
pub(super) fn apply_power_off(ev: &Event) {
    let served = match ev {
        Event::PowerOff => crate::power::request_power_off(),
        #[cfg(feature = "rtc-wake")]
        Event::PowerOffFor(minutes) => crate::power::request_timed_power_off(*minutes),
        _ => return,
    };
    if !served {
        diag!("power-off: no board path");
    }
}

/// Sends a listen-before-talk change or a CAD calibration steer to the radio loops
pub(super) fn apply_radio_change(ev: &Event) {
    let msg = match ev {
        Event::LbtChanged { mode, rssi_threshold } => RadioControl::SetLbt(*mode, *rssi_threshold),
        Event::CadTune(tune) => match radio_cad_tune(*tune) {
            Some(tune) => RadioControl::CadTune(tune),
            None => return,
        },
        #[cfg(feature = "repeater")]
        Event::QosRadioChanged(cfg) => RadioControl::SetQos(*cfg),
        _ => return,
    };
    radio_control(msg);
}

/// The engine's CAD tune request converted for the radio loop.
/// A hold pins the offset the radio of record has published, so it is `None` until that loop has published one.
fn radio_cad_tune(tune: cli::CadTune) -> Option<crate::CadTune> {
    Some(match tune {
        cli::CadTune::Pin(offset) => crate::CadTune::Pin(offset),
        cli::CadTune::Hold => crate::CadTune::Pin(crate::transport::cad_state()?.offset),
        cli::CadTune::Auto => crate::CadTune::Auto,
        cli::CadTune::ProbeOff => crate::CadTune::ProbeOff,
        cli::CadTune::ProbeEvery(secs) => crate::CadTune::ProbeEvery(secs),
        cli::CadTune::ProbeAuto => crate::CadTune::ProbeAuto,
        cli::CadTune::Reset => crate::CadTune::Reset,
    })
}

/// The node's state for its own contact writes: the fingerprints gating them, the removals the write queue rejected,
/// and the sweep count the fingerprints were last checked against.
#[derive(Default)]
pub(super) struct ContactPersist {
    /// One entry per contact persisted since boot, capped at [`CONTACT_FINGERPRINTS`]
    pub(super) fps: ContactFingerprints,
    /// Key prefixes whose removal a full queue rejected, retried at the next contact event.
    /// Small and inline: a removal arrives one contact at a time, and the queue drains between events.
    pub(super) removals: heapless::Vec<[u8; 8], 8>,
    /// The sweep count the fingerprints were last pruned against
    pub(super) swept_seen: u32,
}

/// Persists contact changes through [`contact_change`], which reads from the engine's table rather than event fields.
/// A fingerprint moves only where the queue took the write, so a rejected one is retried on the next event for that
/// contact.
pub(super) fn persist_contact_change(state: &State, ev: &Event, persisted: &mut ContactPersist) {
    // Removals a full queue rejected, retried ahead of whatever this event adds
    persisted
        .removals
        .retain(|prefix| !crate::flash_store::try_persist(StorageWrite::ContactRemove(*prefix)));
    // A cap sweep frees cold records without naming them, so the fingerprints of contacts absent from the table may not
    // match flash.
    let swept = crate::flash_store::contacts_swept();
    if swept != persisted.swept_seen {
        prune_fingerprints(&mut persisted.fps, state);
        persisted.swept_seen = swept;
    }
    let removals = &mut persisted.removals;
    contact_change(state, ev, &mut persisted.fps, |write| match write {
        ContactWrite::Contact(record) => {
            // A contact write can push the partition to its cap, and the sweep that follows needs the set of records
            // still in the table, so the table's keys are sent with the write.
            crate::flash_store::note_residents(state.contacts.iter().map(|c| key_prefix(&c.public_key)));
            crate::flash_store::try_persist(StorageWrite::Contact(record))
        }
        ContactWrite::Advert { prefix, record } => {
            crate::flash_store::try_persist(StorageWrite::AdvertBlob { prefix, record })
        }
        // Flash can hold a record this boot never persisted, so the removal is queued wherever a store is mounted.
        // A removal that overflows the retry list leaves the record on flash, so the contact returns at the next boot.
        ContactWrite::Remove(prefix) => {
            if crate::flash_store::store_mounted()
                && !crate::flash_store::try_persist(StorageWrite::ContactRemove(prefix))
                && removals.push(prefix).is_err()
            {
                defmt::warn!("contact removal retries full, dropping a removal");
            }
            true
        }
    });
}
