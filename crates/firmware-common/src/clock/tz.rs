//! Shared local-timezone rule and provenance state for the firmware.
//!
//! All firmware timezone readers and writers access [`TzState`] through this module, and the UI
//! mirrors updates received via [`take_change`].

use core::cell::Cell;

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use mesh_core::proto::meshcore::NodeSetting;
use mesh_core::tz::{LocalOffset, TzRule, TzSource};

pub use crate::records::TzState;

/// Active timezone state and the most recent network-offered rule, cached in RAM so re-enabling
/// `follow_network` can apply it immediately without waiting for the next DHCP offer.
#[derive(Clone, Copy)]
struct Owner {
    state: TzState,
    offer: Option<TzRule>,
}

static OWNER: Mutex<CriticalSectionRawMutex, Cell<Owner>> = Mutex::new(Cell::new(Owner {
    state: TzState::DEFAULT,
    offer: None,
}));

/// Raised on timezone state changes initiated outside the UI panel, which then reads [`OWNER`]
static CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Outcome of processing a network-offered timezone rule
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkOffer {
    /// Network timezone following is enabled and the offered rule was applied
    Applied,
    /// Network timezone following is disabled, so the offered rule was cached without applying
    Held,
}

/// Update [`OWNER`] under the mutex and return the previous and updated [`TzState`]
#[inline(never)]
fn replace(update: &dyn Fn(&mut Owner)) -> (TzState, TzState) {
    OWNER.lock(|cell| {
        let mut owner = cell.get();
        let before = owner.state;
        update(&mut owner);
        cell.set(owner);
        (before, owner.state)
    })
}

fn persist(setting: &NodeSetting) {
    if let Some(record) = crate::records::ConfigRecord::from_setting(setting) {
        crate::flash_store::persist_config(record);
    }
}

fn persist_rule(state: TzState) {
    persist(&NodeSetting::TimezoneRule {
        rule: state.rule,
        source: state.source,
    });
}

/// Initialize the timezone state from flash at boot without writing to flash or signaling a change
pub fn seed(state: TzState) {
    replace(&|owner| owner.state = state);
}

/// Set a manual timezone rule, disable `follow_network`, persist both settings, and notify the UI
pub fn set_manual(rule: TzRule) {
    let (_, now) = replace(&|owner| {
        owner.state = TzState {
            rule,
            source: TzSource::Manual,
            follow_network: false,
        };
    });
    persist_rule(now);
    persist(&NodeSetting::TimezoneFollowNetwork(false));
    CHANGED.signal(());
}

/// Enable or disable following network timezone offers.
/// Enabling it applies any cached network offer immediately.
pub fn set_follow_network(on: bool) {
    follow(on);
    persist(&NodeSetting::TimezoneFollowNetwork(on));
    CHANGED.signal(());
}

/// Update `follow_network`, applying any cached offer when enabled and persisting the rule if it
/// changed. Returns whether the active rule or source changed.
fn follow(on: bool) -> bool {
    let (before, now) = replace(&|owner| {
        owner.state.follow_network = on;
        if let (true, Some(rule)) = (on, owner.offer) {
            owner.state.rule = rule;
            owner.state.source = TzSource::Network;
        }
    });
    let changed = (before.rule, before.source) != (now.rule, now.source);
    if changed {
        persist_rule(now);
    }
    changed
}

/// Record a timezone rule offered by the network.
/// The offer is always cached in RAM and applied when `follow_network` is enabled,
/// and persisted only when the rule or source changes.
pub fn offer_from_network(rule: TzRule) -> NetworkOffer {
    let (before, now) = replace(&|owner| {
        owner.offer = Some(rule);
        if owner.state.follow_network {
            owner.state.rule = rule;
            owner.state.source = TzSource::Network;
        }
    });
    if !now.follow_network {
        return NetworkOffer::Held;
    }
    if before != now {
        persist_rule(now);
        CHANGED.signal(());
    }
    NetworkOffer::Applied
}

/// Apply a timezone setting originating from the UI's `Configure` command so the console and
/// status pages observe it immediately.
/// Raises [`CHANGED`] only when enabling `follow_network` applies a cached network offer that the UI does not yet have.
/// A change already pending delivers this setting too, since [`take_change`] reads the owner when drained.
pub fn adopt(setting: &NodeSetting) {
    match setting {
        NodeSetting::TimezoneRule { rule, source } => {
            replace(&|owner| {
                owner.state.rule = *rule;
                owner.state.source = *source;
            });
        }
        NodeSetting::TimezoneFollowNetwork(on) if follow(*on) => {
            CHANGED.signal(());
        }
        _ => {}
    }
}

/// Return the local offset in effect at `unix` seconds
#[must_use]
pub fn offset_at(unix: u32) -> LocalOffset {
    state().rule.offset_at(i64::from(unix))
}

#[must_use]
pub fn state() -> TzState {
    OWNER.lock(|cell| cell.get().state)
}

/// Return the current timezone state if [`CHANGED`] was raised since the last call
pub fn take_change() -> Option<TzState> {
    CHANGED.try_take().map(|()| state())
}
