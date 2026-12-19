//! Collection capacity limits for each engine memory profile.
//!
//! Protocol-defined constants remain in the MeshCore protocol module.

/// The capacity tier a build selects, one per `budget-*` tier feature
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// No tier feature: every contact resident and a dedup ring sized for relaying
    Baseline,
    /// `budget-tdeck`: chat role with a flash contact tier
    Tdeck,
    /// `budget-wio`: chat role with a flash contact tier on the smallest heap
    Wio,
}

#[cfg(all(feature = "budget-tdeck", feature = "budget-wio"))]
compile_error!("select at most one budget profile: `budget-tdeck` or `budget-wio`");

/// The tier this build resolved to.
/// The `Wio` arm excludes `budget-tdeck` so setting both features still defines `PROFILE` once, leaving the
/// `compile_error!` message rather than a redefinition.
#[cfg(feature = "budget-tdeck")]
pub const PROFILE: Profile = Profile::Tdeck;
/// The tier this build resolved to
#[cfg(all(feature = "budget-wio", not(feature = "budget-tdeck")))]
pub const PROFILE: Profile = Profile::Wio;
/// The tier this build resolved to
#[cfg(not(any(feature = "budget-tdeck", feature = "budget-wio")))]
pub const PROFILE: Profile = Profile::Baseline;

/// Whether external memory is mapped behind the heap (`budget-psram`).
/// The engine sizes nothing from it, and a dependent crate reads it to size its working set.
pub const PSRAM: bool = cfg!(feature = "budget-psram");
/// Whether the build drives a dense panel (`budget-hidpi`), read the same way as [`PSRAM`]
pub const HIDPI: bool = cfg!(feature = "budget-hidpi");

/// The engine capacities a build resolves to, one `Copy` literal per tier
#[derive(Clone, Copy)]
pub struct Budget {
    /// Contacts loaded into RAM at boot: the engine table's ceiling without a flash tier, or the restore window with
    /// one.
    /// Flash keeps up to the layout's `stored_contacts`.
    pub max_contacts: usize,
    /// Contacts resident in the engine table.
    /// Below `max_contacts` where flash backs the rest, so a DM from an evicted contact faults in and a lost slot
    /// demotes the contact to flash rather than deleting it, or equal elsewhere.
    pub hot_contacts: usize,
    /// Raw signed adverts kept in RAM for contact share/export, evicted LRU by last-seen
    pub advert_payloads: usize,
    /// Group channel slots
    pub channels_cap: usize,
    /// Transport-region table entries (served and known regions)
    pub regions_cap: usize,
    /// Public hashtag channel names a repeater advertises to discovering nodes
    pub advertised_channels: usize,
    /// Discovered (not-yet-added) public channels held across a scan
    pub discovered_channels: usize,
    /// Per-band transmit-plan slots (`schedule`)
    pub tx_band_cap: usize,
    /// Routing dedup ring: recently-seen packet hashes
    pub dedup_capacity: usize,
    /// Scalar readings published by measuring tasks, each one channel and type
    pub published_readings: usize,
    /// Commands a set of add-ons may have waiting for the engine
    pub addon_commands: usize,
    /// Alerts a set of add-ons may have active at once
    pub addon_alerts: usize,
}

/// The values every tier starts from, and what a build with no tier feature resolves to.
/// Sized for the repeater role, and a chat tier lowers what it does not use.
pub const BASELINE: Budget = Budget {
    max_contacts: 100,
    // No flash tier here, so every contact is resident and nothing faults
    hot_contacts: 100,
    // No flash blob store, so received adverts are shareable, under max_contacts so eviction runs
    advert_payloads: 24,
    channels_cap: 32,
    regions_cap: 8,
    advertised_channels: 8,
    discovered_channels: 16,
    tx_band_cap: 32,
    dedup_capacity: 256,
    published_readings: 16,
    addon_commands: 8,
    addon_alerts: 4,
};

/// The `budget-tdeck` tier: chat role, so the dedup ring only serves local dispatch
pub const TDECK: Budget = Budget {
    // Keep a hot set in RAM with favourites pinned and the rest in flash, saving ~11 KB of heap
    hot_contacts: 32,
    dedup_capacity: 64,
    // A small hot set of raw adverts in RAM, the rest paged from flash on a fault, freeing ~2 KB
    advert_payloads: 8,
    regions_cap: 16,
    discovered_channels: 24,
    ..BASELINE
};

/// The `budget-wio` tier: chat role, the same dispatch-only dedup ring as `budget-tdeck`
pub const WIO: Budget = Budget {
    // A hot set in RAM, the rest in the flash contact partition, saving ~11 KB of a 96 KB heap
    hot_contacts: 32,
    dedup_capacity: 64,
    advert_payloads: 8,
    ..BASELINE
};

/// The capacities of the tier this build resolved to
pub const ACTIVE: Budget = match PROFILE {
    Profile::Baseline => BASELINE,
    Profile::Tdeck => TDECK,
    Profile::Wio => WIO,
};

// Flat aliases of the active tier's fields, so a caller writes `budget::MAX_CONTACTS`
pub const MAX_CONTACTS: usize = ACTIVE.max_contacts;
pub const HOT_CONTACTS: usize = ACTIVE.hot_contacts;
/// Whether contacts beyond the hot set are stored in flash (false when every contact is resident)
pub const COLD_CONTACTS: bool = ACTIVE.hot_contacts < ACTIVE.max_contacts;

// `hot_contacts` cannot exceed `max_contacts`
const _: () = assert!(ACTIVE.hot_contacts <= ACTIVE.max_contacts);
pub const MAX_ADVERT_PAYLOADS: usize = ACTIVE.advert_payloads;
pub const CHANNELS_CAP: usize = ACTIVE.channels_cap;
pub const REGIONS_CAP: usize = ACTIVE.regions_cap;
pub const ADVERTISED_CHANNELS_CAP: usize = ACTIVE.advertised_channels;
pub const DISCOVERED_CHANNELS_CAP: usize = ACTIVE.discovered_channels;
pub const TX_BAND_CAP: usize = ACTIVE.tx_band_cap;
pub const DEDUP_CAPACITY: usize = ACTIVE.dedup_capacity;
pub const PUBLISHED_READINGS: usize = ACTIVE.published_readings;
pub const ADDON_COMMANDS: usize = ACTIVE.addon_commands;
pub const ADDON_ALERTS: usize = ACTIVE.addon_alerts;

/// Cells of cellular broadcast time stored by the last scan, the same on every tier since only PSRAM boards scan
pub const CELL_TIME_CELLS: usize = 8;
