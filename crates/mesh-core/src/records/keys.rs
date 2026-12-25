//! Store keys: 9-byte map keys of a tag byte and an identity, and the config bytes of single-value records

/// Reserved config bytes descending from 0xFF, outside the `ConfigKey` space, filed via
/// [`config_key`]: [`LayoutRecord`](super::LayoutRecord) at the top, then one per single-value record ([`SingleKey`]).
pub const LAYOUT_KEY: u8 = 0xFF;
pub const PREFS_KEY: u8 = 0xFE;
pub const NOTIFY_KEY: u8 = 0xFD;
pub const MSG_EPOCH_KEY: u8 = 0xFC;
pub const SYNC_CURSOR_KEY: u8 = 0xFB;
pub const OBSERVER_KEY: u8 = 0xFA;
pub const LAST_FIX_KEY: u8 = 0xF9;
pub const STATS_KEY: u8 = 0xF8;
pub const ACL_KEY: u8 = 0xF7;
pub const FREQCAL_KEY: u8 = 0xF6;
pub const DEDUP_KEY: u8 = 0xF5;
pub const MIRROR_CURSOR_KEY: u8 = 0xF4;
pub const WIFI_KEY: u8 = 0xF3;
pub const AGNSS_ANCHOR_KEY: u8 = 0xF2;
pub const UPDATES_KEY: u8 = 0xF1;
/// Reserved and never reused: a store an older build wrote may still hold a record under it
pub const MODULE_SAVE_KEY: u8 = 0xF0;
pub const OSNMA_KEY: u8 = 0xEF;
pub const CELL_KEY: u8 = 0xEE;
pub const LOGIN_KEY: u8 = 0xED;
pub const ADC_CAL_KEY: u8 = 0xEC;
pub const DISCOVERY_KEY: u8 = 0xEB;
pub const AQUARIUM_KEY: u8 = 0xEA;
pub const CLOCK_FLOOR_KEY: u8 = 0xE9;
pub const BLE_PRIVACY_KEY: u8 = 0xE8;
pub const CHANNELS_SEEDED_KEY: u8 = 0xE7;
/// Observer uplinks 2 and 3.
/// Slot 1 keeps [`OBSERVER_KEY`], so a store an older build wrote reads as slot 1 unchanged, and an older build reading
/// this store never looks under these bytes.
pub const OBSERVER2_KEY: u8 = 0xE6;
pub const OBSERVER3_KEY: u8 = 0xE5;
pub const DASHBOARD_KEY: u8 = 0xE4;
pub const CLOCK_RATE_KEY: u8 = 0xE3;
pub const CELL_TIME_KEY: u8 = 0xE2;
pub const BEACON_TIME_KEY: u8 = 0xE1;
pub const HAPTIC_CAL_KEY: u8 = 0xE0;

/// The relay filter's two settings, single-value records that keep the `ConfigKey` bytes they were
/// first filed under, so a store written before keeps them.
pub const FILTER_ENABLED_KEY: u8 = 32;
pub const ADVERT_RATE_LIMIT_KEY: u8 = 33;

/// Key-space tags ensuring global distinction and single monomorphization
const CONTACT_TAG: u8 = 1;
const CHANNEL_TAG: u8 = 2;
const BOND_TAG: u8 = 3;
const ADVERT_TAG: u8 = 4;
const CONFIG_TAG: u8 = 5;
const FILTER_RULE_TAG: u8 = 6;
const FILTER_CHAN_TAG: u8 = 7;
const ADDON_TAG: u8 = 8;

/// Builds a config-map key by zero-padding to 8 bytes
#[must_use]
pub fn config_key(index: u8) -> [u8; 9] {
    let mut key = [0u8; 9];
    key[0] = CONFIG_TAG;
    key[1] = index;
    key
}

/// Extracts the config byte from a key, if applicable
#[must_use]
pub fn config_index(key: &[u8; 9]) -> Option<u8> {
    (key[0] == CONFIG_TAG).then(|| key[1])
}

/// One of the config store's single-value records, each stored under its own reserved byte outside the `ConfigKey`
/// space except the filter settings' two.
/// The byte is stable regardless of this enum's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SingleKey {
    Prefs,
    Notify,
    MsgEpoch,
    SyncCursor,
    MirrorCursor,
    LastFix,
    AgnssAnchor,
    Osnma,
    Observer,
    /// Observer uplink 2
    Observer2,
    /// Observer uplink 3
    Observer3,
    Login,
    Wifi,
    Stats,
    Acl,
    Freqcal,
    Dedup,
    Updates,
    Cell,
    AdcCal,
    Discovery,
    Aquarium,
    ClockFloor,
    ClockRate,
    BlePrivacy,
    ChannelsSeeded,
    Dashboard,
    FilterEnabled,
    AdvertRateLimit,
    /// Cellular broadcast time setting and stored cells
    CellTime,
    /// LoRaWAN beacon time setting
    BeaconTime,
    /// Auto-calibration result of the haptic driver
    HapticCal,
}

impl SingleKey {
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            SingleKey::Prefs => PREFS_KEY,
            SingleKey::Notify => NOTIFY_KEY,
            SingleKey::MsgEpoch => MSG_EPOCH_KEY,
            SingleKey::SyncCursor => SYNC_CURSOR_KEY,
            SingleKey::MirrorCursor => MIRROR_CURSOR_KEY,
            SingleKey::LastFix => LAST_FIX_KEY,
            SingleKey::AgnssAnchor => AGNSS_ANCHOR_KEY,
            SingleKey::Osnma => OSNMA_KEY,
            SingleKey::Observer => OBSERVER_KEY,
            SingleKey::Observer2 => OBSERVER2_KEY,
            SingleKey::Observer3 => OBSERVER3_KEY,
            SingleKey::Login => LOGIN_KEY,
            SingleKey::Wifi => WIFI_KEY,
            SingleKey::Stats => STATS_KEY,
            SingleKey::Acl => ACL_KEY,
            SingleKey::Freqcal => FREQCAL_KEY,
            SingleKey::Dedup => DEDUP_KEY,
            SingleKey::Updates => UPDATES_KEY,
            SingleKey::Cell => CELL_KEY,
            SingleKey::AdcCal => ADC_CAL_KEY,
            SingleKey::Discovery => DISCOVERY_KEY,
            SingleKey::Aquarium => AQUARIUM_KEY,
            SingleKey::ClockFloor => CLOCK_FLOOR_KEY,
            SingleKey::ClockRate => CLOCK_RATE_KEY,
            SingleKey::BlePrivacy => BLE_PRIVACY_KEY,
            SingleKey::ChannelsSeeded => CHANNELS_SEEDED_KEY,
            SingleKey::Dashboard => DASHBOARD_KEY,
            SingleKey::FilterEnabled => FILTER_ENABLED_KEY,
            SingleKey::AdvertRateLimit => ADVERT_RATE_LIMIT_KEY,
            SingleKey::CellTime => CELL_TIME_KEY,
            SingleKey::BeaconTime => BEACON_TIME_KEY,
            SingleKey::HapticCal => HAPTIC_CAL_KEY,
        }
    }
}

/// The contacts-map key of a contact: a tag and the public key's first 8 bytes
#[must_use]
pub fn contact_key(public_key_prefix: [u8; 8]) -> [u8; 9] {
    let mut key = [0u8; 9];
    key[0] = CONTACT_TAG;
    key[1..].copy_from_slice(&public_key_prefix);
    key
}

/// Builds a contacts-map key for an advert blob
#[must_use]
pub fn advert_key(public_key_prefix: [u8; 8]) -> [u8; 9] {
    let mut key = [0u8; 9];
    key[0] = ADVERT_TAG;
    key[1..].copy_from_slice(&public_key_prefix);
    key
}

/// The contacts-map key of a channel slot
#[must_use]
pub fn channel_key(index: u8) -> [u8; 9] {
    let mut key = [0u8; 9];
    key[0] = CHANNEL_TAG;
    key[1] = index;
    key
}

/// The contacts-map key of a relay filter rule at its list position
#[must_use]
pub fn filter_rule_key(index: u8) -> [u8; 9] {
    let mut key = [0u8; 9];
    key[0] = FILTER_RULE_TAG;
    key[1] = index;
    key
}

/// The contacts-map key of a relay filter channel at its list position
#[must_use]
pub fn filter_chan_key(index: u8) -> [u8; 9] {
    let mut key = [0u8; 9];
    key[0] = FILTER_CHAN_TAG;
    key[1] = index;
    key
}

/// The contacts-map key of the record an add-on stores: a tag and the first 8 bytes of the SHA-256 of its name
#[must_use]
pub fn addon_key(name: &str) -> [u8; 9] {
    let digest = crate::crypto::sha256(&[name.as_bytes()]);
    let mut key = [0u8; 9];
    key[0] = ADDON_TAG;
    key[1..].copy_from_slice(&digest[..8]);
    key
}

/// Whether a contacts-map key files an add-on's record
#[must_use]
pub fn is_addon_key(key: &[u8; 9]) -> bool {
    key[0] == ADDON_TAG
}

/// Extracts the slot index from a channel key, if applicable
#[must_use]
pub fn channel_index(key: &[u8; 9]) -> Option<u8> {
    (key[0] == CHANNEL_TAG).then(|| key[1])
}

/// Extracts the public-key prefix from a contact key, if applicable
#[must_use]
pub fn contact_prefix(key: &[u8; 9]) -> Option<[u8; 8]> {
    (key[0] == CONTACT_TAG).then(|| {
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&key[1..]);
        prefix
    })
}

/// Whether a contacts-map key files an advert blob
#[must_use]
pub fn is_advert_key(key: &[u8; 9]) -> bool {
    key[0] == ADVERT_TAG
}

/// Build a contacts-partition key for a BLE bond from its address type and identity address
#[must_use]
pub fn bond_key(kind: u8, addr: [u8; 6]) -> [u8; 9] {
    let mut key = [0u8; 9];
    key[0] = BOND_TAG;
    key[1..7].copy_from_slice(&addr);
    key[7] = kind;
    key
}

/// Contacts-partition key for the local IRK, using `BOND_TAG` and a trailing byte not used by bond
/// keys.
pub const LOCAL_IRK_KEY: [u8; 9] = [BOND_TAG, 0, 0, 0, 0, 0, 0, 0, 1];

/// Extract the address type and identity address from a contacts-partition key, if it is a bond key
#[must_use]
pub fn bond_id(key: &[u8; 9]) -> Option<(u8, [u8; 6])> {
    (key[0] == BOND_TAG && key[8] == 0).then(|| {
        let mut addr = [0u8; 6];
        addr.copy_from_slice(&key[1..7]);
        (key[7], addr)
    })
}
