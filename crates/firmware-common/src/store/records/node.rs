//! Single-record firmware settings and node state

use super::*;

/// Last known position record, used before the GNSS receiver acquires a fresh fix.
/// Coordinates are quantized to 0.01° (about 1.1 km) and never transmitted over the mesh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, RecordDecode)]
pub struct LastFixRecord {
    #[n(0)]
    pub version: u8,
    /// Degrees scaled by 1e6, quantised to whole multiples of [`COARSE_E6`]
    #[n(1)]
    pub lat_e6: i32,
    #[n(2)]
    pub lon_e6: i32,
    #[n(3)]
    pub alt_m: i16,
    /// Wall-clock timestamp when the fix was recorded
    #[n(4)]
    pub fixed_unix: u32,
}

impl LastFixRecord {
    /// Create a record with coordinates quantized to [`COARSE_E6`]
    #[must_use]
    pub fn new(lat_e6: i32, lon_e6: i32, alt_m: i16, fixed_unix: u32) -> LastFixRecord {
        LastFixRecord {
            version: RECORD_VERSION,
            lat_e6: coarse_e6(lat_e6),
            lon_e6: coarse_e6(lon_e6),
            alt_m,
            fixed_unix,
        }
    }
}

impl Record for LastFixRecord {
    fn version(&self) -> u8 {
        self.version
    }
}

/// Whether public channel discovery scanning is enabled (disabled by default)
#[derive(Debug, Clone, PartialEq, Eq, Encode, RecordDecode)]
pub struct DiscoveryRecord {
    #[n(0)]
    pub version: u8,
    #[n(1)]
    pub enabled: bool,
}

impl Record for DiscoveryRecord {
    fn version(&self) -> u8 {
        self.version
    }
}

/// Saved Wi-Fi station networks and companion TCP configuration.
/// Network SSIDs and passphrases are stored as raw byte slices, and an empty `ssid` disables Wi-Fi.
#[derive(Debug, PartialEq, Eq, Encode, RecordDecode)]
pub struct WifiRecord {
    #[n(0)]
    pub version: u8,
    /// Primary network SSID (empty disables Wi-Fi)
    #[cbor(n(1), with = "minicbor::bytes")]
    pub ssid: Vec<u8>,
    /// Primary network passphrase or 64-digit hex PSK (`None` or empty for open networks)
    #[cbor(n(2), with = "minicbor::bytes")]
    pub password: Option<Vec<u8>>,
    /// Additional saved networks beyond the primary entry
    #[n(3)]
    pub extra: Option<Vec<WifiEntry>>,
    /// Whether Wi-Fi is enabled for boards without a UI toggle (defaults to `true` when `None`)
    #[n(4)]
    pub enabled: Option<bool>,
    /// Whether the TCP companion server is enabled (defaults to `false` when `None`)
    #[n(5)]
    pub tcp_companion: Option<bool>,
    /// Allowed IPv4 network and netmask as `[addr, mask]` (allows any address when `None`)
    #[n(6)]
    pub tcp_allow: Option<[u8; 8]>,
    /// Beacon time setting: byte 0 nonzero when on, then the pinned BSSID or six zero bytes (on without a pin when
    /// `None`).
    #[n(7)]
    pub wifi_time: Option<[u8; 7]>,
}

/// Additional Wi-Fi network entry stored in [`WifiRecord::extra`]
#[derive(Debug, PartialEq, Eq, Encode, RecordDecode)]
pub struct WifiEntry {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub ssid: Vec<u8>,
    /// Passphrase or PSK (empty for open networks)
    #[cbor(n(1), with = "minicbor::bytes")]
    pub password: Vec<u8>,
}

impl Record for WifiRecord {
    fn version(&self) -> u8 {
        self.version
    }
}

/// Persisted radio frequency calibration offset
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, RecordDecode)]
pub struct FreqCalRecord {
    #[n(0)]
    pub version: u8,
    /// Signed frequency offset in hertz, clamped to board limits on restore
    #[n(1)]
    pub applied_hz: i32,
    /// Carrier frequency in hertz where `applied_hz` was measured
    #[n(2)]
    pub base_hz: u32,
}

impl Record for FreqCalRecord {
    fn version(&self) -> u8 {
        self.version
    }
}

/// Persisted battery ADC calibration factor
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, RecordDecode)]
pub struct AdcCalRecord {
    #[n(0)]
    pub version: u8,
    /// Calibration multiplier in thousandths (1000 is unadjusted)
    #[n(1)]
    pub milli: u16,
}


impl Record for AdcCalRecord {
    fn version(&self) -> u8 {
        self.version
    }
}
