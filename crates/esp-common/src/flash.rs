//! Internal flash access for the store and its separate identity partition.
//!
//! `firmware_common::flash_window` translates and bounds store offsets over the blocking flash driver.
//! [`Window`] defines the board's partition layout, while identity erasure uses absolute addresses outside the store
//! window.
//!
//! Boards declare addresses alongside `partitions.csv`.
//! Both partitions use `data, undefined`, and the bootloader crate's partition table API does not expose names to
//! distinguish them.

use esp_storage::{FlashStorage, FlashStorageError};
use firmware_common::flash_window::Blocking;
use firmware_common::identity_key::StoredKey;

/// The driver behind store sessions, which reaches above 16 MiB with `wide-flash`
#[cfg(feature = "wide-flash")]
type Store = crate::wide_flash::WideFlash;
#[cfg(not(feature = "wide-flash"))]
type Store = FlashStorage<'static>;

/// Store session restricted to the configured partition window
pub type Session<'d> = firmware_common::flash_window::Session<Blocking<'d, Store>>;

/// Store and identity partition addresses and sizes
#[derive(Clone, Copy)]
pub struct Window {
    /// Start of the store partition
    base: u32,
    /// Store partition length and reported session capacity, in bytes
    len: u32,
    /// Absolute start address of the identity partition
    identity: u32,
    /// Identity partition length to erase, in bytes
    identity_len: u32,
}

impl Window {
    /// Validate partition addresses from the board's `partitions.csv` against the store layout.
    ///
    /// Assertions are evaluated at compile time when the board declares its window as a `const`.
    #[must_use]
    pub const fn new(base: u32, len: u32, identity: u32, identity_len: u32) -> Window {
        assert!(
            firmware_common::flash_store::RESERVED.end <= len,
            "the store's partition map does not fit this board's storage partition"
        );
        assert!(
            identity >= base + len || identity + identity_len <= base,
            "the identity partition overlaps the store partition"
        );
        assert!(
            identity + identity_len <= 1 << 24,
            "the identity partition ends past 16 MiB, which the ROM flash calls cannot address"
        );
        Window {
            base,
            len,
            identity,
            identity_len,
        }
    }

    /// Absolute start address of the identity partition
    #[cfg(feature = "headless-node")]
    pub(crate) const fn identity(&self) -> u32 {
        self.identity
    }

    /// Identity partition length, in bytes
    #[cfg(feature = "headless-node")]
    pub(crate) const fn identity_len(&self) -> u32 {
        self.identity_len
    }
}

/// Create the internal-flash driver and restore saved radio calibration where supported.
///
/// Calibration must be restored before radio controller initialization to take effect.
#[must_use]
pub fn take(flash: esp_hal::peripherals::FLASH<'static>) -> FlashStorage<'static> {
    #[allow(unused_mut, reason = "the restore below is compiled out on a board with no radio")]
    let mut storage = FlashStorage::new(flash);
    #[cfg(all(feature = "esp32s3", any(feature = "ble", feature = "wifi")))]
    crate::phycal::restore(&mut storage, crate::phycal::FLASH_OFFSET);
    storage
}

/// Internal-flash owner providing sessions restricted to the store partition
pub struct Flash {
    inner: Store,
    window: Window,
}

impl Flash {
    /// Take ownership of `FlashStorage`, with store sessions restricted to `window`
    #[must_use]
    pub fn new(inner: FlashStorage<'static>, window: Window) -> Flash {
        #[cfg(feature = "wide-flash")]
        let inner = crate::wide_flash::WideFlash::new(inner);
        Flash { inner, window }
    }

    /// The ROM-path driver, for the identity and calibration partitions below 16 MiB
    pub(crate) fn low(&mut self) -> &mut FlashStorage<'static> {
        #[cfg(feature = "wide-flash")]
        return self.inner.low();
        #[cfg(not(feature = "wide-flash"))]
        &mut self.inner
    }

    /// Start a store session over the configured partition window
    pub fn session(&mut self) -> Session<'_> {
        Session::new(Blocking::new(&mut self.inner), self.window.base, self.window.len)
    }

    /// Erase the identity partition outside the store window
    pub fn erase_identity(&mut self) -> Result<(), FlashStorageError> {
        let (from, len) = (self.window.identity, self.window.identity_len);
        self.low().erase(from, from + len)
    }

    /// Read the stored identity key, returning `None` if blank or invalid
    pub async fn read_identity_key(&mut self) -> Option<StoredKey> {
        let at = self.window.identity;
        firmware_common::identity::read_key_async(&mut Blocking::new(self.low()), at).await
    }

    /// Write `key` to the identity partition
    pub async fn write_identity(&mut self, key: &StoredKey) -> bool {
        let (at, len) = (self.window.identity, self.window.identity_len);
        firmware_common::identity::write_key_async(&mut Blocking::new(self.low()), at, len, key).await
    }

    /// Save updated radio PHY calibration data to its reserved partition outside the store window
    #[cfg(all(feature = "esp32s3", any(feature = "ble", feature = "wifi")))]
    pub(crate) fn save_phy_cal(&mut self) {
        crate::phycal::save_if_new(self.low(), crate::phycal::FLASH_OFFSET);
    }
}
