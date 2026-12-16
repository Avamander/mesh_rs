//! Board-specific identity partition and the shared ESP entropy source

use esp_storage::FlashStorage;

/// Identity partition offset (partitions.csv), the last sector of the 8 MB part so it can never
/// collide with NVS.
pub const FLASH_OFFSET: u32 = 0x007F_F000;
/// Identity record sector size
pub const SECTOR_SIZE: u32 = FlashStorage::SECTOR_SIZE;

pub use esp_common::entropy::Entropy;
