//! Internal flash layout for the store and the identity partition, matching `partitions.csv`

use esp_common::flash::Window;

/// Start offset of the `storage` partition
pub const STORAGE_BASE: u32 = 0x003B_F000;
/// Length of the `storage` partition, the 256 KB the internal store layout fills
pub const STORAGE_LEN: u32 = 0x0004_0000;

/// Store window and identity partition, checked at compile time against the store layout
pub const WINDOW: Window = Window::new(
    STORAGE_BASE,
    STORAGE_LEN,
    crate::identity::FLASH_OFFSET,
    crate::identity::SECTOR_SIZE,
);
