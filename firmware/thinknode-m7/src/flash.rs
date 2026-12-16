//! Internal flash layout for the node store and identity partition.
//!
//! `esp_common::flash` provides bounded flash access.
//! The constants here match the board's
//! `partitions.csv`, and `Window::new` checks that the store layout fits without overlapping
//! identity.

use esp_common::flash::Window;

pub use esp_common::flash::{Flash, Session};

/// Start offset of the `storage` partition (partitions.csv)
pub const STORAGE_BASE: u32 = 0x0059_0000;
/// Total length of the `storage` partition
pub const STORAGE_LEN: u32 = 0x0026_F000;

/// Validated store window and identity partition boundaries
pub const WINDOW: Window = Window::new(
    STORAGE_BASE,
    STORAGE_LEN,
    crate::identity::FLASH_OFFSET,
    crate::identity::SECTOR_SIZE,
);
