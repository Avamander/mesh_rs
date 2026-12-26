//! Flash persistence: the key value store, record schemas and the store task

pub mod flash_store;
pub mod flash_window;
pub mod records;
#[cfg(feature = "sector-store")]
pub mod sector_flash;
pub mod store_task;
pub mod store_words;
