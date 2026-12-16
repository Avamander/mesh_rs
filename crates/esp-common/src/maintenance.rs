//! Console `wipe-identity` and companion `REBOOT` handling for boards without a data store.
//!
//! The identity record is the board's only persistent state.
//! Erasing its sector therefore performs
//! a complete factory reset, and the next boot provisions a fresh key.
//! For a repeater halted by a
//! damaged record, the console's `wipe-identity` command is the only available recovery mechanism.

use esp_storage::FlashStorage;
use firmware_common::flash_window::Blocking;
use firmware_common::identity_key::StoredKey;
use firmware_common::maintenance::{ResetScope, WipeBoard};

/// Flash sector that stores this board's identity record
struct Identity {
    flash: FlashStorage<'static>,
    offset: u32,
    sector_size: u32,
}

impl WipeBoard for Identity {
    fn reset_scope(&self) -> ResetScope {
        ResetScope::IdentityOnly
    }

    async fn erase_identity(&mut self) -> bool {
        self.flash.erase(self.offset, self.offset + self.sector_size).is_ok()
    }

    async fn write_identity(&mut self, key: &StoredKey) -> bool {
        firmware_common::identity::write_key_async(
            &mut Blocking::new(&mut self.flash),
            self.offset,
            self.sector_size,
            key,
        )
        .await
    }

    fn reset() -> ! {
        crate::reset::full_system_reset()
    }
}

/// Serve maintenance requests until one resets the board
#[embassy_executor::task]
pub async fn identity_wipe_task(flash: FlashStorage<'static>, offset: u32, sector_size: u32) -> ! {
    let mut board = Identity {
        flash,
        offset,
        sector_size,
    };
    firmware_common::maintenance::serve(&mut board).await
}
