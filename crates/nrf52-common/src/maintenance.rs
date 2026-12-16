//! nRF52 maintenance support for identity records and factory reset.
//!
//! The identity record occupies an internal-flash page and is accessed through the driver selected
//! by the build.
//! When the store is on a separate flash device, factory reset erases the store before the identity page,
//! and if that erase fails, the identity page is not erased.
//! Boards without a store erase only the identity page.

use firmware_common::identity_key::StoredKey;
use firmware_common::maintenance::{ResetScope, WipeBoard};

use crate::flash::{self, Internal};

/// Internal-flash identity page and flash driver used to erase or rewrite it
pub(crate) struct Identity {
    /// `None` where the page is inaccessible: a `ble` build whose SoftDevice is not installed.
    /// Such a build serves the reboot and declines the wipe, rather than serving neither.
    flash: Option<Internal>,
    offset: u32,
    page_size: u32,
    /// Reset scope of the board when `flash` is `Some`
    reset_scope: ResetScope,
}

impl WipeBoard for Identity {
    fn reset_scope(&self) -> ResetScope {
        if self.flash.is_some() {
            self.reset_scope
        } else {
            ResetScope::RebootOnly
        }
    }

    async fn erase_identity(&mut self) -> bool {
        match &mut self.flash {
            Some(flash) => flash::erase_page(flash, self.offset, self.page_size).await,
            None => false,
        }
    }

    async fn write_identity(&mut self, key: &StoredKey) -> bool {
        match &mut self.flash {
            Some(flash) => flash::write_identity(flash, self.offset, self.page_size, key).await,
            None => false,
        }
    }

    fn reset() -> ! {
        cortex_m::peripheral::SCB::sys_reset()
    }
}

/// Serve maintenance requests until one resets the board.
/// `reset_scope` is [`ResetScope::StoreThenIdentity`] on a board whose store is on a separate part,
/// and [`ResetScope::IdentityOnly`] on a board without a store.
pub async fn serve(flash: Option<Internal>, offset: u32, page_size: u32, reset_scope: ResetScope) -> ! {
    let mut board = Identity {
        flash,
        offset,
        page_size,
        reset_scope,
    };
    firmware_common::maintenance::serve(&mut board).await
}
