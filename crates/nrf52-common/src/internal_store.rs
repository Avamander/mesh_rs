//! Shared storage task for nRF boards whose store is in internal flash.
//!
//! The store is a window of pages between the end of the app slot and the identity page.
//! A firmware update writes only the app slot, so it preserves both the store and the identity.
//! `firmware_common::flash_window` confines every store access to the window, so none reaches the app image below the
//! window or the identity page above it.
//!
//! One task owns the flash driver and serves the store and the identity page through it.
//! A `softdevice` build uses the stack's driver, which schedules erases and writes between radio events.
//! Any other build uses `Nvmc` directly, with its blocking calls adapted to the async traits.

use core::convert::Infallible;
use core::marker::PhantomData;

use embassy_time::Instant;
use firmware_common::flash_store::Stores;
#[cfg(not(feature = "softdevice"))]
use firmware_common::flash_window::Blocking;
use firmware_common::flash_window::{self, Health, Snapshot, WindowError};
use firmware_common::identity_key::StoredKey;
use firmware_common::maintenance::{ResetScope, WipeBoard};
use firmware_common::store_task::{self, BootExt, Mounted, StorageHooks, StoreBoard};

use crate::Hook;
use crate::flash::{Error, Internal, PAGE_SIZE};

/// Locations of the store and the identity record in internal flash
#[derive(Clone, Copy)]
pub struct Layout {
    /// First byte offset of the store window, immediately after the app slot
    pub store_offset: u32,
    pub store_length: u32,
    /// The identity record's page, the bootloader's DFU-reserved one no incoming image overwrites
    pub identity_offset: u32,
    /// The identity record's erase page, in bytes
    pub identity_page: u32,
}

impl Layout {
    /// Fail the build if the window is not page-aligned, does not match the length of the store's partitions, does not
    /// end at the identity page, or does not start at `app_flash_end`.
    /// Raising the FLASH LENGTH in `memory.x` to fit a bigger image links cleanly and places the app over the store,
    /// so `app_flash_end` is the end of that region.
    pub const fn check(&self, app_flash_end: u32) {
        assert!((self.store_offset as usize).is_multiple_of(PAGE_SIZE));
        assert!((self.store_length as usize).is_multiple_of(PAGE_SIZE));
        assert!(firmware_common::flash_store::RESERVED.end == self.store_length);
        assert!(self.store_offset + self.store_length == self.identity_offset);
        assert!(self.store_offset == app_flash_end);
    }
}

/// The fleet bootloader's internal-store map: 256 KB of store ending at the DFU-reserved page
pub const FLEET_INTERNAL_256K: Layout = Layout {
    store_offset: 0x000B_3000,
    store_length: 0x000F_3000 - 0x000B_3000,
    identity_offset: 0x000F_3000,
    identity_page: 4096,
};

/// A store session over the window.
/// The stack's driver is already async, so only the `Nvmc` build needs the [`Blocking`] adapter.
#[cfg(not(feature = "softdevice"))]
pub type Session<'d> = flash_window::Session<Blocking<'d, Internal>>;
/// A store session over the window
#[cfg(feature = "softdevice")]
pub type Session<'d> = flash_window::Session<&'d mut Internal>;

/// Both drivers have this geometry, so a store written by one build mounts under the other
const _: () = {
    use embedded_storage_async::nor_flash::{NorFlash, ReadNorFlash};

    assert!(<Session<'static> as ReadNorFlash>::READ_SIZE == 1);
    assert!(<Session<'static> as NorFlash>::WRITE_SIZE == 4);
    assert!(<Session<'static> as NorFlash>::ERASE_SIZE == PAGE_SIZE);
};

/// Singleton internal-flash owner, lending borrowed [`Session`]s
pub struct Flash {
    inner: Internal,
    layout: Layout,
}

impl Flash {
    /// Take ownership of the flash driver, after the boot-time identity read
    #[must_use]
    pub fn new(inner: Internal, layout: Layout) -> Flash {
        Flash { inner, layout }
    }

    /// Start a store session over the store's window
    pub fn session(&mut self) -> Session<'_> {
        window(&mut self.inner, self.layout)
    }

    /// Erase the identity page, which is outside the window and addressed absolutely
    pub async fn erase_identity(&mut self) -> Result<(), Error> {
        let from = self.layout.identity_offset;
        crate::flash::erase(&mut self.inner, from, from + self.layout.identity_page).await
    }

    /// Write `key` as the identity record and return whether it succeeded
    pub async fn write_identity(&mut self, key: &StoredKey) -> bool {
        let Layout {
            identity_offset,
            identity_page,
            ..
        } = self.layout;
        crate::flash::write_identity(&mut self.inner, identity_offset, identity_page, key).await
    }
}

/// Session over the store's window of `inner`
fn window(inner: &mut Internal, layout: Layout) -> Session<'_> {
    let Layout {
        store_offset,
        store_length,
        ..
    } = layout;
    #[cfg(not(feature = "softdevice"))]
    return Session::new(Blocking::new(inner), store_offset, store_length);
    #[cfg(feature = "softdevice")]
    return Session::new(inner, store_offset, store_length);
}

/// The board's monotonic clock in microseconds for health timing
fn now_us() -> u64 {
    Instant::now().as_micros()
}

/// Mount the store at `layout` and read the records of the low-battery boot check, without writing.
/// Called before [`open_with`], and before the SoftDevice is enabled on a build that runs the boot check.
/// The future is boxed so it does not add size to the caller's future.
/// `inline` compiles it in the calling crate, so it shares the store code of [`open_with`] there.
#[inline]
pub fn mount(
    inner: &mut Internal,
    layout: Layout,
) -> core::pin::Pin<alloc::boxed::Box<dyn core::future::Future<Output = Mounted> + '_>> {
    let mut session = Health::new(window(inner, layout), now_us);
    alloc::boxed::Box::pin(async move { store_task::mount(&mut session).await })
}

/// An infallible store session with health tracking over it
fn session(flash: &mut Flash) -> Result<Health<Session<'_>>, Infallible> {
    Ok(Health::new(flash.session(), now_us))
}

/// Internal flash as the store task's board, with the storage hooks `H` the build adds to its loop
pub struct Owner<H> {
    flash: Flash,
    _build: PhantomData<H>,
}

impl<H> Owner<H> {
    #[must_use]
    pub fn new(flash: Flash) -> Owner<H> {
        Owner {
            flash,
            _build: PhantomData,
        }
    }
}

impl<H: StorageHooks + Default> StoreBoard for Owner<H> {
    type Session<'a>
        = Session<'a>
    where
        Self: 'a;
    type FlashError = WindowError<Error>;
    type OpenError = Infallible;
    type Extra = Infallible;
    type Hooks = H;

    /// The identity page is on the store's flash, so this task erases it after a store wipe
    const ERASES_IDENTITY: bool = true;

    fn open_session(&mut self) -> Result<Health<Session<'_>>, Infallible> {
        session(&mut self.flash)
    }

    fn reset() -> ! {
        cortex_m::peripheral::SCB::sys_reset()
    }

    fn flash_error_name(err: &WindowError<Error>) -> &'static str {
        err.name(crate::flash::err_reason)
    }

    async fn wipe_identity(&mut self) -> bool {
        self.flash.erase_identity().await.is_ok()
    }

    fn write_identity(&mut self, key: &StoredKey) -> impl Future<Output = bool> {
        self.flash.write_identity(key)
    }
}

/// Read everything the node needs to start from the store in `mounted`, passing any records not handled by the shared
/// read to `X`.
/// Writes only to lay out a blank window.
/// The future is boxed so `store_task::open` and the sequential-storage code it shares with `run` are emitted once
/// here, not again in the node bin that awaits this boot read.
#[inline(never)]
pub fn open_with<X: BootExt + 'static>(
    flash: &mut Flash,
    mounted: Mounted,
) -> core::pin::Pin<alloc::boxed::Box<dyn core::future::Future<Output = store_task::Boot<X>> + '_>> {
    let fut: alloc::boxed::Box<dyn core::future::Future<Output = store_task::Boot<X>> + '_> =
        alloc::boxed::Box::new(async move {
            let Ok(session) = session(flash);
            store_task::open_mounted::<_, X>(session, mounted, store_task::default_contacts_kept()).await
        });
    alloc::boxed::Box::into_pin(fut)
}

/// Owns the flash and serves queued writes and erases until reset
#[embassy_executor::task]
pub async fn storage_task(flash: Flash, stores: Result<Stores, ()>, health: Snapshot) -> ! {
    store_task::run(&mut Owner::<()>::new(flash), stores, health).await
}

/// Maintenance board whose identity page is on the store's flash and is erased with the store.
/// The maintenance task resets after the storage task reports the wipe.
struct SharedFlash {
    /// Hook that clears settings stored outside the store on a factory reset, such as a receiver's saved settings
    clear_beyond_store: Option<Hook>,
}

impl WipeBoard for SharedFlash {
    fn reset_scope(&self) -> ResetScope {
        ResetScope::SharedFlash
    }

    async fn clear_beyond_store(&mut self) {
        if let Some(clear) = self.clear_beyond_store {
            clear().await;
        }
    }

    fn reset() -> ! {
        cortex_m::peripheral::SCB::sys_reset()
    }
}

/// Serve the companion's factory reset and plain reboot, and the console's `wipe-identity`.
/// The storage task erases both the store and the identity page for a wipe.
#[embassy_executor::task]
pub async fn maintenance_task(clear_beyond_store: Option<Hook>) -> ! {
    firmware_common::maintenance::serve(&mut SharedFlash { clear_beyond_store }).await
}
