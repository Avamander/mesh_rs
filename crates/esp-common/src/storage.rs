//! Shared task for managing internal-flash storage on ESP32 boards.
//!
//! Batches flash operations into single sessions to minimize CPU stalls.
//! At boot it mounts the store and reads everything the node needs, without writing.
//!
//! [`crate::flash`] restricts sessions to the board's configured partition window.
//! Erase operations use the shared system reset implementation.

use core::convert::Infallible;
use core::marker::PhantomData;

use embassy_time::Instant;
use esp_storage::FlashStorageError;
use firmware_common::flash_store::Stores;
use firmware_common::flash_window::{self, Health, WindowError};
use firmware_common::identity_key::StoredKey;
use firmware_common::store_task::{self, BootExt, StorageHooks, StoreBoard};

/// Boot read result for a node with no records beyond the shared ones
pub type Boot = store_task::Boot;

use crate::flash::{Flash, Session};

/// The flash as the store task's board, with the storage hooks `H` the build adds to its loop
pub struct Owner<H>(Flash, PhantomData<H>);

impl<H> Owner<H> {
    #[must_use]
    pub fn new(flash: Flash) -> Owner<H> {
        Owner(flash, PhantomData)
    }
}

/// Monotonic timestamp in microseconds for flash-health measurements
fn now_us() -> u64 {
    Instant::now().as_micros()
}

/// Open a store session with flash-health tracking
fn session(flash: &mut Flash) -> Result<Health<Session<'_>>, Infallible> {
    Ok(Health::new(flash.session(), now_us))
}

/// Short descriptions of flash-driver errors for diagnostic logs
fn driver_error_name(err: &FlashStorageError) -> &'static str {
    match err {
        FlashStorageError::IoError => "io error",
        FlashStorageError::IoTimeout => "io timeout",
        FlashStorageError::CantUnlock => "unlock failed",
        FlashStorageError::NotAligned => "not aligned",
        FlashStorageError::OutOfBounds => "past the flash size",
        FlashStorageError::NotSupported => "not supported",
        FlashStorageError::OtherCoreRunning => "other core running",
        FlashStorageError::Other(_) => "rom error",
        _ => "driver error",
    }
}

impl<H: StorageHooks + Default> StoreBoard for Owner<H> {
    type Session<'a>
        = Session<'a>
    where
        Self: 'a;
    type FlashError = WindowError<FlashStorageError>;
    type OpenError = Infallible;
    /// Calibration updates require no additional per-session state
    type Extra = ();
    type Hooks = H;

    /// Erase the separate identity partition after clearing the store
    const ERASES_IDENTITY: bool = true;

    fn open_session(&mut self) -> Result<Health<Session<'_>>, Infallible> {
        session(&mut self.0)
    }

    fn reset() -> ! {
        crate::reset::full_system_reset()
    }

    fn flash_error_name(err: &WindowError<FlashStorageError>) -> &'static str {
        err.name(driver_error_name)
    }

    async fn wipe_identity(&mut self) -> bool {
        self.0.erase_identity().is_ok()
    }

    async fn read_identity_key(&mut self) -> Option<StoredKey> {
        self.0.read_identity_key().await
    }

    async fn write_identity(&mut self, key: &StoredKey) -> bool {
        self.0.write_identity(key).await
    }

    /// Wait for new PHY calibration, which may occur after boot during Wi-Fi association
    #[cfg(all(feature = "esp32s3", any(feature = "ble", feature = "wifi")))]
    async fn wait_extra(&mut self) {
        crate::phycal::wait_due().await;
    }

    #[cfg(all(feature = "esp32s3", any(feature = "ble", feature = "wifi")))]
    async fn serve_extra(&mut self, _extra: (), _stores: &Result<Stores, ()>, _health: &flash_window::Snapshot) {
        self.0.save_phy_cal();
    }
}

/// Mounts the flash and reads everything the node needs to start without writing
pub fn open(flash: &mut Flash) -> core::pin::Pin<alloc::boxed::Box<dyn core::future::Future<Output = Boot> + '_>> {
    open_with::<()>(flash)
}

/// [`open`], passing any records not handled by the shared read to `X`.
/// The future is boxed so `store_task::open` and the sequential-storage code it shares with `run` are emitted once
/// here, not again in the node bin that awaits this boot read.
/// The box is allocated in internal heap, because flash access runs with the cache off
/// and the read buffers inside the future must be accessible then.
#[inline(never)]
pub fn open_with<X: BootExt + 'static>(
    flash: &mut Flash,
) -> core::pin::Pin<alloc::boxed::Box<dyn core::future::Future<Output = store_task::Boot<X>> + '_>> {
    let read = move || async move {
        let Ok(session) = session(flash);
        store_task::open::<_, X>(session, contacts_kept()).await
    };
    #[cfg(not(feature = "esp32"))]
    let fut: alloc::boxed::Box<dyn core::future::Future<Output = store_task::Boot<X>> + '_> =
        crate::psram::internal_box_with(read).expect("the boot storage read did not fit in internal heap");
    // The classic ESP32 maps no PSRAM here, so every heap block is internal
    #[cfg(feature = "esp32")]
    let fut: alloc::boxed::Box<dyn core::future::Future<Output = store_task::Boot<X>> + '_> =
        alloc::boxed::Box::new(read());
    alloc::boxed::Box::into_pin(fut)
}

/// Mounts the store and reads the records of the low-battery boot check, before [`open_mounted`] and without writing.
/// The future is boxed in internal heap for the same reasons as in [`open_mounted`].
#[cfg(feature = "battery-floor")]
#[inline(never)]
pub fn mount(
    flash: &mut Flash,
) -> core::pin::Pin<alloc::boxed::Box<dyn core::future::Future<Output = store_task::Mounted> + '_>> {
    crate::psram::internal_dyn(move || async move {
        let Ok(mut session) = session(flash);
        store_task::mount(&mut session).await
    })
}

/// [`open_with`] for the store in `mounted`, which [`mount`] returned
#[cfg(feature = "battery-floor")]
#[inline(never)]
pub fn open_mounted<X: BootExt + 'static>(
    flash: &mut Flash,
    mounted: store_task::Mounted,
) -> core::pin::Pin<alloc::boxed::Box<dyn core::future::Future<Output = store_task::Boot<X>> + '_>> {
    crate::psram::internal_dyn(move || async move {
        let Ok(session) = session(flash);
        store_task::open_mounted::<_, X>(session, mounted, contacts_kept()).await
    })
}

/// Buffer for the resident contacts, in PSRAM when available to reduce peak internal RAM usage at boot
fn contacts_kept() -> alloc::vec::Vec<firmware_common::records::ContactRecord> {
    #[cfg(feature = "psram")]
    return crate::psram::external_vec(mesh_core::budget::MAX_CONTACTS)
        .expect("the retained contacts did not fit at boot");
    #[cfg(not(feature = "psram"))]
    return store_task::default_contacts_kept();
}

/// Owns the flash and serves queued writes or erases
#[embassy_executor::task]
pub async fn storage_task(flash: Flash, stores: Result<Stores, ()>, health: flash_window::Snapshot) -> ! {
    store_task::run(&mut Owner::<()>::new(flash), stores, health).await
}
