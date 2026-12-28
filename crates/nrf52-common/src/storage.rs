//! Shared storage task for nRF boards with external QSPI flash.
//!
//! One task owns the chip and its sessions, giving it exclusive control over flash power state.
//! At boot, the task mounts the store and publishes its state, and it writes only when formatting a blank chip.
//! The board crate supplies the chip's `Chip` parameters and six pins.

use core::convert::Infallible;
use core::marker::PhantomData;

use embassy_time::Instant;
use firmware_common::flash_store::{MountState, Quarantine, Stores};
use firmware_common::flash_window::{Health, Snapshot};
use firmware_common::store_task::{self, BootExt, Mounted, StorageHooks, StoreBoard};

use crate::qspi_nor::{self, Error, Flash, Session, Unprotect};

/// Boot read result for a node with no board-specific records beyond the shared ones
pub type Boot = store_task::Boot;

/// The board's monotonic clock in microseconds for health timing
fn now_us() -> u64 {
    Instant::now().as_micros()
}

/// Open a powered session with health tracking. Fails if the chip is absent or unresponsive on the bus
fn session(flash: &mut Flash) -> Result<Health<Session<'_>>, Error> {
    Ok(Health::new(flash.session()?, now_us))
}

/// Extra console flash requests handled by the storage task, which is the only task allowed to wake
/// the flash chip.
/// Use `()` when no extra requests are needed.
#[allow(async_fn_in_trait, reason = "one implementor per build, never boxed")]
pub trait Requests {
    /// One request. `Infallible` where there is none
    type Request;

    /// Wait for the next request
    async fn wait() -> Self::Request;

    /// Serve one over the part
    async fn serve(flash: &mut Flash, request: Self::Request);
}

impl Requests for () {
    type Request = Infallible;

    fn wait() -> impl Future<Output = Infallible> {
        core::future::pending()
    }

    async fn serve(_flash: &mut Flash, request: Infallible) {
        match request {}
    }
}

/// The part as the store task's board, with the storage hooks `H` the build adds to its loop
/// and the console requests `R` that it serves beside them.
pub struct Owner<H, R = ()> {
    flash: Flash,
    _build: PhantomData<(H, R)>,
}

impl<H, R> Owner<H, R> {
    #[must_use]
    pub fn new(flash: Flash) -> Owner<H, R> {
        Owner {
            flash,
            _build: PhantomData,
        }
    }
}

impl<H: StorageHooks + Default, R: Requests> StoreBoard for Owner<H, R> {
    type Session<'a>
        = Session<'a>
    where
        Self: 'a;
    type FlashError = Error;
    type OpenError = Error;
    type Extra = R::Request;
    type Hooks = H;

    /// The identity page is on internal flash, a different chip, so a wipe is answered immediately
    /// and the caller that raised it erases the identity page.
    const ERASES_IDENTITY: bool = false;

    fn open_session(&mut self) -> Result<Health<Session<'_>>, Error> {
        session(&mut self.flash)
    }

    fn reset() -> ! {
        cortex_m::peripheral::SCB::sys_reset()
    }

    fn flash_error_name(err: &Error) -> &'static str {
        qspi_nor::err_reason(err)
    }

    /// Clear any power-up write protection, in a separate session, before a format or wipe.
    /// A part that boots protected rejects erase and program, so a format otherwise has no effect.
    async fn prepare_erase(&mut self) {
        let outcome = match self.flash.session() {
            Ok(mut session) => session.clear_block_protection().await,
            Err(err) => Err(err),
        };
        match outcome {
            Ok(Unprotect::AlreadyClear) => {}
            Ok(Unprotect::Cleared) => {
                defmt::info!("storage: cleared the external flash write-protection before format");
            }
            Ok(Unprotect::Stuck) => {
                defmt::warn!("storage: external flash couldn't be made writable");
            }
            Err(_) => {
                defmt::warn!("storage: could not clear the external flash write-protection");
            }
        }
    }

    fn wait_extra(&mut self) -> impl Future<Output = R::Request> {
        R::wait()
    }

    fn serve_extra(
        &mut self,
        request: R::Request,
        _stores: &Result<Stores, ()>,
        _health: &Snapshot,
    ) -> impl Future<Output = ()> {
        R::serve(&mut self.flash, request)
    }
}

/// The part's `RDID` if it is not the one this build drives, else `None` when the id matched or the
/// chip did not respond, which the mount below reports as an unresponsive bus.
async fn foreign_chip(flash: &mut Flash) -> Option<[u8; 3]> {
    let expected = flash.chip().jedec_id;
    let mut session = flash.session().ok()?;
    let id = session.jedec_id().await.ok()?;
    (id != expected).then_some(id)
}

/// Mount the chip's store and read the records of the low-battery boot check, without writing.
/// Called before [`open_with`], and leaves the part in deep power-down.
/// The future is boxed so it does not add size to the caller's future.
/// `inline` compiles it in the calling crate, so it shares the store code of [`open_with`] there.
#[inline]
pub fn mount(
    flash: &mut Flash,
) -> core::pin::Pin<alloc::boxed::Box<dyn core::future::Future<Output = Mounted> + '_>> {
    alloc::boxed::Box::pin(async move {
        // A part that this build does not drive is quarantined unread.
        // Its capacity and timing differ from the build configuration, so it is never mounted or formatted.
        if let Some(jedec) = foreign_chip(flash).await {
            let state = MountState::Quarantined(Quarantine::UnknownChip { jedec });
            firmware_common::flash_store::set_mount_state(state);
            defmt::warn!(
                "storage: {=str}",
                firmware_common::store_words::mount_line(state).as_str()
            );
            return Mounted::unavailable();
        }
        // A node whose flash did not respond continues booting, so the bus error is logged without waiting
        match session(flash) {
            Ok(mut session) => store_task::mount(&mut session).await,
            #[cfg(feature = "store-qspi-8m")]
            Err(Error::QuadEnable) => {
                defmt::warn!(
                    "storage: the flash rejected the quad enable bit. The node is running without \
                     storage: settings and messages will not survive a reboot"
                );
                Mounted::unavailable()
            }
            Err(_) => {
                defmt::warn!(
                    "storage: no flash responded on the bus. The node is running without \
                     storage: settings and messages will not survive a reboot"
                );
                Mounted::unavailable()
            }
        }
    })
}

/// Read everything the node needs to start from the store in `mounted`
pub fn open_external(
    flash: &mut Flash,
    mounted: Mounted,
) -> core::pin::Pin<alloc::boxed::Box<dyn core::future::Future<Output = Boot> + '_>> {
    open_with::<()>(flash, mounted)
}

/// [`open_external`], passing any records not handled by the shared read to `X`.
/// The future is boxed so `store_task::open` and the sequential-storage code it shares with `run` are emitted once
/// here, not again in the node bin that awaits this boot read.
#[inline(never)]
pub fn open_with<X: BootExt + 'static>(
    flash: &mut Flash,
    mounted: Mounted,
) -> core::pin::Pin<alloc::boxed::Box<dyn core::future::Future<Output = store_task::Boot<X>> + '_>> {
    let fut: alloc::boxed::Box<dyn core::future::Future<Output = store_task::Boot<X>> + '_> =
        alloc::boxed::Box::new(async move {
            // `mount` logs the fault of a part that is not available
            let session = mounted.available().then(|| session(flash)).and_then(|session| {
                session
                    .inspect_err(|_| defmt::warn!("storage: flash did not wake after the mount"))
                    .ok()
            });
            match session {
                Some(session) => {
                    store_task::open_mounted::<_, X>(session, mounted, store_task::default_contacts_kept()).await
                }
                None => store_task::Boot::unavailable(),
            }
        });
    alloc::boxed::Box::into_pin(fut)
}

/// Owns the chip and serves queued writes and formats until reset
#[embassy_executor::task]
pub async fn storage_task(flash: Flash, stores: Result<Stores, ()>, health: Snapshot) -> ! {
    store_task::run(&mut Owner::<()>::new(flash), stores, health).await
}
