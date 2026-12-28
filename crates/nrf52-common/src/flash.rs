//! Internal-flash access with and without the SoftDevice.
//!
//! Enabling the SoftDevice transfers NVMC ownership to the stack.
//! Direct writes then fault, so the application uses the stack's driver, which schedules erases between radio events.
//! The build selects the appropriate driver at compile time as [`Internal`]: blocking without the SoftDevice and async
//! with it.
//! Each board constructs its own driver.

/// The driver internal flash is reached through on this build
#[cfg(not(feature = "softdevice"))]
pub type Internal = embassy_nrf::nvmc::Nvmc<'static>;
/// The driver internal flash is reached through on this build.
/// One type covers the time before and after the SoftDevice is enabled, so the store code is compiled once.
#[cfg(feature = "softdevice")]
pub enum Internal {
    /// Read access before the SoftDevice is enabled, for the low-battery boot check.
    /// Writes and erases return [`Error::Failed`].
    #[cfg(feature = "battery-floor")]
    ReadOnly(embassy_nrf::nvmc::Nvmc<'static>),
    /// The stack's driver
    Stack(nrf_softdevice::Flash),
}

#[cfg(feature = "softdevice")]
mod stack {
    use embedded_storage_async::nor_flash::{ErrorType, NorFlash, ReadNorFlash};
    use nrf_softdevice::Flash;

    use super::{Error, Internal};

    impl ErrorType for Internal {
        type Error = Error;
    }

    impl ReadNorFlash for Internal {
        const READ_SIZE: usize = <Flash as ReadNorFlash>::READ_SIZE;

        async fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Error> {
            match self {
                #[cfg(feature = "battery-floor")]
                Internal::ReadOnly(nvmc) => {
                    embedded_storage::nor_flash::ReadNorFlash::read(nvmc, offset, bytes).map_err(|_| Error::Failed)
                }
                Internal::Stack(flash) => flash.read(offset, bytes).await,
            }
        }

        fn capacity(&self) -> usize {
            match self {
                #[cfg(feature = "battery-floor")]
                Internal::ReadOnly(nvmc) => embedded_storage::nor_flash::ReadNorFlash::capacity(nvmc),
                Internal::Stack(flash) => flash.capacity(),
            }
        }
    }

    impl NorFlash for Internal {
        const WRITE_SIZE: usize = <Flash as NorFlash>::WRITE_SIZE;
        const ERASE_SIZE: usize = <Flash as NorFlash>::ERASE_SIZE;

        async fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Error> {
            match self {
                #[cfg(feature = "battery-floor")]
                Internal::ReadOnly(_) => Err(Error::Failed),
                Internal::Stack(flash) => flash.write(offset, bytes).await,
            }
        }

        async fn erase(&mut self, from: u32, to: u32) -> Result<(), Error> {
            match self {
                #[cfg(feature = "battery-floor")]
                Internal::ReadOnly(_) => Err(Error::Failed),
                Internal::Stack(flash) => flash.erase(from, to).await,
            }
        }
    }
}

/// Error type returned by [`Internal`]
#[cfg(not(feature = "softdevice"))]
pub type Error = embassy_nrf::nvmc::Error;
#[cfg(feature = "softdevice")]
pub type Error = nrf_softdevice::FlashError;

/// A short reason for a console line, naming the fault without pulling the error's `Debug`
#[cfg(not(feature = "softdevice"))]
pub fn err_reason(err: &Error) -> &'static str {
    match err {
        Error::OutOfBounds => "out of bounds",
        Error::Unaligned => "not aligned",
    }
}
#[cfg(feature = "softdevice")]
pub fn err_reason(err: &Error) -> &'static str {
    match err {
        Error::Failed => "softdevice flash operation failed",
        Error::AddressMisaligned => "address not aligned",
        Error::BufferMisaligned => "buffer not aligned",
        _ => "driver error",
    }
}

/// The erase granularity both drivers work in
pub use embassy_nrf::nvmc::PAGE_SIZE;

/// Erase the range `from..to`, waiting where the stack schedules the erase around its own radio events.
/// The addresses are absolute, so a caller windowing a store offsets them first.
pub async fn erase(flash: &mut Internal, from: u32, to: u32) -> Result<(), Error> {
    #[cfg(not(feature = "softdevice"))]
    return embedded_storage::nor_flash::NorFlash::erase(flash, from, to);
    #[cfg(feature = "softdevice")]
    return embedded_storage_async::nor_flash::NorFlash::erase(flash, from, to).await;
}

/// Erase one page at `offset` as the identity record's erase does, returning true on success
pub(crate) async fn erase_page(flash: &mut Internal, offset: u32, page: u32) -> bool {
    erase(flash, offset, offset + page).await.is_ok()
}

/// Write `key` as the identity record in the page at `offset`, through whichever driver this build reaches the page by.
/// True when the read-back matches.
#[doc(hidden)]
pub async fn write_identity(
    flash: &mut Internal,
    offset: u32,
    page: u32,
    key: &firmware_common::identity_key::StoredKey,
) -> bool {
    #[cfg(not(feature = "softdevice"))]
    return firmware_common::identity::write_key_async(
        &mut firmware_common::flash_window::Blocking::new(flash),
        offset,
        page,
        key,
    )
    .await;
    #[cfg(feature = "softdevice")]
    return firmware_common::identity::write_key_async(flash, offset, page, key).await;
}
