//! `NorFlash` and `MultiwriteNorFlash` over a sector device, for a store on an SD card partition or in a file.
//!
//! [`SectorFlash`] stores flash offset `n` at byte `n % 512` of sector `n / 512`.
//! The sector after the flash span is the erase journal.
//! The power-cut states below follow from the [`SectorDevice`] contract.
//!
//! `write` reads each sector it covers, clears the written bits and writes the sector back, in ascending order,
//! then flushes.
//! A power cut leaves any subset of the covered sectors written and no other byte changed.
//! sequential-storage writes a page marker, an item header and the item data in separate calls, so the item being
//! written is absent or fails its length CRC or data CRC, as after a power cut between word programs on NOR flash.
//!
//! `erase` writes the range to the journal sector and flushes, writes 0xFF to every sector of the range and
//! flushes, then clears the journal sector and flushes.
//! [`SectorFlash::open`] repeats the 0xFF writes for a range found in the journal.
//! After `open` the range reads either as before the `erase` call or fully erased.
//! sequential-storage reads a page with only its start marker erased as corrupt, so a part-erased page must not be
//! readable.

use embedded_storage_async::nor_flash::{
    ErrorType, MultiwriteNorFlash, NorFlash, NorFlashError, NorFlashErrorKind, ReadNorFlash,
};
use mesh_core::proto::meshcore::reader::Reader;

/// Sector size in bytes
pub const SECTOR: usize = 512;
const SECTOR_U32: u32 = SECTOR as u32;

/// Word size in bytes, equal to the word size of the NOR parts so sequential-storage pads items identically
const WRITE_SIZE: u32 = 4;
/// Page size in bytes of the store layouts
const ERASE_SIZE: u32 = 4096;

/// First bytes of the journal sector while an erase is in progress
const ERASE_MAGIC: [u8; 8] = *b"mcrs.er1";

/// Sector contents, aligned to 4 bytes for a host controller that transfers 32-bit words
#[repr(align(4))]
pub struct SectorBuf(pub [u8; SECTOR]);

/// Storage addressed in 512-byte sectors.
/// A power cut during `write` leaves the sector with its previous or its new contents.
/// A power cut discards any subset of the writes issued since the last completed `flush`.
#[allow(async_fn_in_trait, reason = "one implementor per build, never boxed")]
pub trait SectorDevice {
    type Error: core::fmt::Debug;

    async fn read(&mut self, sector: u32, buf: &mut SectorBuf) -> Result<(), Self::Error>;

    async fn write(&mut self, sector: u32, buf: &SectorBuf) -> Result<(), Self::Error>;

    /// Returns once every earlier `write` is on the medium
    async fn flush(&mut self) -> Result<(), Self::Error>;
}

/// Error of a [`SectorFlash`] access
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectorFlashError<E> {
    /// The sector device failed
    Device(E),
    /// The offset or length is not a multiple of the write or erase size
    NotAligned,
    /// The range extends past the flash span, or the span is shorter than one page
    OutOfBounds,
}

impl<E: core::fmt::Debug> NorFlashError for SectorFlashError<E> {
    fn kind(&self) -> NorFlashErrorKind {
        match self {
            SectorFlashError::Device(_) => NorFlashErrorKind::Other,
            SectorFlashError::NotAligned => NorFlashErrorKind::NotAligned,
            SectorFlashError::OutOfBounds => NorFlashErrorKind::OutOfBounds,
        }
    }
}

/// Erase range that has not completed
#[derive(Clone, Copy)]
struct Erase {
    from: u32,
    to: u32,
    /// Whether the journal sector on the device has this range
    journalled: bool,
}

/// NOR flash emulated on a [`SectorDevice`], with one sector of RAM
pub struct SectorFlash<D> {
    device: D,
    /// Flash span in bytes, a multiple of `ERASE_SIZE`
    capacity: u32,
    buf: SectorBuf,
    /// Sector whose contents are in `buf`
    loaded: Option<u32>,
    erasing: Option<Erase>,
}

impl<D: SectorDevice> SectorFlash<D> {
    /// Completes an erase found in the journal and returns the flash over the first `capacity` bytes of `device`.
    /// `capacity` is rounded down to a multiple of 4096, and `device` has one sector more than that span.
    /// Returns `OutOfBounds` for a `capacity` below 4096, before any access to `device`.
    pub async fn open(device: D, capacity: u32) -> Result<SectorFlash<D>, SectorFlashError<D::Error>> {
        if capacity < ERASE_SIZE {
            return Err(SectorFlashError::OutOfBounds);
        }
        let mut flash = SectorFlash {
            device,
            capacity: capacity - capacity % ERASE_SIZE,
            buf: SectorBuf([0xFF; SECTOR]),
            loaded: None,
            erasing: None,
        };
        let journal = flash.journal();
        flash.load(journal).await?;
        flash.erasing = decode(&flash.buf.0, flash.capacity);
        flash.finish_erase().await?;
        Ok(flash)
    }

    #[must_use]
    pub fn device(&self) -> &D {
        &self.device
    }

    /// The device for direct access, after which the next read fetches its sector again
    pub fn device_mut(&mut self) -> &mut D {
        self.loaded = None;
        &mut self.device
    }

    /// Index of the journal sector
    fn journal(&self) -> u32 {
        self.capacity / SECTOR_U32
    }

    /// Rejects a range that extends past the flash span or whose ends are not multiples of `unit`
    fn check(&self, offset: u32, len: usize, unit: u32) -> Result<(), SectorFlashError<D::Error>> {
        let len = u32::try_from(len).map_err(|_| SectorFlashError::OutOfBounds)?;
        let end = offset.checked_add(len).ok_or(SectorFlashError::OutOfBounds)?;
        if end > self.capacity {
            return Err(SectorFlashError::OutOfBounds);
        }
        if !offset.is_multiple_of(unit) || !len.is_multiple_of(unit) {
            return Err(SectorFlashError::NotAligned);
        }
        Ok(())
    }

    /// Read `sector` into `buf` unless `buf` has it
    async fn load(&mut self, sector: u32) -> Result<(), SectorFlashError<D::Error>> {
        if self.loaded != Some(sector) {
            self.loaded = None;
            self.device
                .read(sector, &mut self.buf)
                .await
                .map_err(SectorFlashError::Device)?;
            self.loaded = Some(sector);
        }
        Ok(())
    }

    /// Write `buf` to `sector`
    async fn store(&mut self, sector: u32) -> Result<(), SectorFlashError<D::Error>> {
        let written = self.device.write(sector, &self.buf).await;
        if written.is_err() {
            // The sector contents are unknown after a failed write
            self.loaded = None;
        }
        written.map_err(SectorFlashError::Device)
    }

    async fn flush(&mut self) -> Result<(), SectorFlashError<D::Error>> {
        let flushed = self.device.flush().await;
        if flushed.is_err() {
            self.loaded = None;
        }
        flushed.map_err(SectorFlashError::Device)
    }

    /// Run the remaining steps of the erase in `erasing`.
    /// Called at the start of every access, so an erase stopped by a device error completes before the range is read
    /// or written.
    async fn finish_erase(&mut self) -> Result<(), SectorFlashError<D::Error>> {
        let Some(erase) = self.erasing else {
            return Ok(());
        };
        let journal = self.journal();
        self.loaded = None;
        if !erase.journalled {
            encode(&mut self.buf.0, erase.from, erase.to);
            self.store(journal).await?;
            // The range is on the medium before the first sector of it changes
            self.flush().await?;
            self.erasing = Some(Erase {
                journalled: true,
                ..erase
            });
        }
        self.buf.0.fill(0xFF);
        for sector in erase.from / SECTOR_U32..erase.to / SECTOR_U32 {
            self.store(sector).await?;
        }
        // The whole range is erased on the medium before the journal is cleared
        self.flush().await?;
        // A cleared journal sector is all 0xFF, which `buf` has
        self.store(journal).await?;
        // The journal is clear on the medium before a later write to the range
        self.flush().await?;
        self.erasing = None;
        Ok(())
    }
}

/// Fill `sector` with the journal record of an erase: `ERASE_MAGIC`, then `from`, `to`, `!from` and `!to` as
/// little-endian words, then 0xFF.
fn encode(sector: &mut [u8; SECTOR], from: u32, to: u32) {
    sector.fill(0xFF);
    sector[..8].copy_from_slice(&ERASE_MAGIC);
    for (field, word) in sector[8..24].chunks_exact_mut(4).zip([from, to, !from, !to]) {
        field.copy_from_slice(&word.to_le_bytes());
    }
}

/// The erase range in a journal sector, or `None` for a cleared sector or any other contents
fn decode(sector: &[u8; SECTOR], capacity: u32) -> Option<Erase> {
    let mut reader = Reader::new(sector);
    if reader.array::<8>().ok()? != ERASE_MAGIC {
        return None;
    }
    let from = reader.u32_le().ok()?;
    let to = reader.u32_le().ok()?;
    let complements = reader.u32_le().ok()? == !from && reader.u32_le().ok()? == !to;
    let in_span = from < to && to <= capacity && from.is_multiple_of(ERASE_SIZE) && to.is_multiple_of(ERASE_SIZE);
    (complements && in_span).then_some(Erase {
        from,
        to,
        journalled: true,
    })
}

impl<D: SectorDevice> ErrorType for SectorFlash<D> {
    type Error = SectorFlashError<D::Error>;
}

impl<D: SectorDevice> ReadNorFlash for SectorFlash<D> {
    const READ_SIZE: usize = 1;

    async fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        self.check(offset, bytes.len(), 1)?;
        self.finish_erase().await?;
        let mut done = 0;
        while done < bytes.len() {
            let at = offset + done as u32;
            let start = (at % SECTOR_U32) as usize;
            let n = (SECTOR - start).min(bytes.len() - done);
            self.load(at / SECTOR_U32).await?;
            bytes[done..done + n].copy_from_slice(&self.buf.0[start..start + n]);
            done += n;
        }
        Ok(())
    }

    fn capacity(&self) -> usize {
        self.capacity as usize
    }
}

impl<D: SectorDevice> NorFlash for SectorFlash<D> {
    const WRITE_SIZE: usize = WRITE_SIZE as usize;
    const ERASE_SIZE: usize = ERASE_SIZE as usize;

    async fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        self.check(offset, bytes.len(), WRITE_SIZE)?;
        self.finish_erase().await?;
        if bytes.is_empty() {
            return Ok(());
        }
        let mut done = 0;
        while done < bytes.len() {
            let at = offset + done as u32;
            let start = (at % SECTOR_U32) as usize;
            let n = (SECTOR - start).min(bytes.len() - done);
            let sector = at / SECTOR_U32;
            self.load(sector).await?;
            for (cell, byte) in self.buf.0[start..start + n].iter_mut().zip(&bytes[done..done + n]) {
                *cell &= *byte;
            }
            self.store(sector).await?;
            done += n;
        }
        // The write is on the medium before the caller issues the next write, which may depend on it
        self.flush().await
    }

    async fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
        let len = to.checked_sub(from).ok_or(SectorFlashError::OutOfBounds)?;
        self.check(from, len as usize, ERASE_SIZE)?;
        self.finish_erase().await?;
        if len == 0 {
            return Ok(());
        }
        self.erasing = Some(Erase {
            from,
            to,
            journalled: false,
        });
        self.finish_erase().await
    }
}

/// A rewritten word reads as the AND of its previous and new contents, as on NOR flash
impl<D: SectorDevice> MultiwriteNorFlash for SectorFlash<D> {}
