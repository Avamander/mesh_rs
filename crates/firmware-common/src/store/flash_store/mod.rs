//! The storage engine: partitions, mount and quarantine over raw NOR flash bytes (an external
//! QSPI part or a region of internal flash) via sequential-storage, with formatting and isolated
//! task ownership.

use alloc::vec::Vec;
use core::ops::Range;

use embedded_storage_async::nor_flash::{
    ErrorType, MultiwriteNorFlash, NorFlash, NorFlashError, NorFlashErrorKind, ReadNorFlash,
};
use portable_atomic::{AtomicU32, Ordering};
use sequential_storage::cache::Cache;
use sequential_storage::map::{MapConfig, MapStorage};
use sequential_storage::queue::{QueueConfig, QueueStorage};

use crate::records::{self, LAYOUT_VERSION, LayoutRecord};

pub use mesh_core::records::keys::*;

mod channels;
pub use channels::*;
mod ext;
pub use ext::*;
mod ledger;

/// One partition: a half-open byte range on the flash, sector-aligned
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Partition {
    pub start: u32,
    pub end: u32,
}

impl Partition {
    const fn range(self) -> Range<u32> {
        self.start..self.end
    }

    /// Whether the partition is empty
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.start == self.end
    }
}

/// Flash partition layout for a board's store
#[derive(Clone, Copy)]
pub struct Layout {
    /// Node config, including the layout record
    pub config: Partition,
    /// Contacts and channels, keyed by [`contact_key`] / [`channel_key`]
    pub contacts: Partition,
    /// History samples, oldest overwritten on wrap
    pub history: Partition,
    /// Message archive, oldest overwritten on wrap
    pub archive: Partition,
    /// AGNSS frames, appended per harvest, oldest overwritten on wrap.
    /// Empty on a layout that stores no assistance, where every queue operation on it is a no-op or an error.
    pub agnss: Partition,
    /// Unmanaged besides the format marker in its first sector
    pub reserved: Partition,
    /// Contact records the partition keeps, above the resident set.
    /// Sized to leave the map a quarter of its span for reclaim, since a full map rejects writes rather than rolling.
    pub stored_contacts: usize,
    /// Layout version stored in [`LayoutRecord`], distinct per set of partition bounds so a store
    /// formatted under other bounds is quarantined rather than mounted at the wrong offsets.
    pub version: u16,
}

/// A dedicated 2 MB QSPI NOR part, what a board with external flash brings
pub const QSPI_2M: Layout = Layout {
    config: Partition {
        start: 0x00_0000,
        end: 0x00_8000,
    },
    contacts: Partition {
        start: 0x00_8000,
        end: 0x04_0000,
    },
    history: Partition {
        start: 0x04_0000,
        end: 0x0C_0000,
    },
    archive: Partition {
        start: 0x0C_0000,
        end: 0x14_0000,
    },
    agnss: Partition {
        start: 0x14_0000,
        end: 0x15_0000,
    },
    reserved: Partition {
        start: 0x15_0000,
        end: 0x1F_F000,
    },
    // 224 KiB holds roughly 825 record-and-blob pairs
    stored_contacts: 512,
    version: LAYOUT_VERSION,
};

/// A dedicated 8 MB QSPI NOR part on a board without a display, with the span given to the message archive
pub const QSPI_8M: Layout = Layout {
    // Minimum partition size, since only a panel UI records history samples
    history: Partition {
        start: QSPI_2M.history.start,
        end: 0x04_4000,
    },
    archive: Partition {
        start: 0x04_4000,
        end: 0x7F_8000,
    },
    agnss: Partition {
        start: 0x7F_8000,
        end: 0x7F_8000,
    },
    reserved: Partition {
        start: 0x7F_8000,
        end: 0x7F_F000,
    },
    version: LAYOUT_VERSION + 2,
    ..QSPI_2M
};

/// 256 KiB carved from internal flash below the identity page, for a board with no external part whose receiver backup
/// needs an assistance partition.
/// A map needs two erase pages to work and a third to reclaim, so every non-empty partition is at least four 4 KiB
/// sectors.
/// `agnss` and `reserved` use that minimum size, and `reserved` stores the format marker.
pub const INTERNAL_256K_AGNSS: Layout = Layout {
    config: Partition {
        start: 0x00_0000,
        end: 0x00_4000,
    },
    contacts: Partition {
        start: 0x00_4000,
        end: 0x01_C000,
    },
    history: Partition {
        start: 0x01_C000,
        end: 0x02_4000,
    },
    archive: Partition {
        start: 0x02_4000,
        end: 0x03_8000,
    },
    agnss: Partition {
        start: 0x03_8000,
        end: 0x03_C000,
    },
    reserved: Partition {
        start: 0x03_C000,
        end: 0x04_0000,
    },
    // 96 KiB holds roughly 345 record-and-blob pairs
    stored_contacts: 192,
    version: LAYOUT_VERSION,
};

/// The internal store with no assistance partition, its 16 KiB given to the message archive
pub const INTERNAL_256K: Layout = Layout {
    archive: Partition {
        start: INTERNAL_256K_AGNSS.archive.start,
        end: INTERNAL_256K_AGNSS.agnss.end,
    },
    agnss: Partition {
        start: INTERNAL_256K_AGNSS.agnss.end,
        end: INTERNAL_256K_AGNSS.agnss.end,
    },
    version: LAYOUT_VERSION + 1,
    ..INTERNAL_256K_AGNSS
};

#[cfg(all(feature = "store-internal", feature = "store-agnss"))]
pub const ACTIVE: Layout = INTERNAL_256K_AGNSS;
#[cfg(all(feature = "store-internal", not(feature = "store-agnss")))]
pub const ACTIVE: Layout = INTERNAL_256K;
#[cfg(all(feature = "store-qspi-8m", not(feature = "store-internal")))]
pub const ACTIVE: Layout = QSPI_8M;
/// The layout this build resolved to
#[cfg(not(any(feature = "store-internal", feature = "store-qspi-8m")))]
pub const ACTIVE: Layout = QSPI_2M;

#[cfg(all(feature = "store-internal", feature = "store-qspi-8m"))]
compile_error!("a build has one store layout, so enable either store-internal or store-qspi-8m, not both");
#[cfg(all(feature = "store-agnss", feature = "store-qspi-8m"))]
compile_error!("the store-qspi-8m layout does not include an assistance partition, which store-agnss needs");

// Flat aliases of the active layout
pub const CONFIG: Partition = ACTIVE.config;
pub const CONTACTS: Partition = ACTIVE.contacts;
pub const HISTORY: Partition = ACTIVE.history;
pub const ARCHIVE: Partition = ACTIVE.archive;
pub const AGNSS: Partition = ACTIVE.agnss;
pub const RESERVED: Partition = ACTIVE.reserved;
pub const STORED_CONTACTS: usize = ACTIVE.stored_contacts;

/// The partition holds at least what a boot restores into the resident table
const _: () = assert!(STORED_CONTACTS >= mesh_core::budget::MAX_CONTACTS);

/// Contact records one cap sweep frees, batched so the ranking scan runs once per sixteen
pub const CONTACT_EVICT_BATCH: usize = 16;

/// Every partition is sector-aligned, contiguous, and big enough for a map to reclaim in, the one
/// exception an empty assistance partition on a layout that stores none.
const _: () = {
    let parts = [CONFIG, CONTACTS, HISTORY, ARCHIVE, AGNSS, RESERVED];
    let mut i = 0;
    while i < parts.len() {
        assert!(parts[i].start.is_multiple_of(4096) && parts[i].end.is_multiple_of(4096));
        assert!(parts[i].end - parts[i].start >= 4 * 4096 || (i == 4 && parts[i].is_empty()));
        if i > 0 {
            assert!(parts[i].start == parts[i - 1].end);
        }
        i += 1;
    }
};

/// The total span occupied by the storage layout
pub const MANAGED_FLASH_BYTES: u32 = RESERVED.end - CONFIG.start;

/// Sentinel for pages not yet scanned, above any real figure
const UNMEASURED_KB: u32 = u32::MAX;

/// Flash pages the stores have opened, in KiB, cached by the storage task's page-marker scans
static USED_KB: AtomicU32 = AtomicU32::new(UNMEASURED_KB);

/// Publish a fresh used-pages figure (the storage task, after a scan)
pub fn set_used_kb(kb: u32) {
    USED_KB.store(kb, Ordering::Relaxed);
}

/// Flash the stores have opened, in KiB, or `None` before the first scan
#[must_use]
pub fn used_kb() -> Option<u32> {
    match USED_KB.load(Ordering::Relaxed) {
        UNMEASURED_KB => None,
        kb => Some(kb),
    }
}

/// Count the KiB of store pages in use: one header read per 4 KiB page, no item scan.
/// An opened page starts with a non-blank marker word, while erased tails and unused pages read blank.
pub async fn measure_used_kb<F: NorFlash>(flash: &mut F) -> Result<u32, F::Error> {
    let mut used_pages = 0u32;
    let mut marker = [0u8; 4];
    for part in [CONFIG, CONTACTS, HISTORY, ARCHIVE, AGNSS] {
        for page in (part.start..part.end).step_by(4096) {
            flash.read(page, &mut marker).await?;
            if marker != [0xFF; 4] {
                used_pages += 1;
            }
        }
    }
    Ok(used_pages * 4)
}

/// Format marker, read raw before touching stores and written last during format.
/// The suffix tracks the format epoch, so a migration breaks hard.
pub const FORMAT_MAGIC: [u8; 16] = *b"meshcore-rs.st02";

/// Largest serialized item size, constrained by page capacity
pub const ITEM_BUF: usize = 512;

/// The littlefs-v1 superblock magic in the first two 4 KiB blocks of a stock chip
const LFS1_MAGIC: &[u8] = b"littlefs";

/// Data found on a chip without a meshcore-rs marker, for the format prompt
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipContents {
    /// Every partition reads erased
    Blank,
    /// Stock MeshCore's littlefs v1 (not imported)
    StockLfs1,
    /// Contents that are neither blank nor recognized MeshCore data
    Unknown,
    /// Remains of a format that failed on this boot. Mounting never returns it
    FormatFailed,
}

/// Reason the flash store rejects writes
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quarantine {
    /// Data written by meshcore-rs, but with partitions laid out by a build with a different map
    LayoutMismatch { found: u16 },
    /// Data written by a meshcore-rs build whose records this one cannot decode
    FutureBuild { record_version: u8 },
    /// The marker is present but the layout record is unreadable or missing
    Corrupt,
    /// The part on the bus is not the one this build drives, by its `RDID`, so it is left untouched
    /// rather than formatted on a guess that would read garbage on the wrong capacity and timing.
    UnknownChip { jedec: [u8; 3] },
}

/// Result of mounting.
/// Data is read and written only in `Mounted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountState {
    Mounted,
    /// Not meshcore-rs data, left untouched awaiting the user's decision
    NeedsFormat(ChipContents),
    /// Quarantined state: reads best-effort, writes rejected
    Quarantined(Quarantine),
}

/// Runtime totals of store anomalies (e.g. CRC failures that auto-repaired)
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StoreStats {
    /// Items sequential-storage found corrupt, even where auto-repair then recovered
    pub crc_errors: u32,
    /// Map writes rejected because a partition was full even after reclaiming stale records
    pub full_events: u32,
}

/// Error of a store operation
#[derive(Debug, Clone, Copy, PartialEq, Eq, defmt::Format)]
pub enum StoreError<E> {
    /// The flash driver itself failed
    Flash(E),
    /// Unrecoverable corruption
    Corrupt,
    /// Partition full
    Full,
    /// The record does not fit [`ITEM_BUF`] or its partition's page
    TooBig,
    /// The state is not [`MountState::Mounted`], so nothing is stored or fetched
    NotMounted,
}

/// The error of a store view: the flash's own error, or an auto-repair rejected on a read-only view
#[derive(Debug)]
enum ViewError<E> {
    /// The flash itself failed
    Flash(E),
    /// Rejected auto-repair write/erase on a read-only view
    Repair,
}

impl<E: NorFlashError> NorFlashError for ViewError<E> {
    fn kind(&self) -> NorFlashErrorKind {
        match self {
            ViewError::Flash(err) => err.kind(),
            // Reported as Other, handled cleanly below
            ViewError::Repair => NorFlashErrorKind::Other,
        }
    }
}

/// Writable or read-only view. Read-only prevents sequential-storage from auto-repairing
struct Part<'a, F> {
    flash: &'a mut F,
    writable: bool,
}

impl<'a, F> Part<'a, F> {
    /// A writable view: writes and erases reach the flash
    fn writable(flash: &'a mut F) -> Part<'a, F> {
        Part { flash, writable: true }
    }

    /// Read-only view where repair is rejected
    fn read_only(flash: &'a mut F) -> Part<'a, F> {
        Part { flash, writable: false }
    }
}

impl<F: ErrorType> ErrorType for Part<'_, F> {
    type Error = ViewError<F::Error>;
}

impl<F: ReadNorFlash> ReadNorFlash for Part<'_, F> {
    const READ_SIZE: usize = F::READ_SIZE;

    async fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        self.flash.read(offset, bytes).await.map_err(ViewError::Flash)
    }

    fn capacity(&self) -> usize {
        self.flash.capacity()
    }
}

impl<F: NorFlash> NorFlash for Part<'_, F> {
    const WRITE_SIZE: usize = F::WRITE_SIZE;
    const ERASE_SIZE: usize = F::ERASE_SIZE;

    async fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        // A read-only view rejects the write, which is only ever sequential-storage's auto-repair
        if !self.writable {
            return Err(ViewError::Repair);
        }
        self.flash.write(offset, bytes).await.map_err(ViewError::Flash)
    }

    async fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
        if !self.writable {
            return Err(ViewError::Repair);
        }
        self.flash.erase(from, to).await.map_err(ViewError::Flash)
    }
}

impl<F: MultiwriteNorFlash> MultiwriteNorFlash for Part<'_, F> {}

/// Maps sequential-storage errors, treating rejected repairs as Corrupt
fn demote<E>(err: sequential_storage::Error<ViewError<E>>) -> StoreError<E> {
    match err {
        sequential_storage::Error::Storage {
            value: ViewError::Flash(err),
        } => StoreError::Flash(err),
        sequential_storage::Error::Storage {
            value: ViewError::Repair,
        } => StoreError::Corrupt,
        sequential_storage::Error::FullStorage => StoreError::Full,
        sequential_storage::Error::ItemTooBig
        | sequential_storage::Error::BufferTooBig
        | sequential_storage::Error::BufferTooSmall(_)
        | sequential_storage::Error::SerializationError(_) => StoreError::TooBig,
        _ => StoreError::Corrupt,
    }
}

fn cache<K>() -> Cache<
    sequential_storage::cache::Uncached,
    sequential_storage::cache::Uncached,
    sequential_storage::cache::Uncached,
    K,
> {
    Cache::new_uncached()
}

/// Queue partition that an operation addresses
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueuePart {
    History,
    Archive,
    Agnss,
}

impl QueuePart {
    fn partition(self) -> Partition {
        match self {
            QueuePart::History => HISTORY,
            QueuePart::Archive => ARCHIVE,
            QueuePart::Agnss => AGNSS,
        }
    }
}

/// The main engine handling mount states, classification, and byte access to stores
pub struct Stores {
    state: MountState,
    stats: StoreStats,
    /// Contact records on flash, against [`STORED_CONTACTS`], seeded by the boot scan and moved by
    /// each write.
    contacts_stored: u32,
}

impl Stores {
    /// Classifies the chip and produces a matching engine state without writing
    pub async fn mount<F: NorFlash + MultiwriteNorFlash>(flash: &mut F) -> Result<Stores, StoreError<F::Error>> {
        let mut stores = Stores {
            state: MountState::NeedsFormat(ChipContents::Unknown),
            stats: StoreStats::default(),
            contacts_stored: 0,
        };

        let mut marker = [0u8; FORMAT_MAGIC.len()];
        flash
            .read(RESERVED.start, &mut marker)
            .await
            .map_err(StoreError::Flash)?;
        if marker != FORMAT_MAGIC {
            stores.state = MountState::NeedsFormat(classify_foreign(flash).await?);
            return Ok(stores);
        }

        // A read-only view so mounting quarantines a page it cannot parse rather than erasing it
        let mut buf = [0u8; ITEM_BUF];
        let mut map =
            MapStorage::<[u8; 9], _, _>::new(Part::read_only(&mut *flash), MapConfig::new(CONFIG.range()), cache());
        stores.state = match map.fetch_item::<&[u8]>(&mut buf, &config_key(LAYOUT_KEY)).await {
            Ok(Some(bytes)) => match records::from_slice::<LayoutRecord>(bytes) {
                Ok(record) if record.layout == ACTIVE.version => MountState::Mounted,
                Ok(record) => MountState::Quarantined(Quarantine::LayoutMismatch { found: record.layout }),
                Err(records::Error::Version { found, .. }) => {
                    MountState::Quarantined(Quarantine::FutureBuild { record_version: found })
                }
                Err(_) => {
                    stores.stats.crc_errors = stores.stats.crc_errors.saturating_add(1);
                    MountState::Quarantined(Quarantine::Corrupt)
                }
            },
            // Config partition lost data, since format writes marker last
            Ok(None) => MountState::Quarantined(Quarantine::Corrupt),
            Err(sequential_storage::Error::Corrupted { .. }) => {
                stores.stats.crc_errors = stores.stats.crc_errors.saturating_add(1);
                MountState::Quarantined(Quarantine::Corrupt)
            }
            // Auto-repair blocked on read-only view, indicating corruption
            Err(sequential_storage::Error::Storage {
                value: ViewError::Repair,
            }) => {
                stores.stats.crc_errors = stores.stats.crc_errors.saturating_add(1);
                MountState::Quarantined(Quarantine::Corrupt)
            }
            Err(err) => return Err(demote(err)),
        };
        Ok(stores)
    }

    #[must_use]
    pub fn state(&self) -> MountState {
        self.state
    }

    #[must_use]
    pub fn stats(&self) -> StoreStats {
        self.stats
    }

    #[must_use]
    pub fn contacts_stored(&self) -> u32 {
        self.contacts_stored
    }

    /// Seeds the count from the boot scan
    pub(crate) fn seed_contacts_stored(&mut self, n: usize) {
        self.contacts_stored = n as u32;
    }

    /// Moves the count by a write, saturating both ways: an undercount only brings the next sweep
    /// forward, and [`StoreError::Full`] catches an overcount that let the partition fill.
    #[doc(hidden)]
    pub fn note_contacts_stored(&mut self, added: u32, removed: u32) {
        self.contacts_stored = self.contacts_stored.saturating_add(added).saturating_sub(removed);
    }

    /// Whether the partition is at its cap and a write of a new contact needs a sweep first
    #[must_use]
    pub fn contacts_at_cap(&self) -> bool {
        self.contacts_stored as usize >= STORED_CONTACTS
    }

    /// Erases the stores, writes the layout record and commits the empty store
    pub async fn format<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
    ) -> Result<(), StoreError<F::Error>> {
        self.lay_out(flash).await?;
        self.commit_format(flash).await
    }

    /// Erases the stores and writes the layout record, wiping the reserved region if foreign.
    /// The store accepts writes afterwards, but the next boot mounts it as `NeedsFormat` until
    /// [`commit_format`](Self::commit_format) runs.
    pub async fn lay_out<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
    ) -> Result<(), StoreError<F::Error>> {
        let wipe_reserved = matches!(
            self.state,
            MountState::NeedsFormat(ChipContents::StockLfs1 | ChipContents::Unknown | ChipContents::FormatFailed)
        );

        // Downgrade the state before the first erase, so an error below leaves the store rejecting writes
        self.state = MountState::NeedsFormat(ChipContents::FormatFailed);
        // The contacts partition is about to be erased, so nothing is stored
        self.contacts_stored = 0;

        // Erase marker first for crash-safety
        flash
            .erase(RESERVED.start, RESERVED.start + F::ERASE_SIZE as u32)
            .await
            .map_err(StoreError::Flash)?;

        for part in [CONFIG, CONTACTS, HISTORY, ARCHIVE, AGNSS] {
            if part.is_empty() {
                continue;
            }
            erase_partition(flash, part).await.map_err(StoreError::Flash)?;
        }
        // Wipe remaining reserved region so foreign data doesn't linger
        if wipe_reserved {
            flash
                .erase(RESERVED.start + F::ERASE_SIZE as u32, RESERVED.end)
                .await
                .map_err(StoreError::Flash)?;
        }

        let mut buf = [0u8; ITEM_BUF];
        let mut record = [0u8; 8];
        let layout = LayoutRecord {
            layout: ACTIVE.version,
            ..LayoutRecord::new()
        };
        let n = records::to_slice(&layout, &mut record).map_err(|_| StoreError::TooBig)?;
        let mut map =
            MapStorage::<[u8; 9], _, _>::new(Part::writable(&mut *flash), MapConfig::new(CONFIG.range()), cache());
        map.store_item(&mut buf, &config_key(LAYOUT_KEY), &&record[..n])
            .await
            .map_err(demote)?;

        self.state = MountState::Mounted;
        // Reset stats since previous records are gone
        self.stats = StoreStats::default();
        Ok(())
    }

    /// Writes the format marker, which makes the next boot mount the store
    pub async fn commit_format<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
    ) -> Result<(), StoreError<F::Error>> {
        let written = flash.write(RESERVED.start, &FORMAT_MAGIC).await;
        if written.is_err() {
            self.state = MountState::NeedsFormat(ChipContents::FormatFailed);
        }
        written.map_err(StoreError::Flash)
    }

    /// Writes one config record
    pub async fn config_set<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        key: u8,
        record: &[u8],
    ) -> Result<(), StoreError<F::Error>> {
        debug_assert!(
            key != LAYOUT_KEY
                && key != PREFS_KEY
                && key != NOTIFY_KEY
                && key != MSG_EPOCH_KEY
                && key != SYNC_CURSOR_KEY
                && key != OBSERVER_KEY
                && key != OBSERVER2_KEY
                && key != OBSERVER3_KEY
                && key != LAST_FIX_KEY
                && key != STATS_KEY
                && key != ACL_KEY
                && key != FREQCAL_KEY
                && key != DEDUP_KEY
                && key != MIRROR_CURSOR_KEY
                && key != WIFI_KEY
                && key != AGNSS_ANCHOR_KEY
                && key != UPDATES_KEY
                && key != MODULE_SAVE_KEY
                && key != OSNMA_KEY
                && key != CELL_KEY
                && key != LOGIN_KEY
                && key != ADC_CAL_KEY
                && key != CLOCK_FLOOR_KEY
                && key != DASHBOARD_KEY
                && key != CLOCK_RATE_KEY
                && key != CELL_TIME_KEY
                && key != BEACON_TIME_KEY,
            "Byte overlaps reserved config variants"
        );
        self.map_set(flash, CONFIG, config_key(key), record).await
    }

    /// Read one config record into `out`, returning its length
    pub fn config_get<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        key: u8,
        out: &mut [u8],
    ) -> impl Future<Output = Result<Option<usize>, StoreError<F::Error>>> {
        self.map_get(flash, CONFIG, config_key(key), out)
    }

    /// Writes one single-value config record under its reserved [`SingleKey`] byte
    pub fn single_set<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        key: SingleKey,
        record: &[u8],
    ) -> impl Future<Output = Result<(), StoreError<F::Error>>> {
        self.map_set(flash, CONFIG, config_key(key.byte()), record)
    }

    /// Read one single-value config record into `out`, returning its length, or `None` if unwritten
    pub fn single_get<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        key: SingleKey,
        out: &mut [u8],
    ) -> impl Future<Output = Result<Option<usize>, StoreError<F::Error>>> {
        self.map_get(flash, CONFIG, config_key(key.byte()), out)
    }

    /// Drops one single-value config record
    pub fn single_remove<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        key: SingleKey,
    ) -> impl Future<Output = Result<(), StoreError<F::Error>>> {
        self.map_remove(flash, CONFIG, config_key(key.byte()))
    }

    /// Write one config record under its full 9-byte map key
    pub fn config_set_raw<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        key: [u8; 9],
        record: &[u8],
    ) -> impl Future<Output = Result<(), StoreError<F::Error>>> {
        self.map_set(flash, CONFIG, key, record)
    }

    /// Iterates every config record as raw key and value with a consumer that can wait.
    /// A rewritten key appears more than once, active version last.
    /// `each` returns whether to continue.
    pub fn config_stream<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        each: impl AsyncFnMut(&[u8; 9], &[u8]) -> bool,
    ) -> impl Future<Output = Result<(), StoreError<F::Error>>> {
        self.map_stream(flash, CONFIG, each)
    }

    /// Same as [`Stores::config_stream`], over every record in the contacts map
    pub fn contacts_stream<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        each: impl AsyncFnMut(&[u8; 9], &[u8]) -> bool,
    ) -> impl Future<Output = Result<(), StoreError<F::Error>>> {
        self.map_stream(flash, CONTACTS, each)
    }

    /// Write a contact or channel record under its [`contact_key`] / [`channel_key`]
    pub fn contact_set<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        key: [u8; 9],
        record: &[u8],
    ) -> impl Future<Output = Result<(), StoreError<F::Error>>> {
        self.map_set(flash, CONTACTS, key, record)
    }

    /// Read one contact or channel record into `out`, returning its length
    pub fn contact_get<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        key: [u8; 9],
        out: &mut [u8],
    ) -> impl Future<Output = Result<Option<usize>, StoreError<F::Error>>> {
        self.map_get(flash, CONTACTS, key, out)
    }

    /// Drop a contact or channel record
    pub fn contact_remove<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        key: [u8; 9],
    ) -> impl Future<Output = Result<(), StoreError<F::Error>>> {
        self.map_remove(flash, CONTACTS, key)
    }

    /// Iterates every stored contact and channel record.
    /// A rewritten key comes through more than once, active version last, so a caller folding these upserts by key.
    pub async fn contacts_for_each<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        mut each: impl FnMut(&[u8; 9], &[u8]),
    ) -> Result<(), StoreError<F::Error>> {
        self.check_readable()?;
        let mut buf = [0u8; ITEM_BUF];
        // A writable view so an interrupted erase is re-erased during the scan rather than rejected
        let mut map =
            MapStorage::<[u8; 9], _, _>::new(Part::writable(&mut *flash), MapConfig::new(CONTACTS.range()), cache());
        let mut iter = match map.fetch_all_items(&mut buf).await {
            Ok(iter) => iter,
            Err(err) => return self.absorb(Err(err)),
        };
        loop {
            match iter.next::<&[u8]>(&mut buf).await {
                Ok(Some((key, value))) => each(&key, value),
                Ok(None) => return Ok(()),
                Err(err) => return self.absorb(Err(err)),
            }
        }
    }

    /// Stream stored contacts in batches of `page_len`.
    /// When `include_resident` is false, contacts in the resident set are skipped.
    /// `since` skips records with `lastmod` at or before that timestamp.
    /// The final batch has `done` set to true.
    /// A rewritten key may appear more than once, with the active version last.
    /// `page` returns `false` to stop the scan early.
    pub async fn contacts_paged<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        since: Option<u32>,
        include_resident: bool,
        page_len: usize,
        mut page: impl AsyncFnMut(Vec<records::ContactRecord>, bool) -> bool,
    ) -> Result<(), StoreError<F::Error>> {
        self.check_readable()?;
        let mut buf = [0u8; ITEM_BUF];
        // Read-only, since this paged scan waits mid-stream and no repair may erase under it
        let mut map =
            MapStorage::<[u8; 9], _, _>::new(Part::read_only(&mut *flash), MapConfig::new(CONTACTS.range()), cache());
        let mut iter = match map.fetch_all_items(&mut buf).await {
            Ok(iter) => iter,
            Err(err) => return self.absorb(Err(err)),
        };
        let mut batch: Vec<records::ContactRecord> = Vec::with_capacity(page_len);
        loop {
            let item = match iter.next::<&[u8]>(&mut buf).await {
                Ok(item) => item,
                Err(err) => return self.absorb(Err(err)),
            };
            let Some((key, value)) = item else {
                let _ = page(batch, true).await;
                return Ok(());
            };
            let Some(prefix) = contact_prefix(&key) else {
                continue;
            };
            if !include_resident && is_resident(&prefix) {
                continue;
            }
            let Ok(record) = records::from_slice::<records::ContactRecord>(value) else {
                continue;
            };
            if since.is_some_and(|s| record.lastmod <= s) {
                continue;
            }
            batch.push(record);
            if batch.len() == page_len {
                if !page(core::mem::take(&mut batch), false).await {
                    return Ok(());
                }
                batch = Vec::with_capacity(page_len);
            }
        }
    }

    /// Deletes a contact: its record and the advert blob beside it.
    /// Blob first, so an interrupt leaves a record with an aged-out blob rather than a blob no record points at.
    pub async fn contact_delete<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        prefix: [u8; 8],
    ) -> Result<(), StoreError<F::Error>> {
        self.contact_remove(flash, advert_key(prefix)).await?;
        self.contact_remove(flash, contact_key(prefix)).await
    }

    /// Frees the `batch` weakest cold contact records so a partition at its cap can take a new one.
    /// Resident contacts are spared, since their record comes straight back and is what a reboot
    /// restores from.
    /// A rewritten key repeats, ranked to its active version, so a stale copy that
    /// displaced a weaker candidate leaves a few records of slack, not a wrong one.
    pub async fn sweep_contacts<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        batch: usize,
    ) -> Result<u32, StoreError<F::Error>> {
        let mut weakest: Vec<records::StoredContact> = Vec::with_capacity(batch);
        self.contacts_for_each(flash, |key, bytes| {
            let Some(prefix) = contact_prefix(key) else {
                return;
            };
            if is_resident(&prefix) {
                return;
            }
            if let Ok(record) = records::from_slice::<records::ContactRecord>(bytes) {
                records::fold_weakest(
                    &mut weakest,
                    records::StoredContact {
                        prefix,
                        rank: records::contact_rank_key(&record),
                    },
                    batch,
                );
            }
        })
        .await?;
        self.forget_contacts(flash, weakest.iter().map(|entry| entry.prefix))
            .await
    }

    /// Deletes the contacts under `prefixes` that no client asked to remove, and returns how many were deleted.
    /// Each one is logged and reported through [`wait_contacts_deleted`].
    pub async fn forget_contacts<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        prefixes: impl Iterator<Item = [u8; 8]>,
    ) -> Result<u32, StoreError<F::Error>> {
        let mut freed = 0;
        let mut outcome = Ok(());
        for prefix in prefixes {
            // Read before the delete, since the map key has only the first 8 bytes of the public key
            let contact = self.contact_name(flash, prefix).await;
            if let Err(err) = self.contact_delete(flash, prefix).await {
                outcome = Err(err);
                break;
            }
            freed += 1;
            if let Some((public_key, name)) = contact {
                defmt::info!(
                    "storage: deleted contact {=str} ({=[u8]:02x})",
                    core::str::from_utf8(&name).unwrap_or("?"),
                    prefix
                );
                note_contact_deleted(public_key);
            } else {
                defmt::warn!(
                    "storage: deleted unreadable contact {=[u8]:02x}, connected apps are not told",
                    prefix
                );
            }
        }
        self.note_contacts_stored(0, freed);
        if freed > 0 {
            note_contacts_swept();
        }
        outcome.map(|()| freed)
    }

    /// Public key and name of a stored contact, `None` if its record is absent or unreadable
    async fn contact_name<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        prefix: [u8; 8],
    ) -> Option<([u8; 32], Vec<u8>)> {
        let mut buf = [0u8; ITEM_BUF];
        let len = self.contact_get(flash, contact_key(prefix), &mut buf).await.ok()??;
        let record = records::from_slice::<records::ContactRecord>(buf.get(..len)?).ok()?;
        Some((record.public_key, record.name))
    }

    /// Appends a queue record, erasing oldest pages on full
    pub async fn queue_push<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        part: QueuePart,
        record: &[u8],
    ) -> Result<(), StoreError<F::Error>> {
        self.check_writable()?;
        if record.len() > ITEM_BUF {
            return Err(StoreError::TooBig);
        }
        // Partitions omitted from the layout store no records
        if part.partition().is_empty() {
            return Err(StoreError::Full);
        }
        let mut queue = QueueStorage::new(
            Part::writable(&mut *flash),
            QueueConfig::new(part.partition().range()),
            cache(),
        );
        let result = queue.push(record, true).await;
        self.absorb(result)
    }

    /// Erases an entire queue partition so a new run replaces the stored snapshot before its frames
    /// are written.
    pub async fn queue_wipe<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        part: QueuePart,
    ) -> Result<(), StoreError<F::Error>> {
        self.check_writable()?;
        let partition = part.partition();
        if partition.is_empty() {
            return Ok(());
        }
        flash
            .erase(partition.start, partition.end)
            .await
            .map_err(StoreError::Flash)
    }

    /// Iterate a queue oldest to newest. `each` returns whether to keep going
    pub async fn queue_for_each<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        part: QueuePart,
        mut each: impl FnMut(&[u8]) -> bool,
    ) -> Result<(), StoreError<F::Error>> {
        self.check_readable()?;
        if part.partition().is_empty() {
            return Ok(());
        }
        let mut buf = [0u8; ITEM_BUF];
        // A writable view so an interrupted erase is re-erased during the scan rather than rejected
        let mut queue = QueueStorage::new(
            Part::writable(&mut *flash),
            QueueConfig::new(part.partition().range()),
            cache(),
        );
        let mut iter = match queue.iter().await {
            Ok(iter) => iter,
            Err(err) => return self.absorb(Err(err)),
        };
        loop {
            match iter.next(&mut buf).await {
                Ok(Some(entry)) => {
                    if !each(&entry) {
                        return Ok(());
                    }
                }
                Ok(None) => return Ok(()),
                Err(err) => return self.absorb(Err(err)),
            }
        }
    }

    /// Iterate a queue oldest to newest with a consumer that can wait, for a stream that forwards
    /// each record before reading the next. `each` returns whether to keep going.
    pub async fn queue_stream<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        part: QueuePart,
        mut each: impl AsyncFnMut(&[u8]) -> bool,
    ) -> Result<(), StoreError<F::Error>> {
        self.check_readable()?;
        if part.partition().is_empty() {
            return Ok(());
        }
        let mut buf = [0u8; ITEM_BUF];
        // Read-only, since this streamed scan waits mid-stream and no repair may erase under it
        let mut queue = QueueStorage::new(
            Part::read_only(&mut *flash),
            QueueConfig::new(part.partition().range()),
            cache(),
        );
        let mut iter = match queue.iter().await {
            Ok(iter) => iter,
            Err(err) => return self.absorb(Err(err)),
        };
        loop {
            match iter.next(&mut buf).await {
                Ok(Some(entry)) => {
                    if !each(&entry).await {
                        return Ok(());
                    }
                }
                Ok(None) => return Ok(()),
                Err(err) => return self.absorb(Err(err)),
            }
        }
    }

    async fn map_set<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        part: Partition,
        key: [u8; 9],
        record: &[u8],
    ) -> Result<(), StoreError<F::Error>> {
        self.check_writable()?;
        let mut buf = [0u8; ITEM_BUF];
        let mut map =
            MapStorage::<[u8; 9], _, _>::new(Part::writable(&mut *flash), MapConfig::new(part.range()), cache());
        let result = map.store_item(&mut buf, &key, &record).await;
        self.absorb(result)
    }

    async fn map_remove<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        part: Partition,
        key: [u8; 9],
    ) -> Result<(), StoreError<F::Error>> {
        self.check_writable()?;
        let mut buf = [0u8; ITEM_BUF];
        let mut map =
            MapStorage::<[u8; 9], _, _>::new(Part::writable(&mut *flash), MapConfig::new(part.range()), cache());
        let result = map.remove_item(&mut buf, &key).await;
        self.absorb(result)
    }

    async fn map_stream<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        part: Partition,
        mut each: impl AsyncFnMut(&[u8; 9], &[u8]) -> bool,
    ) -> Result<(), StoreError<F::Error>> {
        self.check_readable()?;
        let mut buf = [0u8; ITEM_BUF];
        // Read-only, since this streamed scan waits mid-stream and no repair may erase under it
        let mut map =
            MapStorage::<[u8; 9], _, _>::new(Part::read_only(&mut *flash), MapConfig::new(part.range()), cache());
        let mut iter = match map.fetch_all_items(&mut buf).await {
            Ok(iter) => iter,
            Err(err) => return self.absorb(Err(err)),
        };
        loop {
            match iter.next::<&[u8]>(&mut buf).await {
                Ok(Some((key, value))) => {
                    if !each(&key, value).await {
                        return Ok(());
                    }
                }
                Ok(None) => return Ok(()),
                Err(err) => return self.absorb(Err(err)),
            }
        }
    }

    async fn map_get<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        flash: &mut F,
        part: Partition,
        key: [u8; 9],
        out: &mut [u8],
    ) -> Result<Option<usize>, StoreError<F::Error>> {
        self.check_readable()?;
        let mut buf = [0u8; ITEM_BUF];
        // A read-only view so a fetch quarantines a page it cannot parse rather than erasing it
        let mut map =
            MapStorage::<[u8; 9], _, _>::new(Part::read_only(&mut *flash), MapConfig::new(part.range()), cache());
        match map.fetch_item::<&[u8]>(&mut buf, &key).await {
            Ok(Some(bytes)) => {
                let n = bytes.len();
                if out.len() < n {
                    return Err(StoreError::TooBig);
                }
                out[..n].copy_from_slice(bytes);
                Ok(Some(n))
            }
            Ok(None) => Ok(None),
            Err(err) => self.absorb(Err(err)).map(|()| None),
        }
    }

    /// Folds result into engine, quarantining on corruption
    fn absorb<T, E>(&mut self, result: Result<T, sequential_storage::Error<ViewError<E>>>) -> Result<T, StoreError<E>> {
        result.map_err(|err| {
            let err = demote(err);
            match err {
                StoreError::Corrupt => {
                    self.stats.crc_errors = self.stats.crc_errors.saturating_add(1);
                    self.state = MountState::Quarantined(Quarantine::Corrupt);
                }
                StoreError::Full => self.stats.full_events = self.stats.full_events.saturating_add(1),
                _ => {}
            }
            err
        })
    }

    fn check_writable<E>(&self) -> Result<(), StoreError<E>> {
        match self.state {
            MountState::Mounted => Ok(()),
            _ => Err(StoreError::NotMounted),
        }
    }

    fn check_readable<E>(&self) -> Result<(), StoreError<E>> {
        match self.state {
            MountState::Mounted | MountState::Quarantined(_) => Ok(()),
            MountState::NeedsFormat(_) => Err(StoreError::NotMounted),
        }
    }
}

/// Erase `part`
#[cfg(not(feature = "store-qspi-8m"))]
fn erase_partition<F: NorFlash>(flash: &mut F, part: Partition) -> impl Future<Output = Result<(), F::Error>> {
    flash.erase(part.start, part.end)
}

/// Erase the 64 KiB blocks of `part` that do not read blank, logging the progress of a partition larger than 1 MiB.
/// An erase takes about 4 s per MiB, and reading a blank MiB takes 0.07 s in quad mode at 32 MHz.
#[cfg(feature = "store-qspi-8m")]
async fn erase_partition<F: NorFlash>(flash: &mut F, part: Partition) -> Result<(), F::Error> {
    const BLOCK: u32 = 64 * 1024;
    const LOG_STEP: u32 = 1024 * 1024;

    let total_kb = (part.end - part.start) / 1024;
    let logged = part.end - part.start > LOG_STEP;
    if logged {
        defmt::info!("storage: erasing {=u32} KB, which can take several minutes", total_kb);
    }
    let mut from = part.start;
    while from < part.end {
        // Split at the block boundaries of the part, so the flash driver can use its block erase
        let to = ((from / BLOCK + 1) * BLOCK).min(part.end);
        if !is_blank(flash, from, to).await? {
            flash.erase(from, to).await?;
        }
        if logged && (to.is_multiple_of(LOG_STEP) || to == part.end) {
            defmt::info!(
                "storage: erased {=u32} of {=u32} KB",
                (to - part.start) / 1024,
                total_kb
            );
        }
        from = to;
    }
    Ok(())
}

/// Whether every byte of the sector-aligned range `from..to` reads erased
#[cfg(feature = "store-qspi-8m")]
async fn is_blank<F: NorFlash>(flash: &mut F, from: u32, to: u32) -> Result<bool, F::Error> {
    let mut buf = [0u8; 256];
    for at in (from..to).step_by(buf.len()) {
        flash.read(at, &mut buf).await?;
        if buf.iter().any(|&b| b != 0xFF) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Classifies a chip without the meshcore-rs marker by reading only
async fn classify_foreign<F: NorFlash>(flash: &mut F) -> Result<ChipContents, StoreError<F::Error>> {
    let mut head = [0u8; 64];
    for block in [0u32, 4096] {
        flash.read(block, &mut head).await.map_err(StoreError::Flash)?;
        if head.windows(LFS1_MAGIC.len()).any(|w| w == LFS1_MAGIC) {
            return Ok(ChipContents::StockLfs1);
        }
    }

    let mut probe = [0u8; 16];
    for at in (0..RESERVED.end).step_by(F::ERASE_SIZE) {
        flash.read(at, &mut probe).await.map_err(StoreError::Flash)?;
        if probe.iter().any(|&b| b != 0xFF) {
            return Ok(ChipContents::Unknown);
        }
    }
    Ok(ChipContents::Blank)
}
