//! Host-run checks for the storage engine: mount classification, the no-write guarantee for chips
//! that are not ours, store round-trips, rolling queues, and power-cut recovery.
//!
//! The mock flash behaves like the real NOR where it matters: programming only clears bits
//! (1 -> 0), erase works per 4 KiB sector, and a "power cut" tears a write partway through.
//!
//! With the `sector-store` feature the mock flash is `SectorFlash` over a card in RAM, and the power-cut tests
//! also cut at each sector write.

extern crate alloc;

#[cfg(feature = "sector-store")]
#[path = "../src/store/sector_flash.rs"]
#[allow(dead_code)]
mod sector_flash;

#[path = "../src/store/records/mod.rs"]
#[allow(dead_code)]
mod records;

#[path = "../src/store/flash_store/mod.rs"]
#[allow(dead_code)]
mod flash_store;

use core::task::{Context, Poll, Waker};

use embedded_storage_async::nor_flash::{
    ErrorType, MultiwriteNorFlash, NorFlash, NorFlashError, NorFlashErrorKind, ReadNorFlash,
};
use flash_store::{
    ARCHIVE, CONFIG, CONTACTS, ChipContents, FORMAT_MAGIC, HISTORY, INTERNAL_256K, INTERNAL_256K_AGNSS, ITEM_BUF,
    MANAGED_FLASH_BYTES, MountState, QSPI_2M, QSPI_8M, Quarantine, QueuePart, RESERVED, SingleKey, StoreError, Stores,
    channel_key, contact_key,
};
use records::{ConfigKey, LayoutRecord, RECORD_VERSION};

/// Span of the active layout, so an access past its last partition panics
const CHIP: usize = MANAGED_FLASH_BYTES as usize;

/// Second sector of the contacts partition
const IN_CONTACTS: usize = CONTACTS.start as usize + 4096;
/// Second sector of the history partition
const IN_HISTORY: usize = HISTORY.start as usize + 4096;
/// Last sector of the reserved partition, past the format marker's sector
const IN_RESERVED: usize = RESERVED.end as usize - 4096;

/// The store's flash, in RAM: byte reads, word writes that only clear bits, 4 KiB sector erases.
/// `cut_after_writes` arms a power cut: that many writes succeed, the next lands only its first
/// word and errors, everything after fails outright.
#[cfg(not(feature = "sector-store"))]
struct MockFlash {
    cells: Vec<u8>,
    cut_after_writes: Option<usize>,
    /// Counted separately from the writes.
    /// A shared counter would let `cut_after_writes = Some(0)` fail the first erase,
    /// so a mid-format cut would never reach a write.
    cut_after_erases: Option<usize>,
    /// Number of successful erase calls
    erases: usize,
}

#[cfg(not(feature = "sector-store"))]
impl MockFlash {
    fn blank() -> MockFlash {
        MockFlash {
            cells: vec![0xFF; CHIP],
            cut_after_writes: None,
            cut_after_erases: None,
            erases: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MockError;

impl NorFlashError for MockError {
    fn kind(&self) -> NorFlashErrorKind {
        NorFlashErrorKind::Other
    }
}

impl ErrorType for MockFlash {
    type Error = MockError;
}

#[cfg(not(feature = "sector-store"))]
impl ReadNorFlash for MockFlash {
    const READ_SIZE: usize = 1;

    async fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), MockError> {
        let at = offset as usize;
        bytes.copy_from_slice(&self.cells[at..at + bytes.len()]);
        Ok(())
    }

    fn capacity(&self) -> usize {
        CHIP
    }
}

#[cfg(not(feature = "sector-store"))]
impl NorFlash for MockFlash {
    const WRITE_SIZE: usize = 4;
    const ERASE_SIZE: usize = 4096;

    async fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), MockError> {
        assert_eq!(offset % 4, 0, "engine issued an unaligned write offset");
        assert_eq!(bytes.len() % 4, 0, "engine issued an unaligned write length");
        let at = offset as usize;
        match &mut self.cut_after_writes {
            Some(0) => {
                // The torn write: one word lands, the rest of the record never does
                for (cell, byte) in self.cells[at..at + 4.min(bytes.len())].iter_mut().zip(bytes) {
                    *cell &= byte;
                }
                self.cut_after_writes = Some(usize::MAX);
                return Err(MockError);
            }
            Some(n) if *n == usize::MAX => return Err(MockError),
            Some(n) => *n -= 1,
            None => {}
        }
        for (cell, byte) in self.cells[at..at + bytes.len()].iter_mut().zip(bytes) {
            *cell &= byte;
        }
        Ok(())
    }

    async fn erase(&mut self, from: u32, to: u32) -> Result<(), MockError> {
        assert_eq!(from % 4096, 0, "engine issued an unaligned erase start");
        assert_eq!(to % 4096, 0, "engine issued an unaligned erase end");
        if let Some(n) = &mut self.cut_after_erases {
            if *n == 0 {
                return Err(MockError);
            }
            *n -= 1;
        }
        self.cells[from as usize..to as usize].fill(0xFF);
        self.erases += 1;
        Ok(())
    }
}

impl MultiwriteNorFlash for MockFlash {}

/// Outcome of the sector write on which the card loses power
#[cfg(feature = "sector-store")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut {
    /// The sector has its previous contents
    Before,
    /// The sector has its new contents
    After,
    /// The sector has its new contents, and the earlier writes since the last flush are discarded
    Reordered,
}

/// The card under the adapter, in RAM: the flash span in 512-byte sectors, then the erase journal sector.
/// `power` arms a power cut: that many sector writes succeed, the next has its [`Cut`] outcome and errors,
/// and every later access fails.
#[cfg(feature = "sector-store")]
struct MockCard {
    cells: Vec<u8>,
    power: Option<(usize, Cut)>,
    off: bool,
    /// Offset and previous contents of each sector written since the last flush, oldest first
    unflushed: Vec<(usize, [u8; sector_flash::SECTOR])>,
}

#[cfg(feature = "sector-store")]
impl sector_flash::SectorDevice for MockCard {
    type Error = MockError;

    async fn read(&mut self, sector: u32, buf: &mut sector_flash::SectorBuf) -> Result<(), MockError> {
        if self.off {
            return Err(MockError);
        }
        let at = sector as usize * sector_flash::SECTOR;
        buf.0.copy_from_slice(&self.cells[at..at + sector_flash::SECTOR]);
        Ok(())
    }

    async fn write(&mut self, sector: u32, buf: &sector_flash::SectorBuf) -> Result<(), MockError> {
        if self.off {
            return Err(MockError);
        }
        let at = sector as usize * sector_flash::SECTOR;
        match self.power {
            Some((0, cut)) => {
                self.off = true;
                if cut == Cut::Reordered {
                    for (at, old) in self.unflushed.drain(..).rev() {
                        self.cells[at..at + sector_flash::SECTOR].copy_from_slice(&old);
                    }
                }
                if cut != Cut::Before {
                    self.cells[at..at + sector_flash::SECTOR].copy_from_slice(&buf.0);
                }
                return Err(MockError);
            }
            Some((left, cut)) => self.power = Some((left - 1, cut)),
            None => {}
        }
        let mut old = [0u8; sector_flash::SECTOR];
        old.copy_from_slice(&self.cells[at..at + sector_flash::SECTOR]);
        self.unflushed.push((at, old));
        self.cells[at..at + sector_flash::SECTOR].copy_from_slice(&buf.0);
        Ok(())
    }

    async fn flush(&mut self) -> Result<(), MockError> {
        if self.off {
            return Err(MockError);
        }
        self.unflushed.clear();
        Ok(())
    }
}

/// The store's flash as `SectorFlash` over a [`MockCard`], with the fields and write-level power cuts of the NOR
/// mock. `cells` and `power` are fields of the card.
#[cfg(feature = "sector-store")]
struct MockFlash {
    flash: sector_flash::SectorFlash<MockCard>,
    cut_after_writes: Option<usize>,
    cut_after_erases: Option<usize>,
    /// Number of successful erase calls
    erases: usize,
}

#[cfg(feature = "sector-store")]
impl MockFlash {
    fn blank() -> MockFlash {
        MockFlash::over(vec![0xFF; CHIP + sector_flash::SECTOR])
    }

    /// Open the adapter over a powered card with these contents, as a boot does
    fn over(cells: Vec<u8>) -> MockFlash {
        let card = MockCard {
            cells,
            power: None,
            off: false,
            unflushed: Vec::new(),
        };
        MockFlash {
            flash: block_on(sector_flash::SectorFlash::open(card, CHIP as u32)).expect("the card opens"),
            cut_after_writes: None,
            cut_after_erases: None,
            erases: 0,
        }
    }

    /// Restore power and open the adapter again
    fn power_cycle(mut self) -> MockFlash {
        MockFlash::over(std::mem::take(&mut self.cells))
    }
}

#[cfg(feature = "sector-store")]
impl core::ops::Deref for MockFlash {
    type Target = MockCard;

    fn deref(&self) -> &MockCard {
        self.flash.device()
    }
}

#[cfg(feature = "sector-store")]
impl core::ops::DerefMut for MockFlash {
    fn deref_mut(&mut self) -> &mut MockCard {
        self.flash.device_mut()
    }
}

#[cfg(feature = "sector-store")]
impl ReadNorFlash for MockFlash {
    const READ_SIZE: usize = <sector_flash::SectorFlash<MockCard> as ReadNorFlash>::READ_SIZE;

    async fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), MockError> {
        self.flash.read(offset, bytes).await.map_err(|_| MockError)
    }

    fn capacity(&self) -> usize {
        self.flash.capacity()
    }
}

#[cfg(feature = "sector-store")]
impl NorFlash for MockFlash {
    const WRITE_SIZE: usize = <sector_flash::SectorFlash<MockCard> as NorFlash>::WRITE_SIZE;
    const ERASE_SIZE: usize = <sector_flash::SectorFlash<MockCard> as NorFlash>::ERASE_SIZE;

    async fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), MockError> {
        match &mut self.cut_after_writes {
            Some(0) => {
                // The torn write: one word lands, the rest of the record never does
                let _ = self.flash.write(offset, &bytes[..4.min(bytes.len())]).await;
                self.cut_after_writes = Some(usize::MAX);
                return Err(MockError);
            }
            Some(n) if *n == usize::MAX => return Err(MockError),
            Some(n) => *n -= 1,
            None => {}
        }
        self.flash.write(offset, bytes).await.map_err(|_| MockError)
    }

    async fn erase(&mut self, from: u32, to: u32) -> Result<(), MockError> {
        if let Some(n) = &mut self.cut_after_erases {
            if *n == 0 {
                return Err(MockError);
            }
            *n -= 1;
        }
        self.flash.erase(from, to).await.map_err(|_| MockError)?;
        self.erases += 1;
        Ok(())
    }
}

/// Poll to completion, since nothing in the mock ever actually waits
fn block_on<F: core::future::Future>(fut: F) -> F::Output {
    let mut fut = core::pin::pin!(fut);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// A freshly formatted chip and its engine, the starting point for the data tests
fn formatted() -> (MockFlash, Stores) {
    let mut flash = MockFlash::blank();
    let mut stores = block_on(Stores::mount(&mut flash)).expect("mounts");
    block_on(stores.format(&mut flash)).expect("formats");
    (flash, stores)
}

/// A layout number above that of every layout in the source
fn unknown_layout() -> u16 {
    let known = [QSPI_2M, QSPI_8M, INTERNAL_256K_AGNSS, INTERNAL_256K].map(|layout| layout.version);
    known.into_iter().max().unwrap() + 1
}

// Mount classification, and the no-write guarantee for chips that are not ours

#[test]
fn blank_chip_needs_format() {
    let mut flash = MockFlash::blank();
    // The mount reads only the start of each sector, so it reports a chip with this byte as blank
    let stray = ARCHIVE.end as usize - 1;
    flash.cells[stray] = 0x00;
    let mut stores = block_on(Stores::mount(&mut flash)).expect("mounts");
    assert_eq!(stores.state(), MountState::NeedsFormat(ChipContents::Blank));

    assert!(matches!(
        block_on(stores.config_set(&mut flash, 0, b"\x01")),
        Err(StoreError::NotMounted)
    ));
    let mut out = [0u8; 8];
    assert!(matches!(
        block_on(stores.config_get(&mut flash, 0, &mut out)),
        Err(StoreError::NotMounted)
    ));

    block_on(stores.format(&mut flash)).expect("formats");
    assert_eq!(flash.cells[stray], 0xFF, "the format erases the stray byte");
    if cfg!(feature = "store-qspi-8m") {
        assert_eq!(
            flash.erases, 2,
            "only the marker sector and the written block are erased"
        );
    }
}

#[test]
fn foreign_chip_not_written() {
    // A mutation seeding foreign data, and the contents the mount classifies it as
    type Case = (fn(&mut MockFlash), ChipContents);
    let cases: [Case; 2] = [
        // The littlefs-v1 superblock magic where stock writes it (byte 40 of block 0), plus
        // stock-like data spread through what would be our partitions.
        (
            |flash| {
                flash.cells[40..48].copy_from_slice(b"littlefs");
                flash.cells[IN_CONTACTS..IN_CONTACTS + 0x20].fill(0xA5);
                flash.cells[IN_RESERVED..IN_RESERVED + 0x10].fill(0x5A);
            },
            ChipContents::StockLfs1,
        ),
        // Data matching no layout of this build
        (
            |flash| flash.cells[IN_HISTORY..IN_HISTORY + 0x40].fill(0x33),
            ChipContents::Unknown,
        ),
    ];
    for (seed, contents) in cases {
        let mut flash = MockFlash::blank();
        seed(&mut flash);
        let before = flash.cells.clone();

        let stores = block_on(Stores::mount(&mut flash)).expect("mounts");
        assert_eq!(stores.state(), MountState::NeedsFormat(contents));
        assert_eq!(
            flash.cells, before,
            "mounting must not write to a chip that is not ours ({contents:?})"
        );
    }
}

/// The `stNN` marker suffix bumps on a no-migration break, so an old marker fails the check, writes
/// are rejected, and a format reclaims the chip.
#[test]
fn old_epoch_needs_format() {
    let mut flash = MockFlash::blank();
    // The previous epoch's marker where ours goes, plus old-layout bytes spread through the config partition.
    // None of it may be read or repaired.
    // The marker mismatch ends the mount before the layout record is fetched.
    let marker = RESERVED.start as usize;
    flash.cells[marker..marker + 16].copy_from_slice(b"meshcore-rs.st01");
    let config = CONFIG.start as usize;
    flash.cells[config..config + 0x40].fill(0x5A);
    let before = flash.cells.clone();

    let mut stores = block_on(Stores::mount(&mut flash)).expect("mounts");
    assert!(
        matches!(stores.state(), MountState::NeedsFormat(_)),
        "an old-epoch marker is not this build's and must prompt for a format: got {:?}",
        stores.state()
    );
    assert_eq!(
        flash.cells, before,
        "mounting an old-epoch chip must not write to it, old layout and all"
    );
    assert!(
        matches!(
            block_on(stores.config_set(&mut flash, 0, b"no")),
            Err(StoreError::NotMounted)
        ),
        "writes stay rejected until the user formats"
    );

    // The normal boot format path reclaims it, and it then mounts as ours on the next boot
    block_on(stores.format(&mut flash)).expect("formats");
    assert_eq!(stores.state(), MountState::Mounted);
    let marker_bytes = &flash.cells[marker..marker + 16];
    assert_eq!(marker_bytes, &FORMAT_MAGIC, "the new epoch's marker is written");
    let remounted = block_on(Stores::mount(&mut flash)).expect("remounts");
    assert_eq!(remounted.state(), MountState::Mounted);
}

#[test]
fn format_wipes_stock_data() {
    let mut flash = MockFlash::blank();
    flash.cells[40..48].copy_from_slice(b"littlefs");
    flash.cells[IN_CONTACTS..IN_CONTACTS + 0x20].fill(0xA5);
    flash.cells[IN_RESERVED..IN_RESERVED + 0x10].fill(0x5A);

    let mut stores = block_on(Stores::mount(&mut flash)).expect("mounts");
    block_on(stores.format(&mut flash)).expect("formats");
    assert_eq!(stores.state(), MountState::Mounted);

    assert!(
        flash.cells[IN_CONTACTS..IN_CONTACTS + 0x20].iter().all(|&b| b == 0xFF),
        "stock data in our partitions is gone"
    );
    assert!(
        flash.cells[IN_RESERVED..IN_RESERVED + 0x10].iter().all(|&b| b == 0xFF),
        "stale stock data in the reserved region is erased"
    );
    let marker = RESERVED.start as usize;
    assert_eq!(&flash.cells[marker..marker + 16], &FORMAT_MAGIC);
}

#[test]
fn formatted_chip_remounts() {
    let (mut flash, mut stores) = formatted();
    block_on(stores.config_set(&mut flash, 3, b"\x0A")).expect("stores");

    let mut remounted = block_on(Stores::mount(&mut flash)).expect("remounts");
    assert_eq!(remounted.state(), MountState::Mounted);
    let mut out = [0u8; 8];
    let n = block_on(remounted.config_get(&mut flash, 3, &mut out))
        .expect("reads")
        .expect("present");
    assert_eq!(&out[..n], b"\x0A");

    // A key nothing ever wrote reads as absent, not as an error or as another key's value
    assert_eq!(
        block_on(remounted.config_get(&mut flash, 8, &mut out)).expect("reads"),
        None
    );
}

#[test]
fn contact_channel_keys_distinct() {
    let (mut flash, mut stores) = formatted();
    // A channel at slot 0 and a contact whose key prefix starts with 0: distinct via the tag byte
    let contact = contact_key([0, 1, 2, 3, 4, 5, 6, 7]);
    let channel = channel_key(0);
    block_on(stores.contact_set(&mut flash, contact, b"a contact")).expect("stores");
    block_on(stores.contact_set(&mut flash, channel, b"a channel")).expect("stores");

    let mut out = [0u8; 32];
    let n = block_on(stores.contact_get(&mut flash, contact, &mut out))
        .expect("reads")
        .expect("present");
    assert_eq!(&out[..n], b"a contact");
    let n = block_on(stores.contact_get(&mut flash, channel, &mut out))
        .expect("reads")
        .expect("present");
    assert_eq!(&out[..n], b"a channel");
}

/// The keypair lives on another chip, so a formatted store holds nothing of the previous owner, or
/// the next owner gets a node that advertises under the previous owner's name with their contacts.
#[test]
fn reformat_clears_owner_data() {
    let (mut flash, mut stores) = formatted();
    let alice = contact_key([1; 8]);
    block_on(stores.config_set(&mut flash, ConfigKey::Name.byte(), b"the previous owner")).expect("stores a name");
    block_on(stores.contact_set(&mut flash, alice, b"their contact")).expect("stores a contact");
    block_on(stores.queue_push(&mut flash, QueuePart::History, b"their history")).expect("stores history");

    block_on(stores.format(&mut flash)).expect("formats");

    let mut out = [0u8; 32];
    assert_eq!(
        block_on(stores.config_get(&mut flash, ConfigKey::Name.byte(), &mut out)).expect("reads"),
        None,
        "the node would come back up advertising under the previous owner's name"
    );
    let mut contacts = 0;
    block_on(stores.contacts_for_each(&mut flash, |_, _| contacts += 1)).expect("iterates");
    assert_eq!(contacts, 0, "the previous owner's contacts remain after the wipe");
    let mut history = 0;
    block_on(stores.queue_for_each(&mut flash, QueuePart::History, |_| {
        history += 1;
        true
    }))
    .expect("iterates");
    assert_eq!(history, 0, "the previous owner's history remains after the wipe");
    assert_eq!(
        stores.state(),
        MountState::Mounted,
        "and what is left is a usable store, not a chip awaiting another prompt"
    );
}

#[test]
fn iteration_skips_removed() {
    let (mut flash, mut stores) = formatted();
    let alice = contact_key([1; 8]);
    let bob = contact_key([2; 8]);
    block_on(stores.contact_set(&mut flash, alice, b"alice v1")).expect("stores");
    block_on(stores.contact_set(&mut flash, bob, b"bob")).expect("stores");
    block_on(stores.contact_set(&mut flash, alice, b"alice v2")).expect("stores");
    block_on(stores.contact_remove(&mut flash, bob)).expect("removes");

    // Upsert into a map, as a rehydrating consumer does: the last version per key takes precedence
    let mut seen = std::collections::HashMap::new();
    block_on(stores.contacts_for_each(&mut flash, |key, value| {
        seen.insert(*key, value.to_vec());
    }))
    .expect("iterates");

    assert_eq!(seen.get(&alice).map(Vec::as_slice), Some(&b"alice v2"[..]));
    assert!(!seen.contains_key(&bob), "removed means not iterated");
}

#[test]
fn queue_replays_oldest_first() {
    let (mut flash, mut stores) = formatted();
    for i in 0..5u8 {
        block_on(stores.queue_push(&mut flash, QueuePart::History, &[i; 8])).expect("pushes");
    }

    let mut replayed = Vec::new();
    block_on(stores.queue_for_each(&mut flash, QueuePart::History, |bytes| {
        replayed.push(bytes[0]);
        true
    }))
    .expect("iterates");
    assert_eq!(replayed, [0, 1, 2, 3, 4], "oldest to newest");

    let mut first_two = Vec::new();
    block_on(stores.queue_for_each(&mut flash, QueuePart::History, |bytes| {
        first_two.push(bytes[0]);
        first_two.len() < 2
    }))
    .expect("iterates");
    assert_eq!(first_two, [0, 1]);
}

/// The used-flash figure is a page-marker scan: header reads only, counting every store page that
/// is not empty. A format leaves only the layout record's pages, and a page counts once.
#[test]
fn used_kb_counts_opened_pages() {
    let (mut flash, mut stores) = formatted();
    let fresh = block_on(flash_store::measure_used_kb(&mut flash)).expect("scans");
    assert!(
        (4..=12).contains(&fresh),
        "a fresh format holds only the layout record's pages, got {fresh} KiB"
    );

    let mut buf = [0u8; ITEM_BUF];
    let rec = [0xA5u8; 64];
    let n = rec.len();
    buf[..n].copy_from_slice(&rec);
    block_on(stores.queue_push(&mut flash, QueuePart::Archive, &buf[..n])).expect("pushes");
    let after_one = block_on(flash_store::measure_used_kb(&mut flash)).expect("scans");
    assert!(after_one > fresh, "an archive write opens that queue's first page");

    block_on(stores.queue_push(&mut flash, QueuePart::Archive, &buf[..n])).expect("pushes");
    assert_eq!(
        block_on(flash_store::measure_used_kb(&mut flash)).expect("scans"),
        after_one,
        "a second record in the same page adds nothing new"
    );
}

/// A queue record is written to flash as given and sequential-storage accepts anything up to a page,
/// but reads go through an `ITEM_BUF`.
/// A record between the two sizes makes the queue unreadable.
#[test]
fn queue_rejects_oversized() {
    let (mut flash, mut stores) = formatted();
    block_on(stores.queue_push(&mut flash, QueuePart::History, b"a sample")).expect("pushes");

    let unreadable = [0xA5u8; ITEM_BUF + 1];
    assert!(
        matches!(
            block_on(stores.queue_push(&mut flash, QueuePart::History, &unreadable)),
            Err(StoreError::TooBig)
        ),
        "it fits a page, so sequential-storage alone would accept it"
    );

    // The largest record an `ITEM_BUF` reads back is accepted
    let biggest = [0x5Au8; ITEM_BUF];
    block_on(stores.queue_push(&mut flash, QueuePart::History, &biggest)).expect("pushes");

    let mut replayed: Vec<Vec<u8>> = Vec::new();
    block_on(stores.queue_for_each(&mut flash, QueuePart::History, |bytes| {
        replayed.push(bytes.to_vec());
        true
    }))
    .expect("the queue reads");

    assert_eq!(
        replayed,
        vec![b"a sample".to_vec(), biggest.to_vec()],
        "every record that was accepted comes back out, in order"
    );
}

#[test]
fn full_queue_rolls_over_oldest() {
    let (mut flash, mut stores) = formatted();
    // ~200 B each, an archive-sized record
    let record = [0x42u8; 200];
    // Upper bound on the records the partition holds, before item and page headers
    let capacity = (ARCHIVE.end - ARCHIVE.start) as usize / record.len();
    let writes = capacity + 200;
    for i in 0..writes {
        let mut item = record;
        item[..8].copy_from_slice(&(i as u64).to_le_bytes());
        block_on(stores.queue_push(&mut flash, QueuePart::Archive, &item)).expect("a rolling push never reports full");
    }

    let mut first = None;
    let mut last = None;
    let mut count = 0usize;
    block_on(stores.queue_for_each(&mut flash, QueuePart::Archive, |bytes| {
        let i = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        first.get_or_insert(i);
        last = Some(i);
        count += 1;
        true
    }))
    .expect("iterates");

    assert_eq!(last, Some(writes as u64 - 1), "the newest entry is kept");
    assert!(first.unwrap() > 0, "the oldest entries were rolled away");
    assert!(
        count > capacity * 3 / 4,
        "and the bulk of the partition is retained: {count} of at most {capacity}"
    );
}

#[test]
fn torn_write_keeps_previous() {
    let (mut flash, mut stores) = formatted();
    block_on(stores.config_set(&mut flash, 5, b"original")).expect("stores");

    flash.cut_after_writes = Some(1);
    assert!(block_on(stores.config_set(&mut flash, 5, b"torn away")).is_err());

    flash.cut_after_writes = None;
    let mut rebooted = block_on(Stores::mount(&mut flash)).expect("remounts");
    assert_eq!(rebooted.state(), MountState::Mounted);
    let mut out = [0u8; 16];
    let n = block_on(rebooted.config_get(&mut flash, 5, &mut out))
        .expect("reads")
        .expect("present");
    assert_eq!(&out[..n], b"original", "the torn write is discarded");

    block_on(rebooted.config_set(&mut flash, 5, b"works again")).expect("stores clean");
}

/// The layout record is the first write and the marker goes down last, so a cut leaves the chip
/// unclaimed. The cut lands on a write, not the first erase.
#[test]
fn format_cut_on_first_write() {
    let mut flash = MockFlash::blank();
    flash.cells[IN_HISTORY..IN_HISTORY + 0x40].fill(0x33);
    let mut stores = block_on(Stores::mount(&mut flash)).expect("mounts");

    flash.cut_after_writes = Some(0);
    assert!(block_on(stores.format(&mut flash)).is_err());
    assert!(
        matches!(stores.state(), MountState::NeedsFormat(_)),
        "the same session must reflect the downgrade too, not just a remount: got {:?}",
        stores.state()
    );
    assert!(matches!(
        block_on(stores.config_set(&mut flash, 1, b"no")),
        Err(StoreError::NotMounted)
    ));

    flash.cut_after_writes = None;
    let mut rebooted = block_on(Stores::mount(&mut flash)).expect("remounts");
    assert!(
        matches!(rebooted.state(), MountState::NeedsFormat(_)),
        "no marker, so the chip is not claimed: got {:?}",
        rebooted.state()
    );

    block_on(rebooted.format(&mut flash)).expect("the retry formats");
    assert_eq!(rebooted.state(), MountState::Mounted);
}

/// The marker claims the chip, so it is erased first and an interrupted re-format reads as a chip
/// not yet ours rather than a store with its config gone.
#[test]
fn format_cut_during_erase() {
    let mut flash = MockFlash::blank();
    let mut stores = block_on(Stores::mount(&mut flash)).expect("mounts");
    block_on(stores.format(&mut flash)).expect("formats");
    block_on(stores.config_set(&mut flash, 1, b"a setting worth losing")).expect("stores");
    assert_eq!(stores.state(), MountState::Mounted, "ours, and working");

    // Data in the partitions after config, since the 8 MB layout erases only blocks that are not blank
    flash.cells[IN_CONTACTS..IN_CONTACTS + 0x20].fill(0x00);
    flash.cells[IN_HISTORY..IN_HISTORY + 0x20].fill(0x00);

    // Re-format it, cutting the power partway through the erases, far enough in that the config
    // partition (which holds the layout record) is already gone.
    flash.cut_after_erases = Some(3);
    assert!(block_on(stores.format(&mut flash)).is_err());
    assert!(
        matches!(stores.state(), MountState::NeedsFormat(_)),
        "the same session must reflect the downgrade too, not just a remount: got {:?}",
        stores.state()
    );
    assert!(matches!(
        block_on(stores.config_set(&mut flash, 1, b"no")),
        Err(StoreError::NotMounted)
    ));
    flash.cut_after_erases = None;

    let mut rebooted = block_on(Stores::mount(&mut flash)).expect("remounts");
    assert!(
        matches!(rebooted.state(), MountState::NeedsFormat(_)),
        "an unfinished format must un-claim the chip, not leave it claiming to be a broken store: \
         got {:?}",
        rebooted.state()
    );

    block_on(rebooted.format(&mut flash)).expect("the retry formats");
    assert_eq!(rebooted.state(), MountState::Mounted);
}

/// A power cut at each sector write of an `erase`, in each [`Cut`] outcome.
/// The journal write is the first sector write, so the range is unerased after the next open only when that write
/// is not on the card.
#[cfg(feature = "sector-store")]
#[test]
fn cut_erase_completes_on_open() {
    let (from, to) = (CONTACTS.start as usize, CONTACTS.start as usize + 2 * 4096);
    for cut in [Cut::Before, Cut::After, Cut::Reordered] {
        for at in 0.. {
            let mut flash = MockFlash::blank();
            // One byte past each end of the range as well, which the erase must leave
            flash.cells[from - 1..=to].fill(0x5A);
            flash.power = Some((at, cut));
            let finished = block_on(flash.erase(from as u32, to as u32)).is_ok();

            let flash = flash.power_cycle();
            let journalled = finished || at > 0 || cut != Cut::Before;
            let expected = if journalled { 0xFF } else { 0x5A };
            assert!(
                flash.cells[from..to].iter().all(|&b| b == expected),
                "the range is partly erased after a {cut:?} cut at sector write {at}"
            );
            assert_eq!(
                (flash.cells[from - 1], flash.cells[to]),
                (0x5A, 0x5A),
                "bytes outside the range changed after a {cut:?} cut at sector write {at}"
            );
            assert!(
                flash.cells[CHIP..].iter().all(|&b| b == 0xFF),
                "the journal names a range after the open that follows a {cut:?} cut at sector write {at}"
            );
            if finished {
                break;
            }
        }
    }
}

/// One store operation of the power-cut workload
#[cfg(feature = "sector-store")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    /// Set config key 5 to 400 bytes of this value
    Config(u8),
    /// Push a history record of 16 bytes of this value
    Push(u8),
    AddContact,
    RemoveContact,
}

/// Contact key written and removed by the power-cut workload
#[cfg(feature = "sector-store")]
const CUT_CONTACT: [u8; 8] = [0xB0; 8];

/// Run `op`, returning whether the store acknowledged it
#[cfg(feature = "sector-store")]
fn run_op(stores: &mut Stores, flash: &mut MockFlash, op: Op) -> bool {
    match op {
        Op::Config(value) => block_on(stores.config_set(flash, 5, &[value; 400])).is_ok(),
        Op::Push(value) => block_on(stores.queue_push(flash, QueuePart::History, &[value; 16])).is_ok(),
        Op::AddContact => block_on(stores.contact_set(flash, contact_key(CUT_CONTACT), b"a contact")).is_ok(),
        Op::RemoveContact => block_on(stores.contact_remove(flash, contact_key(CUT_CONTACT))).is_ok(),
    }
}

/// A power cut at each sector write of a workload that takes the config map through two page migrations and their
/// erases, in each [`Cut`] outcome.
/// After the next open the store mounts through its read-only view, has every acknowledged record, has the
/// operation in progress either applied or absent, and accepts a write.
#[cfg(feature = "sector-store")]
#[test]
fn cut_at_each_sector_write_recovers() {
    let mut ops = Vec::new();
    for i in 0..80u8 {
        ops.push(Op::Config(i));
        match i {
            20 => ops.push(Op::AddContact),
            50 => ops.push(Op::RemoveContact),
            _ if i % 10 == 3 => ops.push(Op::Push(i)),
            _ => {}
        }
    }
    let config_value = |op: &Op| match op {
        Op::Config(value) => Some(vec![*value; 400]),
        _ => None,
    };
    let (base, _) = formatted();

    for cut in [Cut::Before, Cut::After, Cut::Reordered] {
        for at in 0.. {
            let mut flash = MockFlash::over(base.cells.clone());
            let mut stores = block_on(Stores::mount(&mut flash)).expect("mounts");
            flash.power = Some((at, cut));
            let acked = ops
                .iter()
                .take_while(|&&op| run_op(&mut stores, &mut flash, op))
                .count();
            let (done, in_flight) = (&ops[..acked], ops.get(acked).copied());
            let context = format!("after a {cut:?} cut at sector write {at} during {in_flight:?}");

            let mut flash = flash.power_cycle();
            let mut stores = block_on(Stores::mount(&mut flash)).expect("remounts");
            assert_eq!(stores.state(), MountState::Mounted, "{context}");

            let mut out = [0u8; ITEM_BUF];
            let config = block_on(stores.config_get(&mut flash, 5, &mut out))
                .expect("reads")
                .map(|n| out[..n].to_vec());
            let in_flight_config = in_flight.as_ref().and_then(config_value);
            assert!(
                config == done.iter().rev().find_map(config_value)
                    || (in_flight_config.is_some() && config == in_flight_config),
                "the config record is neither the acknowledged nor the interrupted value {context}"
            );

            let mut history = Vec::new();
            block_on(stores.queue_for_each(&mut flash, QueuePart::History, |bytes| {
                history.push(bytes[0]);
                true
            }))
            .expect("iterates");
            let mut pushed: Vec<u8> = done
                .iter()
                .filter_map(|op| match op {
                    Op::Push(value) => Some(*value),
                    _ => None,
                })
                .collect();
            if let (Some(Op::Push(value)), true) = (in_flight, history.len() > pushed.len()) {
                pushed.push(value);
            }
            assert_eq!(history, pushed, "history {context}");

            let contact = block_on(stores.contact_get(&mut flash, contact_key(CUT_CONTACT), &mut out))
                .expect("reads")
                .is_some();
            let acked_contact = done.contains(&Op::AddContact) && !done.contains(&Op::RemoveContact);
            assert!(
                contact == acked_contact || matches!(in_flight, Some(Op::AddContact | Op::RemoveContact)),
                "contact {context}"
            );

            block_on(stores.config_set(&mut flash, 5, b"after the cut")).expect("the store accepts a write");
            let n = block_on(stores.config_get(&mut flash, 5, &mut out))
                .expect("reads")
                .expect("present");
            assert_eq!(&out[..n], b"after the cut", "{context}");

            if in_flight.is_none() {
                break;
            }
        }
    }
}

#[test]
fn layout_mismatch_quarantines() {
    let (mut flash, mut stores) = formatted();
    block_on(stores.contact_set(&mut flash, contact_key([9; 8]), b"kept")).expect("stores");

    // A future build re-files the layout record with a layout number this build does not support
    let moved = LayoutRecord {
        version: RECORD_VERSION,
        layout: unknown_layout(),
    };
    let mut bytes = [0u8; 16];
    let n = records::to_slice(&moved, &mut bytes).expect("encodes");
    block_on(async {
        let mut map = sequential_storage::map::MapStorage::<[u8; 9], _, _>::new(
            &mut flash,
            sequential_storage::map::MapConfig::new(CONFIG.start..CONFIG.end),
            sequential_storage::cache::Cache::new_uncached(),
        );
        let mut buf = [0u8; 128];
        map.store_item(
            &mut buf,
            &flash_store::config_key(flash_store::LAYOUT_KEY),
            &&bytes[..n],
        )
        .await
    })
    .expect("the future build writes");

    let mut rebooted = block_on(Stores::mount(&mut flash)).expect("remounts");
    assert_eq!(
        rebooted.state(),
        MountState::Quarantined(Quarantine::LayoutMismatch {
            found: unknown_layout()
        })
    );

    assert!(matches!(
        block_on(rebooted.config_set(&mut flash, 1, b"no")),
        Err(StoreError::NotMounted)
    ));
    // Read-only-if-possible: what decodes can be shown or exported before the user decides
    let mut seen = 0;
    block_on(rebooted.contacts_for_each(&mut flash, |_, _| seen += 1)).expect("reads");
    assert_eq!(seen, 1);
}

/// Checked on its record version, same as any record
#[test]
fn future_layout_quarantines() {
    let (mut flash, _stores) = formatted();

    // Record encoded by a future build: same indices, with a version that this build rejects
    #[derive(minicbor::Encode)]
    struct FutureLayout {
        #[n(0)]
        version: u8,
        #[n(1)]
        layout: u16,
    }
    let future = FutureLayout {
        version: RECORD_VERSION + 1,
        layout: 9,
    };
    let mut bytes = [0u8; 16];
    let mut cursor = minicbor::encode::write::Cursor::new(&mut bytes[..]);
    minicbor::encode(&future, &mut cursor).expect("encodes");
    let n = cursor.position();
    block_on(async {
        let mut map = sequential_storage::map::MapStorage::<[u8; 9], _, _>::new(
            &mut flash,
            sequential_storage::map::MapConfig::new(CONFIG.start..CONFIG.end),
            sequential_storage::cache::Cache::new_uncached(),
        );
        let mut buf = [0u8; 128];
        map.store_item(
            &mut buf,
            &flash_store::config_key(flash_store::LAYOUT_KEY),
            &&bytes[..n],
        )
        .await
    })
    .expect("writes");

    let rebooted = block_on(Stores::mount(&mut flash)).expect("remounts");
    assert_eq!(
        rebooted.state(),
        MountState::Quarantined(Quarantine::FutureBuild { record_version: 2 })
    );
}

// `sequential-storage` auto-repairs on read, erasing pages it classifies as corrupt, and does not
// distinguish its own interrupted erases from foreign data, so a quarantined partition is at risk.

/// Make sequential-storage read the page at `page_start` as an interrupted erase (start blank, end
/// marked) with the records inside intact, as marker bit rot or foreign data would leave.
fn corrupt_page_state(flash: &mut MockFlash, page_start: usize) {
    flash.cells[page_start] = 0xFF; // start not marked...
    flash.cells[page_start + 4095] = 0x00; // ...end marked: "an interrupted erase"
}

/// Warning counter checked by the panel, with writes rejected until the user formats
#[test]
fn crc_count_resets_on_format() {
    let (mut flash, _stores) = formatted();
    corrupt_page_state(&mut flash, CONFIG.start as usize);

    let mut stores = block_on(Stores::mount(&mut flash)).expect("mounts");
    assert_eq!(stores.state(), MountState::Quarantined(Quarantine::Corrupt));
    assert!(stores.stats().crc_errors > 0, "the corruption was counted");

    // Formatting is left to the user: writes are rejected and nothing is reformatted, so the chip
    // retains its format marker.
    assert!(matches!(
        block_on(stores.config_set(&mut flash, 2, b"no")),
        Err(StoreError::NotMounted)
    ));
    let marker = RESERVED.start as usize;
    assert_eq!(&flash.cells[marker..marker + 16], &FORMAT_MAGIC);

    block_on(stores.format(&mut flash)).expect("formats");

    assert_eq!(stores.state(), MountState::Mounted);
    assert_eq!(
        stores.stats().crc_errors,
        0,
        "the records those errors were counted against are gone, so the count must reset"
    );
}

/// An erase would destroy the data awaiting the user's format decision
#[test]
fn read_keeps_corrupt_page() {
    let (mut flash, mut stores) = formatted();
    block_on(stores.contact_set(&mut flash, contact_key([9; 8]), b"the data")).expect("stores");

    // A future build's layout record: the chip is ours by marker, and not ours to use
    let moved = LayoutRecord {
        version: RECORD_VERSION,
        layout: unknown_layout(),
    };
    let mut bytes = [0u8; 16];
    let n = records::to_slice(&moved, &mut bytes).expect("encodes");
    block_on(async {
        let mut map = sequential_storage::map::MapStorage::<[u8; 9], _, _>::new(
            &mut flash,
            sequential_storage::map::MapConfig::new(CONFIG.start..CONFIG.end),
            sequential_storage::cache::Cache::new_uncached(),
        );
        let mut buf = [0u8; 128];
        map.store_item(
            &mut buf,
            &flash_store::config_key(flash_store::LAYOUT_KEY),
            &&bytes[..n],
        )
        .await
    })
    .expect("the future build writes");

    let mut rebooted = block_on(Stores::mount(&mut flash)).expect("remounts");
    assert_eq!(
        rebooted.state(),
        MountState::Quarantined(Quarantine::LayoutMismatch {
            found: unknown_layout()
        }),
        "the chip is ours, and not ours to use"
    );

    // sequential-storage now reads the page holding the contacts as an interrupted erase.
    // The records in it are untouched, since they are what the user would export.
    let page = CONTACTS.start as usize;
    corrupt_page_state(&mut flash, page);
    let before = flash.cells[page..page + 4096].to_vec();

    let mut out = [0u8; 32];
    let result = block_on(rebooted.contact_get(&mut flash, contact_key([9; 8]), &mut out));

    assert_eq!(
        &flash.cells[page..page + 4096],
        &before[..],
        "the read erased the partition holding the data awaiting the user's decision"
    );
    assert!(
        matches!(result, Err(StoreError::Corrupt)),
        "the read reports corruption rather than an absent contact: {result:?}"
    );
    assert!(
        matches!(rebooted.state(), MountState::Quarantined(_)),
        "the store stays quarantined until the user formats"
    );
}

/// A layout fetch that repaired as it read would erase a page of a chip not yet classified
#[test]
fn mount_keeps_corrupt_page() {
    let (mut flash, _stores) = formatted();

    // Our marker, and a config page this build reads as an interrupted erase
    let page = CONFIG.start as usize;
    corrupt_page_state(&mut flash, page);
    let before = flash.cells[page..page + 4096].to_vec();

    let stores = block_on(Stores::mount(&mut flash)).expect("mount reports state without failing");

    assert_eq!(
        &flash.cells[page..page + 4096],
        &before[..],
        "mounting must never write to the chip"
    );
    assert_eq!(
        stores.state(),
        MountState::Quarantined(Quarantine::Corrupt),
        "unreadable pages are quarantined and left untouched"
    );
}

/// Encode `rec` and store it in the CONTACTS partition under `key`
fn store_rec<T: minicbor::Encode<()>>(stores: &mut Stores, flash: &mut MockFlash, key: [u8; 9], rec: &T) {
    let mut buf = [0u8; 512];
    let n = records::to_slice(rec, &mut buf).expect("record encodes");
    block_on(stores.contact_set(flash, key, &buf[..n])).expect("stores");
}

fn sample_contact(prefix: u8, name: &[u8], favourite: bool, lastmod: u32) -> records::ContactRecord {
    records::ContactRecord {
        version: RECORD_VERSION,
        public_key: [prefix; 32],
        name: name.to_vec(),
        adv_type: 1,
        favourite,
        last_advert_ts: 0,
        lastmod,
        position: None,
        path_hops: None,
        path: None,
        last_active: None,
        flags: None,
        sync_since: None,
    }
}

fn sample_channel(index: u8, name: &[u8]) -> records::ChannelRecord {
    records::ChannelRecord {
        version: RECORD_VERSION,
        index,
        name: name.to_vec(),
        secret: [0xAB; 32],
        key_len: 16,
        scope_kind: None,
        scope_key: None,
    }
}

/// Channels, contacts and advert blobs share the one CONTACTS partition, distinguished only by key
/// tag.
/// Written intermixed with stale duplicates, one `contacts_for_each` pass dispatches and merges them.
#[test]
fn walk_folds_interleaved() {
    let (mut flash, mut stores) = formatted();

    store_rec(&mut stores, &mut flash, channel_key(2), &sample_channel(2, b"gamma"));
    store_rec(
        &mut stores,
        &mut flash,
        contact_key([0xA1; 8]),
        &sample_contact(0xA1, b"alice-old", true, 100),
    );
    store_rec(&mut stores, &mut flash, channel_key(0), &sample_channel(0, b"alpha"));
    store_rec(
        &mut stores,
        &mut flash,
        contact_key([0xA2; 8]),
        &sample_contact(0xA2, b"bob", true, 100),
    );
    store_rec(&mut stores, &mut flash, channel_key(1), &sample_channel(1, b"beta"));
    // Newer versions of the alice contact and the slot-0 channel.
    // The scan yields each key newest-last, so the merges must update the earlier version and not add a second slot.
    store_rec(
        &mut stores,
        &mut flash,
        contact_key([0xA1; 8]),
        &sample_contact(0xA1, b"alice-new", true, 200),
    );
    store_rec(&mut stores, &mut flash, channel_key(0), &sample_channel(0, b"alpha-2"));
    // A non-favourite contact that falls outside the cap of 2, and an advert blob under alice's own
    // prefix (different tag) that the scan must leave for the fault-read path.
    store_rec(
        &mut stores,
        &mut flash,
        contact_key([0xA3; 8]),
        &sample_contact(0xA3, b"carol", false, 500),
    );
    store_rec(
        &mut stores,
        &mut flash,
        flash_store::advert_key([0xA1; 8]),
        &records::AdvertRecord {
            version: RECORD_VERSION,
            payload: vec![0x5A; 24],
        },
    );

    // One pass, dispatching on the key tag exactly as read_contacts_partition does
    let mut channels: Vec<records::ChannelRecord> = Vec::new();
    let mut contacts = records::ContactFold::new(2, 2);
    block_on(stores.contacts_for_each(&mut flash, |key, bytes| {
        if flash_store::contact_prefix(key).is_some() {
            let rec = records::from_slice::<records::ContactRecord>(bytes).expect("a contact record");
            contacts.feed(rec);
        } else if flash_store::channel_index(key).is_some() {
            let rec = records::from_slice::<records::ChannelRecord>(bytes).expect("a channel record");
            records::fold_channel(&mut channels, rec, 32);
        }
        // The advert blob's tag matches neither, so it is left for the fault-read path
    }))
    .expect("the partition scan succeeds");

    // Post-scan step, mirroring read_contacts_partition: close the fold, sort channels by slot
    let (contacts, evicted_contacts, held) = contacts.finish();
    channels.sort_unstable_by_key(|c| c.index);

    // Channels: three slots in index order, the duplicate slot-0 folded to its newer name
    assert_eq!(
        channels.iter().map(|c| c.index).collect::<Vec<_>>(),
        [0u8, 1, 2],
        "every channel slot, restored in index order"
    );
    assert_eq!(
        channels[0].name, b"alpha-2",
        "the duplicate slot-0 channel folded to its newer name"
    );

    // Contacts: cap 2 kept the favourites, the alice duplicate folded to its newer version, and
    // carol, the over-cap non-favourite, is a deferred removal rather than a live contact.
    let mut kept: Vec<u8> = contacts.iter().map(|c| c.public_key[0]).collect();
    kept.sort_unstable();
    assert_eq!(
        kept,
        [0xA1u8, 0xA2],
        "the two favourites are kept under the cap, carol is not"
    );
    assert_eq!(
        contacts.iter().find(|c| c.public_key[0] == 0xA1).unwrap().name,
        b"alice-new",
        "the duplicate contact folded to its newer version, not the stale one"
    );
    assert_eq!(
        evicted_contacts,
        [[0xA3u8; 8]],
        "carol is queued for a deferred ContactRemove"
    );
    assert_eq!(held, 3, "the partition held three contacts before the prune");
}

/// The two are separate keys under separate tags, so dropping one alone would leave an unreferenced
/// blob taking unreclaimable space.
#[test]
fn delete_removes_advert_blob() {
    let (mut flash, mut stores) = formatted();
    for prefix in [0xA1u8, 0xA2] {
        store_rec(
            &mut stores,
            &mut flash,
            contact_key([prefix; 8]),
            &sample_contact(prefix, b"peer", false, 100),
        );
        store_rec(
            &mut stores,
            &mut flash,
            flash_store::advert_key([prefix; 8]),
            &records::AdvertRecord {
                version: RECORD_VERSION,
                payload: vec![prefix; 24],
            },
        );
    }

    block_on(stores.contact_delete(&mut flash, [0xA1; 8])).expect("the contact is deleted");

    let mut left: Vec<[u8; 9]> = Vec::new();
    block_on(stores.contacts_for_each(&mut flash, |key, _| left.push(*key))).expect("scans");
    left.sort_unstable();
    left.dedup();
    assert_eq!(
        left,
        [contact_key([0xA2; 8]), flash_store::advert_key([0xA2; 8])],
        "both of the removed contact's keys are gone, and only its own"
    );
}

/// A stale count would report records that are gone and send the cap sweep to an empty partition
#[test]
fn format_resets_contact_count() {
    let (mut flash, mut stores) = formatted();
    store_rec(
        &mut stores,
        &mut flash,
        contact_key([0xA1; 8]),
        &sample_contact(0xA1, b"peer", false, 100),
    );
    stores.seed_contacts_stored(1);
    assert_eq!(stores.contacts_stored(), 1);

    block_on(stores.format(&mut flash)).expect("formats");
    assert_eq!(stores.contacts_stored(), 0, "an erased partition holds no contacts");
}

/// The last known position is stored in the config partition
#[test]
fn format_clears_last_fix() {
    let (mut flash, mut stores) = formatted();
    let record = records::LastFixRecord::new(59_437_123, 24_745_678, 30, 1_700_000_000);
    let mut buf = [0u8; ITEM_BUF];
    let n = records::to_slice(&record, &mut buf).expect("the record encodes");
    block_on(stores.single_set(&mut flash, SingleKey::LastFix, &buf[..n])).expect("stores");

    let len = block_on(stores.single_get(&mut flash, SingleKey::LastFix, &mut buf))
        .expect("the read succeeds")
        .expect("the record is there");
    assert_eq!(
        records::from_slice::<records::LastFixRecord>(&buf[..len]).expect("reads back"),
        record
    );

    block_on(stores.format(&mut flash)).expect("formats");
    assert!(
        block_on(stores.single_get(&mut flash, SingleKey::LastFix, &mut buf))
            .expect("the read succeeds")
            .is_none(),
        "formatting clears the last known position"
    );
}

/// Enumerating stored contacts yields pages, skips resident contacts, and filters by `since`.
/// The final page sets `done`.
fn paging_skips_residents() {
    let (mut flash, mut stores) = formatted();
    // lastmod 10, 20, 30, 40, with 0xA2 resident and only 0xA3/0xA4 past a `since` of 25
    for prefix in [0xA1u8, 0xA2, 0xA3, 0xA4] {
        store_rec(
            &mut stores,
            &mut flash,
            contact_key([prefix; 8]),
            &sample_contact(prefix, b"peer", false, u32::from(prefix - 0xA0) * 10),
        );
    }
    // A channel record shares the partition and must never be read as a contact
    store_rec(&mut stores, &mut flash, channel_key(0), &sample_channel(0, b"alpha"));
    flash_store::note_residents([[0xA2u8; 8]].into_iter());

    let pages = |flash: &mut MockFlash, stores: &mut Stores, since, page_len| {
        let mut pages: Vec<(Vec<u8>, bool)> = Vec::new();
        block_on(
            stores.contacts_paged(flash, since, false, page_len, async |records, done| {
                pages.push((
                    records
                        .iter()
                        .map(|r: &records::ContactRecord| r.public_key[0])
                        .collect(),
                    done,
                ));
                true
            }),
        )
        .expect("the scan succeeds");
        pages
    };

    let mut walked = pages(&mut flash, &mut stores, None, 2);
    assert_eq!(
        walked.last().map(|(_, done)| *done),
        Some(true),
        "the scan always closes with a done page"
    );
    assert!(
        walked.iter().rev().skip(1).all(|(_, done)| !*done),
        "and only the last page sets done"
    );
    assert!(
        walked.iter().rev().skip(1).all(|(p, _)| p.len() == 2),
        "every page but the last is full"
    );
    let mut seen: Vec<u8> = walked.drain(..).flat_map(|(p, _)| p).collect();
    seen.sort_unstable();
    assert_eq!(
        seen,
        [0xA1, 0xA3, 0xA4],
        "the resident contact and the channel record are both left out"
    );

    // The incremental cursor: only what changed after it, and an empty result closes the scan
    let walked = pages(&mut flash, &mut stores, Some(25), 8);
    let mut seen: Vec<u8> = walked.iter().flat_map(|(p, _)| p.clone()).collect();
    seen.sort_unstable();
    assert_eq!(seen, [0xA3, 0xA4], "only records past the cursor");
    let walked = pages(&mut flash, &mut stores, Some(1_000), 8);
    assert_eq!(
        walked,
        [(Vec::new(), true)],
        "a cursor past everything closes the enumeration"
    );
}

/// A contact keyed on `n`, padded so a few hundred of them fill the partition
fn bulk_contact(n: u16, lastmod: u32) -> ([u8; 8], records::ContactRecord) {
    let mut prefix = [0u8; 8];
    prefix[..2].copy_from_slice(&n.to_le_bytes());
    let mut public_key = [0u8; 32];
    public_key[..8].copy_from_slice(&prefix);
    (
        prefix,
        records::ContactRecord {
            version: RECORD_VERSION,
            public_key,
            name: vec![b'p'; 400],
            adv_type: 1,
            favourite: false,
            last_advert_ts: 0,
            lastmod,
            position: None,
            path_hops: None,
            path: None,
            last_active: None,
            flags: None,
            sync_since: None,
        },
    )
}

/// The prefixes of every contact record on the partition
fn stored_prefixes(stores: &mut Stores, flash: &mut MockFlash) -> Vec<[u8; 8]> {
    let mut prefixes = Vec::new();
    block_on(stores.contacts_for_each(flash, |key, _| {
        if let Some(prefix) = flash_store::contact_prefix(key) {
            prefixes.push(prefix);
        }
    }))
    .expect("the partition scan succeeds");
    prefixes.sort_unstable();
    prefixes.dedup();
    prefixes
}

/// The process-wide resident set selects which records the cap sweep may free and which a companion
/// enumeration skips. Both run in one test because the set is a single static.
#[test]
fn resident_sweep_and_paging() {
    cap_sweep_frees_weakest();
    paging_skips_residents();
}

/// The cap sweep once the contacts partition reaches its cap
fn cap_sweep_frees_weakest() {
    // Ranked purely by lastmod: none of these is a favourite and none has a route
    let (mut flash, mut stores) = formatted();
    for prefix in [0x10u8, 0x20, 0x30, 0x40, 0x50] {
        store_rec(
            &mut stores,
            &mut flash,
            contact_key([prefix; 8]),
            &sample_contact(prefix, b"peer", false, u32::from(prefix)),
        );
        store_rec(
            &mut stores,
            &mut flash,
            flash_store::advert_key([prefix; 8]),
            &records::AdvertRecord {
                version: RECORD_VERSION,
                payload: vec![prefix; 16],
            },
        );
    }
    stores.seed_contacts_stored(5);

    // The two weakest are resident, so the sweep skips past them
    flash_store::note_residents([[0x10u8; 8], [0x20u8; 8]].into_iter());
    assert_eq!(
        block_on(stores.sweep_contacts(&mut flash, 2)).expect("the sweep runs"),
        2
    );
    assert_eq!(stores.contacts_stored(), 3, "the stored count follows the removals");
    assert_eq!(
        stored_prefixes(&mut stores, &mut flash),
        [[0x10u8; 8], [0x20; 8], [0x50; 8]],
        "the weakest cold records were removed while resident and higher-ranked records remained"
    );
    let mut buf = [0u8; ITEM_BUF];
    assert!(
        block_on(stores.contact_get(&mut flash, flash_store::advert_key([0x30; 8]), &mut buf))
            .expect("the read succeeds")
            .is_none(),
        "a freed contact's advert blob goes with it"
    );
    assert!(
        block_on(stores.contact_get(&mut flash, flash_store::advert_key([0x10; 8]), &mut buf))
            .expect("the read succeeds")
            .is_some(),
        "a spared contact keeps its blob"
    );

    // A full partition backs up the count: fill it until the map rejects a write, and one sweep
    // then makes room for that same record.
    let (mut flash, mut stores) = formatted();
    flash_store::note_residents(core::iter::empty());
    let mut written = 0u16;
    let full_prefix = loop {
        let (prefix, record) = bulk_contact(written, 1_000 + u32::from(written));
        let n = records::to_slice(&record, &mut buf).expect("the record encodes");
        match block_on(stores.contact_set(&mut flash, contact_key(prefix), &buf[..n])) {
            Ok(()) => written += 1,
            Err(StoreError::Full) => break prefix,
            Err(err) => panic!("the fill failed on something other than a full map: {err:?}"),
        }
        assert!(written < 2_000, "the partition never filled");
    };

    let freed = block_on(stores.sweep_contacts(&mut flash, flash_store::CONTACT_EVICT_BATCH)).expect("the sweep runs");
    assert_eq!(
        freed as usize,
        flash_store::CONTACT_EVICT_BATCH,
        "a full partition frees a whole batch"
    );
    let (_, record) = bulk_contact(written, 1_000 + u32::from(written));
    let n = records::to_slice(&record, &mut buf).expect("the record encodes");
    block_on(stores.contact_set(&mut flash, contact_key(full_prefix), &buf[..n]))
        .expect("the record the full map rejected now fits");
}

/// Both halves share one test because the write queue is a single global
#[test]
fn power_off_drain_timeout() {
    use embassy_time::{Duration, Instant};

    // Empty already: returns without waiting out the timeout
    while flash_store::try_next_write().is_some() {}
    let started = Instant::now();
    block_on(flash_store::drain_writes(Duration::from_secs(30)));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "an empty queue is not waited on"
    );

    // A record no consumer takes: the drain waits up to the timeout and then returns
    flash_store::persist(flash_store::StorageWrite::Config(records::ConfigRecord::new(
        records::ConfigValue::PowerPolicy(0),
    )));
    let started = Instant::now();
    block_on(flash_store::drain_writes(Duration::from_millis(50)));
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(50),
        "it waited for the store: {waited:?}"
    );
    assert!(waited < Duration::from_secs(2), "but not past its timeout: {waited:?}");
    assert!(
        flash_store::try_next_write().is_some(),
        "the record left at the timeout stays queued"
    );
}
