//! Cross-task request/reply channels and the write queue the storage task services

use alloc::vec::Vec;
use core::cell::{Cell, RefCell};

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::signal::Signal;
use portable_atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use super::{ExtBytes, ExtSlot, ExtWrite, KeyWrite, MountState, QueuePart, SingleKey};
use crate::records;

// Signals are republished for reliable polling

/// Mount state, None until established
static MOUNT_STATE: Signal<CriticalSectionRawMutex, MountState> = Signal::new();

/// Erase reason
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Erase {
    /// User-confirmed format
    Format,
    /// Wipes all stored user data
    Wipe,
    /// User-confirmed format, then the store refilled by the build's storage hooks
    FormatAndRestore,
}

/// Result of an erase, returned by [`erase_stores`]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EraseStatus {
    /// The erase completed. After a format or a restore the board resets shortly
    Done,
    /// The store was erased but the restore is not whole, and the board resets shortly
    Incomplete,
    /// The erase failed and the board does not reset
    Failed,
}

/// Pending user-confirmed erase
static ERASE_REQUEST: Signal<CriticalSectionRawMutex, Erase> = Signal::new();

/// Finished erase and its result, for the [`erase_stores`] caller
static ERASE_DONE: Signal<CriticalSectionRawMutex, (Erase, EraseStatus)> = Signal::new();

/// Last failed erase, for the UI's notice
static ERASE_FAILED: Signal<CriticalSectionRawMutex, Erase> = Signal::new();

/// Admits one [`erase_stores`] caller at a time
static ERASE_CALLER: embassy_sync::mutex::Mutex<CriticalSectionRawMutex, ()> = embassy_sync::mutex::Mutex::new(());

/// Whether a store is mounted, kept set rather than take-once so a producer can check it first
static STORE_MOUNTED: AtomicBool = AtomicBool::new(false);

/// Mount state last published, so a state the store re-concludes every pass is only signalled once
static MOUNT_PUBLISHED: Mutex<CriticalSectionRawMutex, Cell<Option<MountState>>> = Mutex::new(Cell::new(None));

/// Publish what mounting concluded, for the UI's next tick. Only a change is published
pub fn set_mount_state(state: MountState) {
    STORE_MOUNTED.store(state == MountState::Mounted, Ordering::Relaxed);
    let moved = MOUNT_PUBLISHED.lock(|cell| cell.replace(Some(state)) != Some(state));
    if moved {
        MOUNT_STATE.signal(state);
    }
}

/// Take the mount state published since the last call, if any
pub fn mount_state_reading() -> Option<MountState> {
    MOUNT_STATE.try_take()
}

/// The last mount state published, left in place, for the console's `storage` command.
/// A chip quarantined before any store mounted still reports its condition.
#[must_use]
pub fn mount_state_current() -> Option<MountState> {
    MOUNT_PUBLISHED.lock(|cell| cell.get())
}

/// Whether there is a mounted store behind the write queue
#[must_use]
pub fn store_mounted() -> bool {
    STORE_MOUNTED.load(Ordering::Relaxed)
}

/// Discard the queued writes and signal the storage task to run `erase`
fn request_erase(erase: Erase) {
    clear_pending_writes();
    ERASE_REQUEST.signal(erase);
}

/// Request a format without waiting for the result. Raised only by a confirmed prompt
pub fn request_format() {
    request_erase(Erase::Format);
}

/// Run `erase` on the storage task and return its result.
/// An identity wipe proceeds only on [`EraseStatus::Done`].
pub async fn erase_stores(erase: Erase) -> EraseStatus {
    let _caller = ERASE_CALLER.lock().await;
    ERASE_DONE.reset();
    request_erase(erase);
    loop {
        // A format from `request_format` can finish while this erase is still queued
        let (finished, status) = ERASE_DONE.wait().await;
        if finished == erase {
            return status;
        }
    }
}

/// Report a finished erase to the [`erase_stores`] caller, and a failed erase to [`erase_failure_reading`]
pub fn erase_finished(erase: Erase, status: EraseStatus) {
    if status == EraseStatus::Failed {
        ERASE_FAILED.signal(erase);
    }
    ERASE_DONE.signal((erase, status));
}

/// Take the erase that failed since the last call, if any
pub fn erase_failure_reading() -> Option<Erase> {
    ERASE_FAILED.try_take()
}

/// Wait for a user-confirmed erase (folded into [`wait_request`])
fn wait_erase_request() -> impl Future<Output = Erase> {
    ERASE_REQUEST.wait()
}

// Advert-blob fault reads: one contact's stored raw advert, by public-key prefix

/// Request for contact's stored advert blob
pub struct AdvertReadRequest {
    pub prefix: [u8; 8],
}

/// Raised by the engine task, awaited by the storage task
static ADVERT_READ_REQUEST: Signal<CriticalSectionRawMutex, AdvertReadRequest> = Signal::new();

/// Requests contact's stored advert blob
pub fn request_advert_read(prefix: [u8; 8]) {
    ADVERT_READ_REQUEST.signal(AdvertReadRequest { prefix });
}

/// Wait for an advert-read request (folded into [`wait_request`])
fn wait_advert_read_request() -> impl Future<Output = AdvertReadRequest> {
    ADVERT_READ_REQUEST.wait()
}

/// Retrieved raw advert, or None
pub struct AdvertReadReply {
    /// The requested prefix, so a reply left from a fault that timed out earlier is discarded rather than applied to
    /// the fault now waiting.
    pub prefix: [u8; 8],
    pub blob: Option<Vec<u8>>,
}

/// Published by the storage task, polled by the engine task
static ADVERT_READ_REPLY: Signal<CriticalSectionRawMutex, AdvertReadReply> = Signal::new();

/// Send the advert read reply to the engine task
pub fn publish_advert_read(reply: AdvertReadReply) {
    ADVERT_READ_REPLY.signal(reply);
}

/// Await requested advert
pub fn wait_advert_read_reply() -> impl Future<Output = AdvertReadReply> {
    ADVERT_READ_REPLY.wait()
}

// The AGNSS snapshot partition: one run replaces it at a time, opening with a wipe

/// Raised by the storage task once it has run a queued snapshot wipe, however the erase went
static AGNSS_WIPE_DONE: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// One producer replaces the stored snapshot at a time.
/// Each run writes wipe, frames, then anchor through the shared queue,
/// and two interleaved runs would leave a mixture no anchor describes.
static AGNSS_RUN: embassy_sync::mutex::Mutex<CriticalSectionRawMutex, ()> = embassy_sync::mutex::Mutex::new(());

/// A claim on the snapshot partition, held from a run's wipe to its anchor, and by a replay for as long as its scan
/// streams, so no scan reads half a run.
pub type AgnssRunHold = embassy_sync::mutex::MutexGuard<'static, CriticalSectionRawMutex, ()>;

/// Claim the snapshot partition, waiting out whichever run holds it
pub fn claim_agnss_run() -> impl Future<Output = AgnssRunHold> {
    AGNSS_RUN.lock()
}

/// The storage task reports a snapshot wipe it has run
pub(crate) fn note_agnss_wiped() {
    AGNSS_WIPE_DONE.signal(());
}

/// A whole-partition erase runs for seconds, so the wait on it is bounded rather than open-ended
const WIPE_WAIT: embassy_time::Duration = embassy_time::Duration::from_secs(10);

/// Queue the snapshot wipe and wait until the storage task has run it, so the following burst is written to a clean
/// partition.
/// Called with the run claim held, keeping one wipe in flight.
/// Past `WIPE_WAIT` the wait ends with the wipe still queued ahead of the frames, so a timeout releases the run.
/// Returns `true` if the erase completed.
pub async fn wipe_agnss_waiting() -> bool {
    AGNSS_WIPE_DONE.reset();
    persist_waiting(StorageWrite::wipe(QueuePart::Agnss)).await;
    embassy_time::with_timeout(WIPE_WAIT, AGNSS_WIPE_DONE.wait())
        .await
        .is_ok()
}

// Cold-contact fault reads: a stored contact the resident table does not hold

/// Key of a contact read
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ContactReadRequest {
    /// The 1-byte public-key hash from a DM header.
    /// Multiple stored contacts can match, so the read scans the partition and returns all matching records.
    Hash(u8),
    /// A public key already held in full, read directly from the map by its 8-byte prefix.
    /// One record or none, and no partition scan.
    Prefix([u8; 8]),
    /// The 6-byte public-key prefix of a companion command.
    /// The read scans the partition for the first stored contact whose key starts with these bytes.
    ShortPrefix([u8; 6]),
}

/// Raised by the engine task, awaited by the storage task
static CONTACT_READ_REQUEST: Signal<CriticalSectionRawMutex, ContactReadRequest> = Signal::new();

/// Requests the stored contacts matching `req`
pub fn request_contact_read(req: ContactReadRequest) {
    CONTACT_READ_REQUEST.signal(req);
}

/// Wait for a contact-read request (folded into [`wait_request`])
fn wait_contact_read_request() -> impl Future<Output = ContactReadRequest> {
    CONTACT_READ_REQUEST.wait()
}

/// Retrieved contacts, empty if none match
pub struct ContactReadReply {
    /// The request this reply corresponds to, so a late reply from an earlier timed-out fault is discarded rather than
    /// applied to the current fault.
    pub req: ContactReadRequest,
    pub records: Vec<crate::records::ContactRecord>,
}

/// Published by the storage task, polled by the engine task
static CONTACT_READ_REPLY: Signal<CriticalSectionRawMutex, ContactReadReply> = Signal::new();

/// Send the matching contact records to the engine task
pub fn publish_contact_read(reply: ContactReadReply) {
    CONTACT_READ_REPLY.signal(reply);
}

/// Await the contact record(s) for the last request (the engine task blocks here after the request)
pub fn wait_contact_read_reply() -> impl Future<Output = ContactReadReply> {
    CONTACT_READ_REPLY.wait()
}

/// Key prefixes of contacts in the engine table, updated by the write path on each queued contact change.
/// The contact-cap sweep skips every prefix listed in `RESIDENT`.
static RESIDENT: Mutex<CriticalSectionRawMutex, RefCell<ResidentSet>> = Mutex::new(RefCell::new(ResidentSet::new()));

/// Sorted, so a membership test is a binary search per candidate record.
/// Sized by the budget's resident cap and allocated for the node's lifetime: eight bytes per hot contact, in `.bss`.
type ResidentSet = heapless::Vec<[u8; 8], { mesh_core::budget::HOT_CONTACTS }>;

/// Republishes which contacts are resident.
/// Truncates rather than grows: the table cannot exceed its own cap,
/// and a set missing one prefix only exempts a record the sweep could have freed.
pub fn note_residents(prefixes: impl Iterator<Item = [u8; 8]>) {
    RESIDENT.lock(|resident| {
        let mut resident = resident.borrow_mut();
        resident.clear();
        for prefix in prefixes {
            if resident.push(prefix).is_err() {
                break;
            }
        }
        mesh_core::sort::by_key_asc(resident.as_mut_slice(), |prefix| *prefix);
    });
}

/// Whether the engine table holds this contact
#[must_use]
pub fn is_resident(prefix: &[u8; 8]) -> bool {
    RESIDENT.lock(|resident| resident.borrow().binary_search(prefix).is_ok())
}

// Companion enumeration: the stored contacts, paged so a whole partition is never loaded into RAM

/// Contacts on flash, mirrored from the storage task's count so a producer can read it directly
static CONTACTS_STORED: AtomicU32 = AtomicU32::new(0);

/// Publish how many contacts the partition holds
pub(crate) fn set_contacts_stored(n: u32) {
    CONTACTS_STORED.store(n, Ordering::Relaxed);
}

/// Contacts the partition holds, zero without a store
#[must_use]
pub fn contacts_stored() -> u32 {
    CONTACTS_STORED.load(Ordering::Relaxed)
}

/// Cap sweeps that freed records, so a holder of per-contact state learns that cold records went
static CONTACTS_SWEPT: AtomicU32 = AtomicU32::new(0);

/// Count a sweep that freed at least one record
pub(crate) fn note_contacts_swept() {
    CONTACTS_SWEPT.fetch_add(1, Ordering::Relaxed);
}

/// Cap sweeps the storage task has run since boot
#[must_use]
pub fn contacts_swept() -> u32 {
    CONTACTS_SWEPT.load(Ordering::Relaxed)
}

/// Deleted contacts awaiting the engine task, past which further ones are logged but not reported.
/// A sweep adds [`CONTACT_EVICT_BATCH`](super::CONTACT_EVICT_BATCH) keys at most, and only a boot prune adds more.
const CONTACTS_DELETED_CAP: usize = 64;

/// Public keys of contacts deleted by the storage task to free space, until the engine task takes them
static CONTACTS_DELETED: Mutex<CriticalSectionRawMutex, RefCell<Vec<[u8; 32]>>> = Mutex::new(RefCell::new(Vec::new()));

/// Raised when a key is added to `CONTACTS_DELETED`
static CONTACTS_DELETED_QUEUED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Report a contact deleted to free space
pub(crate) fn note_contact_deleted(public_key: [u8; 32]) {
    let queued = CONTACTS_DELETED.lock(|deleted| {
        let mut deleted = deleted.borrow_mut();
        let room = deleted.len() < CONTACTS_DELETED_CAP;
        if room {
            deleted.push(public_key);
        }
        room
    });
    if queued {
        CONTACTS_DELETED_QUEUED.signal(());
    } else {
        defmt::warn!("storage: too many contacts deleted at once, connected apps are not told about this one");
    }
}

/// Wait for contacts deleted to free space and take their public keys
pub async fn wait_contacts_deleted() -> Vec<[u8; 32]> {
    CONTACTS_DELETED_QUEUED.wait().await;
    CONTACTS_DELETED.lock(|deleted| core::mem::take(&mut *deleted.borrow_mut()))
}

/// Sequence stamp of the newest enumeration, distinguishing pages from abandoned enumerations
static CONTACT_ENUM_SEQ: AtomicU32 = AtomicU32::new(0);

/// The listing token of the scan in flight, so a session's close ends its own scan and no other's.
/// Zero with no scan or one raised without a token.
static CONTACT_ENUM_TOKEN: AtomicU64 = AtomicU64::new(0);

/// The token of a listing closed before its scan began, zero with none.
/// The driver answers that listing closed instead of scanning for it, and one slot suffices since a token is never
/// reused.
static CONTACT_ENUM_CLOSED: AtomicU64 = AtomicU64::new(0);

/// Request to enumerate stored contacts not present in the resident table
pub struct ContactEnumRequest {
    pub since: Option<u32>,
    pub seq: u32,
}

/// Raised by the engine task, awaited by the storage task
static CONTACT_ENUM_REQUEST: Signal<CriticalSectionRawMutex, ContactEnumRequest> = Signal::new();

/// One page of stored contacts.
/// The final page sets `done` and is always sent, even if empty, so the consumer finishes rather than waiting
/// indefinitely.
pub struct ContactEnumPage {
    pub seq: u32,
    pub records: Vec<crate::records::ContactRecord>,
    pub done: bool,
}

/// Depth one: the scan waits until the engine takes the page, and that backpressure keeps a whole partition of records
/// out of the heap.
static CONTACT_ENUM_PAGES: Channel<CriticalSectionRawMutex, ContactEnumPage, 1> = Channel::new();

/// Start an enumeration of stored contacts for `token` and return its sequence number.
/// Pages from an abandoned enumeration have an older sequence number and are dropped rather than spliced into the next.
/// [`close_contact_enum`] matches against `token`.
pub fn request_contact_enum(since: Option<u32>, token: Option<u64>) -> u32 {
    let seq = CONTACT_ENUM_SEQ.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    CONTACT_ENUM_TOKEN.store(token.unwrap_or(0), Ordering::Relaxed);
    // A page an earlier scan left behind would otherwise be the first thing this enumeration reads
    while CONTACT_ENUM_PAGES.try_receive().is_ok() {}
    CONTACT_ENUM_REQUEST.signal(ContactEnumRequest { since, seq });
    seq
}

/// Abandon the enumeration in flight.
/// The stamp moves on so the scan stops at its next page, and the channel is emptied so a waiting sender wakes.
/// Every other storage request queues behind that scan, so an abandoned wait has to end it too.
pub fn abandon_contact_enum() {
    CONTACT_ENUM_SEQ.fetch_add(1, Ordering::Relaxed);
    while CONTACT_ENUM_PAGES.try_receive().is_ok() {}
}

/// End the enumeration behind the listing `token` names, for an app that restarted or left.
/// When that listing's scan is the one in flight, it stops as on [`abandon_contact_enum`] and the engine's wait is
/// answered with a closing page under the old stamp, so it finishes now instead of at its page timeout.
/// Otherwise the scan in flight belongs to another session and goes on, and the token is recorded for [`take_closed`],
/// so the listing's own scan is answered closed instead of run when its turn comes.
pub fn close_contact_enum(token: u64) {
    if CONTACT_ENUM_TOKEN
        .compare_exchange(token, 0, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        CONTACT_ENUM_CLOSED.store(token, Ordering::Relaxed);
        return;
    }
    let seq = CONTACT_ENUM_SEQ.fetch_add(1, Ordering::Relaxed);
    while CONTACT_ENUM_PAGES.try_receive().is_ok() {}
    let _ = CONTACT_ENUM_PAGES.try_send(ContactEnumPage {
        seq,
        records: Vec::new(),
        done: true,
    });
}

/// Whether the listing `token` names closed before its scan began, clearing the record.
/// The driver checks on dequeuing a pending scan, and completes a closed listing without scanning.
#[must_use]
pub fn take_closed(token: Option<u64>) -> bool {
    let Some(token) = token else {
        return false;
    };
    CONTACT_ENUM_CLOSED
        .compare_exchange(token, 0, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
}

/// Wait for an enumeration request (folded into [`wait_request`])
fn wait_contact_enum_request() -> impl Future<Output = ContactEnumRequest> {
    CONTACT_ENUM_REQUEST.wait()
}

/// The stamp of the newest enumeration request.
/// A scan serving an older stamp is superseded, so it stops publishing rather than waiting on a page that the
/// engine has already passed.
#[must_use]
pub fn contact_enum_seq() -> u32 {
    CONTACT_ENUM_SEQ.load(Ordering::Relaxed)
}

/// Send one page to the engine task, waiting if the previous page has not been consumed
pub fn publish_contact_enum_page(page: ContactEnumPage) -> impl Future<Output = ()> {
    CONTACT_ENUM_PAGES.send(page)
}

/// Await the next page of an enumeration
pub fn wait_contact_enum_page() -> impl Future<Output = ContactEnumPage> {
    CONTACT_ENUM_PAGES.receive()
}

// Card export: the contact book streamed to the SD task a page at a time with backpressure

/// One page of a streamed export, or the empty last page
pub struct ExportPage<R> {
    pub records: Vec<R>,
    pub done: bool,
}

/// Request from the SD task for the full contact book, including resident contacts
static EXPORT_CONTACTS_REQUEST: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Depth one, so the scan waits until the writer takes a page and a whole book is never on the heap
static EXPORT_CONTACTS_PAGES: Channel<CriticalSectionRawMutex, ExportPage<records::ContactRecord>, 1> = Channel::new();

/// Open a contact-book snapshot for the card writer
pub fn request_export_contacts() {
    EXPORT_CONTACTS_REQUEST.signal(());
}

/// Wait for a contacts export (folded into [`wait_request`])
fn wait_export_contacts_request() -> impl Future<Output = ()> {
    EXPORT_CONTACTS_REQUEST.wait()
}

/// Send one page to the export writer, waiting if the previous page has not been consumed
pub fn publish_export_contacts_page(page: ExportPage<records::ContactRecord>) -> impl Future<Output = ()> {
    EXPORT_CONTACTS_PAGES.send(page)
}

/// Await the next page of a contacts export
pub fn wait_export_contacts_page() -> impl Future<Output = ExportPage<records::ContactRecord>> {
    EXPORT_CONTACTS_PAGES.receive()
}

// The write queue: what consumers queue for the storage task

/// A record for the storage task to append, queued rather than written directly to batch flash wakeups.
/// A variant is boxed where its payload would otherwise set the size of every queue slot.
#[derive(Debug)]
pub enum StorageWrite {
    /// A runtime setting changed
    Config(crate::records::ConfigRecord),
    /// Group channel configuration
    Channel(crate::records::ChannelRecord),
    /// A group channel slot was cleared. Drops the persisted record so the slot does not come back
    ChannelRemove(u8),
    /// A channel's own flood scope changed: patch the slot's stored record in place, leaving its provisioned name
    ChannelScope(crate::records::ChannelRecord),
    /// The default channels are on flash as records
    ChannelsSeeded(crate::records::ChannelsSeededRecord),
    /// Last known position, rate-limited at the writer so a 1 Hz receiver produces only a few writes per day
    LastFix(crate::records::LastFixRecord),
    /// Cumulative traffic totals, persisted periodically and at power-off
    Stats(crate::records::StatsRecord),
    /// Who may use this node's room, rewritten whenever an entry moves
    Acl(alloc::boxed::Box<crate::records::AclRecord>),
    /// The frequency offset the node adopted
    FreqCal(crate::records::FreqCalRecord),
    /// The battery-ADC calibration factor changed
    AdcCal(crate::records::AdcCalRecord),
    /// The public-channel discovery setting changed
    Discovery(crate::records::DiscoveryRecord),
    /// The newest dedup keys, taken at power-off
    Dedup(alloc::boxed::Box<crate::records::DedupRecord>),
    /// The login server's credentials changed
    #[cfg(feature = "login")]
    Login(alloc::boxed::Box<crate::records::LoginRecord>),
    /// The network credentials changed
    #[cfg(feature = "net")]
    Wifi(alloc::boxed::Box<crate::records::WifiRecord>),
    /// Material contact change
    Contact(crate::records::ContactRecord),
    /// Contact eviction
    ContactRemove([u8; 8]),
    /// Contacts ranked below the stored-contact limit at boot, deleted in one write
    ContactPrune(Vec<[u8; 8]>),
    /// Advert blob change
    AdvertBlob {
        prefix: [u8; 8],
        record: crate::records::AdvertRecord,
    },
    /// A contacts-map write tracked by [`persist_key`] until written to flash
    Key(KeyWrite),
    /// An encoded record whose schema is defined outside this crate
    Ext(ExtWrite),
}

/// Keep `ExtWrite` no larger than `ContactRecord` so it does not increase the queue slot size
const _: () = assert!(core::mem::size_of::<ExtWrite>() <= core::mem::size_of::<crate::records::ContactRecord>());

impl StorageWrite {
    /// A single-value extension record, encoded and filed under its reserved key
    #[must_use]
    pub fn single<T: minicbor::Encode<()>>(key: SingleKey, record: &T) -> StorageWrite {
        let mut buf = [0u8; super::ITEM_BUF + 1];
        let len = records::to_slice(record, &mut buf).ok();
        StorageWrite::single_encoded(key, &buf, len)
    }

    /// The single-value write of the first `len` bytes of `buf`, or all of `buf` when the encode failed
    #[inline(never)]
    fn single_encoded(key: SingleKey, buf: &[u8], len: Option<usize>) -> StorageWrite {
        let len = len.unwrap_or(buf.len());
        StorageWrite::Ext(ExtWrite::Put(
            ExtSlot::Single(key),
            ExtBytes::from_slice(buf.get(..len).unwrap_or(buf)),
        ))
    }

    /// An extension record, encoded and appended to a queue partition
    #[must_use]
    pub fn queued<T: minicbor::Encode<()>>(part: QueuePart, record: &T) -> StorageWrite {
        StorageWrite::Ext(ExtWrite::Put(ExtSlot::Queue(part), ExtBytes::encode(record)))
    }

    /// Erase a queue partition whole
    #[must_use]
    pub fn wipe(part: QueuePart) -> StorageWrite {
        StorageWrite::Ext(ExtWrite::Clear(ExtSlot::Queue(part)))
    }
}

/// Storage-write channel depth, the same on every profile
const WRITE_DEPTH: usize = 32;
/// Non-blocking write queue
static WRITES: Channel<CriticalSectionRawMutex, StorageWrite, WRITE_DEPTH> = Channel::new();

/// Writes that did not reach the flash: the queue was full, or the storage task took a batch it could not be written (a
/// store that rejected it, or an abort that drains and counts the whole batch).
/// Surfaced rather than swallowed, since a lost config write is a setting gone at the next reboot.
static WRITES_DROPPED: AtomicU32 = AtomicU32::new(0);

/// Queues a record, dropping on full
pub fn persist(write: StorageWrite) {
    let _ = try_persist(write);
}

/// Queue a record without blocking and return whether it was accepted
pub fn try_persist(write: StorageWrite) -> bool {
    if WRITES.try_send(write).is_err() {
        WRITES_DROPPED.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    true
}

/// Queues a record, waiting for capacity.
/// For a producer writing many records at once, whose trailing records [`persist`] would drop.
pub fn persist_waiting(write: StorageWrite) -> impl Future<Output = ()> {
    WRITES.send(write)
}

/// Retry delay after a failed key write to flash
const KEY_RETRY_MS: u64 = 5_000;

/// Pending key writes awaiting storage confirmation, keeping the latest write per flash key
static KEY_LEDGER: Mutex<CriticalSectionRawMutex, RefCell<super::ledger::Ledger<[u8; 9], KeyWrite>>> =
    Mutex::new(RefCell::new(super::ledger::Ledger::new()));

/// Signaled when a BLE key write is queued or becomes due for retry
static KEY_WRITES_QUEUED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

fn uptime_ms() -> u64 {
    embassy_time::Instant::now().as_millis()
}

/// Queue a key write and retain it until the storage task confirms it was written, retrying on failure and superseding
/// any earlier pending write for the same key.
pub fn persist_key(write: KeyWrite) {
    let now = uptime_ms();
    KEY_LEDGER.lock(|l| l.borrow_mut().queue(write.key, write, now));
    KEY_WRITES_QUEUED.signal(());
}

/// Take the next due BLE key write, keeping it tracked until [`settle_write`] completes it
fn take_key_write() -> Option<StorageWrite> {
    let now = uptime_ms();
    KEY_LEDGER.lock(|l| l.borrow_mut().take_due(now)).map(StorageWrite::Key)
}

/// Wait for the next due BLE key write and take it
async fn next_key_write() -> StorageWrite {
    use embassy_futures::select::select;
    loop {
        if let Some(write) = take_key_write() {
            return write;
        }
        match KEY_LEDGER.lock(|l| l.borrow().next_due()) {
            Some(at) => {
                let at = embassy_time::Instant::from_millis(at);
                select(embassy_time::Timer::at(at), KEY_WRITES_QUEUED.wait()).await;
            }
            None => KEY_WRITES_QUEUED.wait().await,
        }
    }
}

pub(crate) use super::ledger::Outcome as WriteOutcome;

/// Record the storage outcome for a write, scheduling a retry after [`KEY_RETRY_MS`] if a BLE key write failed
pub(crate) fn settle_write(write: StorageWrite, outcome: WriteOutcome) {
    let StorageWrite::Key(write) = write else {
        return;
    };
    let retry_at = uptime_ms() + KEY_RETRY_MS;
    KEY_LEDGER.lock(|l| {
        l.borrow_mut().settle(write.key, write, outcome, retry_at);
    });
    if outcome == WriteOutcome::Retry {
        KEY_WRITES_QUEUED.signal(());
    }
}

/// One slot per [`records::ConfigKey`] byte, through the highest
const CONFIG_FP_SLOTS: usize = if cfg!(feature = "battery-floor") {
    51
} else if cfg!(feature = "battery-assume") {
    50
} else {
    49
};

/// Every key files inside the table, so a new one cannot fall past its end
const _: () = {
    let mut i = 0;
    while i < records::ConfigKey::ALL.len() {
        assert!((records::ConfigKey::ALL[i].byte() as usize) < CONFIG_FP_SLOTS);
        i += 1;
    }
};

/// Value last queued under each config key, so re-choosing the value it already holds writes nothing.
/// Zero means nothing queued for that key since boot or a format.
static CONFIG_FPS: [AtomicU32; CONFIG_FP_SLOTS] = [const { AtomicU32::new(0) }; CONFIG_FP_SLOTS];

/// FNV-1a over the encoded bytes of a record, as written to flash.
/// Never zero, which marks an empty slot in [`CONFIG_FPS`].
/// A record past the item buffer, which the store rejects, hashes the whole buffer as far as it was filled.
fn config_fingerprint(record: &records::ConfigRecord) -> u32 {
    let mut buf = [0u8; super::ITEM_BUF];
    let n = records::config_to_slice(record, &mut buf).unwrap_or(buf.len());
    let mut hash: u32 = 0x811c_9dc5;
    for &byte in buf.get(..n).unwrap_or_default() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash.max(1)
}

/// Time a settings record waits for the next edit before it is written, so a value changed in successive steps
/// takes one write rather than one per step.
const CONFIG_SETTLE_MS: u64 = 1_000;

/// Settings records waiting out [`CONFIG_SETTLE_MS`], the latest value per key with its deadline.
/// Bounded by the number of config keys.
static CONFIG_PENDING: Mutex<CriticalSectionRawMutex, RefCell<Vec<(records::ConfigRecord, u64)>>> =
    Mutex::new(RefCell::new(Vec::new()));

/// Raised when a record is queued, so the settle waiter arms its timer
static CONFIG_QUEUED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Queue a config record for the settle delay unless its key already has the value being set.
/// The setting has applied live by now, only the write waits.
/// The comparison is against the encoding, so it holds for every producer and cannot drift as [`records::ConfigValue`]
/// grows.
pub fn persist_config(record: records::ConfigRecord) {
    let Some(slot) = CONFIG_FPS.get(usize::from(record.value.key().byte())) else {
        persist(StorageWrite::Config(record));
        return;
    };
    let fp = config_fingerprint(&record);
    if slot.load(Ordering::Relaxed) == fp {
        return;
    }
    slot.store(fp, Ordering::Relaxed);
    let key = record.value.key().byte();
    let due = embassy_time::Instant::now().as_millis() + CONFIG_SETTLE_MS;
    CONFIG_PENDING.lock(|p| {
        let mut p = p.borrow_mut();
        if let Some(entry) = p.iter_mut().find(|(r, _)| r.value.key().byte() == key) {
            *entry = (record, due);
        } else {
            p.push((record, due));
        }
    });
    CONFIG_QUEUED.signal(());
}

/// Re-queue a config record whose flash write failed, so the next writable moment retries it rather than leaving the
/// setting stale at the next boot.
/// A newer value queued since supersedes it and is left in place, otherwise the key's fingerprint is cleared and the
/// failed record is re-queued.
pub(crate) fn retry_config(record: records::ConfigRecord) {
    let Some(slot) = CONFIG_FPS.get(usize::from(record.value.key().byte())) else {
        persist(StorageWrite::Config(record));
        return;
    };
    if slot.load(Ordering::Relaxed) != config_fingerprint(&record) {
        return;
    }
    slot.store(0, Ordering::Relaxed);
    persist_config(record);
}

/// Resolves when the earliest pending settings record has waited out its settle, or waits while none are pending.
/// A new record is never due before one already pending, so the existing timer remains valid.
async fn config_settle_due() {
    loop {
        let due = CONFIG_PENDING.lock(|p| p.borrow().iter().map(|&(_, d)| d).min());
        match due {
            Some(at) => {
                embassy_time::Timer::at(embassy_time::Instant::from_millis(at)).await;
                return;
            }
            None => CONFIG_QUEUED.wait().await,
        }
    }
}

/// Move every pending settings record whose settle has passed onto the write queue
fn flush_due_config(now_ms: u64) {
    flush_config_where(|due| due <= now_ms);
}

/// Move every pending settings record onto the write queue at once, for a caller about to take the node somewhere the
/// settle would outwait.
pub fn flush_pending_config() {
    flush_config_where(|_| true);
}

fn flush_config_where(take: impl Fn(u64) -> bool) {
    loop {
        let Some(record) = CONFIG_PENDING.lock(|p| {
            let mut p = p.borrow_mut();
            let idx = p.iter().position(|&(_, due)| take(due))?;
            Some(p.remove(idx).0)
        }) else {
            return;
        };
        // Clear the fingerprint when the queue is full so the next attempt can enqueue it
        // rather than being taken for one that was stored.
        if let Err(embassy_sync::channel::TrySendError::Full(StorageWrite::Config(record))) =
            WRITES.try_send(StorageWrite::Config(record))
        {
            WRITES_DROPPED.fetch_add(1, Ordering::Relaxed);
            if let Some(slot) = CONFIG_FPS.get(usize::from(record.value.key().byte())) {
                slot.store(0, Ordering::Relaxed);
            }
        }
    }
}

/// Clear cached config fingerprints and pending writes before erasing or formatting flash
fn clear_pending_writes() {
    for slot in &CONFIG_FPS {
        slot.store(0, Ordering::Relaxed);
    }
    CONFIG_PENDING.lock(|p| p.borrow_mut().clear());
    KEY_LEDGER.lock(|l| l.borrow_mut().clear());
}

/// Adds dropped writes to counter
pub(crate) fn note_writes_dropped(n: u32) {
    WRITES_DROPPED.fetch_add(n, Ordering::Relaxed);
}

/// Returns number of dropped writes
#[must_use]
pub fn writes_dropped() -> u32 {
    WRITES_DROPPED.load(Ordering::Relaxed)
}

/// Wait for the next queued record or due key write (folded into [`wait_request`])
async fn next_write() -> StorageWrite {
    use embassy_futures::select::{Either, select};
    match select(WRITES.receive(), next_key_write()).await {
        Either::First(write) | Either::Second(write) => write,
    }
}

/// Take another queued record or due key write without waiting, so the task can batch a burst into one session
pub(crate) fn try_next_write() -> Option<StorageWrite> {
    WRITES.try_receive().ok().or_else(take_key_write)
}

/// Maximum wait during power-off or reset for the store to finish queued writes
pub const DRAIN_TIMEOUT: embassy_time::Duration = embassy_time::Duration::from_secs(3);

/// Wait until the write queue and pending BLE key writes drain, up to `timeout`
pub async fn drain_writes(timeout: embassy_time::Duration) {
    // Flush any debounced config records to the write queue before waiting
    flush_pending_config();
    let deadline = embassy_time::Instant::now() + timeout;
    let keys_held = || KEY_LEDGER.lock(|l| !l.borrow().is_empty());
    while !WRITES.is_empty() || keys_held() {
        if embassy_time::Instant::now() >= deadline {
            defmt::warn!(
                "storage: {} writes still queued, BLE keys unconfirmed: {}",
                WRITES.len(),
                keys_held()
            );
            return;
        }
        embassy_time::Timer::after_millis(2).await;
    }
}

/// A storage task work unit, multiplexed from request channels
pub enum StorageRequest {
    /// A queued record to append
    Write(StorageWrite),
    /// A user-confirmed format or identity wipe
    Erase(Erase),
    /// The engine faulted on a missing in-RAM advert and requested the stored blob
    AdvertRead(AdvertReadRequest),
    /// The engine faulted decrypting a DM and requested the sender contact(s) by pubkey hash
    ContactRead(ContactReadRequest),
    /// A companion enumeration requested the remaining stored contacts in pages
    ContactEnum(ContactEnumRequest),
    /// The SD task requested a streamed export of the contact book
    ExportContacts,
}

/// Waits for the next unit of work
pub async fn wait_request() -> StorageRequest {
    use embassy_futures::select::{Either, Either3, select, select3};
    loop {
        let request = select(
            select3(
                select(next_write(), wait_erase_request()),
                select(wait_advert_read_request(), wait_contact_read_request()),
                select(wait_contact_enum_request(), wait_export_contacts_request()),
            ),
            config_settle_due(),
        )
        .await;
        let request = match request {
            Either::First(request) => request,
            // A settled record moves onto the write queue, which the arm above picks up next round
            Either::Second(()) => {
                flush_due_config(embassy_time::Instant::now().as_millis());
                continue;
            }
        };
        return match request {
            Either3::First(Either::First(write)) => StorageRequest::Write(write),
            Either3::First(Either::Second(erase)) => StorageRequest::Erase(erase),
            Either3::Second(Either::First(advert)) => StorageRequest::AdvertRead(advert),
            Either3::Second(Either::Second(contact)) => StorageRequest::ContactRead(contact),
            Either3::Third(Either::First(list)) => StorageRequest::ContactEnum(list),
            Either3::Third(Either::Second(())) => StorageRequest::ExportContacts,
        };
    }
}
