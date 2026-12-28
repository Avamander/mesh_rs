//! Board-agnostic core of the storage task: mounting, booting, writes and erases

use embassy_futures::select::{Either4, select4};
use embassy_time::{Duration, Timer};
use embedded_storage_async::nor_flash::{ErrorType, MultiwriteNorFlash, NorFlash};

use crate::flash_store::{
    Erase, ExtSlot, ExtWrite, ITEM_BUF, QueuePart, SingleKey, StorageRequest, StorageWrite, StoreError, Stores,
    WriteOutcome, advert_key, channel_key, contact_key,
};
use crate::flash_window::{self, Health, Snapshot};
use crate::identity_key::{self, StoredKey};
use crate::records;

mod boot;
mod queries;

pub use boot::{Boot, BootExt, Mounted, default_contacts_kept, mount, open, open_mounted};
use queries::{enumerate_contacts, export_contacts, read_advert_blob, read_contacts};

/// Maximum record size in bytes written by a consumer
pub const RECORD_BUF: usize = ITEM_BUF;

/// Build-specific extensions to `store_task::run` beyond the records and requests handled by every node.
/// The unit type adds nothing.
#[allow(async_fn_in_trait, reason = "one implementor per build, never boxed")]
pub trait StorageHooks {
    /// A board-specific request served alongside storage operations. `Infallible` if unsupported
    type Request;

    /// Wait for a build-specific request, pending forever on a build that has none
    fn wait_request(&mut self) -> impl Future<Output = Self::Request> {
        core::future::pending()
    }

    /// Handle a build-specific request, opening a flash session on `_board` as needed
    async fn serve<B: StoreBoard>(
        &mut self,
        _request: Self::Request,
        _board: &mut B,
        _stores: &mut Result<Stores, ()>,
        _health: &mut Snapshot,
    ) {
    }

    /// Refill the store an [`Erase::FormatAndRestore`] has just laid out, under the erase's own session
    async fn refill<F: NorFlash + MultiwriteNorFlash>(
        &mut self,
        _stores: &mut Stores,
        _session: &mut F,
        _flash_error_name: fn(&F::Error) -> &'static str,
    ) {
    }

    /// Write the identity from [`refill`](StorageHooks::refill) after the erase's session has closed, and return
    /// whether the whole backup is restored.
    /// The store is committed only on `true`.
    async fn refilled<B: StoreBoard>(&mut self, _board: &mut B) -> bool {
        false
    }

    /// A write batch stored at least one record
    fn writes_stored(&mut self) {}

    /// The store's state was published
    fn published(&mut self, _stores: &Stores) {}
}

impl StorageHooks for () {
    type Request = core::convert::Infallible;
}

/// Encode a queued record and put it where it belongs
async fn append<F: NorFlash + MultiwriteNorFlash>(
    stores: &mut Stores,
    session: &mut F,
    write: &StorageWrite,
) -> Result<(), StoreError<F::Error>> {
    let mut buf = [0u8; RECORD_BUF];
    match write {
        StorageWrite::Config(record) => {
            let n = records::config_to_slice(record, &mut buf).map_err(|_| StoreError::TooBig)?;
            stores.config_set(session, record.value.key().byte(), &buf[..n]).await
        }
        StorageWrite::Channel(record) => {
            let mut record = record.clone();
            let mut existing = [0u8; RECORD_BUF];
            // A rewrite with the slot's name and key preserves the stored scope, so a companion
            // write, whose record stores scope as inherit, does not reset a hand-scoped channel.
            if let Ok(Some(n)) = stores
                .contact_get(session, channel_key(record.index), &mut existing)
                .await
                && let Ok(stored) = records::from_slice::<records::ChannelRecord>(&existing[..n])
            {
                record.carry_scope_from(&stored);
            }
            let n = records::to_slice(&record, &mut buf).map_err(|_| StoreError::TooBig)?;
            stores.contact_set(session, channel_key(record.index), &buf[..n]).await
        }
        StorageWrite::ChannelRemove(idx) => stores.contact_remove(session, channel_key(*idx)).await,
        StorageWrite::ChannelScope(patch) => {
            // Only the scope fields of the stored record change, and its provisioned name is preserved.
            // Every configured slot is on flash, so a slot without a record has nothing to scope.
            let mut existing = [0u8; RECORD_BUF];
            let Ok(Some(n)) = stores
                .contact_get(session, channel_key(patch.index), &mut existing)
                .await
            else {
                return Ok(());
            };
            let Ok(mut record) = records::from_slice::<records::ChannelRecord>(&existing[..n]) else {
                return Ok(());
            };
            record.scope_kind = patch.scope_kind;
            record.scope_key = patch.scope_key;
            let n = records::to_slice(&record, &mut buf).map_err(|_| StoreError::TooBig)?;
            stores.contact_set(session, channel_key(record.index), &buf[..n]).await
        }
        StorageWrite::LastFix(record) => {
            let n = records::to_slice(record, &mut buf).map_err(|_| StoreError::TooBig)?;
            stores.single_set(session, SingleKey::LastFix, &buf[..n]).await
        }
        StorageWrite::Stats(record) => {
            let n = records::to_slice(record, &mut buf).map_err(|_| StoreError::TooBig)?;
            stores.single_set(session, SingleKey::Stats, &buf[..n]).await
        }
        StorageWrite::Acl(record) => {
            let n = records::to_slice(record.as_ref(), &mut buf).map_err(|_| StoreError::TooBig)?;
            stores.single_set(session, SingleKey::Acl, &buf[..n]).await
        }
        StorageWrite::FreqCal(record) => {
            let n = records::to_slice(record, &mut buf).map_err(|_| StoreError::TooBig)?;
            stores.single_set(session, SingleKey::Freqcal, &buf[..n]).await
        }
        StorageWrite::AdcCal(record) => {
            let n = records::to_slice(record, &mut buf).map_err(|_| StoreError::TooBig)?;
            stores.single_set(session, SingleKey::AdcCal, &buf[..n]).await
        }
        StorageWrite::Discovery(record) => {
            let n = records::to_slice(record, &mut buf).map_err(|_| StoreError::TooBig)?;
            stores.single_set(session, SingleKey::Discovery, &buf[..n]).await
        }
        StorageWrite::ChannelsSeeded(record) => {
            let n = records::to_slice(record, &mut buf).map_err(|_| StoreError::TooBig)?;
            stores.single_set(session, SingleKey::ChannelsSeeded, &buf[..n]).await
        }
        StorageWrite::Dedup(record) => {
            let n = records::to_slice(record.as_ref(), &mut buf).map_err(|_| StoreError::TooBig)?;
            stores.single_set(session, SingleKey::Dedup, &buf[..n]).await
        }
        #[cfg(feature = "login")]
        StorageWrite::Login(record) => {
            let n = records::to_slice(record.as_ref(), &mut buf).map_err(|_| StoreError::TooBig)?;
            stores.single_set(session, SingleKey::Login, &buf[..n]).await
        }
        #[cfg(feature = "net")]
        StorageWrite::Wifi(record) => {
            let n = records::to_slice(record.as_ref(), &mut buf).map_err(|_| StoreError::TooBig)?;
            stores.single_set(session, SingleKey::Wifi, &buf[..n]).await
        }
        StorageWrite::Contact(record) => {
            let mut prefix = [0u8; 8];
            prefix.copy_from_slice(&record.public_key[..8]);
            let key = contact_key(prefix);
            // Increment the contact count only for new keys, treating probe read errors as existing keys to avoid
            // inflation.
            let fresh = matches!(stores.contact_get(session, key, &mut buf).await, Ok(None));
            let n = records::to_slice(record, &mut buf).map_err(|_| StoreError::TooBig)?;
            stores.contact_set(session, key, &buf[..n]).await?;
            stores.note_contacts_stored(u32::from(fresh), 0);
            Ok(())
        }
        StorageWrite::ContactRemove(prefix) => {
            stores.note_contacts_stored(0, 1);
            stores.contact_delete(session, *prefix).await
        }
        StorageWrite::ContactPrune(prefixes) => {
            let freed = stores.forget_contacts(session, prefixes.iter().copied()).await?;
            defmt::info!(
                "storage: deleted {=u32} contacts over the limit of {=usize}",
                freed,
                crate::flash_store::STORED_CONTACTS
            );
            Ok(())
        }
        StorageWrite::AdvertBlob { prefix, record } => {
            let n = records::to_slice(record, &mut buf).map_err(|_| StoreError::TooBig)?;
            stores.contact_set(session, advert_key(*prefix), &buf[..n]).await
        }
        StorageWrite::Key(write) => match &write.value {
            Some(bytes) => stores.contact_set(session, write.key, bytes.as_slice()).await,
            None => stores.contact_remove(session, write.key).await,
        },
        StorageWrite::Ext(ExtWrite::Put(slot, bytes)) => match slot {
            ExtSlot::Single(key) => stores.single_set(session, *key, bytes.as_slice()).await,
            ExtSlot::Contacts(key) => stores.contact_set(session, *key, bytes.as_slice()).await,
            ExtSlot::Queue(part) => stores.queue_push(session, *part, bytes.as_slice()).await,
        },
        StorageWrite::Ext(ExtWrite::List { run, items, cap }) => {
            for (index, bytes) in items.iter().enumerate() {
                stores
                    .contact_set(session, run.key(index as u8), bytes.as_slice())
                    .await?;
            }
            for index in items.len()..usize::from(*cap) {
                stores.contact_remove(session, run.key(index as u8)).await?;
            }
            Ok(())
        }
        StorageWrite::Ext(ExtWrite::Clear(slot)) => match slot {
            ExtSlot::Single(key) => stores.single_remove(session, *key).await,
            ExtSlot::Contacts(key) => stores.contact_remove(session, *key).await,
            ExtSlot::Queue(part) => {
                let result = stores.queue_wipe(session, *part).await;
                // Reported however the erase went: the run waiting on it proceeds either way, and
                // a failed erase surfaces as this batch's error rather than a wedge.
                if *part == QueuePart::Agnss {
                    crate::flash_store::note_agnss_wiped();
                }
                result
            }
        },
    }
}

/// Whether `write` erases the assistance snapshot partition
fn wipes_agnss(write: &StorageWrite) -> bool {
    matches!(
        write,
        StorageWrite::Ext(ExtWrite::Clear(ExtSlot::Queue(QueuePart::Agnss)))
    )
}

/// Frees a batch of the weakest cold contacts so a partition at its cap can take a new one
async fn sweep_contacts<F: NorFlash + MultiwriteNorFlash>(stores: &mut Stores, session: &mut F) -> u32 {
    match stores
        .sweep_contacts(session, crate::flash_store::CONTACT_EVICT_BATCH)
        .await
    {
        Ok(0) => 0,
        Ok(freed) => {
            defmt::info!(
                "storage: contact store full, deleted the {=u32} least recently active contacts",
                freed
            );
            freed
        }
        Err(_) => {
            defmt::warn!("storage: contact sweep failed");
            0
        }
    }
}

/// Accumulates session counters into total chip health
pub fn accumulate(total: &mut Snapshot, session: Snapshot) {
    total.erases = total.erases.saturating_add(session.erases);
    total.erase_errors = total.erase_errors.saturating_add(session.erase_errors);
    total.max_erase_us = total.max_erase_us.max(session.max_erase_us);
    total.writes = total.writes.saturating_add(session.writes);
    total.write_errors = total.write_errors.saturating_add(session.write_errors);
    total.max_write_us = total.max_write_us.max(session.max_write_us);
    total.reads = total.reads.saturating_add(session.reads);
    total.read_errors = total.read_errors.saturating_add(session.read_errors);
}

/// Drain `first` and any queued writes when a flash session cannot be opened, settling BLE key
/// writes with `outcome` and returning the number of dropped writes.
fn drain_dropped_batch(first: StorageWrite, outcome: WriteOutcome) -> u32 {
    let mut dropped = 0u32;
    let mut write = Some(first);
    while let Some(record) = write {
        // A discarded wipe still signals, so the run waiting on it releases instead of hanging
        if wipes_agnss(&record) {
            crate::flash_store::note_agnss_wiped();
        }
        crate::flash_store::settle_write(record, outcome);
        dropped += 1;
        write = crate::flash_store::try_next_write();
    }
    dropped
}

/// Drains queued writes into one session, batched to minimize chip wakes and erases.
/// `flash_error_name` is the board's name for a driver error, so a dropped batch reports its fault.
async fn handle_write<F, E, H>(
    session: Result<Health<F>, E>,
    stores: &mut Result<Stores, ()>,
    health: &mut Snapshot,
    first: StorageWrite,
    hooks: &mut H,
    flash_error_name: fn(&F::Error) -> &'static str,
) where
    F: NorFlash + MultiwriteNorFlash,
    H: StorageHooks,
{
    let Ok(stores) = stores else {
        let dropped = drain_dropped_batch(first, WriteOutcome::Discard);
        defmt::warn!("storage: {=u32} write(s) dropped, no store mounted", dropped);
        crate::flash_store::note_writes_dropped(dropped);
        return;
    };
    let Ok(mut session) = session else {
        let dropped = drain_dropped_batch(first, WriteOutcome::Retry);
        defmt::warn!("storage: {=u32} write(s) dropped, flash did not respond", dropped);
        crate::flash_store::note_writes_dropped(dropped);
        return;
    };
    let mut write = Some(first);
    let mut failed = 0u32;
    let mut stored_any = false;
    let mut first_err = None;
    while let Some(record) = write {
        let mut result = append(stores, &mut session, &record).await;
        if matches!(record, StorageWrite::Contact(_)) {
            // Reaching the cap sweeps ahead of the next contact, and a map that rejected the write
            // outright sweeps and takes it again, so a miscount cannot lose the record.
            let full = matches!(&result, Err(StoreError::Full));
            if full || stores.contacts_at_cap() {
                let freed = sweep_contacts(stores, &mut session).await;
                if full && freed > 0 {
                    result = append(stores, &mut session, &record).await;
                }
            }
        }
        stored_any |= result.is_ok();
        if let Err(err) = result {
            // A record that cannot fit, or a store rejecting writes, fails the same way every time
            let outcome = if matches!(err, StoreError::NotMounted | StoreError::TooBig) {
                WriteOutcome::Discard
            } else {
                WriteOutcome::Retry
            };
            match record {
                // A failed config write re-queues its record for the next writable moment, so the
                // setting is not left to come back stale on the next boot.
                // A store rejecting writes
                // outright has no such moment before a format, so its record is dropped.
                StorageWrite::Config(config) if !matches!(err, StoreError::NotMounted) => {
                    crate::flash_store::retry_config(config);
                }
                record => crate::flash_store::settle_write(record, outcome),
            }
            failed += 1;
            first_err.get_or_insert(err);
        } else {
            crate::flash_store::settle_write(record, WriteOutcome::Stored);
        }
        write = crate::flash_store::try_next_write();
    }
    if stored_any {
        hooks.writes_stored();
    }
    if let Some(err) = first_err {
        defmt::warn!(
            "storage: {=u32} write(s) dropped, {=str}",
            failed,
            store_err_reason(&err, flash_error_name)
        );
        crate::flash_store::note_writes_dropped(failed);
    }
    // Re-measure used flash while the session is open: header reads only, one per store page
    if let Ok(kb) = crate::flash_store::measure_used_kb(&mut session).await {
        crate::flash_store::set_used_kb(kb);
    }
    accumulate(health, session.snapshot());
}

/// Formats the chip using an already-open session.
/// A restore is refilled by the hooks and left uncommitted for [`finish_erase`].
async fn handle_erase<F, E, H>(
    session: Result<Health<F>, E>,
    stores: &mut Result<Stores, ()>,
    health: &mut Snapshot,
    erase: Erase,
    hooks: &mut H,
    flash_error_name: fn(&F::Error) -> &'static str,
) -> EraseOutcome<F::Error>
where
    F: NorFlash + MultiwriteNorFlash,
    H: StorageHooks,
{
    let unanswered = EraseOutcome { erase, formatted: None };
    let Ok(stores) = stores else {
        defmt::warn!("storage: flash did not respond");
        return unanswered;
    };
    let Ok(mut session) = session else {
        defmt::warn!("storage: cannot format, flash is not responding");
        return unanswered;
    };
    let formatted = if erase == Erase::FormatAndRestore {
        let laid_out = stores.lay_out(&mut session).await;
        if laid_out.is_ok() {
            hooks.refill(stores, &mut session, flash_error_name).await;
        }
        laid_out
    } else {
        stores.format(&mut session).await
    };
    // A format rewrote the page map wholesale, so the used figure re-prices from scratch
    if let Ok(kb) = crate::flash_store::measure_used_kb(&mut session).await {
        crate::flash_store::set_used_kb(kb);
    }
    accumulate(health, session.snapshot());
    EraseOutcome {
        erase,
        formatted: Some(formatted),
    }
}

/// Result of the store's part of an erase, passed to [`finish_erase`]
pub struct EraseOutcome<E> {
    /// Kind of erase requested
    pub erase: Erase,
    /// The format result, or `None` when no session could be opened
    pub formatted: Option<Result<(), StoreError<E>>>,
}

/// Return a short static description for a store error, using `flash_error_name` for driver errors
pub fn store_err_reason<E>(e: &StoreError<E>, flash_error_name: fn(&E) -> &'static str) -> &'static str {
    match e {
        StoreError::Flash(err) => flash_error_name(err),
        StoreError::Corrupt => "corrupt",
        StoreError::Full => "full",
        StoreError::TooBig => "too big",
        StoreError::NotMounted => "not mounted",
    }
}

/// Complete an erase on the board, report the result to the [`erase_stores`](crate::flash_store::erase_stores) caller,
/// and return whether the board must reset.
/// A format or restore replaces the store the state in RAM was built from, so both require the reset.
pub async fn finish_erase<B: StoreBoard>(
    board: &mut B,
    stores: &mut Result<Stores, ()>,
    health: &mut Snapshot,
    hooks: &mut B::Hooks,
    outcome: EraseOutcome<B::FlashError>,
) -> bool {
    use crate::flash_store::EraseStatus;

    let erase = outcome.erase;
    let (status, reset) = match outcome.formatted {
        // `handle_erase` has logged the reason
        None => (EraseStatus::Failed, false),
        Some(Err(err)) => {
            defmt::warn!(
                "storage: erase failed: {=str}",
                store_err_reason(&err, B::flash_error_name)
            );
            (EraseStatus::Failed, false)
        }
        Some(Ok(())) => match erase {
            Erase::Format => {
                defmt::info!("storage: formatted, rebooting");
                (EraseStatus::Done, true)
            }
            Erase::FormatAndRestore => {
                let restored = hooks.refilled(board).await && commit_restore(board, stores, health).await;
                if restored {
                    defmt::info!("storage: restored, rebooting");
                    (EraseStatus::Done, true)
                } else {
                    defmt::warn!("storage: restore incomplete, rebooting to the format prompt");
                    (EraseStatus::Incomplete, true)
                }
            }
            Erase::Wipe if B::ERASES_IDENTITY => {
                if board.wipe_identity().await {
                    defmt::info!("storage: store and identity erased");
                    (EraseStatus::Done, false)
                } else {
                    defmt::warn!("storage: identity erase failed");
                    (EraseStatus::Failed, false)
                }
            }
            Erase::Wipe => {
                defmt::info!("storage: erased for the identity wipe");
                (EraseStatus::Done, false)
            }
        },
    };
    crate::flash_store::erase_finished(erase, status);
    reset
}

/// Write the format marker of a restored store and return whether it succeeded
async fn commit_restore<B: StoreBoard>(board: &mut B, stores: &mut Result<Stores, ()>, health: &mut Snapshot) -> bool {
    let (Ok(stores), Ok(mut session)) = (stores, board.open_session()) else {
        defmt::warn!("storage: cannot commit the restore, flash is not responding");
        return false;
    };
    let committed = stores.commit_format(&mut session).await;
    accumulate(health, session.snapshot());
    if let Err(err) = &committed {
        defmt::warn!(
            "storage: commit failed: {=str}",
            store_err_reason(err, B::flash_error_name)
        );
    }
    committed.is_ok()
}

/// Serves one storage request end-to-end, returning EraseOutcome only for erases.
/// `hooks` is the build's extension, `&mut ()` where there is none.
pub async fn handle_request<F, E, H>(
    session: Result<Health<F>, E>,
    stores: &mut Result<Stores, ()>,
    health: &mut Snapshot,
    req: StorageRequest,
    hooks: &mut H,
    flash_error_name: fn(&F::Error) -> &'static str,
) -> Option<EraseOutcome<F::Error>>
where
    F: NorFlash + MultiwriteNorFlash,
    H: StorageHooks,
{
    match req {
        // Batch the queued record and everything behind it into this session
        StorageRequest::Write(first) => {
            handle_write(session, stores, health, first, hooks, flash_error_name).await;
            None
        }
        // The caller passes the outcome to `finish_erase` once this session has closed
        StorageRequest::Erase(erase) => {
            Some(handle_erase(session, stores, health, erase, hooks, flash_error_name).await)
        }
        // An aged-out advert blob for a share/export fault
        StorageRequest::AdvertRead(req) => {
            let reply = read_advert_blob(session, stores, health, &req).await;
            crate::flash_store::publish_advert_read(reply);
            None
        }
        // The sender contact(s) for a cold-contact DM fault
        StorageRequest::ContactRead(req) => {
            let reply = read_contacts(session, stores, health, &req).await;
            crate::flash_store::publish_contact_read(reply);
            None
        }
        // Stored contacts an enumeration ran past the resident table for, paged as they are read
        StorageRequest::ContactEnum(req) => {
            enumerate_contacts(session, stores, health, &req).await;
            None
        }
        // The whole contact book streamed to the sd task for a card export
        StorageRequest::ExportContacts => {
            export_contacts(session, stores, health).await;
            None
        }
    }
}

/// Board-specific storage interface for [`run`]: opening a session over the store window,
/// optionally erasing and writing the identity page, and resetting the MCU.
/// Boards with extra
/// flash requests expose them via [`Extra`](StoreBoard::Extra).
#[allow(async_fn_in_trait, reason = "one implementor per board, never boxed")]
pub trait StoreBoard {
    /// A session over the store window, for as long as one request takes
    type Session<'a>: MultiwriteNorFlash + ErrorType<Error = Self::FlashError>
    where
        Self: 'a;
    /// The part's own error, named apart from the session so an erase outcome outlives the borrow
    /// the session held.
    type FlashError: core::fmt::Debug;
    /// Error returned when a flash session cannot be opened (`Infallible` if always present)
    type OpenError;
    /// A board-specific request served alongside storage operations. `Infallible` if unsupported
    type Extra;
    /// Build-specific hooks for `store_task::run`, or `()` when none are needed
    type Hooks: StorageHooks + Default;

    /// Whether this task erases the identity page after a store wipe and writes imported keys.
    /// When false, wipe completion is signalled immediately and the maintenance task handles
    /// identity writes.
    const ERASES_IDENTITY: bool;

    /// Open a session over the store window
    fn open_session(&mut self) -> Result<Health<Self::Session<'_>>, Self::OpenError>;

    /// Reset the board, once a format has cleared the store its RAM was built from
    fn reset() -> !;

    /// Map a flash driver error to a static string for logging
    fn flash_error_name(err: &Self::FlashError) -> &'static str;

    /// Erase the identity page and return whether it succeeded.
    /// Called only when [`ERASES_IDENTITY`](StoreBoard::ERASES_IDENTITY) is set.
    async fn wipe_identity(&mut self) -> bool {
        false
    }

    /// Ready the part for the destructive erase a format or wipe is about to run.
    /// A part that can
    /// power up with its sectors write- and erase-protected clears that here, or the erase is
    /// rejected outright and formatting does not occur. By default, no action is taken.
    async fn prepare_erase(&mut self) {}

    /// The identity record's key, for a backup.
    /// Returns `None` when the store task cannot read the record or the record does not contain a valid key.
    async fn read_identity_key(&mut self) -> Option<StoredKey> {
        None
    }

    /// Write `key` to the identity record and return whether it succeeded.
    /// Called only when [`ERASES_IDENTITY`](StoreBoard::ERASES_IDENTITY) is set.
    async fn write_identity(&mut self, _key: &StoredKey) -> bool {
        false
    }

    /// Wait for a board-specific request, pending forever on a board that has none
    fn wait_extra(&mut self) -> impl Future<Output = Self::Extra> {
        core::future::pending()
    }

    /// Serve one, with the store state a reporting command reads
    async fn serve_extra(&mut self, _extra: Self::Extra, _stores: &Result<Stores, ()>, _health: &Snapshot) {}
}

/// Owns the store and serves board requests until the board resets.
/// Each request uses one session, batching its operations into a single chip wake.
/// State is published every pass, making a quarantine raised mid-write visible.
pub async fn run<B: StoreBoard>(board: &mut B, mut stores: Result<Stores, ()>, mut health: Snapshot) -> ! {
    let mut hooks = B::Hooks::default();
    publish(&health, &stores, &mut hooks);

    loop {
        // Bound to a local, so the borrows by the extra-arm and hook waiters end before the
        // session below.
        let event = select4(
            crate::flash_store::wait_request(),
            board.wait_extra(),
            identity_key::wait_write_request(B::ERASES_IDENTITY),
            hooks.wait_request(),
        )
        .await;
        match event {
            Either4::First(req) => {
                // A part with a power-up write-protect still set rejects a destructive erase, so
                // the board clears it before the format opens its session.
                if matches!(req, StorageRequest::Erase(_)) {
                    board.prepare_erase().await;
                }
                // Named rather than inferred, so the outcome is free of the lifetime of the session's
                // borrow of the board and the identity erase below can borrow the board again.
                let outcome: Option<EraseOutcome<B::FlashError>> = handle_request(
                    board.open_session(),
                    &mut stores,
                    &mut health,
                    req,
                    &mut hooks,
                    B::flash_error_name,
                )
                .await;
                if let Some(outcome) = outcome
                    && finish_erase(board, &mut stores, &mut health, &mut hooks, outcome).await
                {
                    // Wait for the log line to drain over the console link before the reset
                    Timer::after(Duration::from_millis(250)).await;
                    B::reset();
                }
            }
            Either4::Second(extra) => board.serve_extra(extra, &stores, &health).await,
            // An app's imported key, written to the page the same way a card restore writes it
            Either4::Third(expanded) => {
                let written = board.write_identity(&StoredKey::Expanded(expanded)).await;
                if !written {
                    defmt::warn!("storage: the imported identity could not be written");
                }
                identity_key::written(written);
            }
            Either4::Fourth(request) => {
                hooks.serve(request, board, &mut stores, &mut health).await;
            }
        }

        publish(&health, &stores, &mut hooks);
    }
}

/// Publishes health and store stats, then offers the mounted store to the hooks
pub fn publish<H: StorageHooks>(health: &Snapshot, stores: &Result<Stores, ()>, hooks: &mut H) {
    let stats = stores.as_ref().map(Stores::stats).unwrap_or_default();
    flash_window::set_flash_health(*health, stats);
    if let Ok(stores) = stores {
        crate::flash_store::set_mount_state(stores.state());
        crate::flash_store::set_contacts_stored(stores.contacts_stored());
        hooks.published(stores);
    }
}
