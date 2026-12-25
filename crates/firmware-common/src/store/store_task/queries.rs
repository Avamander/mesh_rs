//! The read-only requests served from the store: stored contacts and adverts

use alloc::vec::Vec;

use embedded_storage_async::nor_flash::{MultiwriteNorFlash, NorFlash};

use super::{RECORD_BUF, accumulate};
use crate::flash_store::{Stores, advert_key, contact_key, contact_prefix};
use crate::flash_window::{Health, Snapshot};
use crate::records::{self, ContactRecord};

/// Maximum distinct stored contacts returned for a cold-contact DM fault.
/// The lookup key is a 1-byte prefix, so multiple contacts can collide,
/// and any colliding sender beyond this limit will not be decrypted.
const CONTACT_FAULT_CANDIDATES: usize = 8;

/// Reads a contact's stored raw advert by public-key prefix for share/export
pub(super) async fn read_advert_blob<F, E>(
    session: Result<Health<F>, E>,
    stores: &mut Result<Stores, ()>,
    health: &mut Snapshot,
    req: &crate::flash_store::AdvertReadRequest,
) -> crate::flash_store::AdvertReadReply
where
    F: NorFlash + MultiwriteNorFlash,
{
    let (Ok(mut session), Ok(stores)) = (session, stores.as_mut()) else {
        return crate::flash_store::AdvertReadReply {
            prefix: req.prefix,
            blob: None,
        };
    };
    let mut buf = [0u8; RECORD_BUF];
    let blob = match stores.contact_get(&mut session, advert_key(req.prefix), &mut buf).await {
        Ok(Some(len)) => match records::from_slice::<records::AdvertRecord>(&buf[..len]) {
            Ok(record) => Some(record.payload),
            Err(_) => {
                defmt::warn!("storage: advert blob unreadable");
                None
            }
        },
        Ok(None) => None,
        Err(_) => {
            defmt::warn!("storage: advert blob read failed");
            None
        }
    };
    accumulate(health, session.snapshot());
    crate::flash_store::AdvertReadReply {
        prefix: req.prefix,
        blob,
    }
}

/// Read stored contacts to resolve a cold-contact fault.
/// Full keys use a single map lookup, whereas a DM hash byte or 6-byte companion prefix scans the partition.
pub(super) async fn read_contacts<F, E>(
    session: Result<Health<F>, E>,
    stores: &mut Result<Stores, ()>,
    health: &mut Snapshot,
    req: &crate::flash_store::ContactReadRequest,
) -> crate::flash_store::ContactReadReply
where
    F: NorFlash + MultiwriteNorFlash,
{
    let (Ok(mut session), Ok(stores)) = (session, stores.as_mut()) else {
        return crate::flash_store::ContactReadReply {
            req: *req,
            records: Vec::new(),
        };
    };
    let records = match req {
        crate::flash_store::ContactReadRequest::Prefix(prefix) => {
            read_contact_by_key(stores, &mut session, *prefix).await
        }
        crate::flash_store::ContactReadRequest::Hash(hash) => {
            read_contacts_starting(stores, &mut session, &[*hash], CONTACT_FAULT_CANDIDATES).await
        }
        crate::flash_store::ContactReadRequest::ShortPrefix(prefix) => {
            read_contacts_starting(stores, &mut session, prefix, 1).await
        }
    };
    accumulate(health, session.snapshot());
    crate::flash_store::ContactReadReply { req: *req, records }
}

/// Fetches one contact record by its public key's prefix
async fn read_contact_by_key<F: NorFlash + MultiwriteNorFlash>(
    stores: &mut Stores,
    session: &mut F,
    prefix: [u8; 8],
) -> Vec<ContactRecord> {
    let mut buf = [0u8; RECORD_BUF];
    match stores.contact_get(session, contact_key(prefix), &mut buf).await {
        Ok(Some(len)) => match records::from_slice::<ContactRecord>(&buf[..len]) {
            Ok(record) => alloc::vec![record],
            Err(_) => {
                defmt::warn!("storage: unreadable contact");
                Vec::new()
            }
        },
        Ok(None) => Vec::new(),
        Err(_) => {
            defmt::warn!("storage: contact read failed");
            Vec::new()
        }
    }
}

/// Scans for the stored contacts whose public key starts with `start`, returning at most `cap` distinct contacts
async fn read_contacts_starting<F: NorFlash + MultiwriteNorFlash>(
    stores: &mut Stores,
    session: &mut F,
    start: &[u8],
    cap: usize,
) -> Vec<ContactRecord> {
    // A short prefix can match many records, so cap the result vector to bound heap allocation
    let mut found = Vec::with_capacity(cap);
    let mut past_cap = false;
    let result = stores
        .contacts_for_each(session, |key, bytes| {
            // Match the key's pubkey bytes before decoding, so only a real prefix hit is parsed
            // and the channel records sharing the partition are skipped.
            let Some(prefix) = contact_prefix(key) else {
                return;
            };
            if !prefix.starts_with(start) {
                return;
            }
            match records::from_slice::<ContactRecord>(bytes) {
                // The scan also returns superseded versions of a rewritten record, folded into one slot
                Ok(rec) => past_cap |= !records::fold_distinct(&mut found, rec, cap),
                Err(_) => defmt::warn!("storage: contact unreadable"),
            }
        })
        .await;
    if result.is_err() {
        defmt::warn!("storage: contact read by key prefix failed");
    }
    if past_cap {
        defmt::warn!(
            "storage: more than {=usize} stored contacts share a {=usize}-byte key prefix, so a message from or to \
             one of them may not be delivered",
            cap,
            start.len()
        );
    }
    found
}

/// Stream stored contacts not present in the resident table to the engine task one page at a time.
/// A `done` page is always sent, even when nothing could be read, so the enumeration terminates.
pub(super) async fn enumerate_contacts<F, E>(
    session: Result<Health<F>, E>,
    stores: &mut Result<Stores, ()>,
    health: &mut Snapshot,
    req: &crate::flash_store::ContactEnumRequest,
) where
    F: NorFlash + MultiwriteNorFlash,
{
    let seq = req.seq;
    let closed = || crate::flash_store::ContactEnumPage {
        seq,
        records: Vec::new(),
        done: true,
    };
    let (Ok(mut session), Ok(stores)) = (session, stores.as_mut()) else {
        crate::flash_store::publish_contact_enum_page(closed()).await;
        return;
    };
    let result = stores
        .contacts_paged(
            &mut session,
            req.since,
            false,
            mesh_core::proto::meshcore::CONTACTS_CHUNK,
            async |records, done| {
                // A newer request has superseded this scan, so stop it here: the page's send would
                // wait on a receiver that has moved on, blocking the whole storage task.
                if seq != crate::flash_store::contact_enum_seq() {
                    return false;
                }
                crate::flash_store::publish_contact_enum_page(crate::flash_store::ContactEnumPage {
                    seq,
                    records,
                    done,
                })
                .await;
                true
            },
        )
        .await;
    if result.is_err() {
        defmt::warn!("storage: contact enumeration failed");
        // Send a closing page only if this scan has not been superseded
        if seq == crate::flash_store::contact_enum_seq() {
            crate::flash_store::publish_contact_enum_page(closed()).await;
        }
    }
    accumulate(health, session.snapshot());
}

/// Stream the full contact book, including resident contacts, to the SD task for export.
/// A `done` page is always sent, even for an empty book.
/// Because a rewritten key can appear more than once in the partition,
/// a first pass records the last index of each key and a second pass emits only the final version.
pub(super) async fn export_contacts<F, E>(
    session: Result<Health<F>, E>,
    stores: &mut Result<Stores, ()>,
    health: &mut Snapshot,
) where
    F: NorFlash + MultiwriteNorFlash,
{
    let done_page = async || {
        crate::flash_store::publish_export_contacts_page(crate::flash_store::ExportPage {
            records: Vec::new(),
            done: true,
        })
        .await;
    };
    let (Ok(mut session), Ok(stores)) = (session, stores.as_mut()) else {
        done_page().await;
        return;
    };
    // Last index of each key prefix in the scan
    let mut last: Vec<([u8; 8], usize)> = Vec::with_capacity(crate::flash_store::STORED_CONTACTS);
    let mut at = 0usize;
    let result = stores
        .contacts_paged(
            &mut session,
            None,
            true,
            mesh_core::proto::meshcore::CONTACTS_CHUNK,
            async |records, _done| {
                for record in &records {
                    let prefix = records::record_prefix(record);
                    match last.iter_mut().find(|(held, _)| *held == prefix) {
                        Some(seen) => seen.1 = at,
                        None => last.push((prefix, at)),
                    }
                    at += 1;
                }
                // Every key has to be placed before the writing scan starts
                true
            },
        )
        .await;
    if result.is_err() {
        defmt::warn!("storage: contacts export unreadable");
        done_page().await;
        accumulate(health, session.snapshot());
        return;
    }
    at = 0;
    let result = stores
        .contacts_paged(
            &mut session,
            None,
            true,
            mesh_core::proto::meshcore::CONTACTS_CHUNK,
            async |mut records, done| {
                records.retain(|record| {
                    let here = at;
                    at += 1;
                    let prefix = records::record_prefix(record);
                    last.iter().any(|(held, seen)| *held == prefix && *seen == here)
                });
                crate::flash_store::publish_export_contacts_page(crate::flash_store::ExportPage { records, done })
                    .await;
                // The card writer takes every page of the book, so the scan runs to the end
                true
            },
        )
        .await;
    if result.is_err() {
        defmt::warn!("storage: contacts export unreadable");
        done_page().await;
    }
    accumulate(health, session.snapshot());
}
