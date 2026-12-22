//! In-RAM folding and ranking over the stored contacts and channels

use super::*;

/// Boot restore rank of a contact, higher is kept: favourite first, then recent activity, then shorter path.
/// Activity is the time a packet was last received from or sent to the peer.
/// A record without that stamp uses `lastmod`.
#[must_use]
pub fn contact_record_rank(r: &ContactRecord) -> (bool, u32, core::cmp::Reverse<usize>) {
    (
        r.favourite,
        r.last_active.unwrap_or(r.lastmod),
        core::cmp::Reverse(r.path.as_ref().map_or(usize::MAX, |p| p.hops.len())),
    )
}

/// Deepest route the packed rank distinguishes. A longer one and no route at all rank together last
const RANK_HOPS_MAX: u64 = 63;

/// [`contact_record_rank`] packed into one comparable word, so a scan can rank a whole partition by
/// key alone without keeping the records in RAM.
#[must_use]
pub fn contact_rank_key(r: &ContactRecord) -> u64 {
    let hops = r
        .path
        .as_ref()
        .map_or(RANK_HOPS_MAX, |p| p.hops.len() as u64)
        .min(RANK_HOPS_MAX);
    (u64::from(r.favourite) << 38) | (u64::from(r.last_active.unwrap_or(r.lastmod)) << 6) | (RANK_HOPS_MAX - hops)
}

/// Key prefix and keep-rank of a stored contact, collected during a scan.
/// It is 16 bytes and a record is hundreds of bytes, so a scan can rank a full partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredContact {
    pub prefix: [u8; 8],
    pub rank: u64,
}

/// One per stored contact during a scan
const _: () = assert!(core::mem::size_of::<StoredContact>() == 16);

/// Contacts collected by the boot scan, in a flash tier and a RAM tier with separate caps.
/// Flash keeps `stored_cap` records, and only records ranked below those are pruned.
/// RAM restores the top `resident_cap` records, and the rest are loaded on demand.
/// Only the RAM tier has full records, so a scan of a full partition fits in heap memory.
pub struct ContactFold {
    kept: Vec<ContactRecord>,
    stored: Vec<StoredContact>,
    evicted: Vec<[u8; 8]>,
    resident_cap: usize,
    stored_cap: usize,
}

impl ContactFold {
    #[must_use]
    pub fn new(resident_cap: usize, stored_cap: usize) -> ContactFold {
        Self::with_kept(Vec::with_capacity(resident_cap), stored_cap)
    }

    /// Like [`new`](Self::new), using a caller-supplied `Vec` for the resident tier (for example,
    /// pre-allocated in PSRAM).
    #[must_use]
    pub fn with_kept(kept: Vec<ContactRecord>, stored_cap: usize) -> ContactFold {
        let resident_cap = kept.capacity();
        ContactFold {
            kept,
            // `stored` grows as records arrive.
            // Reserving `stored_cap` entries, the partition maximum, would need one contiguous block at every boot.
            // A fragmented heap could refuse that block, and almost no node stores that many contacts.
            stored: Vec::new(),
            evicted: Vec::new(),
            resident_cap,
            stored_cap,
        }
    }

    /// Adds one scanned record to both tiers.
    /// The scan returns stale versions of a key, so each tier replaces the entry with the same prefix.
    pub fn feed(&mut self, record: ContactRecord) {
        let prefix = record_prefix(&record);
        let entry = StoredContact {
            prefix,
            rank: contact_rank_key(&record),
        };
        if let Some(existing) = self.stored.iter_mut().find(|e| e.prefix == prefix) {
            existing.rank = entry.rank;
        } else if self.stored.len() < self.stored_cap {
            self.stored.push(entry);
        } else {
            self.evicted.push(displace(&mut self.stored, entry).prefix);
        }
        fold_resident(&mut self.kept, record, self.resident_cap);
    }

    /// The records to restore, the prefixes to prune, and the count the partition held before it
    #[must_use]
    pub fn finish(self) -> (Vec<ContactRecord>, Vec<[u8; 8]>, usize) {
        let ContactFold {
            kept,
            stored,
            mut evicted,
            ..
        } = self;
        // An evicted prefix whose later, stronger version made the stored tier is not pruned
        evicted.retain(|prefix| !stored.iter().any(|e| &e.prefix == prefix));
        crate::sort::by_key_asc(&mut evicted, |prefix| *prefix);
        evicted.dedup();
        let held = stored.len() + evicted.len();
        (kept, evicted, held)
    }
}

/// Replace the lowest-ranked entry in `full` if `entry` outranks it, returning the displaced one
fn displace(full: &mut [StoredContact], entry: StoredContact) -> StoredContact {
    let worst = full
        .iter()
        .enumerate()
        .min_by_key(|(_, e)| e.rank)
        .map(|(i, e)| (i, e.rank));
    match worst {
        Some((i, rank)) if entry.rank > rank => core::mem::replace(&mut full[i], entry),
        _ => entry,
    }
}

/// Folds a record into the boot restore set: the best `cap` by [`contact_record_rank`], upserted by
/// key prefix.
/// A loser is dropped rather than listed, since flash still holds it.
pub fn fold_resident(kept: &mut Vec<ContactRecord>, record: ContactRecord, cap: usize) {
    if let Some(existing) = kept.iter_mut().find(|c| c.public_key[..8] == record.public_key[..8]) {
        *existing = record;
        return;
    }
    if kept.len() < cap {
        kept.push(record);
        return;
    }
    let worst = kept
        .iter()
        .enumerate()
        .min_by_key(|(_, r)| contact_record_rank(r))
        .map(|(i, _)| i);
    if let Some(i) = worst
        && contact_record_rank(&record) > contact_record_rank(&kept[i])
    {
        kept[i] = record;
    }
}

/// Folds a stored contact into a set of up to `cap` distinct contacts, upserted by key prefix so a key's active version
/// replaces the stale one the scan returned first.
/// Returns `false` if the set is full and the contact is dropped.
pub fn fold_distinct(kept: &mut Vec<ContactRecord>, record: ContactRecord, cap: usize) -> bool {
    if let Some(existing) = kept.iter_mut().find(|c| c.public_key[..8] == record.public_key[..8]) {
        *existing = record;
    } else if kept.len() < cap {
        kept.push(record);
    } else {
        return false;
    }
    true
}

/// Folds a stored contact into the cap sweep's candidate set: the `cap` weakest, upserted by prefix
/// so a key's active version replaces the stale one the scan returned first.
pub fn fold_weakest(weakest: &mut Vec<StoredContact>, entry: StoredContact, cap: usize) {
    if let Some(existing) = weakest.iter_mut().find(|e| e.prefix == entry.prefix) {
        existing.rank = entry.rank;
        return;
    }
    if weakest.len() < cap {
        weakest.push(entry);
        return;
    }
    let strongest = weakest
        .iter()
        .enumerate()
        .max_by_key(|(_, e)| e.rank)
        .map(|(i, e)| (i, e.rank));
    if let Some((i, rank)) = strongest
        && entry.rank < rank
    {
        weakest[i] = entry;
    }
}

/// Indices into `contacts` of the kept records to make resident in a contact table of `cap` slots.
/// All of them when they fit, otherwise the best-ranked `cap` by [`contact_record_rank`], leaving the rest in flash to
/// fault back in.
#[must_use]
pub fn hot_set(contacts: &[ContactRecord], cap: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..contacts.len()).collect();
    if contacts.len() <= cap {
        return order;
    }
    // Bounded by the flash cap and freed with the boot buffer, so the transient is a few hundred B
    crate::sort::by_key_desc(&mut order, |&i| contact_record_rank(&contacts[i]));
    order.truncate(cap);
    order
}
/// Inserts a channel read at boot into `kept`, keyed by its slot index.
/// The iterator returns stale versions of a slot, newest last, so a duplicate replaces the earlier entry.
/// A record with an index of `cap` or higher is dropped.
/// The slot count limits the vector length, so nothing is evicted.
pub fn fold_channel(kept: &mut Vec<ChannelRecord>, record: ChannelRecord, cap: usize) {
    if usize::from(record.index) >= cap {
        return;
    }
    if let Some(existing) = kept.iter_mut().find(|c| c.index == record.index) {
        *existing = record;
    } else {
        kept.push(record);
    }
}
/// The flash writes that settle a restored channel table, queued in field order
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ChannelSeed {
    /// Default slots to write as full records
    pub writes: Vec<ChannelRecord>,
    /// Whether the store needs its [`ChannelsSeededRecord`], queued only once every write is taken
    pub mark: bool,
    /// Tombstoned slots to drop, queued only behind the marker so a cut-short boot cannot revive a
    /// deleted default.
    pub removals: Vec<u8>,
}

/// Applies the defaults to the restored channel table, removes tombstones and sorts it by slot index.
/// When `seeded` is false, a default slot with no record and no tombstone receives the full default record.
/// A nameless scope patch on a default slot then also receives the default name.
/// Tombstones are removed for either value of `seeded`.
pub fn seed_channels(channels: &mut Vec<ChannelRecord>, seeded: bool, defaults: &[ChannelRecord]) -> ChannelSeed {
    let mut seed = ChannelSeed {
        mark: !seeded,
        ..ChannelSeed::default()
    };
    if !seeded {
        for default in defaults {
            match channels.iter_mut().find(|c| c.index == default.index) {
                None => {
                    seed.writes.push(default.clone());
                    channels.push(default.clone());
                }
                Some(record) if !record.is_deleted() && record.name.is_empty() => {
                    record.name.clone_from(&default.name);
                    seed.writes.push(record.clone());
                }
                Some(_) => {}
            }
        }
    }
    channels.retain(|c| {
        if c.is_deleted() {
            seed.removals.push(c.index);
        }
        !c.is_deleted()
    });
    crate::sort::by_key_asc(channels, |c| c.index);
    seed
}
