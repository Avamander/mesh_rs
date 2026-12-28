//! Read-only restoration of node state from flash during boot

use alloc::vec::Vec;

use embedded_storage_async::nor_flash::{MultiwriteNorFlash, NorFlash};
use mesh_core::proto::meshcore::NodeSetting;
use mesh_core::proto::meshcore::state::MAX_CHANNELS;

use super::RECORD_BUF;
use crate::flash_store::{
    ChipContents, ExtSlot, MountState, QueuePart, SingleKey, StorageWrite, Stores, channel_index, contact_prefix,
    is_advert_key,
};
use crate::flash_window::{Health, Snapshot};
use crate::records::{self, ChannelRecord, ConfigKey, ConfigRecord, ContactRecord};

/// Records a build restores at boot in addition to those every node restores.
/// The boot read passes each such record to it as a slot and the stored bytes.
/// The `()` implementation restores nothing.
pub trait BootExt: Default {
    /// The single-value records to offer
    const SINGLES: &'static [SingleKey] = &[];
    /// The queue partitions to offer, each oldest record first
    const QUEUES: &'static [QueuePart] = &[];

    /// Receives one stored record.
    /// The contacts map passes every record that is not a contact, a channel or an advert blob.
    /// A rewritten key is passed more than once, with the active version last.
    fn record(&mut self, _slot: ExtSlot, _bytes: &[u8]) {}

    /// Called after all single-value and queue records are passed, and before the contacts scan.
    /// A write queued here precedes every write the boot read queues later.
    fn offered(&mut self) {}

    /// Called when the boot read ends.
    /// `mounted` is false if no store could be read, and then no record was passed.
    /// The call is made in that case too, so a consumer waiting on the boot read can stop waiting.
    fn finish(&mut self, _mounted: bool) {}
}

impl BootExt for () {}

/// Contents of the flash at boot, with `X` as the data the build's extension restored
pub struct Boot<X = ()> {
    pub stores: Result<Stores, ()>,
    pub health: Snapshot,
    pub settings: Vec<NodeSetting>,
    pub channels: Vec<ChannelRecord>,
    /// The login server's credentials.
    /// `None` means no password has been set, and the build-time defaults named in the config apply.
    #[cfg(feature = "login")]
    pub login: Option<records::LoginRecord>,
    /// Saved Wi-Fi network credentials for boards with a Wi-Fi radio, or `None` until configured
    #[cfg(feature = "net")]
    pub wifi: Option<records::WifiRecord>,
    /// Last known position at shutdown, or `None` if no fix has been recorded
    pub last_fix: Option<records::LastFixRecord>,
    /// Cumulative traffic totals from previous boots, or `None` if none were saved
    pub stats: Option<records::StatsRecord>,
    /// Room ACL entries, or `None` if none are configured
    pub acl: Option<records::AclRecord>,
    /// Saved frequency calibration offset, or `None` if uncalibrated
    pub freqcal: Option<records::FreqCalRecord>,
    /// Saved battery-ADC calibration factor, or `None` if using the default divider ratio
    pub adc_cal: Option<records::AdcCalRecord>,
    /// Public-channel discovery setting, or `None` if never configured
    pub discovery: Option<records::DiscoveryRecord>,
    /// Deduplication keys saved at shutdown, or `None` after an unclean reboot
    pub dedup: Option<records::DedupRecord>,
    pub contacts: Vec<ContactRecord>,
    /// Data the build's extension restored from the records it was offered
    pub ext: X,
}

impl<X: BootExt> Boot<X> {
    /// Boot data for a node whose store cannot be opened, after calling [`BootExt::finish`] with `mounted` false
    #[must_use]
    pub fn unavailable() -> Boot<X> {
        let mut boot = Boot::<X>::empty();
        boot.ext.finish(false);
        boot
    }

    /// Boot data with nothing stored and the default channels
    fn empty() -> Boot<X> {
        Boot {
            stores: Err(()),
            health: Snapshot::default(),
            settings: Vec::new(),
            channels: records::default_channel_records(),
            discovery: None,
            #[cfg(feature = "login")]
            login: None,
            #[cfg(feature = "net")]
            wifi: None,
            last_fix: None,
            stats: None,
            acl: None,
            freqcal: None,
            adc_cal: None,
            dedup: None,
            contacts: Vec::new(),
            ext: X::default(),
        }
    }
}

/// The resident-contact reservation `open`'s `contacts_kept` takes when a board has nowhere
/// better (PSRAM) to put it: an internal `Vec` sized to [`mesh_core::budget::MAX_CONTACTS`].
#[must_use]
pub fn default_contacts_kept() -> Vec<ContactRecord> {
    Vec::with_capacity(mesh_core::budget::MAX_CONTACTS)
}

/// Mounted store, with the records of the low-battery boot check
pub struct Mounted {
    /// `Err` if the flash did not respond or is not the part the build drives
    stores: Result<Stores, ()>,
    /// Whether the store was mounted when its settings were read
    readable: bool,
    settings: Vec<NodeSetting>,
    adc_cal: Option<records::AdcCalRecord>,
}

impl Mounted {
    /// Result for a flash that cannot be accessed
    #[must_use]
    pub const fn unavailable() -> Mounted {
        Mounted {
            stores: Err(()),
            readable: false,
            settings: Vec::new(),
            adc_cal: None,
        }
    }

    /// Whether the flash responded and is the part the build drives
    #[must_use]
    pub const fn available(&self) -> bool {
        self.stores.is_ok()
    }

    /// Stored settings, empty if the store is blank, damaged or written with another layout
    #[must_use]
    pub fn settings(&self) -> &[NodeSetting] {
        &self.settings
    }

    /// Stored `adc.multiplier` in thousandths, or `None` if no factor could be read
    #[must_use]
    pub fn adc_milli(&self) -> Option<u16> {
        self.adc_cal.as_ref().map(|record| record.milli)
    }
}

/// Mounts `session` and reads the settings and the battery-ADC calibration, without writing
pub async fn mount<F: NorFlash + MultiwriteNorFlash>(session: &mut F) -> Mounted {
    let mut mounted = Mounted::unavailable();
    match Stores::mount(session).await {
        Ok(mut stores) => {
            if stores.state() == MountState::Mounted {
                mounted.readable = true;
                read_check_records(&mut stores, session, &mut mounted).await;
            }
            mounted.stores = Ok(stores);
        }
        Err(_) => defmt::warn!("storage: flash did not respond"),
    }
    mounted
}

/// Mounts `session` and reads what boot requires, as [`mount`] followed by [`open_mounted`]
pub async fn open<F, X>(mut session: Health<F>, contacts_kept: Vec<ContactRecord>) -> Boot<X>
where
    F: NorFlash + MultiwriteNorFlash,
    X: BootExt,
{
    let mounted = mount(&mut session).await;
    open_mounted(session, mounted, contacts_kept).await
}

/// Reads what boot requires from the store in `mounted`, and writes only to lay out a blank store.
/// `contacts_kept` is the buffer for the resident contact tier, the largest single boot allocation.
/// A board with PSRAM to spare reserves it there, and the default is an internal `Vec::with_capacity`.
pub async fn open_mounted<F, X>(mut session: Health<F>, store: Mounted, contacts_kept: Vec<ContactRecord>) -> Boot<X>
where
    F: NorFlash + MultiwriteNorFlash,
    X: BootExt,
{
    let mut boot = Boot::<X>::empty();
    let mut mounted = false;
    let Mounted {
        stores,
        readable,
        settings,
        adc_cal,
    } = store;
    boot.settings = settings;
    boot.adc_cal = adc_cal;
    match stores {
        Ok(mut stores) => {
            // A blank chip holds nothing to lose, so it is laid out here rather than waiting for a confirm.
            // Foreign or stock contents are formatted only after the operator confirms.
            if stores.state() == MountState::NeedsFormat(ChipContents::Blank) {
                defmt::info!("storage: blank store, formatting");
                if stores.format(&mut session).await.is_err() {
                    defmt::warn!("storage: formatting the blank store failed");
                }
            }
            // A corrupt record found by the settings read quarantines the store while reading the remaining records
            if readable || stores.state() == MountState::Mounted {
                mounted = true;
                let seeded = read_singles(&mut stores, &mut session, &mut boot).await;
                // Nothing above queues a write, so the extension's writes queued after it receives its records
                // are the first boot writes.
                read_ext(&mut stores, &mut session, &mut boot.ext).await;
                // Channels and contacts share the CONTACTS partition with what the extension
                // keeps there, so one scan restores all of it by key tag rather than 32 per-slot
                // channel fetches plus further scans.
                let (mut channels, contacts) =
                    read_contacts_partition(&mut stores, &mut session, contacts_kept, &mut boot.ext).await;
                let seed = records::seed_channels(&mut channels, seeded, &records::default_channel_records());
                queue_channel_seed(seed);
                boot.channels = channels;
                boot.contacts = contacts;
                // One header read per store page gives the used-flash figure the companion serves
                match crate::flash_store::measure_used_kb(&mut session).await {
                    Ok(kb) => crate::flash_store::set_used_kb(kb),
                    Err(_) => defmt::warn!("storage: used-page scan failed"),
                }
                defmt::info!(
                    "storage: restored {=usize} settings, {=usize} channels, {=usize} of {=u32} \
                     contacts",
                    boot.settings.len(),
                    boot.channels.len(),
                    boot.contacts.len(),
                    stores.contacts_stored(),
                );
            }
            // The console's own wording, so the log and the `storage` command read the same
            defmt::info!(
                "storage: {=str}",
                crate::store_words::mount_line(stores.state()).as_str()
            );
            crate::flash_store::set_mount_state(stores.state());
            boot.stores = Ok(stores);
        }
        // Logged when the mount failed
        Err(()) => {}
    }
    // Signalled on every path, because a consumer waiting on the boot read must be released when
    // nothing is stored as well as when records are.
    boot.ext.finish(mounted);
    boot.health = session.snapshot();
    boot
}

/// Reads the settings and the battery-ADC calibration into `mounted`.
/// Skips a record that is absent, unreadable or has an unknown value, and a record whose read faults.
async fn read_check_records<F: NorFlash + MultiwriteNorFlash>(
    stores: &mut Stores,
    session: &mut F,
    mounted: &mut Mounted,
) {
    let mut buf = [0u8; RECORD_BUF];
    for key in ConfigKey::ALL.iter().map(|key| Some(*key)).chain([None]) {
        let byte = key.map_or(SingleKey::AdcCal.byte(), ConfigKey::byte);
        let bytes = match stores.config_get(session, byte, &mut buf).await {
            Ok(Some(len)) => buf.get(..len).unwrap_or(&[]),
            Ok(None) => continue,
            Err(_) => {
                defmt::warn!("storage: setting 0x{=u8:x} read failed", byte);
                continue;
            }
        };
        if key.is_none() {
            restore(bytes, &mut mounted.adc_cal, "adc calibration");
            continue;
        }
        match records::from_slice::<ConfigRecord>(bytes) {
            // Drop nonsense values to preserve safe defaults
            Ok(record) => match record.value.to_setting_checked() {
                Some(setting) => mounted.settings.push(setting),
                None => defmt::warn!("storage: dropping unmappable config value"),
            },
            Err(_) => defmt::warn!("storage: unreadable config value"),
        }
    }
}

/// Single-value records every node restores after the low-battery boot check, with the name of each in the log
const SINGLES: &[(SingleKey, &str)] = &[
    #[cfg(feature = "login")]
    (SingleKey::Login, "login config"),
    #[cfg(feature = "net")]
    (SingleKey::Wifi, "wifi credentials"),
    (SingleKey::LastFix, "last fix"),
    (SingleKey::Stats, "lifetime totals"),
    (SingleKey::Acl, "room permissions"),
    (SingleKey::Freqcal, "frequency offset"),
    (SingleKey::Discovery, "discovery setting"),
    (SingleKey::Dedup, "dedup snapshot"),
    (SingleKey::ChannelsSeeded, "channel seed marker"),
];

/// Reads [`SINGLES`] into `boot` and returns whether the channel seed marker is stored.
/// Skips a record that is absent or unreadable, and a record whose read faults.
async fn read_singles<F: NorFlash + MultiwriteNorFlash, X>(
    stores: &mut Stores,
    session: &mut F,
    boot: &mut Boot<X>,
) -> bool {
    let mut seeded: Option<records::ChannelsSeededRecord> = None;
    let mut buf = [0u8; RECORD_BUF];
    for &(key, label) in SINGLES {
        let bytes = match stores.single_get(session, key, &mut buf).await {
            Ok(Some(len)) => buf.get(..len).unwrap_or(&[]),
            Ok(None) => continue,
            Err(_) => {
                defmt::warn!("storage: {=str} read failed", label);
                continue;
            }
        };
        match key {
            #[cfg(feature = "login")]
            SingleKey::Login => restore(bytes, &mut boot.login, label),
            #[cfg(feature = "net")]
            SingleKey::Wifi => restore(bytes, &mut boot.wifi, label),
            SingleKey::LastFix => restore(bytes, &mut boot.last_fix, label),
            SingleKey::Stats => restore(bytes, &mut boot.stats, label),
            SingleKey::Acl => restore(bytes, &mut boot.acl, label),
            SingleKey::Freqcal => restore(bytes, &mut boot.freqcal, label),
            SingleKey::Discovery => restore(bytes, &mut boot.discovery, label),
            SingleKey::Dedup => restore(bytes, &mut boot.dedup, label),
            SingleKey::ChannelsSeeded => restore(bytes, &mut seeded, label),
            _ => {}
        }
    }
    seeded.is_some()
}

/// Decodes `bytes` into `slot`, or logs a warning when the record is unreadable
fn restore<T: records::Record>(bytes: &[u8], slot: &mut Option<T>, label: &str) {
    match records::from_slice::<T>(bytes) {
        Ok(record) => *slot = Some(record),
        Err(_) => defmt::warn!("storage: unreadable {=str}", label),
    }
}

/// Restores channels and contacts in a single scan of the shared CONTACTS partition.
/// Each record is dispatched by its key tag, and a record that is neither is passed to the extension.
/// Unreadable records are skipped and do not fail the boot.
/// Flash keeps the best `STORED_CONTACTS` contacts, and only those ranked below them are pruned.
/// RAM restores the best `MAX_CONTACTS` of the kept contacts.
/// A channel replaces the earlier record of its slot, so the slot count limits the number of channels.
/// Channels are sorted by index after the scan, so consumers receive them in slot order.
/// Advert blobs share the partition and are read on demand.
async fn read_contacts_partition<F: NorFlash + MultiwriteNorFlash, X: BootExt>(
    stores: &mut Stores,
    session: &mut F,
    contacts_kept: Vec<ContactRecord>,
    ext: &mut X,
) -> (Vec<ChannelRecord>, Vec<ContactRecord>) {
    let mut channels = Vec::with_capacity(mesh_core::budget::CHANNELS_CAP);
    // The RAM tier is sized by `MAX_CONTACTS`.
    // The UI book's `CONTACTS_CAP` is equal today, but it would drop records the node can store if only `max_contacts`
    // were raised.
    // The engine table's resident cap is smaller: replay makes only the best-ranked `HOT_CONTACTS` resident, and the
    // rest are loaded from flash on demand.
    let mut contacts = records::ContactFold::with_kept(contacts_kept, crate::flash_store::STORED_CONTACTS);

    let result = stores
        .contacts_for_each(session, |key, bytes| {
            if contact_prefix(key).is_some() {
                match records::from_slice::<ContactRecord>(bytes) {
                    Ok(record) => contacts.feed(record),
                    Err(_) => defmt::warn!("storage: unreadable contact record"),
                }
            } else if let Some(idx) = channel_index(key) {
                match records::from_slice::<ChannelRecord>(bytes) {
                    Ok(record) => records::fold_channel(&mut channels, record, MAX_CHANNELS),
                    Err(_) => defmt::warn!("storage: unreadable channel {}", idx),
                }
            } else if !is_advert_key(key) {
                ext.record(ExtSlot::Contacts(*key), bytes);
            }
        })
        .await;
    if result.is_err() {
        defmt::warn!("storage: contacts partition read failed");
    }

    // The count is seeded before the prune, so the removals queued here take it down to the count flash
    // will store rather than double-counting against a post-prune seed.
    let (contacts, evicted_contacts, held) = contacts.finish();
    stores.seed_contacts_stored(held);
    // Publish which of the kept records the engine table will store, before anything is queued.
    // Until it is published, the cap sweep cannot skip a restored record,
    // and a companion enumeration returns a record the resident table already supplied.
    crate::flash_store::note_residents(
        records::hot_set(&contacts, mesh_core::budget::HOT_CONTACTS)
            .into_iter()
            .map(|i| records::record_prefix(&contacts[i])),
    );
    // Deferred prune of the contacts past the flash cap
    if !evicted_contacts.is_empty() {
        crate::flash_store::persist(StorageWrite::ContactPrune(evicted_contacts));
    }
    // The scan yields flash order, while consumers expect ascending slot order
    mesh_core::sort::by_key_asc(&mut channels, |c| c.index);

    (channels, contacts)
}

/// Offers the extension the single-value records and queue partitions it names
async fn read_ext<F: NorFlash + MultiwriteNorFlash, X: BootExt>(stores: &mut Stores, session: &mut F, ext: &mut X) {
    let mut buf = [0u8; RECORD_BUF];
    for &key in X::SINGLES {
        match stores.single_get(session, key, &mut buf).await {
            Ok(Some(len)) => {
                ext.record(ExtSlot::Single(key), buf.get(..len).unwrap_or(&[]));
            }
            Ok(None) => {}
            Err(_) => defmt::warn!("storage: record 0x{=u8:x} read failed", key.byte()),
        }
    }
    for &part in X::QUEUES {
        let result = stores
            .queue_for_each(session, part, |bytes| {
                ext.record(ExtSlot::Queue(part), bytes);
                true
            })
            .await;
        if result.is_err() {
            defmt::warn!("storage: a queue the build restores from is unreadable");
        }
    }
    ext.offered();
}

/// Queues the records of a channel seed, then the marker.
/// Queues the marker only when every record is accepted, so the next boot repeats seeding if any write is dropped.
fn queue_channel_seed(seed: records::ChannelSeed) {
    let took = seed
        .writes
        .into_iter()
        .all(|record| crate::flash_store::try_persist(StorageWrite::Channel(record)));
    if took && seed.mark {
        crate::flash_store::persist(StorageWrite::ChannelsSeeded(records::ChannelsSeededRecord {
            version: records::RECORD_VERSION,
        }));
    }
}
