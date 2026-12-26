//! Interface for a relay packet filter: packet fields provided to the filter before the
//! forward step, node tables modified by filter admin commands, and opaque payloads returned
//! through the engine for persistence by the driver.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::any::Any;

use super::group::GroupChannel;
use super::header::PayloadType;
use super::transport::Region;
use crate::sync::Arc;
use crate::types::Instant;

/// The region a flood packet arrived in, as named in a rule list
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ScopeView<'a> {
    Unscoped,
    /// A transport code matching no region, which no `region=` list names
    Unknown,
    /// The canonical bare name of the matched region
    Region(&'a [u8]),
}

/// The fields of one received packet passed to a filter
#[derive(Clone, Copy, Debug)]
pub struct PacketView<'a> {
    pub payload_type: u8,
    /// FLOOD or TRANSPORT_FLOOD
    pub flood: bool,
    /// Flood hop count
    pub hops: u8,
    /// 1 to 3
    pub hash_size: u8,
    /// Hop bytes in packet order
    pub path: &'a [u8],
    pub payload_len: usize,
    /// Quarter-dB steps, `None` failing any `snr=` predicate
    pub snr_qdb: Option<i16>,
    /// The on-air channel tag, group traffic only
    pub chan_hash: Option<u8>,
    pub scope: ScopeView<'a>,
    /// The advertised public key of a flood ADVERT
    pub advert_origin: Option<&'a [u8; 32]>,
    /// The path-independent packet hash the `prob=` roll is taken over
    pub dedup_key: u64,
    /// Modeled airtime of the wire length
    pub air_ms: u32,
}

impl<'a> PacketView<'a> {
    /// The origin key for an advert limiter, present only on a flood ADVERT
    #[must_use]
    pub fn flood_advert_origin(&self) -> Option<&'a [u8; 32]> {
        (self.flood && self.payload_type == PayloadType::Advert as u8)
            .then_some(self.advert_origin)
            .flatten()
    }
}

/// The decrypted content of a group packet
#[derive(PartialEq, Eq, Debug)]
pub enum ContentKind {
    Text {
        /// The part before the delimiter, empty when the message has no sender field
        name: Vec<u8>,
        text: Vec<u8>,
    },
    Data,
}

#[derive(PartialEq, Eq, Debug)]
pub struct RxContent {
    /// The node channel table index whose key verified the MAC
    pub channel_idx: u8,
    pub kind: ContentKind,
}

/// Action a filter returns for a packet, `Pass` when no rule applies
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FilterAction {
    Drop,
    Forward,
    Pass,
}

/// Node operations a filter's admin command uses outside the filter's own state
pub trait FilterHost {
    /// Whether the canonical bare region name is in the region table
    fn region_known(&self, name: &[u8]) -> bool;
    /// Put a key into the node channel table, reusing the slot it already occupies, and return
    /// the slot.
    fn install_channel(&mut self, psk: &[u8]) -> Result<u8, &'static str>;
    /// Clear a node channel table slot
    fn remove_channel(&mut self, slot: u8);
    /// The on-air hash of the key in a slot, for the `h=XX` in the add reply
    fn channel_hash(&self, slot: u8) -> Option<u8>;
}

/// The node tables one filter command can modify, with the channel table slots it filled or cleared
pub struct NodeTables<'a> {
    regions: &'a [Region],
    channels: &'a mut Vec<Option<GroupChannel>>,
    /// Slots filled by this command, each with the channel written to it
    pub installed: Vec<(u8, GroupChannel)>,
    /// Slots that already contained a key installed by the command
    reused: Vec<u8>,
    /// Slots cleared
    pub removed: Vec<u8>,
}

impl<'a> NodeTables<'a> {
    pub(super) fn new(regions: &'a [Region], channels: &'a mut Vec<Option<GroupChannel>>) -> NodeTables<'a> {
        NodeTables {
            regions,
            channels,
            installed: Vec::new(),
            reused: Vec::new(),
            removed: Vec::new(),
        }
    }
}

impl FilterHost for NodeTables<'_> {
    fn region_known(&self, name: &[u8]) -> bool {
        self.regions.iter().any(|r| r.name == name)
    }

    fn install_channel(&mut self, psk: &[u8]) -> Result<u8, &'static str> {
        const FULL: &str = "channel table full";
        let ch = GroupChannel::from_psk(psk).map_err(|_| "bad psk")?;
        let held = self
            .channels
            .iter()
            .position(|c| c.as_ref().is_some_and(|c| c.secret == ch.secret));
        if let Some(i) = held {
            let slot = u8::try_from(i).map_err(|_| FULL)?;
            self.reused.push(slot);
            return Ok(slot);
        }
        let i = match self.channels.iter().position(Option::is_none) {
            Some(i) => i,
            None if self.channels.len() < crate::budget::CHANNELS_CAP => {
                self.channels.push(None);
                self.channels.len() - 1
            }
            None => return Err(FULL),
        };
        let slot = u8::try_from(i).map_err(|_| FULL)?;
        self.channels[i] = Some(ch.clone());
        self.installed.push((slot, ch));
        Ok(slot)
    }

    fn remove_channel(&mut self, slot: u8) {
        // A slot filled by the same command is a rollback, leaving the previously held key in place
        if let Some(pos) = self.reused.iter().position(|&s| s == slot) {
            self.reused.remove(pos);
            return;
        }
        let rollback = self.installed.iter().position(|(s, _)| *s == slot);
        if let Some(entry) = self.channels.get_mut(usize::from(slot)) {
            *entry = None;
        }
        match rollback {
            Some(pos) => {
                self.installed.remove(pos);
            }
            None => self.removed.push(slot),
        }
    }

    fn channel_hash(&self, slot: u8) -> Option<u8> {
        self.channels
            .get(usize::from(slot))?
            .as_ref()
            .map(GroupChannel::channel_hash)
    }
}

/// Opaque payload stored by the engine for a filter.
/// Two payloads compare equal only when they are the same allocation.
#[derive(Clone, Debug)]
pub struct Opaque(Arc<dyn Any + Send + Sync>);

impl Opaque {
    #[must_use]
    pub fn new<T: Any + Send + Sync>(value: T) -> Opaque {
        // `portable_atomic_util::Arc` has no unsizing coercion, so the value is unsized as a `Box`
        let value: Box<dyn Any + Send + Sync> = Box::new(value);
        Opaque(Arc::from(value))
    }

    /// The payload as the type that made it, `None` for any other
    #[must_use]
    pub fn downcast_ref<T: Any>(&self) -> Option<&T> {
        self.0.downcast_ref()
    }
}

impl PartialEq for Opaque {
    fn eq(&self, other: &Opaque) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Opaque {}

/// A relay filter consulted ahead of the stock forward checks.
/// Every method defaults to returning no decision, so a zero-sized implementation leaves the forward step unchanged.
pub trait PacketFilter: Sized {
    /// The filter initialized at node startup, with storage allocated while the heap is unfragmented
    fn new() -> Self;

    /// Whether the filter is consulted at all
    fn enabled(&self) -> bool {
        false
    }

    /// Whether any rule matches on a group packet's decrypted content
    fn reads_content(&self) -> bool {
        false
    }

    /// Store decrypted packet content during ingest until the forward step retrieves it
    fn hold_content(&mut self, _content: RxContent) {}

    /// Decrypted packet content from ingest, cleared so the subsequent packet begins without it
    fn take_content(&mut self) -> Option<RxContent> {
        None
    }

    /// Return the action for a packet before the forward step
    fn check(&mut self, _view: &PacketView<'_>, _content: Option<&RxContent>, _now: Instant) -> FilterAction {
        FilterAction::Pass
    }

    /// Notification of a flood ADVERT admitted by standard checks after [`check`](PacketFilter::check) permitted it
    fn on_admitted(&mut self, _origin: &[u8; 32], _now: Instant) {}

    /// Whether an admin line the node CLI does not recognize belongs to this filter
    fn serves_cli(&self, _line: &str) -> bool {
        false
    }

    /// Run an admin line this filter serves and return its reply, pushing one payload per change
    /// for the driver to persist.
    fn run_cli(&mut self, _line: &str, _tables: &mut NodeTables<'_>, _changes: &mut Vec<Opaque>) -> String {
        String::new()
    }

    /// Apply a [`NodeSetting::Extension`](super::NodeSetting::Extension)
    fn apply_setting(&mut self, _key: u8, _value: u32) {}

    /// Append the admin lines that restore this filter's settings where they differ from default
    fn config_lines(&self, _lines: &mut Vec<String>) {}
}

/// The filter of a node that relays on the stock checks alone
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoFilter;

impl PacketFilter for NoFilter {
    fn new() -> NoFilter {
        NoFilter
    }
}
