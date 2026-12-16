//! Storage for build-specific extension records as opaque bytes encoded by the build's schema

use alloc::vec::Vec;

use minicbor::Encode;

use super::{ITEM_BUF, QueuePart, SingleKey};

/// Maximum encoded bytes stored inline before allocating on the heap
pub const EXT_INLINE: usize = 72;

/// The inline length is held in one byte
const _: () = assert!(EXT_INLINE <= u8::MAX as usize);

/// An extension record's encoding, as it goes to the flash
#[derive(Debug)]
pub struct ExtBytes(Repr);

#[derive(Debug)]
enum Repr {
    Inline { len: u8, buf: [u8; EXT_INLINE] },
    Heap(Vec<u8>),
}

impl ExtBytes {
    const fn new() -> ExtBytes {
        ExtBytes(Repr::Inline {
            len: 0,
            buf: [0; EXT_INLINE],
        })
    }

    /// Encodes `record` with the store's own slice encoder, so the image has one minicbor writer.
    /// A record past [`ITEM_BUF`](super::ITEM_BUF) comes out `ITEM_BUF + 1` bytes long, and the store rejects it
    /// when the write runs.
    #[must_use]
    pub fn encode<T: Encode<()>>(record: &T) -> ExtBytes {
        let mut buf = [0u8; ITEM_BUF + 1];
        let len = crate::records::to_slice(record, &mut buf).unwrap_or(buf.len());
        ExtBytes::from_slice(buf.get(..len).unwrap_or(&buf))
    }

    /// Construct from pre-encoded CBOR bytes
    #[must_use]
    pub fn from_slice(encoded: &[u8]) -> ExtBytes {
        let mut bytes = ExtBytes::new();
        bytes.append(encoded);
        if let Repr::Heap(heap) = &mut bytes.0 {
            heap.shrink_to_fit();
        }
        bytes
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        match &self.0 {
            Repr::Inline { len, buf } => buf.get(..usize::from(*len)).unwrap_or(&[]),
            Repr::Heap(heap) => heap,
        }
    }

    fn append(&mut self, bytes: &[u8]) {
        if let Repr::Inline { len, buf } = &mut self.0 {
            let at = usize::from(*len);
            let end = at + bytes.len();
            if let Some(room) = buf.get_mut(at..end) {
                room.copy_from_slice(bytes);
                *len = end as u8;
                return;
            }
            // Twice what is needed so far, so a record a little past the inline size settles in
            // one allocation.
            let mut heap = Vec::with_capacity(2 * end);
            heap.extend_from_slice(buf.get(..at).unwrap_or(&[]));
            self.0 = Repr::Heap(heap);
        }
        if let Repr::Heap(heap) = &mut self.0 {
            heap.extend_from_slice(bytes);
        }
    }
}

impl PartialEq for ExtBytes {
    fn eq(&self, other: &ExtBytes) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for ExtBytes {}

/// Storage location of an extension record
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtSlot {
    /// The config map, under a single-value record's reserved byte
    Single(SingleKey),
    /// The contacts map, under a whole key
    Contacts([u8; 9]),
    /// A queue partition
    Queue(QueuePart),
}

/// Storage write queued for the storage task without decoding the record
#[derive(Debug, PartialEq, Eq)]
pub enum ExtWrite {
    /// Store the bytes: a map slot's record is replaced, a queue is appended to
    Put(ExtSlot, ExtBytes),
    /// Drop what the slot holds: a map slot's record is removed, a queue partition is erased whole
    Clear(ExtSlot),
    /// A whole list filed by position in one batch, the positions from its end up to `cap` cleared
    List {
        run: KeyRun,
        /// Boxed so this variant is one word, not the three of a `Vec`
        #[allow(clippy::box_collection)]
        items: alloc::boxed::Box<Vec<ExtBytes>>,
        cap: u8,
    },
}

/// A run of contacts-map keys a list is filed under, one per list position
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRun {
    FilterRules,
    FilterChannels,
}

impl KeyRun {
    /// The key of list position `index`
    #[must_use]
    pub fn key(self, index: u8) -> [u8; 9] {
        match self {
            KeyRun::FilterRules => super::filter_rule_key(index),
            KeyRun::FilterChannels => super::filter_chan_key(index),
        }
    }
}

/// A contacts-map write tracked by [`persist_key`](super::persist_key) until the flash holds it
#[derive(Debug, PartialEq, Eq)]
pub struct KeyWrite {
    pub key: [u8; 9],
    /// The bytes to store under the key, or `None` to remove it
    pub value: Option<ExtBytes>,
}

impl KeyWrite {
    /// Store or overwrite `record` under `key`
    #[must_use]
    pub fn put<T: Encode<()>>(key: [u8; 9], record: &T) -> KeyWrite {
        KeyWrite {
            key,
            value: Some(ExtBytes::encode(record)),
        }
    }

    /// Remove whatever `key` holds
    #[must_use]
    pub fn remove(key: [u8; 9]) -> KeyWrite {
        KeyWrite { key, value: None }
    }
}
