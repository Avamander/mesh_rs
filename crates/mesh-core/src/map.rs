//! A small ordered map for the node's bounded key-value tables.
//!
//! For a few dozen entries, binary search over a sorted `Vec` matches tree lookup performance in
//! one allocation and avoids pulling `BTreeMap` into the image (~3 KB of flash per instantiation).
//! Iteration is in ascending key order.

use alloc::vec::Vec;

/// A `key -> value` table on a sorted `Vec`, keys unique and kept in ascending order
pub struct SmallMap<K, V> {
    entries: Vec<(K, V)>,
}

impl<K, V> Default for SmallMap<K, V> {
    fn default() -> SmallMap<K, V> {
        SmallMap::new()
    }
}

impl<K, V> SmallMap<K, V> {
    #[must_use]
    pub const fn new() -> SmallMap<K, V> {
        SmallMap { entries: Vec::new() }
    }

    /// Claim room for `cap` entries up front, for a table that reaches its cap
    #[must_use]
    pub fn with_capacity(cap: usize) -> SmallMap<K, V> {
        SmallMap {
            entries: Vec::with_capacity(cap),
        }
    }

    /// Claim room for `cap` entries total, for a cap known only once held.
    /// A repeat call allocates nothing, claimed room already satisfying it.
    pub fn reserve_total(&mut self, cap: usize) {
        self.entries.reserve_exact(cap.saturating_sub(self.entries.len()));
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Keys in ascending order, so `next_back` is the largest
    pub fn keys(&self) -> impl DoubleEndedIterator<Item = &K> {
        self.entries.iter().map(|(k, _)| k)
    }

    /// Values in ascending key order
    pub fn values(&self) -> impl DoubleEndedIterator<Item = &V> {
        self.entries.iter().map(|(_, v)| v)
    }

    /// Drop every entry `keep` rejects
    pub fn retain(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        self.entries.retain_mut(|(k, v)| keep(k, v));
    }
}

impl<K: Ord, V> SmallMap<K, V> {
    /// The entry's index, or where it would be inserted
    fn find(&self, key: &K) -> Result<usize, usize> {
        self.entries.binary_search_by(|(k, _)| k.cmp(key))
    }

    #[must_use]
    pub fn get(&self, key: &K) -> Option<&V> {
        self.find(key).ok().map(|i| &self.entries[i].1)
    }

    #[must_use]
    pub fn contains_key(&self, key: &K) -> bool {
        self.find(key).is_ok()
    }

    /// Insert `key` and `value`, returning any previous value for `key`
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.find(&key) {
            Ok(i) => Some(core::mem::replace(&mut self.entries[i].1, value)),
            Err(i) => {
                self.entries.insert(i, (key, value));
                None
            }
        }
    }

    /// Remove `key` and return its previous value, if any
    pub fn remove(&mut self, key: &K) -> Option<V> {
        self.find(key).ok().map(|i| self.entries.remove(i).1)
    }
}
