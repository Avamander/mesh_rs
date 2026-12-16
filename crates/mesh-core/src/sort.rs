//! Stable ordering for the node's small, bounded lists.
//!
//! Insertion sort is sufficient for lists containing a few dozen entries that are reordered only
//! when rebuilt.
//! It also avoids monomorphizing `slice::sort_by_key`'s merge/quicksort
//! implementation for each element type, saving approximately 1-2 KiB of flash per call site.

/// Order `items` so the largest `key` comes first, leaving equal keys in their existing order
pub fn by_key_desc<T, K: Ord>(items: &mut [T], key: impl Fn(&T) -> K) {
    for i in 1..items.len() {
        let mut j = i;
        while j > 0 && key(&items[j]) > key(&items[j - 1]) {
            items.swap(j, j - 1);
            j -= 1;
        }
    }
}

/// Order `items` so the smallest `key` comes first, leaving equal keys in their existing order
pub fn by_key_asc<T, K: Ord>(items: &mut [T], key: impl Fn(&T) -> K) {
    for i in 1..items.len() {
        let mut j = i;
        while j > 0 && key(&items[j]) < key(&items[j - 1]) {
            items.swap(j, j - 1);
            j -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{by_key_asc, by_key_desc};
    use alloc::vec;

    #[test]
    fn stable_both_directions() {
        // second field is the original position, which equal keys must retain
        let mut v = vec![(3, 'a'), (1, 'b'), (3, 'c'), (2, 'd'), (1, 'e')];
        by_key_desc(&mut v, |&(k, _)| k);
        assert_eq!(v, vec![(3, 'a'), (3, 'c'), (2, 'd'), (1, 'b'), (1, 'e')]);

        by_key_asc(&mut v, |&(k, _)| k);
        assert_eq!(v, vec![(1, 'b'), (1, 'e'), (2, 'd'), (3, 'a'), (3, 'c')]);
    }
}
