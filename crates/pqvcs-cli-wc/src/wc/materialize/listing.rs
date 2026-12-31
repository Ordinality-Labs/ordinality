use std::collections::HashMap;

use crate::wc::portable::NameFolding;

/// Cached per-directory on-disk entry names indexed by [`NameFolding::key`]
/// so exact-spelling and folded-sibling lookups run in O(1) expected time.
#[derive(Debug, Default)]
pub(super) struct FoldedListing {
    buckets: HashMap<Vec<u8>, Vec<Vec<u8>>>,
}

impl FoldedListing {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn insert(&mut self, folding: NameFolding, name: &[u8]) {
        let bucket = self.buckets.entry(folding.key(name)).or_default();
        if !bucket.iter().any(|existing| existing.as_slice() == name) {
            bucket.push(name.to_vec());
        }
    }

    pub(super) fn remove(&mut self, folding: NameFolding, name: &[u8]) {
        let key = folding.key(name);
        if let Some(bucket) = self.buckets.get_mut(&key) {
            if let Some(pos) = bucket
                .iter()
                .position(|existing| existing.as_slice() == name)
            {
                bucket.swap_remove(pos);
            }
            if bucket.is_empty() {
                self.buckets.remove(&key);
            }
        }
    }

    pub(super) fn contains_exact(&self, folding: NameFolding, name: &[u8]) -> bool {
        let key = folding.key(name);
        self.buckets
            .get(&key)
            .is_some_and(|bucket| bucket.iter().any(|existing| existing.as_slice() == name))
    }

    pub(super) fn has_folded_sibling(&self, folding: NameFolding, name: &[u8]) -> bool {
        let key = folding.key(name);
        self.buckets
            .get(&key)
            .is_some_and(|bucket| !bucket.is_empty())
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }
}
