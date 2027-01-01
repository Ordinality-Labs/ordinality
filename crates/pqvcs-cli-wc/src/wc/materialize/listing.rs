use std::collections::HashMap;

use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::error::CliError;

use crate::wc::checkout::{ancestors, split_last};
use crate::wc::portable::NameFolding;

use super::Materializer;

/// Classification of a candidate entry name within a [`FoldedListing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FoldedMatch {
    /// An entry with the exact byte-for-byte name exists in the directory.
    Exact,
    /// No exact match exists, but at least one differently-spelled sibling
    /// shares the same folded key.
    FoldedSibling,
    /// No entry in the directory shares the folded key.
    Absent,
}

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

    pub(super) fn lookup_match(&self, folding: NameFolding, name: &[u8]) -> FoldedMatch {
        let key = folding.key(name);
        match self.buckets.get(&key) {
            Some(bucket) if !bucket.is_empty() => {
                if bucket.iter().any(|existing| existing.as_slice() == name) {
                    FoldedMatch::Exact
                } else {
                    FoldedMatch::FoldedSibling
                }
            }
            _ => FoldedMatch::Absent,
        }
    }

    pub(super) fn contains_exact(&self, folding: NameFolding, name: &[u8]) -> bool {
        self.lookup_match(folding, name) == FoldedMatch::Exact
    }

    #[cfg(test)]
    pub(super) fn has_folded_sibling(&self, folding: NameFolding, name: &[u8]) -> bool {
        self.lookup_match(folding, name) != FoldedMatch::Absent
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }
}

impl<'a> Materializer<'a> {
    /// Returns whether every component of directory path `dir` exists on disk
    /// with exact byte-for-byte spelling, caching verified ancestor directories
    /// in `self.exact_dirs` for O(1) subsequent lookups.
    pub(super) fn ensure_exact_dir_spelling(&mut self, dir: &[u8]) -> Result<bool, CliError> {
        if dir.is_empty() || self.exact_dirs.contains(dir) {
            return Ok(true);
        }
        let folding = self.folding;
        for anc in ancestors(dir).chain(std::iter::once(dir)) {
            if self.exact_dirs.contains(anc) {
                continue;
            }
            let (parent, comp) = split_last(anc);
            if let Some(names) = self.ensure_listing(parent)? {
                if !names.contains_exact(folding, comp) {
                    return Ok(false);
                }
                self.exact_dirs.insert(anc.to_vec());
            }
        }
        Ok(true)
    }

    /// Returns whether every component of `rel` exists on disk with exact
    /// byte-for-byte spelling (never matching a case- or normalization-folded
    /// sibling).
    pub(super) fn exact_spelling_exists(&mut self, rel: &[u8]) -> Result<bool, CliError> {
        let (parent, leaf) = split_last(rel);
        if !self.ensure_exact_dir_spelling(parent)? {
            return Ok(false);
        }
        let folding = self.folding;
        let Some(names) = self.ensure_listing(parent)? else {
            return Ok(true);
        };
        Ok(names.lookup_match(folding, leaf) == FoldedMatch::Exact)
    }

    /// Returns whether `rel`'s parent directory on disk already contains a
    /// folded-name sibling matching `rel`'s leaf under `self.folding`.
    ///
    /// Called only when `self.folding.any()` is true and
    /// `exact_spelling_exists(rel)` is false so a differently-spelled sibling
    /// directory or file is never overwritten or silently collided with.
    #[cfg(test)]
    pub(super) fn folded_sibling_exists(&mut self, rel: &[u8]) -> Result<bool, CliError> {
        let folding = self.folding;
        let (parent, leaf) = split_last(rel);
        let Some(names) = self.ensure_listing(parent)? else {
            return Ok(false);
        };
        Ok(names.has_folded_sibling(folding, leaf))
    }

    pub(super) fn note_created_listing(&mut self, rel: &[u8]) {
        if self.listings.is_empty() {
            return;
        }
        let (parent, leaf) = split_last(rel);
        if let Some(Some(names)) = self.listings.get_mut(parent) {
            names.insert(self.folding, leaf);
        }
    }

    pub(super) fn note_removed_listing(&mut self, rel: &[u8], is_dir: bool) {
        if is_dir && !self.exact_dirs.is_empty() {
            self.exact_dirs.retain(|k| {
                k.as_slice() != rel
                    && !(k.len() > rel.len()
                        && k.starts_with(rel)
                        && k.get(rel.len()) == Some(&b'/'))
            });
        }
        if self.listings.is_empty() {
            return;
        }
        let (parent, leaf) = split_last(rel);
        if let Some(Some(names)) = self.listings.get_mut(parent) {
            names.remove(self.folding, leaf);
        }
        if is_dir {
            self.listings.retain(|k, _| {
                k.as_slice() != rel
                    && !(k.len() > rel.len()
                        && k.starts_with(rel)
                        && k.get(rel.len()) == Some(&b'/'))
            });
        }
    }

    /// Prepares `rel` for overwriting in [`Self::write_entry`].
    ///
    /// When `self.folding.any()` is true, verifies exact on-disk spelling via
    /// [`Self::ensure_exact_dir_spelling`] and [`FoldedListing::lookup_match`]
    /// before removing `rel` so a differently-spelled sibling directory (such
    /// as a submodule checkout) is never recursively deleted.
    pub(super) fn prepare_write_target(&mut self, rel: &[u8]) -> Result<(), CliError> {
        if self.folding.any() {
            let (parent, leaf) = split_last(rel);
            let parent_exact = self.ensure_exact_dir_spelling(parent)?;
            let folding = self.folding;
            let Some(names) = self.ensure_listing(parent)? else {
                return if parent_exact {
                    self.remove_path_if_exists(rel)
                } else {
                    Ok(())
                };
            };
            let matched = names.lookup_match(folding, leaf);
            if parent_exact {
                return match matched {
                    FoldedMatch::Exact => self.remove_path_if_exists(rel),
                    FoldedMatch::FoldedSibling => Err(CliError::Bisect(format!(
                        "refusing to overwrite folded sibling path '{}'",
                        escape(rel)
                    ))),
                    FoldedMatch::Absent => Ok(()),
                };
            }
            if matched != FoldedMatch::Absent {
                return Err(CliError::Bisect(format!(
                    "refusing to overwrite folded sibling path '{}'",
                    escape(rel)
                )));
            }
            return Ok(());
        }
        self.remove_path_if_exists(rel)
    }
}
