use std::cmp::Ordering;

use pqvcs_kernel::{DecodeError, KernelError};

use crate::error::CliError;

use super::super::{TreeStats, MAX_DEPTH, MAX_ENTRIES, MAX_PATH_BYTES};

/// Exact additive entry-count, path-byte, and depth-bound delta computed along
/// modified ancestor paths during delta-validated [`super::TreeCache::patch_tree`]
/// and [`super::TreeCache::splice`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) struct StatsDelta {
    added_entries: u128,
    removed_entries: u128,
    added_path_bytes: u128,
    removed_path_bytes: u128,
    max_added_depth: usize,
    max_added_depth_exact: bool,
    max_removed_depth: usize,
}

impl Default for StatsDelta {
    fn default() -> Self {
        Self {
            added_entries: 0,
            removed_entries: 0,
            added_path_bytes: 0,
            removed_path_bytes: 0,
            max_added_depth: 0,
            max_added_depth_exact: true,
            max_removed_depth: 0,
        }
    }
}

impl StatsDelta {
    pub(in super::super) fn add_entry(&mut self, name_len: usize, child: Option<TreeStats>) {
        let l = u128::try_from(name_len).unwrap_or(u128::MAX);
        self.added_entries = self.added_entries.saturating_add(1);
        self.added_path_bytes = self.added_path_bytes.saturating_add(l);
        if let Some(c) = child {
            let ce = u128::try_from(c.entries).unwrap_or(u128::MAX);
            let cpb = u128::try_from(c.path_bytes).unwrap_or(u128::MAX);
            self.added_entries = self.added_entries.saturating_add(ce);
            self.added_path_bytes = self
                .added_path_bytes
                .saturating_add(ce.saturating_mul(l.saturating_add(1)))
                .saturating_add(cpb);
            let d = c.max_depth.saturating_add(1);
            match d.cmp(&self.max_added_depth) {
                Ordering::Greater => {
                    self.max_added_depth = d;
                    self.max_added_depth_exact = c.max_depth_exact;
                }
                Ordering::Equal => {
                    self.max_added_depth_exact = self.max_added_depth_exact || c.max_depth_exact;
                }
                Ordering::Less => {}
            }
        }
    }

    pub(in super::super) fn remove_entry(&mut self, name_len: usize, child: Option<TreeStats>) {
        let l = u128::try_from(name_len).unwrap_or(u128::MAX);
        self.removed_entries = self.removed_entries.saturating_add(1);
        self.removed_path_bytes = self.removed_path_bytes.saturating_add(l);
        if let Some(c) = child {
            let ce = u128::try_from(c.entries).unwrap_or(u128::MAX);
            let cpb = u128::try_from(c.path_bytes).unwrap_or(u128::MAX);
            self.removed_entries = self.removed_entries.saturating_add(ce);
            self.removed_path_bytes = self
                .removed_path_bytes
                .saturating_add(ce.saturating_mul(l.saturating_add(1)))
                .saturating_add(cpb);
            let d = c.max_depth.saturating_add(1);
            if d > self.max_removed_depth {
                self.max_removed_depth = d;
            }
        }
    }

    pub(in super::super) fn lift_child(
        &mut self,
        name_len: usize,
        child: Self,
        dir_kept: bool,
        dir_pruned: bool,
    ) {
        let prefix_step = u128::try_from(name_len)
            .unwrap_or(u128::MAX)
            .saturating_add(1);
        self.added_entries = self.added_entries.saturating_add(child.added_entries);
        self.added_path_bytes = self
            .added_path_bytes
            .saturating_add(child.added_path_bytes)
            .saturating_add(child.added_entries.saturating_mul(prefix_step));
        self.removed_entries = self.removed_entries.saturating_add(child.removed_entries);
        self.removed_path_bytes = self
            .removed_path_bytes
            .saturating_add(child.removed_path_bytes)
            .saturating_add(child.removed_entries.saturating_mul(prefix_step));
        if dir_kept {
            let d = child.max_added_depth.saturating_add(1);
            match d.cmp(&self.max_added_depth) {
                Ordering::Greater => {
                    self.max_added_depth = d;
                    self.max_added_depth_exact = child.max_added_depth_exact;
                }
                Ordering::Equal => {
                    self.max_added_depth_exact =
                        self.max_added_depth_exact || child.max_added_depth_exact;
                }
                Ordering::Less => {}
            }
            if child.max_removed_depth > 0 {
                let rd = child.max_removed_depth.saturating_add(1);
                if rd > self.max_removed_depth {
                    self.max_removed_depth = rd;
                }
            }
        } else if dir_pruned {
            let rd = child.max_removed_depth.saturating_add(1);
            if rd > self.max_removed_depth {
                self.max_removed_depth = rd;
            }
        }
    }

    pub(in super::super) fn apply_to(self, base: TreeStats) -> Result<TreeStats, CliError> {
        let exceeded = |field| KernelError::from(DecodeError::InvalidValue { field });
        if self.max_added_depth >= MAX_DEPTH {
            return Err(exceeded("working-copy tree depth limit").into());
        }
        let base_entries = u128::try_from(base.entries).unwrap_or(u128::MAX);
        let base_path_bytes = u128::try_from(base.path_bytes).unwrap_or(u128::MAX);
        let new_entries_u128 = base_entries
            .saturating_add(self.added_entries)
            .checked_sub(self.removed_entries)
            .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
        let new_entries = usize::try_from(new_entries_u128)
            .ok()
            .filter(|&n| n <= MAX_ENTRIES)
            .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
        let new_path_bytes_u128 = base_path_bytes
            .saturating_add(self.added_path_bytes)
            .checked_sub(self.removed_path_bytes)
            .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        let new_path_bytes = usize::try_from(new_path_bytes_u128)
            .ok()
            .filter(|&n| n <= MAX_PATH_BYTES)
            .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        let (max_depth, max_depth_exact) = if new_entries == 0 {
            (0, true)
        } else if self.max_added_depth >= base.max_depth {
            (
                self.max_added_depth,
                self.max_added_depth_exact || self.max_added_depth == 0,
            )
        } else if self.max_removed_depth < base.max_depth {
            (base.max_depth, base.max_depth_exact || base.max_depth == 0)
        } else {
            (base.max_depth, base.max_depth == 0)
        };
        Ok(TreeStats {
            entries: new_entries,
            path_bytes: new_path_bytes,
            max_depth,
            max_depth_exact,
        })
    }
}
