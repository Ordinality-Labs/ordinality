//! Summary-flag bitmask and O(1) query helpers for [`WcState`].

use std::path::Path;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;

use super::{PathState, WcRecord, WcState};
use crate::wc::portable::{
    has_intrinsic_portability_issue_for_added, intrinsic_portability_summary, root_base_units,
    MAX_PATH_CHARS,
};
use crate::wc::tree::TreeStats;

#[cfg(any(test, debug_assertions))]
std::thread_local! {
    static SUMMARY_FULL_SCAN_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static FLAT_ENTRIES_RECORD_SCAN_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, debug_assertions))]
fn note_summary_full_scan() {
    SUMMARY_FULL_SCAN_COUNT.with(|c| c.set(c.get().saturating_add(1)));
}

#[cfg(any(test, debug_assertions))]
fn note_flat_entries_record_scan() {
    FLAT_ENTRIES_RECORD_SCAN_COUNT.with(|c| c.set(c.get().saturating_add(1)));
}

/// Resets the test-only `summary_flags_from_records` full-scan counter to zero.
#[cfg(any(test, debug_assertions))]
pub fn reset_summary_full_scan_count() {
    SUMMARY_FULL_SCAN_COUNT.with(|c| c.set(0));
}

/// Returns the number of full `summary_flags_from_records` scans recorded on
/// the current thread.
#[cfg(any(test, debug_assertions))]
pub fn summary_full_scan_count() -> usize {
    SUMMARY_FULL_SCAN_COUNT.with(std::cell::Cell::get)
}

/// Resets the test-only `can_derive_flat_entries` record-scan counter to zero.
#[cfg(any(test, debug_assertions))]
pub fn reset_flat_entries_record_scan_count() {
    FLAT_ENTRIES_RECORD_SCAN_COUNT.with(|c| c.set(0));
}

/// Returns the number of fallback `self.records.values()` scans in
/// `can_derive_flat_entries` recorded on the current thread.
#[cfg(any(test, debug_assertions))]
pub fn flat_entries_record_scan_count() -> usize {
    FLAT_ENTRIES_RECORD_SCAN_COUNT.with(std::cell::Cell::get)
}

fn record_special_flags(rec: &WcRecord) -> u64 {
    let mut flags = 0u64;
    match &rec.state {
        PathState::Unmaterialized { .. } => flags |= WcState::FLAG_HAS_UNMATERIALIZED,
        PathState::Pending { .. } => flags |= WcState::FLAG_HAS_PENDING,
        _ => {}
    }
    if let Some((kind, _)) = rec.state.entry_ref() {
        match kind {
            EntryKind::Submodule => flags |= WcState::FLAG_HAS_SUBMODULES,
            EntryKind::Conflict => flags |= WcState::FLAG_HAS_CONFLICTS,
            _ => {}
        }
    }
    flags
}

fn record_is_directory(rec: &WcRecord) -> bool {
    rec.state
        .entry_ref()
        .is_some_and(|(kind, _)| kind == EntryKind::Directory)
}

impl WcState {
    /// Summary flag: the bound `base_tree` contains opaque empty-directory markers.
    pub const FLAG_HAS_EMPTY_DIRS: u64 = 1 << 0;
    /// Summary flag: the bound `base_tree` contains submodule entries.
    pub const FLAG_HAS_SUBMODULES: u64 = 1 << 1;
    /// Summary flag: the bound `base_tree` contains conflict entries.
    pub const FLAG_HAS_CONFLICTS: u64 = 1 << 2;
    /// Summary flag: `records` contains [`PathState::Unmaterialized`] entries.
    pub const FLAG_HAS_UNMATERIALIZED: u64 = 1 << 3;
    /// Summary flag: `records` contains [`PathState::Pending`] entries.
    pub const FLAG_HAS_PENDING: u64 = 1 << 4;
    /// Summary flag: tracked tree paths contain a tree-intrinsic portability
    /// issue (Windows name problem, case clash, or empty/leading-slash path).
    pub const FLAG_HAS_PORTABILITY_ISSUES: u64 = 1 << 5;
    /// Summary flag: validity marker confirming that the extended summary flags
    /// (`FLAG_HAS_UNMATERIALIZED`, `FLAG_HAS_PENDING`,
    /// `FLAG_HAS_PORTABILITY_ISSUES`, and the max-path-length field) were
    /// computed for `records`.
    pub const FLAG_EXTENDED_SUMMARY: u64 = 1 << 6;
    /// Bit shift for the saturating 8-bit maximum tracked path byte length
    /// (`0..=255`, where `255` indicates `>= 255` bytes and requires a scan).
    const MAX_PATH_LEN_SHIFT: u32 = 16;
    /// Bitmask for the 8-bit maximum tracked path byte length field.
    const MAX_PATH_LEN_MASK: u64 = 0xFF << Self::MAX_PATH_LEN_SHIFT;
    /// Saturated sentinel in the max-path-length field (`>= 255` bytes).
    const MAX_PATH_LEN_SATURATED: usize = 0xFF;
    /// Bitmask of all defined summary flags.
    pub const KNOWN_SUMMARY_FLAGS: u64 = Self::FLAG_HAS_EMPTY_DIRS
        | Self::FLAG_HAS_SUBMODULES
        | Self::FLAG_HAS_CONFLICTS
        | Self::FLAG_HAS_UNMATERIALIZED
        | Self::FLAG_HAS_PENDING
        | Self::FLAG_HAS_PORTABILITY_ISSUES
        | Self::FLAG_EXTENDED_SUMMARY
        | Self::MAX_PATH_LEN_MASK;

    /// Whether the bound `base_tree` has opaque empty-directory markers.
    pub fn has_empty_dirs(&self) -> bool {
        self.summary_flags & Self::FLAG_HAS_EMPTY_DIRS != 0
    }

    /// Whether the bound `base_tree` has submodule entries.
    pub fn has_submodules(&self) -> bool {
        self.records.is_summary_dirty() || (self.summary_flags & Self::FLAG_HAS_SUBMODULES != 0)
    }

    /// Whether the bound `base_tree` has conflict entries.
    pub fn has_conflicts(&self) -> bool {
        self.records.is_summary_dirty() || (self.summary_flags & Self::FLAG_HAS_CONFLICTS != 0)
    }

    /// Whether `summary_flags` includes the extended summary validity marker.
    pub fn has_extended_summary(&self) -> bool {
        !self.records.is_summary_dirty() && (self.summary_flags & Self::FLAG_EXTENDED_SUMMARY != 0)
    }

    /// Whether `records` may contain [`PathState::Unmaterialized`] entries.
    ///
    /// Conservatively returns `true` when [`Self::FLAG_EXTENDED_SUMMARY`] is
    /// absent (legacy `.ord/wc-state`).
    pub fn has_unmaterialized(&self) -> bool {
        !self.has_extended_summary() || (self.summary_flags & Self::FLAG_HAS_UNMATERIALIZED != 0)
    }

    /// Whether `records` may contain [`PathState::Pending`] entries.
    ///
    /// Conservatively returns `true` when [`Self::FLAG_EXTENDED_SUMMARY`] is
    /// absent (legacy `.ord/wc-state`).
    pub fn has_pending(&self) -> bool {
        !self.has_extended_summary() || (self.summary_flags & Self::FLAG_HAS_PENDING != 0)
    }

    /// Whether `self.records` is synchronized with `tree` and can materialize
    /// its flattened entries directly without decoding any `Tree` objects.
    pub fn can_derive_flat_entries(&self, tree: &ObjectId) -> bool {
        if self.base_tree.as_ref() != Some(tree) || self.has_empty_dirs() {
            return false;
        }
        // `EntryKind::Directory` records can only exist in
        // `PathState::Unmaterialized` or `PathState::Pending`. When both
        // summary bits are known-clear (`FLAG_EXTENDED_SUMMARY` is set), no
        // directory record can exist and we can return in O(1).
        if !self.has_unmaterialized() && !self.has_pending() {
            return true;
        }
        #[cfg(any(test, debug_assertions))]
        note_flat_entries_record_scan();
        !self.records.values().any(record_is_directory)
    }

    /// Whether tracked paths may produce portability warnings under `root`.
    ///
    /// Conservatively returns `true` when [`Self::FLAG_EXTENDED_SUMMARY`] is
    /// absent, when any tree-intrinsic portability issue was recorded, when the
    /// maximum path length saturated at 255 bytes, or when joining the longest
    /// tracked path to `root` could exceed the 260-unit `MAX_PATH_CHARS` limit.
    pub fn may_have_portability_warnings(&self, root: &Path) -> bool {
        if !self.has_extended_summary()
            || (self.summary_flags & Self::FLAG_HAS_PORTABILITY_ISSUES != 0)
        {
            return true;
        }
        let max_len = usize::try_from(
            (self.summary_flags & Self::MAX_PATH_LEN_MASK) >> Self::MAX_PATH_LEN_SHIFT,
        )
        .unwrap_or(Self::MAX_PATH_LEN_SATURATED);
        if max_len >= Self::MAX_PATH_LEN_SATURATED {
            return true;
        }
        root_base_units(root).saturating_add(max_len) > MAX_PATH_CHARS
    }

    /// Binds (or clears) `base_tree` and its `summary_flags`, clearing `base_tree_stats`.
    pub fn set_base_tree(&mut self, base_tree: Option<ObjectId>, summary_flags: u64) {
        self.set_base_tree_with_stats(base_tree, summary_flags, None);
    }

    /// Binds (or clears) `base_tree`, `summary_flags`, and optional verified `base_tree_stats`.
    pub fn set_base_tree_with_stats(
        &mut self,
        base_tree: Option<ObjectId>,
        summary_flags: u64,
        base_tree_stats: Option<TreeStats>,
    ) {
        self.records.clear_summary_dirty();
        match base_tree {
            Some(tree) => {
                self.base_tree = Some(tree);
                self.summary_flags = summary_flags & Self::KNOWN_SUMMARY_FLAGS;
                self.base_tree_stats = base_tree_stats;
            }
            None => {
                self.base_tree = None;
                self.summary_flags = 0;
                self.base_tree_stats = None;
            }
        }
    }

    /// Returns the summary flags to encode for a bound `base_tree`,
    /// recomputing from `self.records` when out-of-band record mutations may
    /// have invalidated the cached bitmask.
    pub(crate) fn effective_summary_flags(&self) -> u64 {
        let flags = if self.records.is_summary_dirty() {
            self.summary_flags_from_records(self.has_empty_dirs())
        } else {
            self.summary_flags
        };
        flags & Self::KNOWN_SUMMARY_FLAGS
    }

    /// Computes summary flags from `self.records` combined with `has_empty_dirs`.
    pub fn summary_flags_from_records(&self, has_empty_dirs: bool) -> u64 {
        #[cfg(any(test, debug_assertions))]
        note_summary_full_scan();
        let mut flags = Self::FLAG_EXTENDED_SUMMARY
            | if has_empty_dirs {
                Self::FLAG_HAS_EMPTY_DIRS
            } else {
                0
            };
        for rec in self.records.values() {
            flags |= record_special_flags(rec);
        }
        let (has_portability_issues, max_path_len) = intrinsic_portability_summary(
            self.records
                .iter()
                .filter_map(|(path, rec)| rec.state.entry_ref().map(|_| path)),
        );
        if has_portability_issues {
            flags |= Self::FLAG_HAS_PORTABILITY_ISSUES;
        } else {
            let clamped = u64::try_from(max_path_len.min(Self::MAX_PATH_LEN_SATURATED))
                .unwrap_or(Self::MAX_PATH_LEN_SATURATED as u64);
            flags |= clamped << Self::MAX_PATH_LEN_SHIFT;
        }
        flags
    }

    /// Applies `(upserts, deletes)` to `self.records` and computes updated
    /// `summary_flags` for `has_empty_dirs`, updating incrementally from the
    /// record delta whenever `self.has_extended_summary()` is true and no
    /// previously active special flag bit may have cleared.
    ///
    /// Falls back to [`Self::summary_flags_from_records`] when:
    /// - `self` does not carry [`Self::FLAG_EXTENDED_SUMMARY`] (legacy
    ///   `.ord/wc-state` or unbound `base_tree`),
    /// - any deleted or replaced record carried a special bit (unmaterialized,
    ///   pending, submodule, conflict, or directory) that is no longer set on
    ///   its replacement, or
    /// - [`Self::FLAG_HAS_PORTABILITY_ISSUES`] was already set and a tracked
    ///   tree path was deleted or lost its tree entry.
    ///
    /// On normal-file deletions when no special bit clears, the 8-bit
    /// saturating `max_path_len` field is preserved as a conservative upper
    /// bound to avoid an O(N) rescan.
    pub fn apply_delta_and_update_summary_flags<'a>(
        &mut self,
        upserts: &'a [(Vec<u8>, WcRecord)],
        deletes: &[Vec<u8>],
        has_empty_dirs: bool,
    ) -> u64 {
        let records_changed = !upserts.is_empty() || !deletes.is_empty();
        if !self.has_extended_summary() {
            if records_changed {
                self.records.apply_delta_trusted(upserts, deletes);
            }
            return self.summary_flags_from_records(has_empty_dirs);
        }

        let mut flags = self.summary_flags & Self::KNOWN_SUMMARY_FLAGS;
        if has_empty_dirs {
            flags |= Self::FLAG_HAS_EMPTY_DIRS;
        } else {
            flags &= !Self::FLAG_HAS_EMPTY_DIRS;
        }

        if !records_changed {
            return flags;
        }

        let had_portability_issues = flags & Self::FLAG_HAS_PORTABILITY_ISSUES != 0;
        let mut needs_full_recompute = false;

        for path in deletes {
            if let Some(old_rec) = self.records.get(path.as_slice())
                && (record_special_flags(old_rec) != 0
                    || record_is_directory(old_rec)
                    || (had_portability_issues && old_rec.state.entry_ref().is_some()))
            {
                needs_full_recompute = true;
                break;
            }
        }

        let mut added_paths: Vec<&'a [u8]> = Vec::new();
        let mut added_max_len = 0usize;

        if !needs_full_recompute && !upserts.is_empty() {
            // Fast path when `upserts` has strictly ascending unique keys
            // (always true for `BTreeMap`-sourced deltas); otherwise
            // deduplicate keeping the last upsert per path to match
            // `WcRecords::apply_delta`.
            let strictly_sorted = upserts.windows(2).all(|w| {
                w.first()
                    .zip(w.get(1))
                    .is_some_and(|(a, b)| a.0.as_slice() < b.0.as_slice())
            });

            let mut inspect_upsert = |path: &'a [u8], new_rec: &WcRecord| {
                let old_rec = self.records.get(path);
                let old_special = old_rec.map_or(0, record_special_flags);
                let new_special = record_special_flags(new_rec);
                if (old_special & !new_special) != 0
                    || (old_rec.is_some_and(record_is_directory) && !record_is_directory(new_rec))
                {
                    needs_full_recompute = true;
                    return false;
                }
                flags |= new_special;

                let had_entry = old_rec.is_some_and(|r| r.state.entry_ref().is_some());
                let has_entry = new_rec.state.entry_ref().is_some();
                if had_entry && !has_entry {
                    if had_portability_issues {
                        needs_full_recompute = true;
                        return false;
                    }
                } else if !had_entry && has_entry {
                    added_paths.push(path);
                    added_max_len = added_max_len.max(path.len());
                }
                true
            };

            if strictly_sorted {
                for (path, new_rec) in upserts {
                    if !inspect_upsert(path.as_slice(), new_rec) {
                        break;
                    }
                }
            } else {
                let mut indexed: Vec<(usize, &[u8], &WcRecord)> = upserts
                    .iter()
                    .enumerate()
                    .map(|(i, (k, v))| (i, k.as_slice(), v))
                    .collect();
                indexed.sort_by(|a, b| a.1.cmp(b.1).then_with(|| a.0.cmp(&b.0)));
                let mut dedup: Vec<(&[u8], &WcRecord)> = Vec::with_capacity(indexed.len());
                for (_, k, v) in indexed {
                    if let Some(last) = dedup.last_mut()
                        && last.0 == k
                    {
                        last.1 = v;
                        continue;
                    }
                    dedup.push((k, v));
                }
                for (path, new_rec) in dedup {
                    if !inspect_upsert(path, new_rec) {
                        break;
                    }
                }
            }
        }

        self.records.apply_delta_trusted(upserts, deletes);

        if needs_full_recompute {
            return self.summary_flags_from_records(has_empty_dirs);
        }

        if !added_paths.is_empty() && !had_portability_issues {
            if has_intrinsic_portability_issue_for_added(&added_paths, &self.records) {
                flags |= Self::FLAG_HAS_PORTABILITY_ISSUES;
                flags &= !Self::MAX_PATH_LEN_MASK;
            } else {
                let cur_max = (flags & Self::MAX_PATH_LEN_MASK) >> Self::MAX_PATH_LEN_SHIFT;
                let added_clamped = u64::try_from(added_max_len.min(Self::MAX_PATH_LEN_SATURATED))
                    .unwrap_or(Self::MAX_PATH_LEN_SATURATED as u64);
                let new_max = cur_max.max(added_clamped);
                flags = (flags & !Self::MAX_PATH_LEN_MASK) | (new_max << Self::MAX_PATH_LEN_SHIFT);
            }
        }

        flags
    }
}
