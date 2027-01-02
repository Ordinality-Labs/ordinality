//! Counted visited-entry tracker for working-copy scans.
//!
//! When [`OldTree::State`] is active, `old` and `old_state.records` share the
//! exact same index space of length `N`, so both bitmaps are packed into a
//! single `Vec<u8>` (bit 0 for `old`, bit 1 for `records`) to halve memory
//! usage. When [`OldTree::Flattened`] is active, separate `Vec<bool>` bitmaps
//! are used because `old` and `old_state.records` have independent lengths and
//! index spaces.
//!
//! Exact `visited_old_count` and `visited_records_count` counters are
//! maintained on every `false -> true` and `true -> false` transition so
//! post-walk deletion and special-state loops can short-circuit in `O(1)` when
//! all entries or records were visited.

use std::ops::Range;

use super::old_tree::OldTree;

const OLD_BIT: u8 = 1 << 0;
const RECORD_BIT: u8 = 1 << 1;

#[cfg(test)]
std::thread_local! {
    static UNVISITED_OLD_SWEEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static ADD_BACK_RECORD_SWEEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn reset_unvisited_old_sweeps() {
    UNVISITED_OLD_SWEEPS.with(|c| c.set(0));
}

#[cfg(test)]
pub(super) fn unvisited_old_sweeps() -> usize {
    UNVISITED_OLD_SWEEPS.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(super) fn note_add_back_record_sweep() {
    ADD_BACK_RECORD_SWEEPS.with(|c| c.set(c.get().saturating_add(1)));
}

#[cfg(test)]
pub(super) fn reset_add_back_record_sweeps() {
    ADD_BACK_RECORD_SWEEPS.with(|c| c.set(0));
}

#[cfg(test)]
pub(super) fn add_back_record_sweeps() -> usize {
    ADD_BACK_RECORD_SWEEPS.with(std::cell::Cell::get)
}

enum Storage {
    Packed(Vec<u8>),
    Separate { old: Vec<bool>, records: Vec<bool> },
}

pub(super) struct VisitedTracker {
    storage: Storage,
    visited_old_count: usize,
    visited_records_count: usize,
}

impl VisitedTracker {
    /// Creates a new tracker sized for `old` and `records_len`.
    ///
    /// Uses packed storage (1 byte per index, 2 independent bits) when
    /// `OldTree::State` is active and `old.len() == records_len`.
    pub(super) fn new(old: OldTree<'_>, records_len: usize) -> Self {
        let storage = match old {
            OldTree::State(_) if old.len() == records_len => {
                Storage::Packed(vec![0u8; records_len])
            }
            _ => Storage::Separate {
                old: vec![false; old.len()],
                records: vec![false; records_len],
            },
        };
        Self {
            storage,
            visited_old_count: 0,
            visited_records_count: 0,
        }
    }

    pub(super) fn old_len(&self) -> usize {
        match &self.storage {
            Storage::Packed(bits) => bits.len(),
            Storage::Separate { old, .. } => old.len(),
        }
    }

    pub(super) fn records_len(&self) -> usize {
        match &self.storage {
            Storage::Packed(bits) => bits.len(),
            Storage::Separate { records, .. } => records.len(),
        }
    }

    #[inline]
    pub(super) fn is_old_visited(&self, idx: usize) -> bool {
        match &self.storage {
            Storage::Packed(bits) => bits.get(idx).is_some_and(|&b| (b & OLD_BIT) != 0),
            Storage::Separate { old, .. } => old.get(idx).copied().unwrap_or(false),
        }
    }

    #[inline]
    pub(super) fn is_record_visited(&self, idx: usize) -> bool {
        match &self.storage {
            Storage::Packed(bits) => bits.get(idx).is_some_and(|&b| (b & RECORD_BIT) != 0),
            Storage::Separate { records, .. } => records.get(idx).copied().unwrap_or(false),
        }
    }

    #[inline]
    pub(super) fn all_old_visited(&self) -> bool {
        self.visited_old_count == self.old_len()
    }

    #[inline]
    pub(super) fn all_records_visited(&self) -> bool {
        self.visited_records_count == self.records_len()
    }

    #[inline]
    pub(super) fn any_old_visited(&self) -> bool {
        self.visited_old_count > 0
    }

    #[inline]
    pub(super) fn unvisited_records_count(&self) -> usize {
        self.records_len()
            .saturating_sub(self.visited_records_count)
    }

    pub(super) fn any_old_visited_in(&self, range: Range<usize>) -> bool {
        if self.visited_old_count == 0 {
            return false;
        }
        match &self.storage {
            Storage::Packed(bits) => bits
                .get(range)
                .is_some_and(|slice| slice.iter().any(|&b| (b & OLD_BIT) != 0)),
            Storage::Separate { old, .. } => {
                old.get(range).is_some_and(|slice| slice.iter().any(|&v| v))
            }
        }
    }

    #[inline]
    pub(super) fn mark_old(&mut self, idx: usize) {
        match &mut self.storage {
            Storage::Packed(bits) => {
                if let Some(slot) = bits.get_mut(idx)
                    && (*slot & OLD_BIT) == 0
                {
                    *slot |= OLD_BIT;
                    self.visited_old_count = self.visited_old_count.saturating_add(1);
                }
            }
            Storage::Separate { old, .. } => {
                if let Some(slot) = old.get_mut(idx)
                    && !*slot
                {
                    *slot = true;
                    self.visited_old_count = self.visited_old_count.saturating_add(1);
                }
            }
        }
    }

    /// Marks `old[idx]` as unvisited. Returns `true` if it was previously visited.
    #[inline]
    pub(super) fn unmark_old(&mut self, idx: usize) -> bool {
        match &mut self.storage {
            Storage::Packed(bits) => {
                if let Some(slot) = bits.get_mut(idx)
                    && (*slot & OLD_BIT) != 0
                {
                    *slot &= !OLD_BIT;
                    self.visited_old_count = self.visited_old_count.saturating_sub(1);
                    return true;
                }
                false
            }
            Storage::Separate { old, .. } => {
                if let Some(slot) = old.get_mut(idx)
                    && *slot
                {
                    *slot = false;
                    self.visited_old_count = self.visited_old_count.saturating_sub(1);
                    return true;
                }
                false
            }
        }
    }

    #[inline]
    pub(super) fn mark_record(&mut self, idx: usize) {
        match &mut self.storage {
            Storage::Packed(bits) => {
                if let Some(slot) = bits.get_mut(idx)
                    && (*slot & RECORD_BIT) == 0
                {
                    *slot |= RECORD_BIT;
                    self.visited_records_count = self.visited_records_count.saturating_add(1);
                }
            }
            Storage::Separate { records, .. } => {
                if let Some(slot) = records.get_mut(idx)
                    && !*slot
                {
                    *slot = true;
                    self.visited_records_count = self.visited_records_count.saturating_add(1);
                }
            }
        }
    }

    #[inline]
    pub(super) fn unmark_record(&mut self, idx: usize) {
        match &mut self.storage {
            Storage::Packed(bits) => {
                if let Some(slot) = bits.get_mut(idx)
                    && (*slot & RECORD_BIT) != 0
                {
                    *slot &= !RECORD_BIT;
                    self.visited_records_count = self.visited_records_count.saturating_sub(1);
                }
            }
            Storage::Separate { records, .. } => {
                if let Some(slot) = records.get_mut(idx)
                    && *slot
                {
                    *slot = false;
                    self.visited_records_count = self.visited_records_count.saturating_sub(1);
                }
            }
        }
    }

    /// Marks both `old[old_idx]` and `records[rec_idx]` as visited, updating
    /// both counters accurately in a single byte touch when packed and aligned.
    #[inline]
    pub(super) fn mark_both(&mut self, old_idx: usize, rec_idx: usize) {
        match &mut self.storage {
            Storage::Packed(bits) if old_idx == rec_idx => {
                if let Some(slot) = bits.get_mut(old_idx) {
                    let prev = *slot;
                    if (prev & OLD_BIT) == 0 {
                        self.visited_old_count = self.visited_old_count.saturating_add(1);
                    }
                    if (prev & RECORD_BIT) == 0 {
                        self.visited_records_count = self.visited_records_count.saturating_add(1);
                    }
                    *slot = prev | OLD_BIT | RECORD_BIT;
                }
            }
            _ => {
                self.mark_old(old_idx);
                self.mark_record(rec_idx);
            }
        }
    }

    /// Invokes `f(idx)` for every unvisited `old` index in ascending order,
    /// returning in `O(1)` when all `old` entries were visited.
    pub(super) fn for_each_unvisited_old(&self, mut f: impl FnMut(usize)) {
        if self.all_old_visited() {
            return;
        }
        #[cfg(test)]
        UNVISITED_OLD_SWEEPS.with(|c| c.set(c.get().saturating_add(1)));
        match &self.storage {
            Storage::Packed(bits) => {
                for (idx, &b) in bits.iter().enumerate() {
                    if (b & OLD_BIT) == 0 {
                        f(idx);
                    }
                }
            }
            Storage::Separate { old, .. } => {
                for (idx, &v) in old.iter().enumerate() {
                    if !v {
                        f(idx);
                    }
                }
            }
        }
    }

    /// Invokes `f(idx)` for every unvisited `records` index in ascending order,
    /// returning in `O(1)` when all records were visited.
    pub(super) fn for_each_unvisited_record(&self, mut f: impl FnMut(usize)) {
        if self.all_records_visited() {
            return;
        }
        match &self.storage {
            Storage::Packed(bits) => {
                for (idx, &b) in bits.iter().enumerate() {
                    if (b & RECORD_BIT) == 0 {
                        f(idx);
                    }
                }
            }
            Storage::Separate { records, .. } => {
                for (idx, &v) in records.iter().enumerate() {
                    if !v {
                        f(idx);
                    }
                }
            }
        }
    }

    #[cfg(test)]
    pub(super) fn is_packed(&self) -> bool {
        matches!(self.storage, Storage::Packed(_))
    }

    #[cfg(test)]
    pub(super) fn visited_old_count(&self) -> usize {
        self.visited_old_count
    }

    #[cfg(test)]
    pub(super) fn visited_records_count(&self) -> usize {
        self.visited_records_count
    }
}
