//! Summary-flag bitmask and O(1) query helpers for [`WcState`].

use std::path::Path;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::EntryKind;

use super::{PathState, WcState};
use crate::wc::portable::{intrinsic_portability_summary, root_base_units, MAX_PATH_CHARS};
use crate::wc::tree::TreeStats;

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
        self.summary_flags & Self::FLAG_HAS_SUBMODULES != 0
    }

    /// Whether the bound `base_tree` has conflict entries.
    pub fn has_conflicts(&self) -> bool {
        self.summary_flags & Self::FLAG_HAS_CONFLICTS != 0
    }

    /// Whether `summary_flags` includes the extended summary validity marker.
    pub fn has_extended_summary(&self) -> bool {
        self.summary_flags & Self::FLAG_EXTENDED_SUMMARY != 0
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

    /// Computes summary flags from `self.records` combined with `has_empty_dirs`.
    pub fn summary_flags_from_records(&self, has_empty_dirs: bool) -> u64 {
        let mut flags = Self::FLAG_EXTENDED_SUMMARY
            | if has_empty_dirs {
                Self::FLAG_HAS_EMPTY_DIRS
            } else {
                0
            };
        for rec in self.records.values() {
            match &rec.state {
                PathState::Unmaterialized { .. } => flags |= Self::FLAG_HAS_UNMATERIALIZED,
                PathState::Pending { .. } => flags |= Self::FLAG_HAS_PENDING,
                _ => {}
            }
            if let Some((kind, _)) = rec.state.entry_ref() {
                match kind {
                    EntryKind::Submodule => flags |= Self::FLAG_HAS_SUBMODULES,
                    EntryKind::Conflict => flags |= Self::FLAG_HAS_CONFLICTS,
                    _ => {}
                }
            }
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
}
