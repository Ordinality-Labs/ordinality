//! Shared blast-radius measurement, headroom calculation, and read-only live
//! diff telemetry for delegated agent runs.
//!
//! Used by both close-time enforcement (`ord agent` run close) and read-only
//! live inspection (`ord agent policy`, `ord context`) so reported file, line,
//! and byte counts never drift.

use std::collections::BTreeSet;
use std::time::Duration;

use pqvcs_kernel::chunk::open_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::commands::diff_core::{diff_path_entries, is_regular_file};
use crate::commands::file_diff::DEFAULT_CONTEXT_LINES;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::prefs::{AgentDuration, BlastRadiusBudget};
use crate::repo::Repo;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store_for_status;
use crate::wc::state::Entry;
use crate::wc::tree::TreeCache;

/// Measured working-copy diff size between two repository trees.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BlastRadiusMeasurement {
    /// Number of changed files.
    pub files: u64,
    /// Total added and deleted lines across regular text files.
    pub lines: u64,
    /// Total diff byte size (patch bytes for text files, before + after file length for binary files).
    pub bytes: u64,
}

/// Remaining blast-radius headroom for each configured cap (`None` = unbounded).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BlastRadiusHeadroom {
    /// Remaining changed files permitted before breaching `max_files` (`None` = unbounded).
    pub files: Option<u64>,
    /// Remaining added/deleted lines permitted before breaching `max_lines` (`None` = unbounded).
    pub lines: Option<u64>,
    /// Remaining diff bytes permitted before breaching `max_bytes` (`None` = unbounded).
    pub bytes: Option<u64>,
}

impl BlastRadiusMeasurement {
    /// Returns `true` when any configured cap in `budget` is exceeded.
    pub fn exceeds(self, budget: BlastRadiusBudget) -> bool {
        budget.max_files.is_some_and(|limit| self.files > limit)
            || budget.max_lines.is_some_and(|limit| self.lines > limit)
            || budget.max_bytes.is_some_and(|limit| self.bytes > limit)
    }

    /// Computes remaining headroom for each configured cap in `budget` using
    /// saturating subtraction (`None` when the corresponding cap is unbounded).
    pub fn headroom(self, budget: BlastRadiusBudget) -> BlastRadiusHeadroom {
        BlastRadiusHeadroom {
            files: budget.max_files.map(|cap| cap.saturating_sub(self.files)),
            lines: budget.max_lines.map(|cap| cap.saturating_sub(self.lines)),
            bytes: budget.max_bytes.map(|cap| cap.saturating_sub(self.bytes)),
        }
    }
}

fn entry_file_len(store: &dyn ObjectStore, entry: Option<&Entry>) -> Result<u64, CliError> {
    let Some(entry) = entry else {
        return Ok(0);
    };
    if !is_regular_file(entry.kind) {
        return Ok(0);
    }
    let reader = open_file(store, &entry.target)?;
    Ok(reader.total_length())
}

/// Measures changed files, added/deleted lines across regular text files, and
/// total diff byte size between `before_tree` and `after_tree` in `store`.
pub fn measure_tree_diff_blast_radius(
    store: &dyn ObjectStore,
    before_tree: &ObjectId,
    after_tree: &ObjectId,
) -> Result<BlastRadiusMeasurement, CliError> {
    if before_tree == after_tree {
        return Ok(BlastRadiusMeasurement::default());
    }
    let mut changed_paths = BTreeSet::new();
    let mut tree_cache = TreeCache::new(store);
    tree_cache.diff_paths_into(before_tree, after_tree, &mut changed_paths)?;
    if changed_paths.is_empty() {
        return Ok(BlastRadiusMeasurement::default());
    }

    let mut files: u64 = 0;
    let mut lines: u64 = 0;
    let mut bytes: u64 = 0;
    for path in &changed_paths {
        let before = tree_cache.flat_entry_at(before_tree, path)?;
        let after = tree_cache.flat_entry_at(after_tree, path)?;
        if before == after {
            continue;
        }
        files = files.saturating_add(1);
        let diff = diff_path_entries(
            store,
            path,
            before.as_ref(),
            after.as_ref(),
            DEFAULT_CONTEXT_LINES,
            true,
        )?;
        let ins = u64::try_from(diff.insertions.unwrap_or(0)).unwrap_or(u64::MAX);
        let del = u64::try_from(diff.deletions.unwrap_or(0)).unwrap_or(u64::MAX);
        lines = lines.saturating_add(ins).saturating_add(del);
        if diff.binary {
            let before_len = entry_file_len(store, before.as_ref())?;
            let after_len = entry_file_len(store, after.as_ref())?;
            bytes = bytes.saturating_add(before_len).saturating_add(after_len);
        } else {
            let patch_len =
                u64::try_from(diff.patch.as_deref().map_or(0, str::len)).unwrap_or(u64::MAX);
            bytes = bytes.saturating_add(patch_len);
        }
    }

    Ok(BlastRadiusMeasurement {
        files,
        lines,
        bytes,
    })
}

/// Computes live working-copy blast-radius consumption against the current
/// persisted view using a strictly read-only [`ScanOverlayStore`] scan.
pub fn measure_live_blast_radius(
    repo: &Repo,
    idx: &OpIndex,
) -> Result<BlastRadiusMeasurement, CliError> {
    let Some(before_view_id) = idx.current_view() else {
        return Ok(BlastRadiusMeasurement::default());
    };
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let scan = scan_revision_with_store_for_status(repo, idx, &overlay)?;
    let Some((new_view, _)) = scan.changed else {
        return Ok(BlastRadiusMeasurement::default());
    };
    let before_view = View::decode(&overlay.get(before_view_id)?).map_err(KernelError::from)?;
    let before_wc = repo.workspace_working_copy(&before_view)?;
    let after_wc = repo.workspace_working_copy(&new_view)?;
    let before_change = Change::decode(&overlay.get(before_wc)?).map_err(KernelError::from)?;
    let after_change = Change::decode(&overlay.get(after_wc)?).map_err(KernelError::from)?;
    measure_tree_diff_blast_radius(&overlay, &before_change.tree, &after_change.tree)
}

/// Formats a remaining agent delegation TTL in milliseconds concisely.
pub fn format_remaining_ttl(remaining_ms: u64) -> String {
    if remaining_ms == 0 {
        return "0s".to_owned();
    }
    if remaining_ms < 1_000 {
        return AgentDuration::format(Duration::from_millis(remaining_ms));
    }
    AgentDuration::format(Duration::from_secs(
        remaining_ms.checked_div(1_000).unwrap_or(0),
    ))
}

#[cfg(test)]
mod tests;
