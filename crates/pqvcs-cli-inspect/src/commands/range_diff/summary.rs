//! Reusable in-memory range-diff summary helpers for cross-command
//! orchestration (such as `ord pr check --compare` / `--predecessors`).

use std::collections::{HashMap, HashSet};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::{
    build_entries, load_revision_data, order_oldest_first, pair_revisions, render, PairStatus,
    RangeDiffEntry, RevisionData,
};
use crate::commands::file_diff::DEFAULT_CONTEXT_LINES;
use crate::commands::integrate::load_change;
use crate::commands::log::{warn_unreadable_key, Listing};
use crate::commands::RunContext;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::revset;
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::tree::TreeCache;

/// Summary of an inter-revision `Change_ID`-aware range comparison.
#[derive(Debug)]
pub struct RangeDiffSummary {
    left_revs: Vec<RevisionData>,
    right_revs: Vec<RevisionData>,
    entries: Vec<RangeDiffEntry>,
    /// Number of paired revisions with identical patches and descriptions.
    pub equal: usize,
    /// Number of paired revisions with modified patches or descriptions.
    pub modified: usize,
    /// Number of revisions present only in the old range.
    pub removed: usize,
    /// Number of revisions present only in the new range.
    pub added: usize,
}

impl RangeDiffSummary {
    /// Renders a compact human-readable range-diff summary (without patch hunks).
    pub fn render_text(&self, style: crate::term::Style) -> String {
        render::render_range_diff_text(
            &self.left_revs,
            &self.right_revs,
            &self.entries,
            false,
            false,
            style,
        )
    }

    /// Writes the range-diff entries and counts into a JSON object.
    pub fn write_json<S: crate::json::JsonSink>(&self, obj: &mut crate::json::JsonObject<'_, S>) {
        render::write_range_diff_json(obj, &self.left_revs, &self.right_revs, &self.entries, false);
    }
}

fn summarize_ordered_ranges(
    repo: &Repo,
    idx: &OpIndex,
    ctx: &RunContext,
    left_ids: &[ObjectId],
    right_ids: &[ObjectId],
    changes: &mut HashMap<ObjectId, Change>,
) -> Result<RangeDiffSummary, CliError> {
    let stored_view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "range-diff needs the init operation first",
    ))?;
    let stored_view =
        View::decode(&repo.store().get(stored_view_id)?).map_err(KernelError::from)?;
    let stored_wc = repo.workspace_working_copy(&stored_view)?;
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let mut listing = Listing::open_with_store_and_presentation(
        repo,
        &overlay,
        idx,
        |r| warn_unreadable_key(r, ctx),
        ctx.presentation(),
    )?;
    let mut tree_cache = TreeCache::new(&overlay);
    let mut left_revs = Vec::with_capacity(left_ids.len());
    for id in left_ids {
        left_revs.push(load_revision_data(
            &overlay,
            idx,
            &mut listing,
            &mut tree_cache,
            changes,
            stored_wc,
            stored_wc,
            false,
            id,
            DEFAULT_CONTEXT_LINES,
        )?);
    }
    let mut right_revs = Vec::with_capacity(right_ids.len());
    for id in right_ids {
        right_revs.push(load_revision_data(
            &overlay,
            idx,
            &mut listing,
            &mut tree_cache,
            changes,
            stored_wc,
            stored_wc,
            false,
            id,
            DEFAULT_CONTEXT_LINES,
        )?);
    }

    let left_keys: Vec<(ChangeId, &str, &[u8])> = left_revs
        .iter()
        .map(|r| {
            (
                r.change.id,
                r.normalized_patch.as_str(),
                r.change.description.as_slice(),
            )
        })
        .collect();
    let right_keys: Vec<(ChangeId, &str, &[u8])> = right_revs
        .iter()
        .map(|r| {
            (
                r.change.id,
                r.normalized_patch.as_str(),
                r.change.description.as_slice(),
            )
        })
        .collect();

    let raw_pairs = pair_revisions(&left_keys, &right_keys);
    let entries = build_entries(
        &left_revs,
        &right_revs,
        &raw_pairs,
        DEFAULT_CONTEXT_LINES,
        false,
    );
    let mut equal = 0usize;
    let mut modified = 0usize;
    let mut removed = 0usize;
    let mut added = 0usize;
    for entry in &entries {
        match entry.status {
            PairStatus::Equal => equal = equal.saturating_add(1),
            PairStatus::Modified => modified = modified.saturating_add(1),
            PairStatus::Removed => removed = removed.saturating_add(1),
            PairStatus::Added => added = added.saturating_add(1),
        }
    }
    Ok(RangeDiffSummary {
        left_revs,
        right_revs,
        entries,
        equal,
        modified,
        removed,
        added,
    })
}

/// Compares `old_revset` against `new_revset` in memory using `Change_ID` and
/// patch-similarity matching under the caller's read lock.
pub fn summarize_compare(
    repo: &Repo,
    idx: &OpIndex,
    ctx: &RunContext,
    old_revset: &str,
    new_revset: &str,
) -> Result<RangeDiffSummary, CliError> {
    let stored_view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "range-diff needs the init operation first",
    ))?;
    let stored_view =
        View::decode(&repo.store().get(stored_view_id)?).map_err(KernelError::from)?;
    let stored_wc = repo.workspace_working_copy(&stored_view)?;
    let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
    let mut listing = Listing::open_with_store_and_presentation(
        repo,
        &overlay,
        idx,
        |r| warn_unreadable_key(r, ctx),
        ctx.presentation(),
    )?;
    let mut changes = HashMap::new();
    let left_set = revset::resolve_set_with_cached(
        repo,
        &overlay,
        idx,
        Some(&stored_view),
        old_revset,
        &mut listing,
        &mut changes,
    )?;
    let right_set = revset::resolve_set_with_cached(
        repo,
        &overlay,
        idx,
        Some(&stored_view),
        new_revset,
        &mut listing,
        &mut changes,
    )?;
    let left_ordered = order_oldest_first(
        &overlay,
        idx,
        Some(stored_wc),
        &left_set,
        None,
        &mut changes,
    )?;
    let right_ordered = order_oldest_first(
        &overlay,
        idx,
        Some(stored_wc),
        &right_set,
        None,
        &mut changes,
    )?;
    summarize_ordered_ranges(repo, idx, ctx, &left_ordered, &right_ordered, &mut changes)
}

/// Compares revisions in `revisions` against their first predecessors in
/// `Change.predecessors`. Returns `Ok(None)` when none of the revisions record
/// a predecessor.
pub fn summarize_predecessors(
    repo: &Repo,
    idx: &OpIndex,
    ctx: &RunContext,
    revisions: &HashSet<ObjectId>,
) -> Result<Option<RangeDiffSummary>, CliError> {
    if revisions.is_empty() {
        return Ok(None);
    }
    let stored_view_id = idx.current_view().ok_or(KernelError::InvalidParams(
        "range-diff needs the init operation first",
    ))?;
    let stored_view =
        View::decode(&repo.store().get(stored_view_id)?).map_err(KernelError::from)?;
    let stored_wc = repo.workspace_working_copy(&stored_view)?;
    let mut changes = HashMap::new();
    let ordered = order_oldest_first(
        repo.store(),
        idx,
        Some(stored_wc),
        revisions,
        None,
        &mut changes,
    )?;

    let mut left_ids = Vec::new();
    let mut right_ids = Vec::new();
    for id in &ordered {
        let change = match changes.get(id) {
            Some(change) => change,
            None => {
                let loaded = load_change(repo.store(), id)?;
                changes.entry(id.clone()).or_insert(loaded)
            }
        };
        if let Some(pred) = change.predecessors.first() {
            left_ids.push(pred.clone());
            right_ids.push(id.clone());
        }
    }
    if left_ids.is_empty() {
        return Ok(None);
    }
    Ok(Some(summarize_ordered_ranges(
        repo,
        idx,
        ctx,
        &left_ids,
        &right_ids,
        &mut changes,
    )?))
}
