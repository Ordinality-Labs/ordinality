//! Read-only path-scoped working-copy scan path for `ord diff <path>` and
//! `ord show @ <path>`.
//!
//! Flattens only the scoped subtree of `base_tree`, loads only scoped
//! `.ord/wc-state` records, allocates tracking state proportional to scoped
//! entries, patches only `entry_delta` via [`TreeCache::patch_tree`], and
//! skips `preserve_unscoped()` and `finalize_state_delta()`.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::GitWcRules;
use pqvcs_kernel::chunk::ChunkerParams;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::wc::ignore::IgnoreRules;
use crate::wc::portable::portability_warnings_for_added;
use crate::wc::state::{FlatEntries, WcState};
use crate::wc::tree::{EmptyDirs, TreeCache};

use super::helpers::{build_watch_seen, RevisionScan, SnapshotReport, Warning};
use super::input::ScanInput;
use super::old_tree::{collect_added_paths, store_changed_view, OldTree};
use super::parallel;
use super::paths::resolve_include_path;
use super::Scan;

/// Read-only scoped working-copy scan used when `path_scope` is non-empty and
/// the caller never persists `RevisionScan.state`.
pub(super) fn scan_revision_read_only_scoped(
    repo: &Repo,
    idx: &OpIndex,
    explicit_view: Option<(&ObjectId, &View)>,
    include: &[Vec<u8>],
    path_scope: &[Vec<u8>],
    scan_store: &dyn ObjectStore,
    git_rules: GitWcRules,
) -> Result<RevisionScan, CliError> {
    let started = SystemClock.now();
    let view = match explicit_view {
        Some((_, view)) => view.clone(),
        None => {
            let view_id = idx
                .current_view()
                .cloned()
                .ok_or(KernelError::InvalidParams(
                    "snapshot needs the init operation first",
                ))?;
            View::decode(&scan_store.get(&view_id)?).map_err(KernelError::from)?
        }
    };
    let (ws_rev, local_wc_rev) =
        super::helpers::checked_workspace_working_copy_with_wc_rev(repo, &view)?;
    let old_rev = Change::decode(&scan_store.get(&ws_rev)?).map_err(KernelError::from)?;
    let base_tree_id = &old_rev.tree;

    let folding = repo.config().name_folding();
    let resolved_include: Vec<Vec<u8>> = if folding.any() {
        include
            .iter()
            .map(|p| resolve_include_path(repo.root(), p, folding))
            .collect()
    } else {
        include.to_vec()
    };
    let normalized_scope = path_scope.to_vec();
    let scope_folded: Vec<Vec<u8>> = if folding.any() {
        normalized_scope
            .iter()
            .map(|p| folding.path_key(p))
            .collect()
    } else {
        Vec::new()
    };

    let mut tree_cache = TreeCache::new(scan_store);
    tree_cache.load_local_stats(repo);
    let mut old = FlatEntries::new();
    let mut opaque = Vec::new();
    // Descend only along `path_scope` so sibling directory trees are never decoded.
    tree_cache.flatten_entries_scoped(
        base_tree_id,
        &normalized_scope,
        folding,
        &mut old,
        Some(&mut opaque),
        EmptyDirs::Keep,
    )?;

    // Load only scoped `.ord/wc-state` records (preserving exact handling for
    // `Unmaterialized`, `Pending`, `SymlinkAsFile`, and `ConflictWritten`
    // records plus `is_fresh` stat-cache hits inside `path_scope`).
    let old_state =
        WcState::load_scoped_optional(repo, &normalized_scope, folding)?.unwrap_or_default();
    if old_state.base_tree.as_ref() == Some(base_tree_id)
        && let Some(stats) = old_state.base_tree_stats
    {
        if !old_state.has_conflicts() {
            tree_cache.seed_clean_subtree(base_tree_id.clone(), stats);
        } else {
            tree_cache.seed_stats(base_tree_id.clone(), stats);
        }
    }

    let skip_paths: BTreeSet<Vec<u8>> = git_rules.sparse.iter().cloned().collect();
    let skip_folded: BTreeSet<Vec<u8>> = if folding.any() {
        git_rules
            .sparse
            .iter()
            .map(|p| folding.path_key(p))
            .collect()
    } else {
        BTreeSet::new()
    };
    let kept = git_rules.sparse;
    let watch_seen = build_watch_seen(&opaque, &old, &old_state);

    let input = ScanInput {
        max_new: repo.config().max_new_file_size,
        include: &resolved_include,
        path_scope: normalized_scope,
        scope_folded,
        old: OldTree::Flattened(&old),
        old_state: &old_state,
        started,
        symlinks_as_files: git_rules.symlinks_as_files,
        folding,
        skip_paths,
        skip_folded,
        watch_seen,
        #[cfg(test)]
        lookup_binary_searches: std::sync::atomic::AtomicUsize::new(0),
    };
    let mut scan = Scan {
        batch: scan_store,
        alg: repo.config().hash,
        params: ChunkerParams::default(),
        input: &input,
        rules: IgnoreRules::with_ignore_case(git_rules.ignore_case),
        visited_old: vec![false; old.len()],
        entry_delta: BTreeMap::new(),
        visited_records: vec![false; old_state.records.len()],
        upserts: BTreeMap::new(),
        gains_freshness: false,
        seen: HashSet::new(),
        kept,
        small_batch: Vec::new(),
        small_batch_bytes: 0,
        read_buf: Vec::new(),
        report: SnapshotReport::default(),
    };

    let excludes_read = scan.add_excludes(repo.root(), repo.dir(), git_rules.excludes.as_deref());
    if excludes_read {
        scan.walk_root(repo.root(), false, None, parallel::PARALLEL_MIN_ENTRIES)?;
        scan.flush_small_batch()?;
    }
    // `old` and `old_state` already contain only in-scope entries, so
    // `preserve_unscoped()` is unnecessary.
    scan.add_back(&opaque);

    let Scan {
        visited_old,
        mut entry_delta,
        mut report,
        ..
    } = scan;
    for (idx, &visited) in visited_old.iter().enumerate() {
        if !visited && let Some((path, _)) = old.get_index(idx) {
            entry_delta.insert(path.to_vec(), None);
        }
    }

    let (changed, created) = if entry_delta.is_empty() {
        (None, Vec::new())
    } else {
        let root = tree_cache.patch_tree(scan_store, base_tree_id, &entry_delta)?;
        if root != *base_tree_id {
            let stored = store_changed_view(
                repo,
                &mut tree_cache,
                &view,
                &ws_rev,
                &old_rev,
                root,
                Some(old_rev.time),
            )?;
            (Some((stored.view, stored.rev)), stored.created)
        } else {
            (None, Vec::new())
        }
    };

    let added_paths = collect_added_paths(true, &entry_delta, OldTree::Flattened(&old));
    if !added_paths.is_empty() {
        if !entry_delta.is_empty() {
            old.apply_entry_delta(&entry_delta);
        }
        let added_slices: Vec<&[u8]> = added_paths.iter().map(Vec::as_slice).collect();
        for (path, problem) in portability_warnings_for_added(repo.root(), &added_slices, &old) {
            report.warnings.push(Warning::Portability {
                path: path.to_vec(),
                problem,
            });
        }
    }

    Ok(RevisionScan {
        changed,
        created,
        state: WcState::default(),
        save_state: false,
        state_delta: None,
        report,
        snapshot_tree: None,
        pending_tree_stats: tree_cache.take_dirty_records(),
        observed_wc_rev: Some(local_wc_rev),
    })
}
