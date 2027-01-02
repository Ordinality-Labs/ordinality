//! File-wizard diff preview, bounded op-log undo stack, view restore, and
//! atomic bulk-remaining resolution helpers for `ord resolve`.

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;

use pqvcs_cli_engine::commands::apply_core::parser::HunkLineKind;
use pqvcs_cli_engine::commands::diff_core::{
    render_patches_styled, DiffChangeKind, FileDiff, PatchRenderMode,
};
use pqvcs_cli_engine::commands::file_diff::diff_text_hunks;
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::clock::Clock;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, ConflictSide, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::ops::PendingOp;
use crate::term::Style;
use crate::wc::checkout;
use crate::wc::state::Entry;

use super::super::tree_lookup::{
    collect_all_conflict_paths, open_tree_cache, open_tree_cache_for_root, verify_expected_conflict,
};
use super::super::{
    after_snapshot, apply_conflict_side, apply_disk_state, cache, check_disk_markers, conflict,
    escape, execute_rewrite_tx, id_prefix, load_conflict, load_revision_by_id,
    load_target_revision, print_snapshot_warnings, rewrite_and_replay_in, scan, select_side,
    CachedTrees, CheckoutReport, CliError, ConflictOrigin, ConflictSideArg, EntryKind, LazySigner,
    LockMode, ObjectId, ResolutionMode, RunContext, SystemClock, WcState,
};

const MAX_WIZARD_UNDO_ENTRIES: usize = 64;

/// Result of committing a single-file wizard resolution, including the
/// pre- and post-commit view IDs needed for op-log undo.
pub(in super::super) struct WizardCommitOutcome {
    pub(in super::super) how: String,
    pub(in super::super) new_rev: ObjectId,
    pub(in super::super) pre_rev_id: ObjectId,
    pub(in super::super) pre_view_id: ObjectId,
    pub(in super::super) post_view_id: ObjectId,
    pub(in super::super) report: Option<CheckoutReport>,
}

/// Result of committing a bulk-remaining wizard resolution in one atomic
/// transaction.
pub(super) struct WizardBulkOutcome {
    pub(super) resolved_details: Vec<(Vec<u8>, String)>,
    pub(super) new_rev: ObjectId,
    pub(super) pre_rev_id: ObjectId,
    pub(super) pre_view_id: ObjectId,
    pub(super) post_view_id: ObjectId,
    pub(super) report: Option<CheckoutReport>,
}

/// Reversible step recorded by the outer interactive file wizard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in super::super) enum WizardUndoEntry {
    /// A file was skipped in memory without mutating the repository.
    Skip { index: usize, path: Vec<u8> },
    /// One or more files were committed in a repository transaction.
    Committed {
        index: usize,
        resolved_delta: usize,
        pre_view_id: ObjectId,
        post_view_id: ObjectId,
        pre_rev_id: ObjectId,
        summary: String,
    },
}

/// Bounded FIFO-evicting undo stack for file-level wizard decisions.
#[derive(Debug, Clone)]
pub(in super::super) struct WizardUndoStack {
    entries: VecDeque<WizardUndoEntry>,
    max_entries: usize,
}

impl WizardUndoStack {
    pub(super) fn new() -> Self {
        Self::with_limit(MAX_WIZARD_UNDO_ENTRIES)
    }

    pub(in super::super) fn with_limit(max_entries: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            max_entries,
        }
    }

    pub(in super::super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[cfg(test)]
    pub(in super::super) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(in super::super) fn push(&mut self, entry: WizardUndoEntry) {
        if self.max_entries == 0 {
            self.entries.clear();
            return;
        }
        while self.entries.len() >= self.max_entries {
            let _ = self.entries.pop_front();
        }
        self.entries.push_back(entry);
    }

    pub(in super::super) fn pop(&mut self) -> Option<WizardUndoEntry> {
        self.entries.pop_back()
    }
}

fn read_text_side_bytes(
    store: &dyn pqvcs_kernel::store::ObjectStore,
    side: &ConflictSide,
) -> Result<Vec<u8>, CliError> {
    match (side.kind, side.target.as_ref()) {
        (Some(EntryKind::File | EntryKind::Executable), Some(target)) => {
            Ok(read_file(store, target)?)
        }
        _ => Ok(Vec::new()),
    }
}

/// Loads a conflicted file under `LockMode::Read`, drops the lock, and renders
/// a syntax-highlighted unified diff between its primary sides (`ours`/`theirs`,
/// `current`/`before`, or `side-1`/`side-2` with an extra-sides note).
pub(super) fn load_wizard_diff(
    ctx: &RunContext,
    rev_id: &ObjectId,
    path: &[u8],
    style: Style,
) -> Result<String, CliError> {
    struct LoadedSideDiff {
        left_label: &'static str,
        right_label: &'static str,
        left_bytes: Vec<u8>,
        right_bytes: Vec<u8>,
        extra_sides: usize,
    }

    enum DiffLoad {
        NoLongerConflicted,
        NonText(String),
        NotEnoughSides,
        Ready(LoadedSideDiff),
    }

    let loaded = {
        let repo = ctx.open_repo(LockMode::Read)?;
        let idx = crate::commands::open_index_read_only(&repo)?;
        let target = load_revision_by_id(&repo, &idx, rev_id)?;
        let mut cache = open_tree_cache(&repo, repo.store());
        if let Some(entry) = cache
            .entry_at(&target.change.tree, path)?
            .filter(|e| e.kind == EntryKind::Conflict)
        {
            let conflict = load_conflict(&repo, &entry.target)?;
            let summary = conflict::summarize_multi(repo.store(), &conflict)?;
            if !summary.kind.is_text() {
                DiffLoad::NonText(summary.kind.as_str().to_owned())
            } else {
                let (left_label, right_label) = if conflict.is_multi_sided() {
                    ("side-1", "side-2")
                } else if conflict.origin == ConflictOrigin::UndoRun {
                    ("current", "before")
                } else {
                    ("ours", "theirs")
                };
                match (conflict.adds.first(), conflict.adds.get(1)) {
                    (Some(left_side), Some(right_side)) => {
                        let left_bytes = read_text_side_bytes(repo.store(), left_side)?;
                        let right_bytes = read_text_side_bytes(repo.store(), right_side)?;
                        let extra_sides = if conflict.is_multi_sided() {
                            conflict.adds.len().saturating_sub(2)
                        } else {
                            0
                        };
                        DiffLoad::Ready(LoadedSideDiff {
                            left_label,
                            right_label,
                            left_bytes,
                            right_bytes,
                            extra_sides,
                        })
                    }
                    _ => DiffLoad::NotEnoughSides,
                }
            }
        } else {
            DiffLoad::NoLongerConflicted
        }
    };

    match loaded {
        DiffLoad::NoLongerConflicted => Ok(format!("{} is no longer conflicted\n", escape(path))),
        DiffLoad::NonText(kind_str) => {
            let msg = format!(
                "({kind_str}: unified text diff unavailable for {})",
                escape(path)
            );
            Ok(format!("{}\n", style.warning(&msg)))
        }
        DiffLoad::NotEnoughSides => {
            let note = "note: diff view requires at least two sides; press 'p' for preview";
            Ok(format!("{}\n", style.dim(note)))
        }
        DiffLoad::Ready(data) => {
            let header = format!(
                "@@ {} [diff: {} -> {}] @@",
                escape(path),
                data.left_label,
                data.right_label
            );
            let mut out = format!("{}\n", style.branch_badge(&header));
            let diff_hunks = diff_text_hunks(
                &data.left_bytes,
                &data.right_bytes,
                super::super::PREVIEW_CONTEXT_LINES,
            );
            if diff_hunks.is_empty() {
                let note = format!(
                    "(no differences between {} and {})",
                    data.left_label, data.right_label
                );
                let _ = writeln!(out, "{}", style.dim(&note));
            } else {
                let mut raw_patch = format!("--- {}\n+++ {}\n", data.left_label, data.right_label);
                for dh in &diff_hunks {
                    let _ = writeln!(raw_patch, "{}", dh.header);
                    for line in &dh.lines {
                        let prefix = match line.kind {
                            HunkLineKind::Context => ' ',
                            HunkLineKind::Delete => '-',
                            HunkLineKind::Add => '+',
                        };
                        let text = String::from_utf8_lossy(&line.content);
                        let _ = writeln!(raw_patch, "{prefix}{text}");
                        if !line.has_newline {
                            raw_patch.push_str("\\ No newline at end of file\n");
                        }
                    }
                }
                let file_diff = FileDiff {
                    path: path.to_vec(),
                    old_path: None,
                    similarity: None,
                    change: DiffChangeKind::Modified,
                    before_kind: Some(EntryKind::File),
                    after_kind: Some(EntryKind::File),
                    binary: false,
                    insertions: None,
                    deletions: None,
                    patch: Some(raw_patch),
                };
                render_patches_styled(
                    &mut out,
                    &[file_diff],
                    style,
                    PatchRenderMode::TerminalSanitized,
                );
            }

            if data.extra_sides > 0 {
                let word = if data.extra_sides == 1 {
                    "side"
                } else {
                    "sides"
                };
                let note = format!(
                    "note: showing diff of side-1 vs side-2 ({} additional {word} not shown; press 'p' for full preview)",
                    data.extra_sides
                );
                let _ = writeln!(out, "{}", style.dim(&note));
            }
            Ok(out)
        }
    }
}

/// Commits a single-file wizard resolution (`Take` or `MarkResolved`) under
/// `LockMode::Write`, returning the pre- and post-commit view IDs for op-log
/// undo.
pub(in super::super) fn commit_wizard_resolution(
    ctx: &RunContext,
    force: bool,
    target_rev: &ObjectId,
    is_wc: bool,
    path: &[u8],
    expected_conflict_id: &ObjectId,
    mode: ResolutionMode,
) -> Result<WizardCommitOutcome, CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    crate::commands::undo::refuse_git_in_progress(&repo, force)?;
    let mut idx = crate::commands::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());
    let mut bridge = crate::commands::prepare_before_snapshot_allowing_rebase(
        &repo, &mut idx, &signer, &signer,
    )?;

    let pre_target = if is_wc {
        load_target_revision(&repo, &idx, None)?
    } else {
        load_revision_by_id(&repo, &idx, target_rev)?
    };
    let mut pre_cache = open_tree_cache_for_root(
        &repo,
        repo.store(),
        &pre_target.change.tree,
        bridge.take_cached_trees(),
    );
    let pre_entry = verify_expected_conflict(
        &mut pre_cache,
        &pre_target.change.tree,
        path,
        expected_conflict_id,
    )?;

    match mode {
        ResolutionMode::Take(side_arg) => {
            let pre_conflict = load_conflict(&repo, &pre_entry.target)?;
            select_side(&pre_conflict, side_arg, path)?;
        }
        ResolutionMode::MarkResolved {
            allow_markers: false,
        } => {
            check_disk_markers(&repo, path)?;
        }
        ResolutionMode::MarkResolved {
            allow_markers: true,
        } => {}
    }

    let preserve_paths: Vec<Vec<u8>> = if is_wc {
        collect_all_conflict_paths(&mut pre_cache, &pre_target.change.tree)?
    } else {
        Vec::new()
    };
    bridge.set_cached_trees(pre_cache.into_cached_trees());

    let report = scan::snapshot_preserving_conflicts_with_context(
        &repo,
        &mut idx,
        &signer,
        &preserve_paths,
        &mut bridge,
    )?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let pre_view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "resolve needs the init operation first",
        ))?;

    struct PreparedSingle {
        how: String,
        cache_entry: cache::PendingCacheEntry,
        rewrite: super::super::RewritePlan,
        pre_rev_id: ObjectId,
        cached_trees: CachedTrees,
    }

    let prepared = (|| -> Result<PreparedSingle, CliError> {
        let target = if is_wc {
            load_target_revision(&repo, &idx, None)?
        } else {
            load_revision_by_id(&repo, &idx, target_rev)?
        };
        let pre_rev_id = target.rev_id.clone();
        let wc_state = match (mode, bridge.wc_state()) {
            (ResolutionMode::MarkResolved { .. }, Some(state)) => state.clone(),
            (ResolutionMode::MarkResolved { .. }, None) => WcState::load(&repo)?,
            (ResolutionMode::Take(_), _) => WcState::default(),
        };
        let cached_trees = bridge.take_cached_trees();
        repo.with_store_batch(|batch| {
            let mut cache =
                open_tree_cache_for_root(&repo, batch, &target.change.tree, cached_trees);
            let entry = verify_expected_conflict(
                &mut cache,
                &target.change.tree,
                path,
                expected_conflict_id,
            )?;
            let conflict = load_conflict(&repo, &entry.target)?;
            let (resolved_entry, how) = match mode {
                ResolutionMode::Take(side_arg) => {
                    let side = select_side(&conflict, side_arg, path)?;
                    let resolved = apply_conflict_side(batch, side)?;
                    (
                        resolved,
                        format!("took {}", side_arg.label_for_origin(conflict.origin)),
                    )
                }
                ResolutionMode::MarkResolved { allow_markers } => {
                    let resolved =
                        apply_disk_state(&repo, batch, path, &conflict, &wc_state, allow_markers)?;
                    (resolved, "marked resolved".to_owned())
                }
            };
            let cached = cache::extract_cached_resolution(resolved_entry.as_ref());
            let cache_entry = cache::PendingCacheEntry {
                conflict,
                path: path.to_vec(),
                resolution: cached,
            };
            let mut changes = BTreeMap::new();
            changes.insert(path.to_vec(), resolved_entry);
            let target_tree = cache.patch_tree(batch, &target.change.tree, &changes)?;
            let rewrite = rewrite_and_replay_in(
                &repo,
                batch,
                &mut cache,
                &target.view,
                &target.rev_id,
                &target.change,
                target_tree,
            )?;
            Ok(PreparedSingle {
                how,
                cache_entry,
                rewrite,
                pre_rev_id,
                cached_trees: cache.into_cached_trees(),
            })
        })
    })();

    let PreparedSingle {
        how,
        cache_entry,
        rewrite,
        pre_rev_id,
        cached_trees,
    } = match prepared {
        Ok(v) => v,
        Err(err) => return Err(after_snapshot(snapshot_op.as_ref(), err)),
    };

    let (op, checkout_report) = execute_rewrite_tx(
        &repo,
        &mut idx,
        &signer,
        &rewrite,
        Some(cached_trees),
        &mut bridge,
    )
    .map_err(|err| {
        if matches!(err, CliError::RecordedThenFailed { .. }) {
            err
        } else {
            after_snapshot(snapshot_op.as_ref(), err)
        }
    })?;
    let post_view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "resolve needs the init operation first",
        ))?;
    cache::record_entries_best_effort(&repo, &[cache_entry]);
    crate::commands::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)).map_err(
        |source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        },
    )?;
    Ok(WizardCommitOutcome {
        how,
        new_rev: rewrite.resolved_id,
        pre_rev_id,
        pre_view_id,
        post_view_id,
        report: checkout_report,
    })
}

/// Validates `side_arg` across all remaining conflicted files under
/// `LockMode::Write` before any snapshot or rewrite, then commits them in one
/// atomic transaction.
pub(super) fn commit_wizard_bulk_resolution(
    ctx: &RunContext,
    force: bool,
    target_rev: &ObjectId,
    is_wc: bool,
    remaining_paths: &[Vec<u8>],
    side_arg: ConflictSideArg,
) -> Result<Option<WizardBulkOutcome>, CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    crate::commands::undo::refuse_git_in_progress(&repo, force)?;
    let mut idx = crate::commands::open_index_write(&repo)?;
    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());
    let mut bridge = crate::commands::prepare_before_snapshot_allowing_rebase(
        &repo, &mut idx, &signer, &signer,
    )?;

    let pre_target = if is_wc {
        load_target_revision(&repo, &idx, None)?
    } else {
        load_revision_by_id(&repo, &idx, target_rev)?
    };
    let mut pre_cache = open_tree_cache_for_root(
        &repo,
        repo.store(),
        &pre_target.change.tree,
        bridge.take_cached_trees(),
    );

    // Pre-validate every remaining conflicted file before taking any snapshot.
    let mut conflicted_remaining: Vec<(Vec<u8>, ObjectId)> =
        Vec::with_capacity(remaining_paths.len());
    for path in remaining_paths {
        if let Some(entry) = pre_cache
            .entry_at(&pre_target.change.tree, path)?
            .filter(|e| e.kind == EntryKind::Conflict)
        {
            let pre_conflict = load_conflict(&repo, &entry.target)?;
            select_side(&pre_conflict, side_arg, path)?;
            conflicted_remaining.push((path.clone(), entry.target));
        }
    }
    if conflicted_remaining.is_empty() {
        return Ok(None);
    }

    let preserve_paths: Vec<Vec<u8>> = if is_wc {
        collect_all_conflict_paths(&mut pre_cache, &pre_target.change.tree)?
    } else {
        Vec::new()
    };
    bridge.set_cached_trees(pre_cache.into_cached_trees());

    let report = scan::snapshot_preserving_conflicts_with_context(
        &repo,
        &mut idx,
        &signer,
        &preserve_paths,
        &mut bridge,
    )?;
    print_snapshot_warnings(ctx, &report);
    let snapshot_op = report.op.clone();

    let pre_view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "resolve needs the init operation first",
        ))?;

    struct PreparedBulk {
        resolved_details: Vec<(Vec<u8>, String)>,
        cache_entries: Vec<cache::PendingCacheEntry>,
        rewrite: super::super::RewritePlan,
        pre_rev_id: ObjectId,
        cached_trees: CachedTrees,
    }

    let prepared = (|| -> Result<PreparedBulk, CliError> {
        let target = if is_wc {
            load_target_revision(&repo, &idx, None)?
        } else {
            load_revision_by_id(&repo, &idx, target_rev)?
        };
        let pre_rev_id = target.rev_id.clone();
        let cached_trees = bridge.take_cached_trees();
        let mut resolved_details = Vec::with_capacity(conflicted_remaining.len());
        let mut cache_entries = Vec::with_capacity(conflicted_remaining.len());
        let (rewrite, cached_trees) = repo.with_store_batch(|batch| {
            let mut cache =
                open_tree_cache_for_root(&repo, batch, &target.change.tree, cached_trees);
            let mut changes: BTreeMap<Vec<u8>, Option<Entry>> = BTreeMap::new();
            for (path, expected_conflict_id) in &conflicted_remaining {
                let entry = verify_expected_conflict(
                    &mut cache,
                    &target.change.tree,
                    path,
                    expected_conflict_id,
                )?;
                let conflict = load_conflict(&repo, &entry.target)?;
                let side = select_side(&conflict, side_arg, path)?;
                let resolved_entry = apply_conflict_side(batch, side)?;
                let how = format!("took {}", side_arg.label_for_origin(conflict.origin));
                let cached = cache::extract_cached_resolution(resolved_entry.as_ref());
                changes.insert(path.clone(), resolved_entry);
                cache_entries.push(cache::PendingCacheEntry {
                    conflict,
                    path: path.clone(),
                    resolution: cached,
                });
                resolved_details.push((path.clone(), how));
            }
            let target_tree = cache.patch_tree(batch, &target.change.tree, &changes)?;
            let rewrite = rewrite_and_replay_in(
                &repo,
                batch,
                &mut cache,
                &target.view,
                &target.rev_id,
                &target.change,
                target_tree,
            )?;
            Ok((rewrite, cache.into_cached_trees()))
        })?;
        Ok(PreparedBulk {
            resolved_details,
            cache_entries,
            rewrite,
            pre_rev_id,
            cached_trees,
        })
    })();

    let PreparedBulk {
        resolved_details,
        cache_entries,
        rewrite,
        pre_rev_id,
        cached_trees,
    } = match prepared {
        Ok(v) => v,
        Err(err) => return Err(after_snapshot(snapshot_op.as_ref(), err)),
    };

    let (op, checkout_report) = execute_rewrite_tx(
        &repo,
        &mut idx,
        &signer,
        &rewrite,
        Some(cached_trees),
        &mut bridge,
    )
    .map_err(|err| {
        if matches!(err, CliError::RecordedThenFailed { .. }) {
            err
        } else {
            after_snapshot(snapshot_op.as_ref(), err)
        }
    })?;
    let post_view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "resolve needs the init operation first",
        ))?;
    cache::record_entries_best_effort(&repo, &cache_entries);
    crate::commands::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)).map_err(
        |source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        },
    )?;

    Ok(Some(WizardBulkOutcome {
        resolved_details,
        new_rev: rewrite.resolved_id,
        pre_rev_id,
        pre_view_id,
        post_view_id,
        report: checkout_report,
    }))
}

/// Restores `pre_view_id` via `checkout::execute_transaction` (`op_type::RESTORE`)
/// after verifying that the repository's current view still matches
/// `expected_post_view_id` (refusing safely on external concurrent drift).
pub(super) fn restore_wizard_undo_view(
    ctx: &RunContext,
    force: bool,
    pre_view_id: &ObjectId,
    expected_post_view_id: &ObjectId,
) -> Result<Option<CheckoutReport>, CliError> {
    let repo = ctx.open_repo(LockMode::Write)?;
    crate::commands::undo::refuse_git_in_progress(&repo, force)?;
    let mut idx = crate::commands::open_index_write(&repo)?;
    let current_view_id = idx.current_view().cloned().ok_or_else(|| {
        CliError::Resolve("cannot undo: repository has no current view".to_owned())
    })?;
    if &current_view_id != expected_post_view_id {
        return Err(CliError::Resolve(
            "cannot undo: repository view changed externally while waiting for input; run 'ord op log' or 'ord undo' manually".to_owned(),
        ));
    }

    let key_store = crate::keys::device_key_store()?;
    let signer =
        LazySigner::new(&repo, &key_store, SystemClock.now())?.with_notice(ctx.stderr_writer());
    let mut bridge = crate::commands::prepare_before_snapshot_allowing_rebase(
        &repo, &mut idx, &signer, &signer,
    )?;

    // Re-check view after bridge preparation so no concurrent change slipped in.
    if idx.current_view() != Some(expected_post_view_id) {
        return Err(CliError::Resolve(
            "cannot undo: repository view changed externally while waiting for input; run 'ord op log' or 'ord undo' manually".to_owned(),
        ));
    }

    let current_view =
        View::decode(&repo.store().get(&current_view_id)?).map_err(KernelError::from)?;
    let pre_view = View::decode(&repo.store().get(pre_view_id)?).map_err(KernelError::from)?;
    let current_wc_id = repo.workspace_working_copy(&current_view)?;
    let current_wc =
        Change::decode(&repo.store().get(current_wc_id)?).map_err(KernelError::from)?;
    let pre_wc_id = repo.workspace_working_copy(&pre_view)?;
    let pre_wc = Change::decode(&repo.store().get(pre_wc_id)?).map_err(KernelError::from)?;

    let skip_checkout = current_wc.tree == pre_wc.tree;
    let pending_op = PendingOp {
        op_type: op_type::RESTORE,
        view: &pre_view,
        created: std::slice::from_ref(pre_wc_id),
        second_input: None,
    };
    let tx_res = checkout::execute_transaction(
        &repo,
        &mut idx,
        &signer,
        checkout::CheckoutTx {
            from: &current_wc.tree,
            to: &pre_wc.tree,
            ops: std::slice::from_ref(&pending_op),
            batch: None,
            wc_state: bridge.take_wc_state(),
            cached_trees: bridge.take_cached_trees(),
            head_transition: None,
            skip_checkout,
        },
    )?;
    if let Some(wc_state) = tx_res.wc_state {
        bridge.set_wc_state(wc_state);
    }
    if let Some(cached_trees) = tx_res.cached_trees {
        bridge.set_cached_trees(cached_trees);
    }
    crate::commands::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)).map_err(
        |source| CliError::RecordedThenFailed {
            op: id_prefix(&tx_res.op),
            source: Box::new(source),
        },
    )?;
    Ok((!skip_checkout).then_some(tx_res.report))
}
