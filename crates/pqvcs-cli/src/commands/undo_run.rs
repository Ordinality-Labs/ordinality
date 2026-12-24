//! `ord undo --run PREFIX [--yes]` (Requirement 14).
//!
//! The command previews the file-level effect of reversing one Agent_Run,
//! applies it only after the required confirmation, and records it as a
//! forward undo-by-agent-run Operation. Device-signed Operations interleaved
//! in the run stay untouched, except the Device-signed run closed Operation,
//! which the requirement counts as part of the run.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;

use pqvcs_kernel::chunk::{read_file, read_file_prefix, store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{
    Change, Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree, View,
};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use super::integrate::after_snapshot;
use super::save::id_prefix;
use crate::commands::agent::{
    changed_by_run_with_cache, filter_changed_paths, resolve_run, run_end,
};
use crate::commands::diff::{
    diff_path_entries, render_patches_styled, render_stat_entries_styled,
    render_stat_summary_styled, DiffChangeKind, FileDiff,
};
use crate::commands::dry_run::run_dry_run;
use crate::commands::file_diff::{diff_text_lines, DEFAULT_CONTEXT_LINES};
use crate::commands::save::{paths_for_repo, print_snapshot_warnings};
use crate::commands::undo::UndoArgs;
use crate::commands::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::{corrupt, load_change_from_store, load_view};
use crate::keys::LazySigner;
use crate::ops::{record, IndexedOp, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::term::Style;
use crate::wc::checkout;
use crate::wc::merge::{self, MergeOutcome};
use crate::wc::state::Entry;
use crate::wc::tree::{build_tree, flatten, EmptyDirs, TreeCache};

/// A Tree's entries by `/`-separated path, with ordinary directories expanded.
type FlatTree = BTreeMap<Vec<u8>, Entry>;

/// What the undo will do to one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Action {
    /// Put the before-run entry back over the after-run entry.
    Revert,
    /// Remove a path the run added.
    Remove,
    /// Restore a path the run removed.
    Restore,
    /// Cleanly 3-way merge non-overlapping text edits from before and current.
    Merge,
    /// Keep both sides in a Conflict object because later work touched the path.
    Conflict,
    /// Refuse the undo because the current entry is already a Conflict.
    Refuse,
}

impl Action {
    fn name(self) -> &'static str {
        match self {
            Self::Revert => "revert",
            Self::Remove => "remove",
            Self::Restore => "restore",
            Self::Merge => "merge",
            Self::Conflict => "conflict",
            Self::Refuse => "refusing",
        }
    }

    fn styled_name(self, style: Style) -> String {
        let name = self.name();
        match self {
            Self::Revert => style.modified(name),
            Self::Remove => style.deleted(name),
            Self::Restore => style.added(name),
            Self::Merge => style.branch_badge(name),
            Self::Conflict | Self::Refuse => style.conflict(name),
        }
    }
}

/// One preview line and the entries needed to apply it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Plan {
    pub(super) path: Vec<u8>,
    pub(super) action: Action,
    before: Option<Entry>,
    after: Option<Entry>,
    current: Option<Entry>,
    /// Merged file bytes computed during `prepare` for `Action::Merge`.
    /// Stored in the object store only in `build_target` after confirmation.
    merged: Option<Vec<u8>>,
}

/// Everything computed before confirmation. Nothing in it owns a repository
/// lock or borrows the operation index.
#[derive(Debug)]
pub(super) struct Prepared {
    pub(super) start: IndexedOp,
    pub(super) run_hex: String,
    pub(super) plans: Vec<Plan>,
    pub(super) current_view: View,
    pub(super) current_change: Change,
}

/// The stored target Revision, ready for the checkout marker and Operation.
#[derive(Debug)]
pub(super) struct Target {
    pub(super) tree: ObjectId,
    pub(super) revision: ObjectId,
    pub(super) view: View,
    has_non_text_conflict: bool,
}

/// Reverts one agent run's file changes, keeping later work.
pub fn undo_run(args: &UndoArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return undo_run_dry_run(args, ctx);
    }
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    crate::commands::undo::refuse_git_in_progress(&repo, args.force)?;
    let include = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    let exclude = paths_for_repo(&repo, ctx.work_dir(), &args.exclude)?;
    let case_insensitive = repo.config().case_insensitive;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;

    // Requirement 8.1 comes first even though the undo-by-run design lists
    // run lookup first: recovery, dead-run closure and the automatic Snapshot
    // are every writing command's first repository changes.
    let (report, mut bridge) = crate::commands::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);
    let snapshot_op = report.op.clone();

    let prepared = prepare(
        repo.store(),
        &idx,
        args,
        None,
        &include,
        &exclude,
        case_insensitive,
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    if prepared.plans.is_empty() {
        let text = format!("nothing to undo for run {}\n", prepared.run_hex);
        return write_stdout(&text).map_err(|e| after_snapshot(snapshot_op.as_ref(), e));
    }
    let style = ctx.presentation().style();
    let preview = render_preview(&prepared.plans, style);
    if let Err(e) = write_stdout(&preview) {
        return Err(after_snapshot(snapshot_op.as_ref(), e));
    }
    if let Some(plan) = prepared
        .plans
        .iter()
        .find(|plan| plan.action == Action::Refuse)
    {
        return Err(after_snapshot(
            snapshot_op.as_ref(),
            CliError::UndoRunExistingConflict {
                path: escape(&plan.path),
            },
        ));
    }
    let mut diff_cache = PlanDiffCache::new(repo.store(), &prepared.plans);
    if args.stat || args.patch {
        let extra = render_preview_diffs(&mut diff_cache, args.stat, args.patch, style)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
        if let Err(e) = write_stdout(&extra) {
            return Err(after_snapshot(snapshot_op.as_ref(), e));
        }
    }
    let confirmed = confirm(args.yes, &mut diff_cache, style)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    if !confirmed {
        return Ok(());
    }

    let target =
        build_target(&repo, &prepared).map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    checkout::begin(&repo, &prepared.current_change.tree, &target.tree)
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let resolved_signer = signer
        .resolve()
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let op = record(
        &repo,
        &mut idx,
        resolved_signer,
        op_type::UNDO_RUN,
        &target.view,
        std::slice::from_ref(&target.revision),
        Some(&prepared.start.op_id),
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let (checkout_report, wc_state) = checkout::checkout_with_state(
        &repo,
        &mut idx,
        &signer,
        &prepared.current_change.tree,
        &target.tree,
        bridge.take_wc_state(),
    )
    .map_err(|source| CliError::RecordedThenFailed {
        op: id_prefix(&op),
        source: Box::new(source),
    })?;
    bridge.set_wc_state(wc_state);

    let text = render_done(&prepared, &target, &checkout_report, style);
    write_stdout(&text)
        .and_then(|()| super::finish_with_context(&repo, &mut idx, &signer, Some(&mut bridge)))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Read-only preview of `ord undo --run <prefix> --dry-run`. Opens under the
/// shared lock and never calls `commands::prepare`, `confirm`, or mutates
/// `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, or the working copy.
fn undo_run_dry_run(args: &UndoArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord undo", |state| {
        let include = paths_for_repo(state.repo, ctx.work_dir(), &args.paths)?;
        let exclude = paths_for_repo(state.repo, ctx.work_dir(), &args.exclude)?;
        let case_insensitive = state.repo.config().case_insensitive;
        let prepared = prepare(
            state.overlay,
            state.idx,
            args,
            state.simulated_view.clone(),
            &include,
            &exclude,
            case_insensitive,
        )?;
        if prepared.plans.is_empty() {
            let text = format!("nothing to undo for run {}\n", prepared.run_hex);
            return write_stdout(&text);
        }
        let style = ctx.presentation().style();
        let preview = render_preview(&prepared.plans, style);
        write_stdout(&preview)?;
        if let Some(plan) = prepared
            .plans
            .iter()
            .find(|plan| plan.action == Action::Refuse)
        {
            return Err(CliError::UndoRunExistingConflict {
                path: escape(&plan.path),
            });
        }
        if args.stat || args.patch {
            let mut diff_cache = PlanDiffCache::new(state.overlay, &prepared.plans);
            let extra = render_preview_diffs(&mut diff_cache, args.stat, args.patch, style)?;
            write_stdout(&extra)?;
        }
        Ok(())
    })
}

/// Resolves the run, computes its before and after Trees, and plans every
/// path change. This function reads objects only; nothing is written.
fn prepare(
    store: &dyn ObjectStore,
    idx: &OpIndex,
    args: &UndoArgs,
    simulated_view: Option<View>,
    include: &[Vec<u8>],
    exclude: &[Vec<u8>],
    case_insensitive: bool,
) -> Result<Prepared, CliError> {
    let prefix = args
        .run
        .as_deref()
        .ok_or(CliError::Kernel(KernelError::InvalidParams(
            "undo --run needs a run prefix",
        )))?;
    let start = resolve_run(idx, prefix)?.clone();
    let end = run_end(idx, &start).clone();
    let mut tree_cache = TreeCache::new(store);
    let changed = changed_by_run_with_cache(store, idx, &start, &end, &mut tree_cache)?;
    let changed = filter_changed_paths(&changed, include, exclude, case_insensitive, prefix)?;

    let before_view = start
        .input_view
        .as_ref()
        .ok_or_else(|| corrupt(start.position))?;
    let before_tree = view_root_tree(store, before_view)?;
    let after_tree = view_root_tree(store, &end.output_view)?;
    let current_view = match simulated_view {
        Some(view) => view,
        None => {
            let current_view_id =
                idx.current_view()
                    .ok_or(CliError::Kernel(KernelError::InvalidParams(
                        "undo --run needs the init operation first",
                    )))?;
            load_view(store, current_view_id)?
        }
    };
    let current_change = load_change_from_store(store, &current_view.working_copy)?;
    let plans = plan_changed_paths(
        store,
        &mut tree_cache,
        &changed,
        &before_tree,
        &after_tree,
        &current_change.tree,
    )?;
    let run_hex = start
        .run
        .as_deref()
        .map(hex::encode)
        .unwrap_or_else(|| prefix.to_owned());
    Ok(Prepared {
        start,
        run_hex,
        plans,
        current_view,
        current_change,
    })
}

/// Plans per-path undo actions by inverting `before_tree -> after_tree` onto
/// `current_tree` via 3-way merge and collision collapsing.
pub(super) fn plan_changed_paths<'a>(
    store: &dyn ObjectStore,
    tree_cache: &mut TreeCache<'_>,
    changed: impl IntoIterator<Item = &'a Vec<u8>>,
    before_tree: &ObjectId,
    after_tree: &ObjectId,
    current_tree: &ObjectId,
) -> Result<Vec<Plan>, CliError> {
    let mut plans = Vec::new();
    for path in changed {
        let before_entry = tree_cache.flat_entry_at(before_tree, path)?;
        let after_entry = tree_cache.flat_entry_at(after_tree, path)?;
        if before_entry == after_entry {
            continue;
        }
        let mut current_entry = tree_cache.flat_entry_at(current_tree, path)?;
        // Flattening omits a non-empty directory, so a path absent before the
        // target and a directory there now both read as no entry. Only a genuine
        // match is already reverted; a later directory is a shape change that
        // the collision planner must see.
        if current_entry.is_none()
            && before_entry.is_none()
            && tree_cache.has_descendant(current_tree, path)?
            && !tree_cache.has_descendant(before_tree, path)?
        {
            current_entry = tree_cache.entry_at(current_tree, path)?;
        }
        if current_entry == before_entry {
            continue;
        }
        let (action, merged) = if current_entry
            .as_ref()
            .is_some_and(|entry| entry.kind == EntryKind::Conflict)
        {
            (Action::Refuse, None)
        } else if current_entry == after_entry {
            let act = match (&before_entry, &after_entry) {
                (None, Some(_)) => Action::Remove,
                (Some(_), None) => Action::Restore,
                _ => Action::Revert,
            };
            (act, None)
        } else if let Some(merged_bytes) = try_merge_text_entries(
            store,
            current_entry.as_ref(),
            after_entry.as_ref(),
            before_entry.as_ref(),
        )? {
            (Action::Merge, Some(merged_bytes))
        } else {
            (Action::Conflict, None)
        };
        plans.push(Plan {
            path: path.clone(),
            action,
            before: before_entry,
            after: after_entry,
            current: current_entry,
            merged,
        });
    }

    // Collapsing can replace a refused child with one conflict at a parent
    // whose current entry is a directory, so keep the refusals separately.
    let refused: Vec<Plan> = plans
        .iter()
        .filter(|plan| plan.action == Action::Refuse)
        .cloned()
        .collect();
    let mut plans = collapse_collisions(tree_cache, plans, before_tree, after_tree, current_tree)?;
    for plan in &mut plans {
        if plan
            .current
            .as_ref()
            .is_some_and(|entry| entry.kind == EntryKind::Conflict)
        {
            plan.action = Action::Refuse;
        }
    }
    for plan in refused {
        if !plans.iter().any(|kept| kept.path == plan.path) {
            plans.push(plan);
        }
    }
    plans.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(plans)
}

/// The root Tree Object_ID of a View.
pub(super) fn view_root_tree(
    store: &dyn ObjectStore,
    view_id: &ObjectId,
) -> Result<ObjectId, CliError> {
    let view = load_view(store, view_id)?;
    let change = load_change_from_store(store, &view.working_copy)?;
    Ok(change.tree)
}

/// True when `path` is strictly below `ancestor` in a `/`-separated Tree.
fn is_descendant(path: &[u8], ancestor: &[u8]) -> bool {
    path.len() > ancestor.len()
        && path.starts_with(ancestor)
        && path.get(ancestor.len()) == Some(&b'/')
}

fn descendant_prefix(path: &[u8]) -> Vec<u8> {
    let mut prefix = path.to_vec();
    prefix.push(b'/');
    prefix
}

fn remove_at_and_below(flat: &mut FlatTree, path: &[u8]) {
    flat.remove(path);
    let prefix = descendant_prefix(path);
    let below: Vec<Vec<u8>> = flat
        .range((
            std::ops::Bound::Included(prefix.clone()),
            std::ops::Bound::Unbounded,
        ))
        .take_while(|(other, _)| other.starts_with(&prefix))
        .map(|(other, _)| other.clone())
        .collect();
    for other in below {
        flat.remove(&other);
    }
}

fn apply_shape(flat: &mut FlatTree, path: &[u8], entry: Option<Entry>) {
    remove_at_and_below(flat, path);
    if let Some(entry) = entry {
        flat.insert(path.to_vec(), entry);
    }
}

fn shape_entry(plan: &Plan) -> Option<Entry> {
    match plan.action {
        Action::Revert | Action::Remove | Action::Restore => plan.before.clone(),
        Action::Merge => plan.current.clone(),
        Action::Conflict => plan
            .after
            .as_ref()
            .or(plan.current.as_ref())
            .or(plan.before.as_ref())
            .map(|entry| Entry {
                kind: EntryKind::Conflict,
                target: entry.target.clone(),
            }),
        Action::Refuse => plan.current.clone(),
    }
}

/// Attempts a pure-Rust line-level 3-way merge when `current`, `after` (base),
/// and `before` (other) are all present text files (`File` or `Executable`)
/// with identical `EntryKind`. Reads from `store` only; writes nothing.
fn try_merge_text_entries(
    store: &dyn ObjectStore,
    current: Option<&Entry>,
    after: Option<&Entry>,
    before: Option<&Entry>,
) -> Result<Option<Vec<u8>>, CliError> {
    let (Some(cur), Some(aft), Some(bef)) = (current, after, before) else {
        return Ok(None);
    };
    if cur.kind != aft.kind
        || cur.kind != bef.kind
        || !matches!(cur.kind, EntryKind::File | EntryKind::Executable)
    {
        return Ok(None);
    }
    for id in [&cur.target, &aft.target, &bef.target] {
        let prefix = read_file_prefix(store, id, merge::MERGE_BINARY_SNIFF_LEN)?;
        if !merge::is_utf8_text_prefix(&prefix, prefix.len() == merge::MERGE_BINARY_SNIFF_LEN) {
            return Ok(None);
        }
    }
    let cur_bytes = read_file(store, &cur.target)?;
    let aft_bytes = read_file(store, &aft.target)?;
    let bef_bytes = read_file(store, &bef.target)?;
    if !(merge::is_utf8_text(&cur_bytes)
        && merge::is_utf8_text(&aft_bytes)
        && merge::is_utf8_text(&bef_bytes))
    {
        return Ok(None);
    }
    match merge::merge_text(&cur_bytes, &aft_bytes, &bef_bytes) {
        MergeOutcome::Clean(merged) => Ok(Some(merged)),
        MergeOutcome::Conflict { .. } => Ok(None),
    }
}

/// Replaces colliding file/directory shapes by one conflict at their shallowest
/// common path. Without this, a planned entry at `x` and the current entries
/// below `x` (or the reverse) cannot coexist in one canonical Tree, and the
/// whole undo would fail after confirmation.
fn collapse_collisions(
    tree_cache: &mut TreeCache<'_>,
    mut plans: Vec<Plan>,
    before_tree: &ObjectId,
    after_tree: &ObjectId,
    current_tree: &ObjectId,
) -> Result<Vec<Plan>, CliError> {
    loop {
        let Some(path) = next_collision(tree_cache, &plans, current_tree)? else {
            return Ok(plans);
        };
        plans.retain(|plan| plan.path != path && !is_descendant(&plan.path, &path));
        plans.push(Plan {
            before: tree_cache.entry_at(before_tree, &path)?,
            after: tree_cache.entry_at(after_tree, &path)?,
            current: tree_cache.entry_at(current_tree, &path)?,
            path,
            action: Action::Conflict,
            merged: None,
        });
        plans.sort_by(|left, right| left.path.cmp(&right.path));
    }
}

/// Finds the lexicographically smallest path that would have both an entry and
/// a descendant after applying `plans` onto `current_tree`, without flattening
/// `current_tree`.
fn next_collision(
    tree_cache: &mut TreeCache<'_>,
    plans: &[Plan],
    current_tree: &ObjectId,
) -> Result<Option<Vec<u8>>, CliError> {
    let mut present_plans: Vec<&[u8]> = Vec::new();
    let mut removed_plans: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut owns_subtree_paths: Vec<&[u8]> = Vec::new();

    for plan in plans {
        // Detection must see the collision a plain restore or a per-path
        // conflict would cause. A conflict whose current side is already
        // the directory replaces that whole subtree in the final Tree, so
        // applying one removes everything below it here.
        let owns_subtree = plan.action == Action::Conflict
            && plan
                .current
                .as_ref()
                .is_some_and(|entry| entry.kind == EntryKind::Directory);
        if owns_subtree {
            owns_subtree_paths.push(&plan.path);
        }
        if shape_entry(plan).is_some() {
            present_plans.push(&plan.path);
        } else {
            removed_plans.insert(plan.path.clone());
        }
    }

    let covered_by_owns_subtree = |path: &[u8]| {
        owns_subtree_paths
            .iter()
            .any(|&owner| path == owner || is_descendant(path, owner))
    };

    let mut best: Option<Vec<u8>> = None;
    let consider = |best: &mut Option<Vec<u8>>, candidate: &[u8]| {
        if best.as_deref().is_none_or(|cur| candidate < cur) {
            *best = Some(candidate.to_vec());
        }
    };

    // Case 1(a): a planned entry is an ancestor of another planned entry.
    for (i, &anc) in present_plans.iter().enumerate() {
        if present_plans
            .get(i.saturating_add(1)..)
            .unwrap_or_default()
            .iter()
            .any(|&desc| is_descendant(desc, anc))
        {
            consider(&mut best, anc);
        }
    }

    // Case 1(b): a planned entry (not covered by an owns_subtree conflict) has
    // an unremoved descendant in current_tree.
    for &plan_path in &present_plans {
        if best.as_deref().is_some_and(|cur| cur <= plan_path) {
            continue;
        }
        if covered_by_owns_subtree(plan_path) {
            continue;
        }
        if tree_cache.has_descendant_not_in(current_tree, plan_path, &removed_plans)? {
            consider(&mut best, plan_path);
        }
    }

    // Case 2: a strict ancestor of a planned entry exists as a leaf in
    // current_tree and was not removed by any plan or owns_subtree conflict.
    for &plan_path in &present_plans {
        for (idx, &byte) in plan_path.iter().enumerate() {
            if byte != b'/' {
                continue;
            }
            let ancestor = plan_path.get(..idx).unwrap_or_default();
            if best.as_deref().is_some_and(|cur| cur <= ancestor) {
                break;
            }
            if removed_plans.contains(ancestor) || covered_by_owns_subtree(ancestor) {
                continue;
            }
            if tree_cache.flat_entry_at(current_tree, ancestor)?.is_some() {
                consider(&mut best, ancestor);
                break;
            }
        }
    }

    Ok(best)
}

fn load_flat(store: &dyn ObjectStore, tree: &ObjectId) -> Result<FlatTree, CliError> {
    let root = Tree::decode(&store.get(tree)?).map_err(KernelError::from)?;
    let mut flat = BTreeMap::new();
    flatten(store, &root, &mut flat, None, EmptyDirs::Keep)?;
    Ok(flat)
}

/// Lazy per-plan diff builder so default previews and `--yes` runs avoid
/// reading extra file blobs unless `--stat`, `--patch`, or interactive `s`/`d`
/// inspection is requested.
pub(super) struct PlanDiffCache<'a> {
    store: &'a dyn ObjectStore,
    plans: &'a [Plan],
    stat_diffs: Option<Vec<FileDiff>>,
    patch_diffs: Option<Vec<FileDiff>>,
}

impl<'a> PlanDiffCache<'a> {
    pub(super) fn new(store: &'a dyn ObjectStore, plans: &'a [Plan]) -> Self {
        Self {
            store,
            plans,
            stat_diffs: None,
            patch_diffs: None,
        }
    }

    fn stat_diffs(&mut self) -> Result<&[FileDiff], CliError> {
        if let Some(ref diffs) = self.patch_diffs {
            return Ok(diffs);
        }
        if self.stat_diffs.is_none() {
            self.stat_diffs = Some(build_plan_diffs(self.store, self.plans, false)?);
        }
        Ok(self.stat_diffs.as_deref().unwrap_or(&[]))
    }

    fn patch_diffs(&mut self) -> Result<&[FileDiff], CliError> {
        if self.patch_diffs.is_none() {
            self.patch_diffs = Some(build_plan_diffs(self.store, self.plans, true)?);
        }
        Ok(self.patch_diffs.as_deref().unwrap_or(&[]))
    }
}

/// Builds `FileDiff` entries representing the transition from `plan.current` to
/// the planned post-undo state without mutating the object store.
pub(super) fn build_plan_diffs(
    store: &dyn ObjectStore,
    plans: &[Plan],
    include_patch: bool,
) -> Result<Vec<FileDiff>, CliError> {
    let mut diffs = Vec::with_capacity(plans.len());
    for plan in plans {
        match plan.action {
            Action::Refuse => continue,
            Action::Merge => {
                diffs.push(diff_merge_plan(store, plan, include_patch)?);
            }
            Action::Revert | Action::Remove | Action::Restore | Action::Conflict => {
                diffs.push(diff_path_entries(
                    store,
                    &plan.path,
                    plan.current.as_ref(),
                    plan.before.as_ref(),
                    DEFAULT_CONTEXT_LINES,
                    include_patch,
                )?);
            }
        }
    }
    Ok(diffs)
}

fn diff_merge_plan(
    store: &dyn ObjectStore,
    plan: &Plan,
    include_patch: bool,
) -> Result<FileDiff, CliError> {
    let current_bytes = match &plan.current {
        Some(entry) => read_file(store, &entry.target)?,
        None => Vec::new(),
    };
    let merged_bytes = plan.merged.as_deref().unwrap_or(&[]);
    let text_diff = diff_text_lines(&current_bytes, merged_bytes, DEFAULT_CONTEXT_LINES);
    let kind = plan.current.as_ref().map(|entry| entry.kind);
    let patch = if include_patch {
        let escaped = escape(&plan.path);
        let mut text = String::new();
        let _ = writeln!(text, "diff --ord a/{escaped} b/{escaped}");
        if current_bytes.as_slice() != merged_bytes {
            let _ = writeln!(text, "--- a/{escaped}");
            let _ = writeln!(text, "+++ b/{escaped}");
            text.push_str(&text_diff.hunks);
        }
        Some(text)
    } else {
        None
    };
    Ok(FileDiff {
        path: plan.path.clone(),
        old_path: None,
        similarity: None,
        change: DiffChangeKind::Modified,
        before_kind: kind,
        after_kind: kind,
        binary: false,
        insertions: Some(text_diff.insertions),
        deletions: Some(text_diff.deletions),
        patch,
    })
}

fn render_stat_block(diff_cache: &mut PlanDiffCache<'_>, style: Style) -> Result<String, CliError> {
    let diffs = diff_cache.stat_diffs()?;
    let mut out = String::new();
    render_stat_entries_styled(&mut out, diffs, "", style);
    render_stat_summary_styled(&mut out, diffs, style);
    Ok(out)
}

fn render_patch_block(
    diff_cache: &mut PlanDiffCache<'_>,
    style: Style,
) -> Result<String, CliError> {
    let diffs = diff_cache.patch_diffs()?;
    let mut out = String::new();
    render_patches_styled(&mut out, diffs, style);
    Ok(out)
}

fn render_preview_diffs(
    diff_cache: &mut PlanDiffCache<'_>,
    show_stat: bool,
    show_patch: bool,
    style: Style,
) -> Result<String, CliError> {
    let mut out = String::new();
    if show_patch {
        // Compute patches once; stat reuses the same `Vec<FileDiff>`.
        let _ = diff_cache.patch_diffs()?;
    }
    if show_stat {
        out.push_str(&render_stat_block(diff_cache, style)?);
    }
    if show_patch {
        out.push_str(&render_patch_block(diff_cache, style)?);
    }
    Ok(out)
}

/// The preview: one line per path and totals, with every path escaped
/// (Requirement 18.3).
pub(super) fn render_preview(plans: &[Plan], style: Style) -> String {
    let mut out = String::new();
    for plan in plans {
        let escaped = escape(&plan.path);
        if plan.action == Action::Refuse {
            out.push_str(&plan.action.styled_name(style));
            out.push(' ');
            out.push_str(&escaped);
            out.push_str(
                ": current entry is already a conflict; resolve it, then run 'ord save'\n",
            );
            continue;
        }
        out.push_str(&plan.action.styled_name(style));
        out.push(' ');
        out.push_str(&escaped);
        out.push('\n');
    }
    if plans.iter().any(|plan| plan.action == Action::Refuse) {
        out.push_str("undo refused; no changes will be applied\n");
        return out;
    }
    let count = |action| plans.iter().filter(|plan| plan.action == action).count();
    let total = plans.len();
    let merge_count = count(Action::Merge);
    let path_word = if total == 1 { "path" } else { "paths" };
    if merge_count == 0 {
        out.push_str(&format!(
            "{total} {path_word} to undo: {} revert, {} remove, {} restore, {} conflict\n",
            count(Action::Revert),
            count(Action::Remove),
            count(Action::Restore),
            count(Action::Conflict),
        ));
    } else {
        out.push_str(&format!(
            "{total} {path_word} to undo: {} revert, {} remove, {} restore, {merge_count} merge, {} conflict\n",
            count(Action::Revert),
            count(Action::Remove),
            count(Action::Restore),
            count(Action::Conflict),
        ));
    }
    out
}

/// The confirmation rule (Requirement 14.2). On a terminal the answer must be
/// `y` or `yes`; `d`/`diff` and `s`/`stat` inspect diffs and re-prompt;
/// anything else (including EOF) is a safe decline. Off a terminal only
/// `--yes` authorizes the change.
pub(super) fn confirm(
    yes: bool,
    diff_cache: &mut PlanDiffCache<'_>,
    style: Style,
) -> Result<bool, CliError> {
    let terminal = io::stdin().is_terminal();
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let stdout = io::stdout();
    let mut output = stdout.lock();
    confirm_in(&mut input, &mut output, terminal, yes, diff_cache, style)
}

fn confirm_in(
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    terminal: bool,
    yes: bool,
    diff_cache: &mut PlanDiffCache<'_>,
    style: Style,
) -> Result<bool, CliError> {
    if yes {
        return Ok(true);
    }
    if !terminal {
        return Err(CliError::NeedsYes);
    }
    let mut answer = String::new();
    loop {
        output
            .write_all(b"Undo these changes? [y/N/d/s] ")
            .and_then(|()| output.flush())
            .map_err(|source| CliError::Io {
                path: PathBuf::from("<standard output>"),
                source,
            })?;
        answer.clear();
        let bytes_read = input
            .read_line(&mut answer)
            .map_err(|source| CliError::Io {
                path: PathBuf::from("<standard input>"),
                source,
            })?;
        if bytes_read == 0 {
            output
                .write_all(b"not undoing; no changes applied\n")
                .and_then(|()| output.flush())
                .map_err(|source| CliError::Io {
                    path: PathBuf::from("<standard output>"),
                    source,
                })?;
            return Ok(false);
        }
        match answer.trim().to_ascii_lowercase().as_str() {
            "y" | "yes" => return Ok(true),
            "s" | "stat" => {
                let text = render_stat_block(diff_cache, style)?;
                output
                    .write_all(text.as_bytes())
                    .and_then(|()| output.flush())
                    .map_err(|source| CliError::Io {
                        path: PathBuf::from("<standard output>"),
                        source,
                    })?;
            }
            "d" | "diff" => {
                let text = render_patch_block(diff_cache, style)?;
                output
                    .write_all(text.as_bytes())
                    .and_then(|()| output.flush())
                    .map_err(|source| CliError::Io {
                        path: PathBuf::from("<standard output>"),
                        source,
                    })?;
            }
            _ => {
                output
                    .write_all(b"not undoing; no changes applied\n")
                    .and_then(|()| output.flush())
                    .map_err(|source| CliError::Io {
                        path: PathBuf::from("<standard output>"),
                        source,
                    })?;
                return Ok(false);
            }
        }
    }
}

/// Builds the result Tree and the new Working_Copy Revision. This runs only
/// after confirmation; before that the preview writes no objects and never
/// flattens `current_change.tree`.
pub(super) fn build_target(repo: &Repo, prepared: &Prepared) -> Result<Target, CliError> {
    repo.with_store_batch(|batch| {
        let mut target_flat = load_flat(batch, &prepared.current_change.tree)?;
        let mut has_non_text_conflict = false;
        for plan in &prepared.plans {
            match plan.action {
                Action::Conflict => {
                    let conflict = Conflict {
                        origin: ConflictOrigin::UndoRun,
                        base: conflict_side(plan.after.as_ref())?,
                        current: conflict_side(plan.current.as_ref())?,
                        other: conflict_side(plan.before.as_ref())?,
                    };
                    if !crate::wc::conflict::classify(batch, &conflict)?.is_text() {
                        has_non_text_conflict = true;
                    }
                    let id = batch.put(&conflict.encode()?)?;
                    apply_shape(
                        &mut target_flat,
                        &plan.path,
                        Some(Entry {
                            kind: EntryKind::Conflict,
                            target: id,
                        }),
                    );
                }
                Action::Merge => {
                    let bytes = plan.merged.as_deref().ok_or(CliError::Kernel(
                        KernelError::InvalidParams("merge plan is missing merged content"),
                    ))?;
                    let kind = plan
                        .current
                        .as_ref()
                        .map(|entry| entry.kind)
                        .unwrap_or(EntryKind::File);
                    let id =
                        store_file(batch, repo.config().hash, bytes, &ChunkerParams::default())?;
                    apply_shape(
                        &mut target_flat,
                        &plan.path,
                        Some(Entry { kind, target: id }),
                    );
                }
                Action::Revert | Action::Remove | Action::Restore => {
                    apply_shape(&mut target_flat, &plan.path, plan.before.clone());
                }
                Action::Refuse => {
                    return Err(CliError::UndoRunExistingConflict {
                        path: escape(&plan.path),
                    });
                }
            }
        }
        let tree = build_tree(batch, &target_flat)?;
        let revision_change = Change {
            id: prepared.current_change.id,
            parents: prepared.current_change.parents.clone(),
            predecessors: vec![prepared.current_view.working_copy.clone()],
            tree: tree.clone(),
            description: prepared.current_change.description.clone(),
            time: SystemClock.now(),
        };
        let revision = batch.put(&revision_change.encode()?)?;
        let view = View::new_with_tags(
            revision.clone(),
            prepared.current_view.branches().to_vec(),
            prepared.current_view.tags().to_vec(),
        )?;
        batch.put(&view.encode()?)?;
        Ok(Target {
            tree,
            revision,
            view,
            has_non_text_conflict,
        })
    })
}

/// A Conflict side for an entry. The format forbids nested kind-conflict
/// sides, so meeting an existing conflict is a clean error rather than a
/// lossy encoding.
fn conflict_side(entry: Option<&Entry>) -> Result<ConflictSide, CliError> {
    match entry {
        None => Ok(ConflictSide::absent()),
        Some(entry) if entry.kind != EntryKind::Conflict => {
            Ok(ConflictSide::entry(entry.kind, entry.target.clone()))
        }
        Some(_) => Err(CliError::Kernel(KernelError::InvalidParams(
            "can't make a conflict side from an existing conflict entry",
        ))),
    }
}

/// What happened, including Checkout's recovery and follow-up information.
fn render_done(
    prepared: &Prepared,
    target: &Target,
    report: &checkout::CheckoutReport,
    style: Style,
) -> String {
    render_done_with_header(
        &format!("undid agent run {}\n", prepared.run_hex),
        prepared,
        target,
        report,
        style,
    )
}

pub(super) fn render_done_with_header(
    header: &str,
    prepared: &Prepared,
    target: &Target,
    report: &checkout::CheckoutReport,
    style: Style,
) -> String {
    let mut out = header.to_owned();
    if prepared
        .plans
        .iter()
        .any(|plan| plan.action == Action::Conflict)
    {
        if target.has_non_text_conflict {
            let label = style.conflict("conflicts recorded");
            out.push_str(&format!(
                "{label}; run 'ord resolve' interactively, inspect with 'ord resolve --show' or 'ord resolve --list', or resolve with 'ord resolve --take <side> <path>' or 'ord resolve --mark-resolved <path>', then run 'ord save'\n"
            ));
        } else {
            let label = style.conflict("conflict files written");
            out.push_str(&format!(
                "{label}; run 'ord resolve' interactively or inspect with 'ord resolve --show' / 'ord resolve --list', edit them and run 'ord resolve --mark-resolved <path>' (or 'ord save'), or choose a side with 'ord resolve --take <side> <path>'\n"
            ));
        }
    }
    for rescue in &report.rescues {
        let change: String = rescue.change.render().chars().take(8).collect();
        out.push_str(&format!(
            "rescued {} files into {change}\n",
            rescue.paths.len()
        ));
    }
    for path in &report.unmaterialized {
        out.push_str("unmaterialized ");
        out.push_str(&escape(path));
        out.push('\n');
    }
    for path in &report.pending {
        out.push_str("pending ");
        out.push_str(&escape(path));
        out.push('\n');
    }
    out
}

pub(super) fn write_stdout(text: &str) -> Result<(), CliError> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard output>"),
            source,
        })
}

#[cfg(test)]
mod tests;
