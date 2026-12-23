//! `ord absorb [--from REV] [--into REVSET] [-n|--dry-run] [--json] [--force]`
//! — deterministically fold working-copy fixups into their originating ancestor
//! changes in one atomic signed operation.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;

mod hunk;
mod render;
#[cfg(test)]
mod tests;

use clap::Args;
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use self::hunk::{
    apply_target_hunks, attribute_hunk, extract_hunks, partition_non_overlapping,
    verify_clean_target_slice, Attribution, TargetPatchHunk,
};
use self::render::{render_json, render_text};
use super::dry_run::{render_wc_diff, run_dry_run};
use super::file::blame_dag_with_lines;
use super::integrate::{
    after_snapshot, dedup_preserving_order, descendants_of, ensure_no_existing_conflicts,
    load_change, load_current_view, reachable_children, resolve_revisions, resolve_single,
    rev_prefix, topo_sort,
};
use super::rebase::replay_revision;
use super::save::{id_prefix, print_snapshot_warnings, write_stdout};
use super::tree_path;
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::error::CliError;
use crate::keys::LazySigner;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout;
use crate::wc::merge::{looks_binary, split_lines};
use crate::wc::state::Entry;
use crate::wc::tree::TreeCache;

/// Arguments of `ord absorb`.
#[derive(Debug, Args)]
pub struct AbsorbArgs {
    /// Revision to absorb changes from (defaults to `@`).
    #[arg(long = "from", value_name = "REV", default_value = "@")]
    pub from: String,
    /// Revset of candidate ancestor revisions to absorb into.
    /// Defaults to local mutable ancestors of `--from` (excluding tagged and remote-tracked commits).
    #[arg(long = "into", value_name = "REVSET")]
    pub into: Option<String>,
    /// Show what absorb would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
    /// Allow absorb during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
}

/// Machine-readable reason why a hunk or file change was not absorbed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SkipReason {
    AddedFile,
    DeletedFile,
    BinaryFile,
    NonRegularFile,
    ModeChange,
    Ambiguous,
    AmbiguousInsertion,
    OutsideScope,
    PatchDoesNotApply,
}

impl SkipReason {
    const fn code(self) -> &'static str {
        match self {
            Self::AddedFile => "added_file",
            Self::DeletedFile => "deleted_file",
            Self::BinaryFile => "binary_file",
            Self::NonRegularFile => "non_regular_file",
            Self::ModeChange => "mode_change",
            Self::Ambiguous => "ambiguous",
            Self::AmbiguousInsertion => "ambiguous_insertion",
            Self::OutsideScope => "outside_scope",
            Self::PatchDoesNotApply => "patch_does_not_apply",
        }
    }

    const fn detail(self) -> &'static str {
        match self {
            Self::AddedFile => "added file cannot be absorbed into an ancestor",
            Self::DeletedFile => "deleted file cannot be absorbed into an ancestor",
            Self::BinaryFile => "binary file cannot be absorbed line-by-line",
            Self::NonRegularFile => "non-regular file entry cannot be absorbed",
            Self::ModeChange => "file mode change cannot be absorbed",
            Self::Ambiguous => "hunk spans multiple ancestor revisions",
            Self::AmbiguousInsertion => {
                "pure insertion lacks matching adjacent lines from one ancestor"
            }
            Self::OutsideScope => "target ancestor is outside --into scope",
            Self::PatchDoesNotApply => "hunk does not apply cleanly to target ancestor",
        }
    }
}

/// One hunk routed to a specific ancestor revision.
#[derive(Debug, Clone)]
struct AbsorbedHunk {
    path: Vec<u8>,
    old_range: Range<usize>,
    new_range: Range<usize>,
    target_rev: ObjectId,
    target_change_id: String,
    rewritten_target_rev: Option<ObjectId>,
}

/// One hunk or file change left in the source revision with its diagnostic reason.
#[derive(Debug, Clone)]
struct SkippedHunk {
    path: Vec<u8>,
    old_range: Option<Range<usize>>,
    new_range: Option<Range<usize>>,
    reason: SkipReason,
}

/// One revision rewritten during the absorb stack replay.
#[derive(Debug, Clone)]
struct RewrittenRevision {
    old_rev: ObjectId,
    new_rev: ObjectId,
    change_id: String,
    description: Vec<u8>,
}

/// Cached `(kind, raw_bytes)` for `(revision_id, path)` lookups.
type TargetFileCache = HashMap<(ObjectId, Vec<u8>), Option<(EntryKind, Vec<u8>)>>;

struct AbsorbPlan {
    from_rev: ObjectId,
    old_wc_tree: ObjectId,
    new_wc_tree: ObjectId,
    next_view: View,
    created: Vec<ObjectId>,
    absorbed_hunks: Vec<AbsorbedHunk>,
    skipped_hunks: Vec<SkippedHunk>,
    rewritten_revisions: Vec<RewrittenRevision>,
    conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)>,
}

/// Deterministically absorbs unambiguous in-scope hunks from `--from` (default
/// `@`) into their originating ancestor revisions and replays all affected
/// descendants in one atomic signed operation.
pub fn absorb(args: &AbsorbArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return absorb_dry_run(args, ctx);
    }

    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;

    let (report, _) = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);
    let snapshot_op = report.op.clone();

    let plan = (|| -> Result<AbsorbPlan, CliError> {
        let view = load_current_view(repo.store(), &idx)?;
        repo.with_store_batch(|batch| compute_absorb(&repo, batch, &idx, &view, args))
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    if plan.created.is_empty() {
        let out = if args.json {
            render_json(&plan, false, None)
        } else {
            render_text(&plan, false, None)
        };
        return write_stdout(&out).map_err(|e| after_snapshot(snapshot_op.as_ref(), e));
    }

    let needs_checkout = plan.old_wc_tree != plan.new_wc_tree;
    if needs_checkout {
        checkout::begin(&repo, &plan.old_wc_tree, &plan.new_wc_tree)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    }

    let resolved_signer = signer
        .resolve()
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let op = record(
        &repo,
        &mut idx,
        resolved_signer,
        op_type::ABSORB,
        &plan.next_view,
        &plan.created,
        None,
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    if needs_checkout {
        checkout::checkout(
            &repo,
            &mut idx,
            &signer,
            &plan.old_wc_tree,
            &plan.new_wc_tree,
        )
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })?;
    }

    let out = if args.json {
        render_json(&plan, false, Some(&op))
    } else {
        render_text(&plan, false, None)
    };

    write_stdout(&out)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Read-only preview of `ord absorb --dry-run`. Opens under [`LockMode::Read`]
/// and never mutates `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, or disk
/// files.
fn absorb_dry_run(args: &AbsorbArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord absorb", |state| {
        let view = state.effective_view()?;
        let plan = compute_absorb(state.repo, state.overlay, state.idx, &view, args)?;

        let out = if args.json {
            render_json(&plan, true, None)
        } else {
            let wc_diff = if plan.created.is_empty() {
                None
            } else {
                Some(render_wc_diff(
                    state.overlay,
                    &plan.old_wc_tree,
                    &plan.new_wc_tree,
                )?)
            };
            render_text(&plan, true, wc_diff.as_deref())
        };
        write_stdout(&out)
    })
}

fn compute_absorb(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &AbsorbArgs,
) -> Result<AbsorbPlan, CliError> {
    let hash_alg = repo.config().hash;
    let old_wc_change = load_change(store, &view.working_copy)?;
    let from_rev = resolve_single(repo, store, idx, view, &args.from)?;
    let from_change = load_change(store, &from_rev)?;

    let mut cache = TreeCache::new(store);
    let mut clean_trees: HashSet<ObjectId> = HashSet::new();

    ensure_no_existing_conflicts(
        &mut cache,
        &mut clean_trees,
        &from_rev,
        &from_change,
        &view.working_copy,
        "absorb from",
    )?;

    if from_change.parents.is_empty() {
        return Ok(empty_plan(from_rev, old_wc_change.tree, view.clone()));
    }
    if from_change.parents.len() > 1 {
        return Err(CliError::Integrate(format!(
            "cannot absorb from merge revision {} with multiple parents",
            rev_prefix(&from_rev)
        )));
    }

    let Some(parent_rev) = from_change.parents.first().cloned() else {
        return Ok(empty_plan(from_rev, old_wc_change.tree, view.clone()));
    };
    let parent_change = load_change(store, &parent_rev)?;
    ensure_no_existing_conflicts(
        &mut cache,
        &mut clean_trees,
        &parent_rev,
        &parent_change,
        &view.working_copy,
        "absorb into",
    )?;

    let strict_ancestors = revset::ancestors_of_with(store, [parent_rev.clone()])?;
    let eligible_targets = resolve_eligible_targets(
        repo,
        store,
        idx,
        view,
        args.into.as_deref(),
        &strict_ancestors,
    )?;

    for target_id in &eligible_targets {
        let target_change = load_change(store, target_id)?;
        ensure_no_existing_conflicts(
            &mut cache,
            &mut clean_trees,
            target_id,
            &target_change,
            &view.working_copy,
            "absorb into",
        )?;
    }

    let diff = cache.diff_trees(&parent_change.tree, &from_change.tree)?;
    if diff.is_empty() {
        return Ok(empty_plan(from_rev, old_wc_change.tree, view.clone()));
    }

    let mut skipped_hunks: Vec<SkippedHunk> = Vec::new();
    // Map (target_rev, path) -> list of candidate target patch hunks.
    let mut pending_patches: HashMap<ObjectId, BTreeMap<Vec<u8>, Vec<TargetPatchHunk>>> =
        HashMap::new();
    let mut target_changes_cache: HashMap<ObjectId, Change> = HashMap::new();
    let mut target_file_cache: TargetFileCache = HashMap::new();

    for (path, change) in &diff {
        match (&change.old, &change.new) {
            (None, Some(_)) => {
                skipped_hunks.push(SkippedHunk {
                    path: path.clone(),
                    old_range: None,
                    new_range: None,
                    reason: SkipReason::AddedFile,
                });
            }
            (Some(_), None) => {
                skipped_hunks.push(SkippedHunk {
                    path: path.clone(),
                    old_range: None,
                    new_range: None,
                    reason: SkipReason::DeletedFile,
                });
            }
            (Some(old_entry), Some(new_entry)) => {
                if !matches!(old_entry.kind, EntryKind::File | EntryKind::Executable)
                    || !matches!(new_entry.kind, EntryKind::File | EntryKind::Executable)
                {
                    skipped_hunks.push(SkippedHunk {
                        path: path.clone(),
                        old_range: None,
                        new_range: None,
                        reason: SkipReason::NonRegularFile,
                    });
                    continue;
                }
                if old_entry.target == new_entry.target {
                    if old_entry.kind != new_entry.kind {
                        skipped_hunks.push(SkippedHunk {
                            path: path.clone(),
                            old_range: None,
                            new_range: None,
                            reason: SkipReason::ModeChange,
                        });
                    }
                    continue;
                }
                if old_entry.kind != new_entry.kind {
                    skipped_hunks.push(SkippedHunk {
                        path: path.clone(),
                        old_range: None,
                        new_range: None,
                        reason: SkipReason::ModeChange,
                    });
                }

                let old_bytes = read_file(store, &old_entry.target)?;
                let new_bytes = read_file(store, &new_entry.target)?;
                if looks_binary(&old_bytes) || looks_binary(&new_bytes) {
                    skipped_hunks.push(SkippedHunk {
                        path: path.clone(),
                        old_range: None,
                        new_range: None,
                        reason: SkipReason::BinaryFile,
                    });
                    continue;
                }

                let old_lines = split_lines(&old_bytes);
                let new_lines = split_lines(&new_bytes);
                let hunks = extract_hunks(&old_lines, &new_lines);
                if hunks.is_empty() {
                    continue;
                }

                let names: Vec<Vec<u8>> = path.split(|&b| b == b'/').map(Vec::from).collect();
                let blame = blame_dag_with_lines(store, &parent_rev, &names, 0..old_lines.len())?;

                for hunk in hunks {
                    match attribute_hunk(&hunk, &old_lines, &blame, &eligible_targets) {
                        Attribution::Skipped(reason) => {
                            skipped_hunks.push(SkippedHunk {
                                path: path.clone(),
                                old_range: Some(hunk.old_range),
                                new_range: Some(hunk.new_range),
                                reason,
                            });
                        }
                        Attribution::Matched {
                            target_rev,
                            target_range,
                        } => {
                            let target_file = load_target_file(
                                store,
                                &mut target_changes_cache,
                                &mut target_file_cache,
                                &target_rev,
                                path,
                                &names,
                            )?;
                            let Some((_, target_bytes)) = target_file else {
                                skipped_hunks.push(SkippedHunk {
                                    path: path.clone(),
                                    old_range: Some(hunk.old_range),
                                    new_range: Some(hunk.new_range),
                                    reason: SkipReason::PatchDoesNotApply,
                                });
                                continue;
                            };
                            if looks_binary(target_bytes) {
                                skipped_hunks.push(SkippedHunk {
                                    path: path.clone(),
                                    old_range: Some(hunk.old_range),
                                    new_range: Some(hunk.new_range),
                                    reason: SkipReason::BinaryFile,
                                });
                                continue;
                            }
                            let target_lines = split_lines(target_bytes);
                            if !verify_clean_target_slice(
                                &target_lines,
                                &target_range,
                                &old_lines,
                                &hunk.old_range,
                            ) {
                                skipped_hunks.push(SkippedHunk {
                                    path: path.clone(),
                                    old_range: Some(hunk.old_range),
                                    new_range: Some(hunk.new_range),
                                    reason: SkipReason::PatchDoesNotApply,
                                });
                                continue;
                            }

                            let replacement: Vec<Vec<u8>> = new_lines
                                .get(hunk.new_range.clone())
                                .unwrap_or_default()
                                .iter()
                                .map(|line| line.to_vec())
                                .collect();
                            pending_patches
                                .entry(target_rev)
                                .or_default()
                                .entry(path.clone())
                                .or_default()
                                .push(TargetPatchHunk {
                                    old_range: hunk.old_range,
                                    new_range: hunk.new_range,
                                    target_range,
                                    replacement,
                                });
                        }
                    }
                }
            }
            (None, None) => {}
        }
    }

    // Apply non-overlapping patches per (target_rev, path) and build per-target tree deltas.
    let mut target_tree_deltas: HashMap<ObjectId, BTreeMap<Vec<u8>, Option<Entry>>> =
        HashMap::new();
    let mut absorbed_hunks: Vec<AbsorbedHunk> = Vec::new();

    // Sort target revisions deterministically by digest before building blobs and records.
    let mut target_revs: Vec<ObjectId> = pending_patches.keys().cloned().collect();
    target_revs.sort_by(|a, b| a.digest().cmp(b.digest()));

    for target_rev in target_revs {
        let Some(files) = pending_patches.remove(&target_rev) else {
            continue;
        };
        let target_change = load_change_cached(store, &mut target_changes_cache, &target_rev)?;
        let target_change_id = target_change.id.render();

        for (path, mut patch_hunks) in files {
            let names: Vec<Vec<u8>> = path.split(|&b| b == b'/').map(Vec::from).collect();
            let Some((entry_kind, target_bytes)) = load_target_file(
                store,
                &mut target_changes_cache,
                &mut target_file_cache,
                &target_rev,
                &path,
                &names,
            )?
            else {
                for h in patch_hunks {
                    skipped_hunks.push(SkippedHunk {
                        path: path.clone(),
                        old_range: Some(h.old_range),
                        new_range: Some(h.new_range),
                        reason: SkipReason::PatchDoesNotApply,
                    });
                }
                continue;
            };
            let entry_kind = *entry_kind;
            let target_lines = split_lines(target_bytes);

            let (applicable, conflicting) = partition_non_overlapping(&mut patch_hunks);
            for h in conflicting {
                skipped_hunks.push(SkippedHunk {
                    path: path.clone(),
                    old_range: Some(h.old_range),
                    new_range: Some(h.new_range),
                    reason: SkipReason::PatchDoesNotApply,
                });
            }
            if applicable.is_empty() {
                continue;
            }

            let patched_bytes = apply_target_hunks(&target_lines, &applicable);
            let new_blob_id =
                store_file(store, hash_alg, &patched_bytes, &ChunkerParams::default())?;
            target_tree_deltas
                .entry(target_rev.clone())
                .or_default()
                .insert(
                    path.clone(),
                    Some(Entry {
                        kind: entry_kind,
                        target: new_blob_id,
                    }),
                );

            for h in applicable {
                absorbed_hunks.push(AbsorbedHunk {
                    path: path.clone(),
                    old_range: h.old_range,
                    new_range: h.new_range,
                    target_rev: target_rev.clone(),
                    target_change_id: target_change_id.clone(),
                    rewritten_target_rev: None,
                });
            }
        }
    }

    // Sort absorbed and skipped hunks deterministically by path then line range.
    absorbed_hunks.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.old_range.start.cmp(&b.old_range.start))
            .then_with(|| a.new_range.start.cmp(&b.new_range.start))
    });
    skipped_hunks.sort_by(|a, b| {
        a.path.cmp(&b.path).then_with(|| {
            let a_key = (
                a.old_range.as_ref().map_or(0, |r| r.start),
                a.new_range.as_ref().map_or(0, |r| r.start),
            );
            let b_key = (
                b.old_range.as_ref().map_or(0, |r| r.start),
                b.new_range.as_ref().map_or(0, |r| r.start),
            );
            a_key.cmp(&b_key)
        })
    });

    if target_tree_deltas.is_empty() {
        return Ok(AbsorbPlan {
            from_rev,
            old_wc_tree: old_wc_change.tree.clone(),
            new_wc_tree: old_wc_change.tree,
            next_view: view.clone(),
            created: Vec::new(),
            absorbed_hunks,
            skipped_hunks,
            rewritten_revisions: Vec::new(),
            conflicted_revs: Vec::new(),
        });
    }

    // Rewrite all targeted ancestors and replay all reachable descendants in topological order.
    let children = reachable_children(store, view)?;
    let targeted_roots: Vec<ObjectId> = target_tree_deltas.keys().cloned().collect();
    let mut to_rewrite = descendants_of(targeted_roots.iter().cloned(), &children);
    to_rewrite.extend(targeted_roots);
    let order = topo_sort(store, &to_rewrite)?;

    for rev_id in &order {
        let change = load_change(store, rev_id)?;
        ensure_no_existing_conflicts(
            &mut cache,
            &mut clean_trees,
            rev_id,
            &change,
            &view.working_copy,
            "absorb through",
        )?;
    }

    let now = SystemClock.now();
    let mut rewritten: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut created: Vec<ObjectId> = Vec::new();
    let mut rewritten_revisions: Vec<RewrittenRevision> = Vec::new();
    let mut conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::new();

    for rev_id in order {
        let old_change = load_change(cache.store(), &rev_id)?;
        let new_parents = dedup_preserving_order(
            old_change
                .parents
                .iter()
                .map(|p| rewritten.get(p).cloned().unwrap_or_else(|| p.clone()))
                .collect(),
        );

        let effective_change = if let Some(delta) = target_tree_deltas.get(&rev_id) {
            let patched_tree = cache.patch_tree(store, &old_change.tree, delta)?;
            Change {
                id: old_change.id,
                parents: old_change.parents.clone(),
                predecessors: old_change.predecessors.clone(),
                tree: patched_tree,
                description: old_change.description.clone(),
                time: old_change.time,
            }
        } else {
            old_change.clone()
        };

        let (new_id, conflicts) = replay_revision(
            &mut cache,
            hash_alg,
            &rev_id,
            &effective_change,
            new_parents,
            now,
        )?;

        rewritten.insert(rev_id.clone(), new_id.clone());
        created.push(new_id.clone());
        rewritten_revisions.push(RewrittenRevision {
            old_rev: rev_id,
            new_rev: new_id.clone(),
            change_id: old_change.id.render(),
            description: old_change.description,
        });
        if !conflicts.is_empty() {
            conflicted_revs.push((new_id, conflicts));
        }
    }

    for hunk in &mut absorbed_hunks {
        hunk.rewritten_target_rev = rewritten.get(&hunk.target_rev).cloned();
    }

    let next_wc = rewritten
        .get(&view.working_copy)
        .cloned()
        .unwrap_or_else(|| view.working_copy.clone());
    let next_branches: Vec<(Vec<u8>, ObjectId)> = view
        .branches()
        .iter()
        .map(|(name, tip)| {
            let updated = rewritten.get(tip).cloned().unwrap_or_else(|| tip.clone());
            (name.clone(), updated)
        })
        .collect();
    let next_view = View::new_with_tags(next_wc.clone(), next_branches, view.tags().to_vec())?;
    let new_wc_change = load_change(store, &next_wc)?;

    Ok(AbsorbPlan {
        from_rev,
        old_wc_tree: old_wc_change.tree,
        new_wc_tree: new_wc_change.tree,
        next_view,
        created,
        absorbed_hunks,
        skipped_hunks,
        rewritten_revisions,
        conflicted_revs,
    })
}

fn empty_plan(from_rev: ObjectId, wc_tree: ObjectId, view: View) -> AbsorbPlan {
    AbsorbPlan {
        from_rev,
        old_wc_tree: wc_tree.clone(),
        new_wc_tree: wc_tree,
        next_view: view,
        created: Vec::new(),
        absorbed_hunks: Vec::new(),
        skipped_hunks: Vec::new(),
        rewritten_revisions: Vec::new(),
        conflicted_revs: Vec::new(),
    }
}

/// Resolves the set of eligible ancestor target revisions.
///
/// - When `--into <REVSET>` is provided, restricts candidates to resolved
///   revisions that are strict ancestors of `--from`.
/// - Otherwise, defaults to local mutable strict ancestors of `--from`,
///   excluding tagged revisions, remote-tracked commits, and their ancestors.
fn resolve_eligible_targets(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    into_expr: Option<&str>,
    strict_ancestors: &HashSet<ObjectId>,
) -> Result<HashSet<ObjectId>, CliError> {
    if let Some(expr) = into_expr {
        let resolved = resolve_revisions(repo, store, idx, view, &[expr.to_owned()])?;
        return Ok(resolved
            .into_iter()
            .filter(|rev| strict_ancestors.contains(rev))
            .collect());
    }

    let mut immutable_seeds: Vec<ObjectId> =
        view.tags().iter().map(|(_, rev)| rev.clone()).collect();
    let remotes = revset::current_remote_branches(repo, store, idx)?;
    immutable_seeds.extend(remotes.into_values());

    if immutable_seeds.is_empty() {
        return Ok(strict_ancestors.clone());
    }
    let immutable = revset::ancestors_of_with(store, immutable_seeds)?;
    Ok(strict_ancestors.difference(&immutable).cloned().collect())
}

fn load_change_cached<'a>(
    store: &dyn ObjectStore,
    cache: &'a mut HashMap<ObjectId, Change>,
    id: &ObjectId,
) -> Result<&'a Change, CliError> {
    if !cache.contains_key(id) {
        let change = load_change(store, id)?;
        cache.insert(id.clone(), change);
    }
    cache
        .get(id)
        .ok_or_else(|| pqvcs_kernel::KernelError::NotFound(id.clone()).into())
}

fn load_target_file<'a>(
    store: &dyn ObjectStore,
    changes_cache: &mut HashMap<ObjectId, Change>,
    file_cache: &'a mut TargetFileCache,
    rev_id: &ObjectId,
    path: &[u8],
    names: &[Vec<u8>],
) -> Result<Option<&'a (EntryKind, Vec<u8>)>, CliError> {
    let key = (rev_id.clone(), path.to_vec());
    if !file_cache.contains_key(&key) {
        let change = load_change_cached(store, changes_cache, rev_id)?;
        let tree_id = change.tree.clone();
        let loaded = match tree_path::lookup_in_store(store, &tree_id, names)? {
            Some((kind @ (EntryKind::File | EntryKind::Executable), blob_id)) => {
                let bytes = read_file(store, &blob_id)?;
                Some((kind, bytes))
            }
            _ => None,
        };
        file_cache.insert(key.clone(), loaded);
    }
    Ok(file_cache.get(&key).and_then(Option::as_ref))
}
