//! `ord absorb [--from REV] [--into REVSET] [-n|--dry-run] [--force] [PATHS...]`
//! — conservatively route unambiguous text hunks from a source revision into
//! their originating ancestor revisions in one atomic `op_type::REBASE` op.

mod output;
mod route;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::PathBuf;

use clap::Args;
use pqvcs_cli_engine::commands::apply_core::hunk::apply_hunks_exact;
use pqvcs_cli_engine::commands::apply_core::parser::Hunk;
use pqvcs_cli_engine::revset::current_remote_branches;
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, EntryKind, View};
use pqvcs_kernel::store::ObjectStore;

use super::integrate::{
    dedup_preserving_order, descendants_of, ensure_no_existing_conflicts, load_change,
    parents_tree, reachable_children, resolve_revisions, resolve_single, rev_prefix, topo_sort,
};
use super::rebase::replay_revision;
use super::reshape::{
    run_reshape_dry_run_with_output, run_reshape_with_output, ReshapePlan, ReshapeSummary,
};
use super::save::paths_for_repo;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc::state::Entry;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge;

use self::output::emit_absorb_output;
use self::route::{plan_file_hunks, AbsorbHunkRecord, SkippedHunkRecord};

/// Stable schema tag for `ord absorb --json` payloads.
pub(crate) const ABSORB_JSON_SCHEMA: &str = "pqvcs/absorb/v1";

/// Arguments of `ord absorb`.
#[derive(Debug, Args)]
pub struct AbsorbArgs {
    /// Source revision to absorb changes from (default `@`).
    #[arg(long, value_name = "REV")]
    pub from: Option<String>,
    /// Override mutable candidate target revisions (default: local ancestors not reachable from remotes).
    #[arg(long, value_name = "REVSET")]
    pub into: Option<String>,
    /// Show planned hunk routing and skip reasons without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Allow absorb during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
    /// Absorb only changes under these paths (default: all modified files in the source revision).
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Role of a revision rewritten during `ord absorb`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RewrittenRole {
    Target,
    Source,
    Descendant,
}

impl RewrittenRole {
    fn as_str(self) -> &'static str {
        match self {
            Self::Target => "target",
            Self::Source => "source",
            Self::Descendant => "descendant",
        }
    }
}

/// One revision rewritten during `ord absorb`.
#[derive(Debug, Clone)]
struct RewrittenRevRecord {
    change_id: ChangeId,
    old_revision: ObjectId,
    new_revision: ObjectId,
    role: RewrittenRole,
}

/// Complete report produced by `compute_absorb` for human and JSON output.
#[derive(Debug)]
struct AbsorbReport {
    dry_run: bool,
    source_revision: ObjectId,
    source_change_id: ChangeId,
    absorbed_hunks: Vec<AbsorbHunkRecord>,
    rewritten_revisions: Vec<RewrittenRevRecord>,
    skipped_hunks: Vec<SkippedHunkRecord>,
    conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)>,
}

/// Conservatively absorbs unambiguous working-copy or `--from` hunks into their
/// originating ancestor revisions and replays descendants atomically.
pub fn absorb(args: &AbsorbArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return run_reshape_dry_run_with_output(
            ctx,
            args.force,
            "ord absorb",
            |repo, store, idx, view| {
                let repo_paths = paths_for_repo(repo, ctx.work_dir(), &args.paths)?;
                compute_absorb(repo, store, idx, view, args, &repo_paths, true)
            },
            |ctx, _store, _plan, report| emit_absorb_output(ctx, None, &report),
        );
    }

    let key_store = crate::keys::device_key_store()?;
    run_reshape_with_output(
        ctx,
        &key_store,
        args.force,
        |repo, store, idx, view| {
            let repo_paths = paths_for_repo(repo, ctx.work_dir(), &args.paths)?;
            compute_absorb(repo, store, idx, view, args, &repo_paths, false)
        },
        |ctx, _plan, op, report| emit_absorb_output(ctx, op, &report),
    )
}

fn compute_absorb(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &AbsorbArgs,
    repo_paths: &[Vec<u8>],
    dry_run: bool,
) -> Result<(Option<ReshapePlan>, AbsorbReport), CliError> {
    let hash_alg = repo.config().hash;
    let old_wc_change = load_change(store, &view.working_copy)?;
    let source_expr = args.from.as_deref().unwrap_or("@");
    let source_id = resolve_single(repo, store, idx, view, source_expr)?;
    let source_change = load_change(store, &source_id)?;

    let parent_id = match source_change.parents.as_slice() {
        [] => {
            return Err(CliError::Integrate(format!(
                "cannot absorb root revision {} with no parent",
                rev_prefix(&source_id)
            )));
        }
        [only] => only.clone(),
        _ => {
            return Err(CliError::Integrate(format!(
                "cannot absorb merge revision {} with multiple parents",
                rev_prefix(&source_id)
            )));
        }
    };
    let parent_change = load_change(store, &parent_id)?;

    let mut cache = TreeCache::new(store);
    let mut clean_trees: HashSet<ObjectId> = HashSet::new();
    ensure_no_existing_conflicts(
        &mut cache,
        &mut clean_trees,
        &source_id,
        &source_change,
        &view.working_copy,
        "absorb",
    )?;

    // Collect all strict ancestors of `source_id`.
    let ancestors_of_source = collect_ancestors(store, std::slice::from_ref(&parent_id))?;

    // Compute immutable remote-tracked ancestors and mutable candidate set.
    let remotes = current_remote_branches(repo, store, idx)?;
    let remote_tips: Vec<ObjectId> = remotes.values().cloned().collect();
    let immutable_remote = collect_ancestors(store, &remote_tips)?;

    let candidates: HashSet<ObjectId> = if let Some(into_expr) = args.into.as_deref() {
        let resolved = resolve_revisions(repo, store, idx, view, &[into_expr.to_owned()])?;
        resolved
            .into_iter()
            .filter(|rev| ancestors_of_source.contains(rev))
            .collect()
    } else {
        ancestors_of_source
            .iter()
            .filter(|rev| !immutable_remote.contains(*rev))
            .cloned()
            .collect()
    };

    // Refuse if any candidate target already contains unresolved conflicts.
    let mut sorted_candidates: Vec<ObjectId> = candidates.iter().cloned().collect();
    sorted_candidates.sort_by(|a, b| a.digest().cmp(b.digest()));
    for cand_id in &sorted_candidates {
        let cand_change = load_change(store, cand_id)?;
        ensure_no_existing_conflicts(
            &mut cache,
            &mut clean_trees,
            cand_id,
            &cand_change,
            &view.working_copy,
            "absorb into",
        )?;
    }

    // Route discrete hunks per modified file.
    let routing = plan_file_hunks(
        repo,
        store,
        &mut cache,
        &parent_id,
        &parent_change.tree,
        &source_change.tree,
        repo_paths,
        &candidates,
        &immutable_remote,
        args.into.is_some(),
    )?;

    if routing.absorbed_hunks.is_empty() {
        let report = AbsorbReport {
            dry_run,
            source_revision: source_id,
            source_change_id: source_change.id,
            absorbed_hunks: Vec::new(),
            rewritten_revisions: Vec::new(),
            skipped_hunks: routing.skipped_hunks,
            conflicted_revs: Vec::new(),
        };
        return Ok((None, report));
    }

    // Determine all targeted revisions and affected descendants.
    let targeted: HashSet<ObjectId> = routing.target_hunks.keys().cloned().collect();
    let children = reachable_children(store, view)?;
    let mut affected = descendants_of(targeted.iter().cloned(), &children);
    affected.extend(targeted.iter().cloned());
    affected.insert(source_id.clone());
    affected.extend(descendants_of([source_id.clone()], &children));

    let mut sorted_affected: Vec<ObjectId> = affected.iter().cloned().collect();
    sorted_affected.sort_by(|a, b| a.digest().cmp(b.digest()));
    for rev_id in &sorted_affected {
        let change = load_change(store, rev_id)?;
        ensure_no_existing_conflicts(
            &mut cache,
            &mut clean_trees,
            rev_id,
            &change,
            &view.working_copy,
            "absorb",
        )?;
    }

    // Materialize the remaining source tree containing only unabsorbed changes.
    let remaining_source_tree = if routing.remaining_source_patches.is_empty() {
        source_change.tree.clone()
    } else {
        cache.patch_tree(
            store,
            &source_change.tree,
            &routing.remaining_source_patches,
        )?
    };

    // Rewrite targeted revisions, intermediate revisions, source, and descendants in topo order.
    let order = topo_sort(store, &affected)?;
    let now = SystemClock.now();
    let mut rewritten: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut created: Vec<ObjectId> = Vec::new();
    let mut rewritten_revisions: Vec<RewrittenRevRecord> = Vec::new();
    let mut conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::new();

    for rev_id in order {
        let change = load_change(store, &rev_id)?;
        let new_parents = dedup_preserving_order(
            change
                .parents
                .iter()
                .map(|p| rewritten.get(p).cloned().unwrap_or_else(|| p.clone()))
                .collect(),
        );

        if let Some(per_file_hunks) = routing.target_hunks.get(&rev_id) {
            let (base_tree, mut conflicts) = if new_parents == change.parents {
                (change.tree.clone(), Vec::new())
            } else {
                let old_parent_tree = parents_tree(
                    &mut cache,
                    hash_alg,
                    &change.parents,
                    ConflictOrigin::Rebase,
                )?
                .tree;
                let new_parent_res =
                    parents_tree(&mut cache, hash_alg, &new_parents, ConflictOrigin::Rebase)?;
                if old_parent_tree == new_parent_res.tree {
                    (change.tree.clone(), new_parent_res.conflicts)
                } else {
                    let merged = tree_merge::merge_trees_with_cache(
                        &mut cache,
                        hash_alg,
                        &old_parent_tree,
                        &new_parent_res.tree,
                        &change.tree,
                        ConflictOrigin::Rebase,
                    )?;
                    (merged.tree, merged.conflicts)
                }
            };

            let patched_tree = apply_target_hunks(
                store,
                &mut cache,
                hash_alg,
                &base_tree,
                per_file_hunks,
                repo.config().case_insensitive,
            )?;

            let new_target = Change {
                id: change.id,
                parents: new_parents,
                predecessors: vec![rev_id.clone(), source_id.clone()],
                tree: patched_tree,
                description: change.description.clone(),
                time: now,
            };
            let new_id = store.put(&new_target.encode()?)?;
            rewritten.insert(rev_id.clone(), new_id.clone());
            created.push(new_id.clone());
            rewritten_revisions.push(RewrittenRevRecord {
                change_id: change.id,
                old_revision: rev_id,
                new_revision: new_id.clone(),
                role: RewrittenRole::Target,
            });
            conflicts.sort();
            conflicts.dedup();
            if !conflicts.is_empty() {
                conflicted_revs.push((new_id, conflicts));
            }
        } else if rev_id == source_id {
            let new_parent_res =
                parents_tree(&mut cache, hash_alg, &new_parents, ConflictOrigin::Rebase)?;
            let (new_src_tree, conflicts) = if parent_change.tree == new_parent_res.tree {
                (remaining_source_tree.clone(), new_parent_res.conflicts)
            } else if remaining_source_tree == parent_change.tree {
                (new_parent_res.tree, new_parent_res.conflicts)
            } else {
                let merged = tree_merge::merge_trees_with_cache(
                    &mut cache,
                    hash_alg,
                    &parent_change.tree,
                    &new_parent_res.tree,
                    &remaining_source_tree,
                    ConflictOrigin::Rebase,
                )?;
                (merged.tree, merged.conflicts)
            };

            let new_source = Change {
                id: source_change.id,
                parents: new_parents,
                predecessors: vec![source_id.clone()],
                tree: new_src_tree,
                description: source_change.description.clone(),
                time: now,
            };
            let new_id = store.put(&new_source.encode()?)?;
            rewritten.insert(rev_id.clone(), new_id.clone());
            created.push(new_id.clone());
            rewritten_revisions.push(RewrittenRevRecord {
                change_id: source_change.id,
                old_revision: rev_id,
                new_revision: new_id.clone(),
                role: RewrittenRole::Source,
            });
            if !conflicts.is_empty() {
                conflicted_revs.push((new_id, conflicts));
            }
        } else {
            let (new_id, conflicts) =
                replay_revision(&mut cache, hash_alg, &rev_id, &change, new_parents, now)?;
            rewritten.insert(rev_id.clone(), new_id.clone());
            created.push(new_id.clone());
            rewritten_revisions.push(RewrittenRevRecord {
                change_id: change.id,
                old_revision: rev_id,
                new_revision: new_id.clone(),
                role: RewrittenRole::Descendant,
            });
            if !conflicts.is_empty() {
                conflicted_revs.push((new_id, conflicts));
            }
        }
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

    let mut absorbed_hunks = routing.absorbed_hunks;
    for hunk in &mut absorbed_hunks {
        hunk.new_target_revision = rewritten.get(&hunk.target_revision).cloned();
    }

    let report = AbsorbReport {
        dry_run,
        source_revision: source_id,
        source_change_id: source_change.id,
        absorbed_hunks,
        rewritten_revisions,
        skipped_hunks: routing.skipped_hunks,
        conflicted_revs: conflicted_revs.clone(),
    };

    let plan = ReshapePlan {
        old_wc_tree: old_wc_change.tree,
        new_wc_tree: new_wc_change.tree,
        next_view,
        created,
        summary: ReshapeSummary::None,
        conflicted_revs,
    };

    Ok((Some(plan), report))
}

fn collect_ancestors(
    store: &dyn ObjectStore,
    starts: &[ObjectId],
) -> Result<HashSet<ObjectId>, CliError> {
    let mut visited = HashSet::new();
    let mut queue: VecDeque<ObjectId> = VecDeque::new();
    for start in starts {
        if visited.insert(start.clone()) {
            queue.push_back(start.clone());
        }
    }
    while let Some(rev_id) = queue.pop_front() {
        let change = load_change(store, &rev_id)?;
        for parent in change.parents {
            if visited.insert(parent.clone()) {
                queue.push_back(parent);
            }
        }
    }
    Ok(visited)
}

fn apply_target_hunks(
    store: &dyn ObjectStore,
    cache: &mut TreeCache<'_>,
    hash_alg: pqvcs_kernel::hash::HashAlgorithm,
    base_tree: &ObjectId,
    per_file_hunks: &BTreeMap<Vec<u8>, Vec<Hunk>>,
    case_insensitive: bool,
) -> Result<ObjectId, CliError> {
    let mut patches: BTreeMap<Vec<u8>, Option<Entry>> = BTreeMap::new();
    for (path, hunks) in per_file_hunks {
        let segments: Vec<Vec<u8>> = path.split(|&b| b == b'/').map(|seg| seg.to_vec()).collect();
        let Some((kind, blob_id)) = pqvcs_cli_core::tree_path::lookup_cached(
            cache,
            base_tree,
            &segments,
            case_insensitive,
        )?
        else {
            return Err(CliError::Integrate(format!(
                "target revision no longer contains regular file {}",
                escape(path)
            )));
        };
        if !matches!(kind, EntryKind::File | EntryKind::Executable) {
            return Err(CliError::Integrate(format!(
                "target revision path {} is not a regular file",
                escape(path)
            )));
        }
        let orig_bytes = read_file(store, &blob_id)?;
        let patched_bytes = apply_hunks_exact(&orig_bytes, hunks).map_err(|err| {
            CliError::Integrate(format!(
                "exact hunk application failed while rewriting {} ({}): {}",
                escape(path),
                err.header,
                err.reason
            ))
        })?;
        let new_blob_id = store_file(store, hash_alg, &patched_bytes, &ChunkerParams::default())?;
        patches.insert(
            path.clone(),
            Some(Entry {
                kind,
                target: new_blob_id,
            }),
        );
    }
    cache.patch_tree(store, base_tree, &patches)
}
