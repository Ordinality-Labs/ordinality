//! `ord absorb [--from REV] [--into REVSET] [-n|--dry-run] [--force] [PATHS...]`
//! — conservatively route unambiguous text hunks from a source revision into
//! their originating ancestor revisions in one atomic `op_type::REBASE` op.

mod ancestry;
mod output;
mod route;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::rc::Rc;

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
    dedup_preserving_order, descendants_of_any_in_repo_cached, ensure_no_existing_conflicts,
    load_change, parents_tree, replay_revision_with_cache, resolve_revisions, resolve_single,
    rev_prefix, topo_sort,
};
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
use pqvcs_cli_wc::wc::resolution_cache::open_resolution_cache_if_enabled;

use self::ancestry::{AncestryResolver, TargetScope};
use self::output::emit_absorb_output;
use self::route::{plan_file_hunks, AbsorbHunkRecord, SkippedHunkRecord};

/// Stable schema tag for `ord absorb --json` payloads.
pub(crate) const ABSORB_JSON_SCHEMA: &str = "pqvcs/absorb/v1";

/// Arguments of `ord absorb`.
#[derive(Debug)]
pub struct AbsorbArgs {
    /// Source revision to absorb changes from (default `@`).
    pub from: Option<String>,
    /// Override mutable candidate target revisions (default: local ancestors not reachable from remotes).
    pub into: Option<String>,
    /// Show planned hunk routing and skip reasons without modifying the repository or working copy.
    pub dry_run: bool,
    /// Allow absorb during an active Git operation (overrides the Git-operation guard).
    pub force: bool,
    /// Absorb only changes under these paths (default: all modified files in the source revision).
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
        |ctx, _repo, _plan, op, report| emit_absorb_output(ctx, op, &report),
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
    let active_wc = repo.workspace_working_copy(view)?;
    let old_wc_change = load_change(store, active_wc)?;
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
    cache.load_local_stats(repo);
    ensure_no_existing_conflicts(&mut cache, &source_id, &source_change, active_wc, "absorb")?;

    let mut change_cache: HashMap<ObjectId, Rc<Change>> = HashMap::new();
    change_cache.insert(source_id.clone(), Rc::new(source_change.clone()));
    change_cache.insert(parent_id.clone(), Rc::new(parent_change.clone()));

    let (scope, mut ancestry) = if let Some(into_expr) = args.into.as_deref() {
        let resolved: HashSet<ObjectId> =
            resolve_revisions(repo, store, idx, view, &[into_expr.to_owned()])?
                .into_iter()
                .collect();
        (
            TargetScope::Explicit(resolved),
            AncestryResolver::new(Vec::new()),
        )
    } else {
        let remotes = current_remote_branches(repo, store, idx)?;
        let remote_tips: Vec<ObjectId> = remotes.values().cloned().collect();
        if remote_tips.is_empty() {
            (TargetScope::AllAncestors, AncestryResolver::new(Vec::new()))
        } else {
            (TargetScope::NonRemote, AncestryResolver::new(remote_tips))
        }
    };

    // Route discrete hunks per modified file, checking conflicts on each blamed
    // mutable target once when first encountered.
    let routing = plan_file_hunks(
        repo,
        store,
        &mut cache,
        &mut change_cache,
        active_wc,
        &parent_id,
        &parent_change.tree,
        &source_change.tree,
        repo_paths,
        &scope,
        &mut ancestry,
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
    let mut desc_changes: HashMap<ObjectId, Change> = HashMap::new();
    let mut affected = descendants_of_any_in_repo_cached(
        repo,
        store,
        view,
        targeted.iter().chain(std::iter::once(&source_id)),
        &mut desc_changes,
    )?;
    affected.extend(targeted.iter().cloned());
    affected.insert(source_id.clone());

    let mut sorted_affected: Vec<ObjectId> = affected.iter().cloned().collect();
    sorted_affected.sort_by(|a, b| a.digest().cmp(b.digest()));
    for rev_id in &sorted_affected {
        let change = load_change(store, rev_id)?;
        ensure_no_existing_conflicts(&mut cache, rev_id, &change, active_wc, "absorb")?;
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
    let res_cache = open_resolution_cache_if_enabled(repo.dir(), false);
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
                    let merged = tree_merge::merge_trees_with_resolution_cache(
                        &mut cache,
                        hash_alg,
                        &old_parent_tree,
                        &new_parent_res.tree,
                        &change.tree,
                        ConflictOrigin::Rebase,
                        res_cache.as_ref(),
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
                repo.config().name_folding(),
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
                let merged = tree_merge::merge_trees_with_resolution_cache(
                    &mut cache,
                    hash_alg,
                    &parent_change.tree,
                    &new_parent_res.tree,
                    &remaining_source_tree,
                    ConflictOrigin::Rebase,
                    res_cache.as_ref(),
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
            let (new_id, conflicts, _) = replay_revision_with_cache(
                &mut cache,
                hash_alg,
                &rev_id,
                &change,
                new_parents,
                now,
                res_cache.as_ref(),
            )?;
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

    let next_view =
        view.remap_revisions(|id| rewritten.get(id).cloned().unwrap_or_else(|| id.clone()));
    let new_wc_change = load_change(store, repo.workspace_working_copy(&next_view)?)?;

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

    if !dry_run {
        cache.persist_local_stats(repo);
    }

    let plan = ReshapePlan {
        old_wc_tree: old_wc_change.tree,
        new_wc_tree: new_wc_change.tree,
        next_view,
        created,
        summary: ReshapeSummary::None,
        conflicted_revs,
        preview_diff: None,
    };

    Ok((Some(plan), report))
}

fn apply_target_hunks(
    store: &dyn ObjectStore,
    cache: &mut TreeCache<'_>,
    hash_alg: pqvcs_kernel::hash::HashAlgorithm,
    base_tree: &ObjectId,
    per_file_hunks: &BTreeMap<Vec<u8>, Vec<Hunk>>,
    folding: crate::wc::portable::NameFolding,
) -> Result<ObjectId, CliError> {
    let mut patches: BTreeMap<Vec<u8>, Option<Entry>> = BTreeMap::new();
    for (path, hunks) in per_file_hunks {
        let segments: Vec<Vec<u8>> = path.split(|&b| b == b'/').map(|seg| seg.to_vec()).collect();
        let Some((kind, blob_id)) =
            pqvcs_cli_core::tree_path::lookup_cached(cache, base_tree, &segments, folding)?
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

impl clap::Args for AbsorbArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("from")
                .long("from")
                .value_name("REV")
                .help("Source revision to absorb changes from (default `@`)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("into").long("into").value_name("REVSET").help("Override mutable candidate target revisions (default: local ancestors not reachable from remotes)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Show planned hunk routing and skip reasons without modifying the repository or working copy"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .long("force")
                .help(
                "Allow absorb during an active Git operation (overrides the Git-operation guard)",
            ),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::paths("paths").num_args(0..).value_name("PATH").help("Absorb only changes under these paths (default: all modified files in the source revision)"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for AbsorbArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            from: pqvcs_cli_runtime::cli_args::take_opt(matches, "from")?,
            into: pqvcs_cli_runtime::cli_args::take_opt(matches, "into")?,
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
