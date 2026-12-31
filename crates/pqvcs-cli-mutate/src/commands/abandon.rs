//! `ord abandon [REV...] [--force] [-n|--dry-run]` — remove selected revisions
//! from the active `View` DAG, reparenting their children onto the abandoned
//! revisions' parents with conflict preservation and updating affected local
//! branches and working copy.

use std::collections::{HashMap, HashSet};

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, View};
use pqvcs_kernel::store::ObjectStore;

use super::integrate::{
    dedup_preserving_order, descendants_of, descendants_of_target_in_repo_cached,
    ensure_no_existing_conflicts, load_change, load_change_cached, parents_tree,
    reachable_children_cached, replay_revision_with_cache, resolve_revisions, topo_sort_cached,
};
use super::reshape::{run_reshape, run_reshape_dry_run, ReshapePlan, ReshapeSummary};
use super::RunContext;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc::tree::TreeCache;
use pqvcs_cli_wc::wc::resolution_cache::open_resolution_cache_if_enabled;

/// Arguments of `ord abandon`.
#[derive(Debug)]
pub struct AbandonArgs {
    /// Revision(s) to abandon (default `@`).
    pub revisions: Vec<String>,
    /// Allow abandon during an active Git operation (overrides the Git-operation guard).
    pub force: bool,
    /// Show what abandon would change without modifying the repository or working copy.
    pub dry_run: bool,
}

/// Removes selected revisions from the active `View` DAG, reparents their
/// children onto their surviving parents, updates affected branches, and
/// checks out the updated working copy if `@` changed.
pub fn abandon(args: &AbandonArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return abandon_dry_run(args, ctx);
    }
    let key_store = crate::keys::device_key_store()?;
    run_reshape(ctx, &key_store, args.force, |repo, store, idx, view| {
        compute_abandon(repo, store, idx, view, args, false)
    })
}

fn abandon_dry_run(args: &AbandonArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_reshape_dry_run(ctx, args.force, "ord abandon", |repo, store, idx, view| {
        compute_abandon(repo, store, idx, view, args, true)
    })
}

fn compute_abandon(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &AbandonArgs,
    dry_run: bool,
) -> Result<ReshapePlan, CliError> {
    let hash_alg = repo.config().hash;
    let active_wc = repo.workspace_working_copy(view)?;
    let mut changes: HashMap<ObjectId, Change> = HashMap::new();
    let old_wc_change = load_change_cached(store, active_wc, &mut changes)?.clone();

    let exprs: Vec<String> = if args.revisions.is_empty() {
        vec!["@".to_owned()]
    } else {
        args.revisions.clone()
    };
    let targets = dedup_preserving_order(resolve_revisions(repo, store, idx, view, &exprs)?);
    if targets.is_empty() {
        return Err(CliError::Integrate(
            "abandon requires at least one revision".to_owned(),
        ));
    }
    let abandoned: HashSet<ObjectId> = targets.iter().cloned().collect();
    let abandoned_order = topo_sort_cached(store, &abandoned, &mut changes)?;

    // Compute transitive surviving parents for each abandoned revision in
    // topological order (parents before children).
    let mut surviving_parents: HashMap<ObjectId, Vec<ObjectId>> = HashMap::new();
    for ab_id in &abandoned_order {
        let ab_change = load_change_cached(store, ab_id, &mut changes)?;
        let mut parents = Vec::new();
        for p in &ab_change.parents {
            if let Some(sp) = surviving_parents.get(p) {
                parents.extend(sp.iter().cloned());
            } else {
                parents.push(p.clone());
            }
        }
        surviving_parents.insert(ab_id.clone(), dedup_preserving_order(parents));
    }

    let all_descendants = if abandoned.len() == 1 {
        match abandoned.iter().next() {
            Some(only) => {
                descendants_of_target_in_repo_cached(repo, store, view, only, &mut changes)?
            }
            None => HashSet::new(),
        }
    } else {
        let children = reachable_children_cached(store, view, &mut changes)?;
        descendants_of(abandoned.iter().cloned(), &children)
    };
    let to_replay: HashSet<ObjectId> = all_descendants.difference(&abandoned).cloned().collect();
    let replay_order = topo_sort_cached(store, &to_replay, &mut changes)?;

    let mut cache = TreeCache::new(store);
    for rev_id in &replay_order {
        let change = load_change_cached(store, rev_id, &mut changes)?;
        ensure_no_existing_conflicts(&mut cache, rev_id, change, active_wc, "abandon")?;
    }

    let now = SystemClock.now();
    let res_cache = open_resolution_cache_if_enabled(repo.dir(), false);
    let mut rewritten: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut created: Vec<ObjectId> = Vec::new();
    let mut conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::new();

    for rev_id in &replay_order {
        let change = load_change_cached(store, rev_id, &mut changes)?;
        let mut new_parents = Vec::new();
        for p in &change.parents {
            if let Some(sp) = surviving_parents.get(p) {
                for surviving in sp {
                    new_parents.push(
                        rewritten
                            .get(surviving)
                            .cloned()
                            .unwrap_or_else(|| surviving.clone()),
                    );
                }
            } else {
                new_parents.push(rewritten.get(p).cloned().unwrap_or_else(|| p.clone()));
            }
        }
        let new_parents = dedup_preserving_order(new_parents);
        let (new_id, conflicts, _) = replay_revision_with_cache(
            &mut cache,
            hash_alg,
            rev_id,
            change,
            new_parents,
            now,
            res_cache.as_ref(),
        )?;
        rewritten.insert(rev_id.clone(), new_id.clone());
        created.push(new_id.clone());
        if !conflicts.is_empty() {
            conflicted_revs.push((new_id, conflicts));
        }
    }

    let mut workspace_targets: HashMap<Vec<u8>, ObjectId> = HashMap::new();
    for (ws_name, ws_rev) in view.all_working_copies() {
        let next_rev = if abandoned.contains(ws_rev) {
            let wc_parents = dedup_preserving_order(
                surviving_parents
                    .get(ws_rev)
                    .into_iter()
                    .flatten()
                    .map(|p| rewritten.get(p).cloned().unwrap_or_else(|| p.clone()))
                    .collect(),
            );
            let parent_res =
                parents_tree(&mut cache, hash_alg, &wc_parents, ConflictOrigin::Rebase)?;
            let new_wc = Change {
                id: ChangeId::random()?,
                parents: wc_parents,
                predecessors: vec![ws_rev.clone()],
                tree: parent_res.tree,
                description: Vec::new(),
                time: now,
            };
            let new_wc_id = store.put(&new_wc.encode()?)?;
            created.push(new_wc_id.clone());
            if !parent_res.conflicts.is_empty() {
                conflicted_revs.push((new_wc_id.clone(), parent_res.conflicts));
            }
            new_wc_id
        } else if let Some(mapped) = rewritten.get(ws_rev) {
            mapped.clone()
        } else {
            ws_rev.clone()
        };
        workspace_targets.insert(ws_name.to_vec(), next_rev);
    }
    if created.is_empty() {
        // `op_type::REBASE` requires at least one created revision in `outputs`.
        // When abandoning leaf revision(s) with no descendants and no workspace
        // points at them, emit a predecessor-linked `@` revision for the active
        // workspace with the same tree.
        let kept_wc = Change {
            id: old_wc_change.id,
            parents: old_wc_change.parents.clone(),
            predecessors: vec![active_wc.clone()],
            tree: old_wc_change.tree.clone(),
            description: old_wc_change.description.clone(),
            time: now,
        };
        let kept_wc_id = store.put(&kept_wc.encode()?)?;
        created.push(kept_wc_id.clone());
        workspace_targets.insert(repo.workspace_name().as_bytes().to_vec(), kept_wc_id);
    }

    let mut next_branches: Vec<(Vec<u8>, ObjectId)> = Vec::with_capacity(view.branches().len());
    for (name, tip) in view.branches() {
        if let Some(sp) = surviving_parents.get(tip) {
            if let Some(first_surviving) = sp.first() {
                let updated = rewritten
                    .get(first_surviving)
                    .cloned()
                    .unwrap_or_else(|| first_surviving.clone());
                next_branches.push((name.clone(), updated));
            }
        } else {
            let updated = rewritten.get(tip).cloned().unwrap_or_else(|| tip.clone());
            next_branches.push((name.clone(), updated));
        }
    }

    let next_view = view
        .with_branches(next_branches)?
        .remap_workspaces(|name, rev| {
            workspace_targets
                .get(name)
                .cloned()
                .unwrap_or_else(|| rev.clone())
        });
    let new_wc_change = load_change(store, repo.workspace_working_copy(&next_view)?)?;

    let summary = ReshapeSummary::Abandon {
        dry_run,
        abandoned_count: abandoned.len(),
        replayed_descendants: replay_order.len(),
    };

    Ok(ReshapePlan {
        old_wc_tree: old_wc_change.tree,
        new_wc_tree: new_wc_change.tree,
        next_view,
        created,
        summary,
        conflicted_revs,
        preview_diff: None,
    })
}

impl clap::Args for AbandonArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("revisions")
                .num_args(0..)
                .value_name("REV")
                .help("Revision(s) to abandon (default `@`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .long("force")
                .help(
                "Allow abandon during an active Git operation (overrides the Git-operation guard)",
            ),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Show what abandon would change without modifying the repository or working copy"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for AbandonArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revisions: pqvcs_cli_runtime::cli_args::take_vec(matches, "revisions")?,
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
