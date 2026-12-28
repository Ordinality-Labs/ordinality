//! Post-merge stack synchronization (`ord pr sync`).
//!
//! Fetches remote trunk, queries forge PR/MR states for local stack branches,
//! prunes merged local branches, rebases surviving stack branches in topological
//! order onto their updated parent/trunk, exports updated commits to Git, pushes
//! updated refs, and retargets surviving PR/MR base branches.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::fmt::Write as _;

use clap::Args;
use pqvcs_cli_core::head::{self, LocalHead};
use pqvcs_cli_engine::commands::integrate::{
    dedup_preserving_order, load_change, load_change_cached, load_current_view, parents_tree,
    topo_sort_cached,
};
use pqvcs_cli_engine::commands::{
    finish_sync_with_context, open_index_read_only, open_index_write, prepare_sync, RunContext,
};
use pqvcs_cli_engine::revset::{ancestors_of_bounded_cached, ancestors_of_cached};
use pqvcs_cli_git::git::remotes::{current_attached_branch, resolve_remote_trunk};
use pqvcs_cli_git::git::GitUnavailablePolicy;
use pqvcs_cli_runtime::term::ProgressReporter;
use pqvcs_cli_wc::wc::checkout;
use pqvcs_cli_wc::wc::resolution_cache::{open_resolution_cache_if_enabled, ResolutionCache};
use pqvcs_cli_wc::wc::tree::TreeCache;
use pqvcs_cli_wc::wc::tree_merge;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::stack::{
    collect_ordered_stack, compute_sync_plan, plan_stack_nav_edits, select_best_pr,
    StackPrSnapshot, SyncBranchPlan,
};
use super::ForgeOverrideArgs;
use crate::error::CliError;
use crate::forge::parallel::{run_bounded_parallel_with_progress, DEFAULT_FORGE_CONCURRENCY};
use crate::forge::remote::resolve_from_git;
use crate::forge::{
    adapter_for, validate_branch_name, validate_remote_name, ChangeRequestSummary, ForgeTarget,
};
use crate::git::binary::Git;
use crate::json::{self, Json};
use crate::ops::record;
use crate::repo::LockMode;

/// Arguments of `ord pr sync`.
#[derive(Debug, Args)]
pub struct PrSyncArgs {
    /// Override the trunk / base branch (defaults to remote trunk or `main`).
    #[arg(long, value_name = "BRANCH")]
    pub base: Option<String>,
    /// Skip pushing rebased branches to the Git remote.
    #[arg(long)]
    pub no_push: bool,
    /// Print planned sync actions without fetching, mutating branches, pushing, or editing PRs.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Disable automatic replay of cached conflict resolutions from `.ord/resolution-cache/`.
    #[arg(long = "no-reuse-resolutions")]
    pub no_reuse_resolutions: bool,
    /// Shared forge overrides.
    #[command(flatten)]
    pub overrides: ForgeOverrideArgs,
}

#[derive(Debug, Clone)]
struct RetargetOutcome {
    number: u64,
    head_ref: String,
    base_ref: String,
}

#[derive(Debug, Clone)]
struct NavUpdateOutcome {
    number: u64,
    head_ref: String,
    removed: bool,
}

pub(super) fn sync(args: &PrSyncArgs, ctx: &RunContext) -> Result<(), CliError> {
    let overrides = args.overrides.to_overrides();
    let mut progress = ProgressReporter::new(ctx);

    // Phase 1: open repo under LockMode::Read, gather target, remote, trunk,
    // and ordered local stack, then release the lock before any network call.
    progress.phase("discovering local stack...");
    let repo = ctx.open_repo(LockMode::Read)?;
    if !crate::git::colocate::is_colocated(&repo) {
        return Err(CliError::NotColocated);
    }
    let repo_root = repo.root().to_path_buf();
    let git = Git::find(&repo_root).map_err(|reason| CliError::Git {
        command: "git".to_owned(),
        status: None,
        stderr: reason.0.to_owned(),
    })?;
    let (target, remote_opt) = resolve_from_git(&git, &overrides)?;
    let remote = remote_opt.unwrap_or_else(|| "origin".to_owned());
    validate_remote_name(&remote)?;
    let trunk = match args.base.as_deref() {
        Some(base) => {
            validate_branch_name(base)?;
            base.to_owned()
        }
        None => resolve_remote_trunk(&git, &remote).unwrap_or_else(|| "main".to_owned()),
    };
    validate_branch_name(&trunk)?;

    let idx = open_index_read_only(&repo)?;
    let stack = collect_ordered_stack(&repo, &idx, &git, &remote, &trunk)?;
    let initial_pairs: Vec<(String, String)> = stack
        .iter()
        .map(|entry| (entry.head_ref.clone(), entry.base_ref.clone()))
        .collect();
    drop(idx);
    drop(repo);

    if args.dry_run {
        progress.finish();
        return render_sync_dry_run(ctx, &target, &remote, &trunk, &initial_pairs, !args.no_push);
    }

    // Phase 2: fetch remote trunk and fast-forward local trunk ref (no lock held).
    progress.phase("fetching remote trunk...");
    let fetch_args = [
        OsStr::new("fetch"),
        OsStr::new("--prune"),
        OsStr::new(remote.as_str()),
        OsStr::new(trunk.as_str()),
    ];
    let _ = git.run(&fetch_args, b"")?;
    let warnings: Vec<String> = fast_forward_local_trunk(&git, &remote, &trunk)
        .into_iter()
        .collect();

    if stack.is_empty() {
        progress.finish();
        return render_sync_output(
            ctx,
            &target,
            &remote,
            &trunk,
            &[],
            &[],
            &[],
            &[],
            &[],
            &[],
            &warnings,
        );
    }

    // Query forge PR/MR states for every branch in the local stack in bounded
    // parallel (no lock held). Retain full summaries (including `url` and `body`)
    // so Phase 4 can combine base retargeting with stack navigation updates.
    let adapter = adapter_for(target.kind);
    let stack_total = u64::try_from(stack.len()).unwrap_or(u64::MAX);
    progress.phase_with_count("querying forge pull requests...", 0, Some(stack_total));
    let lookup_results = run_bounded_parallel_with_progress(
        &stack,
        DEFAULT_FORGE_CONCURRENCY,
        |entry| adapter.find_by_head(&target, &entry.head_ref, "all"),
        |done, total| progress.set_count(done, Some(total)),
    )?;
    let mut forge_summary_by_head: BTreeMap<String, ChangeRequestSummary> = BTreeMap::new();
    for (entry, matches) in stack.iter().zip(lookup_results) {
        if let Some(best) = select_best_pr(&matches) {
            forge_summary_by_head.insert(entry.head_ref.clone(), best.clone());
        }
    }
    let forge_state_by_head: BTreeMap<String, (u64, String, String)> = forge_summary_by_head
        .iter()
        .map(|(head, summary)| {
            (
                head.clone(),
                (
                    summary.number,
                    summary.state.clone(),
                    summary.base_ref.clone(),
                ),
            )
        })
        .collect();

    let plan = compute_sync_plan(&initial_pairs, &forge_state_by_head, &trunk);

    // Phase 3: under LockMode::Write, import fetched trunk, prune merged local
    // branches, rebase surviving stack branches in topological order, and export
    // updated commits to Git. Release the lock before pushing or retargeting PRs.
    let LocalSyncOutcome {
        pruned,
        rebased,
        conflicts,
        auto_resolved,
    } = apply_local_sync(ctx, &trunk, &plan, args.no_reuse_resolutions, &mut progress)?;

    // Phase 4: push updated surviving branches and retarget open PR base branches.
    let surviving_heads: Vec<String> = plan
        .iter()
        .filter(|item| !item.merged)
        .map(|item| item.head_ref.clone())
        .collect();
    let mut pushed = Vec::new();
    if !args.no_push && !rebased.is_empty() && conflicts.is_empty() {
        progress.phase("pushing updated branches...");
        let mut git_args: Vec<&OsStr> = vec![OsStr::new("push"), OsStr::new("--force-with-lease")];
        git_args.push(OsStr::new(remote.as_str()));
        for branch in &rebased {
            git_args.push(OsStr::new(branch.as_str()));
        }
        let _ = git.run(&git_args, b"")?;
        pushed.extend(rebased.iter().cloned());
    } else if !args.no_push
        && !surviving_heads.is_empty()
        && !pruned.is_empty()
        && conflicts.is_empty()
    {
        // Even if commits were unchanged, ensure surviving branches exist on remote.
        progress.phase("pushing updated branches...");
        let mut git_args: Vec<&OsStr> = vec![OsStr::new("push"), OsStr::new("--force-with-lease")];
        git_args.push(OsStr::new(remote.as_str()));
        for branch in &surviving_heads {
            git_args.push(OsStr::new(branch.as_str()));
        }
        let _ = git.run(&git_args, b"")?;
        pushed.extend(surviving_heads.iter().cloned());
    }

    let surviving_snapshots: Vec<StackPrSnapshot> = plan
        .iter()
        .filter_map(|item| {
            if item.merged {
                return None;
            }
            let summary = forge_summary_by_head.get(&item.head_ref)?;
            if !summary.state.eq_ignore_ascii_case("OPEN") {
                return None;
            }
            Some(StackPrSnapshot {
                number: summary.number,
                head_ref: item.head_ref.clone(),
                base_ref: item.new_base_ref.clone(),
                current_base_ref: summary.base_ref.clone(),
                url: summary.url.clone(),
                body: summary.body.clone(),
            })
        })
        .collect();
    let planned_edits = plan_stack_nav_edits(&surviving_snapshots);
    if !planned_edits.is_empty() {
        let edit_total = u64::try_from(planned_edits.len()).unwrap_or(u64::MAX);
        progress.phase_with_count("updating pull requests...", 0, Some(edit_total));
        let _ = run_bounded_parallel_with_progress(
            &planned_edits,
            DEFAULT_FORGE_CONCURRENCY,
            |item| adapter.edit(&target, &item.request),
            |done, total| progress.set_count(done, Some(total)),
        )?;
    }

    let retargeted: Vec<RetargetOutcome> = planned_edits
        .iter()
        .filter(|edit| edit.base_changed)
        .map(|edit| RetargetOutcome {
            number: edit.number,
            head_ref: edit.head_ref.clone(),
            base_ref: edit.base_ref.clone(),
        })
        .collect();
    let nav_updated: Vec<NavUpdateOutcome> = planned_edits
        .iter()
        .filter(|edit| edit.body_changed)
        .map(|edit| NavUpdateOutcome {
            number: edit.number,
            head_ref: edit.head_ref.clone(),
            removed: edit.nav_removed,
        })
        .collect();

    progress.finish();
    render_sync_output(
        ctx,
        &target,
        &remote,
        &trunk,
        &pruned,
        &rebased,
        &pushed,
        &retargeted,
        &nav_updated,
        &conflicts,
        &auto_resolved,
        &warnings,
    )
}

fn fast_forward_local_trunk(git: &Git, remote: &str, trunk: &str) -> Option<String> {
    let remote_ref = format!("refs/remotes/{remote}/{trunk}");
    let local_ref = format!("refs/heads/{trunk}");
    let remote_out = match git.run(
        &[
            OsStr::new("rev-parse"),
            OsStr::new("--verify"),
            OsStr::new("--quiet"),
            OsStr::new(remote_ref.as_str()),
        ],
        b"",
    ) {
        Ok(out) => out,
        Err(_) => {
            return Some(format!(
                "skipped fast-forwarding local trunk '{trunk}': remote ref '{remote}/{trunk}' was not found"
            ));
        }
    };
    let Ok(remote_oid) = std::str::from_utf8(&remote_out) else {
        return Some(format!(
            "skipped fast-forwarding local trunk '{trunk}': remote ref '{remote}/{trunk}' returned non-UTF-8 OID"
        ));
    };
    let remote_oid = remote_oid.trim();
    if remote_oid.is_empty() {
        return Some(format!(
            "skipped fast-forwarding local trunk '{trunk}': remote ref '{remote}/{trunk}' resolved to an empty OID"
        ));
    }

    let local_oid = git
        .run(
            &[
                OsStr::new("rev-parse"),
                OsStr::new("--verify"),
                OsStr::new("--quiet"),
                OsStr::new(local_ref.as_str()),
            ],
            b"",
        )
        .ok()
        .and_then(|out| String::from_utf8(out).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    if local_oid.as_deref() == Some(remote_oid) {
        return None;
    }

    let current = current_attached_branch(git);
    if current.as_deref() == Some(trunk) {
        return Some(format!(
            "skipped fast-forwarding local trunk '{trunk}' to '{remote}/{trunk}' because '{trunk}' is currently checked out"
        ));
    }

    let can_ff = local_oid.is_none()
        || git
            .run(
                &[
                    OsStr::new("merge-base"),
                    OsStr::new("--is-ancestor"),
                    OsStr::new(local_ref.as_str()),
                    OsStr::new(remote_ref.as_str()),
                ],
                b"",
            )
            .is_ok();
    if !can_ff {
        return Some(format!(
            "skipped fast-forwarding local trunk '{trunk}': local '{trunk}' has diverged from '{remote}/{trunk}'"
        ));
    }

    if let Err(err) = git.run(
        &[
            OsStr::new("update-ref"),
            OsStr::new(local_ref.as_str()),
            OsStr::new(remote_oid),
        ],
        b"",
    ) {
        return Some(format!(
            "failed to fast-forward local trunk '{trunk}' to '{remote}/{trunk}': {err}"
        ));
    }

    None
}

struct LocalSyncOutcome {
    pruned: Vec<String>,
    rebased: Vec<String>,
    conflicts: Vec<String>,
    auto_resolved: Vec<String>,
}

fn apply_local_sync(
    ctx: &RunContext,
    trunk: &str,
    plan: &[SyncBranchPlan],
    no_reuse_resolutions: bool,
    progress: &mut ProgressReporter<'_>,
) -> Result<LocalSyncOutcome, CliError> {
    progress.phase("pruning and rebasing local stack...");
    let repo = ctx.open_repo(LockMode::Write)?;
    let mut idx = open_index_write(&repo)?;
    let key_store = ctx.key_store()?;
    let signer = ctx.lazy_signer(&repo, &key_store, SystemClock.now())?;
    let (_report, _import_summary, mut bridge) = prepare_sync(
        &repo,
        &mut idx,
        &signer,
        &signer,
        GitUnavailablePolicy::Fail,
    )?;

    let view = load_current_view(repo.store(), &idx)?;
    let hash_alg = repo.config().hash;
    let now = SystemClock.now();
    let active_wc_id = repo.workspace_working_copy(&view)?.clone();
    let old_wc_change = load_change(repo.store(), &active_wc_id)?;

    let merged_set: HashSet<&str> = plan
        .iter()
        .filter(|item| item.merged)
        .map(|item| item.head_ref.as_str())
        .collect();
    let mut pruned = Vec::new();
    let mut rebased = Vec::new();
    let mut conflict_branches = Vec::new();
    let mut auto_resolved_paths: Vec<Vec<u8>> = Vec::new();
    let res_cache = open_resolution_cache_if_enabled(repo.dir(), no_reuse_resolutions);

    // Map branch name -> current ObjectId, updated as we rebase bottom-to-top.
    let mut branch_tips: HashMap<String, ObjectId> = view
        .branches()
        .iter()
        .filter_map(|(name, rev)| {
            std::str::from_utf8(name)
                .ok()
                .map(|s| (s.to_owned(), rev.clone()))
        })
        .collect();

    // Lazily populated ancestor sets keyed by original `old_base_ref` tip,
    // plus one shared decoded `Change` cache across all plan branches.
    let mut orig_base_ancestors: HashMap<ObjectId, HashSet<ObjectId>> = HashMap::new();
    let mut change_cache: HashMap<ObjectId, Change> = HashMap::new();
    let empty_excluded: HashSet<ObjectId> = HashSet::new();

    let mut rewritten: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut created: Vec<ObjectId> = Vec::new();

    let surviving_total =
        u64::try_from(plan.iter().filter(|item| !item.merged).count()).unwrap_or(u64::MAX);
    if surviving_total > 0 {
        progress.phase_with_count(
            "pruning and rebasing local stack...",
            0,
            Some(surviving_total),
        );
    }
    let mut processed_surviving: u64 = 0;

    repo.with_store_batch(|batch| -> Result<(), CliError> {
        let mut cache = TreeCache::new(batch);
        for item in plan {
            if item.merged {
                continue;
            }
            processed_surviving = processed_surviving.saturating_add(1);
            progress.set_count(processed_surviving, Some(surviving_total));
            let Some(old_tip) = branch_tips.get(&item.head_ref).cloned() else {
                continue;
            };
            let Some(new_base_tip) = branch_tips.get(&item.new_base_ref).cloned() else {
                continue;
            };
            let orig_old_base_tip = view.branch(item.old_base_ref.as_bytes()).cloned();

            let Some(to_replay) = plan_branch_replay(
                cache.store(),
                &old_tip,
                orig_old_base_tip.as_ref(),
                &new_base_tip,
                merged_set.contains(item.old_base_ref.as_str()),
                &mut orig_base_ancestors,
                &mut change_cache,
            )?
            else {
                continue;
            };
            let excluded = orig_old_base_tip
                .as_ref()
                .and_then(|tip| orig_base_ancestors.get(tip))
                .unwrap_or(&empty_excluded);

            let order = topo_sort_cached(cache.store(), &to_replay, &mut change_cache)?;
            let mut branch_had_conflict = false;
            for rev_id in &order {
                let change = load_change_cached(cache.store(), rev_id, &mut change_cache)?.clone();
                let mut new_parents = Vec::new();
                for parent in &change.parents {
                    if let Some(mapped) = rewritten.get(parent) {
                        new_parents.push(mapped.clone());
                    } else if excluded.contains(parent) {
                        new_parents.push(new_base_tip.clone());
                    } else {
                        new_parents.push(parent.clone());
                    }
                }
                let new_parents = dedup_preserving_order(new_parents);
                if new_parents == change.parents {
                    continue;
                }
                let (new_id, conflicts, auto_resolved) = replay_revision(
                    &mut cache,
                    hash_alg,
                    rev_id,
                    &change,
                    new_parents,
                    now,
                    res_cache.as_ref(),
                )?;
                if !conflicts.is_empty() {
                    branch_had_conflict = true;
                }
                auto_resolved_paths.extend(auto_resolved);
                rewritten.insert(rev_id.clone(), new_id.clone());
                created.push(new_id);
            }

            if let Some(new_tip) = rewritten.get(&old_tip).cloned() {
                branch_tips.insert(item.head_ref.clone(), new_tip);
                rebased.push(item.head_ref.clone());
                if branch_had_conflict {
                    conflict_branches.push(item.head_ref.clone());
                }
            }
        }
        Ok(())
    })?;

    // Determine whether the active branch was pruned; if so, switch HEAD to trunk.
    let before_head = head::read(&repo)?;
    let active_was_pruned = matches!(
        &before_head,
        Some(LocalHead::Attached(name))
            if std::str::from_utf8(name).is_ok_and(|s| merged_set.contains(s))
    );

    let mut next_branches: Vec<(Vec<u8>, ObjectId)> = Vec::new();
    for (name_bytes, old_rev) in view.branches() {
        if let Ok(name_str) = std::str::from_utf8(name_bytes) {
            if merged_set.contains(name_str) {
                pruned.push(name_str.to_owned());
                continue;
            }
            if let Some(updated_rev) = branch_tips.get(name_str) {
                next_branches.push((name_bytes.clone(), updated_rev.clone()));
                continue;
            }
        }
        let updated = rewritten
            .get(old_rev)
            .cloned()
            .unwrap_or_else(|| old_rev.clone());
        next_branches.push((name_bytes.clone(), updated));
    }

    if pruned.is_empty() && created.is_empty() {
        // Nothing mutated locally; release lock cleanly.
        drop(signer);
        drop(idx);
        drop(repo);
        return Ok(LocalSyncOutcome {
            pruned,
            rebased,
            conflicts: conflict_branches,
            auto_resolved: Vec::new(),
        });
    }

    // Update working copy if its parent was rewritten or if the active branch was pruned.
    let mut next_wc_id = active_wc_id.clone();
    let mut next_wc_tree = old_wc_change.tree.clone();
    if active_was_pruned {
        if let Some(trunk_rev) = branch_tips.get(trunk) {
            let trunk_change = load_change(repo.store(), trunk_rev)?;
            let fresh_wc = Change {
                id: ChangeId::random()?,
                parents: vec![trunk_rev.clone()],
                predecessors: Vec::new(),
                tree: trunk_change.tree.clone(),
                description: Vec::new(),
                time: now,
            };
            next_wc_id = repo.store().put(&fresh_wc.encode()?)?;
            next_wc_tree = trunk_change.tree;
            created.push(next_wc_id.clone());
        }
    } else if old_wc_change
        .parents
        .iter()
        .any(|p| rewritten.contains_key(p))
    {
        let new_wc_parents = dedup_preserving_order(
            old_wc_change
                .parents
                .iter()
                .map(|p| rewritten.get(p).cloned().unwrap_or_else(|| p.clone()))
                .collect(),
        );
        let (replayed_wc_id, _, wc_auto_resolved) = repo.with_store_batch(|batch| {
            let mut cache = TreeCache::new(batch);
            replay_revision(
                &mut cache,
                hash_alg,
                &active_wc_id,
                &old_wc_change,
                new_wc_parents,
                now,
                res_cache.as_ref(),
            )
        })?;
        auto_resolved_paths.extend(wc_auto_resolved);
        let replayed_wc = load_change(repo.store(), &replayed_wc_id)?;
        next_wc_id = replayed_wc_id;
        next_wc_tree = replayed_wc.tree;
        created.push(next_wc_id.clone());
    }

    let next_default_wc = if view.working_copy == active_wc_id {
        next_wc_id.clone()
    } else {
        rewritten
            .get(&view.working_copy)
            .cloned()
            .unwrap_or_else(|| view.working_copy.clone())
    };
    let next_workspaces: Vec<(Vec<u8>, ObjectId)> = view
        .workspaces()
        .iter()
        .map(|(name, rev)| {
            let updated = if *rev == active_wc_id {
                next_wc_id.clone()
            } else {
                rewritten.get(rev).cloned().unwrap_or_else(|| rev.clone())
            };
            (name.clone(), updated)
        })
        .collect();
    let next_view = View::new_with_workspaces(
        next_default_wc,
        next_branches,
        view.tags().to_vec(),
        next_workspaces,
    )?;

    let needs_checkout = old_wc_change.tree != next_wc_tree;
    if needs_checkout {
        checkout::begin(&repo, &old_wc_change.tree, &next_wc_tree)?;
    }

    let op_kind = if rebased.is_empty() {
        op_type::BRANCH
    } else {
        op_type::REBASE
    };
    let op = record(
        &repo,
        &mut idx,
        signer.resolve()?,
        op_kind,
        &next_view,
        &created,
        None,
    )?;

    if needs_checkout {
        let (_, wc_state, cached_trees) = checkout::checkout_with_state(
            &repo,
            &mut idx,
            &signer,
            &old_wc_change.tree,
            &next_wc_tree,
            bridge.take_wc_state(),
            bridge.take_cached_trees(),
        )?;
        bridge.set_wc_state(wc_state);
        bridge.set_cached_trees(cached_trees);
    }

    if active_was_pruned {
        let new_head = if branch_tips.contains_key(trunk) {
            LocalHead::Attached(trunk.as_bytes().to_vec())
        } else {
            LocalHead::Detached
        };
        head::write_transition(&repo, &op, before_head, &new_head)?;
    }

    let _ = finish_sync_with_context(
        &repo,
        &mut idx,
        &signer,
        Some(&mut bridge),
        GitUnavailablePolicy::Fail,
    )?;

    auto_resolved_paths.sort();
    auto_resolved_paths.dedup();
    let auto_resolved: Vec<String> = auto_resolved_paths
        .iter()
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect();
    // Release write lock before returning to network phase.
    drop(signer);
    drop(idx);
    drop(repo);
    Ok(LocalSyncOutcome {
        pruned,
        rebased,
        conflicts: conflict_branches,
        auto_resolved,
    })
}

/// Computes the bounded set of revisions to replay for one surviving stack
/// branch during `apply_local_sync`, returning `Ok(None)` when the branch
/// already descends from `new_base_tip` (and its old base was not merged) or
/// has no revisions above `orig_old_base_tip`.
pub(super) fn plan_branch_replay(
    store: &dyn ObjectStore,
    old_tip: &ObjectId,
    orig_old_base_tip: Option<&ObjectId>,
    new_base_tip: &ObjectId,
    old_base_merged: bool,
    orig_base_ancestors: &mut HashMap<ObjectId, HashSet<ObjectId>>,
    change_cache: &mut HashMap<ObjectId, Change>,
) -> Result<Option<HashSet<ObjectId>>, CliError> {
    let empty_excluded = HashSet::new();
    let excluded = if let Some(base_tip) = orig_old_base_tip {
        if !orig_base_ancestors.contains_key(base_tip) {
            let anc = ancestors_of_cached(store, [base_tip.clone()], change_cache)?;
            orig_base_ancestors.insert(base_tip.clone(), anc);
        }
        orig_base_ancestors.get(base_tip).unwrap_or(&empty_excluded)
    } else {
        &empty_excluded
    };

    let to_replay = ancestors_of_bounded_cached(store, [old_tip.clone()], excluded, change_cache)?;

    if !old_base_merged {
        let already_descends = if old_tip == new_base_tip || to_replay.contains(new_base_tip) {
            true
        } else if excluded.contains(new_base_tip) {
            if orig_old_base_tip == Some(new_base_tip) {
                // `new_base_tip` is the tip of `excluded`; by DAG acyclicity it is
                // an ancestor of `old_tip` iff `old_tip == new_base_tip` (handled
                // above) or a commit in `to_replay` has `new_base_tip` as a parent.
                to_replay.iter().any(|rev_id| {
                    change_cache
                        .get(rev_id)
                        .is_some_and(|c| c.parents.contains(new_base_tip))
                })
            } else {
                let boundary_roots: Vec<ObjectId> = if excluded.contains(old_tip) {
                    vec![old_tip.clone()]
                } else {
                    to_replay
                        .iter()
                        .filter_map(|rev_id| change_cache.get(rev_id))
                        .flat_map(|c| c.parents.iter())
                        .filter(|p| excluded.contains(*p))
                        .cloned()
                        .collect()
                };
                ancestors_of_cached(store, boundary_roots, change_cache)?.contains(new_base_tip)
            }
        } else {
            false
        };
        if already_descends {
            return Ok(None);
        }
    }

    if to_replay.is_empty() {
        return Ok(None);
    }
    Ok(Some(to_replay))
}

#[allow(clippy::type_complexity)]
fn replay_revision(
    cache: &mut TreeCache<'_>,
    hash_alg: HashAlgorithm,
    old_id: &ObjectId,
    old_change: &Change,
    new_parents: Vec<ObjectId>,
    now: u64,
    resolution_cache: Option<&ResolutionCache>,
) -> Result<(ObjectId, Vec<Vec<u8>>, Vec<Vec<u8>>), CliError> {
    let old_parent_tree =
        parents_tree(cache, hash_alg, &old_change.parents, ConflictOrigin::Rebase)?.tree;
    let new_parent_res = parents_tree(cache, hash_alg, &new_parents, ConflictOrigin::Rebase)?;
    let (new_tree, conflicts, auto_resolved) = if old_parent_tree == new_parent_res.tree {
        (
            old_change.tree.clone(),
            new_parent_res.conflicts,
            Vec::new(),
        )
    } else {
        let merged = tree_merge::merge_trees_with_resolution_cache(
            cache,
            hash_alg,
            &old_parent_tree,
            &new_parent_res.tree,
            &old_change.tree,
            ConflictOrigin::Rebase,
            resolution_cache,
        )?;
        (merged.tree, merged.conflicts, merged.auto_resolved)
    };

    let new_change = Change {
        id: old_change.id,
        parents: new_parents,
        predecessors: vec![old_id.clone()],
        tree: new_tree,
        description: old_change.description.clone(),
        time: now,
    };
    let new_id = cache.store().put(&new_change.encode()?)?;
    Ok((new_id, conflicts, auto_resolved))
}

fn render_sync_dry_run(
    ctx: &RunContext,
    target: &ForgeTarget,
    remote: &str,
    trunk: &str,
    stack: &[(String, String)],
    will_push: bool,
) -> Result<(), CliError> {
    if ctx.is_json() {
        let branches: Vec<Json> = stack
            .iter()
            .map(|(head, base)| {
                Json::Object(vec![
                    ("head_ref", Json::text(head)),
                    ("base_ref", Json::text(base)),
                ])
            })
            .collect();
        let data = Json::Object(vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("remote", Json::text(remote)),
            ("trunk", Json::text(trunk)),
            ("dry_run", Json::Bool(true)),
            ("push", Json::Bool(will_push)),
            ("stack_branches", Json::Array(branches)),
            ("pruned_branches", Json::Array(Vec::new())),
            ("rebased_branches", Json::Array(Vec::new())),
            ("pushed_branches", Json::Array(Vec::new())),
            ("retargeted", Json::Array(Vec::new())),
            ("navigation_updated", Json::Array(Vec::new())),
        ]);
        ctx.print_stdout(&json::success("pr sync", data))
    } else {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Would fetch {remote}/{trunk} for {}.",
            target.repo_arg()
        );
        if stack.is_empty() {
            let _ = writeln!(out, "No local stack branches ahead of {trunk}.");
        } else {
            for (head, base) in stack {
                let _ = writeln!(out, "Would check stack branch {head} (base {base})");
            }
            let _ = writeln!(
                out,
                "Would retarget changed {} base branches and refresh stack navigation links.",
                target.kind.short_label()
            );
        }
        ctx.print_human(&out)
    }
}

#[allow(clippy::too_many_arguments)]
fn render_sync_output(
    ctx: &RunContext,
    target: &ForgeTarget,
    remote: &str,
    trunk: &str,
    pruned: &[String],
    rebased: &[String],
    pushed: &[String],
    retargeted: &[RetargetOutcome],
    nav_updated: &[NavUpdateOutcome],
    conflicts: &[String],
    auto_resolved: &[String],
    warnings: &[String],
) -> Result<(), CliError> {
    if ctx.is_json() {
        let retarget_json: Vec<Json> = retargeted
            .iter()
            .map(|r| {
                Json::Object(vec![
                    ("number", Json::Number(r.number)),
                    ("head_ref", Json::text(&r.head_ref)),
                    ("base_ref", Json::text(&r.base_ref)),
                ])
            })
            .collect();
        let nav_json: Vec<Json> = nav_updated
            .iter()
            .map(|n| {
                Json::Object(vec![
                    ("number", Json::Number(n.number)),
                    ("head_ref", Json::text(&n.head_ref)),
                    (
                        "action",
                        Json::text(if n.removed { "removed" } else { "updated" }),
                    ),
                ])
            })
            .collect();
        let data = Json::Object(vec![
            ("forge", Json::text(target.kind.as_str())),
            ("repo", Json::text(target.repo_arg())),
            ("remote", Json::text(remote)),
            ("trunk", Json::text(trunk)),
            ("dry_run", Json::Bool(false)),
            (
                "pruned_branches",
                Json::Array(pruned.iter().map(Json::text).collect()),
            ),
            (
                "rebased_branches",
                Json::Array(rebased.iter().map(Json::text).collect()),
            ),
            (
                "pushed_branches",
                Json::Array(pushed.iter().map(Json::text).collect()),
            ),
            ("retargeted", Json::Array(retarget_json)),
            ("navigation_updated", Json::Array(nav_json)),
            (
                "conflicts",
                Json::Array(conflicts.iter().map(Json::text).collect()),
            ),
            (
                "auto_resolved",
                Json::Array(auto_resolved.iter().map(Json::text).collect()),
            ),
            (
                "warnings",
                Json::Array(warnings.iter().map(Json::text).collect()),
            ),
        ]);
        ctx.print_stdout(&json::success("pr sync", data))
    } else {
        if !ctx.presentation().is_quiet() {
            for warning in warnings {
                ctx.write_warning(warning);
            }
        }
        let mut out = String::new();
        let _ = writeln!(out, "Synced stack against {remote}/{trunk}:");
        if pruned.is_empty()
            && rebased.is_empty()
            && retargeted.is_empty()
            && nav_updated.is_empty()
        {
            let _ = writeln!(out, "  Stack is already up to date.");
        }
        for branch in pruned {
            let _ = writeln!(out, "  pruned merged branch: {branch}");
        }
        for branch in rebased {
            let _ = writeln!(out, "  rebased branch: {branch}");
        }
        for path in auto_resolved {
            let _ = writeln!(out, "  auto-resolved from cache: {path}");
        }
        for branch in pushed {
            let _ = writeln!(out, "  pushed branch: {branch}");
        }
        for item in retargeted {
            let _ = writeln!(
                out,
                "  retargeted {} #{} ({}) -> {}",
                target.kind.short_label(),
                item.number,
                item.head_ref,
                item.base_ref
            );
        }
        for item in nav_updated {
            let verb = if item.removed { "removed" } else { "updated" };
            let _ = writeln!(
                out,
                "  {verb} stack navigation on {} #{} ({})",
                target.kind.short_label(),
                item.number,
                item.head_ref
            );
        }
        for branch in conflicts {
            let _ = writeln!(
                out,
                "  conflict in branch {branch}; run 'ord resolve --list' before pushing"
            );
        }
        ctx.print_human(&out)
    }
}
