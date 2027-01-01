//! Shared post-merge restack helpers extracted from `ord pr sync` for reuse by
//! `ord pr merge --stack` between merged layers.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;

use pqvcs_cli_engine::commands::RunContext;
use pqvcs_cli_runtime::term::ProgressReporter;
use pqvcs_cli_runtime::RemoteActionApproval;

use super::git::fetch_remote_trunk;
use super::{apply_local_sync, LocalSyncOutcome};
use crate::commands::pr::run_approved_git_push;
use crate::commands::pr::stack::{compute_sync_plan, SyncBranchPlan};
use crate::error::CliError;
use crate::git::binary::Git;

/// Result of running one between-layer restack (fetch trunk, prune merged branch,
/// rebase surviving stack layers, export to Git, and push with `--force-with-lease`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(in crate::commands::pr) struct LayerRestackOutcome {
    /// Local branches pruned because their PR/MR merged.
    pub pruned: Vec<String>,
    /// Surviving stack branches rebased onto the updated trunk/parent.
    pub rebased: Vec<String>,
    /// Surviving stack branches pushed with `--force-with-lease`.
    pub pushed: Vec<String>,
    /// Surviving stack branches that hit rebase conflicts (halts pushing and further merges).
    pub conflicts: Vec<String>,
    /// Non-fatal warnings (e.g. local trunk fast-forward skipped).
    pub warnings: Vec<String>,
}

/// Computes the ordered list of surviving stack branches that should be pushed
/// after local sync/rebase, matching `ord pr sync` push selection rules.
pub(super) fn select_branches_to_push(
    plan: &[SyncBranchPlan],
    no_push: bool,
    conflicts: &[String],
    rebased: &[String],
    pruned: &[String],
    pushable_branches: Vec<String>,
) -> Vec<String> {
    if no_push || !conflicts.is_empty() {
        return Vec::new();
    }
    let surviving_heads: Vec<String> = plan
        .iter()
        .filter(|item| !item.merged)
        .map(|item| item.head_ref.clone())
        .collect();
    if !rebased.is_empty() {
        let rebased_set: HashSet<&str> = rebased.iter().map(String::as_str).collect();
        let pushable_set: HashSet<&str> = pushable_branches.iter().map(String::as_str).collect();
        surviving_heads
            .into_iter()
            .filter(|head| {
                rebased_set.contains(head.as_str()) || pushable_set.contains(head.as_str())
            })
            .collect()
    } else if !surviving_heads.is_empty() && !pruned.is_empty() {
        surviving_heads
    } else {
        pushable_branches
    }
}

/// Runs the shared post-merge restack sequence for one newly-merged layer:
/// 1. Fetch remote trunk and fast-forward local trunk ref (no lock held).
/// 2. Under `LockMode::Write` (acquired and released inside `apply_local_sync`),
///    import fetched trunk, prune `merged_head`, rebase remaining stack layers
///    in topological order, and export updated commits to Git.
/// 3. If no rebase conflicts occurred, push updated surviving branches with
///    `--force-with-lease` using the consolidated `approval` (no lock held).
pub(in crate::commands::pr) fn restack_after_layer_merge(
    ctx: &RunContext,
    git: &Git,
    remote: &str,
    trunk: &str,
    stack_pairs: &[(String, String)],
    merged_head: &str,
    approval: &RemoteActionApproval,
) -> Result<LayerRestackOutcome, CliError> {
    // Step 1: fetch remote trunk without holding any repository lock.
    let warnings = fetch_remote_trunk(git, remote, trunk)?;

    // Step 2: compute sync plan marking `merged_head` as MERGED and all remaining
    // layers as OPEN, then run local prune + topological rebase + Git export.
    let mut forge_state_by_head: BTreeMap<String, (u64, String, String)> = BTreeMap::new();
    for (idx, (head, base)) in stack_pairs.iter().enumerate() {
        let state = if head == merged_head {
            "MERGED".to_owned()
        } else {
            "OPEN".to_owned()
        };
        let placeholder_num = u64::try_from(idx.saturating_add(1)).unwrap_or(u64::MAX);
        forge_state_by_head.insert(head.clone(), (placeholder_num, state, base.clone()));
    }
    let plan = compute_sync_plan(stack_pairs, &forge_state_by_head, trunk);

    let mut progress = ProgressReporter::new(ctx);
    let LocalSyncOutcome {
        pruned,
        rebased,
        conflicts,
        pushable_branches,
        ..
    } = apply_local_sync(ctx, git, remote, trunk, &plan, false, &mut progress)?;
    progress.finish();

    // Step 3: push updated branches with `--force-with-lease` (no lock held),
    // skipping push when any rebase conflict occurred.
    let branches_to_push = select_branches_to_push(
        &plan,
        false,
        &conflicts,
        &rebased,
        &pruned,
        pushable_branches,
    );
    let mut pushed = Vec::new();
    if !branches_to_push.is_empty() {
        let mut git_args: Vec<&OsStr> = vec![OsStr::new("push"), OsStr::new("--force-with-lease")];
        git_args.push(OsStr::new(remote));
        for branch in &branches_to_push {
            git_args.push(OsStr::new(branch.as_str()));
        }
        let _ = run_approved_git_push(git, &git_args, approval)?;
        pushed = branches_to_push;
    }

    Ok(LayerRestackOutcome {
        pruned,
        rebased,
        pushed,
        conflicts,
        warnings,
    })
}
