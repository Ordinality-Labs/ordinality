//! Stacked pull (`ord git pull --stack`), detached-HEAD pull, trunk resolution,
//! and safe `[gone]` branch pruning helpers.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::io::Write as _;

use pqvcs_cli_core::commit_graph::{AncestorFrontier, CommitGraphCache};
use pqvcs_cli_git::git::remotes::{
    collect_trunk_revs, is_excluded_trunk, observe_all_upstreams, resolve_remote_trunk,
    BranchUpstream,
};
use pqvcs_cli_runtime::OutputBuffer;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::super::integrate::{format_conflict_summary, load_change};
use super::super::log::{hex_prefix, HEX_PREFIX};
use super::super::merge::MergeArgs;
use super::super::rebase::{self, RebaseArgs};
use super::super::save::id_prefix;
use super::super::RunContext;
use super::clone_pull::PullArgs;
use super::json_output;
use crate::bridge_context::DesiredHead;
use crate::display::escape;
use crate::git::binary::Git;
use crate::git::drift::ref_for_branch;
use crate::head::{self, HeadTransition, LocalHead};
use crate::helpers::load_view;
use crate::keys::LazySigner;
use crate::ops::{record, PendingOp};
use crate::repo::{LockMode, Repo};
use crate::term::Style;
use crate::wc::checkout::{self, CheckoutTx};
use crate::CliError;
use pqvcs_cli_engine::commands::integrate::discover_stack_branches_in_repo;

pub(super) fn resolve_trunk_branch(
    git: &Git,
    remote: &str,
    explicit: Option<&str>,
) -> Result<String, CliError> {
    if let Some(branch) = explicit {
        return Ok(branch.to_owned());
    }
    if let Some(trunk) = resolve_remote_trunk(git, remote) {
        return Ok(trunk);
    }
    for candidate in ["main", "master"] {
        let remote_ref = format!("refs/remotes/{remote}/{candidate}");
        if git
            .run(
                &[
                    OsStr::new("rev-parse"),
                    OsStr::new("--verify"),
                    OsStr::new("--quiet"),
                    OsStr::new(remote_ref.as_str()),
                ],
                b"",
            )
            .is_ok()
        {
            return Ok(candidate.to_owned());
        }
        let local_ref = format!("refs/heads/{candidate}");
        if git
            .run(
                &[
                    OsStr::new("rev-parse"),
                    OsStr::new("--verify"),
                    OsStr::new("--quiet"),
                    OsStr::new(local_ref.as_str()),
                ],
                b"",
            )
            .is_ok()
        {
            return Ok(candidate.to_owned());
        }
    }
    Err(CliError::Git {
        command: "pull".to_owned(),
        status: None,
        stderr: "could not determine trunk branch; pass a remote branch name explicitly".to_owned(),
    })
}

/// Evaluates local branches whose upstream is `[gone]` and partitions them into
/// `(safe_to_prune, skipped_unmerged)`.
fn partition_prunable_branches(
    repo: &Repo,
    view: &View,
    upstreams: &HashMap<Vec<u8>, BranchUpstream>,
    trunk_branch: &str,
    upstream_rev: &ObjectId,
    commit_graph: CommitGraphCache,
) -> Result<(Vec<String>, Vec<String>), CliError> {
    let mut trunk_frontier =
        AncestorFrontier::new(commit_graph, repo.store(), [upstream_rev.clone()], None)?;
    let upstream_change = load_change(repo.store(), upstream_rev)?;
    let mut prunable = Vec::new();
    let mut skipped = Vec::new();
    for (name_bytes, rev) in view.branches() {
        if crate::git::drift::base_for_parked_branch(name_bytes).is_some() {
            continue;
        }
        let Ok(name) = std::str::from_utf8(name_bytes) else {
            continue;
        };
        if name == trunk_branch {
            continue;
        }
        let Some(up) = upstreams.get(name_bytes.as_slice()) else {
            continue;
        };
        if !up.gone {
            continue;
        }
        let is_merged = if trunk_frontier.contains(rev) {
            true
        } else {
            let change = load_change(repo.store(), rev)?;
            change.parents.as_slice() == [upstream_rev.clone()]
                && change.tree == upstream_change.tree
        };
        if is_merged {
            prunable.push(name.to_owned());
        } else {
            skipped.push(name.to_owned());
        }
    }
    prunable.sort();
    skipped.sort();
    Ok((prunable, skipped))
}

#[allow(clippy::too_many_arguments)]
fn apply_branch_prunes(
    repo: &Repo,
    idx: &mut crate::ops::OpIndex,
    signer: &LazySigner<'_>,
    bridge: &mut super::super::BridgeContext,
    prunable: &[String],
    current_branch: Option<&str>,
    trunk_branch: &str,
) -> Result<Option<ObjectId>, CliError> {
    if prunable.is_empty() {
        return Ok(None);
    }
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "pull requires the init operation first",
        ))?;
    let view = load_view(repo.store(), &view_id)?;
    let prune_set: HashSet<&[u8]> = prunable.iter().map(|b| b.as_bytes()).collect();
    let mut branches = view.branches().to_vec();
    branches.retain(|(name, _)| !prune_set.contains(name.as_slice()));
    let next_view = view.with_branches(branches)?;
    let before_head = head::read(repo)?;
    let op = record(
        repo,
        idx,
        signer.resolve()?,
        op_type::BRANCH,
        &next_view,
        &[],
        None,
    )?;
    if let Some(active) = current_branch
        && prune_set.contains(active.as_bytes())
    {
        if next_view.branch(trunk_branch.as_bytes()).is_some() {
            head::write_transition(
                repo,
                &op,
                before_head,
                &LocalHead::Attached(trunk_branch.as_bytes().to_vec()),
            )?;
            bridge.set_desired_head(DesiredHead::Attached(ref_for_branch(
                trunk_branch.as_bytes(),
            )));
        } else {
            head::write_transition(repo, &op, before_head, &LocalHead::Detached)?;
            bridge.set_desired_head(DesiredHead::Detached);
        }
    }
    Ok(Some(op))
}

/// Structured outcome of `clone_pull::pull` returned to `ord pull` / `ord git pull`
/// so post-lock auto-sync can run before stdout is emitted and wrap failures in
/// [`CliError::RecordedThenFailed`].
pub(super) struct PullOutcome {
    /// Deferred stdout payload to write after auto-sync completes (if any).
    pub(super) output: Option<String>,
    /// Whether the pull mutated repository state (`false` for `--dry-run` and
    /// `up_to_date` pulls).
    pub(super) changed: bool,
    /// Short recorded operation ID prefix when the pull recorded an operation.
    pub(super) recorded_op: Option<String>,
}

/// Outcome of [`pull_detached`] indicating whether the detached pull completed
/// directly or must delegate to native `ord merge` / `ord rebase`.
pub(super) enum DetachedPullResult {
    Completed(PullOutcome),
    Delegate,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn delegate_pull_integration(
    args: &PullArgs,
    ctx: &RunContext,
    json_cmd: &str,
    use_merge: bool,
    remote: &str,
    display_branch: &str,
    rebase_branch: &str,
    upstream_ref: &str,
    upstream_rev: &ObjectId,
    prior_op_count: usize,
) -> Result<PullOutcome, CliError> {
    let sub_stdout = OutputBuffer::new();
    let sub_stderr = OutputBuffer::new();
    let sub_ctx = ctx
        .clone()
        .with_output_buffers(sub_stdout.clone(), sub_stderr.clone());
    let res = if use_merge {
        let merge_msg = format!("Merge {upstream_ref} into {display_branch}");
        super::super::merge::merge(
            &MergeArgs {
                revisions: vec![upstream_ref.to_owned()],
                from_rehearsal: None,
                wave: None,
                strict_all_candidates: false,
                message: (Some(merge_msg)).into(),
                no_ff: false,
                force: args.force,
                dry_run: false,
                no_reuse_resolutions: args.no_reuse_resolutions,
            },
            &sub_ctx,
        )
        .map(|()| "merge")
    } else {
        rebase::rebase(
            &RebaseArgs {
                branch: Some(rebase_branch.to_owned()),
                destination: vec![upstream_ref.to_owned()],
                force: args.force,
                no_reuse_resolutions: args.no_reuse_resolutions,
                ..RebaseArgs::default()
            },
            &sub_ctx,
        )
        .map(|()| "rebase")
    };
    if !ctx.is_json() {
        let err_bytes = sub_stderr.take_bytes();
        if !err_bytes.is_empty() {
            let _ = ctx.stderr_writer().write_all(&err_bytes);
        }
    }
    let action = res?;
    let recorded_op = ctx.open_repo(LockMode::Read).ok().and_then(|repo| {
        let idx = super::super::open_index_read_only(&repo).ok()?;
        let ops = idx.ops();
        (ops.len() > prior_op_count)
            .then(|| ops.last().map(|op| id_prefix(&op.op_id)))
            .flatten()
    });
    let output = if ctx.is_json() {
        let rev_str = upstream_rev.render();
        Some(json_output::format_pull_json(
            json_cmd,
            action,
            false,
            remote,
            display_branch,
            upstream_ref,
            Some(&rev_str),
        ))
    } else {
        let bytes = sub_stdout.take_bytes();
        (!bytes.is_empty()).then(|| String::from_utf8_lossy(&bytes).into_owned())
    };
    Ok(PullOutcome {
        output,
        changed: true,
        recorded_op,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn pull_stack(
    args: &PullArgs,
    ctx: &RunContext,
    json_cmd: &str,
    repo: &Repo,
    idx: &mut crate::ops::OpIndex,
    signer: &LazySigner<'_>,
    bridge: &mut super::super::BridgeContext,
    git: &Git,
    view: &View,
    active_wc: &ObjectId,
    current_wc: &Change,
    mapping: &crate::git::mapping::Mapping,
    remote: &str,
    current_branch: Option<&str>,
    trunk_branch: &str,
    upstream_ref: &str,
    upstream_rev: &ObjectId,
) -> Result<PullOutcome, CliError> {
    let upstreams_after_fetch = if args.prune {
        observe_all_upstreams(git)
    } else {
        HashMap::new()
    };

    let remote_trunk = resolve_remote_trunk(git, remote);
    let mut trunk_revs = collect_trunk_revs(view, mapping, remote, remote_trunk.as_deref());
    if let Some(rev) = view.branch(trunk_branch.as_bytes())
        && !trunk_revs.contains(rev)
    {
        trunk_revs.push(rev.clone());
    }
    if !trunk_revs.contains(upstream_rev) {
        trunk_revs.push(upstream_rev.clone());
    }

    let stack_entries = discover_stack_branches_in_repo(
        repo,
        repo.store(),
        view,
        active_wc,
        &trunk_revs,
        false,
        |name_bytes| {
            if crate::git::drift::base_for_parked_branch(name_bytes).is_some() {
                return true;
            }
            let Ok(name) = std::str::from_utf8(name_bytes) else {
                return true;
            };
            name == trunk_branch || is_excluded_trunk(name, remote_trunk.as_deref())
        },
    )?;
    let stack_names: Vec<String> = stack_entries.iter().map(|(n, _)| n.clone()).collect();
    let mut commit_graph = CommitGraphCache::load(repo);

    let mut stack_tips: Vec<ObjectId> = stack_entries.iter().map(|(_, rev)| rev.clone()).collect();
    let wc_parent = current_wc.parents.first().cloned();
    let wc_parent_in_upstream = match wc_parent.as_ref() {
        Some(parent) => {
            commit_graph.is_ancestor_of_any(repo.store(), parent, [upstream_rev], None)?
        }
        None => false,
    };
    let wc_above_trunk = wc_parent.is_some() && !wc_parent_in_upstream;
    if wc_above_trunk {
        stack_tips.push(active_wc.clone());
    }

    let local_trunk_rev = view.branch(trunk_branch.as_bytes());
    let trunk_ff = match local_trunk_rev {
        Some(local_rev)
            if local_rev != upstream_rev
                && commit_graph.is_ancestor_of_any(
                    repo.store(),
                    local_rev,
                    [upstream_rev],
                    None,
                )? =>
        {
            Some((trunk_branch.as_bytes(), upstream_rev))
        }
        _ => None,
    };
    let advance_wc_to_dest = !wc_above_trunk
        && wc_parent
            .as_ref()
            .is_some_and(|p| p != upstream_rev && wc_parent_in_upstream);

    let outcome = rebase::execute_stack_rebase(
        repo,
        idx,
        signer,
        bridge,
        view,
        &stack_tips,
        upstream_rev,
        trunk_ff,
        advance_wc_to_dest,
        args.no_reuse_resolutions,
    )?;

    let (pruned_branches, skipped_prune_branches, prune_op) = if args.prune {
        let post_view_id = idx
            .current_view()
            .cloned()
            .ok_or(KernelError::InvalidParams(
                "pull requires the init operation first",
            ))?;
        let post_view = load_view(repo.store(), &post_view_id)?;
        let (prunable, skipped) = partition_prunable_branches(
            repo,
            &post_view,
            &upstreams_after_fetch,
            trunk_branch,
            upstream_rev,
            commit_graph,
        )?;
        for skipped_branch in &skipped {
            ctx.write_warning(&format!(
                "refusing to prune branch '{}' (upstream is gone, but branch has unmerged commits not in '{}')",
                escape(skipped_branch.as_bytes()),
                escape(upstream_ref.as_bytes()),
            ));
        }
        let prune_op = apply_branch_prunes(
            repo,
            idx,
            signer,
            bridge,
            &prunable,
            current_branch,
            trunk_branch,
        )?;
        (prunable, skipped, prune_op)
    } else {
        (Vec::new(), Vec::new(), None)
    };
    let recorded_op = prune_op.as_ref().or(outcome.op_id.as_ref());

    if outcome.op_id.is_some() || !pruned_branches.is_empty() {
        let finish_res = super::super::finish_with_context(repo, idx, signer, Some(bridge));
        if let Err(source) = finish_res {
            if let Some(op) = recorded_op {
                return Err(CliError::RecordedThenFailed {
                    op: id_prefix(op),
                    source: Box::new(source),
                });
            }
            return Err(source);
        }
    }

    let action = if outcome.rebased_count > 0 {
        "stack_rebase"
    } else if outcome.trunk_fast_forwarded || outcome.op_id.is_some() {
        "fast_forward"
    } else if !pruned_branches.is_empty() {
        "prune"
    } else {
        "up_to_date"
    };
    let changed = action != "up_to_date";
    let recorded_op = recorded_op.map(id_prefix);

    if ctx.is_json() {
        let rev_str = upstream_rev.render();
        let out = json_output::format_pull_stack_json(
            json_cmd,
            action,
            false,
            remote,
            current_branch,
            upstream_ref,
            Some(&rev_str),
            &stack_names,
            outcome.rebased_count,
            &outcome.auto_resolved_paths,
            &pruned_branches,
            &skipped_prune_branches,
        );
        return Ok(PullOutcome {
            output: Some(out),
            changed,
            recorded_op,
        });
    }

    let mut out = String::new();
    if outcome.trunk_fast_forwarded {
        out.push_str(&format!(
            "Fast-forwarded {} to {} ({})\n",
            escape(trunk_branch.as_bytes()),
            hex_prefix(upstream_rev.digest(), HEX_PREFIX),
            escape(upstream_ref.as_bytes()),
        ));
    }
    if outcome.rebased_count > 0 {
        out.push_str(&format!(
            "Restacked {} {} onto {} ({} {}).\n",
            stack_names.len(),
            if stack_names.len() == 1 {
                "branch"
            } else {
                "branches"
            },
            escape(upstream_ref.as_bytes()),
            outcome.rebased_count,
            if outcome.rebased_count == 1 {
                "revision"
            } else {
                "revisions"
            },
        ));
        let style = ctx.presentation().style();
        for path in &outcome.auto_resolved_paths {
            out.push_str(&format_auto_resolved_cache_line(path, style));
        }
        if !outcome.conflicted_revs.is_empty() {
            out.push_str(&format_conflict_summary(
                &outcome.conflicted_revs,
                &outcome.active_working_copy,
                style,
            ));
        }
    }
    if !pruned_branches.is_empty() {
        let escaped: Vec<String> = pruned_branches
            .iter()
            .map(|b| escape(b.as_bytes()))
            .collect();
        out.push_str(&format!(
            "Pruned merged branches: {}.\n",
            escaped.join(", ")
        ));
    }
    if out.is_empty() {
        out.push_str("Already up to date.\n");
    }
    Ok(PullOutcome {
        output: Some(out),
        changed,
        recorded_op,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn pull_detached(
    args: &PullArgs,
    ctx: &RunContext,
    json_cmd: &str,
    repo: &Repo,
    idx: &mut crate::ops::OpIndex,
    signer: &LazySigner<'_>,
    bridge: &mut super::super::BridgeContext,
    view: &View,
    current_wc: &Change,
    remote: &str,
    upstream_branch: &str,
    upstream_ref: &str,
    upstream_rev: &ObjectId,
    upstreams_after_fetch: &HashMap<Vec<u8>, BranchUpstream>,
) -> Result<DetachedPullResult, CliError> {
    let wc_parent = current_wc.parents.first().cloned();
    if wc_parent.as_ref() == Some(upstream_rev) {
        if args.prune {
            let (prunable, skipped) = partition_prunable_branches(
                repo,
                view,
                upstreams_after_fetch,
                upstream_branch,
                upstream_rev,
                CommitGraphCache::load(repo),
            )?;
            for skipped_branch in &skipped {
                ctx.write_warning(&format!(
                    "refusing to prune branch '{}' (upstream is gone, but branch has unmerged commits not in '{}')",
                    escape(skipped_branch.as_bytes()),
                    escape(upstream_ref.as_bytes()),
                ));
            }
            if let Some(prune_op) =
                apply_branch_prunes(repo, idx, signer, bridge, &prunable, None, upstream_branch)?
            {
                super::super::finish_with_context(repo, idx, signer, Some(bridge)).map_err(
                    |source| CliError::RecordedThenFailed {
                        op: id_prefix(&prune_op),
                        source: Box::new(source),
                    },
                )?;
            }
        }
        let out = if ctx.is_json() {
            let rev_str = upstream_rev.render();
            json_output::format_pull_json(
                json_cmd,
                "up_to_date",
                false,
                remote,
                "HEAD",
                upstream_ref,
                Some(&rev_str),
            )
        } else {
            "Already up to date.\n".to_owned()
        };
        return Ok(DetachedPullResult::Completed(PullOutcome {
            output: Some(out),
            changed: false,
            recorded_op: None,
        }));
    }

    let mut commit_graph = CommitGraphCache::load(repo);
    let can_ff = match &wc_parent {
        None => true,
        Some(local) => {
            commit_graph.is_ancestor_of_any(repo.store(), local, [upstream_rev], None)?
        }
    };
    if let Some(local) = &wc_parent
        && commit_graph.is_ancestor_of_any(repo.store(), upstream_rev, [local], None)?
    {
        let out = if ctx.is_json() {
            let rev_str = local.render();
            json_output::format_pull_json(
                json_cmd,
                "up_to_date",
                false,
                remote,
                "HEAD",
                upstream_ref,
                Some(&rev_str),
            )
        } else {
            "Already up to date.\n".to_owned()
        };
        return Ok(DetachedPullResult::Completed(PullOutcome {
            output: Some(out),
            changed: false,
            recorded_op: None,
        }));
    }

    if can_ff {
        let active_wc = repo.workspace_working_copy(view)?;
        let upstream_change = load_change(repo.store(), upstream_rev)?;
        let now = SystemClock.now();
        let new_wc_change = Change {
            id: ChangeId::random()?,
            parents: vec![upstream_rev.clone()],
            predecessors: vec![active_wc.clone()],
            tree: upstream_change.tree.clone(),
            description: Vec::new(),
            time: now,
        };
        let before_head = head::read(repo)?;
        let batch = repo.store().batch();
        let new_wc_rev = batch.put(&new_wc_change.encode()?)?;
        let next_view = repo.with_workspace_revision(view, new_wc_rev.clone())?;
        let _ = batch.put(&next_view.encode()?)?;

        let skip_checkout = current_wc.tree == upstream_change.tree;
        let tx_res = checkout::execute_transaction(
            repo,
            idx,
            signer,
            CheckoutTx {
                from: &current_wc.tree,
                to: &upstream_change.tree,
                ops: &[PendingOp {
                    op_type: op_type::SWITCH,
                    view: &next_view,
                    created: std::slice::from_ref(&new_wc_rev),
                    second_input: None,
                }],
                batch: Some(batch),
                wc_state: bridge.take_wc_state(),
                cached_trees: bridge.take_cached_trees(),
                head_transition: Some(HeadTransition {
                    before: before_head,
                    next: LocalHead::Detached,
                }),
                skip_checkout,
            },
        )?;
        if let Some(wc_state) = tx_res.wc_state {
            bridge.set_wc_state(wc_state);
        }
        if let Some(cached_trees) = tx_res.cached_trees {
            bridge.set_cached_trees(cached_trees);
        }
        let op = tx_res.op;
        bridge.set_desired_head(DesiredHead::Detached);
        super::super::finish_with_context(repo, idx, signer, Some(bridge)).map_err(|source| {
            CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            }
        })?;
        let out = if ctx.is_json() {
            let rev_str = upstream_rev.render();
            json_output::format_pull_json(
                json_cmd,
                "fast_forward",
                false,
                remote,
                "HEAD",
                upstream_ref,
                Some(&rev_str),
            )
        } else {
            format!(
                "Fast-forwarded HEAD to {} ({})\n",
                hex_prefix(upstream_rev.digest(), HEX_PREFIX),
                escape(upstream_ref.as_bytes()),
            )
        };
        return Ok(DetachedPullResult::Completed(PullOutcome {
            output: Some(out),
            changed: true,
            recorded_op: Some(id_prefix(&op)),
        }));
    }

    if args.ff_only {
        return Err(CliError::Integrate(format!(
            "cannot fast-forward detached HEAD: diverged from '{}'; run 'ord pull --rebase' or 'ord pull --merge'",
            escape(upstream_ref.as_bytes()),
        )));
    }

    Ok(DetachedPullResult::Delegate)
}

pub(super) fn format_auto_resolved_cache_line(path: &[u8], style: Style) -> String {
    format!(
        "{} {} {}\n",
        style.ok("Auto-resolved"),
        style.path(&escape(path)),
        style.dim("from cache."),
    )
}
