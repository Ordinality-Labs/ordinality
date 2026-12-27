//! Stacked pull (`ord git pull --stack`), detached-HEAD pull, trunk resolution,
//! and safe `[gone]` branch pruning helpers.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;

use pqvcs_cli_git::git::remotes::{
    collect_trunk_revs, is_excluded_trunk, observe_all_upstreams, resolve_remote_trunk,
    BranchUpstream,
};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::super::integrate::{discover_stack_branches, format_conflict_summary, load_change};
use super::super::log::{hex_prefix, HEX_PREFIX};
use super::super::rebase;
use super::super::save::id_prefix;
use super::super::RunContext;
use super::clone_pull::PullArgs;
use super::json_output;
use crate::bridge_context::DesiredHead;
use crate::display::escape;
use crate::git::binary::Git;
use crate::git::drift::ref_for_branch;
use crate::head::{self, LocalHead};
use crate::helpers::load_view;
use crate::keys::LazySigner;
use crate::ops::record;
use crate::repo::Repo;
use crate::revset;
use crate::wc::checkout;
use crate::CliError;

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
) -> Result<(Vec<String>, Vec<String>), CliError> {
    let trunk_ancestors = revset::ancestors_of(repo, [upstream_rev.clone()])?;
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
        let is_merged = if trunk_ancestors.contains(rev) {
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
) -> Result<(), CliError> {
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

    let stack_entries = discover_stack_branches(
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
    let upstream_ancestors = revset::ancestors_of(repo, [upstream_rev.clone()])?;

    let mut stack_tips: Vec<ObjectId> = stack_entries.iter().map(|(_, rev)| rev.clone()).collect();
    let wc_parent = current_wc.parents.first().cloned();
    let wc_above_trunk = wc_parent
        .as_ref()
        .is_some_and(|parent| !upstream_ancestors.contains(parent));
    if wc_above_trunk {
        stack_tips.push(active_wc.clone());
    }

    let local_trunk_rev = view.branch(trunk_branch.as_bytes());
    let trunk_ff = match local_trunk_rev {
        Some(local_rev) if local_rev != upstream_rev && upstream_ancestors.contains(local_rev) => {
            Some((trunk_branch.as_bytes(), upstream_rev))
        }
        _ => None,
    };
    let advance_wc_to_dest = !wc_above_trunk
        && wc_parent
            .as_ref()
            .is_some_and(|p| p != upstream_rev && upstream_ancestors.contains(p));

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
    )?;

    let (pruned_branches, skipped_prune_branches) = if args.prune {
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
        )?;
        for skipped_branch in &skipped {
            ctx.write_warning(&format!(
                "refusing to prune branch '{}' (upstream is gone, but branch has unmerged commits not in '{}')",
                escape(skipped_branch.as_bytes()),
                escape(upstream_ref.as_bytes()),
            ));
        }
        let _prune_op = apply_branch_prunes(
            repo,
            idx,
            signer,
            bridge,
            &prunable,
            current_branch,
            trunk_branch,
        )?;
        (prunable, skipped)
    } else {
        (Vec::new(), Vec::new())
    };

    if outcome.op_id.is_some() || !pruned_branches.is_empty() {
        let finish_res = super::super::finish_with_context(repo, idx, signer, Some(bridge));
        if let Err(source) = finish_res {
            if let Some(op) = outcome.op_id.as_ref() {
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
            &pruned_branches,
            &skipped_prune_branches,
        );
        return super::super::save::write_stdout(ctx, &out);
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
        if !outcome.conflicted_revs.is_empty() {
            out.push_str(&format_conflict_summary(
                &outcome.conflicted_revs,
                &outcome.active_working_copy,
                ctx.presentation().style(),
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
    super::super::save::write_stdout(ctx, &out)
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
) -> Result<bool, CliError> {
    let wc_parent = current_wc.parents.first().cloned();
    if wc_parent.as_ref() == Some(upstream_rev) {
        if args.prune {
            let (prunable, skipped) = partition_prunable_branches(
                repo,
                view,
                upstreams_after_fetch,
                upstream_branch,
                upstream_rev,
            )?;
            for skipped_branch in &skipped {
                ctx.write_warning(&format!(
                    "refusing to prune branch '{}' (upstream is gone, but branch has unmerged commits not in '{}')",
                    escape(skipped_branch.as_bytes()),
                    escape(upstream_ref.as_bytes()),
                ));
            }
            if apply_branch_prunes(repo, idx, signer, bridge, &prunable, None, upstream_branch)?
                .is_some()
            {
                super::super::finish_with_context(repo, idx, signer, Some(bridge))?;
            }
        }
        if ctx.is_json() {
            let rev_str = upstream_rev.render();
            let out = json_output::format_pull_json(
                json_cmd,
                "up_to_date",
                false,
                remote,
                "HEAD",
                upstream_ref,
                Some(&rev_str),
            );
            super::super::save::write_stdout(ctx, &out)?;
            return Ok(false);
        }
        super::super::save::write_stdout(ctx, "Already up to date.\n")?;
        return Ok(false);
    }

    let upstream_ancestors = revset::ancestors_of(repo, [upstream_rev.clone()])?;
    let can_ff = match &wc_parent {
        None => true,
        Some(local) => upstream_ancestors.contains(local),
    };
    if let Some(local) = &wc_parent {
        let local_ancestors = revset::ancestors_of(repo, [local.clone()])?;
        if local_ancestors.contains(upstream_rev) {
            if ctx.is_json() {
                let rev_str = local.render();
                let out = json_output::format_pull_json(
                    json_cmd,
                    "up_to_date",
                    false,
                    remote,
                    "HEAD",
                    upstream_ref,
                    Some(&rev_str),
                );
                super::super::save::write_stdout(ctx, &out)?;
                return Ok(false);
            }
            super::super::save::write_stdout(ctx, "Already up to date.\n")?;
            return Ok(false);
        }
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
        let (new_wc_rev, next_view) = repo.with_store_batch(|batch| {
            let new_wc_rev = batch.put(&new_wc_change.encode()?)?;
            let next_view = repo.with_workspace_revision(view, new_wc_rev.clone())?;
            Ok((new_wc_rev, next_view))
        })?;

        let needs_checkout = current_wc.tree != upstream_change.tree;
        if needs_checkout {
            checkout::begin(repo, &current_wc.tree, &upstream_change.tree)?;
        }
        let op = record(
            repo,
            idx,
            signer.resolve()?,
            op_type::SWITCH,
            &next_view,
            std::slice::from_ref(&new_wc_rev),
            None,
        )?;
        head::write_transition(repo, &op, before_head, &LocalHead::Detached)?;
        bridge.set_desired_head(DesiredHead::Detached);

        if needs_checkout {
            checkout::checkout(repo, idx, signer, &current_wc.tree, &upstream_change.tree)
                .map_err(|source| CliError::RecordedThenFailed {
                    op: id_prefix(&op),
                    source: Box::new(source),
                })?;
        }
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
        super::super::save::write_stdout(ctx, &out)
            .and_then(|()| super::super::finish_with_context(repo, idx, signer, Some(bridge)))
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })?;
        return Ok(false);
    }

    if args.ff_only {
        return Err(CliError::Integrate(format!(
            "cannot fast-forward detached HEAD: diverged from '{}'; run 'ord pull --rebase' or 'ord pull --merge'",
            escape(upstream_ref.as_bytes()),
        )));
    }

    Ok(true)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn pull_stack_dry_run(
    ctx: &RunContext,
    json_cmd: &str,
    repo: &Repo,
    overlay: &dyn ObjectStore,
    git: &Git,
    view: &View,
    mapping: &crate::git::mapping::Mapping,
    remote: &str,
    current_branch: Option<&str>,
    upstream_branch: &str,
    upstream_ref: &str,
) -> Result<(), CliError> {
    let active_wc = repo.workspace_working_copy(view)?;
    let remote_trunk = resolve_remote_trunk(git, remote);
    let mut trunk_revs = collect_trunk_revs(view, mapping, remote, remote_trunk.as_deref());
    if let Some(rev) = view.branch(upstream_branch.as_bytes())
        && !trunk_revs.contains(rev)
    {
        trunk_revs.push(rev.clone());
    }
    if let Some(rev) = mapping.remote_branches().get(upstream_ref.as_bytes())
        && !trunk_revs.contains(rev)
    {
        trunk_revs.push(rev.clone());
    }
    let stack_entries =
        discover_stack_branches(overlay, view, active_wc, &trunk_revs, false, |name_bytes| {
            if crate::git::drift::base_for_parked_branch(name_bytes).is_some() {
                return true;
            }
            let Ok(name) = std::str::from_utf8(name_bytes) else {
                return true;
            };
            name == upstream_branch || is_excluded_trunk(name, remote_trunk.as_deref())
        })?;
    let stack_names: Vec<String> = stack_entries.iter().map(|(n, _)| n.clone()).collect();
    let upstream_rev = mapping
        .remote_branches()
        .get(upstream_ref.as_bytes())
        .cloned();
    let rev_str = upstream_rev.as_ref().map(ObjectId::render);
    if ctx.is_json() {
        let out = json_output::format_pull_stack_json(
            json_cmd,
            "stack_rebase",
            true,
            remote,
            current_branch,
            upstream_ref,
            rev_str.as_deref(),
            &stack_names,
            0,
            &[],
            &[],
        );
        return super::super::save::write_stdout(ctx, &out);
    }
    let summary = if stack_names.is_empty() {
        format!(
            "Would fetch from {} and update {} (no open stack branches to restack).\n",
            escape(remote.as_bytes()),
            escape(upstream_ref.as_bytes()),
        )
    } else {
        let escaped_stack: Vec<String> = stack_names.iter().map(|n| escape(n.as_bytes())).collect();
        format!(
            "Would fetch from {} and restack {} onto {}.\n",
            escape(remote.as_bytes()),
            escaped_stack.join(", "),
            escape(upstream_ref.as_bytes()),
        )
    };
    super::super::save::write_stdout(ctx, &summary)
}
