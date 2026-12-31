//! `ord edit <REV> [--carry | --discard] [-n|--dry-run] [-f|--force] [--json]`:
//! position the workspace working copy directly on `<REV>` without creating a
//! child working-copy change, refusing immutable revisions unless `--force` is
//! passed, and keeping colocated Git `HEAD` detached.

use std::collections::{HashMap, HashSet};

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;

use super::integrate::{
    dedup_preserving_order, descendants_of_target_in_repo_cached, load_change, load_change_cached,
    replay_revision_with_cache, resolve_single, rev_prefix, topo_sort_cached,
};
use super::log::{device_key, RepoRevsetContext};
use super::switch::{plan_target_switch, run_switch_with_planner, SwitchOptions, SwitchPlan};
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::head::LocalHead;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::revset;
use crate::wc::tree::TreeCache;
use pqvcs_cli_wc::wc::resolution_cache::open_resolution_cache_if_enabled;

/// Arguments of `ord edit`.
#[derive(Debug)]
pub struct EditArgs {
    /// Revision (or revset resolving to one revision) to edit directly in place.
    pub target: String,
    /// Carry unsaved working-copy edits into the target revision.
    pub carry: bool,
    /// Discard unsaved working-copy edits into an unreferenced snapshot revision and edit cleanly.
    pub discard: bool,
    /// Preview planned working-copy changes without mutating `.ord/`, `.git/`, or the working copy.
    pub dry_run: bool,
    /// Allow editing an immutable revision or editing during an active Git merge/rebase.
    pub force: bool,
}

/// Positions the workspace working copy directly on `<REV>` without creating a
/// child `Change`.
pub fn edit(args: &EditArgs, ctx: &RunContext) -> Result<(), CliError> {
    let carry_suggestion = format!("ord edit {} --carry", escape(args.target.as_bytes()));
    let opts = SwitchOptions {
        carry: args.carry,
        discard: args.discard,
        dry_run: args.dry_run,
        force: args.force,
        edit_in_place: true,
    };
    run_switch_with_planner(
        "edit",
        "ord edit",
        &carry_suggestion,
        opts,
        ctx,
        |repo, store, idx, view, persist_stats| {
            let target_rev = resolve_single(repo, store, idx, view, &args.target)?;
            if !opts.force {
                refuse_immutable_edit(repo, store, idx, view, &target_rev)?;
            }
            let target_change = load_change(store, &target_rev)?;
            plan_target_switch(
                repo,
                store,
                view,
                opts,
                &carry_suggestion,
                persist_stats,
                target_rev,
                target_change,
                LocalHead::Detached,
            )
        },
    )
}

/// Returns `true` when `active_wc` is already anchored in the commit graph
/// (referenced by a branch, a tag, or at least one strict descendant in `view`)
/// rather than being an unanchored leaf working-copy child.
pub(crate) fn is_in_place_revision(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    active_wc: &ObjectId,
) -> Result<bool, CliError> {
    if view.branches().iter().any(|(_, tip)| tip == active_wc)
        || view.tags().iter().any(|(_, tip)| tip == active_wc)
    {
        return Ok(true);
    }
    if pqvcs_cli_core::commit_graph::all_view_roots_equal(view, active_wc) {
        return Ok(false);
    }
    let mut graph = pqvcs_cli_core::commit_graph::CommitGraphCache::load(repo);
    graph.has_strict_descendants(store, view, active_wc, None)
}

/// Refuses in-place editing of an immutable or protected revision matched by
/// `immutable()`.
pub(crate) fn refuse_immutable_edit(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    target_rev: &ObjectId,
) -> Result<(), CliError> {
    let immutable = resolve_immutable_set(repo, store, idx, view)?;
    if immutable.contains(target_rev) {
        let prefix = rev_prefix(target_rev);
        return Err(CliError::Switch(format!(
            "cannot edit immutable revision {prefix} (matched by immutable()); pass --force to edit anyway or run 'ord switch --detach {prefix}' to start a new change on top of it"
        )));
    }
    Ok(())
}

fn resolve_immutable_set(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
) -> Result<HashSet<ObjectId>, CliError> {
    let mut ctx = RepoRevsetContext::open(repo, idx, |r| {
        crate::keys::device_key_store()
            .and_then(|ks| device_key(r, &ks))
            .ok()
            .flatten()
            .map(|(id, _)| id)
    })?;
    revset::resolve_set_with_cached(
        repo,
        store,
        idx,
        Some(view),
        "immutable()",
        &mut ctx,
        &mut HashMap::new(),
    )
}

/// Stages an in-place edit transition for `run_switch_with_planner`.
///
/// When no edits are carried, positions the workspace directly on
/// `plan.target_rev` without creating a child `Change`. When `--carry` merged
/// unsaved edits into `plan.target_rev`, rewrites `plan.target_rev`, replays
/// all strict descendants in topological order, and remaps the `View`.
pub(crate) fn stage_in_place_edit(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    plan: &SwitchPlan,
) -> Result<(View, Vec<ObjectId>), CliError> {
    if !plan.carried_edits {
        let next_view = view.with_branches(plan.next_branches.clone())?;
        let next_view = repo.with_workspace_revision(&next_view, plan.target_rev.clone())?;
        let _ = store.put(&next_view.encode()?)?;
        return Ok((next_view, Vec::new()));
    }

    let now = SystemClock.now();
    let active_wc = repo.workspace_working_copy(view)?;
    let rewritten_target = Change {
        id: plan.target_change.id,
        parents: plan.target_change.parents.clone(),
        predecessors: vec![plan.target_rev.clone()],
        tree: plan.next_tree.clone(),
        description: plan.target_change.description.clone(),
        time: now,
    };
    let rewritten_target_id = store.put(&rewritten_target.encode()?)?;

    let mut changes: HashMap<ObjectId, Change> = HashMap::new();
    let mut descendants =
        descendants_of_target_in_repo_cached(repo, store, view, &plan.target_rev, &mut changes)?;
    descendants.remove(active_wc);

    let mut rewritten: HashMap<ObjectId, ObjectId> =
        HashMap::with_capacity(descendants.len().saturating_add(1));
    rewritten.insert(plan.target_rev.clone(), rewritten_target_id.clone());

    let mut created = Vec::with_capacity(descendants.len().saturating_add(1));
    created.push(rewritten_target_id.clone());

    if !descendants.is_empty() {
        let desc_order = topo_sort_cached(store, &descendants, &mut changes)?;
        let hash_alg = repo.config().hash;
        let mut cache = TreeCache::new(store);
        let res_cache = open_resolution_cache_if_enabled(repo.dir(), false);
        for desc_id in desc_order {
            let desc_change = load_change_cached(store, &desc_id, &mut changes)?.clone();
            let new_parents = dedup_preserving_order(
                desc_change
                    .parents
                    .iter()
                    .map(|p| rewritten.get(p).cloned().unwrap_or_else(|| p.clone()))
                    .collect(),
            );
            let (new_id, _, _) = replay_revision_with_cache(
                &mut cache,
                hash_alg,
                &desc_id,
                &desc_change,
                new_parents,
                now,
                res_cache.as_ref(),
            )?;
            rewritten.insert(desc_id, new_id.clone());
            created.push(new_id);
        }
    }

    let next_view = view.with_branches(plan.next_branches.clone())?;
    let next_view =
        next_view.remap_revisions(|id| rewritten.get(id).cloned().unwrap_or_else(|| id.clone()));
    let next_view = repo.with_workspace_revision(&next_view, rewritten_target_id)?;
    let _ = store.put(&next_view.encode()?)?;
    Ok((next_view, created))
}

/// Returns the name of another workspace whose `.ord/head` (or the primary
/// workspace's implicit `main` attachment) is attached to `branch`, if any.
pub(crate) fn branch_checked_out_elsewhere(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    branch: &[u8],
) -> Option<String> {
    let current_ws = repo.workspace_name();

    if current_ws != Repo::DEFAULT_WORKSPACE_NAME {
        let primary_attached = match pqvcs_cli_core::head::read_at_workspace_dir(repo.dir()) {
            Ok(Some(LocalHead::Attached(name))) => name == branch,
            Ok(Some(LocalHead::Detached)) => false,
            Ok(None) => {
                // Primary workspace without `.ord/head` implicitly follows `main`
                // when `main` exists and matches the primary working copy's parent.
                branch == b"main"
                    && view.branch(b"main").is_some_and(|main_tip| {
                        load_change(store, view.default_working_copy())
                            .ok()
                            .and_then(|c| c.parents.first().cloned())
                            .as_ref()
                            == Some(main_tip)
                    })
            }
            Err(_) => false,
        };
        if primary_attached {
            return Some(Repo::DEFAULT_WORKSPACE_NAME.to_owned());
        }
    }

    for (ws_name_bytes, _) in view.workspaces() {
        if ws_name_bytes.as_slice() == current_ws.as_bytes() {
            continue;
        }
        let Ok(ws_name) = std::str::from_utf8(ws_name_bytes) else {
            continue;
        };
        let Ok(Some(ws_root)) =
            pqvcs_cli_core::workspace_registry::read_workspace_root(repo.dir(), ws_name)
        else {
            continue;
        };
        let ws_ord = ws_root.join(".ord");
        if !ws_ord.is_dir() {
            continue;
        }
        if let Ok(Some(LocalHead::Attached(other_branch))) =
            pqvcs_cli_core::head::read_at_workspace_dir(&ws_ord)
            && other_branch.as_slice() == branch
        {
            return Some(escape(ws_name_bytes));
        }
    }
    None
}

/// Refuses attaching to `branch` if another workspace's `.ord/head` (or the
/// primary workspace's implicit `main` attachment) is already attached to it.
pub(crate) fn refuse_branch_checked_out_elsewhere(
    repo: &Repo,
    store: &dyn ObjectStore,
    view: &View,
    branch: &[u8],
) -> Result<(), CliError> {
    if let Some(other_ws) = branch_checked_out_elsewhere(repo, store, view, branch) {
        return Err(CliError::Switch(format!(
            "branch '{}' is already checked out in workspace '{}'; switch that workspace first, use '--detach', or pass '--force' to override",
            escape(branch),
            other_ws,
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests;

impl clap::Args for EditArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("target")
                .required(true)
                .value_name("REV")
                .help("Revision (or revset resolving to one revision) to edit directly in place"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("carry")
                .long("carry")
                .conflicts_with("discard")
                .help("Carry unsaved working-copy edits into the target revision"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("discard").long("discard").conflicts_with("carry").help("Discard unsaved working-copy edits into an unreferenced snapshot revision and edit cleanly"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Preview planned working-copy changes without mutating `.ord/`, `.git/`, or the working copy"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("force").short('f').long("force").help("Allow editing an immutable revision or editing during an active Git merge/rebase"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for EditArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            target: pqvcs_cli_runtime::cli_args::take_req(matches, "target")?,
            carry: pqvcs_cli_runtime::cli_args::take_flag(matches, "carry"),
            discard: pqvcs_cli_runtime::cli_args::take_flag(matches, "discard"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
