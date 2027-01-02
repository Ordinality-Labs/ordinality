//! `ord split [-r REV] [-m MSG] [--force] [-n|--dry-run] [PATHS...]` —
//! partition a revision into two sequential revisions where the first keeps
//! the original `ChangeId` with the selected paths and the second receives a
//! new `ChangeId` with the remaining changes.

use std::collections::HashMap;
use std::io::{self, BufRead};
use std::path::PathBuf;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use super::editor::resolve_interactive_editor_for_repo;
use super::file_diff::hunk_select::{
    build_candidates, materialize_selected_tree, prompt_select_hunks, resolve_hunk_syntax_for_repo,
    HunkSelection,
};
use super::file_diff::hunk_spec::{render_selection_diff_preview, select_tree_hunks};
use super::integrate::{
    dedup_preserving_order, descendants_of_target_in_repo_cached, ensure_no_existing_conflicts,
    load_change, load_change_cached, load_current_view, parents_tree, replay_revision_with_cache,
    resolve_single, rev_prefix, topo_sort_cached,
};
use super::reshape::{
    change_prefix, run_reshape, run_reshape_dry_run, ReshapePlan, ReshapeSummary,
};
use super::restore::{apply_restore_paths, resolve_restore_path};
use super::save::paths_for_repo;
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::{LockMode, Repo};
use crate::wc::overlay::ScanOverlayStore;
use crate::wc::scan::scan_revision_with_store;
use crate::wc::tree::TreeCache;
use pqvcs_cli_wc::wc::resolution_cache::open_resolution_cache_if_enabled;

/// Arguments of `ord split`.
#[derive(Debug)]
pub struct SplitArgs {
    /// Revision to split (default `@`).
    pub revision: Option<String>,
    /// Description for the first split revision.
    pub message: Option<String>,
    /// Allow split during an active Git operation (overrides the Git-operation guard).
    pub force: bool,
    /// Interactively select hunks for the first revision (alias: `-i`/`--interactive`).
    pub patch: bool,
    /// Non-interactively select hunks (`<path>:<indices>`, e.g. `src/lib.rs:1,3` or `1-2`).
    pub hunks: Vec<String>,
    /// Expected target revision tree hash (or prefix); fails with refresh hint if stale.
    pub expected_tree: Option<String>,
    /// Show what split would change without modifying the repository or working copy.
    pub dry_run: bool,
    /// Paths to place in the first revision (remaining changes go into the second revision).
    pub paths: Vec<PathBuf>,
}

/// Partitions a revision by path or interactive hunk selection into two
/// sequential revisions and replays descendants onto the second revision.
pub fn split(args: &SplitArgs, ctx: &RunContext) -> Result<(), CliError> {
    let key_store = crate::keys::device_key_store()?;
    let stdin = io::stdin();
    let mut input = stdin.lock();
    split_with_terminal_and_input(
        args,
        ctx,
        &key_store,
        ctx.stdin_is_interactive(),
        &mut input,
    )
}

/// Test-only entrypoint allowing integration tests to drive interactive
/// `ord split -p` deterministically without allocating a platform PTY.
#[cfg(any(test, debug_assertions))]
pub fn split_with_terminal_and_input_for_test<R: BufRead>(
    args: &SplitArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
    input: &mut R,
) -> Result<(), CliError> {
    split_with_terminal_and_input(args, ctx, key_store, is_terminal, input)
}

fn split_with_terminal_and_input(
    args: &SplitArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
    input: &mut dyn BufRead,
) -> Result<(), CliError> {
    if args.patch {
        ctx.require_interactive_patch(
            "ord split",
            is_terminal,
            "omit '-p'/'--patch' or pass explicit file paths to split non-interactively",
        )?;
    }

    let interactive = if args.patch {
        let (candidates, expected_target_tree, editor, syntax_mode) = {
            let repo = ctx.open_repo(LockMode::Read)?;
            super::bisect::refuse_bisect_in_progress(&repo)?;
            refuse_git_in_progress(&repo, args.force)?;
            let idx = super::open_index_read_only(&repo)?;
            let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
            let simulated_view = if idx.current_view().is_some() {
                let scan = scan_revision_with_store(&repo, &idx, &[], &overlay)?;
                scan.changed.map(|(view, _)| view)
            } else {
                None
            };
            let view = match simulated_view {
                Some(view) => view,
                None => load_current_view(&overlay, &idx)?,
            };
            let active_wc = repo.workspace_working_copy(&view)?;
            let rev_expr = args.revision.as_deref().unwrap_or("@");
            let target_id = resolve_single(&repo, &overlay, &idx, &view, rev_expr)?;
            let target_change = load_change(&overlay, &target_id)?;
            let mut cache = TreeCache::new(&overlay);
            ensure_no_existing_conflicts(
                &mut cache,
                &target_id,
                &target_change,
                active_wc,
                "split",
            )?;
            let parent_tree = parents_tree(
                &mut cache,
                repo.config().hash,
                &target_change.parents,
                ConflictOrigin::Rebase,
            )?
            .tree;
            let repo_paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
            let candidates = build_candidates(
                &overlay,
                &parent_tree,
                &target_change.tree,
                &repo_paths,
                repo.config().name_folding(),
            )?;
            if candidates.is_empty() {
                return Err(CliError::Integrate(
                    "no changes to split in this revision".to_owned(),
                ));
            }
            let editor = resolve_interactive_editor_for_repo(
                &repo,
                ctx,
                is_terminal,
                "ord split -p/--patch",
                "omit '-p'/'--patch' or pass explicit file paths to split non-interactively",
            );
            let syntax_mode = resolve_hunk_syntax_for_repo(&repo, ctx)?;
            (candidates, target_change.tree, editor, syntax_mode)
        };
        // `repo` and its read lock are dropped before interactive hunk prompting.
        let mut out_writer = ctx.stdout_writer();
        let selection = prompt_select_hunks(
            &candidates,
            "Include",
            input,
            &mut out_writer,
            ctx.presentation().style(),
            syntax_mode,
            &editor,
        )?;
        if !selection.has_accepted() {
            return Err(CliError::Integrate(
                "no hunks selected for the first revision".to_owned(),
            ));
        }
        Some((selection, expected_target_tree))
    } else {
        None
    };

    if args.dry_run {
        return run_reshape_dry_run(ctx, args.force, "ord split", |repo, store, idx, view| {
            let repo_paths = paths_for_repo(repo, ctx.work_dir(), &args.paths)?;
            compute_split(
                repo,
                store,
                idx,
                view,
                args,
                &repo_paths,
                interactive.as_ref(),
                true,
            )
        });
    }
    run_reshape(ctx, key_store, args.force, |repo, store, idx, view| {
        let repo_paths = paths_for_repo(repo, ctx.work_dir(), &args.paths)?;
        compute_split(
            repo,
            store,
            idx,
            view,
            args,
            &repo_paths,
            interactive.as_ref(),
            false,
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn compute_split(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &SplitArgs,
    repo_paths: &[Vec<u8>],
    interactive: Option<&(HunkSelection, ObjectId)>,
    dry_run: bool,
) -> Result<ReshapePlan, CliError> {
    if interactive.is_none() && args.hunks.is_empty() && repo_paths.is_empty() {
        return Err(CliError::Integrate(
            "split requires at least one path or --hunk specification to place in the first revision"
                .to_owned(),
        ));
    }

    let hash_alg = repo.config().hash;
    let active_wc = repo.workspace_working_copy(view)?;
    let mut changes: HashMap<ObjectId, Change> = HashMap::new();
    let old_wc_change = load_change_cached(store, active_wc, &mut changes)?.clone();
    let rev_expr = args.revision.as_deref().unwrap_or("@");
    let target_id = resolve_single(repo, store, idx, view, rev_expr)?;
    let target_change = load_change_cached(store, &target_id, &mut changes)?.clone();

    let mut cache = TreeCache::new(store);
    cache.load_local_stats(repo);
    ensure_no_existing_conflicts(&mut cache, &target_id, &target_change, active_wc, "split")?;

    let descendants =
        descendants_of_target_in_repo_cached(repo, store, view, &target_id, &mut changes)?;
    let desc_order = topo_sort_cached(store, &descendants, &mut changes)?;
    for desc_id in &desc_order {
        let desc_change = load_change_cached(store, desc_id, &mut changes)?;
        ensure_no_existing_conflicts(&mut cache, desc_id, desc_change, active_wc, "split")?;
    }

    let parent_tree = parents_tree(
        &mut cache,
        hash_alg,
        &target_change.parents,
        ConflictOrigin::Rebase,
    )?
    .tree;

    let has_hunk_selection = interactive.is_some() || !args.hunks.is_empty();
    let mut preview_diff = None;
    let first_tree = if let Some((selection, expected_target_tree)) = interactive {
        if target_change.tree != *expected_target_tree {
            return Err(CliError::Integrate(
                "target revision changed during interactive hunk selection; please retry"
                    .to_owned(),
            ));
        }
        materialize_selected_tree(&mut cache, store, hash_alg, &parent_tree, selection)?
    } else if !args.hunks.is_empty() {
        let selection = select_tree_hunks(
            store,
            &parent_tree,
            &target_change.tree,
            repo_paths,
            repo.config().name_folding(),
            &args.hunks,
            args.expected_tree.as_deref(),
            "no hunks selected for the first revision",
        )?;
        if dry_run {
            preview_diff = Some(render_selection_diff_preview(&selection));
        }
        materialize_selected_tree(&mut cache, store, hash_alg, &parent_tree, &selection)?
    } else {
        let folding = repo.config().name_folding();
        let mut resolved = Vec::with_capacity(repo_paths.len());
        for path in repo_paths {
            resolved.push(resolve_restore_path(
                &mut cache,
                &parent_tree,
                &target_change.tree,
                path,
                folding,
            )?);
        }
        apply_restore_paths(&mut cache, &parent_tree, &target_change.tree, &resolved)?
    };
    if first_tree == parent_tree {
        return Err(CliError::Integrate(
            if has_hunk_selection {
                "no hunks selected for the first revision"
            } else {
                "selected paths have no changes in this revision"
            }
            .to_owned(),
        ));
    }
    if first_tree == target_change.tree {
        return Err(CliError::Integrate(
            if has_hunk_selection {
                "selected hunks cover all changes in this revision; nothing remains for the second revision"
            } else {
                "selected paths cover all changes in this revision; nothing remains for the second revision"
            }
            .to_owned(),
        ));
    }

    let first_desc = match &args.message {
        Some(msg) => msg.as_bytes().to_vec(),
        None => target_change.description.clone(),
    };
    let second_desc = target_change.description.clone();
    let now = SystemClock.now();

    let first_change = Change {
        id: target_change.id,
        parents: target_change.parents.clone(),
        predecessors: vec![target_id.clone()],
        tree: first_tree,
        description: first_desc,
        time: now,
    };
    let first_id = store.put(&first_change.encode()?)?;

    let second_change_id = ChangeId::random()?;
    let second_change = Change {
        id: second_change_id,
        parents: vec![first_id.clone()],
        predecessors: vec![target_id.clone()],
        tree: target_change.tree.clone(),
        description: second_desc,
        time: now,
    };
    let second_id = store.put(&second_change.encode()?)?;

    let mut rewritten: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut created: Vec<ObjectId> = vec![first_id.clone(), second_id.clone()];
    let mut conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::new();
    rewritten.insert(target_id, second_id.clone());

    let res_cache = open_resolution_cache_if_enabled(repo.dir(), false);
    for desc_id in &desc_order {
        let desc_change = load_change_cached(store, desc_id, &mut changes)?;
        let new_parents = dedup_preserving_order(
            desc_change
                .parents
                .iter()
                .map(|p| rewritten.get(p).cloned().unwrap_or_else(|| p.clone()))
                .collect(),
        );
        let (new_id, conflicts, _) = replay_revision_with_cache(
            &mut cache,
            hash_alg,
            desc_id,
            desc_change,
            new_parents,
            now,
            res_cache.as_ref(),
        )?;
        rewritten.insert(desc_id.clone(), new_id.clone());
        created.push(new_id.clone());
        if !conflicts.is_empty() {
            conflicted_revs.push((new_id, conflicts));
        }
    }

    let next_view =
        view.remap_revisions(|id| rewritten.get(id).cloned().unwrap_or_else(|| id.clone()));
    let new_wc_change = load_change(store, repo.workspace_working_copy(&next_view)?)?;

    let summary = ReshapeSummary::Split {
        dry_run,
        target_change_prefix: change_prefix(&target_change.id),
        first_change_prefix: change_prefix(&first_change.id),
        first_rev_prefix: rev_prefix(&first_id),
        second_change_prefix: change_prefix(&second_change_id),
        second_rev_prefix: rev_prefix(&second_id),
    };

    if !dry_run {
        cache.persist_local_stats(repo);
    }

    Ok(ReshapePlan {
        old_wc_tree: old_wc_change.tree,
        new_wc_tree: new_wc_change.tree,
        next_view,
        created,
        summary,
        conflicted_revs,
        preview_diff,
    })
}

impl clap::Args for SplitArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .short('r')
                .long("revision")
                .value_name("REV")
                .help("Revision to split (default `@`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("message")
                .short('m')
                .long("message")
                .value_name("TEXT")
                .help("Description for the first split revision"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .long("force")
                .help(
                "Allow split during an active Git operation (overrides the Git-operation guard)",
            ),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("patch").short('p').long("patch").conflicts_with("hunks").visible_alias("interactive").short_alias('i').help("Interactively select hunks for the first revision (alias: `-i`/`--interactive`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::strings("hunks").long("hunk").action(clap::ArgAction::Append).value_name("SPEC").help("Non-interactively select hunks (`<path>:<indices>`, e.g. `src/lib.rs:1,3` or `1-2`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("expected_tree").long("expected-tree").value_name("TREE").help("Expected target revision tree hash (or prefix); fails with refresh hint if stale"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help(
                    "Show what split would change without modifying the repository or working copy",
                ),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::paths("paths").num_args(0..).value_name("PATH").help("Paths to place in the first revision (remaining changes go into the second revision)"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for SplitArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            message: pqvcs_cli_runtime::cli_args::take_opt(matches, "message")?,
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            patch: pqvcs_cli_runtime::cli_args::take_flag(matches, "patch"),
            hunks: pqvcs_cli_runtime::cli_args::take_vec(matches, "hunks")?,
            expected_tree: pqvcs_cli_runtime::cli_args::take_opt(matches, "expected_tree")?,
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
