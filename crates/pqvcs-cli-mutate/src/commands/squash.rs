//! `ord squash [-r REV | --from REV --into DEST] [-m MSG] [--force] [-n|--dry-run] [PATHS...]`
//! — fold changes between revisions and replay descendants with conflict preservation.

use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead};
use std::path::PathBuf;

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use super::editor;
use super::file_diff::hunk_select::{build_candidates, prompt_select_hunks, HunkSelection};
use super::file_diff::hunk_spec::{materialize_selection_split, select_and_split_tree_hunks};
use super::integrate::{
    dedup_preserving_order, descendants_of, ensure_no_existing_conflicts, load_change,
    load_change_cached, load_current_view, parents_tree, reachable_children_cached,
    replay_revision_with_cache, resolve_single, rev_prefix, topo_sort_cached,
};
use super::message::{self, MessageArgs};
use super::reshape::{
    change_prefix, combine_descriptions, run_reshape, run_reshape_dry_run, squash_editor_template,
    ReshapePlan, ReshapeSummary,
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
use crate::wc::tree_merge;
use pqvcs_cli_wc::wc::resolution_cache::open_resolution_cache_if_enabled;

/// Arguments of `ord squash`.
#[derive(Debug, Args)]
pub struct SquashArgs {
    /// Revision to squash into its parent (default `@`).
    #[arg(
        short = 'r',
        long = "revision",
        value_name = "REV",
        conflicts_with_all = ["from", "into"]
    )]
    pub revision: Option<String>,
    /// Source revision to squash changes from.
    #[arg(long, value_name = "REV", requires = "into")]
    pub from: Option<String>,
    /// Destination revision to squash changes into.
    #[arg(long, value_name = "DEST", requires = "from")]
    pub into: Option<String>,
    /// Message input (`-m`/`--message`, `-F`/`--file`) and trailers (`--trailer`, `-s`/`--signoff`).
    #[command(flatten)]
    pub message: MessageArgs,
    /// Allow squash during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
    /// Interactively select hunks to squash (alias: `-i`/`--interactive`).
    #[arg(
        short = 'p',
        long = "patch",
        short_alias = 'i',
        visible_alias = "interactive",
        conflicts_with = "hunks"
    )]
    pub patch: bool,
    /// Non-interactively select hunks to squash (`<path>:<indices>`, e.g. `src/lib.rs:1,3`).
    #[arg(long = "hunk", value_name = "SPEC", action = clap::ArgAction::Append)]
    pub hunks: Vec<String>,
    /// Expected source revision tree hash (or prefix); fails with refresh hint if stale.
    #[arg(long = "expected-tree", value_name = "TREE")]
    pub expected_tree: Option<String>,
    /// Show what squash would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Squash only changes under these paths (default: all changes in the source revision).
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

/// Folds all or selected path/hunk changes from a source revision into a
/// destination revision and replays descendants with conflict preservation.
pub fn squash(args: &SquashArgs, ctx: &RunContext) -> Result<(), CliError> {
    let key_store = crate::keys::device_key_store()?;
    let stdin = io::stdin();
    let mut input = stdin.lock();
    squash_with_terminal_and_input(
        args,
        ctx,
        &key_store,
        ctx.stdin_is_interactive(),
        &mut input,
    )
}

/// Test-only entrypoint allowing integration tests to exercise interactive TTY
/// prompting deterministically without allocating a platform PTY.
#[cfg(any(test, debug_assertions))]
pub fn squash_with_terminal_for_test(
    args: &SquashArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
) -> Result<(), CliError> {
    let mut empty: &[u8] = &[];
    squash_with_terminal_and_input(args, ctx, key_store, is_terminal, &mut empty)
}

/// Test-only entrypoint allowing integration tests to drive interactive
/// `ord squash -p` deterministically with scripted input.
#[cfg(any(test, debug_assertions))]
pub fn squash_with_terminal_and_input_for_test<R: BufRead>(
    args: &SquashArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
    input: &mut R,
) -> Result<(), CliError> {
    squash_with_terminal_and_input(args, ctx, key_store, is_terminal, input)
}

fn squash_with_terminal_and_input(
    args: &SquashArgs,
    ctx: &RunContext,
    key_store: &KeyStore,
    is_terminal: bool,
    input: &mut dyn BufRead,
) -> Result<(), CliError> {
    args.message.validate(args.patch, "ord squash -p/--patch")?;
    if args.patch {
        ctx.require_interactive_patch(
            "ord squash",
            is_terminal,
            "omit '-p'/'--patch' or pass explicit file paths to squash non-interactively",
        )?;
    }
    let explicit_message = message::read_message_source(&args.message, ctx, input)?;

    let interactive = if args.patch {
        let (candidates, expected_source_tree, editor) = {
            let repo = ctx.open_repo(LockMode::Read)?;
            super::bisect::refuse_bisect_in_progress(&repo)?;
            refuse_git_in_progress(&repo, args.force)?;
            let idx = super::open_index_read_only(&repo)?;
            let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
            let view = if idx.current_view().is_some()
                && let Some((v, _)) = scan_revision_with_store(&repo, &idx, &[], &overlay)?.changed
            {
                v
            } else {
                load_current_view(&overlay, &idx)?
            };
            let active_wc = repo.workspace_working_copy(&view)?;
            let (source_id, _dest_id) =
                resolve_source_and_dest(&repo, &overlay, &idx, &view, args)?;
            let source_change = load_change(&overlay, &source_id)?;
            let mut cache = TreeCache::new(&overlay);
            ensure_no_existing_conflicts(
                &mut cache,
                &source_id,
                &source_change,
                active_wc,
                "squash",
            )?;
            let source_parent_tree = parents_tree(
                &mut cache,
                repo.config().hash,
                &source_change.parents,
                ConflictOrigin::Rebase,
            )?
            .tree;
            let repo_paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
            let candidates = build_candidates(
                &overlay,
                &source_parent_tree,
                &source_change.tree,
                &repo_paths,
                repo.config().name_folding(),
            )?;
            if candidates.is_empty() {
                return Err(CliError::Integrate(
                    "no changes to squash in the source revision".to_owned(),
                ));
            }
            let editor = editor::resolve_interactive_editor_for_repo(
                &repo,
                ctx,
                is_terminal,
                "ord squash -p/--patch",
                "omit '-p'/'--patch' or pass explicit file paths to squash non-interactively",
            );
            (candidates, source_change.tree, editor)
        };
        // `repo` and its read lock are dropped before interactive hunk prompting.
        let mut out_writer = ctx.stdout_writer();
        let selection = prompt_select_hunks(
            &candidates,
            "Squash",
            input,
            &mut out_writer,
            ctx.presentation().style(),
            &editor,
        )?;
        if !selection.has_accepted() {
            return Err(CliError::Integrate(
                "no hunks selected to squash".to_owned(),
            ));
        }
        Some((selection, expected_source_tree))
    } else {
        None
    };

    if args.dry_run {
        return run_reshape_dry_run(ctx, args.force, "ord squash", |repo, store, idx, view| {
            let repo_paths = paths_for_repo(repo, ctx.work_dir(), &args.paths)?;
            compute_squash(
                repo,
                store,
                idx,
                view,
                args,
                &repo_paths,
                interactive.as_ref(),
                explicit_message.as_deref(),
                true,
            )
        });
    }

    let message = if explicit_message.is_none()
        && args.paths.is_empty()
        && !args.patch
        && args.hunks.is_empty()
        && ctx.is_interactive(is_terminal)
    {
        let prompt = {
            let repo = ctx.open_repo(LockMode::Read)?;
            super::bisect::refuse_bisect_in_progress(&repo)?;
            refuse_git_in_progress(&repo, args.force)?;
            let _ = message::resolve_trailers(&args.message, &repo)?;
            let idx = super::open_index_read_only(&repo)?;
            let overlay = ScanOverlayStore::new(repo.store(), repo.config().hash);
            let view = if idx.current_view().is_some()
                && let Some((v, _)) = scan_revision_with_store(&repo, &idx, &[], &overlay)?.changed
            {
                v
            } else {
                load_current_view(&overlay, &idx)?
            };
            let (source_id, dest_id) = resolve_source_and_dest(&repo, &overlay, &idx, &view, args)?;
            let source_change = load_change(&overlay, &source_id)?;
            let dest_change = load_change(&overlay, &dest_id)?;
            if !source_change.description.is_empty() && !dest_change.description.is_empty() {
                let combined =
                    combine_descriptions(&dest_change.description, &source_change.description);
                let template = squash_editor_template(&combined, &source_id, &dest_id);
                Some((
                    editor::resolve_interactive_editor_for_repo(
                        &repo,
                        ctx,
                        is_terminal,
                        "ord squash",
                        "pass '-m <MESSAGE>' or '-F <PATH>' to provide a description without launching an editor",
                    )?,
                    template,
                ))
            } else {
                None
            }
        };
        // `repo` and its read lock are dropped before spawning the editor.
        match prompt {
            Some((editor_spec, template)) => {
                Some(editor::prompt_message_with(&editor_spec, &template)?)
            }
            None => None,
        }
    } else {
        explicit_message
    };

    run_reshape(ctx, key_store, args.force, |repo, store, idx, view| {
        let repo_paths = paths_for_repo(repo, ctx.work_dir(), &args.paths)?;
        compute_squash(
            repo,
            store,
            idx,
            view,
            args,
            &repo_paths,
            interactive.as_ref(),
            message.as_deref(),
            false,
        )
    })
}

fn resolve_source_and_dest(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &SquashArgs,
) -> Result<(ObjectId, ObjectId), CliError> {
    if let (Some(from_expr), Some(into_expr)) = (args.from.as_deref(), args.into.as_deref()) {
        let source_id = resolve_single(repo, store, idx, view, from_expr)?;
        let dest_id = resolve_single(repo, store, idx, view, into_expr)?;
        if source_id == dest_id {
            return Err(CliError::Integrate(format!(
                "cannot squash revision {} into itself",
                rev_prefix(&source_id)
            )));
        }
        return Ok((source_id, dest_id));
    }
    let source_expr = args.revision.as_deref().unwrap_or("@");
    let source_id = resolve_single(repo, store, idx, view, source_expr)?;
    let source_change = load_change(store, &source_id)?;
    match source_change.parents.as_slice() {
        [] => Err(CliError::Integrate(format!(
            "cannot squash root revision {} with no parent; pass --from and --into",
            rev_prefix(&source_id)
        ))),
        [only] => Ok((source_id, only.clone())),
        _ => Err(CliError::Integrate(format!(
            "cannot squash merge revision {} without --from and --into",
            rev_prefix(&source_id)
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_squash(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &SquashArgs,
    repo_paths: &[Vec<u8>],
    interactive: Option<&(HunkSelection, ObjectId)>,
    message: Option<&str>,
    dry_run: bool,
) -> Result<ReshapePlan, CliError> {
    let hash_alg = repo.config().hash;
    let active_wc = repo.workspace_working_copy(view)?;
    let mut changes: HashMap<ObjectId, Change> = HashMap::new();
    let old_wc_change = load_change_cached(store, active_wc, &mut changes)?.clone();
    let (source_id, dest_id) = resolve_source_and_dest(repo, store, idx, view, args)?;
    let source_change = load_change_cached(store, &source_id, &mut changes)?.clone();
    let dest_change = load_change_cached(store, &dest_id, &mut changes)?.clone();

    let mut cache = TreeCache::new(store);
    cache.load_local_stats(repo);
    ensure_no_existing_conflicts(&mut cache, &source_id, &source_change, active_wc, "squash")?;
    ensure_no_existing_conflicts(&mut cache, &dest_id, &dest_change, active_wc, "squash into")?;

    let children = reachable_children_cached(store, view, &mut changes)?;
    let source_descendants = descendants_of([source_id.clone()], &children);
    let dest_descendants = descendants_of([dest_id.clone()], &children);
    let dest_is_descendant_of_source = source_descendants.contains(&dest_id);

    let mut all_affected: HashSet<ObjectId> = source_descendants
        .union(&dest_descendants)
        .cloned()
        .collect();
    all_affected.remove(&source_id);
    all_affected.remove(&dest_id);

    for rev_id in &all_affected {
        let change = load_change_cached(store, rev_id, &mut changes)?;
        ensure_no_existing_conflicts(&mut cache, rev_id, change, active_wc, "squash")?;
    }

    let source_parent_tree = parents_tree(
        &mut cache,
        hash_alg,
        &source_change.parents,
        ConflictOrigin::Rebase,
    )?
    .tree;

    let (squashed_source_tree, remaining_source_tree, drop_source, preview_diff) =
        if let Some((selection, expected_source_tree)) = interactive {
            if source_change.tree != *expected_source_tree {
                return Err(CliError::Integrate(
                    "source revision changed during interactive hunk selection; please retry"
                        .to_owned(),
                ));
            }
            let (sq, rem, drop) = materialize_selection_split(
                &mut cache,
                store,
                hash_alg,
                &source_parent_tree,
                &source_change.tree,
                selection,
                "no hunks selected to squash",
            )?;
            (sq, rem, drop, None)
        } else if !args.hunks.is_empty() {
            select_and_split_tree_hunks(
                &mut cache,
                store,
                hash_alg,
                &source_parent_tree,
                &source_change.tree,
                repo_paths,
                repo.config().name_folding(),
                &args.hunks,
                args.expected_tree.as_deref(),
                dry_run,
                "no hunks selected to squash",
            )?
        } else if repo_paths.is_empty() {
            (
                source_change.tree.clone(),
                source_parent_tree.clone(),
                true,
                None,
            )
        } else {
            let folding = repo.config().name_folding();
            let resolved: Vec<_> = repo_paths
                .iter()
                .map(|path| {
                    resolve_restore_path(
                        &mut cache,
                        &source_parent_tree,
                        &source_change.tree,
                        path,
                        folding,
                    )
                })
                .collect::<Result<_, _>>()?;
            let squashed = apply_restore_paths(
                &mut cache,
                &source_parent_tree,
                &source_change.tree,
                &resolved,
            )?;
            if squashed == source_parent_tree {
                return Err(CliError::Integrate(
                    "selected paths have no changes to squash".to_owned(),
                ));
            }
            let remaining = apply_restore_paths(
                &mut cache,
                &source_change.tree,
                &source_parent_tree,
                &resolved,
            )?;
            let drop_src = remaining == source_parent_tree;
            (squashed, remaining, drop_src, None)
        };

    let trailers = message::resolve_trailers(&args.message, repo)?;
    let base_desc = match message {
        Some(msg) => msg.as_bytes().to_vec(),
        None => combine_descriptions(&dest_change.description, &source_change.description),
    };
    let final_desc = if trailers.is_empty() {
        base_desc
    } else {
        message::compose_message(&String::from_utf8_lossy(&base_desc), &trailers).into_bytes()
    };

    let now = SystemClock.now();
    let res_cache = open_resolution_cache_if_enabled(repo.dir(), false);
    let mut rewritten: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut created: Vec<ObjectId> = Vec::new();
    let mut conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::new();

    let new_dest_id = if !dest_is_descendant_of_source {
        // Normal topology: update `dest` first, then process `source` and all descendants.
        let dest_merged = tree_merge::merge_trees_with_resolution_cache(
            &mut cache,
            hash_alg,
            &source_parent_tree,
            &dest_change.tree,
            &squashed_source_tree,
            ConflictOrigin::Rebase,
            res_cache.as_ref(),
        )?;
        let new_dest = Change {
            id: dest_change.id,
            parents: dest_change.parents.clone(),
            predecessors: vec![dest_id.clone(), source_id.clone()],
            tree: dest_merged.tree,
            description: final_desc,
            time: now,
        };
        let new_dest_id = store.put(&new_dest.encode()?)?;
        rewritten.insert(dest_id.clone(), new_dest_id.clone());
        created.push(new_dest_id.clone());
        if !dest_merged.conflicts.is_empty() {
            conflicted_revs.push((new_dest_id.clone(), dest_merged.conflicts));
        }

        let mut replay_set = all_affected;
        replay_set.insert(source_id.clone());
        let order = topo_sort_cached(store, &replay_set, &mut changes)?;

        for rev_id in order {
            if rev_id == source_id {
                let mapped_src_parents = dedup_preserving_order(
                    source_change
                        .parents
                        .iter()
                        .map(|p| rewritten.get(p).cloned().unwrap_or_else(|| p.clone()))
                        .collect(),
                );
                if !drop_source {
                    let new_parent_res = parents_tree(
                        &mut cache,
                        hash_alg,
                        &mapped_src_parents,
                        ConflictOrigin::Rebase,
                    )?;
                    let (new_src_tree, conflicts) = if source_parent_tree == new_parent_res.tree {
                        (remaining_source_tree.clone(), new_parent_res.conflicts)
                    } else {
                        let merged = tree_merge::merge_trees_with_resolution_cache(
                            &mut cache,
                            hash_alg,
                            &source_parent_tree,
                            &new_parent_res.tree,
                            &remaining_source_tree,
                            ConflictOrigin::Rebase,
                            res_cache.as_ref(),
                        )?;
                        (merged.tree, merged.conflicts)
                    };
                    let new_source = Change {
                        id: source_change.id,
                        parents: mapped_src_parents,
                        predecessors: vec![source_id.clone()],
                        tree: new_src_tree,
                        description: source_change.description.clone(),
                        time: now,
                    };
                    let new_source_id = store.put(&new_source.encode()?)?;
                    rewritten.insert(source_id.clone(), new_source_id.clone());
                    created.push(new_source_id.clone());
                    if !conflicts.is_empty() {
                        conflicted_revs.push((new_source_id, conflicts));
                    }
                }
            } else {
                let change = load_change_cached(store, &rev_id, &mut changes)?;
                let mut new_parents = Vec::new();
                for p in &change.parents {
                    if drop_source && *p == source_id {
                        for sp in &source_change.parents {
                            new_parents
                                .push(rewritten.get(sp).cloned().unwrap_or_else(|| sp.clone()));
                        }
                    } else {
                        new_parents.push(rewritten.get(p).cloned().unwrap_or_else(|| p.clone()));
                    }
                }
                let new_parents = dedup_preserving_order(new_parents);
                let (new_id, conflicts, _) = replay_revision_with_cache(
                    &mut cache,
                    hash_alg,
                    &rev_id,
                    change,
                    new_parents,
                    now,
                    res_cache.as_ref(),
                )?;
                rewritten.insert(rev_id, new_id.clone());
                created.push(new_id.clone());
                if !conflicts.is_empty() {
                    conflicted_revs.push((new_id, conflicts));
                }
            }
        }
        new_dest_id
    } else {
        // `dest` is a descendant of `source`: trim/drop `source` first, then replay
        // descendants in topo order, folding `squashed_source_tree` into `dest`.
        if !drop_source {
            let new_source = Change {
                id: source_change.id,
                parents: source_change.parents.clone(),
                predecessors: vec![source_id.clone()],
                tree: remaining_source_tree,
                description: source_change.description.clone(),
                time: now,
            };
            let new_source_id = store.put(&new_source.encode()?)?;
            rewritten.insert(source_id.clone(), new_source_id.clone());
            created.push(new_source_id);
        }

        let mut replay_set = all_affected;
        replay_set.insert(dest_id.clone());
        let order = topo_sort_cached(store, &replay_set, &mut changes)?;
        let mut produced_dest_id: Option<ObjectId> = None;

        for rev_id in order {
            let change = load_change_cached(store, &rev_id, &mut changes)?;
            let mut new_parents = Vec::new();
            for p in &change.parents {
                if drop_source && *p == source_id {
                    for sp in &source_change.parents {
                        new_parents.push(rewritten.get(sp).cloned().unwrap_or_else(|| sp.clone()));
                    }
                } else {
                    new_parents.push(rewritten.get(p).cloned().unwrap_or_else(|| p.clone()));
                }
            }
            let new_parents = dedup_preserving_order(new_parents);

            if rev_id == dest_id {
                let (replayed_tree, mut conflicts) = if dest_change.parents == [source_id.clone()] {
                    // Direct child of `source`: `dest_change.tree` already contains `source`'s
                    // changes on top of `source_parent_tree` / `remaining_source_tree`.
                    (dest_change.tree.clone(), Vec::new())
                } else {
                    let old_parent_tree = parents_tree(
                        &mut cache,
                        hash_alg,
                        &dest_change.parents,
                        ConflictOrigin::Rebase,
                    )?
                    .tree;
                    let new_parent_res =
                        parents_tree(&mut cache, hash_alg, &new_parents, ConflictOrigin::Rebase)?;
                    let base_replayed = if old_parent_tree == new_parent_res.tree {
                        dest_change.tree.clone()
                    } else {
                        let m = tree_merge::merge_trees_with_resolution_cache(
                            &mut cache,
                            hash_alg,
                            &old_parent_tree,
                            &new_parent_res.tree,
                            &dest_change.tree,
                            ConflictOrigin::Rebase,
                            res_cache.as_ref(),
                        )?;
                        m.tree
                    };
                    let folded = tree_merge::merge_trees_with_resolution_cache(
                        &mut cache,
                        hash_alg,
                        &source_parent_tree,
                        &base_replayed,
                        &squashed_source_tree,
                        ConflictOrigin::Rebase,
                        res_cache.as_ref(),
                    )?;
                    (folded.tree, folded.conflicts)
                };
                conflicts.sort();
                conflicts.dedup();
                let new_dest = Change {
                    id: dest_change.id,
                    parents: new_parents,
                    predecessors: vec![dest_id.clone(), source_id.clone()],
                    tree: replayed_tree,
                    description: final_desc.clone(),
                    time: now,
                };
                let new_id = store.put(&new_dest.encode()?)?;
                rewritten.insert(dest_id.clone(), new_id.clone());
                created.push(new_id.clone());
                if !conflicts.is_empty() {
                    conflicted_revs.push((new_id.clone(), conflicts));
                }
                produced_dest_id = Some(new_id);
            } else {
                let (new_id, conflicts, _) = replay_revision_with_cache(
                    &mut cache,
                    hash_alg,
                    &rev_id,
                    change,
                    new_parents,
                    now,
                    res_cache.as_ref(),
                )?;
                rewritten.insert(rev_id, new_id.clone());
                created.push(new_id.clone());
                if !conflicts.is_empty() {
                    conflicted_revs.push((new_id, conflicts));
                }
            }
        }
        produced_dest_id.ok_or_else(|| {
            CliError::Integrate("internal error: destination revision was not rewritten".to_owned())
        })?
    };

    let mut workspace_targets: HashMap<Vec<u8>, ObjectId> = HashMap::new();
    let dropped_source_wc_parents = if drop_source {
        let mapped = dedup_preserving_order(
            source_change
                .parents
                .iter()
                .map(|p| rewritten.get(p).cloned().unwrap_or_else(|| p.clone()))
                .collect(),
        );
        if mapped.is_empty() {
            vec![new_dest_id.clone()]
        } else {
            mapped
        }
    } else {
        Vec::new()
    };
    for (ws_name, ws_rev) in view.all_working_copies() {
        let next_rev = if drop_source && *ws_rev == source_id {
            let parent_res = parents_tree(
                &mut cache,
                hash_alg,
                &dropped_source_wc_parents,
                ConflictOrigin::Rebase,
            )?;
            let new_wc = Change {
                id: ChangeId::random()?,
                parents: dropped_source_wc_parents.clone(),
                predecessors: Vec::new(),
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
        } else {
            rewritten
                .get(ws_rev)
                .cloned()
                .unwrap_or_else(|| ws_rev.clone())
        };
        workspace_targets.insert(ws_name.to_vec(), next_rev);
    }

    let mapped_source_fallback = source_change
        .parents
        .first()
        .map(|p| rewritten.get(p).cloned().unwrap_or_else(|| p.clone()));
    let mut next_branches: Vec<(Vec<u8>, ObjectId)> = Vec::with_capacity(view.branches().len());
    for (name, tip) in view.branches() {
        if drop_source && *tip == source_id {
            if let Some(fallback) = &mapped_source_fallback {
                next_branches.push((name.clone(), fallback.clone()));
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

    let summary = ReshapeSummary::Squash {
        dry_run,
        source_change_prefix: change_prefix(&source_change.id),
        dest_change_prefix: change_prefix(&dest_change.id),
        new_dest_rev_prefix: rev_prefix(&new_dest_id),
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
