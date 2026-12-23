//! `ord revert <REV>... [--into <DEST> | --no-save] [--exclude <PATH>] [--dry-run] [--json] [--force] [-- <PATH>...]`
//! — computes 3-way inverse deltas for one or more historical revisions while
//! preserving later non-overlapping edits and append-only signed history.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use clap::{ArgAction, Args};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use super::dry_run::{render_wc_diff, run_dry_run};
use super::integrate::{
    after_snapshot, dedup_preserving_order, ensure_no_existing_conflicts, format_conflict_summary,
    format_dry_run_conflicts, load_change, load_current_view, parents_tree, resolve_revisions,
    resolve_single, rev_prefix, topo_sort,
};
use super::save::{id_prefix, paths_for_repo, print_snapshot_warnings, write_stdout};
use super::undo::refuse_git_in_progress;
use super::RunContext;
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::keys::LazySigner;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout;
use crate::wc::portable::fold_key;
use crate::wc::tree::{EmptyDirs, TreeCache, TreePatch};
use crate::wc::tree_merge;

/// Arguments of `ord revert`.
#[derive(Debug, Args)]
pub struct RevertArgs {
    /// Revision(s) to revert (revsets accepted; applied in reverse topological order).
    #[arg(value_name = "REV", required = true, num_args = 1..)]
    pub revisions: Vec<String>,
    /// Destination revision onto which the inverse change chain is created (default `@`).
    #[arg(long = "into", value_name = "DEST", conflicts_with = "no_save")]
    pub into: Option<String>,
    /// Fold the inverse 3-way merge directly into the working-copy change without creating separate history nodes.
    #[arg(long = "no-save", conflicts_with = "into")]
    pub no_save: bool,
    /// Exclude these file or directory paths from the revert (may be repeated).
    #[arg(long = "exclude", value_name = "PATH", action = ArgAction::Append)]
    pub exclude: Vec<PathBuf>,
    /// Allow revert during an active Git operation (overrides the Git-operation guard).
    #[arg(long)]
    pub force: bool,
    /// Show what revert would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Emit machine-readable JSON (`ordinality.cli.v1`).
    #[arg(long)]
    pub json: bool,
    /// Restrict the revert to these file or directory paths (pass after `--`).
    #[arg(last = true, value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

struct RevertedEntry {
    source: ObjectId,
    revision: ObjectId,
    change_id: ChangeId,
    description: String,
}

struct RevertPlan {
    destination: ObjectId,
    old_wc_tree: ObjectId,
    new_wc_tree: ObjectId,
    next_view: View,
    created: Vec<ObjectId>,
    entries: Vec<RevertedEntry>,
    summary_lines: Vec<String>,
    conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)>,
}

/// Reverts one or more historical revisions by applying their 3-way inverse
/// deltas onto `--into <DEST>` (default `@`) or into the working copy with
/// `--no-save`.
pub fn revert(args: &RevertArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return revert_dry_run(args, ctx);
    }
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    refuse_git_in_progress(&repo, args.force)?;
    let mut idx = super::open_index_write(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = LazySigner::new(&repo, &key_store, SystemClock.now())?;

    let (report, _) = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);
    let snapshot_op = report.op.clone();

    let plan = (|| -> Result<RevertPlan, CliError> {
        let view = load_current_view(repo.store(), &idx)?;
        repo.with_store_batch(|batch| {
            compute_revert(&repo, batch, &idx, &view, ctx.work_dir(), args, false)
        })
    })()
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    let needs_checkout = plan.old_wc_tree != plan.new_wc_tree;
    if needs_checkout {
        checkout::begin(&repo, &plan.old_wc_tree, &plan.new_wc_tree)
            .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    }

    let resolved_signer = signer
        .resolve()
        .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;
    let op = record(
        &repo,
        &mut idx,
        resolved_signer,
        op_type::REVERT,
        &plan.next_view,
        &plan.created,
        None,
    )
    .map_err(|e| after_snapshot(snapshot_op.as_ref(), e))?;

    if needs_checkout {
        checkout::checkout(
            &repo,
            &mut idx,
            &signer,
            &plan.old_wc_tree,
            &plan.new_wc_tree,
        )
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })?;
    }

    let out = if args.json {
        let wc_changes = collect_wc_changes(repo.store(), &plan.old_wc_tree, &plan.new_wc_tree)
            .map_err(|source| CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })?;
        json::success(
            "revert",
            revert_json(&plan, Some(&op), args.no_save, false, &wc_changes),
        )
    } else {
        let mut text = String::new();
        for line in &plan.summary_lines {
            text.push_str(line);
            text.push('\n');
        }
        if !plan.conflicted_revs.is_empty() {
            text.push_str(&format_conflict_summary(
                &plan.conflicted_revs,
                &plan.next_view.working_copy,
            ));
        }
        text
    };

    write_stdout(&out)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Read-only preview of `ord revert --dry-run`. Opens under the shared lock
/// and never mutates `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, or the
/// working copy.
fn revert_dry_run(args: &RevertArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord revert", |state| {
        let view = state.effective_view()?;
        let plan = compute_revert(
            state.repo,
            state.overlay,
            state.idx,
            &view,
            ctx.work_dir(),
            args,
            true,
        )?;

        if args.json {
            let wc_changes =
                collect_wc_changes(state.overlay, &plan.old_wc_tree, &plan.new_wc_tree)?;
            let out = json::success(
                "revert",
                revert_json(&plan, None, args.no_save, true, &wc_changes),
            );
            return write_stdout(&out);
        }

        let mut out = String::new();
        for line in &plan.summary_lines {
            out.push_str(line);
            out.push('\n');
        }
        out.push_str(&format_dry_run_conflicts(&plan.conflicted_revs));
        out.push_str(&render_wc_diff(
            state.overlay,
            &plan.old_wc_tree,
            &plan.new_wc_tree,
        )?);
        write_stdout(&out)
    })
}

fn compute_revert(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    work_dir: &Path,
    args: &RevertArgs,
    dry_run: bool,
) -> Result<RevertPlan, CliError> {
    let hash_alg = repo.config().hash;
    let case_insensitive = repo.config().case_insensitive;
    let old_wc_change = load_change(store, &view.working_copy)?;

    let targets =
        dedup_preserving_order(resolve_revisions(repo, store, idx, view, &args.revisions)?);
    if targets.is_empty() {
        return Err(CliError::Integrate(
            "revert requires at least one revision".to_owned(),
        ));
    }

    let include = paths_for_repo(repo, work_dir, &args.paths)?;
    let exclude = paths_for_repo(repo, work_dir, &args.exclude)?;

    let dest_expr = args.into.as_deref().unwrap_or("@");
    let dest_id = resolve_single(repo, store, idx, view, dest_expr)?;
    let dest_change = load_change(store, &dest_id)?;

    let mut cache = TreeCache::new(store);
    let mut clean_trees: HashSet<ObjectId> = HashSet::new();

    ensure_no_existing_conflicts(
        &mut cache,
        &mut clean_trees,
        &dest_id,
        &dest_change,
        &view.working_copy,
        "revert onto",
    )?;

    let target_set: HashSet<ObjectId> = targets.iter().cloned().collect();
    let mut order = topo_sort(store, &target_set)?;
    // Reverse topological order so children are inverted before their parents.
    order.reverse();

    for rev_id in &order {
        let change = load_change(store, rev_id)?;
        ensure_no_existing_conflicts(
            &mut cache,
            &mut clean_trees,
            rev_id,
            &change,
            &view.working_copy,
            "revert",
        )?;
    }

    let now = SystemClock.now();
    let mut cur_parent_id = dest_id.clone();
    let mut cur_tree = dest_change.tree.clone();
    let mut cur_conflicts: Vec<Vec<u8>> = Vec::new();
    let mut created: Vec<ObjectId> = Vec::new();
    let mut entries: Vec<RevertedEntry> = Vec::new();
    let mut summary_lines: Vec<String> = Vec::new();
    let mut conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::new();
    let mut matched_includes: Vec<bool> = vec![false; include.len()];

    let verb = if dry_run { "would revert" } else { "reverted" };
    let has_path_filter = !include.is_empty() || !exclude.is_empty();

    for rev_id in &order {
        let rev_change = load_change(store, rev_id)?;
        let parent_tree = parents_tree(
            &mut cache,
            hash_alg,
            &rev_change.parents,
            ConflictOrigin::Revert,
        )?
        .tree;

        let merged = tree_merge::merge_trees_with_cache(
            &mut cache,
            hash_alg,
            &rev_change.tree,
            &cur_tree,
            &parent_tree,
            ConflictOrigin::Revert,
        )?;

        let (next_tree, next_conflicts) = if has_path_filter {
            record_include_matches(
                &mut cache,
                &include,
                &mut matched_includes,
                &[&cur_tree, &merged.tree, &rev_change.tree, &parent_tree],
                case_insensitive,
            )?;
            filter_merge_result(
                &mut cache,
                &cur_tree,
                &cur_conflicts,
                &merged.tree,
                &merged.conflicts,
                &include,
                &exclude,
                case_insensitive,
            )?
        } else {
            (merged.tree, merged.conflicts)
        };

        if args.no_save {
            cur_tree = next_tree;
            cur_conflicts = next_conflicts;
            summary_lines.push(format!("{verb} {} into working copy", rev_prefix(rev_id),));
        } else {
            let description = default_revert_description(rev_id, &rev_change);
            let new_change_id = ChangeId::random()?;
            let new_change = Change {
                id: new_change_id,
                parents: vec![cur_parent_id.clone()],
                predecessors: Vec::new(),
                tree: next_tree.clone(),
                description: description.as_bytes().to_vec(),
                time: now,
            };
            let new_id = store.put(&new_change.encode()?)?;
            summary_lines.push(format!(
                "{verb} {} as {} ({})",
                rev_prefix(rev_id),
                new_change_id.render(),
                rev_prefix(&new_id)
            ));
            if !next_conflicts.is_empty() {
                conflicted_revs.push((new_id.clone(), next_conflicts.clone()));
            }
            entries.push(RevertedEntry {
                source: rev_id.clone(),
                revision: new_id.clone(),
                change_id: new_change_id,
                description,
            });
            created.push(new_id.clone());
            cur_parent_id = new_id;
            cur_tree = next_tree;
            cur_conflicts = next_conflicts;
        }
    }

    for (filter, matched) in include.iter().zip(matched_includes.iter()) {
        if !*matched {
            return Err(CliError::PathNotFound(filter.clone()));
        }
    }

    let next_view = if args.no_save {
        let updated_wc = Change {
            id: old_wc_change.id,
            parents: old_wc_change.parents.clone(),
            predecessors: vec![view.working_copy.clone()],
            tree: cur_tree.clone(),
            description: old_wc_change.description.clone(),
            time: now,
        };
        let new_wc_id = store.put(&updated_wc.encode()?)?;
        let description = String::from_utf8_lossy(&updated_wc.description).into_owned();
        for rev_id in &order {
            entries.push(RevertedEntry {
                source: rev_id.clone(),
                revision: new_wc_id.clone(),
                change_id: updated_wc.id,
                description: description.clone(),
            });
        }
        if !cur_conflicts.is_empty() {
            conflicted_revs.push((new_wc_id.clone(), cur_conflicts));
        }
        created.push(new_wc_id.clone());
        View::new_with_tags(new_wc_id, view.branches().to_vec(), view.tags().to_vec())?
    } else {
        let Some(last_created) = created.last().cloned() else {
            return Err(CliError::Integrate("nothing reverted".to_owned()));
        };
        View::new_with_tags(last_created, view.branches().to_vec(), view.tags().to_vec())?
    };

    Ok(RevertPlan {
        destination: dest_id,
        old_wc_tree: old_wc_change.tree,
        new_wc_tree: cur_tree,
        next_view,
        created,
        entries,
        summary_lines,
        conflicted_revs,
    })
}

fn default_revert_description(rev_id: &ObjectId, change: &Change) -> String {
    let text = String::from_utf8_lossy(&change.description);
    let first_line = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("");
    if first_line.is_empty() {
        format!("Revert {}", rev_prefix(rev_id))
    } else {
        format!("Revert \"{first_line}\"")
    }
}

fn record_include_matches(
    cache: &mut TreeCache<'_>,
    include: &[Vec<u8>],
    matched: &mut [bool],
    trees: &[&ObjectId],
    case_insensitive: bool,
) -> Result<(), CliError> {
    if include.is_empty() {
        return Ok(());
    }
    for (idx, filter) in include.iter().enumerate() {
        if matched.get(idx).copied().unwrap_or(false) {
            continue;
        }
        if filter.is_empty() {
            if let Some(slot) = matched.get_mut(idx) {
                *slot = true;
            }
            continue;
        }
        for tree in trees {
            if cache.entry_at(tree, filter)?.is_some() {
                if let Some(slot) = matched.get_mut(idx) {
                    *slot = true;
                }
                break;
            }
        }
        if case_insensitive && !matched.get(idx).copied().unwrap_or(false) {
            for tree in trees {
                let mut flat = BTreeMap::new();
                cache.flatten(tree, &mut flat, None, EmptyDirs::Omit)?;
                if flat.keys().any(|p| path_matches_prefix(p, filter, true)) {
                    if let Some(slot) = matched.get_mut(idx) {
                        *slot = true;
                    }
                    break;
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn filter_merge_result(
    cache: &mut TreeCache<'_>,
    cur_tree: &ObjectId,
    cur_conflicts: &[Vec<u8>],
    merged_tree: &ObjectId,
    merged_conflicts: &[Vec<u8>],
    include: &[Vec<u8>],
    exclude: &[Vec<u8>],
    case_insensitive: bool,
) -> Result<(ObjectId, Vec<Vec<u8>>), CliError> {
    let diff = cache.diff_trees(cur_tree, merged_tree)?;
    let mut patches: Vec<(Vec<u8>, TreePatch)> = Vec::new();
    for (path, change) in diff {
        if is_path_selected(&path, include, exclude, case_insensitive) {
            let patch = match change.new {
                Some(entry) => TreePatch::Set(entry),
                None => TreePatch::Remove,
            };
            patches.push((path, patch));
        }
    }
    let filtered_tree = if patches.is_empty() {
        cur_tree.clone()
    } else {
        cache.splice(cur_tree, &patches)?
    };

    let mut filtered_conflicts: Vec<Vec<u8>> = cur_conflicts
        .iter()
        .filter(|p| !is_path_selected(p, include, exclude, case_insensitive))
        .cloned()
        .collect();
    for path in merged_conflicts {
        if is_path_selected(path, include, exclude, case_insensitive) {
            filtered_conflicts.push(path.clone());
        }
    }
    filtered_conflicts.sort();
    filtered_conflicts.dedup();

    Ok((filtered_tree, filtered_conflicts))
}

fn is_path_selected(
    path: &[u8],
    include: &[Vec<u8>],
    exclude: &[Vec<u8>],
    case_insensitive: bool,
) -> bool {
    let included = include.is_empty()
        || include
            .iter()
            .any(|prefix| path_matches_prefix(path, prefix, case_insensitive));
    if !included {
        return false;
    }
    !exclude
        .iter()
        .any(|prefix| path_matches_prefix(path, prefix, case_insensitive))
}

fn path_matches_prefix(path: &[u8], prefix: &[u8], case_insensitive: bool) -> bool {
    if prefix.is_empty() {
        return true;
    }
    if !case_insensitive {
        return path == prefix
            || (path.len() > prefix.len()
                && path.starts_with(prefix)
                && path.get(prefix.len()) == Some(&b'/'));
    }
    let mut path_parts = path.split(|&b| b == b'/');
    for pre_part in prefix.split(|&b| b == b'/') {
        let Some(p_part) = path_parts.next() else {
            return false;
        };
        if fold_key(p_part) != fold_key(pre_part) {
            return false;
        }
    }
    true
}

fn collect_wc_changes(
    store: &dyn ObjectStore,
    from: &ObjectId,
    to: &ObjectId,
) -> Result<Vec<(&'static str, String)>, CliError> {
    let mut cache = TreeCache::new(store);
    let diff = cache.diff_trees(from, to)?;
    let mut out = Vec::with_capacity(diff.len());
    for (path, change) in &diff {
        let action = match (&change.old, &change.new) {
            (Some(_), Some(_)) => "revert",
            (Some(_), None) => "remove",
            (None, Some(_)) => "restore",
            (None, None) => continue,
        };
        out.push((action, escape(path)));
    }
    Ok(out)
}

fn revert_json(
    plan: &RevertPlan,
    op_id: Option<&ObjectId>,
    no_save: bool,
    dry_run: bool,
    wc_changes: &[(&'static str, String)],
) -> Json {
    let reverted = plan
        .entries
        .iter()
        .map(|entry| {
            Json::Object(vec![
                ("source", Json::String(hex::encode(entry.source.digest()))),
                (
                    "revision",
                    Json::String(hex::encode(entry.revision.digest())),
                ),
                ("change_id", Json::String(entry.change_id.render())),
                ("description", Json::String(entry.description.clone())),
            ])
        })
        .collect();

    let conflicts = plan
        .conflicted_revs
        .iter()
        .map(|(rev, paths)| {
            Json::Object(vec![
                ("revision", Json::String(hex::encode(rev.digest()))),
                (
                    "paths",
                    Json::Array(paths.iter().map(|p| Json::String(escape(p))).collect()),
                ),
            ])
        })
        .collect();

    let changes = wc_changes
        .iter()
        .map(|(action, path)| {
            Json::Object(vec![
                ("action", Json::String((*action).to_owned())),
                ("path", Json::String(path.clone())),
            ])
        })
        .collect();

    Json::Object(vec![
        ("dry_run", Json::Bool(dry_run)),
        ("no_save", Json::Bool(no_save)),
        (
            "destination",
            Json::String(hex::encode(plan.destination.digest())),
        ),
        (
            "operation",
            op_id
                .map(|id| Json::String(hex::encode(id.digest())))
                .unwrap_or(Json::Null),
        ),
        (
            "working_copy",
            Json::String(hex::encode(plan.next_view.working_copy.digest())),
        ),
        ("reverted", Json::Array(reverted)),
        ("conflicts", Json::Array(conflicts)),
        ("wc_changes", Json::Array(changes)),
    ])
}
