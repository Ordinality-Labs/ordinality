//! `ord fix [-s REVSET | -r REVSET] [--include-unchanged-files] [--tool NAME]
//! [-n|--dry-run] [--force]` — format matching files across a stack of mutable
//! revisions in one atomic `op_type::REBASE` operation.

#[cfg(test)]
mod cache_tests;
mod output;
mod runner;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use pqvcs_cli_core::prefs::{FixToolConfig, LayeredPreferences};
use pqvcs_cli_core::wc::state::Entry;
use pqvcs_cli_core::wc::tree::{EmptyDirs, TreeCache};
use pqvcs_cli_engine::commands::log_helpers::{device_key, RepoRevsetContext};
use pqvcs_cli_engine::revset;
use pqvcs_kernel::chunk::{read_file, store_file, ChunkerParams};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, EntryKind, View};
use pqvcs_kernel::identity::path_matches;
use pqvcs_kernel::store::ObjectStore;

use super::integrate::{
    dedup_preserving_order, descendants_of_any_in_repo_cached, load_change, parents_tree,
    replay_revision_with_cache, resolve_revisions, rev_prefix, topo_sort,
};
use super::reshape::{
    run_reshape_dry_run_with_output, run_reshape_with_output, ReshapePlan, ReshapeSummary,
};
use super::RunContext;
use crate::error::CliError;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc::tree_merge;
use pqvcs_cli_wc::wc::resolution_cache::open_resolution_cache_if_enabled;

use self::output::emit_fix_output;
use self::runner::{format_files_in_pool, FileFormatWork, FormatterCache};

/// Stable schema tag for `ord fix --json` payloads.
pub(crate) const FIX_JSON_SCHEMA: &str = "pqvcs/fix/v1";

/// Arguments of `ord fix`.
#[derive(Debug)]
pub struct FixArgs {
    /// Format the specified revision(s) and their mutable descendants.
    pub source: Vec<String>,
    /// Format the exact revision(s) matched by the revset without expanding descendants.
    pub revset: Vec<String>,
    /// Format all matching regular files in each target revision's tree, not just changed files.
    pub include_unchanged_files: bool,
    /// Run only the named configured formatter tool(s) (repeatable).
    pub tool: Vec<String>,
    /// Preview planned formatting changes without modifying the repository or working copy.
    pub dry_run: bool,
    /// Allow fix during an active Git operation (overrides the Git-operation guard).
    pub force: bool,
}

/// Role of a revision rewritten during `ord fix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RewrittenRole {
    Formatted,
    Descendant,
}

impl RewrittenRole {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Formatted => "formatted",
            Self::Descendant => "descendant",
        }
    }
}

/// One file formatted within a revision.
#[derive(Debug, Clone)]
pub(super) struct FormattedFileRecord {
    pub(super) path: Vec<u8>,
    pub(super) tools: Vec<String>,
}

/// One revision rewritten during `ord fix`.
#[derive(Debug, Clone)]
pub(super) struct RewrittenRevRecord {
    pub(super) change_id: ChangeId,
    pub(super) old_revision: ObjectId,
    pub(super) new_revision: ObjectId,
    pub(super) role: RewrittenRole,
    pub(super) formatted_files: Vec<FormattedFileRecord>,
}

/// One formatter error encountered on a file (the file is left unchanged).
#[derive(Debug, Clone)]
pub(super) struct ToolErrorRecord {
    pub(super) revision: ObjectId,
    pub(super) change_id: ChangeId,
    pub(super) path: Vec<u8>,
    pub(super) tool: String,
    pub(super) exit_code: Option<i32>,
    pub(super) stderr: String,
}

/// Complete report produced by `compute_fix` for human and JSON output.
#[derive(Debug)]
pub(super) struct FixReport {
    pub(super) dry_run: bool,
    pub(super) working_copy_rev: ObjectId,
    pub(super) tools_used: Vec<String>,
    pub(super) cache_hits: u64,
    pub(super) tool_invocations: u64,
    pub(super) rewritten_revisions: Vec<RewrittenRevRecord>,
    pub(super) errors: Vec<ToolErrorRecord>,
    pub(super) conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)>,
}

/// Formats matching files across target mutable revisions, rebases descendants,
/// updates the working copy, and syncs colocated Git in one signed operation.
pub fn fix(args: &FixArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return run_reshape_dry_run_with_output(
            ctx,
            args.force,
            "ord fix",
            |repo, store, idx, view| compute_fix(repo, store, idx, view, args, true),
            |ctx, _store, _plan, report| emit_fix_output(ctx, None, &report),
        );
    }

    let key_store = crate::keys::device_key_store()?;
    run_reshape_with_output(
        ctx,
        &key_store,
        args.force,
        |repo, store, idx, view| compute_fix(repo, store, idx, view, args, false),
        |ctx, _repo, _plan, op, report| emit_fix_output(ctx, op, &report),
    )
}

fn select_tools(
    prefs: &LayeredPreferences,
    requested: &[String],
) -> Result<Vec<FixToolConfig>, CliError> {
    let all_tools = prefs.resolve_fix_tools()?;
    let mut selected = Vec::new();

    if requested.is_empty() {
        for tool in all_tools {
            if !tool.enabled {
                continue;
            }
            validate_active_tool(&tool)?;
            selected.push(tool);
        }
        if selected.is_empty() {
            return Err(CliError::Integrate(
                "no enabled formatter tools configured; set fix.tool.<name>.command and fix.tool.<name>.patterns with 'ord config set <key> <value>'".to_owned(),
            ));
        }
        return Ok(selected);
    }

    let mut by_name: BTreeMap<String, FixToolConfig> = all_tools
        .into_iter()
        .map(|tool| (tool.name.clone(), tool))
        .collect();
    let mut seen = BTreeSet::new();
    for name in requested {
        if !seen.insert(name.clone()) {
            continue;
        }
        let Some(tool) = by_name.remove(name) else {
            return Err(CliError::Integrate(format!(
                "unknown formatter tool '{name}'; configure fix.tool.{name}.command and fix.tool.{name}.patterns with 'ord config set <key> <value>'"
            )));
        };
        if !tool.enabled {
            return Err(CliError::Integrate(format!(
                "formatter tool '{name}' is disabled (fix.tool.{name}.enabled = false)"
            )));
        }
        validate_active_tool(&tool)?;
        selected.push(tool);
    }
    selected.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(selected)
}

fn validate_active_tool(tool: &FixToolConfig) -> Result<(), CliError> {
    if tool.command.is_empty() {
        return Err(CliError::Integrate(format!(
            "formatter tool '{}' is missing fix.tool.{}.command",
            tool.name, tool.name
        )));
    }
    if tool.patterns.is_empty() {
        return Err(CliError::Integrate(format!(
            "formatter tool '{}' is missing fix.tool.{}.patterns",
            tool.name, tool.name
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

fn resolve_target_revisions(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &FixArgs,
    prefs: &LayeredPreferences,
    changes: &mut HashMap<ObjectId, Change>,
) -> Result<HashSet<ObjectId>, CliError> {
    let immutable = resolve_immutable_set(repo, store, idx, view)?;

    let targets: HashSet<ObjectId> = if !args.source.is_empty() {
        let roots = resolve_revisions(repo, store, idx, view, &args.source)?;
        check_not_immutable(&roots, &immutable)?;
        let mut set: HashSet<ObjectId> = roots.iter().cloned().collect();
        for desc in descendants_of_any_in_repo_cached(repo, store, view, &roots, changes)? {
            if !immutable.contains(&desc) {
                set.insert(desc);
            }
        }
        set
    } else if !args.revset.is_empty() {
        let revs = resolve_revisions(repo, store, idx, view, &args.revset)?;
        check_not_immutable(&revs, &immutable)?;
        revs.into_iter().collect()
    } else if let Some(default_expr) = prefs.fix_default_revset() {
        let revs = resolve_revisions(repo, store, idx, view, &[default_expr.to_owned()])?;
        check_not_immutable(&revs, &immutable)?;
        revs.into_iter().collect()
    } else {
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
            "mutable() & ancestors(@)",
            &mut ctx,
            &mut HashMap::new(),
        )?
    };

    Ok(targets)
}

fn check_not_immutable(revs: &[ObjectId], immutable: &HashSet<ObjectId>) -> Result<(), CliError> {
    for rev in revs {
        if immutable.contains(rev) {
            return Err(CliError::Integrate(format!(
                "cannot fix immutable revision {} (matched by immutable())",
                rev_prefix(rev)
            )));
        }
    }
    Ok(())
}

fn candidate_paths_for_revision(
    cache: &mut TreeCache<'_>,
    change: &Change,
    old_parent_tree: Option<&ObjectId>,
    include_unchanged: bool,
) -> Result<Vec<Vec<u8>>, CliError> {
    let diff = if include_unchanged {
        cache.diff_from_empty_with(&change.tree, EmptyDirs::Keep)?
    } else {
        match old_parent_tree {
            Some(parent_tree) => {
                cache.diff_trees_with(parent_tree, &change.tree, EmptyDirs::Keep)?
            }
            None => cache.diff_from_empty_with(&change.tree, EmptyDirs::Keep)?,
        }
    };

    let mut paths = Vec::new();
    for (path, entry_diff) in diff {
        let Some(new_entry) = entry_diff.new else {
            continue;
        };
        if matches!(new_entry.kind, EntryKind::File | EntryKind::Executable) {
            paths.push(path);
        }
    }
    Ok(paths)
}

fn matching_tools<'a>(tools: &'a [FixToolConfig], path: &[u8]) -> Vec<&'a FixToolConfig> {
    tools
        .iter()
        .filter(|tool| tool.patterns.iter().any(|pat| path_matches(pat, path)))
        .collect()
}

fn is_binary_or_non_utf8(bytes: &[u8]) -> bool {
    bytes.contains(&0) || std::str::from_utf8(bytes).is_err()
}

fn compute_fix(
    repo: &Repo,
    store: &dyn ObjectStore,
    idx: &OpIndex,
    view: &View,
    args: &FixArgs,
    dry_run: bool,
) -> Result<(Option<ReshapePlan>, FixReport), CliError> {
    let prefs = LayeredPreferences::load(Some(repo.dir()))?;
    let tools = select_tools(&prefs, &args.tool)?;

    let hash_alg = repo.config().hash;
    let folding = repo.config().name_folding();
    let active_wc = repo.workspace_working_copy(view)?;
    let old_wc_change = load_change(store, active_wc)?;
    let mut changes: HashMap<ObjectId, Change> = HashMap::new();

    let targeted = resolve_target_revisions(repo, store, idx, view, args, &prefs, &mut changes)?;
    if targeted.is_empty() {
        return Ok((
            None,
            FixReport {
                dry_run,
                working_copy_rev: active_wc.clone(),
                tools_used: Vec::new(),
                cache_hits: 0,
                tool_invocations: 0,
                rewritten_revisions: Vec::new(),
                errors: Vec::new(),
                conflicted_revs: Vec::new(),
            },
        ));
    }

    let mut affected =
        descendants_of_any_in_repo_cached(repo, store, view, &targeted, &mut changes)?;
    affected.extend(targeted.iter().cloned());
    let order = topo_sort(store, &affected)?;

    let now = SystemClock.now();
    let res_cache = open_resolution_cache_if_enabled(repo.dir(), false);
    let mut tree_cache = TreeCache::with_local_stats(store, repo);
    let fmt_cache = FormatterCache::new();
    let mut rewritten: HashMap<ObjectId, ObjectId> = HashMap::new();
    let mut created: Vec<ObjectId> = Vec::new();
    let mut rewritten_revisions: Vec<RewrittenRevRecord> = Vec::new();
    let mut errors: Vec<ToolErrorRecord> = Vec::new();
    let mut conflicted_revs: Vec<(ObjectId, Vec<Vec<u8>>)> = Vec::new();
    let mut tools_used: BTreeSet<String> = BTreeSet::new();

    for rev_id in order {
        let change = load_change(store, &rev_id)?;
        let new_parents = dedup_preserving_order(
            change
                .parents
                .iter()
                .map(|p| rewritten.get(p).cloned().unwrap_or_else(|| p.clone()))
                .collect(),
        );
        let parents_changed = new_parents != change.parents;

        if !targeted.contains(&rev_id) {
            if !parents_changed {
                continue;
            }
            let (new_id, conflicts, _) = replay_revision_with_cache(
                &mut tree_cache,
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
                formatted_files: Vec::new(),
            });
            if !conflicts.is_empty() {
                conflicted_revs.push((new_id, conflicts));
            }
            continue;
        }

        let old_parent_tree = if change.parents.is_empty() {
            None
        } else {
            Some(
                parents_tree(
                    &mut tree_cache,
                    hash_alg,
                    &change.parents,
                    ConflictOrigin::Rebase,
                )?
                .tree,
            )
        };

        let (base_tree, mut conflicts) = if !parents_changed {
            (change.tree.clone(), Vec::new())
        } else {
            let old_pt = match &old_parent_tree {
                Some(t) => t.clone(),
                None => parents_tree(&mut tree_cache, hash_alg, &[], ConflictOrigin::Rebase)?.tree,
            };
            let new_parent_res = parents_tree(
                &mut tree_cache,
                hash_alg,
                &new_parents,
                ConflictOrigin::Rebase,
            )?;
            if old_pt == new_parent_res.tree {
                (change.tree.clone(), new_parent_res.conflicts)
            } else {
                let merged = tree_merge::merge_trees_with_resolution_cache(
                    &mut tree_cache,
                    hash_alg,
                    &old_pt,
                    &new_parent_res.tree,
                    &change.tree,
                    ConflictOrigin::Rebase,
                    res_cache.as_ref(),
                )?;
                (merged.tree, merged.conflicts)
            }
        };

        let candidates = candidate_paths_for_revision(
            &mut tree_cache,
            &change,
            old_parent_tree.as_ref(),
            args.include_unchanged_files,
        )?;

        let mut patches: BTreeMap<Vec<u8>, Option<Entry>> = BTreeMap::new();
        let mut formatted_files: Vec<FormattedFileRecord> = Vec::new();
        let mut resolved_rebase_conflicts: HashSet<Vec<u8>> = HashSet::new();
        let mut work_items: Vec<FileFormatWork<'_>> = Vec::new();

        for path in candidates {
            let matched_tools = matching_tools(&tools, &path);
            if matched_tools.is_empty() {
                continue;
            }
            let Ok(path_str) = String::from_utf8(path) else {
                continue;
            };
            let segments: Vec<Vec<u8>> = path_str
                .as_bytes()
                .split(|&b| b == b'/')
                .map(|seg| seg.to_vec())
                .collect();

            // Prefer the rebased tree entry; if rebasing onto formatted parents
            // introduced a formatting conflict on a file that was clean in the
            // original revision, format the original revision's regular file so
            // stacked formatting never creates spurious conflict markers.
            let base_entry = pqvcs_cli_core::tree_path::lookup_cached(
                &mut tree_cache,
                &base_tree,
                &segments,
                folding,
            )?;
            let (kind, blob_id, was_rebase_conflict) = match base_entry {
                Some((kind @ (EntryKind::File | EntryKind::Executable), blob_id)) => {
                    (kind, blob_id, false)
                }
                Some((EntryKind::Conflict, _)) if parents_changed => {
                    match pqvcs_cli_core::tree_path::lookup_cached(
                        &mut tree_cache,
                        &change.tree,
                        &segments,
                        folding,
                    )? {
                        Some((kind @ (EntryKind::File | EntryKind::Executable), blob_id)) => {
                            (kind, blob_id, true)
                        }
                        _ => continue,
                    }
                }
                _ => continue,
            };

            let orig_bytes = read_file(store, &blob_id)?;
            if is_binary_or_non_utf8(&orig_bytes) {
                continue;
            }

            work_items.push(FileFormatWork {
                path: path_str,
                kind,
                was_rebase_conflict,
                orig_bytes,
                matched_tools,
            });
        }

        let results = format_files_in_pool(&work_items, &fmt_cache, hash_alg, repo.root());

        for result in results {
            for tool_name in &result.applied_tools {
                tools_used.insert(tool_name.clone());
            }
            for err in result.errors {
                errors.push(ToolErrorRecord {
                    revision: rev_id.clone(),
                    change_id: change.id,
                    path: result.path.clone(),
                    tool: err.tool,
                    exit_code: err.exit_code,
                    stderr: err.stderr,
                });
            }

            if let Some(final_bytes) = result.final_bytes {
                let new_blob_id =
                    store_file(store, hash_alg, &final_bytes, &ChunkerParams::default())?;
                patches.insert(
                    result.path.clone(),
                    Some(Entry {
                        kind: result.kind,
                        target: new_blob_id,
                    }),
                );
                if result.was_rebase_conflict {
                    resolved_rebase_conflicts.insert(result.path.clone());
                }
                if !result.applied_tools.is_empty() {
                    formatted_files.push(FormattedFileRecord {
                        path: result.path,
                        tools: result.applied_tools,
                    });
                }
            }
        }

        if patches.is_empty() && !parents_changed {
            continue;
        }

        let new_tree = if patches.is_empty() {
            base_tree
        } else {
            tree_cache.patch_tree(store, &base_tree, &patches)?
        };

        if !resolved_rebase_conflicts.is_empty() {
            conflicts.retain(|p| !resolved_rebase_conflicts.contains(p));
        }

        let new_change = Change {
            id: change.id,
            parents: new_parents,
            predecessors: vec![rev_id.clone()],
            tree: new_tree,
            description: change.description.clone(),
            time: now,
        };
        let new_id = store.put(&new_change.encode()?)?;
        let role = if formatted_files.is_empty() {
            RewrittenRole::Descendant
        } else {
            RewrittenRole::Formatted
        };
        rewritten.insert(rev_id.clone(), new_id.clone());
        created.push(new_id.clone());
        rewritten_revisions.push(RewrittenRevRecord {
            change_id: change.id,
            old_revision: rev_id,
            new_revision: new_id.clone(),
            role,
            formatted_files,
        });
        conflicts.sort();
        conflicts.dedup();
        if !conflicts.is_empty() {
            conflicted_revs.push((new_id, conflicts));
        }
    }

    if !dry_run {
        tree_cache.persist_local_stats(repo);
    }

    if created.is_empty() {
        return Ok((
            None,
            FixReport {
                dry_run,
                working_copy_rev: active_wc.clone(),
                tools_used: tools_used.into_iter().collect(),
                cache_hits: fmt_cache.cache_hits(),
                tool_invocations: fmt_cache.tool_invocations(),
                rewritten_revisions,
                errors,
                conflicted_revs,
            },
        ));
    }

    let next_view =
        view.remap_revisions(|id| rewritten.get(id).cloned().unwrap_or_else(|| id.clone()));
    let next_wc = repo.workspace_working_copy(&next_view)?.clone();
    let new_wc_change = load_change(store, &next_wc)?;

    let report = FixReport {
        dry_run,
        working_copy_rev: next_wc,
        tools_used: tools_used.into_iter().collect(),
        cache_hits: fmt_cache.cache_hits(),
        tool_invocations: fmt_cache.tool_invocations(),
        rewritten_revisions,
        errors,
        conflicted_revs: conflicted_revs.clone(),
    };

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

impl clap::Args for FixArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("source")
                .short('s')
                .long("source")
                .value_name("REVSET")
                .conflicts_with("revset")
                .help("Format the specified revision(s) and their mutable descendants"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::strings("revset").short('r').long("revset").value_name("REVSET").conflicts_with("source").help("Format the exact revision(s) matched by the revset without expanding descendants"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("include_unchanged_files").long("include-unchanged-files").help("Format all matching regular files in each target revision's tree, not just changed files"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("tool")
                .long("tool")
                .value_name("NAME")
                .help("Run only the named configured formatter tool(s) (repeatable)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Preview planned formatting changes without modifying the repository or working copy"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .long("force")
                .help(
                    "Allow fix during an active Git operation (overrides the Git-operation guard)",
                ),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for FixArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            source: pqvcs_cli_runtime::cli_args::take_vec(matches, "source")?,
            revset: pqvcs_cli_runtime::cli_args::take_vec(matches, "revset")?,
            include_unchanged_files: pqvcs_cli_runtime::cli_args::take_flag(
                matches,
                "include_unchanged_files",
            ),
            tool: pqvcs_cli_runtime::cli_args::take_vec(matches, "tool")?,
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
