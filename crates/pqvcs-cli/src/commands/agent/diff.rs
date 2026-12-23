use super::*;
use crate::commands::diff::{collect_matching_paths, diff_path_entries, resolve_changed_filter};
pub(super) use crate::commands::diff::{
    diff_files_json, diff_summary_json, render_patches, render_stat_entries, render_stat_summary,
    FileDiff,
};
use crate::commands::log;

/// Shows unified diffs or file stats for one agent run under a shared read lock.
pub(super) fn agent_diff(args: &AgentDiffArgs, ctx: &RunContext) -> Result<(), CliError> {
    let repo = Repo::open(ctx.repo_dir(), LockMode::Read)?;
    let idx = crate::commands::open_index_read_only(&repo)?;

    let start = resolve_run(&idx, &args.run)?;
    let end = run_end(&idx, start);
    let run_id = start
        .run
        .as_deref()
        .map(hex::encode)
        .unwrap_or_else(|| args.run.clone());
    let include = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;

    let mut tree_cache = TreeCache::new(repo.store());
    let changed = changed_by_run_with_cache(repo.store(), &idx, start, end, &mut tree_cache)?;
    let selected = filter_changed_paths(
        &changed,
        &include,
        &[],
        repo.config().case_insensitive,
        &args.run,
    )?;

    let include_patch = !args.stat;
    let diffs = compute_run_diffs(
        repo.store(),
        start,
        end,
        &selected,
        &mut tree_cache,
        include_patch,
    )?;

    if args.json {
        return log::print(&json::success(
            "agent diff",
            Json::Object(vec![
                ("run_id", Json::text(run_id)),
                ("files", diff_files_json(&diffs, include_patch)),
                ("summary", diff_summary_json(&diffs)),
            ]),
        ));
    }

    let mut out = String::new();
    if args.stat {
        if diffs.is_empty() {
            let _ = writeln!(out, "no changes");
        } else {
            render_stat_entries(&mut out, &diffs, "");
            render_stat_summary(&mut out, &diffs);
        }
    } else {
        render_patches(&mut out, &diffs);
    }
    log::print(&out)
}

pub(super) fn compute_run_diffs(
    store: &dyn ObjectStore,
    start: &IndexedOp,
    end: &IndexedOp,
    paths: &BTreeSet<Vec<u8>>,
    tree_cache: &mut TreeCache<'_>,
    include_patch: bool,
) -> Result<Vec<FileDiff>, CliError> {
    let before_view_id = start
        .input_view
        .as_ref()
        .ok_or_else(|| corrupt(start.position))?;
    let before_view = View::decode(&store.get(before_view_id)?).map_err(KernelError::from)?;
    let after_view = View::decode(&store.get(&end.output_view)?).map_err(KernelError::from)?;
    let changed_ws = after_view.workspaces().iter().find_map(|(ws, after_rev)| {
        (before_view.workspace(ws) != Some(after_rev)).then_some(ws.as_slice())
    });
    let before_rev = changed_ws
        .and_then(|ws| before_view.workspace(ws))
        .or_else(|| before_view.default_working_copy())
        .ok_or(KernelError::InvalidParams("workspace not found in view"))?;
    let after_rev = changed_ws
        .and_then(|ws| after_view.workspace(ws))
        .or_else(|| after_view.default_working_copy())
        .ok_or(KernelError::InvalidParams("workspace not found in view"))?;
    let before_tree = Change::decode(&store.get(before_rev)?)
        .map_err(KernelError::from)?
        .tree;
    let after_tree = Change::decode(&store.get(after_rev)?)
        .map_err(KernelError::from)?
        .tree;

    let mut out = Vec::new();
    for path in paths {
        let before = tree_cache.flat_entry_at(&before_tree, path)?;
        let after = tree_cache.flat_entry_at(&after_tree, path)?;
        if before == after {
            continue;
        }
        out.push(diff_path_entries(
            store,
            path,
            before.as_ref(),
            after.as_ref(),
            DEFAULT_CONTEXT_LINES,
            include_patch,
        )?);
    }
    Ok(out)
}

/// Filters `changed` (the paths touched by an agent run) by optional `include`
/// and `exclude` repository-relative path prefixes, matching both files and
/// directories and respecting `case_insensitive` repositories consistently
/// with `ord restore`.
pub(crate) fn filter_changed_paths(
    changed: &BTreeSet<Vec<u8>>,
    include: &[Vec<u8>],
    exclude: &[Vec<u8>],
    case_insensitive: bool,
    run_label: &str,
) -> Result<BTreeSet<Vec<u8>>, CliError> {
    if include.is_empty() && exclude.is_empty() {
        return Ok(changed.clone());
    }

    let mut selected = if include.is_empty() {
        changed.clone()
    } else {
        let mut matched = BTreeSet::new();
        for filter in include {
            let resolved = resolve_changed_filter(changed, filter, case_insensitive)?;
            let Some(prefix) = resolved else {
                return Err(CliError::PathNotChangedByRun {
                    path: filter.clone(),
                    run: run_label.to_owned(),
                });
            };
            collect_matching_paths(changed, &prefix, &mut matched);
        }
        matched
    };

    for filter in exclude {
        if let Some(prefix) = resolve_changed_filter(changed, filter, case_insensitive)? {
            let mut to_remove = BTreeSet::new();
            collect_matching_paths(&selected, &prefix, &mut to_remove);
            for path in to_remove {
                selected.remove(&path);
            }
        }
    }

    Ok(selected)
}
